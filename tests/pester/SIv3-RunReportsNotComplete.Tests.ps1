#Requires -Version 5.1
<#
    3.1.121 -- A RUN WITH A REPORT IT DID NOT COMPLETE SAYS SO, AND NO REPORT IS EVER ONLY MISSING.
      1. engine: a verdict whose write failed is written again at the end; a report without a verdict is NOT COMPLETE, also when
         writing the verdict is what failed; the step that marks the result in closes the last gap;
      2. heartbeat: LastRun.reportsNotComplete / reportsNotApplicable -- their counts, names, limits and reasons, sent also with 0,
         left out when nothing is known, and ONLY in LastRun (never in a per-version list);
      3. REAL SQL (when the runner has one): the statements against the shipped schemas.
#>
BeforeDiscovery {
    if (-not $env:SI_TEST_LOCALSQL) { $h = Join-Path $PSScriptRoot '_SITestSql.ps1'; if (Test-Path -LiteralPath $h) { . $h; $null = Initialize-SITestSqlEnv } }
    $script:HasSql = [bool]($env:SI_TEST_LOCALSQL)
}
BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
    foreach ($f in 'engine\_shared\data-sql\SI-DataModel.ps1', 'engine\_shared\data-sql\SI-DataSql.ps1', 'engine\risk-analysis\_shared\RA-GraphHunting.ps1', 'engine\risk-analysis\_shared\RA-SqlStream.ps1') { . (Join-Path $script:SIRoot $f) }
    $script:EngineText = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\risk-analysis\Invoke-RiskAnalysis.ps1'))
    # a database in memory: Verdicts = what is stored; Refuse = the reports whose verdict it refuses, and how often
    function script:New-VerdictDb([hashtable]$Refuse = @{}) { @{ Verdicts = @{}; Reasons = @{}; Refuse = $Refuse; NoRead = $false; Said = (New-Object System.Collections.Generic.List[string]) } }
    function script:New-VerdictStream($Db) {
        $s = @{ Grain = 'Detailed'; TimeText = '2026-12-25T01:00:00.000'; CollectionId = 24; Broken = ''; Held = @{}; Seq = 0L; Reports = [ordered]@{}; Current = $null }
        $s.Log = { param($l, $m) [void]$Db.Said.Add(('{0} {1}' -f $l, $m)) }.GetNewClosure()
        $s.Invoke = {
            param($Sql, $P, $Mode)
            if ($Sql -match '^SELECT ReportName, State FROM sidata\.RaReportStatus') {
                if ($Db.NoRead) { throw 'the read failed' }
                return , @($Db.Verdicts.Keys | ForEach-Object { [pscustomobject]@{ ReportName = $_; State = $Db.Verdicts[$_] } })
            }
            if ($P -and $P.ContainsKey('ReportName') -and $P.ContainsKey('State')) {
                $n = [string]$P['ReportName']
                if ([int]$Db.Refuse[$n] -gt 0) { $Db.Refuse[$n]--; throw 'the write failed' }
                $Db.Verdicts[$n] = [string]$P['State']; $Db.Reasons[$n] = [string]$P['Reason']
            }
            return 1
        }.GetNewClosure()
        $s
    }
    $script:T0 = [datetime]::SpecifyKind([datetime]'2026-12-25T01:00:00', [DateTimeKind]::Utc)
    function script:RepRow([string]$K, [string]$R, [string]$S, [string]$Why = $null, [int]$Ever = 0, [string]$G = 'Detailed') { [pscustomobject]@{ K = $K; R = $R; G = $G; S = $S; Why = $Why; Ever = $Ever } }
    $script:RunRows = @(
        [pscustomobject]@{ K = 'run'; Id = 'flow-1'; S = 'Succeeded'; Trg = 'schedule'; FromStep = $null; Scope = 'pipeline'; T1 = $script:T0; T2 = $script:T0.AddHours(3); N1 = $null; Job = $null; Txt = $null }
        [pscustomobject]@{ K = 'step'; Id = 'flow-1'; S = 'Success'; Trg = $null; FromStep = $null; Scope = $null; T1 = $script:T0; T2 = $script:T0.AddHours(3); N1 = 1; N2 = 1; Job = 'risk-analysis-detailed'; Txt = $null })
    $script:Reps = @((RepRow 'run' $null '1' -G $null), (RepRow 'now' 'Device_Missing_CVEs_Detailed' 'NotComplete' -Ever 1), (RepRow 'now' 'Azure_DefenderRecommendations_Detailed' 'NotComplete'),
        (RepRow 'now' 'Identity_NoMFA_Detailed' 'Complete' -Ever 1), (RepRow 'now' 'Device_Recommendations_Detailed' 'Unverified' -Ever 1),
        (RepRow 'now' 'PublicIP_OpenPorts_Detailed' 'Complete' 'not applicable in this tenant (no data source)' 1), (RepRow 'now' 'Device_BrowserExtensions_Detailed' 'Complete' 'not applicable in this tenant (no licence)' 1))
}

Describe 'the engine: a report without a stored verdict is not complete' -Tag 'database' {
    It 'a write that failed is made again: the verdict stands, nothing is counted as failed' {
        $db = New-VerdictDb @{ A = 1 }; $s = New-VerdictStream $db
        { Set-RAStreamReportStatus -Stream $s -ReportName 'A' -State Complete } | Should -Throw
        $db.Verdicts.ContainsKey('A') | Should -BeFalse
        @(Repair-RAStreamVerdicts -Stream $s -Names @('A') -Done @{ A = 'Complete' }).Count | Should -Be 0
        $db.Verdicts['A'] | Should -BeExactly 'Complete'
        ($db.Said -join '|') | Should -Match "the verdict of report 'A' is stored now"
    }
    It 'one that still cannot be written is answered as not complete' {
        $db = New-VerdictDb @{ A = 99 }; $s = New-VerdictStream $db
        try { Set-RAStreamReportStatus -Stream $s -ReportName 'A' -State Complete } catch { }
        $r = @(Repair-RAStreamVerdicts -Stream $s -Names @('A') -Done @{ A = 'Complete' })
        $r.Count | Should -Be 1; $r[0].Report | Should -BeExactly 'A'; $r[0].Why | Should -Match 'could not be stored: '
    }
    It 'a report nobody recorded is written as NotComplete and answered; one already counted as failed is not counted twice' {
        $db = New-VerdictDb; $db.Verdicts['A'] = 'Complete'; $s = New-VerdictStream $db
        $r = @(Repair-RAStreamVerdicts -Stream $s -Names @('A', 'B', 'C') -Done @{ A = 'Complete'; C = 'NotComplete' })
        @($r | ForEach-Object Report) | Should -Be @('B')
        $db.Verdicts['B'] | Should -BeExactly 'NotComplete'; $db.Verdicts['C'] | Should -BeExactly 'NotComplete'
        $db.Reasons['B'] | Should -BeExactly 'this run did not record how the report ended'
    }
    It 'verdicts that cannot be read back never stop the run: said, and left to the step that marks the result in' {
        $db = New-VerdictDb; $db.NoRead = $true; $s = New-VerdictStream $db
        @(Repair-RAStreamVerdicts -Stream $s -Names @('A') -Done @{}).Count | Should -Be 0
        ($db.Said -join '|') | Should -Match 'WARN completeness: the stored verdicts could not be read back'
    }
    It 'why a report does not apply: no licence, else no data source' {
        Get-RANotApplicableReason -Why '403 Forbidden -- Account is not provisioned.' | Should -BeExactly 'not applicable in this tenant (no licence)'
        Get-RANotApplicableReason -Why (Get-RASourceNotProvisionedWhy) | Should -BeExactly 'not applicable in this tenant (no licence)'
        Get-RANotApplicableReason -Why "Failed to resolve table or column expression named 'DeviceTvmSoftwareVulnerabilities'" | Should -BeExactly 'not applicable in this tenant (no data source)' -Because 'a table can be absent for other reasons than a licence'
        Get-RANotApplicableReason -Why "expression named 'SI_PublicIp_CL'" | Should -BeExactly 'not applicable in this tenant (no data source)'
        Get-RANotApplicableReason -Why '' | Should -BeExactly 'not applicable in this tenant (no data source)'
    }
    It 'WIRING: no verdict write is silent; the check runs before the run is judged; the result is marked in with the report list' {
        $script:EngineText | Should -Not -Match 'Set-RAStreamReportStatus[^\r\n]*catch \{ \}'
        $i = $script:EngineText.IndexOf('Repair-RAStreamVerdicts -Stream $script:RAStream -Names')
        $i | Should -BeGreaterThan 0
        $script:EngineText.IndexOf('$__raRows = Complete-RAStream') | Should -BeGreaterThan $i
        $script:EngineText.Substring($i, 900) | Should -Match 'Add-RAReportFailure'
        $script:EngineText | Should -Match '\$__raRows = Complete-RAStream [^\r\n]*-Reports @\(\$global:RA_TemplateReportNames'
    }
}

Describe 'the heartbeat: LastRun.reportsNotComplete and reportsNotApplicable' {
    It 'counts, names and reasons' {
        $r = Get-SIHeartbeatRunReports -Rows $script:Reps -OffRows @([pscustomobject]@{ R = 'Attack_Paths_Detailed' }, [pscustomobject]@{ R = 'Identity_NoMFA_Summary' })
        ($r.NotComplete | ConvertTo-Json -Compress) | Should -BeExactly '{"total":6,"count":2,"withoutResult":1,"names":["azure-defenderrecommendations-detailed","device-missing-cves-detailed"]}'
        ($r.NotApplicable | ConvertTo-Json -Compress -Depth 4) | Should -BeExactly '{"count":3,"items":[{"name":"attack-paths-detailed","reason":"switched-off"},{"name":"device-browserextensions-detailed","reason":"no-licence"},{"name":"publicip-openports-detailed","reason":"no-data-source"}]}' -Because 'a Summary report is not counted when no Summary ran'
    }
    It '3.1.122: a report without any earlier result counts in withoutResult, whatever it was not complete for; the names go in lower case, ten at most' {
        $r = Get-SIHeartbeatRunReports -Rows @(@(RepRow 'run' $null '1' -G $null) + @(1..12 | ForEach-Object { RepRow 'now' ('Identity_TooManyGlobalAdmins_{0:00}_Detailed' -f $_) 'NotComplete' -Ever $(if ($_ -le 5) { 0 } else { 1 }) })) -OffRows @()
        $r.NotComplete.count | Should -Be 12; $r.NotComplete.withoutResult | Should -Be 5
        @($r.NotComplete.names).Count | Should -Be 10
        foreach ($n in $r.NotComplete.names) { $n | Should -BeExactly $n.ToLowerInvariant() }
        $r.NotComplete.names[0] | Should -BeExactly 'identity-toomanyglobaladmins-01-detailed'
        # the statement reads the verdicts only, never why a report is not complete: a hold without a result cannot hide there
        (Get-SIHeartbeatLastRunReportsSql) | Should -Not -Match 'HoldKind'
    }
    It '3.1.122: two reports with one wire name are named once and counted twice: Invardia refuses a list that names one twice' {
        $n = (Get-SIHeartbeatRunReports -Rows @((RepRow 'run' $null '1' -G $null), (RepRow 'now' 'My Report' 'NotComplete'), (RepRow 'now' 'My-Report' 'NotComplete'), (RepRow 'now' 'Other' 'NotComplete')) -OffRows @()).NotComplete
        $n.count | Should -Be 3; @($n.names) | Should -Be @('my-report', 'other')
    }
    It 'a run that stopped before its result: held against the reports of the result before it, less those switched off' {
        $rows = @((RepRow 'run' $null '0' -G $null), (RepRow 'now' 'A_Detailed' 'Complete' -Ever 1), (RepRow 'before' 'A_Detailed' 'Complete' -Ever 1), (RepRow 'before' 'B_Detailed' 'Complete' -Ever 1), (RepRow 'before' 'C_Detailed' 'NotComplete'), (RepRow 'before' 'D_Detailed' 'Complete' -Ever 1))
        $r = Get-SIHeartbeatRunReports -Rows $rows -OffRows @([pscustomobject]@{ R = 'D_Detailed' })
        ($r.NotComplete | ConvertTo-Json -Compress) | Should -BeExactly '{"total":3,"count":2,"withoutResult":1,"names":["b-detailed","c-detailed"]}'
    }
    It 'stopped among its reports: 67 to do, 20 done = 47 not complete, the never started included -- from its own list' {
        $all = @(1..67 | ForEach-Object { 'R{0:d2}_Detailed' -f $_ })
        $rows = @((RepRow 'run' 'Detailed' '0' -G $null)) + @($all[0..19] | ForEach-Object { RepRow 'now' $_ 'Complete' -Ever 1 }) + @($all | ForEach-Object { RepRow 'planned' $_ '' -Ever $(if ($_ -eq 'R67_Detailed') { 0 } else { 1 }) })
        foreach ($k in 'planned', 'before') {   # 'before': a run that left no list of its own
            foreach ($x in $rows) { if ($x.K -in 'planned', 'before') { $x.K = $k } }
            $n = (Get-SIHeartbeatRunReports -Rows $rows -OffRows @()).NotComplete
            $n.total | Should -Be 67; $n.count | Should -Be 47; $n.withoutResult | Should -Be 1; @($n.names).Count | Should -Be 10; $n.names[0] | Should -BeExactly 'r21-detailed'
        }
    }
    It 'never reached its reports: 0 of 0, from the step''s own record; not known: left out, never 0' {
        $step = { param($S, $T1, $Txt) @([pscustomobject]@{ K = 'step'; S = $S; T1 = $T1; T2 = $null; N1 = 1; Job = 'risk-analysis-detailed'; Txt = $Txt }) }
        $rows = @((RepRow 'run' $null '0' -G $null), (RepRow 'before' 'A_Detailed' 'Complete' -Ever 1))
        foreach ($s in @(@('Skipped', 'needs-failed'), @('Skipped', 'cancelled'), @('Skipped', 'not-reached'), @('Waiting', ''))) {
            $r = Get-SIHeartbeatRunReports -Rows $rows -OffRows @() -RunRows (& $step $s[0] $null $s[1])
            ($r.NotComplete | ConvertTo-Json -Compress) | Should -BeExactly '{"total":0,"count":0,"withoutResult":0,"names":[]}' -Because ($s -join ' ')
        }
        (Get-SIHeartbeatRunReports -Rows $rows -OffRows @() -RunRows @()).NotComplete | Should -BeNullOrEmpty -Because 'no step record: not known'
        (Get-SIHeartbeatRunReports -Rows $rows -OffRows @() -RunRows (& $step 'Disabled' $null '')).NotComplete | Should -BeNullOrEmpty -Because 'the step is switched off: the run did not stop before it'
        (Get-SIHeartbeatRunReports -Rows $rows -OffRows @() -RunRows (& $step 'Failed' $script:T0 '')).NotComplete.count | Should -Be 1 -Because 'it started: its reports are owed'
        # on the heartbeat: valid, and sent
        $rr = @($script:RunRows[0].PSObject.Copy(), $script:RunRows[1].PSObject.Copy()); $rr[0].S = 'Failed'; $rr[1].S = 'Skipped'; $rr[1].T1 = $null; $rr[1].T2 = $null; $rr[1].Txt = 'needs-failed'
        $v = (New-SIHeartbeatFields -Ring 0 -NowUtc $script:T0.AddHours(4) -Switch @{ LastRun = $true } -LastRunRows $rr -LastRunReportRows $rows -LastRunOffRows @() -Log { param($l) })['LastRun']
        $v.reportsNotComplete.total | Should -Be 0; Test-SIHeartbeatField -Name 'LastRun' -Value $v | Should -BeNullOrEmpty
    }
    It 'the run''s own list: stored newest first, five kept, found by the run''s time; a store that fails never stops the run' {
        $v = ''; foreach ($i in 1..7) { $v = Add-SIRunPlannedReports -Value $v -Reports @("A$($i)_Detailed", 'B_Detailed') -AtUtc $script:T0.AddDays($i) }
        @(ConvertFrom-SIRunPlannedValue $v).Count | Should -Be 5
        Get-SIRunPlannedReports -Value $v -FromUtc '2026-12-30T00:00:00Z' -ToUtc '2026-12-30T05:00:00Z' | Should -BeExactly '["A5_Detailed","B_Detailed"]'
        Get-SIRunPlannedReports -Value $v -FromUtc '2026-12-30T02:00:00Z' -ToUtc '2026-12-30T05:00:00Z' | Should -BeExactly ''
        Get-SIRunPlannedReports -Value 'not json' -FromUtc '2026-12-30T00:00:00Z' -ToUtc '2026-12-30T05:00:00Z' | Should -BeExactly ''
        $one = Add-SIRunPlannedReports -Value '' -Reports @('A_Detailed') -AtUtc $script:T0
        Get-SIRunPlannedReports -Value $one -FromUtc $script:T0 -ToUtc $script:T0 | Should -BeExactly '["A_Detailed"]' -Because 'one report is still a list'
        Save-SIRunPlannedReports -Invoke { throw 'the database is away' } -Reports @('A_Detailed') -AtUtc $script:T0 | Should -BeFalse
        $db = @{ V = '' }; $inv = { param($q, $p, $m) if ($m -eq 'reader') { if ($db.V) { return , @([pscustomobject]@{ Value = $db.V }) }; return }; $db.V = $p['Value'] }.GetNewClosure()
        Save-SIRunPlannedReports -Invoke $inv -Reports @('A_Detailed') -AtUtc $script:T0 | Should -BeTrue
        Save-SIRunPlannedReports -Invoke $inv -Reports @('B_Detailed') -AtUtc $script:T0.AddDays(1) | Should -BeTrue
        @(ConvertFrom-SIRunPlannedValue $db.V | ForEach-Object { $_.Reports }) | Should -Be @('B_Detailed', 'A_Detailed')
    }
    It 'WIRING: the engine writes the list before the first report, never a queue worker; the heartbeat hands it to the read' {
        $i = $script:EngineText.IndexOf('$null = Save-SIRunPlannedReports'); $i | Should -BeGreaterThan 0
        $script:EngineText.IndexOf('$null = Start-RAStreamReport -Stream') | Should -BeGreaterThan 0
        $script:EngineText.Substring($i - 700, 700) | Should -Match "RAScaleRole -ne 'worker'"
        $h = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatFields.ps1'))
        $h | Should -Match 'Get-SIHeartbeatLastRunReportsSql\) @\{[^\r\n]*Planned = "\$planned"'
        $h | Should -Match 'Get-SIHeartbeatRunReports -Rows \$rr -OffRows \$ro -RunRows @\(\$lr\)'
    }
    It 'nothing read, or no report ever recorded: left out, never a made-up 0; the switched-off list not read: only that one left out' {
        (Get-SIHeartbeatRunReports -Rows $null -OffRows @()).NotComplete | Should -BeNullOrEmpty
        (Get-SIHeartbeatRunReports -Rows @((RepRow 'run' $null '0' -G $null)) -OffRows @()).NotComplete | Should -BeNullOrEmpty
        $r = Get-SIHeartbeatRunReports -Rows $script:Reps -OffRows $null
        $r.NotComplete.count | Should -Be 2; $r.NotApplicable | Should -BeNullOrEmpty
    }
    It 'on the heartbeat: in LastRun, valid, sent also with 0, arrays on the wire; the result stays complete' {
        $f = New-SIHeartbeatFields -Ring 0 -NowUtc $script:T0.AddHours(4) -Switch @{ LastRun = $true } -LastRunRows $script:RunRows -LastRunReportRows $script:Reps -LastRunOffRows @() -Log { param($l) }
        $v = $f['LastRun']; $v.result | Should -BeExactly 'complete'
        $v.reportsNotComplete.count | Should -Be 2; $v.reportsNotApplicable.count | Should -Be 2
        Test-SIHeartbeatField -Name 'LastRun' -Value $v | Should -BeNullOrEmpty
        $f = New-SIHeartbeatFields -Ring 0 -NowUtc $script:T0.AddHours(4) -Switch @{ LastRun = $true } -LastRunRows $script:RunRows -LastRunReportRows @((RepRow 'run' $null '1' -G $null), (RepRow 'now' 'A_Detailed' 'Complete' -Ever 1)) -LastRunOffRows @() -Log { param($l) }
        $j = $f['LastRun'] | ConvertTo-Json -Depth 6 -Compress
        $j | Should -Match ([regex]::Escape('"reportsNotComplete":{"total":1,"count":0,"withoutResult":0,"names":[]},"reportsNotApplicable":{"count":0,"items":[]}'))
    }
    It 'the limits: 10 names, 40 items, the counts stay the true numbers; what does not fit the agreement is refused' {
        $many = @((RepRow 'run' $null '1' -G $null)) + @(1..55 | ForEach-Object { RepRow 'now' ('R{0:d2}_Detailed' -f $_) 'NotComplete' })
        $r = Get-SIHeartbeatRunReports -Rows $many -OffRows @(1..45 | ForEach-Object { [pscustomobject]@{ R = ('Off{0:d2}_Detailed' -f $_) } })
        $r.NotComplete.count | Should -Be 55; @($r.NotComplete.names).Count | Should -Be 10
        $r.NotApplicable.count | Should -Be 45; @($r.NotApplicable.items).Count | Should -Be 40
        ConvertTo-SIHeartbeatReportSlug ('My Own_Report (' + ('x' * 100)) | Should -Match '^[a-z0-9][a-z0-9._-]{0,79}$'
        $bad = { param([scriptblock]$Change)
            $x = (New-SIHeartbeatFields -Ring 0 -NowUtc $script:T0.AddHours(4) -Switch @{ LastRun = $true } -LastRunRows $script:RunRows -LastRunReportRows $script:Reps -LastRunOffRows @() -Log { param($l) })['LastRun']
            & $Change $x; Test-SIHeartbeatField -Name 'LastRun' -Value $x }
        & $bad { param($x) } | Should -BeNullOrEmpty
        & $bad { param($x) $x.reportsNotComplete.count = 7 } | Should -Match 'do not fit'
        & $bad { param($x) $x.reportsNotComplete.withoutResult = 3 } | Should -Match 'do not fit'
        & $bad { param($x) $x.reportsNotComplete.names = [object[]]@('Device_X') } | Should -Match 'not a report name'
        & $bad { param($x) $x.reportsNotComplete.names = [object[]]@('a', 'b', 'c') } | Should -Match 'more names'
        & $bad { param($x) $x.reportsNotApplicable.items[0].reason = 'other' } | Should -Match 'not in the list'
        & $bad { param($x) $x.reportsNotApplicable.count = 0 } | Should -Match 'more items'
        & $bad { param($x) $x.reportsNotComplete | Add-Member -NotePropertyName extra -NotePropertyValue 1 } | Should -Match 'agreed'
    }
    Context 'reason removed, and which 40 are named' {
        BeforeAll {
            function script:RRow([string[]]$Names, $Last = [datetime]'2026-12-24T02:00:00') { @($Names | ForEach-Object { [pscustomobject]@{ R = $_; L = $Last } }) }
            # a finished run that did -Did, in an install that has -Known, where -Failed were once not complete
            function script:Get-NotApplicable([string[]]$Did, [string[]]$Known, [string[]]$Failed, [string[]]$Off = @(), $Last = [datetime]'2026-12-24T02:00:00') {
                $rows = @((RepRow 'run' $null '1' -G $null)) + @($Did | ForEach-Object { RepRow 'now' $_ 'Complete' -Ever 1 })
                (Get-SIHeartbeatRunReports -Rows $rows -OffRows @(RRow $Off) -FailedRows @(RRow $Failed $Last) -KnownRows @(RRow $Known) -NowUtc $script:T0).NotApplicable
            }
        }
        It 'failed, then removed: named' {
            (Get-NotApplicable -Did 'A_Detailed' -Known 'A_Detailed' -Failed 'Gone_Detailed' | ConvertTo-Json -Compress -Depth 4) |
                Should -BeExactly '{"count":1,"items":[{"name":"gone-detailed","reason":"removed"}]}'
        }
        It 'failed, then renamed: the old name is named, the new one is not; a new spelling of the same wire name is the same report' {
            (Get-NotApplicable -Did 'New_Detailed' -Known 'New_Detailed' -Failed 'Old_Detailed' | ConvertTo-Json -Compress -Depth 4) |
                Should -BeExactly '{"count":1,"items":[{"name":"old-detailed","reason":"removed"}]}'
            (Get-NotApplicable -Did 'My_Report_Detailed' -Known 'My_Report_Detailed' -Failed 'My Report_Detailed').count | Should -Be 0
        }
        It '3.1.122: two switched off reports with one wire name are named once and counted twice; a name that a report with a result has is not named' {
            $r = Get-NotApplicable -Did 'A_Detailed' -Known 'A_Detailed' -Failed @() -Off 'My Report_Detailed', 'My-Report_Detailed'
            $r.count | Should -Be 2; @($r.items).Count | Should -Be 1; $r.items[0].name | Should -BeExactly 'my-report-detailed'
            $r = Get-NotApplicable -Did 'My_Report_Detailed' -Known 'My_Report_Detailed' -Failed @() -Off 'My-Report_Detailed'
            $r.count | Should -Be 1; @($r.items).Count | Should -Be 0
        }
        It 'removed ends 90 days after the last stored verdict (<Last>): named <Count>' -ForEach @(
            @{ Last = '2026-09-26T01:00:01'; Count = 1 }, @{ Last = '2026-09-26T01:00:00'; Count = 0 }, @{ Last = '2026-01-02T02:00:00'; Count = 0 }, @{ Last = $null; Count = 0 }) {
            $at = $(if ($Last) { [datetime]::Parse($Last, [Globalization.CultureInfo]::InvariantCulture) } else { $null })
            (Get-NotApplicable -Did 'A_Detailed' -Known 'A_Detailed' -Failed 'Gone_Detailed' -Last $at).count | Should -Be $Count
        }
        It 'switched off has no end: named also when its last verdict is old' {
            (Get-NotApplicable -Did 'A_Detailed' -Known 'A_Detailed', 'Off_Detailed' -Failed 'Off_Detailed' -Off 'Off_Detailed' -Last ([datetime]'2026-01-02')).items[0].reason | Should -BeExactly 'switched-off'
        }
        It 'removed, but it was complete before: not named, nothing is open' {
            (Get-NotApplicable -Did 'A_Detailed' -Known 'A_Detailed' -Failed @()).count | Should -Be 0
        }
        It 'a run of some reports only: the others are not removed, also when they failed before' {
            (Get-NotApplicable -Did 'A_Detailed' -Known 'A_Detailed', 'B_Detailed', 'C_Detailed' -Failed 'B_Detailed', 'C_Detailed').count | Should -Be 0
        }
        It 'a report this run still did, or left, is never also removed' {
            $rows = @((RepRow 'run' $null '1' -G $null), (RepRow 'now' 'Gone_Detailed' 'NotComplete'))
            $r = Get-SIHeartbeatRunReports -Rows $rows -OffRows @() -FailedRows @(RRow 'Gone_Detailed') -KnownRows @(RRow 'A_Detailed') -NowUtc $script:T0
            $r.NotComplete.names | Should -Be @('gone-detailed'); $r.NotApplicable.count | Should -Be 0
        }
        It 'not known what the install has, or what failed: none is named' {
            $rows = @((RepRow 'run' $null '1' -G $null), (RepRow 'now' 'A_Detailed' 'Complete' -Ever 1))
            (Get-SIHeartbeatRunReports -Rows $rows -OffRows @() -FailedRows @(RRow 'Gone_Detailed') -KnownRows $null -NowUtc $script:T0).NotApplicable.count | Should -Be 0
            (Get-SIHeartbeatRunReports -Rows $rows -OffRows @() -FailedRows @(RRow 'Gone_Detailed') -KnownRows @() -NowUtc $script:T0).NotApplicable.count | Should -Be 0
            (Get-SIHeartbeatRunReports -Rows $rows -OffRows @() -FailedRows $null -KnownRows @(RRow 'A_Detailed')).NotApplicable.count | Should -Be 0
        }
        It 'more than 40: removed and switched-off of once failed reports, then their no data source / no licence, then the others; the count stays full' {
            $off = @(1..41 | ForEach-Object { 'C{0:d2}_Detailed' -f $_ }) + @('Y1_Detailed')
            $why = @{ 'A1_Detailed' = 'no licence'; 'A2_Detailed' = 'no data source'; 'B1_Detailed' = 'no licence'; 'D_Detailed' = '' }
            $rows = @((RepRow 'run' $null '1' -G $null)) + @($why.Keys | ForEach-Object { $r = RepRow 'now' $_ 'Complete' -Ever 1; if ($why[$_]) { $r.Why = "not applicable in this tenant ($($why[$_]))" }; $r })
            $n = (Get-SIHeartbeatRunReports -Rows $rows -OffRows @(RRow $off) -FailedRows @(RRow @('A1_Detailed', 'A2_Detailed', 'Y1_Detailed', 'Z_Detailed')) -KnownRows @(RRow (@($why.Keys) + $off)) -NowUtc $script:T0).NotApplicable
            $n.count | Should -Be 46; @($n.items).Count | Should -Be 40
            @($n.items | Select-Object -First 6 | ForEach-Object { '{0}={1}' -f $_.name, $_.reason }) |
                Should -Be @('y1-detailed=switched-off', 'z-detailed=removed', 'a1-detailed=no-licence', 'a2-detailed=no-data-source', 'b1-detailed=no-licence', 'c01-detailed=switched-off')
            $n.items[39].name | Should -BeExactly 'c35-detailed'
        }
        It '45 of them, those that failed are the last by name: they come first, then the rest by name; 40 and fewer stay by name' {
            $off = @(1..42 | ForEach-Object { 'A{0:d2}_Detailed' -f $_ }) + @('Y1_Detailed', 'Y2_Detailed')
            $r = Get-NotApplicable -Did 'B_Detailed' -Known (@('B_Detailed') + $off) -Failed 'Z_Detailed', 'Y2_Detailed', 'Y1_Detailed' -Off $off
            $r.count | Should -Be 45; @($r.items).Count | Should -Be 40
            @($r.items | Select-Object -First 4 | ForEach-Object name) | Should -Be @('y1-detailed', 'y2-detailed', 'z-detailed', 'a01-detailed')
            @($r.items | Select-Object -First 3 | ForEach-Object reason) | Should -Be @('switched-off', 'switched-off', 'removed')
            $r.items[39].name | Should -BeExactly 'a37-detailed'
            $r = Get-NotApplicable -Did 'B_Detailed' -Known 'B_Detailed', 'A_Detailed' -Failed 'Z_Detailed' -Off 'A_Detailed'
            @($r.items | ForEach-Object name) | Should -Be @('a-detailed', 'z-detailed')
        }
        It 'on the heartbeat: sent, and inside the agreement' {
            $v = (New-SIHeartbeatFields -Ring 0 -NowUtc $script:T0.AddHours(4) -Switch @{ LastRun = $true } -LastRunRows $script:RunRows -LastRunReportRows $script:Reps -LastRunOffRows @() -LastRunFailedRows @(RRow 'Gone_Detailed') -LastRunKnownRows @(RRow 'Identity_NoMFA_Detailed') -Log { param($l) })['LastRun']
            @($v.reportsNotApplicable.items | Where-Object reason -eq 'removed' | ForEach-Object name) | Should -Be @('gone-detailed')
            Test-SIHeartbeatField -Name 'LastRun' -Value $v | Should -BeNullOrEmpty
        }
        It 'the kept lists of the runs, as the statement reads them' {
            $v = Add-SIRunPlannedReports -Value '' -Reports @('A_Detailed') -AtUtc $script:T0
            $v = Add-SIRunPlannedReports -Value $v -Reports @('B_Detailed') -AtUtc $script:T0.AddDays(1)
            Get-SIRunPlannedRunsJson -Value $v -ToUtc $script:T0.AddHours(1) | Should -BeExactly '[{"at":"2026-12-25T01:00:00","reports":["A_Detailed"]}]' -Because 'a run that began later has not ended'
            Get-SIRunPlannedRunsJson -Value '' -ToUtc $script:T0 | Should -BeExactly '[]'
        }
    }
    It 'ONLY in LastRun: no other field has the names, and SI makes no per-version list of runs' {
        $c = Get-SIHeartbeatFieldsContract
        foreach ($n in @($c.Fields.Keys)) { if ($n -ne 'LastRun') { @($c.Fields[$n]) | Should -Not -Contain 'reportsNotComplete'; @($c.Fields[$n]) | Should -Not -Contain 'reportsNotApplicable' } }
        @($c.Names) | Should -Not -Contain 'LastRunByVersion'
        $f = New-SIHeartbeatFields -Ring 0 -NowUtc $script:T0.AddHours(4) -Switch @{ LastRun = $true } -LastRunRows $script:RunRows -LastRunReportRows $script:Reps -LastRunOffRows @() -Log { param($l) }
        foreach ($k in @($f.Keys)) { if ($k -ne 'LastRun') { ($f[$k] | ConvertTo-Json -Depth 8 -Compress) | Should -Not -Match 'reportsNot(Complete|Applicable)' -Because $k } }
        foreach ($p in Get-ChildItem -LiteralPath (Join-Path $script:SIRoot 'engine') -Recurse -Filter *.ps1) { [IO.File]::ReadAllText($p.FullName) | Should -Not -Match 'LastRunByVersion\s*=' -Because $p.Name }
    }
}

Describe 'REAL SQL: the statements against the shipped schemas' -Skip:(-not $script:HasSql) {
    BeforeAll {
        $script:Db = 'si_runreports_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        function script:Invoke-DbSql([string]$Database, [string]$Sql, $P, [switch]$Read) {
            $cn = New-Object System.Data.SqlClient.SqlConnection ("Server={0};Database={1};$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=true;Pooling=false" -f $env:SI_TEST_LOCALSQL, $Database)
            $cn.Open()
            try {
                $cmd = $cn.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 120
                if ($P) { foreach ($k in $P.Keys) { [void]$cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $P[$k]) { [DBNull]::Value } else { $P[$k] })) } }
                if (-not $Read) { [void]$cmd.ExecuteNonQuery(); return }
                $t = New-Object System.Data.DataTable; $t.Load($cmd.ExecuteReader())
                foreach ($row in $t.Rows) { $h = [ordered]@{}; foreach ($c in $t.Columns) { $h[$c.ColumnName] = $(if ($row[$c] -is [DBNull]) { $null } else { $row[$c] }) }; [pscustomobject]$h }
            } finally { $cn.Dispose() }
        }
        Invoke-DbSql 'master' ("CREATE DATABASE [{0}]" -f $script:Db)
        $ddl = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'sql\si-pro-settings.sql'))
        foreach ($b in ($ddl -split '(?m)^\s*$') | Where-Object { ($_ -replace '(?m)^\s*--.*$', '').Trim() }) { Invoke-DbSql $script:Db $b }
        # the data side: the tables as the shipped schema creates them
        Invoke-DbSql $script:Db "IF SCHEMA_ID(N'sidata') IS NULL EXEC (N'CREATE SCHEMA sidata');"
        $data = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'sql\si-data-schema.sql'))
        foreach ($t in 'Collection', 'SummaryLoad', 'RaReportStatus') { Invoke-DbSql $script:Db ([regex]::Match($data, ('(?s)CREATE TABLE sidata\.{0} \(.*?\n\);' -f $t)).Value) }
        Invoke-DbSql $script:Db "ALTER TABLE sidata.Collection ADD RaCompletedAt DATETIME2(0) NULL;"
        $script:P = @{ FromTime = '2026-12-25T01:00:00'; ToTime = '2026-12-25T06:00:00'; Resumed = '0'; Planned = '' }
        Invoke-DbSql $script:Db @'
INSERT sidata.Collection (CollectionTime, Kind, Status, RaCompletedAt) VALUES ('2026-12-24T02:00:00', N'Detailed', N'Complete', NULL), ('2026-12-25T02:00:00', N'Detailed', N'Loading', '2026-12-25T04:00:00'), ('2026-12-25T09:00:00', N'Detailed', N'Loading', NULL);
INSERT sidata.RaReportStatus (CollectionTime, Grain, ReportName, State, Reason) VALUES
 ('2026-12-24T02:00:00', N'Detailed', N'A_Detailed', N'Complete', NULL), ('2026-12-24T02:00:00', N'Detailed', N'B_Detailed', N'NotComplete', N'x'), ('2026-12-24T02:00:00', N'Detailed', N'C_Detailed', N'Complete', NULL),
 ('2026-12-25T02:00:00', N'Detailed', N'A_Detailed', N'NotComplete', N'a secret reason'), ('2026-12-25T02:00:00', N'Detailed', N'B_Detailed', N'NotComplete', N'x'),
 ('2026-12-25T02:00:00', N'Detailed', N'C_Detailed', N'Complete', N'not applicable in this tenant (no licence)');
'@
    }
    AfterAll { [System.Data.SqlClient.SqlConnection]::ClearAllPools(); try { Invoke-DbSql 'master' ("ALTER DATABASE [{0}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [{0}]" -f $script:Db) } catch { } }
    It 'the run''s own result, never a later one; an earlier complete result known; only the not-applicable words leave the database' {
        $rows = @(Invoke-DbSql $script:Db (Get-SIHeartbeatLastRunReportsSql) $script:P -Read)
        ($rows | ConvertTo-Json -Compress) | Should -Not -Match 'secret'
        $r = Get-SIHeartbeatRunReports -Rows $rows -OffRows @()
        ($r.NotComplete | ConvertTo-Json -Compress) | Should -BeExactly '{"total":3,"count":2,"withoutResult":1,"names":["a-detailed","b-detailed"]}'
        $r.NotApplicable.items[0].reason | Should -BeExactly 'no-licence'
    }
    It 'a run that began its collection and has no result: its own list; without one, the reports of the result before it' {
        $rows = @(Invoke-DbSql $script:Db (Get-SIHeartbeatLastRunReportsSql) @{ FromTime = '2026-12-25T08:00:00'; ToTime = '2026-12-25T10:00:00'; Resumed = '0'; Planned = '["A_Detailed","B_Detailed","C_Detailed","New_Detailed"]' } -Read)
        @($rows | Where-Object K -eq 'before').Count | Should -Be 0
        $r = Get-SIHeartbeatRunReports -Rows $rows -OffRows @()
        $r.NotComplete.total | Should -Be 4; $r.NotComplete.count | Should -Be 4; $r.NotComplete.withoutResult | Should -Be 2 -Because 'B has never completed, New is new'
        $rows = @(Invoke-DbSql $script:Db (Get-SIHeartbeatLastRunReportsSql) @{ FromTime = '2026-12-25T08:00:00'; ToTime = '2026-12-25T10:00:00'; Resumed = '0'; Planned = '' } -Read)
        $r = Get-SIHeartbeatRunReports -Rows $rows -OffRows @()
        $r.NotComplete.total | Should -Be 3; $r.NotComplete.count | Should -Be 3; $r.NotComplete.withoutResult | Should -Be 1
    }
    It 'a run that began no collection: 0 of 0 when its step never started, left out when that is not known' {
        $rows = @(Invoke-DbSql $script:Db (Get-SIHeartbeatLastRunReportsSql) @{ FromTime = '2026-12-25T11:00:00'; ToTime = '2026-12-25T12:00:00'; Resumed = '0'; Planned = '' } -Read)
        (Get-SIHeartbeatRunReports -Rows $rows -OffRows @()).NotComplete | Should -BeNullOrEmpty
        $n = (Get-SIHeartbeatRunReports -Rows $rows -OffRows @() -RunRows @([pscustomobject]@{ K = 'step'; S = 'Skipped'; T1 = $null; Job = 'risk-analysis-detailed'; Txt = 'needs-failed' })).NotComplete
        $n.total | Should -Be 0; $n.count | Should -Be 0; @($n.names).Count | Should -Be 0
    }
    It 'the list of the run is written to and read from cfg.InstallState' {
        $inv = { param($q, $p, $m) if ($m -eq 'reader') { Invoke-DbSql $script:Db $q $p -Read } else { Invoke-DbSql $script:Db $q $p } }
        foreach ($d in 0, 1) { Save-SIRunPlannedReports -Invoke $inv -Reports @("A$($d)_Detailed") -AtUtc $script:T0.AddDays($d) | Should -BeTrue }
        $v = @(Invoke-DbSql $script:Db (Get-SIRunPlannedReadSql) $null -Read)[0].Value
        Get-SIRunPlannedReports -Value $v -FromUtc $script:T0 -ToUtc $script:T0.AddHours(3) | Should -BeExactly '["A0_Detailed"]'
    }
    It 'a run started after its Risk Analysis stands on the result before it' {
        $rows = @(Invoke-DbSql $script:Db (Get-SIHeartbeatLastRunReportsSql) @{ FromTime = '2026-12-25T07:00:00'; ToTime = '2026-12-25T08:00:00'; Resumed = '1'; Planned = '' } -Read)
        (Get-SIHeartbeatRunReports -Rows $rows -OffRows @()).NotComplete.count | Should -Be 2
    }
    It 'switched off: only a report this release ships' {
        Invoke-DbSql $script:Db "INSERT cfg.Template (Kind, ItemKey, [Version], BodyJson, Format, BodyHash, Source) SELECT N'rareport', k, N'1', N'{}', N'json', REPLICATE('0', 64), N't' FROM (VALUES (N'report/A_Detailed'), (N'report/B_Detailed')) AS v(k);
INSERT cfg.ItemOverride (Kind, ItemKey, State, Format, UpdatedBy) VALUES (N'rareport', N'report/A_Detailed', N'disable', N'json', N'admin@example.test'), (N'rareport', N'report/Gone_Detailed', N'disable', N'json', N'admin@example.test');"
        @(Invoke-DbSql $script:Db (Get-SIHeartbeatReportsOffSql) $null -Read | ForEach-Object R) | Should -Be @('A_Detailed')
    }
    It 'what the install has: live templates and the customer''s own, switched off or not; a retired one only when he changed it; no templates = not known' {
        Invoke-DbSql $script:Db "DELETE cfg.ItemOverride WHERE Kind = N'rareport'; DELETE cfg.Template WHERE Kind = N'rareport';
INSERT cfg.ItemOverride (Kind, ItemKey, State, BodyJson, Format, UpdatedBy) VALUES (N'rareport', N'report/Own_Detailed', N'override', N'{}', N'json', N'admin@example.test'), (N'rareport', N'report/Kept_Detailed', N'override', N'{}', N'json', N'admin@example.test'), (N'rareport', N'report/A_Detailed', N'disable', NULL, N'json', N'admin@example.test'), (N'rareport', N'report/Left_Detailed', N'disable', NULL, N'json', N'admin@example.test');"
        @(Invoke-DbSql $script:Db (Get-SIHeartbeatReportsKnownSql) $null -Read).Count | Should -Be 0
        Invoke-DbSql $script:Db "INSERT cfg.Template (Kind, ItemKey, [Version], BodyJson, Format, BodyHash, Source, RetiredAt) SELECT N'rareport', k, N'1', N'{}', N'json', REPLICATE('0', 64), N't', r FROM (VALUES (N'report/A_Detailed', NULL), (N'report/B_Detailed', NULL), (N'template/RiskAnalysis_Detailed', NULL), (N'report/Kept_Detailed', SYSUTCDATETIME()), (N'report/Retired_Detailed', SYSUTCDATETIME())) AS v(k, r);"
        @(Invoke-DbSql $script:Db (Get-SIHeartbeatReportsKnownSql) $null -Read | ForEach-Object R | Sort-Object) | Should -Be @('A_Detailed', 'B_Detailed', 'Kept_Detailed', 'Own_Detailed')
    }
    It 'what was once not complete: a stored verdict, however old and also when it completed later; a report a stopped run left without one' {
        Invoke-DbSql $script:Db "DELETE sidata.RaReportStatus;
INSERT sidata.RaReportStatus (CollectionTime, Grain, ReportName, State, CheckedAt) VALUES
 ('2026-01-02T01:00:00', N'Detailed', N'Old_Detailed', N'NotComplete', '2026-01-02T02:00:00'), ('2026-01-03T01:00:00', N'Detailed', N'Old_Detailed', N'Complete', '2026-01-03T02:00:00'),
 ('2026-12-24T01:00:00', N'Detailed', N'Good_Detailed', N'Complete', '2026-12-24T02:00:00'), ('2026-12-24T01:00:00', N'Detailed', N'NoCount_Detailed', N'Unverified', '2026-12-24T02:00:00'),
 ('2026-12-24T01:00:00', N'Detailed', N'Left_Detailed', N'Complete', '2026-12-24T02:00:00'), ('2026-12-25T01:00:00', N'Detailed', N'Good_Detailed', N'Complete', '2026-12-25T02:00:00');"
        $ask = { param($Json) @(Invoke-DbSql $script:Db (Get-SIHeartbeatReportsFailedSql) @{ PlannedRuns = $Json } -Read | ForEach-Object R | Sort-Object) }
        & $ask '[]' | Should -Be @('Old_Detailed')
        # L = its LAST verdict (the later one, which was complete), so 'removed' ends 90 days after 3 January 02:00
        $failed = @(Invoke-DbSql $script:Db (Get-SIHeartbeatReportsFailedSql) @{ PlannedRuns = '[]' } -Read)
        [datetime]$failed[0].L | Should -Be ([datetime]'2026-01-03T02:00:00')
        foreach ($t in @(@{ Now = '2026-04-03T01:59:59'; Named = 1 }, @{ Now = '2026-04-03T02:00:00'; Named = 0 })) {
            $rows = @([pscustomobject]@{ K = 'run'; R = $null; G = $null; S = '1'; Why = $null; Ever = $null }, [pscustomobject]@{ K = 'now'; R = 'Good_Detailed'; G = 'Detailed'; S = 'Complete'; Why = $null; Ever = 1 })
            (Get-SIHeartbeatRunReports -Rows $rows -OffRows @() -FailedRows $failed -KnownRows @([pscustomobject]@{ R = 'Good_Detailed' }) -NowUtc ([datetime]$t.Now)).NotApplicable.count | Should -Be $t.Named -Because $t.Now
        }
        # a report that never got any verdict: the start of the last run that was to do it
        $nv = @(Invoke-DbSql $script:Db (Get-SIHeartbeatReportsFailedSql) @{ PlannedRuns = '[{"at":"2026-12-23T01:05:00","reports":["Never_Detailed"]},{"at":"2026-12-24T01:05:00","reports":["Never_Detailed"]}]' } -Read | Where-Object R -eq 'Never_Detailed')
        $nv.Count | Should -Be 1; [datetime]$nv[0].L | Should -Be ([datetime]'2026-12-24T01:05:00')
        $v = Add-SIRunPlannedReports -Value '' -Reports @('Good_Detailed', 'Left_Detailed', 'NoCount_Detailed') -AtUtc ([datetime]::SpecifyKind([datetime]'2026-12-24T01:05:00', 'Utc'))
        & $ask (Get-SIRunPlannedRunsJson -Value $v -ToUtc '2026-12-25T06:00:00Z') | Should -Be @('Old_Detailed')
        $v = Add-SIRunPlannedReports -Value $v -Reports @('Good_Detailed', 'Left_Detailed') -AtUtc ([datetime]::SpecifyKind([datetime]'2026-12-25T01:05:00', 'Utc'))
        & $ask (Get-SIRunPlannedRunsJson -Value $v -ToUtc '2026-12-25T06:00:00Z') | Should -Be @('Left_Detailed', 'Old_Detailed') -Because 'the last run was to do it and left no verdict'
    }
    It 'the closing step writes NotComplete for every report without a verdict and leaves the others' {
        $p = @{ CollectionTime = '2026-12-25T09:00:00.000'; Grain = 'Detailed'; Names = '["A_Detailed","B_Detailed"]'; Reason = (Get-RAStreamNoVerdictReason) }
        Invoke-DbSql $script:Db "INSERT sidata.RaReportStatus (CollectionTime, Grain, ReportName, State) VALUES ('2026-12-25T09:00:00', N'Detailed', N'A_Detailed', N'Complete');"
        @(Invoke-DbSql $script:Db (Get-RAStreamCloseVerdictsSql) $p -Read | ForEach-Object ReportName) | Should -Be @('B_Detailed')
        @(Invoke-DbSql $script:Db (Get-RAStreamCloseVerdictsSql) $p -Read).Count | Should -Be 0
        @(Invoke-DbSql $script:Db (Get-RAStreamStoredVerdictsSql) @{ CollectionTime = $p.CollectionTime; Grain = 'Detailed' } -Read | Sort-Object ReportName | ForEach-Object State) | Should -Be @('Complete', 'NotComplete')
    }
}
