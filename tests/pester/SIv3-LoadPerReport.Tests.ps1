#Requires -Version 7.0
<#
    #1337 THE DATA SYNC'S FIELD FILL STARTS PER REPORT (SCALE-3 #1330 track D) -- the same rows as filling after the whole
    Risk Analysis; nothing publishes before the run ends.

    What these tests keep true:
      * the setting SI_Data_LoadPerReport: on (the default, anything unknown; owner 2026-11-23) | shadow | off; the mark's text;
      * the wiring: a Detailed report's verdict Complete starts its early fill, any other verdict, a report cleared to run
        again and one judged not complete at the end remove its mark, the run's end stops the worker BEFORE the collection is
        marked, the data sync's field fill takes the marks and removes them once the collection is prepared; the early fill
        never touches the published-run pointer or a collection's state;
      * ON A REAL SQL SERVER (the runner's, _SITestSql): three reports written as Risk Analysis writes them (view values at
        insert), each filled as it is complete, then the data sync's field fill (on) leaves their ranges out -- EVERY column
        of EVERY finding equals a collection filled only by the data sync after the whole run; a report that ran again (its
        rows gone, new rows, a stale mark) is filled by the data sync and still equals it; a failed report leaves no row and
        no mark; shadow fills every row, compares first and names a difference while the data sync's values are kept; the
        worker beside the run (its own runspace and connection) writes the same mark; the collection stays 'Loading' and the
        pointer does not move.
    PS 7. Never a customer database. Not a scale test.
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:LocalSql = $false
    try { $script:LocalSql = [bool]$env:SI_TEST_LOCALSQL -and $null -ne ('System.Data.SqlClient.SqlConnection' -as [type]) } catch { $script:LocalSql = $false }
}

BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:Root 'engine\_shared\SI-SchemaGate.ps1')
    . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataModel.ps1')
    . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataSql.ps1')
    . (Join-Path $script:Root 'engine\risk-analysis\_shared\RA-SqlStream.ps1')
    $script:Schema = [IO.File]::ReadAllText((Join-Path $script:Root 'sql\si-data-schema.sql'))
    $script:EarlySrc = [IO.File]::ReadAllText((Join-Path $script:Root 'engine\pro-data\_shared\SI-DataReportEarly.ps1'))
    $script:StreamSrc = [IO.File]::ReadAllText((Join-Path $script:Root 'engine\risk-analysis\_shared\RA-SqlStream.ps1'))
    $script:VcSrc = [IO.File]::ReadAllText((Join-Path $script:Root 'engine\pro-data\_shared\SI-DataViewContext.ps1'))
    function script:Body([string]$Src, [string]$Name) { [regex]::Match($Src, '(?s)function ' + [regex]::Escape($Name) + ' \{.*?\r?\n\}').Value }
}

Describe 'the setting, the mark, the wiring' -Tag 'database' {
    It 'the setting: ON by default and for anything unknown; shadow / off' {
        Get-SIDataLoadPerReportMode -Value $null | Should -Be 'on'
        Get-SIDataLoadPerReportMode -Value 'whatever' | Should -Be 'on'
        Get-SIDataLoadPerReportMode -Value ' Shadow ' | Should -Be 'shadow'
        Remove-Variable -Name SI_Data_LoadPerReport -Scope Global -ErrorAction SilentlyContinue
        Get-SIDataLoadPerReportMode | Should -Be 'on'
        Get-SIDataLoadPerReportMode -Value ' ON ' | Should -Be 'on'
        Get-SIDataLoadPerReportMode -Value 'off' | Should -Be 'off'
        Get-SIDataLoadPerReportMode -Value $false | Should -Be 'off'
        $cat = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'config\settings.catalog.locked.json') | ConvertFrom-Json
        $s = @($cat.settings | Where-Object { $_.name -eq 'SI_Data_LoadPerReport' })[0]
        $s | Should -Not -BeNullOrEmpty
        @($s.values) | Should -Be @('off', 'shadow', 'on')
        $s.defaultText | Should -Match '^on'
    }
    It 'the mark: written and read back; anything else is no mark; its name fits the mark table' {
        $m = Format-SIDataEarlyMark -Lo 100 -Hi 250 -Rows 151 -IdCheck -12345 -Print ('ab' * 16)
        $m | Should -Be '100;250;151;-12345;ABABABAB'
        $r = ConvertFrom-SIDataEarlyMark $m
        $r.Lo | Should -Be 100; $r.Hi | Should -Be 250; $r.Rows | Should -Be 151; $r.IdCheck | Should -Be -12345; $r.Print8 | Should -Be 'ABABABAB'
        ConvertFrom-SIDataEarlyMark 'x;1' | Should -BeNullOrEmpty
        ConvertFrom-SIDataEarlyMark $null | Should -BeNullOrEmpty
        (Get-SIDataEarlyMarkName -CollectionId 2147483647 -Report 999 -SetId ('f' * 16)).Length | Should -BeLessOrEqual 64
        (Format-SIDataEarlyMark -Lo 9999999999 -Hi 9999999999 -Rows 99999999 -IdCheck -2147483648 -Print ('a' * 32)).Length | Should -BeLessOrEqual 64
    }
    It 'Risk Analysis: Complete starts the early fill; any other verdict, a cleared report and a late NotComplete remove its mark; the end stops the worker first' {
        (Body $script:StreamSrc 'Set-RAStreamReportStatus') | Should -Match 'Update-RAStreamEarlyLoad -Stream \$Stream -ReportName \$ReportName -State \$State'
        (Body $script:StreamSrc 'Clear-RAStreamReport') | Should -Match "Update-RAStreamEarlyLoad -Stream \`$Stream -State 'Cleared'"
        (Body $script:StreamSrc 'Set-RAStreamReportNotComplete') | Should -Match "Update-RAStreamEarlyLoad -Stream \`$Stream -ReportName \`$ReportName -State 'NotComplete'"
        $c = Body $script:StreamSrc 'Complete-RAStream'
        $c.IndexOf('Stop-RAStreamEarlyLoad') | Should -BeGreaterThan 0
        $c.IndexOf('Stop-RAStreamEarlyLoad') | Should -BeLessThan $c.LastIndexOf('Get-RAStreamCompleteSql')
        $u = Body $script:StreamSrc 'Update-RAStreamEarlyLoad'
        $u | Should -Match "if \(\`$State -ne 'Complete'\)"
        $u | Should -Match "\[string\]\`$Stream\.Typed\.Mode -eq 'on'"
        $u | Should -Match 'Start-SIDataEarlyLoadWorker'
    }
    It 'the early fill never publishes, never marks a collection, and reuses the data sync''s own field fill statement' {
        $script:EarlySrc | Should -Not -Match 'PublishedRun'
        $script:EarlySrc | Should -Not -Match '(?i)UPDATE sidata\.Collection'
        $script:EarlySrc | Should -Not -Match "(?i)Status\s*=\s*N?'Complete'"
        # #1488 the same statement, cut to the report's own rows (Get-SIDataContextReportFill)
        (Body $script:EarlySrc 'Invoke-SIDataReportEarlyLoad') | Should -Match ([regex]::Escape('$fill = Get-SIDataContextReportFill -Fill (Get-SIDataFindingContextSql -List $List) -Report $Report'))
        # the data sync's side: the marks are read with the fill, its ranges skipped only in 'on', the marks removed after
        $script:VcSrc | Should -Match 'Get-SIDataReportEarlyIntervals -Invoke \$Invoke -CollectionId \$cid'
        $script:VcSrc | Should -Match "if \(\`$early\.Mode -eq 'shadow'\)"
        $script:VcSrc | Should -Match 'Remove-SIDataReportEarlyLoad -Invoke \$Invoke -CollectionId \$cid'
    }
    It 'the worker stops without hanging: reports still queued at the run''s end are let go; a worker that does not stop in time is left behind with a warning' {
        # a stand-in for the fill: -Seconds of work per report, deaf to the stop (the worst case: one command that hangs)
        $slow = Join-Path $TestDrive 'slow-fill.ps1'
        Set-Content -LiteralPath $slow -Encoding utf8 -Value 'function Invoke-SIDataReportEarlyLoad { param($Invoke, $CollectionId, $Report, $Print, $ReportName, $Mode, $Log, $ShouldStop) Start-Sleep -Seconds ([int]$Report); [pscustomobject]@{ Filled = $true; Rows = 1; Why = "" } }'
        $files = @(Get-RAStreamEarlyFiles) + @($slow)
        $wk = Start-SIDataEarlyLoadWorker -Files $files -CommandTimeoutSec 5
        foreach ($r in 3, 3, 3) { $null = Submit-SIDataEarlyLoad -Worker $wk -CollectionId 1 -Report $r -Print ('ab' * 16) -ConnectionString 'Server=none' }
        $deadline = [datetime]::UtcNow.AddSeconds(20); while (-not $wk.State.Busy -and [datetime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 100 }
        $lines = New-Object System.Collections.Generic.List[string]
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $n = Stop-SIDataEarlyLoadWorker -Worker $wk -WaitSeconds 15 -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure()
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 12 -Because 'the report in hand finishes, the two still queued are let go'
        $n | Should -Be 1
        [int]$wk.State.Dropped | Should -Be 2
        @($lines | Where-Object { $_ -match '^INFO 2 complete report\(s\) were still waiting' }).Count | Should -Be 1
        # a worker that does not stop in time (one report of 60 s) is left behind -- the stop waits only as long as it is told
        $wk2 = Start-SIDataEarlyLoadWorker -Files $files -CommandTimeoutSec 5
        $null = Submit-SIDataEarlyLoad -Worker $wk2 -CollectionId 1 -Report 60 -Print ('ab' * 16) -ConnectionString 'Server=none'
        $deadline = [datetime]::UtcNow.AddSeconds(20); while (-not $wk2.State.Busy -and [datetime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 100 }
        $lines2 = New-Object System.Collections.Generic.List[string]
        $sw2 = [Diagnostics.Stopwatch]::StartNew()
        $null = Stop-SIDataEarlyLoadWorker -Worker $wk2 -WaitSeconds 2 -Log { param($l, $m) $lines2.Add("$l $m") }.GetNewClosure()
        $sw2.Elapsed.TotalSeconds | Should -BeLessThan 10
        @($lines2 | Where-Object { $_ -match '^WARN .*did not stop within 2 s' }).Count | Should -Be 1
        # the default wait is one command's limit + 30 s; every command of the worker has the limit
        [int]$wk2.State.CommandTimeout | Should -Be 5
        $script:EarlySrc | Should -Match '\$c\.CommandTimeout = \$cto'
        $script:EarlySrc | Should -Not -Match 'CommandTimeout = 0'
        $script:EarlySrc | Should -Match 'AsyncWaitHandle\.WaitOne\(\$ms\)'
    }
    It 'the check reads its own index (additive: IX_Finding_RaSeq left as it is), after the column it carries, built outside the file on a large table' {
        $s = $script:Schema
        $s | Should -Match ([regex]::Escape("CREATE INDEX IX_Finding_RaReportTyped ON sidata.Finding (CollectionId, RaReport) INCLUDE (TypedStatement) WHERE RaSeq IS NOT NULL"))
        $s | Should -Match ([regex]::Escape("CREATE INDEX IX_Finding_RaSeq ON sidata.Finding (CollectionId, RaReport, RaSeq) WHERE RaSeq IS NOT NULL"))
        $s.IndexOf('IX_Finding_RaReportTyped ON') | Should -BeGreaterThan $s.IndexOf("ALTER TABLE sidata.Finding ADD TypedStatement")
        . (Join-Path $script:Root 'engine\pro-settings\SI-ProSchema.ps1')
        @(Get-SIProSchemaIndexStatements -Sql $s | Where-Object { $_.Name -eq 'IX_Finding_RaReportTyped' }).Count | Should -Be 1 -Because 'a large install builds it on its own (estimate in the update, else the index-build window)'
    }
    It 'the shadow count is the field fill''s own expressions, reading only' {
        . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataViewContext.ps1')
        $list = Get-SIViewStoredColumns
        $fill = Get-SIDataFindingContextSql -List $list
        $d = Get-SIDataFindingContextDiffSql -Fill $fill
        $d | Should -Match '^SELECT COUNT_BIG\(\*\) FROM sidata\.Finding AS f'
        $d | Should -Not -Match 'UPDATE f SET'
        $d | Should -Match 'EXCEPT SELECT'
        $fill | Should -Match ([regex]::Escape($d.Substring('SELECT COUNT_BIG(*) '.Length)))
    }
}

Describe 'on a real SQL Server: per report = after the whole run, row for row' {
    BeforeAll {
        $script:LocalSql = $false
        try { $script:LocalSql = [bool]$env:SI_TEST_LOCALSQL -and $null -ne ('System.Data.SqlClient.SqlConnection' -as [type]) } catch { $script:LocalSql = $false }
        if (-not $script:LocalSql) { return }
        $script:Db = 'siearly_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $script:CsFor = { param($Db) "Server=$($env:SI_TEST_LOCALSQL);Database=$Db;$($env:SI_TEST_SQL_AUTH)" }
        function script:New-LocalInvoke([string]$Db) {
            $cs = & $script:CsFor $Db
            {
                param([string]$sql, $p, [string]$mode)
                $cn = New-Object System.Data.SqlClient.SqlConnection($cs); $cn.Open()
                try {
                    $c = $cn.CreateCommand(); $c.CommandTimeout = 600; $c.CommandText = $sql
                    if ($p) { foreach ($k in $p.Keys) { [void]$c.Parameters.AddWithValue('@' + $k, $(if ($null -eq $p[$k]) { [DBNull]::Value } else { $p[$k] })) } }
                    if ($mode -eq 'scalar') { return $c.ExecuteScalar() }
                    if ($mode -eq 'nonquery') { return $c.ExecuteNonQuery() }
                    $r = $c.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
                    while ($r.Read()) { $h = [ordered]@{}; for ($i = 0; $i -lt $r.FieldCount; $i++) { $h[$r.GetName($i)] = $(if ($r.IsDBNull($i)) { $null } else { $r.GetValue($i) }) }; $rows.Add($h) }
                    $r.Close(); return , $rows.ToArray()
                } finally { $cn.Close() }
            }.GetNewClosure()
        }
        $script:Master = New-LocalInvoke 'master'
        [void](& $script:Master "CREATE DATABASE [$script:Db]" @{} 'nonquery')
        $script:Inv = New-LocalInvoke $script:Db
        function script:Get-Rows([string]$Sql, $P) { $x = & $script:Inv $Sql $P 'reader'; , @($x) }
        $cfg = [System.IO.File]::ReadAllText((Join-Path $script:Root 'sql\si-pro-settings.sql'))
        foreach ($pass in 1, 2) {
            foreach ($b in ([regex]::Split($cfg, '(?m)^\s*$'))) { if (([regex]::Replace($b, '(?m)^\s*--.*$', '')).Trim()) { [void](& $script:Inv $b @{} 'nonquery') } }
            [void](& $script:Inv $script:Schema @{} 'nonquery')
        }
        $script:Quiet = { param($l, $m) }
        $global:SI_Data_ParseAtInsert = 'on'
        $script:Plan = Get-SIDataParseAtInsertPlan -Invoke $script:Inv -Mode on
        $script:List = Get-SIViewStoredColumns

        # ---- the rows of three reports: every field the field fill reads, in many shapes --------------------------------
        $flds = New-Object System.Collections.Generic.List[string]
        foreach ($e in @($script:List.finding)) { foreach ($f in @($e.fields)) { if ($f -and -not $flds.Contains([string]$f)) { $flds.Add([string]$f) } }; foreach ($g in @($e.flags)) { if ($g -and -not $flds.Contains([string]$g.field)) { $flds.Add([string]$g.field) } } }
        $vals = @('"High"', '""', '"  x  "', 'null', '["a","b",""]', '[]', '7.5', '"2026-01-02T03:04:05Z"', 'true', '"false"', '"Ünïcødé ☃"', ('"' + ('y' * 600) + '"'), '{"o":1}', '0', '"a;b"')
        $script:Items = @{}
        $seq = 0
        foreach ($rep in 1, 2, 3) {
            $list = New-Object System.Collections.Generic.List[string]
            for ($i = 1; $i -le 120; $i++) {
                $seq++
                $parts = New-Object System.Collections.Generic.List[string]; $k = 0
                foreach ($f in $flds) { $k++; if ((($seq + $k) % 4) -eq 0) { continue }; $v = $vals[($seq * 3 + $k * 7) % $vals.Count]; $parts.Add(('"{0}":{1}' -f $f, $v)) }
                $dj = '{' + ($parts -join ',') + '}'
                if ($seq % 41 -eq 0) { $dj = 'not json' }
                $list.Add((ConvertTo-Json -Compress -Depth 3 -InputObject ([ordered]@{
                    AssetKey = 'asset-' + ($seq % 37); AssetName = 'host-' + ($seq % 37); ReportName = 'Report_' + $rep; SecurityDomain = 'Endpoint'; ConfigurationId = 'CVE-2025-' + $seq
                    Cve = 'CVE-2025-' + $seq; Title = 't' + $seq; Severity = @('High', 'Low', 'Medium')[$seq % 3]; Tier = ($seq % 4); RiskScore = ($seq % 50) / 3.0; DetailJson = $dj
                    RaReport = $rep; RaBucket = '1/1'; RaSeq = $seq; RaSort = 1.0; RaInView = $true; RaTraceSuffixed = $false; RaTraceKey = 'k' + $seq; RaFindingKey = 'aid|cve-2025-' + $seq; RaAssetId = 'aid-' + ($seq % 37); RaAssetTier = 1
                })))
            }
            $script:Items[$rep] = $list.ToArray()
        }
        $script:Hour = 0
        function script:New-Collection([string]$Status = 'Complete') {
            $script:Hour++
            [int](& $script:Inv "INSERT sidata.Collection (CollectionTime, Kind, Status, [Rows]) VALUES (@t, N'Detailed', @s, 360); SELECT CONVERT(int, SCOPE_IDENTITY());" @{ t = ('2026-11-23T{0:00}:00:00' -f $script:Hour); s = $Status } 'scalar')
        }
        function script:Add-Report([int]$Cid, [int]$Rep) {
            $n = Write-SIDataJsonRows -Invoke $script:Inv -Sql (Get-RAStreamInsertFindingSql -Typed $script:Plan) -Items $script:Items[$Rep] -Params @{ CollectionId = [string]$Cid } -What 'test'
            $n | Should -Be 120
        }
        function script:Early([int]$Cid, [int]$Rep, [string]$Mode = 'on') { Invoke-SIDataReportEarlyLoad -Invoke $script:Inv -CollectionId $Cid -Report $Rep -Print $script:Plan.Print -List $script:List -Mode $Mode -Log $script:Quiet }
        function script:Context([string]$Mode) { $global:SI_Data_ParseAtInsert = 'on'; Invoke-SIDataViewContext -Invoke $script:Inv -List $script:List -Workers 1 -LoadPerReport $Mode -Log $script:Quiet }
        function script:Read-Findings([int]$Cid) { Get-Rows 'SELECT * FROM sidata.Finding WHERE CollectionId = @c ORDER BY RaSeq' @{ c = $Cid } }
        function script:Compare-Findings($A, $B) {
            $skip = @('FindingId', 'CollectionId')
            $diff = New-Object System.Collections.Generic.List[string]
            if ($A.Count -ne $B.Count) { $diff.Add(('row count {0} vs {1}' -f $A.Count, $B.Count)); return , $diff.ToArray() }
            $cols = @($A[0].Keys | Where-Object { $_ -notin $skip })
            for ($i = 0; $i -lt $A.Count; $i++) {
                foreach ($c in $cols) {
                    $x = $A[$i][$c]; $y = $B[$i][$c]
                    $same = if ($null -eq $x -or $null -eq $y) { $null -eq $x -and $null -eq $y }
                            elseif ($x -is [string]) { [string]::Equals($x, [string]$y, [StringComparison]::Ordinal) }
                            elseif ($x -is [double]) { [BitConverter]::DoubleToInt64Bits([double]$x) -eq [BitConverter]::DoubleToInt64Bits([double]$y) }
                            elseif ($x -is [array]) { (@($x) -join ',') -ceq (@($y) -join ',') }
                            else { $x -eq $y }
                    if (-not $same) { $diff.Add(('row {0} column {1}: [{2}] / [{3}]' -f $i, $c, $x, $y)) }
                }
            }
            , $diff.ToArray()
        }
        function script:Show-Diff($d) { if ($d.Count) { Write-Host ("DIFFERENCES ({0}):`n{1}" -f $d.Count, (($d | Select-Object -First 20) -join "`n")) } }
        function script:Marks([int]$Cid) { @(Get-Rows "SELECT Name, Value FROM sidata.ViewState WHERE Name LIKE @l" @{ l = ('ectx:{0}:%' -f $Cid) }) }

        # THE REFERENCE: filled only by the data sync after the whole run
        $script:Ref = New-Collection
        foreach ($rep in 1, 2, 3) { Add-Report $script:Ref $rep }
        $null = Context 'off'
        $script:RefRows = Read-Findings $script:Ref
    }
    AfterAll {
        Remove-Variable -Name SI_Data_ParseAtInsert -Scope Global -ErrorAction SilentlyContinue
        if (-not $script:LocalSql -or -not $script:Master) { return }
        [System.Data.SqlClient.SqlConnection]::ClearAllPools()
        [void](& $script:Master "ALTER DATABASE [$script:Db] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$script:Db]" @{} 'nonquery')
    }

    It 'the reference is filled (the comparison is not blind)' -Skip:(-not $script:LocalSql) {
        $script:Plan.Ready | Should -BeTrue
        @($script:RefRows | Where-Object { $null -ne $_['AffectedProduct'] }).Count | Should -BeGreaterThan 50
        @($script:RefRows | Where-Object { $null -ne $_['DescriptionFull'] }).Count | Should -BeGreaterThan 50
    }
    It 'on: each report filled as it is complete; the data sync leaves their ranges out; every column of every finding is the reference''s' -Skip:(-not $script:LocalSql) {
        $pub0 = [long](& $script:Inv 'SELECT COUNT_BIG(*) FROM sidata.PublishedRun' @{} 'scalar')
        $a = New-Collection
        foreach ($rep in 1, 2, 3) { Add-Report $a $rep; (Early $a $rep).Filled | Should -BeTrue -Because "report $rep" }
        (Marks $a).Count | Should -Be 3
        [long](& $script:Inv 'SELECT COUNT_BIG(*) FROM sidata.PublishedRun' @{} 'scalar') | Should -Be $pub0 -Because 'the early fill never moves the pointer'
        $r = Context 'on'
        $r.Early.Mode | Should -Be 'on'
        $r.Early.Reports | Should -Be 3
        $r.Early.Rows | Should -Be 360
        $d = Compare-Findings $script:RefRows (Read-Findings $a); Show-Diff $d
        $d.Count | Should -Be 0
        Write-Host ('PER-REPORT-SAME (on): 360 findings, 3 reports filled as each was complete, 0 differences')
        (Marks $a).Count | Should -Be 0 -Because 'the marks go once the collection is prepared'
    }
    It 'a report that ran again (rows gone, new rows, a stale mark) and one not filled early are filled by the data sync -- still the reference''s rows; a failed report leaves no row and no mark' -Skip:(-not $script:LocalSql) {
        $c = New-Collection
        Add-Report $c 1; $null = Early $c 1
        Add-Report $c 2; $null = Early $c 2
        # report 2 fails and is cleared: its rows and its mark go (as Clear-RAStreamReport does)
        Remove-SIDataReportEarlyLoad -Invoke $script:Inv -CollectionId $c -Report 2
        [void](& $script:Inv 'DELETE FROM sidata.Finding WHERE CollectionId = @c AND RaReport = 2' @{ c = $c } 'nonquery')
        [long](& $script:Inv 'SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = @c AND RaReport = 2' @{ c = $c } 'scalar') | Should -Be 0
        @(Marks $c | Where-Object { $_['Name'] -like ('ectx:{0}:2:*' -f $c) }).Count | Should -Be 0
        # report 3 is filled early, then runs again with its old mark left behind (a mark written after its verdict changed)
        Add-Report $c 3; $null = Early $c 3
        [void](& $script:Inv 'DELETE FROM sidata.Finding WHERE CollectionId = @c AND RaReport = 3' @{ c = $c } 'nonquery')
        # report 2 runs again (not filled early), then report 3 again
        Add-Report $c 2; Add-Report $c 3
        $lines = New-Object System.Collections.Generic.List[string]
        $global:SI_Data_ParseAtInsert = 'on'
        $r = Invoke-SIDataViewContext -Invoke $script:Inv -List $script:List -Workers 1 -LoadPerReport on -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure()
        $r.Early.Reports | Should -Be 1 -Because 'only report 1 still matches'
        $r.Early.Rows | Should -Be 120
        $r.Early.Rejected | Should -BeGreaterOrEqual 1
        @($lines | Where-Object { $_ -match '^WARN .*report 3: its rows changed after it was filled' }).Count | Should -Be 1 -Because 'a report not taken is a warning (fix request)'
        $d = Compare-Findings $script:RefRows (Read-Findings $c); Show-Diff $d
        $d.Count | Should -Be 0
    }
    It '#1488 INTERLEAVED RANGES (a large install: 10 of 35 reports with other reports'' rows inside their range): each report filled by its OWN rows, the data sync leaves out exactly those rows -- every column of every finding is the reference''s' -Skip:(-not $script:LocalSql) {
        $part = { param([int]$Cid, [int]$Rep, [int]$From, [int]$To)
            $n = Write-SIDataJsonRows -Invoke $script:Inv -Sql (Get-RAStreamInsertFindingSql -Typed $script:Plan) -Items @($script:Items[$Rep][$From..$To]) -Params @{ CollectionId = [string]$Cid } -What 'test'
            $n | Should -Be ($To - $From + 1) }
        $ranges = { param([int]$Cid) @(Get-Rows 'SELECT RaReport, MIN(FindingId) AS Lo, MAX(FindingId) AS Hi, COUNT(*) AS N FROM sidata.Finding WHERE CollectionId = @c GROUP BY RaReport ORDER BY RaReport' @{ c = $Cid }) }
        $inside = { param([int]$Cid, [int]$Rep) [long](& $script:Inv 'SELECT COUNT_BIG(*) FROM sidata.Finding AS f JOIN (SELECT MIN(FindingId) AS Lo, MAX(FindingId) AS Hi FROM sidata.Finding WHERE CollectionId = @c AND RaReport = @r) AS b ON f.FindingId BETWEEN b.Lo AND b.Hi WHERE f.CollectionId = @c AND f.RaReport <> @r' @{ c = $Cid; r = $Rep } 'scalar') }
        # (1) every report filled early: report 1's range holds all of report 2 and half of report 3 (written side by side)
        $i = New-Collection
        & $part $i 1 0 39; & $part $i 2 0 119; & $part $i 3 0 59; & $part $i 1 40 119; & $part $i 3 60 119
        (& $inside $i 1) | Should -Be 180 -Because 'the seed interleaves (the proof is not blind)'
        (& $inside $i 3) | Should -Be 80
        foreach ($rep in 2, 1, 3) { (Early $i $rep).Filled | Should -BeTrue -Because "report $rep is filled by its own rows (RED on the base: an interleaved report was not filled early)" }
        (Marks $i).Count | Should -Be 3
        # what the early fill wrote is exactly its own report's rows: report 2's rows are its own, report 1 never touched them
        $r = Context 'on'
        $r.Early.Reports | Should -Be 3
        $r.Early.Rows | Should -Be 360
        $r.Early.Rejected | Should -Be 0
        $d = Compare-Findings $script:RefRows (Read-Findings $i); Show-Diff $d
        $d.Count | Should -Be 0
        # (2) only reports 1 and 3 filled early; report 2 (inside report 1's range) is NOT -- the data sync must fill its rows
        $j = New-Collection
        & $part $j 1 0 39; & $part $j 2 0 119; & $part $j 3 0 59; & $part $j 1 40 119; & $part $j 3 60 119
        foreach ($rep in 1, 3) { (Early $j $rep).Filled | Should -BeTrue }
        [long](& $script:Inv 'SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = @c AND RaReport = 2 AND AffectedProduct IS NOT NULL' @{ c = $j } 'scalar') | Should -Be 0 -Because 'the early fill of report 1 never wrote the rows of report 2 inside its range'
        $r = Context 'on'
        $r.Early.Reports | Should -Be 2
        $r.Early.Rows | Should -Be 240
        $d = Compare-Findings $script:RefRows (Read-Findings $j); Show-Diff $d
        $d.Count | Should -Be 0
        Write-Host ('PER-REPORT-INTERLEAVED: 2 x 360 findings, reports interleaved (180 / 80 others inside a range), 0 differences')
    }
    It '#1488 ROWS LAND IN A FILLED REPORT''S RANGE LATER (live: report 36 filled early, then another writer''s rows committed inside its range): the report is still taken by its own rows; every column of every finding is the reference''s' -Skip:(-not $script:LocalSql) {
        $k = New-Collection
        # report 1 written in two parts with a gap of 120 ids between them (another writer holds those ids, not yet committed)
        $n = Write-SIDataJsonRows -Invoke $script:Inv -Sql (Get-RAStreamInsertFindingSql -Typed $script:Plan) -Items @($script:Items[1][0..59]) -Params @{ CollectionId = [string]$k } -What 'test'; $n | Should -Be 60
        $gapLo = [long](& $script:Inv 'SELECT IDENT_CURRENT(''sidata.Finding'')' @{} 'scalar') + 1
        [void](& $script:Inv ("DBCC CHECKIDENT ('sidata.Finding', RESEED, {0}) WITH NO_INFOMSGS;" -f ($gapLo + 119)) @{} 'nonquery')
        $n = Write-SIDataJsonRows -Invoke $script:Inv -Sql (Get-RAStreamInsertFindingSql -Typed $script:Plan) -Items @($script:Items[1][60..119]) -Params @{ CollectionId = [string]$k } -What 'test'; $n | Should -Be 60
        # report 1 is complete and filled early -- its range is its own at that moment
        $e = Early $k 1
        $e.Filled | Should -BeTrue
        (Marks $k).Count | Should -Be 1
        # THEN the other writer commits: report 2's rows land INSIDE report 1's filled range (the ids it held)
        $scratch = New-Collection
        Add-Report $scratch 2
        $cl = [string](& $script:Inv "SELECT STRING_AGG(CONVERT(nvarchar(max), QUOTENAME(name)), N', ') WITHIN GROUP (ORDER BY column_id) FROM sys.columns WHERE object_id = OBJECT_ID('sidata.Finding') AND is_identity = 0 AND is_computed = 0 AND name <> N'CollectionId'" @{} 'scalar')
        $cl | Should -Match '\[DetailJson\]' -Because 'the column list is read'
        [void](& $script:Inv ("SET IDENTITY_INSERT sidata.Finding ON; INSERT sidata.Finding (FindingId, CollectionId, {0}) SELECT @lo - 1 + ROW_NUMBER() OVER (ORDER BY FindingId), @k, {0} FROM sidata.Finding WHERE CollectionId = @s; SET IDENTITY_INSERT sidata.Finding OFF; DELETE FROM sidata.Finding WHERE CollectionId = @s; DELETE FROM sidata.Collection WHERE CollectionId = @s;" -f $cl) @{ lo = $gapLo; k = $k; s = $scratch } 'nonquery')
        [void](& $script:Inv "DBCC CHECKIDENT ('sidata.Finding', RESEED) WITH NO_INFOMSGS;" @{} 'nonquery')
        $inside = [long](& $script:Inv 'SELECT COUNT_BIG(*) FROM sidata.Finding AS f JOIN (SELECT MIN(FindingId) AS Lo, MAX(FindingId) AS Hi FROM sidata.Finding WHERE CollectionId = @c AND RaReport = 1) AS b ON f.FindingId BETWEEN b.Lo AND b.Hi WHERE f.CollectionId = @c AND f.RaReport = 2' @{ c = $k } 'scalar')
        $inside | Should -Be 120 -Because 'report 2 lies inside report 1''s filled range (the proof is not blind)'
        [long](& $script:Inv 'SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = @c AND RaReport = 2 AND AffectedProduct IS NOT NULL' @{ c = $k } 'scalar') | Should -Be 0 -Because 'report 2''s rows arrived after report 1 was filled'
        Add-Report $k 3; (Early $k 3).Filled | Should -BeTrue
        $lines = New-Object System.Collections.Generic.List[string]
        $global:SI_Data_ParseAtInsert = 'on'
        $r = Invoke-SIDataViewContext -Invoke $script:Inv -List $script:List -Workers 1 -LoadPerReport on -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure()
        $r.Early.Rejected | Should -Be 0 -Because 'RED on the base: report 1 was rejected (its range holds other rows) and filled again'
        $r.Early.Reports | Should -Be 2
        $r.Early.Rows | Should -Be 240
        $d = Compare-Findings $script:RefRows (Read-Findings $k); Show-Diff $d
        $d.Count | Should -Be 0
        Write-Host ('PER-REPORT-LATE-ROWS: 360 findings, 120 rows of report 2 landed inside report 1''s filled range, report 1 taken, 0 differences')
    }
    It '#1488 A RESUME NEVER LEAVES A REPORT UNFILLED: a run left report 1 out (filled early) and stopped part-way; the next run does not take report 1''s mark -- it fills from the first finding again, every column of every finding is the reference''s' -Skip:(-not $script:LocalSql) {
        $m = New-Collection
        foreach ($rep in 1, 2, 3) { Add-Report $m $rep }
        $setId = Get-SIViewFindingSetId -List $script:List
        # report 1's mark as a run of before wrote it, but of another statement: the next data sync does not take it
        $r1 = Read-SIDataEarlyReport -Invoke $script:Inv -CollectionId $m -Report 1 -Print $script:Plan.Print
        $null = & $script:Inv (Get-SIDataEarlyMarkWriteSql) @{ Name = (Get-SIDataEarlyMarkName -CollectionId $m -Report 1 -SetId $setId); Value = (Format-SIDataEarlyMark -Lo $r1.Lo -Hi $r1.Hi -Rows $r1.Rows -IdCheck $r1.IdCheck -Print ('DE' * 16)) } 'scalar'
        # run A: left report 1 out (it was taken then) and stopped after report 2 -- every row up to there filled but report 1's
        $r2 = Read-SIDataEarlyReport -Invoke $script:Inv -CollectionId $m -Report 2 -Print $script:Plan.Print
        $fillA = Get-SIDataContextReportFill -Fill (Get-SIDataFindingContextSql -List $script:List) -SkipReports @(1)
        $null = & $script:Inv $fillA @{ CollectionId = $m; After = ([long]$r1.Lo - 1); Upto = [long]$r2.Hi } 'scalar'
        $null = & $script:Inv (Get-SIDataContextMarkWriteSql) @{ Name = (Get-SIDataContextMarkName -CollectionId $m -SetId $setId); Value = [string]$r2.Hi } 'nonquery'
        $null = & $script:Inv (Get-SIDataContextMarkWriteSql) @{ Name = ('ctxer:{0}:{1}' -f $m, $setId); Value = '1' } 'nonquery'
        [long](& $script:Inv 'SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = @c AND RaReport = 1 AND AffectedProduct IS NOT NULL' @{ c = $m } 'scalar') | Should -Be 0 -Because 'report 1''s rows below the mark were never filled (the proof is not blind)'
        $lines = New-Object System.Collections.Generic.List[string]
        $global:SI_Data_ParseAtInsert = 'on'
        $r = Invoke-SIDataViewContext -Invoke $script:Inv -List $script:List -Workers 1 -LoadPerReport on -Log { param($l, $mm) $lines.Add("$l $mm") }.GetNewClosure()
        $r.Early.Reports | Should -Be 0
        @($lines | Where-Object { $_ -match "^INFO context     : collection $m -- its field fill starts from the first finding again" }).Count | Should -Be 1 -Because 'RED on the base: it went on from the mark and left report 1 unfilled'
        $d = Compare-Findings $script:RefRows (Read-Findings $m); Show-Diff $d
        $d.Count | Should -Be 0
        (Marks $m).Count | Should -Be 0
        [int](& $script:Inv "SELECT COUNT(*) FROM sidata.ViewState WHERE Name IN (@a, @b)" @{ a = (Get-SIDataContextMarkName -CollectionId $m -SetId $setId); b = ('ctxer:{0}:{1}' -f $m, $setId) } 'scalar') | Should -Be 0 -Because 'the resume mark and its record go once the collection is prepared'
        Write-Host ('PER-REPORT-RESUME: 360 findings, a rejected report under the resume mark, filled from the first finding, 0 differences')
    }
    It 'shadow: every row filled by the data sync, the early reports compared first; a difference is named and the data sync''s values are kept' -Skip:(-not $script:LocalSql) {
        $s = New-Collection
        foreach ($rep in 1, 2, 3) { Add-Report $s $rep; $null = Early $s $rep 'shadow' }
        # one early value spoiled: the comparison must find it, the data sync's fill puts it right
        [void](& $script:Inv "UPDATE sidata.Finding SET AffectedProduct = N'SPOILED' WHERE CollectionId = @c AND RaSeq = 5" @{ c = $s } 'nonquery')
        $lines = New-Object System.Collections.Generic.List[string]
        $global:SI_Data_ParseAtInsert = 'on'
        $r = Invoke-SIDataViewContext -Invoke $script:Inv -List $script:List -Workers 1 -LoadPerReport shadow -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure()
        $r.Early.Mode | Should -Be 'shadow'
        $r.Early.Compared | Should -Be 360
        $r.Early.Differences | Should -Be 1
        $r.Early.Rows | Should -Be 0 -Because 'shadow leaves nothing out'
        @($lines | Where-Object { $_ -match '^WARN .*differ from the data sync' }).Count | Should -Be 1
        $d = Compare-Findings $script:RefRows (Read-Findings $s); Show-Diff $d
        $d.Count | Should -Be 0
    }
    It 'off: no early fill, no mark' -Skip:(-not $script:LocalSql) {
        $o = New-Collection
        Add-Report $o 1
        (Early $o 1 'off').Filled | Should -BeFalse
        (Marks $o).Count | Should -Be 0
    }
    It 'the worker beside the run (its own runspace and connection) fills a report and writes its mark; the collection stays Loading' -Skip:(-not $script:LocalSql) {
        $pub0 = [long](& $script:Inv 'SELECT COUNT_BIG(*) FROM sidata.PublishedRun' @{} 'scalar')
        $w = New-Collection -Status 'Loading'
        Add-Report $w 1
        $wk = Start-SIDataEarlyLoadWorker -Files (Get-RAStreamEarlyFiles)
        Submit-SIDataEarlyLoad -Worker $wk -CollectionId $w -Report 1 -Print $script:Plan.Print -ReportName 'Report_1' -Mode on -ConnectionString (& $script:CsFor $script:Db) | Should -BeTrue
        $lines = New-Object System.Collections.Generic.List[string]
        $n = Stop-SIDataEarlyLoadWorker -Worker $wk -Drain -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure()
        if ($n -ne 1) { Write-Host ($lines -join "`n") }
        $n | Should -Be 1
        @(Marks $w).Count | Should -Be 1
        [string](& $script:Inv 'SELECT Status FROM sidata.Collection WHERE CollectionId = @c' @{ c = $w } 'scalar') | Should -Be 'Loading'
        [long](& $script:Inv 'SELECT COUNT_BIG(*) FROM sidata.PublishedRun' @{} 'scalar') | Should -Be $pub0
        # the rows it filled are the reference's (report 1)
        $mine = Read-Findings $w; $ref1 = @($script:RefRows | Where-Object { $_['RaReport'] -eq 1 })
        $d = Compare-Findings $ref1 $mine; Show-Diff $d
        $d.Count | Should -Be 0
    }
}

Describe '#1488 a declined early fill writes ONE line naming why' {
    BeforeAll {
        # a seam that answers the early fill's reads: the schema check 1, the report's rows as given, every write nothing
        function script:New-EarlyFake([long]$Rows, [long]$Typed, [long]$InRange) {
            {
                param([string]$sql, $p, [string]$mode)
                if ($mode -eq 'reader') { if ($sql -match 'AS Typed') { return , @(@{ Lo = 1L; Hi = 100L; N = $Rows; IdCheck = 5L; Typed = $Typed }) }; return , @() }
                if ($mode -eq 'scalar') { return 1 }
                0
            }.GetNewClosure()
        }
    }
    It 'Risk Analysis: each reason a report is not filled early is said in one line, with the report and the reason' {
        $cases = @(
            @{ Fake = (New-EarlyFake 10 7 10); Print = ('ab' * 16); Why = '3 of its 10 row\(s\) do not carry the view values of this run''s statement' },
            @{ Fake = (New-EarlyFake 0 0 0); Print = ('ab' * 16); Why = 'the report holds no row' },
            @{ Fake = (New-EarlyFake 10 10 10); Print = ''; Why = 'the view values are not worked out as the findings are stored' }
        )
        foreach ($c in $cases) {
            $lines = New-Object System.Collections.Generic.List[string]
            $r = Invoke-SIDataReportEarlyLoad -Invoke $c.Fake -CollectionId 7 -Report 3 -Print $c.Print -ReportName 'Exposed devices' -Mode 'on' -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure()
            $r.Filled | Should -BeFalse
            $lines.Count | Should -Be 1 -Because $c.Why
            $lines[0] | Should -Match ("^INFO the views' prepared context of report 'Exposed devices' is not filled as the report is complete -- {0}; the data sync fills it$" -f $c.Why)
        }
        # rows of other reports inside its range: filled by its own rows (never declined for it any more), one line that it was filled
        $lines = New-Object System.Collections.Generic.List[string]
        $r = Invoke-SIDataReportEarlyLoad -Invoke (New-EarlyFake 10 10 12) -CollectionId 7 -Report 3 -Print ('ab' * 16) -ReportName 'Exposed devices' -Mode 'on' -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure()
        $r.Filled | Should -BeTrue
        @($lines | Where-Object { $_ -match 'is filled as the report is complete' }).Count | Should -Be 1
        # the setting off: never a line per report (the caller says it once per run)
        $lines = New-Object System.Collections.Generic.List[string]
        (Invoke-SIDataReportEarlyLoad -Invoke (New-EarlyFake 10 10 10) -CollectionId 7 -Report 3 -Print ('ab' * 16) -Mode 'off' -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure()).Why | Should -Be 'off'
        $lines.Count | Should -Be 0
    }
    It 'Risk Analysis: a reason that holds for the whole run (not worked out at insert, the setting off) is said ONCE per run' {
        $prev = Get-Variable -Name SI_Data_LoadPerReport -Scope Global -ValueOnly -ErrorAction SilentlyContinue
        try {
            Remove-Variable -Name SI_Data_LoadPerReport -Scope Global -ErrorAction SilentlyContinue
            $lines = New-Object System.Collections.Generic.List[string]
            $st = @{ Grain = 'Detailed'; CollectionId = 7; Typed = $null; Reports = @{}; Invoke = (New-EarlyFake 10 10 10); Log = { param($l, $m) $lines.Add("$l $m") }.GetNewClosure() }
            foreach ($o in 1, 2, 3) { Update-RAStreamEarlyLoad -Stream $st -ReportName ('R' + $o) -State 'Complete' -Ordinal $o }
            $lines.Count | Should -Be 1
            $lines[0] | Should -Match "^INFO the views' prepared context is not filled report by report this run -- the view values are not worked out as the findings are stored; the data sync fills it$"
            $global:SI_Data_LoadPerReport = 'off'
            $lines2 = New-Object System.Collections.Generic.List[string]
            $st2 = @{ Grain = 'Detailed'; CollectionId = 7; Typed = $null; Reports = @{}; Invoke = (New-EarlyFake 10 10 10); Log = { param($l, $m) $lines2.Add("$l $m") }.GetNewClosure() }
            foreach ($o in 1, 2) { Update-RAStreamEarlyLoad -Stream $st2 -ReportName ('R' + $o) -State 'Complete' -Ordinal $o }
            $lines2.Count | Should -Be 1
            $lines2[0] | Should -Match 'this run -- the setting is off; the data sync fills it$'
        } finally {
            if ($null -eq $prev) { Remove-Variable -Name SI_Data_LoadPerReport -Scope Global -ErrorAction SilentlyContinue } else { $global:SI_Data_LoadPerReport = $prev }
        }
    }
    It 'the fill by report: the same statement with the report''s own rows (early) or every row but those reports'' own (the data sync)' {
        $fill = Get-SIDataFindingContextSql -List (Get-SIViewStoredColumns)
        $one = Get-SIDataContextReportFill -Fill $fill -Report 36
        $one | Should -Match ([regex]::Escape('f.FindingId <= @Upto AND f.RaReport = 36 AND f.RaSeq IS NOT NULL'))
        $one | Should -Match ([regex]::Escape('AND FindingId <= @Upto AND RaReport = 36 AND RaSeq IS NOT NULL;'))
        $skip = Get-SIDataContextReportFill -Fill $fill -SkipReports @(5, 1, 5)
        $skip | Should -Match ([regex]::Escape('f.FindingId <= @Upto AND (f.RaSeq IS NULL OR f.RaReport IS NULL OR f.RaReport NOT IN (1, 5))'))
        $skip | Should -Match ([regex]::Escape('AND FindingId <= @Upto AND (RaSeq IS NULL OR RaReport IS NULL OR RaReport NOT IN (1, 5));'))
        Get-SIDataContextReportFill -Fill $fill | Should -BeExactly $fill
        ($one.Replace(' AND f.RaReport = 36 AND f.RaSeq IS NOT NULL', '').Replace(' AND RaReport = 36 AND RaSeq IS NOT NULL', '')) | Should -BeExactly $fill -Because 'nothing else of the statement changes'
        (Get-SIDataFindingContextDiffSql -Fill $one) | Should -Match 'f\.RaReport = 36' -Because 'shadow compares the report''s own rows'
        $script:VcSrc | Should -Not -Match 'skipIv' -Because 'the data sync no longer skips FindingId intervals'
        $script:EarlySrc | Should -Not -Match 'its range holds other rows'
    }
    It '#1488 the record of the reports left out: a fixed width whatever their number (35 of 65 reports), the SAME set only' {
        $many = 1..35
        $p = Get-SIDataContextLeftOutPrint -Reports $many
        $p | Should -Match '^[0-9A-F]{64}$' -Because 'it always fits sidata.ViewState.Value (64): a list of 35 report numbers is ~95 characters'
        (Get-SIDataContextLeftOutPrint -Reports @(35..1 + 7)) | Should -BeExactly $p -Because 'sorted and distinct'
        (Get-SIDataContextLeftOutPrint -Reports @()) | Should -Match '^[0-9A-F]{64}$'
        Test-SIDataContextResumeOk -Recorded $p -Now $p | Should -BeTrue
        Test-SIDataContextResumeOk -Recorded (Get-SIDataContextLeftOutPrint -Reports (1..34)) -Now $p | Should -BeFalse -Because 'a subset is not the same set'
        Test-SIDataContextResumeOk -Recorded $p -Now (Get-SIDataContextLeftOutPrint -Reports (1..2)) | Should -BeFalse -Because 'the reviewers'' case: many left out before, two now'
        Test-SIDataContextResumeOk -Recorded '1.2' -Now (Get-SIDataContextLeftOutPrint -Reports (1..2)) | Should -BeFalse -Because 'a stale short record of before never lets a fill resume'
        Test-SIDataContextResumeOk -Recorded '' -Now $p | Should -BeFalse
        Test-SIDataContextResumeOk -Recorded $null -Now $p | Should -BeFalse
        Test-SIDataContextResumeOk -Recorded ([DBNull]::Value) -Now $p | Should -BeFalse
    }
    It '#1488 the record is never written blindly: a failed write = no resume, no resume point kept, one WARNING; a restart removes the old mark BEFORE the new record' {
        $list = Get-SIViewStoredColumns
        $mk = {
            param([string]$Recorded, [switch]$FailRecordWrite, [switch]$StopAtFirstRange)
            $st = [pscustomobject]@{ Calls = New-Object System.Collections.Generic.List[string]; Fills = New-Object System.Collections.Generic.List[string] }
            $seam = {
                param($Sql, $P, $Mode)
                $n = [string]$P['Name']
                if ($Sql -match 'SELECT CASE WHEN COL_LENGTH') { return 1 }
                if ($Sql -match 'FROM sidata\.Collection WHERE Status') { return , @(@{ CollectionId = 9; CollectionTime = [datetime]'2026-10-22' }) }
                if ($Sql -match 'SELECT MIN\(FindingId\) AS Lo') { return , @(@{ Lo = 1; Hi = 100; N = 100 }) }
                if ($Sql -match 'SELECT TOP \(1\) v\.Value FROM sidata\.ViewState') { if ($n -like 'ctxer:*') { return $Recorded }; return '60' }
                if ($Sql -match 'UPDATE sidata\.ViewState SET Value = @Value') { $st.Calls.Add(('write {0}' -f $(if ($n -like 'ctxer:*') { 'record' } else { 'mark' }))); if ($FailRecordWrite -and $n -like 'ctxer:*') { throw 'String or binary data would be truncated' }; return $null }
                if ($Sql -match 'DELETE FROM sidata\.ViewState WHERE Name = @Name') { $st.Calls.Add(('clear {0}' -f $(if ($n -like 'ctxer:*') { 'record' } else { 'mark' }))); return $null }
                if ($Sql -match 'FindingId > @After AND f\.FindingId <= @Upto') { $st.Fills.Add(('{0}-{1}' -f $P['After'], $P['Upto'])); if ($StopAtFirstRange) { throw 'the run was stopped' }; return ([long]$P['Upto'] - [long]$P['After']) }
                if ($Mode -eq 'reader') { return @() }
                0
            }.GetNewClosure()
            [pscustomobject]@{ State = $st; Seam = $seam }
        }
        $same = Get-SIDataContextLeftOutPrint -Reports @()
        # the same set recorded: it goes on from the mark (60)
        $ok = & $mk $same
        $null = Invoke-SIDataViewContext -Invoke $ok.Seam -List $list -Log { param($l, $m) } -TargetMs 100000
        $ok.State.Fills[0] | Should -Match '^60-'
        # the record cannot be saved: from the first finding, no resume point written, one WARNING
        $bad = & $mk $same -FailRecordWrite
        $lines = New-Object System.Collections.Generic.List[string]
        $null = Invoke-SIDataViewContext -Invoke $bad.Seam -List $list -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure() -TargetMs 100000
        $bad.State.Fills[0] | Should -Match '^0-' -Because 'RED on 31139e748: the failed write was swallowed and the fill went on from the mark'
        @($bad.State.Calls | Where-Object { $_ -eq 'write mark' }).Count | Should -Be 0 -Because 'no resume point is kept by a run whose record could not be saved'
        @($lines | Where-Object { $_ -match '^WARN context     : collection 9 -- the record of the reports left out of its field fill could not be saved \(String or binary data would be truncated\); the fill starts from the first finding and keeps no resume point this run$' }).Count | Should -Be 1
        # a restart (another set recorded) stopped before its first range: the old mark is gone BEFORE the new record is written
        $stop = & $mk (Get-SIDataContextLeftOutPrint -Reports @(1, 2)) -StopAtFirstRange
        $null = Invoke-SIDataViewContext -Invoke $stop.Seam -List $list -Log { param($l, $m) } -TargetMs 100000
        $stop.State.Fills[0] | Should -Match '^0-'
        $iClear = $stop.State.Calls.IndexOf('clear mark'); $iRec = $stop.State.Calls.IndexOf('write record')
        $iClear | Should -BeGreaterOrEqual 0 -Because 'RED on 31139e748: the old mark stayed beside the new record'
        $iClear | Should -BeLessThan $iRec -Because 'the old mark goes first'
        @($stop.State.Calls | Where-Object { $_ -eq 'write mark' }).Count | Should -Be 0 -Because 'stopped before its first range: no mark of its own yet'
    }
    It 'the data sync: a collection whose early fill is not used says so in one line (a quick build; no report filled)' {
        $script:VcSrc | Should -Match ([regex]::Escape('the reports filled as each was complete are not used: this run fills only the findings that changed ({1} build)'))
        $script:VcSrc | Should -Match ([regex]::Escape('no report was filled as it was complete: {1}; every finding is filled here'))
        $script:VcSrc | Should -Match ([regex]::Escape('if (@($eiv.Intervals).Count -eq 0 -and @($eiv.Rejected).Count -eq 0)'))
    }
}
