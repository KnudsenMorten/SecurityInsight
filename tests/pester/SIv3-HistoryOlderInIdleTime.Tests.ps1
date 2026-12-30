#Requires -Version 7.0
<#
    THE NEWEST COLLECTION'S HISTORY IN THE RUN, THE OLDER ONES IN IDLE TIME (speed lane D2) -- engine\pro-data\_shared\SI-DataHistory.ps1
    Invoke-SIDataHistory -Part newest (the data sync, when the history leaves by partition) and the idle window's -OutsideRun loop.

    What these tests keep true (prio 1: only the time changes, never a row):
      * the data sync passes -Part newest only when the history leaves by partition (the idle window then runs the migration);
      * REAL SQL, two databases seeded the same: three collections written and verified, then the OLDEST TWO and the THIRD rewritten
        (their marks moved) and a FOURTH collection added. Database A runs the step as before (-Part all); database B runs
        -Part newest: the newest collection and its change-set pair are written, compared and checked in the run, the two older
        ones are left (read from their stored rows: not current, never served), and the pair whose own pair was left gets no
        change-set check against a stale pair. Then B's idle window (-OutsideRun) is STOPPED mid-way and RESUMED, and the next
        data sync makes the checks that waited. The END STATE of B equals A's: every collection's FindingAt equals its stored rows
        (every column), the members (every column but the state's id, by the state's hash), the states (every column but their
        ids and home collection), the change sets, the history rows and every check's outcome -- and no member is lost or
        written twice (one member per finding, every finding a member).
    Runs on the Azure test runner (TEST_SQL_*: _SITestSql.ps1); without SQL only the offline part runs.
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:HasSql = [bool]($env:SI_TEST_LOCALSQL)
}

BeforeAll {
    # moved on purpose 2026-12-01 (3.1.66): owner 'i propose these chk go out' -- no run makes the checks from the change set any more;
    # this suite proves them ON DEMAND (Invoke-SIDataHistory -ChangeSetChecks), as every run made them before
    $script:SIChkDefaults = $global:PSDefaultParameterValues.Clone(); $global:PSDefaultParameterValues['Invoke-SIDataHistory:ChangeSetChecks'] = $true
    # the cases prove the full compare path (SI_Data_OneModel off), as SIv3-FindingHistory does
    $script:OneModelBefore = $global:SI_Data_OneModel; $global:SI_Data_OneModel = 'off'
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:Root 'engine\_shared\SI-KqlError.ps1')
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataKql.ps1')
    . (Join-Path $script:Root 'engine\_shared\SI-SchemaGate.ps1')
    . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataModel.ps1')
    . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataSql.ps1')
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataViewContext.ps1')
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataChanges.ps1')
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataChangedSet.ps1')
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataSummaryGroups.ps1')
    . (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataHistory.ps1')
    $script:Schema = [IO.File]::ReadAllText((Join-Path $script:Root 'sql\si-data-schema.sql'))
    $script:Quiet = { param($l, $m) }
}
AfterAll { $global:SI_Data_OneModel = $script:OneModelBefore; $global:PSDefaultParameterValues = $script:SIChkDefaults }

Describe 'offline: the data sync''s choice and the statements' -Tag 'database' {
    It 'the data sync passes -Part newest when the history leaves by partition -- and, 3.1.66 S0-6, whenever the run builds the newest collection only (the data sync''s idle mode writes the older ones)' {
        $sync = Get-Content -Raw (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataSync.ps1')
        $sync | Should -Match ([regex]::Escape("`$histPart = 'all'"))
        $sync | Should -Match ([regex]::Escape("if (Test-SIDataHistoryOnPartitions -Invoke `$Invoke) { `$histPart = 'newest' }"))
        $sync | Should -Match ([regex]::Escape("if (`$siOlderInIdle -and (Get-Command -Name Invoke-SIDataHistory).Parameters.ContainsKey('Part')) { `$histPart = 'newest' }"))
        (Get-Content -Raw (Join-Path $script:Root 'engine\pro-data\_shared\SI-DataSyncIdle.ps1')) | Should -Not -Match 'Invoke-SIDataHistory[^\r\n]*-Part' -Because 'the idle mode''s loop is the full one, -OutsideRun'
        $sync | Should -Match ([regex]::Escape("-OneModel `$histOne -Part `$histPart"))
        # the idle window's loop is the full one (it never passes -Part)
        (Get-Content -Raw (Join-Path $script:Root 'engine\pro-settings\SI-ProPartitionMove.ps1')) | Should -Not -Match 'Invoke-SIDataHistory[^\r\n]*-Part'
    }
    It 'the newest collection and its pair are What changed''s own pair (the same statement)' {
        (Get-SIDataHistoryNewestPairSql) | Should -Match ([regex]::Escape((Get-SIDataChangePrevSql -Of 'n')))
        (Get-SIDataHistoryPairSql) | Should -Match ([regex]::Escape((Get-SIDataChangePrevSql -Of 'b')))
        (Get-SIDataHistoryNewestPairSql) | Should -Match ([regex]::Escape("c.Kind = N'Detailed' AND c.Status = N'Complete' AND c.RetiredAt IS NULL ORDER BY c.CollectionTime DESC, c.CollectionId DESC"))
    }
}

Describe 'REAL SQL: the newest collection in the run, the older ones in idle time -- the same end state as before' -Skip:(-not $script:HasSql) {
    BeforeAll {
        $script:Dbs = New-Object System.Collections.Generic.List[string]
        function script:New-TestDb([string]$Collation) {
            $name = 'si_test_hist_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
            $m = New-Object System.Data.SqlClient.SqlConnection "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30"
            $m.Open(); try { $c = $m.CreateCommand(); $c.CommandText = "CREATE DATABASE [$name]" + $(if ($Collation) { " COLLATE $Collation" } else { '' }); $c.CommandTimeout = 300; [void]$c.ExecuteNonQuery() } finally { $m.Dispose() }
            $script:Dbs.Add($name)
            $cn = New-Object System.Data.SqlClient.SqlConnection ("Server=$($env:SI_TEST_LOCALSQL);Database=$name;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false")
            $cn.Open()
            $seam = {
                param($Sql, $Params, $Mode)
                $c = $cn.CreateCommand(); $c.CommandText = $Sql; $c.CommandTimeout = 600
                if ($Params) { foreach ($k in $Params.Keys) { [void]$c.Parameters.AddWithValue('@' + $k, $(if ($null -eq $Params[$k]) { [System.DBNull]::Value } else { $Params[$k] })) } }
                switch ($Mode) {
                    { $_ -in 'reader', 'rows' } { $rd = $c.ExecuteReader(); $out = New-Object System.Collections.Generic.List[object]; while ($rd.Read()) { $h = @{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $rd.GetValue($i) }; $out.Add($h) }; $rd.Close(); , $out.ToArray() }
                    'scalar' { $c.ExecuteScalar() }
                    default { [void]$c.ExecuteNonQuery() }
                }
            }.GetNewClosure()
            [pscustomobject]@{ Name = $name; Cn = $cn; Seam = $seam }
        }
        # three collections of the same estate: c1 -> c2 (changed fields, gone, new, exemption moved) -> c3 (a finding gone in
        # c2 comes BACK, unchanged = a reopen); every document carries the run's own time (strings) and _BilledSize (a number);
        # some rows are exact duplicates, one document names a key twice, one is not JSON, one is NULL; the importance rank
        # differs per run
        $script:Seed = @'
DECLARE @t DATETIME2(3) = CONVERT(datetime2(3), @When);
INSERT sidata.Collection (CollectionTime, Kind, Status, DerivedAt, ViewsReadyAt, ExemptedDerivedAt, ContextAt) VALUES (@t, 'Detailed', 'Complete', DATEADD(minute, -30, SYSUTCDATETIME()), DATEADD(minute, -30, SYSUTCDATETIME()), DATEADD(minute, -30, SYSUTCDATETIME()), DATEADD(minute, -30, SYSUTCDATETIME()));
DECLARE @cid INT = SCOPE_IDENTITY(), @s INT = CONVERT(int, @Side);
;WITH n AS (SELECT TOP (420) ROW_NUMBER() OVER (ORDER BY (SELECT 1)) AS i FROM sys.all_objects a CROSS JOIN sys.all_objects b)
INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, SecurityDomain, ConfigurationId, Cve, Title, Severity, Tier, RiskScore, RiskScoreWeighted, RiskRating, ExemptionId, DetailJson, RaSeq, ImportanceRank)
SELECT @cid,
       CASE WHEN i % 53 = 0 THEN NULL ELSE CONCAT(N'ci-', i % 41) END, CONCAT(N'host', i % 41), CONCAT(N'Report_', i % 3), N'Endpoint',
       CONCAT(N'cfg.', i % 150), CASE WHEN i % 2 = 0 THEN CONCAT(N'CVE-2026-', 1000 + (i % 150)) END, CONCAT(N'Title ', i % 150),
       CHOOSE(((i + CASE WHEN @s >= 1 AND i % 11 = 0 THEN 1 ELSE 0 END) % 4) + 1, N'Very High', N'High', N'Medium', N'Low'),
       CASE WHEN i % 17 = 0 THEN NULL ELSE i % 4 END,
       (i % 60) * 1.25 + CASE WHEN @s >= 1 AND i % 7 = 1 THEN 0.5 ELSE 0 END, (i % 60) * 1.5,
       CHOOSE((i % 4) + 1, N'Critical', N'High', N'Moderate', N'Low'),
       CASE WHEN i % 9 = 4 OR (@s >= 1 AND i % 13 = 6) THEN 100 + i % 3 END,
       CASE WHEN i % 61 = 0 THEN NULL
            WHEN i % 67 = 0 THEN N'not a json document'
            WHEN i % 71 = 0 THEN CONCAT(N'{"CollectionTime":"', CONVERT(nvarchar(30), @t, 126), N'","dup":1,"dup":2}')
            ELSE CONCAT(N'{"CollectionTime":"', CONVERT(nvarchar(30), @t, 126), N'","TimeGenerated":"', CONVERT(nvarchar(30), DATEADD(second, i, @t), 126), N'Z",',
                        N'"_BilledSize":', 300 + i + @s, N',"si_component":"Comp', i % 5, N'","si_note":"', CASE WHEN @s >= 1 AND i % 10 = 0 THEN N'moved' ELSE N'same' END, N' \/ text"}') END,
       i, 1000 - i + @s * 7
FROM n
WHERE NOT (@s = 1 AND i % 19 = 0)          -- gone in c2 ...
  AND NOT (@s = 2 AND i % 19 = 0 AND i % 38 = 0)   -- ... half of them back in c3 (a reopen), half stay gone
  AND NOT (@s >= 1 AND i % 23 = 0);         -- gone for good
-- exact duplicates (same content, two rows) and new findings in c2 / c3
INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, SecurityDomain, ConfigurationId, Cve, Title, Severity, Tier, RiskScore, RiskScoreWeighted, RiskRating, ExemptionId, DetailJson, RaSeq, ImportanceRank)
SELECT @cid, AssetKey, AssetName, ReportName, SecurityDomain, ConfigurationId, Cve, Title, Severity, Tier, RiskScore, RiskScoreWeighted, RiskRating, ExemptionId, DetailJson, RaSeq, ImportanceRank
FROM sidata.Finding WHERE CollectionId = @cid AND RaSeq % 29 = 3;
-- CIs whose findings never change (their What changed rows come from the members): the same rows in every collection
;WITH n AS (SELECT TOP (30) ROW_NUMBER() OVER (ORDER BY (SELECT 1)) AS i FROM sys.all_objects)
INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, SecurityDomain, ConfigurationId, Cve, Title, Severity, Tier, RiskScore, RiskScoreWeighted, RiskRating, DetailJson, RaSeq, ImportanceRank)
SELECT @cid, CONCAT(N'stable-', i % 6), CONCAT(N'steady', i % 6), N'Report_1', N'Endpoint', CONCAT(N'cfg.s', i), NULL, CONCAT(N'Steady ', i), N'Low', 2, i * 0.3, i * 0.4, N'Low',
       CONCAT(N'{"CollectionTime":"', CONVERT(nvarchar(30), @t, 126), N'","si_component":"Steady"}'), 9000 + i, 9000 + i
FROM n;
IF @s >= 1
INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, SecurityDomain, ConfigurationId, Cve, Title, Severity, Tier, RiskScore, RiskScoreWeighted, RiskRating, DetailJson, RaSeq)
SELECT TOP (15 * @s) @cid, CONCAT(N'ci-', o.object_id % 41), CONCAT(N'host', o.object_id % 41), N'Report_0', N'Endpoint', CONCAT(N'new.', ROW_NUMBER() OVER (ORDER BY o.object_id)), NULL, N'A new one', N'High', 1, 40, 41, N'High',
       CONCAT(N'{"CollectionTime":"', CONVERT(nvarchar(30), @t, 126), N'","si_component":"New"}'), 5000 + ROW_NUMBER() OVER (ORDER BY o.object_id)
FROM sys.all_objects AS o;
SELECT @cid;
'@
        function script:New-Estate([switch]$Changes, [string]$Collation) {
            $db = New-TestDb $Collation
            & $db.Seam $script:Schema @{} 'nonquery'
            & $db.Seam $script:Schema @{} 'nonquery'      # applied twice: the second apply is a no-op (FindingAt made again)
            $c = @()
            foreach ($k in 0, 1, 2) { $c += [long](& $db.Seam $script:Seed @{ When = ('2026-11-{0:00}T03:00:00' -f (20 + $k)); Side = [string]$k } 'scalar') }
            if ($Changes) { $null = Invoke-SIDataChanges -Invoke $db.Seam -Log $script:Quiet -BudgetSeconds 100000; $null = Invoke-SIDataSummaryGroups -Invoke $db.Seam -Log $script:Quiet -BudgetSeconds 100000 -Keep 5 }
            [pscustomobject]@{ Db = $db; C = $c }
        }
        # this test's OWN compare (independent of the product's hash): every column of every row as JSON, sorted
        function script:Get-Rows($Db, [string]$From) {
            $rows = @(& $Db.Seam ("SELECT (SELECT x.* FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) AS J FROM ({0}) AS x" -f $From) @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [string]$_['J'] })
            [Array]::Sort($rows, [StringComparer]::Ordinal); , $rows
        }
        function script:Assert-Same($Db, [long]$Cid, [string]$Why) {
            $a = Get-Rows $Db "SELECT * FROM sidata.Finding WHERE CollectionId = $Cid"
            $b = Get-Rows $Db "SELECT * FROM sidata.FindingAt($Cid)"
            $b.Count | Should -Be $a.Count -Because "$Why (rows)"
            $first = $null; for ($i = 0; $i -lt $a.Count; $i++) { if ($a[$i] -cne $b[$i]) { $first = "row $i`n stored : $($a[$i])`n history: $($b[$i])"; break } }
            $first | Should -BeNullOrEmpty -Because $Why
        }
        # THE END STATE of a database's history, as sorted text lines -- every column that does not name an internal id or a moment:
        # members by their state's hash (StateId is a number the order of writing gives), states without their ids and home
        # collection (the collection that happened to write a state first), the change sets by state hash, the history rows, and
        # the newest outcome of every check
        function script:Get-HistoryEnd($Db) {
            $colsOf = { param($t, [string[]]$skip) @(& $Db.Seam "SELECT c.name AS N FROM sys.columns AS c WHERE c.object_id = OBJECT_ID(N'$t') ORDER BY c.column_id" @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [string]$_['N'] } | Where-Object { $_ -notin $skip }) }
            $mc = (& $colsOf 'sidata.FindingStateMember' @('StateId', 'CreatedAt') | ForEach-Object { "m.[$_]" }) -join ', '
            # (FirstCollectionId / LastCollectionId are the write's bookkeeping: they only widen, and whether a state survived a
            # rewrite or was made again depends on the order collections are written in -- already so today when a run's budget or
            # the idle window writes an older collection after a newer one. Their RULE is checked below on both sides instead:
            # every member's collection lies within First..Last of its state.)
            $sc = (& $colsOf 'sidata.FindingState' @('StateId', 'HomeCollectionId', 'CreatedAt', 'FirstCollectionId', 'LastCollectionId') | ForEach-Object { "s.[$_]" }) -join ', '
            $out = New-Object System.Collections.Generic.List[string]
            $q = @(
                "SELECT CONCAT(N'member|', CONVERT(varchar(64), s.StateHash, 2), N'|', (SELECT $mc FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES)) AS J FROM sidata.FindingStateMember AS m JOIN sidata.FindingState AS s ON s.StateId = m.StateId",
                "SELECT CONCAT(N'state|', (SELECT $sc FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES)) AS J FROM sidata.FindingState AS s",
                "SELECT CONCAT(N'delta|', d.CollectionId, N'|', d.PrevCollectionId, N'|', ISNULL(CONVERT(varchar(64), s.StateHash, 2), N'?'), N'|', CONVERT(varchar(64), d.KeyHash, 2), N'|', d.NPrev, N'|', d.NNow) AS J FROM sidata.FindingStateDelta AS d LEFT JOIN sidata.FindingState AS s ON s.StateId = d.StateId",
                "SELECT CONCAT(N'run|', (SELECT h.CollectionId, h.State, h.UptoFindingId, h.Members, h.PrevCollectionId, h.Opened, h.Closed, h.ColumnSet, h.Differences, h.VerifyRows, h.VerifyDiff, h.SumStored, h.SumHistory FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES)) AS J FROM sidata.HistoryRun AS h",
                "SELECT CONCAT(N'check|', x.CollectionId, N'|', x.Reader, N'|', x.Outcome, N'|', x.Differences, N'|', x.[Rows]) AS J FROM (SELECT q.*, ROW_NUMBER() OVER (PARTITION BY q.CollectionId, q.Reader ORDER BY q.HistoryCompareId DESC) AS Rn FROM sidata.HistoryCompare AS q) AS x WHERE x.Rn = 1"
            )
            foreach ($s in $q) { foreach ($r in @(& $Db.Seam $s @{} 'reader' | ForEach-Object { $_ })) { $out.Add([string]$r['J']) } }
            $a = $out.ToArray(); [Array]::Sort($a, [StringComparer]::Ordinal); , $a
        }
        function script:Compare-Lines([string[]]$A, [string[]]$B) {
            $d = @(Compare-Object -ReferenceObject @($A) -DifferenceObject @($B) -CaseSensitive | Select-Object -First 8 | ForEach-Object { '{0} {1}' -f $_.SideIndicator, $_.InputObject })
            , $d
        }
        # each collection's history is CURRENT (written / verified for the marks it has now): the step's own pending list
        function script:Get-Current($Db) {
            $have = Get-SIDataHistoryStampColumns -Invoke $Db.Seam
            $cs = (Read-SIDataHistoryColumns -Invoke $Db.Seam).Set
            $o = [ordered]@{}
            foreach ($p in @(& $Db.Seam (Get-SIDataHistoryPendingSql -Have $have) @{} 'reader' | ForEach-Object { $_ })) {
                $o[[string]$p['CollectionId']] = ([string]$p['State'] -in 'written', 'verified') -and ((ConvertTo-SIDataHistoryBytes $p['Stamp']) -eq (ConvertTo-SIDataHistoryBytes $p['StampHash'])) -and ([string]$p['ColumnSet'] -eq $cs)
            }
            $o
        }
        function script:Assert-OneMemberEach($Db, [string]$Why) {
            [long](& $Db.Seam 'SELECT COUNT_BIG(*) FROM (SELECT CollectionId, FindingId FROM sidata.FindingStateMember GROUP BY CollectionId, FindingId HAVING COUNT(*) > 1) AS d' @{} 'scalar') | Should -Be 0 -Because "$Why (no finding written twice)"
        }
        # (the marks are DATETIME2(0): a second apart from the builds before and after)
        $script:Rewrite = {
            param($Db, [long]$Cid, [int]$Mod)
            $null = & $Db.Seam "UPDATE sidata.Finding SET Title = Title + N' (fixed text)' WHERE CollectionId = $Cid AND RaSeq % $Mod = 0; UPDATE sidata.Collection SET DerivedAt = SYSUTCDATETIME() WHERE CollectionId = $Cid;" @{} 'nonquery'
        }
        $script:LA = New-Object System.Collections.Generic.List[string]; $script:LB = New-Object System.Collections.Generic.List[string]
        $logA = { param($l, $m) $script:LA.Add("$l $m") }; $logB = { param($l, $m) $script:LB.Add("$l $m") }
        # BOTH: three collections, What changed, written and verified as before
        $script:A = New-Estate -Changes; $script:B = New-Estate -Changes
        foreach ($e in $script:A, $script:B) {
            $r0 = Invoke-SIDataHistory -Invoke $e.Db.Seam -Mode 'on' -Log $script:Quiet -FirstSize 37 -Days 0
            if ($r0.Verified -ne 3) { throw ('the first history was not verified: ' + ($r0 | ConvertTo-Json -Depth 3 -Compress)) }
            Write-Host ('  [{0:HH:mm:ss}] idle: {1}' -f [datetime]::UtcNow, 'fixture: a database seeded and its first history verified')
        }
        # BOTH: the oldest two and the third rewritten (their marks move), a fourth collection, What changed built again
        Start-Sleep -Milliseconds 1100
        foreach ($e in $script:A, $script:B) {
            & $script:Rewrite $e.Db $e.C[0] 5; & $script:Rewrite $e.Db $e.C[1] 6; & $script:Rewrite $e.Db $e.C[2] 7
            $e.C += [long](& $e.Db.Seam $script:Seed @{ When = '2026-11-23T03:00:00'; Side = '3' } 'scalar')
        }
        Start-Sleep -Milliseconds 1100
        foreach ($e in $script:A, $script:B) {
            $null = Invoke-SIDataChanges -Invoke $e.Db.Seam -Log $script:Quiet -BudgetSeconds 100000
            $null = Invoke-SIDataSummaryGroups -Invoke $e.Db.Seam -Log $script:Quiet -BudgetSeconds 100000 -Keep 5
        }
        # A: the step as before. B: the data sync with -Part newest
        $script:RA1 = Invoke-SIDataHistory -Invoke $script:A.Db.Seam -Mode 'on' -Log $logA -FirstSize 37 -Days 0 -Part all
        $script:RB1 = Invoke-SIDataHistory -Invoke $script:B.Db.Seam -Mode 'on' -Log $logB -FirstSize 37 -Days 0 -Part newest
        Write-Host ('  [{0:HH:mm:ss}] idle: {1}' -f [datetime]::UtcNow, 'fixture: both runs ended')
        $script:CurB1 = Get-Current $script:B.Db
    }
    AfterAll {
        foreach ($s in @($script:A, $script:B)) { if ($s) { try { $s.Db.Cn.Dispose() } catch { } } }
        [System.Data.SqlClient.SqlConnection]::ClearAllPools()
        foreach ($name in $script:Dbs) {
            try {
                $m = New-Object System.Data.SqlClient.SqlConnection "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30"
                $m.Open(); try { $c = $m.CreateCommand(); $c.CommandTimeout = 300; $c.CommandText = "ALTER DATABASE [$name] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$name]"; [void]$c.ExecuteNonQuery() } finally { $m.Dispose() }
            } catch { }
        }
    }
    It 'control: the two databases hold the same stored rows (the same seeds, the same rewrites)' {
        foreach ($i in 0..3) {
            $a = Get-Rows $script:A.Db "SELECT * FROM sidata.Finding WHERE CollectionId = $($script:A.C[$i])"
            $b = Get-Rows $script:B.Db "SELECT * FROM sidata.Finding WHERE CollectionId = $($script:B.C[$i])"
            $script:A.C[$i] | Should -Be $script:B.C[$i]
            $b.Count | Should -Be $a.Count
            (Compare-Lines $a $b).Count | Should -Be 0 -Because "collection $i"
        }
    }
    It 'as before (-Part all): every collection written again and verified in the run' {
        $script:RA1.Status | Should -Be 'ok' -Because ($script:LA -join "`n")
        $script:RA1.Written | Should -Be 4 -Because ($script:LA -join "`n")
        $script:RA1.Differences | Should -Be 0 -Because ($script:LA -join "`n")
        $script:RA1.Deferred | Should -Be 0
    }
    It '-Part newest: 3.1.67 HIST-NEWEST-1 -- ONLY the newest collection is written and verified in the run; its pair and the two older ones are left to idle time (not current: never served)' {
        $why = ($script:LB -join "`n")
        $script:RB1.Status | Should -Be 'ok' -Because $why
        $script:RB1.Written | Should -Be 1 -Because $why
        $script:RB1.Verified | Should -Be 1 -Because $why
        $script:RB1.Differences | Should -Be 0 -Because $why
        $script:RB1.Deferred | Should -Be 3 -Because $why
        $c = $script:B.C
        $script:CurB1[[string]$c[3]] | Should -BeTrue -Because 'the newest collection is complete in the run'
        foreach ($i in 0, 1, 2) { $script:CurB1[[string]$c[$i]] | Should -BeFalse -Because "collection $i is never written in the run" }
        Assert-Same $script:B.Db $c[3] 'the newest collection after the run'
        $why | Should -Match '3 older collection\(s\) are written and compared in idle time'
        # the newest one's pair was left: its change-set checks wait -- never made against a pair that is not current
        $why | Should -Match 'the checks from the change set follow in a later data sync, once the collection before it is written again in idle time'
        [long](& $script:B.Db.Seam "SELECT COUNT_BIG(*) FROM sidata.HistoryCompare AS q JOIN sidata.HistoryRun AS h ON h.CollectionId = q.CollectionId WHERE q.CollectionId = $($c[3]) AND q.Reader IN (N'changes', N'summary-groups', N'key-figures') AND q.At >= h.VerifiedAt" @{} 'scalar') | Should -Be 0
        # nothing of an older collection was written, compared or checked in the run
        # (their history rows untouched: still the 'verified' of before, stale -- never reset or rewritten)
        foreach ($i in 0, 1, 2) { [string](& $script:B.Db.Seam "SELECT State FROM sidata.HistoryRun WHERE CollectionId = $($c[$i])" @{} 'scalar') | Should -Be 'verified' -Because "collection $i untouched" }
    }
    It 'the idle window STOPPED mid-way and RESUMED writes the older ones: no member lost or written twice, then the next data sync makes the checks that waited -- the END STATE equals the step of before' {
        $db = $script:B.Db
        $k = @{ N = 0 }
        $stop = { $k.N++; if ($k.N -ge 4) { 'the window''s time is used (test)' } else { '' } }.GetNewClosure()
        $lw = New-Object System.Collections.Generic.List[string]
        $w1 = Invoke-SIDataHistory -Invoke $db.Seam -Mode 'on' -Log { param($l, $m) $lw.Add("$l $m") }.GetNewClosure() -OutsideRun -DeadlineUtc ([datetime]::UtcNow.AddMinutes(30)) -ShouldStop $stop -FirstSize 37
        $w1.Status | Should -Be 'progress' -Because ("the window stopped mid-way`n" + ($lw -join "`n"))
        @(& $db.Seam "SELECT State FROM sidata.HistoryRun WHERE CollectionId = $($script:B.C[0])" @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [string]$_['State'] }) | Should -Be @('writing') -Because ($lw -join "`n")
        $part = [long](& $db.Seam "SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId = $($script:B.C[0])" @{} 'scalar')
        $part | Should -BeGreaterThan 0
        $part | Should -BeLessThan ([long](& $db.Seam "SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = $($script:B.C[0])" @{} 'scalar'))
        Assert-OneMemberEach $db 'after the stop'
        $w2 = Invoke-SIDataHistory -Invoke $db.Seam -Mode 'on' -Log { param($l, $m) $lw.Add("$l $m") }.GetNewClosure() -OutsideRun -DeadlineUtc ([datetime]::UtcNow.AddMinutes(30)) -FirstSize 37
        $w2.Status | Should -Be 'ok' -Because ($lw -join "`n")
        $w2.Differences | Should -Be 0
        ($lw -join "`n") | Should -Match 'goes on from where an earlier step stopped'
        Assert-OneMemberEach $db 'after the resume'
        foreach ($i in 0..3) {
            [long](& $db.Seam "SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId = $($script:B.C[$i])" @{} 'scalar') | Should -Be ([long](& $db.Seam "SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = $($script:B.C[$i])" @{} 'scalar')) -Because "every finding of collection $i a member"
        }
        $cur = Get-Current $db
        foreach ($i in 0..3) { $cur[[string]$script:B.C[$i]] | Should -BeTrue -Because "collection $i current after the window" }
        # the next data syncs: B with -Part newest (the checks that waited), A as before -- twice each (nothing moves the second time)
        $lb = New-Object System.Collections.Generic.List[string]
        foreach ($n in 1, 2) {
            $rb = Invoke-SIDataHistory -Invoke $db.Seam -Mode 'on' -Log { param($l, $m) $lb.Add("$l $m") }.GetNewClosure() -FirstSize 37 -Days 0 -Part newest
            $rb.Status | Should -Be 'ok' -Because ($lb -join "`n"); $rb.Differences | Should -Be 0 -Because ($lb -join "`n"); $rb.Written | Should -Be 0
            # 3.1.67 HIST-NEWEST-1: a run never checks an older collection -- the change-set checks of the older ones are ON DEMAND
            # (this suite's -ChangeSetChecks), made here by the step over every collection, as diagnosis does
            $rd = Invoke-SIDataHistory -Invoke $db.Seam -Mode 'on' -Log { param($l, $m) $lb.Add("$l $m") }.GetNewClosure() -FirstSize 37 -Days 0 -Part all
            $rd.Status | Should -Be 'ok' -Because ($lb -join "`n"); $rd.Differences | Should -Be 0 -Because ($lb -join "`n"); $rd.Deferred | Should -Be 0; $rd.Written | Should -Be 0
            $ra = Invoke-SIDataHistory -Invoke $script:A.Db.Seam -Mode 'on' -Log $script:Quiet -FirstSize 37 -Days 0
            $ra.Status | Should -Be 'ok'; $ra.Differences | Should -Be 0; $ra.Written | Should -Be 0
        }
        foreach ($i in 0..3) { Assert-Same $db $script:B.C[$i] "B collection $i at the end"; Assert-Same $script:A.Db $script:A.C[$i] "A collection $i at the end" }
        $orphans = @{}
        foreach ($x in $script:A.Db, $db) {
            [long](& $x.Seam 'SELECT COUNT_BIG(*) FROM sidata.FindingStateMember AS m JOIN sidata.FindingState AS s ON s.StateId = m.StateId WHERE m.CollectionId < s.FirstCollectionId OR m.CollectionId > s.LastCollectionId' @{} 'scalar') | Should -Be 0 -Because 'every member lies within its state''s first..last collection'
            $orphans[$x.Name] = [long](& $x.Seam 'SELECT COUNT_BIG(*) FROM sidata.FindingState AS s WHERE NOT EXISTS (SELECT 1 FROM sidata.FindingStateMember AS m WHERE m.StateId = s.StateId)' @{} 'scalar')
        }
        $orphans[$db.Name] | Should -Be $orphans[$script:A.Db.Name] -Because 'the same states left that no member holds'
        $ea = Get-HistoryEnd $script:A.Db; $eb = Get-HistoryEnd $db
        $ea.Count | Should -BeGreaterThan 100 -Because 'control: the end state is read'
        @($ea | Where-Object { $_ -like 'check|*' }).Count | Should -BeGreaterThan 6 -Because 'control: the checks are read'
        $d = Compare-Lines $ea $eb
        $d.Count | Should -Be 0 -Because ("the end state of the deferred path equals the step of before (first lines that differ):`n" + ($d -join "`n"))
        Write-Host ('[speed-d2] history end state: {0} line(s) equal in both databases ({1} members, {2} states, {3} change-set rows, {4} checks)' -f $ea.Count, @($ea | Where-Object { $_ -like 'member|*' }).Count, @($ea | Where-Object { $_ -like 'state|*' }).Count, @($ea | Where-Object { $_ -like 'delta|*' }).Count, @($ea | Where-Object { $_ -like 'check|*' }).Count)
    }
    It 'IN A RUN (the data sync''s deadline: -Part newest, no -OutsideRun) stopped inside the pair''s write, inside the newest collection''s compare and at a deadline already past: nothing unverified served, the retention runs, a history more than one run behind warns; the next run resumes and the END STATE equals a run never stopped' {
        # four fresh databases at fixture B's point (three collections written and verified, all three rewritten, a fourth added,
        # What changed built again): R is never stopped, P stops inside the pair's write, N inside the newest one's compare, D at
        # a deadline already past
        $es = [ordered]@{}
        foreach ($k in 'R', 'P', 'N', 'D') {
            $es[$k] = New-Estate -Changes
            Write-Host ('  [{0:HH:mm:ss}] idle: in a run: {1} seeded' -f [datetime]::UtcNow, $k)
            $r0 = Invoke-SIDataHistory -Invoke $es[$k].Db.Seam -Mode 'on' -Log $script:Quiet -FirstSize 37 -Days 0
            if ($r0.Verified -ne 3) { throw ('the first history was not verified: ' + ($r0 | ConvertTo-Json -Depth 3 -Compress)) }
        }
        Start-Sleep -Milliseconds 1100
        foreach ($e in $es.Values) {
            & $script:Rewrite $e.Db $e.C[0] 5; & $script:Rewrite $e.Db $e.C[1] 6; & $script:Rewrite $e.Db $e.C[2] 7
            $e.C += [long](& $e.Db.Seam $script:Seed @{ When = '2026-11-23T03:00:00'; Side = '3' } 'scalar')
        }
        Start-Sleep -Milliseconds 1100
        foreach ($e in $es.Values) {
            $null = Invoke-SIDataChanges -Invoke $e.Db.Seam -Log $script:Quiet -BudgetSeconds 100000
            $null = Invoke-SIDataSummaryGroups -Invoke $e.Db.Seam -Log $script:Quiet -BudgetSeconds 100000 -Keep 5
        }
        $pair = $es['R'].C[2]; $newest = $es['R'].C[3]
        foreach ($e in $es.Values) { $e.C[2] | Should -Be $pair; $e.C[3] | Should -Be $newest }
        $idx = [pscustomobject]@{ Known = $true; Missing = @() }
        $logs = @{}; foreach ($k in $es.Keys) { $logs[$k] = New-Object System.Collections.Generic.List[string] }
        $logOf = { param($list) { param($l, $m) $list.Add("$l $m") }.GetNewClosure() }
        $stateOf = { param($e, [long]$c) [string](& $e.Db.Seam "SELECT State FROM sidata.HistoryRun WHERE CollectionId = $c" @{} 'scalar') }
        # the history SERVES a collection (sidata.FindingHistoryServes: compared the same, verified, its marks unmoved -- what every
        # reader asks before it reads a collection from its history; the newest one is still read from its rows while it is the
        # working set) -- and, for one it does not serve, every reader reads the stored rows (sidata.FindingSourceOf = 0)
        $fromHistory = { param($e, [long]$c)
            $s = [int](& $e.Db.Seam "SELECT COUNT(*) FROM sidata.FindingHistoryServes($c)" @{} 'scalar')
            if ($s -eq 0) { [int](& $e.Db.Seam "SELECT CONVERT(int, FromHistory) FROM sidata.FindingSourceOf($c)" @{} 'scalar') | Should -Be 0 -Because "collection $c is not served from its history" }
            $s
        }
        $members = { param($e, [long]$c) [long](& $e.Db.Seam "SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId = $c" @{} 'scalar') }
        $findings = { param($e, [long]$c) [long](& $e.Db.Seam "SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = $c" @{} 'scalar') }

        Write-Host ('  [{0:HH:mm:ss}] idle: {1}' -f [datetime]::UtcNow, 'in a run: R, P, N, D seeded and their first history verified')
        # ---- run 1: R never stopped; P after two ranges of the pair's write; N once the newest one's compare has a mark; D past its deadline
        $far = [datetime]::UtcNow.AddHours(2)
        $r1 = @{}
        $r1['R'] = Invoke-SIDataHistory -Invoke $es['R'].Db.Seam -Mode 'on' -Log (& $logOf $logs['R']) -FirstSize 37 -Days 0 -Part newest -DeadlineUtc $far
        Write-Host ('  [{0:HH:mm:ss}] idle: {1}' -f [datetime]::UtcNow, 'in a run: R ran (never stopped)')
        $kp = @{ N = 0 }
        $stopP = { $kp.N++; if ($kp.N -ge 3) { 'the test stops it' } else { '' } }.GetNewClosure()
        $r1['P'] = Invoke-SIDataHistory -Invoke $es['P'].Db.Seam -Mode 'on' -Log (& $logOf $logs['P']) -FirstSize 37 -Days 0 -Part newest -DeadlineUtc $far -ShouldStop $stopP
        $seamN = $es['N'].Db.Seam
        $stopN = { $u = & $seamN "SELECT VerifyUpto FROM sidata.HistoryRun WHERE CollectionId = $newest" @{} 'scalar'; if ($null -ne $u -and -not ($u -is [System.DBNull])) { 'the test stops it' } else { '' } }.GetNewClosure()
        $r1['N'] = Invoke-SIDataHistory -Invoke $es['N'].Db.Seam -Mode 'on' -Log (& $logOf $logs['N']) -FirstSize 37 -Days 0 -Part newest -DeadlineUtc $far -ShouldStop $stopN
        Write-Host ('  [{0:HH:mm:ss}] idle: {1}' -f [datetime]::UtcNow, 'in a run: P and N stopped')
        $r1['D'] = Invoke-SIDataHistory -Invoke $es['D'].Db.Seam -Mode 'on' -Log (& $logOf $logs['D']) -FirstSize 37 -Days 0 -Part newest -DeadlineUtc ([datetime]::UtcNow.AddSeconds(-1))
        $sv1 = @{}; foreach ($k in $es.Keys) { $sv1[$k] = Invoke-SIDataHistoryServe -Invoke $es[$k].Db.Seam -Mode 'on' -Log (& $logOf $logs[$k]) -Indexes $idx }

        $why = { param($k) "$k`n" + ($logs[$k] -join "`n") }
        # control: R as before -- both done in the run, no warning
        $r1['R'].Status | Should -Be 'ok' -Because (& $why 'R')
        $r1['R'].Verified | Should -Be 1 -Because ("3.1.67 HIST-NEWEST-1: the newest collection only`n" + (& $why 'R'))
        $r1['R'].Behind | Should -BeNullOrEmpty
        @(Get-SIDataHistoryWarningText -Result $r1['R']).Count | Should -Be 0
        (& $fromHistory $es['R'] $newest) | Should -Be 1 -Because ("control: a verified collection IS served from its history once its readers compared the same`n" + (& $why 'R'))
        foreach ($k in 'P', 'N', 'D') {
            $e = $es[$k]; $r = $r1[$k]; $t = & $why $k
            $r.Status | Should -Be 'progress' -Because $t
            $r.Error | Should -BeNullOrEmpty -Because $t
            $sv1[$k].Status | Should -Not -Be 'failed' -Because $t
            Assert-OneMemberEach $e.Db "$k after the stop"
            # the retention ran, without error
            ($logs[$k] -join "`n") | Should -Not -Match 'retention was not done' -Because $t
            # an in-run stop speaks of the run, never of a migration or a window
            ($logs[$k] -join "`n") | Should -Not -Match 'migration --|next window' -Because $t
            ($logs[$k] -join "`n") | Should -Match 'stopped \([^)]+\); it is read from its stored rows until it goes on from there, in idle time or on the next run' -Because $t
            # the newest collection is not verified in any of them, so it is never read from its history: the readers read the stored rows
            (& $stateOf $e $newest) | Should -Not -Be 'verified' -Because $t
            (& $fromHistory $e $newest) | Should -Be 0 -Because $t
            @($sv1[$k].Served) | Should -Not -Contain $newest
        }
        # 3.1.67 HIST-NEWEST-1: the run writes the NEWEST collection only -- the pair is never written in a run (P and D stop inside
        # the newest one's write), so no stop can leave an older collection behind: never the "more than one run behind" warning
        foreach ($k in 'P', 'D') {
            (& $stateOf $es[$k] $pair) | Should -Be 'verified' -Because ("the pair is untouched in the run`n" + (& $why $k))
            (& $stateOf $es[$k] $newest) | Should -Be 'writing' -Because (& $why $k)
            $r1[$k].Behind | Should -BeNullOrEmpty -Because (& $why $k)
            ($logs[$k] -join "`n") | Should -Not -Match 'more than one run behind'
        }
        # P: stopped inside the newest one's write -- 'writing' at its mark, part of its members
        (& $members $es['P'] $newest) | Should -BeGreaterThan 0
        (& $members $es['P'] $newest) | Should -BeLessThan (& $findings $es['P'] $newest)
        # D: past its deadline -- stopped before the newest one's first range, in the run's own words
        (& $members $es['D'] $newest) | Should -Be 0
        ($logs['D'] -join "`n") | Should -Match 'stopped \(this run''s time for the finding history is used\)'
        # N: the pair done, the newest one 'written' with the compare's mark kept -- only one run behind: no warning
        (& $stateOf $es['N'] $pair) | Should -Be 'verified' -Because (& $why 'N')
        (& $stateOf $es['N'] $newest) | Should -Be 'written' -Because (& $why 'N')
        $mark = & $es['N'].Db.Seam "SELECT VerifyUpto FROM sidata.HistoryRun WHERE CollectionId = $newest" @{} 'scalar'
        ($null -ne $mark -and -not ($mark -is [System.DBNull])) | Should -BeTrue -Because 'the compare keeps where it was cut'
        [long](& $es['N'].Db.Seam "SELECT COUNT_BIG(*) FROM sidata.HistoryCompare WHERE CollectionId = $newest AND Reader = N'collection (reconciled)'" <# moved on purpose 2026-12-01 (3.1.66): owner 'history only, warehouse style' -- reconciliation per load, the full compare on demand #> @{} 'scalar') | Should -Be 0 -Because 'a cut compare records no outcome'
        $r1['N'].Behind | Should -BeNullOrEmpty
        @(Get-SIDataHistoryWarningText -Result $r1['N']).Count | Should -Be 0
        ($logs['N'] -join "`n") | Should -Not -Match 'more than one run behind'

        # ---- run 2 (the next data sync), never stopped -- R too, so every database ran the same steps
        foreach ($k in $es.Keys) { $logs[$k].Clear() }
        $r2 = @{}
        foreach ($k in $es.Keys) {
            $r2[$k] = Invoke-SIDataHistory -Invoke $es[$k].Db.Seam -Mode 'on' -Log (& $logOf $logs[$k]) -FirstSize 37 -Days 0 -Part newest -DeadlineUtc ([datetime]::UtcNow.AddHours(2))
            $null = Invoke-SIDataHistoryServe -Invoke $es[$k].Db.Seam -Mode 'on' -Log (& $logOf $logs[$k]) -Indexes $idx
            Write-Host ('  [{0:HH:mm:ss}] idle: {1}' -f [datetime]::UtcNow, ("in a run: {0}: the next run ended" -f $k))
        }
        foreach ($k in 'P', 'D') { ($logs[$k] -join "`n") | Should -Match 'the collection of 2026-11-23 03:00 UTC: its history goes on from where an earlier step stopped' -Because (& $why $k) }
        # N: the compare went on from its mark -- one outcome, over every finding
        [long](& $es['N'].Db.Seam "SELECT COUNT_BIG(*) FROM sidata.HistoryCompare WHERE CollectionId = $newest AND Reader = N'collection (reconciled)'" <# moved on purpose 2026-12-01 (3.1.66): owner 'history only, warehouse style' -- reconciliation per load, the full compare on demand #> @{} 'scalar') | Should -Be 1
        [long](& $es['N'].Db.Seam "SELECT VerifyRows FROM sidata.HistoryRun WHERE CollectionId = $newest" @{} 'scalar') | Should -Be (& $findings $es['N'] $newest)
        $ref = Get-HistoryEnd $es['R'].Db
        $ref.Count | Should -BeGreaterThan 100 -Because 'control: the end state is read'
        foreach ($k in $es.Keys) {
            $e = $es[$k]; $r = $r2[$k]; $t = & $why $k
            $r.Status | Should -Be 'ok' -Because $t
            $r.Differences | Should -Be 0 -Because $t
            $r.Behind | Should -BeNullOrEmpty
            @(Get-SIDataHistoryWarningText -Result $r).Count | Should -Be 0 -Because $t
            Assert-OneMemberEach $e.Db "$k after the resume"
            # (3.1.67 HIST-NEWEST-1: the newest collection only -- the pair is left to idle time, its checks with it)
            foreach ($c in @($newest)) {
                (& $stateOf $e $c) | Should -Be 'verified' -Because $t
                [long](& $e.Db.Seam "SELECT Differences FROM sidata.HistoryRun WHERE CollectionId = $c" @{} 'scalar') | Should -Be 0
                (& $members $e $c) | Should -Be (& $findings $e $c)
                Assert-Same $e.Db $c "$k collection $c after the resume"
            }
            (& $fromHistory $e $newest) | Should -Be 1 -Because $t
            (& $fromHistory $e $pair) | Should -Be 0 -Because "the pair (not current) is never read from its history`n$t"
            if ($k -ne 'R') {
                $d = Compare-Lines $ref (Get-HistoryEnd $e.Db)
                $d.Count | Should -Be 0 -Because ("$k`: the end state after the stop and the resume equals the run never stopped (first lines that differ):`n" + ($d -join "`n"))
            }
        }
    }
    It 'IN A RUN, AT ITS MEASURED PACE (3.1.65): a compare that cannot finish before the deadline stops EARLY, the same way (nothing unverified served, resumed next run, the END STATE of a run never stopped); a compare that can finish is NOT stopped' {
        # three fresh databases at fixture B's point. The newest collection's compare is made SLOW on a test clock (the contract's
        # Clock): every compare range of it costs one second per finding id it covers, nothing else costs time -- so its pace
        # is exactly measurable. S gets a deadline half the time its compare needs: it must stop at its measured pace, long
        # before the deadline. F gets twice the time: never stopped early, done in the run. A (review B MEDIUM-1) runs -Part all
        # (no idle window writes the history: the run is the only writer) with S's deadline: the pace is never asked, it works
        # to the deadline exactly as before. The time target is made tiny for these runs (the contract's TargetMs) so the range
        # size settles at once instead of ramping up (the pace is never judged while the size is still ramping).
        $es = [ordered]@{}
        foreach ($k in 'F', 'S', 'A') {
            $es[$k] = New-Estate -Changes
            $r0 = Invoke-SIDataHistory -Invoke $es[$k].Db.Seam -Mode 'on' -Log $script:Quiet -FirstSize 37 -Days 0
            if ($r0.Verified -ne 3) { throw ('the first history was not verified: ' + ($r0 | ConvertTo-Json -Depth 3 -Compress)) }
            Write-Host ('  [{0:HH:mm:ss}] pace: {1}: the database is seeded and its first history verified' -f [datetime]::UtcNow, $k)
        }
        Start-Sleep -Milliseconds 1100
        foreach ($e in $es.Values) {
            & $script:Rewrite $e.Db $e.C[0] 5; & $script:Rewrite $e.Db $e.C[1] 6; & $script:Rewrite $e.Db $e.C[2] 7
            $e.C += [long](& $e.Db.Seam $script:Seed @{ When = '2026-11-23T03:00:00'; Side = '3' } 'scalar')
        }
        Start-Sleep -Milliseconds 1100
        foreach ($e in $es.Values) {
            $null = Invoke-SIDataChanges -Invoke $e.Db.Seam -Log $script:Quiet -BudgetSeconds 100000
            $null = Invoke-SIDataSummaryGroups -Invoke $e.Db.Seam -Log $script:Quiet -BudgetSeconds 100000 -Keep 5
        }
        $pair = $es['F'].C[2]; $newest = $es['F'].C[3]
        foreach ($e in $es.Values) { $e.C[2] | Should -Be $pair; $e.C[3] | Should -Be $newest }
        $span = [long](& $es['F'].Db.Seam "SELECT MAX(FindingId) - MIN(FindingId) + 1 FROM sidata.Finding WHERE CollectionId = $newest" @{} 'scalar')
        $span | Should -BeGreaterThan 200 -Because 'control: the newest collection needs many compare ranges'
        $lo = [long](& $es['F'].Db.Seam "SELECT MIN(FindingId) FROM sidata.Finding WHERE CollectionId = $newest" @{} 'scalar')
        $idx = [pscustomobject]@{ Known = $true; Missing = @() }
        $logs = @{}; foreach ($k in $es.Keys) { $logs[$k] = New-Object System.Collections.Generic.List[string] }
        $logOf = { param($list) { param($l, $m) $list.Add("$l $m") }.GetNewClosure() }
        $why = { param($k) "$k`n" + ($logs[$k] -join "`n") }
        $stateOf = { param($e, [long]$c) [string](& $e.Db.Seam "SELECT State FROM sidata.HistoryRun WHERE CollectionId = $c" @{} 'scalar') }
        $findings = { param($e, [long]$c) [long](& $e.Db.Seam "SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = $c" @{} 'scalar') }
        $members = { param($e, [long]$c) [long](& $e.Db.Seam "SELECT COUNT_BIG(*) FROM sidata.FindingStateMember WHERE CollectionId = $c" @{} 'scalar') }
        $contract = Get-SIDataHistoryContract
        $clockWas = $contract.Clock; $targetWas = $contract.TargetMs
        $vc = [pscustomobject]@{ T = [datetime]::new(2030, 1, 1, 0, 0, 0, [DateTimeKind]::Utc); Ranges = 0 }
        $t0 = $vc.T
        $r1 = @{}; $r1a = @{}; $sv1 = @{}; $end1 = @{}
        # (the release gate ends a suite silent for 5 minutes: a plain line at every phase and at most every 30 s inside one)
        $say = [pscustomobject]@{ At = [datetime]::UtcNow }
        $tell = { param([string]$m) Write-Host ('  [{0:HH:mm:ss}] pace: {1}' -f [datetime]::UtcNow, $m); $say.At = [datetime]::UtcNow }.GetNewClosure()
        # run 1, the part before the slow compare, at the real clock and the usual time target: everything up to the newest
        # collection's compare (the pair written + compared + checked, the newest written) -- the test stops the step right
        # before the newest one's first compare range. The run's own time and pace are only measured on what follows.
        foreach ($k in 'F', 'S', 'A') {
            $seamK = $es[$k].Db.Seam
            $before = { $s = [string](& $seamK "SELECT State FROM sidata.HistoryRun WHERE CollectionId = $newest" @{} 'scalar'); if ($s -eq 'written') { 'the test goes on with the slow compare' } else { '' } }.GetNewClosure()
            $r1a[$k] = Invoke-SIDataHistory -Invoke $seamK -Mode 'on' -Log (& $logOf $logs[$k]) -FirstSize 37 -Days 0 -Part $(if ($k -eq 'A') { 'all' } else { 'newest' }) -DeadlineUtc ([datetime]::UtcNow.AddHours(2)) -ShouldStop $before
            & $tell ("{0}: written up to the newest collection's compare ({1})" -f $k, $r1a[$k].Status)
            (& $stateOf $es[$k] $newest) | Should -Be 'written' -Because (& $why $k)
            $u = & $seamK "SELECT VerifyUpto FROM sidata.HistoryRun WHERE CollectionId = $newest" @{} 'scalar'
            ($null -eq $u -or $u -is [System.DBNull]) | Should -BeTrue -Because "$k`: the newest collection's compare has not begun"
        }
        # run 1, the newest collection's compare: slow on the test clock, each database with its deadline
        try {
            $contract.Clock = { $vc.T }.GetNewClosure()
            $contract.TargetMs = 1
            foreach ($k in 'F', 'S', 'A') {
                $vc.T = $t0; $vc.Ranges = 0
                $inner = $es[$k].Db.Seam
                # the slow compare: only the newest collection's compare ranges (reader, @After / @Upto) move the test clock
                $slow = {
                    param($Sql, $Params, $Mode)
                    if ($Mode -eq 'reader' -and $Params -and $Params.ContainsKey('After') -and $Params.ContainsKey('Upto') -and [string]$Params['CollectionId'] -eq [string]$newest) {
                        $vc.T = $vc.T.AddSeconds([double]([long]$Params['Upto'] - [long]$Params['After'])); $vc.Ranges++
                        if (([datetime]::UtcNow - $say.At).TotalSeconds -ge 30) { & $tell ('{0} compare range(s) of the newest collection so far' -f $vc.Ranges) }
                    }
                    & $inner $Sql $Params $Mode
                }.GetNewClosure()
                $dl = $(if ($k -eq 'F') { $t0.AddSeconds(2 * $span) } else { $t0.AddSeconds([Math]::Floor($span / 2)) })
                $r1[$k] = Invoke-SIDataHistory -Invoke $slow -Mode 'on' -Log (& $logOf $logs[$k]) -FirstSize 5 -Days 0 -Part $(if ($k -eq 'A') { 'all' } else { 'newest' }) -DeadlineUtc $dl
                $end1[$k] = [pscustomobject]@{ T = $vc.T; Ranges = $vc.Ranges; Deadline = $dl }
                & $tell ("{0}: the slow compare ended ({1}, {2} range(s))" -f $k, $r1[$k].Status, $vc.Ranges)
            }
        } finally { $contract.Clock = $clockWas; $contract.TargetMs = $targetWas }
        $contract.TargetMs | Should -Be $targetWas
        foreach ($k in $es.Keys) { $sv1[$k] = Invoke-SIDataHistoryServe -Invoke $es[$k].Db.Seam -Mode 'on' -Log (& $logOf $logs[$k]) -Indexes $idx }
        $contract.Clock | Should -BeNullOrEmpty -Because 'the test clock is gone again'

        # F: it can finish -- NOT stopped early, verified in the run, inside its deadline
        $r1['F'].Status | Should -Be 'ok' -Because (& $why 'F')
        ($r1a['F'].Verified + $r1['F'].Verified) | Should -Be 1 -Because ("3.1.67 HIST-NEWEST-1: the newest collection only`n" + (& $why 'F'))
        ($logs['F'] -join "`n") | Should -Not -Match 'measured pace' -Because (& $why 'F')
        (& $stateOf $es['F'] $newest) | Should -Be 'verified'
        $end1['F'].T | Should -BeLessOrEqual $end1['F'].Deadline
        $end1['F'].Ranges | Should -BeGreaterThan 3 -Because 'control: the compare ran in many measured ranges'
        # S: stopped at its measured pace, LONG before its deadline, after at least two measured ranges -- in plain words
        $t = & $why 'S'
        $r1['S'].Status | Should -Be 'progress' -Because $t
        $r1['S'].Error | Should -BeNullOrEmpty -Because $t
        $t | Should -Match ([regex]::Escape("stopped (this run's time for the finding history would not be enough at the measured pace); it is read from its stored rows until it goes on from there, in idle time or on the next run"))
        $t | Should -Not -Match 'finding history is used\)' -Because 'stopped by its pace, not at the deadline'
        $end1['S'].T | Should -BeLessThan $end1['S'].Deadline -Because $t
        $end1['S'].Ranges | Should -BeGreaterOrEqual ((Get-SIDataHistoryContract).PaceMeasured + 1) -Because 'never judged before two ranges are measured'
        # the same stop as at the deadline: the pair verified, the newest 'written' with the compare's mark, no outcome recorded,
        # never read from its history (the readers read the stored rows); only one run behind -- no warning
        (& $stateOf $es['S'] $pair) | Should -Be 'verified' -Because $t
        (& $stateOf $es['S'] $newest) | Should -Be 'written' -Because $t
        $mark = & $es['S'].Db.Seam "SELECT VerifyUpto FROM sidata.HistoryRun WHERE CollectionId = $newest" @{} 'scalar'
        ($null -ne $mark -and -not ($mark -is [System.DBNull])) | Should -BeTrue -Because 'the compare keeps where it stopped'
        [long](& $es['S'].Db.Seam "SELECT COUNT_BIG(*) FROM sidata.HistoryCompare WHERE CollectionId = $newest AND Reader = N'collection (reconciled)'" <# moved on purpose 2026-12-01 (3.1.66): owner 'history only, warehouse style' -- reconciliation per load, the full compare on demand #> @{} 'scalar') | Should -Be 0
        [int](& $es['S'].Db.Seam "SELECT COUNT(*) FROM sidata.FindingHistoryServes($newest)" @{} 'scalar') | Should -Be 0
        [int](& $es['S'].Db.Seam "SELECT CONVERT(int, FromHistory) FROM sidata.FindingSourceOf($newest)" @{} 'scalar') | Should -Be 0
        @($sv1['S'].Served) | Should -Not -Contain $newest
        $sv1['S'].Status | Should -Not -Be 'failed' -Because $t
        $r1['S'].Behind | Should -BeNullOrEmpty
        @(Get-SIDataHistoryWarningText -Result $r1['S']).Count | Should -Be 0
        Assert-OneMemberEach $es['S'].Db 'S after the stop'

        # A (-Part all): the same slow compare and the same deadline as S, but the pace is never asked -- it works TO THE
        # DEADLINE as before (3.1.63): stopped at the deadline, in the deadline's words, with at least the deadline's worth of
        # the compare done (one test second per finding id)
        $t = & $why 'A'
        $r1['A'].Status | Should -Be 'progress' -Because $t
        $r1['A'].Error | Should -BeNullOrEmpty -Because $t
        $t | Should -Not -Match 'measured pace' -Because $t
        $t | Should -Match ([regex]::Escape("stopped (this run's time for the finding history is used); it is read from its stored rows until it goes on from there on the next run"))
        $end1['A'].T | Should -BeGreaterOrEqual $end1['A'].Deadline -Because $t
        $end1['A'].Ranges | Should -BeGreaterThan $end1['S'].Ranges -Because 'the run makes the progress of the plain deadline, more than the pace stop'
        $markA = [long](& $es['A'].Db.Seam "SELECT VerifyUpto FROM sidata.HistoryRun WHERE CollectionId = $newest" @{} 'scalar')
        ($markA - ($lo - 1)) | Should -BeGreaterOrEqual ([long][Math]::Floor($span / 2)) -Because $t
        (& $stateOf $es['A'] $newest) | Should -Be 'written' -Because $t
        foreach ($c in $es['A'].C[0..2]) { (& $stateOf $es['A'] $c) | Should -Be 'verified' -Because $t }
        [int](& $es['A'].Db.Seam "SELECT COUNT(*) FROM sidata.FindingHistoryServes($newest)" @{} 'scalar') | Should -Be 0
        $r1['A'].Behind | Should -BeNullOrEmpty
        Assert-OneMemberEach $es['A'].Db 'A after the stop'

        # ---- run 2 (the next data sync, the real clock), all: S and A go on from their marks; S's END STATE equals F's
        foreach ($k in $es.Keys) { $logs[$k].Clear() }
        $r2 = @{}
        foreach ($k in $es.Keys) {
            $r2[$k] = Invoke-SIDataHistory -Invoke $es[$k].Db.Seam -Mode 'on' -Log (& $logOf $logs[$k]) -FirstSize 37 -Days 0 -Part $(if ($k -eq 'A') { 'all' } else { 'newest' }) -DeadlineUtc ([datetime]::UtcNow.AddHours(2))
            $null = Invoke-SIDataHistoryServe -Invoke $es[$k].Db.Seam -Mode 'on' -Log (& $logOf $logs[$k]) -Indexes $idx
            & $tell ("{0}: the next run ended ({1})" -f $k, $r2[$k].Status)
        }
        [long](& $es['S'].Db.Seam "SELECT COUNT_BIG(*) FROM sidata.HistoryCompare WHERE CollectionId = $newest AND Reader = N'collection (reconciled)'" <# moved on purpose 2026-12-01 (3.1.66): owner 'history only, warehouse style' -- reconciliation per load, the full compare on demand #> @{} 'scalar') | Should -Be 1
        [long](& $es['S'].Db.Seam "SELECT VerifyRows FROM sidata.HistoryRun WHERE CollectionId = $newest" @{} 'scalar') | Should -Be (& $findings $es['S'] $newest)
        foreach ($k in $es.Keys) {
            $e = $es[$k]; $r = $r2[$k]; $t = & $why $k
            $r.Status | Should -Be 'ok' -Because $t
            $r.Differences | Should -Be 0 -Because $t
            ($logs[$k] -join "`n") | Should -Not -Match 'measured pace' -Because $t
            Assert-OneMemberEach $e.Db "$k after the resume"
            # (3.1.67 HIST-NEWEST-1: -Part newest writes the newest collection only; -Part all every one, its checks too)
            foreach ($c in $(if ($k -eq 'A') { @($pair, $newest) } else { @($newest) })) {
                (& $stateOf $e $c) | Should -Be 'verified' -Because $t
                (& $members $e $c) | Should -Be (& $findings $e $c)
                Assert-Same $e.Db $c "$k collection $c after the resume"
            }
            [int](& $e.Db.Seam "SELECT COUNT(*) FROM sidata.FindingHistoryServes($newest)" @{} 'scalar') | Should -Be 1 -Because $t
            if ($k -eq 'A') { foreach ($rd in 'changes', 'summary-groups') { [string](& $e.Db.Seam "SELECT TOP (1) Outcome FROM sidata.HistoryCompare WHERE CollectionId = $newest AND Reader = N'$rd' ORDER BY HistoryCompareId DESC" @{} 'scalar') | Should -Be 'same' -Because "$rd of the newest collection`n$t" } }
        }
        $ref = Get-HistoryEnd $es['F'].Db
        $ref.Count | Should -BeGreaterThan 100 -Because 'control: the end state is read'
        $d = Compare-Lines $ref (Get-HistoryEnd $es['S'].Db)
        $d.Count | Should -Be 0 -Because ("S: the end state after the early stop and the resume equals the run never stopped (first lines that differ):`n" + ($d -join "`n"))
    }
}
