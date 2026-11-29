#Requires -Version 7.0
<#
    #1321 (the rest) -- A DETAILED QUERY SLICE IS PROCESSED A PART AT A TIME, STAGED WHEN IT DOES NOT FIT IN MEMORY, AND
    WRITTEN ONCE IN ITS FINAL ORDER: THE SAME ROWS, BYTE FOR BYTE, ROW ID INCLUDED.

    Before: a slice's rows went through Invoke-RAReportRows at once (the rows, their context, the scored rows, the shaped
    rows and their stored form all in memory together); a slice too large for that was given up and asked again smaller.
    Now (engine\risk-analysis\_shared\RA-ChunkedSlice.ps1, Invoke-RAChunkedSlice): parts of the slice in its own order,
    de-duplicated with one key set, each part reduced to text; then the order, the columns, the trace names over the
    whole slice, and the rows written in the final order.

    What this file pins, the OLD path being the engine code at the base (tests\fixtures\ra-chunked\before: Invoke-RAReportRows
    and Write-RAStreamBucketRows of Invoke-RiskAnalysis.ps1 and RA-RiskScore.ps1, verbatim at ad4523a45):
      1. the same slice through the old path and the new one: every item written (the stored JSON, its order) identical --
         parts of 97 rows and one part, in memory and staged (every part staged), on one core and on several; the slice's
         side effects (the account of what it did, the run's row count and column fill, the report's columns and date
         columns, the write order counter, the run's column list) identical. Data shaped to break a naive split: duplicates
         across parts, many ties in the score, two assets sharing a trace name in different parts, columns first seen in a
         later part and in another order there, a column name that cannot be stored, dates, exempted rows, a report whose
         top row carries no AssetName.
      2. on a real SQL Server: sidata.Finding after the old path and after the new one (in memory and staged), every column
         INCLUDING FindingId, row for row (ordered SHA-256) and as a multiset.
      3. the stage is removed: when the slice is in, when it is asked again, when it fails; a stage that cannot be written
         falls back to the worker's folder (from the install's storage) or is asked again smaller (memory-class error);
         a stage changed after it was written is never read as fewer rows (memory-class error -> asked again smaller); what a
         stopped worker left is removed by its run's end and by the next run's begin; the begin / end are wired.
      4. wiring: a Detailed slice goes through Invoke-RAChunkedSlice; its own array is handed over and let go.
    Offline except the SQL Describe (the runner's SQL Server). NO EMOJI IN THIS FILE.
#>

$script:HasSql = [bool]($env:SI_TEST_LOCALSQL)
$script:HasSql = $script:HasSql -and (Test-Path -LiteralPath ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'sql', 'si-data-schema.sql')))

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:Fx = Join-Path $script:SIRoot 'tests\fixtures\ra-chunked'
    function script:Write-Info { param($m) }
    function script:Write-Warn2 { param($m) $global:RaChunkWarned.Add([string]$m) }
    function script:Write-Ok { param($m) }
    function script:Write-Diag { param($m) }
    function script:Write-Err2 { param($m) }
    function script:Tick { param($m) }
    function script:Tock { }
    $global:RaChunkWarned = New-Object System.Collections.Generic.List[string]
    $ProgressPreference = 'SilentlyContinue'
    . (Join-Path $script:SIRoot 'tests\fixtures\ra-perf\RaPerfFixture.ps1')
    foreach ($f in (Import-RaPerfEngine -SIRoot $script:SIRoot)) { . $f }
    . (Join-Path $script:SIRoot 'engine\risk-analysis\_shared\RA-ChunkedSlice.ps1')
    # per-row context steps that reach outside (APIs, catalogs) -- the same identity in the old and the new path
    function script:Add-RADefenderCveContext { param($Rows, $Log) @($Rows) }
    function script:Add-RADefenderRecommendationContext { param($Rows, $Log, $ReportName) @($Rows) }
    function script:Get-RARecommendationExclusionIndex { $null }
    # the memory guard's test (RA-ProfileAugment.ps1, which the engine loads before the reports)
    $pa = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:SIRoot 'engine\risk-analysis\_shared\RA-ProfileAugment.ps1'), [ref]$null, [ref]$null)
    . ([scriptblock]::Create(($pa.Find({ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq 'Test-RAOutOfMemoryError' }, $true)).Extent.Text))
    $global:SI_RA_CiContext = 'off'
    $global:RA_FactorAliasMap = $null; $global:RA_FactorImpactMap = $null; $global:RA_FactorCatalogFactors = $null; $global:RA_FactorCatalog = $null
    $global:SI_SPN_TenantId = '00000000-0000-0000-0000-000000000001'
    $global:RiskIndex = New-RiskIndex -CsvRows @(Import-Csv -LiteralPath (Join-Path $script:SIRoot 'risk-analysis-detection\riskscore.index.locked.csv'))

    # the engine's functions: the OLD ones (base: Invoke-RAReportRows as Invoke-RAReportRowsOld, its Write-RAStreamBucketRows), then
    # the CURRENT ones over them -- the old path writes through the current writer (the same statements; #1501 its column list)
    $oldText = [IO.File]::ReadAllText((Join-Path $script:Fx 'before\Invoke-RAReportRows.before.txt'))
    # the old copy takes the run-column-list fix (the Details sheet's header, reviewers A + B on #1321): old and new then differ
    # only where they really do; SIv3-RaWorkbookDetailsColumns.Tests.ps1 proves the fix itself
    $oldText = $oldText.Replace('$__outCols = @(Get-RAOutputColumns -Columns @($DesiredColumns))', '$__outCols = [string[]](Get-RAOutputColumns -Columns @($DesiredColumns))')
    . ([scriptblock]::Create($oldText.Replace('function Invoke-RAReportRows {', 'function Invoke-RAReportRowsOld {')))

    $main = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:SIRoot 'engine\risk-analysis\Invoke-RiskAnalysis.ps1'), [ref]$null, [ref]$null)
    $script:MainText = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\risk-analysis\Invoke-RiskAnalysis.ps1'))
    foreach ($n in 'Invoke-RAReportRows', 'Write-RAStreamBucketRows', 'Invoke-RAChunkedSlice', 'Add-RAStreamBucket', 'Add-RAStreamBucketGuarded', 'Add-RAProofRows') {
        . ([scriptblock]::Create(($main.Find({ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }.GetNewClosure(), $true)).Extent.Text))
    }
    $oldText = [IO.File]::ReadAllText((Join-Path $script:Fx 'before\Invoke-RAReportRows.before.txt'))
    # the old copy orders rows by the defined order too (TieOrderEdit.ps1): old and new then differ only where they really do
    . (Join-Path $script:Fx 'TieOrderEdit.ps1')
    $script:OldScoreText = (Invoke-RATieOrderEdit -Text ([IO.File]::ReadAllText((Join-Path $script:Fx 'before\RA-RiskScore.ps1.before.txt')))).Replace('$PSScriptRoot', ("'" + (Join-Path $script:SIRoot 'engine\risk-analysis\_shared').Replace("'", "''") + "'"))
    $script:NewScorePath = Join-Path $script:SIRoot 'engine\risk-analysis\_shared\RA-RiskScore.ps1'

    # ---- the slice: Device_Missing_CVEs_Detailed's rows (tests\fixtures\ra-perf), messy, plus what breaks a naive split ----
    function script:New-ChunkRows([int]$Count = 700, [int]$Seed = 1321, [switch]$NoAssetName) {
        $raw = New-RaPerfRawRows -Count $Count -Assets 60 -Cves 40 -Seed $Seed -Messy
        $out = New-Object 'System.Collections.Generic.List[object]'
        for ($i = 0; $i -lt $raw.Count; $i++) {
            $d = [ordered]@{}
            foreach ($k in $raw[$i].Keys) { $d[$k] = $raw[$i][$k] }
            # columns first seen late, in one order here and the other order there
            if ($i % 50 -eq 41) { $d['XtraB'] = "b$i"; $d['XtraA'] = "a$i" }
            if ($i % 50 -eq 7 -and $i -gt 300) { $d['XtraA'] = "a$i"; $d['XtraB'] = "b$i" }
            if ($i % 97 -eq 13) { $d['Bad Name'] = 'not a storable column name' }
            if ($i % 43 -eq 5) { $d['SI_ExemptionId'] = [long](900 + $i); $d['SI_ExemptedUntil'] = '2027-01-01' }
            if ($i % 61 -eq 2) { $d['LastSeenAt'] = [datetime]::new(2026, 11, 1, 8, 0, 0, [DateTimeKind]::Utc) }
            if ($i % 9 -eq 4) { $d['si_evidence_paths'] = ('C:\Program Files\App{0}\app.exe' -f $i) }
            # two assets sharing a NAME, far apart (different parts)
            if ($i % 113 -eq 1) { $d['AssetName'] = 'shared-name.corp.example' }
            if ($NoAssetName) { $d.Remove('AssetName') }
            $out.Add([pscustomobject]$d)
        }
        # exact duplicates late in the slice (a later part): the one pass keeps the first
        for ($k = 0; $k -lt 12; $k++) { $out.Add($out[($k * 5) % $out.Count].PSObject.Copy()) }
        , $out.ToArray()
    }
    function script:Copy-ChunkRows([object[]]$Rows) { , @(foreach ($r in $Rows) { $r.PSObject.Copy() }) }

    # ---- a stream whose writes are kept: every item in the order it reaches the database ----
    # (the JSON writer sends '[' + items joined by ',' + ']' per statement -- split back here at the top level, so how the
    # rows were cut into statements does not matter, only the items and their order)
    $script:SplitJson = {
        param([string]$Text)
        $out = New-Object System.Collections.Generic.List[string]
        $depth = 0; $inStr = $false; $esc = $false; $start = -1
        for ($i = 1; $i -lt $Text.Length - 1; $i++) {
            $ch = $Text[$i]
            if ($inStr) { if ($esc) { $esc = $false } elseif ($ch -eq '\') { $esc = $true } elseif ($ch -eq '"') { $inStr = $false }; continue }
            if ($ch -eq '"') { $inStr = $true; continue }
            if ($ch -eq '{' -or $ch -eq '[') { if ($depth -eq 0) { $start = $i }; $depth++ }
            elseif ($ch -eq '}' -or $ch -eq ']') { $depth--; if ($depth -eq 0) { $out.Add($Text.Substring($start, $i - $start + 1)) } }
        }
        , $out.ToArray()
    }
    $global:RaChunkWriteFail = $false
    function script:New-CaptureStream {
        $cap = @{ Sql = New-Object System.Collections.Generic.List[string] }
        $splitJson = $script:SplitJson
        $seam = { param($Sql, $Params, $Mode)
            $cap.Sql.Add([string]$Sql)
            if ($Params -and $Params.ContainsKey('j') -and $Sql -match 'INSERT sidata\.Finding') {
                if ($global:RaChunkWriteFail) { throw 'the database refused' }
                $its = & $splitJson ([string]$Params['j'])
                foreach ($x in $its) { $global:RaChunkCaptured.Add($x) }
                return $its.Count
            }
            if ($Sql -match 'COL_LENGTH') { return 1 }
            if ($Sql -match 'OUTPUT inserted.CollectionId') { return 7 }
            0 }.GetNewClosure()
        $s = New-RAStream -Invoke $seam -Grain Detailed -CollectionTime ([datetime]::new(2026, 11, 28, 0, 0, 0, [DateTimeKind]::Utc)) -Log { param($l, $m) }
        $null = Start-RAStreamReport -Stream $s -ReportName 'Device_Missing_CVEs_Detailed' -Staged $false
        $s.Cap = $cap
        $s
    }
    # one slice through the old path or the new one, with the report's values in scope as the engine has them
    function script:Invoke-ChunkSlice {
        param([object[]]$Rows, [string]$Bucket = '3/7', [switch]$Old, $Stream)
        $ReportName = 'Device_Missing_CVEs_Detailed'; $SecurityDomain = 'Endpoint'
        $CategoryInputName = 'Category'; $SubcategoryInputName = 'Subcategory'; $ConfigurationIdInputName = 'ConfigurationId'
        $CriticalityTierLevelInputName = 'CriticalityTierLevel'; $SecuritySeverityInputName = 'SecuritySeverity'
        $CriticalityTierLevelScope = $null; $SecuritySeverityScope = $null; $raScope = $null
        $RiskConsequenceScoreOutputName = 'RiskConsequenceScore'; $RiskProbabilityScoreOutputName = 'RiskProbabilityScore'; $RiskScoreOutputName = 'RiskScoreTotal'
        $OutputPropertyOrder = Get-RaPerfOutputOrder
        $SortBy = @('RiskScoreTotal_Weighted', 'SecurityDomain')
        $global:RA_CollectionTime = '2026-11-28T00:00:00.000Z'; $global:RA_SolutionVersion = '3.1.57'
        $script:RAStreamOn = $true; $script:RAStream = $Stream; $script:RAEqIdx = $null; $script:RAExcelScope = $null; $script:RAProof = $null
        if ($Old) { Invoke-RAReportRowsOld -ResultAll $Rows -RABucket $Bucket } else { Invoke-RAChunkedSlice -Rows $Rows -Bucket $Bucket }
    }
    # what a slice leaves: the items it wrote (captured at the write) and every side effect the one pass had
    function script:Get-SliceOutcome {
        param([object[]]$Rows, [switch]$Old, [switch]$NoCapture)
        $global:RA_RowCountsThisRun = @{}; $global:RA_ColumnFillThisRun = @{}; $global:FinalDesiredColumns = $null
        $script:RAStreamExemptedNotCounted = 0L
        $global:RaChunkCaptured = New-Object System.Collections.Generic.List[string]
        $s = New-CaptureStream
        $s.Seq = 1000L
        Invoke-ChunkSlice -Rows $Rows -Old:$Old -Stream $s | Out-Null
        $acct = $s.Current.Account['3/7']
        [pscustomobject]@{
            Items = $global:RaChunkCaptured.ToArray()
            Account = $(if ($acct) { ('In={0};Scope={1};Excluded={2};Duplicate={3};Written={4}' -f $acct.In, $acct.Scope, $acct.Excluded, $acct.Duplicate, $acct.Written) } else { '' })
            RowCounts = (($global:RA_RowCountsThisRun.GetEnumerator() | Sort-Object Name | ForEach-Object { '{0}={1}' -f $_.Name, $_.Value }) -join ';')
            ColumnFill = (($global:RA_ColumnFillThisRun['Device_Missing_CVEs_Detailed'].GetEnumerator() | Sort-Object Name | ForEach-Object { '{0}={1}' -f $_.Name, $_.Value }) -join ';')
            FinalColumns = (ConvertTo-Json -InputObject $global:FinalDesiredColumns -Compress -Depth 5)
            Columns = ($s.Current.Columns -join ',')
            DateCols = ((@($s.Current.DateCols) | Sort-Object) -join ',')
            Seq = $s.Seq; Illegal = $s.Illegal; Exempted = $script:RAStreamExemptedNotCounted
        }
    }
    # (the old / the new scoring are dot-sourced where they are used: a function's own scope would drop them on return)
    function script:Compare-Outcome($A, $B) {
        $d = New-Object System.Collections.Generic.List[string]
        if ($A.Items.Count -ne $B.Items.Count) { $d.Add(('items: {0} old, {1} new' -f $A.Items.Count, $B.Items.Count)) }
        for ($i = 0; $i -lt [Math]::Min($A.Items.Count, $B.Items.Count); $i++) {
            if ($A.Items[$i] -cne $B.Items[$i]) { $d.Add(("item {0}:`n  old {1}`n  new {2}" -f $i, $A.Items[$i], $B.Items[$i])); if ($d.Count -ge 3) { break } }
        }
        foreach ($k in 'Account', 'RowCounts', 'ColumnFill', 'FinalColumns', 'Columns', 'DateCols', 'Seq', 'Illegal', 'Exempted') {
            if ([string]$A.$k -cne [string]$B.$k) { $d.Add(("{0}:`n  old {1}`n  new {2}" -f $k, $A.$k, $B.$k)) }
        }
        , $d.ToArray()
    }
}

AfterAll {
    foreach ($n in 'SI_RA_ScoringThreads', 'SI_RA_ParallelMinRows', 'SI_RA_ChunkRows', 'SI_RA_ChunkMemoryBudgetMB', 'SI_RA_CiContext', 'RaChunkWarned', 'RaChunkCaptured', 'RA_RowCountsThisRun', 'RA_ColumnFillThisRun', 'FinalDesiredColumns') {
        Remove-Variable -Name $n -Scope Global -ErrorAction SilentlyContinue
    }
    Remove-Variable -Name RaChunkWriteFail -Scope Global -ErrorAction SilentlyContinue
}

Describe '1. the same slice, old path and new: every item written and every side effect identical' {
    BeforeAll {
        $script:MemStore = @{ Kind = 'memory'; Items = @{} }
        $global:SI_RA_ScoringThreads = 1
        $script:Rows = New-ChunkRows
        $script:RowsNoAn = New-ChunkRows -Count 300 -Seed 77 -NoAssetName

        . ([scriptblock]::Create($script:OldScoreText))
        $script:Old = Get-SliceOutcome -Rows (Copy-ChunkRows $script:Rows) -Old
        $script:OldNoAn = Get-SliceOutcome -Rows (Copy-ChunkRows $script:RowsNoAn) -Old
        . $script:NewScorePath

        $global:SI_RA_ChunkRows = 97; $global:SI_RA_ChunkMemoryBudgetMB = $null; $script:RAChunkStoreOverride = $null
        $script:NewParts = Get-SliceOutcome -Rows (Copy-ChunkRows $script:Rows)
        $global:SI_RA_ChunkRows = 100000
        $script:NewOne = Get-SliceOutcome -Rows (Copy-ChunkRows $script:Rows)
        # every part staged (a memory share of 0), in the stage the install's storage stands in for
        $global:SI_RA_ChunkRows = 97; $global:SI_RA_ChunkMemoryBudgetMB = 0; $script:RAChunkStoreOverride = $script:MemStore
        $script:NewStaged = Get-SliceOutcome -Rows (Copy-ChunkRows $script:Rows)
        $script:StoreAfter = @($script:MemStore.Items.Keys)
        # parts of ~40,000 characters: every save writes several parts, and the read-back has as many groups
        $script:RAChunkStagePartChars = 40000L; $global:SI_RA_ChunkRows = 300; $global:SI_RA_ChunkMemoryBudgetMB = 0.05
        $script:NewSmallParts = Get-SliceOutcome -Rows (Copy-ChunkRows $script:Rows)
        $script:SmallPartsLeft = @($script:MemStore.Items.Keys)
        $script:RAChunkStagePartChars = 16000000L; $global:SI_RA_ChunkRows = 97; $global:SI_RA_ChunkMemoryBudgetMB = 0
        # staged in a folder of the worker (the install without a storage account)
        $script:DirRoot = Join-Path ([IO.Path]::GetTempPath()) ('si-ra-chunk-test-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        $script:RAChunkStoreOverride = New-RAChunkDirStore -Root $script:DirRoot
        $script:NewDir = Get-SliceOutcome -Rows (Copy-ChunkRows $script:Rows)
        $script:DirAfter = @(if (Test-Path $script:DirRoot) { Get-ChildItem -Path $script:DirRoot -Recurse -File })
        $script:RAChunkStoreOverride = $null; $global:SI_RA_ChunkMemoryBudgetMB = $null
        # on several cores (the scoring and the records in workers)
        $global:SI_RA_ScoringThreads = 4; $global:SI_RA_ParallelMinRows = 20
        $script:NewPar = Get-SliceOutcome -Rows (Copy-ChunkRows $script:Rows)
        $global:SI_RA_ScoringThreads = 1; $global:SI_RA_ParallelMinRows = $null
        $script:NewNoAn = Get-SliceOutcome -Rows (Copy-ChunkRows $script:RowsNoAn)
    }
    It 'the slice really breaks a naive split (duplicates, ties, shared trace names across parts, late columns, a bad name, exempted rows)' {
        $script:Old.Items.Count | Should -BeGreaterThan 600
        $script:Old.Account | Should -Match 'Duplicate=([1-9]\d*)'
        $script:Old.Illegal | Should -BeGreaterThan 0
        $script:Old.Exempted | Should -BeGreaterThan 0
        @($script:Old.Items | Where-Object { $_ -match 'XtraB' }).Count | Should -BeGreaterThan 0
        @($script:Old.Items | Where-Object { $_ -match '"RaTraceSuffixed":true' }).Count | Should -BeGreaterThan 1
        $scores = @($script:Old.Items | ForEach-Object { [regex]::Match($_, '"RaSort":([^,]+)').Groups[1].Value })
        ($scores.Count - @($scores | Select-Object -Unique).Count) | Should -BeGreaterThan 100 -Because 'many rows tie on the score (the order of ties is the proof)'
    }
    It 'parts of 97 rows, in memory: identical' { Compare-Outcome $script:Old $script:NewParts | Should -BeNullOrEmpty }
    It 'one part: identical' { Compare-Outcome $script:Old $script:NewOne | Should -BeNullOrEmpty }
    It 'every part staged (the install''s storage): identical, and nothing left in the stage' {
        Compare-Outcome $script:Old $script:NewStaged | Should -BeNullOrEmpty
        $script:StoreAfter | Should -BeNullOrEmpty
    }
    It 'staged in many small parts per save (the read-back in as many groups): identical, and nothing left' {
        Compare-Outcome $script:Old $script:NewSmallParts | Should -BeNullOrEmpty
        $script:SmallPartsLeft | Should -BeNullOrEmpty
    }
    It 'staged in the worker''s folder: identical, and nothing left in it' {
        Compare-Outcome $script:Old $script:NewDir | Should -BeNullOrEmpty
        $script:DirAfter | Should -BeNullOrEmpty
    }
    It 'on several cores: identical (no fall-back to one core said)' {
        Compare-Outcome $script:Old $script:NewPar | Should -BeNullOrEmpty
        @($global:RaChunkWarned | Where-Object { $_ -match 'one processor core instead' }) | Should -BeNullOrEmpty
    }
    It 'a report whose rows carry no AssetName (not a Detailed shape for the trace): identical' {
        $script:OldNoAn.Items.Count | Should -BeGreaterThan 0
        Compare-Outcome $script:OldNoAn $script:NewNoAn | Should -BeNullOrEmpty
    }
}

Describe '2. on a real SQL Server: sidata.Finding identical, every column including FindingId' -Skip:(-not $script:HasSql) {
    BeforeAll {
        $global:SI_RA_ScoringThreads = 1
        function script:Open-ChunkDb {
            $name = 'si_test_rachunk_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
            $m = New-Object System.Data.SqlClient.SqlConnection "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30"
            $m.Open(); try { $c = $m.CreateCommand(); $c.CommandText = "CREATE DATABASE [$name]"; $c.CommandTimeout = 300; [void]$c.ExecuteNonQuery() } finally { $m.Dispose() }
            $cn = New-Object System.Data.SqlClient.SqlConnection ("Server=$($env:SI_TEST_LOCALSQL);Database=$name;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false")
            $cn.Open()
            foreach ($f in 'sql\si-data-schema.sql', 'sql\si-identity-schema.sql') { $c = $cn.CreateCommand(); $c.CommandTimeout = 300; $c.CommandText = [IO.File]::ReadAllText((Join-Path $script:SIRoot $f)); [void]$c.ExecuteNonQuery() }
            @{ Name = $name; Conn = $cn }
        }
        function script:Close-ChunkDb($Db) {
            try { $Db.Conn.Dispose() } catch { }
            [System.Data.SqlClient.SqlConnection]::ClearAllPools()
            $m = New-Object System.Data.SqlClient.SqlConnection "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30"
            $m.Open(); try { $c = $m.CreateCommand(); $c.CommandTimeout = 300; $c.CommandText = "ALTER DATABASE [$($Db.Name)] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$($Db.Name)]"; [void]$c.ExecuteNonQuery() } finally { $m.Dispose() }
        }
        function script:New-Seam($Conn) {
            {
                param($Sql, $Params, $Mode)
                $c = $Conn.CreateCommand(); $c.CommandText = $Sql; $c.CommandTimeout = 300
                if ($Params) { foreach ($k in $Params.Keys) { $v = $Params[$k]; [void]$c.Parameters.AddWithValue('@' + $k, $(if ($null -eq $v) { [System.DBNull]::Value } else { $v })) } }
                switch ($Mode) {
                    { $_ -in 'reader', 'rows' } {
                        $rd = $c.ExecuteReader(); $out = New-Object System.Collections.Generic.List[object]
                        try { while ($rd.Read()) { $h = @{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $rd.GetValue($i) }; $out.Add($h) } } finally { $rd.Close() }
                        , $out.ToArray()
                    }
                    'scalar' { $c.ExecuteScalar() }
                    default { [void]$c.ExecuteNonQuery() }
                }
            }.GetNewClosure()
        }
        # every column of every stored finding, FindingId included, as text -- in FindingId order
        function script:Get-StoredRows($Conn) {
            $c = $Conn.CreateCommand(); $c.CommandText = 'SELECT * FROM sidata.Finding ORDER BY FindingId'; $c.CommandTimeout = 300
            $rd = $c.ExecuteReader(); $out = New-Object System.Collections.Generic.List[string]
            try {
                while ($rd.Read()) {
                    $l = New-Object System.Collections.Generic.List[string]
                    for ($i = 0; $i -lt $rd.FieldCount; $i++) {
                        $v = $rd.GetValue($i)
                        $t = if ($v -is [System.DBNull]) { '~' } elseif ($v -is [byte[]]) { [Convert]::ToHexString($v) } elseif ($v -is [datetime]) { $v.ToString('o') } elseif ($v -is [double]) { $v.ToString('R', [Globalization.CultureInfo]::InvariantCulture) } else { [string]$v }
                        $l.Add($rd.GetName($i) + '=' + $t)
                    }
                    $out.Add($l -join [char]31)
                }
            } finally { $rd.Close() }
            , $out.ToArray()
        }
        function script:Get-Sha([string[]]$Lines) { [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($Lines -join "`n")))) }
        function script:Invoke-SqlSlice([switch]$Old, [object[]]$Rows) {
            $db = Open-ChunkDb
            try {
                $s = New-RAStream -Invoke (New-Seam $db.Conn) -Grain Detailed -CollectionTime ([datetime]::new(2026, 11, 28, 1, 0, 0, [DateTimeKind]::Utc)) -RunId 'r1321' -SolutionVersion '3.1.57' -Log { param($l, $m) }
                $null = Start-RAStreamReport -Stream $s -ReportName 'Device_Missing_CVEs_Detailed' -Staged $false
                $global:RA_RowCountsThisRun = @{}; $global:RA_ColumnFillThisRun = @{}; $global:FinalDesiredColumns = $null; $script:RAStreamExemptedNotCounted = 0L
                Invoke-ChunkSlice -Rows $Rows -Old:$Old -Stream $s | Out-Null
                # a second slice of the same report after it: the write order continues from the first
                Invoke-ChunkSlice -Rows (New-ChunkRows -Count 150 -Seed 9) -Bucket '4/7' -Old:$Old -Stream $s | Out-Null
                , (Get-StoredRows $db.Conn)
            } finally { Close-ChunkDb $db }
        }
        $script:SqlRows = New-ChunkRows -Count 500 -Seed 4242
        . ([scriptblock]::Create($script:OldScoreText))
        $script:SqlOld = Invoke-SqlSlice -Old -Rows (Copy-ChunkRows $script:SqlRows)
        . $script:NewScorePath
        $global:SI_RA_ChunkRows = 61; $global:SI_RA_ChunkMemoryBudgetMB = $null; $script:RAChunkStoreOverride = $null
        $script:SqlMem = Invoke-SqlSlice -Rows (Copy-ChunkRows $script:SqlRows)
        $global:SI_RA_ChunkMemoryBudgetMB = 0; $script:RAChunkStoreOverride = @{ Kind = 'memory'; Items = @{} }
        $script:SqlStaged = Invoke-SqlSlice -Rows (Copy-ChunkRows $script:SqlRows)
        $script:SqlStagedLeft = @($script:RAChunkStoreOverride.Items.Keys)
        $script:RAChunkStoreOverride = $null; $global:SI_RA_ChunkMemoryBudgetMB = $null; $global:SI_RA_ChunkRows = $null
    }
    It 'the old path stored the slice (a real comparison)' { $script:SqlOld.Count | Should -BeGreaterThan 500 }
    It 'in memory: every stored row identical, FindingId included, in order (ordered SHA-256) and as a multiset' {
        $script:SqlMem.Count | Should -Be $script:SqlOld.Count
        for ($i = 0; $i -lt $script:SqlOld.Count; $i++) { if ($script:SqlMem[$i] -cne $script:SqlOld[$i]) { "row $i`n old $($script:SqlOld[$i])`n new $($script:SqlMem[$i])" | Should -BeNullOrEmpty } }
        Get-Sha $script:SqlMem | Should -Be (Get-Sha $script:SqlOld)
        Get-Sha @($script:SqlMem | Sort-Object) | Should -Be (Get-Sha @($script:SqlOld | Sort-Object))
    }
    It 'staged (every part): every stored row identical, FindingId included, and the stage is empty' {
        $script:SqlStaged.Count | Should -Be $script:SqlOld.Count
        for ($i = 0; $i -lt $script:SqlOld.Count; $i++) { if ($script:SqlStaged[$i] -cne $script:SqlOld[$i]) { "row $i`n old $($script:SqlOld[$i])`n new $($script:SqlStaged[$i])" | Should -BeNullOrEmpty } }
        Get-Sha $script:SqlStaged | Should -Be (Get-Sha $script:SqlOld)
        $script:SqlStagedLeft | Should -BeNullOrEmpty
    }
}

Describe '3. the stage is removed -- in, asked again, failed, a stopped worker; never read as fewer rows' {
    BeforeAll {
        . $script:NewScorePath
        $global:SI_RA_ScoringThreads = 1; $global:SI_RA_ChunkRows = 53; $global:SI_RA_ChunkMemoryBudgetMB = 0
        $script:R3 = New-ChunkRows -Count 220 -Seed 5
        # the install's storage, stood in for by the blob calls the stage makes (account / container / name -> bytes)
        $global:RaFakeBlob = @{}; $global:RaFakeBlobFail = $false; $global:RaFakeBlobPuts = 0
        function New-SIBlobContainer { param($Account, $Container) [pscustomobject]@{ Name = $Container } }
        function Test-SIBlobContainer { param($Account, $Container) [pscustomobject]@{ Name = $Container } }
        function Set-SIBlobContent { param($Account, $Container, $Blob, [byte[]]$Bytes, $ContentType) if ($global:RaFakeBlobFail) { throw '403 This request is not authorized' }; $global:RaFakeBlobPuts++; $global:RaFakeBlob["$Container/$Blob"] = $Bytes; 'etag' }
        function Get-SIBlobContent { param($Account, $Container, $Blob) if ($global:RaFakeBlob.ContainsKey("$Container/$Blob")) { , [byte[]]$global:RaFakeBlob["$Container/$Blob"] } else { throw '404' } }
        function Remove-SIBlob { param($Account, $Container, $Blob) [void]$global:RaFakeBlob.Remove("$Container/$Blob") }
        function Get-SIBlobList { param($Account, $Container, $Prefix) @($global:RaFakeBlob.Keys | Where-Object { $_.StartsWith("$Container/$Prefix") } | ForEach-Object { [pscustomobject]@{ Name = $_.Substring($Container.Length + 1) } }) }
        $script:RAChunkContainerReady = @{}
    }
    AfterAll {
        foreach ($n in 'RaFakeBlob', 'RaFakeBlobFail', 'RaFakeBlobPuts', 'SI_StorageAccount') { Remove-Variable -Name $n -Scope Global -ErrorAction SilentlyContinue }
        $script:RAChunkStoreOverride = $null
    }
    BeforeEach { $global:RaFakeBlob.Clear(); $global:RaFakeBlobFail = $false; $global:RaFakeBlobPuts = 0; $global:SI_StorageAccount = 'stsiexample'; $script:RAChunkStoreOverride = $null }

    It 'in the install''s storage: staged while the slice is processed, removed when it is in' {
        $global:RaChunkCaptured = New-Object System.Collections.Generic.List[string]
        $s = New-CaptureStream
        Invoke-ChunkSlice -Rows (Copy-ChunkRows $script:R3) -Stream $s | Out-Null
        $global:RaFakeBlobPuts | Should -BeGreaterThan 3 -Because 'every part was staged'
        $global:RaChunkCaptured.Count | Should -BeGreaterThan 200
        $global:RaFakeBlob.Keys | Should -BeNullOrEmpty
    }
    It 'asked again (the same slice twice): the second time leaves nothing either, and writes the same rows' {
        $global:RaChunkCaptured = New-Object System.Collections.Generic.List[string]
        $s = New-CaptureStream
        Invoke-ChunkSlice -Rows (Copy-ChunkRows $script:R3) -Stream $s | Out-Null
        $first = $global:RaChunkCaptured.ToArray(); $global:RaChunkCaptured.Clear()
        $s.Seq = 0L
        Invoke-ChunkSlice -Rows (Copy-ChunkRows $script:R3) -Stream $s | Out-Null
        ($global:RaChunkCaptured.ToArray() -join "`n") | Should -BeExactly ($first -join "`n")
        $global:RaFakeBlob.Keys | Should -BeNullOrEmpty
    }
    It 'failed in the write (after it was staged): the stage is removed and the failure goes on' {
        $s = New-CaptureStream
        $global:RaChunkWriteFail = $true
        try { { Invoke-ChunkSlice -Rows (Copy-ChunkRows $script:R3) -Stream $s } | Should -Throw '*the database refused*' }
        finally { $global:RaChunkWriteFail = $false }
        $global:RaFakeBlobPuts | Should -BeGreaterThan 0
        $global:RaFakeBlob.Keys | Should -BeNullOrEmpty
    }
    It 'the storage refuses the first part: the worker''s folder takes the stage (said), the rows are the same, the folder is emptied' {
        $global:RaChunkCaptured = New-Object System.Collections.Generic.List[string]
        $s = New-CaptureStream
        $said = New-Object System.Collections.Generic.List[string]
        $s.Log = { param($l, $m) $said.Add("$l $m") }.GetNewClosure()
        $global:RaFakeBlobFail = $true
        Invoke-ChunkSlice -Rows (Copy-ChunkRows $script:R3) -Stream $s | Out-Null
        $global:RaChunkCaptured.Count | Should -BeGreaterThan 200
        @($said | Where-Object { $_ -match "^WARN .*staged in the worker's own folder instead" }).Count | Should -Be 1
        $left = @(Get-RAChunkStoreNames -Store (New-RAChunkDirStore) -Prefix ('ra-slice-stage/c7/'))
        $left | Should -BeNullOrEmpty
    }
    It 'the storage refuses after parts were staged there: a memory-class error (the slice is asked again smaller), nothing left' {
        $s = New-CaptureStream
        $global:RaFakeBlobFail = $false
        # the third put fails
        function Set-SIBlobContent { param($Account, $Container, $Blob, [byte[]]$Bytes, $ContentType) $global:RaFakeBlobPuts++; if ($global:RaFakeBlobPuts -ge 3) { throw '503 Server Busy' }; $global:RaFakeBlob["$Container/$Blob"] = $Bytes; 'etag' }
        $err = $null
        try { Invoke-ChunkSlice -Rows (Copy-ChunkRows $script:R3) -Stream $s | Out-Null } catch { $err = $_ }
        $err | Should -Not -BeNullOrEmpty
        Test-RAOutOfMemoryError -Err $err | Should -BeTrue -Because 'the memory guard then removes what the slice stored and asks the same rows again in smaller slices'
        $global:RaFakeBlob.Keys | Should -BeNullOrEmpty
        function Set-SIBlobContent { param($Account, $Container, $Blob, [byte[]]$Bytes, $ContentType) if ($global:RaFakeBlobFail) { throw '403 This request is not authorized' }; $global:RaFakeBlobPuts++; $global:RaFakeBlob["$Container/$Blob"] = $Bytes; 'etag' }
    }
    It 'a staged part changed after it was written is never read as fewer rows: a memory-class error, nothing written' {
        $global:RaChunkCaptured = New-Object System.Collections.Generic.List[string]
        $s = New-CaptureStream
        # the first read of a staged part finds it changed
        function Get-SIBlobContent { param($Account, $Container, $Blob) $b = [byte[]]$global:RaFakeBlob["$Container/$Blob"]; $c = [byte[]]$b.Clone(); $c[0] = 0x20; , $c }
        $err = $null
        try { Invoke-ChunkSlice -Rows (Copy-ChunkRows $script:R3) -Stream $s | Out-Null } catch { $err = $_ }
        function Get-SIBlobContent { param($Account, $Container, $Blob) if ($global:RaFakeBlob.ContainsKey("$Container/$Blob")) { , [byte[]]$global:RaFakeBlob["$Container/$Blob"] } else { throw '404' } }
        Test-RAOutOfMemoryError -Err $err | Should -BeTrue
        [string]$err | Should -Match 'not what was written'
        $global:RaChunkCaptured.Count | Should -Be 0
        $global:RaFakeBlob.Keys | Should -BeNullOrEmpty
    }
    It 'the memory guard turns that error into "asked again in smaller slices" and removes what the slice stored' {
        $s = New-CaptureStream
        $script:RAStreamOn = $true; $script:RAStream = $s; $script:RAProof = $null
        function Get-SIBlobContent { param($Account, $Container, $Blob) throw '404 The specified blob does not exist' }
        $ReportName = 'Device_Missing_CVEs_Detailed'; $SecurityDomain = 'Endpoint'; $CategoryInputName = 'Category'; $SubcategoryInputName = 'Subcategory'; $ConfigurationIdInputName = 'ConfigurationId'
        $CriticalityTierLevelInputName = 'CriticalityTierLevel'; $SecuritySeverityInputName = 'SecuritySeverity'; $RiskConsequenceScoreOutputName = 'RiskConsequenceScore'; $RiskProbabilityScoreOutputName = 'RiskProbabilityScore'; $RiskScoreOutputName = 'RiskScoreTotal'
        $OutputPropertyOrder = Get-RaPerfOutputOrder; $SortBy = @('RiskScoreTotal_Weighted')
        $ok = Add-RAStreamBucketGuarded -Rows (Copy-ChunkRows $script:R3) -Bucket '3/7'
        function Get-SIBlobContent { param($Account, $Container, $Blob) if ($global:RaFakeBlob.ContainsKey("$Container/$Blob")) { , [byte[]]$global:RaFakeBlob["$Container/$Blob"] } else { throw '404' } }
        $ok | Should -BeFalse
        @($s.Cap.Sql | Where-Object { $_ -match 'DELETE FROM sidata\.Finding' }).Count | Should -BeGreaterThan 0 -Because 'what the slice stored is removed (Undo-RAStreamBucket)'
        $s.Current.Retrieved | Should -Be 0
        $global:RaFakeBlob.Keys | Should -BeNullOrEmpty
    }
    It 'what a stopped worker left: the next run''s begin removes EARLIER runs'' items, the run''s own end removes its own' {
        foreach ($n in 'ra-slice-stage/c5/r1-3_7-aa/part-00000.ndjson', 'ra-slice-stage/c8/r2-1_4-bb/part-00001.ndjson', 'ra-slice-stage/c9/r1-2_2-cc/group-00000-from-00000.ndjson', 'ra-slice-stage/c12/r1-1_1-dd/part-00000.ndjson', 'other/keep.json') {
            $global:RaFakeBlob["sistaging/$n"] = [byte[]](1, 2, 3)
        }
        Clear-RAChunkStageLeftovers -CollectionId 9 | Should -Be 2
        @($global:RaFakeBlob.Keys | Sort-Object) | Should -Be @('sistaging/other/keep.json', 'sistaging/ra-slice-stage/c12/r1-1_1-dd/part-00000.ndjson', 'sistaging/ra-slice-stage/c9/r1-2_2-cc/group-00000-from-00000.ndjson')
        Clear-RAChunkStageLeftovers -CollectionId 9 -Own | Should -Be 1
        @($global:RaFakeBlob.Keys | Sort-Object) | Should -Be @('sistaging/other/keep.json', 'sistaging/ra-slice-stage/c12/r1-1_1-dd/part-00000.ndjson')
    }
    It 'a check that cannot list the stage says so and never throws (the run goes on)' {
        function Get-SIBlobList { param($Account, $Container, $Prefix) throw '403' }
        $said = New-Object System.Collections.Generic.List[string]
        $log = { param($l, $m) $said.Add("$l $m") }.GetNewClosure()
        Clear-RAChunkStageLeftovers -CollectionId 9 -Log $log | Should -Be 0
        @($said | Where-Object { $_ -match '^WARN ' }).Count | Should -Be 1
        function Get-SIBlobList { param($Account, $Container, $Prefix) @($global:RaFakeBlob.Keys | Where-Object { $_.StartsWith("$Container/$Prefix") } | ForEach-Object { [pscustomobject]@{ Name = $_.Substring($Container.Length + 1) } }) }
    }
    It 'wired: a new run''s begin (not a worker joining it) and the run''s end check the stage' {
        $t = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\risk-analysis\_shared\RA-SqlStream.ps1'))
        $begin = $t.Substring($t.IndexOf('function New-RAStream {')); $begin = $begin.Substring(0, $begin.IndexOf("`nfunction "))
        $begin | Should -Match '(?s)\} else \{.*Clear-RAChunkStageLeftovers -CollectionId \$s\.CollectionId'
        $end = $t.Substring($t.IndexOf('function Complete-RAStream {')); $end = $end.Substring(0, $end.IndexOf("`nfunction "))
        $end | Should -Match 'Clear-RAChunkStageLeftovers -CollectionId \(\[int\]\$Stream\.CollectionId\) -Own'
    }
}

Describe '6. #1501 the report''s stream columns are its columns; the rows read back keep their own fields in that order' {
    BeforeAll {
        . $script:NewScorePath
        $global:SI_RA_ScoringThreads = 1; $global:SI_RA_ChunkRows = $null; $global:SI_RA_ChunkMemoryBudgetMB = $null; $script:RAChunkStoreOverride = $null
        $rows = New-ChunkRows -Count 120 -Seed 1501
        $script:C1501Whole = Get-SliceOutcome -Rows (Copy-ChunkRows $rows) -Old
        $script:C1501Parts = Get-SliceOutcome -Rows (Copy-ChunkRows $rows)
    }
    It 'the whole slice''s write (Write-RAStreamBucketRows) and the parts'' write (Complete-RAChunkSlice) record the report''s columns' {
        foreach ($o in $script:C1501Whole, $script:C1501Parts) {
            $cols = @($o.Columns -split ',' | Where-Object { $_ })
            $cols.Count | Should -BeGreaterThan 20 -Because ('the read-back puts every report column on the row in this order (was: an empty list) -- got [{0}]' -f $o.Columns)
            $cols | Should -Contain 'AssetName'
            $cols | Should -Contain 'TraceID'
            $cols | Should -Not -Contain 'si_evidence_paths' -Because 'a stored-only column stays on the stored finding, never in a report''s columns'
        }
        $script:C1501Parts.Columns | Should -BeExactly $script:C1501Whole.Columns
    }
    It 'read back for the outputs (owner 2026-11-29 "Fix order, keep the 6 fields"): the row''s own fields, the six included with the evidence path in full, in the report''s order -- nothing added, nothing removed' {
        $cols = @($script:C1501Parts.Columns -split ',' | Where-Object { $_ })
        $six = @('si_evidence_paths', 'si_install_kind', 'si_bundled_by', 'si_recommendation_remediation_type', 'si_recommendation_product', 'si_recommendation_vendor')
        $checked = 0
        foreach ($it in $script:C1501Parts.Items) {
            $detail = [string](ConvertFrom-Json -InputObject $it).DetailJson
            if ($detail -notmatch 'si_evidence_paths') { continue }
            $today = ConvertFrom-RAStreamJson -Json $detail                       # as the rows were read back before (no column list)
            $now = ConvertFrom-RAStreamJson -Json $detail -Columns $cols -OrderOnly
            # the same fields, the same values
            (@($now.PSObject.Properties.Name) | Sort-Object) -join ',' | Should -BeExactly ((@($today.PSObject.Properties.Name) | Sort-Object) -join ',')
            foreach ($n in $today.PSObject.Properties.Name) { [string]$now.$n | Should -BeExactly ([string]$today.$n) }
            $now.si_evidence_paths | Should -Match '^C:\\Program Files\\App\d+\\app\.exe$' -Because 'the evidence path in full'
            # the report's columns first, in the report's order
            $names = @($now.PSObject.Properties.Name)
            $inCols = @($names | Where-Object { $cols -contains $_ })
            (@($cols | Where-Object { $inCols -contains $_ }) -join ',') | Should -BeExactly ($inCols -join ',')
            $names.IndexOf('si_evidence_paths') | Should -BeGreaterThan $names.IndexOf($inCols[-1]) -Because 'a field outside the report''s columns comes after them'
            $checked++
        }
        $checked | Should -BeGreaterThan 3
        # the six are not report columns (the lists of columns stay as they are) -- and on the rows they are kept
        foreach ($s in $six) { $cols | Should -Not -Contain $s }
    }
    It 'the stored finding still carries the stored-only column (only the report''s columns leave it out)' {
        @($script:C1501Parts.Items | Where-Object { $_ -match 'si_evidence_paths' }).Count | Should -BeGreaterThan 0
    }
}
Describe '5. the order of rows with equal scores is defined (the finding''s key, then the position) -- never how they arrived' {
    It 'equal-score rows in two different input orders come out in the same order, whole or in parts' {
        $mk = { param($i) [pscustomobject][ordered]@{ SecurityDomain = 'Endpoint'; Category = 'Vulnerabilities'; Subcategory = 'CVEs'; ConfigurationName = 'Update'; ConfigurationId = ('CVE-2026-{0:d4}' -f ($i % 37))
                CriticalityTier = 1; SecuritySeverity = 'High'; AssetName = ('host{0:d3}' -f $i); SI_AssetId = ('aid-{0:d3}' -f $i); RiskScoreTotal_Weighted = [double](10 * ($i % 3)) } }
        $rows = @(for ($i = 0; $i -lt 300; $i++) { & $mk $i })
        $rnd = [System.Random]::new(1321)
        $shuffled = @($rows | Sort-Object { $rnd.Next() })
        $a1 = @(Sort-RAScoredRows -Rows $rows -SortBy @('RiskScoreTotal_Weighted') -Descending | ForEach-Object { $_.SI_AssetId })
        $b1 = @(Sort-RAScoredRows -Rows $shuffled -SortBy @('RiskScoreTotal_Weighted') -Descending | ForEach-Object { $_.SI_AssetId })
        ($b1 -join ',') | Should -BeExactly ($a1 -join ',')
        # the scores lead: every 20 before every 10 before every 0
        $sc = @(Sort-RAScoredRows -Rows $shuffled -SortBy @('RiskScoreTotal_Weighted') -Descending | ForEach-Object { $_.RiskScoreTotal_Weighted })
        (@($sc) -join ',') | Should -BeExactly ((@($sc | Sort-Object -Descending)) -join ',')
        # the proxies the parts keep give the same order as the whole
        $px = @(foreach ($r in $shuffled) { Get-RAScoreSortProxy -Row $r -SortBy @('RiskScoreTotal_Weighted') })
        $ord = Get-RAScoreOrder -Proxies $px -SortBy @('RiskScoreTotal_Weighted') -Descending
        (@(foreach ($k in $ord) { $shuffled[$k].SI_AssetId }) -join ',') | Should -BeExactly ($a1 -join ',')
    }
    It 'rows with no finding key keep their position among themselves (a stable sort)' {
        $rows = @(for ($i = 0; $i -lt 50; $i++) { [pscustomobject]@{ ConfigurationName = ''; ConfigurationId = ''; N = $i; RiskScoreTotal_Weighted = 5.0 } })
        (@(Sort-RAScoredRows -Rows $rows -SortBy @('RiskScoreTotal_Weighted') -Descending | ForEach-Object { $_.N }) -join ',') | Should -BeExactly ((0..49) -join ',')
    }
}
Describe '4. wiring: a Detailed slice goes through the parts, its own array let go' {
    It 'Add-RAStreamBucket hands a Detailed slice''s own array to Invoke-RAChunkedSlice (a Summary report keeps its staged path)' {
        $f = $script:MainText.Substring($script:MainText.IndexOf('function Add-RAStreamBucket {')); $f = $f.Substring(0, $f.IndexOf("`nfunction "))
        $f | Should -Match '\$__sliceIn = \$Rows'
        $f | Should -Match "if \(\`$script:RAStream\.Grain -eq 'Detailed'\) \{"
        $f | Should -Match 'Invoke-RAChunkedSlice -Rows \$__sliceIn -Bucket \$Bucket'
        $f | Should -Match 'Add-RAStreamStage -Stream \$script:RAStream -Rows \$rows -Bucket \$Bucket'
    }
    It 'the rows are let go from the slice''s array as their part is taken' {
        $a = @(New-ChunkRows -Count 40 -Seed 3)
        $global:SI_RA_ChunkRows = 10; $global:SI_RA_ChunkMemoryBudgetMB = $null; $global:SI_RA_ScoringThreads = 1
        $global:RaChunkCaptured = New-Object System.Collections.Generic.List[string]
        Invoke-ChunkSlice -Rows $a -Stream (New-CaptureStream) | Out-Null
        @($a | Where-Object { $null -ne $_ }).Count | Should -Be 0
        $global:RaChunkCaptured.Count | Should -BeGreaterThan 0
    }
    It 'the scoring never hands the slice''s key set to a worker (the rows it gets are de-duplicated already)' {
        $t = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\risk-analysis\_shared\RA-ParallelScore.ps1'))
        $t | Should -Match "'Rows', 'SortBy', 'Descending', 'Trace', 'RiskIndex', 'SharedSeenKeys', 'NoSort'"
        $t | Should -Match "'risk-analysis/_shared/RA-ChunkedSlice.ps1'"
    }
}
