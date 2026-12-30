#Requires -Version 7.0
<#
    3.1.85 A PAUSED INDEX BUILD IS FINISHED FIRST (a large install, 2026-12-05..07, read only: the update left IX_Finding_RaAsset on
    sidata.Finding PAUSED -- at 100 % since 12-07 15:41; the index build job's one start since, 12-06 00:16Z, chose a NEW index of
    the same table, IX_Finding_RaOrderKey, SQL Server refused it at once (10637) and the line that should have said why came out
    EMPTY; meanwhile the data sync's statistics refresh of sidata.Finding failed for 2 days).
    What must hold (offline: every database and Azure call is a seam):
      ORDER  the job resumes a build left paused BEFORE any new index (the highest percent first, its own row or one made from the
             shipped list); never a new index beside a paused or running one; an ORPHAN (not shipped) is aborted first, said;
             the runner's pick and the job's own pick take a row 'paused' first; the update's large-index step resumes its paused
             ones first and never creates beside one.
      ERROR  the SQL error of a failed build is logged in full on ONE line with its number; never an empty line.
      HEALTH the heartbeat's Database carries pausedIndexOps { count, oldestPausedSinceUtc, table, index, percent } and
             statsRefreshFailed { count24h, lastUtc } as its LAST keys, exactly that shape; a read that fails leaves that key out
             with one line; a failed statistics refresh is recorded where it warns (cfg.InstallState 'StatisticsRefreshFailed').
#>

BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:Root 'engine\_shared\SI-IndexBuild.ps1')
    . (Join-Path $script:Root 'engine\_shared\SI-UpdaterStart.ps1')
    . (Join-Path $script:Root 'engine\index-build\SI-IndexBuildJob.ps1')
    . (Join-Path $script:Root 'engine\pro-settings\SI-ProSchema.ps1')
    . (Join-Path $script:Root 'engine\_shared\SI-HeartbeatJob.ps1')
    . (Join-Path $script:Root 'engine\_shared\SI-HeartbeatFields.ps1')
    . (Join-Path $script:Root 'engine\_shared\data-sql\SI-DataStatistics.ps1')
    if (-not ('SIv3Test.FakeSqlException' -as [type])) {
        Add-Type -Language CSharp -TypeDefinition @'
namespace SIv3Test {
    public class FakeSqlError { public int Number { get; set; } public string Message { get; set; } }
    public class FakeSqlException : System.Exception {
        public System.Collections.Generic.List<FakeSqlError> Errors { get; private set; }
        public int Number { get { return Errors.Count > 0 ? Errors[0].Number : 0; } }
        public FakeSqlException(string message, params FakeSqlError[] errors) : base(message) { Errors = new System.Collections.Generic.List<FakeSqlError>(errors); }
    }
}
'@
    }
    $script:Op = { param($t, $i, $s, $p, $age) [pscustomobject]@{ Table = $t; Index = $i; State = $s; Percent = $p; AgeMinutes = $age } }
    $script:Row = { param($t, $i, $s, [datetime]$since, $stmt) [pscustomobject]@{ Table = $t; Name = $i; State = $s; Statement = $(if ($null -ne $stmt) { $stmt } else { 'CREATE INDEX {0} ON {1} (CollectionId)' -f $i, $t }); SinceUtc = $since; EstMinutes = 30; ForcedUtc = $null; LastStartUtc = $null } }
    $script:RaAssetStmt = 'CREATE INDEX IX_Finding_RaAsset ON sidata.Finding (CollectionId, RaAssetId) INCLUDE (AssetKey, ExemptionId) WITH (ONLINE = ON, RESUMABLE = ON, MAX_DURATION = 40 MINUTES)'
    $script:RaOrderStmt = 'CREATE INDEX IX_Finding_RaOrderKey ON sidata.Finding (CollectionId, RaSort DESC, RaDedup, RaSeq) INCLUDE (RaReport, RaInView)'
    $script:ShippedOf = { param([string[]]$Keys, [bool]$Known = $true) $h = @{}; foreach ($k in $Keys) { $h[$k.ToLowerInvariant()] = '' }; [pscustomobject]@{ Known = $Known; Keys = $h } }
    # the job with every outside call a seam; $W collects what it did
    function script:Invoke-Job {
        param([object[]]$Rows, [object[]]$Ops, $Shipped, [string]$Table = '', [string]$Index = '', [scriptblock]$Build, [scriptblock]$AbortOrphans, [bool]$OpsKnown = $true)
        $w = [pscustomobject]@{ Built = (New-Object System.Collections.Generic.List[string]); Saves = (New-Object System.Collections.Generic.List[string]); Log = (New-Object System.Collections.Generic.List[string]); Order = (New-Object System.Collections.Generic.List[string]); Done = @{} }
        $opsNow = { param($t, $i) $o = @($Ops | Where-Object { $_.Table -eq $t -and $_.Index -eq $i })[0]; if ($o -and -not $w.Done.ContainsKey($i)) { [pscustomobject]@{ State = $o.State; Percent = [int]$o.Percent } } else { $null } }.GetNewClosure()
        $bs = if ($Build) { $Build } else { { param($sql, $interrupt, $onInterrupt) $w.Built.Add($sql); $w.Order.Add('build'); if ($sql -match 'INDEX \[?(\w+)\]?') { $w.Done[$Matches[1]] = $true }; 5.0 }.GetNewClosure() }
        $seams = @{
            Rows = { $Rows }.GetNewClosure()
            ResumableOps = { [pscustomobject]@{ Known = $OpsKnown; Ops = @($Ops); Why = $(if ($OpsKnown) { '' } else { 'denied' }) } }.GetNewClosure()
            Shipped = { $Shipped }.GetNewClosure()
            Save = { param($t, $i, $st, $why, $f) $w.Saves.Add(('{0}:{1}' -f $i, $st)); $true }.GetNewClosure()
            UpdateFirst = { '' }; OtherRunning = { '' }; Gate = { param($h) [pscustomobject]@{ Go = $true; Reason = ''; LockTaken = $false } }; ExitGate = { param($h) }; Beat = { param($h, $x) $true }
            Exists = { param($t, $i) $w.Done.ContainsKey($i) }.GetNewClosure()
            ResumableOp = $opsNow
            Build = $bs; Rate = { param($t, $s) }; Stall = { param($i, $m) 0 }
            AbortOrphans = $(if ($AbortOrphans) { $AbortOrphans } else { { param($o) $w.Order.Add('abort'); [pscustomobject]@{ Aborted = @($o); Failed = @(); Lines = @(@($o) | ForEach-Object { [pscustomobject]@{ Level = 'WARN'; Text = ('aborted {0}' -f $_.Index) } }) } }.GetNewClosure() })
        }
        $r = Invoke-SIIndexBuildJob -Store ([pscustomobject]@{ Invoke = { throw 'no database in this test' } }) -Holder 'h' -Request ([pscustomobject]@{ Table = $Table; Index = $Index; Minutes = 60; Force = $false }) -Seams $seams -Log { param($m) $w.Log.Add($m) }.GetNewClosure()
        [pscustomobject]@{ R = $r; W = $w }
    }
}

Describe 'ORDER (pure): Get-SIIndexBuildPausedFirst' -Tag 'none' {
    It 'THE INCIDENT: RaOrderKey picked, RaAsset PAUSED at 100 % with its row -> RaAsset is resumed first' {
        $pick = & $script:Row 'sidata.Finding' 'IX_Finding_RaOrderKey' 'waiting' ([datetime]'2026-12-01') $script:RaOrderStmt
        $rows = @($pick, (& $script:Row 'sidata.Finding' 'IX_Finding_RaAsset' 'paused' ([datetime]'2026-12-05') $script:RaAssetStmt))
        $p = Get-SIIndexBuildPausedFirst -Row $pick -Ops @((& $script:Op 'sidata.Finding' 'IX_Finding_RaAsset' 'PAUSED' 100.0 1500)) -Rows $rows -Shipped (& $script:ShippedOf @())
        $p.Action | Should -Be 'resume'
        $p.Row.Name | Should -Be 'IX_Finding_RaAsset'
        $p.Why | Should -Be 'IX_Finding_RaAsset on sidata.Finding is left paused (100 %) -- it is resumed first: IX_Finding_RaOrderKey cannot be built beside it'
        @($p.Aborts).Count | Should -Be 0
    }
    It 'a paused build with NO row of its own that SecurityInsight ships is resumed first, from a row made with the shipped statement' {
        $pick = & $script:Row 'sidata.Finding' 'IX_Finding_RaOrderKey' 'waiting' ([datetime]'2026-12-01')
        $sh = [pscustomobject]@{ Known = $true; Keys = @{ 'sidata.finding|ix_finding_raasset' = 'CREATE INDEX IX_Finding_RaAsset ON sidata.Finding (CollectionId, RaAssetId) INCLUDE (AssetKey, ExemptionId)' } }
        $p = Get-SIIndexBuildPausedFirst -Row $pick -Ops @((& $script:Op 'sidata.Finding' 'IX_Finding_RaAsset' 'PAUSED' 35.0 60)) -Rows @($pick) -Shipped $sh
        $p.Action | Should -Be 'resume'
        $p.Row.Name | Should -Be 'IX_Finding_RaAsset'; $p.Row.Made | Should -BeTrue
        $p.Row.Statement | Should -Match '^CREATE INDEX IX_Finding_RaAsset ON sidata\.Finding'
    }
    It 'a paused build on ANOTHER table also goes first -- no new index anywhere while one is paused' {
        $pick = & $script:Row 'sidata.Finding' 'IX_Finding_RaOrderKey' 'waiting' ([datetime]'2026-12-01')
        $other = & $script:Row 'sidata.CiRecord' 'IX_CiRecord_ScopeOut' 'paused' ([datetime]'2026-12-03')
        $p = Get-SIIndexBuildPausedFirst -Row $pick -Ops @((& $script:Op 'sidata.CiRecord' 'IX_CiRecord_ScopeOut' 'PAUSED' 12.0 60)) -Rows @($pick, $other) -Shipped (& $script:ShippedOf @())
        $p.Action | Should -Be 'resume'; $p.Row.Name | Should -Be 'IX_CiRecord_ScopeOut'
        $p.Why | Should -Match 'no new index \(IX_Finding_RaOrderKey\) starts while a build is left paused'
    }
    It 'the highest percent goes first' {
        $pick = & $script:Row 'sidata.Finding' 'IX_New' 'waiting' ([datetime]'2026-12-01')
        $rows = @($pick, (& $script:Row 'sidata.Ci' 'IX_Ci_Name' 'paused' ([datetime]'2026-12-02')), (& $script:Row 'sidata.CiRecord' 'IX_CiRecord_ScopeOut' 'paused' ([datetime]'2026-12-02')))
        $ops = @((& $script:Op 'sidata.Ci' 'IX_Ci_Name' 'PAUSED' 20.0 60), (& $script:Op 'sidata.CiRecord' 'IX_CiRecord_ScopeOut' 'PAUSED' 99.5 30))
        (Get-SIIndexBuildPausedFirst -Row $pick -Ops $ops -Rows $rows -Shipped (& $script:ShippedOf @())).Row.Name | Should -Be 'IX_CiRecord_ScopeOut'
    }
    It 'an ORPHAN (not shipped, no row) is aborted; with nothing else paused the picked index is built after it' {
        $pick = & $script:Row 'sidata.Finding' 'IX_Finding_RaOrderKey' 'waiting' ([datetime]'2026-12-01')
        $p = Get-SIIndexBuildPausedFirst -Row $pick -Ops @((& $script:Op 'sidata.Finding' 'IX_Finding_Old' 'PAUSED' 40.0 90)) -Rows @($pick) -Shipped (& $script:ShippedOf @('sidata.Finding|IX_Finding_RaAsset'))
        $p.Action | Should -Be 'build'
        @($p.Aborts).Count | Should -Be 1
        $p.Aborts[0].Index | Should -Be 'IX_Finding_Old'
        $p.Aborts[0].Reason | Should -Match 'not an index SecurityInsight ships'
    }
    It 'whether it is shipped cannot be read -> NOT NOW, nothing aborted on a guess, no new index' {
        $pick = & $script:Row 'sidata.Finding' 'IX_Finding_RaOrderKey' 'waiting' ([datetime]'2026-12-01')
        foreach ($sh in @($null, (& $script:ShippedOf @() $false))) {
            $p = Get-SIIndexBuildPausedFirst -Row $pick -Ops @((& $script:Op 'sidata.Finding' 'IX_Finding_Old' 'PAUSED' 40.0 90)) -Rows @($pick) -Shipped $sh
            $p.Action | Should -Be 'wait'; @($p.Aborts).Count | Should -Be 0
        }
    }
    It 'a build RUNNING on the picked table -> not now; the picked index''s OWN paused build -> built (resumed) as it is' {
        $pick = & $script:Row 'sidata.Finding' 'IX_Finding_RaOrderKey' 'waiting' ([datetime]'2026-12-01')
        (Get-SIIndexBuildPausedFirst -Row $pick -Ops @((& $script:Op 'sidata.Finding' 'IX_Finding_RaAsset' 'RUNNING' 50.0 $null)) -Rows @($pick) -Shipped (& $script:ShippedOf @())).Action | Should -Be 'wait'
        (Get-SIIndexBuildPausedFirst -Row $pick -Ops @((& $script:Op 'sidata.Finding' 'IX_Finding_RaOrderKey' 'PAUSED' 50.0 60)) -Rows @($pick) -Shipped (& $script:ShippedOf @())).Action | Should -Be 'build'
    }
    It 'the finding history''s members keep their own steps (never counted, never the pick''s blocker); unreadable ops = built as asked' {
        $pick = & $script:Row 'sidata.Finding' 'IX_Finding_RaOrderKey' 'waiting' ([datetime]'2026-12-01')
        (Get-SIIndexBuildPausedFirst -Row $pick -Ops @((& $script:Op 'sidata.FindingStateMember' 'IX_FindingStateMember_Asset' 'PAUSED' 50.0 60)) -Rows @($pick) -Shipped (& $script:ShippedOf @())).Action | Should -Be 'build'
        $m = & $script:Row 'sidata.FindingStateMember' 'IX_FindingStateMember_Asset' 'waiting' ([datetime]'2026-12-01')
        (Get-SIIndexBuildPausedFirst -Row $m -Ops @((& $script:Op 'sidata.Finding' 'IX_Finding_RaAsset' 'PAUSED' 50.0 60)) -Rows @($m) -Shipped (& $script:ShippedOf @())).Action | Should -Be 'build'
        (Get-SIIndexBuildPausedFirst -Row $pick -Ops @() -OpsKnown $false -Rows @($pick)).Action | Should -Be 'build'
    }
}

Describe 'ORDER (the job, seams): paused first, never a new index beside it, orphans aborted' {
    It 'THE INCIDENT REPLAYED: the runner names RaOrderKey, RaAsset is PAUSED at 100 % -> ONE statement: RESUME of RaAsset; RaOrderKey never started' {
        $rows = @((& $script:Row 'sidata.Finding' 'IX_Finding_RaOrderKey' 'waiting' ([datetime]'2026-12-01') $script:RaOrderStmt), (& $script:Row 'sidata.Finding' 'IX_Finding_RaAsset' 'paused' ([datetime]'2026-12-05') $script:RaAssetStmt))
        $x = Invoke-Job -Rows $rows -Ops @((& $script:Op 'sidata.Finding' 'IX_Finding_RaAsset' 'PAUSED' 100.0 1500)) -Shipped (Get-SIIndexShippedList) -Table 'sidata.Finding' -Index 'IX_Finding_RaOrderKey'
        @($x.W.Built) | Should -Be @('ALTER INDEX [IX_Finding_RaAsset] ON [sidata].[Finding] RESUME WITH (MAX_DURATION = 60 MINUTES)')
        @($x.W.Built | Where-Object { $_ -match 'RaOrderKey' }).Count | Should -Be 0
        $x.R.Outcome | Should -Be 'built'; $x.R.Index | Should -Be 'IX_Finding_RaAsset'
        @($x.W.Log | Where-Object { $_ -match '^INDEX-BUILD outcome=built index=sidata\.Finding/IX_Finding_RaAsset$' }).Count | Should -Be 1
    }
    It 'NO row for the paused build (the shipped list knows it): resumed first, its row written paused WITH its statement' {
        $rows = @((& $script:Row 'sidata.Finding' 'IX_Finding_RaOrderKey' 'waiting' ([datetime]'2026-12-01') $script:RaOrderStmt))
        $x = Invoke-Job -Rows $rows -Ops @((& $script:Op 'sidata.Finding' 'IX_Finding_RaAsset' 'PAUSED' 35.0 600)) -Shipped (Get-SIIndexShippedList) -Table 'sidata.Finding' -Index 'IX_Finding_RaOrderKey'
        @($x.W.Built) | Should -Be @('ALTER INDEX [IX_Finding_RaAsset] ON [sidata].[Finding] RESUME WITH (MAX_DURATION = 60 MINUTES)')
        $x.W.Saves[0] | Should -Be 'IX_Finding_RaAsset:paused'
    }
    It 'a NEW index on the same table is NEVER started while a build there is paused and cannot be classified (not now, nothing built)' {
        $rows = @((& $script:Row 'sidata.Finding' 'IX_Finding_RaOrderKey' 'waiting' ([datetime]'2026-12-01') $script:RaOrderStmt))
        $x = Invoke-Job -Rows $rows -Ops @((& $script:Op 'sidata.Finding' 'IX_Finding_Mystery' 'PAUSED' 35.0 600)) -Shipped (& $script:ShippedOf @() $false) -Table 'sidata.Finding' -Index 'IX_Finding_RaOrderKey'
        $x.W.Built.Count | Should -Be 0
        $x.R.Outcome | Should -Be 'not-now'
        $x.R.Line | Should -Match 'IX_Finding_Mystery on sidata\.Finding is left paused \(35 %\) and whether SecurityInsight ships it could not be read'
    }
    It 'an ORPHAN is ABORTED first (said), THEN the picked index is built; an abort that fails starts nothing' {
        $rows = @((& $script:Row 'sidata.Finding' 'IX_Finding_RaOrderKey' 'waiting' ([datetime]'2026-12-01') $script:RaOrderStmt))
        $ops = @((& $script:Op 'sidata.Finding' 'IX_Finding_Old' 'PAUSED' 40.0 90))
        $x = Invoke-Job -Rows $rows -Ops $ops -Shipped (Get-SIIndexShippedList) -Table 'sidata.Finding' -Index 'IX_Finding_RaOrderKey'
        @($x.W.Order) | Should -Be @('abort', 'build') -Because 'the orphan goes before any new index'
        $x.W.Built[0] | Should -Match '^CREATE INDEX IX_Finding_RaOrderKey ON sidata\.Finding .* WITH \(ONLINE = ON, RESUMABLE = ON, MAX_DURATION = 60 MINUTES\)$'
        @($x.W.Log | Where-Object { $_ -eq 'index build: WARNING: aborted IX_Finding_Old' }).Count | Should -Be 1
        $bad = { param($o) [pscustomobject]@{ Aborted = @(); Failed = @([pscustomobject]@{ Op = $o[0]; Why = 'error 1222: Lock request time out period exceeded.' }); Lines = @() } }
        $y = Invoke-Job -Rows $rows -Ops $ops -Shipped (Get-SIIndexShippedList) -Table 'sidata.Finding' -Index 'IX_Finding_RaOrderKey' -AbortOrphans $bad
        $y.W.Built.Count | Should -Be 0
        $y.R.Outcome | Should -Be 'failed'
        $y.R.Line | Should -Match 'could not be aborted \(error 1222: Lock request time out period exceeded\.\) -- nothing new is started beside them'
    }
    It 'the orphan abort itself (the clear run''s statement, row reset, audit row): Invoke-SIIndexBuildOrphanAbort' {
        $calls = New-Object System.Collections.Generic.List[string]
        $inv = { param($s, $p, $m) $calls.Add($s); if ($s -match 'ABORT') { return , @(@{ Aborted = 1; Gone = 1; Error = $null }) }; , @(@{ N = 1 }) }.GetNewClosure()
        $o = [pscustomobject]@{ Table = 'sidata.Finding'; Index = 'IX_Finding_Old'; Percent = 40.0; AgeMinutes = 90; RowState = ''; Reason = 'it is not an index SecurityInsight ships' }
        $r = Invoke-SIIndexBuildOrphanAbort -Invoke $inv -Orphans @($o) -For 'the index build job' -Audit { param($x, $y, $z) $true }
        @($r.Aborted).Count | Should -Be 1
        $calls[0] | Should -Match 'ALTER INDEX '' \+ QUOTENAME\(@I\)'
        $calls[1] | Should -Match "UPDATE cfg\.IndexBuild SET State = N'waiting'"
        $r.Lines[0].Text | Should -Match '^the index build of IX_Finding_Old on sidata\.Finding was left paused \(40 % done, for 1 h 30 min\) -- it was aborted so the index build job can run, because it is not an index SecurityInsight ships'
    }
}

Describe 'ORDER: the runner''s pick and the job''s own pick take a row recorded paused first' {
    It 'Get-SIIndexBuildWindowDecision: the paused row wins over an older waiting one (the incident''s pick was the older RaOrderKey)' {
        $now = [datetime]'2026-12-06T00:16:00Z'
        $rows = @((& $script:Row 'sidata.Finding' 'IX_Finding_RaOrderKey' 'waiting' ([datetime]'2026-11-29') $script:RaOrderStmt), (& $script:Row 'sidata.Finding' 'IX_Finding_RaAsset' 'paused' ([datetime]'2026-12-05') $script:RaAssetStmt))
        $d = Get-SIIndexBuildWindowDecision -Rows $rows -NowUtc $now -NextRunUtc $now.AddHours(8) -Busy ([pscustomobject]@{ Busy = $false; Why = '' })
        $d.Start | Should -BeTrue; $d.Index.Name | Should -Be 'IX_Finding_RaAsset'
        $g = Get-SIIndexBuildWindowDecision -Rows $rows -NowUtc $now -NextRunUtc $now -Busy ([pscustomobject]@{ Busy = $false; Why = '' }) -StartDue $true
        $g.Index.Name | Should -Be 'IX_Finding_RaAsset' -Because 'the gap before a scheduled run on a back-to-back install takes the paused build too'
    }
    It 'Select-SIIndexBuildJobRow (no row named): the paused row first' {
        $rows = @((& $script:Row 'sidata.Finding' 'IX_Finding_RaOrderKey' 'waiting' ([datetime]'2026-11-29')), (& $script:Row 'sidata.Finding' 'IX_Finding_RaAsset' 'paused' ([datetime]'2026-12-05')))
        (Select-SIIndexBuildJobRow -Rows $rows).Name | Should -Be 'IX_Finding_RaAsset'
    }
}

Describe 'ORDER: the update''s large-index step' {
    BeforeAll {
        $script:IxNew = [pscustomobject]@{ Name = 'IX_Finding_Remediation'; Table = 'sidata.Finding'; Statement = 'CREATE INDEX IX_Finding_Remediation ON sidata.Finding (CollectionId, RemediationKey)'; Start = 0; Length = 0 }
        $script:IxP = [pscustomobject]@{ Name = 'IX_Finding_RaAsset'; Table = 'sidata.Finding'; Statement = 'CREATE INDEX IX_Finding_RaAsset ON sidata.Finding (CollectionId, RaAssetId) INCLUDE (AssetKey, ExemptionId)'; Start = 0; Length = 0 }
        # a database whose state follows what ran: a RESUME finishes the build, a CREATE beside a paused build is refused (10637)
        function script:New-StepDb([string[]]$Paused) {
            $s = [pscustomobject]@{ Paused = [System.Collections.Generic.List[string]]::new([string[]]$Paused); Built = (New-Object System.Collections.Generic.List[string]); Ran = (New-Object System.Collections.Generic.List[string]) }
            $s | Add-Member -NotePropertyName Invoke -NotePropertyValue ({
                param($sql, $p, $mode)
                $rows = New-Object System.Collections.Generic.List[object]
                $rows.Add(@{ K = 'edition'; A = '5'; B = ''; N = 0 })
                foreach ($i in $s.Built) { $rows.Add(@{ K = 'index'; A = 'sidata.Finding'; B = $i; N = 0 }) }
                foreach ($i in $s.Paused) { $rows.Add(@{ K = 'build'; A = 'sidata.Finding'; B = "$i|PAUSED"; N = 99 }) }
                $rows.ToArray()
            }.GetNewClosure())
            $s | Add-Member -NotePropertyName Run -NotePropertyValue ({
                param($q)
                $s.Ran.Add($q)
                if ($q -match '^ALTER INDEX (\w+) ON \S+ RESUME') { $null = $s.Paused.Remove($Matches[1]); $s.Built.Add($Matches[1]); return }
                if ($q -match '^CREATE INDEX (\w+)') { if ($s.Paused.Count) { throw "Cannot perform this operation on 'object' with ID 5 as one or more indexes are currently in resumable index rebuild state." }; $s.Built.Add($Matches[1]) }
            }.GetNewClosure())
            $s
        }
    }
    It 'the paused one is RESUMED first though the file lists the new one first; then the new one is created' {
        $db = New-StepDb @('IX_Finding_RaAsset')
        $r = Invoke-SIProSchemaIndexStep -Deferred @($script:IxNew, $script:IxP) -Invoke $db.Invoke -Run $db.Run -BudgetMinutes 40
        $db.Ran[0] | Should -Match '^ALTER INDEX IX_Finding_RaAsset ON sidata\.Finding RESUME'
        $db.Ran[1] | Should -Match '^CREATE INDEX IX_Finding_Remediation ON sidata\.Finding'
        @($r.Built) | Should -Be @('IX_Finding_RaAsset', 'IX_Finding_Remediation')
        @($r.Warnings).Count | Should -Be 0 -Because 'nothing was refused'
    }
    It 'a build paused on the table that is NOT the update''s own (the job''s): the new index is not started, it waits -- no refused CREATE' {
        $db = New-StepDb @('IX_Finding_RaOrderKey')
        $lines = New-Object System.Collections.Generic.List[string]
        $r = Invoke-SIProSchemaIndexStep -Deferred @($script:IxNew) -Invoke $db.Invoke -Run $db.Run -BudgetMinutes 40 -Log { param($m) $lines.Add($m) }.GetNewClosure()
        $db.Ran.Count | Should -Be 0
        @($r.Pending) | Should -Be @('IX_Finding_Remediation')
        @($lines | Where-Object { $_ -match 'IX_Finding_Remediation on sidata\.Finding: not started -- IX_Finding_RaOrderKey on sidata\.Finding is paused at 99% \(resumable\); it is finished first' }).Count | Should -Be 1
    }
    It 'pure: Get-SIProSchemaPausedFirstOrder (highest percent first, then file order) and Get-SIProSchemaBlockingBuild' {
        $st = [pscustomobject]@{ Builds = @{ 'sidata.finding|ix_a' = [pscustomobject]@{ State = 'PAUSED'; Percent = 10; Name = 'IX_A' }; 'sidata.finding|ix_b' = [pscustomobject]@{ State = 'PAUSED'; Percent = 90; Name = 'IX_B' } } }
        $d = @('IX_N1', 'IX_A', 'IX_N2', 'IX_B') | ForEach-Object { [pscustomobject]@{ Name = $_; Table = 'sidata.Finding' } }
        @(Get-SIProSchemaPausedFirstOrder -Deferred $d -State $st | ForEach-Object { $_.Name }) | Should -Be @('IX_B', 'IX_A', 'IX_N1', 'IX_N2')
        (Get-SIProSchemaBlockingBuild -Index $d[0] -State $st).Name | Should -Be 'IX_A'
        Get-SIProSchemaBlockingBuild -Index ([pscustomobject]@{ Name = 'IX_X'; Table = 'sidata.Ci' }) -State $st | Should -BeNullOrEmpty
    }
}

Describe 'ORDER: the shipped list' {
    It 'the schema files and the code''s lists are read: RaAsset (schema), RaOrderKey (code), a read index, a member index' {
        $s = Get-SIIndexShippedList
        $s.Known | Should -BeTrue
        foreach ($k in 'sidata.finding|ix_finding_raasset', 'sidata.finding|ix_finding_raorderkey', 'sidata.ci|ix_ci_name', 'sidata.findingstatemember|ix_findingstatemember_asset') { $s.Keys.ContainsKey($k) | Should -BeTrue -Because $k }
        $s.Keys['sidata.finding|ix_finding_raasset'] | Should -Be 'CREATE INDEX IX_Finding_RaAsset ON sidata.Finding (CollectionId, RaAssetId) INCLUDE (AssetKey, ExemptionId)'
        $s.Keys.ContainsKey('sidata.finding|ix_finding_old') | Should -BeFalse
    }
    It 'a schema file that cannot be read = not known (nothing is ever aborted then)' {
        (Get-SIIndexShippedList -SchemaText @()).Known | Should -BeFalse
        $one = Get-SIIndexSchemaStatements -Text "IF NOT EXISTS (SELECT 1) EXEC (N'CREATE INDEX IX_A ON sidata.T (a, b) INCLUDE (c)');`nCREATE INDEX IX_B ON sidata.T (x)`nGO`nSELECT 1;"
        @($one).Count | Should -Be 2
        $one[0].Statement | Should -Be 'CREATE INDEX IX_A ON sidata.T (a, b) INCLUDE (c)'
        $one[1].Statement | Should -Be '' -Because 'a statement that runs into a GO is not taken as plain'
    }
}

Describe 'ERROR: the SQL error is logged in full on ONE line' {
    It 'Format-SIIndexBuildError: every error with its number, line breaks gone, 10637 said; through PowerShell''s wrappers' {
        $e = [SIv3Test.FakeSqlException]::new('x', [SIv3Test.FakeSqlError]@{ Number = 10637; Message = "Cannot perform this operation on 'object' with ID 1157579162 as one or more indexes are currently in resumable index rebuild state.`r`nPlease refer to sys.index_resumable_operations for more details." })
        $t = Format-SIIndexBuildError -Exception $e
        $t | Should -Be "error 10637: Cannot perform this operation on 'object' with ID 1157579162 as one or more indexes are currently in resumable index rebuild state. Please refer to sys.index_resumable_operations for more details. -- SQL Server refuses another index operation on a table while a resumable index build there is paused"
        $t | Should -Not -Match '[\r\n]'
        $wrapped = [System.Management.Automation.MethodInvocationException]::new('Exception calling "Wait"', [System.AggregateException]::new($e))
        Format-SIIndexBuildError -Exception $wrapped | Should -Be $t
        $two = [SIv3Test.FakeSqlException]::new('x', [SIv3Test.FakeSqlError]@{ Number = 1750; Message = 'Could not create constraint or index.' }, [SIv3Test.FakeSqlError]@{ Number = 1505; Message = 'duplicate key' })
        Format-SIIndexBuildError -Exception $two | Should -Be 'error 1750: Could not create constraint or index. | error 1505: duplicate key'
    }
    It 'never empty: an exception with no text says its type' {
        Format-SIIndexBuildError -Exception ([System.InvalidOperationException]::new('')) | Should -Match '^.+$'
        Format-SIIndexBuildError -Exception ([SIv3Test.FakeSqlException]::new('')) | Should -Be 'no error text (SIv3Test.FakeSqlException)'
        Format-SIIndexBuildError -Exception $null | Should -Be 'no error text (no exception)'
    }
    It 'the job: a build SQL Server refuses -> ONE WARNING line with the error and its number, then the outcome line -- no empty line' {
        $rows = @((& $script:Row 'sidata.Finding' 'IX_Finding_RaOrderKey' 'waiting' ([datetime]'2026-12-01') $script:RaOrderStmt))
        $throw = { param($sql, $i, $o) throw [SIv3Test.FakeSqlException]::new('x', [SIv3Test.FakeSqlError]@{ Number = 10637; Message = "Cannot perform this operation on 'object' with ID 5 as one or more indexes are currently in resumable index rebuild state.`r`n" }) }
        $x = Invoke-Job -Rows $rows -Ops @() -OpsKnown $false -Shipped $null -Table 'sidata.Finding' -Index 'IX_Finding_RaOrderKey' -Build $throw
        $x.R.Outcome | Should -Be 'failed'
        $warn = @($x.W.Log | Where-Object { $_ -match '^index build: WARNING: IX_Finding_RaOrderKey on sidata\.Finding: the build in an idle window failed \(error 10637: Cannot perform this operation' })
        $warn.Count | Should -Be 1
        $warn[0] | Should -Match 'SQL Server refuses another index operation on a table while a resumable index build there is paused\) -- it waits for the next window'
        @($x.W.Log | Where-Object { -not "$_".Trim() -or $_ -match '[\r\n]' }).Count | Should -Be 0 -Because 'an empty line is where the error was lost on 12-06'
        $x.W.Log[$x.W.Log.Count - 1] | Should -Be 'INDEX-BUILD outcome=failed index=sidata.Finding/IX_Finding_RaOrderKey'
    }
    It 'WIRING: the job''s entry writes every line as ONE line' {
        $f = [IO.File]::ReadAllText((Join-Path $script:Root 'engine\index-build\Invoke-SIIndexBuildJob.ps1'))
        $f | Should -Match ([regex]::Escape("`$log = { param([string]`$m) Write-Host ('[{0:u}] {1}' -f [datetime]::UtcNow, ((`"`$m`" -replace '[\r\n]+', ' ').TrimEnd())) }"))
        $j = [IO.File]::ReadAllText((Join-Path $script:Root 'engine\index-build\SI-IndexBuildJob.ps1'))
        $j | Should -Match ([regex]::Escape("else { `$err = Format-SIIndexBuildError -Exception `$_.Exception }"))
    }
}

Describe 'HEALTH: the heartbeat''s Database.pausedIndexOps and Database.statsRefreshFailed' {
    BeforeAll {
        $script:Now = [datetime]'2026-12-07T16:00:00Z'
        $script:OnlyDb = @{ Database = $true; Pipeline = $false; Jobs = $false; Sources = $false; Update = $false; Mail = $false; Warnings = $false; Security = $false
                            Published = $false; DataOut = $false; BuildPool = $false; UplinkBacklog = $false }
        $script:Six = @('tier', 'dtu', 'maxSizeMb', 'usedMb', 'peakLogWritePct1h', 'minutesAtLimit1h')
        $script:FailRow = { param($txt) [pscustomobject]@{ K = 'state'; Name = 'StatisticsRefreshFailed'; T1 = $script:Now; Txt = $txt } }
        function script:Get-Db {
            param([object[]]$PausedRows, [object[]]$CfgRows, [scriptblock]$Log = { param($l) })
            $a = @{ Ring = 0; NowUtc = $script:Now; Switch = $script:OnlyDb; Counts = @{ sqlUsedMb = 2007; sqlMaxMb = 4096 }; Log = $Log }
            if ($PSBoundParameters.ContainsKey('PausedRows')) { $a['DatabasePausedRows'] = $PausedRows }
            if ($PSBoundParameters.ContainsKey('CfgRows')) { $a['CfgRows'] = $CfgRows }
            (New-SIHeartbeatFields @a)['Database']
        }
        $script:Paused100 = [pscustomobject]@{ T = 'sidata.Finding'; I = 'IX_Finding_RaAsset'; S = 'PAUSED'; P = 100.0; SinceUtc = [datetime]::SpecifyKind([datetime]'2026-12-07T15:41:00', 'Unspecified'); Over = 0 }
    }
    It 'the contract: exactly the agreed names, the LAST keys, behind a switch that is on' {
        $c = Get-SIHeartbeatFieldsContract
        @($c.DatabaseHealthFields) | Should -Be @('pausedIndexOps', 'statsRefreshFailed')
        @($c.DatabasePausedFields) | Should -Be @('count', 'oldestPausedSinceUtc', 'table', 'index', 'percent')
        @($c.DatabaseStatsFailFields) | Should -Be @('count24h', 'lastUtc')
        $c.DatabaseSendHealth | Should -BeTrue
        $c.Names | Should -Not -Contain 'pausedIndexOps' -Because 'no new top-level heartbeat key'
    }
    It 'THE INCIDENT: RaAsset paused at 100 % since 15:41, two failed refreshes in 24 h -> both keys, last, exactly shaped' {
        $d = Get-Db -PausedRows @($script:Paused100) -CfgRows @((& $script:FailRow '{"at":["2026-12-06T09:00:00Z","2026-12-07T03:10:00Z","2026-12-07T14:55:00Z"],"last":"2026-12-07T14:55:00Z"}'))
        @($d.PSObject.Properties.Name) | Should -Be ($script:Six + @('pausedIndexOps', 'statsRefreshFailed'))
        $d.pausedIndexOps.count | Should -Be 1
        $d.pausedIndexOps.oldestPausedSinceUtc | Should -Be '2026-12-07T15:41:00Z'
        $d.pausedIndexOps.table | Should -Be 'sidata.Finding'; $d.pausedIndexOps.index | Should -Be 'IX_Finding_RaAsset'; $d.pausedIndexOps.percent | Should -Be 100
        $d.statsRefreshFailed.count24h | Should -Be 2
        $d.statsRefreshFailed.lastUtc | Should -Be '2026-12-07T14:55:00Z'
        Test-SIHeartbeatField -Name 'Database' -Value $d | Should -BeNullOrEmpty
        ($d | ConvertTo-Json -Compress -Depth 5) | Should -Match '"pausedIndexOps":\{"count":1,"oldestPausedSinceUtc":"2026-12-07T15:41:00Z","table":"sidata.Finding","index":"IX_Finding_RaAsset","percent":100(\.0)?\},"statsRefreshFailed":\{"count24h":2,"lastUtc":"2026-12-07T14:55:00Z"\}\}$'
    }
    It 'nothing paused, nothing failed: count 0 with the other four null; { 0, null }' {
        $p = ConvertFrom-SIHeartbeatPausedIndex -Rows @()
        $p.count | Should -Be 0; $null -eq $p.oldestPausedSinceUtc -and $null -eq $p.table -and $null -eq $p.index -and $null -eq $p.percent | Should -BeTrue
        $s = Get-SIHeartbeatStatsFailed -Rows @() -NowUtc $script:Now
        $s.count24h | Should -Be 0; $s.lastUtc | Should -BeNullOrEmpty
        $d = Get-Db -PausedRows @() -CfgRows @((& $script:FailRow '{"at":[],"last":null}'))
        Test-SIHeartbeatField -Name 'Database' -Value $d | Should -BeNullOrEmpty
        $d.pausedIndexOps.count | Should -Be 0
    }
    It 'the OLDEST is named; a RUNNING build counts only past the longest window (Over); a resumed RUNNING one does not' {
        $rows = @($script:Paused100,
                  [pscustomobject]@{ T = 'sidata.Ci'; I = 'IX_Ci_Name'; S = 'PAUSED'; P = 12.34; SinceUtc = [datetime]'2026-12-05T10:00:00'; Over = 0 },
                  [pscustomobject]@{ T = 'sidata.CiRecord'; I = 'IX_CiRecord_ScopeOut'; S = 'RUNNING'; P = 50.0; SinceUtc = [datetime]'2026-12-01T10:00:00'; Over = 0 },
                  [pscustomobject]@{ T = 'sidata.CiFindingState'; I = 'IX_CiFindingState_Closed'; S = 'RUNNING'; P = 5.0; SinceUtc = [datetime]'2026-12-06T10:00:00'; Over = 1 })
        $p = ConvertFrom-SIHeartbeatPausedIndex -Rows $rows
        $p.count | Should -Be 3
        $p.index | Should -Be 'IX_Ci_Name'; $p.percent | Should -Be 12.3; $p.oldestPausedSinceUtc | Should -Be '2026-12-05T10:00:00Z'
        Get-SIHeartbeatPausedIndexSql | Should -Match 'r\.last_pause_time IS NULL AND DATEDIFF\(MINUTE, r\.start_time, SYSDATETIME\(\)\) > 1455'
        Get-SIHeartbeatPausedIndexSql | Should -Match 'DATEADD\(MINUTE, DATEDIFF\(MINUTE, SYSDATETIME\(\), SYSUTCDATETIME\(\)\)' -Because 'the times are sent in UTC'
    }
    It 'a read that fails leaves THAT key out, said once -- never the rest of Database, never a failed heartbeat' {
        $global:SI_HeartbeatFieldProblemsSaid = $false
        $said = New-Object System.Collections.Generic.List[string]
        # (a test session reads no database: the answer handed in does not pass -- a name that is not a table)
        $bad = @([pscustomobject]@{ T = "sidata.Finding'; --"; I = 'IX_A'; S = 'PAUSED'; P = 1.0; SinceUtc = [datetime]'2026-12-07T10:00:00'; Over = 0 })
        $d = Get-Db -PausedRows $bad -CfgRows @((& $script:FailRow '{"at":["2026-12-07T14:55:00Z"],"last":"2026-12-07T14:55:00Z"}')) -Log { param($l) $said.Add($l) }.GetNewClosure()
        @($d.PSObject.Properties.Name) | Should -Be ($script:Six + @('statsRefreshFailed'))
        $said.Count | Should -Be 1
        $said[0] | Should -Match 'a database health key was left out: Database\.pausedIndexOps\.table is not a table name'
        # the read itself: in its own try, the failure said and the key left out (WIRING -- a test session never reads)
        $hf = [IO.File]::ReadAllText((Join-Path $script:Root 'engine\_shared\SI-HeartbeatFields.ps1'))
        $hf | Should -Match ([regex]::Escape("} catch { `$pz = `$null; `$problems.Add(('the paused index builds could not be read ({0}) -- Database goes without pausedIndexOps' -f `$_.Exception.Message)) }"))
        # a record that is not whole: statsRefreshFailed left out, pausedIndexOps kept
        $global:SI_HeartbeatFieldProblemsSaid = $false
        $d2 = Get-Db -PausedRows @($script:Paused100) -CfgRows @((& $script:FailRow 'not json'))
        @($d2.PSObject.Properties.Name) | Should -Be ($script:Six + @('pausedIndexOps'))
    }
    It 'the shape check refuses what Invardia would drop' {
        $ok = Add-SIHeartbeatDatabaseHealth -Database ([pscustomobject][ordered]@{ tier = 'Standard'; dtu = 100; maxSizeMb = 1; usedMb = 1; peakLogWritePct1h = 1; minutesAtLimit1h = 0 }) `
              -Paused (ConvertFrom-SIHeartbeatPausedIndex -Rows @($script:Paused100)) -StatsFailed ([pscustomobject][ordered]@{ count24h = [long]0; lastUtc = $null })
        Test-SIHeartbeatField -Name 'Database' -Value $ok | Should -BeNullOrEmpty
        $x = $ok.PSObject.Copy(); $x.pausedIndexOps = [pscustomobject][ordered]@{ count = [long]0; oldestPausedSinceUtc = $null; table = 'sidata.Finding'; index = $null; percent = $null }
        Test-SIHeartbeatField -Name 'Database' -Value $x | Should -Match 'names a build while its count is 0'
        $x = $ok.PSObject.Copy(); $x.pausedIndexOps = [pscustomobject][ordered]@{ count = [long]1; oldestPausedSinceUtc = '2026-12-07 15:41'; table = 'sidata.Finding'; index = 'IX_A'; percent = 1.0 }
        Test-SIHeartbeatField -Name 'Database' -Value $x | Should -Match 'oldestPausedSinceUtc'
        $x = $ok.PSObject.Copy(); $x.statsRefreshFailed = [pscustomobject][ordered]@{ count24h = [long]1; lastUtc = '2026-12-07T14:55:00Z'; extra = 1 }
        Test-SIHeartbeatField -Name 'Database' -Value $x | Should -Match 'has the fields'
        # order: the two are LAST, pausedIndexOps first
        $o = [ordered]@{}; foreach ($p in $ok.PSObject.Properties) { $o[$p.Name] = $p.Value }; $o.Remove('pausedIndexOps'); $o['pausedIndexOps'] = $ok.pausedIndexOps
        Test-SIHeartbeatField -Name 'Database' -Value ([pscustomobject]$o) | Should -Match 'has the fields'
    }
    It '#1777 the partition move''s own paused rebuild carries reason = partition-move (LAST key); any other paused build carries no reason' {
        $own = [pscustomobject]@{ T = 'sidata.Finding'; I = 'IX_Finding_Asset'; S = 'PAUSED'; P = 42.0; SinceUtc = [datetime]::SpecifyKind([datetime]'2026-12-07T10:00:00', 'Unspecified'); Over = 0; Own = 1 }
        $p = ConvertFrom-SIHeartbeatPausedIndex -Rows @($script:Paused100, $own)
        $p.index | Should -Be 'IX_Finding_Asset' -Because 'the oldest is named'
        $p.reason | Should -Be 'partition-move'
        @($p.PSObject.Properties | ForEach-Object { $_.Name }) | Should -Be @('count', 'oldestPausedSinceUtc', 'table', 'index', 'percent', 'reason')
        $d = Get-Db -PausedRows @($script:Paused100, $own) -CfgRows @()
        Test-SIHeartbeatField -Name 'Database' -Value $d | Should -BeNullOrEmpty -Because 'the shape check takes the agreed soft field'
        ($d | ConvertTo-Json -Compress -Depth 5) | Should -Match '"pausedIndexOps":\{"count":2,"oldestPausedSinceUtc":"2026-12-07T10:00:00Z","table":"sidata.Finding","index":"IX_Finding_Asset","percent":42(\.0)?,"reason":"partition-move"\}'
        # another paused build (not the move's own: Own 0, or no Own column at all) -> no reason
        $other = ConvertFrom-SIHeartbeatPausedIndex -Rows @($script:Paused100, ([pscustomobject]@{ T = 'sidata.Ci'; I = 'IX_Ci_Name'; S = 'PAUSED'; P = 5.0; SinceUtc = [datetime]'2026-12-05T10:00:00'; Over = 0; Own = 0 }))
        $other.index | Should -Be 'IX_Ci_Name'; $other.PSObject.Properties['reason'] | Should -BeNullOrEmpty
        (ConvertFrom-SIHeartbeatPausedIndex -Rows @($script:Paused100)).PSObject.Properties['reason'] | Should -BeNullOrEmpty
        # a reason that is not the agreed one is refused by the shape check
        $x = $d.PSObject.Copy(); $x.pausedIndexOps = [pscustomobject][ordered]@{ count = [long]1; oldestPausedSinceUtc = '2026-12-07T10:00:00Z'; table = 'sidata.Finding'; index = 'IX_A'; percent = 1.0; reason = 'other' }
        Test-SIHeartbeatField -Name 'Database' -Value $x | Should -Match 'reason is not a known reason'
        # the read names the move's own rebuild by its marker, where the heartbeat's identity may read it
        Get-SIHeartbeatPausedIndexSql | Should -Match "HAS_PERMS_BY_NAME\(N'sidata\.PartitionMove', N'OBJECT', N'SELECT'\) = 1"
        Get-SIHeartbeatPausedIndexSql | Should -Match "TableName = N'\(inplace\)'"
        Get-SIHeartbeatPausedIndexSql | Should -Match "CASE WHEN T = N'sidata\.Finding' AND I = @mk THEN 1 ELSE 0 END AS Own"
    }
    It 'the settings read carries the record' {
        Get-SIHeartbeatFieldsCfgSql | Should -Match "WHERE Name = N'StatisticsRefreshFailed'"
    }
}

Describe 'HEALTH: a failed statistics refresh is recorded where it warns' {
    It 'Get-SIDataStatisticsFailNext: the last 24 h kept, the new one added, at most 48, "last" = now' {
        $now = [datetime]'2026-12-07T16:00:00Z'
        Get-SIDataStatisticsFailNext -Old '' -NowUtc $now | Should -Be '{"at":["2026-12-07T16:00:00Z"],"last":"2026-12-07T16:00:00Z"}'
        Get-SIDataStatisticsFailNext -Old '{"at":["2026-12-06T15:59:00Z","2026-12-07T10:00:00Z"],"last":"2026-12-07T10:00:00Z"}' -NowUtc $now | Should -Be '{"at":["2026-12-07T10:00:00Z","2026-12-07T16:00:00Z"],"last":"2026-12-07T16:00:00Z"}'
        $many = '{"at":[' + ((1..60 | ForEach-Object { '"{0}"' -f $now.AddMinutes(-$_).ToString('yyyy-MM-ddTHH:mm:ssZ') }) -join ',') + ']}'
        $j = ConvertFrom-Json (Get-SIDataStatisticsFailNext -Old $many -NowUtc $now)
        @($j.at).Count | Should -Be 48
        Get-SIDataStatisticsFailNext -Old 'not json' -NowUtc $now | Should -Be '{"at":["2026-12-07T16:00:00Z"],"last":"2026-12-07T16:00:00Z"}'
    }
    It 'what counts: a statistic not refreshed or a pass that stopped on an error -- never the setting check, never a clean pass' {
        Test-SIDataStatisticsFailed ([pscustomobject]@{ Failed = 1; Error = '' }) | Should -BeTrue
        Test-SIDataStatisticsFailed ([pscustomobject]@{ Failed = 0; Error = 'lost' }) | Should -BeTrue
        Test-SIDataStatisticsFailed ([pscustomobject]@{ Failed = 0; Error = '' }) | Should -BeFalse
        Test-SIDataStatisticsFailed ([pscustomobject]@{ Failed = 1; Error = 'x'; AsyncOnly = $true }) | Should -BeFalse
    }
    It 'THE INCIDENT: the data sync''s refresh of sidata.Finding is refused -> its WARN line AND one record through the settings seam' {
        $calls = New-Object System.Collections.Generic.List[object]
        $rec = { param($s, $p, $m) $calls.Add([pscustomobject]@{ Sql = $s; P = $p; M = $m }); if ($m -eq 'reader') { return , @(@{ Value = '{"at":["2026-12-07T03:10:00Z"],"last":"2026-12-07T03:10:00Z"}' }) } }.GetNewClosure()
        $err = "Cannot perform this operation on 'object' with ID 1157579162 as one or more indexes are currently in resumable index rebuild state."
        $data = { param($s, $p, $m) if ($s -match 'TableName' -and -not $p.Only) { return , @(@{ TableName = '[sidata].[Finding]' }) }; , @(@{ Ready = $true; TableName = '[sidata].[Finding]'; Refreshed = 0; Failed = 1; Error = $err; Deferred = 0 }) }.GetNewClosure()
        $lines = New-Object System.Collections.Generic.List[string]
        $r = Invoke-SIDataStatisticsRefreshRewritten -Invoke $data -BudgetSeconds 600 -Log { param($l, $m) $lines.Add("$l $m") }.GetNewClosure() -RecordInvoke $rec
        $r.Failed | Should -Be 1
        @($lines | Where-Object { $_ -match '^WARN 1 statistic\(s\) could not be refreshed' }).Count | Should -Be 1
        $w = @($calls | Where-Object { $_.M -eq 'nonquery' })
        $w.Count | Should -Be 1
        $w[0].Sql | Should -Match "N'StatisticsRefreshFailed'"
        $w[0].P.Value | Should -Match '^\{"at":\[("\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",?)+\],"last":"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z"\}$'
        $w[0].P.By | Should -Be 'caj-si-asset-datasync'
    }
    It 'a clean refresh records no failure; a write that fails never fails the refresh' {
        $calls = New-Object System.Collections.Generic.List[object]
        $data = { param($s, $p, $m) if ($s -match 'TableName' -and -not $p.Only) { return , @(@{ TableName = '[sidata].[Ci]' }) }; , @(@{ Ready = $true; TableName = '[sidata].[Ci]'; Refreshed = 2; Failed = 0; Error = $null; Deferred = 0 }) }
        $null = Invoke-SIDataStatisticsRefreshRewritten -Invoke $data -BudgetSeconds 600 -RecordInvoke { param($s, $p, $m) $calls.Add($s) }.GetNewClosure()
        @($calls | Where-Object { $_ -match "N'StatisticsRefreshFailed'" }).Count | Should -Be 0
        # 3.1.86: a refresh that left nothing undone is recorded as a refresh (SIv3-StatsRefreshOwed) -- that one write only
        $calls.Count | Should -Be 1
        $calls[0] | Should -Match "N'StatisticsRefresh'"
        Save-SIDataStatisticsFailure -Invoke { param($s, $p, $m) throw 'denied' } -Result ([pscustomobject]@{ Failed = 1; Error = '' }) | Should -BeFalse
    }
    It 'WIRING: the data sync hands its settings seam to the refresh at its end; the pipeline''s refresh records through its own' {
        $ds = [IO.File]::ReadAllText((Join-Path $script:Root 'engine\pro-data\_shared\SI-DataSync.ps1'))
        $ds | Should -Match ([regex]::Escape('Invoke-SIDataStatisticsRefreshRewritten -Invoke $Invoke -SyncSeconds $syncClock.Elapsed.TotalSeconds -Log $Log -RecordInvoke $SettingsInvoke'))
        $st = [IO.File]::ReadAllText((Join-Path $script:Root 'engine\_shared\data-sql\SI-DataStatistics.ps1'))
        $st | Should -Match ([regex]::Escape('if ($RecordInvoke) { $null = Save-SIDataStatisticsFailure -Invoke $RecordInvoke -Result $res }'))
    }
}
