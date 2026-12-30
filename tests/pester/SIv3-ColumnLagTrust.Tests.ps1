#Requires -Version 7.0
<#
    The first run after a release that adds a column must never leave customers on old data (owner 2026-12-07: "ok, this
    is bad" / "i assume you will fix"). Measured: the Azure collection added one column to its profile table in the run,
    Azure was not yet storing it (nor three columns the table already had) when the rows arrived, and the whole collection
    was marked NOT trusted -- publish and data-out held, customers stayed on the 36 h old collection though every row
    arrived. The chain, each link tested here offline:
      Confirm-SILogNewColumns note (Kind column-lag | incomplete) -> Get-SIRunOutcome (the run's END ExitReason)
      -> Get-SIUpstreamOutcome -> Get-RACollectionTrustVerdict (Risk Analysis's verdict) / Get-SIDataUpstreamTrust (the sync).
    (b) column-lag -> the collection stays trusted; (c) a KEY column not stored -> still incomplete and NOT trusted.
#>
BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine\_shared\SI-RunOutcome.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-LogIngest.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-KqlError.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-SchemaGate.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\data-sql\SI-DataModel.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\data-sql\SI-DataSql.ps1')
    . (Join-Path $script:SIRoot 'engine\pro-data\_shared\SI-DataSync.ps1')
    $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\risk-analysis\_shared\RA-SqlStream.ps1'))
    . ([scriptblock]::Create([regex]::Match($src, '(?s)function Get-RACollectionTrustVerdict \{.*?\n\}').Value))
    # one profile run end to end: the post check's verdict -> its note -> the run's END record
    function script:Invoke-AzureRun([string[]]$Missing, [string[]]$NewCols = @('OwnerTag')) {
        $global:SI_LogIngestRunCache = $null; $global:SI_LogIngestNotes = $null
        $global:SI_LogIngestNewColumns = @{ 'dcr-si-azure-profile' = [pscustomobject]@{ Table = 'SI_Azure_Profile'; Columns = $NewCols; WorkspaceResourceId = '/w' } }
        $script:Verdict = [pscustomobject]@{ Verdict = 'not-stored'; Rows = 411; Missing = $Missing; WaitedSec = 90; Detail = '' }
        Mock Wait-SILogColumnsStored { $script:Verdict }
        $rows = @([pscustomobject]@{ SI_AssetId = 'a1'; SI_AssetName = 'vm1'; Computer = 'c'; ComputerFqdn = 'c.x'; UserLoggedOn = 'u'; OwnerTag = 'team'; CollectionTime = [datetime]'2026-12-06T18:10:00Z' })
        Confirm-SILogNewColumns -DcrName 'dcr-si-azure-profile' -TableName 'SI_Azure_Profile_CL' -Data $rows -Bound @{} 3>$null 6>$null
        $o = Get-SIRunOutcome -StageResults @{ Output = [pscustomobject]@{ SinkResults = @{ LA = 'OK -- 411 rows'; SQL = '411 record(s)' } } } -IngestNotes @(Get-SILogIngestNotes)
        [pscustomobject]@{ Engine = 'azure'; ExitReason = $o.ExitReason; ErrorMessage = $o.Message; EndedAt = [datetime]::UtcNow }
    }
}
AfterAll { foreach ($n in 'SI_LogIngestRunCache', 'SI_LogIngestNotes', 'SI_LogIngestNewColumns') { Remove-Variable -Name $n -Scope Global -ErrorAction Ignore } }

Describe 'column-lag: a new column Azure did not store yet never makes the collection untrusted' -Tag 'none' {
    It '(b) the measured case: OwnerTag + Computer, ComputerFqdn, UserLoggedOn not stored -> the run is success, the columns are said, the collection trusted' {
        $end = Invoke-AzureRun -Missing @('OwnerTag', 'Computer', 'ComputerFqdn', 'UserLoggedOn')
        $end.ExitReason | Should -Be 'success' -Because 'every row arrived and every key column holds its value'
        $end.ErrorMessage | Should -Match '^column-lag: SI_Azure_Profile_CL \[OwnerTag, Computer, ComputerFqdn, UserLoggedOn\]: .*not known for this run'
        $up = Get-SIUpstreamOutcome -Rows @($end)
        $up.ExitReason | Should -Be 'success'
        $up.LagColumns | Should -Contain 'azure|SI_Azure_Profile|OwnerTag' -Because 'Risk Analysis must know which values are not known for this run'
        @($up.LagColumns).Count | Should -Be 4
        $v = Get-RACollectionTrustVerdict -Outcome $up -RowsRead 1
        $v.Write | Should -BeTrue; $v.Trusted | Should -BeTrue
        (Get-SIDataUpstreamTrust -Query ({ param($k) $end }.GetNewClosure())).Trusted | Should -BeTrue
    }
    It '(c) a KEY column not stored -> incomplete: the run stays partial and the collection NOT trusted' {
        $end = Invoke-AzureRun -Missing @('OwnerTag', 'SI_AssetId')
        $end.ExitReason | Should -Be 'success-partial'
        $up = Get-SIUpstreamOutcome -Rows @($end)
        $up.ExitReason | Should -Be 'success-partial'
        (Get-RACollectionTrustVerdict -Outcome $up -RowsRead 1).Trusted | Should -BeFalse
        (Get-SIDataUpstreamTrust -Query ({ param($k) $end }.GetNewClosure())).Trusted | Should -BeFalse
    }
    It '(c) a key column the table ALREADY had (not added this run) that read back empty is incomplete too' {
        (Invoke-AzureRun -Missing @('SI_AssetName')).ExitReason | Should -Be 'success-partial'
    }
    It 'rows that never became queryable, or a check that could not run, stay incomplete' {
        foreach ($verdict in 'not-landed', 'unverified') {
            $global:SI_LogIngestNotes = $null; $global:SI_LogIngestRunCache = $null
            $global:SI_LogIngestNewColumns = @{ 'dcr-x' = [pscustomobject]@{ Table = 'SI_X'; Columns = @('N'); WorkspaceResourceId = '/w' } }
            $script:V2 = [pscustomobject]@{ Verdict = $verdict; Rows = 0; Missing = @('N'); WaitedSec = 900; Detail = 'x' }
            Mock Wait-SILogColumnsStored { $script:V2 }
            Confirm-SILogNewColumns -DcrName 'dcr-x' -TableName 'SI_X_CL' -Data @([pscustomobject]@{ N = 'v' }) -Bound @{} 3>$null 6>$null
            (Get-SIRunOutcome -StageResults @{} -IngestNotes @(Get-SILogIngestNotes)).ExitReason | Should -Be 'success-partial' -Because $verdict
        }
    }
    It 'a column-lag note next to a real failure: the run is still partial (the lag never hides it)' {
        $notes = @([pscustomobject]@{ Table = 'SI_A'; Columns = @('X'); Message = 'lag'; Kind = 'column-lag' },
                   [pscustomobject]@{ Table = 'SI_B'; Columns = @(); Message = 'lost'; Kind = 'incomplete' })
        $o = Get-SIRunOutcome -StageResults @{} -IngestNotes $notes
        $o.ExitReason | Should -Be 'success-partial'
        $o.Message | Should -Match 'column-lag: SI_A_CL \[X\]: lag'
        $o.Message | Should -Match 'lost'
    }
    It 'a note without a Kind (an older writer) still makes the run partial' {
        (Get-SIRunOutcome -StageResults @{} -IngestNotes @([pscustomobject]@{ Table = 'SI_A'; Message = 'x' })).ExitReason | Should -Be 'success-partial'
    }
}

Describe 'MUTATION: the logic the tests above rely on, broken on purpose, must be caught' {
    It 'mutant: Get-SIRunOutcome counting column-lag as partial -> the measured case would be untrusted' {
        $text = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-RunOutcome.ps1'))
        $orig = [regex]::Match($text, '(?s)function Get-SIRunOutcome \{.*?\n\}').Value
        $mut = $orig.Replace("[string]`$kp.Value -eq 'column-lag'", "`$false")
        $mut | Should -Not -Be $orig -Because 'the mutation must apply'
        $notes = @([pscustomobject]@{ Table = 'SI_A'; Columns = @('OwnerTag'); Message = 'lag'; Kind = 'column-lag' })
        & ([scriptblock]::Create($mut + "`nGet-SIRunOutcome -StageResults @{} -IngestNotes `$args[0]")) $notes | ForEach-Object { $_.ExitReason } | Should -Be 'success-partial' -Because 'the mutant is caught by test (b)'
        (Get-SIRunOutcome -StageResults @{} -IngestNotes $notes).ExitReason | Should -Be 'success'
    }
    It 'mutant: the key list without the profile keys -> a lost SI_AssetId would pass as lag' {
        $text = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-LogIngest.ps1'))
        $orig = [regex]::Match($text, '(?s)function Get-SILogIngestNoteKind \{.*?\n\}').Value
        $mut = $orig.Replace("'SI_AssetId', 'SI_AssetName', 'PrimaryEntityId'", "'Nothing'")
        $mut | Should -Not -Be $orig
        & ([scriptblock]::Create($mut + "`nGet-SILogIngestNoteKind -Verdict 'not-stored' -Missing @('SI_AssetId') -Table 'SI_X'")) | Should -Be 'column-lag' -Because 'the mutant is caught by test (c)'
        Get-SILogIngestNoteKind -Verdict 'not-stored' -Missing @('SI_AssetId') | Should -Be 'incomplete'
    }
    It 'mutant: the kind judged on the NEW columns only (as before) -> an old key column lost would pass as lag' {
        $text = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-LogIngest.ps1'))
        $text | Should -Match ([regex]::Escape("Get-SILogIngestNoteKind -Verdict 'not-stored' -Missing `$missing -Table `$table")) -Because 'every missing column is judged (the check''s and the probe rows'' together), not only the new ones'
    }

}

Describe 'THE RULE FIRST, THEN THE ROWS: a probe row is read back before the rest is posted' {
    BeforeAll {
        function script:New-Rows([int]$n) { @(1..$n | ForEach-Object { [pscustomobject]@{ SI_AssetId = "a$_"; SI_AssetName = "vm$_"; OwnerTag = 'team'; CollectionTime = [datetime]'2026-12-06T18:10:00Z' } }) }
        function script:V([string]$v, [string[]]$m = @(), [int]$w = 60) { [pscustomobject]@{ Verdict = $v; Rows = 1; Missing = $m; WaitedSec = $w; Detail = '' } }
        function script:Reset-Probe {
            $global:SI_LogIngestRunCache = $null; $global:SI_LogIngestNotes = $null; $global:SI_LogIngest_NewColumnProbe = $null
            $global:SI_LogIngestNewColumns = @{ 'dcr-si-azure-profile' = [pscustomobject]@{ Table = 'SI_Azure_Profile'; Columns = @('OwnerTag'); WorkspaceResourceId = '/w' } }
            $script:Posts = [System.Collections.Generic.List[object]]::new()
            $script:Waits = [System.Collections.Generic.List[object]]::new()
            $script:Post = { param($rows) $script:Posts.Add(@($rows)) }
        }
        Mock Write-Host { }
        Mock Wait-SILogColumnsStored {
            $script:Waits.Add([pscustomobject]@{ Key = $RowKeyValue; Column = $RowKeyColumn; Window = $WindowSec; Posts = $script:Posts.Count })
            if ($script:Answers.Count) { $script:Answers.Dequeue() } else { V 'not-landed' @() 600 }
        }
    }
    It '(a) new column: ONE row is posted and confirmed stored BEFORE the rest; no check after the post' {
        Reset-Probe
        $script:Answers = [System.Collections.Generic.Queue[object]]::new(); $script:Answers.Enqueue((V 'stored'))
        $r = Invoke-SILogNewColumnProbe -DcrName 'dcr-si-azure-profile' -TableName 'SI_Azure_Profile_CL' -Data (New-Rows 411) -Bound @{} -Post $script:Post
        $r.Verdict | Should -Be 'stored'
        $script:Posts.Count | Should -Be 1; @($script:Posts[0]).Count | Should -Be 1
        $script:Waits[0].Posts | Should -Be 1 -Because 'the read-back comes after the probe row and before anything else'
        $script:Waits[0].Column | Should -Be 'SI_AssetId'; $script:Waits[0].Key | Should -Be 'a1'
        @($r.Rest).Count | Should -Be 410 -Because 'a row is never posted twice'
        $global:SI_LogIngestRunCache.ProbeConfirmed.ContainsKey('si_azure_profile') | Should -BeTrue -Because 'confirmed: the check after the post is ONE read-back, no wait loop'
        @(Get-SILogIngestNotes).Count | Should -Be 0 -Because 'no value was lost'
    }
    It '(a) Azure not storing yet: the NEXT row is the next probe (no duplicate), and the rows sent before are said as not known' {
        Reset-Probe
        $script:Answers = [System.Collections.Generic.Queue[object]]::new()
        $script:Answers.Enqueue((V 'not-stored' @('OwnerTag'))); $script:Answers.Enqueue((V 'stored'))
        $script:Answers.Enqueue((V 'stored'))   # the one read-back after the post
        $r = Invoke-SILogNewColumnProbe -DcrName 'dcr-si-azure-profile' -TableName 'SI_Azure_Profile_CL' -Data (New-Rows 10) -Bound @{} -Post $script:Post 3>$null
        $r.Verdict | Should -Be 'stored'
        @($script:Waits | ForEach-Object Key) | Should -Be @('a1', 'a2')
        @($r.Rest).Count | Should -Be 8
        Confirm-SILogNewColumns -DcrName 'dcr-si-azure-profile' -TableName 'SI_Azure_Profile_CL' -Data (New-Rows 10) -Bound @{} 3>$null
        $n = @(Get-SILogIngestNotes); $n.Count | Should -Be 1
        $n[0].Kind | Should -Be 'column-lag'; $n[0].Message | Should -Match '1 row\(s\).*not known for this run'
    }
    It '(b) not confirmed within the bound: the rest is posted anyway and the check after the post decides' {
        Reset-Probe
        $script:Answers = [System.Collections.Generic.Queue[object]]::new(); $script:Answers.Enqueue((V 'not-landed' @('OwnerTag') 600))
        $r = Invoke-SILogNewColumnProbe -DcrName 'dcr-si-azure-profile' -TableName 'SI_Azure_Profile_CL' -Data (New-Rows 20) -Bound @{} -Post $script:Post -WindowSec 600
        $r.Verdict | Should -Be 'timeout'
        @($r.Rest).Count | Should -Be 19
        $global:SI_LogIngestNewColumns.ContainsKey('dcr-si-azure-profile') | Should -BeTrue -Because 'Confirm-SILogNewColumns still checks after the post'
    }
    It 'the bound holds: never more probes than the window allows, never more than 10 rows' {
        Reset-Probe
        $script:Answers = [System.Collections.Generic.Queue[object]]::new(); 1..50 | ForEach-Object { $script:Answers.Enqueue((V 'not-stored' @('OwnerTag') 90)) }
        $r = Invoke-SILogNewColumnProbe -DcrName 'dcr-si-azure-profile' -TableName 'SI_Azure_Profile_CL' -Data (New-Rows 100) -Bound @{} -Post $script:Post -WindowSec 600 3>$null
        $script:Posts.Count | Should -BeLessOrEqual 7 -Because '600 s at 90 s a read-back'
        $r.WaitedSec | Should -BeLessOrEqual 690
        Reset-Probe
        $script:Answers = [System.Collections.Generic.Queue[object]]::new(); 1..50 | ForEach-Object { $script:Answers.Enqueue((V 'not-stored' @('OwnerTag') 1)) }
        $null = Invoke-SILogNewColumnProbe -DcrName 'dcr-si-azure-profile' -TableName 'SI_Azure_Profile_CL' -Data (New-Rows 100) -Bound @{} -Post $script:Post -WindowSec 600 3>$null
        $script:Posts.Count | Should -Be 10
    }
    It 'once per table per process (#475): a second post of the table is not probed again' {
        Reset-Probe
        $script:Answers = [System.Collections.Generic.Queue[object]]::new(); $script:Answers.Enqueue((V 'not-landed' @() 600))
        $null = Invoke-SILogNewColumnProbe -DcrName 'dcr-si-azure-profile' -TableName 'SI_Azure_Profile_CL' -Data (New-Rows 5) -Bound @{} -Post $script:Post
        $r2 = Invoke-SILogNewColumnProbe -DcrName 'dcr-si-azure-profile' -TableName 'SI_Azure_Profile_CL' -Data (New-Rows 5) -Bound @{} -Post $script:Post
        $r2.Probed | Should -BeFalse; $script:Waits.Count | Should -Be 1
    }
    It '(d) no new column: nothing is probed, nothing is waited for, every row goes in ONE post (no extra time)' {
        Reset-Probe; $global:SI_LogIngestNewColumns = @{}
        $r = Invoke-SILogNewColumnProbe -DcrName 'dcr-si-azure-profile' -TableName 'SI_Azure_Profile_CL' -Data (New-Rows 411) -Bound @{} -Post $script:Post
        $r.Probed | Should -BeFalse; @($r.Rest).Count | Should -Be 411
        $script:Posts.Count | Should -Be 0; $script:Waits.Count | Should -Be 0
    }
    It 'WIRING (d): Send-SILogData with no new column posts the rows once, unchanged, and waits for nothing' {
        Reset-Probe; $global:SI_LogIngestNewColumns = @{}
        $script:RestCalls = [System.Collections.Generic.List[object]]::new()
        Mock Send-SILogDataRest { $script:RestCalls.Add(@($Data)); [pscustomobject]@{ RowsPosted = @($Data).Count } }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $null = Send-SILogData -DcrName 'dcr-si-azure-profile' -DceName 'dce' -TableName 'SI_Azure_Profile' -Data (New-Rows 411)
        $sw.Stop()
        $script:RestCalls.Count | Should -Be 1; @($script:RestCalls[0]).Count | Should -Be 411
        $script:Waits.Count | Should -Be 0
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 5
    }
    It 'WIRING (a): Send-SILogData with a new column posts the probe row first, then the other rows, then no second wait' {
        Reset-Probe
        $script:Answers = [System.Collections.Generic.Queue[object]]::new(); $script:Answers.Enqueue((V 'stored'))
        $script:RestCalls = [System.Collections.Generic.List[object]]::new()
        Mock Send-SILogDataRest { $script:RestCalls.Add(@($Data)); $script:Posts.Add(@($Data)); [pscustomobject]@{ RowsPosted = @($Data).Count } }
        $null = Send-SILogData -DcrName 'dcr-si-azure-profile' -DceName 'dce' -TableName 'SI_Azure_Profile' -Data (New-Rows 411)
        @($script:RestCalls | ForEach-Object { @($_).Count }) | Should -Be @(1, 410)
        $script:Waits.Count | Should -Be 2 -Because 'confirmed before the post: ONE read-back after it'
        $script:Waits[1].Window | Should -Be 30 -Because 'the read-back after a confirmed probe is one query, no wait loop'
        $script:Waits[1].Key | Should -BeNullOrEmpty -Because 'the read-back reads the posted rows, not the probe row'
    }
    It 'probe rows lost a KEY column, the probe timed out, the check after the post finds only a non-key column -> incomplete, the run partial' {
        Reset-Probe
        $script:Answers = [System.Collections.Generic.Queue[object]]::new()
        $script:Answers.Enqueue((V 'not-stored' @('SI_AssetName')))       # probe row 1: a key column lost
        $script:Answers.Enqueue((V 'not-landed' @('OwnerTag') 600))        # probe row 2: the bound passes
        $script:Answers.Enqueue((V 'not-stored' @('OwnerTag')))            # the check after the post: only a non-key column
        Mock Send-SILogDataRest { [pscustomobject]@{ RowsPosted = @($Data).Count } }
        $null = Send-SILogData -DcrName 'dcr-si-azure-profile' -DceName 'dce' -TableName 'SI_Azure_Profile' -Data (New-Rows 20) 3>$null
        $n = @(Get-SILogIngestNotes); $n.Count | Should -Be 1 -Because 'one note carries the check''s and the probe rows'' losses'
        $n[0].Kind | Should -Be 'incomplete' -Because 'a key column lost on a probe row is a real loss whatever the check after the post found'
        @($n[0].Missing) | Should -Contain 'SI_AssetName'; @($n[0].Missing) | Should -Contain 'OwnerTag'
        (Get-SIRunOutcome -StageResults @{} -IngestNotes $n).ExitReason | Should -Be 'success-partial'
    }
    It 'a non-key column lost only on a probe row reaches the END record''s column-lag list' {
        Reset-Probe
        $script:Answers = [System.Collections.Generic.Queue[object]]::new()
        $script:Answers.Enqueue((V 'not-stored' @('LegacyTag')))          # probe row 1: a non-key column lost
        $script:Answers.Enqueue((V 'not-landed' @() 600))                 # probe row 2: the bound passes
        $script:Answers.Enqueue((V 'not-stored' @('OwnerTag')))           # the check after the post
        Mock Send-SILogDataRest { [pscustomobject]@{ RowsPosted = @($Data).Count } }
        $null = Send-SILogData -DcrName 'dcr-si-azure-profile' -DceName 'dce' -TableName 'SI_Azure_Profile' -Data (New-Rows 20) 3>$null
        $o = Get-SIRunOutcome -StageResults @{} -IngestNotes @(Get-SILogIngestNotes)
        $o.ExitReason | Should -Be 'success'
        $up = Get-SIUpstreamOutcome -Rows @([pscustomobject]@{ Engine = 'azure'; ExitReason = $o.ExitReason; ErrorMessage = $o.Message; EndedAt = [datetime]::UtcNow })
        $up.LagColumns | Should -Contain 'azure|SI_Azure_Profile|LegacyTag' -Because 'Risk Analysis must hold the reports that read a value a probe row lost'
        $up.LagColumns | Should -Contain 'azure|SI_Azure_Profile|OwnerTag'
    }
    It 'probe confirmed, the ONE read-back after the post finds a key column empty -> incomplete; rows not queryable yet -> nothing' {
        Reset-Probe
        $script:Answers = [System.Collections.Generic.Queue[object]]::new(); $script:Answers.Enqueue((V 'stored')); $script:Answers.Enqueue((V 'not-stored' @('SI_AssetName') 30))
        Mock Send-SILogDataRest { [pscustomobject]@{ RowsPosted = @($Data).Count } }
        $null = Send-SILogData -DcrName 'dcr-si-azure-profile' -DceName 'dce' -TableName 'SI_Azure_Profile' -Data (New-Rows 20) 3>$null
        @(Get-SILogIngestNotes)[0].Kind | Should -Be 'incomplete'
        Reset-Probe
        $script:Answers = [System.Collections.Generic.Queue[object]]::new(); $script:Answers.Enqueue((V 'stored')); $script:Answers.Enqueue((V 'not-landed' @() 30))
        $null = Send-SILogData -DcrName 'dcr-si-azure-profile' -DceName 'dce' -TableName 'SI_Azure_Profile' -Data (New-Rows 20) 3>$null
        @(Get-SILogIngestNotes).Count | Should -Be 0 -Because 'the probe row confirmed every column; a read-back that finds nothing yet adds no doubt'
        $script:Waits.Count | Should -Be 2
    }
    It 'mutant: the kind judged on the check''s columns only (the probe rows'' losses left out) -> the key-column case is caught' {
        $text = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-LogIngest.ps1'))
        $orig = [regex]::Match($text, '(?s)function Confirm-SILogNewColumns \{.*?\n\}').Value
        $mut = $orig.Replace("Get-SILogIngestNoteKind -Verdict 'not-stored' -Missing `$missing -Table `$table", "Get-SILogIngestNoteKind -Verdict 'not-stored' -Missing @(`$res.Missing) -Table `$table")
        $mut | Should -Not -Be $orig -Because 'the mutation must apply'
        Reset-Probe
        $global:SI_LogIngestRunCache = @{ ProbeLost = @{ 'si_azure_profile' = [pscustomobject]@{ Rows = 1; Missing = @('SI_AssetName') } } }
        $script:Answers = [System.Collections.Generic.Queue[object]]::new(); $script:Answers.Enqueue((V 'not-stored' @('OwnerTag')))
        & ([scriptblock]::Create($mut + "`nConfirm-SILogNewColumns -DcrName 'dcr-si-azure-profile' -TableName 'SI_Azure_Profile_CL' -Data `$args[0] -Bound @{} 3>`$null")) (New-Rows 5)
        @(Get-SILogIngestNotes)[0].Kind | Should -Be 'column-lag' -Because 'the mutant misses the probe row''s key loss'
        Reset-Probe
        $global:SI_LogIngestRunCache = @{ ProbeLost = @{ 'si_azure_profile' = [pscustomobject]@{ Rows = 1; Missing = @('SI_AssetName') } } }
        $script:Answers = [System.Collections.Generic.Queue[object]]::new(); $script:Answers.Enqueue((V 'not-stored' @('OwnerTag')))
        Confirm-SILogNewColumns -DcrName 'dcr-si-azure-profile' -TableName 'SI_Azure_Profile_CL' -Data (New-Rows 5) -Bound @{} 3>$null
        @(Get-SILogIngestNotes)[0].Kind | Should -Be 'incomplete' -Because 'the real function judges the union'
    }
    It 'mutant: the probe rows'' losses dropped when the check after the post is not stored -> the column-lag list misses them' {
        $text = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-LogIngest.ps1'))
        $orig = [regex]::Match($text, '(?s)function Confirm-SILogNewColumns \{.*?\n\}').Value
        $mut = $orig.Replace('$lostMiss = @(); if ($probeLost) { $lostMiss = @($probeLost.Missing) }', '$lostMiss = @(); $probeLost = $null')
        $mut | Should -Not -Be $orig -Because 'the mutation must apply'
        Reset-Probe
        $global:SI_LogIngestRunCache = @{ ProbeLost = @{ 'si_azure_profile' = [pscustomobject]@{ Rows = 1; Missing = @('LegacyTag') } } }
        $script:Answers = [System.Collections.Generic.Queue[object]]::new(); $script:Answers.Enqueue((V 'not-stored' @('OwnerTag')))
        & ([scriptblock]::Create($mut + "`nConfirm-SILogNewColumns -DcrName 'dcr-si-azure-profile' -TableName 'SI_Azure_Profile_CL' -Data `$args[0] -Bound @{} 3>`$null")) (New-Rows 5)
        @(Get-SILogIngestNotes)[0].Missing | Should -Not -Contain 'LegacyTag' -Because 'the mutant loses the probe row''s column; the real function keeps it (test above)'
    }
    It 'mutant: the probe posting the rest without waiting for the probe row -> (a) catches it' {
        $text = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-LogIngest.ps1'))
        $orig = [regex]::Match($text, '(?s)function Invoke-SILogNewColumnProbe \{.*?\n\}').Value
        $mut = $orig.Replace("if ([string]`$res.Verdict -eq 'stored') { `$verdict = 'stored'; break }", "`$verdict = 'stored'; break")
        $mut | Should -Not -Be $orig
        Reset-Probe
        $script:Answers = [System.Collections.Generic.Queue[object]]::new(); $script:Answers.Enqueue((V 'not-stored' @('OwnerTag')))
        $r = & ([scriptblock]::Create($mut + "`nInvoke-SILogNewColumnProbe -DcrName 'dcr-si-azure-profile' -TableName 'SI_Azure_Profile_CL' -Data `$args[0] -Bound @{} -Post `$args[1] 6>`$null")) (New-Rows 5) $script:Post
        $r.Verdict | Should -Be 'stored' -Because 'the mutant trusts a probe row Azure did NOT store; the real function is checked in (a) and the timeout test'
    }
    It 'the probe row is found by its own key and this run''s collection time' {
        $k = Get-SILogColumnCheckKql -TableName 'SI_Azure_Profile_CL' -Columns @('OwnerTag') -CollectionTime ([datetime]'2026-12-06T18:10:00Z') -RowKeyColumn 'SI_AssetId' -RowKeyValue '/subscriptions/x/"vm"'
        $k | Should -Match 'CollectionTime between'
        $k | Should -Match ([regex]::Escape('| where tostring(column_ifexists("SI_AssetId", "")) == "/subscriptions/x/\"vm\""'))
        (Get-SILogColumnCheckKql -TableName 'T' -Columns @('A') -CollectionTime ([datetime]'2026-12-06T18:10:00Z')) | Should -Not -Match 'column_ifexists\("SI_AssetId'
    }
}

Describe 'absence is never remediation: Risk Analysis holds only the reports that read a column not known for this run' {
    BeforeAll {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\risk-analysis\_shared\RA-SqlStream.ps1'))
        . ([scriptblock]::Create([regex]::Match($src, '\$script:RAColumnLagHostColumns = @\([^)]*\)').Value))
        . ([scriptblock]::Create([regex]::Match($src, '(?s)function Resolve-RAColumnLagUpstream \{.*?\n\}').Value))
        $script:Reports = @([pscustomobject]@{ ReportName = 'Azure owner missing'; ReportQuery = 'SI_Azure_Profile_CL | where isempty(OwnerTag)' },
                            [pscustomobject]@{ ReportName = 'Public IP'; ReportQuery = 'SI_Azure_Profile_CL | where ExposedToInternet' },
                            [pscustomobject]@{ ReportName = 'Host'; ReportQuery = 'X | project Computer' },
                            [pscustomobject]@{ ReportName = 'Prefix'; ReportQuery = 'X | project OwnerTagLegacy' })
    }
    It 'the report that reads the column is NOT COMPLETE; the others and the host columns are untouched' {
        $up = [pscustomobject]@{ ExitReason = 'success'; Message = ''; RolesOnly = $false; LagColumns = @('azure|SI_Azure_Profile|OwnerTag', 'azure|SI_Azure_Profile|Computer') }
        $r = Resolve-RAColumnLagUpstream -Outcome $up -Reports $script:Reports
        $r.Reports | Should -Be @('Azure owner missing')
        $r.Columns | Should -Be @('OwnerTag')
        $r.Why | Should -Match 'not known for this run.*nothing of it is closed'
    }
    It 'no column-lag -> nothing held' {
        (Resolve-RAColumnLagUpstream -Outcome ([pscustomobject]@{ ExitReason = 'success'; LagColumns = @() }) -Reports $script:Reports).Reports.Count | Should -Be 0
        (Resolve-RAColumnLagUpstream -Outcome ([pscustomobject]@{ ExitReason = 'success' }) -Reports $script:Reports).Reports.Count | Should -Be 0
    }
    It 'WIRING: Risk Analysis marks each such report not complete after reading the source runs, before the collection''s verdict' {
        $ra = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\risk-analysis\Invoke-RiskAnalysis.ps1'))
        $i = $ra.IndexOf('Resolve-RAColumnLagUpstream -Outcome $script:_RAUpstreamOutcome')
        $i | Should -BeGreaterThan $ra.IndexOf('$script:_RAUpstreamOutcome = Get-SIUpstreamOutcome -Rows $__up')
        $i | Should -BeLessThan $ra.IndexOf('Get-RACollectionTrustVerdict -Outcome')
        $ra.Substring($i, 600) | Should -Match ([regex]::Escape("Add-RAReportFailure -ReportName ([string]`$__rn) -Reason ('not complete: ' + [string]`$__cl.Why)"))
    }
}
