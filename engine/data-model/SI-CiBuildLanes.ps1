#Requires -Version 5.1
<#
    THE CI BUILD'S BATCHES, BUILT AHEAD IN LANES (SI_CiBuild_Lanes).

    A batch of the CI build is read, its ids are looked up, its CIs are built, and then it is written. Measured at large
    installs, building is by far the longest part (more than two minutes of a three-minute batch) and uses about one of the
    job's processor cores. So up to three batches are read and built at the same time, each in its own lane, while ONE writer
    -- the build itself, in SI-CiBuildRun.ps1 -- takes the finished batches IN BATCH ORDER and does everything that writes or
    depends on what was written before:

        lane:    read the batch's records -> look up its ids in the identity ledger -> build its CIs (Invoke-SICiCore)
        writer:  link them to their owners and users -> ledger -> CIs -> graph -> SI_CI_CL -> the batch kept as finished

    THE RESULT IS THE RESULT OF ONE LANE, row by row:
      * a lane never writes to the database and never sends anything;
      * identities before devices: linking is the writer's, so every identity batch is written before the first device batch is
        linked, as before;
      * a batch built ahead on data a batch before it has written since is not used. Test-SICiLaneConflict: the writer
        remembers the identifiers and CI ids each batch wrote; when one written after a lane read its batch is among those
        the lane worked with, the batch is built again by the writer, on the latest data (counted and said);
      * a lane that fails leaves NOTHING of its batch: the writer builds that batch itself, as with one lane. When that fails
        too, the build fails as it always did -- a batch is never missing from a build that says it is complete;
      * a build that is stopped is carried on by the next one: only a batch the writer finished is marked.

    Memory: the lanes hold at most (lanes + 1) batches, and none starts another while the process holds more than three
    quarters of its memory, except the one the writer waits for. No clock ends anything: the writer waits for a lane as long
    as it works, and each lane has its own watch (Start-SICiWatch) that says which CI takes long.

    One lane = the build as it was, line by line: SI_CiBuild_Lanes = 1 (or off), Windows PowerShell 5.1, a job with one or two
    processor cores, an identity ledger in a storage account, or a small build.
#>

if (-not (Get-Command -Name New-SILane -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), '_shared', 'SI-WorkLanes.ps1')) }

# what one lane runs: batch after batch, until there is none left or the build stops it
function Get-SICiLaneText { @'
param($SILaneState, $LaneNo)
$ErrorActionPreference = $SILaneState.ErrorAction
$laneWatch = $null; $laneCur = 0
try {
    [System.Threading.Thread]::CurrentThread.CurrentCulture = $SILaneState.Culture
    [System.Threading.Thread]::CurrentThread.CurrentUICulture = $SILaneState.UICulture
    # what the lane says is said by the build, with the batch it belongs to
    $global:SILaneLines = New-Object System.Collections.Generic.List[string]
    function global:Write-Host { [CmdletBinding()] param([Parameter(Position = 0, ValueFromPipeline, ValueFromRemainingArguments)]$Object, [switch]$NoNewline, $Separator, $ForegroundColor, $BackgroundColor) process { $global:SILaneLines.Add((@($Object) -join ' ')) } }
    function global:Write-Warning { [CmdletBinding()] param([Parameter(Position = 0, ValueFromPipeline)][string]$Message) process { $global:SILaneLines.Add('WARNING: ' + $Message) } }
    foreach ($laneFile in $SILaneState.Files) { . $laneFile }
    $laneSeams = & ([scriptblock]::Create([string]$SILaneState.Seam)) $SILaneState
    if ($null -eq $laneSeams -or $null -eq $laneSeams.Sql -or $null -eq $laneSeams.LedgerSql) { throw 'the lane has no database connection' }
    $laneWatch = Start-SICiWatch
    while (-not $SILaneState.Cancel.IsCancellationRequested) {
        $SILaneState.Slots.Wait($SILaneState.Cancel.Token)
        $laneBatch = 0
        if (-not $SILaneState.Queue.TryDequeue([ref]$laneBatch)) { break }
        $laneCur = $laneBatch
        # a batch more only while there is memory for it -- the one the writer waits for is always built
        $asked = $false
        while (([int]$SILaneState.Need -ne $laneBatch) -and -not $SILaneState.Cancel.IsCancellationRequested -and ((Get-SILaneMemoryLoad) -gt [double]$SILaneState.MaxLoad)) {
            if (-not $asked) { $asked = $true; $SILaneState.MemoryWaits = [int]$SILaneState.MemoryWaits + 1; [System.GC]::Collect(2, [System.GCCollectionMode]::Optimized, $false) }
            Start-Sleep -Milliseconds 500
        }
        $laneResult = $null
        try { $laneResult = Invoke-SICiLaneBatch -Share $SILaneState -Batch $laneBatch -Sql $laneSeams.Sql -LedgerSql $laneSeams.LedgerSql -Watch $laneWatch }
        catch { $laneResult = @{ Batch = $laneBatch; Error = (([string]$_.Exception.Message) -split "`n")[0].Trim() } }
        $laneResult['Lines'] = $global:SILaneLines.ToArray(); $global:SILaneLines.Clear()
        $SILaneState.Results[$laneBatch] = $laneResult; $laneCur = 0
        $null = $SILaneState.Arrived.Release()
    }
} catch [System.OperationCanceledException] { }
catch { $m = [string]$_.Exception.Message; if (-not $SILaneState.Cancel.IsCancellationRequested) { [void]$SILaneState.Errors.Add((($m -split "`n")[0]).Trim()) } }
finally {
    # a lane that ends with a batch in hand says so: the writer never waits for a batch nobody builds
    if ($laneCur -gt 0) { $SILaneState.Results[$laneCur] = @{ Batch = $laneCur; Error = 'its lane ended' } }
    try { Stop-SICiWatch -Watch $laneWatch } catch { }
    # its own database connections end with it
    foreach ($c in @($script:SIRecordSqlConnections.Values)) { try { $c.Dispose() } catch { } }
    try { $null = $SILaneState.Arrived.Release() } catch { }
}
'@
}

# the lane's connections to this install's databases: the shared statement seam (it opens and renews them by itself)
function Get-SICiLaneSeamText { @'
param($S)
@{ Sql = (New-SIRecordSqlInvoke); LedgerSql = (New-SIRecordSqlInvoke -Server ([string]$S.LedgerServer) -Database ([string]$S.LedgerDatabase)) }
'@
}

function Get-SICiBuildLanes {
    <# PURE over the setting. How many batches are built at once: SI_CiBuild_Lanes -- 1 / off = one lane; a number = that many,
       never more than the job's cores; not set = three, and always one core left for the writer. One lane on Windows
       PowerShell, when fewer than two batches are to be built, or fewer than -MinCis CIs (starting a lane costs more). #>
    param($Setting = $global:SI_CiBuild_Lanes, [int]$Batches = 0, [int]$Cis = 0, [int]$MinCis = 1000, [int]$Cpus = [Environment]::ProcessorCount,
          [int]$PsMajor = $PSVersionTable.PSVersion.Major)
    if (($PsMajor -lt 7) -or ($Batches -lt 2) -or ($Cis -lt $MinCis)) { return 1 }
    $n = Get-SILaneSetting -Setting $Setting
    if ($n -eq 0) { $n = [Math]::Min(3, $Cpus - 1) } else { $n = [Math]::Min($n, $Cpus) }
    [Math]::Max(1, [Math]::Min($n, $Batches))
}

function Get-SICiLaneKeys {
    <# PURE. What a built batch worked with: LedgerKeys = its identifiers and every identifier of the ids they point at, in the form
       the ledger stores them ('type|value', any case); CiIds = every CI id it read (the ones it built are added by the lane). #>
    param([AllowEmptyCollection()][object[]]$GroupKeys = @(), [hashtable]$Ledger = @{}, $Stored)
    $keys = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $ids = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($k in $GroupKeys) { if ($null -ne $k) { [void]$keys.Add(('{0}|{1}' -f [string]$k.Type, (ConvertTo-SILedgerStoredValue -Value ([string]$k.Value)))) } }
    foreach ($k in @($Ledger.Keys)) { [void]$keys.Add([string]$k); $c = [string]$Ledger[$k].CorrelationId; if ($c) { [void]$ids.Add($c) } }
    if ($Stored -and $Stored.RecordCi) { foreach ($c in @($Stored.RecordCi.Values)) { if ($c) { [void]$ids.Add([string]$c) } } }
    @{ LedgerKeys = $keys; CiIds = $ids }
}

function Get-SICiLaneCommit {
    <# PURE. What a batch WROTE: the identifiers it anchored and the CI ids it wrote, merged away or merged into. #>
    param($Core)
    $keys = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $ids = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($d in @($Core.Decisions)) {
        if ($null -eq $d) { continue }
        foreach ($n in @($d.NewIdentifiers)) {
            if ($null -eq $n) { continue }
            [void]$keys.Add(('{0}|{1}' -f [string]$n.Type, (ConvertTo-SILedgerStoredValue -Value ([string]$n.Value))))
            if ($n.CorrelationId) { [void]$ids.Add([string]$n.CorrelationId) }
        }
    }
    foreach ($s in @($Core.Superseded)) { if ($null -ne $s) { [void]$ids.Add([string]$s.OldId); [void]$ids.Add([string]$s.NewId) } }
    foreach ($d in @($Core.Docs)) { if ($null -ne $d) { [void]$ids.Add([string]$d['si_ci_id']) } }
    @{ LedgerKeys = $keys; CiIds = $ids }
}

function Test-SICiLaneConflict {
    <# PURE. $true when a batch written AFTER the lane began to read (-Snapshot = how many were written by then) wrote an
       identifier or a CI id the lane's batch works with: what the lane read of it is old. #>
    param([Parameter(Mandatory)]$Result, [AllowEmptyCollection()][object[]]$Commits = @())
    foreach ($c in $Commits) {
        if (($null -eq $c) -or ([long]$c.Seq -le [long]$Result.Snapshot)) { continue }
        if ($c.LedgerKeys.Overlaps($Result.LedgerKeys) -or $c.CiIds.Overlaps($Result.CiIds)) { return $true }
    }
    $false
}

function Invoke-SICiLaneBatch {
    <#
        One batch read, its ids looked up and its CIs built (in a lane): the same steps, in the same order, as the build's own
        loop in Invoke-SICiBuild up to its $core (tests\pester\SIv3-CiBuildLanes.Tests.ps1 keeps the two alike). Reads only.
    #>
    param([Parameter(Mandatory)]$Share, [Parameter(Mandatory)][int]$Batch, [Parameter(Mandatory)][scriptblock]$Sql, [Parameter(Mandatory)][scriptblock]$LedgerSql, $Watch)
    $a = $Share.Build
    $w = [System.Diagnostics.Stopwatch]::StartNew()
    # how many batches were written before this one is read (Test-SICiLaneConflict)
    $snapshot = [long]$Share.Commits
    if ($Watch) { $Watch.What = ('batch {0} of {1} -- ' -f $Batch, [int]$a.Batches) }
    Set-SICiWatchPhase -Watch $Watch -Phase 'reading its records'
    $rows = @(& $Sql (Get-SICiBatchSql) @{ b = [string]$Batch; only = $(if ($a.BuildAll) { '0' } else { '1' }) } 'rows')
    $dirty = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($row in $rows) { if ($null -ne $row -and [bool](Get-SIItemValue $row 'Dirty')) { [void]$dirty.Add([string](Get-SIItemValue $row 'RecordKey')) } }
    $bg = ConvertTo-SICiBatchGroups -Rows $rows -Types $a.Types
    Set-SICiGroupsSeparated -Groups @($bg.Groups) -Ambiguous $a.Ambiguous
    $dis = Select-SICiGroupsEnabled -Groups @($bg.Groups) -Policy $a.DisabledPolicy
    $sc = Select-SICiGroupsInScope -Groups @($dis.Kept)
    $groups = @($sc.Kept)
    $stored = Get-SICiBatchStored -Rows $rows
    $rows = $null
    $read = $w.Elapsed.TotalSeconds; $w.Restart()
    $gk = @(Get-SICiGroupLedgerKeys -Groups $groups)
    $ledger = Get-SIObjectLedgerSubset -Keys $gk -Invoke $LedgerSql
    # (what the lane worked with is taken before the split identifiers leave its copy)
    $used = Get-SICiLaneKeys -GroupKeys $gk -Ledger $ledger -Stored $stored
    if ($a.SplitKeys.Count -gt 0) { $null = Remove-SICiSplitLedgerKeys -Ledger $ledger -Split $a.SplitKeys }
    $ids = $w.Elapsed.TotalSeconds; $w.Restart()
    # looked up here, from the block Invoke-SICiCore calls: this function's own values are found where it runs
    $laneSql = $Sql; $laneExtra = $a.CmdbExtra; $laneTotal = [long]$a.CmdbTotal; $laneKept = [bool]$a.CmdbKept
    $lookup = $null
    if ($a.CmdbStaged) { $lookup = { param($Docs) Get-SICiCmdbBatchIndex -Sql $laneSql -Docs $Docs -ExtraIds $laneExtra -Total $laneTotal -Kept:$laneKept } }
    $core = Invoke-SICiCore -Groups $groups -FeedLatest $a.Feeds -Ledger $ledger -Model $a.Model -Rules @($a.Rules) -CmdbIndex $a.CmdbIndex -Now $a.Now -RunId $a.RunId -Overrides $a.Overrides -ServiceIndex $a.ServiceIndex -SoftwareExceptions $a.SoftwareExceptions -Watch $Watch `
        -Lifecycle $a.Lifecycle -PreviousLifecycle $stored.Lifecycle -ScopeChangedAt $a.ScopeChangedAt -CmdbLookup $lookup -DeletionProof $a.DeletionProof -Superseded $a.Superseded -AmbiguousIdKeys $a.Ambiguous -PinnedIdKeys $a.Pinned
    foreach ($d in @($core.Docs)) { if ($null -ne $d) { [void]$used.CiIds.Add([string]$d['si_ci_id']) } }
    Set-SICiWatchPhase -Watch $Watch
    @{ Batch = $Batch; Error = ''; Snapshot = $snapshot; Core = $core; Stored = $stored; DirtyRec = $dirty; Groups = $groups.Count; Records = [int]$bg.Records
        DisabledLeftOut = [int]$dis.Count; ScopeLeftOut = [int]$sc.Count; LedgerKeys = $used.LedgerKeys; CiIds = $used.CiIds; Read = $read; Ledger = $ids; Build = $w.Elapsed.TotalSeconds }
}

function Start-SICiBuildLanes {
    <#
        Starts -Lanes lanes over -Batches (batch numbers, in the order the writer takes them). -Build: what every batch is
        built from (Invoke-SICiLaneBatch). -Seam: text that answers the lane's @{ Sql; LedgerSql } (a test's own database).
        Answers the lanes' state, or $null when no lane could be started (said; the build goes on with one lane).
    #>
    param([Parameter(Mandatory)][int]$Lanes, [Parameter(Mandatory)][int[]]$Batches, [Parameter(Mandatory)][hashtable]$Build, [string]$Seam = '',
          [string]$LedgerServer = '', [string]$LedgerDatabase = '', [Parameter(Mandatory)][scriptblock]$Log, [string]$Preference = 'Stop')
    if (-not $Seam) { $Seam = Get-SICiLaneSeamText }
    $q = New-Object 'System.Collections.Concurrent.ConcurrentQueue[int]'
    foreach ($b in $Batches) { $q.Enqueue($b) }
    $root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $files = New-Object System.Collections.Generic.List[string]
    $mi = [System.IO.Path]::Combine($root, 'auth', 'SI-ManagedIdentity.ps1')
    if ([System.IO.File]::Exists($mi)) { $files.Add($mi) }
    $files.Add((Join-Path $PSScriptRoot 'SI-CiBuildRun.ps1'))
    $window = $Lanes + 1
    $s = [hashtable]::Synchronized(@{ Build = $Build; Queue = $q; Results = [hashtable]::Synchronized(@{}); Errors = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
            Slots = (New-Object System.Threading.SemaphoreSlim($window)); Arrived = (New-Object System.Threading.SemaphoreSlim(0)); Cancel = (New-Object System.Threading.CancellationTokenSource)
            Need = 0; Commits = [long]0; MaxLoad = 0.75; MemoryWaits = 0; Files = $files.ToArray(); Seam = $Seam; LedgerServer = $LedgerServer; LedgerDatabase = $LedgerDatabase
            ErrorAction = $Preference; Culture = [System.Globalization.CultureInfo]::CurrentCulture; UICulture = [System.Globalization.CultureInfo]::CurrentUICulture })
    # every object the lanes share has its property list made here, on this thread (Initialize-SICiSharedObjects says why)
    $null = Initialize-SICiSharedObjects -Roots @($Build, $s)
    # the cores are shared: a lane's own rules step uses its part of them
    $globals = @(Get-SILaneGlobals -Skip @('SI_CiParallel'))
    $cores = [Math]::Max(1, [int][Math]::Floor((Get-SICiParallelism -Count ([int]::MaxValue)) / $Lanes))
    $globals += [pscustomobject]@{ Name = 'SI_CiParallel'; Value = $(if ($cores -le 1) { 'off' } else { [string]$cores }) }
    $list = New-Object System.Collections.Generic.List[object]
    try { for ($i = 1; $i -le $Lanes; $i++) { $list.Add((New-SILane -Script (Get-SICiLaneText) -State $s -Number $i -Globals $globals)) } }
    catch { [void]$s.Errors.Add((([string]$_.Exception.Message) -split "`n")[0].Trim()) }
    if ($list.Count -eq 0) { & $Log 'WARN' ("CIs: the batches could not be built side by side ({0}) -- they are built one after the other." -f [string]$s.Errors[0]); return $null }
    [pscustomobject]@{ State = $s; Lanes = $list.ToArray(); Count = $list.Count; Window = $window; Commits = (New-Object System.Collections.Generic.List[object]); Seq = [long]0
        Rebuilt = 0; Failed = 0; Wait = 0.0; EndedSaid = $false }
}

function Receive-SICiBuiltBatch {
    <#
        The batch the writer needs now, as its lane built it -- or $null: the writer builds it itself (its lane failed, no lane
        is left, or a batch written since changed what it was built on; each said in one line). Waits as long as a lane works.
    #>
    param([Parameter(Mandatory)]$Lanes, [Parameter(Mandatory)][int]$Batch, [Parameter(Mandatory)][int]$Batches, [Parameter(Mandatory)][scriptblock]$Log)
    $s = $Lanes.State
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $s.Need = $Batch
    $r = $null
    while ($true) {
        if ($s.Results.ContainsKey($Batch)) { $r = $s.Results[$Batch]; $s.Results.Remove($Batch); break }
        if (@($Lanes.Lanes | Where-Object { -not $_.Handle.IsCompleted }).Count -eq 0) {
            # (one last look: it may have arrived between the two)
            if ($s.Results.ContainsKey($Batch)) { continue }
            break
        }
        $null = $s.Arrived.Wait(1000)
    }
    $Lanes.Wait += $sw.Elapsed.TotalSeconds
    if ($null -eq $r) {
        if (-not $Lanes.EndedSaid) {
            $Lanes.EndedSaid = $true
            & $Log 'WARN' ("CIs: the batches are no longer built side by side ({0}) -- the rest is built one after the other." -f $(if ($s.Errors.Count -gt 0) { [string]$s.Errors[0] } else { 'the lanes ended' }))
        }
        return $null
    }
    $null = $s.Slots.Release()
    foreach ($l in @($r.Lines)) { if ($l) { Write-Host $l } }
    if ($r.Error) {
        $Lanes.Failed++
        & $Log 'WARN' ("CIs: batch {0} of {1} could not be built ahead ({2}) -- it is built again now." -f $Batch, $Batches, [string]$r.Error)
        return $null
    }
    if (Test-SICiLaneConflict -Result $r -Commits $Lanes.Commits.ToArray()) {
        $Lanes.Rebuilt++
        & $Log 'INFO' ("CIs: batch {0} of {1} -- a batch before it changed an id it uses, so it is built again on the latest data" -f $Batch, $Batches)
        return $null
    }
    $r
}

function Add-SICiLaneCommit {
    <# The writer has written a batch: what it wrote is remembered for the batches the lanes read before this moment. #>
    param([Parameter(Mandatory)]$Lanes, $Core)
    $c = Get-SICiLaneCommit -Core $Core
    $c['Seq'] = $Lanes.Seq + 1
    $Lanes.Commits.Add($c)
    # no lane holds a batch it began to read more than a window of batches ago
    while ($Lanes.Commits.Count -gt ($Lanes.Window + 2)) { $Lanes.Commits.RemoveAt(0) }
    $Lanes.Seq = $Lanes.Seq + 1
    $Lanes.State.Commits = $Lanes.Seq
}

function Stop-SICiBuildLanes {
    <# Ends the lanes (all batches taken, or the build failed). Never throws; $null = nothing to end. #>
    param($Lanes)
    if ($null -eq $Lanes) { return }
    try { $Lanes.State.Cancel.Cancel() } catch { }
    Close-SILanes -Lanes $Lanes.Lanes
    try { $Lanes.State.Results.Clear() } catch { }
}

function Format-SICiBatchTimesLine {
    <# PURE. The one line that says where the time of the batches went (seconds), with one lane and with several. #>
    param([double]$Elapsed, [int]$Batches, [int]$Lanes = 1, [double]$Read, [double]$Ledger, [double]$Build, [double]$Link, [double]$Write, [double]$Post, [double]$Wait = 0, [int]$Rebuilt = 0, [int]$Failed = 0)
    $inv = [System.Globalization.CultureInfo]::InvariantCulture
    $t = [string]::Format($inv, 'CIs: {0:N0} batch(es) in {1:N0} s -- reading {2:N0} s, looking up ids {3:N0} s, building {4:N0} s, linking {5:N0} s, writing {6:N0} s, sending {7:N0} s', $Batches, $Elapsed, $Read, $Ledger, $Build, $Link, $Write, $Post)
    if ($Lanes -gt 1) { $t += [string]::Format($inv, '; {0} batches read and built at a time, the writer waited {1:N0} s for them, {2:N0} built again', $Lanes, $Wait, ($Rebuilt + $Failed)) }
    $t
}

function Format-SICiChangedShareLine {
    <# PURE. How many of the CIs this build rebuilt came out different from what was stored. #>
    param([long]$Built, [long]$Changed)
    if ($Built -le 0) { return '' }
    [string]::Format([System.Globalization.CultureInfo]::InvariantCulture, 'CIs: {0:N0} of {1:N0} rebuilt CI(s) really changed ({2:N0} %)', $Changed, $Built, (100.0 * $Changed / $Built))
}
