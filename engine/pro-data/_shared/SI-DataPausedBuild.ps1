#Requires -Version 5.1
<#
    SecurityInsight Pro -- 3.1.83 THE DATA SYNC NEVER RUNS BESIDE AN ORPHANED PAUSED BUILD (a large install, 2026-12-01; the
    rule: engine\_shared\SI-IndexBuild.ps1 "A RESUMABLE BUILD LEFT ORPHANED").

    A forced stop ended the session of a resumable index build of sidata.Finding; SQL Server PAUSED it (8.85 %), its row stayed
    'building', nothing resumed it, and from then on SQL Server refused the data sync's large writes on the table (10637, the
    purge's growing DELETE TOP (@Batch)) -- every later data sync failed, for days. The design keeps PAUSING between windows; only
    an ORPHAN is aborted. BEFORE THE DATA SYNC RUNS (Invoke-SIDataPausedBuildGuard, from engine\pro-data\Invoke-SIDataSync.ps1
    right before the core and before the idle work):
      1. the resumable index operations and the cfg.IndexBuild rows are read (the engine's identity READS only);
      2. the rule (Get-SIResumableOrphanPlan) with no live owner: none looks orphaned = nothing is said, nothing is done -- a
         build whose row records it paused (between two windows; the job's pick still takes it, however long ago), one with no
         row paused less than the job's 7-day wait, and every build of the finding history's members, are KEPT;
      3. one that looks orphaned while an execution of the index build job or of the updater runs is left to it (one INFO line);
         not known whether one runs = left as it is, on no guess (one INFO line);
      4. otherwise the index build job is started to ABORT it (SI_INDEXBUILD_CLEAR=1; the job runs as the updater's identity,
         which may -- the engine's identity has no DDL right and gets none). The job reads the rule again, aborts each orphan,
         writes ONE audit row per abort (index, how long it was paused, why) and answers in cfg.InstallState
         'SI_IndexBuild.Clear'; the data sync waits at most WaitSeconds, reading the catalog every PollSeconds;
      5. aborted = ONE WARN line per index (the same words the job wrote to the audit trail); not aborted in time / could not
         be asked = ONE WARN line with why, and the data sync goes on as before. (Review round 2) the job's last answer was
         'failed' less than FailedRetryMinutes ago = not asked again yet (one WARN line).
    NEVER throws, never fails the data sync, waits at most WaitSeconds. No new right. PS 5.1 and 7. No modules.
#>
# DATA-SI3-043: the install's topology (subscription, resource group, storage, workspace) comes from the install record only
if (-not (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue)) { $siTopoLib = [IO.Path]::Combine($PSScriptRoot, '..', '..', '_shared', 'SI-InstallNames.ps1'); if (Test-Path -LiteralPath $siTopoLib) { . $siTopoLib } }

$script:SIDataPausedBuild = @{ WaitSeconds = 300; PollSeconds = 10; Job = 'caj-si-index-build'; UpdaterJob = 'caj-si-updater'; ArmApi = '2025-07-01'
                               Tables = @('sidata.*'); ClearMark = 'SI_IndexBuild.Clear'; IndexJobRunLimit = 604800
                               # (review round 2) the job's last answer 'failed' this recently = not asked again yet
                               FailedRetryMinutes = 30 }

if (-not (Get-Command -Name Get-SIResumableOrphanPlan -ErrorAction SilentlyContinue)) {
    $siPbShared = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'SI-IndexBuild.ps1')
    if (Test-Path -LiteralPath $siPbShared) { . $siPbShared }
}

# RIGHTS-1 7b part B: the queue start of the index build job (engine\_shared\SI-WakeSend.ps1)
if (-not (Get-Command -Name Send-SIWakeRequest -ErrorAction SilentlyContinue)) {
    $siPbWake = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'SI-WakeSend.ps1')
    if (Test-Path -LiteralPath $siPbWake) { . $siPbWake }
}

function Get-SIDataPausedBuildContract { $script:SIDataPausedBuild }

function Get-SIDataPausedBuildTarget {
    <# Where the install's jobs are: the install record (DATA-SI3-043, Get-SIInstallTopology; -Record = a record a caller holds, else
       this process's); Base '' when not known. Never an environment value. #>
    param([AllowNull()]$Record = $null)
    $sub = [string]$(if (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue) { Get-SIInstallTopology -Key jobsSubscriptionId -Record $Record })
    $rg = [string]$(if (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue) { Get-SIInstallTopology -Key jobsResourceGroup -Record $Record })
    $base = if ($sub.Trim() -and $rg.Trim()) { '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs' -f $sub.Trim(), $rg.Trim() } else { '' }
    [pscustomobject]@{ SubscriptionId = $sub.Trim(); ResourceGroup = $rg.Trim(); Base = $base }
}

function Get-SIDataIndexBuildClearMarkReadSql {
    <# PURE. The index build job's answer to the last ask (cfg.InstallState 'SI_IndexBuild.Clear', written by the job): At, O
       (cleared | nothing | not-now | failed | stopped), N (aborted), W (its line). SELECT only (the engine's grant). #>
    "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.InstallState') IS NULL RETURN; SELECT TRY_CONVERT(datetime2(3), JSON_VALUE(Value, '$.at')) AS [At], JSON_VALUE(Value, '$.o') AS O, TRY_CONVERT(int, JSON_VALUE(Value, '$.n')) AS N, JSON_VALUE(Value, '$.w') AS W FROM cfg.InstallState WHERE Name = N'SI_IndexBuild.Clear' AND ISJSON(Value) = 1;"
}

function Read-SIDataIndexBuildClearMark {
    <# The job's answer (Get-SIDataIndexBuildClearMarkReadSql) as @{ At; Outcome; Aborted; Why }, or $null. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try {
        $r = @(Get-SIIndexReaderRows (& $Invoke (Get-SIDataIndexBuildClearMarkReadSql) @{} 'reader'))
        if (-not $r.Count) { return $null }
        $at = Get-SIIndexRowValue $r[0] 'At'
        [pscustomobject]@{ At = $(if ($null -eq $at -or $at -is [DBNull]) { $null } else { [datetime]$at }); Outcome = [string](Get-SIIndexRowValue $r[0] 'O')
                           Aborted = [int](Get-SIIndexRowValue $r[0] 'N'); Why = [string](Get-SIIndexRowValue $r[0] 'W') }
    } catch { $null }
}

function Get-SIDataPausedBuildLiveOwner {
    <# Does an index build or an update run now -- '' = neither; the reason when one does; $null = not known (no target, no
       Azure Resource Manager, an unreadable answer). -Arm { param($Path) } -> the parsed GET answer (tests). Never throws. #>
    param($Target, [scriptblock]$Arm, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        if (-not $Target -or -not [string]$Target.Base) { return $null }
        if (-not $Arm) {
            if (-not (Get-Command -Name Invoke-SIArm -ErrorAction SilentlyContinue)) { return $null }
            $api = $script:SIDataPausedBuild.ArmApi
            $siArmFn = ${function:Invoke-SIArm}   # captured: a GetNewClosure() block cannot see a dot-sourced function
            $Arm = { param($Path) & $siArmFn -Method GET -Path $Path -ApiVersion $api -AllowNotFound }.GetNewClosure()
        }
        if (-not (Get-Command -Name Test-SIUpdateNowUpdaterRunning -ErrorAction SilentlyContinue)) {
            $us = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'SI-UpdaterStart.ps1')
            if (Test-Path -LiteralPath $us) { . $us } else { return $null }
        }
        $C = $script:SIDataPausedBuild
        # (round 1 review: STRICT -- an execution in any state but an end, with no endTime, counts as running: Unknown / Degraded too)
        $ix = & $Arm ('{0}/{1}/executions' -f $Target.Base, $C.Job)
        if ($null -eq $ix) { return $null }
        $ixRun = [string](Test-SIIndexBuildExecutionLive -Executions $ix.value -NowUtc $NowUtc -RunLimitSeconds $C.IndexJobRunLimit)
        if ($ixRun) { return ('the index build job runs ({0})' -f $ixRun) }
        $up = & $Arm ('{0}/{1}/executions' -f $Target.Base, $C.UpdaterJob)
        if ($null -eq $up) { return $null }
        $upRun = [string](Test-SIIndexBuildExecutionLive -Executions $up.value -NowUtc $NowUtc -RunLimitSeconds 21600)
        if ($upRun) { return ('the updater runs ({0})' -f $upRun) }
        ''
    } catch { $null }
}

function Get-SIDataPausedBuildStartEnv {
    <# PURE. The values of the index build job's start that only clears (Read-SIIndexBuildJobInput): nothing is built. #>
    param([string[]]$Tables = @('sidata.*'), [string]$For = 'the data sync')
    [ordered]@{ SI_INDEXBUILD_CLEAR = '1'; SI_INDEXBUILD_CLEARTABLES = ($Tables -join ';'); SI_INDEXBUILD_CLEARFOR = $For
                SI_INDEXBUILD_TABLE = ''; SI_INDEXBUILD_INDEX = ''; SI_INDEXBUILD_MINUTES = '0'; SI_INDEXBUILD_FORCE = '0'; SI_INDEXBUILD_PARTITIONS = '0'; SI_INDEXBUILD_CAP = '0' }
}

function Start-SIDataPausedBuildClear {
    <# The index build job started to clear (Get-SIDataPausedBuildStartEnv): @{ Started; Execution; Why }. -Arm { param($Method,
       $Path, $Body) } (tests). Never throws.
       RIGHTS-1 7b part B: the index build job runs as the UPDATER identity -- with -WakeAccount (the install's queue
       start is on: Get-SIWakeAccount) it is ONE request on si-wake-index-build (the same values, bounded by the receiver's
       allow-list; -WakeSend { param($Queue, $Text) }, default Send-SIQueueMessage as the engine identity) and Execution is the
       request's line; '' = the ARM start below, as before -- written into the running pipeline run's record first (-RecordInvoke,
       the Pro database: SI-WakeSend.ps1 Add-SIDirectStartMark). #>
    param($Target, [string[]]$Tables = @('sidata.*'), [string]$For = 'the data sync', [scriptblock]$Arm, [string]$WakeAccount = '', [scriptblock]$WakeSend, [scriptblock]$RecordInvoke)
    try {
        if ("$WakeAccount".Trim() -and (Get-Command -Name Send-SIWakeRequest -ErrorAction SilentlyContinue)) {
            $wa = "$WakeAccount".Trim()
            if (-not $WakeSend) { $WakeSend = { param($wq, $wt) $null = Send-SIQueueMessage -Account $wa -Queue $wq -Text $wt } }
            $w = Send-SIWakeRequest -Account $wa -Target 'index-build' -By 'caj-si-asset-datasync' -Reason ('clear a paused build for ' + $For) -Values (Get-SIDataPausedBuildStartEnv -Tables $Tables -For $For) -Send $WakeSend
            return [pscustomobject]@{ Started = [bool]$w.Ok; Execution = $(if ($w.Ok) { [string]$w.Line } else { '' }); Why = [string]$w.Why }
        }
        if (-not $Target -or -not [string]$Target.Base) { return [pscustomobject]@{ Started = $false; Execution = ''; Why = 'where the install''s jobs are is not known (the install record: jobsSubscriptionId / jobsResourceGroup)' } }
        if (-not $Arm) {
            if (-not (Get-Command -Name Invoke-SIArm -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ Started = $false; Execution = ''; Why = 'Azure Resource Manager is not reachable from this run' } }
            $api = $script:SIDataPausedBuild.ArmApi
            $siArmFn = ${function:Invoke-SIArm}   # captured: a GetNewClosure() block cannot see a dot-sourced function
            $Arm = { param($Method, $Path, $Body) & $siArmFn -Method $Method -Path $Path -ApiVersion $api -Body $Body -AllowNotFound }.GetNewClosure()
        }
        if (-not (Get-Command -Name New-SIJobStartTemplate -ErrorAction SilentlyContinue)) {
            $us = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'SI-UpdaterStart.ps1')
            if (Test-Path -LiteralPath $us) { . $us }
        }
        $C = $script:SIDataPausedBuild
        $job = & $Arm 'GET' ('{0}/{1}' -f $Target.Base, $C.Job) $null
        if (-not $job) { return [pscustomobject]@{ Started = $false; Execution = ''; Why = ('the index build job {0} is not there yet (the next update makes it)' -f $C.Job) } }
        if (Get-Command -Name Add-SIDirectStartMark -ErrorAction SilentlyContinue) { $null = Add-SIDirectStartMark -Invoke $RecordInvoke -Target 'index-build' -LimitSeconds ((Get-SIWakeSendSeconds -Name NoteSeconds)) }
        $r = & $Arm 'POST' ('{0}/{1}/start' -f $Target.Base, $C.Job) (New-SIJobStartTemplate -Job $job -Env (Get-SIDataPausedBuildStartEnv -Tables $Tables -For $For) -What 'the index build job')
        $n = ''; if ($r) { if ($r.PSObject.Properties['name']) { $n = [string]$r.name }; if (-not $n -and $r.PSObject.Properties['id'] -and $r.id) { $n = ([string]$r.id -split '/')[-1] } }
        [pscustomobject]@{ Started = $true; Execution = $n; Why = '' }
    } catch { [pscustomobject]@{ Started = $false; Execution = ''; Why = [string]$_.Exception.Message } }
}

function Invoke-SIDataPausedBuildGuard {
    <#
        3.1.83 before the data sync runs (see the file's header): the ORPHANED paused index builds on its tables aborted by the
        index build job, the data sync waiting at most -WaitSeconds for it. -Invoke: the data database seam (the engine's
        identity: it only READS here). -Seams (tests; each has a default):
          Ops { }                         -> Read-SIResumableOps' answer
          Rows { }                        -> cfg.IndexBuild (Read-SIIndexBuildRows)
          LiveOwner { }                   -> '' | why one runs | $null (not known)
          Request { param($Tables, $For) }-> @{ Started; Execution; Why } (Start-SIDataPausedBuildClear)
          Answer { }                      -> Read-SIDataIndexBuildClearMark's answer
          Sleep { param($Seconds) }; Now { } -> [datetime] UTC
        Returns @{ Status (none | unknown | owned | cleared | not-cleared); Orphans; Aborted; Lines (@{ Level; Text }) }.
        NEVER throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log, [hashtable]$Seams = @{}, [string]$For = 'this data sync',
          [string[]]$Tables = $script:SIDataPausedBuild.Tables, [int]$WaitSeconds = $script:SIDataPausedBuild.WaitSeconds, [int]$PollSeconds = $script:SIDataPausedBuild.PollSeconds)
    $lines = New-Object System.Collections.Generic.List[object]
    $res = [pscustomobject]@{ Status = 'none'; Orphans = @(); Aborted = @(); Lines = @() }
    $add = { param($l, $t) $lines.Add([pscustomobject]@{ Level = $l; Text = ('data sync : ' + $t) }) }
    $seam = { param([string]$n) if ($Seams.ContainsKey($n) -and $Seams[$n]) { $Seams[$n] } else { $null } }
    $now = { $n = & $seam 'Now'; if ($n) { ([datetime](& $n)).ToUniversalTime() } else { [datetime]::UtcNow } }
    $sleep = { param($s) $sl = & $seam 'Sleep'; if ($sl) { $null = & $sl $s } else { Start-Sleep -Seconds $s } }
    $read = { $o = & $seam 'Ops'; if ($o) { & $o } else { Read-SIResumableOps -Invoke $Invoke } }
    $same = { param($a, $b) [string]$a.Table -ieq [string]$b.Table -and [string]$a.Index -ieq [string]$b.Index }
    try {
        $ops = & $read
        if (-not $ops -or -not $ops.Known) {
            & $add 'INFO' ('whether an index build is left paused could not be read ({0}) -- the data sync goes on' -f $(if ($ops) { $ops.Why } else { 'no answer' }))
            $res.Status = 'unknown'; return $res
        }
        # nothing PAUSED at all (the common case): nothing more is read, nothing is said
        if (-not @($ops.Ops | Where-Object { $_ -and [string]$_.State -eq 'PAUSED' }).Count) { return $res }
        $rs = & $seam 'Rows'
        $rows = $null
        try { $rows = if ($rs) { & $rs } else { Read-SIIndexBuildRows -Invoke $Invoke } } catch { & $add 'INFO' ('the index builds'' rows could not be read ({0}) -- a paused build is judged by its age only' -f $_.Exception.Message) }
        $orphans = @((Get-SIResumableOrphanPlan -Ops $ops.Ops -Rows $rows -Tables $Tables -LiveOwner '').Abort)
        $res.Orphans = $orphans
        if (-not $orphans.Count) { return $res }
        # a live owner: the install's lock held by the index build job with a fresh heartbeat (ARM may not list a just-started
        # execution yet), else an execution of the index build job or of the updater; not readable = $null (nothing is asked)
        $ils = & $seam 'InstallLock'
        $owner = if ($ils) { & $ils } else { Read-SIIndexBuildLockOwner -Invoke $Invoke }
        if ($null -ne $owner -and -not "$owner".Trim()) {
            $lo = & $seam 'LiveOwner'
            $owner = if ($lo) { & $lo } else { Get-SIDataPausedBuildLiveOwner -Target (Get-SIDataPausedBuildTarget) }
        }
        if ($null -eq $owner -or "$owner".Trim()) {
            $why = if ($null -eq $owner) { 'whether an index build or an update runs now could not be read -- it is left as it is, on no guess' } else { ('{0} and owns it -- it is left to it' -f "$owner".Trim()) }
            foreach ($o in $orphans) { & $add 'INFO' ([string]::Format([Globalization.CultureInfo]::InvariantCulture, 'the index build of {0} on {1} is paused ({2:0.##} % done); {3}', $o.Index, $o.Table, [double]$o.Percent, $why)) }
            $res.Status = $(if ($null -eq $owner) { 'unknown' } else { 'owned' }); return $res
        }
        $t0 = & $now
        # review round 2: the job's last answer was 'failed' less than FailedRetryMinutes ago (an ABORT that could not take its
        # lock, say) -- not asked again yet: one WARN line per orphan, the data sync goes on; the ask comes again after that
        $an0 = & $seam 'Answer'
        $last = $null; try { $last = if ($an0) { & $an0 } else { Read-SIDataIndexBuildClearMark -Invoke $Invoke } } catch { $last = $null }
        $la = $null; if ($last -and $last.At) { $la = [datetime]$last.At; $la = if ($la.Kind -eq [DateTimeKind]::Unspecified) { [datetime]::SpecifyKind($la, [DateTimeKind]::Utc) } else { $la.ToUniversalTime() } }
        $retryMin = [int]$script:SIDataPausedBuild.FailedRetryMinutes
        if ($la -and [string]$last.Outcome -eq 'failed' -and ($t0 - $la).TotalMinutes -ge 0 -and ($t0 - $la).TotalMinutes -lt $retryMin) {
            foreach ($o in $orphans) {
                & $add 'WARN' ([string]::Format([Globalization.CultureInfo]::InvariantCulture, 'the index build of {0} on {1} was left paused ({2:0.##} % done) with no index build running; the index build job''s last try to abort it failed {3:0} min ago ({4}) -- it is asked again after {5} min; the data sync goes on, and SQL Server may refuse its large writes on that table while the build is paused',
                                                 $o.Index, $o.Table, [double]$o.Percent, ($t0 - $la).TotalMinutes, [string]$last.Why, $retryMin))
            }
            $res.Status = 'not-cleared'; return $res
        }
        $rq = & $seam 'Request'
        # part B: the queue start's switch is read from the Pro database (WakeInvoke; else this seam) -- off / unreadable = as before
        $wkAcct = ''; $wi = $null
        if (-not $rq -and (Get-Command -Name Get-SIWakeAccount -ErrorAction SilentlyContinue)) { $wi = & $seam 'WakeInvoke'; $wkAcct = Get-SIWakeAccount -Invoke $(if ($wi) { $wi } else { $Invoke }) -Target 'index-build' }
        $st = if ($rq) { & $rq $Tables $For } else { Start-SIDataPausedBuildClear -Target (Get-SIDataPausedBuildTarget) -Tables $Tables -For $For -WakeAccount $wkAcct -RecordInvoke $(if ($wi) { $wi } else { $Invoke }) }
        $left = $orphans; $lastOps = $ops.Ops
        if ($st -and $st.Started) {
            $an = & $seam 'Answer'
            while ($true) {
                $r2 = & $read
                if ($r2 -and $r2.Known) { $lastOps = $r2.Ops; $left = @($orphans | Where-Object { $p = $_; @($r2.Ops | Where-Object { (& $same $_ $p) -and [string]$_.State -eq 'PAUSED' }).Count }) }
                if (-not $left.Count) { break }
                # the job answered for THIS ask (its mark written after the start) and something is still there: no more waiting
                $mark = if ($an) { & $an } else { Read-SIDataIndexBuildClearMark -Invoke $Invoke }
                # (the database's SYSUTCDATETIME comes back without a kind: it IS UTC)
                $ma = $null; if ($mark -and $mark.At) { $ma = [datetime]$mark.At; $ma = if ($ma.Kind -eq [DateTimeKind]::Unspecified) { [datetime]::SpecifyKind($ma, [DateTimeKind]::Utc) } else { $ma.ToUniversalTime() } }
                if ($ma -and $ma -ge $t0.AddSeconds(-5) -and [string]$mark.Outcome -ne 'cleared') { $st = [pscustomobject]@{ Started = $true; Execution = $st.Execution; Why = ('the index build job answered: {0}' -f $mark.Why) }; break }
                if (((& $now) - $t0).TotalSeconds -ge $WaitSeconds) { $st = [pscustomobject]@{ Started = $true; Execution = $st.Execution; Why = ('not done within {0} s' -f $WaitSeconds) }; break }
                & $sleep $PollSeconds
            }
        }
        # gone = no operation of it is left; one RUNNING again was resumed by an index build meanwhile -- left to it.
        # Round 1 review: "aborted" is said only when the job ANSWERED this ask 'cleared' and the index is not there; one a window
        # finished meanwhile (the index is there) was not aborted; any other end is said as it is
        $running = @($orphans | Where-Object { $p = $_; @($lastOps | Where-Object { (& $same $_ $p) -and [string]$_.State -eq 'RUNNING' }).Count })
        $gone = @($orphans | Where-Object { $p = $_; -not @($lastOps | Where-Object { & $same $_ $p }).Count -and -not @($left | Where-Object { & $same $_ $p }).Count })
        $confirmed = New-Object System.Collections.Generic.List[object]
        if ($gone.Count) {
            $an2 = & $seam 'Answer'
            $mk = $null; try { $mk = if ($an2) { & $an2 } else { Read-SIDataIndexBuildClearMark -Invoke $Invoke } } catch { $mk = $null }
            $mat = $null; if ($mk -and $mk.At) { $mat = [datetime]$mk.At; $mat = if ($mat.Kind -eq [DateTimeKind]::Unspecified) { [datetime]::SpecifyKind($mat, [DateTimeKind]::Utc) } else { $mat.ToUniversalTime() } }
            $cleared = [bool]($mat -and $mat -ge $t0.AddSeconds(-5) -and [string]$mk.Outcome -in @('cleared', 'failed') -and [int]$mk.Aborted -gt 0)
            $exs = & $seam 'Exists'
            foreach ($o in $gone) {
                $there = $null; try { $there = if ($exs) { & $exs $o.Table $o.Index } else { Test-SIIndexExists -Invoke $Invoke -Table $o.Table -Index $o.Index } } catch { $there = $null }
                if ($there -eq $true) { & $add 'INFO' ([string]::Format([Globalization.CultureInfo]::InvariantCulture, 'the index build of {0} on {1} finished meanwhile -- the index is there, nothing was aborted', $o.Index, $o.Table)); continue }
                if ($cleared) { $confirmed.Add($o); & $add 'WARN' (Format-SIResumableAbortLine -Op $o -For $For); continue }
                & $add 'INFO' ([string]::Format([Globalization.CultureInfo]::InvariantCulture, 'the index build of {0} on {1} is no longer paused (the index build job did not report aborting it) -- the data sync goes on', $o.Index, $o.Table))
            }
        }
        foreach ($o in $running) { & $add 'INFO' ([string]::Format([Globalization.CultureInfo]::InvariantCulture, 'the index build of {0} on {1} is being built again now (an index build resumed it) -- it is left to it', $o.Index, $o.Table)) }
        foreach ($o in $left) {
            & $add 'WARN' ([string]::Format([Globalization.CultureInfo]::InvariantCulture, 'the index build of {0} on {1} was left paused ({2:0.##} % done) with no index build running and could not be aborted ({3}) -- the data sync goes on; SQL Server may refuse its large writes on that table while the build is paused',
                                             $o.Index, $o.Table, [double]$o.Percent, $(if ($st -and $st.Why) { $st.Why } elseif ($st -and -not $st.Started) { 'the index build job could not be started' } else { 'still paused' })))
        }
        $res.Aborted = $confirmed.ToArray()
        $res.Status = $(if ($left.Count) { 'not-cleared' } else { 'cleared' })
    } catch {
        & $add 'WARN' ('the check for an orphaned paused index build failed ({0}) -- the data sync goes on' -f $_.Exception.Message)
        $res.Status = 'unknown'
    } finally {
        $res.Lines = $lines.ToArray()
        if ($Log) { foreach ($l in $res.Lines) { try { $null = & $Log $l.Level $l.Text } catch { } } }
    }
    $res
}
