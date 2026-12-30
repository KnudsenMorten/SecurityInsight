#Requires -Version 7.2
<#
    SECURITYINSIGHT PRO -- THE UPDATER CHANGES THE SIZE OF THE INSTALL'S OWN DATABASE ON A SIGNED REQUEST (owner 2026-12-28; framework
    STANDING-REPAIRS-1, SUPPORT-CHANGE-SIGNED-1 point 6: the side that ACTS verifies again, from what it will run).

    The updater's identity keeps the database at the product's size anyway; the engine's may not change a size, and stays that way. So
    caj-si-support-grant checks the request and leaves it AS RECEIVED, with the queue's own receipt time, in cfg.InstallState
    'SupportRepair:<requestId>', and asks for an apply-settings run. The engine can write that table, so a row there PROVES NOTHING:
    what counts is Invardia's signature over the stored bytes and what is read here. On every updater run, for each such row:
      1. an emptied row ('{}': the grant job took its request back) is cleared away;
      2. the whole check again (Test-SISupportRepairRequest: signature, decision, this install, the receipt time, body, target, an open
         session with the ticket, the customer's level), and its time has NOT ended -- to the second, with no slack. Never late;
      3. ONCE: the row of cfg.SupportChangeJournal (request id and nonce unique, a table the engine cannot write) is made and
         stored before anything is changed. A second use is refused; a run that stopped half-way is answered from the live size;
      4. ONLY BETWEEN TWO RUNS: the install's own lock is taken (no run, no update and no rebuild can start) and, holding it, right
         before the change: no job of the install works in Azure (this run excepted), no other update shows a sign of life, no step of
         a run is starting or running, nothing waits in the queue, no index is rebuilt or undone. Not readable = busy. A wake-up of
         the runner ends in seconds, so busy is asked again a few times, inside the request's time;
      5. the check of (2) again, then the live database: the install's own, not pinned, no size set for the install, not being changed,
         exactly at `from`, and this identity may change it; then ONE PATCH of the size, and its end is waited for;
      6. the lock is let go of in every case; the outcome in the journal and in the product's change log; ONE line
         SUPPORT-CHANGE stage=apply action=repair; the row is removed (answered once).
    Then what this run read of the database is recorded (cfg.InstallState 'SupportRepairDatabase', a row the engine cannot write): the
    heartbeat, which runs as the engine, lists the database under Repairs from that record only.

    Seams: -Store (@{ Invoke(sql, params, mode) }, mode 'reader' | 'nonquery' | 'scalar'), -Arm { param($Method, $Path, $ApiVersion,
    $Body) } ('LIST' = every item; 'GET' = $null when not there), -Gate { } -> $true when the install's lock is held by -Holder, -Beat { },
    -Release { } -> $true, -Clock { }, -Sleep { param($s) }, -Verify (tests), -Log { param($Text) }.
    PS 7.2+ (Invardia's signature helper); strict-mode safe; REST only, no module.
#>

$__sraEngine = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'engine')
if (-not (Get-Command -Name Get-SISupportRepairContract -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($__sraEngine, '_shared', 'SI-SupportRepair.ps1')) }
if (-not (Get-Command -Name Get-SISupportAccessAddApplySql -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-SupportAccessAddApply.ps1')) }

# the service tiers' own numbers (Azure SQL Database, Standard)
$script:SISupportRepairDtu = @{ S2 = 50; S3 = 100; S4 = 200; S6 = 400 }

function Get-SISupportRepairApplySql {
    <# PURE. The updater's statements (parameters only). -Free: one row, one value: '' = nothing works in the install and -Holder holds its
       lock, else what is in the way; a table that is not there makes it throw = not readable = busy. #>
    param([Parameter(Mandatory)][ValidateSet('Pending', 'Sweep', 'Remove', 'Journal', 'Free', 'RecordSave', 'LastChange', 'SizeSetting')][string]$Name)
    $c = Get-SISupportRepairContract
    # the engine can write these rows, so a row counts only with a request id for a name and a size a request can have; the others are
    # removed in one statement and never read, and one run reads at most 20: rows without end never hold an update back
    $at = $c.HandoverPrefix.Length
    $fits = "(DATALENGTH(Name) = $(2 * ($at + 36)) AND TRY_CONVERT(uniqueidentifier, SUBSTRING(Name, $($at + 1), 36)) IS NOT NULL AND DATALENGTH(Value) <= 65536)"
    switch ($Name) {
        'Sweep'       { "SET NOCOUNT ON; DELETE FROM cfg.InstallState WHERE Name LIKE N'$($c.HandoverPrefix)%' AND NOT $fits; SELECT @@ROWCOUNT AS Removed;" }
        'Pending'     { "SELECT TOP (20) Name, Value, CONVERT(nvarchar(19), UpdatedAt, 126) + N'Z' AS UpdatedAt FROM cfg.InstallState WHERE Name LIKE N'$($c.HandoverPrefix)%' AND $fits ORDER BY UpdatedAt, Name;" }
        'Remove'      { "DELETE FROM cfg.InstallState WHERE Name = @Name AND Name LIKE N'$($c.HandoverPrefix)%';" }
        'Journal'     { "SELECT RequestId, Nonce, Action, Outcome, Detail, CONVERT(nvarchar(19), ReceivedUtc, 126) + N'Z' AS ReceivedUtc, CASE WHEN DoneUtc IS NULL THEN 0 ELSE 1 END AS IsDone, DATEDIFF(minute, ClaimedUtc, SYSUTCDATETIME()) AS ClaimAgeMin FROM cfg.SupportChangeJournal WHERE RequestId = @RequestId OR Nonce = @Nonce;" }
        'Free'        { @"
SET NOCOUNT ON;
DECLARE @edge datetime2(0) = DATEADD(minute, -15, SYSUTCDATETIME());
SELECT CASE
  WHEN NOT EXISTS (SELECT 1 FROM cfg.PipelineLock WHERE LockId = N'install' AND Holder = @Holder AND HeartbeatUtc > @edge) THEN N'the lock of the installation is not held'
  WHEN EXISTS (SELECT 1 FROM cfg.PipelineLock WHERE LockId IN (N'updater', N'updater-run') AND Holder IS NOT NULL AND Holder <> @Holder AND HeartbeatUtc > @edge) THEN N'another update is going'
  WHEN EXISTS (SELECT 1 FROM cfg.FlowStepRun WHERE State IN (N'Starting', N'Running') AND (StartedUtc IS NULL OR StartedUtc > DATEADD(hour, -24, SYSUTCDATETIME()))) THEN N'a step of a run is starting or running'
  WHEN EXISTS (SELECT 1 FROM cfg.FlowRun WHERE EndedUtc IS NULL AND State NOT IN (N'Succeeded', N'Failed', N'Stopped', N'Cancelled') AND COALESCE(HeartbeatUtc, StartedUtc) > DATEADD(hour, -24, SYSUTCDATETIME())) THEN N'a run has not ended'
  WHEN EXISTS (SELECT 1 FROM cfg.PipelineQueue WHERE State = N'Queued') THEN N'a run waits in the queue'
  WHEN ISNULL(APPLOCK_TEST(N'public', N'SecurityInsight.PartitionBuild', N'Exclusive', N'Session'), 0) <> 1 THEN N'an index of a large table is being rebuilt or undone'
  ELSE N'' END AS Busy;
"@ }
        'RecordSave'  { "IF EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'$($c.DatabaseRecord)')`n    UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'caj-si-updater' WHERE Name = N'$($c.DatabaseRecord)';`nELSE`n    INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'$($c.DatabaseRecord)', @Value, N'caj-si-updater');" }
        # the newest change of the size support asked for ('' = never): the rule that lowers a database judges only the load after it
        'LastChange'  { "SELECT CASE WHEN OBJECT_ID(N'cfg.SupportChangeJournal') IS NULL THEN NULL ELSE (SELECT CONVERT(nvarchar(19), MAX(ISNULL(DoneUtc, ClaimedUtc)), 126) + N'Z' FROM cfg.SupportChangeJournal WHERE Action = N'$($c.Action)' AND Outcome IN (N'claimed', N'done', N'started')) END AS ChangedUtc;" }
        'SizeSetting' { "SELECT TOP (1) ValueJson AS Value FROM cfg.Setting WHERE Scope = N'solution' AND Name = N'SI_Bootstrap_SqlServiceObjective';" }
    }
}

function Get-SISupportRepairLastSizeChange {
    <# When support last had the size of the database changed: $null = never, [datetime]::MaxValue = not readable (then nothing of the
       measured load counts and the database is not lowered). -Invoke: as -Store's. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try {
        $v = [string](@(& $Invoke (Get-SISupportRepairApplySql -Name LastChange) @{} 'scalar' | ForEach-Object { $_ } | Where-Object { $null -ne $_ -and $_ -isnot [System.DBNull] })[0])
        if (-not $v) { return $null }
        $t = ConvertFrom-SISupportAccessAddUtc $v
        if ($null -eq $t) { [datetime]::MaxValue } else { $t }
    } catch { [datetime]::MaxValue }
}

function Invoke-SISupportRepairApply {
    <# See the header. Returns @{ Lines; Results = @(@{ RequestId; Result; Why }); Recorded }. A request is refused alone; NEVER throws. #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$Holder, [Parameter(Mandatory)][scriptblock]$Gate, [scriptblock]$Beat = { }, [Parameter(Mandatory)][scriptblock]$Release,
          [string]$SubscriptionId, [string]$ResourceGroup, [string]$Server, [string]$Database, [string]$Execution = '',
          [scriptblock]$Clock = { [datetime]::UtcNow }, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [scriptblock]$Verify, [scriptblock]$Audit, [scriptblock]$Log = { param($t) },
          [int]$BusyTries = 5, [int]$BusySeconds = 20, [int]$EndTries = 32, [int]$EndSeconds = 15)
    $c = Get-SISupportRepairContract; $ac = Get-SISupportAccessAddContract
    $lines = [System.Collections.Generic.List[string]]::new(); $results = [System.Collections.Generic.List[object]]::new()
    $say = { param($t) $lines.Add($t); & $Log $t }
    $rows = { param($sql, $p) Get-SISupportAccessAddRows (& $Store.Invoke $sql $p 'reader') }
    $one = { param($sql, $p) @(& $rows $sql $p)[0] }
    $val = { param($r, $n) Get-SISupportAccessAddValue $r $n }
    $err = { param($e) (([string]$e.Exception.Message) -split "`n")[0] }
    $db = { Read-SISupportRepairDatabase -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Server $Server -Database $Database }
    # a size the installation set for itself: the size rule puts it back at the next update, so another one is not changed to
    $setting = {
        $s = [string](& $val (& $one (Get-SISupportRepairApplySql -Name SizeSetting) @{}) 'Value'); if ($s) { try { $s = [string]($s | ConvertFrom-Json) } catch { } }
        "$s".Trim()
    }
    # the full check, with this install's own records read now. The queue's receipt time counts, and the row must have been written
    # right after it: a row somebody writes later is an ended request
    $check = {
        param($msg, $ins)
        $ir = & $one (Get-SISupportAccessAddHandoverSql -Name Install) @{}
        $tp = @{ Message = $msg; Install = @{ EnvironmentId = [string](& $val $ir 'EnvironmentId'); InstallId = [string](& $val $ir 'InstallId') }; ReceivedUtc = $ins; NowUtc = (& $Clock)
                 Consent = [string](& $val (& $one (Get-SISupportAccessAddApplySql -Name Consent) @{}) 'Consent'); RecordedLevel = [string](& $val $ir 'SupportLevel') }
        # (NO @( ) around the reader of the sessions: it answers one array already)
        $sn = (ConvertFrom-SISupportAccessAddSessions -Value ([string](& $val (& $one (Get-SISupportAccessAddHandoverSql -Name Sessions) @{}) 'Value')))
        $tp.Sessions = @($sn); if ($Verify) { $tp.Verify = $Verify }
        $v = Test-SISupportRepairRequest @tp
        if ($v.Ok -and [datetime]$v.ExpiresUtc -le [datetime](& $Clock)) { $v.Ok = $false; $v.Code = 'expired'; $v.Why = 'the request''s time has ended -- ask again' }
        $v
    }
    try {
        $gone = [int](& $val (& $one (Get-SISupportRepairApplySql -Name Sweep) @{}) 'Removed')
        if ($gone -gt 0) { & $say ('support repair: {0} row(s) that are no request were removed unread' -f $gone) }
    } catch { & $say ('support repair: rows that are no request could not be removed ({0}) -- they are not read' -f (& $err $_)) }
    $pending = @()
    try { $pending = @(& $rows (Get-SISupportRepairApplySql -Name Pending) @{}) } catch { & $say ('support repair: the requests waiting could not be read ({0}) -- the next run tries again' -f (& $err $_)) }

    foreach ($row in $pending) {
        $name = [string](& $val $row 'Name'); $rid = $name.Substring($c.HandoverPrefix.Length)
        $raw = [string](& $val $row 'Value')
        if ($raw.Trim() -ceq '{}') { try { $null = & $Store.Invoke (Get-SISupportRepairApplySql -Name Remove) @{ Name = $name } 'nonquery' } catch { }; continue }
        $res = @{ Result = 'failed'; Why = '' }; $known = $null; $later = $false; $locked = $false
        $set = { param($r, $w) $res.Result = $r; $res.Why = $w }
        try {
            # ---- the request as handed over, checked again in full
            $hv = ConvertFrom-SISupportAccessAddHandoverValue -Value $raw
            if (-not $hv.Ok) { & $set 'schema' $hv.Why; continue }
            $msg = ConvertFrom-SISupportRepairMessage -Text $hv.Text
            if (-not $msg) { & $set 'schema' 'the hand-over row holds no repair'; continue }
            $dbAt = ConvertFrom-SISupportAccessAddUtc (& $val $row 'UpdatedAt')
            $slot = ($null -ne $dbAt -and $dbAt -ge $hv.InsertedUtc.AddMinutes(-$ac.SkewMinutes) -and $dbAt -le $hv.InsertedUtc.AddMinutes($ac.HandoverSlackMinutes))
            $v = $null
            try { $v = & $check $msg $hv.InsertedUtc } catch { $later = $true; & $say ('support repair {0}: this install''s own records could not be read ({1}) -- the next run tries again' -f $rid, (& $err $_)); continue }
            # ---- used before? asked before its time and session are judged: a run that stopped is answered by a later one
            if ($v.Trusted -and $v.Nonce -and $v.RequestId -ceq $rid) {
                $jr = @(); try { $jr = @(& $rows (Get-SISupportRepairApplySql -Name Journal) @{ RequestId = $rid; Nonce = $v.Nonce }) } catch { $later = $true; & $say ('support repair {0}: the journal could not be read ({1}) -- the next run tries again' -f $rid, (& $err $_)); continue }
                if ($jr.Count) {
                    $j = $jr[0]; $jAt = ConvertFrom-SISupportAccessAddUtc (& $val $j 'ReceivedUtc')
                    $same = $jr.Count -eq 1 -and [string](& $val $j 'RequestId') -ceq $rid -and [string](& $val $j 'Nonce') -ceq $v.Nonce -and [string](& $val $j 'Action') -ceq $c.Action -and $null -ne $jAt -and [Math]::Abs(($jAt - $hv.InsertedUtc).TotalSeconds) -lt 2
                    if (-not $same) { & $set 'replay' 'this request (or its nonce) was used before -- nothing done'; continue }
                    if ([int](& $val $j 'IsDone') -eq 1) { & $set ([string](& $val $j 'Outcome')) 'answered before -- nothing done again'; $res.Quiet = $true; continue }
                    # claimed without an outcome: another run is at it, or one stopped. Never carried out a second time
                    if ([int](& $val $j 'ClaimAgeMin') -lt 30) { $later = $true; continue }
                    # (its time has ended meanwhile, so the check stopped before the body: the signed target says what was asked)
                    if ($null -eq $v.Target) { $v.Target = $v.Envelope['target'] }
                    $known = $v
                    $d = & $db; $to = [string](Get-SISupportAccessAddValue $v.Target 'to')
                    if ($d.Own -and $to -and $d.Size -ceq $to) { & $set 'done' ('the run that changed it stopped before it could answer: the database is at {0}' -f $to) }
                    elseif ($d.Own -and $d.Changing) { & $set 'started' 'the run that changed it stopped before it could answer: Azure is still changing the size' }
                    else { & $set 'failed' 'interrupted, not done -- send a new request' }
                    continue
                }
            }
            if (-not $v.Ok) { & $set $v.Code $v.Why; continue }
            if ($v.RequestId -cne $rid) { & $set 'schema' 'the hand-over row names another request'; continue }
            if (-not $slot) { & $set 'expired' 'the hand-over row was not written right after the request reached the queue'; continue }
            $t = $v.Target; $from = [string]$t['from']; $to = [string]$t['to']
            if ([string]$t['kind'] -cne 'database') { & $set 'target' 'only the size of the database is changed here'; continue }

            # ---- once: stored before anything is done
            $e = $v.Envelope
            try {
                $null = & $Store.Invoke (Get-SISupportAccessAddApplySql -Name Claim) ([ordered]@{ RequestId = $rid; Nonce = $v.Nonce; KeyId = $v.KeyId; Action = $c.Action
                    TargetJson = (ConvertTo-Json -Compress -InputObject ([ordered]@{ kind = 'database'; name = [string]$t['name']; from = $from; to = $to })); Ticket = [string]$e['ticket']; RequestedBy = [string]$e['requestedBy']; Reason = [string]$e['reason']
                    IssuedUtc = $v.IssuedUtc; ExpiresUtc = $v.ExpiresUtc; ReceivedUtc = $hv.InsertedUtc }) 'nonquery'
            } catch { $later = $true; & $say ('support repair {0}: it could not be recorded as used ({1}), so nothing was done -- another run has it, or the next one tries again' -f $rid, (& $err $_)); continue }
            $known = $v
            if ([string]$t['name'] -cne $Database) { & $set 'notOwn' 'this is not the installation''s own database'; continue }
            if (-not (Test-SISupportRepairStep -From $from -To $to)) { & $set 'size' ('one size at a time, within {0}' -f ($c.Sizes -join ', ')); continue }

            # ---- the install's lock, then everything once more as close to the change as can be
            $busy = ''
            for ($i = 1; $i -le $BusyTries; $i++) {
                if ($i -gt 1) { & $Sleep $BusySeconds }
                if ([datetime]$v.ExpiresUtc -le [datetime](& $Clock)) { & $set 'expired' ('its time ended while the installation was busy{0} -- nothing changed, ask again' -f $(if ($busy) { ' (' + $busy + ')' })); $busy = ''; break }
                if (-not $locked) { $locked = [bool](& $Gate); if (-not $locked) { $busy = 'a run, an update or a rebuild has the installation'; continue } }
                $null = & $Beat
                $busy = if ($Execution) { Get-SISupportRepairWorking -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Except $Execution } else { 'which run this is is not known' }
                if ($busy) { continue }
                $v2 = & $check $msg $hv.InsertedUtc
                if (-not $v2.Ok) { & $set $v2.Code $v2.Why; break }
                $own = & $setting
                if ($own -and $own -cne $to) { & $set 'failed' ('the installation has a size of its own set ({0}); the next update would put it back, so nothing was changed' -f $own); break }
                $d = & $db
                if (-not $d.Own) { & $set 'notOwn' $d.Why; break }
                if ($d.Pinned) { & $set 'pinned' 'the customer keeps this database at its size'; break }
                if ($d.Changing) { $busy = 'Azure is still changing the size of the database'; continue }
                if ($d.Size -cne $from) { & $set 'size' ('the database is at {0}, not at {1}' -f $d.Size, $from); break }
                if (-not $d.MayChange) { & $set 'failed' 'the updater''s identity may not change the size of the database here'; break }
                # the last look, right before the change
                $f = @(& $rows (Get-SISupportRepairApplySql -Name Free) @{ Holder = $Holder })
                $busy = if ($f.Count -ne 1) { 'whether the installation is free could not be read' } else { [string](& $val $f[0] 'Busy') }
                if ($busy) { continue }
                $res.Sent = $true
                $wrong = ''
                try { $null = & $Arm 'PATCH' $d.Id $c.SqlApi ([ordered]@{ sku = [ordered]@{ name = $to; tier = 'Standard'; capacity = $script:SISupportRepairDtu[$to] } }) } catch { $wrong = & $err $_ }
                # its end: a few minutes, the lock kept alive. An answer that was lost is judged by the live size
                $now = $null; $moving = $false
                for ($k = 1; $k -le $EndTries; $k++) {
                    & $Sleep $EndSeconds; try { $null = & $Beat } catch { }
                    try { $now = & $db } catch { $now = $null; continue }
                    if ($now.Changing) { $moving = $true }
                    if ($now.Size -ceq $to -and -not $now.Changing) { break }
                    if ($wrong -and -not $moving -and $k -ge 2) { break }
                }
                if ($now -and $now.Size -ceq $to -and -not $now.Changing) { & $set 'done' ('the database went from {0} to {1}' -f $from, $to) }
                elseif ($wrong -and $now -and -not $moving) { & $set 'failed' ('Azure refused the change: ' + $wrong) }
                else { & $set 'started' ('Azure changes the database from {0} to {1}; it had not finished when this run stopped waiting' -f $from, $to) }
                break
            }
            if ($busy -and -not $res['Sent']) { & $set 'busy' ('{0}; the size is changed only between two runs' -f $busy) }
        } catch {
            if ($res['Sent']) { & $set 'started' ('the change was asked for, then this went wrong: ' + (& $err $_)) } else { & $set 'failed' ('nothing was changed: ' + (& $err $_)) }
        } finally {
            if ($locked) {
                $free = $false
                foreach ($s in 0, 5, 10, 20, 30) { if ($s) { & $Sleep $s }; try { $free = [bool](& $Release) } catch { $free = $false }; if ($free) { break } }
                if (-not $free) { & $say ('support repair {0}: the installation''s lock could not be let go of -- it ends by itself after 15 minutes' -f $rid) }
            }
            if (-not $later) {
                $w = (("$($res.Why)" -replace '[\x00-\x1F\x7F]', ' ') -replace 'SUPPORT-CHANGE stage=', '').Trim(); if ($w.Length -gt 300) { $w = $w.Substring(0, 300) }
                $keep = $false
                if ($known) {
                    $keep = $true
                    foreach ($s in 0, 5, 15) { if ($s) { & $Sleep $s }
                        try { $null = & $Store.Invoke (Get-SISupportAccessAddApplySql -Name Done) ([ordered]@{ RequestId = $rid; Outcome = $res.Result; PrincipalId = $null; ChangeId = $null; RowAfterJson = $null; MailSent = $null; Detail = $w }) 'nonquery'; $keep = $false; break } catch { } }
                    if ($keep) { & $say ('support repair {0}: its outcome ({1}) could not be recorded -- a later run answers it from the size of the database' -f $rid, $res.Result) }
                }
                if (-not $keep) {
                    if (-not $res['Quiet']) {
                        try {
                            $ev = @{ Invoke = $Store.Invoke; ActorSource = 'job'; CorrelationId = $rid; NoAttribution = $true; Log = { param($l, $m) } }
                            if ($known) {
                                $e = $known.Envelope
                                $ev.Action = 'support.repair.apply'; $ev.Actor = 'Invardia support'; $ev.Target = [string]$known.Target['name']; $ev.Reason = ('{0} ({1})' -f $e['reason'], $e['ticket']); $ev.OutcomeText = $w
                                $ev.Outcome = $(if ($c.Done -ccontains $res.Result) { 'ok' } elseif ($res.Result -ceq 'failed') { 'error' } else { 'refused' })
                                $ev.After = [ordered]@{ requestId = $rid; ticket = [string]$e['ticket']; requestedBy = [string]$e['requestedBy']; decision = [string]$e['decision']; repair = (Get-SISupportRepairWords $known.Target); result = [string]$res.Result; by = 'updater' }
                            } else {
                                # nothing of a request that did not pass is taken as a fact
                                $ev.Action = 'support.change.refuse'; $ev.Target = 'repair'; $ev.Reason = '{0}: {1}' -f $res.Result, $w; $ev.Outcome = $(if ($res.Result -ceq 'failed') { 'error' } else { 'refused' })
                                $ev.After = [ordered]@{ requestId = $rid; result = [string]$res.Result; stage = 'apply'; claimed = $false }
                            }
                            $wrote = if ($Audit) { & $Audit $ev; $true } else {
                                if (-not (Get-Command -Name Write-SIAuditEvent -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'engine', 'pro-settings', 'SI-Audit.ps1')) }
                                Write-SIAuditEvent @ev
                            }
                            if (-not $wrote) { & $say ('support repair {0}: it could not be written to the change log' -f $rid) }
                        } catch { & $say ('support repair {0}: it could not be written to the change log ({1})' -f $rid, (& $err $_)) }
                        & $say ('support repair {0}: {1}' -f $rid, $(if ($w) { $w } else { $res.Result }))
                        & $say (Get-SISupportAccessAddLine -Stage apply -RequestId $rid -Result $res.Result -Principal '' -Role '' -ChangeId $null -Action repair)
                        $results.Add([pscustomobject]@{ RequestId = $rid; Result = $res.Result; Why = $w })
                    }
                    try { $null = & $Store.Invoke (Get-SISupportRepairApplySql -Name Remove) @{ Name = $name } 'nonquery' } catch { & $say ('support repair {0}: the hand-over row could not be removed ({1}) -- cleared away by the next run' -f $rid, (& $err $_)) }
                }
            }
        }
    }
    # ---- what this identity can do with the database, as read now; nothing is written when it cannot be read (the old record ages out)
    $rec = $false
    try {
        $d = & $db
        if (& $setting) { $d.MayChange = $false }
        $null = & $Store.Invoke (Get-SISupportRepairApplySql -Name RecordSave) @{ Value = (ConvertTo-SISupportRepairDatabaseRecord -Database $d -NowUtc (& $Clock)) } 'nonquery'; $rec = $true
    } catch { & $say ('support repair: what can be done with the size of the database could not be recorded ({0})' -f (& $err $_)) }
    [pscustomobject]@{ Lines = $lines.ToArray(); Results = $results.ToArray(); Recorded = $rec }
}
