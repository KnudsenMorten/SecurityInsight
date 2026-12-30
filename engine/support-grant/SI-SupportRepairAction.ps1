#Requires -Version 7.2
<#
    SECURITYINSIGHT PRO -- THE SUPPORT GRANT JOB CARRIES OUT ONE SIGNED REPAIR (framework STANDING-REPAIRS-1; the request, its
    checks and what is the product's own: engine\_shared\SI-SupportRepair.ps1).

    IN THIS ORDER, for one message (it is off the queue already):
      1. every check of the signed request; a refusal is answered at stage intake and nothing is read or changed;
      2. the request id and nonce are recorded as USED, before anything else: a change through Azure cannot share a transaction
         with the record, so a repair whose answer was lost is never done twice (a second one = replay);
      3. the resource is read LIVE: the install's own resource group, one of the product's names, the product's own tag -- else notOwn;
      4. the repair, the normal way:
           runs      the pipeline and its steps go through the pipeline runner (its queue, its order, its holds), a stop is the
                     product's own cancel of the run that was read. A run that goes, an update being installed or a hold = busy;
           update    one request on the updater's own queue, as its own hour starts it (no version, no mode is named);
           mark      cleared by one statement that names the exact holder, only when Azure says that execution has ended, its last
                     sign of life is old, and (the install's lock) no job of the install still works and the database neither runs nor
                     undoes the rebuild of an index;
           database  NOT done here (this identity may not change a size): the request goes to the updater exactly as it was signed, with
                     the queue's own receipt time, in one row of cfg.InstallState 'SupportRepair:<request id>', and the updater is
                     asked for a run. It checks everything again itself (setup\_shared\SI-SupportRepairApply.ps1) and writes the final
                     result to the change log. started = checked here, handed over, and the updater is asked;
      5. ONE answer line at stage apply, the plain reason in the line before it; one entry in the product's own change log.

    NEVER THROWS. Seams: -Arm { param($Method, $Path, $ApiVersion, $Body) } ('LIST' = every item of a list; a GET of something that is
    not there = $null), -Invoke (the Pro database, modes 'rows' / 'scalar'), -StartUpdater { param($By, $Reason, $Mode) } -> @{ Ok; Why },
    -Hold { } -> why new runs are held ('' = they are not), -Verify, -Sleep.
#>

if (-not (Get-Command -Name Test-SISupportRepairRequest -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), '_shared', 'SI-SupportRepair.ps1')) }

function Get-SISupportRepairClaimSql {
    <# PURE. The request used ONCE: its id and nonce into the install's own record of used support requests (cfg.InstallState
       'SupportOpenOnce', the one every signed open is checked against too), under the same lock. One value: claimed | replay.
       A record that cannot be read throws: nothing is done then. #>
    @"
SET NOCOUNT ON; SET XACT_ABORT ON;
DECLARE @lk int, @once nvarchar(max), @new nvarchar(max), @seen bit = 0;
BEGIN TRANSACTION;
EXEC @lk = sys.sp_getapplock @Resource = N'si-support-open-once', @LockMode = N'Exclusive', @LockOwner = N'Transaction', @LockTimeout = 60000;
IF @lk < 0 THROW 51965, N'another support request is being recorded -- try again', 1;
SELECT @once = Value FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'SupportOpenOnce';
IF @once IS NOT NULL AND ISJSON(@once) <> 1 THROW 51967, N'the install''s record of used support requests cannot be read -- nothing was done', 1;
IF EXISTS (SELECT 1 FROM OPENJSON(ISNULL(@once, N'[]')) WITH (r nvarchar(36), n nvarchar(32)) AS j WHERE j.r = @RequestId OR j.n = @Nonce) SET @seen = 1;
IF @seen = 0
BEGIN
    SET @new = (SELECT q.r, q.n, q.x FROM (
                    SELECT j.r, j.n, j.x FROM OPENJSON(ISNULL(@once, N'[]')) WITH (r nvarchar(36), n nvarchar(32), x nvarchar(19)) AS j
                    WHERE TRY_CONVERT(datetime2(0), j.x, 126) > DATEADD(DAY, -2, SYSUTCDATETIME())
                    UNION ALL SELECT CONVERT(nvarchar(36), @RequestId), CONVERT(nvarchar(32), @Nonce), CONVERT(nvarchar(19), REPLACE(@ExpiresUtc, N'Z', N''))) AS q FOR JSON PATH);
    UPDATE cfg.InstallState SET Value = @new, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'caj-si-support-grant' WHERE Name = N'SupportOpenOnce';
    IF @@ROWCOUNT = 0 INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'SupportOpenOnce', @new, N'caj-si-support-grant');
END
COMMIT TRANSACTION;
SELECT CASE WHEN @seen = 1 THEN N'replay' ELSE N'claimed' END AS Result;
"@
}

function Get-SISupportRepairStateSql {
    <# PURE. READ ONLY, one row: the newest pipeline run that has not ended (FlowRunId; Fresh = its runner shows a sign of life), who
       holds the install's lock (LockHolder; LockFresh) and whether an index of a large table is being rebuilt or undone (Build). #>
    @"
SET NOCOUNT ON;
DECLARE @run nvarchar(128) = N'', @fresh bit = 0, @holder nvarchar(128) = N'', @lock bit = 0, @build bit = 0, @edge datetime2(0) = DATEADD(minute, -15, SYSUTCDATETIME());
IF OBJECT_ID(N'cfg.FlowRun') IS NOT NULL
    SELECT TOP (1) @run = CONVERT(nvarchar(128), FlowRunId), @fresh = CASE WHEN COALESCE(HeartbeatUtc, StartedUtc) > @edge THEN 1 ELSE 0 END FROM cfg.FlowRun
     WHERE EndedUtc IS NULL AND State NOT IN (N'Succeeded', N'Failed', N'Stopped', N'Cancelled') ORDER BY StartedUtc DESC;
IF OBJECT_ID(N'cfg.PipelineLock') IS NOT NULL
    SELECT @holder = Holder, @lock = CASE WHEN HeartbeatUtc > @edge THEN 1 ELSE 0 END FROM cfg.PipelineLock WHERE LockId = N'install' AND Holder IS NOT NULL;
SET @build = CASE WHEN APPLOCK_TEST(N'public', N'SecurityInsight.PartitionBuild', N'Exclusive', N'Session') = 0 THEN 1 ELSE 0 END;
SELECT @run AS FlowRunId, @fresh AS Fresh, @holder AS LockHolder, @lock AS LockFresh, @build AS Build;
"@
}

function Get-SISupportRepairMarkSql {
    <# PURE. -Read: the holder of ONE mark and the newest sign of life on ANY mark of that holder (AgeMin; -1 = never), one row, none = the
       mark is free. -Clear: the mark let go of by exactly that holder, and only while it is still old and (the install's lock) no
       index is being rebuilt or undone; one value, the rows changed. #>
    param([ValidateSet('Read', 'Clear')][string]$Name)
    if ($Name -eq 'Read') {
        return "SET NOCOUNT ON; SELECT l.Holder, ISNULL((SELECT DATEDIFF(minute, MAX(x.HeartbeatUtc), SYSUTCDATETIME()) FROM cfg.PipelineLock AS x WHERE x.Holder = l.Holder), -1) AS AgeMin FROM cfg.PipelineLock AS l WHERE l.LockId = @LockId AND l.Holder IS NOT NULL;"
    }
    @"
SET NOCOUNT ON;
DECLARE @free bit = CASE WHEN APPLOCK_TEST(N'public', N'SecurityInsight.PartitionBuild', N'Exclusive', N'Session') = 1 THEN 1 ELSE 0 END;
UPDATE cfg.PipelineLock SET Holder = NULL, What = NULL, FlowRunId = NULL, HeartbeatUtc = NULL
 WHERE LockId = @LockId AND Holder = @Holder AND (HeartbeatUtc IS NULL OR HeartbeatUtc < DATEADD(minute, -15, SYSUTCDATETIME()))
   AND (LockId <> N'install' OR @free = 1);
SELECT @@ROWCOUNT AS Cleared;
"@
}

function Get-SISupportRepairRestartSql {
    <# PURE. The whole pipeline into the install's own queue (or the row that waits there already): the runner starts it when nothing else
       runs. One value: the row's id, 0 = the install has no queue. #>
    @"
SET NOCOUNT ON; SET XACT_ABORT ON;
IF OBJECT_ID(N'cfg.PipelineQueue') IS NULL BEGIN SELECT CAST(0 AS bigint) AS Id; RETURN; END
BEGIN TRAN;
DECLARE @id bigint = (SELECT TOP (1) Id FROM cfg.PipelineQueue WITH (UPDLOCK, HOLDLOCK) WHERE PipelineId = N'daily' AND Scope = N'pipeline' AND Target = N'' AND State = N'Queued' ORDER BY Id);
IF @id IS NULL
BEGIN
    INSERT cfg.PipelineQueue (PipelineId, Scope, Target, Trg, RequestedBy, Note) VALUES (N'daily', N'pipeline', N'', N'manual', LEFT(@By, 256), LEFT(@Note, 200));
    SET @id = CAST(SCOPE_IDENTITY() AS bigint);
END
COMMIT;
SELECT @id AS Id;
"@
}

function Get-SISupportRepairHolderJob {
    <# PURE. A mark's holder ('<execution>' or '<prefix>:<execution>') -> @{ Execution; Job }; both '' when it names no execution of one
       of the product's jobs. #>
    param([AllowNull()][AllowEmptyString()][string]$Holder)
    $x = "$Holder".Trim(); $i = $x.LastIndexOf(':'); if ($i -ge 0) { $x = $x.Substring($i + 1) }
    if ($x -cmatch '^(caj-si-[a-z0-9-]+)-[a-z0-9]+$') { return [pscustomobject]@{ Execution = $x; Job = $Matches[1] } }
    [pscustomobject]@{ Execution = ''; Job = '' }
}

function Invoke-SISupportRepairAct {
    <#
        Reads live and does ONE repair (-Target: a checked one). Returns @{ Result (done | started | notOwn | busy | pinned | size |
        failed); Why (one plain reason) }. Throws only on something unforeseen (the caller answers failed).
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Target, [Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][scriptblock]$Arm,
          [Parameter(Mandatory)][scriptblock]$StartUpdater, [Parameter(Mandatory)][scriptblock]$Hold, [string]$SubscriptionId, [string]$ResourceGroup, [string]$Server, [string]$Database,
          [Parameter(Mandatory)][string]$By, [Parameter(Mandatory)][string]$Reason, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s },
          # the request as it was received, for the updater (the size of the database only)
          [string]$RequestId, [string]$Text, [datetime]$InsertedUtc, [datetime]$ExpiresUtc)
    if (-not (Get-Command -Name New-SIJobStartTemplate -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), '_shared', 'SI-UpdaterStart.ps1')) }
    $c = Get-SISupportRepairContract
    $ans = { param($r, $w) [pscustomobject]@{ Result = [string]$r; Why = [string]$w } }
    if (-not $SubscriptionId -or -not $ResourceGroup) { return (& $ans 'failed' 'where the install''s own resources are is not known') }
    $kind = [string]$Target['kind']; $name = [string]$Target['name']
    $jobsPath = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs' -f $SubscriptionId, $ResourceGroup
    $going = { param($job) @(& $Arm 'LIST' ('{0}/{1}/executions' -f $jobsPath, $job) $c.JobsApi $null | ForEach-Object { $_ } | Where-Object { $_ -and -not (Test-SISupportRepairEnded $_) }) }
    $working = { Get-SISupportRepairWorking -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup }
    $state = {
        $row = Read-SISupportGrantRow -Invoke $Invoke -Sql (Get-SISupportRepairStateSql)
        if ($null -eq $row) { throw 'the state of the runs could not be read' }
        $flag = { param($n) (Get-SISupportGrantRowValue $row $n) -in '1', 'True' }
        [pscustomobject]@{ Run = (Get-SISupportGrantRowValue $row 'FlowRunId'); Fresh = (& $flag 'Fresh'); Holder = (Get-SISupportGrantRowValue $row 'LockHolder'); LockFresh = (& $flag 'LockFresh'); Build = (& $flag 'Build') }
    }

    # ---- a job: read live, own group, own name, own tag
    if ($kind -in 'runs', 'update') {
        $jobs = @(& $Arm 'LIST' $jobsPath $c.JobsApi $null | ForEach-Object { $_ })
        $own = Get-SISupportRepairOwnJobs -Jobs $jobs -OwnJob $c.GrantJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        if ($own.Why) { return (& $ans 'failed' ('the install''s own jobs could not be told: {0}' -f $own.Why)) }
        $mine = if ($kind -ceq 'update') { $name -ceq [string]$own.Update -and $own.Update } else { @($own.Runs) -ccontains $name }
        if (-not $mine) { return (& $ans 'notOwn' ('{0} is not one of the product''s own jobs here that a repair may act on' -f $name)) }
    }

    if ($kind -ceq 'update') {
        if (@(& $going $name).Count) { return (& $ans 'busy' 'an update is going') }
        $u = & $StartUpdater $By $Reason
        if ($u -and $u.Ok) { return (& $ans 'started' 'the updater is asked for a run through its own queue') }
        return (& $ans 'failed' ('the updater could not be asked: {0}' -f $(if ($u) { [string]$u.Why } else { 'no answer' })))
    }

    if ($kind -ceq 'runs') {
        $op = [string]$Target['op']
        $jobOf = { param($n) $j = & $Arm 'GET' ('{0}/{1}' -f $jobsPath, $n) $c.JobsApi $null; if ($null -eq $j) { throw ('{0} is not there' -f $n) }; $j }
        $begin = { param($n, $vars) $j = & $jobOf $n; $b = if ($vars) { New-SIJobStartTemplate -Job $j -Env $vars -What $n } else { [ordered]@{} }; $null = & $Arm 'POST' ('{0}/{1}/start' -f $jobsPath, $n) $c.JobsApi $b }
        $end = {
            param($n)
            $ex = @(& $going $n)
            foreach ($e in $ex) { $null = & $Arm -Method 'POST' -Path ('{0}/{1}/executions/{2}/stop' -f $jobsPath, $n, "$(Get-SIEngineJobField $e 'name')") -ApiVersion $c.JobsApi -Body @{} }   # (a stop without a body stops nothing)
            $ex.Count
        }
        $way = {   # what stands in the way of a new run now, '' = nothing
            param($s)
            if ($s.LockFresh -and $s.Holder -like 'caj-si-updater*') { return 'an update is being installed' }
            if ($s.Build) { return 'the database rebuilds a large table' }
            $h = [string](& $Hold); if ($h) { return $h }
            ''
        }
        # the heartbeat is no run: it changes nothing and stands beside everything
        if ($name -ceq $c.HeartbeatJob) {
            $n = if ($op -cne 'start') { & $end $name } else { 0 }
            if ($op -ceq 'stop') { return (& $ans 'done' $(if ($n) { '{0} was stopped' -f $name } else { '{0} was not running' -f $name })) }
            if ($op -ceq 'start' -and @(& $going $name).Count) { return (& $ans 'busy' ('{0} is running already' -f $name)) }
            & $begin $name $null
            return (& $ans 'started' ('{0} is started' -f $name))
        }
        $s = & $state
        $vars = [ordered]@{ SI_FLOW_TRIGGER = 'manual'; SI_AUDIT_STARTED_BY = $By }
        $cancel = [ordered]@{ SI_FLOW_CANCEL = '1'; SI_FLOW_CANCEL_RUN = $s.Run; SI_FLOW_CANCEL_REASON = $Reason; SI_AUDIT_STARTED_BY = $By; SI_FLOW_TRIGGER = 'manual' }
        if ($name -ceq $c.FlowJob) {
            if ($op -ceq 'stop') {
                if (-not $s.Run) { return (& $ans 'done' 'no run was going') }
                & $begin $c.FlowJob $cancel
                return (& $ans 'started' ('run {0} is being cancelled' -f $s.Run))
            }
            $w = & $way $s; if ($w) { return (& $ans 'busy' $w) }
            if ($op -ceq 'restart' -and $s.Run) {
                & $begin $c.FlowJob $cancel
                $q = Read-SISupportGrantValue -Invoke $Invoke -Sql (Get-SISupportRepairRestartSql) -Params @{ By = $By; Note = $Reason }
                if ([string]$q -notmatch '^[1-9]\d*$') { return (& $ans 'failed' ('run {0} is being cancelled, but the new run could not be put in the queue' -f $s.Run)) }
                return (& $ans 'started' ('run {0} is being cancelled; a new run waits in the queue and starts when it has ended' -f $s.Run))
            }
            if ($s.Fresh -or $s.LockFresh) { return (& $ans 'busy' 'a run is going') }
            $vars.SI_FLOW_FORCE = '1'
            & $begin $c.FlowJob $vars
            return (& $ans 'started' 'a full run is asked for through the pipeline''s own queue')
        }
        # one step
        if ($op -ceq 'stop') { $n = & $end $name; return (& $ans 'done' $(if ($n) { '{0} was stopped' -f $name } else { '{0} was not running' -f $name })) }
        $w = & $way $s; if ($w) { return (& $ans 'busy' $w) }
        if ($s.Fresh -or $s.LockFresh) { return (& $ans 'busy' 'a run is going') }
        if (@(& $going $name).Count) {
            if ($op -ceq 'start') { return (& $ans 'busy' ('{0} is running already' -f $name)) }
            $null = & $end $name
            $left = $true
            foreach ($i in 1..6) { & $Sleep 10; if (-not @(& $going $name).Count) { $left = $false; break } }   # (at most a minute: other requests wait behind this one)
            if ($left) { return (& $ans 'failed' ('{0} was asked to stop but still runs after a minute; it was not started again' -f $name)) }
        }
        $vars.SI_FLOW_STEP = $name -creplace '^caj-si-', ''
        & $begin $c.FlowJob $vars
        return (& $ans 'started' ('{0} is asked for through the pipeline''s own queue' -f $name))
    }

    if ($kind -ceq 'mark') {
        if (@($c.Marks) -cnotcontains $name) { return (& $ans 'notOwn' ("'{0}' is not a mark the product sets itself" -f $name)) }
        $row = Read-SISupportGrantRow -Invoke $Invoke -Sql (Get-SISupportRepairMarkSql -Name Read) -Params @{ LockId = $name }
        $holder = Get-SISupportGrantRowValue $row 'Holder'
        if (-not $holder) { return (& $ans 'done' 'the mark was not set') }
        $age = -1; $null = [int]::TryParse((Get-SISupportGrantRowValue $row 'AgeMin'), [ref]$age)
        if ($age -ge 0 -and $age -lt 15) { return (& $ans 'busy' ('the work behind the mark showed a sign of life {0} minutes ago' -f $age)) }
        $h = Get-SISupportRepairHolderJob -Holder $holder
        if (-not $h.Execution) { return (& $ans 'failed' 'the mark does not say which job run set it, so it cannot be seen whether that work has ended') }
        $x = & $Arm 'GET' ('{0}/{1}/executions/{2}' -f $jobsPath, $h.Job, $h.Execution) $c.JobsApi $null
        if ($null -ne $x -and -not (Test-SISupportRepairEnded $x)) { return (& $ans 'busy' ('{0} still runs' -f $h.Execution)) }
        # an execution Azure no longer keeps has ended -- but only when its JOB is found here: a wrong group or a missing job also answers 'not there'
        if ($null -eq $x) {
            $hj = & $Arm 'GET' ('{0}/{1}' -f $jobsPath, $h.Job) $c.JobsApi $null
            if ($null -eq $hj -or -not (Test-SISupportRepairInGroup -Resource $hj -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup) -or -not (Test-SISupportRepairOwnTag $hj)) { return (& $ans 'failed' ('{0}, which set the mark, is not found here, so it cannot be seen whether its work has ended' -f $h.Job)) }
        }
        # the install's lock also keeps new work away from work that outlived its runner: it stays while any such job still runs
        if ($name -ceq 'install') { $w = [string](& $working); if ($w) { return (& $ans 'busy' $w) } }
        $n = Read-SISupportGrantValue -Invoke $Invoke -Sql (Get-SISupportRepairMarkSql -Name Clear) -Params @{ LockId = $name; Holder = $holder }
        if ([string]$n -ne '1') { return (& $ans 'busy' 'the mark changed meanwhile, or the database still works on the rebuild of a large table') }
        return (& $ans 'done' ('the mark is cleared; {0}, which set it, has ended' -f $h.Execution))
    }

    if ($kind -ceq 'database') {
        $from = [string]$Target['from']; $to = [string]$Target['to']
        if ($name -cne "$Database") { return (& $ans 'notOwn' ('{0} is not the install''s own database' -f $name)) }
        if (-not (Test-SISupportRepairStep -From $from -To $to)) { return (& $ans 'size' ('one size at a time, within {0}' -f ($c.Sizes -join ', '))) }
        # what this identity can read already is said at once; one it may not read is judged by the updater, as everything is
        $d = $null; try { $d = Read-SISupportRepairDatabase -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Server $Server -Database $Database } catch { $d = $null }
        if ($d) {
            if (-not $d.Own) { return (& $ans 'notOwn' $d.Why) }
            if ($d.Pinned) { return (& $ans 'pinned' 'the customer keeps this database at its size') }
            if ($d.Changing) { return (& $ans 'busy' 'Azure is still changing the size of the database') }
            if ($d.Size -cne $from) { return (& $ans 'size' ('the database is at {0}, not at {1}' -f $d.Size, $from)) }
        }
        $s = & $state
        if ($s.Fresh -or $s.LockFresh -or $s.Build) { return (& $ans 'busy' 'a run or an update is going; the size is changed only between two runs') }
        $row = $c.HandoverPrefix + $RequestId
        $n = Read-SISupportGrantValue -Invoke $Invoke -Sql (Get-SISupportAccessAddHandoverSql -Name Write) -Params @{ Name = $row; Value = (ConvertTo-SISupportAccessAddHandoverValue -Text $Text -InsertedUtc $InsertedUtc) }
        if ([string]$n -ne '1') { return (& $ans 'failed' 'the request could not be handed to the updater') }
        $u = $null; try { $u = & $StartUpdater $By $Reason 'apply-settings' } catch { $u = [pscustomobject]@{ Ok = $false; Why = ("$($_.Exception.Message)" -split "`n")[0] } }
        if ($u -and $u.Ok) { return (& $ans 'started' ('checked and handed to the updater, which is asked for a run: it checks everything again and changes the database from {0} to {1} between two runs, before {2} UTC or not at all; the result stands in the change log' -f $from, $to, $ExpiresUtc.ToUniversalTime().ToString('HH:mm', [Globalization.CultureInfo]::InvariantCulture))) }
        # nothing may follow after 'failed': the row is emptied again
        $why = 'the updater could not be asked ({0})' -f $(if ($u) { [string]$u.Why } else { 'no answer' })
        $gone = ''; try { $gone = [string](Read-SISupportGrantValue -Invoke $Invoke -Sql (Get-SISupportRepairWithdrawSql) -Params @{ Name = $row }) } catch { $gone = '' }
        if ($gone -eq '1') { return (& $ans 'failed' ($why + '; nothing was changed')) }
        return (& $ans 'started' ($why + ', but it may have the request already: the result stands in the change log'))
    }
    & $ans 'failed' 'this kind of repair is not known here'
}

function Invoke-SISupportRepairIntake {
    <#
        ONE repair request (-Message @{ Id; Inserted (UTC); Text }, -Change: ConvertFrom-SISupportRepairMessage's answer). Returns
        @{ Result; RequestId; Line; ReasonLine (printed right before the line); Why }. NEVER throws.
    #>
    param([Parameter(Mandatory)]$Message, [Parameter(Mandatory)]$Change, [scriptblock]$Invoke, [Parameter(Mandatory)][datetime]$NowUtc, [scriptblock]$Say, [scriptblock]$Verify,
          [scriptblock]$Arm, [scriptblock]$StartUpdater, [scriptblock]$Hold, [scriptblock]$Audit, [string]$SubscriptionId, [string]$ResourceGroup, [string]$Server, [string]$Database, [scriptblock]$Sleep)
    if (-not $Say) { $Say = { param($l, $t) } }
    $c = Get-SISupportRepairContract
    $rid = [string]$Change.RequestId
    # what is known for certain about the request: filled when its checks have passed, never before
    $known = @{ Envelope = $null; Target = $null }
    $done = {
        param($stage, $result, $why)
        $w = (("$why" -replace '[\x00-\x1F\x7F]', ' ') -replace 'SUPPORT-CHANGE stage=', '').Trim(); if ($w.Length -gt 300) { $w = $w.Substring(0, 300) }
        $line = Get-SISupportAccessAddLine -Stage $stage -RequestId $rid -Result $result -Principal '' -Role '' -ChangeId $null -Action repair
        try {
            $ok = $c.Done -ccontains $result
            $ev = @{ Invoke = $Invoke; ActorSource = 'job'; CorrelationId = $rid; NoAttribution = $true; Log = { param($l, $m) } }
            if ($known.Envelope) {
                $e = $known.Envelope
                $ev.Action = 'support.repair.apply'; $ev.Actor = 'Invardia support'; $ev.Target = [string]$known.Target['name']; $ev.Reason = ('{0} ({1})' -f $e['reason'], $e['ticket']); $ev.OutcomeText = $w
                $ev.Outcome = $(if ($ok) { 'ok' } elseif ($result -ceq 'failed') { 'error' } else { 'refused' })
                $ev.After = [ordered]@{ requestId = $rid; ticket = [string]$e['ticket']; requestedBy = [string]$e['requestedBy']; decision = [string]$e['decision']; repair = (Get-SISupportRepairWords $known.Target); result = [string]$result }
            } else {
                # nothing of an unchecked request is taken as a fact: its id and the result only
                $ev.Action = 'support.change.refuse'; $ev.Target = 'repair'; $ev.Reason = '{0}: {1}' -f $result, $w; $ev.Outcome = $(if ($result -ceq 'failed') { 'error' } else { 'refused' })
                $ev.After = [ordered]@{ requestId = $rid; result = [string]$result; stage = [string]$stage; claimed = $false }
            }
            if ($Audit) { $null = & $Audit $ev }
            elseif ($Invoke) {
                if (-not (Get-Command -Name Write-SIAuditEvent -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'pro-settings', 'SI-Audit.ps1')) }
                if (-not (Write-SIAuditEvent @ev)) { & $Say 'WARN' ('support repair {0}: it could not be written to the change log' -f $rid) }
            }
        } catch { & $Say 'WARN' ('support repair {0}: it could not be written to the change log ({1})' -f $rid, ("$($_.Exception.Message)" -split "`n")[0]) }
        [pscustomobject]@{ Result = [string]$result; RequestId = $rid; Line = $line; ReasonLine = ('support repair {0}: {1}' -f $(if ($rid) { $rid } else { '(no id)' }), $(if ($w) { $w } else { $result })); Why = $w }
    }
    try {
        if (-not $Change.Ok) { return (& $done 'intake' 'schema' $Change.Why) }
        if (-not $Invoke) { return (& $done 'intake' 'not-prepared' 'this install has no Pro database') }
        $inserted = [datetime]::MinValue
        try { $inserted = [datetime]::SpecifyKind(([datetime]$Message.Inserted).ToUniversalTime(), 'Utc') } catch { return (& $done 'intake' 'expired' 'the queue gave no insertion time for the request') }
        $inst = Read-SISupportGrantRow -Invoke $Invoke -Sql (Get-SISupportAccessAddHandoverSql -Name Install)
        $st = Read-SISupportGrantRow -Invoke $Invoke -Sql (Get-SISupportGrantCallSql -Name Status)
        $sessions = Read-SISupportOpenSessions -Invoke $Invoke
        $tp = @{ Message = $Change; Install = @{ EnvironmentId = (Get-SISupportGrantRowValue $inst 'EnvironmentId'); InstallId = (Get-SISupportGrantRowValue $inst 'InstallId') }; ReceivedUtc = $inserted; NowUtc = $NowUtc
                 Consent = (Get-SISupportGrantRowValue $st 'Consent'); RecordedLevel = (Get-SISupportGrantRowValue $inst 'SupportLevel'); Sessions = @($sessions) }
        if ($Verify) { $tp.Verify = $Verify }
        $v = Test-SISupportRepairRequest @tp
        if ($v.RequestId) { $rid = [string]$v.RequestId }
        if (-not $v.Ok) { return (& $done 'intake' $v.Code ('refused ({0}): {1}' -f $v.Code, $v.Why)) }
        $known.Envelope = $v.Envelope; $known.Target = $v.Target
        $claim = Read-SISupportGrantValue -Invoke $Invoke -Sql (Get-SISupportRepairClaimSql) -Params @{ RequestId = $rid; Nonce = [string]$v.Nonce; ExpiresUtc = (Format-SISupportGrantUtc $v.ExpiresUtc) }
        if ($claim -ceq 'replay') { return (& $done 'intake' 'replay' 'refused (replay): this request was used before') }
        if ($claim -cne 'claimed') { return (& $done 'intake' 'failed' 'the request could not be recorded as used, so nothing was done') }
    } catch { return (& $done 'intake' 'failed' ('the request could not be checked: ' + (("$($_.Exception.Message)" -split "`n")[0]))) }
    # the request counts and is used: from here the answer is final
    try {
        $e = $known.Envelope
        # PLAIN blocks, never .GetNewClosure(): a closure cannot see the functions the job script dot-sourced
        $__rpSeam = $Invoke
        $__rpReader = { param($s, $p, $m) & $__rpSeam $s $p $(if ($m -eq 'reader') { 'rows' } else { $m }) }
        # where the install's own resources are: the install record only (this job may run without its settings: then read here)
        if ((-not $SubscriptionId -or -not $ResourceGroup) -and (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue)) {
            $__rpStore = [pscustomobject]@{ Invoke = $__rpReader }
            $SubscriptionId = "$(Get-SIInstallTopology -Key jobsSubscriptionId -Store $__rpStore)".Trim(); $ResourceGroup = "$(Get-SIInstallTopology -Key jobsResourceGroup -Store $__rpStore)".Trim()
        }
        if (-not $Arm) {
            $Arm = {
                param($Method, $Path, $ApiVersion, $Body)
                switch ($Method) {
                    'LIST' { Invoke-SIArm -Method GET -Path $Path -ApiVersion $ApiVersion -List }
                    'GET'  { Invoke-SIArm -Method GET -Path $Path -ApiVersion $ApiVersion -AllowNotFound }
                    default { Invoke-SIArm -Method $Method -Path $Path -ApiVersion $ApiVersion -Body $Body }
                }
            }
        }
        if (-not $StartUpdater) {
            $StartUpdater = {
                param($By, $Reason, $Mode)
                if (-not (Get-Command -Name Send-SIWakeRequest -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), '_shared', 'SI-WakeSend.ps1')) }
                $__rpAcct = Get-SIWakeAccount -Invoke $__rpReader -Target 'updater'
                if (-not $__rpAcct) { return [pscustomobject]@{ Ok = $false; Why = 'the updater''s own queue is not ready here' } }
                Send-SIWakeRequest -Account $__rpAcct -Target 'updater' -Mode "$Mode" -By $By -Reason $Reason -Send { param($wq, $wt) $null = Send-SIQueueMessage -Account $__rpAcct -Queue $wq -Text $wt }
            }
        }
        if (-not $Hold) {
            $Hold = {
                if (-not (Get-Command -Name Get-SIRunOrderHold -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), '_shared', 'SI-RunOrder.ps1')) }
                Get-SIRunOrderHold -Invoke $__rpReader
            }
        }
        if (-not $Server -or -not $Database) { $own = Get-SISupportRepairOwnDatabase -Invoke $Invoke; $Server = $own.Server; $Database = $own.Name }
        $act = @{ Target = $known.Target; Invoke = $Invoke; Arm = $Arm; StartUpdater = $StartUpdater; Hold = $Hold; SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; Server = $Server; Database = $Database
                  By = ('Invardia support ({0})' -f $e['ticket']); Reason = ('{0} ({1})' -f $e['reason'], $e['ticket'])
                  RequestId = $rid; Text = [string]$Message.Text; InsertedUtc = $inserted; ExpiresUtc = [datetime]$v.ExpiresUtc }
        if ($Sleep) { $act.Sleep = $Sleep }
        $r = Invoke-SISupportRepairAct @act
        & $done 'apply' $r.Result $r.Why
    } catch { & $done 'apply' 'failed' ('it could not be done: ' + (("$($_.Exception.Message)" -split "`n")[0])) }
}
