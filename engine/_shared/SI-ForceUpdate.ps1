#Requires -Version 5.1
<#
    SecurityInsight -- A FORCED UPDATE (framework UPDATE-NOW, "a forced update reaches EVERY install, private ones included";
    Invardia 1.0.1472: the environment signal answer carries force + forceReason at its top level). THE SHARED PIECES -- the
    updater (container\updater\_shared\SI-UpdaterForce.ps1) drives the forced path; the pipeline runner honours its HOLD and
    sends the run record of a run a forced update cancelled.

      * THE STATE ROW cfg.InstallState 'UpdateForce' = { raisedAt, version, reason, phase, startedUtc, execution, attempts,
        holdUntilUtc, result, line, reportedUtc, waitReportedUtc } -- one force per raisedAt. phase: started (the image check
        started the updater) | holding (new runs held, the forced updater waits for the running run) | installing |
        waiting (UPDATE-NOW v4: the run was still running when the updater's wait budget ended -- reported "NOT updated: ...
        still running", new runs stay held, the next 15-minute check tries again) | done | not-updated.
      * THE HOLD: while phase is holding / installing / waiting and holdUntilUtc is ahead, the pipeline runner starts NO new
        run (schedule, catch-up, Run now) and makes no job trigger / start request -- a hold past its time holds nothing and
        is said as a warning (never for ever). The caj-si-flow timer is never paused, and the run that is going is never
        touched: framework UPDATE-NOW v4 (2026-12-23) -- an update, forced or not, NEVER stops a running run.
      * THE QUEUE CLEAR: the product's own statements, one batch -- cfg.PipelineQueue Queued -> Cancelled (CancelledBy,
        EndedUtc), and the waiting caj-si-flow start requests of cfg.JobTriggerRequest closed (AppliedUtc, Outcome
        'cancelled', Detail). Nothing running is touched, nothing is deleted.
      * WHO A FORCE IS FOR: every install (owner 2026-12-16: the large installs are no longer left out), never past the
        customer's own off-switches.
      * THE RUN RECORD of a run cancelled under a force (Invardia UPDATE-NOW point 7 + 8.16): Outcome warning, ErrorClass
        force-cancelled, one Reports item si-flow-1207 / force-cancelled. Since v4 a forced update never cancels a run; the
        record stays for a run the owner / operator stops as a separate act (SI_FLOW_CANCEL_FORCED on that cancel).
    PURE apart from the functions that take an -Invoke seam. Never throws where a job calls it. PS 5.1 and 7. No module.
#>

$script:SIForceUpdate = @{
    Row            = 'UpdateForce'
    # a hold never outlives this (renewed at every phase of the forced update)
    HoldMinutes    = 360
    # v4: the hold of a force that waits for a running run between two 15-minute checks (renewed by every retry; a check that
    # no longer runs lets it end by itself)
    WaitHoldMinutes = 45
    # v4: the forced updater's wait for the running run -- the updater's own budget (SI_Updater_WaitMinutes, the value the
    # normal roll waits), this default when it is not set; read every PollSeconds
    WaitMinutes    = 60
    WaitPollSeconds = 30
    MaxAttempts    = 3
    # a start that has not finished is taken again only this long after it (the forced updater may not be listed yet)
    AgainMinutes   = 10
    MaxAgeHours    = 24
    # an order that could not even begin (its start refused, Invardia not answering) is tried again at every check; support is told once after this
    SayNotBegunMinutes = 40
    # security review 3.1.113 S1: a raisedAt more than this far in the future is not valid (clock skew allowed)
    FutureSkewMinutes = 5
    By             = 'SecurityInsight update (forced)'
    Mode           = 'force-update'
    FlowJob        = 'caj-si-flow'
    # the phases in which the forced UPDATER is alive (a row in one of them with no updater running = it died)
    LiveHoldPhases = @('holding', 'installing')
    # the phases that hold new runs (the runner's read): the live ones + waiting (v4: between two 15-minute checks)
    HoldPhases     = @('holding', 'installing', 'waiting')
    WaitPhase      = 'waiting'
    FinalPhases    = @('done', 'not-updated')
    ErrorClass     = 'force-cancelled'
    CauseClass     = 'force-cancelled'
    Code           = 'si-flow-1207'
}

function Get-SIForceUpdateContract { $script:SIForceUpdate }

# =====================================================================================================================
#  PURE
# =====================================================================================================================
function ConvertTo-SIForceUtc {
    <# PURE. ISO-8601 UTC text or ''. #>
    param($Value)
    if ($null -eq $Value -or $Value -is [DBNull] -or "$Value".Trim() -eq '') { return '' }
    try {
        $d = if ($Value -is [datetime]) { $(if ($Value.Kind -eq 'Unspecified') { [datetime]::SpecifyKind($Value, 'Utc') } else { $Value.ToUniversalTime() }) }
             else { [datetime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) }
        $d.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    } catch { '' }
}

function Compare-SIForceVersion {
    <# PURE. -1 / 0 / 1 for two dotted versions (each part a number; only the leading dotted digits count); $null when either
       cannot be read. The forced path's own copy (the updater never loads the heartbeat's signal file for it). #>
    param([AllowNull()][AllowEmptyString()][string]$A, [AllowNull()][AllowEmptyString()][string]$B)
    if ("$A" -notmatch '^\s*v?(\d+(?:\.\d+)*)') { return $null }; $pa = @($Matches[1] -split '\.')
    if ("$B" -notmatch '^\s*v?(\d+(?:\.\d+)*)') { return $null }; $pb = @($Matches[1] -split '\.')
    for ($i = 0; $i -lt [Math]::Max($pa.Count, $pb.Count); $i++) {
        $x = [decimal]0; $y = [decimal]0
        if ($i -lt $pa.Count) { $x = [decimal]$pa[$i] }
        if ($i -lt $pb.Count) { $y = [decimal]$pb[$i] }
        if ($x -lt $y) { return -1 }
        if ($x -gt $y) { return 1 }
    }
    0
}

function Test-SIForceSwitchOn {
    <# PURE. A setting value as on / off / not set ($null): bool, or text on|true|yes|1|enabled / off|false|no|0|disabled. #>
    param($Value)
    if ($null -eq $Value -or $Value -is [DBNull]) { return $null }
    if ($Value -is [bool]) { return [bool]$Value }
    $s = "$Value".Trim().Trim('$').ToLowerInvariant()
    if ($s -in @('on', 'true', 'yes', '1', 'enabled')) { return $true }
    if ($s -in @('off', 'false', 'no', '0', 'disabled')) { return $false }
    $null
}

function Get-SIForceOffSwitch {
    <#
        PURE. A force NEVER overrides the customer's own updates-off switch (framework UPDATE-NOW point 6). The first switch
        that is off, or $null:
          SI_InvardiaUpdate_Enabled off  (the updates-enabled setting; -UpdatesSwitch = Get-SIProAutoSwitches' entry, .On)
          SI_UpdateNow_Enabled off       (the update-now switch; -UpdateNowValue = its setting / job variable value)
          SI_UPDATER_BLOCK engine-image  (the updater blocks code updates; -Blocked)
        Returns @{ Setting; Line } -- Line = 'NOT updated: updates are switched off at this install (<setting>)'.
    #>
    param($UpdatesSwitch, $UpdateNowValue, [AllowEmptyCollection()][string[]]$Blocked = @())
    $off = { param($s) [pscustomobject]@{ Setting = $s; Line = ('NOT updated: updates are switched off at this install ({0})' -f $s) } }
    if ($UpdatesSwitch -and $UpdatesSwitch.PSObject.Properties['On'] -and -not [bool]$UpdatesSwitch.On) { return (& $off 'SI_InvardiaUpdate_Enabled = off') }
    if ((Test-SIForceSwitchOn $UpdateNowValue) -eq $false) { return (& $off 'SI_UpdateNow_Enabled = off') }
    if (@($Blocked) -contains 'engine-image') { return (& $off 'SI_UPDATER_BLOCK = engine-image') }
    $null
}

function Get-SIForceDecision {
    <#
        PURE. What the 15-minute check does with ONE signal (-Signal: ConvertFrom-SIUpdateNowSignal's shape with Force /
        ForceReason) for an install that runs -Installed, with the stored -State (the UpdateForce row, parsed; $null = none),
        -OffSwitch (Get-SIForceOffSwitch),
        -UpdaterRunning (an execution of the updater runs: its name), -NowUtc. Returns @{ Action; Line; Version; RaisedAt;
        Reason; Attempts }. Action:
          none        no force (or not for this install's scope) -- nothing said
          expired     the force is older than 24 h -- one line, nothing done (one this install took and never finished: gave-up)
          done        this raisedAt was already finished or reported -- nothing
          wait        the updater runs now (its own run, or the forced one this check started) -- the next check looks again
          report      a force this install does not follow -- reported ONCE (Line = 'NOT updated: ...'), nothing started
          gave-up     the forced updater was started MaxAttempts times and never finished -- reported once
          start       start caj-si-updater in force-update mode (claimed first) -- also for a row of this raisedAt in phase
                      waiting (v4: the run was still running at the last try; tried again at every check until the version
                      reads back -- a waiting try never counts toward MaxAttempts)
    #>
    param($Signal, [AllowNull()][AllowEmptyString()][string]$Installed, $State, $OffSwitch,
          [AllowNull()][AllowEmptyString()][string]$UpdaterRunning = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $c = $script:SIForceUpdate
    $o = { param($a, $l, [int]$att = 0) [pscustomobject]@{ Action = $a; Line = $l; Version = $(if ($Signal) { [string]$Signal.Version } else { '' }); RaisedAt = $(if ($Signal) { [string]$Signal.RaisedAt } else { '' }); Reason = $(if ($Signal -and $Signal.PSObject.Properties['ForceReason']) { [string]$Signal.ForceReason } else { '' }); Attempts = $att } }
    if (-not $Signal -or -not ($Signal.PSObject.Properties['Force'] -and [bool]$Signal.Force)) { return (& $o 'none' '') }
    if (-not "$($Signal.Version)".Trim() -or -not "$($Signal.RaisedAt)".Trim()) { return (& $o 'none' 'forced update: the signal names no version or no time -- ignored') }
    $raised = [datetime]::Parse([string]$Signal.RaisedAt, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)
    # security review 3.1.113 S1: a raisedAt in the future is not valid -- ignored (never a hold that cannot age out)
    if ($raised -gt $NowUtc.ToUniversalTime().AddMinutes($c.FutureSkewMinutes)) { return (& $o 'none' ('forced update: the force names a time in the future ({0}) -- not valid, ignored' -f $Signal.RaisedAt)) }
    $same = [bool]($State -and (ConvertTo-SIForceUtc $State.raisedAt) -eq (ConvertTo-SIForceUtc $Signal.RaisedAt))
    $att = if ($same -and $State.PSObject.Properties['attempts']) { [int]$State.attempts } else { 0 }
    $over = [bool]($same -and ("$($State.phase)" -in $c.FinalPhases -or "$($State.reportedUtc)".Trim()))
    if (($NowUtc.ToUniversalTime() - $raised).TotalHours -gt $c.MaxAgeHours) {
        # an order this install took and never finished is never forgotten in silence: reported once
        if ($same -and -not $over -and -not "$UpdaterRunning".Trim()) { return (& $o 'gave-up' ('NOT updated: the forced update to {0} could not be done within {1} hours after it was raised ({2}) -- the nightly update runs as always' -f $Signal.Version, $c.MaxAgeHours, $Signal.RaisedAt) $att) }
        return (& $o 'expired' ('forced update: the force raised {0} is older than {1} hours -- ignored' -f $Signal.RaisedAt, $c.MaxAgeHours))
    }
    if ($over) { return (& $o 'done' '' $att) }
    $tgt = ('forced update to {0} (raised {1})' -f $Signal.Version, $Signal.RaisedAt)
    if ($OffSwitch) { return (& $o 'report' $OffSwitch.Line $att) }
    $cmp = $null
    $cmp = Compare-SIForceVersion -A ([string]$Signal.Version) -B $Installed
    if ($null -ne $cmp -and $cmp -le 0) { return (& $o 'report' ('NOT updated: this install already runs {0} (the force names {1}) -- nothing was cancelled, no run was started' -f $(if ("$Installed".Trim()) { $Installed } else { 'an unknown release' }), $Signal.Version) $att) }
    if ("$UpdaterRunning".Trim()) { return (& $o 'wait' ('{0}: the updater runs now ({1}) -- the next check looks again' -f $tgt, $UpdaterRunning) $att) }
    if ($same -and $att -ge $c.MaxAttempts) { return (& $o 'gave-up' ('NOT updated: the forced updater was started {0} times for the force raised {1} and did not finish -- the nightly update runs as always' -f $att, $Signal.RaisedAt) $att) }
    & $o 'start' ('{0}: the updater is started now ({1})' -f $tgt, $(if ("$($Signal.ForceReason)".Trim()) { 'reason: ' + ("$($Signal.ForceReason)".Trim()) } else { 'no reason given' })) $att
}

function Test-SIForceSayNotBegun {
    <# PURE. Is it time to tell support that the order raised -RaisedAt could not begin yet? Once per order (-WaitReportedUtc = told
       already), and only when the order is older than SayNotBegunMinutes: a short hiccup is tried again without a word. #>
    param([AllowNull()][AllowEmptyString()][string]$RaisedAt, $WaitReportedUtc, [datetime]$NowUtc = [datetime]::UtcNow)
    if ("$WaitReportedUtc".Trim()) { return $false }
    $r = ConvertTo-SIForceUtc $RaisedAt; if (-not $r) { return $false }
    $d = [datetime]::Parse($r, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)
    ($NowUtc.ToUniversalTime() - $d).TotalMinutes -ge $script:SIForceUpdate.SayNotBegunMinutes
}

function New-SIForceStateValue {
    <# PURE. The UpdateForce row's JSON. Text values are kept on one line and bounded (the column has no short limit).
       -WaitReportedUtc (v4): when "NOT updated: ... still running" was reported for this raisedAt (once per raisedAt). #>
    param([AllowEmptyString()][string]$RaisedAt = '', [AllowEmptyString()][string]$Version = '', [AllowEmptyString()][string]$Reason = '',
          [Parameter(Mandatory)][string]$Phase, $StartedUtc, [AllowEmptyString()][string]$Execution = '', [int]$Attempts = 0,
          $HoldUntilUtc, [AllowEmptyString()][string]$Result = '', [AllowEmptyString()][string]$Line = '', $ReportedUtc, $WaitReportedUtc)
    $one = { param($s, [int]$max) $t = ("$s" -replace '[\r\n\t]+', ' ').Trim(); if ($t.Length -gt $max) { $t.Substring(0, $max) } else { $t } }
    $nz = { param($s) if ("$s".Trim()) { "$s" } else { $null } }
    ([ordered]@{ raisedAt = (& $nz (ConvertTo-SIForceUtc $RaisedAt)); version = (& $nz (& $one $Version 64)); reason = (& $nz (& $one $Reason 400)); phase = $Phase
                 startedUtc = (& $nz (ConvertTo-SIForceUtc $StartedUtc)); execution = (& $nz (& $one $Execution 128)); attempts = $Attempts
                 holdUntilUtc = (& $nz (ConvertTo-SIForceUtc $HoldUntilUtc)); result = (& $nz (& $one $Result 32)); line = (& $nz (& $one $Line 600))
                 reportedUtc = (& $nz (ConvertTo-SIForceUtc $ReportedUtc)); waitReportedUtc = (& $nz (ConvertTo-SIForceUtc $WaitReportedUtc)) }) | ConvertTo-Json -Compress
}

function Get-SIForceWaitRelease {
    <#
        PURE. v4: a force that WAITS for a running run (-State phase waiting) holds new runs between two checks. Its hold is
        released when the force it waits for is no longer asked: the signal (-Signal, parsed; $null = no signal answered,
        -SignalRead $true) carries no force, or another raisedAt, or the force is older than MaxAgeHours. Returns the line
        ("NOT updated: ...") to release with, or '' (keep it). A signal that could NOT be read (-SignalRead $false) releases
        nothing (the hold's own time ends it). Any other phase: ''.
    #>
    param($State, $Signal, [bool]$SignalRead = $true, [datetime]$NowUtc = [datetime]::UtcNow)
    $c = $script:SIForceUpdate
    # security review 3.1.113 S1: a try again of a waiting force (phase started WITH a hold time) is released the same way
    $waits = [bool]($State -and ("$($State.phase)" -eq $c.WaitPhase -or ("$($State.phase)" -eq 'started' -and (ConvertTo-SIForceUtc $State.holdUntilUtc))))
    if (-not $waits -or -not $SignalRead) { return '' }
    $ver = if ("$($State.version)".Trim()) { [string]$State.version } else { 'a new version' }
    $ra = ConvertTo-SIForceUtc $State.raisedAt
    $forced = [bool]($Signal -and $Signal.PSObject.Properties['Force'] -and [bool]$Signal.Force)
    if (-not $forced -or (ConvertTo-SIForceUtc $Signal.RaisedAt) -ne $ra) {
        return ('NOT updated: the forced update to {0} was withdrawn while it waited for the running run -- nothing was cancelled; new pipeline runs are no longer held' -f $ver)
    }
    if ($ra) {
        $r = [datetime]::Parse($ra, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)
        if ($r -gt $NowUtc.ToUniversalTime().AddMinutes($c.FutureSkewMinutes)) {
            return ('NOT updated: the forced update to {0} names a time in the future ({1}) -- not valid; nothing was cancelled, new pipeline runs are no longer held' -f $ver, $ra)
        }
        if (($NowUtc.ToUniversalTime() - $r).TotalHours -gt $c.MaxAgeHours) {
            return ('NOT updated: the forced update to {0} ended after {1} hours -- the run it waited for was still running; nothing was cancelled, new pipeline runs are no longer held and the update follows in the normal update window' -f $ver, $c.MaxAgeHours)
        }
    }
    ''
}

function ConvertFrom-SIForceStateAnswer {
    <# PURE. The answer of Get-SIForceStateSql (rows in any shape: objects, dictionaries, a bare string) -> the parsed row, or $null. #>
    param($Answer)
    try {
        $rows = @($Answer | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if (-not $rows.Count) { return $null }
        $r = $rows[0]
        $v = if ($r -is [string]) { $r } elseif ($r -is [System.Collections.IDictionary]) { $r['Value'] } elseif ($r.PSObject.Properties['Value']) { $r.Value } else { $null }
        if ($null -eq $v -or $v -is [DBNull] -or -not "$v".Trim()) { return $null }
        "$v" | ConvertFrom-Json -ErrorAction Stop
    } catch { $null }
}

function Get-SIForceHoldState {
    <#
        PURE. The hold the row (-State, parsed) puts on NEW pipeline runs at -NowUtc: @{ Held; Expired; Text }.
          Held     phase holding / installing / waiting and holdUntilUtc ahead
          Expired  such a phase but past holdUntilUtc (or none) -- holds nothing, said as a WARNING
        The running run itself is never held or touched (UPDATE-NOW v4): only NEW starts wait.
    #>
    param($State, [datetime]$NowUtc = [datetime]::UtcNow)
    $no = [pscustomobject]@{ Held = $false; Expired = $false; Text = '' }
    if (-not $State) { return $no }
    $until = ConvertTo-SIForceUtc $State.holdUntilUtc
    # v4: a try again of a WAITING force keeps its hold while the forced updater starts (phase started WITH a hold time);
    # a first start carries none and holds nothing
    if ("$($State.phase)" -notin $script:SIForceUpdate.HoldPhases -and -not ("$($State.phase)" -eq 'started' -and $until)) { return $no }
    $ver = if ("$($State.version)".Trim()) { [string]$State.version } else { 'a new version' }
    $c = $script:SIForceUpdate
    $nowU = $NowUtc.ToUniversalTime()
    $pu = { param($s) [datetime]::Parse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) }
    # security review 3.1.113 S1: a hold is BOUNDED whoever wrote the row -- a raisedAt in the future is invalid (ignored); a hold
    # time further ahead than the phase may hold (HoldMinutes while the forced updater installs, WaitHoldMinutes while it waits
    # or is being started) is invalid; and no hold outlives its raisedAt by more than MaxAgeHours
    $ra = ConvertTo-SIForceUtc $State.raisedAt
    if ($ra -and (& $pu $ra) -gt $nowU.AddMinutes($c.FutureSkewMinutes)) {
        return [pscustomobject]@{ Held = $false; Expired = $true; Text = ('WARNING: a forced update to {0} names a time in the future ({1}) -- it is not valid, so nothing is held' -f $ver, $ra) }
    }
    if ($until) {
        $u = & $pu $until
        $cap = if ("$($State.phase)" -in $c.LiveHoldPhases) { $c.HoldMinutes } else { $c.WaitHoldMinutes }
        if ($u -gt $nowU.AddMinutes($cap)) {
            return [pscustomobject]@{ Held = $false; Expired = $true; Text = ('WARNING: a forced update to {0} asks to hold new pipeline runs until {1} -- further ahead than a forced update may hold ({2} minutes), so nothing is held' -f $ver, $until, $cap) }
        }
        if ($ra -and $u -gt (& $pu $ra).AddHours($c.MaxAgeHours)) { $u = (& $pu $ra).AddHours($c.MaxAgeHours); $until = ConvertTo-SIForceUtc $u }
        if ($u -gt $nowU) {
            $txt = if ("$($State.phase)" -eq 'installing') { 'a forced update to {0} is being installed: no new pipeline run starts until it is installed (held until {1} at the latest)' }
                   else { 'a forced update to {0} waits for the running run to end: no new pipeline run starts until it is installed -- the running run goes on (held until {1} at the latest)' }
            return [pscustomobject]@{ Held = $true; Expired = $false; Text = ($txt -f $ver, $until) }
        }
    }
    [pscustomobject]@{ Held = $false; Expired = $true; Text = ('WARNING: a forced update to {0} held new pipeline runs until {1} -- that time has passed, so nothing is held any more; the updater''s log says where it stopped' -f $ver, $(if ($until) { $until } else { 'an unknown time' })) }
}

# =====================================================================================================================
#  SQL -- the state row, its claim, the queue clear
# =====================================================================================================================
function Get-SIForceStateSql {
    "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'UpdateForce';"
}

function Get-SIForceClaimSql {
    <# Claim the start for @RaisedAt: taken when no row names this raisedAt, or its start ended without finishing (phase
       started) and fewer than @MaxAttempts starts were made, or (v4) the force WAITS for a running run (phase waiting: the
       updater that wrote it has ended its try -- the image check steps aside while it still runs) -- at the very next check;
       never a final phase, never a live hold. ONE row: Claimed. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.InstallState') IS NULL BEGIN SELECT CAST(0 AS int) AS Claimed; RETURN; END
SET XACT_ABORT ON;
BEGIN TRAN;
DECLARE @cur NVARCHAR(MAX) = NULL, @has int = 0, @ok int = 0;
SELECT @cur = Value, @has = 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'UpdateForce';
DECLARE @ra NVARCHAR(40) = CASE WHEN ISJSON(@cur) = 1 THEN JSON_VALUE(@cur, '$.raisedAt') END;
DECLARE @ph NVARCHAR(32) = CASE WHEN ISJSON(@cur) = 1 THEN JSON_VALUE(@cur, '$.phase') END;
DECLARE @rp NVARCHAR(40) = CASE WHEN ISJSON(@cur) = 1 THEN JSON_VALUE(@cur, '$.reportedUtc') END;
DECLARE @at int = CASE WHEN ISJSON(@cur) = 1 THEN TRY_CONVERT(int, JSON_VALUE(@cur, '$.attempts')) END;
DECLARE @su datetimeoffset = CASE WHEN ISJSON(@cur) = 1 THEN TRY_CONVERT(datetimeoffset, JSON_VALUE(@cur, '$.startedUtc'), 127) END;
IF @has = 0
BEGIN
    INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'UpdateForce', @Value, NULL, N'caj-si-image-check');
    SET @ok = 1;
END
ELSE IF ISNULL(@ra, N'') <> @RaisedAt
     OR (ISNULL(@ph, N'') = N'started' AND @rp IS NULL AND ISNULL(@at, 0) < @MaxAttempts
         AND (@su IS NULL OR DATEDIFF(minute, @su, SYSDATETIMEOFFSET()) >= @AgainMinutes))
     OR (ISNULL(@ph, N'') = N'waiting' AND @rp IS NULL)
BEGIN
    UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'caj-si-image-check' WHERE Name = N'UpdateForce';
    SET @ok = 1;
END
COMMIT;
SELECT @ok AS Claimed;
'@
}

function Get-SIForceSaveSql {
    <# Write the row (the forced path's own phases). @RaisedAt must be the row's raisedAt, or no row / another raisedAt (a new
       force replaces an old one). ONE row: Updated. #>
    @'
SET NOCOUNT ON;
DECLARE @n int = 0;
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    SET XACT_ABORT ON;
    BEGIN TRAN;
    IF NOT EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'UpdateForce')
    BEGIN
        INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'UpdateForce', @Value, NULL, @By);
        SET @n = 1;
    END
    ELSE
    BEGIN
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By WHERE Name = N'UpdateForce';
        SET @n = @@ROWCOUNT;
    END
    COMMIT;
END
SELECT @n AS Updated;
'@
}

function Get-SIForceQueueClearSql {
    <#
        THE QUEUE CLEAR (framework UPDATE-NOW; the statements of .ops\r3158-clear-queue.ps1, set-based in ONE batch): every
        WAITING pipeline request cancelled the web app's way (cfg.PipelineQueue Queued -> Cancelled, CancelledBy, EndedUtc)
        and every waiting caj-si-flow start request closed the job-start request's way (AppliedUtc, Outcome 'cancelled',
        Detail) -- only a request not yet taken (ExecutionName NULL). Running requests and anything else are never touched;
        nothing is deleted. ONE row: Queued (requests cancelled), Requests (start requests closed).
    #>
    @'
SET NOCOUNT ON;
DECLARE @q int = 0, @j int = 0;
IF OBJECT_ID(N'cfg.PipelineQueue') IS NOT NULL
BEGIN
    UPDATE cfg.PipelineQueue SET State = N'Cancelled', CancelledBy = @By, EndedUtc = SYSUTCDATETIME() WHERE State = N'Queued';
    SET @q = @@ROWCOUNT;
END
IF OBJECT_ID(N'cfg.JobTriggerRequest') IS NOT NULL AND COL_LENGTH(N'cfg.JobTriggerRequest', N'ExecutionName') IS NOT NULL
BEGIN
    EXEC sys.sp_executesql N'UPDATE cfg.JobTriggerRequest SET AppliedUtc = SYSUTCDATETIME(), Outcome = N''cancelled'', Detail = @d WHERE AppliedUtc IS NULL AND ExecutionName IS NULL AND JobName = N''caj-si-flow'';
SET @c = @@ROWCOUNT;', N'@d nvarchar(1000), @c int OUTPUT', @d = @By, @c = @j OUTPUT;
END
SELECT @q AS Queued, @j AS Requests;
'@
}

function Get-SIForceRowValue {
    <# PURE. One column of the first row of an answer (objects, dictionaries), or $null. #>
    param($Answer, [string]$Name)
    $rows = @($Answer | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    if (-not $rows.Count) { return $null }
    $r = $rows[0]
    if ($r -is [System.Collections.IDictionary]) { if ($r.Contains($Name)) { return $r[$Name] }; return $null }
    $p = $r.PSObject.Properties[$Name]
    if ($p -and -not ($p.Value -is [DBNull])) { return $p.Value }
    $null
}

function Read-SIForceState {
    <# The UpdateForce row, parsed, or $null (none / cannot be read). -Invoke { param($Sql, $Params, $Mode) }. #>
    param([scriptblock]$Invoke)
    if (-not $Invoke) { return $null }
    try { ConvertFrom-SIForceStateAnswer (& $Invoke (Get-SIForceStateSql) @{} 'reader') } catch { $null }
}

function Save-SIForceState {
    <# Writes the row; $true when written. Never throws. #>
    param([scriptblock]$Invoke, [Parameter(Mandatory)][string]$Value, [string]$By = 'caj-si-updater')
    if (-not $Invoke) { return $false }
    try { $a = & $Invoke (Get-SIForceSaveSql) ([ordered]@{ Value = $Value; By = $By }) 'reader'; ([int](Get-SIForceRowValue $a 'Updated')) -ge 1 } catch { $false }
}

function Invoke-SIForceClaim {
    <# $true = this check starts the forced updater for -RaisedAt. No database / a claim that fails = $false. #>
    param([scriptblock]$Invoke, [Parameter(Mandatory)][string]$RaisedAt, [Parameter(Mandatory)][string]$Value)
    if (-not $Invoke) { return $false }
    try { $a = & $Invoke (Get-SIForceClaimSql) ([ordered]@{ Value = $Value; RaisedAt = (ConvertTo-SIForceUtc $RaisedAt); MaxAttempts = [int]$script:SIForceUpdate.MaxAttempts; AgainMinutes = [int]$script:SIForceUpdate.AgainMinutes }) 'reader'; ([int](Get-SIForceRowValue $a 'Claimed')) -eq 1 } catch { $false }
}

function Invoke-SIForceQueueClear {
    <# Runs the queue clear. Returns @{ Ok; Queued; Requests; Line }. Never throws. #>
    param([scriptblock]$Invoke, [string]$By = $script:SIForceUpdate.By, [string]$When = '')
    $w = if ($When) { " ($When)" } else { '' }
    if (-not $Invoke) { return [pscustomobject]@{ Ok = $false; Queued = 0; Requests = 0; Line = ('forced update: the queue was NOT cleared{0} -- the database is not open' -f $w) } }
    try {
        $a = & $Invoke (Get-SIForceQueueClearSql) ([ordered]@{ By = $By }) 'reader'
        $q = [int](Get-SIForceRowValue $a 'Queued'); $j = [int](Get-SIForceRowValue $a 'Requests')
        [pscustomobject]@{ Ok = $true; Queued = $q; Requests = $j; Line = ('forced update: the queue is cleared{0} -- {1} waiting pipeline request(s) cancelled, {2} waiting start request(s) of the pipeline runner closed' -f $w, $q, $j) }
    } catch { [pscustomobject]@{ Ok = $false; Queued = 0; Requests = 0; Line = ('forced update: the queue could NOT be cleared{0} ({1})' -f $w, $_.Exception.Message) } }
}

function Read-SIForceUpdateHold {
    <# THE RUNNER'S READ: the hold now (Get-SIForceHoldState). Nothing readable = no hold (a failed read holds nothing). Never throws. #>
    param([scriptblock]$Invoke, [datetime]$NowUtc = [datetime]::UtcNow)
    try { Get-SIForceHoldState -State (Read-SIForceState -Invoke $Invoke) -NowUtc $NowUtc } catch { [pscustomobject]@{ Held = $false; Expired = $false; Text = '' } }
}

# =====================================================================================================================
#  THE RUN RECORD OF A RUN A FORCED UPDATE CANCELLED (the cancel execution of the pipeline runner)
# =====================================================================================================================
function New-SIForceCancelledRunContext {
    <# PURE. The run context Send-SITelemetryRunEnd reports for the cancelled run: the pipeline (engine flow), FailedStep run,
       the class force-cancelled and the catalogue code si-flow-1207 (one Reports item, class force-cancelled). #>
    param([AllowEmptyString()][string]$FlowRunId = '', $StartedUtc, [AllowEmptyString()][string]$Reason = '', [AllowEmptyString()][string]$Step = '')
    $c = $script:SIForceUpdate
    $txt = 'the pipeline run {0} was cancelled for a forced update{1}{2}' -f $(if ($FlowRunId) { $FlowRunId } else { '(id not known)' }), $(if ($Step) { " at step $Step" } else { '' }), $(if ("$Reason".Trim()) { ': ' + ("$Reason".Trim()) } else { '' })
    [pscustomobject]@{ RunId = $FlowRunId; Engine = 'flow'; ShardIndex = 0; ShardCount = 1; StartedAt = $(if ($StartedUtc) { $StartedUtc } else { [datetime]::UtcNow })
                       FailedStep = 'run'; FailedStepError = $txt; FailedStepErrorClass = $c.ErrorClass; FailureCode = $c.Code }
}

function Send-SIForceCancelledRunRecord {
    <# The ONE run record of a run a forced update cancelled: Outcome warning (ExitReason success-partial), ErrorClass
       force-cancelled, Reports [ si-flow-1207 / force-cancelled ]. -Send: seam { param($Ctx, $ExitReason, $Message) } (default
       Send-SITelemetryRunEnd). Returns the sender's answer, or @{ Status = 'skipped' }. Never throws. #>
    param([AllowEmptyString()][string]$FlowRunId = '', $StartedUtc, [AllowEmptyString()][string]$Reason = '', [AllowEmptyString()][string]$Step = '', [scriptblock]$Send)
    try {
        $ctx = New-SIForceCancelledRunContext -FlowRunId $FlowRunId -StartedUtc $StartedUtc -Reason $Reason -Step $Step
        if (-not $Send) {
            if (-not (Get-Command -Name Send-SITelemetryRunEnd -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ Status = 'skipped'; Reason = 'the uplink sender is not loaded' } }
            $Send = { param($Ctx, $ExitReason, $Message) Send-SITelemetryRunEnd -RunContext $Ctx -ExitReason $ExitReason -ErrorMessage $Message -NoHeartbeat }
        }
        & $Send $ctx 'success-partial' ([string]$ctx.FailedStepError)
    } catch { [pscustomobject]@{ Status = 'error'; Reason = $_.Exception.Message } }
}
