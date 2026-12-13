#Requires -Version 5.1
<#
    SecurityInsight -- THE CAP ON THE RUN-EDGE HEARTBEATS (framework HEARTBEAT-FIELDS HB-EDGE-1, 2026-12-08, ScheduleIT asked:
    "edges only -- at most ONE edge heartbeat per 15 min per install; a run that starts and ends within 15 min sends only its
    end"; Invardia 2026-12-11: run-end first). The edges are the extra heartbeats the pipeline runner starts
    (SI_HEARTBEAT_EXTRA = run-start | run-end | findings-stored, SI_HEARTBEAT_RUNID = the run; engine\_shared\SI-UpdaterStart.ps1
    Start-SIHeartbeatEdge). The heartbeat job (caj-si-heartbeat) is the one sender, so the cap is kept THERE, install-wide, in
    ONE row cfg.InstallState 'HeartbeatEdge' (no schema change):
      { lastSentUtc, lastEdge, lastRunId, claimId, pending, claimedUtc, prevSentUtc, prevEdge, prevRunId,
        owed: { edge, runId, notBeforeUtc, raisedUtc } | null }
    THE RUNNER (Test-SIHeartbeatEdgeDue): run-end always; run-start and findings-stored only once the run has run 15 minutes
    (a run under 15 min sends only its end, at once); run-start also only while the run is Running and only when no regular
    heartbeat has reported the run since it started (its Pipeline already says Running) -- so run-end gets the slot.
    THE HEARTBEAT JOB:
      * an edge goes only when the last SENT edge is at least 15 minutes old -- an atomic claim (one transaction under
        UPDLOCK / HOLDLOCK). The claim is 'pending' until Invardia answers 2xx (confirmed); a send without 2xx gives it back
        (lastSentUtc / lastEdge / lastRunId as before); a pending claim older than PendingMinutes (5: a slow send that retries
        a 503 fits) never landed and does not block -- its own run-end / findings-stored, or the owed edge it had cleared
        (claimOwed, kept until the claim is confirmed), is owed again, so an execution killed mid-send never loses a run-end.
        A lastSentUtc more than 5 minutes in the future is garbage and does not block either.
      * the same edge of the same run twice (a cancel's run-end and the runner's own, a resumed run) is ONE edge: the second
        is dropped.
      * held back: run-start is dropped (the run's end follows); run-end / findings-stored becomes the ONE owed edge (an owed
        run-end is never replaced by a findings-stored). The edge execution waits for it when that is at most 10 minutes
        (its own run limit is 14), then claims again -- so a short run's end reaches Invardia within one cap window. Else
        the first regular tick at or after the window sends it, or carries it when that tick's own heartbeat was BUILT after
        the edge was owed and went with 2xx.
      * the owed write is conditional on the row it read (UPDLOCK); lost twice = said in one line, never silent.
      * an owed edge older than 2 hours is dropped with ONE log line; lastRunId stays, and every regular tick carries the
        run's state as before (its Pipeline is read from the run record, not from this row).
    No database (or the row cannot be read / written): every edge is sent as before -- a heartbeat too many is better than none.
#>

$script:SIHeartbeatEdgeCap = @{
    CapMinutes      = 15
    OwedMaxMinutes  = 120
    # B-L1: ONE named window for a claim without its answer (a slow send retrying a 503 takes longer than 2 minutes)
    PendingMinutes  = 5
    FutureMinutes   = 5
    # N1: the edge execution's wait -- at most 10 minutes, and never past the job's run limit (840 s) less the send's headroom
    MaxWaitSeconds  = 600
    RunLimitSeconds = 840
    SendHeadroomSeconds = 180
    Edges           = @('run-start', 'run-end', 'findings-stored')
    Row             = 'HeartbeatEdge'
    RunIdRe         = '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
}

function ConvertTo-SIHeartbeatEdgeUtc {
    <# PURE. An ISO / datetime value as UTC [datetime], or $null. #>
    param($Value)
    if ($null -eq $Value -or $Value -is [DBNull]) { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    $s = "$Value".Trim(); if (-not $s) { return $null }
    try { [datetime]::Parse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { $null }
}

function ConvertFrom-SIHeartbeatEdgeRecord {
    <# PURE. The row's JSON as an object with every key (missing / broken = empty record). #>
    param([AllowNull()][AllowEmptyString()][string]$Json)
    $o = $null
    if ("$Json".Trim()) { try { $o = $Json | ConvertFrom-Json -ErrorAction Stop } catch { $o = $null } }
    if ($o -and -not ($o -is [pscustomobject])) { $o = $null }
    $g = { param($k) if ($o -and $o.PSObject.Properties[$k]) { $o.$k } else { $null } }
    $ow = {
        param($x)
        if (-not ($x -is [pscustomobject] -and "$($x.edge)".Trim() -in $script:SIHeartbeatEdgeCap.Edges)) { return $null }
        [pscustomobject][ordered]@{ edge = [string]$x.edge; runId = [string]$x.runId; notBeforeUtc = (ConvertTo-SIHeartbeatEdgeUtc $x.notBeforeUtc); raisedUtc = (ConvertTo-SIHeartbeatEdgeUtc $x.raisedUtc) }
    }
    [pscustomobject][ordered]@{
        lastSentUtc = (ConvertTo-SIHeartbeatEdgeUtc (& $g 'lastSentUtc')); lastEdge = [string](& $g 'lastEdge'); lastRunId = [string](& $g 'lastRunId')
        claimId = [string](& $g 'claimId'); pending = ("$(& $g 'pending')" -eq 'True'); claimedUtc = (ConvertTo-SIHeartbeatEdgeUtc (& $g 'claimedUtc'))
        prevSentUtc = (ConvertTo-SIHeartbeatEdgeUtc (& $g 'prevSentUtc')); prevEdge = [string](& $g 'prevEdge'); prevRunId = [string](& $g 'prevRunId')
        owed = (& $ow (& $g 'owed')); claimOwed = (& $ow (& $g 'claimOwed'))
    }
}

function Get-SIHeartbeatEdgeRecovered {
    <#
        PURE. The record as it counts at -NowUtc (the claim SQL does the same): a pending claim older than PendingMinutes never
        landed -- lastSentUtc / lastEdge / lastRunId are the edge before it again, not pending, and the edge it took is owed
        again (N1): run-end first -- the lost claim's own run-end, else an owed run-end (the current one, then the one the claim
        had cleared, claimOwed), else the lost findings-stored / the current owed / claimOwed. A record without a lost claim
        comes back as it is.
    #>
    param($Record, [Parameter(Mandatory)][datetime]$NowUtc)
    if (-not $Record -or -not $Record.pending) { return $Record }
    $now = $NowUtc.ToUniversalTime()
    if ($Record.claimedUtc -and $Record.claimedUtc -ge $now.AddMinutes(-$script:SIHeartbeatEdgeCap.PendingMinutes)) { return $Record }
    $lost = $null
    if ([string]$Record.lastEdge -in @('run-end', 'findings-stored')) {
        $lost = [pscustomobject][ordered]@{ edge = [string]$Record.lastEdge; runId = [string]$Record.lastRunId; notBeforeUtc = $now; raisedUtc = $(if ($Record.claimedUtc) { $Record.claimedUtc } else { $now }) }
    }
    $cur = $Record.owed; $co = $Record.claimOwed
    $pick = if ($lost -and $lost.edge -eq 'run-end') { $lost } elseif ($cur -and $cur.edge -eq 'run-end') { $cur } elseif ($co -and $co.edge -eq 'run-end') { $co } elseif ($cur) { $cur } elseif ($lost) { $lost } else { $co }
    [pscustomobject][ordered]@{
        lastSentUtc = $Record.prevSentUtc; lastEdge = [string]$Record.prevEdge; lastRunId = [string]$Record.prevRunId
        claimId = ''; pending = $false; claimedUtc = $null
        prevSentUtc = $Record.prevSentUtc; prevEdge = [string]$Record.prevEdge; prevRunId = [string]$Record.prevRunId
        owed = $pick; claimOwed = $null
    }
}

function ConvertTo-SIHeartbeatEdgeIso {
    <# PURE. A time as ISO-8601 UTC text (seconds), or $null. #>
    param($Value)
    $d = ConvertTo-SIHeartbeatEdgeUtc $Value
    if ($d) { $d.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { $null }
}

function ConvertTo-SIHeartbeatEdgeOwedJson {
    <# PURE. An owed edge as compact JSON, or $null. #>
    param($Owed)
    if (-not $Owed) { return $null }
    [ordered]@{ edge = [string]$Owed.edge; runId = [string]$Owed.runId; notBeforeUtc = (ConvertTo-SIHeartbeatEdgeIso $Owed.notBeforeUtc); raisedUtc = (ConvertTo-SIHeartbeatEdgeIso $Owed.raisedUtc) } | ConvertTo-Json -Compress
}

function ConvertTo-SIHeartbeatEdgeRecordJson {
    <# PURE. The record as the row's compact JSON (times ISO-8601 UTC). #>
    param([Parameter(Mandatory)]$Record)
    $ow = $null
    if ($Record.owed) { $ow = [ordered]@{ edge = [string]$Record.owed.edge; runId = [string]$Record.owed.runId; notBeforeUtc = (ConvertTo-SIHeartbeatEdgeIso $Record.owed.notBeforeUtc); raisedUtc = (ConvertTo-SIHeartbeatEdgeIso $Record.owed.raisedUtc) } }
    $h = [ordered]@{ lastSentUtc = (ConvertTo-SIHeartbeatEdgeIso $Record.lastSentUtc); lastEdge = [string]$Record.lastEdge; lastRunId = [string]$Record.lastRunId
                     claimId = [string]$Record.claimId }
    if ($Record.PSObject.Properties['pending'] -and $Record.pending) { $h.pending = $true; $h.claimedUtc = (ConvertTo-SIHeartbeatEdgeIso $Record.claimedUtc) }
    foreach ($k in 'prevSentUtc', 'prevEdge', 'prevRunId') {
        if ($Record.PSObject.Properties[$k]) { $h[$k] = $(if ($k -eq 'prevSentUtc') { ConvertTo-SIHeartbeatEdgeIso $Record.$k } else { [string]$Record.$k }) }
    }
    $h.owed = $ow
    # N1: the owed edge a pending claim cleared -- kept until that claim is confirmed (or recovered when it never lands)
    if ($Record.PSObject.Properties['claimOwed'] -and $Record.claimOwed) {
        $co = $Record.claimOwed
        $h.claimOwed = [ordered]@{ edge = [string]$co.edge; runId = [string]$co.runId; notBeforeUtc = (ConvertTo-SIHeartbeatEdgeIso $co.notBeforeUtc); raisedUtc = (ConvertTo-SIHeartbeatEdgeIso $co.raisedUtc) }
    }
    $h | ConvertTo-Json -Compress -Depth 4
}

function ConvertTo-SIHeartbeatEdgeRunId {
    <# PURE. A run id as the row keeps it: plain [A-Za-z0-9._:-], at most 128; anything else = ''. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    $v = "$Value".Trim()
    if ($v -match $script:SIHeartbeatEdgeCap.RunIdRe) { $v } else { '' }
}

function Test-SIHeartbeatRunStartDue {
    <# PURE. Has the run run CapMinutes (15)? Before that, a run sends only its end. #>
    param($StartedUtc, [Parameter(Mandatory)][datetime]$NowUtc)
    $s = ConvertTo-SIHeartbeatEdgeUtc $StartedUtc
    if (-not $s) { return $false }
    ($NowUtc.ToUniversalTime() - $s).TotalMinutes -ge $script:SIHeartbeatEdgeCap.CapMinutes
}

function Test-SIHeartbeatEdgeDue {
    <#
        PURE. Does the RUNNER start this edge now? -State = the run (StartedUtc, State). run-end: always. findings-stored: once
        the run has run 15 minutes (a short run's findings ride on its end). run-start: once the run has run 15 minutes, only
        while it is 'Running' (never on the ended state a run's last save holds), and only when no regular heartbeat was sent
        since the run started (-TickSentUtc: that heartbeat's Pipeline already said Running -- the slot is kept for the end).
    #>
    param([Parameter(Mandatory)][ValidateSet('run-start', 'run-end', 'findings-stored')][string]$Edge, $State, [Parameter(Mandatory)][datetime]$NowUtc, $TickSentUtc)
    if ($Edge -eq 'run-end') { return $true }
    if (-not $State) { return $false }
    $started = ConvertTo-SIHeartbeatEdgeUtc $State.StartedUtc
    if (-not $started -or -not (Test-SIHeartbeatRunStartDue -StartedUtc $started -NowUtc $NowUtc)) { return $false }
    if ($Edge -eq 'findings-stored') { return $true }
    if ([string]$State.State -ne 'Running') { return $false }
    $tick = ConvertTo-SIHeartbeatEdgeUtc $TickSentUtc
    -not ($tick -and $tick -gt $started)
}

function Get-SIHeartbeatTickSentSql {
    <# When the last REGULAR heartbeat went (the half hour's claim row 'HeartbeatJob', engine\_shared\SI-HeartbeatJob.ps1). #>
    "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT JSON_VALUE(Value, '$.sentUtc') AS SentUtc FROM cfg.InstallState WHERE Name = N'HeartbeatJob' AND ISJSON(Value) = 1;"
}

function Get-SIHeartbeatTickSentUtc {
    <# The last regular heartbeat's send time, or $null (none, no database, a read that fails). Never throws. #>
    param([scriptblock]$Invoke)
    if (-not $Invoke) { return $null }
    try { ConvertTo-SIHeartbeatEdgeUtc (Get-SIHeartbeatEdgeRowValue (& $Invoke (Get-SIHeartbeatTickSentSql) ([ordered]@{}) 'reader') 'SentUtc') } catch { $null }
}

function Get-SIHeartbeatEdgeDecision {
    <#
        PURE. What an edge execution does with -Edge now, given the row's record: 'send' (no edge sent in the last 15 minutes:
        none at all, older, a lastSentUtc more than 5 min in the future = garbage, or only a pending claim older than
        PendingMinutes -- then the edge before it counts: Get-SIHeartbeatEdgeRecovered), 'dup' (this edge of this run went
        already), 'owe' (run-end / findings-stored held back: owed from the last sent edge + 15 min; an owed run-end is never
        replaced by a findings-stored) or 'drop' (run-start held back). Returns @{ Action; Why; Owed }.
    #>
    param($Record, [Parameter(Mandatory)][string]$Edge, [Parameter(Mandatory)][datetime]$NowUtc, [AllowEmptyString()][string]$RunId = '')
    $now = $NowUtc.ToUniversalTime(); $c = $script:SIHeartbeatEdgeCap; $cap = $c.CapMinutes
    $Record = Get-SIHeartbeatEdgeRecovered -Record $Record -NowUtc $now
    $last = $null; $lastEdge = ''; $lastRun = ''
    if ($Record) { $last = $Record.lastSentUtc; $lastEdge = [string]$Record.lastEdge; $lastRun = [string]$Record.lastRunId }
    if ($RunId -and $lastEdge -eq $Edge -and $lastRun -eq $RunId) { return [pscustomobject]@{ Action = 'dup'; Why = ('the {0} heartbeat of run {1} went already -- it is one edge' -f $Edge, $RunId); Owed = $null } }
    if (-not $last -or ($now - $last).TotalMinutes -ge $cap -or $last -gt $now.AddMinutes($c.FutureMinutes)) { return [pscustomobject]@{ Action = 'send'; Why = ''; Owed = $null } }
    $ago = [int][Math]::Floor(($now - $last).TotalMinutes)
    if ($Edge -eq 'run-start') { return [pscustomobject]@{ Action = 'drop'; Why = ('an edge heartbeat went {0} min ago (at most one per {1} min) -- the run''s end follows' -f $ago, $cap); Owed = $null } }
    $cur = if ($Record) { $Record.owed } else { $null }
    if ($cur -and $cur.edge -eq 'run-end' -and $Edge -ne 'run-end') {
        return [pscustomobject]@{ Action = 'owe'; Why = ('an edge heartbeat went {0} min ago -- the owed run-end stays' -f $ago); Owed = $cur }
    }
    $nb = $last.AddMinutes($cap)
    [pscustomobject]@{ Action = 'owe'; Why = ('an edge heartbeat went {0} min ago (at most one per {1} min) -- {2} is owed from {3:HH:mm}Z' -f $ago, $cap, $Edge, $nb)
                       Owed = [pscustomobject][ordered]@{ edge = $Edge; runId = $RunId; notBeforeUtc = $nb; raisedUtc = $now } }
}

function Get-SIHeartbeatOwedDecision {
    <#
        PURE. A regular tick and the owed edge: 'none' (nothing owed), 'expire' (raised more than 2 h ago: dropped with one
        log line, lastRunId kept), 'carried' (this tick's own heartbeat went with 2xx AND was built -- -TickBuiltUtc -- after
        the edge was owed: it carries the run's end state), 'wait' (before notBeforeUtc), 'send' (due: one extra heartbeat
        now). Returns @{ Action; Why }.
    #>
    param($Record, [Parameter(Mandatory)][datetime]$NowUtc, [bool]$TickSent = $false, $TickBuiltUtc)
    $o = if ($Record) { $Record.owed } else { $null }
    if (-not $o) { return [pscustomobject]@{ Action = 'none'; Why = '' } }
    $now = $NowUtc.ToUniversalTime()
    $raised = if ($o.raisedUtc) { $o.raisedUtc } else { $o.notBeforeUtc }
    if (-not $raised -or ($now - $raised).TotalMinutes -gt $script:SIHeartbeatEdgeCap.OwedMaxMinutes) {
        return [pscustomobject]@{ Action = 'expire'; Why = ('the owed {0} heartbeat of run {1} is more than {2} h old and is dropped -- the regular heartbeat carries the run''s state' -f $o.edge, $(if ($o.runId) { $o.runId } else { '?' }), [int]($script:SIHeartbeatEdgeCap.OwedMaxMinutes / 60)) }
    }
    $built = ConvertTo-SIHeartbeatEdgeUtc $TickBuiltUtc
    if ($TickSent -and $built -and $raised -lt $built) { return [pscustomobject]@{ Action = 'carried'; Why = ('the owed {0} heartbeat went with this tick''s heartbeat' -f $o.edge) } }
    if ($o.notBeforeUtc -and $now -lt $o.notBeforeUtc) { return [pscustomobject]@{ Action = 'wait'; Why = '' } }
    [pscustomobject]@{ Action = 'send'; Why = '' }
}

function Get-SIHeartbeatEdgeWaitSeconds {
    <# PURE. An edge execution whose own edge was just owed (-Gate from Request-SIHeartbeatEdge): wait until it is due when
       that fits -- at most MaxWaitSeconds (600), and (N1) never past the job's run limit (RunLimitSeconds 840) less what this
       execution already used (-ElapsedSeconds) and the send's headroom (SendHeadroomSeconds 180). Seconds to wait, else 0
       (the edge stays owed; the regular tick sends it). #>
    param($Gate, [Parameter(Mandatory)][string]$Edge, [AllowEmptyString()][string]$RunId = '', [Parameter(Mandatory)][datetime]$NowUtc,
          [double]$ElapsedSeconds = 0)
    if (-not $Gate -or $Gate.Send -or -not $Gate.Owed) { return 0 }
    $o = $Gate.Owed; $c = $script:SIHeartbeatEdgeCap
    if ([string]$o.edge -ne $Edge -or [string]$o.runId -ne $RunId -or -not $o.notBeforeUtc) { return 0 }
    $s = [int][Math]::Ceiling(($o.notBeforeUtc - $NowUtc.ToUniversalTime()).TotalSeconds) + 2
    $room = [Math]::Min([double]$c.MaxWaitSeconds, [double]$c.RunLimitSeconds - [Math]::Max(0, $ElapsedSeconds) - [double]$c.SendHeadroomSeconds)
    if ($s -le 2 -or $s -gt $room) { return 0 }
    $s
}

function Test-SIHeartbeatEdgeOwedStill {
    <# PURE (N2). After the wait: is THIS edge of THIS run still the owed one in the row (-Read from Read-SIHeartbeatEdgeRecord)?
       $false = it was carried or sent meanwhile (a regular tick, another claim): the waiting execution stops without sending.
       An unreadable row = $true (send: one too many beats none). #>
    param($Read, [Parameter(Mandatory)][string]$Edge, [AllowEmptyString()][string]$RunId = '')
    if (-not $Read) { return $true }
    $o = $Read.Record.owed
    [bool]($o -and [string]$o.edge -eq $Edge -and [string]$o.runId -eq $RunId)
}

function Get-SIHeartbeatEdgeClaimSql {
    <# The atomic claim, ONE transaction under UPDLOCK / HOLDLOCK on the row:
       * a pending claim older than @PendingMinutes never landed: the edge before it (prev*) is the last one again, and its
         own run-end / findings-stored (or the owed edge it had cleared, claimOwed) is owed again -- run-end first (N1);
       * the same @Edge of the same @RunId as the last edge = Duplicate (one edge);
       * taken when no edge was sent in the last @CapMinutes, or the last one lies more than @FutureMinutes in the future
         (garbage): lastSentUtc / lastEdge / lastRunId = this edge, prev* = the edge before, claimId, pending + claimedUtc
         (until the 2xx), the owed edge cleared (the heartbeat now sent carries the run's state);
       * not taken: a cleaned row (a stale pending, broken JSON) is written back.
       Answers ONE row: Claimed, Duplicate (1 / 0), Previous (the row's value the decision reads). #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.InstallState') IS NULL
    SELECT CAST(1 AS int) AS Claimed, CAST(0 AS int) AS Duplicate, CAST(NULL AS nvarchar(max)) AS Previous;
ELSE
BEGIN
    SET XACT_ABORT ON;
    BEGIN TRAN;
    DECLARE @cur NVARCHAR(MAX) = NULL, @has int = 0, @ok int = 0, @dup int = 0;
    SELECT @cur = Value, @has = 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'HeartbeatEdge';
    DECLARE @v NVARCHAR(MAX) = CASE WHEN ISJSON(@cur) = 1 AND LEFT(LTRIM(@cur), 1) = N'{' THEN @cur ELSE N'{}' END;
    IF JSON_VALUE(@v, '$.pending') = N'true'
       AND ISNULL(TRY_CONVERT(DATETIME2(0), JSON_VALUE(@v, '$.claimedUtc'), 127), '19000101') < DATEADD(MINUTE, -@PendingMinutes, @NowUtc)
    BEGIN
        -- N1: the lost claim's own run-end / findings-stored is owed again (run-end first: the lost one, the current owed,
        -- the one the claim had cleared), so an execution killed mid-send never loses a run-end
        DECLARE @lostEdge NVARCHAR(32) = JSON_VALUE(@v, '$.lastEdge'), @lostRun NVARCHAR(128) = JSON_VALUE(@v, '$.lastRunId');
        DECLARE @curOwed NVARCHAR(MAX) = JSON_QUERY(@v, '$.owed'), @co NVARCHAR(MAX) = JSON_QUERY(@v, '$.claimOwed'), @lost NVARCHAR(MAX) = NULL;
        IF @lostEdge IN (N'run-end', N'findings-stored')
            SET @lost = CONCAT(N'{"edge":"', @lostEdge, N'","runId":"', STRING_ESCAPE(ISNULL(@lostRun, N''), 'json'), N'","notBeforeUtc":"', @NowIso,
                               N'","raisedUtc":"', ISNULL(JSON_VALUE(@v, '$.claimedUtc'), @NowIso), N'"}');
        DECLARE @pick NVARCHAR(MAX) = CASE
            WHEN @lostEdge = N'run-end' THEN @lost
            WHEN JSON_VALUE(@curOwed, '$.edge') = N'run-end' THEN @curOwed
            WHEN JSON_VALUE(@co, '$.edge') = N'run-end' THEN @co
            ELSE COALESCE(@curOwed, @lost, @co) END;
        SET @v = JSON_MODIFY(@v, '$.lastSentUtc', JSON_VALUE(@v, '$.prevSentUtc'));
        SET @v = JSON_MODIFY(@v, '$.lastEdge', JSON_VALUE(@v, '$.prevEdge'));
        SET @v = JSON_MODIFY(@v, '$.lastRunId', JSON_VALUE(@v, '$.prevRunId'));
        SET @v = JSON_MODIFY(@v, '$.pending', NULL);
        SET @v = JSON_MODIFY(@v, '$.claimedUtc', NULL);
        SET @v = JSON_MODIFY(@v, '$.claimId', NULL);
        SET @v = JSON_MODIFY(@v, '$.claimOwed', NULL);
        SET @v = JSON_MODIFY(@v, '$.owed', JSON_QUERY(@pick));
    END
    -- the row as it counts now (a lost claim recovered): what a release of THIS claim gives back
    DECLARE @pre NVARCHAR(MAX) = @v;
    DECLARE @last DATETIME2(0) = TRY_CONVERT(DATETIME2(0), JSON_VALUE(@v, '$.lastSentUtc'), 127);
    DECLARE @future int = CASE WHEN @last > DATEADD(MINUTE, @FutureMinutes, @NowUtc) THEN 1 ELSE 0 END;
    IF @RunId <> N'' AND ISNULL(JSON_VALUE(@v, '$.lastEdge'), N'') = @Edge AND ISNULL(JSON_VALUE(@v, '$.lastRunId'), N'') = @RunId
        SET @dup = 1;
    ELSE IF @last IS NULL OR @last <= DATEADD(MINUTE, -@CapMinutes, @NowUtc) OR @future = 1
    BEGIN
        SET @v = JSON_MODIFY(@v, '$.prevSentUtc', CASE WHEN @future = 1 THEN NULL ELSE JSON_VALUE(@v, '$.lastSentUtc') END);
        SET @v = JSON_MODIFY(@v, '$.prevEdge', JSON_VALUE(@v, '$.lastEdge'));
        SET @v = JSON_MODIFY(@v, '$.prevRunId', JSON_VALUE(@v, '$.lastRunId'));
        SET @v = JSON_MODIFY(@v, '$.lastSentUtc', @NowIso);
        SET @v = JSON_MODIFY(@v, '$.lastEdge', @Edge);
        SET @v = JSON_MODIFY(@v, '$.lastRunId', @RunId);
        SET @v = JSON_MODIFY(@v, '$.claimId', @ClaimId);
        SET @v = JSON_MODIFY(@v, '$.pending', CAST(1 AS bit));
        SET @v = JSON_MODIFY(@v, '$.claimedUtc', @NowIso);
        -- N1: the owed edge this claim clears is kept (claimOwed) until the claim is confirmed, released or recovered
        SET @v = JSON_MODIFY(@v, '$.claimOwed', JSON_QUERY(@v, '$.owed'));
        SET @v = JSON_MODIFY(@v, '$.owed', NULL);
        SET @ok = 1;
    END
    IF @ok = 1 OR @v <> ISNULL(@cur, N'')
    BEGIN
        IF @has = 0 INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'HeartbeatEdge', @v, NULL, N'heartbeat');
        ELSE UPDATE cfg.InstallState SET Value = @v, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'heartbeat' WHERE Name = N'HeartbeatEdge';
    END
    COMMIT;
    SELECT @ok AS Claimed, @dup AS Duplicate, CASE WHEN @ok = 1 THEN @pre ELSE @v END AS Previous;
END
'@
}

function Get-SIHeartbeatEdgeConfirmSql {
    <# Invardia answered 2xx: the claim @ClaimId is no longer pending (only while the row still holds it). ONE row: Updated. #>
    @'
SET NOCOUNT ON;
DECLARE @n int = 0;
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    UPDATE cfg.InstallState
       SET Value = JSON_MODIFY(JSON_MODIFY(JSON_MODIFY(Value, '$.pending', NULL), '$.claimedUtc', NULL), '$.claimOwed', NULL), UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'heartbeat'
     WHERE Name = N'HeartbeatEdge' AND ISJSON(Value) = 1 AND JSON_VALUE(Value, '$.claimId') = @ClaimId;
    SET @n = @@ROWCOUNT;
END
SELECT @n AS Updated;
'@
}

function Get-SIHeartbeatEdgeReleaseSql {
    <# A send without 2xx gives the claim back: lastSentUtc / lastEdge / lastRunId = the edge before (prev*), not pending, only
       while the row still holds THIS claim (@ClaimId). The owed edge is set from @Owed (JSON or NULL). ONE row: Updated. #>
    @'
SET NOCOUNT ON;
DECLARE @n int = 0;
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    UPDATE cfg.InstallState
       SET Value = JSON_MODIFY(JSON_MODIFY(JSON_MODIFY(JSON_MODIFY(JSON_MODIFY(JSON_MODIFY(JSON_MODIFY(JSON_MODIFY(Value,
                       '$.lastSentUtc', JSON_VALUE(Value, '$.prevSentUtc')),
                       '$.lastEdge', JSON_VALUE(Value, '$.prevEdge')),
                       '$.lastRunId', JSON_VALUE(Value, '$.prevRunId')),
                       '$.claimId', NULL),
                       '$.pending', NULL),
                       '$.claimedUtc', NULL),
                       '$.claimOwed', NULL),
                       '$.owed', JSON_QUERY(@Owed)),
           UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'heartbeat'
     WHERE Name = N'HeartbeatEdge' AND ISJSON(Value) = 1 AND JSON_VALUE(Value, '$.claimId') = @ClaimId;
    SET @n = @@ROWCOUNT;
END
SELECT @n AS Updated;
'@
}

function Get-SIHeartbeatEdgeWriteSql {
    <# Write the row (@Value) only while it is still @Previous -- under UPDLOCK / HOLDLOCK, as the claim: no row and @Previous
       NULL = inserted (two writers cannot both insert). ONE row: Updated (1 / 0). #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.InstallState') IS NULL
    SELECT CAST(0 AS int) AS Updated;
ELSE
BEGIN
    SET XACT_ABORT ON;
    BEGIN TRAN;
    DECLARE @cur NVARCHAR(MAX) = NULL, @has int = 0, @n int = 0;
    SELECT @cur = Value, @has = 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'HeartbeatEdge';
    IF @has = 0 AND @Previous IS NULL
    BEGIN
        INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'HeartbeatEdge', @Value, NULL, N'heartbeat');
        SET @n = 1;
    END
    ELSE IF @has = 1 AND @cur = @Previous
    BEGIN
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'heartbeat' WHERE Name = N'HeartbeatEdge';
        SET @n = 1;
    END
    COMMIT;
    SELECT @n AS Updated;
END
'@
}

function Get-SIHeartbeatEdgeReadSql {
    <# The row's value (ONE row: Value; none = no row). #>
    "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'HeartbeatEdge';"
}

function Get-SIHeartbeatEdgeRowValue {
    <# PURE. Column -Name of the first row of a database answer -- the Pro store's shape (an array of hashtables), rows one by
       one, a DataRow, an object -- or $null. #>
    param($Answer, [string]$Name)
    foreach ($x in @($Answer)) {
        foreach ($y in @($x)) {
            if ($null -eq $y -or $y -is [DBNull]) { continue }
            $v = $null
            if ($y -is [System.Data.DataRow]) { $v = $y[$Name] }
            elseif ($y -is [System.Collections.IDictionary]) { $v = $y[$Name] }
            elseif ($y.PSObject.Properties[$Name]) { $v = $y.$Name }
            return $(if ($v -is [DBNull]) { $null } else { $v })
        }
    }
    $null
}

function Request-SIHeartbeatEdge {
    <#
        The edge execution asks before it sends -Edge (an owed edge sent by a tick too). Returns @{ Send (bool); ClaimId;
        Previous; PreviousOwed; Owed; Action; Line }. A claim clears the owed edge (the heartbeat it sends carries the run's
        state); a send without 2xx puts it back (Complete-SIHeartbeatEdge -Owed). Held back: run-start dropped, the same edge of
        the same run dropped (one edge), run-end / findings-stored written as the owed edge -- a write that loses its check
        (the row changed) is tried once more from a new claim, then said in Line. No database, a claim that fails = Send $true
        and no claim (as before the cap).
    #>
    param([scriptblock]$Invoke, [Parameter(Mandatory)][string]$Edge, [Parameter(Mandatory)][datetime]$NowUtc, [AllowEmptyString()][string]$RunId = '')
    $res = { param($s, $c, $p, $l, $a, $o) [pscustomobject]@{ Send = [bool]$s; ClaimId = [string]$c; Previous = $p; PreviousOwed = $(if ($null -ne $p) { (ConvertFrom-SIHeartbeatEdgeRecord ([string]$p)).owed } else { $null }); Owed = $o; Action = [string]$a; Line = [string]$l } }
    if (-not $Invoke) { return (& $res $true '' $null '' 'send' $null) }
    $RunId = ConvertTo-SIHeartbeatEdgeRunId $RunId
    $now = $NowUtc.ToUniversalTime(); $c = $script:SIHeartbeatEdgeCap
    $lastWhy = ''
    for ($round = 1; $round -le 2; $round++) {
        try {
            $cid = [guid]::NewGuid().ToString('N')
            $p = [ordered]@{ CapMinutes = [int]$c.CapMinutes; PendingMinutes = [int]$c.PendingMinutes; FutureMinutes = [int]$c.FutureMinutes; NowUtc = $now
                             NowIso = (ConvertTo-SIHeartbeatEdgeIso $now); Edge = $Edge; RunId = $RunId; ClaimId = $cid }
            $ans = & $Invoke (Get-SIHeartbeatEdgeClaimSql) $p 'reader'
            $ok = Get-SIHeartbeatEdgeRowValue $ans 'Claimed'
            $prev = Get-SIHeartbeatEdgeRowValue $ans 'Previous'
            if ($null -eq $ok -or [int]$ok -eq 1) { return (& $res $true $(if ($null -ne $ok) { $cid } else { '' }) $prev '' 'send' $null) }
            $rec = ConvertFrom-SIHeartbeatEdgeRecord ([string]$prev)
            $d = Get-SIHeartbeatEdgeDecision -Record $rec -Edge $Edge -NowUtc $now -RunId $RunId
            $dupSql = Get-SIHeartbeatEdgeRowValue $ans 'Duplicate'
            if (($null -ne $dupSql -and [int]$dupSql -eq 1) -or $d.Action -eq 'dup') {
                return (& $res $false '' $prev ('the {0} heartbeat of run {1} is not sent: it went already (one edge)' -f $Edge, $RunId) 'dup' $null)
            }
            if ($d.Action -eq 'send') { return (& $res $true '' $prev '' 'send' $null) }   # the SQL and this clock disagree: one too many beats none
            $line = 'the {0} heartbeat is not sent now: {1}' -f $Edge, $d.Why
            if ($d.Action -eq 'drop') { return (& $res $false '' $prev $line 'drop' $null) }
            if ($rec.owed -and $d.Owed -and $rec.owed.edge -eq $d.Owed.edge -and $rec.owed.runId -eq $d.Owed.runId) { return (& $res $false '' $prev $line 'owe' $rec.owed) }
            $rec.owed = $d.Owed
            $w = & $Invoke (Get-SIHeartbeatEdgeWriteSql) ([ordered]@{ Value = (ConvertTo-SIHeartbeatEdgeRecordJson -Record $rec); Previous = $(if ($null -ne $prev) { [string]$prev } else { $null }) }) 'reader'
            $u = Get-SIHeartbeatEdgeRowValue $w 'Updated'
            if ($null -eq $u -or [int]$u -eq 1) { return (& $res $false '' $prev $line 'owe' $d.Owed) }
            $lastWhy = $line
        } catch { return (& $res $true '' $null '' 'send' $null) }
    }
    & $res $false '' $null ('{0} -- the owed edge could not be recorded (the row changed twice); the regular heartbeat carries the run''s state' -f $lastWhy) 'owe-lost' $null
}

function Get-SIHeartbeatEdgeOwedBack {
    <# PURE. The owed edge to keep after an edge send that did NOT land: a run-end / findings-stored that FAILED (-Status
       failed / error) is owed itself, due at once (never lost silently) -- an owed run-end is never replaced by a
       findings-stored; run-start, or a send that was skipped (telemetry off, no install key), keeps what was owed before. #>
    param([Parameter(Mandatory)][string]$Edge, [AllowEmptyString()][string]$RunId = '', [AllowEmptyString()][string]$Status = '', $PreviousOwed,
          [Parameter(Mandatory)][datetime]$NowUtc)
    if ($Edge -eq 'run-start' -or $Status -notin @('failed', 'error')) { return $PreviousOwed }
    if ($PreviousOwed -and $PreviousOwed.edge -eq 'run-end' -and $Edge -ne 'run-end') { return $PreviousOwed }
    $now = $NowUtc.ToUniversalTime()
    [pscustomobject][ordered]@{ edge = $Edge; runId = $RunId; notBeforeUtc = $now; raisedUtc = $now }
}

function Complete-SIHeartbeatEdge {
    <# After the send: 2xx = the claim is confirmed (no longer pending); otherwise it is given back (and the owed edge -Owed
       kept). Never throws. #>
    param([scriptblock]$Invoke, [AllowEmptyString()][string]$ClaimId = '', [bool]$Sent, $Owed)
    if (-not $Invoke -or -not "$ClaimId".Trim()) { return }
    try {
        if ($Sent) { $null = & $Invoke (Get-SIHeartbeatEdgeConfirmSql) ([ordered]@{ ClaimId = $ClaimId }) 'reader'; return }
        $null = & $Invoke (Get-SIHeartbeatEdgeReleaseSql) ([ordered]@{ ClaimId = $ClaimId; Owed = (ConvertTo-SIHeartbeatEdgeOwedJson $Owed) }) 'reader'
    } catch { }
}

function Read-SIHeartbeatEdgeRecord {
    <# The row as a record AS IT COUNTS at -NowUtc (a lost pending claim recovered: its edge owed again,
       Get-SIHeartbeatEdgeRecovered), and its raw value (for the conditional write). $null when there is no database or the
       read fails. #>
    param([scriptblock]$Invoke, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not $Invoke) { return $null }
    try {
        $v = Get-SIHeartbeatEdgeRowValue (& $Invoke (Get-SIHeartbeatEdgeReadSql) ([ordered]@{}) 'reader') 'Value'
        if ($null -eq $v) { return $null }
        [pscustomobject]@{ Raw = [string]$v; Record = (Get-SIHeartbeatEdgeRecovered -Record (ConvertFrom-SIHeartbeatEdgeRecord ([string]$v)) -NowUtc $NowUtc) }
    } catch { $null }
}

function Clear-SIHeartbeatEdgeOwed {
    <# The owed edge cleared (lastRunId and the rest kept), only while the row is still -Raw. Never throws; $true when written. #>
    param([scriptblock]$Invoke, [Parameter(Mandatory)]$Read)
    if (-not $Invoke -or -not $Read) { return $false }
    try {
        $rec = $Read.Record; $rec.owed = $null
        $u = Get-SIHeartbeatEdgeRowValue (& $Invoke (Get-SIHeartbeatEdgeWriteSql) ([ordered]@{ Value = (ConvertTo-SIHeartbeatEdgeRecordJson -Record $rec); Previous = [string]$Read.Raw }) 'reader') 'Updated'
        ($null -eq $u -or [int]$u -eq 1)
    } catch { $false }
}
