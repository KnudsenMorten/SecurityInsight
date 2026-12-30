#Requires -Version 5.1
<#
    SecurityInsight -- A FULL RUN THAT INVARDIA SUPPORT ORDERS (3.1.129).

    Support can ask for one full run without a session in the install's database (framework RUN-NOW-1). The order comes at the top level
    of the answers the heartbeat job reads every 15 minutes anyway (SI-UpdateNowSignal.ps1), beside "update now":

        runNow: { id, runType: "full", orderedBy, orderedAt, expiresAt, orderB64, signature, keyId }

    ONLY THE SIGNED BYTES COUNT: orderB64 is checked as an update manifest is (RS256, a key this release trusts) and read from there --
    exactly the fields of schema invardia.run-now/1, for this product and this installation, a full run, at most 24 hours. The
    readable fields beside it are never used.

    The install stays in charge of its own runs:
      * the order becomes ONE row in the install's own queue (cfg.PipelineQueue), as "Run now" does; the pipeline runner starts
        it under its own rules -- never beside a run, never beside an update;
      * each id is taken once: the row cfg.InstallState 'RunOrder' and the queue row are written in the same transaction, and an
        order that is not newer than the last one is not taken again;
      * a full run that waits already serves the order: no second one is queued;
      * an order whose time ends before the run started is refused, and its own waiting row is taken out of the queue;
      * nothing is taken where the customer's support level is None;
      * it never waits behind a run that is going, an update that is being installed or a hold on new runs: it is refused, with the reason.
    AN ORDER THAT DOES NOT COUNT (changed, for another installation or product, ended ...) starts nothing and is answered 'refused' once
    too: its id is remembered in cfg.InstallState 'RunOrderRefused'. The id beside the signed bytes serves only as the address of that answer.
      * what became of it is answered once per order: POST /api/updates/securityinsight/run-now/<id> { result: started | refused, why }.
        An answer that did not arrive is sent again on the next tick.
    'RunOrder' = { id, state: waiting | started | refused, why, atUtc, orderedBy, orderedAt, expiresAt, queueId, own, reported }.

    Needs the queue (the Pro database); an install without it refuses the order in plain words. NEVER THROWS where the job
    calls it (Invoke-SIRunOrderCheck). PowerShell 5.1 and 7. No PowerShell modules.
#>

if (-not (Get-Command -Name Test-SIInvardiaManifestSignature -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-InvardiaUpdate.ps1')) }

# 503 / 429 + Retry-After on every call to Invardia's update API: the one rule
if (-not (Get-Command -Name Invoke-SIInvardiaRetry -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-InvardiaRetry.ps1')) }
$script:SIRunOrder = @{ MaxHours = 24; FutureMinutes = 15; StaleMinutes = 15; IdPattern = '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\z'; Schema = 'invardia.run-now/1'; Product = 'securityinsight'
                        Fields = @('environmentId', 'expiresAt', 'id', 'orderedAt', 'orderedBy', 'product', 'runType', 'schema') }

function ConvertTo-SIRunOrderTime {
    <# PURE. An ISO time (text or [datetime]) -> UTC [datetime], or $null. #>
    param($Value)
    if ($null -eq $Value -or -not "$Value".Trim()) { return $null }
    try {
        if ($Value -is [datetime]) { if ($Value.Kind -eq 'Unspecified') { [datetime]::SpecifyKind($Value, 'Utc') } else { $Value.ToUniversalTime() } }
        else { [datetime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) }
    } catch { $null }
}

function Get-SIRunOrderOffered {
    <# PURE. The runNow object of one answer of Invardia (JSON text or an object), or $null: nothing is ordered. Not checked yet. #>
    param($Body)
    try {
        $o = if ($Body -is [string]) { if (-not "$Body".Trim()) { return $null }; ("$Body".TrimStart([char]0xFEFF) | ConvertFrom-Json -ErrorAction Stop) } else { $Body }
        if ($null -eq $o -or $o -isnot [System.Management.Automation.PSCustomObject] -or -not $o.PSObject.Properties['runNow']) { return $null }
        if ($o.runNow -is [System.Management.Automation.PSCustomObject]) { $o.runNow } else { $null }
    } catch { $null }
}

function ConvertFrom-SIRunOrder {
    <#
        PURE. The offered order (-Offered: Get-SIRunOrderOffered) -> @{ Ok; Reason; Id; OrderedBy; OrderedAt; ExpiresAt (UTC) }, read from
        its signed bytes only. -EnvironmentId: this installation's own id at Invardia ('' = not known: no order is taken). Never throws.
    #>
    param($Offered, [AllowNull()][object[]]$TrustedKeys, [AllowNull()][AllowEmptyString()][string]$EnvironmentId)
    # (AnswerId: where the refusal is answered -- the signed id when the signature counts, else the one beside it; never used for anything else)
    $answer = [pscustomobject]@{ Id = '' }
    $no = { param($w) [pscustomobject]@{ Ok = $false; Reason = [string]$w; Id = ''; AnswerId = [string]$answer.Id; OrderedBy = ''; OrderedAt = $null; ExpiresAt = $null } }
    try {
        $v = { param($n) if ($Offered.PSObject.Properties[$n]) { [string]$Offered.$n } else { '' } }
        if ((& $v 'id') -cmatch $script:SIRunOrder.IdPattern) { $answer.Id = (& $v 'id') }
        $s = Test-SIInvardiaManifestSignature -ManifestB64 (& $v 'orderB64') -Signature (& $v 'signature') -KeyId (& $v 'keyId') -TrustedKeys $TrustedKeys
        if (-not $s.Ok) { return (& $no ('its signature does not count: ' + $s.Reason)) }
        $m = $s.Manifest
        $answer.Id = if ($m.PSObject.Properties['id'] -and [string]$m.id -cmatch $script:SIRunOrder.IdPattern) { [string]$m.id } else { '' }
        $names = [string[]]@($m.PSObject.Properties | ForEach-Object { [string]$_.Name }); [Array]::Sort($names, [StringComparer]::Ordinal)
        if (($names -join ',') -cne ($script:SIRunOrder.Fields -join ',')) { return (& $no 'its fields are not the agreed ones') }
        if ([string]$m.schema -cne $script:SIRunOrder.Schema) { return (& $no 'it has another form') }
        if ([string]$m.product -cne $script:SIRunOrder.Product) { return (& $no 'it is for another product') }
        if ([string]$m.runType -cne 'full') { return (& $no 'it is not for a full run') }
        # (its own id could not be read, or is not known yet: nothing is wrong with the order -- no answer, the next look takes it)
        if (-not "$EnvironmentId".Trim()) { $answer.Id = ''; return (& $no 'this installation does not know its own id at Invardia yet') }
        if (-not [string]::Equals([string]$m.environmentId, "$EnvironmentId".Trim(), [StringComparison]::OrdinalIgnoreCase)) { return (& $no 'it is for another installation') }
        if ([string]$m.id -cnotmatch $script:SIRunOrder.IdPattern) { return (& $no 'its id cannot be read') }
        $at = ConvertTo-SIRunOrderTime $m.orderedAt; $until = ConvertTo-SIRunOrderTime $m.expiresAt
        if ($null -eq $at -or $null -eq $until -or $until -le $at -or ($until - $at).TotalHours -gt $script:SIRunOrder.MaxHours) { return (& $no 'its times are not the agreed ones') }
        $by = ([string]$m.orderedBy -replace '[^\p{L}\p{N} .()_-]+', ' ').Trim(); if ($by.Length -gt 80) { $by = $by.Substring(0, 80).Trim() }
        [pscustomobject]@{ Ok = $true; Reason = ''; Id = [string]$m.id; AnswerId = [string]$m.id; OrderedBy = $by; OrderedAt = $at; ExpiresAt = $until }
    } catch { & $no $_.Exception.Message }
}

function Get-SIRunOrderSql {
    <#
        PURE. ONE batch, one transaction: takes a new order (@Id '' = none came), looks how the last one goes, and answers ONE row
        (@Hold: why new runs are held here, '' = they are not; @StaleMinutes: a run or an update without a sign of life for so long does not go):
        Changed (1 = say it), Id, State, Why, Reported (1 = its answer has arrived). Its three steps: 1. a new order is noted as waiting, or refused;
        2. a waiting order without a queue row gets one (or the full run that waits already); 3. the queue row says what became
        of it. The runner alone starts it.
    #>
    @'
SET NOCOUNT ON; SET XACT_ABORT ON;
IF OBJECT_ID(N'cfg.InstallState') IS NULL BEGIN SELECT 0 AS Changed, N'' AS Id, N'' AS State, N'' AS Why, 0 AS Reported; RETURN; END
DECLARE @now datetime2(0) = SYSUTCDATETIME(), @cur nvarchar(max), @changed bit = 0, @rep bit = 0;
DECLARE @oid nvarchar(64), @st nvarchar(16), @why nvarchar(200), @at datetime2(0), @until datetime2(0), @q bigint, @own bit, @by nvarchar(80), @none bit = 0;
BEGIN TRAN;
SELECT @cur = Value FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'RunOrder';
IF ISJSON(@cur) = 1
    SELECT @oid = JSON_VALUE(@cur, '$.id'), @st = JSON_VALUE(@cur, '$.state'), @why = JSON_VALUE(@cur, '$.why'), @by = JSON_VALUE(@cur, '$.orderedBy'),
           @at = TRY_CONVERT(datetime2(0), JSON_VALUE(@cur, '$.orderedAt'), 126), @until = TRY_CONVERT(datetime2(0), JSON_VALUE(@cur, '$.expiresAt'), 126),
           @q = TRY_CONVERT(bigint, JSON_VALUE(@cur, '$.queueId')), @own = CASE WHEN JSON_VALUE(@cur, '$.own') = 'true' THEN 1 ELSE 0 END,
           @rep = CASE WHEN JSON_VALUE(@cur, '$.reported') = 'true' THEN 1 ELSE 0 END;

IF EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'SupportConsentPortal' AND ISJSON(Value) = 1 AND JSON_VALUE(Value, '$.level') = N'none') SET @none = 1;

-- what stands in its way now: a hold on new runs, an update that is being installed, a run that is going. @going = since when that run goes
DECLARE @way nvarchar(200) = NULLIF(LEFT(@Hold, 200), N''), @going datetime2(0) = NULL, @goingId nvarchar(64) = NULL;
IF @way IS NULL AND OBJECT_ID(N'cfg.PipelineLock') IS NOT NULL AND EXISTS (SELECT 1 FROM cfg.PipelineLock WHERE LockId = N'install' AND Holder LIKE N'caj-si-updater%' AND HeartbeatUtc > DATEADD(minute, -@StaleMinutes, @now))
    SET @way = N'an update is being installed';
IF @way IS NULL AND OBJECT_ID(N'cfg.FlowRun') IS NOT NULL
BEGIN
    SELECT TOP (1) @going = StartedUtc, @goingId = FlowRunId FROM cfg.FlowRun WHERE EndedUtc IS NULL AND State NOT IN (N'Succeeded', N'Failed', N'Stopped', N'Cancelled')
       AND COALESCE(HeartbeatUtc, StartedUtc) > DATEADD(minute, -@StaleMinutes, @now) ORDER BY StartedUtc;
    IF @going IS NOT NULL SET @way = N'a run is going';
END

-- 1. a new order: only one that is newer than the last, and only when the last one has ended and its answer has arrived (or a day has passed since)
IF @Id <> N'' AND ISNULL(@oid, N'') <> @Id AND (@oid IS NULL OR (@st <> N'waiting' AND (@rep = 1 OR @until < DATEADD(day, -1, @now)))) AND (@at IS NULL OR CONVERT(datetime2(0), @OrderedAt, 126) > @at)
BEGIN
    SELECT @oid = @Id, @st = N'waiting', @why = N'', @by = @OrderedBy, @at = CONVERT(datetime2(0), @OrderedAt, 126), @until = CONVERT(datetime2(0), @ExpiresAt, 126), @q = NULL, @own = 0, @rep = 0, @changed = 1;
    IF OBJECT_ID(N'cfg.PipelineQueue') IS NULL SELECT @st = N'refused', @why = N'this installation has no queue for its runs';
    ELSE IF @none = 1 SELECT @st = N'refused', @why = N'the support level of this installation is None';
    ELSE IF @at > DATEADD(minute, @FutureMinutes, @now) SELECT @st = N'refused', @why = N'the order is dated in the future', @at = @now;   -- (its own date would keep every later order away)
    ELSE IF @until <= @now SELECT @st = N'refused', @why = N'its time had ended before this installation read it';
    ELSE IF @way IS NOT NULL SELECT @st = N'refused', @why = @way;
END

IF @st = N'waiting' AND OBJECT_ID(N'cfg.PipelineQueue') IS NOT NULL
BEGIN
    -- 2. its row in the queue
    IF @q IS NULL
    BEGIN
        IF @until <= @now SELECT @st = N'refused', @why = N'its time had ended before this installation read it', @changed = 1;
        ELSE
        BEGIN
            SELECT TOP (1) @q = Id FROM cfg.PipelineQueue WITH (UPDLOCK, HOLDLOCK) WHERE PipelineId = N'daily' AND Scope = N'pipeline' AND Target = N'' AND State = N'Queued' ORDER BY Id;
            IF @q IS NULL
            BEGIN
                INSERT cfg.PipelineQueue (PipelineId, Scope, Target, Trg, RequestedBy, Note)
                VALUES (N'daily', N'pipeline', N'', N'manual', CASE WHEN @by <> N'' THEN @by ELSE N'Invardia support' END, N'ordered through Invardia, ' + @oid);
                SELECT @q = CONVERT(bigint, SCOPE_IDENTITY()), @own = 1;
            END
            SELECT @why = N'it waits in the queue; it starts when nothing else runs', @changed = 1;
        END
    END
    ELSE
    BEGIN
        -- 3. what became of it
        DECLARE @qs nvarchar(16) = NULL, @run nvarchar(64);
        SELECT @qs = State, @run = FlowRunId FROM cfg.PipelineQueue WITH (UPDLOCK, HOLDLOCK) WHERE Id = @q;
        IF @qs IN (N'Running', N'Done') AND @run IS NOT NULL SELECT @st = N'started', @why = N'run ' + @run, @changed = 1;
        ELSE IF @qs IS NULL OR @qs <> N'Queued' SELECT @st = N'refused', @why = N'it was taken out of the queue before it started', @changed = 1;
        ELSE IF @until <= @now OR @none = 1
        BEGIN
            -- a row of its own goes; a run somebody else asked for stays
            IF @own = 1 UPDATE cfg.PipelineQueue SET State = N'Cancelled', CancelledBy = N'Invardia support (the order ended)', EndedUtc = @now WHERE Id = @q AND State = N'Queued';
            SELECT @st = N'refused', @why = CASE WHEN @none = 1 THEN N'the support level of this installation is None' ELSE N'it could not start before its time ended' END, @changed = 1;
        END
        -- something else came first while it waited: refused, never behind it (a run that started a moment ago may be its own, not noted yet)
        ELSE IF @way IS NOT NULL AND (@going IS NULL OR @going < DATEADD(minute, -5, @now))
        BEGIN
            IF @own = 1 UPDATE cfg.PipelineQueue SET State = N'Cancelled', CancelledBy = N'Invardia support (the order ended)', EndedUtc = @now WHERE Id = @q AND State = N'Queued';
            SELECT @st = N'refused', @why = @way, @changed = 1;
        END
    END
END

IF @changed = 1
BEGIN
    DECLARE @v nvarchar(max) = (SELECT @oid AS id, @st AS state, @why AS why, CONVERT(nvarchar(19), @now, 126) + N'Z' AS atUtc, @by AS orderedBy, CONVERT(nvarchar(19), @at, 126) AS orderedAt,
                                       CONVERT(nvarchar(19), @until, 126) AS expiresAt, @q AS queueId, @own AS own, @rep AS reported FOR JSON PATH, WITHOUT_ARRAY_WRAPPER);
    UPDATE cfg.InstallState SET Value = @v, UpdatedAt = @now, UpdatedBy = N'heartbeat' WHERE Name = N'RunOrder';
    IF @@ROWCOUNT = 0 INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'RunOrder', @v, NULL, N'heartbeat');
END
COMMIT;
SELECT CONVERT(int, @changed) AS Changed, ISNULL(@oid, N'') AS Id, ISNULL(@st, N'') AS State, ISNULL(@why, N'') AS Why, CONVERT(int, @rep) AS Reported, ISNULL(CONVERT(nvarchar(19), @at, 126), N'') AS OrderedAt;
'@
}

function Get-SIRunOrderReportedSql {
    <# PURE. The answer about order @Id has arrived at Invardia. #>
    "UPDATE cfg.InstallState SET Value = JSON_MODIFY(Value, '$.reported', CONVERT(bit, 1)), UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'heartbeat' WHERE Name = N'RunOrder' AND ISJSON(Value) = 1 AND JSON_VALUE(Value, '$.id') = @Id;"
}

function Get-SIRunOrderRefusedSql {
    <# PURE. The order that did not count and was answered: -Read = its id (column Value, '' none), else @Id is remembered. #>
    param([switch]$Read)
    if ($Read) { return "IF OBJECT_ID(N'cfg.InstallState') IS NULL SELECT N'' ELSE SELECT ISNULL((SELECT Value FROM cfg.InstallState WHERE Name = N'RunOrderRefused'), N'');" }
    @'
SET NOCOUNT ON; SET XACT_ABORT ON;
BEGIN TRAN;
UPDATE cfg.InstallState WITH (UPDLOCK, HOLDLOCK) SET Value = @Id, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'heartbeat' WHERE Name = N'RunOrderRefused';
IF @@ROWCOUNT = 0 INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'RunOrderRefused', @Id, N'heartbeat');
COMMIT;
'@
}

function Get-SIRunOrderHold {
    <# Why new runs are held at this installation now, in words without a name ('' = they are not, or it could not be read: the pipeline
       runner asks the same before it starts anything). Reads only. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try {
        if (-not (Get-Command -Name Read-SIForceUpdateHold -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-ForceUpdate.ps1')) }
        if ([bool](Read-SIForceUpdateHold -Invoke $Invoke).Held) { return 'new runs are held until an update is installed' }
    } catch { }
    try {
        if (-not (Get-Command -Name Get-SISignedRequestHold -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-SignedRequests.ps1')) }
        if ([string](Get-SISignedRequestHold -Invoke $Invoke).Hold) { return 'new runs are held until a change made here is confirmed' }
    } catch { }
    ''
}

function Send-SIRunOrderRefusal {
    <# An order that is not taken at all (-Id: ConvertFrom-SIRunOrder's AnswerId) is answered 'refused' once: remembered when the answer has
       arrived, sent again on the next look until then. Returns $true when it was answered now. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, $Context, [AllowEmptyString()][string]$Id, [string]$Why, [scriptblock]$Http)
    try {
        if ($Id -cnotmatch $script:SIRunOrder.IdPattern -or -not (Test-SIRunOrderMayAnswer -Context $Context)) { return $false }
        if ([string](& $Invoke (Get-SIRunOrderRefusedSql -Read) @{} 'scalar') -ceq $Id) { return $false }
        if (-not (Send-SIRunOrderAnswer -Context $Context -Id $Id -Result 'refused' -Why $Why -Http $Http)) { return $false }
        $null = & $Invoke (Get-SIRunOrderRefusedSql) @{ Id = $Id } 'nonquery'
        $true
    } catch { $false }
}

function Send-SIRunOrderAnswer {
    <# What became of the order, to Invardia (the install key as for the head call). $true = it has it: stored now or before (409), or it does not know
       the order (404, 410). Anything else is sent again on the next tick. Never throws. #>
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)][ValidateSet('started', 'refused')][string]$Result, [AllowEmptyString()][string]$Why, [scriptblock]$Http, [scriptblock]$Sleep)
    try {
        $origin = 'https://invardia.com'; if ([string]$Context.Endpoint -match '^(https://[^/\s?#]+)') { $origin = $Matches[1] }
        $uri = '{0}/api/updates/{1}/run-now/{2}' -f $origin, $script:SIRunOrder.Product, $Id
        if ($Why.Length -gt 300) { $Why = $Why.Substring(0, 300) }
        $body = [ordered]@{ result = $Result; why = $Why } | ConvertTo-Json -Compress
        if (-not $Http) {
            if (Get-Module -Name Pester) { return $false }
            $Http = { param($Uri, $InstallKey, $Body) Invoke-SIUpdateNowHttp -Method 'POST' -Uri $Uri -Headers ([ordered]@{ 'X-Invardia-Install-Key' = $InstallKey }) -Body $Body }
        }
        $a = Invoke-SIInvardiaRetry -Call { & $Http $uri ([string]$Context.AccessCode) $body } -Sleep $Sleep -MaxAttempts 1   # (asked once: the next tick sends it again, and this job never waits)
        ([int]$a.Status -ge 200 -and [int]$a.Status -lt 300) -or [int]$a.Status -in @(404, 409, 410)
    } catch { $false }
}

function Test-SIRunOrderMayAnswer {
    <# PURE. An answer goes out as the update question does: only from an install with its own key that is connected to Invardia. #>
    param($Context)
    if (-not $Context -or [string]$Context.Mode -ne 'identified' -or -not "$($Context.AccessCode)".Trim()) { return $false }
    if ($Context.PSObject.Properties['Connected'] -and -not [bool]$Context.Connected) { return $false }
    $true
}

function Invoke-SIRunOrderCheck {
    <#
        One look, on every tick of the heartbeat job. -Offered: the runNow object of this tick's answer ($null = none; an order that waits,
        or whose answer has not arrived, is looked at all the same). -Invoke: the Pro database { param($Sql, $Params, $Mode) }.
        -Context: Get-SITelemetryContext. Seams (tests): -TrustedKeys, -EnvironmentId, -Http { param($Uri, $InstallKey, $Body) } -> @{ Status }.
        Returns @{ Changed; Id; State; Why; Reported; Line } (Line '' = say nothing). NEVER throws: a look that fails changes nothing,
        the next tick looks again.
    #>
    param([scriptblock]$Invoke, $Offered, $Context, [object[]]$TrustedKeys, [AllowNull()][string]$EnvironmentId, [scriptblock]$Http)
    $out = { param($c, $i, $s, $w, $r, $l) [pscustomobject]@{ Changed = [bool]$c; Id = [string]$i; State = [string]$s; Why = [string]$w; Reported = [bool]$r; Line = [string]$l } }
    if (-not $Invoke) { return (& $out $false '' '' '' $false $(if ($Offered) { 'run order: Invardia orders a full run, but the database could not be opened -- the next look tries again' } else { '' })) }
    try {
        $order = $null; $note = ''
        if ($Offered) {
            if (-not $PSBoundParameters.ContainsKey('TrustedKeys')) { $TrustedKeys = @((Get-SIInvardiaTrustedKeys).Keys) }
            if (-not $PSBoundParameters.ContainsKey('EnvironmentId')) { $es = Read-SIInvardiaEnvironmentState -Invoke $Invoke; $EnvironmentId = if ($es) { [string]$es.Id } else { '' } }
            $order = ConvertFrom-SIRunOrder -Offered $Offered -TrustedKeys $TrustedKeys -EnvironmentId $EnvironmentId
            if (-not $order.Ok) { $note = 'run order: an order that came with Invardia''s answer is not taken -- {0}' -f $order.Reason
                $null = Send-SIRunOrderRefusal -Invoke $Invoke -Context $Context -Id $order.AnswerId -Why $order.Reason -Http $Http; $order = $null }
        }
        $t = { param($d) if ($d) { ([datetime]$d).ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) } else { '' } }
        $p = [ordered]@{ Id = $(if ($order) { [string]$order.Id } else { '' }); OrderedBy = $(if ($order) { [string]$order.OrderedBy } else { '' })
                         OrderedAt = (& $t $(if ($order) { $order.OrderedAt })); ExpiresAt = (& $t $(if ($order) { $order.ExpiresAt })); FutureMinutes = [int]$script:SIRunOrder.FutureMinutes
                         StaleMinutes = [int]$script:SIRunOrder.StaleMinutes; Hold = $(if ($order) { [string](Get-SIRunOrderHold -Invoke $Invoke) } else { '' }) }
        $row = @(& $Invoke (Get-SIRunOrderSql) $p 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })[0]
        if ($null -eq $row) { return (& $out $false '' '' '' $false $note) }
        $g = { param($n) if ($row -is [System.Collections.IDictionary]) { $row[$n] } else { $row.$n } }
        $changed = [int](& $g 'Changed') -eq 1; $id = [string](& $g 'Id'); $st = [string](& $g 'State'); $why = [string](& $g 'Why'); $rep = [int](& $g 'Reported') -eq 1
        if ($id -and $st -in @('started', 'refused') -and -not $rep -and (Test-SIRunOrderMayAnswer -Context $Context)) {
            if (Send-SIRunOrderAnswer -Context $Context -Id $id -Result $st -Why $why -Http $Http) { $null = & $Invoke (Get-SIRunOrderReportedSql) @{ Id = $id } 'nonquery'; $rep = $true }
        }
        if ($order -and $order.Id -cne $id) { $note = 'run order: the order {0} that came with Invardia''s answer is not taken now -- the one before it ({1}) still waits, has no answer at Invardia yet, or is newer' -f $order.Id, $id
            # the one before it has ended and is answered, and this one was not ordered after it: it is never taken. One ordered later
            # waits: the look that delivers the answer about the one before it does not take it yet, the next one does
            $at = [string](& $g 'OrderedAt')
            if ($rep -and $st -in @('started', 'refused') -and $at -and [string]::CompareOrdinal([string]$p.OrderedAt, $at) -le 0) { $null = Send-SIRunOrderRefusal -Invoke $Invoke -Context $Context -Id $order.Id -Why 'a newer order was taken already' -Http $Http } }
        & $out $changed $id $st $why $rep $(if ($changed) { 'run order: the full run ordered through Invardia ({0}) is {1}{2}' -f $id, $st, $(if ($why) { " -- $why" } else { '' }) } else { $note })
    } catch { & $out $false '' '' '' $false ('run order: not looked at this time ({0}) -- the next look tries again' -f $_.Exception.Message) }
}
