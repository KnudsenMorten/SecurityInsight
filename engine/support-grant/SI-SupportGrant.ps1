#Requires -Version 5.1
<#
    SECURITYINSIGHT PRO -- THE SUPPORT GRANT JOB caj-si-support-grant (#1021; framework DOCS/REQUIREMENTS.md SECAUDIT-1a, 4a,
    4b). The Invardia Support session puts ONE message on the queue si-support-requests of the install's own storage account,
    and THE QUEUE STARTS THE JOB (#1154, framework 5.5: an event trigger, the azure-queue scaler signed in as the engine
    identity). The Support app holds ONLY Storage Queue Data Message Sender on that queue and NO right on any job: a start
    right alone (Microsoft.App/jobs/start/action) accepts a container override, so it could have run a command of its own as
    the engine identity. Nothing below depends on how the job was started: it reads the queue either way.

    THE MESSAGE IS A REQUEST, NEVER AN INSTRUCTION (agreed with Invardia and PIM, SEC-92). Raw JSON, only these keys:
        SI_SUPPORT_ACTION    open | close                                         required
        SI_SUPPORT_LEVEL     troubleshoot | setup                                 required (a close carries one too)
        SI_SUPPORT_MAXUNTIL  ISO-8601 UTC, in the future, at most 8 h ahead       required (a close carries one too)
        SI_SUPPORT_REASON    the ticket / session reason, 1-200 characters        required
        SI_SUPPORT_TICKET    the ticket number, at most 64 characters             optional
        SI_AUDIT_STARTED_BY  who started it, at most 256 characters               optional
    SUPPORT-CHANGE-SIGNED-1 (#1667, owner decision 500b88c4): an OPEN comes ONLY in Invardia's signed queue form
    { requestB64 (these keys), signed: { envelopeB64, signature, keyId } }, verified by THIS job before anything opens
    (SI-SupportChangeVerify.ps1: pinned support-change key, install binding, the queue's insertion time, the body hash, the
    ticket; the nonce once, in the open's own transaction). An open in raw JSON is refused (refused-unsigned); a CLOSE stays
    raw and unsigned -- it only removes access.
    No field is ever run or used as a name, path, principal or SQL text: they travel as SQL PARAMETERS to the signed
    procedures (engine\pro-settings\SI-SupportGrantSql.ps1), which take the principal from the customer's consent record
    and grant the LOWER of the asked and the consented level.

    THE JOB, in order (Invoke-SISupportGrantJob):
      1. the SWEEP on every product database: a grant past its maxUntil is revoked first, whatever the message says;
      2. every message on the queue is read and DELETED, and each is read on its own, oldest first (#1356): one older than
         15 minutes is dropped, one that is not a valid request is refused alone (said) and never blocks the others; a
         CLOSE is answered first and wins only over the waiting opens of its OWN session (#1368, the session id in
         SI_AUDIT_STARTED_BY), else the oldest open; another session's request is NOT deleted -- it stays on the queue
         for the next execution (one request, one SUPPORT-GRANT line per execution). Before a close the job says which
         other sessions' open grants it ends (one close ends them all: one Support app user) -- where it may read them:
         si_engine is not granted that read, so a refused read is said ("could not read the other open grants");
      3. open: the Pro database first (it holds the consent the customer recorded), then the identity ledger and the data
         database; one that fails rolls back the ones already opened (they are closed again) -- never a half grant;
         close: every database, each on its own;
      4. THE READ-BACK each procedure returns (from the catalog, not from the request) decides the result;
      5. ONE log line Invardia reads -- exactly
            SUPPORT-GRANT action=<open|close|none> level=<granted level|none> until=<ISO UTC|none> result=<ok|reason>
         and the exit code: 0 ok, 2 could not (not prepared, a database failed), 3 no consent, 4 bad request (only stale
         messages, an unknown key, a bad value). An EMPTY queue (#1154: another execution the scaler started took the
         request) is no request: exit 0 and no SUPPORT-GRANT line.
    INVARDIA SEES THE CHANGE AT ONCE (Invardia 2026-11-20, OPEN-01): no event kind of its own -- the heartbeat's state field
    SupportAccess { level, adminUntil, readUser, checkedUtc } (ConvertTo-SISupportAccessState), read from the install on
    EVERY heartbeat; after an open or a close this job starts one extra heartbeat execution (Start-SISupportAccessHeartbeat),
    and the heartbeat does the same after its sweep revoked an expired grant. (The earlier support.granted / revoked /
    grant-failed uplink events and the setting that held them back are gone -- they never went out.)

    PURE except the seams. Strict-mode safe; PS 5.1 and 7.
#>
# DATA-SI3-043: the install's topology (subscription, resource group, storage, workspace) comes from the install record only
if (-not (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue)) { $siTopoLib = [IO.Path]::Combine($PSScriptRoot, '..', '_shared', 'SI-InstallNames.ps1'); if (Test-Path -LiteralPath $siTopoLib) { . $siTopoLib } }

if (-not (Get-Command -Name Get-SISupportGrantCallSql -ErrorAction SilentlyContinue)) {
    . ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'engine', 'pro-settings', 'SI-SupportGrantSql.ps1'))
}
# SUPPORT-CHANGE-SIGNED-1 (#1667): the gate -- an open runs only on Invardia's signature (the helper itself is loaded by the job script)
if (-not (Get-Command -Name Test-SISupportGrantGate -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-SupportChangeVerify.ps1') }
# the database seams (New-SIRecordSqlInvoke -> Invoke-SIRecordSqlDb) are loaded here, never assumed from the job (SUP-2026-00687)
if (-not (Get-Command -Name Invoke-SIRecordSqlDb -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'data-model', 'SI-RecordSql.ps1')) }
# owner 2026-12-16 (SUPPORT-CHANGE-SIGNED-1): a support CHANGE request on the same queue ({ requestB64, signed }) -- its own
# file; PowerShell 7.2+ (Invardia's signature helper). Without it a change request is refused like any unknown message.
if ($PSVersionTable.PSVersion -ge [version]'7.2' -and -not (Get-Command -Name Invoke-SISupportAccessAddIntake -ErrorAction SilentlyContinue)) {
    try { . ([IO.Path]::Combine($PSScriptRoot, 'SI-SupportAccessAddIntake.ps1')) } catch { }
}
# a signed REPAIR (framework STANDING-REPAIRS-1) on the same queue: carried out by this job itself, in its own file
if ($PSVersionTable.PSVersion -ge [version]'7.2' -and -not (Get-Command -Name Invoke-SISupportRepairIntake -ErrorAction SilentlyContinue)) {
    try { . ([IO.Path]::Combine($PSScriptRoot, 'SI-SupportRepairAction.ps1')) } catch { }
}

$script:SISupportGrantJob = [ordered]@{
    Job            = 'caj-si-support-grant'
    Queue          = 'si-support-requests'
    MaxMessageBytes = 4096
    StaleMinutes   = 15
    # a support session is at most 8 hours (framework rule, owner 2026-11-04) -- the open procedure refuses more as well;
    # two minutes for the clock difference between the Support session that wrote maxUntil and this job
    MaxHours       = 8
    ClockSlackMinutes = 2
    Keys           = @('SI_SUPPORT_ACTION', 'SI_SUPPORT_LEVEL', 'SI_SUPPORT_MAXUNTIL', 'SI_SUPPORT_REASON', 'SI_SUPPORT_TICKET', 'SI_AUDIT_STARTED_BY')
    Required       = @('SI_SUPPORT_ACTION', 'SI_SUPPORT_LEVEL', 'SI_SUPPORT_MAXUNTIL', 'SI_SUPPORT_REASON')
    # the result word -> the exit code
    Exit           = [ordered]@{ 'ok' = 0; 'not-prepared' = 2; 'failed' = 2; 'refused' = 2; 'no-consent' = 3; 'bad-request' = 4; 'no-request' = 4 }
}

function Get-SISupportGrantJobContract { $script:SISupportGrantJob }

function Get-SISupportGrantExitCode {
    <# PURE. The exit code of a result word (anything unknown = 2, "could not"); a refused signed open (refused-<code>,
       SUPPORT-CHANGE-SIGNED-1) is a bad request = 4. #>
    param([AllowEmptyString()][string]$Result)
    if ($script:SISupportGrantJob.Exit.Contains($Result)) { return [int]$script:SISupportGrantJob.Exit[$Result] }
    if ($Result -cmatch '^refused-[a-z]+$') { return 4 }
    2
}

function Format-SISupportGrantUtc {
    <# PURE. A time as the log line and the procedures carry it: yyyy-MM-ddTHH:mm:ssZ (UTC). '' for $null. #>
    param($Value)
    if ($null -eq $Value -or "$Value".Trim() -eq '') { return '' }
    $d = if ($Value -is [datetime]) { $Value } else { [datetime]::Parse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal') }
    $d.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
}

function Get-SISupportGrantLogLine {
    <# PURE. THE line Invardia reads (agreed 2026-11-01 -- never change its shape):
       SUPPORT-GRANT action=<open|close|none> level=<granted level|none> until=<ISO UTC|none> result=<ok|reason> #>
    param([AllowEmptyString()][string]$Action, [AllowEmptyString()][string]$Level, $Until, [Parameter(Mandatory)][string]$Result)
    $a = if ($Action -in 'open', 'close') { $Action } else { 'none' }
    $l = if ($Level -in 'troubleshoot', 'setup') { $Level } else { 'none' }
    $u = Format-SISupportGrantUtc $Until; if (-not $u) { $u = 'none' }
    $r = ($Result -replace '[^a-z0-9-]', '').ToLowerInvariant(); if (-not $r) { $r = 'failed' }
    'SUPPORT-GRANT action={0} level={1} until={2} result={3}' -f $a, $l, $u, $r
}

function ConvertFrom-SISupportGrantMessage {
    <#
        PURE. One queue message's text -> @{ Ok; Why; Action; Level; MaxUntilUtc; Reason; Ticket; StartedBy }. Refused (Ok
        false, Why in plain words) when: larger than 4 KB, not ONE JSON object, a key that is not in the list, a value that
        is not text, a required key missing, an action / level not in the list, maxUntil not an ISO-8601 UTC time, in the
        past or more than 8 hours ahead, a reason empty or longer than 200 characters, a ticket or a name with control
        characters or too long. Nothing in it is ever run.
    #>
    param([AllowNull()][AllowEmptyString()][string]$Text, [Parameter(Mandatory)][datetime]$NowUtc)
    $c = $script:SISupportGrantJob
    $no = { param($w) [pscustomobject]@{ Ok = $false; Why = $w; Action = ''; Level = ''; MaxUntilUtc = $null; Reason = ''; Ticket = ''; StartedBy = '' } }
    if ($null -eq $Text -or -not $Text.Trim()) { return (& $no 'the message is empty') }
    if ([Text.Encoding]::UTF8.GetByteCount($Text) -gt $c.MaxMessageBytes) { return (& $no ('the message is larger than {0} bytes' -f $c.MaxMessageBytes)) }
    $t = $Text.Trim()
    if (-not $t.StartsWith('{') -or -not $t.EndsWith('}')) { return (& $no 'the message is not one JSON object (raw JSON, not base64)') }
    # the values EXACTLY as sent: PowerShell 7's ConvertFrom-Json turns a time text into a date (and loses how it was
    # written), so the JSON is read with System.Text.Json where it is there (PowerShell 7), else ConvertFrom-Json (5.1)
    $vals = @{}
    $pairs = [System.Collections.Generic.List[object]]::new()
    if ('System.Text.Json.JsonDocument' -as [type]) {
        $doc = $null
        try { $doc = [System.Text.Json.JsonDocument]::Parse($t) } catch { return (& $no 'the message is not valid JSON') }
        try {
            if ($doc.RootElement.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) { return (& $no 'the message is not one JSON object') }
            foreach ($p in $doc.RootElement.EnumerateObject()) {
                $isText = ($p.Value.ValueKind -eq [System.Text.Json.JsonValueKind]::String)
                $isNull = ($p.Value.ValueKind -eq [System.Text.Json.JsonValueKind]::Null)
                $pairs.Add([pscustomobject]@{ Name = [string]$p.Name; Text = $(if ($isText) { $p.Value.GetString() } else { '' }); Ok = ($isText -or $isNull) })
            }
        } finally { $doc.Dispose() }
    } else {
        $o = $null
        try { $o = $t | ConvertFrom-Json -ErrorAction Stop } catch { return (& $no 'the message is not valid JSON') }
        if ($null -eq $o -or $o -isnot [pscustomobject]) { return (& $no 'the message is not one JSON object') }
        foreach ($p in $o.PSObject.Properties) { $pairs.Add([pscustomobject]@{ Name = [string]$p.Name; Text = [string]$p.Value; Ok = ($null -eq $p.Value -or $p.Value -is [string]) }) }
    }
    foreach ($p in $pairs) {
        if ($c.Keys -cnotcontains $p.Name) { return (& $no ('the key {0} is not part of a support request' -f ($p.Name -replace '[^\w.-]', '?'))) }
        if ($vals.ContainsKey($p.Name)) { return (& $no ('{0} is given twice' -f $p.Name)) }
        if (-not $p.Ok) { return (& $no ('{0} must be text' -f $p.Name)) }
        $vals[$p.Name] = $p.Text
    }
    # SUPPORT-CHANGE-SIGNED-1 point 1 (security review S2): a CLOSE only ends access -- it needs its action and reason only; a
    # level / maxUntil it carries (Invardia's sender sends them) is accepted and IGNORED, never checked or used
    $isClose = ($vals.ContainsKey('SI_SUPPORT_ACTION') -and $vals['SI_SUPPORT_ACTION'].Trim().ToLowerInvariant() -eq 'close')
    foreach ($k in $c.Required) {
        if ($isClose -and $k -in 'SI_SUPPORT_LEVEL', 'SI_SUPPORT_MAXUNTIL') { continue }
        if (-not $vals.ContainsKey($k) -or -not $vals[$k].Trim()) { return (& $no ('{0} is missing' -f $k)) }
    }
    $ctl = '[\x00-\x1F\x7F]'
    $action = $vals['SI_SUPPORT_ACTION'].Trim().ToLowerInvariant()
    if ($action -notin 'open', 'close') { return (& $no 'SI_SUPPORT_ACTION must be open or close') }
    if ($isClose) {
        $reason = $vals['SI_SUPPORT_REASON'].Trim()
        if ($reason.Length -gt 200 -or $reason -match $ctl) { return (& $no 'SI_SUPPORT_REASON must be 1-200 characters of text') }
        $ticket = if ($vals.ContainsKey('SI_SUPPORT_TICKET')) { $vals['SI_SUPPORT_TICKET'].Trim() } else { '' }
        if ($ticket.Length -gt 64 -or $ticket -match $ctl) { return (& $no 'SI_SUPPORT_TICKET must be at most 64 characters of text') }
        $by = if ($vals.ContainsKey('SI_AUDIT_STARTED_BY')) { $vals['SI_AUDIT_STARTED_BY'].Trim() } else { '' }
        if ($by.Length -gt 256 -or $by -match $ctl) { return (& $no 'SI_AUDIT_STARTED_BY must be at most 256 characters of text') }
        # the level a close names is kept for the log line only (it changes nothing a close does)
        $lv = if ($vals.ContainsKey('SI_SUPPORT_LEVEL') -and $vals['SI_SUPPORT_LEVEL'].Trim().ToLowerInvariant() -in 'troubleshoot', 'setup') { $vals['SI_SUPPORT_LEVEL'].Trim().ToLowerInvariant() } else { '' }
        return [pscustomobject]@{ Ok = $true; Why = ''; Action = 'close'; Level = $lv; MaxUntilUtc = $null; Reason = $reason; Ticket = $ticket; StartedBy = $by }
    }
    $level = $vals['SI_SUPPORT_LEVEL'].Trim().ToLowerInvariant()
    if ($level -notin 'troubleshoot', 'setup') { return (& $no 'SI_SUPPORT_LEVEL must be troubleshoot or setup') }
    $mu = $vals['SI_SUPPORT_MAXUNTIL'].Trim()
    if ($mu -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,7})?)?(Z|\+00:00)$') { return (& $no 'SI_SUPPORT_MAXUNTIL must be an ISO-8601 UTC time (ending in Z)') }
    $until = [datetime]::MinValue
    if (-not [datetime]::TryParse($mu, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$until)) { return (& $no 'SI_SUPPORT_MAXUNTIL is not a valid time') }
    $until = [datetime]::SpecifyKind($until.AddTicks(-($until.Ticks % [TimeSpan]::TicksPerSecond)), 'Utc')
    $now = $NowUtc.ToUniversalTime()
    if ($until -le $now) { return (& $no 'SI_SUPPORT_MAXUNTIL is in the past') }
    if ($until -gt $now.AddHours($c.MaxHours).AddMinutes($c.ClockSlackMinutes)) { return (& $no ('SI_SUPPORT_MAXUNTIL is more than {0} hours ahead' -f $c.MaxHours)) }
    $reason = $vals['SI_SUPPORT_REASON'].Trim()
    if ($reason.Length -gt 200 -or $reason -match $ctl) { return (& $no 'SI_SUPPORT_REASON must be 1-200 characters of text') }
    $ticket = if ($vals.ContainsKey('SI_SUPPORT_TICKET')) { $vals['SI_SUPPORT_TICKET'].Trim() } else { '' }
    if ($ticket.Length -gt 64 -or $ticket -match $ctl) { return (& $no 'SI_SUPPORT_TICKET must be at most 64 characters of text') }
    $by = if ($vals.ContainsKey('SI_AUDIT_STARTED_BY')) { $vals['SI_AUDIT_STARTED_BY'].Trim() } else { '' }
    if ($by.Length -gt 256 -or $by -match $ctl) { return (& $no 'SI_AUDIT_STARTED_BY must be at most 256 characters of text') }
    [pscustomobject]@{ Ok = $true; Why = ''; Action = $action; Level = $level; MaxUntilUtc = $until; Reason = $reason; Ticket = $ticket; StartedBy = $by }
}

function Select-SISupportGrantMessage {
    <#
        PURE. The request among the messages read (@{ Id; Inserted (UTC); Text }): the NEWEST one that is not older than 15
        minutes. Returns @{ Message (or $null); Dropped = @(@{ Id; Why }) } -- every other message, with why it was not used.
    #>
    param([AllowEmptyCollection()][object[]]$Messages = @(), [Parameter(Mandatory)][datetime]$NowUtc)
    $limit = $NowUtc.ToUniversalTime().AddMinutes(-$script:SISupportGrantJob.StaleMinutes)
    $all = @(ConvertTo-SISupportGrantMessageList -Messages $Messages | ForEach-Object { $_ } | Sort-Object { [datetime]$_.Inserted } -Descending)
    $pick = $null; $dropped = [System.Collections.Generic.List[object]]::new()
    foreach ($m in $all) {
        $at = ([datetime]$m.Inserted).ToUniversalTime()
        if ($at -lt $limit) { $dropped.Add([pscustomobject]@{ Id = [string]$m.Id; Why = ('older than {0} minutes (put on the queue {1})' -f $script:SISupportGrantJob.StaleMinutes, (Format-SISupportGrantUtc $at)) }); continue }
        if ($null -eq $pick) { $pick = $m; continue }
        $dropped.Add([pscustomobject]@{ Id = [string]$m.Id; Why = 'a newer request came after it' })
    }
    [pscustomobject]@{ Message = $pick; Dropped = $dropped.ToArray() }
}

function ConvertTo-SISupportGrantMessageList {
    <#
        PURE. #1356: the messages read as ONE flat list of messages (@{ Id; PopReceipt; Inserted; Text }), nulls left out.
        A read hands its batch back as one array (ConvertFrom-SISupportGrantQueueXml returns , @(...)); collected with @( )
        that batch stayed ONE item, so with two or more messages pending the job saw one "message" whose Inserted was an
        array ("Cannot convert System.Object[] to System.DateTime") and answered no request at all. Batches inside batches
        are opened up here, whatever the depth; a message object itself is never opened.
    #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Messages = @())
    $out = [System.Collections.Generic.List[object]]::new()
    $add = $null
    $add = {
        param($Item)
        if ($null -eq $Item) { return }
        if ($Item -is [System.Collections.IEnumerable] -and $Item -isnot [string] -and $Item -isnot [System.Collections.IDictionary]) {
            foreach ($i in $Item) { & $add $i }
            return
        }
        $out.Add($Item)
    }
    foreach ($m in @($Messages)) { & $add $m }
    , $out.ToArray()
}

function Split-SISupportGrantChangeMessages {
    <#
        PURE. Owner 2026-12-16 (SUPPORT-CHANGE-SIGNED-1): the messages read -> @{ Changes = @(@{ Message; Change; Repair }); Rest =
        @(<message>) }. A message shaped { requestB64, signed } (ConvertFrom-SISupportAccessAddMessage) is a support CHANGE request
        and never an open / close; every other message stays for the open / close selection exactly as before. Without the
        change file (PowerShell below 7.2) nothing is a change request: the old parser refuses such a message as before.
    #>
    param([AllowEmptyCollection()][object[]]$Messages = @())
    $ch = [System.Collections.Generic.List[object]]::new(); $rest = [System.Collections.Generic.List[object]]::new()
    $can = [bool](Get-Command -Name ConvertFrom-SISupportAccessAddMessage -ErrorAction SilentlyContinue)
    $canRepair = [bool](Get-Command -Name ConvertFrom-SISupportRepairMessage -ErrorAction SilentlyContinue)
    foreach ($m in @($Messages)) {
        if ($null -eq $m) { continue }
        $c = $null
        if ($can) { try { $c = ConvertFrom-SISupportAccessAddMessage -Text ([string]$m.Text) } catch { $c = $null } }
        if ($c) { $ch.Add([pscustomobject]@{ Message = $m; Change = $c; Repair = $false }); continue }
        if ($canRepair) { try { $c = ConvertFrom-SISupportRepairMessage -Text ([string]$m.Text) } catch { $c = $null } }
        if ($c) { $ch.Add([pscustomobject]@{ Message = $m; Change = $c; Repair = $true }) } else { $rest.Add($m) }
    }
    [pscustomobject]@{ Changes = $ch.ToArray(); Rest = $rest.ToArray() }
}

function Get-SISupportGrantSessionKey {
    <#
        PURE. #1368: which Support session a request belongs to -- the session id the Invardia Support tools put in
        SI_AUDIT_STARTED_BY ("Invardia Support: <operator> (session <id>)"), case ignored; a request without one is its OWN
        session (keyed by its message id), so it never stands in for another request.
    #>
    param([AllowNull()][AllowEmptyString()][string]$StartedBy, [AllowNull()][AllowEmptyString()][string]$MessageId)
    if ("$StartedBy" -match '\(session\s+([^\s()]+)\)') { return ('session:' + $Matches[1].ToLowerInvariant()) }
    'message:' + "$MessageId"
}

function Select-SISupportGrantRequest {
    <#
        PURE. #1356 / #1368: the ONE request this execution answers, from every message read (@{ Id; Inserted (UTC); Text }),
        each message read on its own, oldest first:
          * a message older than 15 minutes is dropped (said);
          * a message that is not a valid request is REFUSED on its own (said with why) -- it never blocks the others;
          * a CLOSE is answered first (the oldest close): revoking goes before granting, so a close never ends an open that
            was still waiting behind it. A close wins ONLY over the waiting opens of its OWN session
            (Get-SISupportGrantSessionKey; no session id = its own session) -- those are dropped, and so is a second close
            of that session;
          * with no close, the OLDEST open is answered;
          * every request of ANOTHER session (and a further open when no close is waiting) is LATER: it stays on the queue
            and is answered, oldest first, by the next executions (#1368: Invardia 2026-11-25, SEC-CHANGE-1 item 4 -- 3.1.46
            dropped another session's open at internal 08:51 and 09:11Z). One request per execution, one SUPPORT-GRANT line.
        SUPPORT-CHANGE-SIGNED-1 (#1667): each message passes THE GATE first (-Gate { param($Text, $InsertedUtc, $NowUtc) };
        default Test-SISupportGrantGate with -Install): an open only in the signed form, verified; a close raw as today.
        Returns @{ Message; Request (ConvertFrom-SISupportGrantMessage's answer) -- both $null when none is valid; Signed (the
        gate's signed facts of the picked open, else $null); Session; Dropped = @(@{ Id; Why }); Refused = @(@{ Id; Why;
        Code }); Later = @(<message>) }.
    #>
    param([AllowEmptyCollection()][object[]]$Messages = @(), [Parameter(Mandatory)][datetime]$NowUtc, [scriptblock]$Gate, [scriptblock]$Install)
    # (no .GetNewClosure() here: a closure cannot see the gate the job script dot-sourced -- the default gate is called directly)
    $c = $script:SISupportGrantJob
    $limit = $NowUtc.ToUniversalTime().AddMinutes(-$c.StaleMinutes)
    $at = { param($m) try { ([datetime]$m.Inserted).ToUniversalTime() } catch { [datetime]::MinValue } }
    $all = @(ConvertTo-SISupportGrantMessageList -Messages $Messages | ForEach-Object { $_ } | Sort-Object -Property @{ Expression = { & $at $_ } }, @{ Expression = { [string]$_.Id } })
    $valid = [System.Collections.Generic.List[object]]::new()
    $dropped = [System.Collections.Generic.List[object]]::new(); $refused = [System.Collections.Generic.List[object]]::new(); $later = [System.Collections.Generic.List[object]]::new()
    foreach ($m in $all) {
        $when = & $at $m
        if ($when -lt $limit) { $dropped.Add([pscustomobject]@{ Id = [string]$m.Id; Why = ('older than {0} minutes (put on the queue {1})' -f $c.StaleMinutes, $(if ($when -eq [datetime]::MinValue) { 'at an unknown time' } else { Format-SISupportGrantUtc $when })) }); continue }
        $g = $null
        try { $g = if ($Gate) { & $Gate ([string]$m.Text) $when $NowUtc } else { Test-SISupportGrantGate -Text ([string]$m.Text) -InsertedUtc $when -NowUtc $NowUtc -Install $Install } } catch { $g = [pscustomobject]@{ Ok = $false; Code = 'shape'; Why = 'the message could not be read'; Request = $null; Signed = $null } }
        if ($null -eq $g -or -not $g.Ok) { $refused.Add([pscustomobject]@{ Id = [string]$m.Id; Why = $(if ($g) { [string]$g.Why } else { 'the message could not be read' }); Code = $(if ($g) { [string]$g.Code } else { 'shape' }); ClaimedId = $(if ($g -and $g.PSObject.Properties['ClaimedId']) { [string]$g.ClaimedId } else { '' }) }); continue }
        $r = $g.Request
        $valid.Add([pscustomobject]@{ Index = $valid.Count; Message = $m; Request = $r; Signed = $g.Signed; Session = (Get-SISupportGrantSessionKey -StartedBy ([string]$r.StartedBy) -MessageId ([string]$m.Id)) })
    }
    $closes = @($valid | Where-Object { $_.Request.Action -eq 'close' })
    $pick = $null
    if ($closes.Count) { $pick = $closes[0] } elseif ($valid.Count) { $pick = $valid[0] }
    foreach ($v in $valid) {
        if ($pick -and $v.Index -eq $pick.Index) { continue }
        if ($pick -and $pick.Request.Action -eq 'close' -and $v.Session -eq $pick.Session) {
            $why = if ($v.Request.Action -eq 'close') { 'the same close of this session was asked again' } else { 'a close of the same session is waiting -- a close wins over its own session''s open' }
            $dropped.Add([pscustomobject]@{ Id = [string]$v.Message.Id; Why = $why }); continue
        }
        $later.Add($v.Message)
    }
    [pscustomobject]@{ Message = $(if ($pick) { $pick.Message } else { $null }); Request = $(if ($pick) { $pick.Request } else { $null }); Signed = $(if ($pick) { $pick.Signed } else { $null }); Session = $(if ($pick) { $pick.Session } else { '' })
                       Dropped = $dropped.ToArray(); Refused = $refused.ToArray(); Later = $later.ToArray() }
}

function Get-SISupportSessionReadState {
    <# READ ONLY. May the one who asks read which support session is open: 'yes', 'no' (every repair and added person is refused then), or
       '' = could not be asked. #>
    param([AllowNull()][scriptblock]$Invoke)
    if (-not $Invoke) { return '' }
    try {
        $v = Read-SISupportGrantValue -Invoke $Invoke -Sql "SELECT CASE WHEN HAS_PERMS_BY_NAME(N'cfg.SupportGrant', N'OBJECT', N'SELECT') = 1 AND HAS_PERMS_BY_NAME(N'cfg.SupportJitMarker', N'OBJECT', N'SELECT') = 1 THEN N'yes' ELSE N'no' END AS SessionRead;"
        if ($v -in 'yes', 'no') { return $v }
    } catch { }
    ''
}

function Read-SISupportOpenSessions {
    <# READ ONLY. The support sessions as the signed procedures opened them (Get-SISupportAccessAddHandoverSql -Name Sessions). Throws,
       with the reason in plain words, when they can't be read: then nothing is done. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try {
        $v = Read-SISupportGrantValue -Invoke $Invoke -Sql (Get-SISupportAccessAddHandoverSql -Name Sessions)
        if (-not "$v".Trim()) { throw 'no answer' }
    } catch { throw ('refused, because the database could not be asked whether a support session is open here ({0})' -f ("$($_.Exception.Message)" -split "`n")[0]) }
    ConvertFrom-SISupportAccessAddSessions -Value $v
}

function Get-SISupportGrantOpenGrantsSql {
    <# PURE. #1368, READ ONLY: the grants a close is about to end in this database -- every 'open' journal row granted since
       the oldest marker still open (a later open of another session extends that marker instead of adding one). #>
    "DECLARE @since datetime2(0) = (SELECT MIN(AddedUtc) FROM cfg.SupportJitMarker WHERE ClosedUtc IS NULL);`n" +
    "SELECT CONVERT(nvarchar(36), j.GrantId) AS GrantId, j.StartedBy, j.Reason, j.LevelGranted, CONVERT(nvarchar(19), j.AtUtc, 126) + N'Z' AS AtUtc`n" +
    "FROM cfg.SupportGrant AS j`n" +
    "WHERE @since IS NOT NULL AND j.Action = N'open' AND j.Outcome = N'granted' AND j.AtUtc >= @since`n" +
    "ORDER BY j.EntryId;"
}

function Get-SISupportGrantOtherSessionLines {
    <# PURE. #1368: the log lines that say which OTHER sessions' open grants a close ends (one close closes every grant: the
       Support app is one database user with one membership per role). -Rows: Get-SISupportGrantOpenGrantsSql's rows. #>
    param([AllowEmptyCollection()][object[]]$Rows = @(), [Parameter(Mandatory)][string]$Session, [Parameter(Mandatory)][string]$Database)
    $out = [System.Collections.Generic.List[string]]::new(); $seen = @{}
    foreach ($r in @($Rows | Where-Object { $null -ne $_ })) {
        $k = Get-SISupportGrantSessionKey -StartedBy (Get-SISupportGrantRowValue $r 'StartedBy') -MessageId (Get-SISupportGrantRowValue $r 'GrantId')
        if ($k -eq $Session -or $seen.ContainsKey($k)) { continue }
        $seen[$k] = $true
        $who = Get-SISupportGrantRowValue $r 'StartedBy'; if (-not $who) { $who = 'grant ' + (Get-SISupportGrantRowValue $r 'GrantId') }
        $out.Add(('{0}: this close also ends the open grant of ANOTHER support session -- {1}, {2} since {3}: {4}' -f $Database, $who, (Get-SISupportGrantRowValue $r 'LevelGranted'), (Get-SISupportGrantRowValue $r 'AtUtc'), (Get-SISupportGrantRowValue $r 'Reason')))
    }
    , $out.ToArray()
}

function ConvertFrom-SISupportGrantQueueXml {
    <# PURE. The Get Messages answer of Azure Queue storage -> @(@{ Id; PopReceipt; Inserted; Text }). #>
    param([AllowNull()][AllowEmptyString()][string]$Xml)
    if (-not "$Xml".Trim()) { return @() }
    $x = [xml]($Xml -replace '^﻿', '')
    $out = [System.Collections.Generic.List[object]]::new()
    # #1511: by XPath -- an EMPTY list (<QueueMessagesList/>) reads as a string through the property path, so the messages are
    # selected as nodes: none = @(), one or more = each of them
    foreach ($m in @($x.SelectNodes('/QueueMessagesList/QueueMessage'))) {
        if ($null -eq $m) { continue }
        # SUPPORT-CHANGE-SIGNED-1 point 4: the receipt time is the QUEUE's InsertionTime only -- not readable = unknown (MinValue:
        # the message is then too old to use), never this job's clock
        $ins = [datetime]::MinValue
        try { $ins = [datetime]::Parse([string]$m.InsertionTime, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal') } catch { }
        $out.Add([pscustomobject]@{ Id = [string]$m.MessageId; PopReceipt = [string]$m.PopReceipt; Inserted = $ins; Text = [string]$m.MessageText })
    }
    , $out.ToArray()
}

function Read-SISupportGrantRow {
    <# The first row a procedure answered through a { param($Sql, $Params, $Mode) } seam. Throws on a failure.
       -Mode: the seam's row mode -- 'rows' for the record seam (New-SIRecordSqlInvoke, the default), 'reader' for the Pro
       settings store (New-SIProSettingsStore, which runs any other mode as a NON-QUERY and answers nothing; #1540 round 2). #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Sql, [hashtable]$Params = @{}, [ValidateSet('rows', 'reader')][string]$Mode = 'rows')
    @(& $Invoke $Sql $Params $Mode | ForEach-Object { $_ } | Where-Object { $null -ne $_ })[0]
}

function Read-SISupportGrantValue {
    <# #1540 round 2: ONE value (the first column of the first row) through EITHER seam kind -- mode 'scalar' is the one mode
       both the record seam (Invoke-SIRecordSqlDb) and the Pro settings store (New-SIProSettingsStore) run as ExecuteScalar.
       '' for NULL / no row. Throws on a failure. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Sql, [hashtable]$Params = @{})
    $v = & $Invoke $Sql $Params 'scalar'
    $v = @($v | ForEach-Object { $_ })[0]
    if ($null -eq $v -or $v -is [System.DBNull]) { return '' }
    if ($v -is [System.Collections.IDictionary]) { $k = @($v.Keys)[0]; return [string]$v[$k] }
    [string]$v
}

function Get-SISupportGrantRowValue {
    <# PURE. One column of a row (hashtable / PSObject / DataRow), '' when not there or NULL. #>
    param($Row, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Row) { return '' }
    $v = if ($Row -is [System.Collections.IDictionary]) { $Row[$Name] } elseif ($Row -is [System.Data.DataRow]) { $Row[$Name] } elseif ($Row.PSObject.Properties[$Name]) { $Row.$Name } else { $null }
    if ($null -eq $v -or $v -is [System.DBNull]) { '' } else { [string]$v }
}

function Get-SISupportGrantLateText {
    <# PURE. How long after the agreed end the access is only now taken away ('' = not over yet, or not known). -Row: cfg.SupportGrantStatus's
       answer from just before the sweep. #>
    param([AllowNull()]$Row, [Parameter(Mandatory)][datetime]$NowUtc)
    if ($null -eq $Row -or (Get-SISupportGrantRowValue $Row 'JitOverdue') -in '', '0') { return '' }
    $end = [datetime]::MinValue
    if (-not [datetime]::TryParseExact((Get-SISupportGrantRowValue $Row 'JitUntilUtc'), 'yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AssumeUniversal,AdjustToUniversal', [ref]$end)) { return '' }
    if ($end -gt $NowUtc) { return '' }
    ', {0} minute(s) after the agreed end ({1} UTC)' -f [int][math]::Floor(($NowUtc - $end).TotalMinutes), $end.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)
}

function Invoke-SISupportGrantSweep {
    <#
        THE SWEEP on every product database (-Databases: ordered @{ <database> = { param($Sql, $Params, $Mode) } }): a grant
        past its maxUntil is revoked. Used by the grant job on every start and by the heartbeat on every tick. NEVER throws.
        Returns @{ Closed; RolesRemoved; Failed = @(<database: why>); NotReady = @(<database>); Lines = @() } -- a database
        without the procedures (an install the admin step has not reached) is NotReady, never a failure.
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Databases, [string]$By = 'sweep')
    $closed = 0; $removed = 0; $failed = New-Object System.Collections.Generic.List[string]; $notReady = New-Object System.Collections.Generic.List[string]
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($db in @($Databases.Keys)) {
        # the end that was agreed, read before the sweep closes it: only for the words below, so a failure here stops nothing
        $late = ''
        try { $late = Get-SISupportGrantLateText -Row (Read-SISupportGrantRow -Invoke $Databases[$db] -Sql (Get-SISupportGrantCallSql -Name Status)) -NowUtc ([datetime]::UtcNow) } catch { $late = '' }
        try {
            $row = Read-SISupportGrantRow -Invoke $Databases[$db] -Sql (Get-SISupportGrantCallSql -Name Sweep) -Params @{ By = $By }
            $c = 0; [void][int]::TryParse((Get-SISupportGrantRowValue $row 'Closed'), [ref]$c)
            $r = 0; [void][int]::TryParse((Get-SISupportGrantRowValue $row 'RolesRemoved'), [ref]$r)
            $closed += $c; $removed += $r
            if ($c) { $lines.Add(('{0}: {1} expired support grant marker(s) closed, {2} role membership(s) removed{3}' -f $db, $c, $r, $late)) }
            if ((Get-SISupportGrantRowValue $row 'ReadOnlyHeld') -eq '0' -and (Get-SISupportGrantRowValue $row 'UserPresent') -eq '1') { $lines.Add(('{0}: WARNING the Support app is not in its read-only role -- support may have lost its standing access' -f $db)) }
        } catch {
            $w = Get-SISupportGrantErrorResult $_
            if ($w -eq 'not-prepared') { $notReady.Add([string]$db) } else { $failed.Add(('{0}: {1}' -f $db, $_.Exception.Message)) }
        }
    }
    foreach ($f in $failed) { $lines.Add(('the support grant sweep failed -- {0} (tried again on the next tick)' -f $f)) }
    [pscustomobject]@{ Closed = $closed; RolesRemoved = $removed; Failed = $failed.ToArray(); NotReady = $notReady.ToArray(); Lines = $lines.ToArray() }
}

function Get-SISupportGrantProcedureState {
    <# PURE. Which support grant procedures one database has (-Row: cfg.SupportGrantStatus's answer; $null = it has none):
         current   this release's text, signed
         older     signed, but an earlier release's text (no TextNo, or a lower one): it works, an administrator renews it
         unsigned  there, but not signed: no session can open
         missing   not there: no session can open
       The rules on the records of support sessions are the same in every state: nothing falls back to an earlier rule. #>
    param([AllowNull()]$Row)
    if ($null -eq $Row) { return 'missing' }
    if ((Get-SISupportGrantRowValue $Row 'Signed') -ne '1') { return 'unsigned' }
    $n = 0; [void][int]::TryParse((Get-SISupportGrantRowValue $Row 'TextNo'), [ref]$n)
    if ($n -ge [int](Get-SISupportGrantContract).TextNo) { 'current' } else { 'older' }
}

function Get-SISupportGrantStatus {
    <#
        READ ONLY. cfg.SupportGrantStatus on every product database -> @{ Wire; Text; Rows }. Wire = the heartbeat's JIT shape
        of supportSqlAccess { readOnly, jitOpen, jitUntil, jitLevel, checkedUtc } (sent only where its switch says so);
        $null when no database answered. Procedures: the worst state over the databases (Get-SISupportGrantProcedureState),
        'unknown' when one could not be read. NEVER throws.
          readOnly  true = in EVERY database the Support app's user is in the read-only role AND the grant procedures are
                    there and signed (the path that opens a session works); false = not so in one (no role, no procedures,
                    or not signed); null = at least one could not be read and none was read as missing
          jitOpen   a grant is open in any database;  jitUntil its latest maxUntil;  jitLevel setup | troubleshoot | null
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Databases, [Parameter(Mandatory)][datetime]$NowUtc)
    $rows = [System.Collections.Generic.List[object]]::new(); $said = New-Object System.Collections.Generic.List[string]
    $unknown = 0; $missing = 0; $open = $false; $until = $null; $level = $null
    $procs = New-Object System.Collections.Generic.List[string]
    $worst = { if ($unknown) { return 'unknown' }; foreach ($s in 'missing', 'unsigned', 'older', 'current') { if ($procs.Contains($s)) { return $s } }; '' }
    foreach ($db in @($Databases.Keys)) {
        try {
            $r = Read-SISupportGrantRow -Invoke $Databases[$db] -Sql (Get-SISupportGrantCallSql -Name Status)
            # no procedures in this database is MISSING, not unknown: it was read, and the grant is not there (seen live
            # 2026-11-05: the Pro database had them, the identity database not -- the heartbeat said unknown)
            $ps = Get-SISupportGrantProcedureState -Row $r; $procs.Add($ps)
            if ($null -eq $r) { $missing++; $said.Add(('{0}: no support grant procedures yet' -f $db)); continue }
            $rows.Add($r)
            # readOnly true = the just-in-time model is in place: the read role held AND the grant procedures present and SIGNED
            # (the path that opens a session works) -- Invardia's rule for every product (framework, PIM the same)
            if ((Get-SISupportGrantRowValue $r 'ReadOnlyHeld') -ne '1' -or (Get-SISupportGrantRowValue $r 'Signed') -ne '1') { $missing++ }
            $n = 0; [void][int]::TryParse((Get-SISupportGrantRowValue $r 'JitOpen'), [ref]$n)
            if ($n -gt 0) {
                $open = $true
                $u = Get-SISupportGrantRowValue $r 'JitUntilUtc'; if ($u -and (-not $until -or $u -gt $until)) { $until = $u }
                $lv = Get-SISupportGrantRowValue $r 'JitLevel'; if ($lv -eq 'setup' -or -not $level) { $level = $lv }
            }
            $over = Get-SISupportGrantRowValue $r 'JitOverdue'; $stand = Get-SISupportGrantRowValue $r 'StandingOwner'
            if ($ps -eq 'older') { $said.Add(('{0}: the support grant procedures are an earlier release''s -- support works; Invardia support renews them (Install-SISupportGrantProcedure)' -f $db)) }
            $said.Add(('{0}: read-only {1}, {2}{3}{4}' -f $db, $(if ((Get-SISupportGrantRowValue $r 'ReadOnlyHeld') -eq '1') { 'yes' } else { 'NO' }),
                $(if ($n -gt 0) { 'a support grant is open until ' + (Get-SISupportGrantRowValue $r 'JitUntilUtc') } else { 'no support grant open' }),
                $(if ($over -and $over -ne '0') { ' -- OVERDUE (past maxUntil, not revoked yet)' } else { '' }),
                $(if ($stand -eq '1') { ' -- the Support app holds db_owner outside a support grant' } else { '' })))
        } catch { $unknown++; $said.Add(('{0}: could not be read ({1})' -f $db, $_.Exception.Message)) }
    }
    if (-not $rows.Count) { return [pscustomobject]@{ Wire = $null; Text = ('support grant: not known -- {0}' -f ($said.ToArray() -join '; ')); Rows = @(); Unread = $unknown; Procedures = (& $worst) } }
    $ro = $(if ($missing) { $false } elseif ($unknown) { $null } else { $true })
    $wire = [ordered]@{ readOnly = $ro; jitOpen = $open; jitUntil = $(if ($until) { $until } else { $null }); jitLevel = $(if ($level) { $level } else { $null })
                        checkedUtc = (Format-SISupportGrantUtc $NowUtc) }
    # Unread: the databases that could not be read (an error, not "no procedures") -- the SupportAccess state is then left out
    [pscustomobject]@{ Wire = $wire; Text = ('support grant: {0}' -f ($said.ToArray() -join '; ')); Rows = $rows.ToArray(); Unread = $unknown; Procedures = (& $worst) }
}

function ConvertTo-SISupportAccessState {
    <#
        PURE. Invardia 2026-11-20 (OPEN-01 / SECAUDIT-1a): the heartbeat's STATE field SupportAccess, read from the install
        itself -- what the Invardia Support app holds NOW, never what was asked (-Status: Get-SISupportGrantStatus's answer).
          SupportAccess { level: none | read | troubleshoot | setup   (required)
                          adminUntil: ISO-8601 UTC                    (only while a troubleshoot / setup grant is open)
                          readUser: bool                              (the standing read-only database user exists)
                          checkedUtc: ISO-8601 UTC                    (required) }
          troubleshoot / setup  a just-in-time grant is open (its level; adminUntil = its expiry, the latest over the databases)
          read                  no grant open, and in every database that answered the Support app's user is there AND in
                                its read-only role
          none                  neither
        Returns @{ Wire ([ordered] or $null); Why }. Wire is $null -- the field is LEFT OUT, never 'none' -- when the state
        could not be read: no answer, a database that could not be read, or a grant open whose level or expiry is not
        known. A database without the grant procedures is said in the status text and counts for nothing either way.
    #>
    param($Status)
    $no = { param($why) [pscustomobject]@{ Wire = $null; Why = $why } }
    if ($null -eq $Status -or $null -eq $Status.Wire) { return (& $no 'the Support app''s access could not be read') }
    $unread = 0; if ($Status.PSObject.Properties['Unread']) { [void][int]::TryParse("$($Status.Unread)", [ref]$unread) }
    if ($unread -gt 0) { return (& $no ('{0} database(s) could not be read' -f $unread)) }
    $rows = @($Status.Rows | Where-Object { $null -ne $_ })
    if (-not $rows.Count) { return (& $no 'no database answered') }
    $w = $Status.Wire
    $get = { param($k) if ($w -is [System.Collections.IDictionary]) { $w[$k] } elseif ($w.PSObject.Properties[$k]) { $w.$k } else { $null } }
    $readUser = $true
    foreach ($r in $rows) { if ((Get-SISupportGrantRowValue $r 'UserPresent') -ne '1' -or (Get-SISupportGrantRowValue $r 'ReadOnlyHeld') -ne '1') { $readUser = $false } }
    $checked = [string](& $get 'checkedUtc')
    if (-not $checked.Trim()) { return (& $no 'the time of the read is not known') }
    $out = [ordered]@{ level = 'none' }
    if ([bool](& $get 'jitOpen')) {
        $lv = [string](& $get 'jitLevel')
        if ($lv -notin @('troubleshoot', 'setup')) { return (& $no 'a support grant is open but its level is not known') }
        $until = ''
        try { $until = Format-SISupportGrantUtc (& $get 'jitUntil') } catch { $until = '' }
        if (-not $until) { return (& $no 'a support grant is open but its expiry is not known') }
        $out.level = $lv; $out.adminUntil = $until
    } elseif ($readUser) { $out.level = 'read' }
    $out.readUser = [bool]$readUser
    $out.checkedUtc = $checked
    [pscustomobject]@{ Wire = $out; Why = '' }
}

function Get-SISupportAccessLine {
    <# PURE. The tick's words for SupportAccess: what was sent, or why it was left out. #>
    param($State)
    if ($null -eq $State) { return '' }
    if ($null -eq $State.Wire) { return ('support access: not sent this time -- {0}' -f $State.Why) }
    $w = $State.Wire
    'support access: {0}{1}, read-only user {2}' -f $w.level, $(if ($w.Contains('adminUntil')) { ' until ' + $w.adminUntil } else { '' }), $(if ($w.readUser) { 'present' } else { 'not present in every database' })
}

function Start-SISupportAccessHeartbeat {
    <#
        Invardia 2026-11-20: right after a grant OPENS or CLOSES (or an expired one is revoked) the change must reach Invardia
        within a minute -- the support grant job starts ONE extra execution of the heartbeat job (caj-si-heartbeat) with
        SI_HEARTBEAT_EXTRA=support-access, the way the pipeline runner starts a job (its own container, every variable kept,
        New-SIJobStartTemplate). That execution sends the heartbeat at once (no half-hour claim) with SupportAccess read
        from the install. -Arm { param($Method, $Path, $Body) } (default Invoke-SIArm); -SubscriptionId / -ResourceGroup
        (default the install record's jobsSubscriptionId / jobsResourceGroup, DATA-SI3-043). Returns @{ Started; Execution; Why }. NEVER throws.
    #>
    param([scriptblock]$Arm, [string]$SubscriptionId, [string]$ResourceGroup, [string]$Job = 'caj-si-heartbeat', [string]$ArmApi = '2025-07-01')
    $res = { param($ok, $ex, $why) [pscustomobject]@{ Started = [bool]$ok; Execution = [string]$ex; Why = [string]$why } }
    try {
        if (-not $SubscriptionId) { $SubscriptionId = "$($(if (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue) { Get-SIInstallTopology -Key jobsSubscriptionId }))".Trim() }
        if (-not $ResourceGroup) { $ResourceGroup = "$($(if (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue) { Get-SIInstallTopology -Key jobsResourceGroup }))".Trim() }
        if (-not $SubscriptionId -or -not $ResourceGroup) { return (& $res $false '' 'where the install''s jobs are is not known (the install record names no subscription / resource group)') }
        if (-not $Arm) {
            if (-not (Get-Command -Name Invoke-SIArm -ErrorAction SilentlyContinue)) { return (& $res $false '' 'no Azure client is loaded') }
            # a PLAIN block, used only in this function (it sees $ArmApi and Invoke-SIArm by scope). Never .GetNewClosure(): that
            # block cannot see Invoke-SIArm, dot-sourced into the job's script scope (engine\_shared\SI-AzRest.ps1).
            $Arm = { param($Method, $Path, $Body) Invoke-SIArm -Method $Method -Path $Path -ApiVersion $ArmApi -Body $Body }
        }
        if (-not (Get-Command -Name New-SIJobStartTemplate -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, '..', '_shared', 'SI-UpdaterStart.ps1')) }
        $path = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs/{2}' -f $SubscriptionId, $ResourceGroup, $Job
        $j = & $Arm 'GET' $path $null
        if ($null -eq $j) { return (& $res $false '' ('{0} is not a job of this install' -f $Job)) }
        $body = New-SIJobStartTemplate -Job $j -Env ([ordered]@{ SI_HEARTBEAT_EXTRA = 'support-access' }) -What $Job
        $r = & $Arm 'POST' ($path + '/start') $body
        $n = ''; if ($r) { if ($r.PSObject.Properties['name']) { $n = [string]$r.name }; if (-not $n -and $r.PSObject.Properties['id'] -and $r.id) { $n = ([string]$r.id -split '/')[-1] } }
        & $res $true $n ''
    } catch { & $res $false '' ([string]$_.Exception.Message) }
}

function Invoke-SISupportGrantJob {
    <#
        THE JOB (see the header). Seams (tests pass fakes; Invoke-SISupportGrant.ps1 the real ones):
          -Databases  ordered @{ <database> = { param($Sql, $Params, $Mode) } } -- the Pro database FIRST
          -Receive    { } -> @(@{ Id; PopReceipt; Inserted; Text }) -- every message on the queue (read, not yet deleted)
          -Remove     { param($Message) } -- deletes one message; a failure is said, never a failed job
          -Say        { param([string]$Level, [string]$Text) }
          -Report     { param($Event) } -- called once after an open or a close (whatever its result; never for an empty queue
                      or a bad request): the job script starts the extra SupportAccess heartbeat from it. Never throws upward.
          -Change     { param($Message, $Change) } -> @{ Result; Line } -- ONE support CHANGE request (owner 2026-12-16, the
                      add-person action; SI-SupportAccessAddIntake.ps1). A message shaped { requestB64, signed } whose envelope
                      names action access-add never reaches the open / close selection: it is deleted, handed to -Change and
                      answered with its own SUPPORT-CHANGE line (ChangeLines). No -Change = each is refused 'not-prepared'. A
                      queue holding only change requests writes NO SUPPORT-GRANT line (nothing was opened or closed).
          -Repair     { param($Message, $Change) } -> @{ Result; Line; ReasonLine } -- ONE signed repair (STANDING-REPAIRS-1;
                      SI-SupportRepairAction.ps1), taken off the queue and answered as a change request is; its plain reason is the
                      line right before its answer. No -Repair = each is refused 'not-prepared'.
          -Gate       { param($Text, $InsertedUtc, $NowUtc) } -- SUPPORT-CHANGE-SIGNED-1; default: Test-SISupportGrantGate
                      (an open only signed and verified -- envelope action support-session; the install's own ids read from the
                      Pro database when a signed message comes). An open without the gate's signed facts is never run; any
                      other signed action reaching the gate is refused ('target').
        Returns @{ ExitCode; Result; Action; Level; Until; Line; Databases = @(rows); ChangeLines = @() }. NEVER throws.
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Databases, [Parameter(Mandatory)][scriptblock]$Receive, [scriptblock]$Remove,
          [Parameter(Mandatory)][datetime]$NowUtc, [scriptblock]$Say, [scriptblock]$Report, [scriptblock]$Change, [scriptblock]$Gate, [scriptblock]$Repair)
    if (-not $Say) { $Say = { param($l, $t) } }
    # the install's own Invardia environment + install id: the updater's record in the Pro database (read only when a signed
    # message comes; not readable = '' -- every signed open is then refused 'install')
    $proSeam = @($Databases.Values)[0]
    # a PLAIN block (never .GetNewClosure(): a closure cannot see the functions the job script dot-sourced); it runs in the gate's scope chain
    $installRead = { try { ConvertFrom-SISupportChangeInstallRow (Read-SISupportGrantRow -Invoke $proSeam -Sql (Get-SISupportChangeInstallSql)) } catch { ConvertFrom-SISupportChangeInstallRow $null } }
    $res = [ordered]@{ ExitCode = 2; Result = 'failed'; Action = ''; Level = ''; Until = $null; Line = ''; Databases = @(); ChangeLines = @(); RequestLines = @() }
    # SUPPORT-CHANGE-SIGNED-1: one SUPPORT-GRANT-REQUEST line per signed request this execution answered or refused, so the
    # sender finds the answer to ITS request by its requestId when several requests were on the queue
    $reqLines = New-Object System.Collections.Generic.List[string]
    $req = $null
    $signedNow = $null
    # THE CHANGE REQUESTS AND REPAIRS of this read, answered after the open / close of the same read: support that waits to come in or to
    # go out never waits behind a repair (one can take a minute), and a request sent together with its open finds the session. They are
    # off the queue before anything is done ($asked). Answers the worst exit code; gives nothing else out.
    $asked = @()
    $answerChanges = {
        $worst = 0; $cl = [System.Collections.Generic.List[string]]::new()
        foreach ($x in @($asked)) {
            $a = $null
            $does = if ($x.Repair) { $Repair } else { $Change }
            if ($does) { try { $a = & $does $x.Message $x.Change } catch { $a = $null } }
            if (-not $a) {
                $a = [pscustomobject]@{ Result = $(if ($does) { 'failed' } else { 'not-prepared' }); Line = '' }
                if (Get-Command -Name Get-SISupportAccessAddLine -ErrorAction SilentlyContinue) { $a.Line = Get-SISupportAccessAddLine -Stage intake -RequestId ([string]$x.Change.RequestId) -Result $a.Result -Principal '' -Role '' -ChangeId $null -Action $(if ($x.Repair) { 'repair' } else { 'access-add' }) }
                else { $a.Line = 'SUPPORT-CHANGE stage=intake action=access requestId=none result={0} principal=none role=none changeId=none' -f $a.Result }
            }
            # a repair's plain reason stands right before its own line, also when several requests are answered together
            if ($a.PSObject.Properties['ReasonLine'] -and "$($a.ReasonLine)") { $cl.Add([string]$a.ReasonLine) }
            $cl.Add([string]$a.Line)
            $code = switch ([string]$a.Result) { { $_ -in 'queued', 'done', 'started' } { 0 } 'consent' { 3 } { $_ -in 'failed', 'not-prepared' } { 2 } default { 4 } }
            if ($code -gt $worst) { $worst = $code }
        }
        $res.ChangeLines = $cl.ToArray()
        $worst
    }
    $finish = {
        param($result)
        $res.Result = $result; $res.ExitCode = Get-SISupportGrantExitCode $result
        $res.Line = Get-SISupportGrantLogLine -Action $res.Action -Level $res.Level -Until $res.Until -Result $result
        if ($signedNow -and "$($signedNow.RequestId)") { $reqLines.Add((Get-SISupportGrantRequestLine -RequestId ([string]$signedNow.RequestId) -Result $result -Verified $true)) }
        $res.RequestLines = $reqLines.ToArray()
        if ($Report -and $res.Action) {
            $ev = if ($result -eq 'ok' -and $res.Action -eq 'open') { 'support.granted' } elseif ($result -eq 'ok') { 'support.revoked' } else { 'support.grant-failed' }
            # #1540: the request's reason / ticket / who -- the session record (SupportSessions) keeps them with the open
            $rq = $req
            # SUPPORT-CHANGE-SIGNED-1 point 7: a signed open is recorded as opened by the Invardia staff person who asked (requestedBy)
            $who = if ($signedNow -and "$($signedNow.RequestedBy)") { [string]$signedNow.RequestedBy } elseif ($rq) { [string]$rq.StartedBy } else { '' }
            try { & $Report ([pscustomobject][ordered]@{ event = $ev; action = $res.Action; level = $(if ($res.Level) { $res.Level } else { $null }); untilUtc = $(if ($res.Until) { Format-SISupportGrantUtc $res.Until } else { $null }); result = $result; atUtc = (Format-SISupportGrantUtc $NowUtc)
                                                         reason = $(if ($rq) { [string]$rq.Reason } else { '' }); ticket = $(if ($rq) { [string]$rq.Ticket } else { '' }); openedBy = $who }) } catch { }
        }
        if (@($asked).Count) { $null = & $answerChanges }
        [pscustomobject]$res
    }
    # the end of THIS session: an earlier release's signed procedure answers the last end of ANY open role (another session's), so the
    # end that was asked is said when that is earlier
    $endOf = {
        param($readBack, $asked)
        $a = Format-SISupportGrantUtc $asked; $b = ''; try { $b = Format-SISupportGrantUtc $readBack } catch { $b = '' }
        if ($a -and $b -and [string]::CompareOrdinal($a, $b) -lt 0) { $a } else { $readBack }
    }
    try {
        # 1. the sweep first: an expired grant is revoked whatever the message says
        $sw = Invoke-SISupportGrantSweep -Databases $Databases -By $script:SISupportGrantJob.Job
        foreach ($l in $sw.Lines) { & $Say $(if ($l -match 'failed|WARNING') { 'WARN' } else { 'INFO' }) $l }

        # 2. every message is read and deleted; the newest fresh one is the request
        $msgs = @()
        # #1356: one flat list -- a read's batch is never one "message" (several pending requests = one item per request)
        try { $msgs = @(ConvertTo-SISupportGrantMessageList -Messages @(& $Receive) | ForEach-Object { $_ }) } catch { & $Say 'WARN' ('the support request queue could not be read ({0})' -f $_.Exception.Message); return (& $finish 'no-request') }
        # #1154: the QUEUE starts this job, so an empty queue is no request at all -- the execution that started for the same
        # message took it first (the scaler may start one more while the first reads). Nothing was asked of this execution:
        # it ends ok and writes NO SUPPORT-GRANT line (the line answers a request; this one has none to answer).
        if (-not $msgs.Count) {
            & $Say 'INFO' 'no support request on the queue -- another execution has answered it; nothing to do'
            $res.Result = 'empty'; $res.ExitCode = 0; $res.Line = ''
            return [pscustomobject]$res
        }
        # owner 2026-12-16: the support CHANGE requests, each on its own (deleted = answered once); never an open / close. They come
        # off the queue NOW: one that is answered later in this run is not read by another execution meanwhile
        $cr = Split-SISupportGrantChangeMessages -Messages $msgs
        if (@($cr.Changes).Count) {
            foreach ($x in @($cr.Changes)) {
                if ($Remove) { try { & $Remove $x.Message } catch { & $Say 'WARN' ('a support change request could not be deleted from the queue ({0}) -- it is refused as a replay if read again' -f $_.Exception.Message) } }
            }
            $asked = @($cr.Changes)
            $msgs = @($cr.Rest)
            if (-not $msgs.Count) { $res.Result = 'change'; $res.ExitCode = [int](& $answerChanges); $res.Line = ''; return [pscustomobject]$res }
        }
        # #1356 / #1368: every request read on its own, oldest first; a bad one is refused alone; a close is answered first and
        # wins only over its OWN session's waiting open; another session's request stays on the queue for the next execution
        $sel = @{ Messages = $msgs; NowUtc = $NowUtc; Install = $installRead }
        if ($Gate) { $sel.Gate = $Gate }
        $pick = Select-SISupportGrantRequest @sel
        $keep = @{}; foreach ($l in @($pick.Later)) { $keep[[string]$l.Id] = $true }
        foreach ($m in $msgs) {
            if ($keep.ContainsKey([string]$m.Id)) { continue }
            if ($Remove) { try { & $Remove $m } catch { & $Say 'WARN' ('a support request could not be deleted from the queue ({0}) -- it is ignored after {1} minutes' -f $_.Exception.Message, $script:SISupportGrantJob.StaleMinutes) } }
        }
        if (@($pick.Later).Count) { & $Say 'INFO' ('{0} more support request(s) stay on the queue -- each is answered by its own next execution, oldest first' -f @($pick.Later).Count) }
        foreach ($d in $pick.Dropped) { & $Say 'INFO' ('a support request was not used: {0}' -f $d.Why) }
        # what a request asked is told only when it could be read -- never a value of a refused one
        foreach ($d in $pick.Refused) {
            & $Say 'WARN' ('the support request was refused: {0}' -f $d.Why)
            if ($d.PSObject.Properties['ClaimedId'] -and "$($d.ClaimedId)") { $reqLines.Add((Get-SISupportGrantRequestLine -RequestId ([string]$d.ClaimedId) -Result $(if ($d.Code -and (Get-SISupportChangeContract).Codes -ccontains [string]$d.Code) { 'refused-' + $d.Code } else { 'bad-request' }))) }
        }
        if (-not $pick.Message) {
            if (@($pick.Refused).Count) {
                # SUPPORT-CHANGE-SIGNED-1: a refused signed / unsigned open says WHICH check refused it (refused-<code>, exit 4)
                $code = [string]@($pick.Refused)[0].Code
                if ($code -and (Get-SISupportChangeContract).Codes -ccontains $code) { return (& $finish ('refused-' + $code)) }
                return (& $finish 'bad-request')
            }
            & $Say 'WARN' 'no support request on the queue (a start without a fresh request does nothing)'; return (& $finish 'no-request')
        }
        $req = $pick.Request
        $signedNow = $pick.Signed
        $res.Action = $req.Action
        # defence in depth: an open is never run without the gate's signed facts (SUPPORT-CHANGE-SIGNED-1, every mode)
        if ($req.Action -eq 'open' -and ($null -eq $signedNow -or -not "$($signedNow.Nonce)")) {
            & $Say 'WARN' 'the support request was refused: a support-session open must carry Invardia''s signature'
            return (& $finish 'refused-unsigned')
        }
        $rid = [guid]::Empty
        if ($signedNow -and [guid]::TryParse([string]$signedNow.RequestId, [ref]$rid)) { }   # the signed requestId is the grant's id (Invardia's journal shares it)
        elseif (-not [guid]::TryParse([string]$pick.Message.Id, [ref]$rid)) { $rid = [guid]::NewGuid() }
        if ($signedNow) { & $Say 'INFO' ('signed by Invardia: request {0}, ticket {1}, asked by {2}, key {3}' -f $rid, $signedNow.Ticket, $signedNow.RequestedBy, $signedNow.KeyId) }
        $p = @{ RequestId = $rid.ToString(); Reason = $req.Reason; StartedBy = $req.StartedBy }
        # SUPPORT-CHANGE-SIGNED-1 point 7: a signed open's journal names the Invardia staff person who asked; the session id
        # (#1368) stays in it, so a close of that session still finds the open
        if ($signedNow -and "$($signedNow.RequestedBy)") { $p['StartedBy'] = Get-SISupportGrantSignedStartedBy -RequestedBy ([string]$signedNow.RequestedBy) -StartedBy ([string]$req.StartedBy) }
        & $Say 'INFO' ('support request: {0} at level {1} until {2} -- {3}{4}' -f $req.Action, $req.Level, (Format-SISupportGrantUtc $req.MaxUntilUtc), $req.Reason, $(if ($req.Ticket) { ' (ticket ' + $req.Ticket + ')' } else { '' }))

        $rows = [System.Collections.Generic.List[object]]::new()
        if ($req.Action -eq 'open') {
            $p['Level'] = $req.Level; $p['MaxUntilUtc'] = (Format-SISupportGrantUtc $req.MaxUntilUtc); $p['Ticket'] = $req.Ticket
            $opened = New-Object System.Collections.Generic.List[string]
            $fail = ''
            $isFirst = $true
            # the level Invardia told this install meanwhile, when it is LOWER than the consent the update last wrote (the customer
            # changed it and no update has run yet): it counts from the moment it was heard. It never gives more than the consent.
            try { $heard = Read-SISupportLevelHeard -Invoke $proSeam }
            catch { & $Say 'WARN' ('the support request was refused: the support level Invardia last told this install could not be read ({0}) -- nothing was granted; ask again' -f (($_.Exception.Message -split "`n")[0])); return (& $finish 'failed') }
            if ($heard -in 'none', 'read') { & $Say 'WARN' ('the support request was refused: {0} -- nothing was granted' -f (Get-SISupportLevelDownText -Level $heard)); return (& $finish 'no-consent') }
            if ($heard -eq '?') { & $Say 'WARN' 'the support request was refused: the support level Invardia last told this install is not readable -- nothing was granted; the next half-hourly heartbeat writes it again, then ask again'; return (& $finish 'no-consent') }
            if ($heard -eq 'troubleshoot' -and $req.Level -eq 'setup') { $p['Level'] = 'troubleshoot'; & $Say 'INFO' ('{0} -- troubleshoot is granted' -f (Get-SISupportLevelDownText -Level $heard)) }
            foreach ($db in @($Databases.Keys)) {
                try {
                    # SUPPORT-CHANGE-SIGNED-1 point 6 (d): on the Pro database (first: it holds the consent) the nonce is recorded
                    # ONCE in the SAME transaction as the open -- a nonce seen before rolls the open back ('replay')
                    if ($isFirst) {
                        $sp = @{}; foreach ($k in $p.Keys) { $sp[$k] = $p[$k] }
                        $sp['Nonce'] = [string]$signedNow.Nonce; $sp['RequestedBy'] = [string]$signedNow.RequestedBy; $sp['KeyId'] = [string]$signedNow.KeyId
                        $sp['IssuedUtc'] = (Format-SISupportGrantUtc $signedNow.IssuedUtc); $sp['ExpiresUtc'] = (Format-SISupportGrantUtc $signedNow.ExpiresUtc); $sp['ReceivedUtc'] = (Format-SISupportGrantUtc $signedNow.ReceivedUtc)
                        # the claim in the add-person journal (cfg.SupportChangeClaim): the signed hours and the signed reason
                        $sp['Hours'] = [int]$signedNow.Hours; $sp['ClaimReason'] = [string]$signedNow.Reason
                        $isFirst = $false
                        # the claim's right not in place yet: said plainly -- the open is still signed and used once (SupportOpenOnce)
                        $ready = ''; try { $ready = [string](& $Databases[$db] (Get-SISupportChangeClaimReadySql) @{} 'scalar') } catch { $ready = '' }
                        if ($ready -eq '0') { & $Say 'WARN' ('the claim of signed requests (cfg.SupportChangeClaim) is not in place here yet -- this signed request is kept as used in the install''s own record instead (cfg.InstallState SupportOpenOnce); {0}' -f (Get-SISupportChangeClaimHowText)) }
                        $row = Read-SISupportGrantRow -Invoke $Databases[$db] -Sql (Get-SISupportChangeOpenSql) -Params $sp
                    } else {
                        $row = Read-SISupportGrantRow -Invoke $Databases[$db] -Sql (Get-SISupportGrantCallSql -Name Open) -Params $p
                    }
                    $rows.Add($row); $opened.Add([string]$db)
                    if ((Get-SISupportGrantRowValue $row 'RoleHeld') -ne '1') { $fail = 'failed'; & $Say 'WARN' ('{0}: the grant does not read back (the role is not held)' -f $db); break }
                    & $Say 'INFO' ('{0}: {1} ({2}) until {3}, read back' -f $db, (Get-SISupportGrantRowValue $row 'LevelGranted'), (Get-SISupportGrantRowValue $row 'RoleName'), (Format-SISupportGrantUtc (& $endOf (Get-SISupportGrantRowValue $row 'UntilUtc') $req.MaxUntilUtc)))
                    if ($rows.Count -eq 1) {
                        # ONE place decides the level: the Pro database (the first). The other databases carry a copy of the
                        # consent that may be behind, so they are asked for what was granted here, never for more
                        $firstLevel = Get-SISupportGrantRowValue $row 'LevelGranted'
                        if ($firstLevel -in 'troubleshoot', 'setup') { $p['Level'] = $firstLevel }
                    } elseif ($firstLevel -ne $req.Level) {
                        try {
                            $copy = Get-SISupportGrantRowValue (Read-SISupportGrantRow -Invoke $Databases[$db] -Sql (Get-SISupportGrantCallSql -Name Status)) 'Consent'
                            if ($copy -and $copy -ne $firstLevel) { & $Say 'WARN' ('{0}: its own copy of the customer''s consent still says {1}, the main database says {2} -- {2} was granted here too; the next update brings the copy in step' -f $db, $copy, $firstLevel) }
                        } catch { & $Say 'INFO' ('{0}: its own copy of the customer''s consent could not be read ({1}) -- the level of the main database was used' -f $db, (($_.Exception.Message -split "`n")[0])) }
                    }
                } catch {
                    if (Test-SISupportChangeReplayError $_) { $fail = 'refused-replay'; & $Say 'WARN' 'the support request was refused: this signed request was used before -- nothing was granted'; break }
                    if (Test-SISupportChangeStoreError $_) { $fail = 'refused-store'; & $Say 'WARN' ('the support request was refused: {0}{1}' -f (Get-SISupportChangeStoreText), $(if ("$_" -match '\berror 51484\b.*') { ' -- the database said: ' + ($Matches[0] -split "`n")[0] } else { '' })); break }
                    $fail = Get-SISupportGrantErrorResult $_
                    & $Say 'WARN' ('{0}: the support grant could not be opened -- {1}' -f $db, $_.Exception.Message)
                    break
                }
            }
            if ($fail) {
                # never a half grant: what was opened is closed again
                $cp = @{ RequestId = [guid]::NewGuid().ToString(); Reason = ('rolled back: the grant failed ({0})' -f $fail); StartedBy = $script:SISupportGrantJob.Job }
                foreach ($db in $opened) {
                    try { $null = Read-SISupportGrantRow -Invoke $Databases[$db] -Sql (Get-SISupportGrantCallSql -Name Close) -Params $cp; & $Say 'INFO' ('{0}: rolled back' -f $db) }
                    catch { & $Say 'WARN' ('{0}: the roll-back failed ({1}) -- the grant there ends at its maxUntil' -f $db, $_.Exception.Message) }
                }
                $res.Databases = $rows.ToArray()
                return (& $finish $fail)
            }
            # #1540 review round 1: the signed open reads the consent BEFORE it takes its lock (the procedure is unchanged -- a
            # signed text is not altered in a release). A level that dropped to read / none while it ran is caught HERE: the
            # Pro database's consent is read again after the open and, gone, the grant is closed at once (the same signed close)
            try {
                $chk = Read-SISupportGrantRow -Invoke $Databases[@($Databases.Keys)[0]] -Sql (Get-SISupportGrantCallSql -Name Status)
                $lower = ((Get-SISupportGrantRowValue $rows[0] 'LevelGranted') -eq 'setup' -and (Get-SISupportGrantRowValue $chk 'Consent') -eq 'troubleshoot')
                if ($null -ne $chk -and (Get-SISupportGrantRowValue $chk 'Signed') -ne '' -and ($lower -or -not (Get-SISupportGrantRowValue $chk 'Consent'))) {
                    $cn = Invoke-SISupportGrantCloseNow -Databases $Databases -Reason $(if ($lower) { 'the support consent was lowered to Troubleshoot while the session opened' } else { 'the support consent was withdrawn while the session opened' }) -By $script:SISupportGrantJob.Job
                    & $Say 'WARN' $cn.Line
                    $res.Databases = $rows.ToArray()
                    return (& $finish 'no-consent')
                }
            } catch { & $Say 'INFO' ('the consent could not be read again after the open ({0}) -- the heartbeat checks it at its next tick' -f (($_.Exception.Message -split "`n")[0])) }
            $first = $rows[0]
            $res.Level = Get-SISupportGrantRowValue $first 'LevelGranted'
            $res.Until = & $endOf (Get-SISupportGrantRowValue $first 'UntilUtc') $req.MaxUntilUtc
            if ($res.Level -ne $req.Level) { & $Say 'INFO' ('the request asked for {0}; the customer consented to {1} -- {1} was granted' -f $req.Level, $res.Level) }
            $res.Databases = $rows.ToArray()
            return (& $finish 'ok')
        }

        # close: every database, each on its own
        $bad = ''
        foreach ($db in @($Databases.Keys)) {
            # #1368 (LOG ONLY): one close ends every open grant here (one Support app user, one membership per role) -- say
            # which OTHER sessions' grants it ends, read before the close. Where
            # that read is refused (an install whose rights are not renewed yet) the line says so and the close goes on as before
            try {
                $og = @(& $Databases[$db] (Get-SISupportGrantOpenGrantsSql) @{} 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
                foreach ($l in (Get-SISupportGrantOtherSessionLines -Rows $og -Session ([string]$pick.Session) -Database ([string]$db))) { & $Say 'WARN' $l }
            } catch { & $Say 'INFO' ('{0}: could not read the other open grants -- which other support sessions this close ends is not known here ({1}); the close goes on' -f $db, (($_.Exception.Message -split "`n")[0])) }
            try {
                $row = Read-SISupportGrantRow -Invoke $Databases[$db] -Sql (Get-SISupportGrantCallSql -Name Close) -Params $p
                $rows.Add($row)
                if ((Get-SISupportGrantRowValue $row 'RolesStillHeld') -notin '', '0') { $bad = 'failed'; & $Say 'WARN' ('{0}: a role is still held after the close' -f $db) }
                else { & $Say 'INFO' ('{0}: closed ({1} marker(s), {2} role membership(s) removed, {3} session(s) ended), read back' -f $db, (Get-SISupportGrantRowValue $row 'Closed'), (Get-SISupportGrantRowValue $row 'RolesRemoved'), (Get-SISupportGrantRowValue $row 'SessionsEnded')) }
                if ((Get-SISupportGrantRowValue $row 'UserPresent') -eq '1' -and (Get-SISupportGrantRowValue $row 'ReadOnlyHeld') -ne '1') { & $Say 'WARN' ('{0}: WARNING the Support app is not in its read-only role' -f $db) }
            } catch {
                $w = Get-SISupportGrantErrorResult $_
                if (-not $bad) { $bad = $w }
                & $Say 'WARN' ('{0}: the support grant could not be closed -- {1} (it ends at its maxUntil; the sweep retries)' -f $db, $_.Exception.Message)
            }
        }
        $res.Level = $req.Level
        $res.Until = (Format-SISupportGrantUtc $NowUtc)
        $res.Databases = $rows.ToArray()
        if ($bad) { return (& $finish $bad) }
        & $finish 'ok'
    } catch {
        & $Say 'WARN' ('the support grant job failed: {0}' -f $_.Exception.Message)
        & $finish 'failed'
    }
}

# =====================================================================================================================
#  #1540 (framework SUPPORT-ACCESS-1 points 2 + 3; Invardia DESIGN ch 7, heartbeatstate.ts, live 1.0.1545)
#    SupportLevels    the support levels this install's UPDATER applies (its portal consent step's list):
#                     Invardia sends the level 'read' only to an install that lists it, else 'troubleshoot' in its place
#    SupportSessions  the support sessions THIS install's support grant job opened, newest first, at most 20:
#                     [{ openedUtc, untilUtc, closedUtc (null = still open, or ended by itself at untilUtc),
#                        level troubleshoot | setup, reason?, ticket?, openedBy? }] -- each heartbeat's list replaces the stored one
#  THE RECORD: the grant job's own -- cfg.InstallState 'SupportSessions' in the Pro database (a JSON array in the wire shape),
#  written by the job right after an open or a close it carried out (the procedures' read-back: the granted level, the
#  until it reads back), read by the heartbeat. The engine identity reads and writes cfg.InstallState already; it is NOT
#  granted a read of the journal cfg.SupportGrant (SEC-CHANGE-1 point 1). Display only: nothing ever grants from it.
# =====================================================================================================================
$script:SISupportSessions = [ordered]@{
    State     = 'SupportSessions'
    Max       = 20
    Levels    = @('troubleshoot', 'setup')
    # Invardia's shapes (packages/core heartbeatstate.ts SupportSessions): a field that does not fit is left out of its entry
    ReasonMax = 500; TicketMax = 40; TicketRx = '^[A-Za-z0-9#-]+$'; ByMax = 254
}

function Get-SISupportLevelsWire {
    <# PURE. #1540: the heartbeat's state field SupportLevels -- the levels the updater applies. MUST equal
       Get-SISupportPortalAppliedLevels (the updater's portal consent step; the engine never loads that file -- a test
       holds the two equal). #>
    'none', 'read', 'troubleshoot', 'setup'
}

function Get-SISupportSessionRecordReadSql {
    <# PURE. READ ONLY: the session record (Value, '' when there is none). #>
    "SELECT ISNULL((SELECT Value FROM cfg.InstallState WHERE Name = N'$($script:SISupportSessions.State)'), N'') AS Value;"
}

function Get-SISupportSessionRecordSaveSql {
    <# PURE. The session record written ONLY IF it still reads what this writer read (@Prev; '' = there was none): compare
       and swap in ONE statement each, so two grant executions never lose an entry (review round 1) -- the one that lost the
       race reads again and writes again. ONE row back: Saved (1 = written, 0 = someone else wrote first). Nothing else. #>
    $n = $script:SISupportSessions.State
    "SET NOCOUNT ON; DECLARE @n int = 0;`n" +
    "IF EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'$n')`n" +
    "BEGIN UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = LEFT(@By, 256) WHERE Name = N'$n' AND Value = @Prev; SET @n = @@ROWCOUNT; END`n" +
    "ELSE IF @Prev = N''`n" +
    "BEGIN INSERT cfg.InstallState (Name, Value, UpdatedBy) SELECT N'$n', @Value, LEFT(@By, 256) WHERE NOT EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'$n'); SET @n = @@ROWCOUNT; END`n" +
    "SELECT @n AS Saved;"
}

function ConvertTo-SISupportSessionUtc {
    <# PURE. A time as the wire carries it (yyyy-MM-ddTHH:mm:ssZ), '' when it is not a time. #>
    param($Value)
    if ($null -eq $Value -or "$Value".Trim() -eq '') { return '' }
    if ($Value -is [datetime]) { return (Format-SISupportGrantUtc $Value) }
    $d = [datetime]::MinValue
    if (-not [datetime]::TryParse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$d)) { return '' }
    Format-SISupportGrantUtc $d
}

function ConvertTo-SISupportSessionId {
    <# PURE. SUPPORT-ACCESS-1 point 3: a support session id as the wire carries it -- the value lower-cased when it is then
       exactly ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$, else '' (the field is left off). #>
    param($Value)
    $v = ("" + $Value).Trim().ToLowerInvariant()
    if ($v -cmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { $v } else { '' }
}

function ConvertTo-SISupportSessionsWire {
    <#
        PURE. The session record (a JSON text, or the parsed entries) -> the SupportSessions array exactly in Invardia's shape:
        newest first (by openedUtc), at most 20; an entry without openedUtc / untilUtc or with a level off the list is left
        out; reason / ticket / openedBy only when they fit (else that key alone is left out); closedUtc always there (null =
        not closed before its end). '' or nothing = @() (no session recorded). Throws on a record that is not JSON.
    #>
    param([AllowNull()]$Record)
    $c = $script:SISupportSessions
    $items = @()
    if ($null -eq $Record) { $items = @() }
    elseif ($Record -is [string]) {
        if ($Record.Trim()) {
            # the times EXACTLY as written: PowerShell 7 would turn them into dates (-DateKind String where it is there)
            $cj = @{ InputObject = $Record; ErrorAction = 'Stop' }
            if ((Get-Command -Name ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $cj.DateKind = 'String' }
            $items = @(ConvertFrom-Json @cj | ForEach-Object { $_ })
        }
    }
    else { $items = @($Record) }
    $get = { param($o, $n) if ($null -eq $o) { $null } elseif ($o -is [System.Collections.IDictionary]) { if ($o.Contains($n)) { $o[$n] } else { $null } } elseif ($o.PSObject.Properties[$n]) { $o.$n } else { $null } }
    $ctl = '[\x00-\x1F\x7F]'
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($i in @($items | ForEach-Object { $_ } | Where-Object { $null -ne $_ })) {
        $op = ConvertTo-SISupportSessionUtc (& $get $i 'openedUtc'); $un = ConvertTo-SISupportSessionUtc (& $get $i 'untilUtc')
        $lv = ("" + (& $get $i 'level')).Trim().ToLowerInvariant()
        if (-not $op -or -not $un -or $lv -notin $c.Levels) { continue }
        $cl = ConvertTo-SISupportSessionUtc (& $get $i 'closedUtc')
        $e = [ordered]@{ openedUtc = $op; untilUtc = $un; closedUtc = $(if ($cl) { $cl } else { $null }); level = $lv }
        $rs = ("" + (& $get $i 'reason')).Trim(); if ($rs -and $rs.Length -le $c.ReasonMax -and $rs -notmatch $ctl) { $e.reason = $rs }
        $tk = ("" + (& $get $i 'ticket')).Trim(); if ($tk -and $tk.Length -le $c.TicketMax -and $tk -cmatch $c.TicketRx) { $e.ticket = $tk }
        $by = ("" + (& $get $i 'openedBy')).Trim(); if ($by -and $by.Length -le $c.ByMax -and $by -notmatch $ctl) { $e.openedBy = $by }
        # SUPPORT-ACCESS-1 point 3 (Invardia 1.0.1798, additive): the back office's session id the session was opened for --
        # sent only as a lower-case GUID, else the key alone is left out
        $sid = ConvertTo-SISupportSessionId (& $get $i 'sessionId'); if ($sid) { $e.sessionId = $sid }
        $out.Add([pscustomobject]$e)
    }
    # unrolled on purpose: callers collect it with @( ) (none = nothing)
    $out | Sort-Object -Property @{ Expression = { $_.openedUtc }; Descending = $true } | Select-Object -First $c.Max
}

function Add-SISupportSessionEvent {
    <#
        PURE. The session record after one OK open or close of the grant job (-Event: the job's report -- action, level,
        untilUtc, atUtc, reason, ticket, openedBy; result must be ok, else the list is unchanged):
          open   a new entry first: opened now, until the read-back maxUntil, the GRANTED level, the request's reason /
                 ticket / who
          close  every entry not closed yet whose until is still ahead is closed now (one close ends every open grant: one
                 Support app user, one membership per role)
        Returns the list (newest first, at most 20) in the wire shape.
    #>
    param([AllowNull()]$Sessions, [Parameter(Mandatory)]$Event)
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($s in @(ConvertTo-SISupportSessionsWire -Record $Sessions)) { $list.Add($s) }
    $get = { param($n) if ($Event -is [System.Collections.IDictionary]) { $Event[$n] } elseif ($Event.PSObject.Properties[$n]) { $Event.$n } else { $null } }
    if ("$(& $get 'result')" -ne 'ok') { return (ConvertTo-SISupportSessionsWire -Record $list.ToArray()) }
    $at = ConvertTo-SISupportSessionUtc (& $get 'atUtc')
    if (-not $at) { return (ConvertTo-SISupportSessionsWire -Record $list.ToArray()) }
    switch ("$(& $get 'action')") {
        'open' {
            $list.Insert(0, [pscustomobject][ordered]@{ openedUtc = $at; untilUtc = (& $get 'untilUtc'); closedUtc = $null; level = (& $get 'level')
                                                        reason = (& $get 'reason'); ticket = (& $get 'ticket'); openedBy = (& $get 'openedBy') })
        }
        'close' {
            foreach ($s in $list) { if (-not $s.closedUtc -and [string]$s.untilUtc -gt $at) { $s.closedUtc = $at } }
        }
        'session' {
            # SUPPORT-ACCESS-1 point 3: Invardia's answer names the support session open NOW (supportConsent.sessionId, and
            # openedUtc = its first start): it is kept with the newest session of this record that is still open, has no id
            # yet and opened at or after that start (10 minutes' clock slack) -- so the session, once closed, reports the id it
            # was opened for. An id already on record, a malformed id or no such session = nothing changes.
            $sid = ConvertTo-SISupportSessionId (& $get 'sessionId')
            if ($sid -and -not @($list | Where-Object { $_.PSObject.Properties['sessionId'] -and [string]$_.sessionId -eq $sid }).Count) {
                $from = ConvertTo-SISupportSessionUtc (& $get 'sessionOpenedUtc')
                $floor = if ($from) { Format-SISupportGrantUtc (([datetime]::Parse($from, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal')).AddMinutes(-10)) } else { '' }
                $cand = @($list | Where-Object { -not $_.closedUtc -and -not $_.PSObject.Properties['sessionId'] -and [string]$_.openedUtc -ge $floor -and [string]$_.untilUtc -gt $at } |
                    Sort-Object -Property @{ Expression = { $_.openedUtc }; Descending = $true })
                # review L-e: with no readable start to match against, the id goes only to the ONE open session without an id
                # (two or more = it cannot be told which -- nothing is attached)
                $hit = if ($from) { $cand | Select-Object -First 1 } elseif ($cand.Count -eq 1) { $cand[0] } else { $null }
                if ($hit) { $hit | Add-Member -NotePropertyName 'sessionId' -NotePropertyValue $sid -Force }
            }
        }
    }
    ConvertTo-SISupportSessionsWire -Record $list.ToArray()
}

function Save-SISupportSessionEvent {
    <#
        The grant job's record of one OK open / close, in the Pro database (-Invoke { param($Sql, $Params, $Mode) }): read,
        changed (Add-SISupportSessionEvent), written. Returns one line for the job's log. NEVER throws: a record that cannot
        be read or written is said, and the grant itself is not affected.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)]$Event, [string]$By = 'caj-si-support-grant')
    try {
        $get = { param($n) if ($Event -is [System.Collections.IDictionary]) { $Event[$n] } elseif ($Event.PSObject.Properties[$n]) { $Event.$n } else { $null } }
        if ("$(& $get 'result')" -ne 'ok' -or "$(& $get 'action')" -notin 'open', 'close', 'session') { return '' }
        # read, change, write only if nobody wrote in between (compare and swap); lost the race = read again, at most 5 times
        for ($try = 1; $try -le 5; $try++) {
            # #1540 round 2: ONE value in mode scalar -- the one mode BOTH seam kinds run (the grant job's record seam and the
            # heartbeat's Pro settings store, which runs 'rows' as a non-query and answers nothing)
            $prev = Read-SISupportGrantValue -Invoke $Invoke -Sql (Get-SISupportSessionRecordReadSql)
            $before = @()
            try { $before = @(ConvertTo-SISupportSessionsWire -Record $prev) } catch { $before = @() }   # an unreadable record starts again
            $after = @(Add-SISupportSessionEvent -Sessions $before -Event $Event)
            # nothing on record and nothing to add (a close of a session no record knows): the record is never written empty
            if (-not $after.Count) { return '' }
            $json = if ($after.Count) { ConvertTo-Json -InputObject ([object[]]$after) -Depth 4 -Compress } else { '[]' }
            # SUPPORT-ACCESS-1 point 3: a session id that changes nothing (already kept, or no session it belongs to) writes nothing
            if ("$(& $get 'action')" -eq 'session') {
                $was = if ($before.Count) { ConvertTo-Json -InputObject ([object[]]@(ConvertTo-SISupportSessionsWire -Record $before)) -Depth 4 -Compress } else { '[]' }
                if ($was -eq $json) { return '' }
            }
            $saved = Read-SISupportGrantValue -Invoke $Invoke -Sql (Get-SISupportSessionRecordSaveSql) -Params @{ Value = $json; Prev = $prev; By = $By }
            if ($saved -eq '') { return ('support sessions: the database gave no answer to the write -- the {0} is not recorded (the grant is not affected)' -f "$(& $get 'action')") }
            if ($saved -eq '1') { return ('support sessions: the {0} is recorded ({1} session(s) on record)' -f $(if ("$(& $get 'action')" -eq 'session') { 'support session id' } else { "$(& $get 'action')" }), $after.Count) }
        }
        'support sessions: the record changed under this job five times -- the {0} is not recorded (the grant is not affected)' -f "$(& $get 'action')"
    } catch {
        $m = ($_.Exception.Message -split "`n")[0]
        'support sessions: the record could not be written ({0}) -- the grant is not affected' -f $m
    }
}

function Get-SISupportSessionsField {
    <#
        READ ONLY. The heartbeat's SupportSessions from the record (-Invoke: the Pro database). @{ Wire (array, @() when none
        is recorded; $null = could not be read -> the field is LEFT OUT); Line }. NEVER throws.
    #>
    param([scriptblock]$Invoke, [AllowNull()][object[]]$Rows)
    try {
        # #1540 round 2: the record read in mode scalar (see Save-SISupportSessionEvent) -- the heartbeat hands its Pro settings store
        $val = if ($PSBoundParameters.ContainsKey('Rows')) { Get-SISupportGrantRowValue (@($Rows | Where-Object { $null -ne $_ })[0]) 'Value' } elseif ($Invoke) { Read-SISupportGrantValue -Invoke $Invoke -Sql (Get-SISupportSessionRecordReadSql) } else { return [pscustomobject]@{ Wire = $null; Line = 'support sessions: not sent -- no Pro database' } }
        $w = @(ConvertTo-SISupportSessionsWire -Record $val)
        [pscustomobject]@{ Wire = [object[]]$w; Line = ('support sessions: {0} on record' -f $w.Count) }
    } catch { [pscustomobject]@{ Wire = $null; Line = ('support sessions: not sent this time -- {0}' -f (($_.Exception.Message -split "`n")[0])) } }
}

function Save-SISupportSessionIdFromAnswer {
    <#
        SUPPORT-ACCESS-1 point 3 (Invardia 1.0.1798, additive): the heartbeat's answer (Send-SIHeartbeatTick's result:
        SupportSessionId + SupportSessionOpenedUtc, from supportConsent.sessionId / openedUtc) names the support session open
        now -- kept with this install's own session record (Add-SISupportSessionEvent 'session'), so the session, once it is
        reported closed, carries the id it was opened for and closes Invardia's record on the same heartbeat. No id, a
        malformed id, or nothing to change = nothing written ('' back). Display only: never grants anything. NEVER throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, $Result, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        if ($null -eq $Result -or -not $Result.PSObject.Properties['SupportSessionId']) { return '' }
        $sid = ConvertTo-SISupportSessionId $Result.SupportSessionId
        if (-not $sid) { return '' }
        $opened = if ($Result.PSObject.Properties['SupportSessionOpenedUtc']) { [string]$Result.SupportSessionOpenedUtc } else { '' }
        Save-SISupportSessionEvent -Invoke $Invoke -By 'caj-si-heartbeat' -Event ([pscustomobject]@{ action = 'session'; result = 'ok'; atUtc = (Format-SISupportGrantUtc $NowUtc); sessionId = $sid; sessionOpenedUtc = $opened })
    } catch { 'support sessions: the support session id was not kept ({0})' -f (($_.Exception.Message -split "`n")[0]) }
}

# =====================================================================================================================
#  #1540 (b) (Invardia 2026-12-04, REQUIRED in 3.1.81): WHEN SUPPORT GOES DOWN, AN OPEN GRANT IS CLOSED AT ONCE -- never left
#  to its maxUntil. WHERE: the heartbeat job (engine\heartbeat\Invoke-SIHeartbeat.ps1), on every half-hourly tick, right
#  after its sweep. Why there and not in the updater or the grant job:
#    * the heartbeat is the component that gets Invardia's answer (support.state, supportConsent.level) every half hour --
#      the updater asks GET /api/support/consent once a night, the grant job runs only when a request is on its queue;
#    * the heartbeat already runs as the engine, which holds EXECUTE on the signed cfg.SupportGrantClose (the updater does
#      not, and is not given it); the close is the SAME signed path as an explicit close: it removes exactly what the opens
#      added and ends the Support app's sessions -- never the user, never the read-only role, never another principal;
#    * closing only ever LOWERS access: nothing here can open or raise anything (SECAUDIT-1a: the engine can never raise a
#      level), so taking the trigger from the heartbeat's answer keeps framework point 2 (the level is APPLIED only by the
#      updater from its own call).
#  CLOSE when a grant is open AND one of: Invardia's answer says supportConsent.level read | none; Invardia's answer says
#  support.state closed (explicitly -- an answer without it is never "closed"); this install's own consent row is gone (the
#  updater applied read / none); a session at set-up is open and the level is now troubleshoot. ONE plain line says what was
#  closed and why.
#  THE LEVEL HEARD (cfg.InstallState 'SupportLevelHeard'): only the updater changes the consent, and that can be hours after the
#  customer lowered the level. So the heartbeat keeps the level Invardia told it, and the support job looks at it before it
#  opens: it can only LOWER what the consent gives, and it ends when an update has read the level itself after that.
# =====================================================================================================================
function Get-SISupportLevelDownText {
    <# PURE. The one sentence about a lower level set in the Invardia portal ('' for setup or an unknown level). #>
    param([AllowNull()][AllowEmptyString()][string]$Level)
    switch ("$Level".Trim().ToLowerInvariant()) {
        'none'         { 'the support level set in the Invardia portal is now None' }
        'read'         { 'the support level set in the Invardia portal is now Read only' }
        'troubleshoot' { 'the support level set in the Invardia portal is now Troubleshoot (no session at Set-up)' }
        default        { '' }
    }
}

function Read-SISupportLevelHeard {
    <# READ ONLY. The level heard that counts now: none | read | troubleshoot, '' (nothing lower was heard, or an update has read
       the level since), '?' (the record is there but not readable). Throws when the database can't be read. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    $sql = "SET NOCOUNT ON; DECLARE @h nvarchar(max), @c nvarchar(max), @lv nvarchar(40), @at nvarchar(40), @read nvarchar(40);`n" +
        "IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT @h = MAX(CASE WHEN Name = N'SupportLevelHeard' THEN Value END), @c = MAX(CASE WHEN Name = N'SupportConsentPortal' THEN Value END) FROM cfg.InstallState WHERE Name IN (N'SupportLevelHeard', N'SupportConsentPortal');`n" +
        "IF ISJSON(@h) = 1 SELECT @lv = LOWER(JSON_VALUE(@h, N'`$.level')), @at = JSON_VALUE(@h, N'`$.atUtc');`n" +
        "IF ISJSON(@c) = 1 SET @read = JSON_VALUE(@c, N'`$.checkedUtc');`n" +
        "SELECT CASE WHEN @h IS NULL OR @lv = N'setup' THEN N'' WHEN @lv IS NULL OR @lv NOT IN (N'none', N'read', N'troubleshoot') OR @at IS NULL THEN N'?' WHEN @read >= @at THEN N'' ELSE @lv END AS Heard;"
    (Read-SISupportGrantValue -Invoke $Invoke -Sql $sql).Trim()
}

function Save-SISupportLevelHeard {
    <# The level Invardia told this install (none | read | troubleshoot | setup), kept with the time. setup is written only over an
       earlier lower one. '' back when it is kept or there is nothing to keep, else why not. NEVER throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [AllowNull()][AllowEmptyString()][string]$Level, [string]$By = 'caj-si-heartbeat')
    $lv = "$Level".Trim().ToLowerInvariant()
    if ($lv -notin 'none', 'read', 'troubleshoot', 'setup') { return '' }
    try {
        $n = Read-SISupportGrantValue -Invoke $Invoke -Params @{ Level = $lv; By = $By } -Sql (
            "SET NOCOUNT ON; DECLARE @v nvarchar(200) = N'{`"level`":`"' + @Level + N'`",`"atUtc`":`"' + CONVERT(nvarchar(19), SYSUTCDATETIME(), 126) + N'Z`"}';`n" +
            "IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL`nBEGIN`n" +
            # the row is there first (looked for under a lock), then it is written: with two jobs at once the later level is kept, none is refused
            "    IF @Level <> N'setup' INSERT cfg.InstallState (Name, Value, UpdatedBy) SELECT N'SupportLevelHeard', @v, LEFT(@By, 256) WHERE NOT EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'SupportLevelHeard');`n" +
            "    UPDATE cfg.InstallState SET Value = @v, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = LEFT(@By, 256) WHERE Name = N'SupportLevelHeard';`nEND`nSELECT N'1' AS Kept;")
        if ($n -eq '1') { '' } else { 'the database gave no answer' }
    } catch { ($_.Exception.Message -split "`n")[0] }
}

function Get-SISupportCloseReason {
    <#
        PURE. Why an open support grant must be closed now -- '' = no close.
          -Status       Get-SISupportGrantStatus's answer (read NOW, after the answer)
          -ProDatabase  the Pro database's name: ITS row (by Database) carries the consent this install applies; no such row
                        (it could not be read) = the consent reason is not used (round 2: never another database's row)
          -AnswerState / -AnswerLevel / -AnswerUtc   Invardia's heartbeat answer (Get-SISupportFromAnswer) and WHEN it was
                        received; -Sessions: the session record (ConvertTo-SISupportSessionsWire). Round 2 (a stale answer
                        must not close a fresh session): the answer is acted on ONLY when no session still running was opened
                        AT or AFTER the answer's time -- such a session is the next tick's answer's to judge. No answer time =
                        the answer is not used. The consent-row reason needs no answer and is used as it is.
    #>
    param($Status, [AllowEmptyString()][AllowNull()][string]$AnswerState, [AllowEmptyString()][AllowNull()][string]$AnswerLevel,
          [AllowNull()]$AnswerUtc, [AllowNull()][object[]]$Sessions, [AllowEmptyString()][AllowNull()][string]$ProDatabase)
    if ($null -eq $Status -or $null -eq $Status.Wire) { return '' }
    $w = $Status.Wire
    $open = if ($w -is [System.Collections.IDictionary]) { [bool]$w['jitOpen'] } else { [bool]$w.jitOpen }
    if (-not $open) { return '' }
    $lv = "$AnswerLevel".Trim().ToLowerInvariant()
    $down = ''
    $setupOpen = ("$(if ($w -is [System.Collections.IDictionary]) { $w['jitLevel'] } elseif ($w.PSObject.Properties['jitLevel']) { $w.jitLevel })" -eq 'setup')
    if ($lv -in 'read', 'none' -or ($lv -eq 'troubleshoot' -and $setupOpen)) { $down = Get-SISupportLevelDownText -Level $lv }
    elseif ("$AnswerState".Trim().ToLowerInvariant() -eq 'closed') { $down = 'Invardia says the support session is closed' }
    if ($down) {
        $at = ConvertTo-SISupportSessionUtc $AnswerUtc
        if ($at) {
            $fresh = @(@($Sessions) | Where-Object { $null -ne $_ -and -not $_.closedUtc -and [string]$_.openedUtc -ge $at })
            if (-not $fresh.Count) { return $down }
        }
    }
    if ("$ProDatabase".Trim()) {
        $pro = @($Status.Rows | Where-Object { $null -ne $_ -and (Get-SISupportGrantRowValue $_ 'Database') -eq "$ProDatabase".Trim() })[0]
        if ($null -ne $pro -and -not (Get-SISupportGrantRowValue $pro 'Consent')) { return 'this install''s support consent is now Read only or None (no session may stay open)' }
        # support has more than the customer agrees to now: the session ends, and a new one opens at the lower level
        if ($null -ne $pro -and $setupOpen -and (Get-SISupportGrantRowValue $pro 'Consent') -eq 'troubleshoot') { return 'this install''s support consent is now Troubleshoot, and a session at Set-up is open' }
    }
    ''
}

function Invoke-SISupportGrantCloseNow {
    <#
        The open grant closed at once on every product database (-Databases: ordered @{ <database> = seam }, the Pro database
        first) through the signed cfg.SupportGrantClose -- the same call as an explicit close. Returns @{ Closed; RolesRemoved;
        SessionsEnded; SessionsNotEnded; Failed = @(); Line }. NEVER throws; a database that fails is named and the sweep /
        the next tick tries again.
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Databases, [Parameter(Mandatory)][string]$Reason, [string]$By = 'caj-si-heartbeat')
    $closed = 0; $removed = 0; $ended = 0; $notEnded = 0; $failed = New-Object System.Collections.Generic.List[string]
    $p = @{ RequestId = [guid]::NewGuid().ToString(); Reason = ('closed at once: ' + $Reason); StartedBy = $By }
    if ($p.Reason.Length -gt 200) { $p.Reason = $p.Reason.Substring(0, 200) }
    foreach ($db in @($Databases.Keys)) {
        try {
            $row = Read-SISupportGrantRow -Invoke $Databases[$db] -Sql (Get-SISupportGrantCallSql -Name Close) -Params $p
            $n = 0
            foreach ($k in 'Closed', 'RolesRemoved', 'SessionsEnded', 'SessionsNotEnded') {
                $n = 0; [void][int]::TryParse((Get-SISupportGrantRowValue $row $k), [ref]$n)
                switch ($k) { 'Closed' { $closed += $n } 'RolesRemoved' { $removed += $n } 'SessionsEnded' { $ended += $n } 'SessionsNotEnded' { $notEnded += $n } }
            }
            if ((Get-SISupportGrantRowValue $row 'RolesStillHeld') -notin '', '0') { $failed.Add(('{0}: a role is still held after the close' -f $db)) }
        } catch { $failed.Add(('{0}: {1}' -f $db, (($_.Exception.Message -split "`n")[0]))) }
    }
    $line = 'support access: closed at once -- {0}: {1} open grant marker(s) closed, {2} role membership(s) removed, {3} session(s) of the Support app ended{4}; the read-only access stays (at support level None the database setup job removes it)' -f `
        $Reason, $closed, $removed, $ended, $(if ($notEnded) { (' ({0} could not be ended)' -f $notEnded) } else { '' })
    if ($failed.Count) { $line = $line + ' -- NOT everywhere: ' + ($failed.ToArray() -join '; ') + ' (the next tick tries again)' }
    # closed because the customer lowered the level: a new request may not open above it before the next update has read it too
    $heardLevel = @('none', 'read', 'troubleshoot' | Where-Object { (Get-SISupportLevelDownText -Level $_) -ceq $Reason })[0]
    if ($heardLevel) {
        $notKept = Save-SISupportLevelHeard -Invoke @($Databases.Values)[0] -Level $heardLevel -By $By
        if ($notKept) { $line = $line + (' -- the lower level could not be kept ({0}): until the next update a new signed request can still open a session' -f $notKept) }
    }
    [pscustomobject]@{ Closed = $closed; RolesRemoved = $removed; SessionsEnded = $ended; SessionsNotEnded = $notEnded; Failed = $failed.ToArray(); Line = $line }
}

function Get-SISupportGrantDatabases {
    <#
        The install's product databases, the Pro database FIRST (it holds the consent): ordered @{ <database> = seam }, each
        signed in as the job (New-SIRecordSqlInvoke). The identity ledger and the data database where the install has them
        (each on its own server setting); the same database twice is once. Empty when no Pro database is configured.
    #>
    $out = [ordered]@{}
    $proSrv = [string]$global:SI_ProSqlServer; $proDb = [string]$global:SI_ProSqlDatabase
    if (-not $proSrv.Trim() -or -not $proDb.Trim()) { return $out }
    $out[$proDb] = New-SIRecordSqlInvoke -Server $proSrv -Database $proDb
    $ledSrv = $(if ([string]$global:SI_LedgerSqlServer) { [string]$global:SI_LedgerSqlServer } else { $proSrv })
    if ([string]$global:SI_LedgerDatabase -and -not $out.Contains([string]$global:SI_LedgerDatabase)) { $out[[string]$global:SI_LedgerDatabase] = New-SIRecordSqlInvoke -Server $ledSrv -Database ([string]$global:SI_LedgerDatabase) }
    $datSrv = $(if ([string]$global:SI_Pro_DataSqlServer) { [string]$global:SI_Pro_DataSqlServer } else { $proSrv })
    if ([string]$global:SI_Pro_DataSqlDatabase -and -not $out.Contains([string]$global:SI_Pro_DataSqlDatabase)) { $out[[string]$global:SI_Pro_DataSqlDatabase] = New-SIRecordSqlInvoke -Server $datSrv -Database ([string]$global:SI_Pro_DataSqlDatabase) }
    $out
}

