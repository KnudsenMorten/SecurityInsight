#Requires -Version 7.2
<#
    SECURITYINSIGHT PRO -- THE SUPPORT GRANT JOB'S SIDE OF A SUPPORT CHANGE REQUEST (owner 2026-12-16: "build the support
    add-person action"; framework SUPPORT-CHANGE-SIGNED-1 point 4: on a queue path the receiving job checks the request
    itself). The design: engine\_shared\SI-SupportAccessAdd.ps1 and DESIGN.md "Support adds a person".

    caj-si-support-grant reads every message on si-support-requests. A message shaped { requestB64, signed } is a CHANGE
    request, never an open / close: it is deleted from the queue (answered once), checked here in the rule's order with the
    queue's own insertion time as its receipt (Test-SISupportAccessAddRequest), and -- valid -- handed over AS RECEIVED to the
    updater as ONE row cfg.InstallState 'SupportChange:<requestId>' (the engine writes that table already; the database
    sets the row's time). The updater is then asked for an apply-settings run through its wake queue (the engine's one
    right there); with the queue start off at this install, the updater's next run applies it. NOTHING about who may sign
    in is written here: the engine is DENIED every write on cfg.AccessAssignment.

    #1712 (a): a request refused HERE (schema, signature, expired, replay, consent ...) is on the audit trail too, as
    support.change.refuse -- the same action the updater writes for one it refuses.

    ONE line per request:  SUPPORT-CHANGE stage=intake action=access requestId=<id> result=<queued|code> principal=.. role=..
    Seams: -Invoke (the Pro database, mode 'rows' / 'scalar'), -Wake { param($RequestId) } (a line or ''), -Verify (tests).
    PS 7.2+; strict-mode safe; no module.
#>

if (-not (Get-Command -Name Test-SISupportAccessAddRequest -ErrorAction SilentlyContinue)) {
    . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), '_shared', 'SI-SupportAccessAdd.ps1'))
}

function Invoke-SISupportAccessAddWake {
    <# Asks the updater for an apply-settings run through si-wake-updater (the engine's Message Sender right there). '' when the
       queue start is off at this install (the updater's next run applies the change), else the line. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$RequestId, [string]$SIRoot = (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)))
    try {
        if (-not (Get-Command -Name Send-SIWakeRequest -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($SIRoot, 'engine', '_shared', 'SI-WakeSend.ps1')) }
        # the wake helpers read in mode 'reader'; the job's record seam calls that mode 'rows'. A PLAIN block, never
        # .GetNewClosure(): the record seam names its function (Invoke-SIRecordSqlDb), which a closure cannot see. The inner
        # seam has its own name: inside Get-SIWakeAccount '$Invoke' is this very block.
        $__scSeam = $Invoke
        $rd = { param($s, $p, $m) & $__scSeam $s $p $(if ($m -eq 'reader') { 'rows' } else { $m }) }
        $acct = Get-SIWakeAccount -Invoke $rd
        if (-not $acct) { return 'the updater''s queue start is off at this install -- its next run applies the change' }
        $w = Send-SIWakeRequest -Account $acct -Target 'updater' -Mode 'apply-settings' -By 'caj-si-support-grant' -Reason ('support change ' + $RequestId) -Send { param($wq, $wt) $null = Send-SIQueueMessage -Account $acct -Queue $wq -Text $wt }
        if ($w.Ok) { return ('the updater is asked for an apply-settings run ({0})' -f $w.Line) }
        ('the updater could not be asked ({0}) -- its next run applies the change' -f $w.Why)
    } catch { ('the updater could not be asked ({0}) -- its next run applies the change' -f (($_.Exception.Message -split "`n")[0])) }
}

function Invoke-SISupportAccessAddIntake {
    <#
        ONE change request (-Message @{ Id; Inserted (UTC); Text }, -Change: ConvertFrom-SISupportAccessAddMessage's answer).
        Returns @{ Result (queued | a refusal code | failed); RequestId; Line; Why }. NEVER throws.
    #>
    param([Parameter(Mandatory)]$Message, [Parameter(Mandatory)]$Change, [scriptblock]$Invoke, [Parameter(Mandatory)][datetime]$NowUtc,
          [scriptblock]$Wake, [scriptblock]$Verify, [scriptblock]$Say)
    if (-not $Say) { $Say = { param($l, $t) } }
    $rid = [string]$Change.RequestId
    $done = {
        param($result, $why, $body)
        $line = Get-SISupportAccessAddLine -Stage intake -RequestId $rid -Result $result -Principal $(if ($body) { $body.Principal } else { '' }) -Role $(if ($body) { $body.Role } else { '' }) -ChangeId $null
        if ($why) { & $Say $(if ($result -eq 'queued') { 'INFO' } else { 'WARN' }) ('support change request {0}: {1}' -f $(if ($rid) { $rid } else { '(no id)' }), $why) }
        if ($result -ne 'queued' -and $Invoke) {
            $sayNot = { param($t) & $Say 'WARN' ('support change request {0}: its refusal could not be written to the audit trail{1}' -f $(if ($rid) { $rid } else { '(no id)' }), $t) }
            try {
                if (-not (Get-Command -Name Write-SIAuditEvent -ErrorAction SilentlyContinue)) { $af = [IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'pro-settings', 'SI-Audit.ps1'); if (Test-Path -LiteralPath $af) { . $af } }
                # (nothing of an unverified request is taken as a fact: its id and the result only, the person it names only when its body was read)
                $aw = @{ Invoke = $Invoke; Action = 'support.change.refuse'; ActorSource = 'job'; Outcome = $(if ($result -eq 'failed') { 'error' } else { 'refused' }); CorrelationId = $rid
                         Target = $(if ($body -and "$($body.Principal)") { [string]$body.Principal } else { 'access-add' }); Reason = $(if ($why) { '{0}: {1}' -f $result, $why } else { [string]$result })
                         After = [ordered]@{ requestId = $rid; result = [string]$result; stage = 'intake'; role = $(if ($body) { [string]$body.Role } else { '' }); claimed = $false }; NoAttribution = $true; Log = { param($l, $m) } }
                if (-not (Write-SIAuditEvent @aw)) { & $sayNot '' }
            } catch { & $sayNot (' ({0})' -f ("$($_.Exception.Message)" -split "`n")[0]) }
        }
        [pscustomobject]@{ Result = $result; RequestId = $rid; Line = $line; Why = [string]$why }
    }
    try {
        if (-not $Change.Ok) { return (& $done 'schema' $Change.Why $null) }
        if (-not $Invoke) { return (& $done 'not-prepared' 'this install has no Pro database -- a support change cannot be made here' $null) }
        $inserted = [datetime]::MinValue
        try { $inserted = [datetime]::SpecifyKind(([datetime]$Message.Inserted).ToUniversalTime(), 'Utc') } catch { return (& $done 'expired' 'the queue gave no insertion time for the request' $null) }
        # this install's own records, read as the engine (each a plain read it holds today)
        $inst = Read-SISupportGrantRow -Invoke $Invoke -Sql (Get-SISupportAccessAddHandoverSql -Name Install)
        $install = @{ EnvironmentId = (Get-SISupportGrantRowValue $inst 'EnvironmentId'); InstallId = (Get-SISupportGrantRowValue $inst 'InstallId') }
        $level = Get-SISupportGrantRowValue $inst 'SupportLevel'
        $st = Read-SISupportGrantRow -Invoke $Invoke -Sql (Get-SISupportGrantCallSql -Name Status)
        $consent = Get-SISupportGrantRowValue $st 'Consent'
        $sessions = Read-SISupportOpenSessions -Invoke $Invoke
        $tp = @{ Message = $Change; Install = $install; ReceivedUtc = $inserted; NowUtc = $NowUtc; Consent = $consent; RecordedLevel = $level; Sessions = @($sessions) }
        if ($Verify) { $tp.Verify = $Verify }
        $v = Test-SISupportAccessAddRequest @tp
        if ($v.RequestId) { $rid = [string]$v.RequestId }
        if (-not $v.Ok) { return (& $done $v.Code ('refused ({0}): {1}' -f $v.Code, $v.Why) $v.Body) }
        # a request that waited on the queue until its time was over is refused, as a repair is (it is at most 15 minutes good)
        if ($NowUtc.ToUniversalTime() -gt ([datetime]$v.ExpiresUtc).AddMinutes((Get-SISupportAccessAddContract).SkewMinutes)) { return (& $done 'expired' 'refused (expired): the request waited on the queue until its time had ended -- ask again' $v.Body) }
        $val = ConvertTo-SISupportAccessAddHandoverValue -Text ([string]$Message.Text) -InsertedUtc $inserted
        $saved = Read-SISupportGrantValue -Invoke $Invoke -Sql (Get-SISupportAccessAddHandoverSql -Name Write) -Params @{ Name = ((Get-SISupportAccessAddContract).HandoverPrefix + $rid); Value = $val }
        if ("$saved" -ne '1') { return (& $done 'replay' 'refused (replay): this request was handed over before' $v.Body) }
        $wl = if ($Wake) { try { [string](& $Wake $rid) } catch { 'the updater could not be asked -- its next run applies the change' } } else { Invoke-SISupportAccessAddWake -Invoke $Invoke -RequestId $rid }
        & $done 'queued' ('checked and handed over to the updater ({0} {1}, ticket {2}){3}' -f $v.Body.Role, $v.Body.Principal, $v.Envelope['ticket'], $(if ($wl) { ' -- ' + $wl } else { '' })) $v.Body
    } catch {
        & $done 'failed' ('the request could not be checked: ' + (($_.Exception.Message -split "`n")[0])) $null
    }
}
