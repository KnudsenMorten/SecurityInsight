#Requires -Version 5.1
<#
    SECURITYINSIGHT PRO -- THE SUPPORT GRANT JOB'S GATE: AN OPEN RUNS ONLY ON INVARDIA'S SIGNATURE (framework
    SUPPORT-CHANGE-SIGNED-1 v1 points 1, 3, 4, 5 and 6; owner decision 500b88c4 "A) Invardia-signed requests"; SI #1667).

    WHAT REACHES THE QUEUE si-support-requests (the job caj-si-support-grant is the engine, point 4: one verification here
    covers points 5 and 6):
      * an OPEN -- only in the signed queue form, ONE raw JSON object with exactly two keys:
            { "requestB64": <base64 of the request bytes>, "signed": { "envelopeB64", "signature", "keyId" } }
        requestB64 decodes to today's request (the six SI_SUPPORT_* / SI_AUDIT_STARTED_BY keys, UTF-8 without a BOM);
        an open in raw JSON is refused 'unsigned' -- there is no observe for an application caller;
      * a CLOSE -- today's raw JSON, unsigned (point 1: a request that only REMOVES access may run unsigned). A close inside
        the signed form is refused 'target' (the envelope has no close target).

    THE CHECKS, in this order, the first failure stops (nothing is granted): the message's shape; the signature with a PINNED
    support-change key only (the helper's Test-SupportChangeSignature, vendored 1.0.3 -- never the update key, never the
    support-query key); the schema invardia.support-change/1; the envelope's closed field set; its OWN product (si),
    environmentId and installId (cfg.SupportQueryInstall, written only by the updater -- the engine is denied every write
    there); issuedAt not more than 2 minutes after the message reached the queue; the queue's own InsertionTime not after
    expiresAt, and this job's clock not more than 24 hours past expiresAt; action support-session + target { op open, hours
    1-8 }; bodySha256 = SHA-256 of the decoded requestB64 bytes (never re-serialised); the request itself (today's rules);
    the request is an open whose SI_SUPPORT_MAXUNTIL is at most issuedAt + hours (+2 min); SI_SUPPORT_TICKET equals the
    envelope's ticket. THE CONSENT is the signed procedure's (the lower of the asked and the consented level: an admin grant
    needs 'setup'); THE NONCE is claimed ONCE in the add-person journal cfg.SupportChangeJournal (the one replay store, through
    cfg.SupportChangeClaim), in the SAME transaction as the open (SI-SupportGrant.ps1, Get-SISupportChangeOpenSql).

    The receipt time is the queue's InsertionTime (set by the storage service, never by a writer of the message).
    PURE except the -Install / -Signature seams. PS 5.1 syntax; the signature step needs the helper (PowerShell 7.2+),
    loaded by the job script -- not loaded = every signed open refused 'keyid' (fail closed).
#>

$script:SISupportChange = [ordered]@{
    Product         = 'si'
    Schema          = 'invardia.support-change/1'
    Action          = 'support-session'
    Fields          = @('schema', 'requestId', 'product', 'environmentId', 'installId', 'action', 'target', 'bodySha256', 'reason', 'ticket', 'requestedBy', 'issuedAt', 'expiresAt', 'nonce')
    MaxSignedBytes  = 8192
    ValidityMinutes = 15
    SkewMinutes     = 2
    PastExpiryHours = 24
    MaxHours        = 8
    TicketRx        = '^SUP-[A-Za-z0-9][A-Za-z0-9-]{0,59}$'
    # the result word of each refusal: refused-<code> (lower case: the log line keeps [a-z0-9-] only)
    Codes           = @('unsigned', 'shape', 'keyid', 'signature', 'schema', 'envelope', 'install', 'issuedat', 'expired', 'target', 'body', 'request', 'ticket', 'replay', 'store')
}

function Get-SISupportChangeContract { $script:SISupportChange }

function Get-SISupportChangeInstallSql {
    <# PURE. READ ONLY: the install's own Invardia environment and install id -- the updater's record (the engine may only read it). #>
    "SELECT CASE WHEN OBJECT_ID(N'cfg.SupportQueryInstall') IS NULL THEN N'' ELSE ISNULL((SELECT EnvironmentId FROM cfg.SupportQueryInstall WHERE Id = 1), N'') END AS EnvironmentId, " +
    "CASE WHEN OBJECT_ID(N'cfg.SupportQueryInstall') IS NULL THEN N'' ELSE ISNULL((SELECT InstallId FROM cfg.SupportQueryInstall WHERE Id = 1), N'') END AS InstallId, " +
    "CASE WHEN OBJECT_ID(N'cfg.SupportQueryInstall') IS NULL THEN N'' ELSE ISNULL((SELECT SupportAppId FROM cfg.SupportQueryInstall WHERE Id = 1), N'') END AS SupportAppId;"
}

function ConvertFrom-SISupportChangeInstallRow {
    <# PURE. The row -> @{ EnvironmentId; InstallId; SupportAppId } (lower-case GUIDs, '' when not there or not a GUID). #>
    param($Row)
    $g = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
    $get = { param($k) if ($null -eq $Row) { '' } elseif ($Row -is [System.Collections.IDictionary]) { "$($Row[$k])".Trim() } elseif ($Row -is [System.Data.DataRow]) { $v = $Row[$k]; if ($v -is [System.DBNull]) { '' } else { "$v".Trim() } } elseif ($Row.PSObject.Properties[$k]) { "$($Row.$k)".Trim() } else { '' } }
    $e = & $get 'EnvironmentId'; $i = & $get 'InstallId'; $a = & $get 'SupportAppId'
    [pscustomobject]@{ EnvironmentId = $(if ($e -match $g) { $e.ToLowerInvariant() } else { '' }); InstallId = $(if ($i -match $g) { $i.ToLowerInvariant() } else { '' }); SupportAppId = $(if ($a -match $g) { $a.ToLowerInvariant() } else { '' }) }
}

function Get-SISupportChangeInstallMissingText {
    <# PURE. The reason when the install's own Invardia ids are not recorded (or not usable): what to do. #>
    'this install''s Invardia environment and install id are not recorded yet, so no signed request can be checked. SecurityInsight''s updater records them in its support-query step (cfg.SupportQueryInstall) once Invardia has registered the install for support queries. Run the update once (start the job caj-si-updater on Operations > Jobs), then ask again.'
}

function Get-SISupportChangeClaimedId {
    <# PURE. The requestId a signed message CLAIMS (its envelope read WITHOUT trusting it) -- only to match the answer line to the
       sender's own request; '' when it cannot be read. Never decides anything. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    try {
        $m = ConvertFrom-SISupportChangeJson -Text "$Text".Trim()
        if ($null -eq $m -or -not $m.Contains('signed') -or $m['signed'].Kind -ne 'object' -or -not $m['signed'].Value.Contains('envelopeB64')) { return '' }
        $b = [Convert]::FromBase64String([string]$m['signed'].Value['envelopeB64'].Value)
        $e = ConvertFrom-SISupportChangeJson -Text ([Text.Encoding]::UTF8.GetString($b))
        if ($null -ne $e -and $e.Contains('requestId') -and $e['requestId'].Kind -eq 'string' -and [string]$e['requestId'].Value -cmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { return [string]$e['requestId'].Value }
    } catch { }
    ''
}
function ConvertFrom-SISupportChangeJson {
    <#
        PURE. ONE JSON object -> an ordered dictionary of its members, each @{ Kind = string | integer | object | other; Value }
        (an object's members the same way, one level down). $null when the text is not one JSON object or names a key twice.
        System.Text.Json (PowerShell 7): times stay text exactly as written, numbers stay numbers.
    #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ($null -eq $Text -or -not ('System.Text.Json.JsonDocument' -as [type])) { return $null }
    $doc = $null
    try { $doc = [System.Text.Json.JsonDocument]::Parse($Text) } catch { return $null }
    try {
        $read = $null
        $read = {
            param($el, [int]$depth)
            $o = [ordered]@{}
            foreach ($p in $el.EnumerateObject()) {
                if ($o.Contains([string]$p.Name)) { return $null }
                $v = $p.Value
                switch ($v.ValueKind) {
                    ([System.Text.Json.JsonValueKind]::String) { $o[[string]$p.Name] = @{ Kind = 'string'; Value = $v.GetString() } }
                    ([System.Text.Json.JsonValueKind]::Number) { $n = [long]0; if ($v.TryGetInt64([ref]$n)) { $o[[string]$p.Name] = @{ Kind = 'integer'; Value = $n } } else { $o[[string]$p.Name] = @{ Kind = 'other'; Value = $null } } }
                    ([System.Text.Json.JsonValueKind]::Object) {
                        if ($depth -ge 1) { $o[[string]$p.Name] = @{ Kind = 'other'; Value = $null } }
                        else { $inner = & $read $v ($depth + 1); if ($null -eq $inner) { return $null }; $o[[string]$p.Name] = @{ Kind = 'object'; Value = $inner } }
                    }
                    default { $o[[string]$p.Name] = @{ Kind = 'other'; Value = $null } }
                }
            }
            , $o
        }
        if ($doc.RootElement.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) { return $null }
        $r = & $read $doc.RootElement 0
        if ($null -eq $r) { return $null }
        , $r
    } finally { $doc.Dispose() }
}

function Test-SISupportChangeSignedForm {
    <# PURE. Is the queue message's text meant as the signed form (a JSON object that carries the key requestB64)? Only the
       form decides which path checks it -- a raw request never carries that key. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $t = "$Text".Trim()
    if (-not $t.StartsWith('{')) { return $false }
    $o = ConvertFrom-SISupportChangeJson -Text $t
    if ($null -eq $o) { return ($t -match '"requestB64"\s*:') }
    $o.Contains('requestB64')
}

function ConvertFrom-SISupportChangeUtc {
    <# PURE. An ISO-8601 UTC text ending in Z -> [datetime] UTC, or $null. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ("$Text" -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?Z$') { return $null }
    $d = [datetime]::MinValue
    if (-not [datetime]::TryParse($Text, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$d)) { return $null }
    [datetime]::SpecifyKind($d, 'Utc')
}

function Get-SISupportChangeSha256Hex {
    <# PURE. 64 lower-case hex of the bytes. #>
    param([byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { (($sha.ComputeHash([byte[]]$Bytes) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $sha.Dispose() }
}

function Test-SISupportGrantGate {
    <#
        THE GATE of one queue message (see the header). -Text: the message text; -InsertedUtc: the queue's InsertionTime;
        -NowUtc: this job's clock; -Install { } -> @{ EnvironmentId; InstallId } (called only for a signed message);
        -Signature { param($Signed) } -> the helper's answer (default: Test-SupportChangeSignature).
        Returns @{ Ok; Code ('' = a raw request that is not valid: bad-request as before | one of the contract's Codes);
        Why; Request (ConvertFrom-SISupportGrantMessage's answer, on Ok); Signed (on a signed Ok: RequestId; Nonce; Ticket;
        RequestedBy; KeyId; IssuedUtc; ExpiresUtc; ReceivedUtc; Hours) }. NEVER throws.
    #>
    param([AllowNull()][AllowEmptyString()][string]$Text, [datetime]$InsertedUtc = [datetime]::MinValue, [Parameter(Mandatory)][datetime]$NowUtc,
          [scriptblock]$Install, [scriptblock]$Signature)
    $c = $script:SISupportChange
    $claimed = Get-SISupportChangeClaimedId -Text $Text
    $no = { param($code, $why) [pscustomobject]@{ Ok = $false; Code = $code; Why = $why; Request = $null; Signed = $null; ClaimedId = $claimed } }
    try {
        # ---- a raw request: a close as today; an open is refused (no observe for an application caller) ----
        if (-not (Test-SISupportChangeSignedForm -Text $Text)) {
            $r = ConvertFrom-SISupportGrantMessage -Text $Text -NowUtc $NowUtc
            if (-not $r.Ok) { return (& $no '' $r.Why) }
            if ($r.Action -eq 'open') { return (& $no 'unsigned' 'a support-session open must carry Invardia''s signature (the signed queue form { requestB64, signed })') }
            return [pscustomobject]@{ Ok = $true; Code = ''; Why = ''; Request = $r; Signed = $null }
        }
        # ---- the signed form ----
        if ([Text.Encoding]::UTF8.GetByteCount($Text) -gt $c.MaxSignedBytes) { return (& $no 'shape' ('the message is larger than {0} bytes' -f $c.MaxSignedBytes)) }
        $shapeWhy = 'the signed message is not { requestB64, signed: { envelopeB64, signature, keyId } }'
        $m = ConvertFrom-SISupportChangeJson -Text $Text.Trim()
        if ($null -eq $m -or @($m.Keys).Count -ne 2 -or -not $m.Contains('requestB64') -or -not $m.Contains('signed')) { return (& $no 'shape' $shapeWhy) }
        if ($m['requestB64'].Kind -ne 'string' -or $m['signed'].Kind -ne 'object') { return (& $no 'shape' $shapeWhy) }
        $s = $m['signed'].Value
        if (@($s.Keys).Count -ne 3) { return (& $no 'shape' $shapeWhy) }
        foreach ($k in 'envelopeB64', 'signature', 'keyId') { if (-not $s.Contains($k) -or $s[$k].Kind -ne 'string') { return (& $no 'shape' $shapeWhy) } }
        $reqBytes = $null
        try { $reqBytes = [Convert]::FromBase64String([string]$m['requestB64'].Value) } catch { $reqBytes = $null }
        if ($null -eq $reqBytes -or $reqBytes.Length -eq 0) { return (& $no 'shape' 'requestB64 is not base64') }
        $signed = [ordered]@{ envelopeB64 = [string]$s['envelopeB64'].Value; signature = [string]$s['signature'].Value; keyId = [string]$s['keyId'].Value }

        # 1. the signature -- a PINNED support-change key only (the helper refuses the update and the support-query kid)
        $sig = $null
        if ($Signature) { $sig = & $Signature $signed }
        elseif (Get-Command -Name Test-SupportChangeSignature -ErrorAction SilentlyContinue) { $sig = Test-SupportChangeSignature -Request $signed }
        else { return (& $no 'keyid' 'Invardia''s signature check is not loaded here, so no key is pinned and no signed request can be checked') }
        $sigOk = $false; if ($sig -is [System.Collections.IDictionary]) { $sigOk = [bool]$sig['Ok'] } elseif ($sig) { $sigOk = [bool]$sig.Ok }
        $sg = { param($n) if ($sig -is [System.Collections.IDictionary]) { $sig[$n] } elseif ($sig -and $sig.PSObject.Properties[$n]) { $sig.$n } else { $null } }
        if (-not $sigOk) {
            $code = ("$(& $sg 'Refused')").ToLowerInvariant(); if ($code -notin 'keyid', 'signature') { $code = 'signature' }
            $why = "$(& $sg 'Reason')"; if (-not $why) { $why = 'the signature does not verify' }
            return (& $no $code $why)
        }
        $envBytes = [byte[]](& $sg 'EnvelopeBytes')
        $keyId = "$(& $sg 'KeyId')"

        # 2. the schema
        $envText = $null
        try { $envText = (New-Object System.Text.UTF8Encoding($false, $true)).GetString($envBytes) } catch { $envText = $null }
        $e = ConvertFrom-SISupportChangeJson -Text $envText
        if ($null -eq $e) { return (& $no 'schema' 'the envelope is not JSON') }
        if (-not $e.Contains('schema') -or $e['schema'].Kind -ne 'string' -or [string]$e['schema'].Value -cne $c.Schema) { return (& $no 'schema' ('the envelope''s schema is not {0}' -f $c.Schema)) }

        # 3. the closed field set and each field's shape
        $bad = { param($f) & $no 'envelope' ('the envelope field {0} is missing or not of its shape' -f $f) }
        foreach ($k in @($e.Keys)) { if ($c.Fields -cnotcontains [string]$k) { return (& $bad ([string]$k -replace '[^\w.-]', '?')) } }
        foreach ($k in $c.Fields) { if (-not $e.Contains($k)) { return (& $bad $k) } }
        $str = { param($k) if ($e[$k].Kind -eq 'string') { [string]$e[$k].Value } else { $null } }
        $uuid = '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        foreach ($k in 'product', 'environmentId', 'installId', 'action') { if ($null -eq (& $str $k)) { return (& $bad $k) } }
        if ((& $str 'requestId') -cnotmatch $uuid) { return (& $bad 'requestId') }
        if ((& $str 'nonce') -cnotmatch '^[0-9a-f]{32}$') { return (& $bad 'nonce') }
        if ((& $str 'bodySha256') -cnotmatch '^[0-9a-f]{64}$') { return (& $bad 'bodySha256') }
        if ((& $str 'ticket') -cnotmatch $c.TicketRx) { return (& $bad 'ticket') }
        $reason = & $str 'reason'
        if ($null -eq $reason -or -not $reason.Trim() -or $reason.Length -gt 200 -or $reason -match '[\x00-\x1F\x7F]') { return (& $bad 'reason') }
        $by = & $str 'requestedBy'
        if ($null -eq $by -or $by.Length -gt 254 -or $by -match '[\x00-\x1F\x7F]' -or -not ($by -ceq 'auto-apply' -or $by -match '^[^@\s]+@[^@\s]+\.[^@\s]+$')) { return (& $bad 'requestedBy') }
        $issued = ConvertFrom-SISupportChangeUtc (& $str 'issuedAt'); if ($null -eq $issued) { return (& $bad 'issuedAt') }
        $expires = ConvertFrom-SISupportChangeUtc (& $str 'expiresAt'); if ($null -eq $expires) { return (& $bad 'expiresAt') }
        if ($expires -le $issued -or $expires -gt $issued.AddMinutes($c.ValidityMinutes)) { return (& $bad 'expiresAt') }
        if ($e['target'].Kind -ne 'object') { return (& $bad 'target') }

        # 4. its OWN product, environment and install
        if ((& $str 'product') -cne $c.Product) { return (& $no 'install' ('the request is for another product ({0})' -f ((& $str 'product') -replace '[^\w.-]', '?'))) }
        $inst = $null
        try { if ($Install) { $inst = & $Install } } catch { $inst = $null }
        $ie = if ($inst) { "$($inst.EnvironmentId)".Trim().ToLowerInvariant() } else { '' }
        $ii = if ($inst) { "$($inst.InstallId)".Trim().ToLowerInvariant() } else { '' }
        if (-not $ie -or -not $ii) { return (& $no 'install' (Get-SISupportChangeInstallMissingText)) }
        if ((& $str 'environmentId').ToLowerInvariant() -cne $ie) { return (& $no 'install' 'the request is for another environment') }
        if ((& $str 'installId').ToLowerInvariant() -cne $ii) { return (& $no 'install' 'the request is for another install') }

        # 5. the time: the QUEUE's InsertionTime is the receipt time
        if ($InsertedUtc -eq [datetime]::MinValue) { return (& $no 'expired' 'the time the message reached the queue is not known') }
        $at = $InsertedUtc.ToUniversalTime()
        if ($issued -gt $at.AddMinutes($c.SkewMinutes)) { return (& $no 'issuedat' ('issuedAt is more than {0} minutes after the message reached the queue' -f $c.SkewMinutes)) }
        if ($at -gt $expires) { return (& $no 'expired' 'the message reached the queue after the request expired') }
        if ($NowUtc.ToUniversalTime() -gt $expires.AddHours($c.PastExpiryHours)) { return (& $no 'expired' ('the request expired more than {0} hours ago' -f $c.PastExpiryHours)) }

        # 6. action + target
        if ((& $str 'action') -cne $c.Action) { return (& $no 'target' ('the action is not {0}' -f $c.Action)) }
        $t = $e['target'].Value
        $hours = 0
        if (@($t.Keys).Count -ne 2 -or -not $t.Contains('op') -or -not $t.Contains('hours') -or $t['op'].Kind -ne 'string' -or [string]$t['op'].Value -cne 'open' -or
            $t['hours'].Kind -ne 'integer' -or [long]$t['hours'].Value -lt 1 -or [long]$t['hours'].Value -gt $c.MaxHours) { return (& $no 'target' ('the target is not {{ op: open, hours 1-{0} }}' -f $c.MaxHours)) }
        $hours = [int]$t['hours'].Value

        # 7. the body: the EXACT decoded bytes, never re-serialised
        if ((Get-SISupportChangeSha256Hex -Bytes $reqBytes) -cne (& $str 'bodySha256')) { return (& $no 'body' 'bodySha256 does not match the request bytes') }

        # 8. the request itself, derived from those bytes
        $reqText = $null
        try { $reqText = (New-Object System.Text.UTF8Encoding($false, $true)).GetString($reqBytes) } catch { $reqText = $null }
        if ($null -eq $reqText) { return (& $no 'request' 'the request bytes are not UTF-8') }
        $r = ConvertFrom-SISupportGrantMessage -Text $reqText -NowUtc $NowUtc
        if (-not $r.Ok) { return (& $no 'request' $r.Why) }
        if ($r.Action -ne 'open') { return (& $no 'target' 'the request is not an open') }
        if ($r.MaxUntilUtc -gt $issued.AddHours($hours).AddMinutes($c.SkewMinutes)) { return (& $no 'target' ('SI_SUPPORT_MAXUNTIL is later than issuedAt + {0} hours' -f $hours)) }

        # 9. the ticket
        if (-not "$($r.Ticket)") { return (& $no 'ticket' 'SI_SUPPORT_TICKET is missing') }
        if ([string]$r.Ticket -cne (& $str 'ticket')) { return (& $no 'ticket' 'SI_SUPPORT_TICKET is not the envelope''s ticket') }

        [pscustomobject]@{ Ok = $true; Code = ''; Why = ''; Request = $r
            Signed = [pscustomobject]@{ RequestId = (& $str 'requestId'); Nonce = (& $str 'nonce'); Ticket = (& $str 'ticket'); RequestedBy = $by; KeyId = $keyId
                                        IssuedUtc = $issued; ExpiresUtc = $expires; ReceivedUtc = $at; Hours = $hours; Reason = $reason }; ClaimedId = (& $str 'requestId') }
    } catch { & $no 'shape' ('the message could not be read ({0})' -f (($_.Exception.Message -split "`n")[0])) }
}

function Get-SISupportChangeOpenSql {
    <#
        PURE. A SIGNED open on the Pro database, ONE transaction (owner decision a916bd92; framework SUPPORT-CHANGE-SIGNED-1
        point 6 (d)): the request id + nonce CLAIMED in the add-person journal through cfg.SupportChangeClaim (the one procedure
        the engine may run there -- one INSERT, Action 'support-session'), then the released, signed cfg.SupportGrantOpen,
        UNCHANGED (its own transaction nests). A request id or nonce seen before -- by an earlier open OR an add-person request
        -- breaks the journal's unique keys and rolls the whole open back ('replay'); a refused open leaves no claim
        (SET XACT_ABORT ON rolls both back on any error). Parameters only -- never a value in the text.

        THE CLAIM NOT IN PLACE YET (3.1.99: the procedure is made by the schema step, the engine's EXECUTE by the database setup job
        or the signed grant procedure -- on the day of the update, or while that job cannot run, the right may be missing). The open
        is STILL signed, checked by the same gate, and used once: the request id + nonce of EVERY signed open -- claimed in the journal or
        not -- are kept in the install's own record cfg.InstallState 'SupportOpenOnce' (the engine writes that table already -- no new
        right), in the same transaction, under one lock, and that record is looked at on every signed open. So a request used before the
        claim was there is a replay after it, and one claimed in the journal is a replay also when the claim's right is gone later.
        THE FALLBACK ENDS once the claim was in place: its first claim leaves cfg.InstallState 'SupportClaimSeen', and from then on an
        open without the claim's right is refused ('refused-store', 51968) -- never back to the mutable record alone.
        Entries stay two days after they expire (the gate refuses an expired request by itself). An unsigned open is never accepted.
    #>
    @"
SET NOCOUNT ON; SET XACT_ABORT ON;
DECLARE @iss datetime2(0) = CONVERT(datetime2(0), REPLACE(@IssuedUtc, N'Z', N''), 126);
DECLARE @exp datetime2(0) = CONVERT(datetime2(0), REPLACE(@ExpiresUtc, N'Z', N''), 126);
DECLARE @rcv datetime2(0) = CONVERT(datetime2(0), REPLACE(@ReceivedUtc, N'Z', N''), 126);
DECLARE @lk int, @once nvarchar(max), @new nvarchar(max);
BEGIN TRANSACTION;
EXEC @lk = sys.sp_getapplock @Resource = N'si-support-open-once', @LockMode = N'Exclusive', @LockOwner = N'Transaction', @LockTimeout = 60000;
IF @lk < 0 THROW 51965, N'another support request is being recorded -- try again', 1;
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT @once = Value FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'SupportOpenOnce';
DECLARE @bad bit = CASE WHEN @once IS NOT NULL AND ISJSON(@once) <> 1 THEN 1 ELSE 0 END;
IF @bad = 1 SET @once = NULL;   -- (only the claim can tell then: refused below when it is not in place)
IF @once IS NOT NULL AND EXISTS (SELECT 1 FROM OPENJSON(@once) WITH (r nvarchar(36), n nvarchar(32)) AS j WHERE j.r = @RequestId OR j.n = @Nonce)
    THROW 51966, N'SupportOpenOnce: this signed request was used before', 1;
IF ISNULL(HAS_PERMS_BY_NAME(N'cfg.SupportChangeClaim', N'OBJECT', N'EXECUTE'), 0) = 1
BEGIN
    EXEC cfg.SupportChangeClaim @RequestId = @RequestId, @Nonce = @Nonce, @KeyId = @KeyId, @Hours = @Hours, @Ticket = @Ticket, @RequestedBy = @RequestedBy, @Reason = @ClaimReason, @IssuedUtc = @iss, @ExpiresUtc = @exp, @ReceivedUtc = @rcv;
    -- the claim is in place: remembered (SupportClaimSeen), so a later open without it never falls back to the install's own record
    -- (nested: a database without the table never reaches the statement that names it)
    IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
        IF NOT EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'SupportClaimSeen')
            INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'SupportClaimSeen', CONVERT(nvarchar(19), SYSUTCDATETIME(), 126), N'caj-si-support-grant');
END
ELSE
BEGIN
    IF @bad = 1 OR OBJECT_ID(N'cfg.InstallState') IS NULL THROW 51967, N'the install''s record of used support requests (SupportOpenOnce) cannot be read -- nothing was granted', 1;
    -- the fallback is only for the time BEFORE the claim was ever in place: once it was, its absence refuses the open (refused-store)
    IF EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'SupportClaimSeen') THROW 51968, N'the claim of signed support requests (cfg.SupportChangeClaim) was in place here and is not any more -- nothing was granted', 1;
END
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    SET @new = (SELECT q.r, q.n, q.x FROM (
                    SELECT j.r, j.n, j.x FROM OPENJSON(ISNULL(@once, N'[]')) WITH (r nvarchar(36), n nvarchar(32), x nvarchar(19)) AS j
                    WHERE TRY_CONVERT(datetime2(0), j.x, 126) > DATEADD(DAY, -2, SYSUTCDATETIME())
                    UNION ALL SELECT CONVERT(nvarchar(36), @RequestId), CONVERT(nvarchar(32), @Nonce), CONVERT(nvarchar(19), @exp, 126)) AS q FOR JSON PATH);
    UPDATE cfg.InstallState SET Value = @new, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'caj-si-support-grant' WHERE Name = N'SupportOpenOnce';
    IF @@ROWCOUNT = 0 INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'SupportOpenOnce', @new, N'caj-si-support-grant');
END
EXEC cfg.SupportGrantOpen @RequestId = @RequestId, @Level = @Level, @MaxUntilUtc = @MaxUntilUtc, @Reason = @Reason, @Ticket = @Ticket, @StartedBy = @StartedBy;
COMMIT TRANSACTION;
"@
}

function Get-SISupportChangeClaimReadySql {
    <# PURE. READ ONLY, one value: '1' this identity may run cfg.SupportChangeClaim here, '0' not (not made, or not granted yet). #>
    "SELECT CONVERT(nvarchar(1), ISNULL(HAS_PERMS_BY_NAME(N'cfg.SupportChangeClaim', N'OBJECT', N'EXECUTE'), 0)) AS Ready;"
}

function Get-SISupportChangeClaimHowText {
    <# PURE. Who puts the claim's right in place, and the way that needs no database access. #>
    'the database setup job caj-si-dbinit puts it in place: the updater tries it again every hour, and Invardia support can start it without any database access (setup\Start-SIDbInitJob.ps1 -Apply: it adds the job''s identity to the SQL admin group when it is missing)'
}

function Test-SISupportChangeReplayError {
    <# PURE. Is a failed signed open the journal's unique keys (this request id or nonce claimed before)? #>
    param($ErrorRecord)
    $ex = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } else { $ErrorRecord }
    for ($x = $ex; $null -ne $x; $x = $x.InnerException) {
        if ([string]$x.Message -match 'PK_SupportChangeJournal|UQ_SupportChangeJournal_Nonce|SupportOpenOnce: this signed request was used before') { return $true }
        if ($x.PSObject.Properties['Number']) { try { if ([int]$x.Number -in 2627, 2601 -and [string]$x.Message -match 'SupportChangeJournal') { return $true } } catch { } }
    }
    $false
}

function Test-SISupportChangeStoreError {
    <# PURE. Is a failed signed open one that could not be RECORDED as used (the claim refused although it looked ready, or the
       install's own record SupportOpenOnce not readable / not writable)? Then the open is refused 'store'. #>
    param($ErrorRecord)
    $ex = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } else { $ErrorRecord }
    for ($x = $ex; $null -ne $x; $x = $x.InnerException) {
        $m = [string]$x.Message
        if ($m -match 'SupportChangeClaim' -and $m -match '(?i)permission was denied|Could not find stored procedure') { return $true }
        if ($m -match 'cfg\.SupportChangeClaim\) was in place here and is not any more') { return $true }
        if ($m -match 'SupportOpenOnce\) cannot be read' -or ($m -match "object 'InstallState'" -and $m -match '(?i)permission was denied')) { return $true }
        if ($x.PSObject.Properties['Number']) { try { if ([int]$x.Number -in 229, 2812 -and $m -match 'SupportChangeClaim') { return $true } } catch { } }
    }
    $false
}

function Get-SISupportChangeStoreText {
    <# PURE. What a 'store' refusal says. #>
    'the support grant job could not record the signed request as used (neither through cfg.SupportChangeClaim nor in the install''s own record), so nothing was granted -- {0}. Then ask again.' -f (Get-SISupportChangeClaimHowText)
}
function Get-SISupportGrantRequestLine {
    <# PURE. The answer line of ONE signed request, matched by the sender on its requestId:
       SUPPORT-GRANT-REQUEST request=<requestId> result=<word> verified=<yes|no> -- the order Invardia's opener names
       (Connect-InvardiaSupport.ps1 Get-InvardiaSignedOpenConfirmText); verified=no: the id was read from an envelope
       whose signature did not (or could not) verify, so it is only what the message CLAIMED. #>
    param([Parameter(Mandatory)][string]$RequestId, [Parameter(Mandatory)][string]$Result, [bool]$Verified = $false)
    $id = if ($RequestId -cmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { $RequestId } else { 'unknown' }
    $r = ($Result -replace '[^a-z0-9-]', '').ToLowerInvariant(); if (-not $r) { $r = 'failed' }
    'SUPPORT-GRANT-REQUEST request={0} result={1} verified={2}' -f $id, $r, $(if ($Verified) { 'yes' } else { 'no' })
}

function Get-SISupportGrantSignedStartedBy {
    <# PURE. The journal's "started by" of a signed open: the Invardia staff person who asked, with the Support session's id
       when the request named one ("... (session <id>)" -- a close of that session finds the open by it), at most 256 chars. #>
    param([Parameter(Mandatory)][string]$RequestedBy, [AllowEmptyString()][string]$StartedBy = '')
    $s = 'Invardia Support: ' + $RequestedBy.Trim()
    if ("$StartedBy" -match '\(session\s+([^\s()]+)\)') { $s = $s + (' (session {0})' -f $Matches[1]) }
    if ($s.Length -gt 256) { $s = $s.Substring(0, 256) }
    $s
}
