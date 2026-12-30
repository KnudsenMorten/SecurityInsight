#Requires -Version 7.2
<#
    SECURITYINSIGHT PRO -- A SUPPORT CHANGE REQUEST: "ADD A PERSON" (owner 2026-12-16: "build the support add-person action"). Framework SUPPORT-CHANGE-SIGNED-1 (the
    Invardia-signed change request, verified by the product itself) and SUPPORT-SETTABLE-1 (an open session, ticket + reason,
    the product's normal save path, audited, shown to the customer) -- with the owner's narrow exception for ADDING a person.

    THE PATH (DESIGN.md "Support adds a person"):
      1. Invardia puts ONE message on the install's support queue si-support-requests (the Support app's only right there):
            { "requestB64": "<base64 of the body>", "signed": { "envelopeB64", "signature", "keyId" } }
         the envelope (invardia.support-change/1, framework SUPPORT-ADD-PERSON-1): requestId, product 'si', environmentId,
         installId, action 'access-add', target EXACTLY { principal (object id | UPN), principalType User | Group, role Reader |
         Admin | SuperAdmin, scope 'all' }, bodySha256 (of the decoded requestB64 bytes), reason, ticket (SUP-...), requestedBy,
         issuedAt, expiresAt (<= 15 minutes), nonce -- as Invardia's back office builds it (Get-InvardiaSignedSupportRequest
         -Action access-add). The body (UTF-8 JSON) is the SAME object as the target: { principal, principalType, role, scope }
         (Invardia's tool sends -Body = the target); its own fields must equal the signed target's.
         The same { requestB64, signed } shape also carries a SIGNED SESSION OPEN (action support-session): only an envelope that
         names action 'access-add' is this path's; every other one is left to the grant job's open / close path.
      2. caj-si-support-grant (the engine identity) checks it (Test-SISupportAccessAddRequest, the queue's own insertion time as
         the receipt) and hands it over AS RECEIVED to the updater: one row cfg.InstallState 'SupportChange:<requestId>'
         (the engine may write that table; the database sets the row's time), then asks the updater for an apply-settings
         run through its wake queue. engine\support-grant\SI-SupportAccessAddIntake.ps1.
      3. caj-si-updater (its own identity: db_datawriter, Directory.Read.All -- no new right) checks EVERYTHING again from the
         stored bytes, claims the nonce ONCE (cfg.SupportChangeJournal), looks the person up in the install's own tenant and
         writes through the Access page's own statement (setup\_shared\SI-AccessWrite.ps1): add or raise only.
         setup\_shared\SI-SupportAccessAddApply.ps1.

    THIS FILE is the part both sides share, and it is PURE: the message shape, the checks in the rule's order, the plan (add /
    raise / already / would-lower), the line Invardia reads. The signature step is Invardia's shared helper's
    (engine\_shared\vendor\support-query\SupportQuery.ps1 Test-SupportChangeSignature, vendored byte for byte); it is loaded here.
    PS 7.2+ (the helper's own floor); strict-mode safe; no module.
#>

if (-not (Get-Command -Name Test-SupportChangeSignature -ErrorAction SilentlyContinue)) {
    . ([IO.Path]::Combine($PSScriptRoot, 'vendor', 'support-query', 'SupportQuery.ps1'))
}

$script:SISupportAccessAdd = [ordered]@{
    Schema          = 'invardia.support-change/1'
    Product         = 'si'
    Action          = 'access-add'
    # v1 (coordinator 2026-12-16): the Access page's role with scope "all" -- Delegated (a scoped role) is not offered
    Roles           = @('Reader', 'Admin', 'SuperAdmin')
    PrincipalTypes  = @('User', 'Group')
    Scope           = 'all'
    # SUPPORT-CHANGE-SIGNED-1 point 3 / 5 / 6
    MaxValidMinutes = 15
    SkewMinutes     = 2
    LateHours       = 24
    # the hand-over row is written right after the job read the queue: its database time is at most this long after the
    # queue's insertion time (else the hand-over was held back and the request is not trusted)
    HandoverSlackMinutes = 15
    MaxMessageBytes = 32768
    ReasonMax       = 200
    RequestedByMax  = 256
    TicketRx        = '^SUP-[A-Za-z0-9][A-Za-z0-9-]{0,59}$'
    # the install's recorded support level that allows a support change (framework point 5 lets a product hold changes to 'setup')
    ConsentNeeded   = 'setup'
    EnvelopeFields  = @('schema', 'requestId', 'product', 'environmentId', 'installId', 'action', 'target', 'bodySha256', 'reason', 'ticket', 'requestedBy', 'issuedAt', 'expiresAt', 'nonce')
    # the target (framework SUPPORT-ADD-PERSON-1 point 2) and the body: the same closed field set
    TargetFields    = @('principal', 'principalType', 'role', 'scope')
    BodyFields      = @('principal', 'principalType', 'role', 'scope')
    # the heartbeat field's kind (framework SUPPORT-ADD-PERSON-1 point 8)
    Kind            = 'access-add'
    HandoverPrefix  = 'SupportChange:'
    HandoverBy      = 'caj-si-support-grant'
    # the record the heartbeat may send (SupportChanges, behind its switch): the newest entries, at most this many
    ReportState     = 'SupportChanges'
    ReportMax       = 20
    # who the change history names: the prefix the Access page's "changed by" shows
    ByPrefix        = 'Invardia Support'
}

function Get-SISupportAccessAddContract { $script:SISupportAccessAdd }

function Get-SISupportAccessAddLine {
    <# PURE. THE line Invardia reads, ONE per request and stage (never change its shape):
       SUPPORT-CHANGE stage=<intake|apply> action=access-add requestId=<id|none> result=<word> principal=<id|none> role=<role|none> changeId=<n|none> row=<base64|none>
       row = base64 of the UTF-8 JSON of the row as stored (read back after the write, or as it already was) -- framework
       SUPPORT-ADD-PERSON-1 point 6: Invardia's tool reads the line, never assumes. #>
    param([ValidateSet('intake', 'apply')][string]$Stage, [AllowEmptyString()][AllowNull()][string]$RequestId, [Parameter(Mandatory)][string]$Result,
          [AllowEmptyString()][AllowNull()][string]$Principal, [AllowEmptyString()][AllowNull()][string]$Role, $ChangeId, [AllowEmptyString()][AllowNull()][string]$Row,
          # a repair (SI-SupportRepair.ps1) answers in the same line, with its own action word
          [ValidateSet('access-add', 'repair')][string]$Action = 'access-add')
    $w = { param($v) $x = ("$v" -replace '[^A-Za-z0-9@._:-]', '').Trim(); if ($x) { $x } else { 'none' } }
    $r = ("$Result".ToLowerInvariant() -replace '[^a-z0-9-]', ''); if ($Action -ceq 'repair') { $r = "$Result" -replace '[^A-Za-z0-9-]', '' }; if (-not $r) { $r = 'failed' }
    $rb = if ("$Row".Trim()) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("$Row".Trim())) } else { 'none' }
    'SUPPORT-CHANGE stage={0} action={7} requestId={1} result={2} principal={3} role={4} changeId={5} row={6}' -f $Stage, (& $w $RequestId), $r, (& $w $Principal), (& $w $Role), (& $w $ChangeId), $rb, $Action
}

function Get-SISupportAccessAddValue {
    <# PURE. One key of a hashtable / property of an object ($null when absent), case-sensitive for a hashtable. #>
    param($Object, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { foreach ($k in @($Object.Keys)) { if ([string]$k -ceq $Name) { $v = $Object[$k]; if ($v -is [System.DBNull]) { return $null }; return $v } }; return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { if ($p.Value -is [System.DBNull]) { return $null }; return $p.Value }
    $null
}

function ConvertFrom-SISupportAccessAddMessage {
    <#
        PURE. Is a queue message's text an ADD-PERSON request? $null = no: another kind of message -- the grant job's own open /
        close, raw or SIGNED (a signed session open has the same { requestB64, signed } shape; its envelope names action
        support-session). Only a message whose envelope (read here UNVERIFIED, for routing only -- the checks verify it) names
        action 'access-add' is this path's. Then @{ Ok; Code; Why; RequestB64; Signed; RequestId } -- Ok false when it is not a
        valid one (code 'schema').
    #>
    # -Action: the action routed here (a repair has its own path: SI-SupportRepair.ps1)
    param([AllowNull()][AllowEmptyString()][string]$Text, [string]$Action = $script:SISupportAccessAdd.Action)
    $t = "$Text".Trim()
    if (-not $t.StartsWith('{')) { return $null }
    $o = $null
    try { $o = ConvertFrom-SupportQueryJsonBytes -Bytes ([Text.Encoding]::UTF8.GetBytes($t)) } catch { return $null }
    if ($o -isnot [System.Collections.IDictionary]) { return $null }
    if (-not ($o.ContainsKey('requestB64') -or $o.ContainsKey('signed'))) { return $null }
    # routing: the envelope's action, unverified (an unreadable envelope or another action = not this path's)
    $act = $null
    try {
        $sg = $o['signed']; $eb0 = if ($sg -is [System.Collections.IDictionary] -and $sg['envelopeB64'] -is [string]) { ConvertFrom-SupportQueryBase64 $sg['envelopeB64'] } else { $null }
        if ($eb0) { $e0 = ConvertFrom-SupportQueryJsonBytes -Bytes $eb0; if ($e0 -is [System.Collections.IDictionary]) { $act = $e0['action'] } }
    } catch { $act = $null }
    if ($act -isnot [string] -or $act -cne $Action) { return $null }
    $no = { param($w) [pscustomobject]@{ Ok = $false; Code = 'schema'; Why = $w; RequestB64 = ''; Signed = $null; RequestId = '' } }
    if ([Text.Encoding]::UTF8.GetByteCount($t) -gt $script:SISupportAccessAdd.MaxMessageBytes) { return (& $no ('the change request is larger than {0} bytes' -f $script:SISupportAccessAdd.MaxMessageBytes)) }
    foreach ($k in @($o.Keys)) { if ([string]$k -cnotin 'requestB64', 'signed') { return (& $no 'the change request has a field outside { requestB64, signed }') } }
    if ($o['requestB64'] -isnot [string] -or -not $o['requestB64']) { return (& $no 'requestB64 is missing or not text') }
    $s = $o['signed']
    if ($s -isnot [System.Collections.IDictionary]) { return (& $no 'signed is missing or not an object') }
    foreach ($k in @($s.Keys)) { if ([string]$k -cnotin 'envelopeB64', 'signature', 'keyId') { return (& $no 'signed has a field outside { envelopeB64, signature, keyId }') } }
    foreach ($k in 'envelopeB64', 'signature', 'keyId') { if ($s[$k] -isnot [string] -or -not $s[$k]) { return (& $no ('signed.{0} is missing or not text' -f $k)) } }
    $rid = ''
    try { $eb = ConvertFrom-SupportQueryBase64 $s['envelopeB64']; if ($eb) { $rid = [string](Get-SupportQueryUnverifiedRequestId -EnvelopeBytes $eb) } } catch { $rid = '' }
    [pscustomobject]@{ Ok = $true; Code = ''; Why = ''; RequestB64 = [string]$o['requestB64']; Signed = $s; RequestId = $rid }
}

function ConvertFrom-SISupportAccessAddBody {
    <# PURE. The decoded body bytes -> @{ Ok; Why; Op; Principal; PrincipalType; Role; Scope }. A closed field set, every value
       text; op add; the principal an object id (a GUID) or a user principal name (a Group only by object id); the role on the
       v1 list; scope 'all'. #>
    param([byte[]]$Bytes)
    $c = $script:SISupportAccessAdd
    $no = { param($w) [pscustomobject]@{ Ok = $false; Why = $w; Principal = ''; PrincipalType = ''; Role = ''; Scope = '' } }
    if (-not $Bytes) { return (& $no 'the body is empty or not base64') }
    $b = $null
    try { $b = ConvertFrom-SupportQueryJsonBytes -Bytes $Bytes } catch { return (& $no 'the body is not JSON (or repeats a key)') }
    if ($b -isnot [System.Collections.IDictionary]) { return (& $no 'the body is not a JSON object') }
    foreach ($f in $c.BodyFields) { if (-not $b.ContainsKey($f)) { return (& $no ("the body has no '{0}'" -f $f)) } }
    foreach ($k in @($b.Keys)) { if ($c.BodyFields -cnotcontains [string]$k) { return (& $no 'the body has a field outside the closed field set') } }
    foreach ($f in $c.BodyFields) { if ($b[$f] -isnot [string]) { return (& $no ("'{0}' is not text" -f $f)) } }
    if ($c.PrincipalTypes -cnotcontains $b['principalType']) { return (& $no 'principalType must be User or Group') }
    if ($c.Roles -cnotcontains $b['role']) { return (& $no ('role must be {0}' -f ($c.Roles -join ', '))) }
    if ($b['scope'] -cne $c.Scope) { return (& $no "scope must be 'all' (a scoped role is set on the Access page)") }
    $p = $b['principal'].Trim()
    $isId = $p -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
    $isUpn = $p -match '^[^@\s"''<>()\\/,;]{1,200}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}$'
    if (-not ($isId -or $isUpn)) { return (& $no 'principal must be an Entra object id or a user principal name') }
    if ($b['principalType'] -ceq 'Group' -and -not $isId) { return (& $no 'a group is named by its object id') }
    [pscustomobject]@{ Ok = $true; Why = ''; Principal = $(if ($isId) { $p.ToLowerInvariant() } else { $p }); PrincipalType = $b['principalType']; Role = $b['role']; Scope = $b['scope'] }
}

function ConvertFrom-SISupportAccessAddSessions {
    <# PURE. The sessions the signed procedures opened (Get-SISupportAccessAddHandoverSql -Name Sessions, a JSON array) -> @(@{ Ticket; UntilUtc; Closed; Level }).
       Not readable = no session. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    $out = [System.Collections.Generic.List[object]]::new()
    if (-not "$Value".Trim()) { return , $out.ToArray() }
    $a = $null
    try { $a = ConvertFrom-SupportQueryJsonBytes -Bytes ([Text.Encoding]::UTF8.GetBytes("$Value")) } catch { return , $out.ToArray() }
    # the entries, whatever array shape the JSON reader handed back (an array is never one entry)
    foreach ($e in @($a | ForEach-Object { $_ })) {
        if ($e -isnot [System.Collections.IDictionary]) { continue }
        $u = [datetime]::MinValue
        $un = [string]$e['untilUtc']
        if (-not [datetime]::TryParse($un, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$u)) { continue }
        $cl = $e['closedUtc']
        $out.Add([pscustomobject]@{ Ticket = [string]$e['ticket']; UntilUtc = [datetime]::SpecifyKind($u, 'Utc'); Closed = ($null -ne $cl -and "$cl".Trim() -ne ''); Level = "$($e['level'])".Trim().ToLowerInvariant() })
    }
    , $out.ToArray()
}

function ConvertFrom-SISupportAccessAddUtc {
    <# PURE. An ISO-8601 UTC text ending in Z -> [datetime] (Utc); $null when it is not one. #>
    param([AllowNull()]$Text)
    if ($Text -is [datetime]) { return [datetime]::SpecifyKind(([datetime]$Text).ToUniversalTime(), 'Utc') }
    $s = "$Text"
    if ($s -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?Z$') { return $null }
    $d = [datetime]::MinValue
    if (-not [datetime]::TryParse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$d)) { return $null }
    [datetime]::SpecifyKind($d, 'Utc')
}

function Test-SISupportAccessAddRequest {
    <#
        PURE but for -Verify (the signature step; default: Invardia's Test-SupportChangeSignature over the pinned keys).
        SUPPORT-CHANGE-SIGNED-1 points 5 / 6, stopping at the FIRST failure (nothing changes):
          keyId / signature  the pinned support-change key the request names (never the update or the support-query key)
          schema             the closed field set, every value's shape
          install            its OWN product / environmentId / installId (-Install, read from the install's own record)
          expired            issuedAt not in the future (2 min skew); expiresAt at most 15 min after issuedAt; the RECEIPT
                             (-ReceivedUtc: the queue's insertion time) inside issuedAt .. expiresAt; not 24 h past expiresAt
          body               bodySha256 = SHA-256 of the decoded requestB64 bytes; the body's own shape
          target             action 'access' and target { op, principal, role } = what the body derives
          session / ticket   an OPEN support session of this install (the database's own mark and grant: not closed, until in the
                             future) whose ticket is the envelope's (SUPPORT-SETTABLE-1: only inside an open session) and whose
                             level is setup (a session at troubleshoot looks only)
          consent            the install's recorded support level AND the customer's consent are both 'setup'
        Returns @{ Ok; Code; Why; Trusted (the signature verified); RequestId; Nonce; KeyId; Envelope; Body; IssuedUtc; ExpiresUtc }.
    #>
    param([Parameter(Mandatory)]$Message, [System.Collections.IDictionary]$Install = @{}, [Parameter(Mandatory)][datetime]$ReceivedUtc,
          [Parameter(Mandatory)][datetime]$NowUtc, [AllowNull()][AllowEmptyString()][string]$Consent, [AllowNull()][AllowEmptyString()][string]$RecordedLevel,
          [AllowEmptyCollection()][object[]]$Sessions = @(), [scriptblock]$Verify)
    $c = $script:SISupportAccessAdd
    $r = [ordered]@{ Ok = $false; Code = ''; Why = ''; Trusted = $false; RequestId = [string]$Message.RequestId; Nonce = ''; KeyId = ''; Envelope = $null; Body = $null; IssuedUtc = $null; ExpiresUtc = $null }
    $no = { param($code, $why) $r.Code = $code; $r.Why = $why; [pscustomobject]$r }
    if (-not $Message.Ok) { return (& $no 'schema' ([string]$Message.Why)) }
    if (-not $Verify) { $Verify = { param($Signed) Test-SupportChangeSignature -Request $Signed } }

    # ---- signature + keyId
    $sig = $null
    try { $sig = & $Verify $Message.Signed } catch { return (& $no 'signature' ('the signature could not be checked: ' + (($_.Exception.Message -split "`n")[0]))) }
    if (-not $sig -or -not $sig.Ok) { return (& $no $(if ($sig -and $sig.Refused -eq 'keyId') { 'keyId' } else { 'signature' }) $(if ($sig) { [string]$sig.Reason } else { 'the signature step answered nothing' })) }
    $r.Trusted = $true; $r.KeyId = [string]$sig.KeyId

    # ---- schema
    $e = $null
    try { $e = ConvertFrom-SupportQueryJsonBytes -Bytes $sig.EnvelopeBytes } catch { return (& $no 'schema' 'the envelope is not JSON (or repeats a key)') }
    if ($e -isnot [System.Collections.IDictionary]) { return (& $no 'schema' 'the envelope is not a JSON object') }
    if ([string]$(if ($e.ContainsKey('schema')) { $e['schema'] }) -cne $c.Schema) { return (& $no 'schema' ("schema is not '{0}'" -f $c.Schema)) }
    foreach ($f in $c.EnvelopeFields) { if (-not $e.ContainsKey($f)) { return (& $no 'schema' ("the envelope has no '{0}'" -f $f)) } }
    foreach ($k in @($e.Keys)) { if ($c.EnvelopeFields -cnotcontains [string]$k) { return (& $no 'schema' 'the envelope has a field outside the closed field set') } }
    foreach ($f in $c.EnvelopeFields) { if ($f -ne 'target' -and $e[$f] -isnot [string]) { return (& $no 'schema' ("'{0}' is not text" -f $f)) } }
    if ($e['target'] -isnot [System.Collections.IDictionary]) { return (& $no 'schema' "'target' is not an object") }
    $g = [guid]::Empty
    if (-not [guid]::TryParseExact($e['requestId'], 'D', [ref]$g)) { return (& $no 'schema' 'requestId is not a uuid') }
    $r.RequestId = $g.ToString('D')
    if ($e['nonce'] -cnotmatch '^[0-9a-f]{32}$') { return (& $no 'schema' 'nonce is not 32 lower-case hex') }
    $r.Nonce = $e['nonce']
    if ($e['bodySha256'] -cnotmatch '^[0-9a-f]{64}$') { return (& $no 'schema' 'bodySha256 is not 64 lower-case hex') }
    if ($e['ticket'] -cnotmatch $c.TicketRx) { return (& $no 'schema' "ticket is not 'SUP-...'") }
    if ($e['reason'].Length -lt 1 -or $e['reason'].Length -gt $c.ReasonMax -or $e['reason'] -match '\p{Cc}') { return (& $no 'schema' ('reason must be 1..{0} characters of plain text' -f $c.ReasonMax)) }
    if ($e['requestedBy'].Trim().Length -lt 1 -or $e['requestedBy'].Length -gt $c.RequestedByMax -or $e['requestedBy'] -match '\p{Cc}') { return (& $no 'schema' 'requestedBy must name who asked') }
    $iss = ConvertFrom-SISupportAccessAddUtc $e['issuedAt']; $exp = ConvertFrom-SISupportAccessAddUtc $e['expiresAt']
    if ($null -eq $iss -or $null -eq $exp) { return (& $no 'schema' 'issuedAt / expiresAt is not an ISO UTC time') }
    $r.IssuedUtc = $iss; $r.ExpiresUtc = $exp; $r.Envelope = $e

    # ---- install
    $ie = [string](Get-SISupportAccessAddValue $Install 'EnvironmentId'); $ii = [string](Get-SISupportAccessAddValue $Install 'InstallId')
    if (-not $ie.Trim() -or -not $ii.Trim()) { return (& $no 'install' 'this install''s own environment / install id is not recorded -- nothing can be bound to it') }
    if ($e['product'] -cne $c.Product) { return (& $no 'install' ("the request is for product '{0}', not this one" -f ($e['product'] -replace '[^\w-]', '?'))) }
    if (-not [string]::Equals($e['environmentId'], $ie.Trim(), [StringComparison]::OrdinalIgnoreCase)) { return (& $no 'install' 'the request is for another Invardia environment') }
    if (-not [string]::Equals($e['installId'], $ii.Trim(), [StringComparison]::OrdinalIgnoreCase)) { return (& $no 'install' 'the request is for another install') }

    # ---- expiry (the receipt time is the queue's, never a time inside the message)
    $now = [datetime]::SpecifyKind($NowUtc.ToUniversalTime(), 'Utc'); $rcv = [datetime]::SpecifyKind($ReceivedUtc.ToUniversalTime(), 'Utc')
    $skew = [TimeSpan]::FromMinutes($c.SkewMinutes)
    if ($iss -gt $now.Add($skew)) { return (& $no 'expired' 'issuedAt is in the future') }
    if ($exp -le $iss -or $exp -gt $iss.AddMinutes($c.MaxValidMinutes)) { return (& $no 'expired' ('expiresAt must be at most {0} minutes after issuedAt' -f $c.MaxValidMinutes)) }
    if ($rcv -lt $iss.Subtract($skew) -or $rcv -gt $exp) { return (& $no 'expired' 'the request reached the install outside its time window') }
    if ($now -gt $exp.AddHours($c.LateHours)) { return (& $no 'expired' ('the request is more than {0} hours past its expiry' -f $c.LateHours)) }

    # ---- body: its hash, then its shape
    $bb = ConvertFrom-SupportQueryBase64 ([string]$Message.RequestB64)
    if (-not $bb) { return (& $no 'body' 'requestB64 is not base64') }
    $h = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$bb)).ToLowerInvariant()
    if ($h -cne $e['bodySha256']) { return (& $no 'body' 'the body is not the one Invardia signed (bodySha256)') }
    $body = ConvertFrom-SISupportAccessAddBody -Bytes $bb
    if (-not $body.Ok) { return (& $no 'body' $body.Why) }
    $r.Body = $body

    # ---- action + target = what the body derives
    if ($e['action'] -cne $c.Action) { return (& $no 'target' ("the action is not '{0}'" -f $c.Action)) }
    $t = $e['target']
    foreach ($k in @($t.Keys)) { if ($c.TargetFields -cnotcontains [string]$k) { return (& $no 'target' 'the target has a field outside { principal, principalType, role, scope }') } }
    foreach ($f in $c.TargetFields) { if ($t[$f] -isnot [string]) { return (& $no 'target' ("the target has no '{0}'" -f $f)) } }
    $tp = $t['principal'].Trim(); if ($tp -match '^[0-9a-fA-F-]{36}$') { $tp = $tp.ToLowerInvariant() }
    if ($tp -cne $body.Principal -or $t['principalType'] -cne $body.PrincipalType -or $t['role'] -cne $body.Role -or $t['scope'] -cne $body.Scope) { return (& $no 'target' 'the signed target is not what the body asks') }

    # ---- an open session with the same ticket
    # the entries, whatever array shape the caller handed (an array nested one level deeper is never one entry -- 3.1.102)
    $open = @(@($Sessions) | ForEach-Object { $_ } | Where-Object { $_ -and -not $_.Closed -and $_.UntilUtc -gt $now })
    if (-not $open.Count) { return (& $no 'session' 'no support session is open at this install -- a support change is made only inside an open session') }
    $open = @($open | Where-Object { [string]::Equals([string]$_.Ticket, $e['ticket'], [StringComparison]::OrdinalIgnoreCase) })
    if (-not $open.Count) { return (& $no 'ticket' 'the open support session is for another ticket') }

    # ---- consent
    $need = $c.ConsentNeeded
    $cs = "$Consent".Trim().ToLowerInvariant(); $rl = "$RecordedLevel".Trim().ToLowerInvariant()
    if ($cs -ne $need -or $rl -ne $need) { return (& $no 'consent' ("the customer's support level is not '{0}' (consent {1}, recorded level {2}) -- support may not change anything here" -f $need, $(if ($cs) { $cs } else { 'none' }), $(if ($rl) { $rl } else { 'none' }))) }
    # (after the consent: where the customer agreed to look only, another session doesn't help and the reason is his agreement)
    if (-not @($open | Where-Object { [string](Get-SISupportAccessAddValue $_ 'Level') -ceq $c.ConsentNeeded }).Count) { return (& $no 'session' "the open support session is not one of level 'setup' -- open a session at Set-up to add a person") }

    $r.Ok = $true
    [pscustomobject]$r
}

function Get-SISupportAccessAddRank {
    <# PURE. The role ladder (RoleDefinitions in the web app): Reader 1, Delegated 2, Admin 3, SuperAdmin 4; anything else 0. #>
    param([AllowNull()][AllowEmptyString()][string]$Role)
    switch -CaseSensitive ("$Role".Trim()) { 'Reader' { 1 } 'Delegated' { 2 } 'Admin' { 3 } 'SuperAdmin' { 4 } default { 0 } }
}

function Get-SISupportAccessAddPlan {
    <#
        PURE. What the write does for -Role given -Current (the identity's row, or $null): ADD OR RAISE ONLY.
          add        no row                                      -> insert (Expected = NULL)
          raise      a lower role on the ladder                 -> update (Expected = the row's version, the forward kept)
          already    the same role (a row scoped 'all')          -> nothing written, said
          would-lower a higher role, or the same role with a scope -> refused, nothing written (never lowers, never narrows)
        Returns @{ Action; Why; Expected; ForwardTo; AccountMail }.
    #>
    param([Parameter(Mandatory)][string]$Role, $Current)
    $want = Get-SISupportAccessAddRank $Role
    if ($null -eq $Current) { return [pscustomobject]@{ Action = 'add'; Why = ''; Expected = $null; ForwardTo = $null; AccountMail = $null } }
    $have = Get-SISupportAccessAddRank ([string](Get-SISupportAccessAddValue $Current 'Role'))
    $ver = Get-SISupportAccessAddValue $Current 'Version'
    $fwd = Get-SISupportAccessAddValue $Current 'ForwardTo'; $am = Get-SISupportAccessAddValue $Current 'AccountMail'
    $scope = [string](Get-SISupportAccessAddValue $Current 'ScopeJson')
    if ($have -gt $want) { return [pscustomobject]@{ Action = 'would-lower'; Why = ('they are {0} already -- this path never lowers a role' -f (Get-SISupportAccessAddValue $Current 'Role')); Expected = $ver; ForwardTo = $fwd; AccountMail = $am } }
    if ($have -eq $want) {
        if ($scope.Trim()) { return [pscustomobject]@{ Action = 'would-lower'; Why = 'they hold this role with a scope -- a scope is changed on the Access page'; Expected = $ver; ForwardTo = $fwd; AccountMail = $am } }
        return [pscustomobject]@{ Action = 'already'; Why = ('they are {0} already -- nothing written' -f $Role); Expected = $ver; ForwardTo = $fwd; AccountMail = $am }
    }
    [pscustomobject]@{ Action = 'raise'; Why = ''; Expected = [long]$ver; ForwardTo = $fwd; AccountMail = $am }
}

function Get-SISupportAccessAddBy {
    <# PURE. The "changed by" the Access page and the change history show: 'Invardia Support: <who> (<ticket>, request <8>)', at most 256. #>
    param([Parameter(Mandatory)][string]$RequestedBy, [Parameter(Mandatory)][string]$Ticket, [Parameter(Mandatory)][string]$RequestId)
    $who = ($RequestedBy -replace '[\x00-\x1F\x7F]', ' ').Trim()
    $s = '{0}: {1} ({2}, request {3})' -f $script:SISupportAccessAdd.ByPrefix, $who, $Ticket, ($RequestId -replace '-', '').Substring(0, [Math]::Min(8, ($RequestId -replace '-', '').Length))
    if ($s.Length -gt 256) { $s = $s.Substring(0, 256) }
    $s
}

function Get-SISupportAccessAddHandoverSql {
    <# PURE. The engine's hand-over (cfg.InstallState, which the engine may write): -Write puts ONE row 'SupportChange:<id>'
       only when there is none (Saved 1; 0 = that request was handed over before); its time is the database's (the column's
       default). -Install: this install's own ids and recorded support level (read only). -Sessions: the
       newest support sessions as the signed procedures wrote them (a JSON array): a session is OPEN only while its level's mark is open
       and its grant came with that mark or after it, and its end is its own grant's. The job's list cfg.InstallState 'SupportSessions' is for show: the engine can write it, so nothing
       is decided by it. A table that is not there or can't be read throws: then nothing is done. #>
    param([ValidateSet('Write', 'Install', 'Sessions')][string]$Name)
    switch ($Name) {
        'Write'    { "SET NOCOUNT ON; DECLARE @n int = 0;`nINSERT cfg.InstallState (Name, Value, UpdatedBy) SELECT @Name, @Value, N'$($script:SISupportAccessAdd.HandoverBy)' WHERE NOT EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = @Name);`nSET @n = @@ROWCOUNT;`nSELECT @n AS Saved;" }
        'Install'  { "IF OBJECT_ID(N'cfg.SupportQueryInstall') IS NULL SELECT CAST(NULL AS nvarchar(64)) AS InstallId, CAST(NULL AS nvarchar(64)) AS EnvironmentId, CAST(NULL AS nvarchar(16)) AS SupportLevel WHERE 1 = 0;`nELSE SELECT InstallId, EnvironmentId, SupportLevel FROM cfg.SupportQueryInstall WHERE Id = 1;" }
        'Sessions' { @"
SELECT ISNULL((SELECT TOP (20) g.Ticket AS ticket, CONVERT(nvarchar(19), g.MaxUntilUtc, 126) + N'Z' AS untilUtc, g.LevelGranted AS [level],
    CASE WHEN EXISTS (SELECT 1 FROM cfg.SupportJitMarker AS m WHERE m.ClosedUtc IS NULL AND m.ExpiresUtc > SYSUTCDATETIME()
                       AND m.RoleName = CASE g.LevelGranted WHEN N'setup' THEN N'db_owner' ELSE N'db_datareader' END
                       AND g.EntryId >= (SELECT MIN(o.EntryId) FROM cfg.SupportGrant AS o WHERE o.Action = N'open' AND o.GrantId = m.GrantId AND o.AtUtc >= m.AddedUtc))
         THEN NULL ELSE CONVERT(nvarchar(19), SYSUTCDATETIME(), 126) + N'Z' END AS closedUtc
  FROM cfg.SupportGrant AS g WHERE g.Action = N'open' ORDER BY g.EntryId DESC FOR JSON PATH, INCLUDE_NULL_VALUES), N'[]') AS Value;
"@ }
    }
}

function ConvertTo-SISupportAccessAddHandoverValue {
    <# PURE. The hand-over row's value: the message EXACTLY as received and the queue's insertion time. #>
    param([Parameter(Mandatory)][string]$Text, [Parameter(Mandatory)][datetime]$InsertedUtc)
    ConvertTo-Json -Compress -InputObject ([ordered]@{ v = 1; insertedUtc = ([datetime]::SpecifyKind($InsertedUtc.ToUniversalTime(), 'Utc')).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); message = $Text })
}

function ConvertFrom-SISupportAccessAddHandoverValue {
    <# PURE. The hand-over row's value -> @{ Ok; Why; Text; InsertedUtc }. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    $no = { param($w) [pscustomobject]@{ Ok = $false; Why = $w; Text = ''; InsertedUtc = $null } }
    $o = $null
    try { $o = ConvertFrom-SupportQueryJsonBytes -Bytes ([Text.Encoding]::UTF8.GetBytes("$Value")) } catch { return (& $no 'the hand-over row is not JSON') }
    if ($o -isnot [System.Collections.IDictionary] -or $o['message'] -isnot [string]) { return (& $no 'the hand-over row has no message') }
    $ins = ConvertFrom-SISupportAccessAddUtc $o['insertedUtc']
    if ($null -eq $ins) { return (& $no 'the hand-over row has no insertion time') }
    [pscustomobject]@{ Ok = $true; Why = ''; Text = [string]$o['message']; InsertedUtc = $ins }
}

function ConvertFrom-SISupportAccessAddReport {
    <# PURE. The updater's record (cfg.InstallState 'SupportChanges'): its entries, newest first, at most 20, each
       { requestId, action 'access-add', result, changeId (number | null), atUtc, ticket, principal, role }. '' = no entry;
       not readable = $null. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    if (-not "$Value".Trim()) { return , @() }
    $a = $null
    try { $a = ConvertFrom-SupportQueryJsonBytes -Bytes ([Text.Encoding]::UTF8.GetBytes("$Value")) } catch { return $null }
    $out = [System.Collections.Generic.List[object]]::new()
    # the entries, whatever array shape the JSON reader handed back (an array is never one entry)
    foreach ($e in @($a | ForEach-Object { $_ })) {
        if ($e -isnot [System.Collections.IDictionary] -or -not $e['requestId']) { continue }
        $cid = $e['changeId']; $cidN = $null; if ($null -ne $cid -and "$cid" -match '^\d+$') { $cidN = [long]"$cid" }
        $out.Add([ordered]@{ requestId = [string]$e['requestId']; action = $script:SISupportAccessAdd.Kind; result = [string]$e['result']; changeId = $cidN; atUtc = [string]$e['atUtc']
                             ticket = [string]$e['ticket']; principal = [string]$e['principal']; role = [string]$e['role'] })
        if ($out.Count -ge $script:SISupportAccessAdd.ReportMax) { break }
    }
    , $out.ToArray()
}

function ConvertTo-SISupportChangesWire {
    <# PURE. The heartbeat's SupportChanges (framework SUPPORT-ADD-PERSON-1 point 8; sent only behind its switch):
         { count24h: <the people added or raised in the 24 hours before -NowUtc>, last: { at, kind 'access-add', ticket } | null }
       from the updater's record -- a refused request changed nothing and is not counted. No record = $null (left out);
       not readable = $null. #>
    param([AllowNull()][AllowEmptyString()][string]$Value, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not "$Value".Trim()) { return $null }
    $entries = ConvertFrom-SISupportAccessAddReport -Value $Value
    if ($null -eq $entries) { return $null }
    $since = $NowUtc.ToUniversalTime().AddHours(-24)
    $done = @(@($entries) | Where-Object { $_ -and $_['result'] -in 'added', 'raised' } | ForEach-Object {
        $at = ConvertFrom-SISupportAccessAddUtc $_['atUtc']; if ($null -ne $at) { [pscustomobject]@{ At = $at; AtText = [string]$_['atUtc']; Ticket = [string]$_['ticket'] } } } | Sort-Object At -Descending)
    $last = if ($done.Count) { [ordered]@{ at = $done[0].AtText; kind = $script:SISupportAccessAdd.Kind; ticket = $done[0].Ticket } } else { $null }
    [pscustomobject][ordered]@{ count24h = @($done | Where-Object { $_.At -ge $since }).Count; last = $(if ($last) { [pscustomobject]$last } else { $null }) }
}
