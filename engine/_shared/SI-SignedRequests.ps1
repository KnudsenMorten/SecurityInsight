#Requires -Version 5.1
<#
    SecurityInsight -- SIGNED REQUESTS: OBSERVE, ONE SUPERADMIN-SIGNED ADOPTION, THEN ENFORCED (CR8 step 2, framework 12.11f
    item 2; owner 2026-11-04, framework REQUIREMENTS.md:64-65; SI #659; Invardia OPEN-04).

    The pipeline runner's first wake-up on this version RECORDS the existing configuration (per kind the row count + a
    SHA-256 over the rows; cfg.SignedRequestEnforcement + one audit row). Until a SuperAdmin of the install signs the
    adoption of EXACTLY that recorded set (the details under the Signed requests line on Operations > Guards (safety checks); verified by the runner like any signed request)
    the install is OBSERVE ONLY: it reports what it would refuse (signedrequest.change.would-refuse, counts per kind, one
    run-log line) and holds / refuses nothing. #1375 (owner 2026-11-25, "Automatic, hide details"): SecurityInsight ADOPTS BY
    ITSELF once the install has been observe only for 14 days, nothing would have been refused in the last 14 days (the audit
    trail AND the journal + resends themselves), no change carries a not-verifiable signed request (#1653: held once adopted,
    said in its own words) and no product writer would be refused ($script:SISignedProductWriters) --
    re-baselined to the configuration as it is then, adopted by 'SecurityInsight', audit signedrequest.adoption.auto-adopt;
    else it stays observe only and says why once a day (WARN + signedrequest.adoption.auto-wait). A SuperAdmin's signed
    adoption still works as before. Once adopted (Invoke-SISignedRequestEnforcement, below):
      * a WEB-WRITTEN configuration change the engine acts on (cfg.ConfigJournal, WebWriter = the database's own word on who
        wrote it, entities in $script:SISignedEnforcedEntities) whose commit has no VERIFIED signed request is REFUSED: new
        pipeline runs are HELD (a running run is never stopped) until the change is undone or saved again signed in -- a
        later journal row on the same record from a verified commit or from a non-web writer resolves it;
      * a resend / undo into a connector (cfg.CollectionSend, data out) without a verified signed request is set 'refused';
      * every refusal is said in plain words, recorded (cfg.SignedRequest Verdict 'refused', the resend's OutcomeText) and
        written once per refused commit to the audit trail (signedrequest.change.refuse, outcome refused: who changed what,
        why it was refused, what to do -- Operations > Audit trail). No guard switch: a security refusal cannot be turned off.
    Never touched: the Invardia Support app, the updater, the engine, setup -- none of them is the web app's identity.

    THE VERIFICATION (as in observe):

    The web app records every change a person makes with the person's signed Entra token as it received it
    (cfg.SignedRequest; SI.Management.Web Audit/SignedRequests.cs). The pipeline runner verifies each waiting row at every
    wake-up, AS THE ENGINE, independently of the web app:
      * the signature (RS256) against Entra's PUBLISHED keys for the install's tenant (the key id kept);
      * the issuer = the install's tenant (v1 or v2 issuer);
      * the audience = the web app's sign-in app (the row's Audience; an engine-side value wins when the install sets
        SI_Web_SignInClientId -- said in the detail which one was used);
      * issued <= captured <= expires (5 minutes' clock skew);
      * the person: the token's preferred_username / upn / oid = the row's Actor.
    The verdict -- verified | refused (would-refuse for a row captured before the cut-over) with the reason -- is recorded
    and the TOKEN IS CLEARED (only the key id, the issuer and the person stay in the detail). One summary line per wake-up.

    #1653 (framework SECURITY-BASELINE-1 v2 point 2): a row NEVER holds a token SecurityInsight accepts as a bearer. The web
    app stores only an ID token (the token store's, of the signed-in person, in a browser session); any other token comes as
    HASH-ONLY (Token empty, its claims + SHA-256 in Detail; sources bearer / platform-access / session). Such a row is
    recorded 'not-verifiable' -- in observe it is never a would-refuse; once ENFORCED it never authorises a change (the change
    is held exactly as an unsigned one). THE PURGE (every wake-up, before the verification): a bearer / platform-access row
    that still holds its token (written by an older web app) keeps its row, its token is replaced by its claims + SHA-256,
    its verdict 'not-verifiable' -- no row is deleted, a row already decided keeps its verdict -- and ONE audit event
    (signedrequest.token.purge) says how many. A stored token that is access-token-shaped (scp / azp / appid, or an api://
    audience) is never verified either.
    NEVER THROWS. PS 5.1 safe; no module (.NET RSA).
#>

$script:SISignedSkewSeconds = 300

# The journaled records (config\config-entities.locked.json) the ENGINE acts on -- a web-written change to one of them needs
# a verified signed request (framework 12.11f item 2, SI's list: connector settings, exemptions, tagging, data-out decisions).
$script:SISignedEnforcedEntities = @('setting', 'document', 'exemption', 'connector', 'override', 'jobflow', 'remediationflow',
    'template', 'cmdbservice', 'cmdblink', 'responsibilityrule', 'responsibilityoverride')
# ... and the ones it does not act on, each with its reason (a test fails on an entity in neither list).
$script:SISignedNotEnforcedEntities = [ordered]@{
    access       = 'who may do what in the web app -- read only by the web app itself (the engine reads it only to mail the SuperAdmins)'
    domainrole   = 'web app authorization (security domain roles)'
    categoryrole = 'web app authorization (category roles)'
    pivotview    = 'a saved view of the web app'
    guardack     = 'a person''s acknowledgement of a guard event on the Guards page'
    mgmtreport   = 'management reports are sent by the web app''s own scheduler, not by the engine'
    department   = 'the department roster is also kept from department sign-in-link sessions (no Entra token; a named exception, off by default)'
    member       = 'the department roster (see department)'
    advisor      = 'the department roster (see department)'
}
# a resend whose signed request has not arrived yet is waited for this long before it is refused (the web app writes the
# signed request right after the request itself)
$script:SISignedSendGraceMinutes = 10
# the audit trail's record of each refused change (config\audit-actions.locked.json)
$script:SISignedAuditAction = 'signedrequest.change.refuse'
$script:SISignedWouldAuditAction = 'signedrequest.change.would-refuse'
# #1653: the sources whose token is never stored (the web app keeps its claims + SHA-256 only), the verdict of such a row,
# and the audit action of the purge of the tokens an older web app stored
$script:SISignedHashOnlySources = @('bearer', 'platform-access', 'session')
$script:SISignedPurgeSources = @('bearer', 'platform-access')
$script:SISignedNotVerifiable = 'not-verifiable'
$script:SISignedPurgeAuditAction = 'signedrequest.token.purge'
# SecurityInsight's root (the entity catalog of the recorded set)
$script:SISignedRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
# #1375 AUTOMATIC ADOPTION (owner 2026-11-25 ~17:45Z, "Automatic, hide details"): SecurityInsight adopts by itself once the
# install has been observe only for this many days AND nothing would have been refused in the last this-many days AND no
# product writer would be refused. Who adopted = this name; the two audit actions of it.
$script:SISignedAutoAdoptDays = 14
$script:SISignedAutoActor = 'SecurityInsight'
$script:SISignedAutoAdoptAction = 'signedrequest.adoption.auto-adopt'
$script:SISignedAutoWaitAction = 'signedrequest.adoption.auto-wait'
# 3.1.122: changes wait because Microsoft's sign-in keys cannot be read (or the tenant is not known) / none waits for that any more.
# The status line of the Guards page shows the newest of the two. $script:SISignedKeyWait = the last check's own answer.
$script:SISignedKeyWaitAction = 'signedrequest.change.wait'
$script:SISignedKeyWaitOverAction = 'signedrequest.change.wait-over'
# The signed requests a SuperAdmin's adoption or switch back is decided on: they wait for the keys on an observing install too
$script:SISignedAdoptionActions = @('signedrequest.adoption.request', 'signedrequest.adoption.revert-request')
$script:SISignedKeyWait = $null
# 3.1.122: the two guards that TELL about such a hold (config\guard-catalog.locked.json; framework GUARD-1 point 5). They never
# decide anything: the hold stands whether they are on or off, and whether their mail or report goes out or not.
$script:SISignedGuardWait = 'signedrequest.keys.wait'
$script:SISignedGuardRefused = 'signedrequest.change.refused'
$script:SISignedGuardHeldHours = 24     # a wait of this long is told as held (a mail, a ticket); before that it is a warning
$script:SISignedGuardClearTries = 60    # the report that a guard is cleared: sent again 5, 10, 15 ... minutes apart, about six days
# THE PRODUCT'S OWN (non-person) WRITERS of the enforced kinds, each with how the check sees it. The check refuses only a
# WEB-WRITTEN change (cfg.ConfigJournal.WebWriter = 1 -- the database's word: the writing identity is in si_audit_writer and
# not db_owner / si_engine / si_updater -- or ActorSource web / portal). A writer listed here with Web = $true WOULD be
# refused once enforced: SecurityInsight then never adopts by itself (said in the run log and the audit trail) until that
# writer is fixed. A test reads each writer's code and fails when the code no longer matches its row.
$script:SISignedProductWriters = @(
    [ordered]@{ Writer = 'the updater (a release''s schema, apply-settings, the secret handover, templates)'; Identity = 'the updater''s own identity (db_datawriter / db_ddladmin or si_updater) -- never si_audit_writer'; Source = 'not set (NULL)'; Web = $false }
    [ordered]@{ Writer = 'the Invardia Support app and the support scripts'; Identity = 'the Support app''s own user, db_owner only while a setup session is open -- never si_audit_writer'; Source = 'not set (NULL)'; Web = $false }
    [ordered]@{ Writer = 'setup (the install, Import-SIProSettings, the database init job)'; Identity = 'the operator / setup identity as the SQL admin (dbo) -- never si_audit_writer'; Source = 'setup, or not set'; Web = $false }
    [ordered]@{ Writer = 'template releases by the templates job (caj-si-templates, Publish-SITemplates)'; Identity = 'the engine identity (si_engine)'; Source = 'job, or not set'; Web = $false }
    [ordered]@{ Writer = 'the job request queue (#1252, caj-si-job-requests)'; Identity = 'the engine identity; it writes no configuration (storage queue + ARM starts only)'; Source = 'none'; Web = $false }
    [ordered]@{ Writer = 'the engine jobs (template, CMDB snapshot, job flow mode)'; Identity = 'si_engine'; Source = 'job, or not set'; Web = $false }
    [ordered]@{ Writer = 'the web app''s own background work (access carry-over, guest object ids, report scheduler, key ring)'; Identity = 'the web app''s identity (si_audit_writer)'; Source = 'not set (no request)'; Web = $false; Note = 'writes no enforced kind' }
)

function ConvertFrom-SIBase64Url {
    <# PURE. Base64url text -> bytes. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    $s = $Text.Replace('-', '+').Replace('_', '/')
    switch ($s.Length % 4) { 2 { $s += '==' } 3 { $s += '=' } }
    [Convert]::FromBase64String($s)
}

function ConvertFrom-SIJwtPart {
    <# PURE. One JWT part (header / payload) -> object; $null when it is not JSON. #>
    param([string]$Part)
    try { [Text.Encoding]::UTF8.GetString((ConvertFrom-SIBase64Url -Text $Part)) | ConvertFrom-Json } catch { $null }
}

function Test-SIJwtSignature {
    <# PURE. Does -Token carry a valid RS256 signature by one of -Keys (JWKS keys: kid, kty RSA, n, e)? @{ Ok; Kid; Why }. #>
    param([Parameter(Mandatory)][string]$Token, [object[]]$Keys = @())
    $p = $Token.Split('.')
    if ($p.Count -ne 3) { return @{ Ok = $false; Kid = ''; Why = 'not a signed token (three parts)' } }
    $h = ConvertFrom-SIJwtPart -Part $p[0]
    if (-not $h) { return @{ Ok = $false; Kid = ''; Why = 'the token header is not readable' } }
    $kid = [string]$h.kid
    if ([string]$h.alg -ne 'RS256') { return @{ Ok = $false; Kid = $kid; Why = ('algorithm {0} -- only RS256 is accepted' -f $h.alg) } }
    $k = @($Keys | Where-Object { $null -ne $_ -and [string]$_.kid -eq $kid -and [string]$_.kty -eq 'RSA' }) | Select-Object -First 1
    if (-not $k) { return @{ Ok = $false; Kid = $kid; Why = ('key {0} is not among the published keys (an older request than the keys -- fails closed)' -f $kid) } }
    $rsa = [System.Security.Cryptography.RSA]::Create()
    try {
        $prm = New-Object System.Security.Cryptography.RSAParameters
        $prm.Modulus = ConvertFrom-SIBase64Url -Text ([string]$k.n); $prm.Exponent = ConvertFrom-SIBase64Url -Text ([string]$k.e)
        $rsa.ImportParameters($prm)
        $ok = $rsa.VerifyData([Text.Encoding]::ASCII.GetBytes($p[0] + '.' + $p[1]), (ConvertFrom-SIBase64Url -Text $p[2]),
                              [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    } catch { $ok = $false } finally { $rsa.Dispose() }
    @{ Ok = [bool]$ok; Kid = $kid; Why = $(if ($ok) { '' } else { 'the signature does not verify' }) }
}

function Test-SISignedAccessTokenShaped {
    <# PURE. #1653: are these token claims a token SecurityInsight accepts as a bearer -- a delegated scope (scp), a calling
       application (azp / appid), idtyp app, or an api:// audience? An ID token is none of these. #>
    param($Claims)
    if ($null -eq $Claims) { return $false }
    foreach ($n in 'scp', 'azp', 'appid') { if ($Claims.PSObject.Properties[$n] -and "$($Claims.$n)".Trim()) { return $true } }
    if ($Claims.PSObject.Properties['idtyp'] -and "$($Claims.idtyp)" -eq 'app') { return $true }
    if ($Claims.PSObject.Properties['aud'] -and @(@($Claims.aud) | Where-Object { "$_" -like 'api://*' }).Count) { return $true }
    $false
}

function Get-SISignedHashOnlyText {
    <# PURE. #1653: a token kept as its claims + SHA-256 only -- the same text the web app writes (Audit/SignedRequests.cs
       HashOnly): "hash-only (<why>): claims aud=..; iss=..; tid=..; oid=..; upn=..; iat=..; exp=..; scp=yes|no; sha256 <hex>",
       at most 1000 characters, the hash always kept. #>
    param([Parameter(Mandatory)][string]$Token, [Parameter(Mandatory)][string]$Why)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hex = (($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Token)) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $sha.Dispose() }
    $c = ConvertFrom-SIJwtPart -Part (@($Token.Split('.')) + @('', ''))[1]
    $v = { param($x) if ($null -eq $x -or "$x" -eq '') { '-' } else { $s = (@($x) -join ','); if ($s.Length -gt 100) { $s = $s.Substring(0, 100) }; $s.Replace(';', ',') } }
    $claims = if (-not $c) { 'unreadable' } else {
        $g = { param($n) if ($c.PSObject.Properties[$n]) { $c.$n } else { $null } }
        $upn = if (& $g 'preferred_username') { & $g 'preferred_username' } else { & $g 'upn' }
        'aud={0}; iss={1}; tid={2}; oid={3}; upn={4}; iat={5}; exp={6}; scp={7}' -f (& $v (& $g 'aud')), (& $v (& $g 'iss')), (& $v (& $g 'tid')), (& $v (& $g 'oid')), (& $v $upn), (& $v (& $g 'iat')), (& $v (& $g 'exp')), $(if ("$(& $g 'scp')".Trim()) { 'yes' } else { 'no' })
    }
    $d = 'hash-only ({0}): claims {1}; sha256 {2}' -f $Why, $claims, $hex
    if ($d.Length -gt 1000) { $d = $d.Substring(0, 926) + '; sha256 ' + $hex }
    $d
}

function Get-SISignedDetailCut {
    <# PURE (#1653 review A-6). A verdict detail cut to -Max (1000, the column) by cutting the MIDDLE: the start and the last 80
       characters stay -- the "sha256 <hex>" a hash-only row ends with is never lost. #>
    param([AllowEmptyString()][string]$Text, [int]$Max = 1000)
    $s = "$Text"
    if ($s.Length -le $Max) { return $s }
    $s.Substring(0, $Max - 85) + ' ... ' + $s.Substring($s.Length - 80)
}

function Invoke-SISignedRequestPurge {
    <#
        #1653 (b): the tokens an older web app stored as received for the sources whose token is never stored any more
        (bearer, platform-access: tokens the web app accepts as a bearer). Every such row is KEPT: its token is replaced by its
        claims + SHA-256 (Detail), Token = NULL, and -- only when it was not decided yet -- its verdict 'not-verifiable' (never
        a would-refuse, never 'verified'). A row already verified / refused keeps its verdict and detail. No row is deleted.
        At most 1000 rows a wake-up (the rest at the next one). ONE audit event (signedrequest.token.purge) with the count when any was purged. -Invoke the Pro database seam;
        -Audit { param($Record) } the test seam (else Write-SIAuditEvent). NEVER THROWS. Returns the count purged.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log, [scriptblock]$Audit)
    if (-not $Log) { $Log = { param($l, $m) } }
    $srcs = (@($script:SISignedPurgeSources) | ForEach-Object { "N'$_'" }) -join ', '
    $rows = @()
    try { $rows = @(& $Invoke "SELECT TOP (1000) Id, TokenSource, Token FROM cfg.SignedRequest WHERE Token IS NOT NULL AND VerifiedUtc IS NULL AND TokenSource IN ($srcs) ORDER BY Id" @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) }
    catch { & $Log 'INFO' ('signed requests: the stored tokens to purge were not read ({0})' -f (([string]$_.Exception.Message) -split "`n")[0]); return 0 }
    $n = 0
    foreach ($r in $rows) {
        $get = { param($k) if ($r -is [System.Collections.IDictionary]) { $r[$k] } else { $r.$k } }
        $tok = [string](& $get 'Token'); $src = [string](& $get 'TokenSource')
        if (-not $tok -or $src -notin $script:SISignedPurgeSources) { continue }
        try {
            $d = Get-SISignedHashOnlyText -Token $tok -Why ('purged: the {0} token was stored as received by an older web app' -f $src)
            $null = & $Invoke @"
UPDATE cfg.SignedRequest SET Token = NULL, Verdict = N'$($script:SISignedNotVerifiable)', Detail = @Detail, VerifiedUtc = SYSUTCDATETIME()
WHERE Id = @Id AND Token IS NOT NULL AND VerifiedUtc IS NULL
"@ @{ Detail = $d; Id = (& $get 'Id') } 'nonquery'
            $n++
        } catch { & $Log 'WARN' ('signed request {0}: its stored token could not be purged ({1}) -- the next wake-up tries again' -f (& $get 'Id'), (([string]$_.Exception.Message) -split "`n")[0]) }
    }
    # (re-check) a DECIDED row that still holds a bearer / access token (its verdict was written, the token was not cleared):
    # the token is replaced by its claims + SHA-256 at the end of its detail -- the verdict is never touched
    $decided = @()
    try { $decided = @(& $Invoke "SELECT TOP (1000) Id, TokenSource, Token, Detail FROM cfg.SignedRequest WHERE Token IS NOT NULL AND VerifiedUtc IS NOT NULL AND TokenSource IN ($srcs) ORDER BY Id" @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) }
    catch { & $Log 'INFO' ('signed requests: the decided rows that still hold a token were not read ({0})' -f (([string]$_.Exception.Message) -split "`n")[0]); $decided = @() }
    foreach ($r in $decided) {
        $get = { param($k) if ($r -is [System.Collections.IDictionary]) { $r[$k] } else { $r.$k } }
        $tok = [string](& $get 'Token'); $src = [string](& $get 'TokenSource')
        if (-not $tok -or $src -notin $script:SISignedPurgeSources) { continue }
        try {
            $hd = Get-SISignedHashOnlyText -Token $tok -Why ('purged: the {0} token was kept after its verdict' -f $src)
            $old = [string](& $get 'Detail')
            $d = Get-SISignedDetailCut -Text $(if ($old.Trim()) { '{0} | {1}' -f $old.Trim(), $hd } else { $hd })
            $null = & $Invoke "UPDATE cfg.SignedRequest SET Token = NULL, Detail = @Detail WHERE Id = @Id AND Token IS NOT NULL AND VerifiedUtc IS NOT NULL" @{ Detail = $d; Id = (& $get 'Id') } 'nonquery'
            $n++
        } catch { & $Log 'WARN' ('signed request {0}: its stored token could not be purged ({1}) -- the next wake-up tries again' -f (& $get 'Id'), (([string]$_.Exception.Message) -split "`n")[0]) }
    }
    if ($n -gt 0) {
        & $Log 'INFO' ('signed requests: {0} stored token(s) a web app accepts as a bearer purged -- each row kept with the token''s claims and SHA-256 (not verifiable)' -f $n)
        $rec = @{ Action = $script:SISignedPurgeAuditAction; ActorSource = 'engine'; Outcome = 'ok'; Target = 'cfg.SignedRequest'
                  Reason = ('{0} stored bearer / access token(s) replaced by their claims and SHA-256; no row deleted' -f $n); After = [ordered]@{ purged = $n } }
        try {
            if ($Audit) { $null = & $Audit $rec }
            elseif (Get-Command -Name Write-SIAuditEvent -ErrorAction SilentlyContinue) { $null = Write-SIAuditEvent -Invoke $Invoke -NoAttribution -Actor 'SecurityInsight engine (signed requests)' -Log $Log @rec }
        } catch { & $Log 'WARN' ('signed requests: the purge could not be written to the audit trail ({0})' -f (([string]$_.Exception.Message) -split "`n")[0]) }
    }
    $n
}

function Get-SISignedRequestVerdict {
    <#
        PURE. One row (Actor, TokenSource, Token, Audience, CapturedUtc as [datetime] UTC) against -Keys, -TenantId and
        -Audience (the engine's own value; '' = the row's). @{ Verdict = verified | would-refuse; Detail }.
    #>
    param([Parameter(Mandatory)]$Row, [object[]]$Keys = @(), [string]$TenantId = '', [string]$Audience = '')
    $no = { param($why) @{ Verdict = 'would-refuse'; Detail = $why } }
    $nv = { param($why) @{ Verdict = $script:SISignedNotVerifiable; Detail = $why } }
    $tok = [string]$Row.Token
    $captured = if ($Row.PSObject.Properties['Detail'] -and "$($Row.Detail)".Trim()) { ' -- captured: ' + "$($Row.Detail)".Trim() } else { '' }
    if (-not $tok) {
        # #1653: a token the web app never stores (claims + SHA-256 only) -- not verifiable, never a would-refuse
        if ([string]$Row.TokenSource -in $script:SISignedHashOnlySources) { return (& $nv ('not verifiable (interim): only the claims and SHA-256 of the {0} token are kept{1}' -f $Row.TokenSource, $captured)) }
        return (& $no ('no signed token came with the change (source {0}){1}' -f $Row.TokenSource, $captured))
    }
    # the signature FIRST (review B S4): a token that does not verify stays a would-refuse, whatever its shape
    $sig = Test-SIJwtSignature -Token $tok -Keys $Keys
    if (-not $sig.Ok) { return (& $no $sig.Why) }
    # #1653: a VERIFIED token SecurityInsight accepts as a bearer (an access token) is never evidence -- whatever the source says
    $pc = ConvertFrom-SIJwtPart -Part (@($tok.Split('.')) + @('', ''))[1]
    if ($pc -and (Test-SISignedAccessTokenShaped -Claims $pc)) { return (& $nv 'not verifiable: the stored token is an access token (a token the web app accepts as a bearer is never evidence)') }
    $c = ConvertFrom-SIJwtPart -Part ($tok.Split('.')[1])
    if (-not $c) { return (& $no 'the token claims are not readable') }
    $tid = ([string]$TenantId).Trim().ToLowerInvariant()
    $iss = [string]$c.iss
    if (-not $tid -or ($iss -ne ('https://login.microsoftonline.com/{0}/v2.0' -f $tid) -and $iss -ne ('https://sts.windows.net/{0}/' -f $tid))) { return (& $no ('issuer {0} is not the install''s tenant' -f $iss)) }
    $audWant = if ($Audience) { $Audience } else { [string]$Row.Audience }
    $audSrc = if ($Audience) { 'the engine' } else { 'the web app' }
    # #852 / front 1.4.0: the ID token (aud = the client id) or the access token for the web app's own API (aud = the client
    # id, or api://<client id>) -- two forms of the SAME app; anything else is another app
    $audNorm = { param($a) ("$a").Trim().ToLowerInvariant() -replace '^api://', '' -replace '/+$', '' }
    if (-not $audWant -or (& $audNorm $c.aud) -ne (& $audNorm $audWant)) { return (& $no ('audience {0} is not the web app''s sign-in app ({1}, from {2})' -f $c.aud, $audWant, $audSrc)) }
    $kind = if ($c.PSObject.Properties['scp'] -and "$($c.scp)".Trim()) { 'access token' } else { 'ID token' }
    $epoch = [datetime]::new(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
    $cap = ([datetime]$Row.CapturedUtc).ToUniversalTime()
    $iat = $epoch.AddSeconds([double]$c.iat); $exp = $epoch.AddSeconds([double]$c.exp)
    if ($cap -lt $iat.AddSeconds(-$script:SISignedSkewSeconds) -or $cap -gt $exp.AddSeconds($script:SISignedSkewSeconds)) { return (& $no ('captured {0:u} outside the token''s life {1:u} - {2:u}' -f $cap, $iat, $exp)) }
    $who = @([string]$c.preferred_username, [string]$c.upn, [string]$c.oid) | Where-Object { $_ }
    if (@($who | Where-Object { $_.ToLowerInvariant() -eq ([string]$Row.Actor).ToLowerInvariant() }).Count -eq 0) { return (& $no ('the token is {0}, the change is recorded for {1}' -f ($who -join ' / '), $Row.Actor)) }
    # OPEN-04: the person's object id and app roles ride on the verified detail (the adoption's SuperAdmin check reads them)
    $roles = @(@($c.roles) | Where-Object { $_ } | ForEach-Object { [string]$_ }) -join ','
    @{ Verdict = 'verified'; Detail = ('{4}; key {0}; issuer {1}; audience from {2}; {3}; oid {5}; roles {6}' -f $sig.Kid, $iss, $audSrc, $Row.Actor, $kind, [string]$c.oid, $roles) }
}

function Invoke-SISignedRequestCheck {
    <#
        Verifies the waiting rows (oldest first, at most 1000 a wake-up), records each verdict, CLEARS the token, and says one
        summary line. -Invoke: the Pro database seam; -GetKeys { param($TenantId) } -> the JWKS keys (default: Entra's
        published keys, no sign-in); -Log { param($Level, $Message) }. -FromRequestId: the install's cut-over (rows with a
        higher id are ENFORCED: 'refused'; the others 'would-refuse'); -1 = observe only. NEVER THROWS. Returns the verdicts.
        3.1.122 ENFORCED AND THE KEYS NOT READ (the published keys do not answer or come back empty, or the engine does not know
        the install's tenant): that says nothing about the change, so a row with a token gets NO verdict -- it keeps its token, holds
        as "not verified yet" and is checked again at the next wake-up. A key list that was read but does not hold the token's key
        is read once more (Microsoft changes its keys), then judged; when that second read fails, the row waits too. Nothing passes
        unproven. There is no age limit on the wait: an ID token's row waits until the keys are read (the purge above only takes
        the bearer / platform-access tokens of an older web app, whatever their age). An install that only observes records its
        verdicts as before, except on an adoption or a switch back: that row waits too, or one failed key read would refuse it for good.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [string]$TenantId = '', [string]$Audience = '', [scriptblock]$GetKeys, [scriptblock]$Log, [long]$FromRequestId = -1, [scriptblock]$Audit)
    if (-not $Log) { $Log = { param($l, $m) } }
    $script:SISignedKeyWait = $null
    if (-not $GetKeys) { $GetKeys = { param($t) @((Invoke-RestMethod -Uri ('https://login.microsoftonline.com/{0}/discovery/v2.0/keys' -f $t) -TimeoutSec 30).keys) } }
    $mode = if ($FromRequestId -ge 0) { 'enforced' } else { 'observe only -- nothing is refused' }
    # #1653 (b): the purge FIRST -- a stored bearer / access token never waits for its verification
    $pa = @{ Invoke = $Invoke; Log = $Log }; if ($Audit) { $pa.Audit = $Audit }
    $null = Invoke-SISignedRequestPurge @pa
    $rows = @()
    try { $rows = @(& $Invoke 'SELECT TOP (1000) Id, Action, Actor, TokenSource, Token, Audience, CapturedUtc, Detail FROM cfg.SignedRequest WHERE VerifiedUtc IS NULL ORDER BY Id' @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) }
    catch { $script:SISignedKeyWait = [pscustomobject]@{ Count = 0 }; & $Log 'INFO' ('signed requests ({0}): not read ({1})' -f $mode, (([string]$_.Exception.Message) -split "`n")[0]); return @() }
    if (-not $rows.Count) { return @() }
    $keys = @(); $keyWhy = ''; $enforced = ($FromRequestId -ge 0); $waiting = 0; $waitWhy = ''; $waitFirst = $null; $waitSince = $null
    if ($TenantId) { try { $keys = @(& $GetKeys $TenantId | Where-Object { $null -ne $_ }); if ($enforced -and -not $keys.Count) { $keyWhy = 'the published keys came back empty' } } catch { $keyWhy = ('the published keys could not be read ({0})' -f (([string]$_.Exception.Message) -split "`n")[0]) } }
    else { $keyWhy = 'the install''s tenant is not known to the engine' }
    # enforced: a token signed with a key that is not in the list -> the list is read once more in this wake-up
    $actOf = { param($x) if ($x -is [System.Collections.IDictionary]) { [string]$x['Action'] } else { [string]$x.Action } }
    $waits = { param($x) $enforced -or $script:SISignedAdoptionActions -contains (& $actOf $x) }
    $anyWaits = @($rows | Where-Object { & $waits $_ }).Count -gt 0
    if ($anyWaits -and -not $keyWhy -and -not $keys.Count) { $keyWhy = 'the published keys came back empty' }
    $kidOf = { param($t) $h = ConvertFrom-SIJwtPart -Part ("$t".Split('.')[0]); if ($h) { [string]$h.kid } else { '' } }
    $known = { param($t) $k = & $kidOf $t; (-not $k) -or @($keys | Where-Object { [string]$_.kid -eq $k }).Count -gt 0 }
    $againWhy = ''
    if ($anyWaits -and -not $keyWhy) {
        $new = @($rows | Where-Object { & $waits $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [string]$_['Token'] } else { [string]$_.Token } } | Where-Object { $_ -and -not (& $known $_) })
        if ($new.Count) {
            try { $k2 = @(& $GetKeys $TenantId | Where-Object { $null -ne $_ }); if ($k2.Count) { $keys = $k2 } else { $againWhy = 'the published keys came back empty when they were read again' } }
            catch { $againWhy = ('the published keys could not be read again ({0})' -f (([string]$_.Exception.Message) -split "`n")[0]) }
        }
    }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($r in $rows) {
        $get = { param($n) if ($r -is [System.Collections.IDictionary]) { $r[$n] } else { $r.$n } }
        if (($keyWhy -or $againWhy) -and (& $waits $r)) {
            $tk = [string](& $get 'Token')
            if ($tk -and ($keyWhy -or -not (& $known $tk))) {
                $waiting++; $waitWhy = $(if ($keyWhy) { $keyWhy } else { $againWhy })
                if ($null -eq $waitFirst) { $waitFirst = & $get 'Id'; $waitSince = & $get 'CapturedUtc' }   # the rows come oldest first
                continue
            }
        }
        $row = [pscustomobject]@{ Id = & $get 'Id'; Action = [string](& $get 'Action'); Actor = [string](& $get 'Actor'); TokenSource = [string](& $get 'TokenSource')
                                  Token = [string](& $get 'Token'); Audience = [string](& $get 'Audience'); CapturedUtc = & $get 'CapturedUtc'; Detail = [string](& $get 'Detail') }
        $v = if ($keyWhy -and $row.Token) { @{ Verdict = 'would-refuse'; Detail = $keyWhy } } else { Get-SISignedRequestVerdict -Row $row -Keys $keys -TenantId $TenantId -Audience $Audience }
        # enforced after the install's cut-over: what observe called would-refuse is refused
        if ($v.Verdict -ne 'verified' -and $FromRequestId -ge 0 -and [long]$row.Id -gt $FromRequestId) { $v = @{ Verdict = 'refused'; Detail = $v.Detail } }
        $d = Get-SISignedDetailCut -Text ([string]$v.Detail)
        try { $null = & $Invoke 'UPDATE cfg.SignedRequest SET VerifiedUtc = SYSUTCDATETIME(), Verdict = @Verdict, Detail = @Detail, Token = NULL WHERE Id = @Id AND VerifiedUtc IS NULL' @{ Verdict = $v.Verdict; Detail = $d; Id = $row.Id } 'nonquery' }
        catch { & $Log 'WARN' ('signed request {0}: the verdict could not be recorded ({1})' -f $row.Id, $_.Exception.Message) }
        $out.Add([pscustomobject]@{ Id = $row.Id; Action = $row.Action; Verdict = $v.Verdict; Detail = $d })
    }
    if ($waiting) { $script:SISignedKeyWait = [pscustomobject]@{ Count = $waiting; FirstId = $waitFirst; SinceUtc = $waitSince; NoTenant = (-not $TenantId) } }
    if ($waiting) { & $Log 'WARN' ('signed requests ({0}): {1} change(s) wait -- {2}; nothing is decided about them, and the next wake-up checks them again' -f $mode, $waiting, $waitWhy) }
    if (-not $out.Count) { return @() }
    # #1653: a hash-only row (observe) is not verifiable -- counted on its own, never as one that would be refused
    $nvN = @($out | Where-Object { $_.Verdict -eq $script:SISignedNotVerifiable }).Count
    $bad = @($out | Where-Object { $_.Verdict -ne 'verified' -and $_.Verdict -ne $script:SISignedNotVerifiable })
    $why = @($bad | Group-Object { ($_.Detail -split ' \(|:')[0] } | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object { '{0} x {1}' -f $_.Count, $_.Name }) -join '; '
    & $Log $(if (@($bad | Where-Object { $_.Verdict -eq 'refused' }).Count) { 'WARN' } else { 'INFO' }) ('signed requests ({0}): {1} checked, {2} verified, {3} {4}{5}{6}' -f $mode, $out.Count, ($out.Count - $bad.Count - $nvN), $bad.Count, $(if ($FromRequestId -ge 0) { 'refused' } else { 'would be refused' }), $(if ($why) { ' (' + $why + ')' } else { '' }), $(if ($nvN) { (', {0} not verifiable (interim: only the token''s claims and SHA-256 are kept)' -f $nvN) } else { '' }))
    $out.ToArray()
}

function ConvertTo-SISignedUtc {
    <# PURE. A time from the database (DATETIME2 = UTC, Kind Unspecified) or a [datetime] as UTC. #>
    param($Value)
    $d = [datetime]$Value
    if ($d.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($d, [DateTimeKind]::Utc) }
    $d.ToUniversalTime()
}

function Get-SISignedRequestRefusedChangeSql {
    <# PURE. The query of the web-written changes after the cut-over that carry no verified signed request and are not
       resolved (a later row on the same record from a verified commit or a non-web writer). @From = the cut-over's journal id. #>
    $ents = (@($script:SISignedEnforcedEntities) | ForEach-Object { "N'$_'" }) -join ', '
    @"
WITH w AS (
    SELECT j.JournalId, j.CommitId, j.Entity, j.EntityKey, j.Op, j.InitiatedBy, j.CommittedUtc
    FROM cfg.ConfigJournal AS j
    WHERE j.JournalId > @From AND j.Entity IN ($ents)
      AND (ISNULL(j.WebWriter, 0) = 1 OR j.ActorSource IN (N'web', N'portal'))
      AND NOT EXISTS (SELECT 1 FROM cfg.SignedRequest AS s WHERE s.CorrelationId = j.CommitId AND s.Verdict = N'verified')
)
SELECT TOP (50) w.JournalId, w.CommitId, w.Entity, w.EntityKey, w.Op, w.InitiatedBy, w.CommittedUtc,
       (SELECT TOP (1) ISNULL(s.Verdict, N'not verified yet') + N': ' + ISNULL(s.Detail, N'') FROM cfg.SignedRequest AS s WHERE s.CorrelationId = w.CommitId ORDER BY s.Id DESC) AS Signed
FROM w
WHERE NOT EXISTS (
    SELECT 1 FROM cfg.ConfigJournal AS l
    WHERE l.Entity = w.Entity AND l.EntityKey = w.EntityKey AND l.JournalId > w.JournalId
      AND ((ISNULL(l.WebWriter, 0) = 0 AND ISNULL(l.ActorSource, N'') NOT IN (N'web', N'portal'))
           OR EXISTS (SELECT 1 FROM cfg.SignedRequest AS s2 WHERE s2.CorrelationId = l.CommitId AND s2.Verdict = N'verified')))
ORDER BY w.JournalId;
"@
}

function Get-SISignedRequestSendSql {
    <# PURE. The resend / undo requests into a connector after the cut-over that wait and carry no verified signed request. #>
    @"
SELECT TOP (50) c.SendId, c.Kind, c.Connector, c.RequestedBy, c.RequestedUtc, c.CorrelationId,
       (SELECT TOP (1) ISNULL(s.Verdict, N'not verified yet') + N': ' + ISNULL(s.Detail, N'') FROM cfg.SignedRequest AS s WHERE s.CorrelationId = c.CorrelationId ORDER BY s.Id DESC) AS Signed
FROM cfg.CollectionSend AS c
WHERE c.State = N'requested' AND c.SendId > @From
  AND NOT EXISTS (SELECT 1 FROM cfg.SignedRequest AS s WHERE s.CorrelationId = c.CorrelationId AND s.Verdict = N'verified')
ORDER BY c.SendId;
"@
}

function Get-SISignedRequestKeyWaitText {
    <# PURE. 3.1.122: why the changes wait when the check itself could not be made (-Wait: $script:SISignedKeyWait), since when, and
       that it goes on by itself. '' = nothing waits for that. #>
    param($Wait)
    if ($null -eq $Wait -or [int]$Wait.Count -le 0) { return '' }
    $since = ''; if ($Wait.SinceUtc) { $since = (', waiting since {0:yyyy-MM-dd HH:mm}Z' -f (ConvertTo-SISignedUtc $Wait.SinceUtc)) }
    # a missing tenant ID does not come back by itself: a person has to act, and no word promises otherwise
    if ($Wait.NoTenant) {
        return ('the pipeline job does not know the tenant ID of this installation, so {0} change(s) made in the web app cannot be checked{1}. No new pipeline run starts while a change to the configuration, a resend or an undo is among them. This does not go away by itself: run the SecurityInsight setup again (it writes the tenant ID), or contact Invardia support. Nothing is refused.' -f $Wait.Count, $since)
    }
    ('Microsoft''s sign-in keys cannot be read right now, so {0} change(s) made in the web app cannot be checked yet{1}. No new pipeline run starts while a change to the configuration, a resend or an undo is among them. Nothing is refused; it is tried again by itself at every wake-up, and nobody has to make the change again.' -f $Wait.Count, $since)
}

function Get-SISignedRequestAskWaitText {
    <# PURE. #1839: why ONE request of the Signed requests page (an adoption, a switch back) is not decided yet, in its own words:
       nothing holds a run there, so it says nothing about runs. '' = it does not wait for the check itself. #>
    param($Wait)
    if ($null -eq $Wait -or [int]$Wait.Count -le 0) { return '' }
    if ($Wait.NoTenant) { return 'the pipeline job does not know the tenant ID of this installation, so this request cannot be checked. This does not go away by itself: run the SecurityInsight setup again (it writes the tenant ID), or contact Invardia support.' }
    'Microsoft''s sign-in keys cannot be read right now, so this request cannot be checked yet. It is tried again by itself at every wake-up, and nobody has to ask again.'
}

function Get-SISignedRequestCloseOpenSql {
    <# PURE. #1839: every adoption request still open at an installation that IS adopted is closed (never a switch back): left open, it
       would be decided after a later switch back to observe only, and the installation would enforce again without anybody asking. #>
    $u = { param($q) ('UPDATE cfg.SignedRequestAdoption SET DecidedUtc = SYSUTCDATETIME(), Decision = N{0}closed{0}, Reason = N{0}this installation was adopted already; ask again if it is ever needed{0} WHERE DecidedUtc IS NULL' -f $q) }
    "IF COL_LENGTH('cfg.SignedRequestAdoption', 'Kind') IS NULL " + (& $u "'") + "; ELSE EXEC (N'" + (& $u "''") + " AND ISNULL(Kind, N''adopt'') = N''adopt''');"
}

function Get-SISignedRequestGuardStates {
    <#
        PURE. What the two guards say now, one entry per guard: @{ GuardId; State; Outcome; Severity; Count; Detail; Action; Over }.
          State 'open'     it is so now      'clear'  it is not (any more)      'unknown'  it could not be read: nothing is said
          the wait         a warning at the start, held once the oldest change has waited 24 hours; a missing tenant ID is held
                           at once and critical, because it does not end by itself
          a refused change held at once and critical; over when it is withdrawn, or made again and verified
        On an install that only observes nothing holds: both are 'clear'. The texts carry the count and the time, never a change,
        a person, a key or a setting's content.
    #>
    param([bool]$Adopted, $KeyWait, [object[]]$Changes = @(), [bool]$ChangesRead = $true, [Parameter(Mandatory)][datetime]$NowUtc)
    $old = { param($d) if ($d) { ', the oldest since ' + ([datetime](ConvertTo-SISignedUtc $d)).ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) + 'Z' } else { '' } }
    $w = @{ GuardId = $script:SISignedGuardWait; State = 'clear'; Outcome = ''; Severity = ''; Count = 0; Detail = ''; Action = ''; Over = 'No change waits to be checked any more.' }
    $r = @{ GuardId = $script:SISignedGuardRefused; State = 'clear'; Outcome = ''; Severity = ''; Count = 0; Detail = ''; Action = ''; Over = 'No refused change is left: each was undone, or made again and verified.' }
    if ($Adopted) {
        if ($null -ne $KeyWait) {
            if ([int]$KeyWait.Count -le 0) { $w.State = 'unknown' }
            else {
                $w.State = 'open'; $w.Count = [int]$KeyWait.Count
                $at = & $old $KeyWait.SinceUtc
                if ($KeyWait.NoTenant) {
                    $w.Outcome = 'held'; $w.Severity = 'critical'
                    $w.Detail = ('The pipeline job does not know the tenant ID of this installation, so {0} change(s) cannot be checked{1}. This does not go away by itself.' -f $w.Count, $at)
                    $w.Action = 'The pipeline job does not know the tenant ID of this installation, so changes made in the web app cannot be checked, and no new pipeline run starts while a change to the configuration, a resend or an undo is among them. This does not go away by itself. Run the SecurityInsight setup for this installation again: it writes the tenant ID on every job. If that does not help, contact Invardia support. Nobody has to make the changes again.'
                }
                # (no time known: whether it ends by itself cannot be said, so a person is told)
                elseif (-not $KeyWait.SinceUtc -or ($NowUtc.ToUniversalTime() - ([datetime](ConvertTo-SISignedUtc $KeyWait.SinceUtc))).TotalHours -ge $script:SISignedGuardHeldHours) {
                    $w.Outcome = 'held'; $w.Severity = 'warning'
                    $w.Detail = ('Microsoft''s sign-in keys still cannot be read, so {0} change(s) cannot be checked{1}. It is tried again at every wake-up.' -f $w.Count, $at)
                }
                else {
                    $w.Outcome = 'warning'; $w.Severity = 'warning'
                    $w.Detail = ('Microsoft''s sign-in keys cannot be read right now, so {0} change(s) cannot be checked yet{1}. It is tried again at every wake-up.' -f $w.Count, $at)
                    $w.Action = 'Nothing to do now. Microsoft''s sign-in keys cannot be read right now, so changes made in the web app wait to be checked, and no new pipeline run starts while a change to the configuration, a resend or an undo is among them. It is tried again at every wake-up. If it lasts 24 hours, a mail asks for help.'
                }
            }
        }
        if (-not $ChangesRead) { $r.State = 'unknown' }
        else {
            $no = @($Changes | Where-Object { $_ -and -not (Test-SISignedRequestPending -Signed ([string]$_.Signed)) })
            if ($no.Count) {
                $first = @($no | Where-Object { $_.CommittedUtc } | ForEach-Object { ConvertTo-SISignedUtc $_.CommittedUtc } | Sort-Object) | Select-Object -First 1
                $r.State = 'open'; $r.Outcome = 'held'; $r.Severity = 'critical'; $r.Count = $no.Count
                $r.Detail = ('{0} change(s) made in the web app carry no signed request that could be verified{1}.' -f $no.Count, (& $old $first))
            }
        }
    }
    @($w, $r)
}

function Send-SISignedRequestGuards {
    <#
        Tells the two guards' states (Get-SISignedRequestGuardStates) through the existing guard events. NEVER THROWS, decides
        nothing, returns nothing. The pipeline runner wakes up every five minutes as a new process, so what was told is kept in
        the guard state of the database (cfg.GuardState), never in memory:
          'cause|<guard>|start'  the day the warning was told: at most one a day, also when the wait comes and goes
          'cause|<guard>|held'   the held state and day that was told: one a day; emptied when it is cleared, so a new refusal on
                                 the same day is told again
          'cause|<guard>|clear'  the clear that Invardia has not accepted yet (TripCount = its tries, FirstSeenUtc = when it was
                                 cleared, PreviousVersion = its row in cfg.GuardEvent)
        Each is written and read back BEFORE anything is sent: when the database cannot keep it, nothing is sent (never one every
        five minutes). CLEARED is decided from the stored episode, so it is told also when the runner restarted in between, and is
        sent again until Invardia takes it, else its ticket stays open. -Seams: the test seams of Send-SIGuardEvent.
    #>
    param([object[]]$States = @(), [scriptblock]$Invoke, [Parameter(Mandatory)][datetime]$NowUtc, [scriptblock]$Log, [string]$Version = '', [System.Collections.IDictionary]$Seams = @{})
    if (-not $Log) { $Log = { param($l, $m) } }
    if (-not (Get-Command -Name Send-SIGuardEvent -ErrorAction SilentlyContinue) -or -not (Get-Command -Name Send-SIGuardClearReport -ErrorAction SilentlyContinue)) { Write-Warning 'Safety checks: the program part that records them (engine/_shared/SI-Guard.ps1) is not loaded, so the Guards page does not show what was checked here.'; return }
    # a report that fails here must not switch off the reports of the run that follows in this process
    $haltBefore = $global:SI_TelemetryHalted; $runBefore = $global:SI_GuardRunId
    try {
        $now = $NowUtc.ToUniversalTime(); $inv = [Globalization.CultureInfo]::InvariantCulture
        $rs = Resolve-SIGuardStore -Invoke $Invoke -StateStore $Seams['StateStore']
        if (-not $Seams['StateStore'] -and -not $rs.HasTables) { return }   # nothing that outlives this process: nothing is sent
        $store = $rs.Store
        $all = @{ Invoke = $rs.Invoke; StateStore = $store; Now = $now; Engine = 'flow'; Job = 'si-flow'; RunId = ('signedrequest-' + $now.ToString('yyyyMMddHHmmss', $inv)); Log = $Log }
        foreach ($k in 'TelemetryTransport', 'TelemetryContext', 'RunHealth', 'Globals') { if ($Seams[$k]) { $all[$k] = $Seams[$k] } }
        if ($Version) { $all['Version'] = $Version }
        $keep = {   # write a mark and read it back: $true = it is kept
            param([string]$Key, [string]$Id, [string]$Text, [int]$Tries = 0, $AtUtc = $now, [string]$Row = '')
            $null = & $store.Set $Key $Id ([pscustomobject]@{ FirstSeenUtc = $AtUtc; LastSeenUtc = $now; TripCount = $Tries; LastMailUtc = $null; FirstRunId = $Text; PreviousVersion = $Row })
            $back = & $store.Get $Key
            ([string](Get-SIGuardField $back 'FirstRunId') -eq $Text) -and ([int]('0' + [string](Get-SIGuardField $back 'TripCount')) -eq $Tries)
        }
        foreach ($s in @($States | Where-Object { $_ -and $_.State -ne 'unknown' })) {
            try {
                $id = [string]$s.GuardId; $pre = 'cause|' + $id + '|'; $clearKey = $pre + 'clear'
                $owed = & $store.Get $clearKey
                $tries = [int]('0' + [string](Get-SIGuardField $owed 'TripCount'))
                if ($s.State -eq 'open') {
                    # (off = no event and no mail; nothing is marked as told, so switching it on tells it)
                    if (-not (Test-SIGuardOn -GuardId $id -Globals $Seams['Globals'] -Log $Log)) { continue }
                    $held = $s.Outcome -ne 'warning'
                    $key = $pre + $(if ($held) { 'held' } else { 'start' })
                    $text = '{0}-{1}-{2}' -f $s.Outcome, $s.Severity, $now.ToString('yyyyMMdd', $inv)
                    if ([string](Get-SIGuardField (& $store.Get $key) 'FirstRunId') -ne $text) {
                        # held again before Invardia took the last clear: its ticket is still the right one, the old clear is dropped
                        if ($held -and $tries -gt 0) { $null = & $keep $clearKey $id 'dropped'; $tries = 0 }
                        if (-not (& $keep $key $id $text)) { & $Log 'WARN' ('{0}: not told in this wake-up, the database did not keep that it is told' -f $id); continue }
                        $a = $all.Clone(); if ($Seams['MailTransport']) { $a['MailTransport'] = $Seams['MailTransport'] }
                        $null = Send-SIGuardEvent @a -GuardId $id -Outcome $s.Outcome -Severity $s.Severity -HeldCount ([long]$s.Count) -Detail $s.Detail -Action $s.Action
                    }
                    if ($held) { continue }
                }
                else {
                    $ep = & $store.Get $id
                    if (Test-SIGuardEpisodeOpen -Episode $ep -Key $id) {
                        $mark = 'episode-' + ([datetime](ConvertTo-SIGuardHealUtc (Get-SIGuardField $ep 'LastSeenUtc'))).ToString('yyyyMMddHHmmss', $inv)
                        # (the same episode and still owed = a runner stopped in the middle of it: cleared now)
                        if ([string](Get-SIGuardField $owed 'FirstRunId') -ne $mark -or $tries -gt 0) {
                            # kept as owed FIRST: a runner that stops right here still sends it at a later wake-up
                            if (-not (& $keep $clearKey $id $mark 1)) { & $Log 'WARN' ('{0}: not cleared in this wake-up, the database did not keep it' -f $id); continue }
                            $null = & $keep ($pre + 'held') $id ''
                            $c = Send-SIGuardClear @all -GuardId $id -How passed -Detail $s.Over -Episode $ep
                            if ($c.Telemetry.State -in 'failed', 'halted') {
                                $null = & $keep $clearKey $id $mark 1 $now ([string]$c.Id)
                                & $Log 'WARN' ('{0}: Invardia was not told yet that this is over -- sent again at the next wake-ups (at most {1} times); nothing waits for it' -f $id, $script:SISignedGuardClearTries)
                            } else { $null = & $keep $clearKey $id $mark 0 }
                            continue
                        }
                    }
                }
                # a clear that Invardia has not taken yet: 5, 10, 15 ... minutes after the last try
                if ($tries -lt 1) { continue }
                $last = ConvertTo-SIGuardHealUtc (Get-SIGuardField $owed 'LastSeenUtc'); $cleared = ConvertTo-SIGuardHealUtc (Get-SIGuardField $owed 'FirstSeenUtc')
                if ($last -and ($now - $last).TotalSeconds -lt (300 * $tries - 60)) { continue }
                $mark = [string](Get-SIGuardField $owed 'FirstRunId'); $row = [string](Get-SIGuardField $owed 'PreviousVersion')
                $b = @{}; foreach ($k in 'TelemetryTransport', 'TelemetryContext', 'Globals') { if ($all[$k]) { $b[$k] = $all[$k] } }
                $global:SI_TelemetryHalted = $false
                $rep = Send-SIGuardClearReport @b -GuardId $id -How passed -NowUtc $(if ($cleared) { $cleared } else { $now }) -Job 'si-flow' -Text $s.Over -IsTest $rs.IsTest
                $over = $rep.State -notin 'failed', 'halted'; $next = $(if ($over) { 0 } else { $tries + 1 })
                $end = $over -or $next -ge $script:SISignedGuardClearTries
                $null = & $keep $clearKey $id $mark $(if ($end) { 0 } else { $next }) $(if ($cleared) { $cleared } else { $now }) $row
                if ($end) {
                    if ($over) { & $Log 'INFO' ('{0}: the report to Invardia that this is over ended as "{1}" after {2} more attempt(s)' -f $id, $rep.State, $tries) }
                    else { & $Log 'WARN' ('{0}: Invardia could not be told that this is over, {1} attempts -- not tried again; a ticket about it has to be closed by hand' -f $id, $next) }
                    $n = 0L
                    if ($rs.HasTables -and [long]::TryParse($row, [ref]$n) -and $n -gt 0) {
                        $null = & $rs.Invoke (Get-SIGuardSql 'OutboxMark') @{ Id = $n; MailState = 'off'; MailTo = $null; TelemetryState = [string]$rep.State; TripCount = $null; FirstSeenUtc = $null } 'nonquery'
                    }
                }
            } catch { & $Log 'WARN' ('{0}: could not be told in this wake-up ({1}); the hold itself is not affected' -f $s.GuardId, (([string]$_.Exception.Message) -split "`n")[0]) }
        }
    } catch { try { & $Log 'WARN' ('signed requests: the guards could not be told in this wake-up ({0}); the hold itself is not affected' -f (([string]$_.Exception.Message) -split "`n")[0]) } catch { } }
    finally { $global:SI_TelemetryHalted = $haltBefore; $global:SI_GuardRunId = $runBefore }
}

function Get-SISignedRequestWhy {
    <# PURE. The plain reason of one refused change from its newest signed-request text (Verdict: Detail), or none. #>
    param([string]$Signed, $KeyWait = $null)
    if (-not "$Signed".Trim()) { return 'no signed request was recorded with this change' }
    $p = "$Signed" -split ': ', 2
    $d = if ($p.Count -gt 1) { $p[1].Trim() } else { '' }
    switch ($p[0]) {
        'not verified yet' {
            if ($null -ne $KeyWait -and [int]$KeyWait.Count -gt 0) { return ('its signed request is not verified yet ({0})' -f $(if ($KeyWait.NoTenant) { 'the pipeline job does not know the tenant ID of this installation; a person has to act' } else { 'Microsoft''s sign-in keys cannot be read right now; tried again at every wake-up' })) }
            return 'its signed request is not verified yet (the next wake-up verifies it)'
        }
        'not-verifiable' { return 'its signed request keeps only the token''s claims and SHA-256, so it cannot be verified (make the change again in the browser, signed in)' }
        default { if ($d) { return ('its signed request did not verify: {0}' -f $d) } else { return 'its signed request did not verify' } }
    }
}

function Test-SISignedRequestPending {
    <# PURE. Is this change only WAITING for its verification (not refused yet)? #>
    param([string]$Signed)
    "$Signed" -like 'not verified yet*'
}

function Test-SISignedRequestNotVerifiable {
    <# PURE. #1653: is this change's newest signed request hash-only (not verifiable, interim)? In observe such a change is
       never reported as one that would be refused; once enforced it is held exactly as an unsigned one. #>
    param([string]$Signed)
    "$Signed" -like "$($script:SISignedNotVerifiable):*"
}

function Get-SISignedRequestHoldText {
    <#
        PURE. The one plain sentence a held wake-up says, from the refused changes (CommitId, Entity, EntityKey, InitiatedBy,
        CommittedUtc, Signed) and the waiting resends. '' = nothing holds. -KeyWait ($script:SISignedKeyWait): the check itself could not
        be made -- when everything that holds only waits for that, the sentence says so and asks nobody to undo anything.
    #>
    param([object[]]$Changes = @(), [object[]]$Sends = @(), $KeyWait = $null)
    $c = @($Changes | Where-Object { $_ }); $s = @($Sends | Where-Object { $_ })
    if (-not $c.Count -and -not $s.Count) { return '' }
    $kwText = Get-SISignedRequestKeyWaitText -Wait $KeyWait
    if ($kwText -and @($c | Where-Object { -not (Test-SISignedRequestPending -Signed ([string]$_.Signed)) }).Count -eq 0) {
        return ('signed requests: {0} A running run is not stopped.' -f $kwText)
    }
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($x in @($c | Select-Object -First 3)) {
        $parts.Add(('{0} {1} by {2} at {3:yyyy-MM-dd HH:mm}Z ({4})' -f $x.Entity, $x.EntityKey, $(if ("$($x.InitiatedBy)".Trim()) { $x.InitiatedBy } else { 'an unknown writer' }), (ConvertTo-SISignedUtc $x.CommittedUtc), (Get-SISignedRequestWhy -Signed ([string]$x.Signed) -KeyWait $KeyWait)))
    }
    foreach ($x in @($s | Select-Object -First 2)) { $parts.Add(('a {0} into {1} asked by {2} (its signed request is not verified yet)' -f $x.Kind, $x.Connector, $x.RequestedBy)) }
    $more = ($c.Count + $s.Count) - $parts.Count
    ('signed requests: no new pipeline run starts -- {0} change(s) made in the web app carry no verified signed request: {1}{2}. A running run is not stopped. Undo the change on Operations > Commits (undo), or make it again signed in; the next wake-up then starts the run.' -f ($c.Count + $s.Count), ($parts -join '; '), $(if ($more -gt 0) { (' and {0} more' -f $more) } else { '' }))
}

function Get-SISignedRequestKindCounts {
    <# PURE. The records of some changes counted per kind (entity), in kind order: @{ connector = 2; setting = 1 }. #>
    param([object[]]$Changes = @())
    $o = [ordered]@{}
    foreach ($g in @($Changes | Where-Object { $_ } | Group-Object { [string]$_.Entity } | Sort-Object Name)) { $o[[string]$g.Name] = [int]$g.Count }
    $o
}

function Get-SISignedRequestAuditRecords {
    <# PURE. One audit record per commit without a verified signed request (Write-SIAuditEvent arguments; CorrelationId = the
       commit id, so it is written once), with its records counted per kind. -Observe: signedrequest.change.would-refuse
       (outcome ok: recorded, nothing held -- the trail takes ok / error / refused / held only); else signedrequest.change.refuse (outcome refused). Waiting changes get none. #>
    param([object[]]$Changes = @(), [switch]$Observe)
    $out = New-Object System.Collections.Generic.List[object]
    # #1653: in observe a hash-only (not verifiable) change is never written as a would-refuse
    foreach ($g in @($Changes | Where-Object { $_ -and -not (Test-SISignedRequestPending -Signed ([string]$_.Signed)) -and -not ($Observe -and (Test-SISignedRequestNotVerifiable -Signed ([string]$_.Signed))) } | Group-Object { [string]$_.CommitId })) {
        $f = $g.Group[0]
        $what = (@($g.Group | ForEach-Object { '{0} {1}' -f $_.Entity, $_.EntityKey }) | Select-Object -First 5) -join ', '
        $who = if ("$($f.InitiatedBy)".Trim()) { [string]$f.InitiatedBy } else { 'an unknown writer' }
        $why = Get-SISignedRequestWhy -Signed ([string]$f.Signed)
        $text = if ($Observe) { '{0} changed {1} at {2:yyyy-MM-dd HH:mm}Z in the web app; the change carries no verified signed request ({3}). It would be refused once this install is adopted -- nothing is held now.' -f $who, $what, (ConvertTo-SISignedUtc $f.CommittedUtc), $why }
                else { '{0} changed {1} at {2:yyyy-MM-dd HH:mm}Z in the web app; the change carries no verified signed request ({3}), so no new pipeline run starts until it is undone on Operations > Commits (undo) or made again signed in.' -f $who, $what, (ConvertTo-SISignedUtc $f.CommittedUtc), $why }
        $out.Add(@{ Action = $(if ($Observe) { $script:SISignedWouldAuditAction } else { $script:SISignedAuditAction }); ActorSource = 'engine'; Outcome = $(if ($Observe) { 'ok' } else { 'refused' }); CorrelationId = [string]$g.Name
                    Target = ('{0}' -f $what); Reason = $why; OutcomeText = $text
                    After = [ordered]@{ commitId = [string]$g.Name; changedBy = $who; counts = (Get-SISignedRequestKindCounts -Changes $g.Group); records = @($g.Group | ForEach-Object { '{0} {1} ({2})' -f $_.Entity, $_.EntityKey, $_.Op }) } })
    }
    $out.ToArray()
}

function Get-SISignedRequestObserveText {
    <# PURE. The one run-log line of an install in observe: what WOULD be refused, counted per kind. '' = nothing. #>
    param([object[]]$Changes = @(), [object[]]$Sends = @())
    $all = @($Changes | Where-Object { $_ -and -not (Test-SISignedRequestPending -Signed ([string]$_.Signed)) })
    # #1653: hash-only (not verifiable) changes are said apart, never as changes that would be refused
    $nv = @($all | Where-Object { Test-SISignedRequestNotVerifiable -Signed ([string]$_.Signed) })
    $c = @($all | Where-Object { -not (Test-SISignedRequestNotVerifiable -Signed ([string]$_.Signed)) }); $s = @($Sends | Where-Object { $_ -and -not (Test-SISignedRequestNotVerifiable -Signed ([string]$_.Signed)) })
    $nvText = if ($nv.Count) { ('{0} change(s) carry a signed request that keeps only the token''s claims and SHA-256 (not verifiable, interim -- not counted as refused)' -f $nv.Count) } else { '' }
    if (-not $c.Count -and -not $s.Count) { if ($nvText) { return ('signed requests (observe only): {0}' -f $nvText) }; return '' }
    $counts = Get-SISignedRequestKindCounts -Changes $c
    $parts = @($counts.Keys | ForEach-Object { '{0} {1}' -f $_, $counts[$_] })
    if ($s.Count) { $parts += ('resend {0}' -f $s.Count) }
    ('signed requests (observe only, not adopted yet): {0} change(s) made in the web app would be refused once adopted ({1}) -- nothing is held or refused now; see the audit trail (signedrequest.change.would-refuse){2}' -f ($c.Count + $s.Count), ($parts -join ', '), $(if ($nvText) { '; ' + $nvText } else { '' }))
}
function Get-SISignedRequestEntityCatalog {
    <# The enforced entities with their table, primary key and recorded columns (config\config-entities.locked.json). #>
    param([string]$SIRoot = $script:SISignedRoot)
    $j = [IO.File]::ReadAllText([IO.Path]::Combine($SIRoot, 'config', 'config-entities.locked.json')).TrimStart([char]0xFEFF) | ConvertFrom-Json
    @($j.entities | Where-Object { [string]$_.entity -in $script:SISignedEnforcedEntities } | Sort-Object { [string]$_.entity } | ForEach-Object {
        [pscustomobject]@{ Kind = [string]$_.entity; Table = [string]$_.table; Pk = @($_.pk | ForEach-Object { [string]$_ }); Columns = @($_.columns | ForEach-Object { [string]$_ }) } })
}

function Get-SISignedRequestManifestSql {
    <# PURE. One kind's row count + SHA-256 (hex) over its rows: the recorded columns in the catalog's order, the rows in
       primary-key order, as JSON (nulls included) -- a stable order and stable columns. #>
    param([Parameter(Mandatory)]$Entity)
    if ($Entity.Table -notmatch '^cfg\.[A-Za-z]+$') { throw ('not a cfg table: {0}' -f $Entity.Table) }
    $q = { param($n) if ($n -notmatch '^[A-Za-z][A-Za-z0-9]*$') { throw ('not a column name: {0}' -f $n) }; '[' + $n + ']' }
    $cols = (@($Entity.Columns) | ForEach-Object { & $q $_ }) -join ', '
    $ord = (@($Entity.Pk) | ForEach-Object { & $q $_ }) -join ', '
    "SELECT COUNT_BIG(*) AS N, CONVERT(NVARCHAR(64), HASHBYTES('SHA2_256', ISNULL((SELECT $cols FROM $($Entity.Table) ORDER BY $ord FOR JSON PATH, INCLUDE_NULL_VALUES), N'[]')), 2) AS H FROM $($Entity.Table);"
}

function Get-SISignedRequestRecordedHash {
    <# PURE. The recorded set's hash: SHA-256 (lower-case hex) over "kind|rows|sha256" per kind, in kind order, one per line. #>
    param([object[]]$Kinds = @())
    $text = (@($Kinds | Sort-Object { [string]$_.kind } | ForEach-Object { '{0}|{1}|{2}' -f $_.kind, $_.rows, ([string]$_.sha256).ToLowerInvariant() })) -join "`n"
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { (($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text)) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $sha.Dispose() }
}

function Test-SISignedRequestSuperAdmin {
    <# Is the verified token's person a SuperAdmin? Their app role SuperAdmin in the token, or their own (person) assignment
       on Configuration > Access (roles + scopes). A SuperAdmin only through a group cannot be checked by the engine (said). @{ Ok; Why } #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [string]$Detail)
    $oid = if ("$Detail" -match '; oid ([0-9a-fA-F-]{36})') { $Matches[1].ToLowerInvariant() } else { '' }
    $roles = if ("$Detail" -match '; roles ([^;]*)$') { @($Matches[1] -split ',' | Where-Object { $_ }) } else { @() }
    if ($roles -contains 'SuperAdmin') { return @{ Ok = $true; Why = 'SuperAdmin by the app role in the signed token' } }
    if (-not $oid) { return @{ Ok = $false; Why = 'the signed token names no person (object id)' } }
    $n = @(& $Invoke "SELECT COUNT(*) AS N FROM cfg.AccessAssignment WHERE PrincipalType = N'User' AND Role = N'SuperAdmin' AND LOWER(PrincipalId) = @Oid" @{ Oid = $oid } 'reader' | ForEach-Object { $_ }) | Select-Object -First 1
    $cnt = if ($n -is [System.Collections.IDictionary]) { [long]$n['N'] } elseif ($n) { [long]$n.N } else { 0 }
    if ($cnt -gt 0) { return @{ Ok = $true; Why = 'SuperAdmin on Configuration > Access (roles + scopes)' } }
    @{ Ok = $false; Why = 'the person who signed is not a SuperAdmin of this install (a SuperAdmin only through a group: ask one assigned as a person, or with the app role)' }
}

function Get-SISignedRequestState {
    <# The install's state for the page and the heartbeat: @{ Mode observe|enforce; RecordedUtc; RecordedHash; AdoptedUtc;
       AdoptedBy; Wire }; $null when nothing is recorded yet. Never throws.
       Wire = the SHARED any-product heartbeat field SignedRequests (PIM sends the same; Invardia 2026-11-20):
         { mode 'observe'|'enforce'; checked; wouldRefuse; refused (ints: the signed requests verified since sinceUtc, those
           that WOULD be refused while observing, those refused while enforcing); sinceUtc (the record, or the adoption;
           yyyy-MM-ddTHH:mm:ssZ); adoptedUtc (null while observing); waitingSince (the record while observing, else null) } #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try {
        $r = @(& $Invoke "IF OBJECT_ID(N'cfg.SignedRequestEnforcement') IS NOT NULL SELECT StartedUtc, RecordedHash, AdoptedUtc, AdoptedBy FROM cfg.SignedRequestEnforcement WHERE Id = 1" @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        if (-not $r) { return $null }
        $g = { param($o, $n) if ($o -is [System.Collections.IDictionary]) { $o[$n] } else { $o.$n } }
        $has = { param($v) -not ($null -eq $v -or $v -is [DBNull] -or "$v" -eq '') }
        $iso = { param($v) if (& $has $v) { (ConvertTo-SISignedUtc $v).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { $null } }
        $ad = & $g $r 'AdoptedUtc'
        $mode = if (& $has $ad) { 'enforce' } else { 'observe' }
        $since = if ($mode -eq 'enforce') { $ad } else { & $g $r 'StartedUtc' }
        $cnt = @{ Checked = 0; Would = 0; Refused = 0 }
        try {
            $k = @(& $Invoke "SELECT COUNT(*) AS Checked, SUM(CASE WHEN Verdict = N'would-refuse' THEN 1 ELSE 0 END) AS Would, SUM(CASE WHEN Verdict = N'refused' THEN 1 ELSE 0 END) AS Refused FROM cfg.SignedRequest WHERE VerifiedUtc IS NOT NULL AND CapturedUtc >= @Since" @{ Since = (ConvertTo-SISignedUtc $since) } 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
            if ($k) { foreach ($n in 'Checked', 'Would', 'Refused') { $v = & $g $k $n; if (& $has $v) { $cnt[$n] = [int]$v } } }
        } catch { }
        [pscustomobject]@{ Mode = $mode; RecordedUtc = & $g $r 'StartedUtc'; RecordedHash = [string](& $g $r 'RecordedHash'); AdoptedUtc = $ad; AdoptedBy = [string](& $g $r 'AdoptedBy')
                           Wire = [ordered]@{ mode = $mode; checked = [int]$cnt.Checked; wouldRefuse = [int]$cnt.Would; refused = [int]$cnt.Refused; sinceUtc = [string](& $iso $since)
                                              adoptedUtc = (& $iso $ad); waitingSince = $(if ($mode -eq 'observe') { & $iso (& $g $r 'StartedUtc') } else { $null }) } }
    } catch { $null }
}
function Get-SISignedRequestProductWriterProblems {
    <# PURE. The product writers that WOULD be refused once enforced (Web = $true in -Writers); none = every one is accepted. #>
    param([object[]]$Writers = $script:SISignedProductWriters)
    @($Writers | Where-Object { $_ -and [bool]$_.Web } | ForEach-Object { [string]$_.Writer })
}

function Get-SISignedRequestAutoCountSql {
    <# PURE. #1375: in ONE read, what WOULD have been refused since @Since (the last 14 days), from two independent places:
       the audit trail (signedrequest.change.would-refuse), and the journal + resends themselves (a web-written change of an
       enforced kind after the record, and a resend, without a verified signed request) -- older than @Grace (would), or
       younger (still waiting for its signed request). So a lost audit row can never let SecurityInsight adopt.
       #1653: a change / resend whose signed request was recorded NOT VERIFIABLE (only the token's claims + SHA-256 kept) is
       counted apart (NotVerifiable, SendsNotVerifiable): observe never writes it as a would-refuse, yet once adopted it would
       be held exactly as an unsigned one -- so it blocks the automatic adoption too, said in its own words. #>
    $ents = (@($script:SISignedEnforcedEntities) | ForEach-Object { "N'$_'" }) -join ', '
    $nv = "N'$($script:SISignedNotVerifiable)'"
    @"
SELECT
  (SELECT COUNT(*) FROM cfg.AuditEvent WHERE Action = N'$($script:SISignedWouldAuditAction)' AND TsUtc >= @Since) AS Audited,
  (SELECT COUNT(*) FROM cfg.ConfigJournal AS j WHERE j.JournalId > @From AND j.CommittedUtc >= @Since AND j.Entity IN ($ents)
      AND (ISNULL(j.WebWriter, 0) = 1 OR j.ActorSource IN (N'web', N'portal'))
      AND NOT EXISTS (SELECT 1 FROM cfg.SignedRequest AS s WHERE s.CorrelationId = j.CommitId AND s.Verdict = N'verified')
      AND NOT EXISTS (SELECT 1 FROM cfg.SignedRequest AS s WHERE s.CorrelationId = j.CommitId AND s.Verdict = $nv)
      AND j.CommittedUtc < @Grace) AS Journal,
  (SELECT COUNT(*) FROM cfg.ConfigJournal AS j WHERE j.JournalId > @From AND j.Entity IN ($ents)
      AND (ISNULL(j.WebWriter, 0) = 1 OR j.ActorSource IN (N'web', N'portal'))
      AND NOT EXISTS (SELECT 1 FROM cfg.SignedRequest AS s WHERE s.CorrelationId = j.CommitId AND s.Verdict = N'verified')
      AND NOT EXISTS (SELECT 1 FROM cfg.SignedRequest AS s WHERE s.CorrelationId = j.CommitId AND s.Verdict = $nv)
      AND j.CommittedUtc >= @Grace) AS Waiting,
  (SELECT COUNT(*) FROM cfg.ConfigJournal AS j WHERE j.JournalId > @From AND j.CommittedUtc >= @Since AND j.Entity IN ($ents)
      AND (ISNULL(j.WebWriter, 0) = 1 OR j.ActorSource IN (N'web', N'portal'))
      AND NOT EXISTS (SELECT 1 FROM cfg.SignedRequest AS s WHERE s.CorrelationId = j.CommitId AND s.Verdict = N'verified')
      AND EXISTS (SELECT 1 FROM cfg.SignedRequest AS s WHERE s.CorrelationId = j.CommitId AND s.Verdict = $nv)) AS NotVerifiable,
  (SELECT COUNT(*) FROM cfg.CollectionSend AS c WHERE c.SendId > @FromSend AND c.RequestedUtc >= @Since
      AND NOT EXISTS (SELECT 1 FROM cfg.SignedRequest AS s WHERE s.CorrelationId = c.CorrelationId AND s.Verdict = N'verified')
      AND NOT EXISTS (SELECT 1 FROM cfg.SignedRequest AS s WHERE s.CorrelationId = c.CorrelationId AND s.Verdict = $nv)) AS Sends,
  (SELECT COUNT(*) FROM cfg.CollectionSend AS c WHERE c.SendId > @FromSend AND c.RequestedUtc >= @Since
      AND NOT EXISTS (SELECT 1 FROM cfg.SignedRequest AS s WHERE s.CorrelationId = c.CorrelationId AND s.Verdict = N'verified')
      AND EXISTS (SELECT 1 FROM cfg.SignedRequest AS s WHERE s.CorrelationId = c.CorrelationId AND s.Verdict = $nv)) AS SendsNotVerifiable;
"@
}

function Get-SISignedRequestAutoAdoptSql {
    <# PURE. #1375: the automatic adoption in ONE statement -- RE-BASELINED like a fresh record (the cut-over moves to the
       newest journal / signed-request / resend ids and the recorded hash + manifest are the configuration as it is now, so
       nothing from before the adoption is held), adopted by SecurityInsight -- and only while it is still observe only, the
       record is the one the decision read (@OldHash) and NOTHING web-written without a verified signed request arrived
       since the decision's read (checked again in the same statement). #>
    $ents = (@($script:SISignedEnforcedEntities) | ForEach-Object { "N'$_'" }) -join ', '
    @"
UPDATE cfg.SignedRequestEnforcement
SET FromJournalId = ISNULL((SELECT MAX(JournalId) FROM cfg.ConfigJournal), 0),
    FromRequestId = ISNULL((SELECT MAX(Id) FROM cfg.SignedRequest), 0),
    FromCollectionSendId = ISNULL((SELECT MAX(SendId) FROM cfg.CollectionSend), 0),
    RecordedHash = @Hash, Manifest = @Manifest, Basis = LEFT(@Basis, 1000),
    AdoptedUtc = SYSUTCDATETIME(), AdoptedBy = LEFT(@By, 256), AdoptionId = NULL
WHERE Id = 1 AND AdoptedUtc IS NULL AND ISNULL(RecordedHash, N'') = @OldHash
  AND NOT EXISTS (SELECT 1 FROM cfg.ConfigJournal AS j WHERE j.JournalId > @From AND j.CommittedUtc >= @Since AND j.Entity IN ($ents)
      AND (ISNULL(j.WebWriter, 0) = 1 OR j.ActorSource IN (N'web', N'portal'))
      AND NOT EXISTS (SELECT 1 FROM cfg.SignedRequest AS s WHERE s.CorrelationId = j.CommitId AND s.Verdict = N'verified'));
"@
}

function Get-SISignedRequestAdoptionSql {
    <# PURE. The waiting ADOPTION requests (a SuperAdmin's signed adoption) -- never a switch back (#1375, Kind 'revert'). A
       database without the Kind column has adoption requests only. #>
    $cols = 'a.AdoptionId, a.RecordedHash, a.RequestedBy, a.RequestedUtc, a.CorrelationId, s.Verdict, s.Detail FROM cfg.SignedRequestAdoption AS a OUTER APPLY (SELECT TOP (1) Verdict, Detail FROM cfg.SignedRequest WHERE CorrelationId = a.CorrelationId ORDER BY Id DESC) AS s WHERE a.DecidedUtc IS NULL'
    "IF COL_LENGTH('cfg.SignedRequestAdoption', 'Kind') IS NULL SELECT TOP (5) $cols ORDER BY a.AdoptionId; ELSE EXEC (N'SELECT TOP (5) $cols AND ISNULL(a.Kind, N''adopt'') = N''adopt'' ORDER BY a.AdoptionId');"
}

function Get-SISignedRequestRevertSql {
    <# PURE. #1375 (owner 2026-11-25 ~19:35Z, "Yes, SuperAdmin + reason"): the waiting SWITCH-BACK requests -- a SuperAdmin's
       signed request, with its required reason, to make an adopted install observe only again. Nothing on an older database. #>
    "IF COL_LENGTH('cfg.SignedRequestAdoption', 'Kind') IS NOT NULL EXEC (N'SELECT TOP (5) r.AdoptionId, r.RequestedBy, r.RequestedUtc, r.CorrelationId, r.RequestReason, s.Verdict, s.Detail FROM cfg.SignedRequestAdoption AS r OUTER APPLY (SELECT TOP (1) Verdict, Detail FROM cfg.SignedRequest WHERE CorrelationId = r.CorrelationId ORDER BY Id DESC) AS s WHERE r.DecidedUtc IS NULL AND r.Kind = N''revert'' ORDER BY r.AdoptionId');"
}

function Get-SISignedRequestAutoDecision {
    <#
        PURE. #1375 (owner 2026-11-25: "SI adopts by itself once 14 days in observe-only show 0 changes it would refuse (and
        the updater/support paths are proven not to be refused)"). From the observe start, the clock, the counts of the last
        14 days and the product writers that would be refused: @{ Adopt; State; AdoptOnUtc; Would; Why }.
          State observing  fewer than 14 days observe only (AdoptOnUtc = start + 14 days)
                waiting    a change is still waiting for its signed request (decided at a later wake-up)
                would      N change(s) would have been refused in the last 14 days -- not adopted
                notverifiable  #1653: N change(s) carry a signed request that keeps only the token's claims + SHA-256
                           (not verifiable) -- held once adopted, so not adopted
                writers    a product writer would be refused -- not adopted until it is fixed
                unknown    the counts could not be read -- not adopted in this wake-up
                adopt      adopt now
    #>
    param([Parameter(Mandatory)]$StartedUtc, [Parameter(Mandatory)][datetime]$NowUtc, $Counts, [string[]]$WriterProblems = @(), [int]$Days = $script:SISignedAutoAdoptDays)
    $start = ConvertTo-SISignedUtc $StartedUtc
    $now = $NowUtc.ToUniversalTime()
    $on = $start.AddDays($Days)
    $o = [ordered]@{ Adopt = $false; State = 'observing'; AdoptOnUtc = $on; Would = 0; NotVerifiable = 0; Why = '' }
    if ($now -lt $on) { $o.Why = ('observe only since {0:yyyy-MM-dd}; SecurityInsight adopts by itself on {1:yyyy-MM-dd} if nothing would be refused' -f $start, $on); return [pscustomobject]$o }
    if (@($WriterProblems | Where-Object { $_ }).Count) {
        $o.State = 'writers'; $o.Why = ('not adopted by itself: a product writer would be refused once enforced ({0}) -- it is fixed in a release first' -f (@($WriterProblems | Where-Object { $_ }) -join '; '))
        return [pscustomobject]$o
    }
    if ($null -eq $Counts) { $o.State = 'unknown'; $o.Why = 'not adopted in this wake-up: what would have been refused in the last 14 days could not be read'; return [pscustomobject]$o }
    $n = { param($k) $v = if ($Counts -is [System.Collections.IDictionary]) { $Counts[$k] } else { $Counts.$k }; if ($null -eq $v -or $v -is [DBNull]) { 0 } else { [int]$v } }
    $would = [Math]::Max((& $n 'Audited'), ((& $n 'Journal') + (& $n 'Sends')))
    $o.Would = $would
    if ($would -gt 0) {
        $o.State = 'would'; $o.Why = ('not adopted by itself: {0} change(s) would have been refused in the last {1} days (Operations > Audit trail: signedrequest.change.would-refuse). SecurityInsight adopts by itself once {1} days in a row show none.' -f $would, $Days)
        return [pscustomobject]$o
    }
    # #1653: a change made with a token SecurityInsight keeps only as its claims + SHA-256 is not verifiable -- never a
    # would-refuse in observe, but held once adopted: it blocks the automatic adoption, said in its own words
    $nvN = (& $n 'NotVerifiable') + (& $n 'SendsNotVerifiable')
    $o.NotVerifiable = $nvN
    if ($nvN -gt 0) {
        $o.State = 'notverifiable'; $o.Why = ('not adopted by itself: {0} change(s) in the last {1} days were made with a sign-in that cannot be verified (only the token''s claims and SHA-256 are kept); they would be held once adopted. Make such a change again in the browser, signed in. SecurityInsight adopts by itself once {1} days in a row show none.' -f $nvN, $Days)
        return [pscustomobject]$o
    }
    if ((& $n 'Waiting') -gt 0) { $o.State = 'waiting'; $o.Why = ('{0} change(s) made in the web app in the last minutes wait for their signed request; decided at a later wake-up' -f (& $n 'Waiting')); return [pscustomobject]$o }
    $o.Adopt = $true; $o.State = 'adopt'
    $o.Why = ('observe only since {0:yyyy-MM-dd} ({1} days or more) and nothing would have been refused in the last {1} days; no product writer would be refused' -f $start, $Days)
    [pscustomobject]$o
}

function Read-SISignedRequestCut {
    <# The install's recorded set (cfg.SignedRequestEnforcement), $null = none recorded yet. THROWS when it cannot be read. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    @(& $Invoke 'SELECT Id, FromJournalId, FromRequestId, FromCollectionSendId, StartedUtc, Version, RecordedHash, AdoptedUtc, AdoptedBy FROM cfg.SignedRequestEnforcement WHERE Id = 1' @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
}

function Read-SISignedRequestChanges {
    <# The web-written changes after journal id -From without a verified signed request that are not resolved. THROWS when they cannot be read. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [long]$From, [datetime]$NowUtc = ([datetime]::UtcNow))
    $get = { param($r, $n) if ($r -is [System.Collections.IDictionary]) { $r[$n] } else { $r.$n } }
    foreach ($r in @(& $Invoke (Get-SISignedRequestRefusedChangeSql) @{ From = $From } 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })) {
        $x = [pscustomobject]@{ JournalId = & $get $r 'JournalId'; CommitId = [string](& $get $r 'CommitId'); Entity = [string](& $get $r 'Entity'); EntityKey = [string](& $get $r 'EntityKey')
                                Op = [string](& $get $r 'Op'); InitiatedBy = [string](& $get $r 'InitiatedBy'); CommittedUtc = & $get $r 'CommittedUtc'; Signed = [string](& $get $r 'Signed') }
        # the web app writes the signed request right AFTER the change: a change of the last minutes with none yet is waited for
        if (-not "$($x.Signed)".Trim() -and $x.CommittedUtc -and (ConvertTo-SISignedUtc $x.CommittedUtc).AddMinutes($script:SISignedSendGraceMinutes) -gt $NowUtc.ToUniversalTime()) { $x.Signed = 'not verified yet: its signed request has not arrived yet' }
        $x
    }
}

function Read-SISignedRequestSends {
    <# The waiting resends into a connector after send id -From without a verified signed request; Waits = its signed request may still be verified. THROWS when they cannot be read. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [long]$From, [datetime]$NowUtc = ([datetime]::UtcNow))
    $get = { param($r, $n) if ($r -is [System.Collections.IDictionary]) { $r[$n] } else { $r.$n } }
    foreach ($r in @(& $Invoke (Get-SISignedRequestSendSql) @{ From = $From } 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })) {
        $x = [pscustomobject]@{ SendId = & $get $r 'SendId'; Kind = [string](& $get $r 'Kind'); Connector = [string](& $get $r 'Connector'); RequestedBy = [string](& $get $r 'RequestedBy')
                                RequestedUtc = & $get $r 'RequestedUtc'; CorrelationId = [string](& $get $r 'CorrelationId'); Signed = [string](& $get $r 'Signed'); Waits = $false }
        $young = $x.RequestedUtc -and ((ConvertTo-SISignedUtc $x.RequestedUtc).AddMinutes($script:SISignedSendGraceMinutes) -gt $NowUtc.ToUniversalTime())
        $x.Waits = [bool]((-not "$($x.Signed)".Trim() -and $young) -or (Test-SISignedRequestPending -Signed $x.Signed))
        $x
    }
}

function Get-SISignedRequestHold {
    <#
        READ ONLY. The question behind the pipeline runner's hold, for another component: is this install enforced, and does anything
        hold now? The same reads and the same sentence as Invoke-SISignedRequestEnforcement's hold (which stays the only one that
        verifies, adopts, refuses or records). Returns @{ Known; Enforced; Hold ('' = nothing); Why }. Known $false = it could not be
        read: the caller acts as if it were held. NEVER throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [datetime]$NowUtc = ([datetime]::UtcNow))
    $get = { param($r, $n) if ($r -is [System.Collections.IDictionary]) { $r[$n] } else { $r.$n } }
    try {
        $cut = Read-SISignedRequestCut -Invoke $Invoke
        if (-not $cut -or "$(& $get $cut 'AdoptedUtc')" -eq '') { return [pscustomobject]@{ Known = $true; Enforced = $false; Hold = ''; Why = '' } }
        $ch = @(Read-SISignedRequestChanges -Invoke $Invoke -From ([long](& $get $cut 'FromJournalId')) -NowUtc $NowUtc)
        $se = @(Read-SISignedRequestSends -Invoke $Invoke -From ([long](& $get $cut 'FromCollectionSendId')) -NowUtc $NowUtc | Where-Object Waits)
        [pscustomobject]@{ Known = $true; Enforced = $true; Hold = [string](Get-SISignedRequestHoldText -Changes $ch -Sends $se); Why = '' }
    } catch { [pscustomobject]@{ Known = $false; Enforced = $false; Hold = ''; Why = (([string]$_.Exception.Message) -split "`n")[0] } }
}

function Invoke-SISignedRequestEnforcement {
    <#
        THE pipeline runner's call at every wake-up, BEFORE anything acts (framework 12.11f item 2; owner 2026-11-04,
        framework REQUIREMENTS.md:64-65: "observe (log only) ... then ENFORCE ring by ring ..., each install with one
        SuperAdmin-signed adoption step").
          1. RECORD (once): the existing state per enforced kind -- the row count + SHA-256 (Get-SISignedRequestManifestSql),
             the recorded hash over them, the newest journal / signed-request / resend ids -- into cfg.SignedRequestEnforcement,
             and ONE audit row (signedrequest.adoption.record) listing it. The install is then OBSERVE ONLY.
          2. the waiting signed requests verified (Invoke-SISignedRequestCheck; 'refused' only once adopted).
          3. ADOPTION: a SuperAdmin's request (cfg.SignedRequestAdoption) is decided -- adopted only when its signed request
             verified, the person is a SuperAdmin and the hash is EXACTLY the recorded one; else refused with the reason. A
             verified adoption sets AdoptedUtc: ENFORCED from then on.
          4. the web-written changes after the record without a verified signed request:
             observe  reported (audit signedrequest.change.would-refuse once per commit, counts per kind; one run-log line
                      "would be refused"); no hold, no refused resend;
             enforce  the HOLD (no new pipeline run) + audit signedrequest.change.refuse; a resend without one is refused.
        NEVER THROWS. A read that fails holds nothing (said as a WARN). -Audit { param($Record) } is the test seam (else
        Write-SIAuditEvent). Returns @{ Enforced; Mode; Hold; Changes; Sends; Refused; Adoption }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [string]$TenantId = '', [string]$Audience = '', [string]$Version = '',
          [scriptblock]$GetKeys, [scriptblock]$Log, [scriptblock]$Audit, [datetime]$NowUtc = ([datetime]::UtcNow), [object[]]$Catalog,
          [object[]]$Writers = $script:SISignedProductWriters, [System.Collections.IDictionary]$GuardSeams = @{})
    if (-not $Log) { $Log = { param($l, $m) } }
    $res = [ordered]@{ Enforced = $false; Mode = 'observe'; Hold = ''; Changes = @(); Sends = @(); Refused = @(); Adoption = ''; Auto = '' }
    $first = { param($e) (([string]$e.Exception.Message) -split "`n")[0] }
    $get = { param($r, $n) if ($r -is [System.Collections.IDictionary]) { $r[$n] } else { $r.$n } }
    $writeAudit = {
        param($rec, [switch]$Once)
        try {
            if ($Once -and $rec.CorrelationId) {
                $seen = @(& $Invoke 'SELECT TOP (1) 1 AS Seen FROM cfg.AuditEvent WHERE Action = @Action AND CorrelationId = @Cid' @{ Action = $rec.Action; Cid = $rec.CorrelationId } 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }).Count
                if ($seen) { return }
            }
            if ($Audit) { $null = & $Audit $rec }
            elseif (Get-Command -Name Write-SIAuditEvent -ErrorAction SilentlyContinue) { $null = Write-SIAuditEvent -Invoke $Invoke -NoAttribution -Actor 'SecurityInsight engine (signed requests)' -Log $Log @rec }
        } catch { & $Log 'WARN' ('signed requests: {0} could not be written to the audit trail ({1})' -f $rec.Action, (& $first $_)) }
    }
    $readCut = { Read-SISignedRequestCut -Invoke $Invoke }
    # 1. the record
    $cut = $null
    # the configuration as it is now: per kind the row count + SHA-256, the recorded hash over them (the record, and #1375 the
    # automatic adoption's re-baseline)
    $hasCatalog = $PSBoundParameters.ContainsKey('Catalog')
    $measure = {
        $cat = if ($hasCatalog) { @($Catalog) } else { @(Get-SISignedRequestEntityCatalog) }
        $ks = New-Object System.Collections.Generic.List[object]
        foreach ($e in $cat) {
            $m = @(& $Invoke (Get-SISignedRequestManifestSql -Entity $e) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
            $ks.Add([ordered]@{ kind = $e.Kind; table = $e.Table; rows = [long](& $get $m 'N'); sha256 = ([string](& $get $m 'H')).ToLowerInvariant() })
        }
        $h = Get-SISignedRequestRecordedHash -Kinds $ks.ToArray()
        @{ Kinds = $ks.ToArray(); Hash = $h; Manifest = ([ordered]@{ recordedHash = $h; kinds = $ks.ToArray() } | ConvertTo-Json -Depth 5 -Compress) }
    }
    try {
        $cut = & $readCut
        if (-not $cut) {
            $ms = & $measure
            $kinds = @($ms.Kinds); $hash = $ms.Hash; $manifest = $ms.Manifest
            $basis = ('recorded with release {0}; observe only until SecurityInsight adopts it by itself (14 days with nothing to refuse) or a SuperAdmin adopts it' -f $(if ($Version) { $Version } else { '(unknown)' }))
            $null = & $Invoke @"
IF NOT EXISTS (SELECT 1 FROM cfg.SignedRequestEnforcement WHERE Id = 1)
INSERT cfg.SignedRequestEnforcement (Id, FromJournalId, FromRequestId, FromCollectionSendId, Version, Basis, RecordedHash, Manifest)
SELECT 1, ISNULL((SELECT MAX(JournalId) FROM cfg.ConfigJournal), 0), ISNULL((SELECT MAX(Id) FROM cfg.SignedRequest), 0),
       ISNULL((SELECT MAX(SendId) FROM cfg.CollectionSend), 0), @Version, LEFT(@Basis, 1000), @Hash, @Manifest;
"@ @{ Version = $Version; Basis = $basis; Hash = $hash; Manifest = $manifest } 'nonquery'
            $cut = & $readCut
            if ($cut) {
                & $writeAudit @{ Action = 'signedrequest.adoption.record'; ActorSource = 'engine'; Outcome = 'ok'; CorrelationId = ('record-' + $hash.Substring(0, 16)); Target = 'the recorded configuration'
                            Reason = ('{0} kind(s); recorded hash {1}' -f $kinds.Count, $hash); After = [ordered]@{ recordedHash = $hash; kinds = $kinds } } -Once
                & $Log 'INFO' ('signed requests: the existing configuration is RECORDED for adoption ({0} kind(s), {1} row(s), hash {2}) -- OBSERVE ONLY; SecurityInsight adopts it by itself after 14 days in which nothing would be refused (or a SuperAdmin adopts it)' -f $kinds.Count, (@($kinds | ForEach-Object { [long]$_.rows }) | Measure-Object -Sum).Sum, $hash.Substring(0, 12))
            }
        }
    } catch { & $Log 'WARN' ('signed requests: the install''s recorded set could not be read or recorded ({0}) -- observe only in this wake-up' -f (& $first $_)); $cut = $null }
    $adopted = $cut -and "$(& $get $cut 'AdoptedUtc')" -ne ''
    # 2. the verification (refused only once adopted)
    $chk = @{ Invoke = $Invoke; TenantId = $TenantId; Audience = $Audience; Log = $Log; FromRequestId = $(if ($adopted) { [long](& $get $cut 'FromRequestId') } else { -1 }) }
    if ($GetKeys) { $chk.GetKeys = $GetKeys }
    if ($Audit) { $chk.Audit = $Audit }
    $null = Invoke-SISignedRequestCheck @chk
    # 3.1.122: the customer sees WHY runs do not start: one audit row when changes wait for the keys (again when the number changes,
    # and once a day), one when none does any more -- the Signed requests line of the Guards page shows the newest of the two
    if ($adopted) {
        $kw = $script:SISignedKeyWait
        if ($kw -and [int]$kw.Count -gt 0) {
            & $writeAudit @{ Action = $script:SISignedKeyWaitAction; ActorSource = 'engine'; Outcome = 'held'; Target = 'changes made in the web app'; Reason = (Get-SISignedRequestKeyWaitText -Wait $kw)
                             CorrelationId = ('key-wait-{0}-{1}-{2:yyyyMMdd}{3}' -f $kw.FirstId, $kw.Count, $NowUtc.ToUniversalTime(), $(if ($kw.NoTenant) { '-t' } else { '' })); After = [ordered]@{ waiting = [int]$kw.Count } } -Once
        } elseif ($null -eq $kw) {   # (Count 0 = the waiting changes could not be read: nothing is said about them)
            try {
                $last = @(& $Invoke 'SELECT TOP (1) Action AS Newest, CorrelationId AS Cid FROM cfg.AuditEvent WHERE Action IN (@Wait, @Over) ORDER BY TsUtc DESC' @{ Wait = $script:SISignedKeyWaitAction; Over = $script:SISignedKeyWaitOverAction } 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
                if ($last -and [string](& $get $last 'Newest') -eq $script:SISignedKeyWaitAction) {
                    & $writeAudit @{ Action = $script:SISignedKeyWaitOverAction; ActorSource = 'engine'; Outcome = 'ok'; CorrelationId = ('over-' + [string](& $get $last 'Cid')); Target = 'changes made in the web app'; Reason = 'no change waits for the sign-in keys any more'; After = [ordered]@{ waiting = 0 } } -Once
                }
            } catch { & $Log 'WARN' ('signed requests: whether the wait for the sign-in keys was over could not be recorded ({0})' -f (& $first $_)) }
        }
    }
    if (-not $cut) { return [pscustomobject]$res }
    # #1839: why a request that waits is not decided yet, on its own row: the page shows it beside the request ('' = no longer so)
    $sayWait = { param($id)
        try { $null = & $Invoke "UPDATE cfg.SignedRequestAdoption SET Reason = NULLIF(@Wait, N'') WHERE AdoptionId = @Id AND DecidedUtc IS NULL AND ISNULL(Reason, N'') <> @Wait" @{ Wait = (Get-SISignedRequestAskWaitText -Wait $script:SISignedKeyWait); Id = $id } 'nonquery' }
        catch { & $Log 'WARN' ('signed requests: why a request waits could not be recorded ({0})' -f (& $first $_)) }
    }
    # 3. the adoption
    if (-not $adopted) {
        try {
            foreach ($a in @(& $Invoke (Get-SISignedRequestAdoptionSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })) {
                $aid = [long](& $get $a 'AdoptionId'); $by = [string](& $get $a 'RequestedBy'); $verdict = [string](& $get $a 'Verdict'); $detail = [string](& $get $a 'Detail')
                $why = ''
                if (-not $verdict) {
                    $age = $NowUtc.ToUniversalTime() - (ConvertTo-SISignedUtc (& $get $a 'RequestedUtc'))
                    # 3.1.122: the keys cannot be read now: nobody could verify it, so it waits longer than a day too
                    if ($age.TotalHours -lt 24 -or ($script:SISignedKeyWait -and [int]$script:SISignedKeyWait.Count -gt 0)) { & $Log 'INFO' ('signed requests: the adoption asked by {0} waits for its signed request to be verified' -f $by); & $sayWait $aid; continue }
                    $why = 'no signed request was verified for it within a day'
                }
                elseif ($verdict -ne 'verified') { $why = ('its signed request did not verify: {0}' -f $detail) }
                elseif (([string](& $get $a 'RecordedHash')).Trim().ToLowerInvariant() -ne ([string](& $get $cut 'RecordedHash')).Trim().ToLowerInvariant()) { $why = 'the hash it adopts is not the recorded one (the page was older than the record) -- open the page again and adopt what it shows' }
                else { $sa = Test-SISignedRequestSuperAdmin -Invoke $Invoke -Detail $detail; if (-not $sa.Ok) { $why = $sa.Why } }
                if ($why) {
                    $null = & $Invoke "UPDATE cfg.SignedRequestAdoption SET DecidedUtc = SYSUTCDATETIME(), Decision = N'refused', Reason = LEFT(@Why, 1000) WHERE AdoptionId = @Id AND DecidedUtc IS NULL" @{ Why = $why; Id = $aid } 'nonquery'
                    & $writeAudit @{ Action = 'signedrequest.adoption.refuse'; ActorSource = 'engine'; Outcome = 'refused'; CorrelationId = [string](& $get $a 'CorrelationId'); Target = 'the recorded configuration'; Reason = $why; After = [ordered]@{ requestedBy = $by; adoptionId = $aid } } -Once
                    & $Log 'WARN' ('signed requests: the adoption asked by {0} is refused -- {1}. The install stays observe only.' -f $by, $why)
                    continue
                }
                $null = & $Invoke "UPDATE cfg.SignedRequestEnforcement SET AdoptedUtc = SYSUTCDATETIME(), AdoptedBy = LEFT(@By, 256), AdoptionId = @Id WHERE Id = 1 AND AdoptedUtc IS NULL; UPDATE cfg.SignedRequestAdoption SET DecidedUtc = SYSUTCDATETIME(), Decision = N'adopted', Reason = NULL WHERE AdoptionId = @Id AND DecidedUtc IS NULL" @{ By = $by; Id = $aid } 'nonquery'
                & $writeAudit @{ Action = 'signedrequest.adoption.adopt'; ActorSource = 'engine'; Outcome = 'ok'; CorrelationId = [string](& $get $a 'CorrelationId'); Target = 'the recorded configuration'; Reason = ('adopted by {0}' -f $by); After = [ordered]@{ adoptedBy = $by; adoptionId = $aid; recordedHash = [string](& $get $cut 'RecordedHash') } } -Once
                & $Log 'INFO' ('signed requests: {0} adopted the recorded configuration (verified) -- ENFORCED at this install from now on' -f $by)
                $res.Adoption = 'adopted'; $adopted = $true
                break
            }
        } catch { & $Log 'WARN' ('signed requests: the adoption requests could not be decided in this wake-up ({0})' -f (& $first $_)) }
    }
    # #1839: adopted (now or before, by a person or by itself) = no other adoption request stays open, before a switch back is read
    if ($adopted) {
        try { $null = & $Invoke (Get-SISignedRequestCloseOpenSql) @{} 'nonquery' }
        catch { & $Log 'WARN' ('signed requests: the adoption requests still open could not be closed ({0}); the next wake-up tries again' -f (& $first $_)) }
    }
    # 3a. #1375 SWITCH BACK (owner 2026-11-25 ~19:35Z, "Yes, SuperAdmin + reason"): a SuperAdmin's SIGNED request, with a
    # reason, makes an adopted install observe only again -- decided like an adoption (the token verified, the person a
    # SuperAdmin), audited signedrequest.adoption.revert (who, when, why). The observe period starts again, so SecurityInsight
    # adopts by itself only after another 14 clean days (the same rule). On an install that is not adopted it is refused.
    try {
        foreach ($rv in @(& $Invoke (Get-SISignedRequestRevertSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })) {
            $rid = [long](& $get $rv 'AdoptionId'); $by = [string](& $get $rv 'RequestedBy'); $verdict = [string](& $get $rv 'Verdict'); $detail = [string](& $get $rv 'Detail')
            $reason = ([string](& $get $rv 'RequestReason')).Trim()
            $why = ''
            if (-not $adopted) { $why = 'this install is not adopted -- it is already observe only' }
            elseif (-not $reason) { $why = 'a switch back to observe only needs a reason' }
            elseif (-not $verdict) {
                $age = $NowUtc.ToUniversalTime() - (ConvertTo-SISignedUtc (& $get $rv 'RequestedUtc'))
                if ($age.TotalHours -lt 24 -or ($script:SISignedKeyWait -and [int]$script:SISignedKeyWait.Count -gt 0)) { & $Log 'INFO' ('signed requests: the switch back asked by {0} waits for its signed request to be verified' -f $by); & $sayWait $rid; continue }
                $why = 'no signed request was verified for it within a day'
            }
            elseif ($verdict -ne 'verified') { $why = ('its signed request did not verify: {0}' -f $detail) }
            else { $sa = Test-SISignedRequestSuperAdmin -Invoke $Invoke -Detail $detail; if (-not $sa.Ok) { $why = $sa.Why } }
            if ($why) {
                $null = & $Invoke "UPDATE cfg.SignedRequestAdoption SET DecidedUtc = SYSUTCDATETIME(), Decision = N'refused', Reason = LEFT(@Why, 1000) WHERE AdoptionId = @Id AND DecidedUtc IS NULL" @{ Why = $why; Id = $rid } 'nonquery'
                & $writeAudit @{ Action = 'signedrequest.adoption.refuse'; ActorSource = 'engine'; Outcome = 'refused'; CorrelationId = [string](& $get $rv 'CorrelationId'); Target = 'switch back to observe only'; Reason = $why; After = [ordered]@{ requestedBy = $by; adoptionId = $rid; kind = 'revert' } } -Once
                & $Log 'WARN' ('signed requests: the switch back to observe only asked by {0} is refused -- {1}' -f $by, $why)
                continue
            }
            $basis = ('switched back to observe only by {0} at {1:yyyy-MM-dd HH:mm}Z: {2}' -f $by, $NowUtc.ToUniversalTime(), $reason)
            $null = & $Invoke "UPDATE cfg.SignedRequestEnforcement SET AdoptedUtc = NULL, AdoptedBy = NULL, AdoptionId = NULL, StartedUtc = SYSUTCDATETIME(), Basis = LEFT(@Basis, 1000) WHERE Id = 1 AND AdoptedUtc IS NOT NULL; UPDATE cfg.SignedRequestAdoption SET DecidedUtc = SYSUTCDATETIME(), Decision = N'reverted', Reason = NULL WHERE AdoptionId = @Id AND DecidedUtc IS NULL" @{ Basis = $basis; Id = $rid } 'nonquery'
            $back = & $readCut
            if ($back -and "$(& $get $back 'AdoptedUtc')" -eq '') {
                & $writeAudit @{ Action = 'signedrequest.adoption.revert'; ActorSource = 'engine'; Outcome = 'ok'; CorrelationId = [string](& $get $rv 'CorrelationId'); Target = 'the recorded configuration'
                                 Reason = $reason; After = [ordered]@{ revertedBy = $by; adoptionId = $rid; reason = $reason; wasAdoptedBy = [string](& $get $cut 'AdoptedBy') } } -Once
                & $Log 'WARN' ('signed requests: {0} -- OBSERVE ONLY again; SecurityInsight adopts by itself after another {1} days in which nothing would be refused' -f $basis, $script:SISignedAutoAdoptDays)
                $cut = $back; $adopted = $false; $res.Adoption = 'reverted'
            }
            break
        }
    } catch { & $Log 'WARN' ('signed requests: the switch back requests could not be decided in this wake-up ({0})' -f (& $first $_)) }
    # 3b. #1375 AUTOMATIC ADOPTION (owner 2026-11-25, "Automatic, hide details"): after 14 days observe only in which nothing
    # would have been refused, and no product writer would be refused -- adopted by SecurityInsight, re-baselined to the
    # configuration as it is now. Else it stays observe only and says why (once a day: WARN + audit auto-wait). A failed read
    # adopts nothing.
    if (-not $adopted) {
        try {
            $start = & $get $cut 'StartedUtc'
            $since = $NowUtc.ToUniversalTime().AddDays(-$script:SISignedAutoAdoptDays)
            $problems = @(Get-SISignedRequestProductWriterProblems -Writers $Writers)
            $counts = $null
            if ((ConvertTo-SISignedUtc $start).AddDays($script:SISignedAutoAdoptDays) -le $NowUtc.ToUniversalTime() -and -not $problems.Count) {
                try {
                    $counts = @(& $Invoke (Get-SISignedRequestAutoCountSql) @{ Since = $since; Grace = $NowUtc.ToUniversalTime().AddMinutes(-$script:SISignedSendGraceMinutes); From = [long](& $get $cut 'FromJournalId'); FromSend = [long](& $get $cut 'FromCollectionSendId') } 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
                } catch { & $Log 'WARN' ('signed requests: what would have been refused in the last {0} days could not be read ({1}) -- not adopted in this wake-up' -f $script:SISignedAutoAdoptDays, (& $first $_)); $counts = $null }
            }
            $d = Get-SISignedRequestAutoDecision -StartedUtc $start -NowUtc $NowUtc -Counts $counts -WriterProblems $problems
            $res.Auto = $d.State
            if ($d.Adopt) {
                $oldHash = [string](& $get $cut 'RecordedHash')
                $ms = & $measure
                $basis = ('adopted by SecurityInsight by itself with release {0}: {1}' -f $(if ($Version) { $Version } else { '(unknown)' }), $d.Why)
                $null = & $Invoke (Get-SISignedRequestAutoAdoptSql) @{ Hash = $ms.Hash; Manifest = $ms.Manifest; Basis = $basis; By = $script:SISignedAutoActor; OldHash = $oldHash
                                                                         From = [long](& $get $cut 'FromJournalId'); Since = $since } 'nonquery'
                # read back: the database says whether it is adopted (a change that arrived meanwhile keeps it observe only)
                $back = & $readCut
                if ($back -and "$(& $get $back 'AdoptedUtc')" -ne '' -and [string](& $get $back 'AdoptedBy') -eq $script:SISignedAutoActor) {
                    $cut = $back; $adopted = $true; $res.Adoption = 'auto-adopted'
                    & $writeAudit @{ Action = $script:SISignedAutoAdoptAction; ActorSource = 'engine'; Outcome = 'ok'; CorrelationId = ('auto-adopt-' + $ms.Hash.Substring(0, 16)); Target = 'the recorded configuration'
                                     Reason = $d.Why
                                     After = [ordered]@{ adoptedBy = $script:SISignedAutoActor; rule = ('{0} days observe only, 0 changes that would be refused in the last {0} days, no product writer refused' -f $script:SISignedAutoAdoptDays)
                                                         observeSinceUtc = (ConvertTo-SISignedUtc $start).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
                                                         recordedHashBefore = $oldHash; recordedHash = $ms.Hash; kinds = @($ms.Kinds)
                                                         fromJournalId = [long](& $get $back 'FromJournalId'); fromRequestId = [long](& $get $back 'FromRequestId'); fromCollectionSendId = [long](& $get $back 'FromCollectionSendId')
                                                         productWriters = @($Writers | ForEach-Object { '{0}: {1}' -f $_.Writer, $(if ($_.Web) { 'would be refused' } else { 'accepted' }) }) } } -Once
                    & $Log 'INFO' ('signed requests: SecurityInsight ADOPTED the configuration by itself ({0}); re-recorded as it is now (hash {1}) -- ENFORCED at this install from now on' -f $d.Why, $ms.Hash.Substring(0, 12))
                } else {
                    & $Log 'INFO' 'signed requests: not adopted by itself in this wake-up -- a change arrived while it was decided; decided again at the next wake-up'
                }
            }
            elseif ($d.State -in 'would', 'notverifiable', 'writers', 'unknown') {
                # once a day: the WARN line and the audit row (a cause seen again the same day says nothing new)
                $cid = ('auto-wait-{0}-{1:yyyyMMdd}' -f $d.State, $NowUtc.ToUniversalTime())
                $seen = 0
                try { $seen = @(& $Invoke 'SELECT TOP (1) 1 AS Seen FROM cfg.AuditEvent WHERE Action = @Action AND CorrelationId = @Cid' @{ Action = $script:SISignedAutoWaitAction; Cid = $cid } 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }).Count } catch { $seen = 0 }
                if (-not $seen) {
                    & $Log 'WARN' ('signed requests: {0}' -f $d.Why)
                    & $writeAudit @{ Action = $script:SISignedAutoWaitAction; ActorSource = 'engine'; Outcome = 'held'; CorrelationId = $cid; Target = 'the recorded configuration'; Reason = $d.Why
                                     After = [ordered]@{ state = $d.State; wouldRefuse = [int]$d.Would; notVerifiable = [int]$d.NotVerifiable; productWritersRefused = @($problems) } } -Once
                }
            }
        } catch { & $Log 'WARN' ('signed requests: the automatic adoption was not decided in this wake-up ({0}) -- it stays observe only' -f (& $first $_)) }
    }
    $res.Enforced = [bool]$adopted; $res.Mode = $(if ($adopted) { 'enforce' } else { 'observe' })
    # 4. the changes after the record
    $changesRead = $true
    try { $res.Changes = @(Read-SISignedRequestChanges -Invoke $Invoke -From ([long](& $get $cut 'FromJournalId')) -NowUtc $NowUtc) }
    catch { $changesRead = $false; & $Log 'WARN' ('signed requests: the changes made in the web app could not be checked in this wake-up ({0}) -- nothing is held for it' -f (& $first $_)); $res.Changes = @() }
    # the resends into a connector after the record
    $wait = New-Object System.Collections.Generic.List[object]; $refused = New-Object System.Collections.Generic.List[object]; $would = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($x in @(Read-SISignedRequestSends -Invoke $Invoke -From ([long](& $get $cut 'FromCollectionSendId')) -NowUtc $NowUtc)) {
            if ($x.Waits) { if ($adopted) { $wait.Add($x) }; continue }
            # #1653: in observe a hash-only (not verifiable) resend is never a would-refuse
            if (-not $adopted) { if (-not (Test-SISignedRequestNotVerifiable -Signed $x.Signed)) { $would.Add($x) }; continue }
            $why = ('Refused: the request carries no verified signed request - {0}. Ask for it again signed in.' -f (Get-SISignedRequestWhy -Signed $x.Signed))
            try { $null = & $Invoke "UPDATE cfg.CollectionSend SET State = N'refused', OutcomeText = LEFT(@Text, 2000), DoneUtc = SYSUTCDATETIME() WHERE SendId = @Id AND State = N'requested'" @{ Text = $why; Id = $x.SendId } 'nonquery'; $refused.Add($x) }
            catch { & $Log 'WARN' ('signed requests: the {0} into {1} could not be marked refused ({2}) -- it waits' -f $x.Kind, $x.Connector, (& $first $_)); $wait.Add($x) }
            & $Log 'WARN' ('signed requests: the {0} into {1} asked by {2} is refused -- {3}' -f $x.Kind, $x.Connector, $x.RequestedBy, (Get-SISignedRequestWhy -Signed $x.Signed))
        }
    } catch { & $Log 'WARN' ('signed requests: the resends into a connector could not be checked in this wake-up ({0})' -f (& $first $_)) }
    $res.Sends = $wait.ToArray(); $res.Refused = $refused.ToArray()
    # 3.1.122 (GUARD-1 point 5): the hold is told as a guard event -- LAST, after everything above is decided and recorded
    $tell = {
        try { Send-SISignedRequestGuards -States (Get-SISignedRequestGuardStates -Adopted ([bool]$adopted) -KeyWait $script:SISignedKeyWait -Changes $res.Changes -ChangesRead $changesRead -NowUtc $NowUtc) -Invoke $Invoke -NowUtc $NowUtc -Log $Log -Version $Version -Seams $GuardSeams }
        catch { & $Log 'WARN' ('signed requests: the guards could not be told in this wake-up ({0})' -f (& $first $_)) }
    }
    $recs = @(Get-SISignedRequestAuditRecords -Changes $res.Changes -Observe:(-not $adopted))
    if (-not $adopted) {
        # OBSERVE: reported, nothing held, nothing refused
        foreach ($x in $would) { $recs += @{ Action = $script:SISignedWouldAuditAction; ActorSource = 'engine'; Outcome = 'ok'; CorrelationId = $x.CorrelationId; Target = ('{0} into {1}' -f $x.Kind, $x.Connector)
                                                Reason = (Get-SISignedRequestWhy -Signed $x.Signed); OutcomeText = ('{0} asked for a {1} into {2}; it carries no verified signed request and would be refused once this install is adopted (nothing is refused now).' -f $x.RequestedBy, $x.Kind, $x.Connector)
                                                After = [ordered]@{ counts = [ordered]@{ resend = 1 } } } }
        $line = Get-SISignedRequestObserveText -Changes $res.Changes -Sends $would.ToArray()
        if ($line) { & $Log $(if ($line -like '*would be refused once adopted*') { 'WARN' } else { 'INFO' }) $line }
        foreach ($rec in $recs) { & $writeAudit $rec -Once }
        & $tell
        return [pscustomobject]$res
    }
    $res.Hold = Get-SISignedRequestHoldText -Changes $res.Changes -Sends $res.Sends -KeyWait $script:SISignedKeyWait
    if ($res.Hold) { & $Log 'WARN' $res.Hold; foreach ($rec in $recs) { & $writeAudit $rec -Once } }
    & $tell
    [pscustomobject]$res
}
