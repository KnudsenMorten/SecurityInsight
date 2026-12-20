#Requires -Version 7.2
<#
    SECURITYINSIGHT PRO -- THE UPDATER CARRIES OUT A SIGNED SUPPORT CHANGE REQUEST: "ADD A PERSON" (owner 2026-12-16: "build the support
    add-person action").
    Framework SUPPORT-CHANGE-SIGNED-1 point 6 (the side that ACTS verifies again, from what it will run) and SUPPORT-SETTABLE-1
    (an open session, ticket + reason, the product's normal save path, audited, shown to the customer). The whole path:
    engine\_shared\SI-SupportAccessAdd.ps1 and DESIGN.md "Support adds a person".

    caj-si-support-grant has checked the request and left it AS RECEIVED in cfg.InstallState 'SupportChange:<requestId>'.
    Here, on every updater run (the apply-settings run the grant job asks for included), as the UPDATER's own identity
    (db_datawriter on the Pro database, Directory.Read.All -- no new right), each such row is:
      1. checked AGAIN from the stored bytes (Test-SISupportAccessAddRequest: signature, schema, install, the receipt time --
         the queue's insertion time, and the database's own time of the hand-over row at most 15 minutes after it -- body
         hash, target, an open session with the same ticket, consent 'setup' read from the customer's own consent row);
      2. CLAIMED once: one row in cfg.SupportChangeJournal (request id + nonce unique; a second claim = replay, nothing
         applied). The claim comes BEFORE the write and is its own statement (coordinator 2026-12-16, design Q3): the
         Access page's statement commits by itself, so the two cannot share one transaction; a stop between them uses the
         request up -- Invardia signs a new one, and the write is idempotent;
      3. the person looked up in the install's OWN tenant (the updater's Graph token is that tenant's): a user that exists
         and is enabled (a guest from another tenant is refused), or a security group;
      4. written through the Access page's OWN statement (setup\_shared\SI-AccessWrite.ps1, SqlAccessStore.WriteSql
         character for character): ADD OR RAISE ONLY -- the same role = nothing written (said), a higher one = refused,
         never a removal; a row changed meanwhile = read again once, then refused 'busy';
      5. READ BACK (the row and its change-history id) into the journal; one mail to every SuperAdmin; the outcome kept in
         cfg.InstallState 'SupportChanges' (the heartbeat's SupportChanges, sent only behind its switch);
      6. the hand-over row removed (answered once, whatever the outcome).
    ONE line per request:  SUPPORT-CHANGE stage=apply action=access requestId=<id> result=<added|raised|already|code> ...
    Seams: -Store (@{ Invoke(sql, params, mode) }, mode 'reader' | 'nonquery' | 'scalar'), -Graph { param($Uri) } (GET, parsed;
    $null = not found), -Mail { param($Notice) } -> $true when sent, -Verify (tests), -Log { param($Text) }.
    PS 7.2+ (Invardia's signature helper); strict-mode safe; no module.
#>

if (-not (Get-Command -Name Test-SISupportAccessAddRequest -ErrorAction SilentlyContinue)) {
    . ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'engine', '_shared', 'SI-SupportAccessAdd.ps1'))
}
if (-not (Get-Command -Name Get-SIAccessWriteSql -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-AccessWrite.ps1')) }

function Get-SISupportAccessAddApplySql {
    <# PURE. The updater's statements (parameters only; never a value in the text). #>
    param([Parameter(Mandatory)][ValidateSet('Exists', 'Pending', 'RemoveHandover', 'Consent', 'Claim', 'Done', 'ReportRead', 'ReportSave', 'SuperAdmins')][string]$Name)
    $px = (Get-SISupportAccessAddContract).HandoverPrefix
    $rs = (Get-SISupportAccessAddContract).ReportState
    switch ($Name) {
        'Exists'         { "SELECT CASE WHEN OBJECT_ID(N'cfg.SupportChangeJournal') IS NULL OR OBJECT_ID(N'cfg.AccessAssignment') IS NULL THEN 0 ELSE 1 END AS Ready;" }
        'Pending'        { "SELECT Name, Value, CONVERT(nvarchar(19), UpdatedAt, 126) + N'Z' AS UpdatedAt, UpdatedBy FROM cfg.InstallState WHERE Name LIKE N'$px%' ORDER BY UpdatedAt, Name;" }
        'RemoveHandover' { "DELETE FROM cfg.InstallState WHERE Name = @Name AND Name LIKE N'$px%';" }
        'Consent'        { "SELECT CASE WHEN OBJECT_ID(N'cfg.SupportConsent') IS NULL THEN NULL ELSE (SELECT [Level] FROM cfg.SupportConsent WHERE Id = 1) END AS Consent;" }
        # 3.1.107 (SUPPORT-CHANGE-SIGNED-1 point 7): the row names the Support app (its appId) -- the app Invardia names for this
        # install, else the app the customer consented to; read in the same statement, never from the request
        'Claim'          { "DECLARE @AppId nvarchar(64) = COALESCE((SELECT NULLIF(LTRIM(RTRIM(SupportAppId)), N'') FROM cfg.SupportQueryInstall WHERE Id = 1), (SELECT LOWER(CONVERT(nvarchar(64), AppId)) FROM cfg.SupportConsent WHERE Id = 1));`nINSERT cfg.SupportChangeJournal (RequestId, Nonce, KeyId, Action, TargetJson, Ticket, RequestedBy, Reason, IssuedUtc, ExpiresUtc, ReceivedUtc, AppId)`nVALUES (@RequestId, @Nonce, @KeyId, @Action, @TargetJson, @Ticket, @RequestedBy, @Reason, @IssuedUtc, @ExpiresUtc, @ReceivedUtc, @AppId);" }
        'Done'           { "UPDATE cfg.SupportChangeJournal SET Outcome = @Outcome, PrincipalId = @PrincipalId, ChangeId = @ChangeId, RowAfterJson = @RowAfterJson, MailSent = @MailSent, Detail = LEFT(@Detail, 400), DoneUtc = SYSUTCDATETIME() WHERE RequestId = @RequestId;" }
        'ReportRead'     { "SELECT ISNULL((SELECT Value FROM cfg.InstallState WHERE Name = N'$rs'), N'') AS Value;" }
        'ReportSave'     { "IF EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'$rs')`n    UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'caj-si-updater' WHERE Name = N'$rs';`nELSE`n    INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'$rs', @Value, N'caj-si-updater');" }
        'SuperAdmins'    { "IF OBJECT_ID(N'cfg.AccessAssignment') IS NULL OR COL_LENGTH(N'cfg.AccessAssignment', N'AccountMail') IS NULL`n    SELECT DisplayName AS Mail FROM cfg.AccessAssignment WHERE 1 = 0;`nELSE`n    EXEC sp_executesql N'SELECT COALESCE(NULLIF(AccountMail, N''''), DisplayName) AS Mail FROM cfg.AccessAssignment WHERE Role = N''SuperAdmin'' AND PrincipalType = N''User'';';" }
    }
}

function Get-SISupportAccessAddContextSql {
    <# PURE. The session context the audit trail and the configuration journal read (as the web app and New-SIConfigInvoke stamp
       it): the commit id = the request, the source, who and why. Sent IN THE SAME BATCH as the write (a connection per call). #>
@'
EXEC sys.sp_set_session_context @key = N'si.audit.cid', @value = @AuditCid;
EXEC sys.sp_set_session_context @key = N'si.audit.source', @value = N'job';
EXEC sys.sp_set_session_context @key = N'si.audit.actor', @value = @By;
EXEC sys.sp_set_session_context @key = N'si.cfg.source', @value = N'api';
EXEC sys.sp_set_session_context @key = N'si.cfg.initiatedBy', @value = @By;
EXEC sys.sp_set_session_context @key = N'si.cfg.reason', @value = @CfgReason;
'@
}

function Test-SISupportAccessAddGuest {
    <# PURE. Is this Entra user a guest whose home tenant is not the install's (framework SUPPORT-ADD-PERSON-1 point 1)? userType
       Guest, a #EXT# sign-in name, creationType Invitation or any externalUserState (an invitation was sent to it). #>
    param($User)
    $ut = [string](Get-SISupportAccessAddValue $User 'userType'); $upn = [string](Get-SISupportAccessAddValue $User 'userPrincipalName')
    $ct = [string](Get-SISupportAccessAddValue $User 'creationType'); $es = [string](Get-SISupportAccessAddValue $User 'externalUserState')
    ($ut -ieq 'Guest') -or ($upn -match '#EXT#') -or ($ct -ieq 'Invitation') -or [bool]$es.Trim()
}

function Find-SISupportAccessAddPrincipal {
    <#
        The person or group in the install's OWN tenant (-Graph: the updater's Graph token -- that tenant's by construction).
        Returns @{ Ok; Code (not-found | disabled | guest | not-security-group | failed); Why; Id; Type; DisplayName; Mail }. The
        stored name and mail come from Entra, never from the request. Never throws.
        Framework SUPPORT-ADD-PERSON-1 point 1: `a guest from another tenant or a principal of another tenant = refused` -- a user
        is refused 'guest' when Entra names it a guest (userType Guest), its sign-in name is a guest's (#EXT#), it was invited
        (creationType Invitation) or it has an invitation state (externalUserState): its home tenant is not the install's.
    #>
    param([Parameter(Mandatory)]$Body, [Parameter(Mandatory)][scriptblock]$Graph)
    $no = { param($code, $why) [pscustomobject]@{ Ok = $false; Code = $code; Why = $why; Id = ''; Type = ''; DisplayName = ''; Mail = '' } }
    $p = [string]$Body.Principal
    try {
        if ($Body.PrincipalType -ceq 'Group') {
            $g = & $Graph ('https://graph.microsoft.com/v1.0/groups/{0}?$select=id,displayName,securityEnabled,mail' -f [uri]::EscapeDataString($p))
            if ($null -eq $g) { return (& $no 'not-found' 'no group with this object id in this install''s tenant') }
            if (-not [bool](Get-SISupportAccessAddValue $g 'securityEnabled')) { return (& $no 'not-security-group' 'the group is not a security group -- only a security group can carry access') }
            $id = ([string](Get-SISupportAccessAddValue $g 'id')).ToLowerInvariant()
            $dn = [string](Get-SISupportAccessAddValue $g 'displayName'); if (-not $dn.Trim()) { $dn = $id }
            return [pscustomobject]@{ Ok = $true; Code = ''; Why = ''; Id = $id; Type = 'Group'; DisplayName = $dn.Trim(); Mail = '' }
        }
        # a guest's sign-in name is refused before Entra is even asked
        if ($p -match '#EXT#') { return (& $no 'guest' 'the account is a guest from another tenant (#EXT#) -- only an account of this install''s own tenant can be added') }
        $u = & $Graph ('https://graph.microsoft.com/v1.0/users/{0}?$select=id,displayName,userPrincipalName,mail,accountEnabled,userType,creationType,externalUserState' -f [uri]::EscapeDataString($p))
        if ($null -eq $u) { return (& $no 'not-found' 'no user with this object id or sign-in name in this install''s tenant') }
        if ((Get-SISupportAccessAddValue $u 'accountEnabled') -eq $false) { return (& $no 'disabled' 'the account is disabled in Entra') }
        if (Test-SISupportAccessAddGuest -User $u) { return (& $no 'guest' 'the account is a guest from another tenant -- only an account of this install''s own tenant can be added') }
        $id = ([string](Get-SISupportAccessAddValue $u 'id')).ToLowerInvariant()
        if ($id -notmatch '^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$') { return (& $no 'failed' 'Entra answered no object id') }
        $upn = [string](Get-SISupportAccessAddValue $u 'userPrincipalName'); $mail = [string](Get-SISupportAccessAddValue $u 'mail')
        $dn = [string](Get-SISupportAccessAddValue $u 'displayName'); if (-not $dn.Trim()) { $dn = $(if ($upn) { $upn } else { $id }) }
        [pscustomobject]@{ Ok = $true; Code = ''; Why = ''; Id = $id; Type = 'User'; DisplayName = $dn.Trim(); Mail = $(if ($mail.Trim()) { $mail.Trim() } elseif ($upn.Trim()) { $upn.Trim() } else { '' }) }
    } catch { & $no 'failed' ('Entra could not be asked: ' + (($_.Exception.Message -split "`n")[0])) }
}

function Get-SISupportAccessAddRows {
    <# The rows a store call answered, as a flat list. #>
    param($Answer)
    @(@($Answer) | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
}

function ConvertTo-SISupportAccessAddRowJson {
    <# PURE. The row as stored (an Access-page row, read back), as compact JSON: principalId, principalType, displayName, role,
       scope 'all', updatedAt, updatedBy, was (the role before; null = none). For the journal and the SUPPORT-CHANGE line. #>
    param($Row, [AllowEmptyString()][AllowNull()][string]$Was)
    $u = Get-SISupportAccessAddValue $Row 'UpdatedAt'
    ConvertTo-Json -Compress -InputObject ([ordered]@{
        principalId = [string](Get-SISupportAccessAddValue $Row 'PrincipalId'); principalType = [string](Get-SISupportAccessAddValue $Row 'PrincipalType')
        displayName = [string](Get-SISupportAccessAddValue $Row 'DisplayName'); role = [string](Get-SISupportAccessAddValue $Row 'Role'); scope = (Get-SISupportAccessAddContract).Scope
        updatedAt = $(if ($u) { ([datetime]$u).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { $null })
        updatedBy = [string](Get-SISupportAccessAddValue $Row 'UpdatedBy'); was = $(if ("$Was".Trim()) { $Was } else { $null }) })
}

function Get-SISupportAccessAddMailNotice {
    <# PURE. The SuperAdmins' mail for one carried-out change: @{ Subject; Lines }. Plain words; no internal number. #>
    param([Parameter(Mandatory)]$Who, [Parameter(Mandatory)][string]$Role, [AllowEmptyString()][string]$Was, [Parameter(Mandatory)]$Envelope, [Parameter(Mandatory)][datetime]$AtUtc)
    $name = '{0}{1}' -f $Who.DisplayName, $(if ($Who.Mail) { ' (' + $Who.Mail + ')' } elseif ($Who.Type -eq 'Group') { ' (group)' } else { '' })
    [pscustomobject]@{
        Subject = 'Invardia Support gave {0} SecurityInsight access as {1} ({2})' -f $Who.DisplayName, $Role, $Envelope['ticket']
        Lines   = @(
            ('Invardia Support added {0} on the Access page as {1}{2}.' -f $name, $Role, $(if ($Was) { ' (was ' + $Was + ')' } else { '' }))
            ('Ticket: {0}' -f $Envelope['ticket'])
            ('Reason: {0}' -f $Envelope['reason'])
            ('Asked by: {0} at Invardia' -f $Envelope['requestedBy'])
            ('When: {0} UTC' -f $AtUtc.ToUniversalTime().ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture))
            'Your support level allows Invardia Support to add a person during an open support session. Nobody was removed and no role was lowered.'
            'If this is not wanted, remove the person on Configuration > Access (roles + scopes).'
        )
    }
}

function Add-SISupportAccessAddReport {
    <# The outcome kept for the heartbeat (cfg.InstallState 'SupportChanges', newest first, at most 20). Never throws. #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][System.Collections.IDictionary]$Entry)
    try {
        $cur = [string](@(Get-SISupportAccessAddRows (& $Store.Invoke (Get-SISupportAccessAddApplySql -Name ReportRead) @{} 'reader') | ForEach-Object { Get-SISupportAccessAddValue $_ 'Value' })[0])
        $old = @(ConvertFrom-SISupportAccessAddReport -Value $cur | ForEach-Object { $_ })
        $list = [System.Collections.Generic.List[object]]::new(); $list.Add($Entry)
        foreach ($e in $old) { if ($list.Count -ge (Get-SISupportAccessAddContract).ReportMax) { break }; if ([string]$e.requestId -ne [string]$Entry.requestId) { $list.Add($e) } }
        # the list through the PIPELINE with -AsArray: always ONE JSON array of the entries (-InputObject with -AsArray would
        # wrap the array in a second one)
        $null = & $Store.Invoke (Get-SISupportAccessAddApplySql -Name ReportSave) @{ Value = ([string]($list.ToArray() | ConvertTo-Json -Depth 5 -Compress -AsArray)) } 'nonquery'
    } catch { }
}

function Invoke-SISupportAccessAddApply {
    <#
        Every handed-over support change request (see the header). Returns @{ Lines; Results = @(@{ RequestId; Result; ChangeId;
        PrincipalId; Role }) }. A request is refused alone; NEVER throws, never fails the update.
    #>
    param([Parameter(Mandatory)]$Store, [scriptblock]$Graph, [Parameter(Mandatory)][datetime]$NowUtc, [scriptblock]$Mail, [scriptblock]$Verify, [scriptblock]$Log)
    if (-not $Log) { $Log = { param($t) } }
    $c = Get-SISupportAccessAddContract
    $lines = [System.Collections.Generic.List[string]]::new(); $results = [System.Collections.Generic.List[object]]::new()
    $say = { param($t) $lines.Add($t); & $Log $t }
    $one = { param($sql, $p) @(Get-SISupportAccessAddRows (& $Store.Invoke $sql $p 'reader'))[0] }
    $err = { param($e) (([string]$e.Exception.Message) -split "`n")[0] }
    $pending = @()
    try { $pending = @(Get-SISupportAccessAddRows (& $Store.Invoke (Get-SISupportAccessAddApplySql -Name Pending) @{} 'reader')) }
    catch { & $say ('support change: the requests waiting could not be read ({0}) -- the next run tries again' -f (& $err $_)); return [pscustomobject]@{ Lines = $lines.ToArray(); Results = @() } }
    if (-not $pending.Count) { return [pscustomobject]@{ Lines = @(); Results = @() } }
    $ready = $false
    try { $ready = ([string](Get-SISupportAccessAddValue (& $one (Get-SISupportAccessAddApplySql -Name Exists) @{}) 'Ready') -eq '1') } catch { $ready = $false }
    if (-not $ready) { & $say ('support change: {0} request(s) wait -- this database has no support change journal yet (the next update''s database step adds it)' -f $pending.Count); return [pscustomobject]@{ Lines = $lines.ToArray(); Results = @() } }
    # this install's own records, read once (the updater's identity: the customer's consent row is read directly)
    $install = @{ EnvironmentId = ''; InstallId = '' }; $level = ''; $consent = ''; $sessions = @()
    try {
        $ir = & $one (Get-SISupportAccessAddHandoverSql -Name Install) @{}
        $install = @{ EnvironmentId = [string](Get-SISupportAccessAddValue $ir 'EnvironmentId'); InstallId = [string](Get-SISupportAccessAddValue $ir 'InstallId') }
        $level = [string](Get-SISupportAccessAddValue $ir 'SupportLevel')
        $consent = [string](Get-SISupportAccessAddValue (& $one (Get-SISupportAccessAddApplySql -Name Consent) @{}) 'Consent')
        # NO @( ): the reader already answers ONE array (', $out.ToArray()'); @( ) around it nested it one level deeper and,
        # with 2+ sessions on record, no session was seen open (3.1.102). As the grant job's intake reads it.
        $sessions = (ConvertFrom-SISupportAccessAddSessions -Value ([string](Get-SISupportAccessAddValue (& $one (Get-SISupportAccessAddHandoverSql -Name Sessions) @{}) 'Value')))
    } catch { & $say ('support change: this install''s own records could not be read ({0}) -- the next run tries again' -f (& $err $_)); return [pscustomobject]@{ Lines = $lines.ToArray(); Results = @() } }

    foreach ($row in $pending) {
        $name = [string](Get-SISupportAccessAddValue $row 'Name')
        $rid = $name.Substring($c.HandoverPrefix.Length)
        $res = [ordered]@{ RequestId = $rid; Result = 'failed'; ChangeId = $null; PrincipalId = ''; Role = ''; Why = '' }
        $claimed = $false; $envObj = $null; $body = $null
        try {
            # ---- 1. the request as handed over, checked again
            $hv = ConvertFrom-SISupportAccessAddHandoverValue -Value ([string](Get-SISupportAccessAddValue $row 'Value'))
            if (-not $hv.Ok) { $res.Result = 'schema'; $res.Why = $hv.Why; continue }
            $msg = ConvertFrom-SISupportAccessAddMessage -Text $hv.Text
            if (-not $msg) { $res.Result = 'schema'; $res.Why = 'the hand-over row holds no change request'; continue }
            $dbAt = ConvertFrom-SISupportAccessAddUtc (Get-SISupportAccessAddValue $row 'UpdatedAt')
            if ($null -eq $dbAt -or $dbAt -lt $hv.InsertedUtc.AddMinutes(-$c.SkewMinutes) -or $dbAt -gt $hv.InsertedUtc.AddMinutes($c.HandoverSlackMinutes)) {
                $res.Result = 'expired'; $res.Why = 'the hand-over row was not written right after the request reached the queue'; continue
            }
            $tp = @{ Message = $msg; Install = $install; ReceivedUtc = $hv.InsertedUtc; NowUtc = $NowUtc; Consent = $consent; RecordedLevel = $level; Sessions = @($sessions) }
            if ($Verify) { $tp.Verify = $Verify }
            $v = Test-SISupportAccessAddRequest @tp
            if ($v.RequestId) { $res.RequestId = [string]$v.RequestId }
            if ($v.Body) { $res.Role = $v.Body.Role }
            if (-not $v.Ok) { $res.Result = $v.Code; $res.Why = $v.Why; continue }
            if ($v.RequestId -ne $rid) { $res.Result = 'schema'; $res.Why = 'the hand-over row names another request'; continue }
            $envObj = $v.Envelope; $body = $v.Body

            # ---- 2. the claim: the request id and its nonce ONCE (a second claim is a replay; nothing applied)
            $tj = ConvertTo-Json -Compress -InputObject ([ordered]@{ principal = $body.Principal; principalType = $body.PrincipalType; role = $body.Role; scope = $body.Scope })
            try {
                $null = & $Store.Invoke (Get-SISupportAccessAddApplySql -Name Claim) ([ordered]@{ RequestId = $rid; Nonce = $v.Nonce; KeyId = $v.KeyId; Action = $c.Action; TargetJson = $tj; Ticket = [string]$envObj['ticket']
                    RequestedBy = [string]$envObj['requestedBy']; Reason = [string]$envObj['reason']; IssuedUtc = $v.IssuedUtc; ExpiresUtc = $v.ExpiresUtc; ReceivedUtc = $hv.InsertedUtc }) 'nonquery'
                $claimed = $true
            } catch {
                $m = & $err $_
                if ($m -match '(?i)duplicate key|PRIMARY KEY|UNIQUE KEY|2627|2601') { $res.Result = 'replay'; $res.Why = 'this request (or its nonce) was carried out before -- nothing applied' }
                else { $res.Result = 'failed'; $res.Why = 'the request could not be recorded: ' + $m }
                continue
            }

            # ---- 3. the person or group in this install's own tenant
            if (-not $Graph) { $res.Result = 'failed'; $res.Why = 'Entra cannot be asked from this run'; continue }
            $who = Find-SISupportAccessAddPrincipal -Body $body -Graph $Graph
            if (-not $who.Ok) { $res.Result = $who.Code; $res.Why = $who.Why; continue }
            $res.PrincipalId = $who.Id

            # ---- 4. add or raise only, through the Access page's own statement
            $by = Get-SISupportAccessAddBy -RequestedBy ([string]$envObj['requestedBy']) -Ticket ([string]$envObj['ticket']) -RequestId $rid
            $reason = '{0}: {1}' -f $envObj['ticket'], $envObj['reason']; if ($reason.Length -gt 400) { $reason = $reason.Substring(0, 400) }
            $was = ''
            for ($try = 1; $try -le 2; $try++) {
                $cur = & $one (Get-SIAccessReadOneSql) @{ PrincipalId = $who.Id }
                $was = if ($cur) { [string](Get-SISupportAccessAddValue $cur 'Role') } else { '' }
                $plan = Get-SISupportAccessAddPlan -Role $body.Role -Current $cur
                if ($plan.Action -in 'already', 'would-lower') {
                    $res.Result = $plan.Action; $res.Why = $plan.Why
                    # the row as stored, for the line and the journal (framework SUPPORT-ADD-PERSON-1 point 6)
                    if ($plan.Action -eq 'already') { $res.RowAfter = ConvertTo-SISupportAccessAddRowJson -Row $cur -Was '' }
                    break
                }
                $p = [ordered]@{
                    PrincipalId = $who.Id; PrincipalType = $who.Type; DisplayName = $who.DisplayName; Role = $body.Role; ScopeJson = $null
                    AccountMail = $(if ($who.Mail) { $who.Mail } else { $null }); ForwardTo = $plan.ForwardTo; Expected = $plan.Expected; By = $by; Reason = $reason
                    AuditCid = ($rid -replace '-', ''); CfgReason = $reason
                }
                $o = [string](Get-SISupportAccessAddValue (& $one ((Get-SISupportAccessAddContextSql) + (Get-SIAccessWriteSql)) $p) 'Outcome')
                if ($o -eq 'Saved') { $res.Result = $(if ($plan.Action -eq 'add') { 'added' } else { 'raised' }); break }
                if ($o -eq 'Stale') { if ($try -lt 2) { continue }; $res.Result = 'busy'; $res.Why = 'the person''s access changed twice while it was written -- nothing written; ask again'; break }
                if ($o -eq 'Missing') { $res.Result = 'not-prepared'; $res.Why = 'this database has no access table yet'; break }
                if ($o -eq 'LastSuperAdmin') { $res.Result = 'would-lower'; $res.Why = 'SecurityInsight always keeps at least one SuperAdmin'; break }
                $res.Result = 'failed'; $res.Why = 'the access write answered no outcome'; break
            }
            if ($res.Result -notin 'added', 'raised') { continue }

            # ---- 5. read back: the row and its change-history row
            $after = & $one (Get-SIAccessReadOneSql) @{ PrincipalId = $who.Id }
            if (-not $after -or [string](Get-SISupportAccessAddValue $after 'Role') -cne $body.Role) { $res.Result = 'failed'; $res.Why = 'the access does not read back as written'; continue }
            $cl = & $one (Get-SIAccessChangeIdSql) @{ PrincipalId = $who.Id; By = $by }
            $cid = Get-SISupportAccessAddValue $cl 'ChangeId'; if ($null -ne $cid) { $res.ChangeId = [long]$cid }
            $res.RowAfter = ConvertTo-SISupportAccessAddRowJson -Row $after -Was $was
            $res.Was = $was; $res.Who = $who; $res.Envelope = $envObj
        } catch {
            $res.Result = 'failed'; $res.Why = & $err $_
        } finally {
            # ---- 6. the outcome recorded, the SuperAdmins told, the hand-over row removed (answered once)
            $sent = $null
            if ($res.Result -in 'added', 'raised' -and $Mail) {
                try { $sent = [bool](& $Mail (Get-SISupportAccessAddMailNotice -Who $res.Who -Role $res.Role -Was $res.Was -Envelope $res.Envelope -AtUtc $NowUtc)) } catch { $sent = $false }
                if (-not $sent) { & $say ('support change {0}: the mail to the SuperAdmins was not sent -- the access stands; the Access page and the change history show it' -f $res.RequestId) }
            }
            if ($claimed) {
                try { $null = & $Store.Invoke (Get-SISupportAccessAddApplySql -Name Done) ([ordered]@{ RequestId = $rid; Outcome = $res.Result; PrincipalId = $(if ($res.PrincipalId) { $res.PrincipalId } else { $null }); ChangeId = $res.ChangeId
                    RowAfterJson = $(if ($res.Contains('RowAfter')) { $res.RowAfter } else { $null }); MailSent = $sent; Detail = $(if ($res.Why) { $res.Why } else { $null }) }) 'nonquery' }
                catch { & $say ('support change {0}: the journal row could not be completed ({1})' -f $res.RequestId, (& $err $_)) }
            }
            Add-SISupportAccessAddReport -Store $Store -Entry ([ordered]@{ requestId = $res.RequestId; action = 'access'; result = $res.Result; changeId = $res.ChangeId
                atUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
                ticket = $(if ($envObj) { [string]$envObj['ticket'] } else { '' }); principal = $res.PrincipalId; role = $res.Role })
            try { $null = & $Store.Invoke (Get-SISupportAccessAddApplySql -Name RemoveHandover) @{ Name = $name } 'nonquery' }
            catch { & $say ('support change {0}: the hand-over row could not be removed ({1}) -- read again, it is refused as a replay' -f $res.RequestId, (& $err $_)) }
            # Invardia security ruling 2026-12-18: a request NOT carried out is on the audit trail too (support.change.refuse) --
            # also one refused before its claim (schema / expired / session / consent / ...), which has no journal row; a write
            # that fails is said, never a reason to stop
            if ($res.Result -notin 'added', 'raised', 'already') {
                try {
                    if (-not (Get-Command -Name Write-SIAuditEvent -ErrorAction SilentlyContinue)) { $af = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'engine', 'pro-settings', 'SI-Audit.ps1'); if (Test-Path -LiteralPath $af) { . $af } }
                    $aw = @{ Invoke = $Store.Invoke; Action = 'support.change.refuse'; ActorSource = 'job'; Outcome = $(if ($res.Result -eq 'failed') { 'error' } else { 'refused' })
                             CorrelationId = [string]$res.RequestId; Target = $(if ($res.PrincipalId) { [string]$res.PrincipalId } else { 'access-add' })
                             Reason = $(if ($res.Why) { '{0}: {1}' -f $res.Result, $res.Why } else { [string]$res.Result })
                             After = [ordered]@{ requestId = [string]$res.RequestId; result = [string]$res.Result; ticket = $(if ($envObj) { [string]$envObj['ticket'] } else { '' }); role = [string]$res.Role; claimed = [bool]$claimed }
                             NoAttribution = $true; Log = { param($l, $m) } }
                    if (-not (Write-SIAuditEvent @aw)) { & $say ('support change {0}: its refusal could not be written to the audit trail' -f $res.RequestId) }
                } catch { & $say ('support change {0}: its refusal could not be written to the audit trail ({1})' -f $res.RequestId, (& $err $_)) }
            }
            if ($res.Why) { & $say ('support change {0}: {1} -- {2}' -f $res.RequestId, $res.Result, $res.Why) }
            elseif ($res.Result -in 'added', 'raised') { & $say ('support change {0}: {1} {2} as {3}, read back (change {4})' -f $res.RequestId, $res.Result, $res.PrincipalId, $res.Role, $res.ChangeId) }
            & $say (Get-SISupportAccessAddLine -Stage apply -RequestId $res.RequestId -Result $res.Result -Principal $res.PrincipalId -Role $res.Role -ChangeId $res.ChangeId -Row $(if ($res.Contains('RowAfter')) { [string]$res.RowAfter } else { '' }))
            $results.Add([pscustomobject]@{ RequestId = $res.RequestId; Result = $res.Result; ChangeId = $res.ChangeId; PrincipalId = $res.PrincipalId; Role = $res.Role })
        }
    }
    [pscustomobject]@{ Lines = $lines.ToArray(); Results = $results.ToArray() }
}

function Send-SISupportAccessAddMail {
    <#
        The real -Mail seam: ONE mail to every SuperAdmin (their own mail; Send-SIMail applies each person's forward) with the
        install's own mail settings (the Pro database; secrets from the install's Key Vault through -ReadSecret), the one
        mail transport. $true when sent. Never throws.
    #>
    param([Parameter(Mandatory)]$Notice, [Parameter(Mandatory)]$Store, [scriptblock]$ReadSecret, [Parameter(Mandatory)][string]$SIRoot)
    try {
        if (-not (Get-Command -Name Get-SIGuardSmtp -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($SIRoot, 'engine', '_shared', 'SI-Guard.ps1')) }
        if (-not (Get-Command -Name Read-SIProSolutionSettings -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($SIRoot, 'engine', '_shared', 'SI-ProAutomation.ps1')) }
        $set = Read-SIProSolutionSettings -Store $Store
        if (-not $set.Ok) { return $false }
        $g = @{}
        foreach ($k in @($set.Values.Keys)) { $g[$k] = $set.Values[$k] }
        foreach ($k in @($set.Secrets.Keys)) { if ($ReadSecret) { try { $g[$k] = & $ReadSecret $set.Secrets[$k] } catch { } } }
        $to = @(Get-SISupportAccessAddRows (& $Store.Invoke (Get-SISupportAccessAddApplySql -Name SuperAdmins) @{} 'reader') | ForEach-Object { [string](Get-SISupportAccessAddValue $_ 'Mail') } | Where-Object { $_ -match '^[^@\s]+@[^@\s]+\.[^@\s]+$' } | Sort-Object -Unique)
        if (-not $to.Count) { return $false }
        $smtp = Get-SIGuardSmtp -Globals $g
        if ($smtp.Off -or @($smtp.Problems).Count) { return $false }
        $null = Send-SIGuardMailDefault -Smtp $smtp -To $to -Subject $Notice.Subject -Html (ConvertTo-SIProAutoMailHtml -Lines $Notice.Lines) -Priority 'Normal'
        $true
    } catch { $false }
}
