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
      2. looked up in cfg.SupportChangeJournal BEFORE its session and time are judged (3.1.123): the SAME hand-over (request id,
         nonce and receipt time) that was carried out already -- a run stopped before it could answer -- is answered with what the
         journal says, nothing applied again; a row an older version left without an outcome is answered from the access itself
         (done, already there, or interrupted and not done); any other second use of the id or the nonce = replay, nothing applied;
      3. the person looked up in the install's OWN tenant (the updater's Graph token is that tenant's): a user that exists
         and is enabled (a guest from another tenant is refused), or a security group;
      4. CLAIMED AND WRITTEN IN ONE TRANSACTION (3.1.123): the journal row (request id + nonce unique), the Access page's OWN
         statement (setup\_shared\SI-AccessWrite.ps1, SqlAccessStore.WriteSql character for character) and the outcome with its
         change-history id and the row as stored -- all of it or nothing, wherever a run is stopped. ADD OR RAISE ONLY -- the
         same role = nothing written (said), a higher one = refused, never a removal; a row changed meanwhile = all rolled back,
         read again once, then refused 'busy'. A request not carried out is one journal row with its outcome;
      5. one mail to every SuperAdmin, after the transaction: its result is recorded, and a run stopped before that sends it on
         the next run (it can arrive twice, never not at all without a record); the outcome kept in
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
    param([Parameter(Mandatory)][ValidateSet('Exists', 'Pending', 'RemoveHandover', 'Consent', 'Claim', 'Done', 'Record', 'Journal', 'OwnChange', 'Mailed', 'ReportRead', 'ReportSave', 'SuperAdmins')][string]$Name)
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
        'Done'           { "UPDATE cfg.SupportChangeJournal SET Outcome = @Outcome, PrincipalId = @PrincipalId, ChangeId = @ChangeId, RowAfterJson = @RowAfterJson, MailSent = @MailSent, Detail = LEFT(@Detail, 400), DoneUtc = SYSUTCDATETIME() WHERE RequestId = @RequestId AND DoneUtc IS NULL;" }
        # 3.1.123: a request NOT carried out: its row and its outcome, both or neither
        'Record'         { "SET XACT_ABORT ON;`nBEGIN TRAN;`n$(Get-SISupportAccessAddApplySql -Name Claim)`n$(Get-SISupportAccessAddApplySql -Name Done)`nCOMMIT;" }
        'Journal'        { "SELECT RequestId, Nonce, Action, TargetJson, Outcome, PrincipalId, ChangeId, RowAfterJson, MailSent, Detail, CONVERT(nvarchar(19), ReceivedUtc, 126) + N'Z' AS ReceivedUtc, CONVERT(nvarchar(19), DoneUtc, 126) + N'Z' AS DoneUtc FROM cfg.SupportChangeJournal WHERE RequestId = @RequestId OR Nonce = @Nonce;" }
        # the change-history row this very request made (its -By names the request), made since the request was claimed
        'OwnChange'      { "SELECT TOP (1) c.ChangeId, c.Name, c.OldValue, CONVERT(nvarchar(19), c.ChangedAt, 126) + N'Z' AS ChangedAt FROM cfg.ChangeLog AS c INNER JOIN cfg.SupportChangeJournal AS j ON j.RequestId = @RequestId WHERE c.Scope = N'access' AND c.Name LIKE N'access/%' AND c.ChangedBy = @By AND c.ChangedAt >= j.ClaimedUtc ORDER BY c.ChangeId DESC;" }
        'Mailed'         { "UPDATE cfg.SupportChangeJournal SET MailSent = @MailSent WHERE RequestId = @RequestId;" }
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

function Get-SISupportAccessAddWriteSql {
    <# PURE. 3.1.123: the claim, the Access page's own write and the outcome in ONE transaction. The page's statement is run as it
       is, in a batch of its own (its RETURN ends that batch only; its COMMIT leaves this transaction open). It tells what it did
       only as a result set, so what it DID is read from the change history: no row of this request there = nothing was written
       (the access changed meanwhile) and everything is rolled back, the claim too. Send it as 'nonquery': an error anywhere in it
       reaches the caller. The write's reason is @CfgReason (@Reason is the claim's). #>
    $write = (Get-SIAccessWriteSql) -replace "'", "''"
    (Get-SISupportAccessAddContextSql) + @"

SET XACT_ABORT ON;
BEGIN TRAN;
$(Get-SISupportAccessAddApplySql -Name Claim)
DECLARE @before bigint = ISNULL((SELECT MAX(ChangeId) FROM cfg.ChangeLog WHERE Name = LEFT(N'access/' + @PrincipalId, 128)), 0);
EXEC sp_executesql N'$write',
    N'@PrincipalId nvarchar(64), @PrincipalType nvarchar(8), @DisplayName nvarchar(256), @Role nvarchar(16), @ScopeJson nvarchar(max), @AccountMail nvarchar(320), @ForwardTo nvarchar(320), @Expected bigint, @By nvarchar(256), @Reason nvarchar(400)',
    @PrincipalId = @PrincipalId, @PrincipalType = @PrincipalType, @DisplayName = @DisplayName, @Role = @Role, @ScopeJson = @ScopeJson, @AccountMail = @AccountMail, @ForwardTo = @ForwardTo, @Expected = @Expected, @By = @By, @Reason = @CfgReason;
IF @@TRANCOUNT = 0
BEGIN
    ;THROW 51202, N'support change: the write was taken back, one SuperAdmin must stay', 1;
END;
DECLARE @change bigint = (SELECT MAX(ChangeId) FROM cfg.ChangeLog WHERE Name = LEFT(N'access/' + @PrincipalId, 128) AND ChangedBy = @By AND ChangeId > @before);
IF @change IS NULL
BEGIN
    ;THROW 51201, N'support change: the access changed meanwhile, nothing written', 1;
END;
DECLARE @after nvarchar(4000) = (SELECT PrincipalId AS principalId, PrincipalType AS principalType, DisplayName AS displayName, Role AS role, N'$((Get-SISupportAccessAddContract).Scope)' AS scope,
        CONVERT(nvarchar(19), UpdatedAt, 126) + N'Z' AS updatedAt, UpdatedBy AS updatedBy, NULLIF(@Was, N'') AS was
    FROM cfg.AccessAssignment WHERE PrincipalId = @PrincipalId AND Role = @Role FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES);
IF @after IS NULL
BEGIN
    ;THROW 51203, N'support change: the access does not read back as written, nothing written', 1;
END;
UPDATE cfg.SupportChangeJournal SET Outcome = @Outcome, PrincipalId = @PrincipalId, ChangeId = @change, RowAfterJson = @after, DoneUtc = SYSUTCDATETIME() WHERE RequestId = @RequestId;
COMMIT;
"@
}

function Get-SISupportAccessAddJournalState {
    <# PURE. 3.1.123: what the journal's -Rows say of this request (-RequestId, -Nonce, -ReceivedUtc as handed over):
       new (no row) | done (this very hand-over, with its outcome) | open (this very hand-over, left without an outcome by an
       older version) | replay (any other use of the id or the nonce). #>
    param([AllowEmptyCollection()][object[]]$Rows = @(), [Parameter(Mandatory)][string]$RequestId, [Parameter(Mandatory)][string]$Nonce, [Parameter(Mandatory)][datetime]$ReceivedUtc)
    if (-not $Rows.Count) { return 'new' }
    if ($Rows.Count -gt 1) { return 'replay' }
    $j = $Rows[0]; $at = $ReceivedUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    if ([string](Get-SISupportAccessAddValue $j 'RequestId') -ne $RequestId -or [string](Get-SISupportAccessAddValue $j 'Nonce') -cne $Nonce -or
        [string](Get-SISupportAccessAddValue $j 'Action') -cne (Get-SISupportAccessAddContract).Action -or [string](Get-SISupportAccessAddValue $j 'ReceivedUtc') -cne $at) { return 'replay' }
    if ([string](Get-SISupportAccessAddValue $j 'DoneUtc')) { 'done' } else { 'open' }
}

function Test-SISupportAccessAddGuest {
    <# PURE. Is this Entra user a guest whose home tenant is not the install's (framework SUPPORT-ADD-PERSON-1 point 1)? userType
       Guest, a #EXT# sign-in name, creationType Invitation or any externalUserState (an invitation was sent to it). #>
    param($User)
    $ut = [string](Get-SISupportAccessAddValue $User 'userType'); $upn = [string](Get-SISupportAccessAddValue $User 'userPrincipalName')
    $ct = [string](Get-SISupportAccessAddValue $User 'creationType'); $es = [string](Get-SISupportAccessAddValue $User 'externalUserState')
    ($ut -ieq 'Guest') -or ($upn -match '#EXT#') -or ($ct -ieq 'Invitation') -or [bool]$es.Trim()
}

function Test-SISupportAccessAddGroupMembers {
    <# Is there a guest in the group, at any depth? @{ Code ('' = none | guest | failed); Why }. Members that can't be read, or a user
       Entra says too little about, = failed: the group is not added. Read page by page, stopped at the first guest. Never throws. #>
    param([Parameter(Mandatory)][string]$GroupId, [switch]$Hidden, [Parameter(Mandatory)][scriptblock]$Graph)
    $not = { param($why) [pscustomobject]@{ Code = 'failed'; Why = ('the members of the group could not be checked for guests ({0}) -- the group was not added; add the person on their own' -f $why) } }
    if ($Hidden) { return (& $not 'its membership is hidden') }
    try {
        $uri = 'https://graph.microsoft.com/beta/groups/{0}/transitiveMembers?$select=id,userType,userPrincipalName,creationType,externalUserState&$top=999' -f [uri]::EscapeDataString($GroupId)
        for ($page = 1; $uri; $page++) {
            if ($page -gt 500) { return (& $not 'it has too many members') }
            $a = & $Graph $uri
            $names = if ($a -is [System.Collections.IDictionary]) { @($a.Keys) } elseif ($null -ne $a) { @($a.PSObject.Properties.Name) } else { @() }
            if ($names -cnotcontains 'value') { return (& $not 'Entra gave no list') }
            foreach ($m in @(Get-SISupportAccessAddValue $a 'value')) {
                if ($null -eq $m) { continue }
                if (Test-SISupportAccessAddGuest -User $m) { return [pscustomobject]@{ Code = 'guest'; Why = 'a guest from another tenant is in the group, or in a group inside it -- only a group of this install''s own people can be added' } }
                $kind = [string](Get-SISupportAccessAddValue $m '@odata.type')
                if ((-not $kind -or $kind -eq '#microsoft.graph.user') -and -not [string](Get-SISupportAccessAddValue $m 'userPrincipalName')) { return (& $not 'Entra did not say who one of them is') }
            }
            $uri = [string](Get-SISupportAccessAddValue $a '@odata.nextLink')
            if ($uri -and $uri -notmatch '^https://graph\.microsoft\.com(:\d+)?/') { return (& $not 'the next page is not at Microsoft Graph') }
        }
        [pscustomobject]@{ Code = ''; Why = '' }
    } catch { & $not (($_.Exception.Message -split "`n")[0]) }
}

function Find-SISupportAccessAddPrincipal {
    <#
        The person or group in the install's OWN tenant (-Graph: the updater's Graph token -- that tenant's by construction).
        A GROUP is refused the same way when a guest is in it, at any depth, and when its members can't be read.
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
            $g = & $Graph ('https://graph.microsoft.com/beta/groups/{0}?$select=id,displayName,securityEnabled,mail,visibility' -f [uri]::EscapeDataString($p))
            if ($null -eq $g) { return (& $no 'not-found' 'no group with this object id in this install''s tenant') }
            if (-not [bool](Get-SISupportAccessAddValue $g 'securityEnabled')) { return (& $no 'not-security-group' 'the group is not a security group -- only a security group can carry access') }
            $id = ([string](Get-SISupportAccessAddValue $g 'id')).ToLowerInvariant()
            $dn = [string](Get-SISupportAccessAddValue $g 'displayName'); if (-not $dn.Trim()) { $dn = $id }
            $gm = Test-SISupportAccessAddGroupMembers -GroupId $id -Hidden:([string](Get-SISupportAccessAddValue $g 'visibility') -eq 'HiddenMembership') -Graph $Graph
            if ($gm.Code) { return (& $no $gm.Code $gm.Why) }
            return [pscustomobject]@{ Ok = $true; Code = ''; Why = ''; Id = $id; Type = 'Group'; DisplayName = $dn.Trim(); Mail = '' }
        }
        # a guest's sign-in name is refused before Entra is even asked
        if ($p -match '#EXT#') { return (& $no 'guest' 'the account is a guest from another tenant (#EXT#) -- only an account of this install''s own tenant can be added') }
        $u = & $Graph ('https://graph.microsoft.com/beta/users/{0}?$select=id,displayName,userPrincipalName,mail,accountEnabled,userType,creationType,externalUserState' -f [uri]::EscapeDataString($p))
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
        RequestId = [string]$Envelope['requestId']   # never shown: one mail for one request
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
        $res = [ordered]@{ RequestId = $rid; Result = 'failed'; ChangeId = $null; PrincipalId = ''; Role = ''; Why = ''; Was = ''; Who = $null; MailDue = $false }
        # $claim: the journal row's values, once the request passed its checks; $claimed: the journal holds its outcome;
        # $later: nothing said or removed, the next run answers it; $mailOpen: another run is sending the mail, so the hand-over row
        # stays and the next run looks whether it went
        $claim = $null; $claimed = $false; $later = $false; $mailOpen = $false; $state = 'new'; $envObj = $null; $body = $null; $mailAt = $NowUtc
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
            if ($v.Envelope) { $envObj = $v.Envelope }

            # ---- 2. seen before? Asked before the session and the time are judged: a run stopped before it could answer is
            # answered on a later run, when the support session may be over (3.1.123)
            $jr = @()
            if ($v.Trusted -and $v.Nonce -and $v.Envelope -and $v.RequestId -eq $rid) {
                try { $jr = @(Get-SISupportAccessAddRows (& $Store.Invoke (Get-SISupportAccessAddApplySql -Name Journal) @{ RequestId = $rid; Nonce = $v.Nonce } 'reader')) }
                catch { $later = $true; & $say ('support change {0}: the support change journal could not be read ({1}) -- the next run tries again' -f $rid, (& $err $_)); continue }
                $state = Get-SISupportAccessAddJournalState -Rows $jr -RequestId $rid -Nonce $v.Nonce -ReceivedUtc $hv.InsertedUtc
            }
            if ($state -eq 'replay') { $res.Result = 'replay'; $res.Why = 'this request (or its nonce) was carried out before -- nothing applied'; continue }
            $by = $(if ($envObj) { Get-SISupportAccessAddBy -RequestedBy ([string]$envObj['requestedBy']) -Ticket ([string]$envObj['ticket']) -RequestId $rid } else { '' })
            if ($state -in 'done', 'open') {
                $j = $jr[0]; $claimed = $true
                $want = $null; try { $want = [string](Get-SISupportAccessAddValue $j 'TargetJson') | ConvertFrom-Json } catch { }
                $res.Role = [string](Get-SISupportAccessAddValue $want 'role')
                if ($state -eq 'done') {
                    $res.Result = [string](Get-SISupportAccessAddValue $j 'Outcome'); $res.Why = [string](Get-SISupportAccessAddValue $j 'Detail')
                    $res.PrincipalId = [string](Get-SISupportAccessAddValue $j 'PrincipalId')
                    $cid = Get-SISupportAccessAddValue $j 'ChangeId'; if ($null -ne $cid) { $res.ChangeId = [long]$cid }
                    $ra = [string](Get-SISupportAccessAddValue $j 'RowAfterJson'); if ($ra) { $res.RowAfter = $ra; try { $res.Was = [string](Get-SISupportAccessAddValue ($ra | ConvertFrom-Json) 'was') } catch { } }
                    $da = ConvertFrom-SISupportAccessAddUtc (Get-SISupportAccessAddValue $j 'DoneUtc'); if ($da) { $mailAt = $da }
                    $res.MailDue = ($null -eq (Get-SISupportAccessAddValue $j 'MailSent'))
                    & $say ('support change {0}: carried out by an earlier run that stopped before it could answer -- answered now, nothing applied again' -f $rid)
                } else {
                    # a row an older version left without an outcome: the change history says whether this request was written
                    $own = & $one (Get-SISupportAccessAddApplySql -Name OwnChange) @{ RequestId = $rid; By = $by }
                    if ($own) {
                        $old = [string](Get-SISupportAccessAddValue $own 'OldValue')
                        $res.Result = $(if ($old) { 'raised' } else { 'added' }); $res.Was = ($old -split ' ')[0]
                        $res.PrincipalId = ([string](Get-SISupportAccessAddValue $own 'Name')).Substring('access/'.Length); $res.ChangeId = [long](Get-SISupportAccessAddValue $own 'ChangeId')
                        $da = ConvertFrom-SISupportAccessAddUtc (Get-SISupportAccessAddValue $own 'ChangedAt'); if ($da) { $mailAt = $da }
                        $res.MailDue = $true
                    } else {
                        $res.Result = 'failed'; $res.Why = 'interrupted, not done -- send a new request'
                        $id = [string](Get-SISupportAccessAddValue $want 'principal')
                        if ($id -notmatch '^[0-9a-fA-F-]{36}$') {
                            $id = ''
                            if ($Graph -and $want) { $fw = Find-SISupportAccessAddPrincipal -Body ([pscustomobject]@{ Principal = [string]$want.principal; PrincipalType = [string]$want.principalType }) -Graph $Graph; if ($fw.Ok) { $id = $fw.Id } }
                        }
                        $res.PrincipalId = $id.ToLowerInvariant()
                    }
                    $now = $(if ($res.PrincipalId) { & $one (Get-SIAccessReadOneSql) @{ PrincipalId = $res.PrincipalId } } else { $null })
                    if ($now) {
                        if (-not $own -and (Get-SISupportAccessAddPlan -Role $res.Role -Current $now).Action -eq 'already') { $res.Result = 'already'; $res.Why = 'the access is there already' }
                        if ($res.Result -ne 'failed') { $res.RowAfter = ConvertTo-SISupportAccessAddRowJson -Row $now -Was ([string]$res.Was) }
                    }
                    $null = & $Store.Invoke (Get-SISupportAccessAddApplySql -Name Done) ([ordered]@{ RequestId = $rid; Outcome = $res.Result; PrincipalId = $(if ($res.PrincipalId) { $res.PrincipalId } else { $null }); ChangeId = $res.ChangeId
                        RowAfterJson = $(if ($res.Contains('RowAfter')) { $res.RowAfter } else { $null }); MailSent = $null; Detail = $(if ($res.Why) { $res.Why } else { $null }) }) 'nonquery'
                }
                if ($res.MailDue -and $res.Result -in 'added', 'raised') {
                    $nr = & $one (Get-SIAccessReadOneSql) @{ PrincipalId = $res.PrincipalId }
                    $dn = [string](Get-SISupportAccessAddValue $nr 'DisplayName')
                    $res.Who = [pscustomobject]@{ DisplayName = $(if ($dn) { $dn } else { $res.PrincipalId }); Mail = [string](Get-SISupportAccessAddValue $nr 'AccountMail'); Type = [string](Get-SISupportAccessAddValue $nr 'PrincipalType') }
                }
                continue
            }

            if (-not $v.Ok) { $res.Result = $v.Code; $res.Why = $v.Why; continue }
            if ($v.RequestId -ne $rid) { $res.Result = 'schema'; $res.Why = 'the hand-over row names another request'; continue }
            $body = $v.Body
            $tj = ConvertTo-Json -Compress -InputObject ([ordered]@{ principal = $body.Principal; principalType = $body.PrincipalType; role = $body.Role; scope = $body.Scope })
            $claim = [ordered]@{ RequestId = $rid; Nonce = $v.Nonce; KeyId = $v.KeyId; Action = $c.Action; TargetJson = $tj; Ticket = [string]$envObj['ticket']
                RequestedBy = [string]$envObj['requestedBy']; Reason = [string]$envObj['reason']; IssuedUtc = $v.IssuedUtc; ExpiresUtc = $v.ExpiresUtc; ReceivedUtc = $hv.InsertedUtc }

            # ---- 3. the person or group in this install's own tenant
            if (-not $Graph) { $res.Result = 'failed'; $res.Why = 'Entra cannot be asked from this run'; continue }
            $who = Find-SISupportAccessAddPrincipal -Body $body -Graph $Graph
            if (-not $who.Ok) { $res.Result = $who.Code; $res.Why = $who.Why; continue }
            $res.PrincipalId = $who.Id

            # ---- 4. add or raise only, through the Access page's own statement, with the claim and the outcome in one transaction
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
                foreach ($k in $claim.Keys) { $p[$k] = $claim[$k] }   # (Reason becomes the claim's; the write's is CfgReason)
                $p['Was'] = $was; $p['Outcome'] = $(if ($plan.Action -eq 'add') { 'added' } else { 'raised' })
                $wrong = ''
                try { $null = & $Store.Invoke (Get-SISupportAccessAddWriteSql) $p 'nonquery' } catch { $wrong = [string]$_.Exception.Message }
                if ($wrong -match 'support change: the access changed meanwhile') { if ($try -lt 2) { continue }; $res.Result = 'busy'; $res.Why = 'the person''s access changed twice while it was written -- nothing written; ask again'; break }
                if ($wrong -match 'support change: the write was taken back') { $res.Result = 'would-lower'; $res.Why = 'SecurityInsight always keeps at least one SuperAdmin'; break }
                # ---- 5. what the journal holds now is the outcome (also when the answer to the write was lost on its way)
                $jr = @()
                try { $jr = @(Get-SISupportAccessAddRows (& $Store.Invoke (Get-SISupportAccessAddApplySql -Name Journal) @{ RequestId = $rid; Nonce = $v.Nonce } 'reader')) }
                catch { $later = $true; & $say ('support change {0}: its outcome could not be read ({1}) -- the next run answers it' -f $rid, (& $err $_)); break }
                $state = Get-SISupportAccessAddJournalState -Rows $jr -RequestId $rid -Nonce $v.Nonce -ReceivedUtc $hv.InsertedUtc
                if ($state -eq 'done') {
                    $j = $jr[0]; $claimed = $true
                    $res.Result = [string](Get-SISupportAccessAddValue $j 'Outcome'); $res.ChangeId = [long](Get-SISupportAccessAddValue $j 'ChangeId'); $res.RowAfter = [string](Get-SISupportAccessAddValue $j 'RowAfterJson')
                    $res.Was = $was; $res.Who = $who; $res.MailDue = $true
                } elseif ($state -ne 'new') { $claimed = $true; $res.Result = 'replay'; $res.Why = 'this request (or its nonce) was carried out before -- nothing applied' }
                else { $res.Result = 'failed'; $res.Why = 'the access could not be written: ' + $(if ($wrong) { ($wrong -split "`n")[0] } else { 'no outcome recorded' }) }
                break
            }
        } catch {
            # (a row an older version left open is answered from what the database holds: not readable now = the next run)
            if ($state -eq 'open') { $later = $true; & $say ('support change {0}: what became of it could not be read ({1}) -- the next run tries again' -f $rid, (& $err $_)) }
            $res.Result = 'failed'; $res.Why = & $err $_
        } finally { if (-not $later) {
            # ---- 6. a request not carried out recorded, the SuperAdmins told, the hand-over row removed (answered once)
            if ($claim -and -not $claimed) {
                try {
                    $rec = [ordered]@{}; foreach ($k in $claim.Keys) { $rec[$k] = $claim[$k] }
                    $rec.Outcome = $res.Result; $rec.PrincipalId = $(if ($res.PrincipalId) { $res.PrincipalId } else { $null }); $rec.ChangeId = $null
                    $rec.RowAfterJson = $(if ($res.Contains('RowAfter')) { $res.RowAfter } else { $null }); $rec.MailSent = $null; $rec.Detail = $(if ($res.Why) { $res.Why } else { $null })
                    $null = & $Store.Invoke (Get-SISupportAccessAddApplySql -Name Record) $rec 'nonquery'; $claimed = $true
                } catch { & $say ('support change {0}: its outcome could not be recorded ({1})' -f $res.RequestId, (& $err $_)) }
            }
            if ($res.Result -in 'added', 'raised' -and $res.MailDue -and $Mail) {
                $sent = $false
                try {
                    $told = & $Mail (Get-SISupportAccessAddMailNotice -Who $res.Who -Role $res.Role -Was $res.Was -Envelope $envObj -AtUtc $mailAt)
                    $mailOpen = ($told -is [string] -and $told -eq 'sending'); $sent = (-not $mailOpen -and [bool]$told)
                } catch { $sent = $false }
                if ($mailOpen) { & $say ('support change {0}: another run is sending the mail to the SuperAdmins now -- the next run looks whether it went, and sends it if not' -f $res.RequestId) }
                elseif (-not $sent) { & $say ('support change {0}: the mail to the SuperAdmins was not sent -- the access stands; the Access page and the change history show it' -f $res.RequestId) }
                # (still open = nothing is written: MailSent stays empty, or as that other run writes it)
                try { if (-not $mailOpen) { $null = & $Store.Invoke (Get-SISupportAccessAddApplySql -Name Mailed) @{ RequestId = $rid; MailSent = $sent } 'nonquery' } }
                catch { & $say ('support change {0}: whether the mail was sent could not be recorded ({1})' -f $res.RequestId, (& $err $_)) }
            }
            Add-SISupportAccessAddReport -Store $Store -Entry ([ordered]@{ requestId = $res.RequestId; action = 'access'; result = $res.Result; changeId = $res.ChangeId
                atUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
                ticket = $(if ($envObj) { [string]$envObj['ticket'] } else { '' }); principal = $res.PrincipalId; role = $res.Role })
            try { if (-not $mailOpen) { $null = & $Store.Invoke (Get-SISupportAccessAddApplySql -Name RemoveHandover) @{ Name = $name } 'nonquery' } }
            catch { & $say ('support change {0}: the hand-over row could not be removed ({1}) -- read again on the next run and answered the same' -f $res.RequestId, (& $err $_)) }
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
        } }
    }
    [pscustomobject]@{ Lines = $lines.ToArray(); Results = $results.ToArray() }
}

function Send-SISupportAccessAddMail {
    <#
        The real -Mail seam: ONE mail to every SuperAdmin (their own mail; Send-SIMail applies each person's forward) with the
        install's own mail settings (the Pro database; secrets from the install's Key Vault through -ReadSecret), the one
        mail transport. $true when sent (now, or by another run); 'sending' when another run is sending it now: not known yet if it
        goes. Never throws.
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
        # A MAIL GOES ONCE for one request (the send record), also when the run stops before it wrote down that it mailed
        $rec = $null
        $rf = [IO.Path]::Combine($SIRoot, 'engine', '_shared', 'data-sql', 'SI-MailSendRecord.ps1')
        if (-not (Get-Command -Name Enter-SIMailSendRecord -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $rf)) { . $rf }
        $request = $(if ($Notice.PSObject.Properties['RequestId']) { "$($Notice.RequestId)".Trim() } else { '' })
        $what = 'mail: the SuperAdmins about the access Invardia support gave'
        if ($request -and (Get-Command -Name Enter-SIMailSendRecord -ErrorAction SilentlyContinue)) {
            $by = 'support-access:' + [guid]::NewGuid().ToString('N'); $key = 'support-access|' + $request
            $rec = Enter-SIMailSendRecord -Invoke $Store.Invoke -Key $key -Kind 'support-access' -By $by -What $what
            if (-not $rec.Send) { if ($rec.State -eq 'sending') { return 'sending' }; return $true }
        }
        $sent = $false; $why = ''; $global:SI_MailLastOutcome = $null
        try {
            $null = Send-SIGuardMailDefault -Smtp $smtp -To $to -Subject $Notice.Subject -Html (ConvertTo-SIProAutoMailHtml -Lines $Notice.Lines) -Priority 'Normal'
            $sent = $true
        } catch {
            $why = $_.Exception.Message
            # the mail server took it or not? It did not answer: not sent once more, it could come twice
            if ($null -ne $global:SI_MailLastOutcome -and $global:SI_MailLastOutcome.Doubt) { $sent = $true; Write-Host ('[WARN] {0}: not known if it arrived: {1}' -f $what, $why) }
        }
        if ($sent) { Write-SIMailNotDelivered -Invoke $Store.Invoke -To $to -Subject $Notice.Subject }
        if ($rec -and $rec.Claimed) { $null = Exit-SIMailSendRecord -Invoke $Store.Invoke -Key $key -By $by -As $(if ($sent) { 'sent' } else { 'waiting' }) -Reason $why -What $what }
        $sent
    } catch { $false }
}
