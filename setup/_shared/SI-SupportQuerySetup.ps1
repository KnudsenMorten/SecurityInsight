#Requires -Version 5.1
<#
    #1637 (framework PRIVATE-SUPPORT-READ-1 v2; owner decisions 15f4b90b "Approve all as listed" and 48ae1150 the two queue
    rights) -- THE AZURE SIDE OF THE SUPPORT READ: Invardia support reads a bounded, named set of an install's data for a
    ticket, through a fixed job inside the install, with nothing opened. Made by the guided install AND by every update (the
    updater's converge), so an existing install -- private or public -- reaches exactly what a new one has. ARM REST only.

    WHAT IT MAKES, each READ BACK, and nothing else:
      1. the user-assigned identity id-si-support-read in the install's resource group;
      2. the queue si-support-query in the install's own storage account (control plane);
      3. the read identity's three Azure rights -- AcrPull on the install's registry (it pulls the job's image itself),
         Storage Queue Data Message Processor and Storage Queue Data Reader on THAT queue only;
      4. the Invardia Support app's ONE right: Storage Queue Data Message Sender on THAT queue only -- PINNED: only to the
         Support app id INVARDIA named in its own answer this run (-InvardiaSupportAppId), and only while the install's
         support level is above none. The recorded Support app (cfg.SupportQueryInstall, the updater's own row, the
         engine DENIED every write) that is not Invardia's: warned, nothing granted. At level none ONLY the one assignment SI made (its stable name, on
         that queue) is removed and read back -- nothing else is ever deleted; a level not known changes nothing;
      5. the job caj-si-support-query: started by its queue (the scaler signed in as the read identity, no key), one execution
         at a time, run limit 900 s, no retry; THE RELEASE'S OWN IMAGE (-Image, which must be on the install's registry) pulled
         as the read identity; the read identity its ONLY identity; no secret, no ingress, no init container, no volume; a
         fixed command. Its environment says only how to reach the database and the queue -- the install values and the
         consent are read by the job from SQL (sisupportread.v_support_query_install), never from here.
    BEFORE IT WRITES THE JOB it compares the job there with what it writes (the whole job: image repository, command, env,
    containers, init containers, volumes, trigger, identity, registry, secrets) and the job's recent executions with the job
    (a start override shows there): any difference is a WARNING line and the result's Drift list (the updater records it for
    the heartbeat, si-upd-0808). A principal with jobs/write -- the ENGINE identity holds Container Apps Jobs Contributor on
    the resource group -- can change the job; this is how such a change is seen.
    THE UPDATER'S OWN RIGHTS (Get-SISupportQueryUpdaterConditions): role assignments it may write only under a condition
    naming exactly these role / scope / principal-type combinations; until Invardia gives them (a one-time Support-app step
    with the release) a refused grant is ONE clear line; without its AcrPull the job is not written (3.1.123: it could not fetch its image).
    Seams: -Arm { param([string]$Method, [string]$Path, $Body) } (a path WITH its api-version; the parsed answer; $null for a
    GET that is 404; throws otherwise), -Sleep. PS 5.1 safe; NEVER throws.
#>

$script:SISupportQuery = [ordered]@{
    Job           = 'caj-si-support-query'
    Identity      = 'id-si-support-read'
    Queue         = 'si-support-query'
    TagName       = 'si-component'
    TagValue      = 'support-query'
    Container     = 'supportquery'
    Entry         = '/app/container/Start-SISupportQuery.ps1'
    Repo          = 'si-orchestrator'
    ReplicaTimeout = 900
    Cpu           = 0.5
    Memory        = '1Gi'
    PollingInterval = 10
    RecentExecutions = 10
    ExecutionPages = 50          # the executions list is read page by page (nextLink) up to this many pages
    JobsApi       = '2025-07-01'
    MiApi         = '2023-01-31'
    StorageApi    = '2023-01-01'
    AuthApi       = '2022-04-01'
    AcrApi        = '2023-07-01'
    # built-in roles (the same ids in every tenant)
    Roles         = [ordered]@{
        AcrPull   = '7f951dda-4ed3-4680-a7ca-43fe172d538d'
        Processor = '8a0f0c08-91a1-4084-bc3d-661d67233fed'   # Storage Queue Data Message Processor
        Reader    = '19e7f393-937e-4f77-808e-94535e297925'   # Storage Queue Data Reader
        Sender    = 'c6a89b2d-59bc-44d0-9896-0f6e12d7b80a'   # Storage Queue Data Message Sender
        RbacAdmin = 'f58310d9-a9f6-439a-9e8d-f62e7b41a168'   # Role Based Access Control Administrator (the updater's, conditioned)
    }
    # the levels at which the Support app may put a request on the queue (SUPPORT-ACCESS-1, the updater applies them)
    SenderLevels  = @('read', 'troubleshoot', 'setup')
    # 3.1.110 (#1759): the Sender right NOT KNOWN (error / pending / unknown) on every check for this long = si-upd-0827 too.
    # The check runs once a night (the updater's own schedule): 44 h = the third nightly check in a row (framework ALERT-QUIET-1
    # "3 in a row"); 44, not 48, so the 21 / 22 UTC tick and different run lengths still count three nights. The heartbeat has the
    # same number (Get-SIHeartbeatFieldsContract).SupportQuerySenderUnknownHours -- a test holds them equal.
    SenderUnknownHours = 44
    # the heartbeat's name for the drift record (kept in cfg.SupportQueryInstall.DriftJson)
    DriftRow      = 'SupportQueryDrift'
}

# 3.1.94: the marks of the image a job is written with (its digest, its version) -- a job written without them would not be known again
if (-not (Get-Command -Name Set-SIBodyImageMarks -ErrorAction SilentlyContinue) -or -not (Get-Command -Name Get-SIImageRepository -ErrorAction SilentlyContinue)) { $__siSqUr = Join-Path $PSScriptRoot 'SI-UpdateRest.ps1'; if (Test-Path -LiteralPath $__siSqUr) { . $__siSqUr } }
function Get-SISupportQueryNames { $script:SISupportQuery }

# #1639 (framework CUSTOMER-TRUST-LAYER-1, coordinator 2026-12-11: the value route for this job): the customer CA layer's OWN
# entries -- the value secret customer-trust-ca, the Secret volume customer-trust holding only it, and the env SSL_CERT_DIR /
# NODE_EXTRA_CA_CERTS with exactly the layer's values -- are SecurityInsight's, put on by the layer's converge. They are
# accepted ONLY as AZURE says it this run, read by the updater's own identity (Get-SIUpdaterCustomerTrustSupportQueryState ->
# Get-SISupportQueryTrustLayerState; never from cfg.InstallState, which the engine can write): the install is PRIVATE, the
# vault's decision is CARRY and the secret's VALUE (listSecrets) has the SHA-256 of the vault's bundle -- any other value is a
# difference (si-upd-0808): a CA planted on this job is seen. When that state is NOT KNOWN this run (a transient read, a
# vault that keeps, a -Remove in progress) the layer on the job is KEPT as it is and said in one info line -- a transient
# failure changes nothing. Every other secret, volume, mount or env is a difference as before.
if (-not (Get-Command -Name Test-SICustomerTrustLayerSecret -ErrorAction SilentlyContinue)) { $__siSqCt = Join-Path $PSScriptRoot 'SI-CustomerTrustCarry.ps1'; if (Test-Path -LiteralPath $__siSqCt) { . $__siSqCt } }
function Test-SISupportQueryTrustLayerEntry {
    <# PURE. Is -Item the customer CA layer's own entry of -Kind secret (the VALUE route only) | volume | mount | env -- and
       is the layer's shape accepted at all (-Accept: Azure says private + carry, or the state is not known this run and the
       layer is kept)? Not accepted = never the layer's. #>
    param($Item, [Parameter(Mandatory)][ValidateSet('secret', 'volume', 'mount', 'env')][string]$Kind, [bool]$Accept = $false)
    if (-not $Accept) { return $false }
    if (-not (Get-Command -Name Test-SICustomerTrustLayerSecret -ErrorAction SilentlyContinue)) { return $false }
    switch ($Kind) {
        'secret' { return [bool](Test-SICustomerTrustLayerSecret $Item -ValueOnly) }
        'volume' { return [bool](Test-SICustomerTrustLayerVolume $Item) }
        'mount'  { return [bool](Test-SICustomerTrustLayerMount $Item) }
        'env'    { return [bool](Test-SICustomerTrustLayerEnv $Item) }
    }
}
function Get-SISupportQueryTrustLayerState {
    <# PURE. From the state AZURE gives this run (Get-SIUpdaterCustomerTrustSupportQueryState: { private; decision;
       bundleSha256 }; $null = it could not be asked): @{ Accept; Unknown; Sha256 }.
         Accept  -- private AND decision carry AND the vault bundle's SHA-256 (64 lower-case hex): the layer must have that value.
         Unknown -- not asked, or decision unknown / keep / carry-held (a transient read, a vault that keeps, a -Remove in
                    progress): the layer on the job is KEPT as it is, said in one info line -- never si-upd-0808, never stripped.
         neither -- known not to carry (public, off, a strip): any layer on the job is a difference. #>
    param($Record)
    $unk = @{ Accept = $false; Unknown = $true; Sha256 = '' }
    if ($null -eq $Record) { return $unk }
    $priv = Get-SISupportQueryProp $Record @('private'); $dec = [string](Get-SISupportQueryProp $Record @('decision')); $sha = [string](Get-SISupportQueryProp $Record @('bundleSha256'))
    if ($dec -cin @('unknown', 'keep', 'carry-held', '')) { return $unk }
    if ($priv -eq $true -and $dec -ceq 'carry' -and $sha -cmatch '^[0-9a-f]{64}$') { return @{ Accept = $true; Unknown = $false; Sha256 = $sha } }
    if ($priv -eq $true -and $dec -ceq 'carry') { return $unk }
    @{ Accept = $false; Unknown = $false; Sha256 = '' }
}

function Get-SISupportQueryConsentLevel {
    <# PURE. SI's recorded support level -> the helper's consent level (the job maps it the same way from SQL). #>
    param([AllowNull()][AllowEmptyString()][string]$Level)
    switch ("$Level".Trim().ToLowerInvariant()) { 'none' { 'off' } 'read' { 'metadata' } 'troubleshoot' { 'troubleshoot' } 'setup' { 'troubleshoot' } default { '' } }
}

function Get-SISupportQueryProp {
    param($Object, [string[]]$Names)
    $o = $Object
    foreach ($n in $Names) {
        if ($null -eq $o) { return $null }
        if ($o -is [System.Collections.IDictionary]) { if ($o.Contains($n)) { $o = $o[$n] } else { return $null }; continue }
        $p = $o.PSObject.Properties[$n]; if (-not $p) { return $null }; $o = $p.Value
    }
    $o
}

function Get-SISupportQueryAssignmentName {
    <# PURE. The stable role assignment name (a GUID) for (scope, principal, role). #>
    param([Parameter(Mandatory)][string]$Scope, [Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)][string]$RoleId)
    $md5 = [System.Security.Cryptography.MD5]::Create()
    try { $b = $md5.ComputeHash([Text.Encoding]::UTF8.GetBytes(('si-support-query|{0}|{1}|{2}' -f $Scope.TrimEnd('/').ToLowerInvariant(), $PrincipalId.ToLowerInvariant(), $RoleId.ToLowerInvariant()))) } finally { $md5.Dispose() }
    ([guid]::new([byte[]]$b)).ToString()
}

function Get-SISupportQueryQueueScope {
    <# PURE. The ONE scope of the queue rights: the queue itself. #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$StorageAccount)
    '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.Storage/storageAccounts/{2}/queueServices/default/queues/{3}' -f $SubscriptionId, $ResourceGroup, $StorageAccount.Trim(), $script:SISupportQuery.Queue
}

function Get-SISupportQueryUpdaterConditions {
    <#
        PURE. THE UPDATER'S CONDITIONED RIGHTS for the support query (Invardia 2026-12-10, framework RIGHTS-1): Role Based Access
        Control Administrator (f58310d9) at exactly two scopes, each under an ABAC condition (version 2.0) that names exactly
        the role ids, the principal type and the principal it may assign -- never a broader role list:
          * the queue si-support-query: ASSIGN Storage Queue Data Message Processor (8a0f0c08) and Storage Queue Data Reader
            (19e7f393) to the read identity only (ServicePrincipal); DELETE Storage Queue Data Message Sender (c6a89b2d) of a
            ServicePrincipal only (the Support app's, at level none);
          * the install's registry: ASSIGN AcrPull (7f951dda) to the read identity only (ServicePrincipal); delete nothing.
        Given by the guided install (the installing person) and, at an existing install, once through the Support app with
        the release -- the updater never writes its own condition. Returns @(@{ Scope; RoleDefinitionId; Condition;
        ConditionVersion; Why }).
    #>
    # -SupportPrincipalId: the Support app's service principal here, when known -- the delete clause then names it too
    param([Parameter(Mandatory)][string]$QueueScope, [Parameter(Mandatory)][string]$RegistryId, [Parameter(Mandatory)][string]$ReadPrincipalId, [AllowEmptyString()][string]$SupportPrincipalId = '')
    $r = $script:SISupportQuery.Roles
    $g = [guid]::Empty
    if (-not [guid]::TryParse($ReadPrincipalId, [ref]$g)) { throw 'the read identity''s principal id is not a GUID' }
    $pidText = $g.ToString()
    $spText = ''; $g2 = [guid]::Empty
    if ("$SupportPrincipalId".Trim()) { if (-not [guid]::TryParse("$SupportPrincipalId".Trim(), [ref]$g2)) { throw 'the Support app''s principal id is not a GUID' }; $spText = $g2.ToString() }
    $assign = {
        param([string[]]$Roles)
        @(
            "(",
            " (",
            "  !(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})",
            " )",
            " OR",
            " (",
            ("  @Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {{{0}}}" -f ($Roles -join ', ')),
            "  AND @Request[Microsoft.Authorization/roleAssignments:PrincipalType] StringEqualsIgnoreCase 'ServicePrincipal'",
            ("  AND @Request[Microsoft.Authorization/roleAssignments:PrincipalId] GuidEquals {0}" -f $pidText),
            " )",
            ")") -join "`n"
    }
    $deleteOnly = {
        param([string[]]$Roles)
        if (-not @($Roles).Count) {
            return (@("(", " (", "  !(ActionMatches{'Microsoft.Authorization/roleAssignments/delete'})", " )", ")") -join "`n")
        }
        @(
            "(",
            " (",
            "  !(ActionMatches{'Microsoft.Authorization/roleAssignments/delete'})",
            " )",
            " OR",
            " (",
            ("  @Resource[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {{{0}}}" -f ($Roles -join ', ')),
            "  AND @Resource[Microsoft.Authorization/roleAssignments:PrincipalType] StringEqualsIgnoreCase 'ServicePrincipal'",
            $(if ($spText) { ("  AND @Resource[Microsoft.Authorization/roleAssignments:PrincipalId] GuidEquals {0}" -f $spText) }),
            " )",
            ")") -join "`n"
    }
    @(
        [pscustomobject]@{ Scope = $QueueScope.TrimEnd('/'); RoleDefinitionId = $r.RbacAdmin; ConditionVersion = '2.0'
            Condition = ((& $assign @($r.Processor, $r.Reader)) + "`nAND`n" + (& $deleteOnly @($r.Sender)))
            Why = 'the queue si-support-query: give the read identity Message Processor + Reader; take the Support app''s Message Sender off at level none' }
        [pscustomobject]@{ Scope = $RegistryId.TrimEnd('/'); RoleDefinitionId = $r.RbacAdmin; ConditionVersion = '2.0'
            Condition = ((& $assign @($r.AcrPull)) + "`nAND`n" + (& $deleteOnly @()))
            Why = 'the install''s registry: give the read identity AcrPull' }
    )
}

function Get-SISupportQueryInstallSql {
    <#
        PURE. cfg.SupportQueryInstall (ONE row, written only by the updater; the engine is DENIED every write there):
          -Read       InstallId, EnvironmentId, SupportLevel, SupportLevelAt, SupportAppId, DriftJson ('' when none), RowThere
                      (1 = the row is there), UpdatedBy -- a row whose UpdatedBy is not the updater's is NOT trusted
          (default)   the one write: @InstallId / @EnvironmentId / @SupportLevel / @SupportAppId / @DriftJson -- a NULL keeps
                      what is there; SupportLevelAt becomes now only when the level CHANGES; it never makes a row trusted
                      (UpdatedBy is set only when the row is made)
          -Full       the row REWRITTEN in full from Invardia's answer (every value as given, NULL = none; no drift record):
                      the only way a row not written by the updater becomes trusted again
          -Untrusted  the row MARKED untrusted (no level, no app, UpdatedBy the updater's untrusted mark) until -Full
    #>
    param([switch]$Read, [switch]$Full, [switch]$Untrusted)
    if ($Read) {
        return @'
IF OBJECT_ID(N'cfg.SupportQueryInstall') IS NULL SELECT N'' AS InstallId, N'' AS EnvironmentId, N'' AS SupportLevel, N'' AS SupportLevelAt, N'' AS SupportAppId, N'' AS DriftJson, 0 AS RowThere, N'' AS UpdatedBy, 0 AS Present;
ELSE SELECT ISNULL(q.InstallId, N'') AS InstallId, ISNULL(q.EnvironmentId, N'') AS EnvironmentId, ISNULL(q.SupportLevel, N'') AS SupportLevel,
            ISNULL(CONVERT(nvarchar(32), CONVERT(varchar(19), q.SupportLevelAt, 126)), N'') AS SupportLevelAt, ISNULL(q.SupportAppId, N'') AS SupportAppId,
            ISNULL(q.DriftJson, N'') AS DriftJson, CASE WHEN q.Id IS NULL THEN 0 ELSE 1 END AS RowThere, ISNULL(q.UpdatedBy, N'') AS UpdatedBy, 1 AS Present
     FROM (SELECT 1 AS one) AS x LEFT JOIN cfg.SupportQueryInstall AS q ON q.Id = 1;
'@
    }
    if ($Full) {
        return @'
IF OBJECT_ID(N'cfg.SupportQueryInstall') IS NOT NULL
BEGIN
    DELETE FROM cfg.SupportQueryInstall WHERE Id = 1;
    INSERT cfg.SupportQueryInstall (Id, InstallId, EnvironmentId, SupportLevel, SupportLevelAt, SupportAppId, DriftJson, UpdatedBy)
    VALUES (1, @InstallId, @EnvironmentId, @SupportLevel, CASE WHEN @SupportLevel IS NULL THEN NULL ELSE SYSUTCDATETIME() END, @SupportAppId, NULL, N'caj-si-updater');
END
'@
    }
    if ($Untrusted) {
        return @'
IF OBJECT_ID(N'cfg.SupportQueryInstall') IS NOT NULL
    UPDATE cfg.SupportQueryInstall SET SupportLevel = NULL, SupportLevelAt = NULL, SupportAppId = NULL, UpdatedAt = SYSUTCDATETIME(),
        UpdatedBy = N'caj-si-updater (untrusted)' WHERE Id = 1;
'@
    }
    @'
IF OBJECT_ID(N'cfg.SupportQueryInstall') IS NOT NULL
BEGIN
    IF EXISTS (SELECT 1 FROM cfg.SupportQueryInstall WHERE Id = 1)
        UPDATE cfg.SupportQueryInstall SET InstallId = COALESCE(@InstallId, InstallId), EnvironmentId = COALESCE(@EnvironmentId, EnvironmentId),
            SupportLevelAt = CASE WHEN @SupportLevel IS NOT NULL AND (SupportLevel IS NULL OR SupportLevel <> @SupportLevel) THEN SYSUTCDATETIME() ELSE SupportLevelAt END,
            SupportLevel = COALESCE(@SupportLevel, SupportLevel), SupportAppId = COALESCE(@SupportAppId, SupportAppId),
            DriftJson = COALESCE(@DriftJson, DriftJson), UpdatedAt = SYSUTCDATETIME() WHERE Id = 1;
    ELSE INSERT cfg.SupportQueryInstall (Id, InstallId, EnvironmentId, SupportLevel, SupportLevelAt, SupportAppId, DriftJson, UpdatedBy)
         VALUES (1, @InstallId, @EnvironmentId, @SupportLevel, CASE WHEN @SupportLevel IS NULL THEN NULL ELSE SYSUTCDATETIME() END, @SupportAppId, @DriftJson, N'caj-si-updater');
END
'@
}

function Get-SISupportQuerySenderSql {
    <# PURE. #1749 (b): the updater's check of the Support app's send right on si-support-query, in cfg.InstallState
       'SupportQuerySender' -- written by the updater only (the engine is refused every change of it: cfg.TR_InstallState_UpdaterRows),
       read by the heartbeat (si-upd-0827). -Read: one row, Value ('' when none or not the updater's). Default: the upsert (@Value). #>
    param([switch]$Read)
    if ($Read) { return "SELECT CASE WHEN OBJECT_ID(N'cfg.InstallState') IS NULL THEN N'' ELSE ISNULL((SELECT Value FROM cfg.InstallState WHERE Name = N'SupportQuerySender' AND UpdatedBy = N'caj-si-updater'), N'') END AS Value;" }
    @'
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    IF EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'SupportQuerySender')
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'caj-si-updater' WHERE Name = N'SupportQuerySender';
    ELSE
        INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'SupportQuerySender', @Value, NULL, N'caj-si-updater');
END
'@
}

function Get-SISupportQuerySenderRecord {
    <# PURE. #1749 (b): the record of this run's check -> @{ state; level; checkedUtc; sinceUtc } (sinceUtc only while it is
       MISSING: kept from the earlier record when that one was missing too), or $null = NOTHING is written (no-app: Invardia
       named no app -- not SI's to say). -Sender: the converge's Sender; -Previous: the record there (JSON text, '' = none).
       3.1.110 (#1759): NOT KNOWN this run (error / pending / unknown) -- the earlier KNOWN record is kept as it is (unknown never
       overwrites known) and a streak is added: unknownState, unknownLevel, unknownSinceUtc (the first not-known check of the
       streak, kept), unknownCheckedUtc (now). A known state ends the streak (written without it). #>
    param($Sender, [AllowEmptyString()][string]$Previous = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $st = if ($Sender) { [string]$Sender.State } else { '' }
    $lv = if ($Sender) { [string]$Sender.Level } else { '' }
    if (-not $st -or $st -eq 'no-app') { return $null }
    $missing = @('refused')
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $iso = { param($v) if ($v -is [datetime]) { $(if ($v.Kind -eq 'Unspecified') { [datetime]::SpecifyKind($v, 'Utc') } else { $v.ToUniversalTime() }).ToString('yyyy-MM-ddTHH:mm:ssZ', $inv) } else { "$v".Trim() } }
    $now = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', $inv)
    $p = $null; try { if ("$Previous".Trim()) { $p = $Previous | ConvertFrom-Json -ErrorAction Stop } } catch { $p = $null }
    $pv = { param($n) if ($p -and $p.PSObject.Properties[$n] -and $null -ne $p.$n -and "$($p.$n)".Trim()) { $p.$n } else { $null } }
    # #1749 (b) review (MAIL-TRUE-BEFORE-SENT-1 / TRANSIENT-RETRY-1): error (a read that failed), pending (given, not read back
    # yet) and unknown (the step did not reach the check) are NOT KNOWN -- never "missing". 3.1.110 (#1759): kept as a streak so
    # one that never comes back known is said (si-upd-0827 after SenderUnknownHours); the stored known fields stay byte for byte.
    if ($st -in 'unknown', 'error', 'pending') {
        $rec = [ordered]@{}
        if ($p) { foreach ($n in @($p.PSObject.Properties.Name)) { if ($n -notlike 'unknown*') { $rec[$n] = $(if ($p.$n -is [datetime]) { & $iso $p.$n } else { $p.$n }) } } }
        # the level this run used; when this run knew none, the level last known (the streak's, else the record's)
        $ul = if ($lv) { $lv } elseif (& $pv 'unknownLevel') { [string](& $pv 'unknownLevel') } elseif (& $pv 'level') { [string](& $pv 'level') } else { '' }
        $us = if (& $pv 'unknownSinceUtc') { & $iso (& $pv 'unknownSinceUtc') } else { $now }
        $rec.unknownState = $st; $rec.unknownLevel = $ul; $rec.unknownSinceUtc = $us; $rec.unknownCheckedUtc = $now
        return $rec
    }
    if ($st -notin $missing) { return [ordered]@{ state = $st; level = $lv; checkedUtc = $now } }
    # the same record shape as si-upd-0820's (Invoke-SIUpdaterSupportQueryRegisterStep): state, code, sinceUtc, checkedUtc
    $since = $now
    if ($p -and "$($p.state)" -in $missing -and (& $pv 'sinceUtc')) { $since = & $iso $p.sinceUtc }
    [ordered]@{ state = $st; code = 'si-upd-0827'; level = $lv; sinceUtc = $since; checkedUtc = $now }
}

function Test-SISupportQuerySenderUnknownLong {
    <# PURE. 3.1.110 (#1759): does the record's not-known streak raise si-upd-0827? Its level allows a read, and the checks that
       were not known span at least SenderUnknownHours (the third nightly check in a row). -Record: the ordered record or its JSON. #>
    param($Record, [int]$Hours = $script:SISupportQuery.SenderUnknownHours)
    $r = $Record; if ($r -is [string]) { try { $r = $r | ConvertFrom-Json -ErrorAction Stop } catch { return $false } }
    if ($null -eq $r) { return $false }
    if ($r -is [System.Collections.IDictionary]) { $r = [pscustomobject]$r }
    foreach ($n in 'unknownLevel', 'unknownSinceUtc', 'unknownCheckedUtc') { if (-not $r.PSObject.Properties[$n]) { return $false } }
    if ("$($r.unknownLevel)" -notin $script:SISupportQuery.SenderLevels) { return $false }
    $t = { param($v) if ($v -is [datetime]) { $v.ToUniversalTime() } else { try { [datetime]::Parse("$v", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { $null } } }
    $s = & $t $r.unknownSinceUtc; $c = & $t $r.unknownCheckedUtc
    if (-not $s -or -not $c) { return $false }
    ($c - $s).TotalHours -ge $Hours
}

function Get-SISupportQueryTriggerConfig {
    <# PURE. The job's eventTriggerConfig: one execution at a time, the azure-queue rule on si-support-query, as the read identity. #>
    param([Parameter(Mandatory)][string]$StorageAccount, [Parameter(Mandatory)][string]$IdentityId)
    $c = $script:SISupportQuery
    $rule = [ordered]@{ name = $c.Queue; type = 'azure-queue'; metadata = [ordered]@{ queueName = $c.Queue; accountName = $StorageAccount.Trim(); queueLength = '1'; queueLengthStrategy = 'visibleonly' }; identity = $IdentityId.Trim() }
    [ordered]@{ parallelism = 1; replicaCompletionCount = 1; scale = [ordered]@{ minExecutions = 0; maxExecutions = 1; pollingInterval = [int]$c.PollingInterval; rules = @($rule) } }
}

function Get-SISupportQueryJobEnv {
    <# PURE. The job's environment: ONLY how to reach the database and the queue (no install value, no consent, no secret). #>
    param([Parameter(Mandatory)][string]$ClientId, [Parameter(Mandatory)][string]$Server, [Parameter(Mandatory)][string]$Database, [Parameter(Mandatory)][string]$StorageAccount)
    @(
        [ordered]@{ name = 'SI_SQ_CLIENT_ID'; value = $ClientId }
        [ordered]@{ name = 'SI_SQ_SQL_SERVER'; value = $Server }
        [ordered]@{ name = 'SI_SQ_SQL_DATABASE'; value = $Database }
        [ordered]@{ name = 'SI_SQ_STORAGE_ACCOUNT'; value = $StorageAccount }
    )
}

function Test-SISupportQueryImage {
    <# PURE. The job's image must be the release's si-orchestrator image ON THE INSTALL'S REGISTRY (a tag or a digest). #>
    param([AllowEmptyString()][string]$Image, [Parameter(Mandatory)][string]$RegistryServer)
    $rx = '^(?i)' + [regex]::Escape($RegistryServer.Trim().TrimEnd('/')) + '/' + $script:SISupportQuery.Repo + '(:[A-Za-z0-9._-]{1,128}|@sha256:[0-9a-f]{64})$'
    [bool]("$Image" -match $rx)
}

function Get-SISupportQueryJobBody {
    <# PURE. The whole Microsoft.App/jobs resource of caj-si-support-query (one PUT: idempotent, brings any earlier shape to this).
       -WorkloadProfileName: the profile the install's engine jobs run on ('' = none). #>
    param([Parameter(Mandatory)][string]$Location, [Parameter(Mandatory)][string]$EnvironmentId, [Parameter(Mandatory)][string]$Image,
          [Parameter(Mandatory)][string]$RegistryServer, [Parameter(Mandatory)][string]$IdentityId, [Parameter(Mandatory)][string]$StorageAccount,
          [Parameter(Mandatory)][object[]]$Env, [AllowEmptyString()][string]$WorkloadProfileName = '')
    $c = $script:SISupportQuery
    $ua = [ordered]@{}; $ua[$IdentityId] = [ordered]@{}
    $tags = [ordered]@{ product = 'securityinsight' }; $tags[$c.TagName] = $c.TagValue
    $props = [ordered]@{ environmentId = $EnvironmentId }
    if ("$WorkloadProfileName".Trim()) { $props.workloadProfileName = "$WorkloadProfileName".Trim() }
    $props.configuration = [ordered]@{
        triggerType = 'Event'; replicaTimeout = [int]$c.ReplicaTimeout; replicaRetryLimit = 0
        eventTriggerConfig = (Get-SISupportQueryTriggerConfig -StorageAccount $StorageAccount -IdentityId $IdentityId)
        registries = @([ordered]@{ server = $RegistryServer; identity = $IdentityId })
    }
    $props.template = [ordered]@{ containers = @([ordered]@{
        name = $c.Container; image = $Image; command = @('pwsh', '-NoProfile', '-NonInteractive', '-File', $c.Entry)
        resources = [ordered]@{ cpu = $c.Cpu; memory = $c.Memory }; env = @($Env) }) }
    [ordered]@{ location = $Location; tags = $tags; identity = [ordered]@{ type = 'UserAssigned'; userAssignedIdentities = $ua }; properties = $props }
}

function Compare-SISupportQueryJob {
    <#
        PURE. The differences between a job as ARM returns it (-Job) and the job SI writes (-Body), as plain items (empty =
        the same): the environment, the workload profile, SI's tags, the trigger (type, run limit, retry, parallelism,
        executions, polling, the queue rule), the secrets, the identity (the read identity ONLY), the registry (pulled as it),
        the containers (exactly one), the init containers (none), the volumes (none), the container's name, image, command,
        args and EVERY env value (no secret reference). -ImageRepoOnly: the image may differ in its tag / digest (a release
        roll), never in its registry or repository.
        #1639 -TrustLayer (Get-SISupportQueryTrustLayerState: @{ Accept; Unknown; Sha256 }) / -SecretValues (the job's
        listSecrets, name -> @{ value }): the customer CA layer's own entries are no difference while accepted or unknown;
        accepted, its value must have the vault bundle's SHA-256 -- another value (a CA planted here) or one not read back
        is a difference; unknown, the layer is kept as it is (the caller says so in an info line).
    #>
    param($Job, [Parameter(Mandatory)]$Body, [switch]$ImageRepoOnly, $TrustLayer = $null, [hashtable]$SecretValues = @{})
    $accept = [bool]($TrustLayer -and ($TrustLayer.Accept -or $TrustLayer.Unknown))
    $d = New-Object System.Collections.Generic.List[string]
    if (-not $Job) { $d.Add('the job is not there'); return $d.ToArray() }
    $p = { param($o, [string[]]$n) Get-SISupportQueryProp $o $n }
    $s = { param($v) if ($null -eq $v) { '' } else { ([string]$v).Trim() } }
    $want = $Body; $wc = & $p $want @('properties', 'configuration'); $hc = & $p $Job @('properties', 'configuration')
    if ((& $s (& $p $Job @('properties', 'environmentId'))) -ine (& $s (& $p $want @('properties', 'environmentId')))) { $d.Add('it runs in another Container Apps environment') }
    $hw = & $s (& $p $Job @('properties', 'workloadProfileName')); $ww = & $s (& $p $want @('properties', 'workloadProfileName'))
    if ($hw -ine $ww -and -not (-not $ww -and $hw -ieq 'Consumption')) { $d.Add(('its workload profile is {0}, SI writes {1}' -f $(if ($hw) { $hw } else { 'none' }), $(if ($ww) { $ww } else { 'none' }))) }
    # (the marks of its image, invardia-image / invardia-code-version, are written with it -- what the job RUNS is judged below)
    foreach ($k in @(@((& $p $want @('tags')).Keys) | Where-Object { $_ -notin 'invardia-image', 'invardia-code-version' })) { if ((& $s (& $p $Job @('tags', $k))) -cne (& $s (& $p $want @('tags', $k)))) { $d.Add(('its tag {0} is not the value SI writes' -f $k)) } }
    foreach ($k in 'triggerType', 'replicaTimeout', 'replicaRetryLimit') { if ((& $s (& $p $hc @($k))) -ne (& $s (& $p $wc @($k)))) { $d.Add(('{0} is {1}, SI writes {2}' -f $k, (& $s (& $p $hc @($k))), (& $s (& $p $wc @($k))))) } }
    foreach ($k in @(@('parallelism'), @('replicaCompletionCount'), @('scale', 'minExecutions'), @('scale', 'maxExecutions'), @('scale', 'pollingInterval'))) {
        $hv = & $s (& $p $hc (@('eventTriggerConfig') + $k)); $wv = & $s (& $p $wc (@('eventTriggerConfig') + $k))
        if ($hv -ne $wv -and -not ($hv -eq '' -and $wv -eq '0')) { $d.Add(('the trigger''s {0} is {1}, SI writes {2}' -f ($k -join '.'), $hv, $wv)) }
    }
    $hr = @(@(& $p $hc @('eventTriggerConfig', 'scale', 'rules')) | Where-Object { $_ }); $wr = @(& $p $wc @('eventTriggerConfig', 'scale', 'rules'))[0]
    if ($hr.Count -ne 1) { $d.Add(('the trigger has {0} scale rules, SI writes one' -f $hr.Count)) }
    else {
        foreach ($k in @(@('name'), @('type'), @('identity'), @('metadata', 'queueName'), @('metadata', 'accountName'), @('metadata', 'queueLength'), @('metadata', 'queueLengthStrategy'))) {
            $hv = & $s (& $p $hr[0] $k); $wv = & $s (& $p $wr $k)
            if ($hv -ine $wv) { $d.Add(('the queue rule''s {0} is {1}, SI writes {2}' -f ($k -join '.'), $hv, $wv)) }
        }
        if (@(@(& $p $hr[0] @('auth')) | Where-Object { $_ }).Count) { $d.Add('the queue rule carries a secret reference') }
    }
    if (@(@(& $p $hc @('secrets')) | Where-Object { $_ -and -not (Test-SISupportQueryTrustLayerEntry $_ -Kind secret -Accept $accept) }).Count) { $d.Add('the job carries a secret') }
    if ($TrustLayer -and $TrustLayer.Accept -and @(@(& $p $hc @('secrets')) | Where-Object { $_ -and (Test-SISupportQueryTrustLayerEntry $_ -Kind secret -Accept $true) }).Count) {
        $lv = $null; if ($SecretValues -and $SecretValues.ContainsKey('customer-trust-ca')) { $lv = Get-SISupportQueryProp $SecretValues['customer-trust-ca'] @('value') }
        if ($null -eq $lv -or "$lv" -eq '') { $d.Add('the customer CA certificate on the job could not be read back to compare') }
        elseif ((Get-SICustomerTrustValueSha256 -Value ([string]$lv)) -cne [string]$TrustLayer.Sha256) { $d.Add('the customer CA certificate on the job is not the install''s own (its SHA-256 is not that of the vault''s bundle)') }
    }
    $ua = & $p $Job @('identity', 'userAssignedIdentities')
    $keys = @(if ($ua -is [System.Collections.IDictionary]) { $ua.Keys } elseif ($ua) { $ua.PSObject.Properties | ForEach-Object { $_.Name } })
    $wantId = @(@(& $p $want @('identity', 'userAssignedIdentities')).Keys)[0]
    if (@($keys).Count -ne 1 -or [string]@($keys)[0] -ine [string]$wantId) { $d.Add(('its identities are {0}, SI writes the read identity only' -f $(if (@($keys).Count) { @($keys) -join ', ' } else { 'none' }))) }
    if ((& $s (& $p $Job @('identity', 'type'))) -match '(?i)SystemAssigned') { $d.Add('it carries a system-assigned identity') }
    $hreg = @(@(& $p $hc @('registries')) | Where-Object { $_ }); $wreg = @(& $p $wc @('registries'))[0]
    if ($hreg.Count -ne 1 -or (& $s (& $p $hreg[0] @('server'))) -ine (& $s (& $p $wreg @('server'))) -or (& $s (& $p $hreg[0] @('identity'))) -ine (& $s (& $p $wreg @('identity')))) { $d.Add('its registry is not the install''s, pulled as the read identity') }
    $ht = & $p $Job @('properties', 'template'); $wt = & $p $want @('properties', 'template')
    foreach ($x in @(Compare-SISupportQueryContainers -Template $ht -Want $wt -ImageRepoOnly:$ImageRepoOnly -AcceptTrustLayer $accept)) { $d.Add($x) }
    # unrolled on purpose: callers collect it with @( )
    $d.ToArray()
}

function Compare-SISupportQueryContainers {
    <# PURE. A template's containers (a job's or an execution's) against the one SI writes: exactly one container, no init
       container, no volume; its name, image (-ImageRepoOnly: the repository only), command (ALWAYS compared: an empty one
       is a difference -- except -InheritedCommandOk: an EXECUTION's template that omits the command runs the job's own,
       which the caller has found to be the fixed one), no args, every env value. An empty or unreadable template is a
       difference. #>
    param($Template, [Parameter(Mandatory)]$Want, [switch]$ImageRepoOnly, [switch]$InheritedCommandOk, [bool]$AcceptTrustLayer = $false)
    $d = New-Object System.Collections.Generic.List[string]
    $p = { param($o, [string[]]$n) Get-SISupportQueryProp $o $n }
    $s = { param($v) if ($null -eq $v) { '' } else { ([string]$v).Trim() } }
    $hcs = @(@(& $p $Template @('containers')) | Where-Object { $_ }); $wcs = @(& $p $Want @('containers'))[0]
    if (-not $hcs.Count) { $d.Add('its template could not be read (no container)'); return $d.ToArray() }
    if ($hcs.Count -ne 1) { $d.Add(('it has {0} containers, SI writes one' -f $hcs.Count)) }
    $ini = @(@(& $p $Template @('initContainers')) | Where-Object { $_ }); if ($ini.Count) { $d.Add(('it has {0} init container(s), SI writes none' -f $ini.Count)) }
    $vol = @(@(& $p $Template @('volumes')) | Where-Object { $_ -and -not (Test-SISupportQueryTrustLayerEntry $_ -Kind volume -Accept $AcceptTrustLayer) }); if ($vol.Count) { $d.Add(('it has {0} volume(s), SI writes none' -f $vol.Count)) }
    $h0 = $hcs[0]
    # #1639: a mount is only the layer's own (Test-SICustomerTrustLayerMount, exactly), only while the layer is accepted and
    # its volume is there; every other mount is a difference
    $layerVol = $AcceptTrustLayer -and @(@(& $p $Template @('volumes')) | Where-Object { $_ -and (Test-SISupportQueryTrustLayerEntry $_ -Kind volume -Accept $true) }).Count
    $mnt = @(@(& $p $h0 @('volumeMounts')) | Where-Object { $_ -and -not ($layerVol -and (Test-SISupportQueryTrustLayerEntry $_ -Kind mount -Accept $true)) })
    if ($mnt.Count) { $d.Add(('its container mounts {0} volume(s), SI mounts none' -f $mnt.Count)) }
    if ((& $s (& $p $h0 @('name'))) -ne (& $s (& $p $wcs @('name')))) { $d.Add('its container''s name differs') }
    $hi = & $s (& $p $h0 @('image')); $wi = & $s (& $p $wcs @('image'))
    # F2 (live 3.1.98.1): an image-only update writes repository:tag@digest -- the repository is read by the ONE helper (digest
    # first, then the tag; never the registry's port), so the release's own image is never "changed outside SecurityInsight"
    $repo = { param($i) Get-SIImageRepository -Image $i }
    if ($ImageRepoOnly) { if ((& $repo $hi) -ne (& $repo $wi)) { $d.Add(('its image is {0}, not the release''s repository {1}' -f $(if ($hi) { $hi } else { 'none' }), (& $repo $wi))) } }
    elseif ($hi -ne $wi) { $d.Add(('its image is {0}, SI writes {1}' -f $hi, $wi)) }
    $hcmd = @(@(& $p $h0 @('command')) | Where-Object { $null -ne $_ -and "$_" -ne '' })
    if (-not ($InheritedCommandOk -and -not $hcmd.Count) -and (($hcmd -join ' ') -cne (@(& $p $wcs @('command')) -join ' '))) { $d.Add('its command is not the fixed one') }
    if (@(@(& $p $h0 @('args')) | Where-Object { $_ }).Count) { $d.Add('it carries arguments') }
    # IU_IMAGE_DIGEST (SecurityInsight's image writes and Invardia's shared image update keep it): one plain value, exactly the
    # digest of the image this template runs -- then it is no difference; none = a job made before 3.1.96
    $dgs = @(@(& $p $h0 @('env')) | Where-Object { $_ -and [string](& $p $_ @('name')) -ceq 'IU_IMAGE_DIGEST' })
    $dgOk = $dgs.Count -eq 1 -and -not (& $p $dgs[0] @('secretRef')) -and [string](& $p $dgs[0] @('value')) -cmatch '^sha256:[0-9a-f]{64}$' -and $hi.EndsWith('@' + [string](& $p $dgs[0] @('value')), [StringComparison]::Ordinal)
    if ($dgs.Count -and -not $dgOk) { $d.Add('its recorded image digest (IU_IMAGE_DIGEST) is not the digest it runs') }
    $he = @{}; foreach ($e in @(@(& $p $h0 @('env')) | Where-Object { $_ -and [string](& $p $_ @('name')) -cne 'IU_IMAGE_DIGEST' -and -not (Test-SISupportQueryTrustLayerEntry $_ -Kind env -Accept $AcceptTrustLayer) })) { $he[[string](& $p $e @('name'))] = $e }
    $we = @{}; foreach ($e in @(@(& $p $wcs @('env')) | Where-Object { [string](& $p $_ @('name')) -cne 'IU_IMAGE_DIGEST' })) { $we[[string](& $p $e @('name'))] = [string](& $p $e @('value')) }
    foreach ($k in @($we.Keys | Sort-Object)) {
        if (-not $he.ContainsKey($k)) { $d.Add(('the env {0} is missing' -f $k)); continue }
        if (& $p $he[$k] @('secretRef')) { $d.Add(('the env {0} is a secret reference' -f $k)); continue }
        if ((& $s (& $p $he[$k] @('value'))) -cne $we[$k]) { $d.Add(('the env {0} is not the value SI writes' -f $k)) }
    }
    foreach ($k in @($he.Keys | Sort-Object)) { if (-not $we.ContainsKey($k)) { $d.Add(('it carries the env {0}, which SI does not write' -f $k)) } }
    $d.ToArray()
}

function Compare-SISupportQueryExecutions {
    <#
        PURE. EVERY execution since the last check (-Since: the start time of the last execution checked; $null = all listed)
        against the job SI writes (-Body: a start override shows as another image repository, command, env, an extra
        container or an unreadable template). -LastName / -Since: the last execution checked -- when the oldest execution listed
        started AFTER it, executions in between were not listed (a GAP, flagged). Returns @{ Items = @(@{ Name; What });
        Gap (bool); NewestName; NewestUtc }.
        HOW ARM SHOWS AN EXECUTION (Microsoft.App REST reference, "Job Execution - Get" / "Jobs - List Executions" and
        "Jobs - Start", api 2023-05-01 and later): each execution carries properties.template, a JobExecutionTemplate --
        containers[] / initContainers[] of JobExecutionContainer { name, image, command[], args[], env[], resources } --
        every field OPTIONAL in the schema. "Jobs - Start" takes an optional template: what a start sends overrides the
        job's template for that execution. The reference does not say whether a field a start did NOT override is shown
        copied from the job or left out; so an execution whose container OMITS the command counts as "no override" ONLY when
        the job's own command is the fixed one (-JobCommandFixed) -- else it is a difference. To be confirmed live at ring 0
        (internal), with a plain start and with an override.
    #>
    param([object[]]$Executions = @(), [Parameter(Mandatory)]$Body, [AllowNull()]$Since = $null, [AllowEmptyString()][string]$LastName = '',
          [switch]$JobCommandFixed, [bool]$AcceptTrustLayer = $false)
    $out = New-Object System.Collections.Generic.List[object]
    $t = { param($x) $v = [string](Get-SISupportQueryProp $x @('properties', 'startTime')); $d = [datetime]::MinValue; if ([datetime]::TryParse($v, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { $d } else { $null } }
    $all = @($Executions | Where-Object { $_ } | Sort-Object { $(& $t $_) } -Descending)
    $sinceUtc = $null; if ($Since) { $sd = [datetime]::MinValue; if ([datetime]::TryParse([string]$Since, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$sd)) { $sinceUtc = $sd } }
    $gap = $false
    if ($sinceUtc -and $all.Count) {
        $oldest = & $t $all[-1]
        $seen = [bool]@($all | Where-Object { [string](Get-SISupportQueryProp $_ @('name')) -eq $LastName }).Count
        if ($oldest -and $oldest -gt $sinceUtc -and -not $seen) { $gap = $true }
    }
    $wantT = Get-SISupportQueryProp $Body @('properties', 'template')
    foreach ($x in $all) {
        $xt = & $t $x
        $n = [string](Get-SISupportQueryProp $x @('name'))
        if ($sinceUtc -and $xt -and $xt -le $sinceUtc) { continue }
        if ($LastName -and $n -eq $LastName) { continue }
        $why = @(Compare-SISupportQueryContainers -Template (Get-SISupportQueryProp $x @('properties', 'template')) -Want $wantT -ImageRepoOnly -InheritedCommandOk:$JobCommandFixed -AcceptTrustLayer $AcceptTrustLayer)
        if ($why.Count) { $out.Add([pscustomobject]@{ Name = $n; What = ($why -join ', ') }) }
    }
    $newest = if ($all.Count) { $all[0] } else { $null }
    [pscustomobject]@{ Items = $out.ToArray(); Gap = $gap
                       NewestName = $(if ($newest) { [string](Get-SISupportQueryProp $newest @('name')) } elseif ($LastName) { $LastName } else { '' })
                       NewestUtc = $(if ($newest -and (& $t $newest)) { (& $t $newest).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } elseif ($Since) { [string]$Since } else { '' }) }
}

function Set-SISupportQueryIdentity {
    <# The read identity id-si-support-read: read, made when it is not there (ARM PUT), read back until it has its ids.
       Returns @{ Ok; Made; Id; ClientId; PrincipalId; Problem }. NEVER throws. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [Parameter(Mandatory)][string]$Location, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [int]$Tries = 6)
    $c = $script:SISupportQuery
    $path = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{2}?api-version={3}' -f $SubscriptionId, $ResourceGroup, $c.Identity, $c.MiApi
    $no = { param($w) [pscustomobject]@{ Ok = $false; Made = $false; Id = ''; ClientId = ''; PrincipalId = ''; Problem = $w } }
    try {
        $made = $false
        $mi = & $Arm 'GET' $path $null
        if (-not $mi) {
            $tags = [ordered]@{ product = 'securityinsight' }; $tags[$c.TagName] = $c.TagValue
            $mi = & $Arm 'PUT' $path ([ordered]@{ location = $Location; tags = $tags })
            $made = $true
        }
        for ($i = 0; $i -lt $Tries -and $mi -and -not ([string](Get-SISupportQueryProp $mi @('properties', 'clientId')) -and [string](Get-SISupportQueryProp $mi @('properties', 'principalId'))); $i++) {
            & $Sleep 5; $mi = & $Arm 'GET' $path $null
        }
        $cid = [string](Get-SISupportQueryProp $mi @('properties', 'clientId')); $pid_ = [string](Get-SISupportQueryProp $mi @('properties', 'principalId'))
        if (-not $cid -or -not $pid_) { return (& $no ('the identity {0} has no client / principal id yet' -f $c.Identity)) }
        [pscustomobject]@{ Ok = $true; Made = $made; Id = [string](Get-SISupportQueryProp $mi @('id')); ClientId = $cid; PrincipalId = $pid_; Problem = '' }
    } catch { & $no ('the identity {0} could not be made or read ({1})' -f $c.Identity, $(if ("$($_.Exception.Message)" -match 'HTTP (\d{3})') { 'HTTP ' + $Matches[1] } else { 'an unexpected error ({0})' -f $_.Exception.GetType().Name })) }
}

function Register-SISupportQueryIdentity {
    <#
        3.1.99 (framework PRIVATE-SUPPORT-READ-1, SUPPORT-QUERY): the read identity id-si-support-read REGISTERED at Invardia, at
        SETUP and at every UPDATE, right after Set-SISupportQueryIdentity read it back -- Invardia takes the support-query
        job's results only from the object id registered for the install:
            PUT <base>/api/support/securityinsight/query-identity
                headers x-invardia-install-key: <the install key>, x-invardia-install-id: <the install's lasting id>
                body    { "objectId": "<the identity's object (principal) id>" }   -- nothing else (an extra key is refused 422)
            -> 200 { registered, replaced } · 401 key · 403 otherProduct · 404 product · 422 invalid
        Read back by the answer: only 200 with registered = true counts. A refusal or no answer is one warning line (si-upd-0820:
        until the install is registered, its ids are not recorded and support cannot open a session) and the step goes on;
        the next update registers it again. No install key (a Community install not connected to Invardia) = nothing sent.
        The key is NEVER said: a line names only the HTTP status. -BaseUrl: only https://invardia.com is taken (exact match),
        anything else is ignored. -Http { param([string]$Method, [string]$Uri, [hashtable]$Headers, [string]$Body) } ->
        @{ Status = <int>; Body = <the parsed answer or $null> } (a test seam). Returns @{ Ok; Sent; Registered; Replaced;
        Status; Warn; Line }. NEVER throws.
    #>
    param([AllowEmptyString()][string]$ObjectId = '', [AllowEmptyString()][string]$InstallKey = '', [AllowEmptyString()][string]$InstallId = '',
          [AllowEmptyString()][string]$BaseUrl = '', [scriptblock]$Http)
    $guid = '^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$'
    $code = 'si-upd-0820'
    $out = { param($ok, $sent, $st, $warn, $line, $rep = $false) [pscustomobject]@{ Ok = $ok; Sent = $sent; Registered = [bool]$ok; Replaced = [bool]$rep; Status = $st; Warn = $warn; Line = $line } }
    $later = '-- the next update registers it again ({0})' -f $code
    $oid = "$ObjectId".Trim().ToLowerInvariant(); $key = "$InstallKey".Trim(); $iid = "$InstallId".Trim().ToLowerInvariant()
    if (-not $key) { return (& $out $false $false 0 $false 'support query: the read identity is not registered at Invardia: this install has no Invardia install key (not connected) -- nothing was sent') }
    if ($oid -notmatch $guid) { return (& $out $false $false 0 $true ('support query: the read identity is not registered at Invardia: its object id is not known yet {0}' -f $later)) }
    if ($iid -notmatch $guid) { return (& $out $false $false 0 $true ('support query: the read identity is not registered at Invardia: the install''s lasting id (SI-InstallId) could not be read {0}' -f $later)) }
    $cand = "$BaseUrl".Trim().TrimEnd('/')
    $base = if ($cand -and @('https://invardia.com') -ccontains $cand) { $cand } else { 'https://invardia.com' }
    $uri = $base + '/api/support/securityinsight/query-identity'
    $headers = @{ 'x-invardia-install-key' = $key; 'x-invardia-install-id' = $iid }
    $body = ([ordered]@{ objectId = $oid } | ConvertTo-Json -Compress)
    if (-not $Http) {
        # the shared REST seam (engine/_shared/SI-AzRest.ps1 Invoke-SIRestMethod; the raw-call ratchet): it throws on HTTP >= 400,
        # so a refusal's status is read from the exception -- never its text, which is not said
        $Http = {
            param([string]$Method, [string]$Uri, [hashtable]$Headers, [string]$Body)
            if (-not (Get-Command -Name Invoke-SIRestMethod -ErrorAction SilentlyContinue)) { return @{ Status = 0; Body = $null } }
            try {
                $p = Invoke-SIRestMethod -Method $Method -Uri $Uri -Headers $Headers -Body $Body -ContentType 'application/json' -TimeoutSec 20
                @{ Status = 200; Body = $p }
            } catch {
                $st = 0
                try { if ($_.Exception.Response -and $_.Exception.Response.StatusCode) { $st = [int]$_.Exception.Response.StatusCode } } catch { $st = 0 }
                if (-not $st -and "$($_.Exception.Message)" -match 'HTTP Status: (\d{3})|HTTP (\d{3})') { $st = [int]$(if ($Matches[1]) { $Matches[1] } else { $Matches[2] }) }
                @{ Status = $st; Body = $null }
            }
        }
    }
    $ans = $null
    try { $ans = & $Http 'PUT' $uri $headers $body } catch { $ans = $null }
    $st = 0; try { $st = [int]$ans.Status } catch { $st = 0 }
    $b = $null; try { $b = $ans.Body } catch { $b = $null }
    $prop = { param($o, $n) if ($null -eq $o) { $null } elseif ($o -is [System.Collections.IDictionary]) { if ($o.Contains($n)) { $o[$n] } else { $null } } elseif ($o.PSObject.Properties[$n]) { $o.$n } else { $null } }
    if ($st -eq 200 -and (& $prop $b 'registered') -eq $true) {
        $rep = [bool]((& $prop $b 'replaced') -eq $true)
        return (& $out $true $true 200 $false ('support query: the read identity is registered at Invardia{0}' -f $(if ($rep) { ' (it replaced the earlier one of this install)' } else { '' })) $rep)
    }
    $why = switch ($st) {
        0       { 'Invardia did not answer' }
        200     { 'Invardia''s answer did not say registered' }
        401     { 'Invardia refused the install key (HTTP 401)' }
        403     { 'Invardia says the install key is another product''s (HTTP 403)' }
        404     { 'Invardia does not know the product (HTTP 404)' }
        422     { 'Invardia refused the request as invalid (HTTP 422)' }
        default { 'Invardia answered HTTP {0}' -f $st }
    }
    & $out $false $true $st $true ('support query: the read identity is not registered at Invardia: {0} {1}' -f $why, $later)
}

function Find-SISupportQueryRegistry {
    <# The install's registry by its login server, across the SUBSCRIPTION (the same way the updater finds its own,
       Get-SIUpdaterRegistry): the ARM resource, or $null. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$LoginServer)
    $page = & $Arm 'GET' ('/subscriptions/{0}/providers/Microsoft.ContainerRegistry/registries?api-version={1}' -f $SubscriptionId, $script:SISupportQuery.AcrApi) $null
    @(@(Get-SISupportQueryProp $page @('value')) | Where-Object { $_ -and [string](Get-SISupportQueryProp $_ @('properties', 'loginServer')) -ieq $LoginServer.Trim() })[0]
}

function Get-SISupportQueryAzureReason {
    <#
        PURE. 3.1.123: what Azure said when it refused the WRITE of the job: "HTTP <code>: <Azure's error code>: <its message>", or ''
        when -Text is no HTTP answer. Only Azure's own error is used, never a raw body (an answer that is not Azure's error gives the
        status alone). A URL query, a value after token / key / secret / password / sig, a resource path (its name stays), an id, a
        sign-in token and a long opaque text are taken out; the whole reason is at most 300 characters.
    #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $m = [regex]::Match(("$Text" -replace '\s+', ' '), '\bHTTP (\d{3})\b(?:: ?(.*))?$')
    if (-not $m.Success) { return '' }
    $http = 'HTTP ' + $m.Groups[1].Value
    $e = [regex]::Match($m.Groups[2].Value.Trim(), '^([A-Za-z][A-Za-z0-9_.]{2,79})(?:: ?(.*))?$')
    if (-not $e.Success) { return $http }
    $code = $e.Groups[1].Value; $t = $e.Groups[2].Value.Trim()
    $t = $t -replace '(https?://[^\s?"'']+)\?[^\s"'']*', '$1'
    $t = $t -replace '(?i)\b(bearer\s+|(?:[a-z_\-]*(?:token|key|secret|password|signature)|sig)["'']?\s*[=:]\s*["'']?)[^\s"'',;&]+', '$1(hidden)'
    $t = $t -replace '\beyJ[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]*)*', '(hidden)'
    $t = $t -replace '(?i)/?\b(?:subscriptions|resourceGroups|providers)/(?:[^\s"'',;/]+/)*([^\s"'',;/]+)', '$1'
    $t = $t -replace '(?i)(sha256:[0-9a-f]{12})[0-9a-f]+', '$1...'
    $t = $t -replace '[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}|\b[0-9a-fA-F]{32}\b', '(id)'
    $t = $t -replace '[A-Za-z0-9+/=_\-]{40,}', '(hidden)'
    $o = if ($t.Trim()) { '{0}: {1}: {2}' -f $http, $code, $t.Trim() } else { '{0}: {1}' -f $http, $code }
    if ($o.Length -gt 300) { $o.Substring(0, 297) + '...' } else { $o }
}

function Invoke-SISupportQueryConverge {
    <#
        THE CONVERGE (see the header). -Image: the RELEASE'S OWN si-orchestrator image (never another job's), on -RegistryServer.
        -Level: the support level (this run's Invardia answer first); -InvardiaSupportAppId: the Support app id Invardia named in
        its own answer this run (the pin, for a GRANT); -SupportPrincipalId: that app's service principal here; -RecordedSupportAppId /
        -RecordedSupportPrincipalId: the app recorded at the install and its principal (a REMOVAL at level none takes SI's
        stable-named Sender assignment of both, without the pin). -LastExecutionName / -LastExecutionUtc: the last execution the
        previous check compared (from the drift record). -SkipJob: the job is compared (read only) but not written (its image is
        not in the registry yet). -ExpectJob: SI made the job before (a drift record exists) -- a job not there is a
        difference (removed outside SecurityInsight). Returns @{ State (ok | partial | failed); Identity; Drift = @(items); Compared (the job and its
        executions were read and compared this run); LastExecutionName; LastExecutionUtc; Lines = @(@{ Level; Text }) }.
        NEVER throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [Parameter(Mandatory)][string]$Location, [Parameter(Mandatory)][string]$EnvironmentId, [Parameter(Mandatory)][string]$Image,
          [Parameter(Mandatory)][string]$RegistryServer, [AllowEmptyString()][string]$StorageAccount = '',
          [Parameter(Mandatory)][string]$Server, [Parameter(Mandatory)][string]$Database,
          [AllowEmptyString()][string]$Level = '', [AllowEmptyString()][string]$SupportPrincipalId = '', [bool]$SupportPrincipalUnread = $false,
          [AllowEmptyString()][string]$InvardiaSupportAppId = '', [AllowEmptyString()][string]$RecordedSupportAppId = '',
          [AllowEmptyString()][string]$RecordedSupportPrincipalId = '', [AllowEmptyString()][string]$WorkloadProfileName = '',
          [AllowEmptyString()][string]$LastExecutionName = '', [AllowEmptyString()][string]$LastExecutionUtc = '',
          [switch]$ExpectJob,
          [switch]$SkipJob, [int]$Tries = 12, [int]$WaitSeconds = 10, [scriptblock]$Sleep,
          # #1639: the customer CA layer's state as Azure says it this run (Get-SISupportQueryTrustLayerState; $null = not known)
          $TrustLayer = $null,
          # 3.1.94: the version -Image was built from (its mark on the job), and { param($Resource, $LoginServer, $Repo, $CodeVersion) }
          # -> @{ Ok; Known; Image; Why }: is the image the job runs one Invardia's shared image update put there for that version?
          [AllowEmptyString()][string]$CodeVersion = '', [scriptblock]$SharedImage)
    if ($null -eq $TrustLayer) { $TrustLayer = @{ Accept = $false; Unknown = $true; Sha256 = '' } }
    $tlAccept = [bool]($TrustLayer.Accept -or $TrustLayer.Unknown)
    # what is said about an error: its HTTP status only, else its type -- never its text or a body (Invardia 2026-12-11)
    # (SI's own messages -- 'the ...', no HTTP answer in them -- are said as they are; the refused WRITE of the job carries Azure's own
    # error, cleaned: Get-SISupportQueryAzureReason)
    $safe = { param($er) $em = "$($er.Exception.Message)"; if ($em -match 'HTTP (\d{3})|\b(4\d\d|5\d\d)\b') { 'HTTP ' + $(if ($Matches[1]) { $Matches[1] } else { $Matches[2] }) } elseif ($em -cmatch '^the [a-z]' -and $em.Length -le 300 -and $em -notmatch '(?i)response|body|value') { ($em -replace '\s+', ' ').Trim() } else { 'an unexpected error ({0})' -f $er.Exception.GetType().Name } }
    $c = $script:SISupportQuery
    if (-not $Sleep) { $Sleep = { param($s) if ($s -gt 0) { Start-Sleep -Seconds $s } } }
    $lines = New-Object System.Collections.Generic.List[object]
    $drift = New-Object System.Collections.Generic.List[string]
    $say = { param($lv, $t) $lines.Add([pscustomobject]@{ Level = $lv; Text = $t }) }
    $res = [ordered]@{ Identity = $null; Soft = $false; Compared = $false; LastName = $LastExecutionName; LastUtc = $LastExecutionUtc; Sender = 'unknown' }
    # Sender (#1749 b): the Support app's send right on the queue this run -- present | granted | pending | refused | error |
    # no-principal | app-mismatch | no-app | not-wanted (level none) | unknown (level not known, or not reached this run); Level: the level used
    $done = { param($st) [pscustomobject]@{ State = $st; Identity = $res.Identity; Drift = $drift.ToArray(); Compared = [bool]$res.Compared; LastExecutionName = [string]$res.LastName; LastExecutionUtc = [string]$res.LastUtc; Lines = $lines.ToArray()
                                            Sender = [pscustomobject]@{ State = [string]$res.Sender; Level = "$Level".Trim().ToLowerInvariant() } } }
    $fail = { param($why) & $say 'warn' ('support query: {0} -- the next update tries again' -f $why); & $done 'failed' }
    $rg = '/subscriptions/{0}/resourceGroups/{1}' -f $SubscriptionId, $ResourceGroup
    $readBack = { param($path) for ($i = 1; $i -le [Math]::Max(1, $Tries); $i++) { $x = $null; try { $x = & $Arm 'GET' $path $null } catch { $x = $null }; if ($x) { return $x }; if ($i -lt $Tries) { & $Sleep $WaitSeconds } }; $null }
    # one role assignment at its stable name: PUT when missing (an equal one under another name counts), read back. A refusal
    # (the updater's condition does not cover it yet) is SOFT: one clear line, the rest goes on.
    $ensureRole = {
        param([string]$scope, [string]$principal, [string]$roleId, [string]$what)
        # #1749 (b) review: "refused" only after the assignments were READ (the answer: not there) and the grant was then refused;
        # a read that failed (a transient 5xx, or a 403 on the read itself) is "error" -- not known, never "missing"
        # $res.NotHeld: the assignments were read, the principal does not hold the role here or above, and it was not given
        $listed = $false; $res.NotHeld = $false; $wide = $false
        try {
            $name = Get-SISupportQueryAssignmentName -Scope $scope -PrincipalId $principal -RoleId $roleId
            $aPath = '{0}/providers/Microsoft.Authorization/roleAssignments/{1}?api-version={2}' -f $scope, $name, $c.AuthApi
            $list = & $Arm 'GET' ('{0}/providers/Microsoft.Authorization/roleAssignments?api-version={1}&$filter={2}' -f $scope, $c.AuthApi, [uri]::EscapeDataString("principalId eq '$principal'")) $null
            $listed = $true
            $have = @(@(Get-SISupportQueryProp $list @('value')) | Where-Object { $_ -and ([string](Get-SISupportQueryProp $_ @('properties', 'roleDefinitionId'))).ToLowerInvariant().EndsWith('/' + $roleId) -and ([string](Get-SISupportQueryProp $_ @('properties', 'scope'))).TrimEnd('/') -ieq $scope.TrimEnd('/') })
            if ($have.Count) { return 'present' }
            # held at a wider scope (the resource group, the subscription): not the approved row, but the role is there
            $wide = [bool]@(@(Get-SISupportQueryProp $list @('value')) | Where-Object { $_ -and ([string](Get-SISupportQueryProp $_ @('properties', 'roleDefinitionId'))).ToLowerInvariant().EndsWith('/' + $roleId) -and ([string](Get-SISupportQueryProp $_ @('properties', 'scope'))) -and ($scope.TrimEnd('/') + '/').StartsWith((([string](Get-SISupportQueryProp $_ @('properties', 'scope'))).TrimEnd('/') + '/'), [StringComparison]::OrdinalIgnoreCase) }).Count
            $res.NotHeld = -not $wide
            $roleDef = '/subscriptions/{0}/providers/Microsoft.Authorization/roleDefinitions/{1}' -f $SubscriptionId, $roleId
            try { $null = & $Arm 'PUT' $aPath ([ordered]@{ properties = [ordered]@{ roleDefinitionId = $roleDef; principalId = $principal; principalType = 'ServicePrincipal' } }) }
            catch { if ("$($_.Exception.Message)" -match 'RoleAssignmentExists') { $res.NotHeld = $false; return 'present' }; throw }
            $res.NotHeld = $false
            if (-not (& $readBack $aPath)) { & $say 'warn' ('support query: {0} was given but does not read back yet -- the next update checks again' -f $what); $res.Soft = $true; return 'pending' }
            & $say 'info' ('support query: {0}, read back' -f $what)
            'granted'
        } catch {
            $res.Soft = $true
            $m = "$($_.Exception.Message)" -replace '\s+', ' '
            if ($listed -and $m -match '(?i)AuthorizationFailed|403|does not have authorization|condition') {
                & $say 'warn' ('support query: {0} -- NOT given: the updater''s role-assignment condition does not cover it yet (Invardia gives that once through the Support app with this release). {1}' -f $what, $(if ($wide) { 'The role is held at a wider scope, so it works meanwhile.' } elseif ($roleId -eq $c.Roles.AcrPull) { 'The job is not written until then: it could not fetch its image.' } elseif ($roleId -eq $c.Roles.Sender) { 'Until then the Support app can send no request.' } else { 'Until then no request is answered.' }))
                return 'refused'
            }
            & $say 'warn' ('support query: {0} -- NOT given ({1}); the next update tries again' -f $what, (& $safe $_))
            'error'
        }
    }
    # the Sender assignment SI made for one principal: removed (only that stable name, only on the queue), read back
    $removeSender = {
        param([string]$qScope, [string]$sp)
        $aPath = '{0}/providers/Microsoft.Authorization/roleAssignments/{1}?api-version={2}' -f $qScope, (Get-SISupportQueryAssignmentName -Scope $qScope -PrincipalId $sp -RoleId $c.Roles.Sender), $c.AuthApi
        try {
            $a = & $Arm 'GET' $aPath $null
            if (-not ($a -and [string](Get-SISupportQueryProp $a @('properties', 'principalId')) -ieq $sp -and
                ([string](Get-SISupportQueryProp $a @('properties', 'roleDefinitionId'))).ToLowerInvariant().EndsWith('/' + $c.Roles.Sender) -and
                ([string](Get-SISupportQueryProp $a @('properties', 'scope'))).TrimEnd('/') -ieq $qScope)) { return }
            try { $null = & $Arm 'DELETE' $aPath $null }
            catch { $res.Soft = $true; & $say 'warn' ('support query: support level none -- the Sender right SI gave {0} on the queue {1} could not be removed ({2}): the updater''s condition does not cover it yet; Invardia gives that once through the Support app' -f $sp, $c.Queue, (& $safe $_)); return }
            $gone = $false
            for ($i = 1; $i -le [Math]::Max(1, $Tries); $i++) { $x = $null; try { $x = & $Arm 'GET' $aPath $null } catch { $x = 'unknown' }; if (-not $x) { $gone = $true; break }; if ($i -lt $Tries) { & $Sleep $WaitSeconds } }
            if ($gone) { & $say 'info' ('support query: support level none -- the "Storage Queue Data Message Sender" SI gave {0} on the queue {1} was removed, and read back' -f $sp, $c.Queue) }
            else { $res.Soft = $true; & $say 'warn' ('support query: the Sender right of {0} on the queue {1} was removed but still reads back -- the next update checks again' -f $sp, $c.Queue) }
        } catch { $res.Soft = $true; & $say 'warn' ('support query: the Sender right of {0} on the queue {1} was not checked ({2}) -- the next update tries again' -f $sp, $c.Queue, (& $safe $_)) }
    }
    try {
        if (-not $StorageAccount.Trim()) { return (& $fail 'the install names no storage account') }
        # N2: SI_SQ_SQL_SERVER is the INSTALL'S OWN server (-Server, the updater's own database connection): an Azure SQL host,
        # written into the job and compared on every run (another value there is a difference)
        if ("$Server".Trim() -notmatch '^[a-z0-9][a-z0-9-]{0,62}\.database\.(windows\.net|usgovcloudapi\.net|chinacloudapi\.cn)$') { return (& $fail ('the install''s database server {0} is not an Azure SQL server name -- the job is not written' -f $Server)) }
        if (-not (Test-SISupportQueryImage -Image $Image -RegistryServer $RegistryServer)) { return (& $fail ('the image {0} is not the release''s {1} image on the install''s registry {2} -- the job is not written' -f $Image, $c.Repo, $RegistryServer)) }
        # ---- 1. the identity ----
        $mi = Set-SISupportQueryIdentity -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Location $Location -Sleep $Sleep
        if (-not $mi.Ok) { return (& $fail $mi.Problem) }
        $res.Identity = $mi
        if ($mi.Made) { & $say 'info' ('support query: the read identity {0} was made, and read back' -f $c.Identity) }

        # ---- 2. the queue ----
        $qPath = '{0}/providers/Microsoft.Storage/storageAccounts/{1}/queueServices/default/queues/{2}?api-version={3}' -f $rg, $StorageAccount.Trim(), $c.Queue, $c.StorageApi
        $q = & $Arm 'GET' $qPath $null
        if (-not $q) {
            $null = & $Arm 'PUT' $qPath ([ordered]@{ properties = [ordered]@{} })
            if (-not (& $readBack $qPath)) { return (& $fail ('the queue {0} was made but does not read back yet' -f $c.Queue)) }
            & $say 'info' ('support query: the queue {0} was made in {1}, and read back' -f $c.Queue, $StorageAccount)
        }
        $qScope = Get-SISupportQueryQueueScope -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -StorageAccount $StorageAccount

        # ---- 3. the read identity's three rights (soft: a refusal is a line; without AcrPull the job is not
        #      written -- 3.1.123: it could not fetch its image, and Azure refuses such a job) ----
        $noPull = $false
        $reg = Find-SISupportQueryRegistry -Arm $Arm -SubscriptionId $SubscriptionId -LoginServer $RegistryServer
        if (-not $reg) { & $say 'warn' ('support query: the registry {0} was not found in the subscription -- the read identity''s AcrPull is not given' -f $RegistryServer); $res.Soft = $true }
        else { $null = & $ensureRole ([string](Get-SISupportQueryProp $reg @('id'))) $mi.PrincipalId $c.Roles.AcrPull ('the read identity {0} holds "AcrPull" on the registry {1}' -f $c.Identity, $RegistryServer); $noPull = [bool]$res.NotHeld }
        if ($noPull) { $SkipJob = $true }
        $null = & $ensureRole $qScope $mi.PrincipalId $c.Roles.Processor ('the read identity {0} holds "Storage Queue Data Message Processor" on the queue {1} only' -f $c.Identity, $c.Queue)
        $null = & $ensureRole $qScope $mi.PrincipalId $c.Roles.Reader ('the read identity {0} holds "Storage Queue Data Reader" on the queue {1} only' -f $c.Identity, $c.Queue)

        # ---- 4. the Support app's Sender right ----
        $lv = "$Level".Trim().ToLowerInvariant()
        $known = "$InvardiaSupportAppId".Trim().ToLowerInvariant(); $rec = "$RecordedSupportAppId".Trim().ToLowerInvariant()
        $sp = "$SupportPrincipalId".Trim().ToLowerInvariant(); $recSp = "$RecordedSupportPrincipalId".Trim().ToLowerInvariant()
        # #1749 (b) (framework PRIVATE-SUPPORT-READ-1 v5 point 1): the outcome is REPORTED (the result's Sender; the updater records
        # it and the heartbeat raises si-upd-0827) -- from the same reads, no extra call, no new grant
        if ($lv -eq 'none') {
            # REMOVAL never needs the pin: SI's own stable-named assignment of the known app AND of the recorded app
            foreach ($x in @(@($sp, $recSp) | Where-Object { $_ } | Select-Object -Unique)) { & $removeSender $qScope $x }
            $res.Sender = 'not-wanted'
        } elseif ($lv -in $c.SenderLevels) {
            # a GRANT is pinned to the app Invardia names this run
            if (-not $known) { & $say 'info' 'support query: Invardia named no Support app in its answer this run -- no right is given on the queue'; $res.Sender = 'no-app' }
            elseif ($rec -and $rec -ne $known) { & $say 'warn' ('support query: the Support app recorded at this install ({0}) is not the one Invardia names ({1}) -- NO right is given on the queue; Invardia support checks the recorded app' -f $rec, $known); $res.Soft = $true; $res.Sender = 'app-mismatch' }
            elseif (-not $sp -and $SupportPrincipalUnread) { & $say 'warn' ('support query: whether Invardia''s Support app {0} is in this tenant could not be read (the updater needs Microsoft Graph Application.Read.All) -- nothing is given this run; the next update tries again' -f $known); $res.Sender = 'unknown' }
            elseif (-not $sp) { & $say 'info' ('support query: Invardia''s Support app {0} is not in this tenant yet (it comes when support access is approved in the Invardia portal) -- nothing is given' -f $known); $res.Sender = 'no-principal' }
            else { $res.Sender = [string](& $ensureRole $qScope $sp $c.Roles.Sender ('the Invardia Support app holds "Storage Queue Data Message Sender" on the queue {0} only (support level {1})' -f $c.Queue, $lv)) }
        }

        # ---- 5. the job: compare what is there and every execution since the last check (READ ONLY, also when the job is not
        #      written this run), then write it, then read it ALL back ----
        $jPath = '{0}/providers/Microsoft.App/jobs/{1}?api-version={2}' -f $rg, $c.Job, $c.JobsApi
        $envList = Get-SISupportQueryJobEnv -ClientId $mi.ClientId -Server $Server -Database $Database -StorageAccount $StorageAccount.Trim()
        $body = Get-SISupportQueryJobBody -Location $Location -EnvironmentId $EnvironmentId -Image $Image -RegistryServer $RegistryServer -IdentityId $mi.Id -StorageAccount $StorageAccount.Trim() -Env $envList -WorkloadProfileName $WorkloadProfileName
        $existing = $null; $jobRead = $false
        try { $existing = & $Arm 'GET' $jPath $null; $jobRead = $true } catch { & $say 'info' ('support query: the job could not be read ({0}) -- not compared this run' -f (& $safe $_)) }
        # 3.1.94: the job runs THIS release on the newer Microsoft base the shared image update put in (the install's registry says
        # so): that image is the one it is written with -- never the release's first one again. Could not be asked = the job is
        # compared, and not written over this run.
        if ($existing -and $SharedImage -and "$CodeVersion".Trim()) {
            $sw = $null; try { $sw = & $SharedImage $existing $RegistryServer.Trim().ToLowerInvariant() $c.Repo "$CodeVersion".Trim() } catch { $sw = $null }
            if ($sw -and $sw.Ok -and [string]$sw.Image -cne $Image) {
                $Image = [string]$sw.Image; $SkipJob = $noPull
                $body = Get-SISupportQueryJobBody -Location $Location -EnvironmentId $EnvironmentId -Image $Image -RegistryServer $RegistryServer -IdentityId $mi.Id -StorageAccount $StorageAccount.Trim() -Env $envList -WorkloadProfileName $WorkloadProfileName
                & $say 'info' ('support query: {0} runs {1} on the newer Microsoft base the security image update put in -- kept' -f $c.Job, "$CodeVersion".Trim())
            } elseif ($sw -and -not $sw.Known) { $SkipJob = $true; & $say 'info' ('support query: the image {0} runs could not be checked ({1}) -- the job is not written this run' -f $c.Job, $sw.Why) }
        }
        if (Get-Command -Name Set-SIBodyImageMarks -ErrorAction SilentlyContinue) { Set-SIBodyImageMarks -Body $body -CodeVersion $CodeVersion }
        # #1639: the layer's value read back (listSecrets -- never printed, compared by SHA-256 only) when the job carries it
        $sqVals = @{}
        if ($existing -and @(@(Get-SISupportQueryProp $existing @('properties', 'configuration', 'secrets')) | Where-Object { $_ -and [string](Get-SISupportQueryProp $_ @('name')) -ceq 'customer-trust-ca' }).Count) {
            try { $ls = & $Arm 'POST' ('{0}/providers/Microsoft.App/jobs/{1}/listSecrets?api-version={2}' -f $rg, $c.Job, $c.JobsApi) $null; foreach ($v in @(Get-SISupportQueryProp $ls @('value'))) { if ($v) { $sqVals[[string](Get-SISupportQueryProp $v @('name'))] = $v } } }
            catch { $sqVals = $null }
        }
        # S1: the layer on the job with its value not read back this run = its state is not known: kept, never a difference
        $sqHasLayer = $existing -and @(@(Get-SISupportQueryProp $existing @('properties', 'configuration', 'secrets')) | Where-Object { $_ -and (Test-SISupportQueryTrustLayerEntry $_ -Kind secret -Accept $true) }).Count
        $sqUnread = $sqHasLayer -and ($null -eq $sqVals -or -not $sqVals.ContainsKey('customer-trust-ca') -or -not [string](Get-SISupportQueryProp $sqVals['customer-trust-ca'] @('value')))
        if ($null -eq $sqVals) { $sqVals = @{} }
        if ($sqUnread -and $TrustLayer.Accept) { $TrustLayer = @{ Accept = $false; Unknown = $true; Sha256 = '' } }
        if ($sqHasLayer -and $TrustLayer.Unknown) { & $say 'info' 'support query: the customer CA layer''s state is not known this run -- the layer on the job is kept as it is' }
        if ($existing) {
            foreach ($x in @(Compare-SISupportQueryJob -Job $existing -Body $body -ImageRepoOnly -TrustLayer $TrustLayer -SecretValues $sqVals)) { $drift.Add(('the job: {0}' -f $x)) }
            try {
                # EVERY page of the list (its nextLink, on ARM's own host only), at most $c.ExecutionPages pages
                $exs = New-Object System.Collections.Generic.List[object]
                $next = '{0}/providers/Microsoft.App/jobs/{1}/executions?api-version={2}' -f $rg, $c.Job, $c.JobsApi; $pages = 0
                while ($next -and $pages -lt [int]$c.ExecutionPages) {
                    $pages++
                    $ex = & $Arm 'GET' $next $null
                    foreach ($v in @(@(Get-SISupportQueryProp $ex @('value')) | Where-Object { $_ })) { $exs.Add($v) }
                    $nl = [string](Get-SISupportQueryProp $ex @('nextLink'))
                    $next = ''
                    if ($nl) {
                        $rel = $nl -replace '^https://management\.(azure\.com|usgovcloudapi\.net|chinacloudapi\.cn)(:\d+)?(?=/)', ''
                        if ($rel -match '^/subscriptions/') { $next = $rel } else { throw ('the executions list points its next page off ARM ({0}): its next part is at another address' -f ($nl -replace '\?.*$', '')) }
                    }
                }
                $jobCmd = @(Get-SISupportQueryProp (@(Get-SISupportQueryProp $existing @('properties', 'template', 'containers')) | Where-Object { $_ } | Select-Object -First 1) @('command')) -join ' '
                $fixedCmd = @(Get-SISupportQueryProp (@(Get-SISupportQueryProp $body @('properties', 'template', 'containers'))[0]) @('command')) -join ' '
                $ce = Compare-SISupportQueryExecutions -Executions $exs.ToArray() -Body $body -Since $(if ($LastExecutionUtc) { $LastExecutionUtc } else { $null }) -LastName $LastExecutionName -JobCommandFixed:($jobCmd -ceq $fixedCmd) -AcceptTrustLayer $tlAccept
                foreach ($x in @($ce.Items)) { $drift.Add(('the execution {0}: {1}' -f $x.Name, $x.What)) }
                if ($ce.Gap) { $drift.Add(('executions between the last check ({0}, {1}) and the oldest one listed were not listed -- they could not be compared' -f $LastExecutionName, $LastExecutionUtc)) }
                if ($next) { $drift.Add(('the executions list has more than {0} pages -- the ones after them could not be compared' -f $c.ExecutionPages)) }
                $res.LastName = $ce.NewestName; $res.LastUtc = $ce.NewestUtc
                $res.Compared = $jobRead
            } catch { & $say 'info' ('support query: the job''s executions could not be read ({0}) -- not compared this run' -f (& $safe $_)) }
            foreach ($x in $drift) { & $say 'warn' ('support query: {0} differs from what SecurityInsight writes -- changed by another principal (a jobs/write right such as the engine identity''s){1}' -f $x, $(if ($SkipJob) { '' } else { '; written back now' })) }
        } elseif ($jobRead -and $ExpectJob) {
            # SI made it before (a drift record exists) and it is not there: removed outside SecurityInsight
            $drift.Add('the job: it was removed outside SecurityInsight')
            $res.Compared = $true
            & $say 'warn' ('support query: {0} was removed outside SecurityInsight (a jobs/write right such as the engine identity''s){1}' -f $c.Job, $(if ($SkipJob) { '' } else { ' -- made again now' }))
        }
        if ($noPull) { & $say 'warn' ('support query: {0} is not written this run: its identity {1} does not hold "AcrPull" on the registry {2}, so it could not fetch its image -- the next update tries again' -f $c.Job, $c.Identity, $RegistryServer); return (& $done 'partial') }
        if ($SkipJob) { & $say 'info' ('support query: {0} waits for the release''s image -- written by the next run' -f $c.Job); return (& $done $(if ($res.Soft -or $drift.Count) { 'partial' } else { 'ok' })) }
        # #1639: the job's whole PUT keeps the customer CA layer -- an accepted one whose value is the vault's bundle, or (state
        # not known this run) the one there as it is. Its value not read back = the job is NOT written this run (a whole PUT
        # without it would strip it): a transient failure changes nothing.
        $sqCarried = $false
        if ($sqHasLayer -and $sqUnread) {
            & $say 'info' ('support query: {0} is not written this run -- the value of its customer CA layer could not be read back, and a write would take it off' -f $c.Job)
            return (& $done $(if ($res.Soft -or $drift.Count) { 'partial' } else { 'ok' }))
        }
        if ($tlAccept -and $existing -and -not @($drift | Where-Object { $_ -match 'customer CA certificate' }).Count) {
            $sqCarried = [bool](Copy-SICustomerTrustLayer -From $existing -To $body -SecretValues $sqVals).Carried
        }
        try { $null = & $Arm 'PUT' $jPath $body }
        catch {
            # 3.1.123: which call, and Azure's own reason ("HTTP 400" alone told nobody what to do)
            $az = Get-SISupportQueryAzureReason -Text "$($_.Exception.Message)"
            if (-not $az) { throw }
            return (& $fail ('the job {0} was not written: Azure answered {1}' -f $c.Job, $az))
        }
        $why = @()
        for ($i = 1; $i -le [Math]::Max(1, $Tries); $i++) {
            $j = $null; try { $j = & $Arm 'GET' $jPath $null } catch { $j = $null }
            $ps = [string](Get-SISupportQueryProp $j @('properties', 'provisioningState'))
            $why = @(Compare-SISupportQueryJob -Job $j -Body $body -TrustLayer $(if ($sqCarried) { $TrustLayer } else { $null }) -SecretValues $sqVals)
            if ($ps -and $ps -ne 'Succeeded') { $why = @($why) + ('its change has not finished ({0})' -f $ps) }
            if (-not $why.Count) { break }
            if ($i -lt $Tries) { & $Sleep $WaitSeconds }
        }
        if ($why.Count) { return (& $fail ('the job {0} does not read back as written: {1}' -f $c.Job, (@($why) -join '; '))) }
        # a job made for the FIRST time this run had nothing to compare: it is compared from the next run on
        if (-not $existing -and -not $ExpectJob) { $res.Compared = $false }
        & $say 'info' ('support query: {0} is started by its queue {1} as {2} only (run limit {3} s, the release''s image), read back in full' -f $c.Job, $c.Queue, $c.Identity, $c.ReplicaTimeout)
        & $done $(if ($res.Soft -or $drift.Count) { 'partial' } else { 'ok' })
    } catch { & $fail ('not done ({0})' -f (& $safe $_)) }
}
