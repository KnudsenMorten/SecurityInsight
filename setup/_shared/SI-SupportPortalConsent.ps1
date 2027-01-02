#Requires -Version 5.1
<#
    SecurityInsight Pro -- THE SUPPORT LEVEL SET IN THE INVARDIA PORTAL, APPLIED BY THE UPDATER (framework "SUPPORT ACCESS -
    THE CUSTOMER CONTROLS IT IN THE INVARDIA PORTAL", point 2; Invardia + SI 2026-11-04).

    The customer sets the Invardia Support app's level in the Invardia portal. The UPDATER -- never the engine (the engine may
    only EXECUTE the four signed support-grant procedures; SECAUDIT-1a: "the engine can never name a principal or raise a
    level") -- reads it with its OWN authenticated call:
        GET <base>/api/support/consent   header X-Invardia-Install-Key: <the install key>
        -> 200 { environmentId, product, supportConsent: { level: 'troubleshoot' | 'setup' | 'read' | 'none', appId?: '<guid>' } }
    (the answer is for the key's own environment + product -- the level set for SecurityInsight itself in the portal, else
    the environment's; an answer naming ANOTHER product is not applied) and applies it on every run in the Pro database:
      troubleshoot | setup   row 1 of cfg.SupportConsent = that level, Source 'customer' (the customer set it), ConsentedBy
                             'Invardia portal', the Support app = the answer's appId, else the one recorded there
      read (#1540, framework SUPPORT-ACCESS-1 point 2 "Read only")
                             the standing read-only access ONLY: the row is removed exactly as for none, so the signed open
                             procedure refuses EVERY session (51803, no consent) -- no admin role, no session, whatever is
                             asked; the read-only user and its role are NOT touched. The marker says 'read'. 'read' reaches
                             SI only because the heartbeat lists it in SupportLevels (Invardia sends troubleshoot otherwise).
                             'read' is NEVER written into cfg.SupportConsent: an install's earlier signed open procedure
                             would read any level it does not know as troubleshoot (db_datareader).
      none / anything else   the row is removed: the support grant refuses to open; #1775 (SUPPORT-ACCESS-1 v2, Invardia
                             2026-12-23): NO Invardia access at all -- the updater then has the database setup job remove the
                             Support app's read-only user (and its si_support_read membership) and the support read's user from
                             every SI database, read back (Invoke-SIUpdaterSupportLevelDbInit); a change back makes them again.
                             "Never lose access" protects the customer's own admin / break-glass, never the Support app.
      a Community installation without its yes to "Connect this install to Invardia" and without a licence that counts here (3.1.123):
                             the install key is NOT sent and nothing is changed: a level that is on stays, and every run says so
                             (-KeyHeld 'no-yes')
      Invardia unreachable, an answer without supportConsent, or a supportConsent with no / an empty / an unknown level
      (SUPPORT-ACCESS-1 point 2: doubt): nothing is changed -- the last level stays
    The consent trigger lets the updater write exactly such a row, or remove the row. The marker cfg.InstallState
    'SupportConsentPortal' records that Invardia answered. This is the ONLY source of the level (2026-11-27, Invardia's
    ROOT-RIGHTS-1 review): nothing derives one from a Key Vault role any more. The signed procedures are unchanged: a session can never
    exceed the level. Every line says what was done or why not; nothing here fails the update.
    PURE apart from the seams: -Get { param([string]$Uri, [hashtable]$Headers) } (the parsed answer; throws on a refusal),
    -Sql { param([string]$Query, $Params, [string]$Mode) } on the Pro database. PS 5.1 safe; no module.
#>

$script:SISupportPortalConsent = @{
    By      = 'Invardia portal'
    Path    = '/api/support/consent'
    Header  = 'X-Invardia-Install-Key'
    Base    = 'https://invardia.com'
    # #1637: the ONLY bases SI_UPDATER_INVARDIA_BASE_URL may name (exact match, a build-time list): this answer pins the Support
    # app, the level and the environment the support query trusts -- any other value is ignored and Invardia's own is used
    AllowedBases = @('https://invardia.com')
    # the levels that write a consent row (a session may be opened, never above it)
    Levels  = @('troubleshoot', 'setup')
    # #1540 (framework SUPPORT-ACCESS-1 point 2): EVERY level this updater applies -- the heartbeat lists exactly these in its
    # state field SupportLevels, so Invardia sends 'read' (else 'troubleshoot' in its place). Order: lowest first.
    Applies = @('none', 'read', 'troubleshoot', 'setup')
    # the product ids Invardia names SecurityInsight by in the answer's 'product' (its catalogue id; 'si' in the session record)
    Products = @('securityinsight', 'si')
    GuidRx  = '^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$'
}

function Get-SISupportPortalAppliedLevels {
    <# PURE. #1540: the support levels this updater applies. The heartbeat (the engine, which never loads this file) sends
       the same list as SupportLevels (engine\support-grant\SI-SupportGrant.ps1 Get-SISupportLevelsWire; a test holds the
       two equal). #>
    # unrolled on purpose (PS-LIST-1): callers collect it with @( )
    $script:SISupportPortalConsent.Applies | ForEach-Object { [string]$_ }
}

function ConvertFrom-SISupportPortalAnswer {
    <# PURE. Invardia's answer -> @{ Ok; Level ('troubleshoot' | 'setup' | 'read' | 'none'); AppId (lower-case guid or '');
       Why }. An answer without supportConsent is NOT ok (nothing is changed); nor is an answer that names a product other
       than SecurityInsight (#1540: the level is per product -- SI applies only its OWN); nor is a level it does not know (the last level stays). #>
    param($Answer)
    $bad = { param($w) [pscustomobject]@{ Ok = $false; Level = ''; AppId = ''; Why = $w } }
    if ($null -eq $Answer) { return (& $bad 'no answer') }
    $get = { param($o, $n) if ($null -eq $o) { $null } elseif ($o -is [System.Collections.IDictionary]) { if ($o.Contains($n)) { $o[$n] } else { $null } } elseif ($o.PSObject.Properties[$n]) { $o.$n } else { $null } }
    $sc = & $get $Answer 'supportConsent'
    if ($null -eq $sc) { return (& $bad 'the answer carries no supportConsent') }
    $prod = ("" + (& $get $Answer 'product')).Trim().ToLowerInvariant()
    if ($prod -and $prod -notin $script:SISupportPortalConsent.Products) { return (& $bad ('the answer is for another product ({0}), not SecurityInsight' -f ($prod -replace '[^a-z0-9._-]', '?'))) }
    $lv = ("" + (& $get $sc 'level')).Trim().ToLowerInvariant()
    # framework SUPPORT-ACCESS-1 point 2 (2026-12-04): a MISSING or EMPTY level is doubt -- nothing changes (one malformed
    # answer must never strip read access fleet-wide). Since 3.1.124 an unknown WORD is doubt too: only 'none' is None (Invardia 2026-12-27)
    if (-not $lv) { return (& $bad 'the answer carries no support level') }
    if ($lv -notin $script:SISupportPortalConsent.Applies) { return (& $bad ('the answer carries a support level this version does not know ({0})' -f (($lv -replace '[^a-z0-9._-]', '?') -replace '^(.{32}).*$', '$1'))) }
    $app = ("" + (& $get $sc 'appId')).Trim().ToLowerInvariant()
    # #1637: the environment Invardia names in its own answer (the support query keeps it where the engine may not write)
    $envId = ("" + (& $get $Answer 'environmentId')).Trim().ToLowerInvariant(); if ($envId -notmatch $script:SISupportPortalConsent.GuidRx) { $envId = '' }
    if ($app -notmatch $script:SISupportPortalConsent.GuidRx) { $app = '' }
    # #1637 N1: a value Invardia sends EXPLICITLY empty (the key there, no value) clears what is recorded; a key not sent keeps it
    $has = { param($o, $n) if ($null -eq $o) { $false } elseif ($o -is [System.Collections.IDictionary]) { $o.Contains($n) } else { [bool]$o.PSObject.Properties[$n] } }
    $appCleared = (& $has $sc 'appId') -and -not ("" + (& $get $sc 'appId')).Trim()
    $envCleared = (& $has $Answer 'environmentId') -and -not ("" + (& $get $Answer 'environmentId')).Trim()
    # SUPPORT-ACCESS-1 point 3 (additive): the support session open now (supportConsent.sessionId) -- a lower-case GUID, else ''
    $sid = ("" + (& $get $sc 'sessionId')).Trim().ToLowerInvariant()
    if ($sid -cnotmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { $sid = '' }
    # supportConsent.levelSetUtc + levelSetBy (both or neither): the time counts only as the CUSTOMER's own choice, in UTC; anything
    # else -- staff, default, one of the two missing, a time without its zone -- is no time ($null)
    $setUtc = $null
    if (("" + (& $get $sc 'levelSetBy')) -ceq 'customer') {
        $at = & $get $sc 'levelSetUtc'
        if ($at -is [datetime]) { if ($at.Kind -ne [DateTimeKind]::Unspecified) { $setUtc = $at.ToUniversalTime() } }   # PowerShell 7 reads an ISO time as a date
        elseif ("$at" -cmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?(Z|\+00:00)$') {
            $dt = [datetime]::MinValue
            if ([datetime]::TryParse("$at", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$dt)) { $setUtc = $dt }
        }
    }
    [pscustomobject]@{ Ok = $true; Level = $lv; CustomerSetUtc = $setUtc; AppId = $app; EnvironmentId = $envId; AppIdCleared = [bool]$appCleared; EnvironmentIdCleared = [bool]$envCleared; SessionId = $sid; Why = '' }
}

function Get-SISupportPortalConsentSql {
    <# PURE. THE write (parameters @Level: troubleshoot | setup | '' = no row (none, and read); @MarkLevel: the level the marker
       records -- none | read | troubleshoot | setup (#1540); @AppId: '' = keep the recorded one; @By), then the marker
       cfg.InstallState 'SupportConsentPortal'. A customer's withdrawal of support access stays until the customer grants
       again, whatever level comes in: no row, the marker says none with the time of the withdrawal (Outcome withdrawn).
       -CustomerSetUtc: when the customer chose the level in the portal. Only a choice AFTER the withdrawal (equal = not after), not
       more than five minutes ahead of the database's clock, grants again: recorded, and the level is applied (Lifted = 1).
       A recorded level whose row is no longer there, and no record of why: nothing is written (Outcome held), only None is.
       ONE row back: Outcome (applied | removed | unchanged | no-app | withdrawn | held), PrevLevel,
       PrevBy, PrevMark (the level the marker recorded before; '' = none recorded), Level, Consent (the row now:
       level|source|by; '' = none). #>
    param([AllowNull()]$CustomerSetUtc = $null)
    $ls = if ($CustomerSetUtc -is [datetime]) { "N'" + $CustomerSetUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffffff', [Globalization.CultureInfo]::InvariantCulture) + "'" } else { 'NULL' }
    "DECLARE @ls datetime2(7) = TRY_CONVERT(datetime2(7), $ls, 126);`n" + @'
SET XACT_ABORT ON;
DECLARE @pl nvarchar(16), @pb nvarchar(256), @pa uniqueidentifier, @app uniqueidentifier, @o nvarchar(16), @pm nvarchar(16) = N'', @lk int;
-- #1547: the SAME lock the signed open takes before it reads the consent -- a removal and an open never cross
BEGIN TRANSACTION;
EXEC @lk = sys.sp_getapplock @Resource = N'si-support-grant', @LockMode = N'Exclusive', @LockOwner = N'Transaction', @LockTimeout = 60000;
IF @lk < 0 THROW 51805, N'the support grant lock was not free within 60 seconds -- nothing was changed', 1;
SELECT @pl = [Level], @pb = ConsentedBy, @pa = AppId FROM cfg.SupportConsent WITH (UPDLOCK, HOLDLOCK) WHERE Id = 1;
SELECT @pm = ISNULL(CASE WHEN ISJSON(Value) = 1 THEN LEFT(JSON_VALUE(Value, N'$.level'), 16) END, N'') FROM cfg.InstallState WHERE Name = N'SupportConsentPortal';
SET @app = COALESCE(TRY_CONVERT(uniqueidentifier, NULLIF(@AppId, N'')), @pa);
DECLARE @wk nvarchar(16), @wu nvarchar(40), @wt datetime2(7), @lift int = 0;
IF OBJECT_ID(N'cfg.SupportWithdrawal') IS NOT NULL
    SELECT TOP (1) @wk = Kind, @wt = AtUtc, @wu = CONVERT(nvarchar(19), AtUtc, 126) + N'Z' FROM cfg.SupportWithdrawal ORDER BY Id DESC;
IF @wk = N'withdrawn' AND @ls > @wt AND @ls <= DATEADD(minute, 5, SYSUTCDATETIME()) AND @MarkLevel IN (N'read', N'troubleshoot', N'setup') AND (ISNULL(@Level, N'') = N'' OR @app IS NOT NULL)
BEGIN
    INSERT cfg.SupportWithdrawal (Kind, Via, AppId, LevelSetUtc) VALUES (N'granted', N'Invardia portal', @app, @ls);
    SELECT @wk = N'granted', @lift = 1;
END
IF @wk IS NULL
    SELECT @wk = N'withdrawn', @wu = LEFT(JSON_VALUE(CASE WHEN ISJSON(Value) = 1 THEN Value END, N'$.withdrawnUtc'), 40) FROM cfg.InstallState
    WHERE Name = N'SupportConsentPortal' AND JSON_VALUE(CASE WHEN ISJSON(Value) = 1 THEN Value END, N'$.withdrawnUtc') IS NOT NULL;
IF @wk = N'withdrawn'
BEGIN
    DELETE FROM cfg.SupportConsent WHERE Id = 1;
    SET @o = N'withdrawn';
END
ELSE IF @wk IS NULL AND @pl IS NULL AND @pm IN (N'troubleshoot', N'setup') AND NOT (ISNULL(@Level, N'') = N'' AND ISNULL(@MarkLevel, N'') = N'none') SET @o = N'held';
ELSE IF ISNULL(@Level, N'') = N''
BEGIN
    IF @pl IS NULL SET @o = N'unchanged';
    ELSE BEGIN DELETE FROM cfg.SupportConsent WHERE Id = 1; SET @o = N'removed'; END
END
ELSE IF @app IS NULL SET @o = N'no-app';
ELSE IF @pl = @Level AND @pb = N'Invardia portal' AND @pa = @app SET @o = N'unchanged';
ELSE IF @pl IS NULL
BEGIN
    INSERT cfg.SupportConsent (Id, AppId, [Level], Source, ConsentedBy) VALUES (1, @app, @Level, N'customer', N'Invardia portal');
    SET @o = N'applied';
END
ELSE
BEGIN
    UPDATE cfg.SupportConsent SET AppId = @app, [Level] = @Level, Source = N'customer', ConsentedBy = N'Invardia portal', ConsentedUtc = SYSUTCDATETIME() WHERE Id = 1;
    SET @o = N'applied';
END
IF @o NOT IN (N'no-app', N'held')
BEGIN
    DECLARE @ml nvarchar(16) = CASE WHEN @o = N'withdrawn' THEN N'none' WHEN ISNULL(@Level, N'') <> N'' THEN @Level WHEN @MarkLevel = N'read' THEN N'read' ELSE N'none' END;
    DECLARE @mark nvarchar(400) = LEFT(N'{"level":"' + @ml + N'","checkedUtc":"' + CONVERT(nvarchar(19), SYSUTCDATETIME(), 126) + N'Z"' + CASE WHEN @o = N'withdrawn' THEN N',"withdrawnUtc":"' + @wu + N'"' ELSE N'' END + N'}', 400);
    UPDATE cfg.InstallState SET Value = @mark, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = LEFT(@By, 256) WHERE Name = N'SupportConsentPortal';
    IF @@ROWCOUNT = 0 INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'SupportConsentPortal', @mark, LEFT(@By, 256));
END
COMMIT TRANSACTION;
SELECT @o AS Outcome, @lift AS Lifted, ISNULL(@pl, N'') AS PrevLevel, ISNULL(@pb, N'') AS PrevBy, @pm AS PrevMark, ISNULL(@Level, N'') AS [Level],
       ISNULL((SELECT [Level] + N'|' + Source + N'|' + ConsentedBy FROM cfg.SupportConsent WHERE Id = 1), N'') AS Consent;
'@
}

function Get-SISupportPortalLevelOnSql {
    <# PURE. READ ONLY. The support level that is on now: the consent row's, else 'read' when the marker says so; '' = none. #>
    @'
DECLARE @l nvarchar(16) = N'';
IF OBJECT_ID(N'cfg.SupportConsent') IS NOT NULL SELECT @l = ISNULL((SELECT [Level] FROM cfg.SupportConsent WHERE Id = 1), N'');
IF @l = N'' AND OBJECT_ID(N'cfg.InstallState') IS NOT NULL
    SELECT @l = CASE WHEN JSON_VALUE(CASE WHEN ISJSON(Value) = 1 THEN Value END, N'$.level') = N'read' THEN N'read' ELSE N'' END FROM cfg.InstallState WHERE Name = N'SupportConsentPortal';
SELECT @l AS LevelOn;
'@
}

function Invoke-SISupportPortalConsent {
    <#
        The level set in the Invardia portal, applied (see the header). @{ Action (applied | removed | unchanged | no-app |
        withdrawn | held | planned | skipped | failed); Level; Line; Change (@{ From; To } or $null) }. withdrawn: Level and
        AnswerLevel are 'none' -- what the caller gives support follows the customer. Never throws; nothing is changed when
        Invardia cannot be read. Every change is READ BACK.
    #>
    param([Parameter(Mandatory)][scriptblock]$Get, [Parameter(Mandatory)][scriptblock]$Sql, [AllowEmptyString()][string]$InstallKey,
          [string]$BaseUrl = '', [switch]$WhatIf,
          # 3.1.123 (Invardia: "never sent without its yes"): why the stored install key may not be sent for this read. 'no-yes' = a Community
          # installation that did not say yes to "Connect this install to Invardia" and has no licence that counts here: nothing is asked and
          # NOTHING IS CHANGED -- an update never takes support access away (the owner's rule); a level that is on is said in the log. 'not-known' =
          # whether its licence counts could not be read this time: nothing is asked and nothing is changed.
          [ValidateSet('', 'no-yes', 'not-known')][string]$KeyHeld = '')
    $c = $script:SISupportPortalConsent
    # #1637: AppId = the Support app id INVARDIA named in this answer ('' = none) -- the support query pins its Sender right to it
    $p = $null
    $out = { param($a, $lv, $l, $ch) [pscustomobject]@{ Action = $a; Level = $lv; Line = $l; Change = $ch; AppId = $(if ($p -and $p.Ok) { [string]$p.AppId } else { '' }); EnvironmentId = $(if ($p -and $p.Ok -and $p.PSObject.Properties['EnvironmentId']) { [string]$p.EnvironmentId } else { '' }); AnswerLevel = $(if ($p -and $p.Ok) { [string]$p.Level } else { '' }); AppIdCleared = [bool]($p -and $p.Ok -and $p.PSObject.Properties['AppIdCleared'] -and $p.AppIdCleared); EnvironmentIdCleared = [bool]($p -and $p.Ok -and $p.PSObject.Properties['EnvironmentIdCleared'] -and $p.EnvironmentIdCleared); SessionId = $(if ($p -and $p.Ok -and $p.PSObject.Properties['SessionId']) { [string]$p.SessionId } else { '' }) } }
    $val = { param($r, $k) if ($null -eq $r) { '' } elseif ($r -is [System.Collections.IDictionary]) { [string]$r[$k] } elseif ($r.PSObject.Properties[$k]) { [string]$r.$k } else { '' } }
    if ($KeyHeld -eq 'not-known') { return (& $out 'skipped' '' 'support consent (Invardia portal): not read -- whether this installation may send its install key (its edition, its yes or its licence) could not be read, so it is not sent; the last level stays' $null) }
    if ($KeyHeld -eq 'no-yes') {
        $why = 'this Community installation has not said yes to "Connect this install to Invardia", so its install key is not sent'
        $on = ''
        try { $on = & $val (@(& $Sql (Get-SISupportPortalLevelOnSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })[0]) 'LevelOn' }
        catch { return (& $out 'skipped' '' ('support consent (Invardia portal): not read -- {0}; nothing is changed, and the support level that is on here could not be read ({1})' -f $why, (($_.Exception.Message -split "`n")[0])) $null) }
        if ($on) { return (& $out 'skipped' $on ('WARNING: support consent (Invardia portal): the support level "{0}" is on here without a connection to Invardia: {1}. The level stays as it is, and a change in the portal does not reach this installation. To end it: connect this installation and set the level to None in the portal, or remove the access with setup\Grant-SISupportAccess.ps1 (its help names the switch; it ends support sessions and the Support app''s own database user; the signed read-only support queries end with None in the portal)' -f $on, $why) $null) }
        return (& $out 'skipped' '' '' $null)
    }
    if (-not "$InstallKey".Trim()) { return (& $out 'skipped' '' 'support consent (Invardia portal): not read -- this install has no install key yet; the last level stays' $null) }
    $cand = "$BaseUrl".Trim().TrimEnd('/')
    $base = if ($cand -and @($c.AllowedBases) -ccontains $cand) { $cand } else { $c.Base }
    try { $ans = & $Get ($base + $c.Path) @{ $c.Header = "$InstallKey".Trim() } }
    catch { return (& $out 'skipped' '' ('support consent (Invardia portal): Invardia could not be read ({0}) -- the last level stays' -f (($_.Exception.Message -split "`n")[0])) $null) }
    $p = ConvertFrom-SISupportPortalAnswer -Answer $ans
    if (-not $p.Ok) { return (& $out 'skipped' '' ('support consent (Invardia portal): {0} -- the last level stays' -f $p.Why) $null) }
    if ($WhatIf) { return (& $out 'planned' $p.Level ('support consent (Invardia portal): would apply level {0}' -f $p.Level) $null) }
    try {
        # #1540: 'read' (like 'none') writes NO consent row -- the signed open refuses every session; only the marker says read
        $rowLevel = if ($p.Level -in $c.Levels) { $p.Level } else { '' }
        # review round 1: true words -- a session open right now is not closed by THIS step (the updater may not run the close);
        # the heartbeat closes it at its next tick (#1540 b)
        $what = if ($p.Level -in 'read', 'none') { (' -- {0}: no new support session can open; one still open is closed by the heartbeat at its next tick' -f $(if ($p.Level -eq 'read') { 'the standing read-only access only' } else { 'no support access: the Support app''s and the support read''s database users are removed by the database setup job' })) } else { '' }
        # 'reader': the updater's Pro store reads rows only in that mode (any other mode runs the statement without an answer)
        $r = @(& $Sql (Get-SISupportPortalConsentSql -CustomerSetUtc $p.CustomerSetUtc) @{ Level = $rowLevel; MarkLevel = $p.Level; AppId = $p.AppId; By = 'caj-si-updater' } 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })[0]
        $o = & $val $r 'Outcome'; $now = & $val $r 'Consent'; $pm = & $val $r 'PrevMark'
        $from = if (& $val $r 'PrevLevel') { '{0} ({1})' -f (& $val $r 'PrevLevel'), (& $val $r 'PrevBy') } elseif ($pm -eq 'read') { 'read' } else { 'none' }
        # granted again by the customer's own newer choice in the portal: said with the level
        if ((& $val $r 'Lifted') -eq '1') { $what += ' -- the customer chose it in the portal after taking support access away here, so support access is given again' }
        switch ($o) {
            'withdrawn' {
                $asked = $p.Level; $p.Level = 'none'
                if ($now) { return (& $out 'failed' 'none' ('support consent: the customer took support access away here, but the consent still reads {0} -- the next update tries again' -f $now) $null) }
                return (& $out 'withdrawn' 'none' ('support consent: the customer took support access away here. It stays so{0} until the customer gives it again: the customer''s admin runs setup\Grant-SISupportAccess.ps1, or sets the level in the portal to None first and then to the level (the same level chosen again does not count as a new choice)' -f $(if ($asked -ne 'none') { ', also with the level {0} in the Invardia portal,' -f $asked } else { '' })) `
                    $(if ($from -ne 'none') { [pscustomobject]@{ From = $from; To = 'none' } } else { $null }))
            }
            'held' {
                return (& $out 'held' $p.Level ('WARNING: support consent: the level {0} was set here earlier, but the consent is no longer there and no record says why -- the level {1} of the Invardia portal is NOT written, and nothing is taken away. To give support access, or to end it for good: the customer''s admin runs setup\Grant-SISupportAccess.ps1 (its help names the switch), or sets the level to None in the portal (and then to another one to give it)' -f $pm, $p.Level) $null)
            }
            'unchanged' {
                # no row before and none now: none <-> read is still a change of the level (the marker), said and audited
                if (-not $rowLevel -and $from -ne $p.Level) {
                    if ($now) { return (& $out 'failed' $p.Level ('support consent (Invardia portal): level {0} received, but the consent still reads {1} -- the next update tries again' -f $p.Level, $now) $null) }
                    return (& $out 'applied' $p.Level ('support consent (Invardia portal): {0} -> {1} (the level set in the Invardia portal){2}, read back' -f $from, $p.Level, $what) ([pscustomobject]@{ From = $from; To = $p.Level }))
                }
                return (& $out 'unchanged' $p.Level '' $null)
            }
            'no-app' { return (& $out 'no-app' $p.Level ('support consent (Invardia portal): level {0} received, but no Support app is known here (Invardia sent no app id and none is recorded) -- not applied' -f $p.Level) $null) }
            'removed' {
                if ($now) { return (& $out 'failed' $p.Level ('support consent (Invardia portal): level {0} received, but the consent still reads {1} -- the next update tries again' -f $p.Level, $now) $null) }
                return (& $out 'removed' $p.Level ('support consent (Invardia portal): {0} -> {1} (the level set in the Invardia portal){2}, read back' -f $from, $p.Level, $what) ([pscustomobject]@{ From = $from; To = $p.Level }))
            }
            'applied' {
                if ($now -ne ('{0}|customer|{1}' -f $p.Level, $c.By)) { return (& $out 'failed' $p.Level ('support consent (Invardia portal): level {0} sent, but the row reads {1} -- the next update tries again' -f $p.Level, $(if ($now) { $now } else { 'nothing' })) $null) }
                return (& $out 'applied' $p.Level ('support consent (Invardia portal): {0} -> {1} (the level set in the Invardia portal){2}, read back' -f $from, $p.Level, $what) ([pscustomobject]@{ From = $from; To = $p.Level }))
            }
            default { return (& $out 'failed' $p.Level 'support consent (Invardia portal): the database gave no answer -- the next update tries again' $null) }
        }
    } catch { & $out 'failed' $p.Level ('support consent (Invardia portal): not applied ({0}) -- the next update tries again' -f (($_.Exception.Message -split "`n")[0])) $null }
}

# =====================================================================================================================
#  #1021 (found live at an install 2026-11-04): THE CONSENT IN EVERY PRODUCT DATABASE. The support grant's procedures are in
#  every product database (the Pro database, the identity ledger, the data database) and each checks ITS OWN cfg.SupportConsent
#  -- the portal's level written into the Pro database only made the ledger refuse with no-consent and the grant was rolled
#  back. So on every run the updater MIRRORS the Pro database's consent into the other product databases (the list the
#  database setup job recorded: cfg.InstallState 'SupportGrantDatabases'), read back. It can write only what the consent
#  trigger lets si_updater write: a row from the Invardia portal (Source customer, ConsentedBy 'Invardia portal'), or no
#  row. A consent the customer's admin or a derived step wrote in the Pro database is copied by the database setup job (it
#  is the owner there). Never written by the Support app. Never fails the update.
# =====================================================================================================================

function Get-SISupportConsentMirrorSql {
    <# PURE. In ONE other product database: the portal's row (@Level troubleshoot | setup, @AppId) written, or (@Level '')
       the row removed; nothing when the support grant's table is not there. ONE row back: Outcome (applied | removed |
       unchanged | no-table), Consent (the row now: level|source|by|appid; '' = none). No marker: cfg.InstallState may not be
       there. #>
@'
SET XACT_ABORT ON;
DECLARE @o nvarchar(16) = N'no-table', @lk int;
IF OBJECT_ID(N'cfg.SupportConsent') IS NOT NULL
BEGIN
    DECLARE @pl nvarchar(16), @pb nvarchar(256), @pa uniqueidentifier, @ps nvarchar(16);
    -- #1547: the SAME lock the signed open of THIS database takes before it reads the consent
    BEGIN TRANSACTION;
    EXEC @lk = sys.sp_getapplock @Resource = N'si-support-grant', @LockMode = N'Exclusive', @LockOwner = N'Transaction', @LockTimeout = 60000;
    IF @lk < 0 THROW 51805, N'the support grant lock was not free within 60 seconds -- nothing was changed', 1;
    DECLARE @k nvarchar(16);
    -- (the updater may not read that table in every database: there the table's own trigger refuses)
    IF ISNULL(HAS_PERMS_BY_NAME(N'cfg.SupportWithdrawal', N'OBJECT', N'SELECT'), 0) = 1 SELECT TOP (1) @k = Kind FROM cfg.SupportWithdrawal ORDER BY Id DESC;
    IF @k = N'withdrawn' AND ISNULL(@Level, N'') <> N'' THROW 51806, N'cfg.SupportConsent: the customer took support access away; it stays so until the customer gives it again', 1;
    SELECT @pl = [Level], @pb = ConsentedBy, @pa = AppId, @ps = Source FROM cfg.SupportConsent WITH (UPDLOCK, HOLDLOCK) WHERE Id = 1;
    IF ISNULL(@Level, N'') = N''
    BEGIN
        IF @pl IS NULL SET @o = N'unchanged';
        ELSE BEGIN DELETE FROM cfg.SupportConsent WHERE Id = 1; SET @o = N'removed'; END
    END
    ELSE IF @pl = @Level AND @pb = N'Invardia portal' AND @ps = N'customer' AND @pa = CONVERT(uniqueidentifier, @AppId) SET @o = N'unchanged';
    ELSE IF @pl IS NULL BEGIN INSERT cfg.SupportConsent (Id, AppId, [Level], Source, ConsentedBy) VALUES (1, CONVERT(uniqueidentifier, @AppId), @Level, N'customer', N'Invardia portal'); SET @o = N'applied'; END
    ELSE BEGIN UPDATE cfg.SupportConsent SET AppId = CONVERT(uniqueidentifier, @AppId), [Level] = @Level, Source = N'customer', ConsentedBy = N'Invardia portal', ConsentedUtc = SYSUTCDATETIME() WHERE Id = 1; SET @o = N'applied'; END
    COMMIT TRANSACTION;
END
SELECT @o AS Outcome,
       CASE WHEN OBJECT_ID(N'cfg.SupportConsent') IS NULL THEN N'' ELSE ISNULL((SELECT [Level] + N'|' + Source + N'|' + ConsentedBy + N'|' + LOWER(CONVERT(nvarchar(36), AppId)) FROM cfg.SupportConsent WHERE Id = 1), N'') END AS Consent;
'@
}

function Get-SISupportConsentProReadSql {
    <# PURE. READ ONLY: the Pro database's consent row (level|source|by|appid; '-' = no table), and the list the job recorded. #>
@'
SELECT CASE WHEN OBJECT_ID(N'cfg.SupportConsent') IS NULL THEN N'-' ELSE ISNULL((SELECT [Level] + N'|' + Source + N'|' + ConsentedBy + N'|' + LOWER(CONVERT(nvarchar(36), AppId)) FROM cfg.SupportConsent WHERE Id = 1), N'') END AS Consent,
       CASE WHEN OBJECT_ID(N'cfg.InstallState') IS NULL THEN N'' ELSE ISNULL((SELECT Value FROM cfg.InstallState WHERE Name = N'SupportGrantDatabases'), N'') END AS Databases;
'@
}

function Invoke-SISupportConsentMirror {
    <#
        The Pro database's consent mirrored into each other product database (see the block above). -ProSql: the Pro database
        { param($Query, $Params, $Mode) }; -Open { param([string]$Database) } -> the same seam for that database (throws when
        it cannot be opened). Returns @{ Lines[]; Results (@{ Database; Action; Consent }) }. Never throws; every write is
        READ BACK. A Pro consent the updater may not write elsewhere (the customer's admin's, or derived) is one line.
    #>
    param([Parameter(Mandatory)][scriptblock]$ProSql, [Parameter(Mandatory)][scriptblock]$Open)
    $lines = New-Object System.Collections.Generic.List[string]; $res = New-Object System.Collections.Generic.List[object]
    $val = { param($r, $k) if ($null -eq $r) { '' } elseif ($r -is [System.Collections.IDictionary]) { [string]$r[$k] } elseif ($r.PSObject.Properties[$k]) { [string]$r.$k } else { '' } }
    $by = 'Invardia portal'
    try {
        $row = @(& $ProSql (Get-SISupportConsentProReadSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })[0]
        $consent = & $val $row 'Consent'
        $dbs = @((& $val $row 'Databases') -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^[A-Za-z0-9_.-]{1,128}$' } | Select-Object -Unique)
        if ($consent -eq '-' -or -not $dbs.Count) { return [pscustomobject]@{ Lines = $lines.ToArray(); Results = $res.ToArray() } }
        $level = ''; $app = ''
        if ($consent) {
            $p = $consent -split '\|'
            if ($p.Count -lt 4 -or $p[1] -ne 'customer' -or $p[2] -ne $by) {
                $lines.Add(('support consent: the Pro database''s consent ({0}) was not given in the Invardia portal -- the database setup job copies it into {1}' -f $p[0], ($dbs -join ', ')))
                return [pscustomobject]@{ Lines = $lines.ToArray(); Results = $res.ToArray() }
            }
            $level = $p[0]; $app = $p[3]
        }
        $want = if ($level) { '{0}|customer|{1}|{2}' -f $level, $by, $app } else { '' }
        foreach ($d in $dbs) {
            try {
                $sql = & $Open $d
                $r = @(& $sql (Get-SISupportConsentMirrorSql) @{ Level = $level; AppId = $app } 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })[0]
                $o = & $val $r 'Outcome'; $now = & $val $r 'Consent'
                if ($o -eq 'no-table') { $res.Add([pscustomobject]@{ Database = $d; Action = 'no-table'; Consent = '' }); continue }
                if ($now -ne $want) {
                    $lines.Add(('WARNING: support consent: {0} reads {1} after the mirror, not the Pro database''s {2} -- the next run tries again' -f $d, $(if ($now) { $now } else { 'none' }), $(if ($level) { $level } else { 'none' })))
                    $res.Add([pscustomobject]@{ Database = $d; Action = 'failed'; Consent = $now }); continue
                }
                $res.Add([pscustomobject]@{ Database = $d; Action = $o; Consent = $now })
                if ($o -in 'applied', 'removed') { $lines.Add(('support consent: {0} now {1} (the Pro database''s, from the Invardia portal), read back' -f $d, $(if ($level) { $level } else { 'none' }))) }
            } catch {
                # a customer's withdrawal still recorded there: the database setup job brings the customer's newer choice there, with the consent
                if ("$($_.Exception.Message)" -match 'the customer took support access away') { $lines.Add(('support consent: {0} still records that the customer took support access away -- the database setup job brings a newer choice of the customer there' -f $d)); $res.Add([pscustomobject]@{ Database = $d; Action = 'withdrawn'; Consent = '' }); continue }
                $lines.Add(('WARNING: support consent: {0} was not mirrored ({1}) -- the next run tries again' -f $d, (($_.Exception.Message -split "`n")[0])))
                $res.Add([pscustomobject]@{ Database = $d; Action = 'failed'; Consent = '' })
            }
        }
    } catch { $lines.Add(('WARNING: support consent: the Pro database''s consent could not be read for the mirror ({0})' -f (($_.Exception.Message -split "`n")[0]))) }
    [pscustomobject]@{ Lines = $lines.ToArray(); Results = $res.ToArray() }
}
