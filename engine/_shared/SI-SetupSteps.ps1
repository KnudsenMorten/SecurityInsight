#Requires -Version 5.1
<#
    SecurityInsight -- setupSteps on the identified heartbeat (#1065, DESIGN 12c-0; Invardia's alignment gap no-setup-steps,
    checklist TEL-03, framework 0.1 A).

    THE FIELD (Invardia DESIGN ch 9 "Fleet consistency - the setup-step grid", agreed with SI 2026-11-03):
        setupSteps: [ { key, title, state, since?, how?, checkedAt?, detail? } ]   at most 50
          key        kebab-case, at most 60          title   at most 120
          state      ok | missing | n/a | unknown     how     updater | support-app | customer
          checkedAt  ISO time (UTC)                   detail  at most 200, plain words, NEVER a command
    Invardia takes it leniently (a bad item is dropped alone, never the heartbeat) and replaces the install's list whole on
    every heartbeat that carries it. The field is in Invardia's closed list of heartbeat keys (SETUP_STEPS_KEYS), so it
    never costs the record; it is still in the optional fields a refused record is sent again without.

    ONLY STEPS WITH A REAL CHECK. Each state below comes from a check that ran at this install -- the updater's own record
    of its last run (cfg.InstallState) or this heartbeat's own read -- never a guess. A step SecurityInsight cannot check
    yet is LEFT OUT (no entry), not sent as 'unknown': 'unknown' means "the check ran and could not tell".
      updater-keyvault   the updater may use its Key Vault hand-over key -- cfg.InstallState 'SecretHandover'
                         { state ok | missing, checkedUtc }, written by the updater on every run
      updater-database   the updater may change the database -- cfg.InstallState 'UpdateState': its last run named no
                         database-rights error (missing when it did)
      support-grant-jit  Invardia support's read-only database role and the just-in-time grant are installed -- this
                         heartbeat's read of cfg.SupportGrantStatus (Get-SISupportGrantStatus) -- AND (#1151 SEC-01) no STANDING
                         support admin is left: the updater's row 'SupportStanding' { state ok | missing | unknown, dbOwner,
                         group, checkedUtc, why } (setup\_shared\SI-SupportStandingUpdate.ps1). While it says standing db_owner
                         or SQL admin group membership is still there, the step reads 'missing'; no row yet = the grant alone
      mail-send-right    sending is restricted to the shared mailbox -- cfg.InstallState 'MailRestriction' (+ an
                         administrator's attestation); left out while mail is not set up
      identity-names     every identity follows id-si-<role> (framework 12.11c THE IDENTITY MOVE, checklist NAM-03) --
                         cfg.InstallState 'IdentityNames' { checkedUtc, roles: { <role>: { state ok | missing | unknown,
                         name, kind, objectId, standard } } }, written by the updater on EVERY update (its step
                         identity-names, setup\_shared\SI-IdentityNamesStep.ps1: the identity in use per role) and by the
                         identity move's Support-app route; ok only when every role is ok
      db-job             the database setup job caj-si-dbinit (framework SEC-08) -- cfg.InstallState 'DbJob', its own
                         result row { state ok | failed, at, run, by, n, why }; 'waiting' (written by the updater) = its
                         identity is not yet proven a member of the SQL admin group; left out while there is no row.
                         Framework §4.5 G4: the updater's own row 'DbJobMembership' { state ok | renewal-failed | gone |
                         missing, at, end } -- gone = missing (updates are held); renewal-failed keeps ok, said in the detail
      signin-app-owner   the web sign-in app owned by the updater (framework SECAUDIT-1a item 2) -- cfg.InstallState
                         'SignInAppOwner' { state, app, why?, checkedUtc }, written by the updater's owner step every update
      web-app-name       the web app under its standard name ca-si-management (an install moved to ca-si-web goes back;
                         'forwarding' = ca-si-web still forwards) -- cfg.InstallState 'WebAppName' { state, from, to, forwardSince?,
                         why?, checkedUtc }, written by the updater's move step; 'awaiting-signin-proof' = waiting for the
                         first sign-in on the new web app (the old one redirects there until then). Web app names are
                         not aligned: 'missing' ONLY for a move back to ca-si-management that is under way and stuck;
                         'kept', 'held', a row without a target and a row that moved toward ca-si-web = n/a
      sql-least-privilege  framework §12.23: the database setup job's least-privilege row 'DbJobSqlLeastPrivilege' { mode,
                         state planned | applied | already | back | refused | not-ready | restored | restore-incomplete |
                         failed, at, run, n } (setup\_shared\SI-SqlLeastPrivilege.ps1); applied / already = ok, back = n/a;
                         left out while there is no row
    The Invardia Support app's own database access is NOT a step here: Invardia checks it itself from the heartbeat's
    supportSqlAccess (its step support-arm).

    PURE apart from Read-SISetupStepRows (one read of cfg.InstallState through the caller's database seam). NEVER throws.
#>

function Get-SISetupStepsContract {
    <# The value of $script:SISetupSteps, made on first use in the scope that reads it. #>
    if ($null -eq $script:SISetupSteps) { $script:SISetupSteps = @{
        Max       = 50
        KeyRx     = '^[a-z][a-z0-9-]{0,59}$'
        TitleMax  = 120
        DetailMax = 200
        States    = @('ok', 'missing', 'n/a', 'unknown')
        Hows      = @('updater', 'support-app', 'customer')
        # the steps this release checks, in the order they are sent
        Steps     = [ordered]@{
            'updater-keyvault'  = @{ Title = 'The updater may use its Key Vault hand-over key'; How = 'customer' }
            'updater-database'  = @{ Title = 'The updater may change the SecurityInsight database'; How = 'customer' }
            'support-grant-jit' = @{ Title = 'Invardia support: read-only database role and the just-in-time grant'; How = 'support-app' }
            'mail-send-right'   = @{ Title = 'Mail sending is restricted to the shared mailbox'; How = 'customer' }
            'identity-names'    = @{ Title = 'Every SecurityInsight identity has its standard name (id-si-<role>)'; How = 'support-app' }
            'db-job'            = @{ Title = 'The database setup job runs as its own identity'; How = 'support-app' }
            'signin-app-owner'  = @{ Title = 'The web sign-in app is owned by the install''s updater'; How = 'support-app' }
            'web-app-name'      = @{ Title = 'The web app runs under its standard name (ca-si-management)'; How = 'updater' }
            # framework §12.23 (Invardia 2026-11-20): SQL least privilege switched on through the updater
            'sql-least-privilege' = @{ Title = 'SQL least privilege: the job identities hold their own roles, not the broad ones'; How = 'updater' }
            # framework RIGHTS-1.8 (step keys Invardia 2026-11-27): every identity's live rights against the approved list
            'live-rights'              = @{ Title = 'Every SecurityInsight identity holds the rights in the approved list'; How = 'support-app' }
            'live-rights-engine'       = @{ Title = 'Engine identity (id-si-engine): live rights match the approved list'; How = 'support-app' }
            'live-rights-web'          = @{ Title = 'Web app identity (id-si-web): live rights match the approved list'; How = 'support-app' }
            'live-rights-mcp'          = @{ Title = 'MCP identity (id-si-mcp): live rights match the approved list'; How = 'support-app' }
            'live-rights-updater'      = @{ Title = 'Updater identity (id-si-updater): live rights match the approved list'; How = 'support-app' }
            'live-rights-tagging'      = @{ Title = 'Asset tagging identity (id-si-tagging): live rights match the approved list'; How = 'support-app' }
            'live-rights-dbinit'       = @{ Title = 'Database setup identity (id-si-dbinit): live rights match the approved list'; How = 'support-app' }
            'live-rights-sql'          = @{ Title = 'SQL identity (id-si-sql): live rights match the approved list'; How = 'support-app' }
            'live-rights-keys'         = @{ Title = 'Keys identity (id-si-keys): live rights match the approved list'; How = 'support-app' }
            'live-rights-support-read' = @{ Title = 'Support read identity (id-si-support-read): live rights match the approved list'; How = 'support-app' }
        }
        # the cfg.InstallState rows the checks read
        StateNames = @('SecretHandover', 'UpdateState', 'MailRestriction', 'MailRestrictionAttestation', 'IdentityNames', 'DbJob', 'DbJobMembership', 'SignInAppOwner', 'WebAppName', 'SupportStanding', 'DbJobSqlLeastPrivilege', 'LiveRights',
            # #1775: the portal's support level (the updater's marker) and the database setup job's support level row
            'SupportConsentPortal', 'DbJobSupportLevel')
        # an update error that names the updater's database rights (the same words Get-SIHeartbeatWarnings reads as si-upd-0802)
        DbRightsRx = '(?i)db_ddladmin|db_securityadmin|permission was denied|permission denied in database|CREATE TABLE permission|ALTER permission|not have permission'
        # a detail that looks like something to run is never sent (Invardia drops it too)
        CommandRx  = '(?i)[\r\n]|\.ps1\b|\bpwsh\b|\baz |\bInvoke-|\s-Apply\b|\b(Set|New|Grant|Remove|Add)-[A-Z]'
    } }
    , $script:SISetupSteps
}
$script:SISetupSteps = $null; $null = Get-SISetupStepsContract

function ConvertTo-SISetupStepUtc {
    <# PURE. A time as yyyy-MM-ddTHH:mm:ssZ (UTC), or '' (nothing, DBNull, not a time). #>
    param($Value)
    if ($null -eq $Value -or $Value -is [DBNull] -or "$Value".Trim() -eq '') { return '' }
    $d = $null
    if ($Value -is [datetime]) { $d = $(if ($Value.Kind -eq 'Unspecified') { [datetime]::SpecifyKind($Value, 'Utc') } else { $Value.ToUniversalTime() }) }
    else { try { $d = [datetime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { return '' } }
    $d.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
}

function New-SISetupStep {
    <# PURE. One entry in the agreed shape, or $null when the key / state / how is not one Invardia takes. The detail is
       plain text, at most 200 characters, and left out when it looks like a command. #>
    param([Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)][string]$State, [AllowEmptyString()][string]$CheckedAt = '',
          [AllowEmptyString()][string]$Detail = '', [AllowEmptyString()][string]$Since = '')
    $c = Get-SISetupStepsContract
    if ($Key -notmatch $c.KeyRx -or -not $c.Steps.Contains($Key) -or $State -notin $c.States) { return $null }
    $def = $c.Steps[$Key]
    $e = [ordered]@{ key = $Key; title = ([string]$def.Title).Substring(0, [Math]::Min(([string]$def.Title).Length, $c.TitleMax)); state = $State }
    # since = the VERSION the step exists since (framework 0.1 A) -- never a time; not known = left out (no caller knows one today)
    if ("$Since".Trim() -cmatch '^\d{1,4}(\.\d{1,6}){1,3}$' -and "$Since".Trim().Length -le 20) { $e.since = "$Since".Trim() }
    if ($def.How -in $c.Hows) { $e.how = $def.How }
    if ("$CheckedAt".Trim()) { $e.checkedAt = "$CheckedAt".Trim() }
    # a command is judged on the text as given (a line break is one of its signs), then the text is made plain
    $isCommand = ("$Detail" -match $c.CommandRx)
    $d = [regex]::Replace("$Detail", '[\x00-\x1F\x7F<>]', ' ')
    $d = [regex]::Replace($d, '\s+', ' ').Trim()
    if ($d -and -not $isCommand -and $d -notmatch $c.CommandRx) {
        if ($d.Length -gt $c.DetailMax) { $d = $d.Substring(0, $c.DetailMax - 3).TrimEnd() + '...' }
        $e.detail = $d
    }
    [pscustomobject]$e
}

function Get-SISetupStepRowValue {
    <# PURE. A cfg.InstallState row's Value by its Name ('' when there is none). Rows: objects or hashtables with Name, Value
       (and optionally UpdatedAt). #>
    param([AllowNull()][object[]]$Rows, [Parameter(Mandatory)][string]$Name, [string]$Field = 'Value')
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $n = if ($r -is [System.Collections.IDictionary]) { [string]$r['Name'] } elseif ($r.PSObject.Properties['Name']) { [string]$r.Name } else { '' }
        if ($n -ne $Name) { continue }
        $v = if ($r -is [System.Collections.IDictionary]) { $r[$Field] } elseif ($r.PSObject.Properties[$Field]) { $r.$Field } else { $null }
        if ($null -eq $v -or $v -is [DBNull]) { return '' }
        return $v
    }
    ''
}

function ConvertFrom-SISetupStepJson {
    <# PURE. A row's JSON value as an object, or $null. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if (-not "$Text".Trim()) { return $null }
    try { "$Text" | ConvertFrom-Json -ErrorAction Stop } catch { $null }
}

function Get-SISetupSteps {
    <#
        PURE. The heartbeat's setupSteps from the checks this install ran (see the file's help). Returns the entries in the
        catalog's order -- an empty array when no step could be checked (the caller then leaves the field out).
          -StateRows     cfg.InstallState rows (Name, Value[, UpdatedAt]) -- Read-SISetupStepRows
          -SupportGrant  this heartbeat's Get-SISupportGrantStatus answer (@{ Wire; Text; SessionRead }); $null = not read (left out)
          -InstallRgId   the install's own resource group id (its job settings, Get-SIHeartbeatArmScope): the wider / wrong rows'
                         approvedScope -- not known = those rows are not sent (review 3.1.113 C-1). -RightsList: tests only.
    #>
    param([AllowNull()][object[]]$StateRows, [AllowNull()]$SupportGrant, [datetime]$NowUtc = [datetime]::UtcNow, [AllowEmptyString()][string]$InstallRgId = '', $RightsList)
    $c = Get-SISetupStepsContract
    $out = New-Object System.Collections.Generic.List[object]
    $add = { param($e) if ($e -and $out.Count -lt $c.Max) { $out.Add($e) } }
    try {
        # updater-keyvault: the updater's own record of its hand-over key, every run
        $ho = ConvertFrom-SISetupStepJson ([string](Get-SISetupStepRowValue $StateRows 'SecretHandover'))
        if ($ho -and $ho.PSObject.Properties['state']) {
            $at = ConvertTo-SISetupStepUtc $(if ($ho.PSObject.Properties['checkedUtc']) { $ho.checkedUtc } else { Get-SISetupStepRowValue $StateRows 'SecretHandover' 'UpdatedAt' })
            switch ("$($ho.state)".Trim().ToLowerInvariant()) {
                'ok'      { & $add (New-SISetupStep -Key 'updater-keyvault' -State 'ok' -CheckedAt $at -Detail 'The updater read its Key Vault hand-over key on its last run.') }
                'missing' { & $add (New-SISetupStep -Key 'updater-keyvault' -State 'missing' -CheckedAt $at -Detail 'The updater may not use its Key Vault hand-over key: the updater setup must be run again with its role grants.') }
            }
        }
    } catch { }
    try {
        # updater-database: the updater's last run, as it recorded it
        $us = ConvertFrom-SISetupStepJson ([string](Get-SISetupStepRowValue $StateRows 'UpdateState'))
        if ($us) {
            $at = ConvertTo-SISetupStepUtc $(if ($us.PSObject.Properties['lastCheckUtc']) { $us.lastCheckUtc } else { Get-SISetupStepRowValue $StateRows 'UpdateState' 'UpdatedAt' })
            $err = if ($us.PSObject.Properties['error']) { "$($us.error)" } else { '' }
            if ($err -match $c.DbRightsRx) { & $add (New-SISetupStep -Key 'updater-database' -State 'missing' -CheckedAt $at -Detail 'The last update stopped on the updater''s database rights.') }
            elseif ($at) { & $add (New-SISetupStep -Key 'updater-database' -State 'ok' -CheckedAt $at -Detail 'The updater''s last run named no database-rights problem.') }
        }
    } catch { }
    # #1775 (framework SUPPORT-ACCESS-1, Invardia 2026-12-23): the support level set in the Invardia portal is None -- the
    # step then proves None is honoured: ok ONLY when the database setup job's row says the Support app's and the support
    # read's users are removed / absent everywhere AND this heartbeat's own read finds the Support app's user in no database
    $spl = ConvertFrom-SISetupStepJson ([string](Get-SISetupStepRowValue $StateRows 'SupportConsentPortal'))
    $supportNone = [bool]($spl -and $spl.PSObject.Properties['level'] -and "$($spl.level)".Trim().ToLowerInvariant() -eq 'none')
    try {
        if ($supportNone) {
            $slr = ConvertFrom-SISetupStepJson ([string](Get-SISetupStepRowValue $StateRows 'DbJobSupportLevel'))
            $slDone = [bool]($slr -and "$($slr.level)" -eq 'none' -and "$($slr.state)" -in 'removed', 'absent')
            # the sessions the job found still open after the removal (a row without these fields: an older job's, as before)
            $n = 0; $unread = $false
            if ($slDone) {
                $lefts = @(@(if ($slr.PSObject.Properties['left']) { "$($slr.left)" -split ';' | ForEach-Object { ($_ -split ':')[-1] } }) + @(if ($slr.PSObject.Properties['readLeft']) { "$($slr.readLeft)" }) | Where-Object { $_ })
                foreach ($x in $lefts) { if ($x -match '^[0-9]{1,6}$') { $n += [int]$x } else { $unread = $true } }
            }
            $seen = $false
            if ($null -ne $SupportGrant -and $SupportGrant.PSObject.Properties['Rows']) {
                foreach ($r in @($SupportGrant.Rows | Where-Object { $null -ne $_ })) {
                    $up = if ($r -is [System.Collections.IDictionary]) { [string]$r['UserPresent'] } elseif ($r.PSObject.Properties['UserPresent']) { [string]$r.UserPresent } else { '' }
                    if ($up -eq '1') { $seen = $true }
                }
            }
            $at = ConvertTo-SISetupStepUtc $(if ($slr -and $slr.PSObject.Properties['at']) { $slr.at } else { $NowUtc })
            if ($slDone -and -not $seen -and $n) { & $add (New-SISetupStep -Key 'support-grant-jit' -State 'missing' -CheckedAt $at -Detail ('Support is set to None in the Invardia portal and the database users are removed, but {0} open session(s) of support could not be ended yet; the next update run tries again.' -f $n)) }
            elseif ($slDone -and -not $seen -and $unread) { & $add (New-SISetupStep -Key 'support-grant-jit' -State 'unknown' -CheckedAt $at -Detail 'Support is set to None in the Invardia portal and the database users are removed; whether a session of support is still open is not known. The next update run looks again.') }
            elseif ($slDone -and -not $seen) { & $add (New-SISetupStep -Key 'support-grant-jit' -State 'ok' -CheckedAt $at -Detail 'Support is set to None in the Invardia portal: no Invardia access. The Support app''s and the support read''s database users are absent everywhere; the support read is not used.') }
            else { & $add (New-SISetupStep -Key 'support-grant-jit' -State 'missing' -CheckedAt $at -Detail 'Support is set to None in the Invardia portal, but the Support app''s or the support read''s database user is still there; the updater''s database setup job removes it.') }
        }
    } catch { }
    try {
        # support-grant-jit: this heartbeat's own read of the support grant's status (every product database)
        if ($null -ne $SupportGrant -and -not $supportNone) {
            $wire = if ($SupportGrant.PSObject.Properties['Wire']) { $SupportGrant.Wire } else { $null }
            $text = if ($SupportGrant.PSObject.Properties['Text']) { [string]$SupportGrant.Text } else { '' }
            $at = ConvertTo-SISetupStepUtc $NowUtc
            if ($wire) {
                $ro = if ($wire -is [System.Collections.IDictionary]) { $wire['readOnly'] } else { $wire.readOnly }
                if ($ro -eq $true) {
                    # #1151 SEC-01: installed is not enough -- the standing admin must be gone too (the updater's row)
                    $ss = ConvertFrom-SISetupStepJson ([string](Get-SISetupStepRowValue $StateRows 'SupportStanding'))
                    $ssState = if ($ss -and $ss.PSObject.Properties['state']) { "$($ss.state)".Trim().ToLowerInvariant() } else { '' }
                    $ssWhy = if ($ss -and $ss.PSObject.Properties['why']) { "$($ss.why)".Trim() } else { '' }
                    if ($ssState -eq 'missing') { & $add (New-SISetupStep -Key 'support-grant-jit' -State 'missing' -CheckedAt $at -Detail ('Installed, but ' + $(if ($ssWhy) { $ssWhy.Substring(0, 1).ToLowerInvariant() + $ssWhy.Substring(1) } else { 'standing support admin remains.' }))) }
                    elseif ($SupportGrant.PSObject.Properties['SessionRead'] -and "$($SupportGrant.SessionRead)" -eq 'no') { & $add (New-SISetupStep -Key 'support-grant-jit' -State 'missing' -CheckedAt $at -Detail 'Installed, but the jobs may not read which support session is open: a repair or an added person is refused until the next update has given that right.') }
                    elseif ($ssState -eq 'unknown' -and $ss.PSObject.Properties['hold'] -and "$($ss.hold)" -eq 'owners-ok, pim-unread') { & $add (New-SISetupStep -Key 'support-grant-jit' -State 'unknown' -CheckedAt $at -Detail 'Installed; no standing db_owner, membership or ownership; the PIM-for-Groups part is read only by the Support-app step.') }
                    elseif ($ssState -eq 'unknown') { & $add (New-SISetupStep -Key 'support-grant-jit' -State 'unknown' -CheckedAt $at -Detail 'Installed; whether standing support admin remains could not be read.') }
                    elseif ($ssState -eq 'ok') { & $add (New-SISetupStep -Key 'support-grant-jit' -State 'ok' -CheckedAt $at -Detail 'Installed in every database; the read-only role is held; no standing admin.') }
                    else { & $add (New-SISetupStep -Key 'support-grant-jit' -State 'ok' -CheckedAt $at -Detail 'Installed in every database; the read-only role is held.') }
                }
                elseif ($ro -eq $false) { & $add (New-SISetupStep -Key 'support-grant-jit' -State 'missing' -CheckedAt $at -Detail 'The read-only support role or the just-in-time grant is missing in at least one database.') }
                else { & $add (New-SISetupStep -Key 'support-grant-jit' -State 'unknown' -CheckedAt $at -Detail 'At least one database could not be read.') }
            } elseif ($text -match 'no support grant procedures yet') {
                & $add (New-SISetupStep -Key 'support-grant-jit' -State 'missing' -CheckedAt $at -Detail 'The just-in-time support grant is not installed yet (one Invardia support session).')
            } elseif ($text -match 'could not be read') {
                & $add (New-SISetupStep -Key 'support-grant-jit' -State 'unknown' -CheckedAt $at -Detail 'The support grant''s status could not be read.')
            }
        }
    } catch { }
    try {
        # mail-send-right: the restriction the mail setup recorded (+ an administrator's attestation); no record = no mail set up
        $mr = ConvertFrom-SISetupStepJson ([string](Get-SISetupStepRowValue $StateRows 'MailRestriction'))
        $att = [string](Get-SISetupStepRowValue $StateRows 'MailRestrictionAttestation')
        if ($mr -and $mr.PSObject.Properties['state']) {
            $at = ConvertTo-SISetupStepUtc (Get-SISetupStepRowValue $StateRows 'MailRestriction' 'UpdatedAt')
            switch ("$($mr.state)".Trim().ToLowerInvariant()) {
                { $_ -in @('verified', 'legacy-policy') } { & $add (New-SISetupStep -Key 'mail-send-right' -State 'ok' -CheckedAt $at -Detail 'Sending is restricted to the shared mailbox and verified.') }
                'unverified' {
                    if ("$att".Trim()) { & $add (New-SISetupStep -Key 'mail-send-right' -State 'ok' -CheckedAt $at -Detail 'Restricted to the shared mailbox; an administrator attested it.') }
                    else { & $add (New-SISetupStep -Key 'mail-send-right' -State 'unknown' -CheckedAt $at -Detail 'Restricted, but not verified: no test mailbox and no attestation.') }
                }
                'unrestricted' { & $add (New-SISetupStep -Key 'mail-send-right' -State 'missing' -CheckedAt $at -Detail 'The send right is not restricted to the shared mailbox; sending is refused until it is.') }
                'not-granted'  { & $add (New-SISetupStep -Key 'mail-send-right' -State 'missing' -CheckedAt $at -Detail 'SecurityInsight may not send as the shared mailbox yet.') }
                'error'        { & $add (New-SISetupStep -Key 'mail-send-right' -State 'unknown' -CheckedAt $at -Detail 'The restriction check failed; it runs again with the mail setup.') }
            }
        }
    } catch { }
    try {
        # identity-names: the identity move's own check of every role (name, kind, object id per role in the row)
        $idn = ConvertFrom-SISetupStepJson ([string](Get-SISetupStepRowValue $StateRows 'IdentityNames'))
        $roles = if ($idn -and $idn.PSObject.Properties['roles']) { $idn.roles } else { $null }
        if ($roles) {
            $parts = New-Object System.Collections.Generic.List[string]; $states = New-Object System.Collections.Generic.List[string]
            foreach ($p in @($roles.PSObject.Properties)) {
                $st = if ($p.Value -and $p.Value.PSObject.Properties['state']) { "$($p.Value.state)".Trim().ToLowerInvariant() } else { 'unknown' }
                if ($st -notin 'ok', 'missing', 'unknown') { $st = 'unknown' }
                $states.Add($st)
                $nm = if ($p.Value -and $p.Value.PSObject.Properties['name']) { "$($p.Value.name)".Trim() } else { '' }
                $parts.Add($(if ($st -eq 'ok' -or -not $nm) { '{0} {1}' -f $p.Name, $st } else { '{0} {1} ({2})' -f $p.Name, $st, $nm }))
            }
            if ($states.Count) {
                $all = if ($states -contains 'missing') { 'missing' } elseif ($states -contains 'unknown') { 'unknown' } else { 'ok' }
                $at = ConvertTo-SISetupStepUtc $(if ($idn.PSObject.Properties['checkedUtc']) { $idn.checkedUtc } else { Get-SISetupStepRowValue $StateRows 'IdentityNames' 'UpdatedAt' })
                & $add (New-SISetupStep -Key 'identity-names' -State $all -CheckedAt $at -Detail ('Identities: ' + ($parts -join ', ') + '.'))
            }
        }
    } catch { }
    try {
        # db-job (framework SEC-08, Invardia DESIGN ch 12 point 5): the database setup job caj-si-dbinit's own result row
        # (written by the job; 'waiting' by the updater while the job's identity is not proven a member of the admin group)
        $dj = ConvertFrom-SISetupStepJson ([string](Get-SISetupStepRowValue $StateRows 'DbJob'))
        if ($dj -and $dj.PSObject.Properties['state']) {
            $at = ConvertTo-SISetupStepUtc $(if ($dj.PSObject.Properties['at']) { $dj.at } else { Get-SISetupStepRowValue $StateRows 'DbJob' 'UpdatedAt' })
            $why = if ($dj.PSObject.Properties['why']) { "$($dj.why)".Trim() } else { '' }
            # framework §4.5 SQL-ADMIN-GROUP G4: the updater's own check of the job identity's membership (its own row)
            $mb = ConvertFrom-SISetupStepJson ([string](Get-SISetupStepRowValue $StateRows 'DbJobMembership'))
            $mbState = if ($mb -and $mb.PSObject.Properties['state']) { "$($mb.state)".Trim().ToLowerInvariant() } else { '' }
            $mbEnd = if ($mb -and $mb.PSObject.Properties['end']) { ConvertTo-SISetupStepUtc $mb.end } else { '' }
            $mbAt = if ($mb -and $mb.PSObject.Properties['at']) { ConvertTo-SISetupStepUtc $mb.at } else { '' }
            if ($mbState -eq 'gone') {
                & $add (New-SISetupStep -Key 'db-job' -State 'missing' -CheckedAt $(if ($mbAt) { $mbAt } else { $at }) -Detail 'Its identity is no longer a member of the SQL admin group; updates are held until it is again.')
            }
            else { switch ("$($dj.state)".Trim().ToLowerInvariant()) {
                'ok'      {
                    if ($mbState -eq 'renewal-failed') { & $add (New-SISetupStep -Key 'db-job' -State 'ok' -CheckedAt $at -Detail ('Its last run read back every database user. Its SQL admin group membership{0} could not be renewed yet; the updater tries again.' -f $(if ($mbEnd) { ' ends ' + $mbEnd.Substring(0, 10) + ' and' } else { '' }))) }
                    else { & $add (New-SISetupStep -Key 'db-job' -State 'ok' -CheckedAt $at -Detail 'Its last run read back every database user of the install.') }
                }
                'failed'  { & $add (New-SISetupStep -Key 'db-job' -State 'missing' -CheckedAt $at -Detail ('Its last run failed' + $(if ($why) { ': ' + $why } else { '.' }))) }
                'waiting' { & $add (New-SISetupStep -Key 'db-job' -State 'missing' -CheckedAt $at -Detail 'Not run yet: its identity must be added once to the SQL admin group.') }
            } }
        }
    } catch { }
    try {
        # signin-app-owner: the updater's owner step (SignInAppOwner) -- owned, or which Support-app step it waits for
        $so = ConvertFrom-SISetupStepJson ([string](Get-SISetupStepRowValue $StateRows 'SignInAppOwner'))
        if ($so -and $so.PSObject.Properties['state']) {
            $at = ConvertTo-SISetupStepUtc $(if ($so.PSObject.Properties['checkedUtc']) { $so.checkedUtc } else { Get-SISetupStepRowValue $StateRows 'SignInAppOwner' 'UpdatedAt' })
            switch ("$($so.state)".Trim().ToLowerInvariant()) {
                'owned'              { & $add (New-SISetupStep -Key 'signin-app-owner' -State 'ok' -CheckedAt $at -Detail 'Owned by the updater.') }
                'owned-support-kept' { & $add (New-SISetupStep -Key 'signin-app-owner' -State 'ok' -CheckedAt $at -Detail 'Owned by the updater.') }
                'needs-support-step' { & $add (New-SISetupStep -Key 'signin-app-owner' -State 'missing' -CheckedAt $at -Detail 'Waiting for a Support-app step that adds the updater as an owner.') }
                'needs-permission'   { & $add (New-SISetupStep -Key 'signin-app-owner' -State 'missing' -CheckedAt $at -Detail 'Waiting for a Support-app step that grants the updater Application.ReadWrite.OwnedBy.') }
                'proof-failed'       { & $add (New-SISetupStep -Key 'signin-app-owner' -State 'missing' -CheckedAt $at -Detail 'The updater owns it but could not prove it may change it; it tries again.') }
                'unknown'            { & $add (New-SISetupStep -Key 'signin-app-owner' -State 'unknown' -CheckedAt $at -Detail 'The updater could not check who owns it.') }
            }
        }
    } catch { }
    try {
        # web-app-name: the updater's move step (WebAppName); 'awaiting-signin-proof' = waiting for the first sign-in
        $wn = ConvertFrom-SISetupStepJson ([string](Get-SISetupStepRowValue $StateRows 'WebAppName'))
        if ($wn -and $wn.PSObject.Properties['state']) {
            $at = ConvertTo-SISetupStepUtc $(if ($wn.PSObject.Properties['checkedUtc']) { $wn.checkedUtc } else { Get-SISetupStepRowValue $StateRows 'WebAppName' 'UpdatedAt' })
            $st = "$($wn.state)".Trim().ToLowerInvariant()
            # web app names are not aligned (existing installs keep theirs): the step is 'missing' ONLY for a move back to
            # ca-si-management that is under way and stuck; kept / held / a row without a target / a row of an older release
            # that moved toward ca-si-web = n/a
            $toMgmt = $wn.PSObject.Properties['to'] -and "$($wn.to)".Trim() -ieq 'ca-si-management'
            $stepState = if ($st -eq 'moved') { 'ok' } elseif ($st -in 'forwarding', 'awaiting-signin-proof' -and $toMgmt) { 'ok' } elseif ($toMgmt -and $st -notin 'kept', 'held', '') { 'missing' } else { 'n/a' }
            $detail = if ($stepState -eq 'n/a') { 'This install keeps its web app name; nothing to move.' } else { switch ($st) {
                'moved'                 { 'The web app runs as ca-si-management.' }
                'kept'                  { 'This install keeps its web app name; nothing to move.' }
                'held'                  { 'A second web app exists beside the web app but is not in use; nothing is changed until the move is finished or undone.' }
                'forwarding'            { 'The web app runs as ca-si-management again; ca-si-web sends people there for a few days, then it is removed.' }
                'awaiting-signin-proof' { 'The web app runs as ca-si-management again; ca-si-web sends people there and is removed after the first sign-in.' }
                'waiting-owner'         { 'Waiting for the updater to own the web sign-in app; the web app keeps serving as it is.' }
                'custom-domain'         { 'ca-si-management is ready; the custom domain on ca-si-web is moved by a Support-app step first.' }
                'public-address'        { 'ca-si-management is ready; the public address setting names a custom host, so ca-si-web stays until it is changed.' }
                default                 { 'Not moved yet (' + $st + '); the old web app keeps serving and the next update tries again.' }
            } }
            & $add (New-SISetupStep -Key 'web-app-name' -State $stepState -CheckedAt $at -Detail $detail)
        }
    } catch { }
    try {
        # sql-least-privilege (framework §12.23): the database setup job's own least-privilege row; no row = left out
        $lp = ConvertFrom-SISetupStepJson ([string](Get-SISetupStepRowValue $StateRows 'DbJobSqlLeastPrivilege'))
        if ($lp -and $lp.PSObject.Properties['state']) {
            $at = ConvertTo-SISetupStepUtc $(if ($lp.PSObject.Properties['at']) { $lp.at } else { Get-SISetupStepRowValue $StateRows 'DbJobSqlLeastPrivilege' 'UpdatedAt' })
            $cnt = if ($lp.PSObject.Properties['n']) { [int]$lp.n } else { 0 }
            $st = "$($lp.state)".Trim().ToLowerInvariant()
            $map = switch ($st) {
                'applied'            { @('ok', ('Applied: {0} broad membership(s) removed; each identity read back with its own role.' -f $cnt)) }
                'already'            { @('ok', 'In force: no broad membership is left; the replacement grants read back.') }
                'kept'               { @('ok', ('The own role is in place; {0} broad membership(s) are not needed any more and stay.' -f $cnt)) }
                'planned'            { @('ok', ('Read only: {0} broad membership(s) are not needed and stay.' -f $cnt)) }
                'back'               { @('n/a', 'Switched off again: the broad memberships are back, read back.') }
                'refused'            { @('missing', 'The last request was refused; nothing changed.') }
                'not-ready'          { @('missing', 'The own database role is not complete yet; the next update checks again.') }
                'restored'           { @('missing', 'A loss was found after the change; everything was restored and read back.') }
                'restore-incomplete' { @('missing', 'A loss was found and the restore is not complete; Invardia support restores it.') }
                default              { @('unknown', 'The last run did not complete; the next update tries again.') }
            }
            & $add (New-SISetupStep -Key 'sql-least-privilege' -State $map[0] -CheckedAt $at -Detail $map[1])
        }
    } catch { }
    try {
        # live-rights / live-rights-<role> (framework RIGHTS-1.8): the updater's live read of every identity against the list
        # (cfg.InstallState 'LiveRights', setup\_shared\SI-LiveRights.ps1); no row = no read yet = left out
        foreach ($e in @(Get-SISetupLiveRightsSteps -Row ([string](Get-SISetupStepRowValue $StateRows 'LiveRights')) -SupportNone $supportNone -InstallRgId $InstallRgId -RightsList $RightsList -NowUtc $NowUtc)) { & $add $e }
    } catch { }
    $out.ToArray()
}

function New-SISetupWiderRow {
    <#
        PURE. framework RIGHTS-NO-GAPS-1 / UPDATER-LEAST-PRIV-1 point 4 (Invardia's exact shape 2026-12-23): ONE row per right
        held wider than declared, under a key of its own live-rights-wider-<role>-<n> (n = 1, 2, ... per assignment of that role,
        in a stable order: heldScope, then the role id -- so a 'missing' row and a 'wider' row never share a key; the same pattern
        as PIM and ScheduleIT): { key, title, state 'wider', how, checkedAt?, identity, role, heldScope, approvedScope, detail }
        -- every value a string:
          identity       the standard name id-si-<role> (never a GUID alone); principalId? = the principal's object GUID
          role           the role definition GUID (never a role name -- Invardia refuses a custom role name)
          heldScope      the full ARM scope id where it sits (/subscriptions/<id>, /providers/Microsoft.Management/
                         managementGroups/<id>, or '/' for the tenant root)
          approvedScope  the full ARM id of the install's resource group (/subscriptions/<id>/resourceGroups/<rg>)
        A value not in that form = NO row ($null; never a guess on the wire). Sent with every heartbeat's setupSteps (Invardia
        2026-12-23: its heartbeat never refuses a setupSteps row it does not know yet; no switch). -Wider: a LiveRights wider[]
        entry (identity, roleId, heldScope, approvedScope, text); -Identity: the role's identity when the entry names none;
        -StepKey: the role's live-rights step (its title).
        SECURITY (review 3.1.113 C-1: the row steers a privileged grant by Invardia's fix tool -- never a stored, possibly
        changed value): approvedScope is ALWAYS -InstallRgId, the install's own resource group from its own job settings, never
        the stored record's (not known = no row); a 'wrong' row is sent only for the install's own resource group (heldScope =
        -InstallRgId), and its approvedCondition is -ApprovedCondition, rebuilt by the caller from the SHIPPED role block.
    #>
    param([Parameter(Mandatory)][string]$Key, [AllowEmptyString()][string]$StepKey = '', [AllowEmptyString()][string]$Identity, [Parameter(Mandatory)]$Wider, [AllowEmptyString()][string]$CheckedAt = '',
          [ValidateSet('wider', 'wrong')][string]$State = 'wider', [AllowEmptyString()][string]$InstallRgId = '', [AllowEmptyString()][string]$ApprovedCondition = '',
          [AllowEmptyCollection()][string[]]$IdentityNames = @(),
          # framework RIGHTS-NO-GAPS-1 v2 pt 6 (review 3.1.113 S3): a wider right with NO approved row of the role at the install's
          # resource group, or held in another resource group (lateral) -- approvedScope is null: Invardia removes it, nothing to keep
          [switch]$RemoveOnly)
    $c = Get-SISetupStepsContract
    # (case-sensitive: a key is lower case on the wire)
    if ($Key -cnotmatch $c.KeyRx -or $Key -cnotmatch ('^live-rights-{0}-[a-z0-9-]+-\d+$' -f $State)) { return $null }
    $def = if ($StepKey -and $c.Steps.Contains($StepKey)) { $c.Steps[$StepKey] } else { $null }
    $what = if ($State -eq 'wrong') { 'a right held without SecurityInsight''s condition' } else { 'a right held wider than declared' }
    $t0 = if ($def) { '{0}: {1}' -f [string]$def.Title, $what } else { $what.Substring(0, 1).ToUpperInvariant() + $what.Substring(1) }
    $title = $t0.Substring(0, [Math]::Min($t0.Length, $c.TitleMax))
    $plain = { param($s) [regex]::Replace("$s", '[\x00-\x1F\x7F<>]', ' ').Trim() }
    $guid = '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    $id = if ($Wider.PSObject.Properties['identity'] -and "$($Wider.identity)".Trim()) { "$($Wider.identity)".Trim() } else { "$Identity".Trim() }
    $rid = if ($Wider.PSObject.Properties['roleId']) { "$($Wider.roleId)".Trim().ToLowerInvariant() } else { '' }
    $held = "$($Wider.heldScope)".Trim(); $appr = "$InstallRgId".Trim().TrimEnd('/')   # (never the stored approvedScope)
    # (Invardia 2026-12-23) identity is ALWAYS the identity's actual NAME -- its standard name id-si-<role> or a name on SI's ONE
    # declared old-name list (engine\_shared\SI-InstallNames.ps1 Get-SIInstallOldIdentityNames: installs keep their old names,
    # #1755); a GUID alone or a name on neither list = no row (its fix tool refuses a GUID-only row). -IdentityNames: the names
    # this role's identity may have (the caller's); none given = the standard form or any declared old name. The object id may
    # ride along as principalId (compared, never used).
    $names = @($IdentityNames | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    if (-not $names.Count) {
        if (-not (Get-Command -Name Get-SIInstallOldIdentityNames -ErrorAction SilentlyContinue)) { $inl = Join-Path $PSScriptRoot 'SI-InstallNames.ps1'; if (Test-Path -LiteralPath $inl) { . $inl } }
        $oldAll = if (Get-Command -Name Get-SIInstallOldIdentityNames -ErrorAction SilentlyContinue) { $tb = Get-SIInstallOldIdentityNames; @($tb.Keys | ForEach-Object { @($tb[$_]) }) } else { @() }
        if ($id -cnotmatch '^id-si-[a-z0-9-]{1,40}$' -and $oldAll -notcontains $id) { return $null }
    } elseif ($names -notcontains $id) { return $null }
    if ($id -match $guid) { return $null }
    $prin = if ($Wider.PSObject.Properties['principalId']) { "$($Wider.principalId)".Trim().ToLowerInvariant() } else { '' }
    if ($prin -and $prin -notmatch $guid) { $prin = '' }
    if ($rid -notmatch $guid) { return $null }
    if ($held -ne '/' -and $held -notmatch '(?i)^/subscriptions/[0-9a-f-]{36}$' -and $held -notmatch '(?i)^/providers/Microsoft\.Management/managementGroups/[A-Za-z0-9._()-]{1,90}$' -and
        $held -notmatch '(?i)^/subscriptions/[0-9a-f-]{36}/resourceGroups/[-\w._()]{1,90}(/providers/[A-Za-z0-9._()-]+(/[A-Za-z0-9._()-]+)+)?$') { return $null }
    if ($appr -notmatch '(?i)^/subscriptions/[0-9a-f-]{36}/resourceGroups/[-\w._()]{1,90}$') { return $null }
    $d = & $plain $(if ($State -eq 'wrong') { "wrong; Invardia support replaces it with SecurityInsight's condition: $($Wider.text)" } else { "wider than declared; it stays, please check it: $($Wider.text)" })
    if ($d.Length -gt $c.DetailMax) { $d = $d.Substring(0, $c.DetailMax - 3).TrimEnd() + '...' }
    $e = [ordered]@{ key = $Key; title = $title; state = $State; how = 'support-app' }
    if ("$CheckedAt".Trim()) { $e.checkedAt = "$CheckedAt".Trim() }
    $e.identity = [string]$id
    if ($prin) { $e.principalId = [string]$prin }
    $e.role = [string]$rid; $e.heldScope = [string]$held; $e.approvedScope = $(if ($RemoveOnly -and $State -eq 'wider') { $null } else { [string]$appr })
    # the WRONG row only (Invardia 2026-12-23): approvedCondition = the EXACT condition text the rights list requires, byte for
    # byte (its line breaks kept -- Invardia's fix tool grants with it); a wrong row without one is no row at all
    if ($State -eq 'wrong') {
        if ($held.TrimEnd('/') -ine $appr) { return $null }   # the install's own resource group, or no row
        $ac = "$ApprovedCondition"
        if (-not $ac.Trim() -or $ac -notmatch 'GuidEquals') { return $null }
        $e.approvedCondition = $ac
    }
    $e.detail = $d
    [pscustomobject]$e
}

function Get-SISetupShippedRoleInfo {
    <#
        What the SHIPPED role block of this copy says about -Role (setup\_shared\si-identity-rights.json through
        setup\_shared\SI-RightRemoval.ps1 Read-SIRightsList -- or -RightsList, tests): @{ Loaded; StandardName (the role's
        standard identity name, id-si-<role>); RbacRoleId (the role definition id of its conditioned RBAC Administrator row);
        Condition (setup\_shared\SI-LiveRights.ps1 Get-SILiveRightsApprovedRbacCondition over that row) } -- reviews 3.1.113
        C-1 / C-2: what steers a grant or a removal by Invardia's fix tool comes from here, never from the stored record.
        Loaded = $false when the list or the builder is not there (a copy without the list). Never throws.
    #>
    param([Parameter(Mandatory)][string]$Role, $RightsList)
    $none = [pscustomobject]@{ Loaded = $false; StandardName = ''; OldNames = @(); RbacRoleId = ''; Condition = ''; InstallRgRoleIds = @() }
    try {
        $sh = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'setup', '_shared')
        if (-not (Get-Command -Name Get-SILiveRightsApprovedRbacCondition -ErrorAction SilentlyContinue)) { $f = Join-Path $sh 'SI-LiveRights.ps1'; if (Test-Path -LiteralPath $f) { . $f } }
        $l = $RightsList
        if ($null -eq $l) {
            if (-not (Get-Command -Name Read-SIRightsList -ErrorAction SilentlyContinue)) { $f = Join-Path $sh 'SI-RightRemoval.ps1'; if (Test-Path -LiteralPath $f) { . $f } }
            if (Get-Command -Name Read-SIRightsList -ErrorAction SilentlyContinue) { $l = Read-SIRightsList }
        }
        if (-not $l -or -not (Get-Command -Name Get-SILiveRightsApprovedRbacCondition -ErrorAction SilentlyContinue)) { return $none }
        $id = @(@($l.identities) | Where-Object { $_ -and "$($_.role)" -eq $Role })[0]
        if (-not $id) { return $none }
        $row = @(@($id.rights) | Where-Object { $_ -and $_.PSObject.Properties['conditionAssignAdds'] })[0]
        [pscustomobject]@{ Loaded = $true; StandardName = "$($id.standardName)".Trim()
            # the role's declared OLD names, literal ones only (a pattern entry -- '<', '^', '(' -- is never a name)
            OldNames = @(@($id.oldNames) | ForEach-Object { "$_".Trim() } | Where-Object { $_ -and $_ -notmatch '[<^(]' })
            RbacRoleId = $(if ($row) { "$($row.roleDefinitionId)".Trim().ToLowerInvariant() } else { '' })
            Condition = $(if ($row) { [string](Get-SILiveRightsApprovedRbacCondition -Row $row) } else { '' })
            # review 3.1.113 S3: the role definition ids this role holds by an approved row AT the install's resource group
            InstallRgRoleIds = @(@($id.rights) | Where-Object { $_ -and "$($_.roleDefinitionId)".Trim() -and "$($_.scope)".Trim() -match '^install-rg\b' } | ForEach-Object { "$($_.roleDefinitionId)".Trim().ToLowerInvariant() } | Select-Object -Unique) }
    } catch { $none }
}

function Get-SISetupShippedRbacCondition {
    <# The condition the SHIPPED role block requires on -Role's conditioned RBAC Administrator ('' when none) -- Get-SISetupShippedRoleInfo. #>
    param([Parameter(Mandatory)][string]$Role, $RightsList)
    [string](Get-SISetupShippedRoleInfo -Role $Role -RightsList $RightsList).Condition
}

function Write-SISetupStepsWarningDaily {
    <# A warning of the live-rights rows at most ONCE A DAY per install (review 3.1.113 W1): on the heartbeat of the 00:00-00:29 UTC
       half hour, once per process within it (the pattern of Test-SIHeartbeatLastRunSayCap) -- never on every half-hourly beat. #>
    param([Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)][string]$Text, [datetime]$NowUtc = [datetime]::UtcNow)
    $u = if ($NowUtc.Kind -eq [DateTimeKind]::Unspecified) { $NowUtc } else { $NowUtc.ToUniversalTime() }
    if (-not ($u.Hour -eq 0 -and $u.Minute -lt 30)) { return }
    if ($null -eq $global:SI_SetupStepsSaid) { $global:SI_SetupStepsSaid = @{} }
    $day = $u.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    if ("$($global:SI_SetupStepsSaid[$Key])" -eq $day) { return }
    $global:SI_SetupStepsSaid[$Key] = $day
    Write-Warning $Text
}

function Get-SISetupLiveRightsSteps {
    <#
        PURE. The live-rights steps from the 'LiveRights' row: one per identity role the read reached (a role the catalog does
        not know is left out) and the summary 'live-rights' -- the worst of them, 'unknown' when the read reached no identity.
        A right that is wider than, wrong for or not on the approved list is never summed up as 'ok': the state is 'unknown' (the
        report knows no other word for it) and the detail names the right.
        Details in the framework's words: "missing (Invardia support grants it): ..." / "wider than declared (Invardia support
        removes it): ..." / "also holds (reported only): ...". Each wider-than-declared right is ALSO one row of its own,
        key live-rights-wider-<role>-<n> (New-SISetupWiderRow), right after its role's row.
    #>
    param([AllowEmptyString()][string]$Row,
          # #1775: the support level is None -- the support read has no database user by the customer's choice: its step is
          # n/a (said) and it counts for nothing in the summary
          [bool]$SupportNone = $false,
          [AllowEmptyString()][string]$InstallRgId = '', $RightsList, [datetime]$NowUtc = [datetime]::UtcNow)
    $lr = ConvertFrom-SISetupStepJson $Row
    if (-not $lr) { return }
    $c = Get-SISetupStepsContract
    $at = ConvertTo-SISetupStepUtc $(if ($lr.PSObject.Properties['checkedUtc']) { $lr.checkedUtc } else { '' })
    $list = New-Object System.Collections.Generic.List[object]
    $states = New-Object System.Collections.Generic.List[string]; $notSo = New-Object System.Collections.Generic.List[string]; $unreadAny = $false
    $roles = if ($lr.PSObject.Properties['roles'] -and $lr.roles) { @($lr.roles.PSObject.Properties) } else { @() }
    foreach ($p in $roles) {
        $key = 'live-rights-' + $p.Name
        if (-not $c.Steps.Contains($key)) { continue }
        if ($SupportNone -and $p.Name -eq 'support-read') { $list.Add((New-SISetupStep -Key $key -State 'n/a' -CheckedAt $at -Detail 'Support is set to None in the Invardia portal: the support read has no database user, by the customer''s choice.')); continue }
        $v = $p.Value
        $st = "$($v.state)".Trim().ToLowerInvariant(); if ($st -notin 'ok', 'missing', 'unknown') { $st = 'unknown' }
        $parts = New-Object System.Collections.Generic.List[string]
        if (@($v.missing).Count) { $parts.Add('missing (Invardia support grants it): ' + (@($v.missing) -join ', ')) }
        # a right held wider than declared (UPDATER-LEAST-PRIV-1 point 4): said here in plain words, and one structured row each
        # (state 'wider', its own key) -- in a stable order: heldScope, then the role id
        $wd = @(@($(if ($v.PSObject.Properties['wider']) { @($v.wider) | Where-Object { $_ } })) | Sort-Object -Property @{ Expression = { "$($_.heldScope)".ToLowerInvariant() } }, @{ Expression = { "$($_.roleId)".ToLowerInvariant() } })
        $wTexts = @($wd | ForEach-Object { "$($_.text)" } | Where-Object { $_ })
        if ($wTexts.Count) { $parts.Add('wider than declared; it stays, please check it: ' + ($wTexts -join ', ')) }
        # the updater's RBAC Administrator without SecurityInsight's condition (review 3.1.113 S-5): one row each, state 'wrong'
        $wg = @(@($(if ($v.PSObject.Properties['wrong']) { @($v.wrong) | Where-Object { $_ } })) | Sort-Object -Property @{ Expression = { "$($_.heldScope)".ToLowerInvariant() } }, @{ Expression = { "$($_.roleId)".ToLowerInvariant() } })
        $gTexts = @($wg | ForEach-Object { "$($_.text)" } | Where-Object { $_ })
        if ($gTexts.Count) { $parts.Add('wrong; Invardia support replaces it with SecurityInsight''s condition: ' + ($gTexts -join ', ')) }
        $uTexts = @($(if ($v.PSObject.Properties['unlisted']) { $v.unlisted }) | ForEach-Object { "$_" } | Where-Object { $_ })
        if ($uTexts.Count) { $parts.Add('not on the approved list; it stays, please check it: ' + ($uTexts -join ', ')) }
        if ($st -eq 'unknown') { $unreadAny = $true }
        $bad = @($wTexts) + @($gTexts) + @($uTexts)
        if ($bad.Count) { $notSo.Add(('{0}: {1}' -f $p.Name, ($bad -join ', '))); if ($st -eq 'ok') { $st = 'unknown' } }
        $states.Add($st)
        $ex = @(@($v.extra) | Where-Object { $_ -and $wTexts -notcontains "$_" -and $uTexts -notcontains "$_" })
        if ($ex.Count) { $parts.Add('also holds (reported only): ' + ($ex -join ', ')) }
        if (-not $parts.Count) { $parts.Add($(if ($st -eq 'ok') { 'Holds every right of the approved list that the updater can read.' } else { 'Not every kind of right could be read; the next update reads again.' })) }
        $list.Add((New-SISetupStep -Key $key -State $st -CheckedAt $at -Detail ($parts -join '; ')))
        # reviews 3.1.113 C-1 / C-2: what these rows steer (a grant, a removal by Invardia's fix tool) comes from the SHIPPED role
        # block and the install's own resource group, never from the stored record; a stored entry that disagrees = no row, said
        # at most once a day (W1)
        $info = if ($wd.Count -or $wg.Count) { Get-SISetupShippedRoleInfo -Role $p.Name -RightsList $RightsList } else { $null }
        if (($wd.Count -or $wg.Count) -and -not $info.Loaded) {
            Write-SISetupStepsWarningDaily -NowUtc $NowUtc -Key ('list:' + $p.Name) -Text ('live rights {0}: the approved rights list of this copy could not be loaded -- no wider / wrong row is sent' -f $p.Name)
            $wd = @(); $wg = @()
        }
        $rgL = "$InstallRgId".Trim().TrimEnd('/').ToLowerInvariant()
        $tampered = $false
        # the names this role's identity may have: EXACTLY what the hand-over role block declares for THIS role -- its standard
        # name and its literal old names (Invardia checks the row against its own copy; an old name of another role = no row).
        # SIv3-SetupSteps holds the block's old names and SI's one old-name list (Get-SIInstallOldIdentityNames) to the same set.
        $idNames = if ($info -and $info.Loaded) { @(@($info.StandardName) + @($info.OldNames) | Where-Object { "$_".Trim() }) } else { @() }
        # a stored place that is not this install's own (a 'wrong' entry sits at the install's resource group, and that group is the approved
        # place of every entry): the record was changed
        $other = { param($e, $f) $pl = "$(if ($e.PSObject.Properties[$f]) { $e.$f })".Trim().TrimEnd('/'); [bool]($rgL -and $pl -and $pl -ine $rgL) }
        if (@($wd | Where-Object { & $other $_ 'approvedScope' }).Count -or @($wg | Where-Object { (& $other $_ 'approvedScope') -or (& $other $_ 'heldScope') }).Count) { $tampered = $true }
        $n = 0
        foreach ($x in $wd) {
            # a wider row steers a removal: only the role's OWN identity, and only a right held OUTSIDE the install's resource group
            $hs = "$($x.heldScope)".Trim().TrimEnd('/').ToLowerInvariant()
            $nm = @($idNames | Where-Object { $_ -ieq "$($x.identity)".Trim() })[0]
            if (-not $nm) { $tampered = $true; continue }
            if ($rgL -and ($hs -eq $rgL -or $hs.StartsWith($rgL + '/'))) { $tampered = $true; continue }
            $x2 = $x.PSObject.Copy(); $x2 | Add-Member -NotePropertyName identity -NotePropertyValue $nm -Force
            # review 3.1.113 S3 (RIGHTS-NO-GAPS-1 v2 pt 6): approvedScope = the install's resource group ONLY where the role has an
            # approved row there AND the held scope contains it (its subscription, a management group, the tenant root); a lateral
            # scope (another resource group) or a role with no such row = remove only (approvedScope null)
            # (above it = its subscription, a management group or the tenant root -- the rule of SI-LiveRights.ps1 Get-SILiveRightsWiderScope,
            # written out here: that library is loaded inside Get-SISetupShippedRoleInfo, so its functions are not seen here)
            $hsx = "$($x.heldScope)".Trim().TrimEnd('/').ToLowerInvariant(); $subx = ($rgL -split '/resourcegroups/', 2)[0]
            $above = [bool]($rgL -and (($hsx -eq '') -or ($hsx -eq $subx) -or $hsx.StartsWith('/providers/microsoft.management/managementgroups/')))
            $keep = [bool]($info -and $info.Loaded -and @($info.InstallRgRoleIds) -contains "$($x.roleId)".Trim().ToLowerInvariant() -and $above)
            $n++; $list.Add((New-SISetupWiderRow -Key ('live-rights-wider-{0}-{1}' -f $p.Name, $n) -StepKey $key -Identity $nm -Wider $x2 -CheckedAt $at -InstallRgId $InstallRgId -IdentityNames $idNames -RemoveOnly:(-not $keep)))
        }
        # (review C-1) the condition sent is rebuilt from the SHIPPED role block; a stored one that differs was changed
        $shipped = if ($wg.Count) { [string]$info.Condition } else { '' }
        if ($wg.Count -and @($wg | Where-Object { $_.PSObject.Properties['approvedCondition'] -and "$($_.approvedCondition)" -cne $shipped }).Count) {
            Write-SISetupStepsWarningDaily -NowUtc $NowUtc -Key ('condition:' + $p.Name) -Text ('live rights {0}: the stored record''s approved condition differs from the shipped one (the record was changed) -- the shipped condition is sent' -f $p.Name)
        }
        $n = 0
        foreach ($x in $wg) {
            # (review C-2) a wrong row names the shipped RBAC Administrator role id and the role's standard identity -- a stored entry
            # naming another role or identity is no row
            $nm = @($idNames | Where-Object { $_ -ieq "$($x.identity)".Trim() })[0]
            if (-not $nm -or -not $info.RbacRoleId -or "$($x.roleId)".Trim() -ine $info.RbacRoleId) { $tampered = $true; continue }
            $x2 = $x.PSObject.Copy(); $x2 | Add-Member -NotePropertyName identity -NotePropertyValue $nm -Force; $x2 | Add-Member -NotePropertyName roleId -NotePropertyValue $info.RbacRoleId -Force
            $n++; $list.Add((New-SISetupWiderRow -Key ('live-rights-wrong-{0}-{1}' -f $p.Name, $n) -StepKey $key -Identity $nm -Wider $x2 -CheckedAt $at -State wrong -InstallRgId $InstallRgId -ApprovedCondition $shipped -IdentityNames $idNames))
        }
        if ($tampered) { Write-SISetupStepsWarningDaily -NowUtc $NowUtc -Key ('entry:' + $p.Name) -Text ('live rights {0}: a stored wider / wrong entry names another identity, role or scope than this install''s (the record was changed) -- no row is sent with it' -f $p.Name) }
    }
    $sum = if (-not $states.Count) { 'unknown' } elseif ($states -contains 'missing') { 'missing' } elseif ($states -contains 'unknown') { 'unknown' } else { 'ok' }
    $why = switch ($sum) {
        'ok'      { 'Every identity holds the rights of the approved list that the updater can read.' }
        'missing' { 'At least one identity is missing a right of the approved list; Invardia support grants it.' }
        default   { $(if ($states.Count -and -not $unreadAny) { '' } elseif ($states.Count) { 'Not every identity''s rights could be read; the next update reads again.' } else { 'Not read yet: the updater reads every identity''s rights on its next run.' }) }
    }
    if ($notSo.Count) { $why = ('{0} Not as the approved list; it stays, please check it: {1}' -f $why, ($notSo -join '; ')).Trim() }
    New-SISetupStep -Key 'live-rights' -State $sum -CheckedAt $at -Detail $why
    foreach ($e in $list) { if ($e) { $e } }
}

function Get-SISetupStepRowsSql {
    <# PURE. The ONE read of cfg.InstallState the checks need (the table may be missing on an older schema: no rows). #>
    $names = ((Get-SISetupStepsContract).StateNames | ForEach-Object { "N'$_'" }) -join ', '
    "IF OBJECT_ID('cfg.InstallState') IS NOT NULL SELECT Name, Value, UpdatedAt FROM cfg.InstallState WHERE Name IN ($names)"
}

function Read-SISetupStepRows {
    <# The cfg.InstallState rows through the caller's settings-database seam { param($Sql, $Params, $Mode) }. Never throws:
       no seam, no table or a failed read = no rows. #>
    param([scriptblock]$Invoke)
    if (-not $Invoke) { return }
    try { @(& $Invoke (Get-SISetupStepRowsSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) } catch { }
}
