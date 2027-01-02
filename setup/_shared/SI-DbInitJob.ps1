#Requires -Version 5.1
<#
    SecurityInsight -- THE DATABASE SETUP JOB caj-si-dbinit (framework SEC-08 "no person needs database admin rights at an
    install"; Invardia DESIGN ch 12 binding spec points 1-10, agreed by SI, PIM and EPS 2026-11-03; SI REQUIREMENTS #1072).

    WHAT IT IS
      * ONE Container Apps job per install, caj-si-dbinit, MANUAL trigger, running the install's own engine image (the
        si-orchestrator image every engine job runs -- no new image to sign) with its own entry point
        container/Start-SIDbInit.ps1.
      * It runs as its OWN user-assigned identity id-si-dbinit, a STANDING member of the install's SQL admin group (the group
        that is the SQL server's Entra administrator: grp-si-sql-admins, or the install's own group). The server's
        administrator is never switched for it.
      * It does the database work that needed a person in that group: every product identity's contained user by its client
        id (engine, web, MCP, updater, asset tagging) with its roles and grants, the updater's rights, the signed grant
        procedure, the web app's sign-in front schema, and -- only when the caller names the Invardia Support app -- that
        app's own database user in the READ-ONLY role si_support_read and the support grant procedures (framework
        SECAUDIT-1a, #1374: NEVER db_owner, never the SQL admin group -- admin only just in time). Every statement is the SQL
        the person-run script already sends (Get-SIEngineDatabaseAccessSql, Get-SIUpdaterDatabaseAccessSql,
        Get-SIGrantProcedureAdminSql, Get-SIManagementUserSql, Get-SITaggingDatabaseAccessSql, Get-SISigninStoreSql,
        Get-SISupportAppReadOnlyAccessSql, Get-SISupportGrantAdminSteps) -- never a second copy of it.
      * Every principal and grant is READ BACK; the job writes ONE result row (cfg.InstallState 'DbJob', Value <= 400
        characters) and exits non-zero on any failure.

    WHO STARTS IT
      * the guided install (step db-job): makes the identity, adds it to the admin group as a DIRECT, PERMANENT member (G5a:
        never a PIM-for-Groups assignment -- refused = a warning and a Support-app step) and READS THE MEMBERSHIP BACK from
        the identity's side (memberOf -- a group's /members list hides service principals from many callers, EPS 2.0.59),
        only THEN makes and starts the job (a managed identity's token is cached for hours: a run before the membership exists
        keeps a token without the group), waits, and reads the execution's result;
      * the updater, on every update, BEFORE the database step: keeps the identity and the job present; framework §4.5
        SQL-ADMIN-GROUP G5a (least privilege, SI #1253): it only READS the identity's membership (Read-SIDbInitMembership:
        the identity's memberOf, with GroupMember.Read.All + Application.Read.All) -- it never adds it and never makes or
        renews a PIM-for-Groups assignment; a missing membership is a support step (the support partner adds it again
        through the Support app). Its G5 Graph permissions are granted by setup (Grant-SIDbInitUpdaterGraphRoles) and only
        checked by the updater (Test-SIDbInitUpdaterGraphRoles); a retired permission (the PIM-for-Groups ones and the
        group's PIM policy read) an older install still holds is said and stays (Read-SIDbInitRetiredGraphRoles). It starts the job once the
        membership reads back or a run of it proved it (a 'DbJob' row the job itself wrote) -- until then the update keeps
        today's path and the heartbeat's setup step db-job asks for the one membership; a failed run holds the update
        (nothing is rolled, the old version keeps running), and so does a proven membership that is gone;
      * Invardia support for a repair (setup\Start-SIDbInitJob.ps1).

    Seams (callers hand them in, tests pass fakes):
      -Sql   { param([string]$Database, [string]$Query, $Params, [string]$Mode) }  Mode nonquery | rows; rows = hashtables
      -Arm   { param([string]$Method, [string]$Path, $Body) }  parsed answer; $null = not found on a GET; throws otherwise
      -Graph { param([string]$Method, [string]$Uri, $Body) }   parsed answer; throws on an error
    The SQL builders above must be loaded by the caller (Import-SIDbInitSqlSources does it from a SecurityInsight root).
    PS 5.1 safe; no module.
#>

# the approved rights list and the one "kept" line (no right of an own identity is taken away: SI-RightRemoval.ps1)
if (-not (Get-Command -Name Get-SIRightKeptLine -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'SI-RightRemoval.ps1'))) { . (Join-Path $PSScriptRoot 'SI-RightRemoval.ps1') }
# #1755: the install's names by role (asset tagging's identity candidates) -- the one naming table
if (-not (Get-Command -Name Get-SIInstallOldIdentityNames -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'engine', '_shared', 'SI-InstallNames.ps1')))) { . ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'engine', '_shared', 'SI-InstallNames.ps1')) }

function Get-SIDbInitNames {
    <# PURE. The fixed names (a function, not a $script: value: a caller that dot-sources this file inside a function sees it). #>
    [ordered]@{
        Job            = 'caj-si-dbinit'
        Identity       = 'id-si-dbinit'
        Record         = 'DbJob'
        Container      = 'dbinit'
        Entry          = '/app/container/Start-SIDbInit.ps1'
        TagName        = 'si-component'
        TagValue       = 'dbinit'
        ProDatabase    = 'sqldb-si-pro'
        LedgerDatabase = 'sqldb-si-identity'
        AppApi         = '2025-07-01'
        MiApi          = '2023-01-31'
        RecordMax      = 400
        # framework §4.5 SQL-ADMIN-GROUP: the membership's own row (the updater's last check of it; G5a: nothing is renewed)
        MembershipRecord = 'DbJobMembership'
        SqlApi           = '2021-11-01'
        # #1146: a statement chosen as a DEADLOCK victim (SQL 1205) is sent again after these waits (seconds), said each time
        DeadlockWaits    = @(2, 5, 10)
        # #1146: an updater execution counts as running for at most this long when its job names no run limit (seconds)
        UpdaterLimitSeconds = 21600
        UpdaterLockStaleMinutes = 15
        # the job's row of the earlier sign-in front's store, dropped after the switch to Microsoft's built-in sign-in
        SigninDropRecord = 'DbJobSigninDrop'
    }
}

function Get-SIDbInitCallerRecordName {
    <# PURE. #1146: the result row of ONE caller (installer | updater | support | job): 'DbJobUpdater' ... -- written by the
       job next to the shared row 'DbJob', so a run started beside another (a support setup beside an update) can never
       overwrite the result the other caller waits for. #>
    param([AllowEmptyString()][string]$By = '')
    $b = "$By".Trim().ToLowerInvariant()
    if ($b -notin 'installer', 'updater', 'support', 'job') { $b = 'job' }
    (Get-SIDbInitNames).Record + $b.Substring(0, 1).ToUpperInvariant() + $b.Substring(1)
}

function Test-SIDbInitDeadlock {
    <# PURE. #1146: is this SQL error a DEADLOCK victim (SQL 1205) -- a statement SQL rolled back so another could finish, which
       may be sent again? (live 2026-11-07, install-a: "Transaction ... was deadlocked ... and has been chosen as the deadlock victim".) #>
    param([AllowNull()][AllowEmptyString()][string]$Message)
    [bool]("$Message" -match '(?i)chosen as the deadlock victim|was deadlocked on|\bdeadlock victim\b|\b1205\b')
}

function Get-SIDbInitComponents { <# PURE. The product identities the job makes users for, in order. #> @('engine', 'updater', 'web', 'mcp', 'tagging') }

function Import-SIDbInitSqlSources {
    <# Dot-sources the SQL builders the job reuses, from -SIRoot, into the CALLER's scope (call it dot-sourced:
       . Import-SIDbInitSqlSources -SIRoot $r). A file a package does not carry is left out; its steps are then not planned. #>
    param([Parameter(Mandatory)][string]$SIRoot)
    foreach ($rel in @('engine/pro-settings/SI-EngineGrants.ps1', 'engine/pro-settings/SI-ProSchema.ps1', 'engine/pro-settings/SI-GrantProcedure.ps1',
                       'engine/pro-settings/SI-SupportGrantSql.ps1', 'pro-management/deploy/SI-ManagementGrants.ps1', 'pro-management/deploy/SI-SigninFrontStore.ps1',
                       'setup/_shared/SI-SupportAppDatabase.ps1', 'setup/_shared/SI-SupportGrantUpdate.ps1', 'setup/_shared/SI-IdentityMoveSql.ps1',
                       # framework §12.23 (Invardia 2026-11-20): SQL least privilege switched on through the updater
                       'setup/_shared/SI-SqlLeastPrivilege.ps1',
                       # #1637 (framework PRIVATE-SUPPORT-READ-1): the support read's user, journal, views and rights
                       'setup/_shared/SI-SupportReadSql.ps1',
                       # DATA-SI3-B004: the settings' history switched on (system versioning -- more than the updater's rights)
                       'engine/pro-settings/SI-SettingsHistory.ps1',
                       # #1764 (framework SQL-VA-BASELINE-1 v3): the grant record and the live sets
                       'setup/_shared/SI-SqlVaBaseline.ps1')) {
        $p = [IO.Path]::Combine($SIRoot, $rel)
        if (Test-Path -LiteralPath $p) { . $p }
    }
    # #1637: Invardia's shared support-query helper (vendored byte for byte; PowerShell 7.2+ -- the job's container) for the
    # journal it ships and the read-back; an older PowerShell leaves the support read out (said by the step)
    $sq = [IO.Path]::Combine($SIRoot, 'engine', '_shared', 'vendor', 'support-query', 'SupportQuery.ps1')
    if ($PSVersionTable.PSVersion -ge [version]'7.2' -and (Test-Path -LiteralPath $sq)) { . $sq }
}

function Get-SIDbInitSid {
    <# PURE. An Entra principal's database SID from its client id: 0x + the 16 bytes in [guid]::ToByteArray() order. #>
    param([Parameter(Mandatory)][string]$ClientId)
    '0x' + ((([guid]$ClientId).ToByteArray() | ForEach-Object { $_.ToString('X2') }) -join '')
}

function Get-SIDbInitProp {
    <# PURE. A nested property (PSCustomObject, hashtable or DataRow); $null when any step is missing. #>
    param($Object, [string[]]$Names)
    $o = $Object
    foreach ($n in $Names) {
        if ($null -eq $o) { return $null }
        if ($o -is [System.Data.DataRow]) { if ($o.Table.Columns.Contains($n)) { $o = $o[$n]; if ($o -is [System.DBNull]) { $o = $null } } else { return $null }; continue }
        if ($o -is [System.Collections.IDictionary]) { if ($o.Contains($n)) { $o = $o[$n] } else { return $null }; continue }
        $p = $o.PSObject.Properties[$n]
        if (-not $p) { return $null }
        $o = $p.Value
    }
    $o
}

# =====================================================================================================================
#  THE JOB'S SIDE (container/Start-SIDbInit.ps1)
# =====================================================================================================================

function Read-SIDbInitInput {
    <#
        PURE. The job's inputs (its environment; -Env first, then the process), checked. Returns @{ Ok; Reason; Server;
        Database; LedgerDatabase; MiClientId; Principals (@{ Component; Name; ClientId }); Support (@{ ClientId; UserName } or
        $null); SignedGrants; EngineRoleOnly; Run; By }. Refused: a principal list that is not JSON, an unknown component, a
        name that is not safe, a client id that is not a GUID, two entries for one component, no engine identity.
          SI_DBINIT_SERVER / SI_DBINIT_DATABASE / SI_DBINIT_LEDGER_DATABASE   the server and the databases
          SI_DBINIT_MI_CLIENT_ID      the job's own identity (the token is asked for THIS identity)
          SI_DBINIT_PRINCIPALS        JSON [{ "component": "engine", "name": "id-si-engine", "clientId": "<guid>" }, ...]
          SI_DBINIT_SIGNED_GRANTS     1 = the signed grant procedure model (SI_Setup_SignedGrantProcedure)
          SI_DBINIT_ENGINE_ROLE_ONLY  1 = the engine gets its role si_engine only (SI_Setup_EngineLeastPrivilege)
          per execution: SI_DBINIT_RUN (the caller's run id), SI_DBINIT_BY (installer | updater | support),
                         SI_DBINIT_SUPPORT ('<client id>|<user name>': the Invardia Support app -- installer, support, and the updater's own
                         run for a support level that allows it)
                         SI_DBINIT_SUPPORT_STANDING_OFF ('<client id>': #1151 SEC-01 -- the updater names the recorded Support
                         app; the job READS in each product database whether it still holds a STANDING db_owner there,
                         Get-SISupportStandingOffSql; it changes nothing)
                         SI_DBINIT_STEPS (all | grants: users, role memberships and grants only -- no procedure, schema or
                         database setting is created or changed, so it may run beside a pipeline run; anything else = all)
                         SI_DBINIT_SIGNIN_DROP ('1': the updater READ BACK the web app SWITCHED to Microsoft's built-in
                         sign-in -- the earlier sign-in front's store, the schema signin and its tables, is no longer made
                         and is dropped where it is there, Invoke-SIDbInitSigninDrop; never in a grants-only run)
                         SI_DBINIT_SQLLP (plan | apply | off: framework §12.23, the updater hands SI_UPDATER_SQL_LEAST_PRIVILEGE
                         on -- setup\_shared\SI-SqlLeastPrivilege.ps1; anything else = not done, said, NEVER a refusal of
                         the run), SI_DBINIT_SQLLP_NAMES ('a;b': the names the install recorded for its identities),
                         SI_DBINIT_SQLLP_REASON (who asked and why, into the record)
                         SI_DBINIT_SUPPORT_LEVEL (#1775 SUPPORT-ACCESS-1: 'none|<Support app client id>' -- the support level is None:
                         the Support app's read-only user and the support read's user are REMOVED from every SI database;
                         'restore|<client id>|<user name>' -- the level is no longer None: the Support app's user is made
                         again where None removed it; '-' for an unknown client id; a value that is not one of them is said,
                         never a refused run)
    #>
    param([hashtable]$Env = @{})
    $e = { param($k) if ($Env.ContainsKey($k)) { [string]$Env[$k] } else { [string][Environment]::GetEnvironmentVariable($k) } }
    $no = { param($r) [pscustomobject]@{ Ok = $false; Reason = $r } }
    $names = Get-SIDbInitNames
    $server = (& $e 'SI_DBINIT_SERVER').Trim()
    if ($server -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{1,253}$') { return (& $no 'SI_DBINIT_SERVER is not a server name') }
    $db = (& $e 'SI_DBINIT_DATABASE').Trim(); if (-not $db) { $db = $names.ProDatabase }
    $ledger = (& $e 'SI_DBINIT_LEDGER_DATABASE').Trim()
    foreach ($d in @($db, $ledger) | Where-Object { $_ }) { if ($d -notmatch '^[A-Za-z0-9_.-]{1,128}$') { return (& $no ("the database name '{0}' is not safe" -f $d)) } }
    $mi = (& $e 'SI_DBINIT_MI_CLIENT_ID').Trim()
    $g = [guid]::Empty
    if ($mi -and -not [guid]::TryParse($mi, [ref]$g)) { return (& $no 'SI_DBINIT_MI_CLIENT_ID is not a client id') }
    $json = (& $e 'SI_DBINIT_PRINCIPALS').Trim()
    if (-not $json) { return (& $no 'SI_DBINIT_PRINCIPALS is not set') }
    $list = $null
    try { $list = @($json | ConvertFrom-Json -ErrorAction Stop) } catch { return (& $no 'SI_DBINIT_PRINCIPALS is not JSON') }
    $known = Get-SIDbInitComponents
    $p = New-Object System.Collections.Generic.List[object]
    foreach ($x in $list) {
        if ($null -eq $x) { continue }
        $c = ([string](Get-SIDbInitProp $x @('component'))).Trim().ToLowerInvariant()
        $n = ([string](Get-SIDbInitProp $x @('name'))).Trim()
        $cid = ([string](Get-SIDbInitProp $x @('clientId'))).Trim()
        if ($known -notcontains $c) { return (& $no ("unknown component '{0}' (known: {1})" -f $c, ($known -join ', '))) }
        if ($n -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$') { return (& $no ("the {0} identity's name '{1}' is not safe" -f $c, $n)) }
        $g = [guid]::Empty
        if (-not [guid]::TryParse($cid, [ref]$g) -or $g -eq [guid]::Empty) { return (& $no ("the client id of the {0} identity is not a GUID" -f $c)) }
        if (@($p | Where-Object { $_.Component -eq $c }).Count) { return (& $no ("the {0} identity is listed twice" -f $c)) }
        $p.Add([pscustomobject]@{ Component = $c; Name = $n; ClientId = $g.ToString() })
    }
    if (-not @($p | Where-Object { $_.Component -eq 'engine' }).Count) { return (& $no 'the principal list names no engine identity') }
    $sup = $null
    $s = (& $e 'SI_DBINIT_SUPPORT').Trim()
    if ($s) {
        $parts = $s.Split('|')
        $g = [guid]::Empty
        if ($parts.Count -ne 2 -or -not [guid]::TryParse($parts[0], [ref]$g) -or $parts[1] -notmatch '^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,127}$') { return (& $no 'SI_DBINIT_SUPPORT is not "<client id>|<user name>"') }
        if (@($p | Where-Object { [string]$_.ClientId -ieq $g.ToString() }).Count -or $mi -ieq $g.ToString()) { return (& $no 'SI_DBINIT_SUPPORT names one of this install''s own identities -- never the Support app') }
        $sup = [pscustomobject]@{ ClientId = $g.ToString(); UserName = $parts[1] }
    }
    # #1151 SEC-01: the Support app whose STANDING db_owner the job looks for (read only: an update takes no right away)
    $off = (& $e 'SI_DBINIT_SUPPORT_STANDING_OFF').Trim()
    if ($off) { $g = [guid]::Empty; if (-not [guid]::TryParse($off, [ref]$g) -or $g -eq [guid]::Empty) { return (& $no 'SI_DBINIT_SUPPORT_STANDING_OFF is not a client id') }; $off = $g.ToString() }
    $run = (& $e 'SI_DBINIT_RUN').Trim(); if ($run -notmatch '^[A-Za-z0-9-]{1,40}$') { $run = '' }
    $by = (& $e 'SI_DBINIT_BY').Trim().ToLowerInvariant(); if ($by -notin 'installer', 'updater', 'support') { $by = 'job' }
    $on = { param($k) (& $e $k).Trim() -match '^(?i)(1|true|yes|on)$' }
    $steps = if ((& $e 'SI_DBINIT_STEPS').Trim() -ieq 'grants') { 'grants' } else { 'all' }
    # THE IDENTITY MOVE (framework §5.5 names; setup\_shared\SI-IdentityMove.ps1), per execution only:
    #   SI_DBINIT_MOVES  [{ "component": "web", "from": "<old client id>", "to": "<new client id>", "toName": "id-si-web" }]
    #   SI_DBINIT_DROPS  [{ "component": "web", "clientId": "<old>", "keepClientId": "<new>", "keepName": "id-si-web" }]
    $mv = Read-SIDbInitMoveList -Json (& $e 'SI_DBINIT_MOVES') -Kind moves -MiClientId $mi -Support $sup
    if (-not $mv.Ok) { return (& $no $mv.Reason) }
    $dr = Read-SIDbInitMoveList -Json (& $e 'SI_DBINIT_DROPS') -Kind drops -MiClientId $mi -Support $sup -InUse @($p | ForEach-Object { $_.ClientId })
    if (-not $dr.Ok) { return (& $no $dr.Reason) }
    # framework §12.23 (Invardia 2026-11-20): SQL least privilege -- a value that is not a mode is said, never a refused run
    $lpRaw = (& $e 'SI_DBINIT_SQLLP').Trim().ToLowerInvariant()
    $lp = ''; $lpNote = ''
    if ($lpRaw -in 'plan', 'apply', 'off') { $lp = $lpRaw } elseif ($lpRaw) { $lpNote = ("SI_DBINIT_SQLLP='{0}' is not plan, apply or off -- SQL least privilege is not done in this run" -f $(if ($lpRaw.Length -gt 20) { $lpRaw.Substring(0, 20) + '...' } else { $lpRaw })) }
    $lpNames = @((& $e 'SI_DBINIT_SQLLP_NAMES') -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' } | Select-Object -Unique)
    $lpReason = [regex]::Replace([regex]::Replace((& $e 'SI_DBINIT_SQLLP_REASON'), '[\x00-\x1F]', ' '), '\s+', ' ').Trim()
    if ($lpReason.Length -gt 200) { $lpReason = $lpReason.Substring(0, 197) + '...' }
    # #1637 (framework PRIVATE-SUPPORT-READ-1), per execution: SI_DBINIT_SUPPORT_READ = '<client id>' of id-si-support-read --
    # the support read's user, journal, views and rights; a value that is not a client id is said, never a refused run
    $srRaw = (& $e 'SI_DBINIT_SUPPORT_READ').Trim(); $sr = ''; $srNote = ''
    if ($srRaw) { $g = [guid]::Empty; if ([guid]::TryParse($srRaw, [ref]$g) -and $g -ne [guid]::Empty) { $sr = $g.ToString() } else { $srNote = 'SI_DBINIT_SUPPORT_READ is not a client id -- the support read is not done in this run' } }
    # #1775 (SUPPORT-ACCESS-1): the support level the updater hands on ('none|<cid>' / 'restore|<cid>|<user>'), per execution
    $slRaw = (& $e 'SI_DBINIT_SUPPORT_LEVEL').Trim(); $sl = $null; $slNote = ''
    if ($slRaw) {
        $sp = $slRaw.Split('|'); $g = [guid]::Empty
        $cidOk = ($sp.Count -ge 2 -and ($sp[1] -eq '-' -or ([guid]::TryParse($sp[1], [ref]$g) -and $g -ne [guid]::Empty)))
        if ($sp[0] -eq 'none' -and $sp.Count -eq 2 -and $cidOk) { $sl = [pscustomobject]@{ Mode = 'none'; ClientId = $(if ($sp[1] -eq '-') { '' } else { $g.ToString() }); UserName = '' } }
        elseif ($sp[0] -eq 'restore' -and $sp.Count -eq 3 -and $cidOk -and ($sp[2] -eq '-' -or $sp[2] -match '^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,127}$')) { $sl = [pscustomobject]@{ Mode = 'restore'; ClientId = $(if ($sp[1] -eq '-') { '' } else { $g.ToString() }); UserName = $(if ($sp[2] -eq '-') { '' } else { $sp[2] }) } }
        else { $slNote = 'SI_DBINIT_SUPPORT_LEVEL is not "none|<client id>" or "restore|<client id>|<user name>" -- the support level is not applied in this run' }
    }
    [pscustomobject]@{ Ok = $true; Reason = ''; Server = $server; Database = $db; LedgerDatabase = $ledger; MiClientId = $mi; Principals = $p.ToArray()
                       Support = $sup; SignedGrants = (& $on 'SI_DBINIT_SIGNED_GRANTS'); EngineRoleOnly = (& $on 'SI_DBINIT_ENGINE_ROLE_ONLY'); Run = $run; By = $by; Steps = $steps
                       Moves = @($mv.Items); Drops = @($dr.Items); StandingOff = $off; SigninDrop = [bool](& $on 'SI_DBINIT_SIGNIN_DROP')
                       SqlLp = $lp; SqlLpNote = $lpNote; SqlLpNames = $lpNames; SqlLpReason = $lpReason; SupportRead = $sr; SupportReadNote = $srNote
                       SupportLevel = $sl; SupportLevelNote = $slNote }
}

function Read-SIDbInitMoveList {
    <#
        PURE. One identity-move list of the job's input (SI_DBINIT_MOVES / SI_DBINIT_DROPS), checked. '' = none. Refused: not
        JSON, an unknown component, a client id that is not a GUID, an unsafe name, a move onto itself -- and a DROP of the
        job's own identity, of the Invardia Support app, of an identity an app or job of the install still signs in as
        (-InUse: the principal list), or one whose kept identity is the same. Returns @{ Ok; Reason; Items }.
    #>
    param([AllowEmptyString()][AllowNull()][string]$Json, [Parameter(Mandatory)][ValidateSet('moves', 'drops')][string]$Kind, [string]$MiClientId = '', $Support = $null, [string[]]$InUse = @())
    $ok = { param($items) [pscustomobject]@{ Ok = $true; Reason = ''; Items = @($items) } }
    $no = { param($r) [pscustomobject]@{ Ok = $false; Reason = $r; Items = @() } }
    $var = if ($Kind -eq 'moves') { 'SI_DBINIT_MOVES' } else { 'SI_DBINIT_DROPS' }
    if (-not "$Json".Trim()) { return (& $ok @()) }
    $list = $null
    try { $list = @("$Json" | ConvertFrom-Json -ErrorAction Stop) } catch { return (& $no ('{0} is not JSON' -f $var)) }
    $guid = { param($v) $g = [guid]::Empty; if ([guid]::TryParse("$v".Trim(), [ref]$g) -and $g -ne [guid]::Empty) { $g.ToString() } else { '' } }
    $known = Get-SIDbInitComponents
    $used = @($InUse | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() })
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($x in $list) {
        if ($null -eq $x) { continue }
        $c = ([string](Get-SIDbInitProp $x @('component'))).Trim().ToLowerInvariant()
        if ($known -notcontains $c) { return (& $no ("{0}: unknown component '{1}'" -f $var, $c)) }
        if ($Kind -eq 'moves') {
            $f = & $guid (Get-SIDbInitProp $x @('from')); $t = & $guid (Get-SIDbInitProp $x @('to')); $n = ([string](Get-SIDbInitProp $x @('toName'))).Trim()
            if (-not $f -or -not $t) { return (& $no ('{0}: the {1} move needs the old and the new client id' -f $var, $c)) }
            if ($f -eq $t) { return (& $no ('{0}: the {1} move names the same identity twice' -f $var, $c)) }
            if ($n -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$') { return (& $no ("{0}: the {1} identity's name '{2}' is not safe" -f $var, $c, $n)) }
            $out.Add([pscustomobject]@{ Component = $c; From = $f; To = $t; ToName = $n })
        } else {
            $d = & $guid (Get-SIDbInitProp $x @('clientId')); $k = & $guid (Get-SIDbInitProp $x @('keepClientId')); $n = ([string](Get-SIDbInitProp $x @('keepName'))).Trim()
            if (-not $d -or -not $k) { return (& $no ('{0}: the {1} drop needs the old and the kept client id' -f $var, $c)) }
            if ($d -eq $k) { return (& $no ('{0}: the {1} drop would drop the identity it keeps' -f $var, $c)) }
            if ($n -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$') { return (& $no ("{0}: the kept {1} identity's name '{2}' is not safe" -f $var, $c, $n)) }
            if ($MiClientId -and $d -ieq $MiClientId) { return (& $no ('{0}: the job never drops its own identity' -f $var)) }
            if ($Support -and $d -ieq [string]$Support.ClientId) { return (& $no ('{0}: the job never drops the Invardia Support app' -f $var)) }
            if ($used -contains $d.ToLowerInvariant()) { return (& $no ('{0}: the {1} identity {2} is still what an app or job of the install signs in as -- it is not dropped' -f $var, $c, $d)) }
            $out.Add([pscustomobject]@{ Component = $c; ClientId = $d; KeepClientId = $k; KeepName = $n })
        }
    }
    & $ok $out.ToArray()
}

function Invoke-SIDbInitMoves {
    <#
        THE IDENTITY MOVE's database side, as the SQL admin (setup\_shared\SI-IdentityMoveSql.ps1 -- the move's own builders):
          moves  per database (-Databases: the Pro database, the identity ledger, every other product database): the old
                 user's roles and explicit permissions copied to the new identity's user (made from its client id), then
                 READ AGAIN -- the copy must be empty. A right the builders cannot copy is a problem, never skipped.
          drops  per database: the old user dropped ONLY where a read made just before shows the kept identity's user
                 holding every role and permission of it (Test-SIIdentityMoveSqlCovered); then read again -- gone.
        Returns @{ Problems; Lines; States (component -> ok | none | dropped | failed) }. -Sql: the job's seam.
    #>
    param([Parameter(Mandatory)]$DbInput, [Parameter(Mandatory)][scriptblock]$Sql, [string[]]$Databases = @())
    $problems = New-Object System.Collections.Generic.List[string]; $lines = New-Object System.Collections.Generic.List[string]; $states = @{}
    $rowsOf = { param($d, $o, $n) @(& $Sql $d (Get-SIIdentityMoveSqlReadSql -OldClientId $o -NewClientId $n) @{} 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) }
    $mark = { param($c, $v) if ($states[$c] -ne 'failed') { if ($v -eq 'failed' -or -not $states.ContainsKey($c) -or $states[$c] -eq 'none') { $states[$c] = $v } } }
    if (-not (Get-Command -Name Get-SIIdentityMoveSqlCopy -ErrorAction SilentlyContinue)) {
        foreach ($m in @($DbInput.Moves) + @($DbInput.Drops)) { if ($m) { $states[$m.Component] = 'failed' } }
        if (@($DbInput.Moves).Count -or @($DbInput.Drops).Count) { $problems.Add('this package carries no identity move SQL (setup\_shared\SI-IdentityMoveSql.ps1)') }
        return [pscustomobject]@{ Problems = $problems.ToArray(); Lines = $lines.ToArray(); States = $states }
    }
    foreach ($m in @($DbInput.Moves)) {
        foreach ($d in @($Databases | Where-Object { $_ })) {
            try {
                $c = Get-SIIdentityMoveSqlCopy -Rows (& $rowsOf $d $m.From $m.To) -NewName $m.ToName -NewClientId $m.To
                if (-not $c.OldUser) { & $mark $m.Component 'none'; $lines.Add(('{0}: the old {1} identity has no user here -- nothing to copy' -f $d, $m.Component)); continue }
                if (@($c.Unsupported).Count) { & $mark $m.Component 'failed'; $problems.Add(('{0}: the {1} identity''s user holds a right the move cannot copy ({2}) -- nothing copied' -f $d, $m.Component, (@($c.Unsupported) -join '; '))); continue }
                if ($c.Sql) { $null = & $Sql $d $c.Sql @{} 'nonquery'; $lines.Add(('done: {0}: {1} -> {2}: {3}' -f $d, $c.OldUser, $m.ToName, (@($c.Items) -join '; '))) }
                $again = Get-SIIdentityMoveSqlCopy -Rows (& $rowsOf $d $m.From $m.To) -NewName $m.ToName -NewClientId $m.To
                if ($again.Sql -or @($again.Unsupported).Count -or -not $again.NewUser) { & $mark $m.Component 'failed'; $problems.Add(('{0}: the {1} identity {2} does not read back holding every right of {3}' -f $d, $m.Component, $m.ToName, $c.OldUser)); continue }
                & $mark $m.Component 'ok'
                $lines.Add(('read back: {0}: {1} holds every role and permission of {2}' -f $d, $again.NewUser, $c.OldUser))
            } catch { & $mark $m.Component 'failed'; $problems.Add(('{0}: the {1} move: {2}' -f $d, $m.Component, $_.Exception.Message)) }
        }
    }
    foreach ($x in @($DbInput.Drops)) {
        foreach ($d in @($Databases | Where-Object { $_ })) {
            try {
                $cov = Test-SIIdentityMoveSqlCovered -Rows (& $rowsOf $d $x.ClientId $x.KeepClientId) -KeepName $x.KeepName -KeepClientId $x.KeepClientId
                if (-not $cov.OldUser) { & $mark $x.Component 'none'; continue }
                if (-not $cov.Drop) { & $mark $x.Component 'failed'; $problems.Add(('{0}: KEPT: {1}' -f $d, $cov.Why)); continue }
                # #1164: a procedure SecurityInsight makes that runs AS the old user (it blocks the drop) is made again as the
                # kept user, read back; a signed or unknown one keeps the old user (Get-SIIdentityMoveSqlModuleSql)
                if (Get-Command -Name Get-SIIdentityMoveSqlModuleSql -ErrorAction SilentlyContinue) {
                    $mods = Resolve-SIIdentityMoveSqlModules -Rows @(& $Sql $d (Get-SIIdentityMoveSqlModuleSql -OldSid (ConvertTo-SIMoveSid $x.ClientId) -NewSid (ConvertTo-SIMoveSid $x.KeepClientId)) @{} 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
                    foreach ($l in @($mods.Moved)) { $lines.Add(('done: {0}: {1}' -f $d, $l)) }
                    if (-not $mods.Clear) { & $mark $x.Component 'failed'; $problems.Add(('{0}: KEPT: the old {1} user {2}: {3}' -f $d, $x.Component, $cov.OldUser, $(if (@($mods.Kept).Count) { @($mods.Kept) -join '; ' } else { 'a procedure still runs as it' }))); continue }
                }
                $null = & $Sql $d (Get-SIIdentityMoveSqlDropSql -OldClientId $x.ClientId) @{} 'nonquery'
                $gone = Get-SIIdentityMoveSqlCopy -Rows (& $rowsOf $d $x.ClientId $x.KeepClientId) -NewName $x.KeepName -NewClientId $x.KeepClientId
                if ($gone.OldUser) { & $mark $x.Component 'failed'; $problems.Add(('{0}: the old {1} user {2} is still there after the drop' -f $d, $x.Component, $gone.OldUser)); continue }
                & $mark $x.Component 'dropped'
                $lines.Add(('done: {0}: the old {1} user {2} dropped ({3})' -f $d, $x.Component, $cov.OldUser, $cov.Why))
            } catch { & $mark $x.Component 'failed'; $problems.Add(('{0}: the {1} drop: {2}' -f $d, $x.Component, $_.Exception.Message)) }
        }
    }
    [pscustomobject]@{ Problems = $problems.ToArray(); Lines = $lines.ToArray(); States = $states }
}

function New-SIDbInitMovesRecordValue {
    <# PURE. The identity move's own result row (cfg.InstallState 'DbJobMoves', <= 400 characters): the run and each
       component's state. #>
    param([string]$Run = '', [hashtable]$States = @{}, [datetime]$NowUtc = [datetime]::UtcNow)
    $o = [ordered]@{ run = $Run; at = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); c = [ordered]@{} }
    foreach ($k in @($States.Keys | Sort-Object)) { $o.c[[string]$k] = [string]$States[$k] }
    ConvertTo-Json -InputObject $o -Compress -Depth 4
}

function Get-SIDbInitUsersSql {
    <# PURE. READ ONLY: the database's Entra users with their client ids and roles (one row per role; RoleName NULL = none). #>
@'
SELECT p.name AS Name, LOWER(CONVERT(varchar(36), CONVERT(uniqueidentifier, p.sid))) AS ClientId, r.name AS RoleName
FROM sys.database_principals AS p
LEFT JOIN sys.database_role_members AS m ON m.member_principal_id = p.principal_id
LEFT JOIN sys.database_principals AS r ON r.principal_id = m.role_principal_id
WHERE p.[type] IN ('E', 'X') AND DATALENGTH(p.sid) = 16;
'@
}

function ConvertFrom-SIDbInitUsers {
    <# PURE. Rows of Get-SIDbInitUsersSql -> @{ <client id lower> = @{ Name; Roles[] } }. #>
    param([object[]]$Rows = @())
    $h = @{}
    foreach ($r in @($Rows | Where-Object { $null -ne $_ })) {
        $cid = ([string](Get-SIDbInitProp $r @('ClientId'))).Trim().ToLowerInvariant()
        if (-not $cid) { continue }
        if (-not $h.ContainsKey($cid)) { $h[$cid] = [pscustomobject]@{ Name = [string](Get-SIDbInitProp $r @('Name')); Roles = (New-Object System.Collections.Generic.List[string]) } }
        $role = [string](Get-SIDbInitProp $r @('RoleName'))
        if ($role -and -not $h[$cid].Roles.Contains($role)) { $h[$cid].Roles.Add($role) }
    }
    $h
}

function Get-SIDbInitLedgerEngineSql {
    <# PURE. The identity ledger (its own database): the engine identity's contained user by its client id (reused whatever
       its name) with db_datareader + db_datawriter -- what the guided install's schema step gives it. #>
    param([Parameter(Mandatory)][string]$UserName, [Parameter(Mandatory)][string]$ClientId)
    $sid = Get-SIDbInitSid -ClientId $ClientId
    $n = $UserName.Replace(']', ']]'); $q = $UserName.Replace("'", "''")
    @"
DECLARE @n sysname = (SELECT name FROM sys.database_principals WHERE sid = $sid);
IF @n IS NULL BEGIN CREATE USER [$n] WITH SID = $sid, TYPE = E; SET @n = N'$q'; END
DECLARE @s nvarchar(400);
SET @s = N'ALTER ROLE db_datareader ADD MEMBER ' + QUOTENAME(@n); EXEC (@s);
SET @s = N'ALTER ROLE db_datawriter ADD MEMBER ' + QUOTENAME(@n); EXEC (@s);
"@
}

function Get-SIDbInitDatabasesSql {
    <# PURE. READ ONLY, run in master (the job is the server's administrator through the group): the server's user databases. #>
    'SELECT name AS Name FROM sys.databases WHERE database_id > 4 AND name <> N''master'' ORDER BY name;'
}

function Get-SIDbInitSupportDbSql {
    <#
        PURE. #1021 (found live at an install 2026-11-04): the support grant's procedures are in EVERY product database (the
        Pro database, the identity ledger, the data database) and each checks ITS OWN cfg.SupportConsent. So in a product
        database OTHER than the Pro one -- only where the support grant's tables are (cfg.SupportConsent) -- the job makes what
        Move-SIEngineToLeastPrivilege makes in the Pro database: the role si_engine, the engine's user (by its client id) in
        it and EXECUTE on cfg.SupportGrantOpen / Close / Sweep / Status; and for the updater (it mirrors the Pro database's
        consent there): the role si_updater, its user in it, and SELECT / INSERT / UPDATE / DELETE on cfg.SupportConsent (the
        consent trigger lets si_updater write only a row from the Invardia portal, or remove it). Idempotent; only adds.
    #>
    param([Parameter(Mandatory)][string]$EngineUser, [Parameter(Mandatory)][string]$EngineClientId, [string]$UpdaterUser = '', [string]$UpdaterClientId = '')
    $u = { param($var, $name, $cid, $role)
        $sid = Get-SIDbInitSid -ClientId $cid; $n = $name.Replace(']', ']]').Replace("'", "''"); $q = $name.Replace("'", "''")
        @"
    SET $var = (SELECT TOP (1) name FROM sys.database_principals WHERE sid = $sid AND principal_id > 4);
    IF $var IS NULL BEGIN EXEC (N'CREATE USER [$n] WITH SID = $sid, TYPE = E'); SET $var = N'$q'; END
    IF ISNULL(IS_ROLEMEMBER(N'$role', $var), 0) = 0 BEGIN SET @s = N'ALTER ROLE [$role] ADD MEMBER ' + QUOTENAME($var); EXEC (@s); END
"@ }
    $l = New-Object System.Collections.Generic.List[string]
    $l.Add("IF OBJECT_ID(N'cfg.SupportConsent') IS NOT NULL")
    $l.Add('BEGIN')
    $l.Add('    DECLARE @s nvarchar(400), @e sysname, @u sysname;')
    $l.Add("    IF DATABASE_PRINCIPAL_ID(N'si_engine') IS NULL EXEC (N'CREATE ROLE [si_engine] AUTHORIZATION [dbo]');")
    $l.Add((& $u '@e' $EngineUser $EngineClientId 'si_engine').TrimEnd())
    foreach ($p in 'Open', 'Close', 'Sweep', 'Status') { $l.Add("    IF OBJECT_ID(N'cfg.SupportGrant$p') IS NOT NULL GRANT EXECUTE ON OBJECT::cfg.SupportGrant$p TO [si_engine];") }
    if ($UpdaterUser -and $UpdaterClientId) {
        $l.Add("    IF DATABASE_PRINCIPAL_ID(N'si_updater') IS NULL EXEC (N'CREATE ROLE [si_updater] AUTHORIZATION [dbo]');")
        $l.Add((& $u '@u' $UpdaterUser $UpdaterClientId 'si_updater').TrimEnd())
        $l.Add('    GRANT SELECT, INSERT, UPDATE, DELETE ON OBJECT::cfg.SupportConsent TO [si_updater];')
    }
    $l.Add('END')
    $l.ToArray() -join "`n"
}

function Get-SIDbInitSupportDbStateSql {
    <# PURE. READ ONLY, one row: the support grant's table here, the engine's user in si_engine with EXECUTE on the four
       procedures that are here, the updater's user in si_updater with its four rights on cfg.SupportConsent. #>
    param([Parameter(Mandatory)][string]$EngineClientId, [string]$UpdaterClientId = '')
    $es = Get-SIDbInitSid -ClientId $EngineClientId
    $us = if ($UpdaterClientId) { Get-SIDbInitSid -ClientId $UpdaterClientId } else { 'NULL' }
    @"
DECLARE @e sysname = (SELECT TOP (1) name FROM sys.database_principals WHERE sid = $es), @u sysname = (SELECT TOP (1) name FROM sys.database_principals WHERE sid = $us);
SELECT CASE WHEN OBJECT_ID(N'cfg.SupportConsent') IS NULL THEN 0 ELSE 1 END AS ConsentTable,
       CASE WHEN @e IS NULL THEN 0 ELSE ISNULL(IS_ROLEMEMBER(N'si_engine', @e), 0) END AS EngineInRole,
       (SELECT COUNT(*) FROM (VALUES (N'cfg.SupportGrantOpen'), (N'cfg.SupportGrantClose'), (N'cfg.SupportGrantSweep'), (N'cfg.SupportGrantStatus')) AS v(n) WHERE OBJECT_ID(v.n) IS NOT NULL) AS Procedures,
       (SELECT COUNT(*) FROM (VALUES (N'cfg.SupportGrantOpen'), (N'cfg.SupportGrantClose'), (N'cfg.SupportGrantSweep'), (N'cfg.SupportGrantStatus')) AS v(n)
         JOIN sys.database_permissions AS dp ON dp.class = 1 AND dp.major_id = OBJECT_ID(v.n) AND dp.permission_name = N'EXECUTE' AND dp.[state] IN ('G', 'W')
         WHERE dp.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'si_engine')) AS EngineExecute,
       CASE WHEN @u IS NULL THEN 0 ELSE ISNULL(IS_ROLEMEMBER(N'si_updater', @u), 0) END AS UpdaterInRole,
       (SELECT COUNT(DISTINCT dp.permission_name) FROM sys.database_permissions AS dp WHERE dp.class = 1 AND dp.major_id = OBJECT_ID(N'cfg.SupportConsent')
         AND dp.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'si_updater') AND dp.[state] IN ('G', 'W') AND dp.permission_name IN (N'SELECT', N'INSERT', N'UPDATE', N'DELETE')) AS UpdaterConsentRights;
"@
}

function Test-SIDbInitSupportDbState {
    <# PURE. The row of Get-SIDbInitSupportDbStateSql -> @{ Applies; Problems[] }. A database without the support grant's
       table is not one this applies to. -Updater: the updater's part was asked for. #>
    param($Row, [bool]$Updater = $true)
    $i = { param($k) $v = Get-SIDbInitProp $Row @($k); $n = 0; [void][int]::TryParse("$v", [ref]$n); $n }
    $p = New-Object System.Collections.Generic.List[string]
    if ((& $i 'ConsentTable') -ne 1) { return [pscustomobject]@{ Applies = $false; Problems = @() } }
    if ((& $i 'EngineInRole') -ne 1) { $p.Add('the engine''s user is not in si_engine') }
    if ((& $i 'EngineExecute') -lt (& $i 'Procedures')) { $p.Add(('si_engine may EXECUTE {0} of the {1} support grant procedures' -f (& $i 'EngineExecute'), (& $i 'Procedures'))) }
    if ($Updater) {
        if ((& $i 'UpdaterInRole') -ne 1) { $p.Add('the updater''s user is not in si_updater') }
        if ((& $i 'UpdaterConsentRights') -lt 4) { $p.Add('si_updater may not read and write cfg.SupportConsent') }
    }
    [pscustomobject]@{ Applies = $true; Problems = $p.ToArray() }
}

function Get-SIDbInitConsentReadSql {
    <# PURE. READ ONLY: the consent row (Level, Source, ConsentedBy, AppId) -- none when the table or the row is not there. #>
    "IF OBJECT_ID(N'cfg.SupportConsent') IS NOT NULL SELECT [Level], Source, ConsentedBy, CONVERT(nvarchar(36), AppId) AS AppId FROM cfg.SupportConsent WHERE Id = 1;"
}

function Get-SIDbInitConsentCopySql {
    <# PURE. The Pro database's consent row copied into this database as it is (@AppId, @Level, @Source, @By) -- run by the
       job as the database's owner (the trigger lets the owner write any row); only where the table is, and not while the
       customer's withdrawal of support access stands there. #>
@'
DECLARE @k nvarchar(16);
IF OBJECT_ID(N'cfg.SupportWithdrawal') IS NOT NULL SELECT TOP (1) @k = Kind FROM cfg.SupportWithdrawal ORDER BY Id DESC;
IF OBJECT_ID(N'cfg.SupportConsent') IS NOT NULL AND ISNULL(@k, N'') <> N'withdrawn'
BEGIN
    IF NOT EXISTS (SELECT 1 FROM cfg.SupportConsent WHERE Id = 1)
        INSERT cfg.SupportConsent (Id, AppId, [Level], Source, ConsentedBy) VALUES (1, CONVERT(uniqueidentifier, @AppId), @Level, @Source, LEFT(@By, 256));
    ELSE IF NOT EXISTS (SELECT 1 FROM cfg.SupportConsent WHERE Id = 1 AND AppId = CONVERT(uniqueidentifier, @AppId) AND [Level] = @Level AND Source = @Source AND ConsentedBy = LEFT(@By, 256))
        UPDATE cfg.SupportConsent SET AppId = CONVERT(uniqueidentifier, @AppId), [Level] = @Level, Source = @Source, ConsentedBy = LEFT(@By, 256), ConsentedUtc = SYSUTCDATETIME() WHERE Id = 1;
END
'@
}

function Get-SIDbInitDatabasesRecordSql {
    <# PURE. The product databases with the support grant's table, OTHER than the Pro one (cfg.InstallState
       'SupportGrantDatabases', @Value = 'a;b', <= 400) -- the updater mirrors the Pro database's consent into them. #>
@'
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    IF EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'SupportGrantDatabases')
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'caj-si-dbinit' WHERE Name = N'SupportGrantDatabases';
    ELSE INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'SupportGrantDatabases', @Value, N'caj-si-dbinit');
END
'@
}

function Get-SIDbInitSupportSettingsReadSql {
    <# PURE. 3.1.129 (Invardia 2026-12-28): Invardia support reads the settings with its standing read-only role -- SELECT on
       five columns of cfg.Setting (never who changed a setting), read back. The store refuses the value of a secret setting and keeps
       the NAME of its Key Vault secret; should an old row hold one all the same, nothing is given and the update says so. Nothing is given where the role is not there (no Invardia support). Only adds; run again it changes nothing. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.Setting') IS NOT NULL AND DATABASE_PRINCIPAL_ID(N'si_support_read') IS NOT NULL
BEGIN
    -- (the secret settings of config\settings.catalog.locked.json, as in cfg.SettingSet; SIv3-DbInitJob holds the lists equal)
    IF EXISTS (SELECT 1 FROM cfg.Setting WHERE ValueJson IS NOT NULL AND ValueJson NOT IN (N'null', N'""') AND Name IN (N'OpenAI_apiKey', N'SHODAN_ApiKey', N'SI_Bootstrap_UseClientSecret', N'SI_Graph_Secret', N'SI_LogIngest_Secret', N'SI_Shodan_ApiKey', N'SI_SPN_Secret', N'SMTPPassword', N'SpnClientSecret', N'SpnSecretName'))
        THROW 51799, N'a secret setting holds a value instead of the name of its Key Vault secret: support does not get to read the settings until that is put right', 1;
    EXEC (N'GRANT SELECT ON OBJECT::cfg.Setting (Name, Scope, ValueJson, KeyVaultSecretName, UpdatedAt) TO [si_support_read];');
    IF (SELECT COUNT(*) FROM sys.database_permissions AS p JOIN sys.columns AS c ON c.object_id = p.major_id AND c.column_id = p.minor_id
        WHERE p.class = 1 AND p.major_id = OBJECT_ID(N'cfg.Setting') AND c.name IN (N'Name', N'Scope', N'ValueJson', N'KeyVaultSecretName', N'UpdatedAt')
          AND p.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'si_support_read') AND p.permission_name = N'SELECT' AND p.[state] IN ('G', 'W')) <> 5
        THROW 51794, N'the support role cannot read the settings (read back: the right is not there)', 1;
END
'@
}

function Get-SIDbInitStatsAsyncSql {
    <# PURE. The database's setting that a stale statistic is updated in the background; idempotent (on already = a read only).
       A lock that does not come within 10 seconds is an error the job says as a warning; the next update tries again.
       #1210: READ BACK after the change -- still off = an error (a warning of this not-required batch), never a silent pass. #>
    @'
IF (SELECT d.is_auto_update_stats_async_on FROM sys.databases AS d WHERE d.database_id = DB_ID()) = 0
BEGIN
    SET LOCK_TIMEOUT 10000;
    ALTER DATABASE CURRENT SET AUTO_UPDATE_STATISTICS_ASYNC ON;
    SET LOCK_TIMEOUT -1;
    IF (SELECT d.is_auto_update_stats_async_on FROM sys.databases AS d WHERE d.database_id = DB_ID()) = 0
        THROW 51795, N'the background statistics setting did not change (read back: still off)', 1;
END
-- 3.1.129: that background refresh waits without holding up anyone (Azure SQL, SQL Server 2022 and later; an older server has no
-- such setting: nothing is done). Without it a refresh that waits behind a rebuild made every new query of the table wait too.
IF EXISTS (SELECT 1 FROM sys.database_scoped_configurations WHERE name = N'ASYNC_STATS_UPDATE_WAIT_AT_LOW_PRIORITY' AND TRY_CONVERT(int, value) = 0)
BEGIN
    EXEC (N'ALTER DATABASE SCOPED CONFIGURATION SET ASYNC_STATS_UPDATE_WAIT_AT_LOW_PRIORITY = ON;');
    IF EXISTS (SELECT 1 FROM sys.database_scoped_configurations WHERE name = N'ASYNC_STATS_UPDATE_WAIT_AT_LOW_PRIORITY' AND TRY_CONVERT(int, value) = 0)
        THROW 51798, N'the setting that a background statistics refresh waits at low priority did not change (read back: still off)', 1;
END
'@
}

function Get-SIDbInitOwnDatabaseGuardSql {
    <# PURE. The first statement of a batch that may only act in SecurityInsight's OWN databases: it ends the batch (RETURN,
       nothing changed) in a database that is none of -Named (the Pro database, the identity ledger) and does not carry SI's
       marker cfg.SupportConsent -- another product's or the customer's own database on a shared server. #>
    param([string[]]$Named = @())
    $names = @($Named | Where-Object { $_ } | ForEach-Object { "N'" + ([string]$_).Replace("'", "''") + "'" })
    $notNamed = if ($names.Count) { ' AND DB_NAME() NOT IN ({0})' -f ($names -join ', ') } else { '' }
    "IF OBJECT_ID(N'cfg.SupportConsent') IS NULL$notNamed RETURN;`n"
}

function Get-SIDbInitGuestOffSql {
    <# PURE. The built-in guest holds NO database role and NO CONNECT (owner 2026-11-27: "Remove it"; a baseline, so every
       install is the same). Every role guest is a member of (db_datareader, db_datawriter or any other) loses it, then
       CONNECT is revoked where guest has it. READ BACK after: guest still in a role or still with CONNECT = an error (a
       warning of this not-required batch). Where guest has neither it only reads. Nothing else is touched. #>
    @'
DECLARE @g int = DATABASE_PRINCIPAL_ID(N'guest'), @r sysname, @s nvarchar(400);
DECLARE @roles TABLE (Name sysname PRIMARY KEY);
INSERT @roles (Name) SELECT r.name FROM sys.database_role_members AS m JOIN sys.database_principals AS r ON r.principal_id = m.role_principal_id WHERE m.member_principal_id = @g;
WHILE EXISTS (SELECT 1 FROM @roles)
BEGIN
    SELECT TOP (1) @r = Name FROM @roles ORDER BY Name;
    IF IS_ROLEMEMBER(@r, N'guest') = 1 BEGIN SET @s = N'ALTER ROLE ' + QUOTENAME(@r) + N' DROP MEMBER [guest];'; EXEC (@s); END
    DELETE @roles WHERE Name = @r;
END
IF EXISTS (SELECT 1 FROM sys.database_permissions WHERE class = 0 AND grantee_principal_id = @g AND permission_name = N'CONNECT' AND [state] IN ('G', 'W'))
    REVOKE CONNECT FROM guest CASCADE;
IF EXISTS (SELECT 1 FROM sys.database_role_members WHERE member_principal_id = @g)
    THROW 51796, N'the built-in guest is still in a database role (read back)', 1;
IF EXISTS (SELECT 1 FROM sys.database_permissions WHERE class = 0 AND grantee_principal_id = @g AND permission_name = N'CONNECT' AND [state] IN ('G', 'W'))
    THROW 51797, N'the built-in guest still has CONNECT (read back)', 1;
'@
}

function Get-SIDbInitSupportUserReplaceSql {
    <#
        PURE. support-user-replace (Invardia, framework owner, 2026-11-05; found live at an install: the Support app's user
        was made from ANOTHER tenant's Support app client id, and a run with the right id could not CREATE it -- the name
        was taken). Drops ONE user, and only when ALL hold: it carries the Support app's user NAME, it is an Entra user
        (-PrincipalTypes; E / X -- 'S' only for the offline real-SQL test, which has no Entra), its SID is NOT the SID of
        -ClientId (this run's Support app), and NO user carries the right SID under another name. Its role memberships go
        with it. Any other case touches nothing. Ends with one row: OldSid (the wrong SID as hex, NULL = none), Dropped.
    #>
    param([Parameter(Mandatory)][string]$UserName, [Parameter(Mandatory)][string]$ClientId, [ValidateSet('E', 'X', 'S')][string[]]$PrincipalTypes = @('E', 'X'))
    $sid = Get-SIDbInitSid -ClientId $ClientId
    if ($UserName -notmatch '^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,127}$') { throw ("the Support app's user name '{0}' is not safe" -f $UserName) }
    $q = $UserName.Replace("'", "''")
    $types = (@($PrincipalTypes | Select-Object -Unique | ForEach-Object { "'$_'" })) -join ', '
    @"
DECLARE @old varbinary(85) = (SELECT TOP (1) sid FROM sys.database_principals WHERE name = N'$q' AND principal_id > 4 AND [type] IN ($types) AND sid <> $sid);
DECLARE @drop nvarchar(400) = N'DROP USER ' + QUOTENAME(N'$q');
IF @old IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE sid = $sid AND principal_id > 4)
    EXEC (@drop);
SELECT CONVERT(varchar(70), @old, 1) AS OldSid, CASE WHEN @old IS NOT NULL AND DATABASE_PRINCIPAL_ID(N'$q') IS NULL THEN 1 ELSE 0 END AS Dropped;
"@
}

function Get-SIDbInitFlowLinkSql {
    <#
        PURE. The link from the steps of a job run to the run (cfg.FlowStepRun -> cfg.FlowRun, FK_FlowStepRun_Run) was made for a few hours in October
        2026 with "delete along"; the product never ships it so. The check of the tables (Get-SIAdminTableCheckSql) stops at every link of that kind.
        -Look: one read, OldForm = 1 only for exactly that link in exactly that form (its name, both tables, the one column, switched on).
        Else the repair: ONE transaction that gives up after 5 seconds of waiting for a table in use, makes the same link as
        sql\si-pro-settings.sql does, with the rows checked, and reads it back. Any failure leaves it as it was. Not that link in that form = an
        error and no change; every other link is the check's.
    #>
    param([switch]$Look)
    $is = { param($Delete, $More) "SELECT 1 FROM sys.foreign_keys AS f WHERE f.name = N'FK_FlowStepRun_Run' AND f.parent_object_id = OBJECT_ID(N'cfg.FlowStepRun', N'U') AND f.referenced_object_id = OBJECT_ID(N'cfg.FlowRun', N'U')`n" +
        "      AND f.delete_referential_action = $Delete AND f.update_referential_action = 0 AND f.is_disabled = 0$More`n" +
        "      AND (SELECT COUNT(*) FROM sys.foreign_key_columns AS k WHERE k.constraint_object_id = f.object_id) = 1`n" +
        "      AND EXISTS (SELECT 1 FROM sys.foreign_key_columns AS k WHERE k.constraint_object_id = f.object_id AND COL_NAME(k.parent_object_id, k.parent_column_id) = N'FlowRunId' AND COL_NAME(k.referenced_object_id, k.referenced_column_id) = N'FlowRunId')" }
    if ($Look) { return "SELECT CASE WHEN EXISTS ($(& $is 1 '')) THEN 1 ELSE 0 END AS OldForm;" }
    @"
SET XACT_ABORT ON; SET LOCK_TIMEOUT 5000;
BEGIN TRANSACTION;
IF NOT EXISTS ($(& $is 1 ''))
    THROW 51678, N'the link is not in the form that was read before; nothing was changed', 1;
ALTER TABLE cfg.FlowStepRun DROP CONSTRAINT FK_FlowStepRun_Run;
ALTER TABLE cfg.FlowStepRun WITH CHECK ADD CONSTRAINT FK_FlowStepRun_Run FOREIGN KEY (FlowRunId) REFERENCES cfg.FlowRun (FlowRunId);
IF NOT EXISTS ($(& $is 0 ' AND f.is_not_trusted = 0'))
    THROW 51679, N'the link did not read back as it is shipped; nothing was changed', 1;
COMMIT TRANSACTION;
SET LOCK_TIMEOUT -1;
"@
}

function Get-SIDbInitPlan {
    <#
        PURE apart from Get-Command (a builder a package does not carry is left out, said in Skipped). The batches the job
        runs, in order, each @{ Step; Database; Name; Sql; Params; Required }. -Users / -LedgerUsers: ConvertFrom-SIDbInitUsers
        of each database BEFORE (a user that is there under another name is used by that name). -ProcedureInstalled: the signed
        grant procedure is in the Pro database already (it is then kept current also with the switch off). -Consent: the Pro
        database's support consent ('<level>|<source>', '' = none). A batch with Required = $false that fails is a warning.
    #>
    param([Parameter(Mandatory)]$DbInput, [hashtable]$Users = @{}, [hashtable]$LedgerUsers = @{}, [bool]$ProcedureInstalled = $false, [string]$Consent = '',
          # #1021: the product databases OTHER than the Pro one (the ledger, the data database) and the Pro database's consent row
          [string[]]$SupportDatabases = @(), $ProConsent = $null,
          # #1775 (SUPPORT-ACCESS-1): the Pro database's marker says the support level is None -- nothing that makes the
          # Support app's user (support-user, support-user-replace, the support grant's user / consent steps) is planned
          [bool]$SupportNone = $false,
          # the product's own triggers on the tables this job writes (Get-SIAdminTableTriggers)
          [object[]]$KnownTriggers = @(),
          # the link of Get-SIDbInitFlowLinkSql was read in its old form
          [bool]$OldFlowLink = $false)
    $b = New-Object System.Collections.Generic.List[object]
    $skipped = New-Object System.Collections.Generic.List[string]
    $pro = $DbInput.Database; $led = $DbInput.LedgerDatabase
    $has = { param($f) [bool](Get-Command -Name $f -CommandType Function -ErrorAction SilentlyContinue) }
    $add = { param($step, $dbn, $name, $sql, $params, $req) $b.Add([pscustomobject]@{ Step = $step; Database = $dbn; Name = $name; Sql = $sql; Params = $(if ($params) { $params } else { @{} }); Required = [bool]$req }) }
    $of = { param($c) @($DbInput.Principals | Where-Object { $_.Component -eq $c })[0] }
    $nameIn = { param($users, $p) $k = $p.ClientId.ToLowerInvariant(); if ($users.ContainsKey($k) -and $users[$k].Name) { $users[$k].Name } else { $p.Name } }

    # our own link in the form of October 2026 comes into the shipped one before the check that would stop at it
    if ($OldFlowLink) { & $add 'flow-link' $pro 'the link FK_FlowStepRun_Run (cfg.FlowStepRun to cfg.FlowRun) from its old form into the shipped one, read back' (Get-SIDbInitFlowLinkSql) $null $true }

    # FIRST, in every database this job changes: each table of the product that is there is a table, and no foreign key carries a write
    # of it on to another one. Else the run stops before anything is changed, by name; another product's database is not looked at.
    # (A trigger that isn't the product's doesn't stop it: none runs with what this job sends, Get-SIAdminWriteSql.)
    if ((& $has 'Get-SIAdminTableCheckSql') -and @($KnownTriggers).Count) {
        $trigGuard = Get-SIDbInitOwnDatabaseGuardSql -Named @(@($pro) + @($(if ($led) { $led })))
        foreach ($d in @(@($pro) + @($(if ($led) { $led })) + @($SupportDatabases) | Where-Object { $_ } | Select-Object -Unique)) {
            & $add 'database-triggers' $d ('check of {0}' -f $d) ($trigGuard + (Get-SIAdminTableCheckSql -Known $KnownTriggers)) $null $true
        }
    }

    $eng = & $of 'engine'
    if (& $has 'Get-SIEngineDatabaseAccessSql') {
        & $add 'engine' $pro ('the engine identity {0}: its user, the role si_engine and its grants{1}' -f $eng.Name, $(if ($DbInput.EngineRoleOnly) { ' (the role only)' } else { ' (and db_datareader + db_datawriter)' })) `
            (Get-SIEngineDatabaseAccessSql -UserName $eng.Name -ClientId $eng.ClientId -KeepBroadRoles:(-not $DbInput.EngineRoleOnly)) $null $true
    } else { $skipped.Add('engine (this package has no engine grant list)') }
    if (& $has 'Get-SIEngineDatabaseGrantSql') { & $add 'engine-load' $pro 'the engine role''s read right on the database''s own load' (Get-SIEngineDatabaseGrantSql) $null $false }

    $upd = & $of 'updater'
    $procWanted = $false
    if ($upd) {
        if (& $has 'Get-SIUpdaterDatabaseAccessSql') {
            & $add 'updater' $pro ('the updater identity {0}: its user, db_datareader, db_datawriter, db_ddladmin{1}' -f $upd.Name, $(if ($DbInput.SignedGrants) { '' } else { ', db_securityadmin' })) `
                (Get-SIUpdaterDatabaseAccessSql -UserName $upd.Name -ClientId $upd.ClientId -NoSecurityAdmin:([bool]$DbInput.SignedGrants)) $null $true
        } else { $skipped.Add('updater (this package has no updater grant list)') }
        $procWanted = ([bool]$DbInput.SignedGrants -or $ProcedureInstalled) -and (& $has 'Get-SIGrantProcedureAdminSql')
        if ($procWanted) {
            $un = & $nameIn $Users $upd
            foreach ($x in @(Get-SIGrantProcedureAdminSql -UpdaterUser $un)) { & $add ('procedure-' + $x.Step) $pro ('the signed grant procedure: ' + $x.Purpose) $x.Sql $null $true }
        }
    }

    foreach ($w in @(@{ C = 'web'; Writer = $true }, @{ C = 'mcp'; Writer = $false })) {
        $p = & $of $w.C
        if (-not $p) { continue }
        if (& $has 'Get-SIManagementUserSql') {
            $nm = & $nameIn $Users $p
            & $add $w.C $pro ('the {0} identity {1}: its user, db_datareader and its grants' -f $(if ($w.Writer) { 'web app' } else { 'MCP server' }), $nm) `
                (Get-SIManagementUserSql -Identity ([pscustomobject]@{ Name = $nm; ClientId = $p.ClientId }) -Writer:$w.Writer) $null $true
        } else { $skipped.Add(('{0} (this package has no web app grant list)' -f $w.C)) }
    }
    $web = & $of 'web'
    # the web app reads back SWITCHED to Microsoft's built-in sign-in (SI_DBINIT_SIGNIN_DROP): the sign-in front's store is
    # no longer made -- the job drops it after the batches (Invoke-SIDbInitSigninDrop)
    if ($web -and (& $has 'Get-SISigninStoreSql') -and -not [bool](Get-SIDbInitProp $DbInput @('SigninDrop'))) {
        foreach ($a in 'sql-user', 'sql-schema', 'sql-grant') {
            & $add ('signin-' + $a.Substring(4)) $pro ('the sign-in front''s store: ' + $(switch ($a) { 'sql-user' { 'the web identity''s user' } 'sql-schema' { 'the schema signin owned by the web identity' } default { 'CREATE TABLE for the web identity' } })) `
                (Get-SISigninStoreSql -Action $a) @{ ClientId = $web.ClientId; UserName = (& $nameIn $Users $web) } $true
        }
    }
    $tag = & $of 'tagging'
    if ($tag) {
        if (& $has 'Get-SITaggingDatabaseAccessSql') {
            & $add 'tagging' $pro ('asset tagging''s identity {0}: its user, db_datareader, INSERT on the audit trail' -f $tag.Name) (Get-SITaggingDatabaseAccessSql -UserName $tag.Name -ClientId $tag.ClientId) $null $true
        } else { $skipped.Add('tagging (this package has no tagging grant)') }
    }
    if ($led) { & $add 'ledger-engine' $led ('the identity ledger: the engine identity {0} reads and writes it' -f $eng.Name) (Get-SIDbInitLedgerEngineSql -UserName $eng.Name -ClientId $eng.ClientId) $null $true }

    # 2026-11-05 (framework §12.27 SQL-STATS): every product database updates a stale statistic in the background, so a page read
    # never waits for one. Only this job may change a database setting (the server's admin group); the update runs it on every
    # update, so an existing install reaches what a new one has. Not required: a setting that cannot change now is a warning.
    # The other databases of the server ($SupportDatabases: every user database, read in master) may be another product's or
    # the customer's own (a shared server, the CMDB hand-off database): both batches act ONLY in SI's own databases -- the
    # Pro database, the ledger, and a database that carries SI's marker cfg.SupportConsent (Get-SIDbInitOwnDatabaseGuardSql,
    # inside the batch); any other database is left exactly as it is (review 2026-11-27; before, stats-async changed every
    # user database on the server).
    $own = @(@($pro) + @($(if ($led) { $led })) | Where-Object { $_ })
    $guard = Get-SIDbInitOwnDatabaseGuardSql -Named $own
    foreach ($d in @(@($pro) + @($(if ($led) { $led })) + @($SupportDatabases) | Where-Object { $_ } | Select-Object -Unique)) {
        $only = if ($own -contains $d) { '' } else { ' -- only if it is a SecurityInsight database (cfg.SupportConsent); any other database is left as it is' }
        & $add 'stats-async' $d ('{0}: statistics updated in the background (a page never waits for one){1}' -f $d, $only) ($guard + (Get-SIDbInitStatsAsyncSql)) $null $false
        # owner 2026-11-27 ("Remove it"): the built-in guest in no database role and without CONNECT -- read back; not
        # required (a refusal is a warning, the next update tries again)
        & $add 'guest-off' $d ('{0}: the built-in guest is in no database role and has no CONNECT (read back){1}' -f $d, $only) ($guard + (Get-SIDbInitGuestOffSql)) $null $false
    }

    # the Invardia Support app: only when the caller names it (the install's Support setting, or a support repair) -- the
    # update's support level run makes what is missing (3.1.124) and never takes anything away
    if ($DbInput.Support -and $SupportNone) {
        $skipped.Add('support-user, support-grant user and consent (the support level is None: no Invardia access is made -- the customer''s choice)')
    }
    # an UPDATE never takes a user away (3.1.124): a user under the Support app's name made for another client id stays as it is and is
    # named, and nothing of the Support app is made in this run -- an install or support run replaces it
    $supOther = @()
    if ($DbInput.Support -and [string]$DbInput.By -eq 'updater') {
        $supWant = $DbInput.Support.ClientId.ToLowerInvariant()
        $supOther = @(foreach ($d in @($pro) + @($(if ($led) { $led }))) {
            $uu = if ($d -eq $pro) { $Users } else { $LedgerUsers }
            if ($uu -and -not $uu.ContainsKey($supWant) -and @($uu.Keys | Where-Object { [string]$uu[$_].Name -ieq $DbInput.Support.UserName }).Count) { $d }
        })
        if ($supOther.Count) { $skipped.Add(('support-user (the user {0} in {1} was made for another client id: an update takes no user away -- Invardia support replaces it)' -f $DbInput.Support.UserName, ($supOther -join ', '))) }
    }
    if ($DbInput.Support -and -not $supOther.Count) {
        $dbs = @($pro) + @($(if ($led) { $led }))
        # support-user-replace (Invardia, framework owner, 2026-11-05): a user under the Support app's NAME whose SID is not
        # the SID of THIS run's Support app (another tenant's Support app id typed by hand) blocks the CREATE below. Only
        # then -- and only when no user carries the right SID under another name -- that one user is dropped (its role
        # memberships go with it) and the next step makes the right one. Both SIDs are said in the job's lines.
        if (-not $SupportNone -and (& $has 'Get-SIDbInitSupportUserReplaceSql')) {
            $want = $DbInput.Support.ClientId.ToLowerInvariant()
            foreach ($d in $dbs) {
                $uu = if ($d -eq $pro) { $Users } else { $LedgerUsers }
                if (-not $uu -or $uu.ContainsKey($want)) { continue }
                $wrong = @($uu.Keys | Where-Object { $_ -ne $want -and [string]$uu[$_].Name -ieq $DbInput.Support.UserName })[0]
                if (-not $wrong) { continue }
                & $add 'support-user-replace' $d ('the Invardia Support app''s user {0} in {1} was made for client id {2} (SID {3}), not for this install''s Support app {4} (SID {5}): dropped with its role memberships, made again with the right SID by the next step' -f `
                    $DbInput.Support.UserName, $d, $wrong, (Get-SIDbInitSid -ClientId $wrong), $DbInput.Support.ClientId, (Get-SIDbInitSid -ClientId $DbInput.Support.ClientId)) `
                    (Get-SIDbInitSupportUserReplaceSql -UserName $DbInput.Support.UserName -ClientId $DbInput.Support.ClientId) $null $true
            }
        }
        # #1374 SECAUDIT-1a (owner 2026-11-25): the Support app's own user in the READ-ONLY role si_support_read -- NEVER
        # db_owner, never the SQL admin group. Admin
        # comes only just in time through the signed support grant procedures (the support-grant-* steps below). A db_owner
        # of an earlier release is not changed, by this step or by an update: the updater's run reads it and says so
        # (SI_DBINIT_SUPPORT_STANDING_OFF); one recorded support step removes it.
        if ($SupportNone) { }
        elseif (& $has 'Get-SISupportAppReadOnlyAccessSql') {
            foreach ($d in $dbs) { & $add 'support-user' $d ('the Invardia Support app''s own user ({0}) in {1}, in the read-only role si_support_read (no db_owner)' -f $DbInput.Support.UserName, $d) (Get-SISupportAppReadOnlyAccessSql -UserName $DbInput.Support.UserName -ClientId $DbInput.Support.ClientId) $null $true }
        } else { $skipped.Add('support-user (this package has no Support app access)') }
        # the install records WHICH Support app this is (cfg.InstallState 'SupportApp' = its client id: the heartbeat reports its
        # access by it, the updater knows it as an owner of the web sign-in app) -- the same write the person-run path makes
        # (setup\_shared\SI-SupportAppDatabase.ps1 Get-SISupportAppRecordSql: insert, or update when different), Pro database only
        if (& $has 'Get-SISupportAppRecordSql') {
            & $add 'support-record' $pro ('the install records the Invardia Support app {0} (cfg.InstallState SupportApp)' -f $DbInput.Support.ClientId) (Get-SISupportAppRecordSql -ClientId $DbInput.Support.ClientId -By 'the database setup job') $null $true
        } else { $skipped.Add('support-record (this package does not record the Support app)') }
        if (& $has 'Get-SISupportGrantAdminSteps') {
            $lv = ''; $src = 'derived'
            if ($Consent -and $Consent -ne '-') { $lv, $src = $Consent -split '\|', 2; if ($lv -notin 'troubleshoot', 'setup') { $lv = '' }; if ($src -ne 'customer') { $src = 'derived' } }
            foreach ($d in $dbs) {
                foreach ($x in @(Get-SISupportGrantAdminSteps -ClientId $DbInput.Support.ClientId -UserName $DbInput.Support.UserName -Level $lv -Source $src -By 'the database setup job' | Where-Object { -not $SupportNone -or $_.Step -notin 'user', 'consent' })) {
                    & $add ('support-grant-' + $x.Step) $d ('the support grant ({0}): {1}' -f $d, $x.Purpose) $x.Sql $null $true
                }
            }
        } else { $skipped.Add('support-grant (this package has no support grant)') }
    }

    # #1021: every OTHER product database where the support grant is: the engine may run its procedures there, the updater
    # may mirror the consent there; the Pro database's consent row copied as it is (the job is the owner there).
    # AFTER the support grant steps (2026-11-06, seen at a customer install): this statement acts only where cfg.SupportConsent is, and a run
    # that names the Support app makes that table in the identity ledger only above -- before, a first run left the engine
    # outside si_engine there and its read-back failed until a second run.
    $upd2 = & $of 'updater'
    foreach ($d in @($SupportDatabases | Where-Object { $_ -and $_ -ne $pro } | Select-Object -Unique)) {
        & $add 'support-db' $d ('{0}: the role si_engine with EXECUTE on the support grant procedures, {1} in it{2}' -f $d, $eng.Name, $(if ($upd2) { ('; si_updater with its rights on cfg.SupportConsent, {0} in it' -f $upd2.Name) } else { '' })) `
            (Get-SIDbInitSupportDbSql -EngineUser $eng.Name -EngineClientId $eng.ClientId -UpdaterUser $(if ($upd2) { $upd2.Name } else { '' }) -UpdaterClientId $(if ($upd2) { $upd2.ClientId } else { '' })) $null $true
        $pl = [string](Get-SIDbInitProp $ProConsent @('Level'))
        if ($pl -in 'troubleshoot', 'setup' -and -not $SupportNone) {
            & $add 'consent-copy' $d ('{0}: the Pro database''s support consent ({1}) copied' -f $d, $pl) (Get-SIDbInitConsentCopySql) `
                @{ AppId = [string](Get-SIDbInitProp $ProConsent @('AppId')); Level = $pl; Source = [string](Get-SIDbInitProp $ProConsent @('Source')); By = [string](Get-SIDbInitProp $ProConsent @('ConsentedBy')) } $true
        }
    }
    # DATA-SI3-B004 (coordinator 2026-12-22, decision (a); Invardia agreed): the settings keep their history -- system versioning on
    # cfg.Setting / Document / ItemOverride / Connector, which the updater's rights cannot switch on. On its own,
    # whatever order the job and the updater run in: the period columns first when missing, then versioning on; read back in
    # the same batch. Not required: a refusal is a warning and the next run tries again (re-run = nothing changes).
    if (& $has 'Get-SISettingsHistorySql') { & $add 'settings-history' $pro 'the settings keep their history: cfg.Setting, cfg.Document, cfg.ItemOverride and cfg.Connector system-versioned (read back)' (Get-SISettingsHistorySql) $null $false }
    else { $skipped.Add('settings-history (this package does not carry the settings history)') }
    # 3.1.115: many jobs write the install's own records at the same time -- a history an earlier release switched on there goes off
    if (& $has 'Get-SIInstallStateHistoryOffSql') { & $add 'install-state-history-off' $pro 'the install''s own records keep no history: cfg.InstallState not system-versioned (read back)' (Get-SIInstallStateHistoryOffSql) $null $false }

    # 3.1.129: after the steps that make the support role; not required (a refusal is a warning, the next update tries again)
    & $add 'support-settings-read' $pro 'Invardia support''s read-only role reads the settings, never a secret (read back)' (Get-SIDbInitSupportSettingsReadSql) $null $false

    # SI_DBINIT_STEPS=grants (Invardia 2026-11-06, framework §8.18): beside a running pipeline run only users, role memberships
    # and grants -- the batches that create or change a procedure (the signed grant procedure, the support grant), a schema
    # (signin-schema), a database setting (stats-async) or drop a user (support-user-replace) are left out and said
    if ([string](Get-SIDbInitProp $DbInput @('Steps')) -eq 'grants') {
        $ddl = '^(procedure-|support-grant-|signin-schema$|stats-async$|support-user-replace$|settings-history$|install-state-history-off$)'
        foreach ($x in @($b | Where-Object { $_.Step -match $ddl } | Select-Object -ExpandProperty Step -Unique)) { $skipped.Add(('{0} (grants only: it changes a procedure, a schema or a database setting)' -f $x)) }
        $keep = @($b | Where-Object { $_.Step -notmatch $ddl })
        return [pscustomobject]@{ Batches = $keep; Skipped = $skipped.ToArray(); Procedure = $false }
    }
    [pscustomobject]@{ Batches = $b.ToArray(); Skipped = $skipped.ToArray(); Procedure = [bool]$procWanted }
}

function Get-SIDbInitExpectations {
    <# PURE. What the read-back must find: @{ Database; Component; Name; ClientId; Roles[] } per principal and database. #>
    param([Parameter(Mandatory)]$DbInput, [bool]$Procedure = $false, [hashtable]$PlannedSteps = @{})
    $x = New-Object System.Collections.Generic.List[object]
    $pro = $DbInput.Database; $led = $DbInput.LedgerDatabase
    foreach ($p in $DbInput.Principals) {
        if (-not $PlannedSteps.ContainsKey($p.Component)) { continue }
        $roles = switch ($p.Component) {
            'engine'  { @('si_engine') + @($(if (-not $DbInput.EngineRoleOnly) { 'db_datareader', 'db_datawriter' })) }
            'updater' { @('db_datareader', 'db_datawriter', 'db_ddladmin') + @($(if (-not $DbInput.SignedGrants) { 'db_securityadmin' })) + @($(if ($Procedure) { 'si_updater' })) }
            default   { @('db_datareader') }
        }
        $x.Add([pscustomobject]@{ Database = $pro; Component = $p.Component; Name = $p.Name; ClientId = $p.ClientId; Roles = @($roles | Where-Object { $_ }) })
        if ($p.Component -eq 'engine' -and $led -and $PlannedSteps.ContainsKey('ledger-engine')) { $x.Add([pscustomobject]@{ Database = $led; Component = 'engine'; Name = $p.Name; ClientId = $p.ClientId; Roles = @('db_datareader', 'db_datawriter') }) }
    }
    if ($DbInput.Support -and $PlannedSteps.ContainsKey('support-user')) {
        # #1374 SECAUDIT-1a: the read-only role, never db_owner
        foreach ($d in @($pro) + @($(if ($led) { $led }))) { $x.Add([pscustomobject]@{ Database = $d; Component = 'support'; Name = $DbInput.Support.UserName; ClientId = $DbInput.Support.ClientId; Roles = @('si_support_read') }) }
    }
    $x.ToArray()
}

function Test-SIDbInitReadBack {
    <#
        PURE. The verdict of the read-back. -Users: database -> ConvertFrom-SIDbInitUsers AFTER the run. -Signin: the sign-in
        store's state (ConvertFrom-SISigninStoreStateRow) or $null when not planned. -Procedure: Test-SIGrantProcedureReady's
        answer or $null. -SupportGrant: database -> ConvertFrom-SISupportGrantState, or @{}. Returns @{ Ok; Problems; Lines;
        Count (principals read back) }. A missing consent is a line, never a problem (the customer gives it).
    #>
    param([object[]]$Expect = @(), [hashtable]$Users = @{}, $Signin = $null, $Procedure = $null, [hashtable]$SupportGrant = @{})
    $problems = New-Object System.Collections.Generic.List[string]; $lines = New-Object System.Collections.Generic.List[string]
    $n = 0
    foreach ($e in $Expect) {
        $u = $null
        if ($Users.ContainsKey($e.Database)) { $h = $Users[$e.Database]; $k = $e.ClientId.ToLowerInvariant(); if ($h -and $h.ContainsKey($k)) { $u = $h[$k] } }
        if (-not $u) { $problems.Add(('{0}: the {1} identity {2} has no user (by its client id)' -f $e.Database, $e.Component, $e.Name)); continue }
        $miss = @($e.Roles | Where-Object { -not $u.Roles.Contains($_) })
        if ($miss.Count) { $problems.Add(('{0}: {1} ({2}) is not in {3}' -f $e.Database, $u.Name, $e.Component, ($miss -join ', '))); continue }
        $n++
        $lines.Add(('read back: {0}: {1} ({2}) in {3}' -f $e.Database, $u.Name, $e.Component, ($e.Roles -join ', ')))
    }
    if ($null -ne $Signin) {
        if ($Signin.SchemaOk -and $Signin.CreateTable) { $lines.Add(('read back: the schema signin belongs to {0}, who may create tables' -f $Signin.User)) }
        else { $problems.Add(('the sign-in front''s store is not complete (schema signin {0}, CREATE TABLE {1})' -f $(if ($Signin.SchemaOk) { 'ok' } else { 'not owned by the web identity' }), $(if ($Signin.CreateTable) { 'granted' } else { 'missing' }))) }
    }
    if ($null -ne $Procedure) {
        if ($Procedure.Ok) { $lines.Add('read back: the signed grant procedure is in place and the updater may run it') }
        else { foreach ($l in @($Procedure.Lines)) { $problems.Add(('the signed grant procedure: {0}' -f $l)) } }
    }
    foreach ($d in @($SupportGrant.Keys)) {
        $st = $SupportGrant[$d]
        foreach ($l in @($st.Lines)) { if ($l -match 'no consent is recorded') { $lines.Add(('{0}: {1} (the customer gives it)' -f $d, $l)) } else { $problems.Add(('{0}: the support grant: {1}' -f $d, $l)) } }
        if ($st.Ok) { $lines.Add(('read back: {0}: the support grant is in place' -f $d)) }
        # SHOWPLAN on the read-only role (owner 2026-11-27): a note only, never a problem
        foreach ($nt in @($(if ($st -is [System.Collections.IDictionary]) { $st['Notes'] } elseif ($st -and $st.PSObject.Properties['Notes']) { $st.Notes }) | Where-Object { $_ })) { $lines.Add(('{0}: note -- {1}' -f $d, $nt)) }
    }
    [pscustomobject]@{ Ok = ($problems.Count -eq 0); Problems = $problems.ToArray(); Lines = $lines.ToArray(); Count = $n }
}

function New-SIDbInitRecordValue {
    <# PURE. The result row's value: compact JSON, at most 400 characters (the column is NVARCHAR(400)); the reason is cut
       first. -State ok | failed | waiting. #>
    param([Parameter(Mandatory)][ValidateSet('ok', 'failed', 'waiting')][string]$State, [string]$Run = '', [string]$By = '', [int]$Count = 0,
          [string]$Why = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $max = (Get-SIDbInitNames).RecordMax
    $o = [ordered]@{ state = $State; at = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    if ($Run) { $o.run = $Run }
    if ($By) { $o.by = $By }
    $o.n = $Count
    $w = [regex]::Replace([regex]::Replace("$Why", '[\x00-\x1F]', ' '), '\s+', ' ').Trim()
    $o.why = ''
    $base = (ConvertTo-Json -InputObject $o -Compress).Length
    $room = $max - $base - 8
    if ($w.Length -gt $room) { $w = $(if ($room -gt 3) { $w.Substring(0, $room - 3).TrimEnd() + '...' } else { '' }) }
    $o.why = $w
    $v = ConvertTo-Json -InputObject $o -Compress
    # an escaped character can still push it over: cut the reason until it fits (it still ends with '...')
    while ($v.Length -gt $max -and $w.Length -gt 0) {
        $w = $w.Substring(0, [Math]::Max(0, $w.Length - 10))
        $o.why = $(if ($w.Length -gt 3) { $w.Substring(0, $w.Length - 3).TrimEnd() + '...' } else { '' })
        $v = ConvertTo-Json -InputObject $o -Compress
    }
    if (-not $o.why) { $o.Remove('why'); $v = ConvertTo-Json -InputObject $o -Compress }
    $v
}

function ConvertFrom-SIDbInitRecordValue {
    <# PURE. The result row's value as an object (@{ state; at; run; by; n; why }), or $null. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    if (-not "$Value".Trim()) { return $null }
    try { $o = "$Value" | ConvertFrom-Json -ErrorAction Stop } catch { return $null }
    if (-not ($o -is [System.Management.Automation.PSCustomObject]) -or -not $o.PSObject.Properties['state']) { return $null }
    $o
}

function Get-SIDbInitRecordSql {
    <# PURE. The ONE write of the result: cfg.InstallState 'DbJob' (@Value, @Version, @By), written or replaced. -Name: another
       row of the job's (the membership's own row, 'DbJobMembership'). #>
    param([ValidatePattern('^[A-Za-z]{1,40}$')][string]$Name = '')
    $n = if ($Name) { $Name } else { (Get-SIDbInitNames).Record }
    @"
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    IF EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'$n')
        UPDATE cfg.InstallState SET Value = @Value, [Version] = @Version, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By WHERE Name = N'$n';
    ELSE INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'$n', @Value, @Version, @By);
END
"@
}

function Get-SIDbInitRecordReadSql {
    <# PURE. READ ONLY: the result row's value ('' = none, or no table). -Name: another row of the job's (#1146: the row of
       one caller, Get-SIDbInitCallerRecordName). #>
    param([ValidatePattern('^$|^[A-Za-z]{1,40}$')][string]$Name = '')
    $n = if ($Name) { $Name } else { (Get-SIDbInitNames).Record }
    "IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'$n';"
}

function Test-SIDbInitLoginRefused {
    <# PURE. Is this SQL error a refused sign-in (the membership is new or still replicating) -- waited for, never a stop? #>
    param([AllowEmptyString()][string]$Message)
    [bool]("$Message" -match '(?i)Login failed|18456|token-identified principal|not allowed to access|40615')
}

function Get-SIDbInitStandingOffNames {
    <# PURE. #1151 SEC-01: the job's row of the standing-off result (cfg.InstallState), read by the updater. #>
    @{ Record = 'DbJobSupportStanding' }
}

function Invoke-SIDbInitStandingOff {
    <#
        #1151 (1) SEC-01 / OPEN-01, THE JOB'S SIDE: in each of -Databases, Get-SISupportStandingOffSql (engine\pro-settings\
        SI-SupportGrantSql.ps1), READS ONLY: whether the Support app's own user holds db_owner there. An update takes no right
        away (3.1.124); nothing is changed. A database that cannot be read, or one with a
        just-in-time grant open now (its db_owner ends by itself), is unknown. Never throws. -Sql: the job's seam. Returns @{ State (off =
        no product database holds the Support app's standing db_owner any more | kept = at least one still does | unknown =
        a database could not be told, or the statement is not in this package); Databases (ordered db -> off | none | absent |
        kept | unknown); Why; Lines }.
    #>
    param([Parameter(Mandatory)][string]$ClientId, [Parameter(Mandatory)][scriptblock]$Sql, [string[]]$Databases = @())
    $lines = New-Object System.Collections.Generic.List[string]
    $per = [ordered]@{}; $why = New-Object System.Collections.Generic.List[string]
    if (-not (Get-Command -Name Get-SISupportStandingOffSql -ErrorAction SilentlyContinue)) {
        return [pscustomobject]@{ State = 'unknown'; Databases = $per; Why = 'this package cannot read the standing access'; Lines = @('not in this package: the read of the Support app''s standing db_owner (support-standing-off)') }
    }
    foreach ($d in @($Databases | Where-Object { $_ } | Select-Object -Unique)) {
        try {
            $r = ConvertFrom-SISupportStandingOffRow -Row (@(& $Sql $d (Get-SISupportStandingOffSql -ClientId $ClientId) @{} 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1)
            if ($r.State -eq 'kept' -and $r.Why -match 'a just-in-time grant is open now') { $r = [pscustomobject]@{ State = 'unknown'; Roles = $r.Roles; Why = 'db_owner is held while a just-in-time grant is open, which ends by itself' } }
        } catch { $r = [pscustomobject]@{ State = 'unknown'; Roles = @(); Why = ('could not be read ({0})' -f $_.Exception.Message) } }
        $per[$d] = $r.State
        switch ($r.State) {
            { $_ -in 'off', 'none' } { $lines.Add(('support standing access: {0}: the Invardia Support app holds no standing db_owner here' -f $d)) }
            'absent' { $lines.Add(('support standing access: {0}: the Invardia Support app has no user here' -f $d)) }
            'unknown' { $why.Add(('{0}: {1}' -f $d, $r.Why)); $lines.Add(('support standing access: {0}: NOT KNOWN this time -- {1}; checked again at the next update' -f $d, $r.Why)) }
            default  { $why.Add(('{0}: {1}' -f $d, $r.Why)); $lines.Add(('support standing access: {0}: db_owner KEPT, nothing changed -- {1}' -f $d, $r.Why)) }
        }
    }
    $state = if (-not $per.Count) { 'unknown' } elseif (@($per.Values | Where-Object { $_ -eq 'kept' }).Count) { 'kept' } elseif (@($per.Values | Where-Object { $_ -eq 'unknown' }).Count) { 'unknown' } else { 'off' }
    [pscustomobject]@{ State = $state; Databases = $per; Why = ($why.ToArray() -join '; '); Lines = $lines.ToArray() }
}

function New-SIDbInitStandingOffRecordValue {
    <# PURE. The row DbJobSupportStanding: compact JSON { state, at, run, dbs: 'db:off;db2:none', why }, at most 400 characters
       (the reason is cut first). #>
    param([Parameter(Mandatory)][ValidateSet('off', 'kept', 'unknown')][string]$State, [string]$Run = '', [System.Collections.IDictionary]$Databases = @{},
          [string]$Why = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $max = (Get-SIDbInitNames).RecordMax
    $o = [ordered]@{ state = $State; at = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    if ($Run) { $o.run = $Run }
    $o.dbs = ((@($Databases.Keys) | ForEach-Object { '{0}:{1}' -f $_, $Databases[$_] }) -join ';')
    if ($o.dbs.Length -gt 200) { $o.dbs = $o.dbs.Substring(0, 197) + '...' }
    $w = [regex]::Replace([regex]::Replace("$Why", '[\x00-\x1F]', ' '), '\s+', ' ').Trim()
    $room = $max - (ConvertTo-Json -InputObject $o -Compress).Length - 16
    if ($w.Length -gt $room) { $w = $(if ($room -gt 3) { $w.Substring(0, $room - 3).TrimEnd() + '...' } else { '' }) }
    if ($w) { $o.why = $w }
    $v = ConvertTo-Json -InputObject $o -Compress
    while ($v.Length -gt $max -and $o.Contains('why') -and ([string]$o.why).Length -gt 16) { $o.why = ([string]$o.why).Substring(0, ([string]$o.why).Length - 13) + '...'; $v = ConvertTo-Json -InputObject $o -Compress }
    $v
}

# ---------------------------------------------------------------------------------------------------------------------
#  #1775 (framework SUPPORT-ACCESS-1 v2 points 1-2; Invardia ruling 2026-12-23 (a)): SUPPORT LEVEL NONE = NO INVARDIA ACCESS.
#  The updater names the level to the job (SI_DBINIT_SUPPORT_LEVEL); the job -- the identity that holds the SQL rights --
#  removes the Support app's read-only user (and its si_support_read membership) from every SI database and the support
#  read's user (id-si-support-read) from the Pro database, or (restore) makes the Support app's user again where None removed
#  it; the support read's user comes back through the support read step of the same run. Read back; its own row.
# ---------------------------------------------------------------------------------------------------------------------

function Get-SIDbInitSupportLevelNames {
    <# PURE. The job's row of the support level (cfg.InstallState), read by the updater and the heartbeat's setup step. #>
    @{ Record = 'DbJobSupportLevel'; ReadUser = 'id-si-support-read'; DefaultUser = 'invardia-support-app' }
}

function ConvertFrom-SIDbInitSupportLevelRecord {
    <# PURE. The row DbJobSupportLevel -> @{ Level; State; App (ordered db -> state); Read; User; At; Left (db -> sessions
       still open: a number, '?' = not known; no entry = an older record, or not looked at); ReadLeft (the same, of the support read); ReadSid } or $null. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    if (-not "$Value".Trim()) { return $null }
    try { $o = "$Value" | ConvertFrom-Json -ErrorAction Stop } catch { return $null }
    $g = { param($k) if ($o.PSObject.Properties[$k]) { [string]$o.$k } else { '' } }
    $app = [ordered]@{}
    foreach ($p in @((& $g 'app') -split ';' | Where-Object { $_ -match '^[^:]+:[a-z-]+$' })) { $kv = $p.Split(':'); $app[$kv[0]] = $kv[1] }
    $left = [ordered]@{}
    foreach ($p in @((& $g 'left') -split ';' | Where-Object { $_ -match '^[^:]+:([0-9]+|\?)$' })) { $kv = $p.Split(':'); $left[$kv[0]] = $kv[1] }
    [pscustomobject]@{ Level = (& $g 'level'); State = (& $g 'state'); App = $app; Read = (& $g 'read'); User = (& $g 'user'); At = (& $g 'at'); Left = $left; ReadLeft = (& $g 'readLeft'); ReadSid = (& $g 'readSid') }
}

function New-SIDbInitSupportLevelRecordValue {
    <# PURE. The row DbJobSupportLevel: compact JSON { level (none | restore), state (removed | absent | kept | restored |
       failed | unknown), app 'db:removed;db2:absent', read (removed | absent | kept | ''), user, run, at, why }, the reason cut so that it is
       <= 400. Beside the state, never in it: left 'db:0;db2:1' and readLeft = the sessions still open ('?' = not known); readSid = the support
       read's SID while one of its sessions may be open (its user is gone then, and only the SID finds it). #>
    param([Parameter(Mandatory)][ValidateSet('none', 'restore')][string]$Level, [Parameter(Mandatory)][ValidateSet('removed', 'absent', 'kept', 'restored', 'failed', 'unknown')][string]$State,
          [System.Collections.IDictionary]$App = @{}, [string]$Read = '', [string]$User = '', [string]$Run = '', [string]$Why = '', [datetime]$NowUtc = [datetime]::UtcNow,
          [System.Collections.IDictionary]$Left = @{}, [string]$ReadLeft = '', [string]$ReadSid = '')
    $o = [ordered]@{ level = $Level; state = $State; app = ((@($App.Keys) | ForEach-Object { '{0}:{1}' -f $_, $App[$_] }) -join ';') }
    if ($o.app.Length -gt 160) { $o.app = $o.app.Substring(0, 157) + '...' }
    if ($Read) { $o.read = $Read }
    if ($Left.Count) { $o.left = ((@($Left.Keys) | ForEach-Object { '{0}:{1}' -f $_, $Left[$_] }) -join ';') }
    if ($ReadLeft) { $o.readLeft = $ReadLeft }
    if ($ReadSid) { $o.readSid = $ReadSid }
    if ($User) { $o.user = $(if ($User.Length -gt 60) { $User.Substring(0, 60) } else { $User }) }
    if ($Run) { $o.run = $Run }
    $o.at = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    $w = [regex]::Replace([regex]::Replace("$Why", '[\x00-\x1F]', ' '), '\s+', ' ').Trim()
    $room = (Get-SIDbInitNames).RecordMax - (ConvertTo-Json -InputObject $o -Compress).Length - 12
    if ($w.Length -gt $room) { $w = $(if ($room -gt 3) { $w.Substring(0, $room - 3).TrimEnd() + '...' } else { '' }) }
    if ($w) { $o.why = $w }
    ConvertTo-Json -InputObject $o -Compress
}

function Invoke-SIDbInitSupportLevel {
    <#
        THE JOB'S SIDE of #1775. -DbInput.SupportLevel: @{ Mode none | restore; ClientId; UserName }. -Databases: the Pro
        database first, then every other product database. -LevelNone: the Pro database's marker says None NOW (read by the
        job itself: a stale decision never acts). -Sql: the job's seam. Never throws. Returns @{ State; Record; Lines }.
          none     the Support app's user (by its client id) removed in each database, the support read's user in the Pro
                   database, and their open sessions ended (one that stays is said) -- Get-SISupportUserRemoveSql (never dbo, never an install identity, never while a support grant is
                   open; read back). Only while the marker says None.
          restore  the Support app's user made again (Get-SISupportAppReadOnlyAccessSql) ONLY in the databases the job's own
                   row says None removed it from; where None removed nothing (no such row: the user was never made) in every
                   database the job lists; never while the marker still says None.
    #>
    param([Parameter(Mandatory)]$DbInput, [Parameter(Mandatory)][scriptblock]$Sql, [string[]]$Databases = @(), [bool]$LevelNone = $false,
          [scriptblock]$Now = { [datetime]::UtcNow }, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $n = Get-SIDbInitSupportLevelNames
    $lines = New-Object System.Collections.Generic.List[string]
    $sl = $DbInput.SupportLevel; $pro = [string]$DbInput.Database; $run = [string]$DbInput.Run
    $app = [ordered]@{}; $why = New-Object System.Collections.Generic.List[string]; $user = ''
    # the sessions still open after the removal, for the record (no entry = not looked at), and the job's row of before
    $open = [ordered]@{}; $readEnd = @{ Left = ''; Sid = '' }
    # ($null = there is no row; Unread = there may be one and it can't be read: what it said is not known, never "nothing")
    $readPrev = { $p = $null; $v = '?'; try { $v = ([string](Get-SIDbInitProp (@(& $Sql $pro (Get-SIDbInitRecordReadSql -Name $n.Record) @{} 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1) @('Value'))).Trim(); $p = ConvertFrom-SIDbInitSupportLevelRecord -Value $v } catch { }
        if ($v -and (-not $p -or -not $p.Level)) { $p = ConvertFrom-SIDbInitSupportLevelRecord -Value '{"readLeft":"?"}'; $p | Add-Member -NotePropertyName Unread -NotePropertyValue $true }
        $p }
    $seen = @{ Sid = '' }   # the SID $remove read last, also when it stops halfway
    $isOpen = { param($v) [string]$v -and [string]$v -ne '0' }
    $done = { param($lv, $st, $rd) [pscustomobject]@{ State = $st; Lines = $lines.ToArray(); Record = (New-SIDbInitSupportLevelRecordValue -Level $lv -State $st -App $app -Read $rd -User $user -Run $run -Why ($why.ToArray() -join '; ') -NowUtc (& $Now) -Left $open -ReadLeft $readEnd.Left -ReadSid $readEnd.Sid) } }
    $one = { param($db, $q) $r = @(& $Sql $db $q @{} 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        [pscustomobject]@{ State = [string](Get-SIDbInitProp $r @('State')); Why = [string](Get-SIDbInitProp $r @('Why')); User = [string](Get-SIDbInitProp $r @('User')); Sid = [string](Get-SIDbInitProp $r @('Sid')); Left = ''; Open = ''; Value = [string](Get-SIDbInitProp $r @('Value')) } }
    # one user in one database: may it go, its open sessions ended, the user removed, and what is open then counted (Left: what is said, '' = none;
    # Open: the number, '?' = not known, '' = not looked at). -SidBefore: the SID the job's own row kept of a user that is gone since -- only ever a
    # 16-byte id that is no user here and none of the install's own
    $remove = { param($db, [hashtable]$who, [string]$SidBefore = '')
        $r = & $one $db (Get-SISupportUserRemoveSql @who -ProtectedClientIds $prot -Check)
        if ($r.State -eq 'absent' -and -not $r.Sid -and $SidBefore -match '^0x[0-9A-Fa-f]{32}$' -and @($prot | Where-Object { $g = [guid]::Empty; [guid]::TryParse([string]$_, [ref]$g) -and ('0x' + (($g.ToByteArray() | ForEach-Object { $_.ToString('X2') }) -join '')) -ieq $SidBefore }).Count -eq 0) {
            if ((& $one $db "SELECT CONVERT(nvarchar(1), CASE WHEN EXISTS (SELECT 1 FROM sys.database_principals WHERE sid = $SidBefore) THEN 1 ELSE 0 END) AS Value;").Value -eq '0') { $r.Sid = $SidBefore }
        }
        $seen.Sid = $r.Sid
        if (-not $r.Sid -or $r.State -notin 'ready', 'absent') { return $r }
        $run = { param($s) if ($s -match '^KILL ') { $null = & $Sql $db $s @{} 'nonquery' } else { (& $one $db $s).Value } }
        if ($r.State -eq 'ready') { $null = Stop-SISupportSession -Run $run -Sid $r.Sid -Sleep $Sleep; $r = & $one $db (Get-SISupportUserRemoveSql @who -ProtectedClientIds $prot) }
        if ($r.Sid -and $r.State -in 'removed', 'absent') { $end = Stop-SISupportSession -Run $run -Sid $r.Sid -Sleep $Sleep; $r.Left = Get-SISupportSessionLeftText $end; $r.Open = $(if ($end.Left -lt 0) { '?' } else { [string]$end.Left }) }
        $r }
    $dbs = @($Databases | Where-Object { $_ } | Select-Object -Unique)
    if (-not $dbs.Count) { $dbs = @($pro) }
    $prot = @(@($DbInput.Principals | ForEach-Object { [string]$_.ClientId }) + @([string]$DbInput.MiClientId) | Where-Object { $_ })
    # security review 3.1.113 B1: the install's OWN identities are never the Support app -- neither removed (the statement checks
    # it too) nor added to si_support_read; the client id comes from the updater's trusted read, never from a row the engine writes
    $isProt = ([string]$sl.ClientId) -and @($prot | Where-Object { "$_".Trim() -ieq ([string]$sl.ClientId).Trim() }).Count
    if ($isProt) {
        $why.Add('protected: the client id named is one of this install''s own identities -- never the Support app')
        $lines.Add(('WARNING: support level {0}: the client id named is one of this install''s own identities -- nothing removed or made' -f $(if ([string]$sl.Mode -eq 'none') { 'None' } else { 'restore' })))
        return (& $done $(if ([string]$sl.Mode -eq 'none') { 'none' } else { 'restore' }) 'kept' '')
    }
    if ([string]$sl.Mode -eq 'none') {
        if (-not $LevelNone) { $why.Add('level-changed: the support level is no longer None -- nothing removed'); $lines.Add('support level: None was asked, but the Pro database no longer says None -- nothing was removed'); return (& $done 'none' 'kept' '') }
        if (-not (Get-Command -Name Get-SISupportUserRemoveSql -ErrorAction SilentlyContinue)) { $why.Add('not in this package'); $lines.Add('support level: not in this package -- nothing was removed'); return (& $done 'none' 'unknown' '') }
        $prev = & $readPrev; if ($prev -and -not $prev.Unread -and $prev.Level -ne 'none') { $prev = $null }
        if ($prev -and $prev.User) { $user = $prev.User }
        if ([string]$sl.ClientId) {
            foreach ($d in $dbs) {
                try { $r = & $remove $d @{ ClientId = [string]$sl.ClientId } } catch { $r = [pscustomobject]@{ State = 'failed'; Left = ''; Open = '?'; Why = ('could not be removed ({0})' -f (($_.Exception.Message -split "`n")[0])); User = '' } }
                $st = if ($r.State -in 'removed', 'absent', 'kept') { $r.State } else { 'kept' }
                # None removed it in an earlier run (or whether it did can't be read): that stays in the record, a change back makes it again from there
                if ($prev -and (($r.State -in 'absent', 'failed' -and $prev.App[$d] -eq 'removed') -or ($r.State -eq 'absent' -and $prev.Unread))) { $st = 'removed' }
                $app[$d] = $st
                if ($r.Open) { $open[$d] = $r.Open }
                if ($r.User) { $user = $r.User }
                if ($r.Left) { $why.Add(('{0}: {1}' -f $d, $r.Left)); $lines.Add(('WARNING: support level None: {0}: the Invardia Support app has no user here any more, but {1}' -f $d, $r.Left)); continue }
                if ($prev -and $r.Open -eq '0' -and (& $isOpen $prev.Left[$d])) { $lines.Add(('support level None: {0}: no session of the Invardia Support app is open any more, counted' -f $d)) }
                switch ($(if ($r.State -in 'absent', 'failed') { $r.State } else { $st })) {
                    'removed' { $lines.Add(('support level None: {0}: the Invardia Support app''s user {1} and its role memberships removed, read back' -f $d, $r.User)) }
                    'absent'  { $lines.Add(('support level None: {0}: the Invardia Support app has no user here' -f $d)) }
                    default   { $why.Add(('{0}: {1}' -f $d, $r.Why)); $lines.Add(('WARNING: support level None: {0}: the Invardia Support app''s user KEPT -- {1}' -f $d, $(if ($r.Why) { $r.Why } else { 'no answer' }))) }
                }
            }
        } else {
            $lines.Add('support level None: no Support app is recorded on this install -- only the support read''s user is checked')
            # what an earlier run did stays in the record; a session it left can't be looked for without the app's id
            foreach ($d in $dbs) {
                if (-not $prev -or ($prev.App[$d] -ne 'removed' -and -not $prev.Unread)) { continue }
                $app[$d] = 'removed'
                if ($prev.Unread -or (& $isOpen $prev.Left[$d])) { $open[$d] = '?'; $why.Add(('{0}: whether a session of the Support app is still open is not known' -f $d)); $lines.Add(('WARNING: support level None: {0}: whether a session of the Invardia Support app that was left is still open is NOT KNOWN (no Support app is recorded)' -f $d)) }
                elseif ($prev.Left.Contains($d)) { $open[$d] = $prev.Left[$d] }
            }
        }
        $rd = 'kept'; $rdLeft = ''; $gone = $false
        $seen.Sid = ''
        try { $r = & $remove $pro @{ UserName = $n.ReadUser } $(if ($prev) { $prev.ReadSid } else { '' })
            $rdLeft = $r.Left; $readEnd.Left = $r.Open
            # its user is gone since an earlier run that left a session, and the SID to look for it is not there
            if ($r.State -eq 'absent' -and -not $r.Open -and $prev -and (& $isOpen $prev.ReadLeft)) { $readEnd.Left = '?'; $rdLeft = 'whether a session of it is still open is NOT KNOWN (its id is not recorded)' }
            if (& $isOpen $readEnd.Left) { $readEnd.Sid = $(if ($r.Sid) { $r.Sid } elseif ($prev) { $prev.ReadSid } else { '' }) }
            if ($r.State -eq 'absent' -and $prev -and $prev.Read -eq 'removed') { $r.State = 'removed'; $gone = $true } else { $gone = $false }
            $rd = $(if ($r.State -in 'removed', 'absent', 'kept') { $r.State } else { 'kept' }); if ($rd -eq 'kept') { $why.Add(('support read: {0}' -f $r.Why)) } }
        catch { if ($prev -and $prev.Read -eq 'removed') { $rd = 'removed'; $rdLeft = 'whether a session of it is still open is NOT KNOWN (this run could not look)' }
            $readEnd.Left = '?'; $readEnd.Sid = $(if ($seen.Sid) { $seen.Sid } elseif ($prev) { $prev.ReadSid } else { '' }); $why.Add(('support read: could not be removed ({0})' -f (($_.Exception.Message -split "`n")[0]))) }
        if ($rdLeft) { $why.Add(('support read: {0}' -f $rdLeft)); $lines.Add(('WARNING: support level None: {0}: the support read has no user here any more, but {1}' -f $pro, $rdLeft)) }
        elseif ($gone) { $lines.Add(('support level None: {0}: the support read has no user here{1}' -f $pro, $(if (& $isOpen $prev.ReadLeft) { ', and no session of it is open any more, counted' } else { '' }))) }
        else { $lines.Add($(switch ($rd) { 'removed' { 'support level None: {0}: the support read''s user {1} removed, read back' -f $pro, $n.ReadUser } 'absent' { 'support level None: {0}: the support read has no user here' -f $pro } default { 'WARNING: support level None: {0}: the support read''s user KEPT' -f $pro } })) }
        $all = @(@($app.Values) + @($rd))
        $st = if ($all -contains 'kept') { 'kept' } elseif ($all -contains 'removed') { 'removed' } else { 'absent' }
        return (& $done 'none' $st $rd)
    }
    # restore
    if ($LevelNone) { $why.Add('the support level is still None -- nothing made'); $lines.Add('support level: a restore was asked, but the Pro database still says None -- nothing was made'); return (& $done 'restore' 'kept' '') }
    $prev = & $readPrev
    # the databases None removed it from (or a restore that failed there: tried again)
    # security review 3.1.113 B1: ONLY the databases this job lists itself (the Pro database and the product databases it was
    # given) -- a database name in the record that is not one of them is never touched (said)
    $want = @(); if ($prev -and $prev.Level -in 'none', 'restore') { $want = @($prev.App.Keys | Where-Object { $prev.App[$_] -eq $(if ($prev.Level -eq 'none') { 'removed' } else { 'failed' }) }) }
    $foreign = @($want | Where-Object { $dbs -notcontains $_ })
    if ($foreign.Count) { $why.Add(('not a database of this install: {0}' -f ($foreign -join ', '))); $lines.Add(('WARNING: support level: the record names {0} database(s) that are not this install''s ({1}) -- nothing is made there' -f $foreign.Count, ($foreign -join ', '))) }
    $want = @($want | Where-Object { $dbs -contains $_ })
    if ($prev.Unread) { $want = $dbs }   # where None removed it can't be read: everywhere, as without a row
    elseif ([string]$sl.ClientId -and -not $foreign.Count -and (-not $prev -or ($prev.Level -eq 'restore' -and $prev.State -eq 'restored'))) { $want = $dbs }   # never made here (3.1.124)
    $user = if ([string]$sl.UserName) { [string]$sl.UserName } elseif ($prev -and $prev.User) { $prev.User } else { $n.DefaultUser }
    if (-not $want.Count) { $lines.Add('support level: nothing to make again -- None removed no Support app user here (the support read''s user is made by the support read step)'); return (& $done 'restore' 'restored' '') }
    if (-not [string]$sl.ClientId) { $why.Add('no Support app recorded'); $lines.Add('WARNING: support level: the Support app''s user cannot be made again -- no Support app is recorded on this install'); foreach ($d in $want) { $app[$d] = 'failed' }; return (& $done 'restore' 'failed' '') }
    $failed = $false
    foreach ($d in $want) {
        try {
            $r = & $one $d (Get-SISupportAppReadOnlyAccessSql -UserName $user -ClientId ([string]$sl.ClientId))
            $a = ConvertFrom-SISupportAppReadRoleAnswer $r.Value
            if ($a.User -and $a.ReadOnly) { $app[$d] = 'restored'; $lines.Add(('support level {0}: {1}: the Invardia Support app''s user {2} made again in the read-only role si_support_read, read back' -f 'restored', $d, $a.User)) }
            else { $app[$d] = 'failed'; $failed = $true; $lines.Add(('WARNING: support level: {0}: the Invardia Support app''s user is not there after it was made again' -f $d)) }
        } catch { $app[$d] = 'failed'; $failed = $true; $why.Add(('{0}: {1}' -f $d, (($_.Exception.Message -split "`n")[0]))); $lines.Add(('WARNING: support level: {0}: the Invardia Support app''s user could not be made again ({1}) -- the next run tries again' -f $d, (($_.Exception.Message -split "`n")[0]))) }
    }
    & $done 'restore' $(if ($failed) { 'failed' } else { 'restored' }) ''
}

# ---------------------------------------------------------------------------------------------------------------------
#  THE EARLIER SIGN-IN FRONT'S STORE, DROPPED (framework SECURE-WEB-1 "no leftovers"; Invardia never touches an install's
#  SQL, so SecurityInsight drops it in its own code). The sign-in front kept its sessions in the schema [signin] of the Pro
#  database (pro-management\deploy\SI-SigninFrontStore.ps1). Once the web app reads back SWITCHED to Microsoft's built-in
#  sign-in (its authConfig platform on, SI_Web_BuiltInAuth=1, no signin-front container) nothing uses it: the updater names
#  that fact to the job (SI_DBINIT_SIGNIN_DROP=1) and the job -- the identity that holds the SQL rights -- drops the
#  schema's tables, then the schema. GUARDED BY THE EXACT NAME: the statement names only [signin]; no parameter, no other
#  schema, no other object. A table OUTSIDE the schema that refers to one of its tables stops it (nothing is dropped); an
#  object that is not a table keeps the schema (said). Idempotent: no schema = nothing to do.
# ---------------------------------------------------------------------------------------------------------------------

function Get-SIDbInitSigninDropSql {
    <# PURE. The ONE statement: the tables of the schema [signin] (their own foreign keys first), then the schema -- only
       when it exists. Returns one row: Existed, TablesDropped, SchemaLeft, TablesLeft, Why (the read-back). #>
    @'
SET NOCOUNT ON;
DECLARE @sch int = SCHEMA_ID(N'signin');
DECLARE @existed bit = CASE WHEN @sch IS NULL THEN 0 ELSE 1 END, @dropped int = 0, @s nvarchar(max), @why nvarchar(400) = N'';
IF @sch IS NOT NULL
BEGIN
    IF EXISTS (SELECT 1 FROM sys.foreign_keys fk JOIN sys.tables t ON t.object_id = fk.referenced_object_id
               WHERE t.schema_id = @sch AND fk.schema_id <> @sch)
        SET @why = N'a table outside the schema signin refers to one of its tables -- nothing was dropped';
    ELSE
    BEGIN
        WHILE EXISTS (SELECT 1 FROM sys.foreign_keys WHERE schema_id = @sch)
        BEGIN
            SELECT TOP (1) @s = N'ALTER TABLE [signin].' + QUOTENAME(OBJECT_NAME(parent_object_id)) + N' DROP CONSTRAINT ' + QUOTENAME(name) + N';'
            FROM sys.foreign_keys WHERE schema_id = @sch;
            EXEC sys.sp_executesql @s;
        END
        WHILE EXISTS (SELECT 1 FROM sys.tables WHERE schema_id = @sch)
        BEGIN
            SELECT TOP (1) @s = N'DROP TABLE [signin].' + QUOTENAME(name) + N';' FROM sys.tables WHERE schema_id = @sch;
            EXEC sys.sp_executesql @s;
            SET @dropped += 1;
        END
        IF EXISTS (SELECT 1 FROM sys.objects WHERE schema_id = @sch) OR EXISTS (SELECT 1 FROM sys.types WHERE schema_id = @sch)
            SET @why = N'the schema signin still holds objects that are not tables -- the schema was kept';
        ELSE EXEC (N'DROP SCHEMA [signin];');
    END
END
SELECT @existed AS Existed, @dropped AS TablesDropped,
       CASE WHEN SCHEMA_ID(N'signin') IS NULL THEN 0 ELSE 1 END AS SchemaLeft,
       (SELECT COUNT(*) FROM sys.tables WHERE schema_id = SCHEMA_ID(N'signin')) AS TablesLeft,
       @why AS Why;
'@
}

function Get-SIDbInitSigninDropLine {
    <# PURE. The one plain line for a state: removed | none | kept | refused | skipped. SecurityInsight removes the tables
       itself: a state that is not removed / none says the next update tries again -- never a step for anyone else. #>
    param([Parameter(Mandatory)][string]$State, [string]$Why = '')
    switch ($State) {
        'removed' { 'the earlier sign-in''s database tables are removed' }
        'none'    { 'the earlier sign-in''s database tables: none left' }
        'skipped' { 'the earlier sign-in''s database tables: not checked in this run -- the next full run does it' }
        default   { 'the earlier sign-in''s database tables are still there{0} -- the update goes on; the next update tries again' -f $(if ($Why) { ' (' + $Why + ')' } else { '' }) }
    }
}

function Invoke-SIDbInitSigninDrop {
    <# THE JOB'S SIDE: Get-SIDbInitSigninDropSql in -Database, its read-back row judged. Returns @{ State (removed | none |
       kept | refused); Tables (dropped); Why; Line }. Never throws: a refusal is 'refused', never a failure of the run. #>
    param([Parameter(Mandatory)][scriptblock]$Sql, [Parameter(Mandatory)][string]$Database)
    $o = { param($st, $n, $w) [pscustomobject]@{ State = $st; Tables = [int]$n; Why = [string]$w; Line = (Get-SIDbInitSigninDropLine -State $st -Why $w) } }
    try {
        $row = @(& $Sql $Database (Get-SIDbInitSigninDropSql) @{} 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        if (-not $row) { return (& $o 'refused' 0 'the database gave no answer to read back') }
        $existed = [int](0 + (Get-SIDbInitProp $row @('Existed'))); $dropped = [int](0 + (Get-SIDbInitProp $row @('TablesDropped')))
        $left = [int](0 + (Get-SIDbInitProp $row @('SchemaLeft'))); $tLeft = [int](0 + (Get-SIDbInitProp $row @('TablesLeft')))
        $why = ([string](Get-SIDbInitProp $row @('Why'))).Trim()
        if (-not $existed) { return (& $o 'none' 0 '') }
        if (-not $left -and -not $tLeft) { return (& $o 'removed' $dropped '') }
        & $o 'kept' $dropped $(if ($why) { $why } else { 'the schema signin is still there after the drop ({0} tables left)' -f $tLeft })
    } catch { & $o 'refused' 0 ([string]$_.Exception.Message -replace '\s+', ' ') }
}

function New-SIDbInitSigninDropRecordValue {
    <# PURE. The row DbJobSigninDrop: compact JSON { state, at, run, n (tables dropped), why }, at most 400 characters. #>
    param([Parameter(Mandatory)][ValidateSet('removed', 'none', 'kept', 'refused', 'skipped')][string]$State, [string]$Run = '', [int]$Tables = 0,
          [string]$Why = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $o = [ordered]@{ state = $State; at = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    if ($Run) { $o.run = $Run }
    $o.n = $Tables
    $w = [regex]::Replace([regex]::Replace("$Why", '[\x00-\x1F]', ' '), '\s+', ' ').Trim()
    if ($w.Length -gt 250) { $w = $w.Substring(0, 247).TrimEnd() + '...' }
    if ($w) { $o.why = $w }
    $v = ConvertTo-Json -InputObject $o -Compress
    while ($v.Length -gt (Get-SIDbInitNames).RecordMax -and $o.Contains('why') -and ([string]$o.why).Length -gt 16) { $o.why = ([string]$o.why).Substring(0, ([string]$o.why).Length - 13) + '...'; $v = ConvertTo-Json -InputObject $o -Compress }
    $v
}

function Invoke-SIDbInit {
    <#
        THE JOB'S RUN. -DbInput: Read-SIDbInitInput. -Sql: the seam (see the file's help) -- each call gets a fresh token from
        the caller. -Log { param($m) } prints a line. Returns @{ ExitCode (0 = every principal read back; 1 = a step or the
        read-back failed; 2 = refused inputs); Verdict; Lines; Record }. A refused sign-in is waited for (-LoginTries x
        -LoginWaitSeconds, a fresh token each time); a database that is not there (the ledger on an older install) is a line.
    #>
    param([Parameter(Mandatory)]$DbInput, [Parameter(Mandatory)][scriptblock]$Sql, [scriptblock]$Log = { param($m) Write-Host $m },
          [string]$Version = '', [int]$LoginTries = 16, [int]$LoginWaitSeconds = 20, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s },
          [scriptblock]$Now = { [datetime]::UtcNow }, [int[]]$DeadlockWaits = (Get-SIDbInitNames).DeadlockWaits,
          # framework §12.23: the release's folder (the engine code inventory the least-privilege step proves the role against);
          # -SqlLpRequired / -SqlLpReady / -SqlLpTypes: test seams of that step
          [string]$SIRoot = '', [object[]]$SqlLpRequired, [scriptblock]$SqlLpReady, [string[]]$SqlLpTypes = @('E'))
    $out = New-Object System.Collections.Generic.List[string]
    $say = { param($m) $out.Add([string]$m); $null = & $Log $m }
    $res = { param($code, $verdict, $rec) [pscustomobject]@{ ExitCode = $code; Verdict = $verdict; Lines = $out.ToArray(); Record = $rec } }
    if (-not $DbInput.Ok) { & $say ('refused: {0}' -f $DbInput.Reason); return (& $res 2 'refused' '') }
    # every statement of this job, also those of the steps it hands -Sql to: a write of its own tables runs with the product's own
    # triggers only (Get-SIAdminWriteSql), in one transaction. (No closure: the functions are in the caller's scope.)
    $siKnownTriggers = @(); $siPlainSql = $Sql
    if (Get-Command -Name Get-SIAdminWriteSql -ErrorAction SilentlyContinue) {
        if ($SIRoot) { $siKnownTriggers = @(Get-SIAdminTableTriggers -SIRoot $SIRoot) }
        $Sql = { param($Database, $Query, $Params, $Mode) & $siPlainSql $Database (Get-SIAdminWriteSql -Query $Query -Params $Params -Known $siKnownTriggers) $Params $Mode }
    }
    $pro = $DbInput.Database; $led = $DbInput.LedgerDatabase
    & $say ('the database setup job: {0}/{1}{2}; identities {3}{4}' -f $DbInput.Server, $pro, $(if ($led) { ' + ' + $led } else { '' }),
        ((@($DbInput.Principals | ForEach-Object { '{0}={1}' -f $_.Component, $_.Name })) -join ', '), $(if ($DbInput.Support) { '; the Invardia Support app ' + $DbInput.Support.UserName } else { '' }))
    # 1. the sign-in: the job's identity is the admin only through the group
    $ok = $false
    for ($i = 1; $i -le $LoginTries; $i++) {
        try { $null = & $Sql $pro 'SELECT 1' @{} 'rows'; $ok = $true; break }
        catch {
            $m = [string]$_.Exception.Message
            if (-not (Test-SIDbInitLoginRefused -Message $m)) { & $say ('the database could not be reached: {0}' -f $m); return (& $res 1 'failed' '') }
            & $say ('the sign-in was refused (try {0} of {1}) -- the identity''s membership of the SQL admin group may still be replicating: {2}' -f $i, $LoginTries, $m)
            if ($i -lt $LoginTries) { & $Sleep $LoginWaitSeconds }
        }
    }
    if (-not $ok) { & $say ('the job''s identity could not sign in to the database as a member of the SQL admin group after {0} tries -- is it a member of the group that is the server''s administrator?' -f $LoginTries); return (& $res 1 'failed' '') }
    # #1146: ONE statement that changes something, sent again when SQL chose it as a DEADLOCK victim (1205: rolled back so
    # another session could finish -- nothing of it stayed) after a short growing wait, said each time; any other error, or a
    # deadlock after the last wait, is thrown as it was
    $dlWaits = @($DeadlockWaits | Where-Object { $_ -ge 0 })
    $send = {
        param([string]$db, [string]$q, $p, [string]$what)
        $try = 0
        while ($true) {
            try { $null = & $Sql $db $q $p 'nonquery'; return }
            catch {
                $m = [string]$_.Exception.Message
                if (-not (Test-SIDbInitDeadlock -Message $m) -or $try -ge $dlWaits.Count) { throw }
                $w = [int]$dlWaits[$try]; $try++
                & $say ('{0}: chosen as a deadlock victim by SQL (1205: another session held the same rows; nothing of this statement stayed) -- sent again in {1} s (try {2} of {3})' -f $what, $w, ($try + 1), ($dlWaits.Count + 1))
                & $Sleep $w
            }
        }
    }
    $writeRecord = {
        param($state, $count, $why)
        $v = New-SIDbInitRecordValue -State $state -Run $DbInput.Run -By $DbInput.By -Count $count -Why $why -NowUtc (& $Now)
        $rp = @{ Value = $v; Version = $(if ($Version) { $Version.Substring(0, [Math]::Min(32, $Version.Length)) } else { $null }); By = (Get-SIDbInitNames).Job }
        try { & $send $pro (Get-SIDbInitRecordSql) $rp 'the result row'; & $say ('result recorded: {0}' -f $v) }
        catch { & $say ('WARNING: the result could not be recorded: {0}' -f $_.Exception.Message) }
        # #1146: the same result in the row of THIS caller (DbJobUpdater / DbJobSupport / DbJobInstaller): a run started beside
        # another one never overwrites the result the other caller waits for
        $own = Get-SIDbInitCallerRecordName -By $DbInput.By
        try { & $send $pro (Get-SIDbInitRecordSql -Name $own) $rp ('the result row ' + $own) }
        catch { & $say ('WARNING: the result could not be recorded in {0}: {1}' -f $own, $_.Exception.Message) }
        $v
    }
    $usersOf = { param($d) ConvertFrom-SIDbInitUsers -Rows @(& $Sql $d (Get-SIDbInitUsersSql) @{} 'rows' | ForEach-Object { $_ }) }
    try {
        # 2. what is there BEFORE: the users (a user under another name is used by that name), the procedure, the consent
        $ledOk = $false
        if ($led) {
            try { $null = & $Sql $led 'SELECT 1' @{} 'rows'; $ledOk = $true }
            catch { & $say ('the identity ledger {0} could not be opened ({1}) -- its steps are left out' -f $led, $_.Exception.Message) }
        }
        $in = $DbInput
        if (-not $ledOk -and $led) { $in = $DbInput.PSObject.Copy(); $in.LedgerDatabase = '' }
        $users = & $usersOf $pro
        $ledUsers = if ($in.LedgerDatabase) { & $usersOf $in.LedgerDatabase } else { @{} }
        $procInstalled = $false
        if (Get-Command -Name Get-SIGrantEarlierNameLookSql -ErrorAction SilentlyContinue) {
            # before anything is changed: what this run finds under the grant procedure's earlier name is said, so that it is seen
            # and not only made anew
            try {
                $line = Get-SIGrantEarlierNameLine -Found ([string](Get-SIDbInitProp (@(& $Sql $pro (Get-SIGrantEarlierNameLookSql) @{} 'rows' | ForEach-Object { $_ }) | Select-Object -First 1) @('Found')))
                if ($line) { & $say $line }
            } catch { & $say ('WARNING: what stands under the grant procedure''s earlier name could not be read ({0})' -f $_.Exception.Message) }
        }
        if (Get-Command -Name Get-SIGrantProcedureStateSql -ErrorAction SilentlyContinue) {
            $st = ConvertFrom-SIGrantProcedureState -Row (@(& $Sql $pro (Get-SIGrantProcedureStateSql) @{} 'rows' | ForEach-Object { $_ }) | Select-Object -First 1)
            $procInstalled = [bool]$st.Installed
        }
        $consent = ''
        if ($in.Support -and (Get-Command -Name Get-SISupportGrantConsentReadSql -ErrorAction SilentlyContinue)) {
            $row = @(& $Sql $pro (Get-SISupportGrantConsentReadSql) @{} 'rows' | ForEach-Object { $_ }) | Select-Object -First 1
            $consent = ([string](Get-SIDbInitProp $row @('Consent'))).Trim()
        }
        # #1021: the OTHER product databases (the server is SecurityInsight's own: its user databases, read in master; the
        # ledger as given) and the Pro database's consent row -- what the support grant needs in each of them
        $others = New-Object System.Collections.Generic.List[string]
        if ($in.LedgerDatabase) { $others.Add($in.LedgerDatabase) }
        try {
            foreach ($r in @(& $Sql 'master' (Get-SIDbInitDatabasesSql) @{} 'rows' | ForEach-Object { $_ })) {
                $dn = [string](Get-SIDbInitProp $r @('Name'))
                if ($dn -and $dn -ne $pro -and $dn -match '^[A-Za-z0-9_.-]{1,128}$' -and -not $others.Contains($dn)) { $others.Add($dn) }
            }
        } catch { & $say ('the server''s other databases could not be listed ({0}) -- only the identity ledger is checked for the support grant' -f $_.Exception.Message) }
        # triggers that are not of this release don't run with what this job writes: said, and written in the change log, before the first write (and again
        # after the batches)
        $pausedSaid = @{}; $pausedGuard = Get-SIDbInitOwnDatabaseGuardSql -Named @(@($pro) + @($(if ($led) { $led })))
        $pausedNote = {
            if (-not (Get-Command -Name Write-SIAdminPausedNote -ErrorAction SilentlyContinue)) { return }
            foreach ($d in @(@($pro) + @($others.ToArray()) | Where-Object { $_ } | Select-Object -Unique)) {
                foreach ($l in @(Write-SIAdminPausedNote -Known $siKnownTriggers -Database $d -By (Get-SIDbInitNames).Job -Write { param($s) & $siPlainSql $pro $s @{} 'nonquery' } `
                            -Read { param($s) Get-SIDbInitProp (@(& $siPlainSql $d ($pausedGuard + $s) @{} 'rows' | ForEach-Object { $_ }) | Select-Object -First 1) @('T') })) {
                    if (-not $pausedSaid["$d $l"]) { $pausedSaid["$d $l"] = $true; & $say ('{0}: {1}' -f $d, $l) }
                }
            }
        }
        & $pausedNote
        $proConsent = $null
        try { $proConsent = @(& $Sql $pro (Get-SIDbInitConsentReadSql) @{} 'rows' | ForEach-Object { $_ }) | Select-Object -First 1 } catch { $proConsent = $null }
        # #1775 (SUPPORT-ACCESS-1): the support level set in the Invardia portal is None (the Pro database's marker) -- this run
        # makes NO Invardia access (the Support app's user, the support read's user), whoever started it
        $supportNone = $false; $supportUnread = $false
        if (Get-Command -Name Get-SISupportLevelNoneCheckSql -ErrorAction SilentlyContinue) {
            try { $supportNone = ([string](Get-SIDbInitProp (@(& $Sql $pro (Get-SISupportLevelNoneCheckSql) @{} 'rows' | ForEach-Object { $_ }) | Select-Object -First 1) @('Value'))).Trim() -eq 'level-none' }
            catch { $supportNone = $true; $supportUnread = $true; & $say ('WARNING: the support level could not be read ({0}), and it can be None -- no Invardia access is made in this run; what is there stays as it is, the next run looks again' -f ($_.Exception.Message -split "`n")[0]) }
        }
        # the customer's newer choice in the Invardia portal, recorded by the updater in the Pro database: brought into the others
        if (-not $supportNone -and $others.Count -and (Get-Command -Name Get-SISupportWithdrawalPortalGrantSql -ErrorAction SilentlyContinue)) {
            try {
                $pg = ([string](Get-SIDbInitProp (@(& $Sql $pro (Get-SISupportWithdrawalPortalGrantSql -Read) @{} 'rows' | ForEach-Object { $_ }) | Select-Object -First 1) @('Value'))).Trim()
                if ($pg) { foreach ($d in $others) { if (([string](Get-SIDbInitProp (@(& $Sql $d (Get-SISupportWithdrawalPortalGrantSql) @{ LevelSetUtc = $pg } 'rows' | ForEach-Object { $_ }) | Select-Object -First 1) @('Value'))).Trim() -eq '1') { & $say ('{0}: the customer gave support access again in the Invardia portal -- recorded here too' -f $d) } } }
            } catch { & $say ('WARNING: the customer''s newer choice could not be recorded in every database ({0}) -- the next run tries again' -f ($_.Exception.Message -split "`n")[0]) }
        }
        # a customer's withdrawal of support access stays until the customer grants again: recorded in any product database, it
        # counts for all of them
        if (-not $supportNone -and (Get-Command -Name Get-SISupportLevelNoneCheckSql -ErrorAction SilentlyContinue)) {
            foreach ($d in $others) {
                try { if (([string](Get-SIDbInitProp (@(& $Sql $d (Get-SISupportLevelNoneCheckSql) @{} 'rows' | ForEach-Object { $_ }) | Select-Object -First 1) @('Value'))).Trim() -eq 'level-none') { $supportNone = $true; $supportUnread = $false; break } }
                catch { $supportUnread = $true; & $say ('WARNING: {0}: whether the customer took support access away could not be read ({1}) -- no Invardia access is made in this run; what is there stays as it is, the next run looks again' -f $d, ($_.Exception.Message -split "`n")[0]) }
            }
            if ($supportUnread) { $supportNone = $true }
        }
        if ($supportNone -and -not $supportUnread) { & $say 'the support level is None: no Invardia access is made in this run (the customer''s choice: set in the Invardia portal, or support access taken away here)' }
        $oldFlowLink = $false
        try { $oldFlowLink = [string](Get-SIDbInitProp (@(& $Sql $pro (Get-SIDbInitFlowLinkSql -Look) @{} 'rows' | ForEach-Object { $_ }) | Select-Object -First 1) @('OldForm')) -eq '1' }
        catch { & $say ('WARNING: the form of the link FK_FlowStepRun_Run could not be read ({0}) -- the check of the tables decides' -f ($_.Exception.Message -split "`n")[0]) }
        # 3. the batches, in order
        $plan = Get-SIDbInitPlan -DbInput $in -Users $users -LedgerUsers $ledUsers -ProcedureInstalled $procInstalled -Consent $consent -SupportDatabases $others.ToArray() -ProConsent $proConsent -SupportNone $supportNone -KnownTriggers $siKnownTriggers -OldFlowLink $oldFlowLink
        foreach ($s in $plan.Skipped) { & $say $(if ($s -match 'an update takes no user away') { 'WARNING: not done: {0}' -f $s } else { 'not in this package: {0}' -f $s }) }
        $planned = @{}
        foreach ($bt in $plan.Batches) {
            try { & $send $bt.Database $bt.Sql $bt.Params $bt.Name; & $say ('done: {0}' -f $bt.Name); $planned[$bt.Step] = $true }
            catch {
                if (-not $bt.Required) { & $say ('WARNING: {0}: {1}' -f $bt.Name, $_.Exception.Message); continue }
                throw ('{0}: {1}' -f $bt.Name, $_.Exception.Message)
            }
        }
        & $pausedNote   # one that was made meanwhile, and the rows a new database had no table for
        # 3b. THE IDENTITY MOVE (only when this execution names moves / drops): copy and read back, then drop only what the
        # kept identity reads back holding -- in the Pro database, the identity ledger and every other product database
        $mvRes = $null
        if (@($in.Moves).Count -or @($in.Drops).Count) {
            $mvDbs = @(@($pro) + @($others.ToArray()) | Where-Object { $_ } | Select-Object -Unique)
            $mvRes = Invoke-SIDbInitMoves -DbInput $in -Sql $Sql -Databases $mvDbs
            foreach ($l in $mvRes.Lines) { & $say $l }
            $mvVal = New-SIDbInitMovesRecordValue -Run $in.Run -States $mvRes.States -NowUtc (& $Now)
            try { $null = & $Sql $pro (Get-SIDbInitRecordSql -Name 'DbJobMoves') @{ Value = $mvVal; Version = $null; By = (Get-SIDbInitNames).Job } 'nonquery'; & $say ('identity move recorded: {0}' -f $mvVal) }
            catch { & $say ('WARNING: the identity move''s result could not be recorded: {0}' -f $_.Exception.Message) }
        }
        # 3c. #1151 SEC-01: the Support app's STANDING db_owner read (only when the updater names it) -- never taken away by an
        # update (3.1.124), never part of the verdict
        if ([string](Get-SIDbInitProp $in @('StandingOff'))) {
            $soDbs = @(@($pro) + @($others.ToArray()) | Where-Object { $_ } | Select-Object -Unique)
            $so = Invoke-SIDbInitStandingOff -ClientId ([string]$in.StandingOff) -Sql $Sql -Databases $soDbs
            foreach ($l in $so.Lines) { & $say $l }
            $soVal = New-SIDbInitStandingOffRecordValue -Run $in.Run -State $so.State -Databases $so.Databases -Why $so.Why -NowUtc (& $Now)
            try { $null = & $Sql $pro (Get-SIDbInitRecordSql -Name (Get-SIDbInitStandingOffNames).Record) @{ Value = $soVal; Version = $null; By = (Get-SIDbInitNames).Job } 'nonquery'; & $say ('support standing access recorded: {0}' -f $soVal) }
            catch { & $say ('WARNING: the support standing access result could not be recorded: {0}' -f $_.Exception.Message) }
        }
        # 3c-bis. #1775 (SUPPORT-ACCESS-1): the support level the updater handed on -- None: the Support app's read-only user and
        # the support read's user REMOVED from every SI database (only while the marker still says None); restore: the Support
        # app's user made again where None removed it. Its own row 'DbJobSupportLevel' -- never part of this run's verdict
        $slNote = [string](Get-SIDbInitProp $in @('SupportLevelNote'))
        if ($slNote) { & $say ('WARNING: ' + $slNote) }
        $slIn = Get-SIDbInitProp $in @('SupportLevel')
        # (a level that could not be read decides nothing here: no user is taken away and none is made)
        if ($slIn -and [string]$slIn.Mode -and -not $supportUnread) {
            $slDbs = @(@($pro) + @($others.ToArray()) | Where-Object { $_ } | Select-Object -Unique)
            $sl = Invoke-SIDbInitSupportLevel -DbInput $in -Sql $Sql -Databases $slDbs -LevelNone $supportNone -Sleep $Sleep
            foreach ($l in @($sl.Lines)) { & $say $l }
            if ($sl.Record) {
                try { $null = & $Sql $pro (Get-SIDbInitRecordSql -Name (Get-SIDbInitSupportLevelNames).Record) @{ Value = $sl.Record; Version = $null; By = (Get-SIDbInitNames).Job } 'nonquery'; & $say ('support level recorded: {0}' -f $sl.Record) }
                catch { & $say ('WARNING: the support level''s result could not be recorded: {0}' -f $_.Exception.Message) }
            }
        }
        # 3d. the earlier sign-in front's store (the schema signin and its tables) dropped -- only when the updater read the web
        # app back SWITCHED to Microsoft's built-in sign-in; idempotent, read back, never part of the verdict (a refusal is a
        # warning and a support step); never in a grants-only run (it drops a schema)
        if ([bool](Get-SIDbInitProp $in @('SigninDrop'))) {
            $sd = if ([string](Get-SIDbInitProp $in @('Steps')) -eq 'grants') { [pscustomobject]@{ State = 'skipped'; Tables = 0; Why = 'grants only: no schema is dropped in this run'; Line = (Get-SIDbInitSigninDropLine -State 'skipped') } }
                  else { Invoke-SIDbInitSigninDrop -Sql $Sql -Database $pro }
            & $say $(if ($sd.State -in 'removed', 'none', 'skipped') { $sd.Line } else { 'WARNING: ' + $sd.Line })
            $sdVal = New-SIDbInitSigninDropRecordValue -State $sd.State -Run $in.Run -Tables $sd.Tables -Why $sd.Why -NowUtc (& $Now)
            try { $null = & $Sql $pro (Get-SIDbInitRecordSql -Name (Get-SIDbInitNames).SigninDropRecord) @{ Value = $sdVal; Version = $null; By = (Get-SIDbInitNames).Job } 'nonquery'; & $say ('the earlier sign-in''s tables recorded: {0}' -f $sdVal) }
            catch { & $say ('WARNING: the earlier sign-in''s tables result could not be recorded: {0}' -f $_.Exception.Message) }
        }
        # 3e. framework §12.23 (Invardia 2026-11-20): SQL LEAST PRIVILEGE (only when the updater hands a mode on): AFTER the
        # batches above applied the replacement grants, BEFORE the read-back. Plan first; apply only on the planned state,
        # snapshot / diff / restore on any loss; off = the way back. Its own record -- NEVER part of this run's verdict.
        $lpNote = [string](Get-SIDbInitProp $in @('SqlLpNote'))
        if ($lpNote) { & $say ('WARNING: ' + $lpNote) }
        if ([string](Get-SIDbInitProp $in @('SqlLp'))) {
            if (-not (Get-Command -Name Invoke-SIDbInitSqlLeastPrivilege -ErrorAction SilentlyContinue)) { & $say 'WARNING: SQL least privilege: this package does not carry it -- not done' }
            else {
                $req = $SqlLpRequired
                if ($null -eq $req) {
                    $req = @()
                    if ($SIRoot -and (Get-Command -Name Get-SIEngineSqlReference -ErrorAction SilentlyContinue)) {
                        try { $req = (Get-SIEngineRequiredPermission -References (Get-SIEngineSqlReference -SIRoot $SIRoot)) } catch { & $say ('SQL least privilege: the engine code inventory could not be read ({0})' -f $_.Exception.Message); $req = @() }
                    }
                }
                $lpArgs = @{ DbInput = $in; Sql = $Sql; Required = @($req); AllowedTypes = $SqlLpTypes; Now = $Now }
                if ($SqlLpReady) { $lpArgs.Ready = $SqlLpReady }
                $lpRes = Invoke-SIDbInitSqlLeastPrivilege @lpArgs
                foreach ($l in @($lpRes.Lines)) { & $say $l }
                $lpLine = Get-SISqlLpRecordLine -Record $(try { $lpRes.Record | ConvertFrom-Json } catch { $null })
                if ($lpLine) { & $say $lpLine }
            }
        }
        # 3f. #1637 (framework PRIVATE-SUPPORT-READ-1): THE SUPPORT READ (only when the caller names the read identity): its
        # user, the helper's journal, the nine views, exactly the approved rights, read back -- its OWN record, NEVER part of
        # this run's verdict (a failure is a warning; the next update runs it again); never in a grants-only run (it makes a
        # schema, tables, a procedure and views)
        $srNote = [string](Get-SIDbInitProp $in @('SupportReadNote'))
        if ($srNote) { & $say ('WARNING: ' + $srNote) }
        if ([string](Get-SIDbInitProp $in @('SupportRead'))) {
            # #1775: at None the support read's user is not made (3c-bis removes it); a change back makes it again here
            $srRes = if ($supportUnread) { [pscustomobject]@{ State = 'skipped'; Views = 0; Lines = @('support read: not made in this run -- the support level could not be read'); Why = 'support level not read' } }
                     elseif ($supportNone) { [pscustomobject]@{ State = 'skipped'; Views = 0; Lines = @('support read: not made -- the support level is None (no Invardia access)'); Why = 'support level None' } }
                     elseif ([string](Get-SIDbInitProp $in @('Steps')) -eq 'grants') { [pscustomobject]@{ State = 'skipped'; Views = 0; Lines = @('support read: not done in a grants-only run -- the next full run does it'); Why = 'grants only' } }
                     elseif (-not (Get-Command -Name Invoke-SIDbInitSupportRead -ErrorAction SilentlyContinue)) { [pscustomobject]@{ State = 'skipped'; Views = 0; Lines = @('support read: not in this package'); Why = 'not in this package' } }
                     else { Invoke-SIDbInitSupportRead -Sql $Sql -Database $pro -ClientId ([string]$in.SupportRead) -EngineClientId ([string](@(@(Get-SIDbInitProp $in @('Principals')) | Where-Object { $_ -and [string]$_.Component -eq 'engine' })[0]).ClientId) }
            foreach ($l in @($srRes.Lines)) { & $say $l }
            if (Get-Command -Name New-SISupportReadRecordValue -ErrorAction SilentlyContinue) {
                $srVal = New-SISupportReadRecordValue -State $srRes.State -Run $in.Run -Views $srRes.Views -Why $srRes.Why -NowUtc (& $Now)
                try { $null = & $Sql $pro (Get-SIDbInitRecordSql -Name (Get-SISupportReadNames).Record) @{ Value = $srVal; Version = $null; By = (Get-SIDbInitNames).Job } 'nonquery'; & $say ('support read recorded: {0}' -f $srVal) }
                catch { & $say ('WARNING: the support read''s result could not be recorded: {0}' -f $_.Exception.Message) }
            }
        }
        # 4. THE READ-BACK (read only)
        $after = @{}; $after[$pro] = & $usersOf $pro
        if ($in.LedgerDatabase) { $after[$in.LedgerDatabase] = & $usersOf $in.LedgerDatabase }
        $signin = $null
        $web = @($in.Principals | Where-Object { $_.Component -eq 'web' })[0]
        if ($web -and $planned.ContainsKey('signin-schema') -and (Get-Command -Name Get-SISigninStoreStateSql -ErrorAction SilentlyContinue)) {
            $signin = ConvertFrom-SISigninStoreStateRow -Row (@(& $Sql $pro (Get-SISigninStoreStateSql) @{ ClientId = $web.ClientId; UserName = $web.Name } 'rows' | ForEach-Object { $_ }) | Select-Object -First 1)
        }
        $proc = $null
        if ($plan.Procedure) {
            $upd = @($in.Principals | Where-Object { $_.Component -eq 'updater' })[0]
            $un = if ($after[$pro].ContainsKey($upd.ClientId.ToLowerInvariant())) { $after[$pro][$upd.ClientId.ToLowerInvariant()].Name } else { $upd.Name }
            $proc = Test-SIGrantProcedureReady -State (ConvertFrom-SIGrantProcedureState -Row (@(& $Sql $pro (Get-SIGrantProcedureStateSql -UpdaterUser $un) @{} 'rows' | ForEach-Object { $_ }) | Select-Object -First 1)) -RequireUpdaterMember
        }
        $sg = @{}
        if ($in.Support -and -not $supportNone -and $planned.ContainsKey('support-grant-schema') -and (Get-Command -Name Get-SISupportGrantStateSql -ErrorAction SilentlyContinue)) {
            foreach ($d in @($pro) + @($(if ($in.LedgerDatabase) { $in.LedgerDatabase }))) {
                $sg[$d] = ConvertFrom-SISupportGrantState -Row (@(& $Sql $d (Get-SISupportGrantStateSql -ClientId $in.Support.ClientId) @{} 'rows' | ForEach-Object { $_ }) | Select-Object -First 1)
            }
        }
        $expect = @(Get-SIDbInitExpectations -DbInput $in -Procedure ([bool]$plan.Procedure) -PlannedSteps $planned)
        $t = Test-SIDbInitReadBack -Expect $expect -Users $after -Signin $signin -Procedure $proc -SupportGrant $sg
        # #1021: each other product database, read back (only where the support grant is); the list recorded for the updater
        $engP = @($in.Principals | Where-Object { $_.Component -eq 'engine' })[0]; $updP = @($in.Principals | Where-Object { $_.Component -eq 'updater' })[0]
        $sgDbs = New-Object System.Collections.Generic.List[string]
        $more = New-Object System.Collections.Generic.List[string]
        foreach ($d in $others) {
            try {
                $st = Test-SIDbInitSupportDbState -Row (@(& $Sql $d (Get-SIDbInitSupportDbStateSql -EngineClientId $engP.ClientId -UpdaterClientId $(if ($updP) { $updP.ClientId } else { '' })) @{} 'rows' | ForEach-Object { $_ }) | Select-Object -First 1) -Updater ([bool]$updP)
                if (-not $st.Applies) { continue }
                $sgDbs.Add($d)
                if ($st.Problems.Count) { foreach ($x in $st.Problems) { $more.Add(('{0}: {1}' -f $d, $x)) } } else { & $say ('read back: {0}: the engine may run the support grant procedures; the updater may mirror the consent' -f $d) }
            } catch { $more.Add(('{0}: the support grant''s rights could not be read back ({1})' -f $d, $_.Exception.Message)) }
        }
        if ($mvRes -and @($mvRes.Problems).Count) { foreach ($x in $mvRes.Problems) { $more.Add(('identity move: {0}' -f $x)) } }
        if ($more.Count) { $t = [pscustomobject]@{ Ok = $false; Problems = @($t.Problems) + $more.ToArray(); Lines = $t.Lines; Count = $t.Count } }
        try { $null = & $Sql $pro (Get-SIDbInitDatabasesRecordSql) @{ Value = ($sgDbs.ToArray() -join ';') } 'nonquery' } catch { & $say ('WARNING: the list of the other product databases could not be recorded: {0}' -f $_.Exception.Message) }
        foreach ($l in $t.Lines) { & $say $l }
        foreach ($p in $t.Problems) { & $say ('NOT OK: {0}' -f $p) }
        # 4b. framework SQL-VA-BASELINE-1 v3 (#1764): THE GRANT RECORD -- what THIS run granted and reads back (a fixed-role
        # membership of VA2108's roles, a product signer and its signatures), a removed one marked removed, and the live sets of
        # each product database, written in the Pro database for the updater's baseline step. Never a copy of the catalog;
        # NEVER part of this run's verdict (a failure is a warning; the next update records again)
        if (Get-Command -Name Invoke-SISqlVaRecordStep -ErrorAction SilentlyContinue) {
            $vaUpd = @($in.Principals | Where-Object { $_.Component -eq 'updater' })[0]
            $vaUpdUser = if ($vaUpd -and $after[$pro].ContainsKey(([string]$vaUpd.ClientId).ToLowerInvariant())) { [string]$after[$pro][([string]$vaUpd.ClientId).ToLowerInvariant()].Name } else { '' }
            $vaSupportDbs = @(@($pro) + @($(if ($in.LedgerDatabase) { $in.LedgerDatabase })))
            $vaGrantedOf = {
                param([string]$Db, $Live)
                $u = if ($after.ContainsKey($Db)) { $after[$Db] } else { @{} }
                Get-SISqlVaGrantedItems -Database $Db -Expect $expect -Users $u -Live $Live `
                    -SupportSigned ([bool]($planned.ContainsKey('support-grant-sign') -and ($vaSupportDbs -contains $Db))) -GrantSigned ([bool]($planned.ContainsKey('procedure-sign') -and $Db -eq $pro))
            }
            $va = Invoke-SISqlVaRecordStep -Sql $Sql -ProDatabase $pro -Databases @(@($(if ($in.LedgerDatabase) { $in.LedgerDatabase })) + @($sgDbs.ToArray())) -GrantedOf $vaGrantedOf -Release $Version -Run $in.Run -UpdaterUser $vaUpdUser `
                -SupportTexts $(if (Get-Command -Name Get-SISupportGrantReleasedSha256 -ErrorAction SilentlyContinue) { Get-SISupportGrantReleasedSha256 } else { @{} })
            foreach ($l in @($va.Lines)) { & $say $l }
        }
        if (-not $t.Ok) {
            $rec = & $writeRecord 'failed' $t.Count (($t.Problems | Select-Object -First 2) -join '; ')
            & $say 'verdict: FAILED -- see the lines above'
            return (& $res 1 'failed' $rec)
        }
        $rec = & $writeRecord 'ok' $t.Count ''
        # framework §12.23 gap 1: a run by the guided install (or support) WITH a least-privilege switch on records it, so the
        # update keeps it on (cfg.InstallState 'SqlLeastPrivilege'; merged: a switch on stays on)
        if ($in.By -ne 'updater' -and ($in.EngineRoleOnly -or $in.SignedGrants) -and (Get-Command -Name New-SISqlLpSwitchesValue -ErrorAction SilentlyContinue)) {
            try {
                $swName = (Get-SISqlLpNames).Switches
                $cur = ConvertFrom-SISqlLpSwitches -Value ([string](Get-SIDbInitProp (@(& $Sql $pro (Get-SIDbInitRecordReadSql -Name $swName) @{} 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1) @('Value')))
                $e1 = [bool]($cur.EngineRoleOnly -or $in.EngineRoleOnly); $s1 = [bool]($cur.SignedGrants -or $in.SignedGrants)
                if (-not $cur.Present -or $e1 -ne $cur.EngineRoleOnly -or $s1 -ne $cur.SignedGrants) {
                    & $send $pro (Get-SIDbInitRecordSql -Name $swName) @{ Value = (New-SISqlLpSwitchesValue -EngineRoleOnly $e1 -SignedGrants $s1 -By $in.By -NowUtc (& $Now)); Version = $null; By = (Get-SIDbInitNames).Job } 'the least-privilege switches'
                    & $say ('SQL least privilege: the switches recorded for the updater (engine role only {0}, signed grants {1})' -f $e1, $s1)
                }
            } catch { & $say ('WARNING: SQL least privilege: the switches could not be recorded for the updater: {0}' -f $_.Exception.Message) }
        }
        & $say ('verdict: every identity read back ({0})' -f $t.Count)
        return (& $res 0 'ok' $rec)
    } catch {
        $why = [string]$_.Exception.Message
        & $say ('failed: {0}' -f $why)
        $rec = & $writeRecord 'failed' 0 $why
        return (& $res 1 'failed' $rec)
    }
}

# =====================================================================================================================
#  THE CALLERS' SIDE (the guided install, the updater, the support repair): the identity, the membership, the job, a run
# =====================================================================================================================

function Get-SIDbInitTemplateJob {
    <# PURE. The engine job whose environment, image and pull identity the database job takes: a job of the install that is
       not the updater, asset tagging, a one-time support job or this job itself, and that pulls its image with a
       user-assigned identity. Returns @{ Ok; Problem; Name; EnvironmentId; Location; Image; RegistryServer; PullIdentityId }. #>
    param([object[]]$Jobs = @())
    $n = Get-SIDbInitNames
    # #1637: never caj-si-support-query (it pulls as the support read identity, which must stay on that job only)
    $cand = @($Jobs | Where-Object { $_ -and [string](Get-SIDbInitProp $_ @('name')) -notmatch '(?i)updater|tagging|supportsql|supportread|support-grant|support-query|dbinit|index-build' -and -not [string](Get-SIDbInitProp $_ @('tags', 'si-one-time-job')) -and [string](Get-SIDbInitProp $_ @('tags', $n.TagName)) -ne $n.TagValue })
    foreach ($j in $cand) {
        $c0 = @(Get-SIDbInitProp $j @('properties', 'template', 'containers'))[0]
        $img = [string](Get-SIDbInitProp $c0 @('image'))
        $reg = @(Get-SIDbInitProp $j @('properties', 'configuration', 'registries') | Where-Object { $_ })[0]
        $pull = [string](Get-SIDbInitProp $reg @('identity'))
        if (-not $img -or $img -notmatch '/si-orchestrator[:@]') { continue }
        if ($pull -notmatch '(?i)/providers/Microsoft\.ManagedIdentity/userAssignedIdentities/') { continue }
        # 3.1.140's own setup stops at the old form of our own link and can not repair it (Get-SIDbInitFlowLinkSql), so an update from exactly that
        # version does not start it before the roll: the updater says this line and goes on, and the run after the roll does the setup in this
        # release's own image (Invoke-SIUpdaterPostRollDbInit), started when the updater moved to it. Every other image as ever.
        if ($img -cmatch '/si-orchestrator:v3\.1\.140-[0-9a-f]{12}(@sha256:[0-9a-f]{64})?$') { return [pscustomobject]@{ Ok = $false; Problem = 'the setup of this version runs after the update, in its own image, because the setup of 3.1.140 can not do it' } }
        # the install's SI workspace, as the engine job names it (where the environment's console lines must go)
        $ws = @(@(Get-SIDbInitProp $c0 @('env')) | Where-Object { $_ -and [string](Get-SIDbInitProp $_ @('name')) -ieq 'SI_WorkspaceResourceId' } | ForEach-Object { ([string](Get-SIDbInitProp $_ @('value'))).Trim() } | Where-Object { $_ })[0]
        return [pscustomobject]@{ Ok = $true; Problem = ''; Name = [string](Get-SIDbInitProp $j @('name')); EnvironmentId = [string](Get-SIDbInitProp $j @('properties', 'environmentId'))
                                  Location = [string](Get-SIDbInitProp $j @('location')); Image = $img; RegistryServer = [string](Get-SIDbInitProp $reg @('server')); PullIdentityId = $pull
                                  WorkspaceResourceId = [string]$ws }
    }
    [pscustomobject]@{ Ok = $false; Problem = 'no engine job runs the SecurityInsight image with a managed identity for its registry -- the database job takes its image and environment from one' }
}

function Get-SIDbInitPrincipals {
    <#
        PURE. The product identities from the install's own Azure resources: -Identities (the resource group's user-assigned
        identities, ARM shape), -Jobs and -Apps (ARM shape). Engine = the identity whose client id the engine jobs carry
        (SI_UAMI_ClientId); web / MCP = the identity of the container app named -WebApp / -McpApp; updater = the identity of
        the job -UpdaterJob; asset tagging = the identity its own job -TaggingJob signs in as when that is one of the
        -TaggingIdentity names (#1755: by role), else the first identity named in -TaggingIdentity (the caller's candidates: the recorded name, the declared earlier names, the
        standard id-si-tagging -- Get-SIInstallNameCandidates; none given = the same candidates read here). One that is not
        there is left out.
        Returns the list for SI_DBINIT_PRINCIPALS (@{ component; name; clientId }).
    #>
    param([object[]]$Identities = @(), [object[]]$Jobs = @(), [object[]]$Apps = @(), [string[]]$WebApp = @('ca-si-management', 'ca-si-web'), [string[]]$McpApp = @('ca-si-mcp'),
          [string[]]$UpdaterJob = @('caj-si-updater'), [string[]]$TaggingIdentity = @(), [string[]]$TaggingJob = @('caj-si-asset-tagging'), [string]$EngineClientId = '',
          # #1755: only identities matched BY CLIENT ID (what the install record may be filled from -- the fill never overwrites,
          # so a guessed name would stick): no "first attached" fallback, no tagging-by-name fallback
          [switch]$ByClientIdOnly)
    if (-not @($TaggingIdentity | Where-Object { $_ }).Count) {
        # #1755: no names given -- the install's candidates by role (recorded, the declared earlier names, the standard)
        $TaggingIdentity = @(); try { $TaggingIdentity = @(Get-SIInstallNameCandidates -Role taggingIdentity) } catch { $TaggingIdentity = @() }
    }
    $out = New-Object System.Collections.Generic.List[object]
    $byId = @{}; $byCid = @{}; $byName = @{}
    foreach ($m in @($Identities | Where-Object { $_ })) {
        $o = [pscustomobject]@{ Name = [string](Get-SIDbInitProp $m @('name')); ClientId = [string](Get-SIDbInitProp $m @('properties', 'clientId')); Id = ([string](Get-SIDbInitProp $m @('id'))).ToLowerInvariant() }
        if (-not $o.ClientId) { continue }
        $byId[$o.Id] = $o; $byCid[$o.ClientId.ToLowerInvariant()] = $o; $byName[$o.Name.ToLowerInvariant()] = $o
    }
    # The identity an app / job SIGNS IN AS: the attached identity whose client id its own containers' settings name
    # (Identity__ManagedIdentityClientId, AZURE_CLIENT_ID, SI_UPDATER_CLIENT_ID, ...). During an identity move the old
    # and the new identity are both attached until the clean-up -- the first attached one was the OLD one (live at the
    # internal install 2026-11-05). Only when no setting names one: the first attached identity, as before.
    $firstUa = { param($r) $ua = Get-SIDbInitProp $r @('identity', 'userAssignedIdentities'); if (-not $ua) { return $null }
        $keys = if ($ua -is [System.Collections.IDictionary]) { @($ua.Keys) } else { @($ua.PSObject.Properties | ForEach-Object { $_.Name }) }
        $att = @(foreach ($k in $keys) { $kk = ([string]$k).ToLowerInvariant(); if ($byId.ContainsKey($kk)) { $byId[$kk] } })
        foreach ($c in @(Get-SIDbInitProp $r @('properties', 'template', 'containers'))) {
            foreach ($e in @(Get-SIDbInitProp $c @('env'))) {
                $v = ([string](Get-SIDbInitProp $e @('value'))).Trim().ToLowerInvariant()
                if ($v -match '^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$') { $hit = @($att | Where-Object { $_.ClientId.ToLowerInvariant() -eq $v })[0]; if ($hit) { return $hit } }
            }
        }
        if ($ByClientIdOnly) { return $null }
        @($att)[0] }
    $put = { param($c, $o) if ($o -and $o.ClientId -and -not @($out | Where-Object { $_.component -eq $c -or $_.clientId -eq $o.ClientId }).Count) { $out.Add([ordered]@{ component = $c; name = $o.Name; clientId = $o.ClientId }) } }
    $ecid = "$EngineClientId".Trim()
    if (-not $ecid) {
        foreach ($j in @($Jobs | Where-Object { $_ -and [string](Get-SIDbInitProp $_ @('name')) -notmatch '(?i)updater|tagging|dbinit' })) {
            foreach ($c in @(Get-SIDbInitProp $j @('properties', 'template', 'containers'))) {
                foreach ($e in @(Get-SIDbInitProp $c @('env'))) { if ([string](Get-SIDbInitProp $e @('name')) -eq 'SI_UAMI_ClientId') { $v = ([string](Get-SIDbInitProp $e @('value'))).Trim(); if ($v) { $ecid = $v; break } } }
                if ($ecid) { break }
            }
            if ($ecid) { break }
        }
    }
    if ($ecid -and $byCid.ContainsKey($ecid.ToLowerInvariant())) { & $put 'engine' $byCid[$ecid.ToLowerInvariant()] }
    $named = { param($list, $names) $l = @($names | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() }); @($list | Where-Object { $_ -and $l -contains ([string](Get-SIDbInitProp $_ @('name'))).ToLowerInvariant() })[0] }
    $u = & $named $Jobs $UpdaterJob; if ($u) { & $put 'updater' (& $firstUa $u) }
    $w = & $named $Apps $WebApp; if ($w) { & $put 'web' (& $firstUa $w) }
    $m2 = & $named $Apps $McpApp; if ($m2) { & $put 'mcp' (& $firstUa $m2) }
    # the tagging job's signed-in identity counts only when it is one of the candidate names: exactly the identities this
    # function found before (no database user for an identity it did not already know -- IDENTITY-MOVE-1, no grant change)
    $tagOk = @($TaggingIdentity | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $tj = & $named $Jobs $TaggingJob
    if ($tj) { $ta = & $firstUa $tj; if ($ta -and $tagOk -contains ([string]$ta.Name).ToLowerInvariant()) { & $put 'tagging' $ta } }
    if (-not $ByClientIdOnly -and -not @($out | Where-Object { $_.component -eq 'tagging' }).Count) { foreach ($tn in @($TaggingIdentity | Where-Object { $_ })) { if ($byName.ContainsKey(([string]$tn).ToLowerInvariant())) { & $put 'tagging' $byName[([string]$tn).ToLowerInvariant()]; break } } }
    $out.ToArray()
}

function Get-SIDbInitJobBody {
    <# PURE. caj-si-dbinit: manual trigger, one replica, no retry, 30 minutes, the engine image with the job's own entry
       point, its OWN identity (+ the pull identity of the engine jobs, for the image only), tagged; no secret. The
       execution-only inputs (the run id, who started it, the Support app) are given per start, never stored here. #>
    param([Parameter(Mandatory)][string]$Location, [Parameter(Mandatory)][string]$EnvironmentId, [Parameter(Mandatory)][string]$Image,
          [Parameter(Mandatory)][string]$RegistryServer, [Parameter(Mandatory)][string]$PullIdentityId, [Parameter(Mandatory)][string]$IdentityId,
          [Parameter(Mandatory)][string]$IdentityClientId, [Parameter(Mandatory)][string]$Server, [string]$Database = 'sqldb-si-pro',
          [string]$LedgerDatabase = 'sqldb-si-identity', [object[]]$Principals = @(), [bool]$SignedGrants = $false, [bool]$EngineRoleOnly = $false)
    $n = Get-SIDbInitNames
    $ua = [ordered]@{}; $ua[$IdentityId] = [ordered]@{}
    if ($PullIdentityId.ToLowerInvariant() -ne $IdentityId.ToLowerInvariant()) { $ua[$PullIdentityId] = [ordered]@{} }
    $tags = [ordered]@{ product = 'securityinsight' }; $tags[$n.TagName] = $n.TagValue
    $env = @(
        [ordered]@{ name = 'SI_DBINIT_SERVER'; value = $Server }
        [ordered]@{ name = 'SI_DBINIT_DATABASE'; value = $Database }
        [ordered]@{ name = 'SI_DBINIT_LEDGER_DATABASE'; value = $LedgerDatabase }
        [ordered]@{ name = 'SI_DBINIT_MI_CLIENT_ID'; value = $IdentityClientId }
        [ordered]@{ name = 'SI_DBINIT_PRINCIPALS'; value = (ConvertTo-Json -InputObject @($Principals) -Compress -Depth 5) }
        [ordered]@{ name = 'SI_DBINIT_SIGNED_GRANTS'; value = $(if ($SignedGrants) { '1' } else { '0' }) }
        [ordered]@{ name = 'SI_DBINIT_ENGINE_ROLE_ONLY'; value = $(if ($EngineRoleOnly) { '1' } else { '0' }) }
    )
    [ordered]@{
        location = $Location; tags = $tags
        identity = [ordered]@{ type = 'UserAssigned'; userAssignedIdentities = $ua }
        properties = [ordered]@{
            environmentId = $EnvironmentId
            configuration = [ordered]@{
                triggerType = 'Manual'; replicaTimeout = 604800; replicaRetryLimit = 0   # #1618 JOB-RUN-LIMIT: 7 days (was 30 min)
                manualTriggerConfig = [ordered]@{ parallelism = 1; replicaCompletionCount = 1 }
                registries = @([ordered]@{ server = $RegistryServer; identity = $PullIdentityId })
            }
            template = [ordered]@{ containers = @([ordered]@{
                name = $n.Container; image = $Image; command = @('pwsh', '-NoProfile', '-NonInteractive', '-File', $n.Entry)
                resources = [ordered]@{ cpu = 2.0; memory = '4Gi' }; env = $env }) }   # the sizing rule's minimum of a light job (SI-SizingRule.ps1): anything less is raised by every update
        }
    }
}

function Get-SIDbInitLogSettingBody {
    <# PURE. The environment's diagnostic setting si-environment-logs: console + system lines to the install's SI workspace
       (the same setting the container setup makes, #220 -- written out here so the job's callers need no other file). #>
    param([Parameter(Mandatory)][string]$WorkspaceResourceId)
    [ordered]@{ properties = [ordered]@{ workspaceId = $WorkspaceResourceId; logs = @(
        [ordered]@{ category = 'ContainerAppConsoleLogs'; enabled = $true },
        [ordered]@{ category = 'ContainerAppSystemLogs'; enabled = $true }) } }
}

function Test-SIDbInitEnvironmentLogs {
    <#
        PURE. Do the console lines of a job in -Environment (ARM shape) reach a Log Analytics workspace? 'log-analytics' =
        written there directly (its workspace named); 'azure-monitor' = only through a diagnostic setting of the environment
        (-Settings, ARM shape) that sends ContainerAppConsoleLogs (or allLogs) to a workspace. Any other destination (none,
        or not set) = the lines are in the portal's console view only. Returns @{ Ok; Destination; How }.
    #>
    param($Environment, [object[]]$Settings = @())
    $dest = [string](Get-SIDbInitProp $Environment @('properties', 'appLogsConfiguration', 'destination'))
    if ($dest -eq 'log-analytics') {
        $cid = [string](Get-SIDbInitProp $Environment @('properties', 'appLogsConfiguration', 'logAnalyticsConfiguration', 'customerId'))
        if ($cid) { return [pscustomobject]@{ Ok = $true; Destination = $dest; How = ('written directly to Log Analytics workspace {0}' -f $cid) } }
        return [pscustomobject]@{ Ok = $false; Destination = $dest; How = 'the environment names Log Analytics but no workspace' }
    }
    if ($dest -eq 'azure-monitor') {
        foreach ($s in @($Settings | Where-Object { $_ })) {
            $ws = [string](Get-SIDbInitProp $s @('properties', 'workspaceId'))
            if (-not $ws) { continue }
            $on = @(@(Get-SIDbInitProp $s @('properties', 'logs')) | Where-Object { $_ -and [string](Get-SIDbInitProp $_ @('enabled')) -match '^(?i)true$' -and
                    ([string](Get-SIDbInitProp $_ @('category')) -eq 'ContainerAppConsoleLogs' -or [string](Get-SIDbInitProp $_ @('categoryGroup')) -eq 'allLogs') })
            if ($on.Count) { return [pscustomobject]@{ Ok = $true; Destination = $dest; How = ('through the diagnostic setting {0} to {1}' -f [string](Get-SIDbInitProp $s @('name')), ($ws -split '/')[-1]) } }
        }
        return [pscustomobject]@{ Ok = $false; Destination = $dest; How = 'the environment sends its logs through Azure Monitor, but no diagnostic setting sends its console lines to a workspace' }
    }
    [pscustomobject]@{ Ok = $false; Destination = $dest; How = ('the environment sends its logs nowhere (destination {0})' -f $(if ($dest) { $dest } else { 'not set' })) }
}

function Set-SIDbInitEnvironmentLogs {
    <#
        The job's lines reach Log Analytics at EVERY install (found live 2026-11-05: a run wrote nothing to the workspace, so
        its failing line could not be read). Reads the environment the job runs in (-EnvironmentId: the engine jobs' one)
        and its diagnostic settings; an environment that logs through Azure Monitor without a setting for its console lines
        gets si-environment-logs to -WorkspaceResourceId (the install's SI workspace, as the engine jobs name it), READ BACK.
        Never throws and never stops the job (a warning only: the run's lines then stay in the portal's console view).
        Returns @{ Ok; Changed; Line }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [string]$EnvironmentId, [string]$WorkspaceResourceId)
    $api = '2021-05-01-preview'
    $res = { param($ok, $ch, $l) [pscustomobject]@{ Ok = [bool]$ok; Changed = [bool]$ch; Line = [string]$l } }
    if (-not "$EnvironmentId".Trim()) { return (& $res $false $false 'WARNING: the job''s environment is not known, so where its lines go was not checked') }
    $envName = ($EnvironmentId.TrimEnd('/') -split '/')[-1]
    try {
        $envObj = & $Arm 'GET' ('{0}?api-version={1}' -f $EnvironmentId.TrimEnd('/'), (Get-SIDbInitNames).AppApi) $null
        $readSettings = { @(Get-SIDbInitProp (& $Arm 'GET' ('{0}/providers/Microsoft.Insights/diagnosticSettings?api-version={1}' -f $EnvironmentId.TrimEnd('/'), $api) $null) @('value') | Where-Object { $_ }) }
        $set = if ([string](Get-SIDbInitProp $envObj @('properties', 'appLogsConfiguration', 'destination')) -eq 'azure-monitor') { & $readSettings } else { @() }
        $t = Test-SIDbInitEnvironmentLogs -Environment $envObj -Settings $set
        if ($t.Ok) { return (& $res $true $false ('the job''s lines reach Log Analytics: the environment {0} -- {1}' -f $envName, $t.How)) }
        if ($t.Destination -ne 'azure-monitor') { return (& $res $false $false ('WARNING: the job''s lines do not reach Log Analytics: {0} ({1}) -- they are in the portal''s console view of each run only' -f $t.How, $envName)) }
        if (-not "$WorkspaceResourceId".Trim()) { return (& $res $false $false ('WARNING: the job''s lines do not reach Log Analytics: {0} ({1}), and the engine jobs name no SI workspace to send them to' -f $t.How, $envName)) }
        $null = & $Arm 'PUT' ('{0}/providers/Microsoft.Insights/diagnosticSettings/si-environment-logs?api-version={1}' -f $EnvironmentId.TrimEnd('/'), $api) (Get-SIDbInitLogSettingBody -WorkspaceResourceId $WorkspaceResourceId.Trim())
        $t2 = Test-SIDbInitEnvironmentLogs -Environment $envObj -Settings (& $readSettings)
        if ($t2.Ok) { return (& $res $true $true ('the job''s lines now reach Log Analytics: the environment {0} -- {1} (made, read back)' -f $envName, $t2.How)) }
        & $res $false $true ('WARNING: the diagnostic setting si-environment-logs was sent for the environment {0}, but reading it back did not show the console lines going to a workspace' -f $envName)
    } catch {
        & $res $false $false ('WARNING: where the job''s lines go could not be checked or set ({0}) -- they are in the portal''s console view of each run' -f $_.Exception.Message)
    }
}

function Get-SIDbInitStartBody {
    <# PURE. The body of ONE start: the job's own container (name, image, command, resources) and ITS environment with -Env
       added or replacing a variable of the same name (an execution template REPLACES the environment, so everything is
       carried). #>
    param([Parameter(Mandatory)]$Job, [System.Collections.IDictionary]$Env = @{})
    $c = @(Get-SIDbInitProp $Job @('properties', 'template', 'containers'))[0]
    $vars = New-Object System.Collections.Generic.List[object]
    foreach ($e in @(Get-SIDbInitProp $c @('env'))) {
        if (-not $e) { continue }
        $nm = [string](Get-SIDbInitProp $e @('name'))
        if (-not $nm -or $Env.Contains($nm)) { continue }
        $vars.Add([ordered]@{ name = $nm; value = [string](Get-SIDbInitProp $e @('value')) })
    }
    foreach ($k in $Env.Keys) { $vars.Add([ordered]@{ name = [string]$k; value = [string]$Env[$k] }) }
    $o = [ordered]@{ name = [string](Get-SIDbInitProp $c @('name')); image = [string](Get-SIDbInitProp $c @('image')); env = $vars.ToArray() }
    $cmd = @(Get-SIDbInitProp $c @('command') | Where-Object { $null -ne $_ }); if ($cmd.Count) { $o.command = $cmd }
    $r = Get-SIDbInitProp $c @('resources')
    if ($r) { $o.resources = [ordered]@{ cpu = [double](Get-SIDbInitProp $r @('cpu')); memory = [string](Get-SIDbInitProp $r @('memory')) } }
    [ordered]@{ containers = @($o) }
}

function Test-SIDbInitMember {
    <# Is the identity's service principal (-PrincipalId) a member of -GroupId? Read from the IDENTITY's side (its memberOf):
       a group's /members list leaves service principals out for a caller without directory read rights (EPS 2.0.59, live at
       an install 2026-11-04). THROWS when the directory cannot be asked. #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)][string]$GroupId)
    $next = 'https://graph.microsoft.com/v1.0/servicePrincipals/{0}/memberOf?$select=id' -f $PrincipalId
    for ($i = 0; $next -and $i -lt 20; $i++) {
        $page = & $Graph 'GET' $next $null
        foreach ($v in @(Get-SIDbInitProp $page @('value'))) { if ($v -and ([string](Get-SIDbInitProp $v @('id'))) -ieq $GroupId) { return $true } }
        $next = [string](Get-SIDbInitProp $page @('@odata.nextLink'))
    }
    $false
}

function Add-SIDbInitMember {
    <# The job's identity into the SQL admin group as a DIRECT, PERMANENT member (members/$ref), READ BACK from the identity's
       side before anything starts the job (spec point 7). Idempotent. Framework §4.5 G5a (SI #1253): NO PIM-for-Groups
       assignment is ever written -- nobody renews one, so a time-bound one would end silently and stop the job later. A
       refused direct add is 'refused' with the plain support step (Get-SIDbInitMembershipSupportStep). Returns @{ State =
       already | added | refused | unchecked | notfound; Detail }. Needs setup\_shared\SI-GroupMemberAdd.ps1 (the one
       add-and-wait policy). #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)][string]$GroupId,
          [scriptblock]$Sleep, [scriptblock]$Print, [int]$LimitSeconds = 300, [datetime]$NowUtc = [datetime]::UtcNow)
    try { if (Test-SIDbInitMember -Graph $Graph -PrincipalId $PrincipalId -GroupId $GroupId) { return [pscustomobject]@{ State = 'already'; Detail = ('{0} is a member of the SQL admin group (read from its memberOf)' -f (Get-SIDbInitNames).Identity) } } } catch { }
    $siDbGraph = $Graph; $siDbPid = $PrincipalId; $siDbGid = $GroupId
    $r = Invoke-SIGroupMemberAddRetry -What ((Get-SIDbInitNames).Identity) -Sleep $Sleep -Print $Print -LimitSeconds $LimitSeconds `
            -Add { $null = & $siDbGraph 'POST' ('https://graph.microsoft.com/v1.0/groups/{0}/members/$ref' -f $siDbGid) @{ '@odata.id' = ('https://graph.microsoft.com/v1.0/directoryObjects/{0}' -f $siDbPid) } } `
            -Test { Test-SIDbInitMember -Graph $siDbGraph -PrincipalId $siDbPid -GroupId $siDbGid }
    if ([string]$r.State -ne 'refused') { return [pscustomobject]@{ State = [string]$r.State; Detail = [string]$r.Detail } }
    [pscustomobject]@{ State = 'refused'; Detail = ('the direct membership was refused ({0}); {1}' -f [string]$r.Detail, (Get-SIDbInitMembershipSupportStep)) }
}

function ConvertTo-SIDbInitUtc {
    <# PURE. A Graph time (text, or the DateTime ConvertFrom-Json made of it) as a UTC DateTime; $null when it is none. #>
    param($Value)
    if ($null -eq $Value -or "$Value".Trim() -eq '') { return $null }
    if ($Value -is [datetime]) { if ($Value.Kind -eq 'Unspecified') { return [datetime]::SpecifyKind($Value, 'Utc') }; return $Value.ToUniversalTime() }
    try { [datetime]::Parse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { $null }
}

function Get-SIDbInitPimAssignment {
    <#
        READ ONLY (setup\Set-SISqlAdminGroup.ps1 says since when a moved identity is a member): the identity's ACTIVE
        PIM-for-Groups member assignment to the group, read from
        /identityGovernance/privilegedAccess/group/assignmentScheduleInstances (the caller's own sign-in). SecurityInsight
        no longer WRITES any such assignment (framework §4.5 G5a). Returns @{ Found; Permanent; End (UTC, $null =
        permanent); Start; MemberType; AssignmentType } -- the one that lasts longest when there are several. THROWS when
        the directory cannot be asked.
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)][string]$GroupId)
    $uri = ("https://graph.microsoft.com/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleInstances?`$filter=groupId eq '{0}' and principalId eq '{1}'" -f $GroupId, $PrincipalId)
    $r = & $Graph 'GET' $uri $null
    $best = $null
    foreach ($i in @(Get-SIDbInitProp $r @('value') | Where-Object { $_ })) {
        if ([string](Get-SIDbInitProp $i @('accessId')) -ne 'member') { continue }
        $end = ConvertTo-SIDbInitUtc (Get-SIDbInitProp $i @('endDateTime'))
        $o = [pscustomobject]@{ Found = $true; Permanent = ($null -eq $end); End = $end; Start = (ConvertTo-SIDbInitUtc (Get-SIDbInitProp $i @('startDateTime')))
                                MemberType = [string](Get-SIDbInitProp $i @('memberType')); AssignmentType = [string](Get-SIDbInitProp $i @('assignmentType')) }
        if (-not $best -or $o.Permanent -or (-not $best.Permanent -and $o.End -gt $best.End)) { $best = $o }
        if ($best.Permanent) { break }
    }
    if ($best) { return $best }
    [pscustomobject]@{ Found = $false; Permanent = $false; End = $null; Start = $null; MemberType = ''; AssignmentType = '' }
}

function Sync-SIDbInitMembership {
    <#
        Framework §4.5 SQL-ADMIN-GROUP G2 + G5a -- THE ONE PATH setup (the guided install and setup\Start-SIDbInitJob.ps1,
        with a person's or the Support app's sign-in) uses for the job identity's membership of the SQL admin group:
          1. READ it (the identity's memberOf);
          2. not a member -> a DIRECT, PERMANENT member (Add-SIDbInitMember: members/$ref), read back. Refused = 'refused',
             the detail ends with the plain support step. NO PIM-for-Groups assignment is ever written or renewed.
        The UPDATER never calls it -- it only reads the membership (Read-SIDbInitMembership).
        Returns @{ State = already | added | refused; Member ($true | $false | $null); JustAdded; Via; End ($null);
        Renewal @{ State = none; End; Detail } (kept for callers: no membership ends); Detail }. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)][string]$GroupId,
          [scriptblock]$Sleep, [scriptblock]$Print, [int]$LimitSeconds = 300, [datetime]$NowUtc = [datetime]::UtcNow)
    $none = [pscustomobject]@{ State = 'none'; End = $null; Detail = 'a direct, permanent membership (nothing to renew)' }
    try {
        $m = Read-SIDbInitMembership -Graph $Graph -PrincipalId $PrincipalId -GroupId $GroupId
        if ($m.Member -eq $true) { return [pscustomobject]@{ State = 'already'; Member = $true; JustAdded = $false; Via = 'memberOf'; End = $null; Renewal = $none; Detail = [string]$m.Detail } }
        $a = Add-SIDbInitMember -Graph $Graph -PrincipalId $PrincipalId -GroupId $GroupId -Sleep $Sleep -Print $Print -LimitSeconds $LimitSeconds -NowUtc $NowUtc
        if ([string]$a.State -notin 'already', 'added') {
            $d = [string]$a.Detail; if ($d -notmatch 'support step:') { $d = '{0}; {1}' -f $d, (Get-SIDbInitMembershipSupportStep) }
            return [pscustomobject]@{ State = 'refused'; Member = $m.Member; JustAdded = $false; Via = ''; End = $null; Renewal = $none; Detail = $d }
        }
        [pscustomobject]@{ State = [string]$a.State; Member = $true; JustAdded = ([string]$a.State -eq 'added'); Via = 'memberOf'; End = $null; Renewal = $none; Detail = [string]$a.Detail }
    } catch {
        [pscustomobject]@{ State = 'refused'; Member = $null; JustAdded = $false; Via = ''; End = $null; Renewal = $none; Detail = ('the membership could not be checked: {0}' -f $_.Exception.Message) }
    }
}

function Read-SIDbInitMembership {
    <#
        Framework §4.5 SQL-ADMIN-GROUP G5a (SI #1253, least privilege): THE UPDATER'S membership check -- READ ONLY. Is the
        job's identity (-PrincipalId) a member of the SQL admin group (-GroupId)? Read from the identity's side
        (GET servicePrincipals/{id}/memberOf -- Application.Read.All + GroupMember.Read.All, both read only; Directory.Read.All
        covers it too). A direct permanent member shows there, and so does an active PIM-for-Groups member. NOTHING is
        written: no members/$ref, no PIM-for-Groups request. Returns @{ Member ($true | $false | $null = could not be read);
        Detail }. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)][string]$GroupId)
    $id = (Get-SIDbInitNames).Identity
    try {
        if (Test-SIDbInitMember -Graph $Graph -PrincipalId $PrincipalId -GroupId $GroupId) {
            return [pscustomobject]@{ Member = $true; Detail = ('{0} is a member of the SQL admin group (read from its memberOf)' -f $id) }
        }
        [pscustomobject]@{ Member = $false; Detail = ('{0} is not a member of the SQL admin group (read from its memberOf)' -f $id) }
    } catch {
        [pscustomobject]@{ Member = $null; Detail = ('the membership of {0} could not be read ({1})' -f $id, ([string]$_.Exception.Message -replace '\s+', ' ')) }
    }
}

function Get-SIDbInitMembershipSupportStep {
    <# PURE. G5a: the plain support step when the job's identity is not a member -- the updater never adds it. #>
    ('support step: the database setup identity {0} is not a member of the SQL admin group -- the support partner adds it again through the Support app (a direct, permanent membership); the update never adds it itself' -f (Get-SIDbInitNames).Identity)
}

function New-SIDbInitMembershipRecordValue {
    <# PURE. The membership's own row (cfg.InstallState 'DbJobMembership', <= 400 characters): { state ok | renewal-failed |
       gone | missing, at, end?, via?, why? } -- the heartbeat's setup step db-job reads it (Get-SISetupSteps). #>
    param([Parameter(Mandatory)][ValidateSet('ok', 'renewal-failed', 'gone', 'missing')][string]$State, $End = $null, [string]$Via = '', [string]$Why = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $o = [ordered]@{ state = $State; at = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', $inv) }
    if ($End -is [datetime]) { $o.end = $End.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', $inv) }
    if ($Via) { $o.via = $Via }
    $w = [regex]::Replace([regex]::Replace("$Why", '[\x00-\x1F]', ' '), '\s+', ' ').Trim()
    if ($w.Length -gt 250) { $w = $w.Substring(0, 247).TrimEnd() + '...' }
    if ($w) { $o.why = $w }
    $v = ConvertTo-Json -InputObject $o -Compress
    while ($v.Length -gt (Get-SIDbInitNames).RecordMax -and $w.Length -gt 10) { $w = $w.Substring(0, $w.Length - 20).TrimEnd() + '...'; $o.why = $w; $v = ConvertTo-Json -InputObject $o -Compress }
    $v
}

# ---------------------------------------------------------------------------------------------------------------------
#  Framework §4.5 SQL-ADMIN-GROUP G5: the UPDATER identity's Microsoft Graph application permissions, granted by SETUP (the
#  person or app running it holds the right to grant application permissions) and only CHECKED by the updater (it cannot
#  grant itself). The directory-wide role-management write right is refused by name (least privilege, decided): it is
#  never asked for, never granted here.
#  G5a (SI #1253, Invardia decision 2026-11-14, least privilege): the updater no longer holds the PIM-for-Groups
#  assignment permissions (PrivilegedAssignmentSchedule.ReadWrite / .Read .AzureADGroup -- tenant-wide, they could make
#  anyone an active member of ANY PIM-managed group), nor the group's PIM policy read (RoleManagementPolicy.Read.AzureADGroup,
#  used only for those assignments). It only READS the membership (Read-SIDbInitMembership). Where an install still holds
#  them they are said and stay (Read-SIDbInitRetiredGraphRoles; the owner, 2026-12-27: no right is taken away).
# ---------------------------------------------------------------------------------------------------------------------

function Get-SIDbInitGraphAppId { <# PURE. Microsoft Graph's application id (the same in every tenant). #> '00000003-0000-0000-c000-000000000000' }

function Get-SIDbInitRetiredGraphRoleNames {
    <# PURE. G5a: the updater identity's Microsoft Graph application permissions it held before and holds NO LONGER -- never
       granted again, taken off where an install still holds them. #>
    # (the group's PIM policy read went with them: it served only the PIM-for-Groups assignment, which nothing makes now)
    # SI #1268 (the owner's approved rights list, 2026-11-15): GroupMember.ReadWrite.All (the updater only READS the
    # membership; the direct add is the person's or the Support app's step) and AuditLog.Read.All (the identity move's
    # sign-in-log evidence is read only in the Support app's run; the update's proof rests on the runs) are retired too
    @('PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup', 'PrivilegedAssignmentSchedule.Read.AzureADGroup', 'RoleManagementPolicy.Read.AzureADGroup',
      'GroupMember.ReadWrite.All', 'AuditLog.Read.All')
}

function Get-SIDbInitUpdaterGraphRoleNames {
    <# PURE. G5: the updater identity's Microsoft Graph application permissions, by VALUE (their ids are read from Graph's own
       service principal at run time -- never written here). Required = $false: taken only when Graph has it.
       G5a: READ ONLY, for the membership check -- no PIM-for-Groups permission (Get-SIDbInitRetiredGraphRoleNames). #>
    @(
        # framework §4.5 G5 (added 2026-11-05): read only -- without it the read-back of the membership (the identity's
        # memberOf) is refused and reads "unknown"
        [pscustomobject]@{ Value = 'GroupMember.Read.All';                                Required = $true;  Why = 'read the membership back (the identity''s memberOf)' }
        # framework §4.5 G5 (added 2026-11-05): read only -- servicePrincipals/{id}/memberOf (the member side of the read-back)
        # needs it on top of GroupMember.Read.All
        [pscustomobject]@{ Value = 'Application.Read.All';                                Required = $true;  Why = 'read the identity''s own memberOf back (the member side)' }
    )
}

function Get-SIDbInitRefusedGraphRoleNames {
    <# PURE. G5 (decided, least privilege): application permissions the updater identity is NEVER given by SecurityInsight --
       no setup grant, no update, no identity move copy. THE ONE LIST (the identity move reads this function's body from
       this file). -JustInTime: only the ones that are never held STANDING but that the Support app grants just in time
       when a support step needs them (framework SI-UPDATER-BROAD-1, owner 2026-12-07 "Yes - do all four" item 3; owner
       2026-11-15 "never standing"); the rest are refused outright (owner decision dfb35a6a). Nothing here is ever
       REMOVED by SecurityInsight -- taking a standing one off is Invardia's step (Get-SIDbInitRetiredGraphRoleNames is
       the only list the product removes). #>
    param([switch]$JustInTime)
    $jit = @('AppRoleAssignment.ReadWrite.All', 'Group.ReadWrite.All', 'DelegatedPermissionGrant.ReadWrite.All')
    if ($JustInTime) { return $jit }
    @('RoleManagement.ReadWrite.Directory') + $jit
}

function Resolve-SIDbInitUpdaterGraphRoles {
    <# PURE. -GraphSp: Microsoft Graph's service principal with its appRoles. Each G5 permission with its id found BY VALUE
       among the roles an application may hold (allowedMemberTypes Application) -- @{ Value; Id; Required; Found; Why }.
       -Roles: a subset of the G5 list (a test seam); anything outside it -- above all a refused one -- THROWS. #>
    param([Parameter(Mandatory)]$GraphSp, [string[]]$Roles = @())
    $all = @(Get-SIDbInitUpdaterGraphRoleNames)
    $want = if (@($Roles | Where-Object { $_ }).Count) {
        foreach ($r in $Roles) {
            if ((Get-SIDbInitRefusedGraphRoleNames) -contains $r) { throw ("'{0}' is never given to the updater identity (least privilege)" -f $r) }
            if ((Get-SIDbInitRetiredGraphRoleNames) -contains $r) { throw ("'{0}' is no longer given to the updater identity (least privilege: it only reads the membership)" -f $r) }
            if (-not @($all | Where-Object { $_.Value -eq $r }).Count) { throw ("'{0}' is not one of the updater identity's Microsoft Graph permissions" -f $r) }
        }
        @($all | Where-Object { $Roles -contains $_.Value })
    } else { $all }
    $appRoles = @(Get-SIDbInitProp $GraphSp @('appRoles') | Where-Object { $_ })
    foreach ($w in $want) {
        $hit = @($appRoles | Where-Object { [string](Get-SIDbInitProp $_ @('value')) -ceq $w.Value -and @(Get-SIDbInitProp $_ @('allowedMemberTypes')) -contains 'Application' })[0]
        [pscustomobject]@{ Value = $w.Value; Id = $(if ($hit) { [string](Get-SIDbInitProp $hit @('id')) } else { '' }); Required = [bool]$w.Required; Found = [bool]$hit; Why = $w.Why }
    }
}

function Get-SIDbInitHeldAppRoleIds {
    <# The appRoleIds -PrincipalId holds on -ResourceId (its appRoleAssignments, every page). THROWS when they cannot be read. #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)][string]$ResourceId)
    $out = New-Object System.Collections.Generic.List[string]
    $next = 'https://graph.microsoft.com/v1.0/servicePrincipals/{0}/appRoleAssignments' -f $PrincipalId
    for ($i = 0; $next -and $i -lt 20; $i++) {
        $page = & $Graph 'GET' $next $null
        foreach ($a in @(Get-SIDbInitProp $page @('value') | Where-Object { $_ })) {
            if ([string](Get-SIDbInitProp $a @('resourceId')) -eq $ResourceId) { $out.Add(([string](Get-SIDbInitProp $a @('appRoleId'))).ToLowerInvariant()) }
        }
        $next = [string](Get-SIDbInitProp $page @('@odata.nextLink'))
    }
    $out.ToArray()   # enumerated: wrap the call in @( )
}

function Get-SIDbInitAppRoleAssignmentRows {
    <# The app-role assignments -PrincipalId holds on -ResourceId: @{ Id (the assignment's id); AppRoleId } (every page).
       THROWS when they cannot be read. #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)][string]$ResourceId)
    $out = New-Object System.Collections.Generic.List[object]
    $next = 'https://graph.microsoft.com/v1.0/servicePrincipals/{0}/appRoleAssignments' -f $PrincipalId
    for ($i = 0; $next -and $i -lt 20; $i++) {
        $page = & $Graph 'GET' $next $null
        foreach ($a in @(Get-SIDbInitProp $page @('value') | Where-Object { $_ })) {
            if ([string](Get-SIDbInitProp $a @('resourceId')) -eq $ResourceId) {
                $out.Add([pscustomobject]@{ Id = [string](Get-SIDbInitProp $a @('id')); AppRoleId = ([string](Get-SIDbInitProp $a @('appRoleId'))).ToLowerInvariant() })
            }
        }
        $next = [string](Get-SIDbInitProp $page @('@odata.nextLink'))
    }
    $out.ToArray()   # enumerated: wrap the call in @( )
}

function Read-SIDbInitRetiredGraphRoles {
    <#
        G5a (SI #1253): which of the retired PIM-for-Groups permissions and the group's PIM policy read
        (Get-SIDbInitRetiredGraphRoleNames) does the updater identity (-PrincipalId, its service principal's object id) still
        hold? READS ONLY: nothing grants them any more, and one that is still there is said in one line and STAYS (the owner,
        2026-12-27: no right is taken away). Returns @{ Ok; State (clean | kept | not-checked); Kept; Lines }. Never throws; a
        read that fails is "not checked", never "clean".
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$PrincipalId, $RightsList = '__shipped__')
    $lines = New-Object System.Collections.Generic.List[string]; $kept = New-Object System.Collections.Generic.List[string]
    $out = { param($ok, $st) [pscustomobject]@{ Ok = [bool]$ok; State = $st; Kept = $kept.ToArray(); Lines = $lines.ToArray() } }
    $retired = @(Get-SIDbInitRetiredGraphRoleNames)
    try {
        $sp = @(Get-SIDbInitProp (& $Graph 'GET' ("https://graph.microsoft.com/beta/servicePrincipals?`$filter=appId eq '{0}'&`$select=id,appId,appRoles" -f (Get-SIDbInitGraphAppId)) $null) @('value') | Where-Object { $_ })[0]
        $spId = [string](Get-SIDbInitProp $sp @('id'))
        if (-not $spId) { throw 'Microsoft Graph''s service principal was not found' }
        $byId = @{}
        foreach ($r in @(Get-SIDbInitProp $sp @('appRoles') | Where-Object { $_ })) {
            $v = [string](Get-SIDbInitProp $r @('value'))
            if ($retired -ccontains $v) { $byId[([string](Get-SIDbInitProp $r @('id'))).ToLowerInvariant()] = $v }
        }
        $held = @(Get-SIDbInitAppRoleAssignmentRows -Graph $Graph -PrincipalId $PrincipalId -ResourceId $spId | Where-Object { $byId.ContainsKey($_.AppRoleId) })
    } catch {
        $lines.Add(('the updater identity''s earlier permissions it no longer needs: NOT CHECKED ({0}) -- the next update tries again' -f ([string]$_.Exception.Message -replace '\s+', ' ')))
        return (& $out $false 'not-checked')
    }
    foreach ($name in @($held | ForEach-Object { [string]$byId[$_.AppRoleId] } | Sort-Object -Unique)) {
        $kept.Add($name)
        $lines.Add($(if (Get-Command -Name Get-SIRightKeptLine -ErrorAction SilentlyContinue) { Get-SIRightKeptLine -List $RightsList -Role 'updater' -Value $name -Resource 'Microsoft Graph' -Identity 'the updater identity' }
                     else { 'kept: the updater identity still holds {0} (Microsoft Graph)' -f $name }))
    }
    if ($kept.Count) { return (& $out $true 'kept') }
    $lines.Add('the updater identity holds none of the permissions it no longer needs')
    & $out $true 'clean'
}

function Grant-SIDbInitUpdaterGraphRoles {
    <#
        SETUP (the guided install's step db-job, setup\Start-SIDbInitJob.ps1): the updater identity (-PrincipalId, its service
        principal's object id) given the G5 Microsoft Graph application permissions -- ids resolved from Graph's own service
        principal by value, only what is missing granted (POST servicePrincipals/{id}/appRoleAssignments), every one READ
        BACK. A "not found" on an identity made minutes ago is tried again (-NotYetWaits). Returns @{ Ok; Granted; Present;
        Missing; Lines; Detail }. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$PrincipalId, [string[]]$Roles = @(),
          [scriptblock]$Sleep, [int[]]$NotYetWaits = @(10, 20, 30, 45, 60))
    $lines = New-Object System.Collections.Generic.List[string]
    $granted = New-Object System.Collections.Generic.List[string]; $present = New-Object System.Collections.Generic.List[string]; $missing = New-Object System.Collections.Generic.List[string]
    $out = { param($ok, $d) [pscustomobject]@{ Ok = [bool]$ok; Granted = $granted.ToArray(); Present = $present.ToArray(); Missing = $missing.ToArray(); Lines = $lines.ToArray(); Detail = [string]$d } }
    try {
        $sp = @(Get-SIDbInitProp (& $Graph 'GET' ("https://graph.microsoft.com/v1.0/servicePrincipals?`$filter=appId eq '{0}'&`$select=id,appId,appRoles" -f (Get-SIDbInitGraphAppId)) $null) @('value') | Where-Object { $_ })[0]
        if (-not $sp -or -not [string](Get-SIDbInitProp $sp @('id'))) { return (& $out $false 'Microsoft Graph''s service principal was not found in this tenant') }
        $want = @(Resolve-SIDbInitUpdaterGraphRoles -GraphSp $sp -Roles $Roles)
        foreach ($w in @($want | Where-Object { -not $_.Found })) {
            if ($w.Required) { $missing.Add($w.Value); $lines.Add(('Microsoft Graph has no application permission {0} -- it cannot be granted' -f $w.Value)) }
            else { $lines.Add(('Microsoft Graph has no separate application permission {0} -- not needed (the read-write one reads too)' -f $w.Value)) }
        }
        $want = @($want | Where-Object { $_.Found })
        foreach ($w in $want) { if ((Get-SIDbInitRefusedGraphRoleNames) -contains $w.Value) { throw ('{0} is never granted to the updater identity' -f $w.Value) } }
        $spId = [string](Get-SIDbInitProp $sp @('id'))
        $held = @(Get-SIDbInitHeldAppRoleIds -Graph $Graph -PrincipalId $PrincipalId -ResourceId $spId)
        foreach ($w in $want) {
            if ($held -contains $w.Id.ToLowerInvariant()) { $present.Add($w.Value); continue }
            $tries = 0; $done = $false; $why = ''
            while (-not $done) {
                try {
                    $null = & $Graph 'POST' ('https://graph.microsoft.com/v1.0/servicePrincipals/{0}/appRoleAssignments' -f $PrincipalId) ([ordered]@{ principalId = $PrincipalId; resourceId = $spId; appRoleId = $w.Id })
                    $done = $true; $granted.Add($w.Value)
                } catch {
                    $why = [string]$_.Exception.Message
                    if ($why -match '(?i)already exist') { $done = $true; $present.Add($w.Value); break }
                    $notYet = ($why -match '(?i)\b404\b|Request_ResourceNotFound|does not exist|not found') -and ($why -notmatch '(?i)\b403\b|Authorization_RequestDenied|Insufficient privileges|Forbidden')
                    if (-not $notYet -or $tries -ge @($NotYetWaits).Count) { break }
                    if ($Sleep) { & $Sleep ([int]$NotYetWaits[$tries]) }; $tries++
                }
            }
            if (-not $done) { $missing.Add($w.Value); $lines.Add(('{0}: not granted ({1})' -f $w.Value, $why)) }
        }
        # READ BACK: what the directory HAS, not the requests it accepted
        if ($granted.Count) {
            $back = @(Get-SIDbInitHeldAppRoleIds -Graph $Graph -PrincipalId $PrincipalId -ResourceId $spId)
            foreach ($w in @($want | Where-Object { $granted -contains $_.Value })) {
                if ($back -notcontains $w.Id.ToLowerInvariant()) { $missing.Add($w.Value); $lines.Add(('{0}: granted, but it does not read back' -f $w.Value)) }
            }
        }
        $ok = ($missing.Count -eq 0)
        $d = if ($ok) { 'the updater identity holds the Microsoft Graph application permissions {0} (read back{1})' -f ((@($want | ForEach-Object Value)) -join ', '), $(if ($granted.Count) { '; granted now: ' + ($granted -join ', ') } else { '' }) }
             else { 'the updater identity does not hold {0} -- an Entra administrator grants them (Privileged Role Administrator, or the right to grant application permissions); then run setup again' -f ($missing -join ', ') }
        # G5a: a retired PIM-for-Groups permission that is still there is said (it stays, and never fails the grant)
        $ret = Read-SIDbInitRetiredGraphRoles -Graph $Graph -PrincipalId $PrincipalId
        foreach ($l in $ret.Lines) { $lines.Add($l) }
        if (@($ret.Kept).Count) { $d += ('; kept, no longer needed: {0}' -f (@($ret.Kept) -join ', ')) }
        $o = & $out $ok $d
        $o | Add-Member -NotePropertyName Retired -NotePropertyValue $ret -Force
        $o
    } catch {
        $missing.Add('(not read)')
        & $out $false ('the updater identity''s Microsoft Graph permissions could not be read or granted: {0}' -f $_.Exception.Message)
    }
}

function Get-SIDbInitTokenRoles {
    <# PURE. The application permissions (roles claim) and object id (oid) in an access token -- what the token's holder may do,
       read without any directory right. $null when it is not a token. #>
    param([AllowEmptyString()][string]$Token)
    $p = ("$Token" -split '\.')
    if ($p.Count -lt 2 -or -not $p[1]) { return $null }
    $s = $p[1].Replace('-', '+').Replace('_', '/')
    switch ($s.Length % 4) { 2 { $s += '==' } 3 { $s += '=' } }
    $o = $null
    try { $o = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)) | ConvertFrom-Json -ErrorAction Stop } catch { return $null }
    [pscustomobject]@{ Roles = @(@(Get-SIDbInitProp $o @('roles')) | Where-Object { $_ } | ForEach-Object { [string]$_ }); ObjectId = [string](Get-SIDbInitProp $o @('oid')) }
}

function Test-SIDbInitUpdaterGraphRoles {
    <# PURE. G5, the UPDATER's side: the permissions its own Graph token carries (-Held, the roles claim) against the G5 list.
       Missing = a required one it does not hold. A refused one it holds is said too (more than it needs). Returns @{ Ok;
       Missing; Extra; Lines }. The updater cannot grant itself: every line names who grants it. #>
    param([AllowNull()][string[]]$Held)
    $h = @($Held | Where-Object { $_ })
    $missing = @(Get-SIDbInitUpdaterGraphRoleNames | Where-Object { $_.Required -and $h -notcontains $_.Value } | ForEach-Object Value)
    $extra = @(Get-SIDbInitRefusedGraphRoleNames | Where-Object { $h -contains $_ })
    # SI-UPDATER-BROAD-1: the broad rights the Support app grants just in time -- held standing they are said, never removed
    # here (Invardia takes them off)
    $jit = @(Get-SIDbInitRefusedGraphRoleNames -JustInTime)
    $extraJit = @($extra | Where-Object { $jit -contains $_ }); $extraNever = @($extra | Where-Object { $jit -notcontains $_ })
    # G5a: the retired PIM-for-Groups permissions it still holds (the caller says them, Read-SIDbInitRetiredGraphRoles)
    $retired = @(Get-SIDbInitRetiredGraphRoleNames | Where-Object { $h -contains $_ })
    $lines = New-Object System.Collections.Generic.List[string]
    if ($missing.Count) { $lines.Add(('WARNING: the updater identity does not hold the Microsoft Graph application permission(s) {0}, so it cannot read the database setup job''s membership of the SQL admin group -- setup grants them (the guided install, or setup\Start-SIDbInitJob.ps1 through the Support app); the update goes on' -f ($missing -join ', '))) }
    if ($extraNever.Count) { $lines.Add(('WARNING: the updater identity holds {0}, more than it needs -- an Entra administrator removes it' -f ($extraNever -join ', '))) }
    if ($extraJit.Count) { $lines.Add(('WARNING: the updater identity holds {0} standing, more than it needs -- never held standing, granted just in time by the Support app when a step needs it; the support partner removes it' -f ($extraJit -join ', '))) }
    if ($retired.Count) { $lines.Add(('the updater identity still holds {0}, which it no longer needs (it only reads the membership) -- it stays' -f ($retired -join ', '))) }
    [pscustomobject]@{ Ok = ($missing.Count -eq 0); Missing = $missing; Extra = $extra; Retired = $retired; Lines = $lines.ToArray() }
}

function Get-SIDbInitAdminGroupId {
    <# PURE. The SQL server's Entra administrator as a group id ('' when it is not a group: then no identity can be an admin
       through it -- setup\Set-SISqlAdminGroup.ps1 makes the group the administrator). -Server: the server as ARM returns it. #>
    param($Server)
    $a = Get-SIDbInitProp $Server @('properties', 'administrators')
    if (-not $a) { return '' }
    $t = [string](Get-SIDbInitProp $a @('principalType'))
    if ($t -and $t -ne 'Group') { return '' }
    [string](Get-SIDbInitProp $a @('sid'))
}

function Wait-SIDbInitExecution {
    <# ARM: the execution's own status until it ends (Succeeded / Failed / Stopped / Degraded) or -TimeoutSeconds. Returns
       @{ Status; Seconds }. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$JobId, [Parameter(Mandatory)][string]$Execution,
          [int]$TimeoutSeconds = 1500, [int]$PollSeconds = 15, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $waited = 0
    while ($true) {
        $e = $null
        try { $e = & $Arm 'GET' ('{0}/executions/{1}?api-version={2}' -f $JobId, $Execution, (Get-SIDbInitNames).AppApi) $null } catch { $e = $null }
        $st = [string](Get-SIDbInitProp $e @('properties', 'status'))
        if ($st -in 'Succeeded', 'Failed', 'Stopped', 'Degraded') { return [pscustomobject]@{ Status = $st; Seconds = $waited } }
        if ($waited -ge $TimeoutSeconds) { return [pscustomobject]@{ Status = 'TimedOut'; Seconds = $waited } }
        & $Sleep $PollSeconds; $waited += $PollSeconds
    }
}

function New-SIDbInitRunId { <# A short run id the job records, so a caller knows the row is from ITS start. #> ([guid]::NewGuid().ToString('N')).Substring(0, 12) }

function Set-SIDbInitIdentity {
    <# The job's identity in the install's resource group: read, made when it is not there (ARM PUT), read back until it has
       its client and principal id. Returns @{ Ok; Made; Id; ClientId; PrincipalId; Problem }. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [Parameter(Mandatory)][string]$Location, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $n = Get-SIDbInitNames
    $path = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{2}?api-version={3}' -f $SubscriptionId, $ResourceGroup, $n.Identity, $n.MiApi
    $made = $false
    $mi = & $Arm 'GET' $path $null
    if (-not $mi) {
        $tags = [ordered]@{ product = 'securityinsight' }; $tags[$n.TagName] = $n.TagValue
        $mi = & $Arm 'PUT' $path ([ordered]@{ location = $Location; tags = $tags })
        $made = $true
    }
    for ($i = 0; $i -lt 6 -and -not ([string](Get-SIDbInitProp $mi @('properties', 'clientId')) -and [string](Get-SIDbInitProp $mi @('properties', 'principalId'))); $i++) {
        & $Sleep 5; $mi = & $Arm 'GET' $path $null
    }
    $cid = [string](Get-SIDbInitProp $mi @('properties', 'clientId')); $pid_ = [string](Get-SIDbInitProp $mi @('properties', 'principalId'))
    if (-not $cid -or -not $pid_) { return [pscustomobject]@{ Ok = $false; Made = $made; Id = ''; ClientId = ''; PrincipalId = ''; Problem = ('the identity {0} has no client / principal id yet' -f $n.Identity) } }
    [pscustomobject]@{ Ok = $true; Made = $made; Id = [string](Get-SIDbInitProp $mi @('id')); ClientId = $cid; PrincipalId = $pid_; Problem = '' }
}

function Set-SIDbInitJob {
    <# The job made or brought to -Body (ARM PUT -- idempotent), read back until it is provisioned. Returns @{ Ok; JobId; Job;
       Problem }. A size the customer fixed, or the sizing rule gave (its tags on the job), stays: the PUT writes the whole job. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [Parameter(Mandatory)]$Body, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $n = Get-SIDbInitNames
    $id = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs/{2}' -f $SubscriptionId, $ResourceGroup, $n.Job
    $path = '{0}?api-version={1}' -f $id, $n.AppApi
    if (-not (Get-Command -Name Get-SISizingKeptSize -ErrorAction SilentlyContinue) -or $null -eq $script:SISizing) { $szLib = Join-Path $PSScriptRoot 'SI-SizingRule.ps1'; if (Test-Path -LiteralPath $szLib) { . $szLib } }
    if (Get-Command -Name Get-SISizingKeptSize -ErrorAction SilentlyContinue) {
        $was = $null; try { $was = & $Arm 'GET' $path $null } catch { $was = $null }
        $kept = Get-SISizingKeptSize -Job $was
        if ($kept) {
            $Body.properties.template.containers[0].resources = [ordered]@{ cpu = [double]$kept.Cpu; memory = [string]$kept.Memory }
            foreach ($tn in (Get-SISizingConfig).OverrideTag, (Get-SISizingConfig).StateTag) { $tv = Get-SISizingTag -Resource $was -Name $tn; if ($tv) { $Body.tags[$tn] = $tv } }
        }
    }
    $null = & $Arm 'PUT' $path $Body
    $job = $null
    for ($i = 0; $i -lt 30; $i++) {
        $job = & $Arm 'GET' $path $null
        $ps = [string](Get-SIDbInitProp $job @('properties', 'provisioningState'))
        if ($job -and ($ps -in 'Succeeded', 'Failed', 'Canceled' -or -not $ps)) { break }
        & $Sleep 10
    }
    $ps = [string](Get-SIDbInitProp $job @('properties', 'provisioningState'))
    if (-not $job -or $ps -in 'Failed', 'Canceled') { return [pscustomobject]@{ Ok = $false; JobId = $id; Job = $job; Problem = ('the job {0} was not made (Azure shows: {1})' -f $n.Job, $(if ($ps) { $ps } else { 'nothing' })) } }
    [pscustomobject]@{ Ok = $true; JobId = $id; Job = $job; Problem = '' }
}

# ---------------------------------------------------------------------------------------------------------------------
#  (live 2026-11-07, install-a): a support start of the job BESIDE a running update overwrote the result the update waited for,
#  and its grants met the update's in a deadlock. Every support start of the job (setup\Start-SIDbInitJob.ps1, also its
#  grants-only run) REFUSES while the updater
#  runs -- a running execution of the updater job, or a lock row the updater beats -- and says to start it after the update.
# ---------------------------------------------------------------------------------------------------------------------

function Get-SIDbInitUpdaterLockSql {
    <# PURE. READ ONLY, one scalar: the lock row an updater run beats now ('<lock>|<holder>|<last beat>'; NULL = none, or no
       lock table). An updater run holds the 'updater' row from its start, and the 'install' row from its run gate on. #>
    $m = [int](Get-SIDbInitNames).UpdaterLockStaleMinutes
    "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.PipelineLock') IS NULL SELECT CAST(NULL AS nvarchar(400)) AS Held; ELSE SELECT TOP (1) LockId + N'|' + Holder + N'|' + ISNULL(CONVERT(nvarchar(19), HeartbeatUtc, 126) + N'Z', N'') AS Held FROM cfg.PipelineLock WHERE LockId <> N'updater-ended' AND Holder LIKE N'caj-si-updater%' AND HeartbeatUtc >= DATEADD(minute, -$m, SYSUTCDATETIME()) ORDER BY HeartbeatUtc DESC;"
}

function Get-SIDbInitUpdaterRunning {
    <# PURE. The updater execution that runs now among -Executions (ARM shape: name, properties.status / startTime / endTime):
       Running / Processing, no end, started within -LimitSeconds (an older one is a leftover). @{ Name; StartedUtc } or $null. #>
    param([object[]]$Executions = @(), [Parameter(Mandatory)][datetime]$NowUtc, [int]$LimitSeconds = 0)
    if ($LimitSeconds -le 0) { $LimitSeconds = [int](Get-SIDbInitNames).UpdaterLimitSeconds }
    $styles = [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal'
    foreach ($e in @($Executions | Where-Object { $_ })) {
        $st = [string](Get-SIDbInitProp $e @('properties', 'status'))
        if ($st -notin 'Running', 'Processing') { continue }
        if ([string](Get-SIDbInitProp $e @('properties', 'endTime'))) { continue }
        $s = $null; $t = [string](Get-SIDbInitProp $e @('properties', 'startTime'))
        if ($t) { $d = [datetime]::MinValue; if ([datetime]::TryParse($t, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$d)) { $s = $d } }
        if ($s -and ($NowUtc.ToUniversalTime() - $s).TotalSeconds -gt ($LimitSeconds + 900)) { continue }
        return [pscustomobject]@{ Name = [string](Get-SIDbInitProp $e @('name')); StartedUtc = $s }
    }
    $null
}

function Test-SIDbInitUpdaterBusy {
    <#
        #1146: does the updater run now? (1) -LockText: what Get-SIDbInitUpdaterLockSql answered ('' = no row, $null = not
        read here); (2) ARM, when -Arm is given: the updater job(s) of the resource group (caj-si-updater, or a job named
        *-updater) and their executions. Returns @{ Busy; Why; Read (what was looked at) }. A part that cannot be read is said
        in Read and does not count as busy (a support repair is never blocked by a read that failed).
    #>
    param([scriptblock]$Arm, [string]$SubscriptionId = '', [string]$ResourceGroup = '', [AllowNull()][AllowEmptyString()][string]$LockText = $null,
          [datetime]$NowUtc = [datetime]::UtcNow)
    $n = Get-SIDbInitNames
    $read = New-Object System.Collections.Generic.List[string]
    $busy = { param($why) [pscustomobject]@{ Busy = $true; Why = $why; Read = $read.ToArray() } }
    if ($null -ne $LockText) {
        $parts = "$LockText".Split('|')
        if ("$LockText".Trim() -and $parts.Count -ge 2) {
            return (& $busy ('the updater runs now: it holds the install''s lock row ''{0}'' ({1}, last sign of life {2})' -f $parts[0], $parts[1], $(if ($parts.Count -ge 3 -and $parts[2]) { $parts[2] } else { '?' })))
        }
        $read.Add('the lock rows: no updater holds one')
    }
    if ($Arm -and $SubscriptionId -and $ResourceGroup) {
        try {
            $base = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs' -f $SubscriptionId, $ResourceGroup
            $jobs = New-Object System.Collections.Generic.List[object]
            $next = '{0}?api-version={1}' -f $base, $n.AppApi
            for ($i = 0; $next -and $i -lt 20; $i++) {
                $page = & $Arm 'GET' $next $null
                if (-not $page) { break }
                foreach ($j in @(Get-SIDbInitProp $page @('value'))) { if ($j) { $jobs.Add($j) } }
                $next = [string](Get-SIDbInitProp $page @('nextLink'))
            }
            $upd = @($jobs | Where-Object { [string](Get-SIDbInitProp $_ @('name')) -match '(?i)^caj-si-updater$|-updater$' })
            if (-not $upd.Count) { $read.Add('the updater job: not found in the resource group') }
            foreach ($u in $upd) {
                $un = [string](Get-SIDbInitProp $u @('name'))
                $limit = 0; try { $limit = [int](Get-SIDbInitProp $u @('properties', 'configuration', 'replicaTimeout')) } catch { $limit = 0 }
                $ex = & $Arm 'GET' ('{0}/{1}/executions?api-version={2}' -f $base, $un, $n.AppApi) $null
                $hit = Get-SIDbInitUpdaterRunning -Executions @(Get-SIDbInitProp $ex @('value')) -NowUtc $NowUtc -LimitSeconds $limit
                if ($hit) {
                    return (& $busy ('the updater runs now: {0} execution {1}{2}' -f $un, $hit.Name, $(if ($hit.StartedUtc) { ' (started {0:yyyy-MM-dd HH:mm}Z)' -f $hit.StartedUtc } else { '' })))
                }
                $read.Add(('the updater job {0}: no execution runs' -f $un))
            }
        } catch { $read.Add(('the updater''s executions could not be read ({0})' -f $_.Exception.Message)) }
    }
    [pscustomobject]@{ Busy = $false; Why = ''; Read = $read.ToArray() }
}

function Get-SIDbInitUpdaterBusyText {
    <# PURE. The refusal's one line (the same words in every script that starts the job). #>
    param([Parameter(Mandatory)][string]$Why, [string]$What = 'the database setup job')
    ('REFUSED: {0} -- {1} is not started beside it (a run beside the update overwrites the result the update waits for, and its grants can meet the update''s in a deadlock). Start it again after the update has ended. Nothing was changed.' -f $Why, $What)
}

function Start-SIDbInitRun {
    <# ONE run: started with -Env on top of the job's own environment (the run id, who started it, the Support app), waited
       for. Returns @{ Ok (the execution Succeeded -- the job exits 0 only when every identity read back); Status; Execution;
       Run; Seconds; Why }. #1146: a SUPPORT start is refused while the updater runs (Test-SIDbInitUpdaterBusy over the job's
       resource group): Status 'Refused', nothing started, Why says it. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$JobId, [Parameter(Mandatory)]$Job, [Parameter(Mandatory)][ValidateSet('installer', 'updater', 'support')][string]$By,
          [string]$Support = '', [int]$TimeoutSeconds = 1500, [int]$PollSeconds = 15, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s },
          [ValidateSet('all', 'grants')][string]$Steps = 'all',
          # more per-execution variables (the identity move: SI_DBINIT_MOVES / SI_DBINIT_DROPS and today's SI_DBINIT_PRINCIPALS)
          [System.Collections.IDictionary]$Extra = @{})
    if ($By -eq 'support' -and $JobId -match '^/subscriptions/(?<s>[^/]+)/resourceGroups/(?<g>[^/]+)/') {
        $b = Test-SIDbInitUpdaterBusy -Arm $Arm -SubscriptionId $Matches['s'] -ResourceGroup $Matches['g']
        if ($b.Busy) { return [pscustomobject]@{ Ok = $false; Status = 'Refused'; Execution = ''; Run = ''; Seconds = 0; Why = (Get-SIDbInitUpdaterBusyText -Why $b.Why) } }
    }
    $run = New-SIDbInitRunId
    $env = [ordered]@{ SI_DBINIT_RUN = $run; SI_DBINIT_BY = $By; SI_DBINIT_STEPS = $Steps }
    if ($Support) { $env.SI_DBINIT_SUPPORT = $Support }
    foreach ($k in @($Extra.Keys)) { if ([string]$k -match '^SI_DBINIT_(MOVES|DROPS|PRINCIPALS|SUPPORT_STANDING_OFF|SIGNIN_DROP|SQLLP|SQLLP_NAMES|SQLLP_REASON|SUPPORT_READ|SUPPORT_LEVEL)$') { $env[[string]$k] = [string]$Extra[$k] } }
    $start = & $Arm 'POST' ('{0}/start?api-version={1}' -f $JobId, (Get-SIDbInitNames).AppApi) (Get-SIDbInitStartBody -Job $Job -Env $env)
    $exec = [string](Get-SIDbInitProp $start @('name')); if (-not $exec) { $exec = (([string](Get-SIDbInitProp $start @('id'))) -split '/')[-1] }
    if (-not $exec) { return [pscustomobject]@{ Ok = $false; Status = 'NotStarted'; Execution = ''; Run = $run; Seconds = 0; Why = '' } }
    $w = Wait-SIDbInitExecution -Arm $Arm -JobId $JobId -Execution $exec -TimeoutSeconds $TimeoutSeconds -PollSeconds $PollSeconds -Sleep $Sleep
    [pscustomobject]@{ Ok = ($w.Status -eq 'Succeeded'); Status = $w.Status; Execution = $exec; Run = $run; Seconds = $w.Seconds; Why = '' }
}

function Resolve-SIDbInitSupportAppId {
    <#
        PURE. Which Support app a support run of the job gives database access to (found live 2026-11-05: a client id typed
        by hand was ANOTHER tenant's Support app -- the Invardia Support app has a different client id in every customer
        tenant; the open Support session knows this tenant's). -Typed: what the caller gave ('' = nothing). -SessionAppId:
        the Support session's AppId ('' = no session, or it names none). No typed id -> the session's. A typed id that is
        not the session's -> REFUSED. A typed id without a session to compare with -> as typed. Returns @{ Ok; AppId; Why }.
    #>
    param([AllowEmptyString()][string]$Typed = '', [AllowEmptyString()][string]$SessionAppId = '')
    $g = [guid]::Empty; $t = [guid]::Empty
    $sess = if ([guid]::TryParse("$SessionAppId".Trim(), [ref]$g) -and $g -ne [guid]::Empty) { $g.ToString() } else { '' }
    $typedId = "$Typed".Trim()
    if (-not $typedId) { return [pscustomobject]@{ Ok = $true; AppId = $sess; Why = $(if ($sess) { 'the Support session''s own Support app' } else { '' }) } }
    if (-not [guid]::TryParse($typedId, [ref]$t)) { return [pscustomobject]@{ Ok = $false; AppId = ''; Why = ('-SupportAppId {0} is not a client id' -f $typedId) } }
    if ($sess -and $t.ToString() -ne $sess) {
        return [pscustomobject]@{ Ok = $false; AppId = ''; Why = ('-SupportAppId {0} is not the Support app of this tenant''s Support session ({1}). The Invardia Support app has a different client id in every tenant, and a user made from another tenant''s id is a user nobody can sign in as. Leave -SupportAppId out (the session''s own is used) or give {1}.' -f $t.ToString(), $sess) }
    }
    [pscustomobject]@{ Ok = $true; AppId = $t.ToString(); Why = $(if ($sess) { 'the Support session''s own Support app' } else { 'as given (no Support session to compare it with)' }) }
}

function Get-SIDbInitLogText {
    <# PURE. Where a run's lines are, in plain words (a portal path; never a command). #>
    param([string]$ResourceGroup, [string]$Execution)
    'Azure portal: Container Apps jobs > {0} (resource group {1}) > Execution history > {2} > Console logs' -f (Get-SIDbInitNames).Job, $ResourceGroup, $(if ($Execution) { $Execution } else { 'the latest run' })
}

# ---------------------------------------------------------------------------------------------------------------------
#  Framework §4.5 SQL-ADMIN-GROUP G3a: a managed identity's token keeps its old group claims for up to ~24 hours. Moving the
#  SQL server's administrator from one GROUP to ANOTHER (setup\Set-SISqlAdminGroup.ps1 -ReplaceCurrentAdminGroup) would lock
#  the database setup job out until its token is renewed. So such a move is PROVEN: right after it the job must sign in
#  THROUGH the new group (one run, started again after a growing wait); otherwise the server's administrator is put back
#  automatically, as it was, and read back. A membership of the new group that is 24 hours old needs no proof.
# ---------------------------------------------------------------------------------------------------------------------

function Get-SISqlAdminMovePlan {
    <# PURE. G3a: does this change of the SQL server's administrator need the proof? Action = none (not a move from one group
       to another, or no database setup job at this install) | settled (the job identity has been a member of the new group
       for -SettleHours) | verify (a run of the job must sign in through the new group, else the move is rolled back).
       -MemberSince: when the job identity's membership of the new group began (its PIM assignment's start); $null = not
       known. Returns @{ Action; Detail }. #>
    param([AllowEmptyString()][string]$CurrentSid = '', [AllowEmptyString()][string]$CurrentKind = '', [Parameter(Mandatory)][string]$NewGroupId,
          [bool]$JobExists = $false, $MemberSince = $null, [datetime]$NowUtc = [datetime]::UtcNow, [int]$SettleHours = 24)
    $o = { param($a, $d) [pscustomobject]@{ Action = $a; Detail = $d } }
    if (-not $CurrentSid -or $CurrentSid -eq $NewGroupId) { return (& $o 'none' 'not a move: the server''s administrator is the group already, or none') }
    if ($CurrentKind -ne 'group') { return (& $o 'none' 'the server''s administrator today is not a group: the database setup job does not sign in through it') }
    if (-not $JobExists) { return (& $o 'none' 'no database setup job at this install: nothing signs in through the old group') }
    if ($MemberSince -is [datetime] -and ($NowUtc.ToUniversalTime() - $MemberSince.ToUniversalTime()).TotalHours -ge $SettleHours) {
        return (& $o 'settled' ('the database setup job''s identity has been a member of the new group since {0:yyyy-MM-dd HH:mm}Z (at least {1} hours): its token carries it' -f $MemberSince.ToUniversalTime(), $SettleHours))
    }
    & $o 'verify' ('the database setup job''s identity is a member of the new group for less than {0} hours (or since a time not known): its token may still carry only the old group -- a run of the job must sign in through the new group, else the move is rolled back' -f $SettleHours)
}

function Test-SISqlAdminMoveSignIn {
    <# G3a, after the move: the database setup job started (SI_DBINIT_BY installer) and waited for; it ends successfully only
       when it signed in through the server's administrator group and read every identity back. A run that does not
       succeed is started again after each -SettleWaits (the new membership reaching the token); none succeeds = Ok $false.
       Returns @{ Ok; Execution; Tries; Detail }. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [int[]]$SettleWaits = @(300, 600), [int]$TimeoutSeconds = 1500)
    $n = Get-SIDbInitNames
    $jobId = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs/{2}' -f $SubscriptionId, $ResourceGroup, $n.Job
    $tries = 0; $last = ''
    try {
        $job = & $Arm 'GET' ('{0}?api-version={1}' -f $jobId, $n.AppApi) $null
        if (-not $job) { return [pscustomobject]@{ Ok = $false; Execution = ''; Tries = 0; Detail = ('the job {0} is not there' -f $n.Job) } }
        $waits = @($SettleWaits | Where-Object { $_ -gt 0 })
        while ($true) {
            $tries++
            $r = Start-SIDbInitRun -Arm $Arm -JobId $jobId -Job $job -By 'installer' -TimeoutSeconds $TimeoutSeconds -Sleep $Sleep
            if ($r.Ok) { return [pscustomobject]@{ Ok = $true; Execution = $r.Execution; Tries = $tries; Detail = ('the job {0} signed in through the new group (execution {1}, run {2})' -f $n.Job, $r.Execution, $tries) } }
            $last = '{0}: {1}' -f $(if ($r.Execution) { $r.Execution } else { '(not started)' }), $r.Status
            if ($tries -gt $waits.Count) { break }
            & $Sleep ([int]$waits[$tries - 1])
        }
        [pscustomobject]@{ Ok = $false; Execution = ''; Tries = $tries; Detail = ('the job {0} did not sign in through the new group in {1} run(s) (last {2})' -f $n.Job, $tries, $last) }
    } catch { [pscustomobject]@{ Ok = $false; Execution = ''; Tries = $tries; Detail = ('the job {0} could not be run: {1}' -f $n.Job, $_.Exception.Message) } }
}

function Restore-SISqlAdminBlock {
    <# G3a ROLLBACK: the server's administrators block (as read BEFORE the move: sid, login, kind, tenant, the Entra-only
       setting) written back whole in one PATCH, then READ BACK until the server shows it. Returns @{ Ok; Detail }. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$ServerPath, [Parameter(Mandatory)]$Previous,
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [int]$Tries = 36, [int]$PollSeconds = 5)
    try {
        $api = (Get-SIDbInitNames).SqlApi
        $block = [ordered]@{ administratorType = 'ActiveDirectory' }
        foreach ($k in 'principalType', 'login', 'sid', 'tenantId', 'azureADOnlyAuthentication') {
            $v = Get-SIDbInitProp $Previous @($k)
            if ($null -ne $v -and "$v" -ne '') { $block[$k] = $v }
        }
        if (-not $block.Contains('sid')) { return [pscustomobject]@{ Ok = $false; Detail = 'the administrator before the move is not known -- nothing to put back' } }
        $null = & $Arm 'PATCH' ('{0}?api-version={1}' -f $ServerPath, $api) ([ordered]@{ properties = [ordered]@{ administrators = $block } })
        for ($i = 0; $i -lt $Tries; $i++) {
            $s = $null; try { $s = & $Arm 'GET' ('{0}?api-version={1}' -f $ServerPath, $api) $null } catch { $s = $null }
            $a = Get-SIDbInitProp $s @('properties', 'administrators')
            if ($a -and [string](Get-SIDbInitProp $a @('sid')) -eq [string]$block.sid -and (-not $block.Contains('principalType') -or [string](Get-SIDbInitProp $a @('principalType')) -ieq [string]$block.principalType)) {
                return [pscustomobject]@{ Ok = $true; Detail = ('the server''s administrator is {0} again (read back)' -f [string]$block.login) }
            }
            & $Sleep $PollSeconds
        }
        [pscustomobject]@{ Ok = $false; Detail = ('the server''s administrator was written back to {0}, but it does not read back yet -- check the server' -f [string]$block.login) }
    } catch { [pscustomobject]@{ Ok = $false; Detail = ('putting the administrator back failed: {0}' -f $_.Exception.Message) } }
}
