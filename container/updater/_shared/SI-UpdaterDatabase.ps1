#Requires -Version 5.1
<#
    caj-si-updater -- THE DATABASE STEP OF AN UPDATE (#352, framework UPDATE-1.6 (j)), in both editions: Pro and Community
    installs both have the SecurityInsight database (framework PRO-COMMUNITY-SAME). Loaded by Start-SIUpdater.ps1.

    🔒 NEVER RUN NEW CODE ON AN OLD SCHEMA. Invoke-SIUpdaterRoll calls Invoke-SIUpdaterDatabase FIRST -- before the template
    gate, before any image is built or any job / app is rolled -- and a failure here STOPS the update (nothing is rolled;
    the run records why in cfg.InstallState 'UpdateState' and trips a guard). In order:
      1. THE SCHEMA: the APPROVED RELEASE's own engine\pro-settings\SI-ProSchema.ps1 applies the release's own sql\ files --
         the same list, order, batching and additive gate as setup (one function, so they cannot drift); one non-additive
         file refuses the whole set; each file in its own transaction;
      2. THE GRANTS the new code needs: the release's pro-management\deploy\SI-ManagementGrants.ps1 (the list
         Deploy-SIManagement -GrantSql uses) for the principals of THIS install -- the web app's and the MCP server's
         identities, found on the container apps (the install record's names, else SI_UPDATER_WEB_APP / SI_UPDATER_MCP_APP,
         else ca-si-management / ca-si-mcp) and their database users found by SID; never a hard-coded name, never a CREATE USER;
      2b. ASSET TAGGING'S DATABASE ACCESS (framework SEC-08, every update, a current schema too): what a person once ran
         setup\Grant-SITaggingDatabase.ps1 for -- given by the product and read back (Invoke-SIUpdaterTaggingDatabaseAccess);
         what this install's updater may not give is one warning naming that script. Never a stop;
      3. THE RECORD: cfg.InstallState 'SchemaVersion' (fingerprint of the schema files + the grants, the release, the time).
         A fingerprint equal to the record = "schema current", nothing sent -- visible and fast.
    The updater's identity needs db_ddladmin + db_securityadmin on the Pro database for 1 and 2 (setup\Grant-SIUpdaterDatabase.ps1).
    #672 (framework §12.23 P4 / P9 "five years without contact"): when the CERTIFICATE-SIGNED GRANT PROCEDURE
    cfg.ApplyComponentGrants is installed and signed and this identity may EXECUTE it (role si_updater), step 2 applies the
    release's whole shipped grant list THROUGH it (engine\pro-settings\SI-GrantProcedure.ps1 Get-SIReleaseGrantRows) and the
    schema files' own GRANT / DENY lines are skipped by their guard -- db_securityadmin is then not needed (it
    stays: no right is taken away). Without the procedure, today's path stays. A row the procedure refuses is a
    WARNING (the release's list is checked statically, so it never should be); a row that FAILS stops the update, as today.
#>

function Get-SIUpdaterAppIdentity {
    <# The user-assigned identity of one container app: @{ Name; ClientId; ResourceId }, or $null (no such app / no identity). #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$App, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$SubscriptionId)
    if (-not $App) { return $null }
    $a = $null
    try { $a = Get-SIUpdaterContainerApp -App $App -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId } catch { $a = $null }
    if (-not $a -or -not $a.identity -or -not $a.identity.userAssignedIdentities) { return $null }
    $p = Select-SIUpdaterAppSqlIdentity -App $a
    if (-not $p) {
        if (@($a.identity.userAssignedIdentities.PSObject.Properties).Count -gt 1) { Write-UpdLog ('WARNING: {0} has more than one identity and its setting AZURE_CLIENT_ID does not name one of them -- it is not known which one signs in to the database, so neither is given a right there. Set AZURE_CLIENT_ID on {0} to the client id of the identity it must use; the next update gives the rights.' -f $App) }
        return $null
    }
    [pscustomobject]@{ Name = (([string]$p.Name) -split '/')[-1]; ClientId = [string]$p.Value.clientId; ResourceId = [string]$p.Name }
}

function Select-SIUpdaterAppSqlIdentity {
    <#
        PURE. Of the user-assigned identities on one container app, the one the app SIGNS IN TO SQL WITH: the identity whose
        client id the app's AZURE_CLIENT_ID names, else Identity__ManagedIdentityClientId, else the only one. Two and none named =
        $null: no right on a guess (such an app cannot sign in with either: Azure asks which one).
        An app can carry two (an identity move in progress, 2026-11-07 internal: the grant went to the first one listed while
        the app signed in as the other). Returns the identity's property (Name = resource id, Value.clientId) or $null.
    #>
    param([Parameter(Mandatory)]$App)
    if (-not $App.identity -or -not $App.identity.userAssignedIdentities) { return $null }
    $all = @($App.identity.userAssignedIdentities.PSObject.Properties)
    if (-not $all.Count) { return $null }
    if ($all.Count -eq 1) { return $all[0] }
    foreach ($n in 'AZURE_CLIENT_ID', 'Identity__ManagedIdentityClientId') {
        $want = ''
        foreach ($c in @($App.properties.template.containers)) {
            if (-not $c) { continue }
            foreach ($e in @($c.env)) { if ($e -and [string]$e.name -eq $n -and [string]$e.value) { $want = [string]$e.value; break } }
            if ($want) { break }
        }
        if ($want) {
            $hit = @($all | Where-Object { [string]$_.Value.clientId -ieq $want }) | Select-Object -First 1
            if ($hit) { return $hit }
        }
    }
    return $null   # two and none named
}

function Resolve-SIUpdaterDbUser {
    <# The database user of an Entra identity, found by its SID (the client id) -- whatever the install named it. '' = none. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$ClientId)
    # The SID is the GUID's bytes; SQL builds them itself from the TEXT client id (CAST to uniqueidentifier, then varbinary
    # = the same byte order as Guid.ToByteArray). A byte[] parameter is unrolled to Object[] on its way through the store's
    # parameter hashtable and refused by SqlClient ("No mapping exists from object type System.Object[]") -- found live on
    # ring 1, 2026-10-06, on the first real update through Invardia.
    $null = [guid]$ClientId
    $rows = @(& $Invoke 'SELECT name FROM sys.database_principals WHERE sid = CONVERT(varbinary(16), CAST(@ClientId AS uniqueidentifier))' @{ ClientId = [string]$ClientId } 'reader' | ForEach-Object { $_ })
    if (-not $rows.Count) { return '' }
    $r = $rows[0]
    if ($r -is [System.Collections.IDictionary]) { [string]$r['name'] } else { [string]$r.name }
}

function Send-SIUpdaterDatabaseGuard {
    <# A guard trip from the database step, through the RELEASE's SI-Guard.ps1 (mail + telemetry + Guards view). Never throws. #>
    param([Parameter(Mandatory)][string]$SIRoot, $Store, [Parameter(Mandatory)][string]$GuardId, [Parameter(Mandatory)][string]$Outcome,
          [string]$Subject, [string]$Detail)
    try {
        if (-not (Get-Command -Name Send-SIGuardEvent -ErrorAction SilentlyContinue)) {
            $g = [IO.Path]::Combine($SIRoot, 'engine', '_shared', 'SI-Guard.ps1')
            if (-not (Test-Path -LiteralPath $g)) { return $null }
            . $g
        }
        $a = @{ GuardId = $GuardId; Outcome = $Outcome; Source = 'updater'; Engine = 'updater'; Job = 'caj-si-updater'; Subject = $Subject; Detail = $Detail }
        if ($Store -and $Store.Invoke) { $a.Invoke = $Store.Invoke }
        Send-SIGuardEvent @a
    } catch { Write-UpdLog ("WARNING: the guard could not be reported: {0}" -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterEngineDatabaseGrant {
    <#
        #881 (a data sync failed at one install: "VIEW DATABASE PERFORMANCE STATE permission denied"): the engine role's read
        right on the database's own load (the RELEASE's Get-SIEngineDatabaseGrantSql), so an EXISTING install reaches what a
        new install gets. A batch of its OWN, after the schema's transaction and the grants -- never inside one: a refused
        GRANT is caught in the batch and said as one warning (the engine then paces on its own measured statement time).
        Never a stop, never throws. Returns the answer (Granted 0..3) or $null.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, $Store)
    try {
        if (-not $Store -or -not $Store.Invoke) { return $null }
        $file = [IO.Path]::Combine($SIRoot, 'engine', 'pro-settings', 'SI-EngineGrants.ps1')
        if (-not (Test-Path -LiteralPath $file)) { return $null }
        . $file
        if (-not (Get-Command -Name Get-SIEngineDatabaseGrantSql -ErrorAction SilentlyContinue)) { return $null }
        $row = @(& $Store.Invoke (Get-SIEngineDatabaseGrantSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        if ($null -eq $row) { return $null }
        $g = if ($row -is [System.Collections.IDictionary]) { $row['Granted'] } else { $row.Granted }
        $why = [string]$(if ($row -is [System.Collections.IDictionary]) { $row['Reason'] } else { $row.Reason })
        $line = Format-SIEngineDatabaseGrantLine -Granted $g -Reason $why
        if ($line) { Write-UpdLog $line }
        $g
    } catch { Write-UpdLog ('WARNING: engine database rights: the read right on the database''s own load could not be granted: {0}' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterEngineAccessCheck {
    <#
        #672 (framework §12.23 P8): THE UPDATER CHANGES NO SECURITY -- it only CHECKS that the engine identity has exactly
        the agreed rights (the release's engine\pro-settings\SI-EngineGrants.ps1: the role si_engine, and every statement of
        THIS release's engine code allowed by it) and says a drift in plain words. A warning in the run's log; never a
        block, never a grant, never throws. The engine user = every Entra user of the database in si_engine or
        db_datawriter other than the updater itself and the web app / MCP server (-Exclude). Returns the results.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, $Store, [string[]]$Exclude = @())
    try {
        if (-not $Store -or -not $Store.Invoke) { return @() }
        $file = [IO.Path]::Combine($SIRoot, 'engine', 'pro-settings', 'SI-EngineGrants.ps1')
        if (-not (Test-Path -LiteralPath $file)) { return @() }
        . $file
        $users = @(& $Store.Invoke "SELECT DISTINCT u.name AS name FROM sys.database_principals AS u JOIN sys.database_role_members AS m ON m.member_principal_id = u.principal_id JOIN sys.database_principals AS r ON r.principal_id = m.role_principal_id WHERE r.name IN (N'si_engine', N'db_datawriter') AND u.type IN ('E', 'X') AND u.principal_id <> DATABASE_PRINCIPAL_ID()" @{} 'reader' | ForEach-Object { $_ } |
            ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [string]$_['name'] } else { [string]$_.name } } | Where-Object { $_ -and $Exclude -notcontains $_ })
        if (-not $users.Count) { Write-UpdLog 'engine database rights: no engine identity found in the Pro database -- nothing to check'; return @() }
        $req = Get-SIEngineRequiredPermission -References (Get-SIEngineSqlReference -SIRoot $SIRoot)
        # #1430: which of the release's objects this database has -- a statement on a table it does not have is a note, not
        # a refusal (a release before #1430 has no -Objects: the check runs as it did)
        $stateArgs = @{}
        if ((Get-Command -Name Get-SIEngineAccessStateSql).Parameters.ContainsKey('Objects') -and (Get-Command -Name Get-SIEngineRequiredObjects -ErrorAction SilentlyContinue)) { $stateArgs.Objects = Get-SIEngineRequiredObjects -Required $req }
        $out = foreach ($u in $users) {
            $state = ConvertFrom-SIEngineAccessRows -Rows @(& $Store.Invoke (Get-SIEngineAccessStateSql -UserName $u @stateArgs) @{} 'reader' | ForEach-Object { $_ })
            $d = Get-SIEngineAccessDrift -State $state -Required $req -UserName $u
            foreach ($l in @($d.Lines)) { Write-UpdLog ('{0}engine database rights: {1}' -f $(if ($d.Status -eq 'drift') { 'WARNING: ' } else { '' }), $l) }
            $notes = @(); if ($d.PSObject.Properties['Notes']) { $notes = @($d.Notes | Where-Object { $_ }) }
            foreach ($l in $notes) { Write-UpdLog ('engine database rights: {0}' -f $l) }
            [pscustomobject]@{ User = $u; Status = $d.Status; Lines = @($d.Lines); Notes = $notes }
        }
        $global:SI_UpdaterEngineAccess = @($out)
        @($out)
    } catch { Write-UpdLog ('WARNING: the engine identity''s database rights could not be checked: {0}' -f $_.Exception.Message); @() }
}

function Get-SIUpdaterMailRightSql {
    <#
        PURE. ONE read: the rights a mail that did not go needs, as far as this database does NOT have them. Rows: Missing.
        - DELETE for the role si_engine on the four tables that say 'this mail went' (SI-MailSendRecord.ps1). An engine that still is
          in db_datawriter can do it already: only a member of the role without that counts.
        - EXECUTE on cfg.MailQueueAgain for the web app (@Web, '' = no web app): given to it, to a role of it or to everyone.
        - who may not see the rights gets one row that says so: what can't be read is never taken for right.
    #>
    @"
SELECT N'DELETE on ' + v.n + N' (the role si_engine)' AS Missing
FROM (VALUES (N'cfg.DepartmentReport'), (N'cfg.FindingTaskDigest'), (N'cfg.GovernanceNotice'), (N'cfg.TechnicalReview')) AS v(n)
WHERE ISNULL(HAS_PERMS_BY_NAME(DB_NAME(), N'DATABASE', N'VIEW DEFINITION'), 0) = 1
  AND EXISTS (SELECT 1 FROM sys.database_role_members AS m WHERE m.role_principal_id = DATABASE_PRINCIPAL_ID(N'si_engine')
              AND NOT EXISTS (SELECT 1 FROM sys.database_role_members AS b JOIN sys.database_principals AS r ON r.principal_id = b.role_principal_id
                              WHERE b.member_principal_id = m.member_principal_id AND r.name IN (N'db_datawriter', N'db_owner')))
  AND (NOT EXISTS (SELECT 1 FROM sys.database_permissions AS p WHERE p.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'si_engine') AND p.permission_name = N'DELETE' AND p.[state] IN ('G', 'W')
                   AND ((p.class = 1 AND p.major_id = OBJECT_ID(v.n) AND p.minor_id = 0) OR (p.class = 3 AND p.major_id = SCHEMA_ID(N'cfg'))))
       OR EXISTS (SELECT 1 FROM sys.database_permissions AS p WHERE p.grantee_principal_id IN (0, DATABASE_PRINCIPAL_ID(N'si_engine')) AND p.permission_name = N'DELETE' AND p.[state] = 'D'
                  AND ((p.class = 1 AND p.major_id = OBJECT_ID(v.n) AND p.minor_id = 0) OR (p.class = 3 AND p.major_id = SCHEMA_ID(N'cfg')))))
UNION ALL
SELECT N'EXECUTE on cfg.MailQueueAgain (the web app)'
WHERE ISNULL(HAS_PERMS_BY_NAME(DB_NAME(), N'DATABASE', N'VIEW DEFINITION'), 0) = 1 AND @Web <> N''
  AND NOT EXISTS (SELECT 1 FROM sys.database_permissions AS p WHERE p.class = 1 AND p.major_id = OBJECT_ID(N'cfg.MailQueueAgain') AND p.permission_name = N'EXECUTE' AND p.[state] IN ('G', 'W')
                  AND (p.grantee_principal_id IN (0, DATABASE_PRINCIPAL_ID(@Web))
                       OR p.grantee_principal_id IN (SELECT m.role_principal_id FROM sys.database_role_members AS m WHERE m.member_principal_id = DATABASE_PRINCIPAL_ID(@Web))))
UNION ALL
SELECT N'not known: the updater may not read the rights in this database'
WHERE ISNULL(HAS_PERMS_BY_NAME(DB_NAME(), N'DATABASE', N'VIEW DEFINITION'), 0) = 0;
"@
}

function Invoke-SIUpdaterMailRightCheck {
    <#
        The rights of Get-SIUpdaterMailRightSql READ BACK, after they were given (the schema and the grants) and before the new code
        starts. One that is missing is said in the log and in the run's report (a warning: the mails go as they did, and the update
        goes on) -- never a stop, never throws. Returns the missing ones; $null = could not be read (also said).
    #>
    param([Parameter(Mandatory)][string]$SIRoot, $Store, [string]$WebUser = '')
    $say = { param($t) Write-UpdLog ('WARNING: {0}' -f $t); if (Get-Command -Name Add-SIUpdaterFailureIf -ErrorAction SilentlyContinue) { Add-SIUpdaterFailureIf 'database-rights' $t } }
    try {
        if (-not $Store -or -not $Store.Invoke) { return @() }
        # a release from before these rights needs none of them
        $file = [IO.Path]::Combine($SIRoot, 'engine', '_shared', 'data-sql', 'SI-MailSendRecord.ps1')
        if (-not (Test-Path -LiteralPath $file) -or -not [IO.File]::ReadAllText($file).Contains('DELETE FROM cfg.DepartmentReport')) { return @() }
        $rows = @(& $Store.Invoke (Get-SIUpdaterMailRightSql) @{ Web = $WebUser } 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        $missing = @($rows | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [string]$_['Missing'] } else { [string]$_.Missing } } | Where-Object { $_ })
        if (-not $missing.Count) { Write-UpdLog 'mail rights: read back, all there'; return @() }
        & $say ('a database right for the mails is missing: {0}. The mails go as before, but one that could not be sent is not always tried again, or "Try again" on Settings > E-mail does not work. An administrator runs the database step of the setup again.' -f ($missing -join '; '))
        $missing
    } catch { & $say ('the database rights for the mails could not be read back: {0}' -f $_.Exception.Message); $null }
}

function Get-SIUpdaterNamedIdentity {    <# A user-assigned identity of the install's resource group by its name: @{ Name; ClientId }, or $null (not there). Throws on any other ARM answer. #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$SubscriptionId)
    $r = Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider ('Microsoft.ManagedIdentity/userAssignedIdentities/' + $Name)) -ApiVersion '2023-01-31' -AllowNotFound
    if (-not $r -or -not $r.PSObject.Properties['properties'] -or -not $r.properties -or -not "$($r.properties.clientId)".Trim()) { return $null }
    [pscustomobject]@{ Name = [string]$r.name; ClientId = ([string]$r.properties.clientId).Trim() }
}

function Invoke-SIUpdaterIdentityRecordFill {
    <#
        #1755 (framework NAMING-PROGRAMME-1, IDENTITY-MOVE-1): the install record (cfg.InstallState 'InstallNames') gets the
        identity each role's app / job signs in as (-Principals, Get-SIDbInitPrincipals), for every identity role it does not
        name yet. FILL ONLY -- a recorded role is never changed (an identity move is the only writer that changes one); no ARM
        write, no rename, no grant. Each role filled is logged by name. Never throws. Returns the role -> name table it filled
        (empty = nothing to add, or not written).
    #>
    param($Store, [object[]]$Principals = @())
    $none = [ordered]@{}
    try {
        if (-not $Store -or -not $Store.Invoke) { return $none }
        if (-not (Get-Command -Name Add-SIInstallIdentityNamesToRecord -ErrorAction SilentlyContinue)) { return $none }
        # 3.1.121: a record that could not be read is never written over
        try { $cur = Read-SIInstallNamesRecord -Store $Store -Strict } catch { Write-UpdLog 'the install record could not be read: the identity names are not written -- the next update tries again'; return $none }
        $r = Add-SIInstallIdentityNamesToRecord -Principals $Principals -Current $cur
        if (-not $r.Changed) { return $none }
        if (-not (Save-SIInstallNamesRecord -Store $Store -Value $r.Value)) { Write-UpdLog 'the install record: the identity names could not be written -- the next update tries again'; return $none }
        foreach ($k in $r.Filled.Keys) { Write-UpdLog ("the install record: {0} = {1} (the identity this role signs in as; recorded, nothing renamed)" -f $k, $r.Filled[$k]) }
        $global:SI_InstallNames = [pscustomobject]$r.Record
        $r.Filled
    } catch { $none }
}

function Invoke-SIUpdaterTaggingDatabaseAccess {
    <#
        Framework SEC-08 (no person needs database admin rights at an install; existing installs reach the new-install state
        through the update): ASSET TAGGING'S DATABASE ACCESS, checked on every update and given by the product -- what a
        person ran setup\Grant-SITaggingDatabase.ps1 for as the SQL server's admin. The identity (the install record's
        taggingIdentity, else the declared earlier names, else id-si-tagging -- by role, #1755) found in the install's resource group; none = this install has
        no asset tagging, nothing said. Its state read (the RELEASE's Get-SITaggingDatabaseStateSql), the plan made (the
        release's Get-SITaggingDatabaseUpdatePlan): through the signed grant procedure when this install has it
        (-UseProcedure), else the one GRANT today's grant path may give; whatever this update may not give is ONE plain
        warning naming the customer action. Every change is read back. Never a stop, never throws. -FindIdentity: a test
        seam { param($Name) } -> @{ Name; ClientId } or $null. Returns @{ Action; Ok; Line } or $null.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, $Store, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$SubscriptionId,
          [switch]$UseProcedure, [scriptblock]$FindIdentity)
    try {
        if (-not $Store -or -not $Store.Invoke) { return $null }
        # an older release carries no plan: nothing done (the next update brings it)
        if (-not (Get-Command -Name Get-SITaggingDatabaseUpdatePlan -ErrorAction SilentlyContinue)) { return $null }
        # #1755: BY ROLE -- the recorded name, then the declared old names, then the standard id-si-tagging; the first that is
        # in the resource group (an install keeps the identity it has; a name never comes from a literal here)
        $cands = @()
        if (-not (Get-Command -Name Get-SIInstallNameCandidates -ErrorAction SilentlyContinue)) {
            $nl = [IO.Path]::Combine($SIRoot, 'engine', '_shared', 'SI-InstallNames.ps1'); if (Test-Path -LiteralPath $nl) { . $nl }
        }
        if (Get-Command -Name Get-SIInstallNameCandidates -ErrorAction SilentlyContinue) { try { $cands = @(Get-SIInstallNameCandidates -Role taggingIdentity) } catch { $cands = @() } }
        if (-not $cands.Count) { return $null }
        $id = $null; $name = ''
        foreach ($cand in $cands) {
            $name = [string]$cand
            try { $id = if ($FindIdentity) { & $FindIdentity $name } else { Get-SIUpdaterNamedIdentity -Name $name -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId } }
            catch { Write-UpdLog ("asset tagging's database access: its identity {0} could not be read ({1}) -- checked again at the next update" -f $name, $_.Exception.Message); return $null }
            if ($id -and "$($id.ClientId)".Trim()) { break }
        }
        if (-not $id -or -not "$($id.ClientId)".Trim()) { return $null }
        $read = { @(& $Store.Invoke (Get-SITaggingDatabaseStateSql -ClientId ([string]$id.ClientId)) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1 }
        $schemas = if ($script:SIGrantSchemas) { @($script:SIGrantSchemas) } else { @('sidata', 'cfg', 'vuln', 'cmdbsync', 'snowstage') }
        $planOf = { param($row) Get-SITaggingDatabaseUpdatePlan -State $row -UserName $name -ClientId ([string]$id.ClientId) -Procedure:([bool]$UseProcedure) -Schemas $schemas }
        $state = $null
        try { $state = & $read } catch { $state = $null }
        $plan = & $planOf $state
        switch ($plan.Action) {
            'current' { return [pscustomobject]@{ Action = 'current'; Ok = $true; Line = '' } }
            'unknown' { Write-UpdLog $plan.Line; return [pscustomobject]@{ Action = 'unknown'; Ok = $false; Line = $plan.Line } }
            'task'    { Write-UpdLog $plan.Line; return [pscustomobject]@{ Action = 'task'; Ok = $false; Line = $plan.Line } }
        }
        if ($plan.Action -eq 'procedure') {
            $g = Invoke-SIGrantProcedureApply -Invoke (Get-SIUpdaterGrantStore -Store $Store).Invoke -Rows $plan.Rows
            foreach ($x in @($g.Refused) + @($g.Failed)) { if ($x) { Write-UpdLog ("WARNING: asset tagging's database access: {0}" -f (Format-SIGrantOutcome -Row $x)) } }
        } else {
            & $Store.Invoke $plan.Sql @{} 'nonquery'
        }
        # the read-back: the change counts only when the database says so
        $after = $null
        try { $after = & $read } catch { $after = $null }
        $check = & $planOf $after
        if ($check.Action -eq 'current') {
            $line = '{0} (read back)' -f $plan.Line
            Write-UpdLog $line
            return [pscustomobject]@{ Action = $plan.Action; Ok = $true; Line = $line }
        }
        $still = if (@($check.Missing).Count) { 'still missing after this update: ' + (@($check.Missing) -join ', ') } else { 'the change could not be read back' }
        $line = "WARNING: asset tagging's database access: {0}. One time, as the SQL server's admin (or through the Support app): setup\Grant-SITaggingDatabase.ps1 -Apply" -f $still
        Write-UpdLog $line
        [pscustomobject]@{ Action = $plan.Action; Ok = $false; Line = $line }
    } catch {
        Write-UpdLog ("WARNING: asset tagging's database access could not be checked: {0}" -f $_.Exception.Message)
        $null
    }
}

function Get-SIUpdaterGrantStore {
    <#
        -Store for the grants of the RELEASE whose SI-GrantProcedure.ps1 is loaded. A release from before 3.1.140 knows the
        procedure only as cfg.ApplyComponentGrants, signed there; on a database where it stands in the schema sigrant, that
        release's own statements are sent with today's name and signer, so an install that goes back a version gets its
        rights. Every other release, and a database without that schema, gets -Store as it is.
    #>
    param($Store)
    if (-not $Store -or -not $Store.Invoke -or -not (Get-Command -Name Get-SIGrantProcedureStateSql -ErrorAction SilentlyContinue)) { return $Store }
    if ((Get-SIGrantProcedureStateSql) -match 'sigrant\.') { return $Store }
    try { $there = [string](& $Store.Invoke "SELECT CASE WHEN OBJECT_ID(N'sigrant.ApplyComponentGrants') IS NULL THEN 0 ELSE 1 END;" @{} 'scalar') } catch { return $Store }
    if ($there -ne '1') { return $Store }
    $siGrantInvoke = $Store.Invoke
    [pscustomobject]@{ Name = [string]$Store.Name; Invoke = { param($Query, $Params, $Mode) & $siGrantInvoke ([string]$Query).Replace('cfg.ApplyComponentGrants', 'sigrant.ApplyComponentGrants').Replace('si_grant_signer', 'si_component_signer') $Params $Mode }.GetNewClosure() }
}

function Get-SIUpdaterGrantProcedurePlan {
    <#
        #672 (framework §12.23 P4 / P9): does THIS install apply grants through the certificate-signed procedure? Loads the
        RELEASE's engine\pro-settings\SI-GrantProcedure.ps1 and reads the database (read-only): the procedure is there, it
        is signed, and this identity may EXECUTE it. Returns @{ Use; Reason; Rows; Json } -- Use = $false (today's path,
        nothing changes) when the release carries no such file, the procedure is not installed / not signed, or the read
        fails. Never throws.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, $Store, [string]$WebUser = '', [string]$McpUser = '')
    $no = { param($why) [pscustomobject]@{ Use = $false; Reason = $why; Rows = @(); Json = '' } }
    try {
        if (-not $Store -or -not $Store.Invoke) { return (& $no 'no Pro database') }
        # loaded by Invoke-SIUpdaterDatabase from the RELEASE (a function dot-sourced here would vanish with this scope)
        if (-not (Get-Command -Name Get-SIGrantProcedureStateSql -ErrorAction SilentlyContinue)) { return (& $no 'this release carries no grant procedure') }
        $st = ConvertFrom-SIGrantProcedureState -Row (@(& $Store.Invoke (Get-SIGrantProcedureStateSql) @{} 'reader' | ForEach-Object { $_ }) | Select-Object -First 1)
        if (-not $st.Installed) { Write-UpdLog 'grants: the signed grant procedure is not installed on this database -- today''s grant path (db_securityadmin)'; return (& $no 'not installed') }
        if (-not $st.Signed) { Write-UpdLog ('WARNING: grants: the grant procedure {0} is NOT signed (it has no rights) -- today''s grant path; the database setup job makes and signs it again' -f $st.Name); return (& $no 'not signed') }
        if (-not $st.CallerExecute) { Write-UpdLog 'WARNING: grants: the updater may not EXECUTE the grant procedure (not in si_updater) -- today''s grant path'; return (& $no 'no EXECUTE') }
        if (-not $st.Current) { Write-UpdLog ('grants: the installed grant procedure is another version than this release''s ({0}) -- it is used as it is (its rules are frozen)' -f $script:SIGrantProcMarker) }
        $rows = Get-SIReleaseGrantRows -SIRoot $SIRoot -WebUser $WebUser -McpUser $McpUser
        [pscustomobject]@{ Use = $true; Reason = 'signed procedure'; Rows = $rows; Json = (ConvertTo-SIGrantRowsJson -Rows $rows) }
    } catch { Write-UpdLog ('WARNING: grants: the grant procedure could not be read ({0}) -- today''s grant path' -f $_.Exception.Message); & $no 'read failed' }
}

function Save-SIUpdaterGrantProcedureRecord {
    <#
        #672: the record that the updates go through the procedure -- cfg.InstallState 'GrantProcedureLastApply' = {"at",
        "version","applied","skipped","refused","failed"} after every update that applied grants through the procedure.
        A failure to record is a warning, never a stop.
    #>
    param($Store, $Result, [string]$Version = '')
    try {
        $v = ConvertTo-Json -Compress -InputObject ([ordered]@{ at = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
            version = $Version; applied = [int]$Result.Applied; skipped = [int]$Result.Skipped; refused = @($Result.Refused).Count; failed = @($Result.Failed).Count })
        $sql = @'
IF EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'GrantProcedureLastApply')
    UPDATE cfg.InstallState SET Value = @Value, [Version] = @Version, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'caj-si-updater' WHERE Name = N'GrantProcedureLastApply';
ELSE INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'GrantProcedureLastApply', @Value, @Version, N'caj-si-updater');
'@
        & $Store.Invoke $sql ([ordered]@{ Value = $v; Version = $(if ($Version) { $Version.Substring(0, [Math]::Min(32, $Version.Length)) } else { $null }) }) 'nonquery'
    } catch { Write-UpdLog ('WARNING: the grant procedure''s result could not be recorded: {0}' -f $_.Exception.Message) }
}

# #1317: the minutes an update may spend on the collection partitions -- small when it applied new schema (its code still
# has to roll), larger when the schema was current. The next pipeline run waits for the update, so it may start up to this
# much later; said in the log.
# STABILITY (review item 1): the pipeline runner takes an install lock whose heartbeat is 15 minutes old (SI-UpdaterRunGate
# LockStaleMinutes) -- so the step beats the lock before every range (Invoke-SIUpdaterLockBeat -Force) and its whole budget,
# INCLUDING the longest overrun (one statement's time limit, SIPartitionStatementSeconds = 2 min), stays near 10 minutes.
$script:SIUpdaterPartitionMinutes = @{ Applied = 4; Current = 8 }

function Get-SIUpdaterPartitionSwitch {
    <# SI_Data_RetireByPartition for the updater: $global: (the settings layer), else the setting in the database (Get-SIUpdaterSetting);
       not set = ON (the default). DATA-SI3-B011: never the job's environment; -Get is accepted and never read. #>
    param([scriptblock]$Get)
    $g = $null; try { $g = Get-Variable -Name 'SI_Data_RetireByPartition' -Scope Global -ValueOnly -ErrorAction Stop } catch { $g = $null }
    if (($null -eq $g -or ("$g".Trim() -eq '' -and $g -isnot [bool])) -and (Get-Command -Name Get-SIUpdaterSetting -ErrorAction SilentlyContinue)) { $g = Get-SIUpdaterSetting -Name 'SI_Data_RetireByPartition' }
    if ($null -eq $g -or ($g -isnot [bool] -and "$g".Trim() -eq '')) { return $true }
    if ($g -is [bool]) { return $g }
    -not (("$g".Trim().ToLowerInvariant()) -in @('0', 'false', 'off', 'no', '$false'))
}

function Invoke-SIUpdaterMemberRebuildAbort {
    <#
        #1497 (review 2026-11-28): every resumable index rebuild left on sidata.FindingStateMember (paused or running: a stopped
        index build job) is ABORTED before the update's schema apply, one line each -- every row stays as it was, only the
        rebuild's progress is given up (the next idle window starts it again). Nothing there = nothing said. NEVER throws.
        Returns the indexes aborted.
    #>
    param($Store, [scriptblock]$Log = { param($m) Write-UpdLog $m })
    $done = New-Object System.Collections.Generic.List[string]
    if (-not $Store) { return , $done.ToArray() }
    $sql = @"
SET NOCOUNT ON;
DECLARE @a TABLE (N sysname NOT NULL, Pct float NULL);
IF OBJECT_ID(N'sidata.FindingStateMember', N'U') IS NOT NULL AND OBJECT_ID(N'sys.index_resumable_operations') IS NOT NULL
    INSERT @a (N, Pct) EXEC sp_executesql N'SELECT r.name, CONVERT(float, r.percent_complete) FROM sys.index_resumable_operations AS r WHERE r.object_id = OBJECT_ID(N''sidata.FindingStateMember'')';
-- #1485 review S1: the index build job's MARKED resumable member build (one over the cap, built a slice per window) is left alone
IF OBJECT_ID(N'cfg.InstallState', N'U') IS NOT NULL DELETE siA FROM @a AS siA WHERE EXISTS (SELECT 1 FROM cfg.InstallState AS siMk WHERE siMk.Name = N'SI_IndexBuild.Member' AND ISJSON(siMk.Value) = 1 AND JSON_VALUE(siMk.Value, '`$.i') = siA.N AND JSON_VALUE(siMk.Value, '`$.r') = '1');
DECLARE @n sysname, @s nvarchar(400);
DECLARE c CURSOR LOCAL FAST_FORWARD FOR SELECT N FROM @a;
OPEN c; FETCH NEXT FROM c INTO @n;
WHILE @@FETCH_STATUS = 0
BEGIN
    SET @s = N'ALTER INDEX ' + QUOTENAME(@n) + N' ON [sidata].[FindingStateMember] ABORT;';
    BEGIN TRY EXEC (@s); END TRY BEGIN CATCH END CATCH;
    FETCH NEXT FROM c INTO @n;
END
CLOSE c; DEALLOCATE c;
-- (#1497 rel57 follow-up) after an abort SQL Server cleans the online build up in the background; DDL on the table fails until
-- then ("pending cleanup of online index build"). Waited for: a harmless DDL (the table's own LOCK_ESCALATION) retried on
-- exactly that error with backoff, at most 5 minutes; only when a rebuild was aborted.
DECLARE @SICwOk bit = 0, @SICwStop bit = 0, @SICwWaited int = 0, @SICwStep int = 1, @SICwLe nvarchar(60), @SICwSql nvarchar(300), @SICwMsg nvarchar(2048) = N'', @SICwDelay char(8);
SELECT @SICwLe = lock_escalation_desc FROM sys.tables WHERE object_id = OBJECT_ID(N'sidata.FindingStateMember');
IF @SICwLe IS NULL OR @SICwLe NOT IN (N'TABLE', N'AUTO', N'DISABLE') OR ((NOT EXISTS (SELECT 1 FROM @a)) AND COL_LENGTH(N'sidata.FindingStateMember', N'SiCleanupProbe') IS NULL) SET @SICwOk = 1;
WHILE @SICwOk = 0 AND @SICwStop = 0
BEGIN
    BEGIN TRY
        -- the probe is the very DDL the cleanup blocks (a column of the table added and dropped again; the table's own
        -- LOCK_ESCALATION was found not to wait for it): a probe column left by an earlier bound is dropped first
        IF COL_LENGTH(N'sidata.FindingStateMember', N'SiCleanupProbe') IS NULL EXEC sp_executesql N'ALTER TABLE [sidata].[FindingStateMember] ADD [SiCleanupProbe] bit NULL;';
        EXEC sp_executesql N'ALTER TABLE [sidata].[FindingStateMember] DROP COLUMN [SiCleanupProbe];';
        SET @SICwOk = 1;
    END TRY
    BEGIN CATCH
        SET @SICwMsg = ERROR_MESSAGE();
        IF @SICwMsg NOT LIKE N'%pending cleanup%' OR @SICwWaited >= 300 SET @SICwStop = 1;
        ELSE
        BEGIN
            SET @SICwDelay = CONVERT(char(8), DATEADD(second, @SICwStep, 0), 108);
            WAITFOR DELAY @SICwDelay;
            SET @SICwWaited = @SICwWaited + @SICwStep;
            SET @SICwStep = CASE WHEN @SICwStep * 2 > 15 THEN 15 ELSE @SICwStep * 2 END;
        END
    END CATCH
END
SELECT a.N, a.Pct, CASE WHEN EXISTS (SELECT 1 FROM sys.index_resumable_operations AS r WHERE r.object_id = OBJECT_ID(N'sidata.FindingStateMember') AND r.name = a.N) THEN 0 ELSE 1 END AS Gone,
       @SICwOk AS CleanupOk, @SICwMsg AS CleanupMsg FROM @a AS a;
"@
    try {
        $rows = @(@(& $Store.Invoke $sql @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        foreach ($r in $rows) {
            $n = [string]$r['N']; $pct = if ($null -ne $r['Pct'] -and $r['Pct'] -isnot [DBNull]) { [double]$r['Pct'] } else { 0.0 }
            if ([int]$r['Gone'] -eq 1) {
                $done.Add($n)
                & $Log ([string]::Format([Globalization.CultureInfo]::InvariantCulture, 'database: the finding history''s members had a compression rebuild left ({0}, {1:0.#} % done) -- aborted before the schema changes them; every row is as it was, a later idle window starts it again', $n, $pct))
            } else {
                & $Log ('database: WARNING the finding history''s members have a compression rebuild ({0}) that could not be aborted -- the schema''s own guard tries again' -f $n)
            }
        }
        $notClean = @($rows | Where-Object { $null -ne $_['CleanupOk'] -and [int]$_['CleanupOk'] -ne 1 })
        if ($notClean.Count) { & $Log ('database: WARNING the finding history''s members are still cleaning up an aborted rebuild after 5 minutes ({0}) -- the schema apply may fail on them now; the next update tries again' -f [string]$notClean[0]['CleanupMsg']) }
    } catch { & $Log ('database: the finding history''s members could not be checked for a compression rebuild left ({0}) -- the schema''s own guard aborts one' -f $_.Exception.Message) }
    , $done.ToArray()
}
function Get-SIUpdaterMemberIndexBuildSql {
    <# PURE. #1485 the index of the finding history's members the index build job builds now: H = the mover lease's holder
       ('index-build:<index>') while it is held and beaten within @S seconds; no row = none. #>
    "SET NOCOUNT ON; IF OBJECT_ID(N'sidata.PartitionMove', N'U') IS NOT NULL SELECT TOP (1) Note AS H FROM sidata.PartitionMove WHERE TableName = N'(mover)' AND State = N'held' AND Note LIKE N'index-build:%' AND UpdatedAt >= DATEADD(second, -TRY_CONVERT(int, @S), SYSUTCDATETIME());"
}

function Get-SIUpdaterMemberMarkSql {
    <# PURE. #1485 review: the member build's mark in cfg.InstallState 'SI_IndexBuild.Member' (JSON: i index, s the run's start UTC,
       e estimate minutes, r 1 = resumable, p percent, c 1 = asked to pause, k partition steps skipped beside it) -- the updater's
       own copy of SI-IndexBuild.ps1 Get-SIIndexMemberMarkSql -Mode Read / Cancel (the same SQL; a test holds them together). #>
    param([Parameter(Mandatory)][ValidateSet('Read', 'Cancel')][string]$Mode)
    $head = "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.InstallState') IS NULL RETURN; "
    if ($Mode -eq 'Cancel') { return $head + "UPDATE cfg.InstallState SET Value = JSON_MODIFY(Value, '`$.c', 1), UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'caj-si-updater' WHERE Name = N'SI_IndexBuild.Member' AND ISJSON(Value) = 1 AND JSON_VALUE(Value, '`$.i') = @I;" }
    $head + "SELECT JSON_VALUE(Value, '`$.i') AS I, TRY_CONVERT(datetime2(3), JSON_VALUE(Value, '`$.s')) AS StartUtc, TRY_CONVERT(int, JSON_VALUE(Value, '`$.e')) AS EstMinutes, TRY_CONVERT(int, JSON_VALUE(Value, '`$.r')) AS Resumable, TRY_CONVERT(decimal(5, 1), JSON_VALUE(Value, '`$.p')) AS [Percent], TRY_CONVERT(int, JSON_VALUE(Value, '`$.c')) AS Cancel, TRY_CONVERT(int, JSON_VALUE(Value, '`$.st')) AS Stalled, TRY_CONVERT(int, JSON_VALUE(Value, '`$.k')) AS Skips FROM cfg.InstallState WHERE Name = N'SI_IndexBuild.Member' AND ISJSON(Value) = 1;"
}

function Wait-SIUpdaterMemberIndexBuild {
    <#
        #1485 x #1497 (review round 3, coordinator 2026-11-29): every index the index build job builds on the finding history's
        members is RESUMABLE, under the mover lease (holder 'index-build:<index>', beaten at every check). While one runs, the
        update PAUSES it before its schema -- never waits behind it, never cancels it, no right beyond its own: it asks (the
        job's check pauses it within seconds and gives up the lease), else pauses it itself (ALTER INDEX ... PAUSE: db_ddladmin)
        and sets the lease free. The schema then leaves the paused build alone unless it changes the members' table (then it
        aborts it first, and the job builds it again from the start); the job resumes it in the next window. A build that
        cannot be paused: one WARNING, and the schema goes on (its statements may then wait for the build). Nothing held =
        returns at once. NEVER throws. -AskMinutes: how long the job is given to answer.
        Returns @{ Waited (seconds); Held ($true = still held at the end); Index; Paused }.
    #>
    param($Store, [double]$AskMinutes = 2, [double]$PollSeconds = 5, [int]$StaleSeconds = 180,
          [scriptblock]$Sleep = { param($s) Start-Sleep -Milliseconds ([int]([double]$s * 1000)) }, [scriptblock]$Log = { param($m) Write-UpdLog $m })
    $res = [pscustomobject]@{ Waited = 0; Held = $false; Index = ''; Paused = $false }
    if (-not $Store) { return $res }
    # (the comma: one row stays an array of one -- unrolled, $r[0] would index the row itself)
    $rows = { param($sql, $p) , @(@(& $Store.Invoke $sql $p 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) }
    $val = { param($r, $n) try { $v = $r[$n]; if ($v -is [DBNull]) { $null } else { $v } } catch { $null } }
    $read = {
        try { $r = & $rows (Get-SIUpdaterMemberIndexBuildSql) @{ S = [string]$StaleSeconds }; if ($r.Count) { return ([string](& $val $r[0] 'H')).Substring(12) } } catch { }
        ''
    }
    $ix = & $read
    if (-not $ix) { return $res }
    $res.Index = $ix
    $pct = 0.0
    try { $m = & $rows (Get-SIUpdaterMemberMarkSql -Mode Read) @{}; if ($m.Count -and [string](& $val $m[0] 'I') -eq $ix) { $pct = [double](& $val $m[0] 'Percent') } } catch { }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    & $Log ([string]::Format([Globalization.CultureInfo]::InvariantCulture, 'database: the index build job builds {0} on the finding history''s members now ({1:0.#} % done) -- it is paused for the schema and resumed in the next window', $ix, $pct))
    try { $null = & $Store.Invoke (Get-SIUpdaterMemberMarkSql -Mode Cancel) @{ I = $ix } 'nonquery' } catch { }
    $dl = [datetime]::UtcNow.AddMinutes([Math]::Max([double]0, [double]$AskMinutes))
    while ($ix -and [datetime]::UtcNow -lt $dl) { & $Sleep $PollSeconds; $ix = & $read }
    if ($ix) {
        # the job did not answer: the update pauses it itself (its own rights) and sets the lease free
        try {
            $null = & $Store.Invoke ("SET NOCOUNT ON; ALTER INDEX [{0}] ON [sidata].[FindingStateMember] PAUSE;" -f $res.Index.Replace(']', ']]')) @{} 'nonquery'
            $null = & $Store.Invoke "SET NOCOUNT ON; IF OBJECT_ID(N'sidata.PartitionMove', N'U') IS NOT NULL UPDATE sidata.PartitionMove SET State = N'free', UpdatedAt = SYSUTCDATETIME() WHERE TableName = N'(mover)' AND State = N'held' AND Note = @H;" @{ H = 'index-build:' + $res.Index } 'nonquery'
            & $Log ('database: the build of {0} did not pause when asked -- it is paused here (every row as it was; the next window resumes it)' -f $res.Index)
        } catch { & $Log ('database: WARNING the build of {0} could not be paused ({1}) -- the schema goes on; its statements may wait for the build' -f $res.Index, $_.Exception.Message) }
        $ix = & $read
    }
    $res.Held = [bool]$ix; $res.Paused = -not $res.Held; $res.Waited = [int]$sw.Elapsed.TotalSeconds
    if ($res.Paused) { & $Log ('database: the index build of {0} is paused after {1} s -- the schema goes on' -f $res.Index, $res.Waited) }
    $res
}

function Invoke-SIUpdaterPartitionStep {
    <#
        #1317 THE COLLECTION PARTITIONS IN THE GAP AFTER AN UPDATE (owner 2026-11-23: the large installs run almost back to back,
        so an idle window may never come there). After the schema and the grants, while the update holds the install's lock
        (no pipeline run starts meanwhile -- nothing writes the tables): the boundaries ahead, a BOUNDED part of the move of an
        existing install's large tables (resumable: the next update or idle window goes on from the range it stopped at), and
        the retired collections a partition can take, under the same guard and counts as in the idle window
        (engine\pro-settings\SI-ProPartitionMove.ps1 Invoke-SIPartitionHousekeeping, the release's own copy). At most
        -Minutes (default: 4 when this update applied schema, 8 when it was current -- $script:SIUpdaterPartitionMinutes) -- the next run may start that much
        later, and the log says so. NEVER fails the update; SI_Data_RetireByPartition off = nothing.
        Returns the housekeeping result, or $null when nothing ran.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, $Store, [bool]$SchemaCurrent = $false, $Minutes = $null, $DeadlineUtc = $null,
          [scriptblock]$Log = { param($m) Write-UpdLog $m }, [long]$BatchSize = 5000, [int]$Keep = 0)
    try {
        if (-not $Store) { return $null }
        $mf = [IO.Path]::Combine($SIRoot, 'engine', 'pro-settings', 'SI-ProPartitionMove.ps1')
        if (-not (Get-SIUpdaterPartitionSwitch)) {
            # switched off mid-move (review item 5): the move's copy and trigger are removed -- nothing current changes
            if (Test-Path -LiteralPath $mf) { . $mf; foreach ($l in @(Invoke-SIPartitionMoveStop -Invoke (New-SIPartitionBoundedInvoke -Invoke $Store.Invoke))) { & $Log $l } }
            & $Log 'partitions: SI_Data_RetireByPartition is off -- nothing done (old collections are removed a little at a time)'; return $null
        }
        if (-not (Test-Path -LiteralPath $mf)) { return $null }
        . $mf
        $min = if ($null -ne $Minutes) { [int]$Minutes } elseif ($SchemaCurrent) { $script:SIUpdaterPartitionMinutes.Current } else { $script:SIUpdaterPartitionMinutes.Applied }
        $dl = if ($null -ne $DeadlineUtc) { ([datetime]$DeadlineUtc).ToUniversalTime() } else { [datetime]::UtcNow.AddMinutes([Math]::Max(1, $min)) }
        $kp = $Keep
        if ($kp -lt 2) { $kp = 3; try { $g = Get-Variable -Name 'SI_Data_KeepCollections' -Scope Global -ValueOnly -ErrorAction Stop; $n = 0; if ([int]::TryParse("$g", [ref]$n) -and $n -ge 2) { $kp = $n } } catch { } }
        & $Log ('partitions: the collection partitions get up to {0} min in this update, while it holds the install''s lock -- the next pipeline run may start up to {0} min later' -f [Math]::Max(1, $min))
        # the install's lock beaten before every range (the stop seam is asked there); a beat that fails never stops the step
        # by itself -- the deadline does
        $beat = { if (Get-Command -Name Invoke-SIUpdaterLockBeat -ErrorAction SilentlyContinue) { $null = Invoke-SIUpdaterLockBeat -What 'the collection partitions' -Force }; '' }
        # 3.1.67 HIST-NEWEST-1 (review A M1): the history's idle retire is never made in an update (its own copy may predate -Retire)
        $siHkRetire = @{}; if ((Get-Command -Name Invoke-SIPartitionHousekeeping).Parameters.ContainsKey('Retire')) { $siHkRetire['Retire'] = $false }
        $r = Invoke-SIPartitionHousekeeping -Invoke $Store.Invoke -DeadlineUtc $dl -Keep $kp -Log $Log -BatchSize $BatchSize -ShouldStop $beat -Holder ('caj-si-updater:' + [guid]::NewGuid().ToString('n').Substring(0, 8)) -Compress $false @siHkRetire
        & $Log ('partitions: {0} in this update -- {1} retired collection(s) left by their partition{2}' -f $(switch ([string]$r.Status) { 'done' { 'everything that waited is done' } 'progress' { 'a part done, the next update or idle window goes on' } 'nothing' { 'nothing waited' } default { 'a part did not finish' } }), @($r.Removed).Count, $(if ($r.Status -eq 'failed') { ' (the update goes on; the paced removal goes on as before)' } else { '' }))
        return $r
    } catch { & $Log ('partitions: not run in this update ({0}) -- the update goes on; old collections are removed a little at a time' -f $_.Exception.Message); return $null }
}

function Get-SIUpdaterReleaseVersion {
    <# PURE (one file read). UPDATE-NOTICE-1: the version of the EXTRACTED release (-SIRoot\VERSION) -- three parts (a feature
       release) or four (an image-only release); anything else, or no file, = '' (the notice then says only "being updated").
       Never throws. #>
    param([string]$SIRoot)
    try {
        $f = [IO.Path]::Combine("$SIRoot", 'VERSION')
        if (-not "$SIRoot" -or -not (Test-Path -LiteralPath $f)) { return '' }
        $v = ([IO.File]::ReadAllText($f)).Trim()
        if ($v -match '^[0-9]{1,9}(\.[0-9]{1,9}){2,3}$') { $v } else { '' }
    } catch { '' }
}

function Invoke-SIUpdaterDatabase {
    <#
        The database step of one update, from an EXTRACTED, verified release (-SIRoot) to the install's Pro database (-Store:
        @{ Name; Invoke; Server; Database; GetToken }). Returns @{ Ok; Action = applied | noop | skipped | refused | failed;
        Reason; Hash; Principals }. Ok = $false means: STOP, roll nothing.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, $Store, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$SubscriptionId,
          [string]$WebApp, [string]$McpApp)
    $res = { param($ok, $a, $why, $hash = '', $pr = @()) [pscustomobject]@{ Ok = $ok; Action = $a; Reason = $why; Hash = $hash; Principals = @($pr) } }
    if (-not $Store) { return (& $res $true 'skipped' 'no Pro database on this install -- no schema step') }
    $schemaFile = [IO.Path]::Combine($SIRoot, 'engine', 'pro-settings', 'SI-ProSchema.ps1')
    if (-not (Test-Path -LiteralPath $schemaFile)) { return (& $res $true 'skipped' 'this release carries no Pro schema step') }
    . $schemaFile
    # #672: the release's signed-grant-procedure code (absent in an older release: today's path)
    $gpFile = [IO.Path]::Combine($SIRoot, 'engine', 'pro-settings', 'SI-GrantProcedure.ps1')
    if (Test-Path -LiteralPath $gpFile) { . $gpFile }
    $version = ''
    $vf = [IO.Path]::Combine($SIRoot, 'VERSION')
    if (Test-Path -LiteralPath $vf) { $version = ([IO.File]::ReadAllText($vf)).Trim() }
    # CR5 step 1 (#655): the install record this run resolved, then the job's variable, then today's name (Get-SIUpdaterInstallName)
    if (-not $WebApp -and (Get-Command -Name Get-SIUpdaterInstallName -ErrorAction SilentlyContinue)) { $WebApp = Get-SIUpdaterInstallName -Role web }
    if (-not $McpApp -and (Get-Command -Name Get-SIUpdaterInstallName -ErrorAction SilentlyContinue)) { $McpApp = Get-SIUpdaterInstallName -Role mcp }
    if (-not $WebApp) { $WebApp = 'ca-si-management' }   # DATA-SI3-043: the install record or today's name, never the job's variable
    if (-not $McpApp) { $McpApp = 'ca-si-mcp' }

    # ---- the principals and their grants (built first: the grants are part of the fingerprint) ----
    $grantSql = ''; $principals = New-Object System.Collections.Generic.List[string]
    $webUser = ''; $mcpUser = ''
    $grantsFile = [IO.Path]::Combine($SIRoot, 'pro-management', 'deploy', 'SI-ManagementGrants.ps1')
    if (Test-Path -LiteralPath $grantsFile) {
        . $grantsFile
        foreach ($p in @(@{ App = $WebApp; Writer = $true; Role = 'web app' }, @{ App = $McpApp; Writer = $false; Role = 'MCP server' })) {
            $id = Get-SIUpdaterAppIdentity -App $p.App -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId
            if (-not $id) { continue }
            $user = ''
            try { $user = Resolve-SIUpdaterDbUser -Invoke $Store.Invoke -ClientId $id.ClientId }
            catch { return (& $res $false 'failed' ("the database user of the {0} ({1}) could not be looked up: {2} -- nothing was applied or rolled" -f $p.Role, $id.Name, $_.Exception.Message)) }
            if (-not $user) { Write-UpdLog ("WARNING: the {0}'s identity {1} has no user in the Pro database -- its grants are skipped (run Deploy-SIManagement -GrantSql once as the server's admin)" -f $p.Role, $id.Name); continue }
            $grantSql += (Get-SIManagementGrantSql -UserName $user -Writer:$p.Writer)
            $principals.Add($user)
            if ($p.Writer) { $webUser = $user } else { $mcpUser = $user }
        }
    }

    # ---- #672: the signed grant procedure, when this install has it (decided BEFORE the schema: it is part of the fingerprint) ----
    $grantStore = Get-SIUpdaterGrantStore -Store $Store
    $proc = Get-SIUpdaterGrantProcedurePlan -SIRoot $SIRoot -Store $grantStore -WebUser $webUser -McpUser $mcpUser
    if ($proc.Use) { $grantSql += "`n-- through cfg.ApplyComponentGrants`n" + $proc.Json }

    # ---- 1. the schema ----
    $runFile = $null
    if ($Store.PSObject.Properties['GetToken'] -and $Store.GetToken -and $Store.PSObject.Properties['Server'] -and $Store.Server) {
        $runFile = New-SIProSchemaRunner -Server $Store.Server -Database $Store.Database -GetToken $Store.GetToken
    }
    # #1050: the install's lock is beaten while an index builds (a long build never leaves it looking abandoned: a runner takes
    # over a lock 15 minutes old) -- through the lock this update registered at its run gate
    $ixBeat = { param($what) if (Get-Command -Name Invoke-SIUpdaterLockBeat -ErrorAction SilentlyContinue) { $null = Invoke-SIUpdaterLockBeat -What $what -MinSeconds 30 } }
    $applyArgs = @{ SIRoot = $SIRoot; Invoke = $Store.Invoke; RunFile = $runFile; ExtraFingerprint = $grantSql; SkipWhenRecorded = $true; Log = { param($m) Write-UpdLog $m } }
    # (a release before #1050 has no -Beat: its apply runs as it always did)
    if ((Get-Command -Name Invoke-SIProSchemaApply).Parameters.ContainsKey('Beat')) { $applyArgs.Beat = $ixBeat }
    $applyParams = (Get-Command -Name Invoke-SIProSchemaApply).Parameters
    # #1112: the database window -- the install's lock says "database schema" while the files' transactions run, so the web
    # app answers "SecurityInsight is being updated" at once instead of waiting behind their locks. A release before #1112
    # has no -Window: the whole apply is the window (its no-op and its online index builds too -- the safe side).
    # #1485 x #1497 an index of the members being built (resumable, under the mover lease) is PAUSED before the database
    # window opens (the web app keeps answering meanwhile) -- review round 3: never waited behind, never cancelled; the
    # schema leaves it paused unless it changes the members, and the job resumes it in the next window
    $null = Wait-SIUpdaterMemberIndexBuild -Store $Store
    $hasWindow = (Get-Command -Name Set-SIUpdaterDatabaseWindow -ErrorAction SilentlyContinue)
    # UPDATE-NOTICE-1: the release being installed (its VERSION) rides in the window's text, so the web app's notice says
    # "Feature update to <version>" or, for an image-only four-part version, the security update of the base images
    # (an updater image before it has no -Version: the window opens as before)
    $siWinVer = @{}
    if ($hasWindow -and (Get-Command -Name Set-SIUpdaterDatabaseWindow).Parameters.ContainsKey('Version')) { $siWinVer['Version'] = Get-SIUpdaterReleaseVersion -SIRoot $SIRoot }
    $outerWindow = $false
    if ($hasWindow) {
        if ($applyParams.ContainsKey('Window')) { $applyArgs.Window = { param([bool]$On) $null = Set-SIUpdaterDatabaseWindow -On $On @siWinVer } }
        else { $outerWindow = $true }
    }
    if ($outerWindow) { $null = Set-SIUpdaterDatabaseWindow -On $true @siWinVer }
    # #1497: a compression rebuild left on the history's members (a stopped index build job) is aborted -- and said -- before
    # the schema changes them (SQL refuses ALTER TABLE on a table with one; the schema's own guard is the belt and braces)
    $null = Invoke-SIUpdaterMemberRebuildAbort -Store $Store
    try { $apply = Invoke-SIProSchemaApply @applyArgs }
    finally { if ($outerWindow -or ($hasWindow -and $global:SI_UpdaterDbWindow)) { $null = Set-SIUpdaterDatabaseWindow -On $false } }
    # DATA-SI3-B004: the settings' history is switched on by the database setup job (the updater's rights cannot) -- ONE info line
    # while it is not, never a hold or a failure
    try {
        $shLib = [IO.Path]::Combine($SIRoot, 'engine', 'pro-settings', 'SI-SettingsHistory.ps1')
        if (-not (Get-Command -Name Get-SISettingsHistoryInfoLine -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $shLib)) { . $shLib }
        if (Get-Command -Name Get-SISettingsHistoryInfoLine -ErrorAction SilentlyContinue) { $shLine = Get-SISettingsHistoryInfoLine -Store $Store; if ($shLine) { Write-UpdLog $shLine } }
    } catch { }
    switch ($apply.Action) {
        'refused' {
            $null = Send-SIUpdaterDatabaseGuard -SIRoot $SIRoot -Store $Store -GuardId 'schema.gate.refused' -Outcome 'refused' -Subject $apply.FailedFile -Detail $apply.Reason
            return (& $res $false 'refused' $apply.Reason $apply.Hash $principals)
        }
        'failed' {
            $null = Send-SIUpdaterDatabaseGuard -SIRoot $SIRoot -Store $Store -GuardId 'update.schema.failed' -Outcome 'halted' -Subject $apply.FailedFile -Detail $apply.Reason
            return (& $res $false 'failed' ("{0} -- the update stopped before rolling any code" -f $apply.Reason) $apply.Hash $principals)
        }
        # #881's read right also on an update whose schema is current: it was granted only when the schema changed, so an
        # install whose schema was already recorded never got it (idempotent: "held already" says nothing)
        'noop' { $null = Invoke-SIUpdaterEngineDatabaseGrant -SIRoot $SIRoot -Store $Store; $null = Invoke-SIUpdaterEngineAccessCheck -SIRoot $SIRoot -Store $Store -Exclude $principals.ToArray()
                 $null = Invoke-SIUpdaterMailRightCheck -SIRoot $SIRoot -Store $Store -WebUser $webUser
                 # SEC-08: asset tagging's database access, also on an update whose schema is current (idempotent: current = nothing said)
                 $null = Invoke-SIUpdaterTaggingDatabaseAccess -SIRoot $SIRoot -Store $Store -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId -UseProcedure:([bool]$proc.Use)
                 # #1317: the collection partitions in the gap before the next run (bounded; a busy install gets no idle window)
                 $null = Invoke-SIUpdaterPartitionStep -SIRoot $SIRoot -Store $Store -SchemaCurrent $true
                 return (& $res $true 'noop' $apply.Reason $apply.Hash $principals) }
    }

    # ---- 2. the grants: through the signed procedure when this install has it (#672), else today's transaction ----
    if ($proc.Use) {
        $g = $null
        try { $g = Invoke-SIGrantProcedureApply -Invoke $grantStore.Invoke -Rows $proc.Rows }
        catch {
            $why = "the schema was applied, but the grant procedure could not be run ({0}) -- the update stopped before rolling any code" -f $_.Exception.Message
            $null = Send-SIUpdaterDatabaseGuard -SIRoot $SIRoot -Store $Store -GuardId 'update.schema.failed' -Outcome 'halted' -Subject 'grants' -Detail $why
            return (& $res $false 'failed' $why $apply.Hash $principals)
        }
        foreach ($x in @($g.Refused)) { Write-UpdLog ('WARNING: grant procedure: {0}' -f (Format-SIGrantOutcome -Row $x)) }
        Save-SIUpdaterGrantProcedureRecord -Store $Store -Result $g -Version $version
        if (-not $g.Used -or @($g.Failed).Count) {
            $why = if (-not $g.Used) { "the schema was applied, but the grant procedure was not usable at the grant step ({0}) -- the update stopped before rolling any code" -f $g.Reason }
                   else { "the schema was applied, but {0} grant(s) failed in the grant procedure ({1}) -- the update stopped before rolling any code" -f @($g.Failed).Count, ((@($g.Failed) | Select-Object -First 3 | ForEach-Object { Format-SIGrantOutcome -Row $_ }) -join '; ') }
            $null = Send-SIUpdaterDatabaseGuard -SIRoot $SIRoot -Store $Store -GuardId 'update.schema.failed' -Outcome 'halted' -Subject 'grants' -Detail $why
            return (& $res $false 'failed' $why $apply.Hash $principals)
        }
        Write-UpdLog ('grants: {0} -- {1} applied, {2} unchanged or not there yet, {3} refused' -f $g.Reason, $g.Applied, $g.Skipped, @($g.Refused).Count)
    }
    elseif ($grantSql) {
        try { & $Store.Invoke ("SET XACT_ABORT ON;`nBEGIN TRANSACTION;`n{0}`nCOMMIT TRANSACTION;" -f $grantSql) @{} 'nonquery' }
        catch {
            $why = "the schema was applied, but the grants for {0} were not ({1}) -- the update stopped before rolling any code" -f ($principals -join ', '), $_.Exception.Message
            $null = Send-SIUpdaterDatabaseGuard -SIRoot $SIRoot -Store $Store -GuardId 'update.schema.failed' -Outcome 'halted' -Subject 'grants' -Detail $why
            return (& $res $false 'failed' $why $apply.Hash $principals)
        }
    }

    # ---- #881: the engine role's read right on the database's own load -- a batch of its own, a warning when refused ----
    $null = Invoke-SIUpdaterEngineDatabaseGrant -SIRoot $SIRoot -Store $Store

    # ---- SEC-08: asset tagging's database access given by the product (no person; a warning when it may not) ----
    $null = Invoke-SIUpdaterTaggingDatabaseAccess -SIRoot $SIRoot -Store $Store -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId -UseProcedure:([bool]$proc.Use)

    # ---- #672: the engine identity's rights CHECKED (never changed here: framework §12.23 P8) -- a warning, never a stop ----
    $null = Invoke-SIUpdaterEngineAccessCheck -SIRoot $SIRoot -Store $Store -Exclude $principals.ToArray()

    # ---- the rights a mail that did not go needs: read back before the new code starts, a missing one said in the report ----
    $null = Invoke-SIUpdaterMailRightCheck -SIRoot $SIRoot -Store $Store -WebUser $webUser

    # ---- #1317: the collection partitions, a bounded part in the gap before the next run (never fails the update) ----
    $null = Invoke-SIUpdaterPartitionStep -SIRoot $SIRoot -Store $Store -SchemaCurrent $false

    # ---- 3. the record (visibility; a failure here is reported, the next run applies again -- idempotent) ----
    $recorded = $true
    try { Save-SIProSchemaState -Invoke $Store.Invoke -Hash $apply.Hash -Version $version -Files $apply.Files -Grants $principals.ToArray() -By 'caj-si-updater' }
    catch { $recorded = $false; Write-UpdLog ("WARNING: the applied schema could not be recorded: {0}" -f $_.Exception.Message) }
    $why = '{0}; grants {1}; schema {2} {3}' -f $apply.Reason, $(if ($principals.Count) { 'applied for ' + ($principals -join ', ') } else { 'none (no web app on this install)' }), $apply.Hash.Substring(0, 12), $(if ($recorded) { 'recorded' } else { 'NOT recorded' })
    & $res $true 'applied' $why $apply.Hash $principals
}

function Test-SIUpdaterGraphRights {
    <#
        Framework §4.5 SQL-ADMIN-GROUP G5, the updater's side: the Microsoft Graph application permissions its own Graph token
        carries (the roles claim -- read with no directory right) checked against the G5 list (the release's
        Test-SIDbInitUpdaterGraphRoles). The updater cannot grant itself: what is missing is ONE warning naming what and who
        grants it (setup). Never a hold, never throws. -GraphRoles { } -> Get-SIDbInitTokenRoles' answer (a test seam).
        G5a (SI #1253): a retired PIM-for-Groups permission the token still carries is said in one line and stays
        (Read-SIDbInitRetiredGraphRoles, the token's oid = the updater's own service principal). Never a hold.
        Returns @{ Ok ($null = not known); Missing; Retired; Lines }.
    #>
    param([scriptblock]$GraphRoles, [scriptblock]$Graph, [scriptblock]$Sleep)
    try {
        if (-not (Get-Command -Name Test-SIDbInitUpdaterGraphRoles -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ Ok = $null; Missing = @(); Lines = @() } }
        if (-not $GraphRoles) {
            $GraphRoles = { if (Get-Command -Name Get-SIAzureToken -ErrorAction SilentlyContinue) { Get-SIDbInitTokenRoles -Token ([string](Get-SIAzureToken -Resource 'https://graph.microsoft.com/')) } else { $null } }
        }
        $t = & $GraphRoles
        if ($null -eq $t) {
            $l = 'the updater identity''s Microsoft Graph permissions could not be read from its token -- checked again at the next update'
            Write-UpdLog $l
            return [pscustomobject]@{ Ok = $null; Missing = @(); Lines = @($l) }
        }
        $c = Test-SIDbInitUpdaterGraphRoles -Held @($t.Roles)
        $lines = New-Object System.Collections.Generic.List[string]
        foreach ($l in $c.Lines) { Write-UpdLog $l; $lines.Add($l) }
        $ret = $null
        $oid = if ($t.PSObject.Properties['ObjectId']) { [string]$t.ObjectId } else { '' }
        if ($c.PSObject.Properties['Retired'] -and @($c.Retired | Where-Object { $_ }).Count) {
            if ($Graph -and $oid -and (Get-Command -Name Read-SIDbInitRetiredGraphRoles -ErrorAction SilentlyContinue)) {
                $ret = Read-SIDbInitRetiredGraphRoles -Graph $Graph -PrincipalId $oid
                foreach ($l in $ret.Lines) { Write-UpdLog $l; $lines.Add($l) }
            } else {
                $l = 'the updater identity still holds {0}, which it no longer needs -- kept' -f (@($c.Retired) -join ', ')
                Write-UpdLog $l; $lines.Add($l)
            }
        }
        [pscustomobject]@{ Ok = [bool]$c.Ok; Missing = @($c.Missing); Retired = $ret; Lines = $lines.ToArray() }
    } catch {
        $l = 'WARNING: the updater identity''s Microsoft Graph permissions could not be checked ({0}) -- checked again at the next update' -f $_.Exception.Message
        Write-UpdLog $l
        [pscustomobject]@{ Ok = $null; Missing = @(); Lines = @($l) }
    }
}

function Invoke-SIUpdaterDbJobMembership {
    <#
        Framework §4.5 SQL-ADMIN-GROUP G5a (SI #1253, least privilege), the updater's side: the database setup job identity's
        membership of the SQL server's admin group is only READ on every update (the release's Read-SIDbInitMembership: the
        identity's memberOf). The group = the SQL server's Entra administrator (ARM: the server in the install's resource
        group). The updater NEVER writes the membership: no group-member add, no PIM-for-Groups assignment, no renewal. The guided
        install makes it a direct, permanent member with the installing person's sign-in; a missing one is a support step.
        Returns @{ Member ($true | $false | $null = not known); JustAdded (always $false); State (already | missing |
        unknown); Renewal ($null); End ($null); Detail }. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$SubscriptionId,
          [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$Server, [Parameter(Mandatory)][string]$PrincipalId,
          [scriptblock]$Sleep, [datetime]$NowUtc = [datetime]::UtcNow)
    $unknown = { param($d) [pscustomobject]@{ Member = $null; JustAdded = $false; State = 'unknown'; Renewal = $null; End = $null; Detail = [string]$d } }
    try {
        if (-not (Get-Command -Name Read-SIDbInitMembership -ErrorAction SilentlyContinue)) { return (& $unknown 'this release does not read the membership') }
        $n = Get-SIDbInitNames
        $name = (($Server -split '\.')[0]).Trim()
        if ($name -notmatch '^[a-z0-9][a-z0-9-]{0,62}$') { return (& $unknown ('the database server ''{0}'' is not a server name' -f $Server)) }
        $srv = $null
        try { $srv = & $Arm 'GET' ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.Sql/servers/{2}?api-version={3}' -f $SubscriptionId, $ResourceGroup, $name, $n.SqlApi) $null }
        catch { return (& $unknown ('the database server {0} could not be read ({1})' -f $name, $_.Exception.Message)) }
        if (-not $srv) { return (& $unknown ('the database server {0} is not in the install''s resource group' -f $name)) }
        $gid = Get-SIDbInitAdminGroupId -Server $srv
        if (-not $gid) { return (& $unknown ('the database server {0}''s administrator is not a group' -f $name)) }
        $s = Read-SIDbInitMembership -Graph $Graph -PrincipalId $PrincipalId -GroupId $gid
        if ($null -eq $s.Member) { return (& $unknown $s.Detail) }
        [pscustomobject]@{ Member = [bool]$s.Member; JustAdded = $false; State = $(if ($s.Member) { 'already' } else { 'missing' }); Renewal = $null; End = $null; Detail = [string]$s.Detail }
    } catch { & $unknown ('the membership could not be checked: {0}' -f $_.Exception.Message) }
}

function Test-SIUpdaterWebSwitched {
    <#
        READ ONLY. Does the web app read back SWITCHED to Microsoft's built-in sign-in -- its authConfig platform enabled AND
        the app as read runs the switch (SI_Web_BuiltInAuth=1, no signin-front container: the release's
        Test-SIBuiltInAuthSwitched)? Only then is the earlier sign-in front's database store unused. Returns @{ Switched
        ($true | $false | $null = could not be read); Why }. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$WebAppId)
    if (-not (Get-Command -Name Test-SIBuiltInAuthSwitched -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ Switched = $null; Why = 'this updater cannot read the built-in sign-in' } }
    $appApi = if ($script:SIBuiltInAuthAppApi) { $script:SIBuiltInAuthAppApi } else { '2025-07-01' }
    $authApi = if ($script:SIBuiltInAuthApi) { $script:SIBuiltInAuthApi } else { '2024-10-02-preview' }
    try {
        $app = & $Arm 'GET' ('{0}?api-version={1}' -f $WebAppId.TrimEnd('/'), $appApi) $null
        if (-not $app) { return [pscustomobject]@{ Switched = $false; Why = 'the web app is not there' } }
        $sw = Test-SIBuiltInAuthSwitched -App $app
        if (-not $sw.Ok) { return [pscustomobject]@{ Switched = $false; Why = [string]$sw.Why } }
        $auth = & $Arm 'GET' ('{0}/authConfigs/current?api-version={1}' -f $WebAppId.TrimEnd('/'), $authApi) $null
        $on = $false
        if ($auth -and $auth.PSObject.Properties['properties'] -and $auth.properties -and $auth.properties.PSObject.Properties['platform'] -and $auth.properties.platform) {
            $on = "$($auth.properties.platform.enabled)" -match '^(?i)true$'
        }
        if (-not $on) { return [pscustomobject]@{ Switched = $false; Why = 'Microsoft''s built-in sign-in is not on for the web app' } }
        [pscustomobject]@{ Switched = $true; Why = '' }
    } catch { [pscustomobject]@{ Switched = $null; Why = ('the web app could not be read ({0})' -f ([string]$_.Exception.Message -replace '\s+', ' ')) } }
}

function Invoke-SIUpdaterSigninSchemaDrop {
    <#
        Framework SECURE-WEB-1 "no leftovers" (Invardia never touches an install's SQL): the earlier sign-in front's database
        store (the schema signin and its tables) removed -- ONLY where the web app reads back SWITCHED to Microsoft's built-in
        sign-in (Test-SIUpdaterWebSwitched; an install not yet switched still uses it and is never touched). The drop is done
        by the database setup job caj-si-dbinit (the identity that holds the SQL rights), started with SI_DBINIT_SIGNIN_DROP=1
        and read back from its own row (DbJobSigninDrop, this run's id). Called from the updater's built-in sign-in step right
        after the switch reads back. When THIS update's database setup run already did it (the web app was switched before
        the update), its result is said and no second run is started. One plain line: "the earlier sign-in's database tables
        are removed" / "... none left". NEVER a failure of the update, and never a step for anyone else: SecurityInsight
        removes the tables itself, so whatever is left is an information line saying the next update tries again.
        THE RESULT IS THIS RUN'S OWN ROW (live 2026-11-23, four installs): Azure can report the execution Failed while the run
        is still going (a first replica retried) -- that run then recorded "none" a minute later. So the execution's early
        status never decides: the row with this run's id does, read until the execution has really ended and then for up to
        -LateResultSeconds more (a run whose execution reads as running again is waited for, up to -TimeoutSeconds).
        -Arm / -Sleep are test seams. Returns @{ State (not-switched | removed | none | kept | refused | not-run | unknown);
        Line; Support (always '': kept for the callers' shape) }. Never throws.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, $Store, [Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId,
          [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$WebAppId, $Switched = $null,
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [int]$TimeoutSeconds = 1500,
          # how long an ENDED execution's run may still write its own row (as Invoke-SIUpdaterDbJob)
          [int]$LateResultSeconds = 300, [int]$LateResultPollSeconds = 15)
    $res = { param($st, $line, $sup) [pscustomobject]@{ State = $st; Line = [string]$line; Support = '' } }
    try {
        $sw = if ($null -ne $Switched) { $Switched } else { Test-SIUpdaterWebSwitched -Arm $Arm -WebAppId $WebAppId }
        if ($sw.Switched -ne $true) {
            return (& $res 'not-switched' ('the earlier sign-in''s database tables are kept: the web app does not read back on Microsoft''s built-in sign-in{0}' -f $(if ($sw.Why) { ' (' + $sw.Why + ')' } else { '' })) '')
        }
        if (-not $Store -or -not $Store.Invoke) { return (& $res 'unknown' 'the earlier sign-in''s database tables: not checked -- no Pro database on this install' '') }
        $file = [IO.Path]::Combine($SIRoot, 'setup', '_shared', 'SI-DbInitJob.ps1')
        if (-not (Test-Path -LiteralPath $file)) { return (& $res 'unknown' 'the earlier sign-in''s database tables: not checked -- this release carries no database setup job' '') }
        . $file
        $n = Get-SIDbInitNames
        if (-not $n.Contains('SigninDropRecord')) { return (& $res 'unknown' 'the earlier sign-in''s database tables: not checked -- this release''s database setup job does not remove them' '') }
        $judge = { param($st, $why) & $res $st (Get-SIDbInitSigninDropLine -State $st -Why $why) '' }
        # this update's database setup run (before the roll) already did it: no second run
        $pre = $global:SI_UpdaterSigninDrop
        if ($pre -and [string]$pre.State -in 'removed', 'none') { return (& $judge ([string]$pre.State) '') }
        $jobId = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs/{2}' -f $SubscriptionId, $ResourceGroup, $n.Job
        $job = & $Arm 'GET' ('{0}?api-version={1}' -f $jobId, $n.AppApi) $null
        if (-not $job) { return (& $res 'not-run' 'the earlier sign-in''s database tables: the database setup job is not there yet -- the next update makes it and removes them' '') }
        $r = Start-SIDbInitRun -Arm $Arm -JobId $jobId -Job $job -By 'updater' -TimeoutSeconds $TimeoutSeconds -Sleep $Sleep -Extra @{ SI_DBINIT_SIGNIN_DROP = '1' }
        # THIS run's own row ($null = none yet); a row of another run is never taken
        $readMine = {
            try {
                $x = @(& $Store.Invoke (Get-SIDbInitRecordReadSql -Name $n.SigninDropRecord) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
                $v = ConvertFrom-SIDbInitRecordValue -Value ([string](Get-SIDbInitProp $x @('Value')))
                if ($v -and $v.PSObject.Properties['run'] -and [string]$v.run -eq $r.Run) { $v } else { $null }
            } catch { $null }
        }
        $row = & $readMine
        $status = [string]$r.Status
        if (-not $row -and $r.Execution -and $status -notin 'TimedOut', 'Succeeded' -and $LateResultSeconds -gt 0) {
            # the execution's status said it ended, but its run has not written its row: read the row (and the execution --
            # a replica that is started again reads as running) until the run ends and then up to -LateResultSeconds more
            $poll = [Math]::Max(1, $LateResultPollSeconds); $waited = 0; $endedFor = 0
            Write-UpdLog ('the earlier sign-in''s database tables: Azure reports execution {0} {1} before this run wrote its result -- its own result is waited for (only a result of this run counts)' -f $r.Execution, $status)
            while (-not $row -and $endedFor -lt $LateResultSeconds -and $waited -lt $TimeoutSeconds) {
                & $Sleep $poll; $waited += $poll
                $e = $null
                try { $e = & $Arm 'GET' ('{0}/executions/{1}?api-version={2}' -f $jobId, $r.Execution, $n.AppApi) $null } catch { $e = $null }
                $now = [string](Get-SIDbInitProp $e @('properties', 'status'))
                if ($now) { $status = $now }
                if ($status -in 'Succeeded', 'Failed', 'Stopped', 'Degraded') { $endedFor += $poll } else { $endedFor = 0 }
                $row = & $readMine
            }
        }
        if (-not $row) {
            if (-not $r.Ok -and $status -ne 'Succeeded') {
                return (& $res 'not-run' ('the earlier sign-in''s database tables: this update''s database setup job did not finish removing them (execution {0}: {1}) -- the next update removes them' -f $(if ($r.Execution) { $r.Execution } else { 'not started' }), $status) '')
            }
            return (& $res 'not-run' 'the earlier sign-in''s database tables: this release''s database setup job did not report them -- the next update removes them' '')
        }
        & $judge ([string]$row.state) $(if ($row.PSObject.Properties['why']) { [string]$row.why } else { '' })
    } catch {
        $m = [string]$_.Exception.Message -replace '\s+', ' '
        & $res 'unknown' ('the earlier sign-in''s database tables: not checked in this update ({0}) -- the next update removes them' -f $m) ''
    }
}

function Save-SIUpdaterDbJobMembership {
    <# The membership's own row (cfg.InstallState 'DbJobMembership') -- what the heartbeat's setup step db-job says next to the
       job's result. A failure to write is a log line, never a stop. #>
    param($Store, [Parameter(Mandatory)][string]$State, $End = $null, [string]$Via = '', [string]$Why = '', [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $v = New-SIDbInitMembershipRecordValue -State $State -End $End -Via $Via -Why $Why -NowUtc $NowUtc
        & $Store.Invoke (Get-SIDbInitRecordSql -Name (Get-SIDbInitNames).MembershipRecord) @{ Value = $v; Version = $null; By = 'caj-si-updater' } 'nonquery'
    } catch { Write-UpdLog ('the membership''s record could not be written: {0}' -f $_.Exception.Message) }
}

function Test-SIUpdaterDbJobSignInFailure {
    <# PURE. Did a run fail because its identity could not sign in yet (no row for this run -- the job writes none when it
       cannot sign in -- or a row whose reason is a refused sign-in)? Only such a run is started again after a NEW membership. #>
    param([bool]$Mine, $Record)
    if (-not $Mine) { return $true }
    $why = if ($Record -and $Record.PSObject.Properties['why']) { [string]$Record.why } else { '' }
    [bool]((Test-SIDbInitLoginRefused -Message $why) -or $why -match '(?i)could not sign in')
}

function Get-SIUpdaterSqlLpEnv {
    <# PURE. @{ <Name> = the value } -- from -Env first, else the process (the input Test-SIEngineLeastPrivilegeSetup /
       Test-SIGrantProcedureSetup take). #>
    param([hashtable]$Env = @{}, [Parameter(Mandatory)][string]$Name)
    $v = if ($Env -and $Env.ContainsKey($Name)) { [string]$Env[$Name] } else { [string][Environment]::GetEnvironmentVariable($Name) }
    @{ $Name = $v }
}

function Get-SIUpdaterSqlLpInput {
    <#
        framework §12.23 (Invardia 2026-11-20), the updater's side BEFORE the run of the database setup job: the switches in
        force (cfg.InstallState 'SqlLeastPrivilege'), SI_UPDATER_SQL_LEAST_PRIVILEGE and its reason (SI_UPDATER_CONTROLPLANE_
        REASON, Test-SIControlPlaneReason), decided by Get-SISqlLpDecision; the names the install recorded for its identities
        (the principals, the install record, the identity-names row) for SI_DBINIT_SQLLP_NAMES. Needs the release's
        SI-SqlLeastPrivilege.ps1 loaded by the caller (none = @{ Decision = $null }: today's path). NEVER throws.
        Returns @{ Decision; Switches; Names; Reason }.
    #>
    param($Store, [hashtable]$Env = @{}, [bool]$EnvEngineOn, [bool]$EnvSignedOn, [object[]]$Principals = @(), [string]$SIRoot = '')
    $out = [pscustomobject]@{ Decision = $null; Switches = $null; Names = ''; Reason = '' }
    try {
        if (-not (Get-Command -Name Get-SISqlLpDecision -ErrorAction SilentlyContinue)) { return $out }
        $sn = Get-SISqlLpNames
        $get = { param($k) if ($Env -and $Env.ContainsKey($k)) { "$($Env[$k])".Trim() } else { "$([Environment]::GetEnvironmentVariable($k))".Trim() } }
        $sw = ConvertFrom-SISqlLpSwitches -Value ''
        try { $sw = ConvertFrom-SISqlLpSwitches -Value ([string](Get-SIDbInitProp (@(& $Store.Invoke (Get-SIDbInitRecordReadSql -Name $sn.Switches) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1) @('Value'))) }
        catch { Write-UpdLog ('WARNING: SQL least privilege: the switches in force could not be read ({0}) -- this update uses the job''s own switches' -f $_.Exception.Message) }
        $mode = & $get $sn.Variable
        $reason = & $get 'SI_UPDATER_CONTROLPLANE_REASON'
        $problem = ''
        if ($mode) { $problem = if (Get-Command -Name Test-SIControlPlaneReason -ErrorAction SilentlyContinue) { [string](Test-SIControlPlaneReason -Reason $reason) } else { 'this release cannot check the reason' } }
        $d = Get-SISqlLpDecision -ModeValue $mode -ReasonProblem $problem -Switches $sw -EnvEngineOn $EnvEngineOn -EnvSignedOn $EnvSignedOn
        # the names this install recorded for its identities: the principals' own, the install record's, the identity-names row's
        $names = New-Object System.Collections.Generic.List[string]
        foreach ($p in @($Principals)) { $nm = [string](Get-SIDbInitProp $p @('name')); if ($nm) { $names.Add($nm) } }
        if (Get-Command -Name Get-SIInstallNameCandidates -ErrorAction SilentlyContinue) {
            foreach ($role in 'webIdentity', 'mcpIdentity', 'updaterIdentity', 'taggingIdentity') { try { foreach ($x in @(Get-SIInstallNameCandidates -Role $role -Env $Env)) { $names.Add([string]$x) } } catch { } }
        }
        if ($d.Mode) {
            try {
                $idn = [string](Get-SIDbInitProp (@(& $Store.Invoke (Get-SIDbInitRecordReadSql -Name 'IdentityNames') @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1) @('Value'))
                if ($idn) { $o = $idn | ConvertFrom-Json -ErrorAction Stop; if ($o.PSObject.Properties['roles']) { foreach ($rp in @($o.roles.PSObject.Properties)) { if ($rp.Value -and $rp.Value.PSObject.Properties['name']) { $names.Add([string]$rp.Value.name) } } } }
            } catch { }
        }
        $joined = (@($names | Where-Object { $_ -match '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' } | Select-Object -Unique) -join ';')
        if ($joined.Length -gt 2000) { $joined = $joined.Substring(0, 2000) }
        $why = [regex]::Replace([regex]::Replace("$reason", '[\x00-\x1F]', ' '), '\s+', ' ').Trim(); if ($why.Length -gt 200) { $why = $why.Substring(0, 197) + '...' }
        $out.Decision = $d; $out.Switches = $sw; $out.Names = $joined; $out.Reason = $why
        $out
    } catch { Write-UpdLog ('WARNING: SQL least privilege: not decided ({0}) -- the job''s own switches are used' -f $_.Exception.Message); $out }
}

function Complete-SIUpdaterSqlLp {
    <#
        framework §12.23, the updater's side AFTER a run of the database setup job that SUCCEEDED: the job's least-privilege
        row for THIS run (cfg.InstallState 'DbJobSqlLeastPrivilege') said in one line ($global:SI_UpdaterSqlLp for the run's
        report; the heartbeat's setup step sql-least-privilege reads the row), then the switches in force written when they
        change (Get-SISqlLpNextSwitches: 'off' both off; an apply that read back = engine role only on; a switch ON on this
        job = kept on). NEVER throws, never fails the update. Returns @{ State; Line; Wrote }.
    #>
    param($Store, [Parameter(Mandatory)]$Lp, [string]$Run = '', [bool]$EnvEngineOn, [bool]$EnvSignedOn, [datetime]$NowUtc = [datetime]::UtcNow)
    $o = [pscustomobject]@{ State = ''; Line = ''; Wrote = $false }
    try {
        $sn = Get-SISqlLpNames
        $state = ''
        if ($Lp.Decision.Mode) {
            $row = $null
            try { $row = ConvertFrom-SIDbInitRecordValue -Value ([string](Get-SIDbInitProp (@(& $Store.Invoke (Get-SIDbInitRecordReadSql -Name $sn.Record) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1) @('Value'))) } catch { $row = $null }
            if ($row -and $row.PSObject.Properties['run'] -and [string]$row.run -eq $Run -and $Run) {
                $state = [string]$row.state
                $o.Line = Get-SISqlLpRecordLine -Record $row
            } else {
                $o.Line = ('WARNING: SQL least privilege ({0}): the database setup job recorded no result for this run -- the installed version''s job does not do it yet; the update after the engine image carries it does' -f $Lp.Decision.Mode)
            }
            Write-UpdLog $o.Line
            $global:SI_UpdaterSqlLp = [pscustomobject]@{ Run = $Run; Mode = $Lp.Decision.Mode; State = $state; Line = $o.Line }
        }
        $o.State = $state
        $next = Get-SISqlLpNextSwitches -Decision $Lp.Decision -Switches $Lp.Switches -EnvEngineOn $EnvEngineOn -EnvSignedOn $EnvSignedOn -JobState $state
        if ($next.Write) {
            try {
                $null = & $Store.Invoke (Get-SIDbInitRecordSql -Name $sn.Switches) @{ Value = (New-SISqlLpSwitchesValue -EngineRoleOnly $next.EngineRoleOnly -SignedGrants $next.SignedGrants -By 'updater' -NowUtc $NowUtc); Version = $null; By = 'caj-si-updater' } 'nonquery'
                $back = ConvertFrom-SISqlLpSwitches -Value ([string](Get-SIDbInitProp (@(& $Store.Invoke (Get-SIDbInitRecordReadSql -Name $sn.Switches) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1) @('Value')))
                if ($back.Present -and $back.EngineRoleOnly -eq $next.EngineRoleOnly -and $back.SignedGrants -eq $next.SignedGrants) {
                    $o.Wrote = $true
                    Write-UpdLog ('SQL least privilege: the switches in force are now engine role only {0}, signed grants {1} (cfg.InstallState {2}, read back) -- every later update hands them to the database setup job' -f $next.EngineRoleOnly, $next.SignedGrants, $sn.Switches)
                } else { Write-UpdLog ('WARNING: SQL least privilege: the switches were written but do not read back -- the next update tries again') }
            } catch { Write-UpdLog ('WARNING: SQL least privilege: the switches could not be recorded ({0}) -- the next update tries again' -f $_.Exception.Message) }
        }
    } catch { Write-UpdLog ('WARNING: SQL least privilege: the result could not be read ({0})' -f $_.Exception.Message) }
    $o
}

function Get-SIUpdaterDbJobOtherRunText {
    <#
        PURE. #1463: the last result row of ANOTHER run of the database setup job (-Record: run, by, at), said by when it was
        written against -RunStartUtc (this run's start): at or after it = "another run ..., started beside this update";
        before it = "an earlier run ..." (the installer's, or the last update's -- not a run beside this update); no time that
        can be read = "another run ..." without either.
    #>
    param([Parameter(Mandatory)]$Record, [Nullable[datetime]]$RunStartUtc = $null)
    $run = if ($Record.PSObject.Properties['run']) { [string]$Record.run } else { '' }
    $by = if ($Record.PSObject.Properties['by'] -and [string]$Record.by) { ', by ' + [string]$Record.by } else { '' }
    $raw = if ($Record.PSObject.Properties['at']) { $Record.at } else { $null }
    $at = [datetime]::MinValue; $haveAt = $false; $atTxt = ''
    if ($raw -is [datetime]) {
        # PowerShell 7's ConvertFrom-Json reads the row's ISO time as a date already
        $at = $(if ($raw.Kind -eq 'Unspecified') { [datetime]::SpecifyKind($raw, 'Utc') } else { $raw.ToUniversalTime() }); $haveAt = $true
        $atTxt = $at.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    } elseif ("$raw".Trim()) {
        $atTxt = "$raw".Trim()
        $haveAt = [datetime]::TryParse($atTxt, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$at)
    }
    if ($haveAt -and $null -ne $RunStartUtc) {
        $s = ([datetime]$RunStartUtc).ToUniversalTime()
        if ($at -ge $s) { return ('the last result is of another run of the job ({0}{1}, at {2}), started beside this update' -f $run, $by, $atTxt) }
        return ('the last result recorded is of an earlier run of the job ({0}{1}, at {2})' -f $run, $by, $atTxt)
    }
    'the last result recorded is of another run of the job ({0}{1})' -f $run, $by
}

function Invoke-SIUpdaterSupportQueryRegister {
    <#
        3.1.99 (framework PRIVATE-SUPPORT-READ-1, SUPPORT-QUERY): THE UPDATE'S registration of the read identity at Invardia
        (Register-SISupportQueryIdentity, setup\_shared\SI-SupportQuerySetup.ps1), right after the identity is read back. The
        install key and the install's lasting id are read from the install's Key Vault (SI_UPDATER_KEY_VAULT) the same way the
        updater's other Invardia calls read them (SI-Invardia-InstallKey; SI-InstallId, read only); the base is
        SI_UPDATER_INVARDIA_BASE_URL (only Invardia's own is taken). Returns the line to log (WARNING: when it is one). Never
        throws, never fails the update, never says the key.
        -Seams (tests): ReadSecret { param($Name) }, Http (Register-SISupportQueryIdentity's).
        -PassThru: Register-SISupportQueryIdentity's result ({ Ok; Warn; Status; Line }) instead of the line (the line then
        carries 'WARNING: ' when it is one).
    #>
    param([AllowEmptyString()][string]$ObjectId = '', [string]$SIRoot = '', [hashtable]$Env = @{}, [hashtable]$Seams = @{}, [switch]$PassThru, [switch]$NoKey)
    try {
        if (-not (Get-Command -Name Register-SISupportQueryIdentity -ErrorAction SilentlyContinue)) {
            $no = 'WARNING: support query: the read identity is not registered at Invardia: this release carries no registration -- the next update registers it again (si-upd-0820)'
            if ($PassThru) { return [pscustomobject]@{ Ok = $false; Warn = $true; Status = 0; Line = $no } }; return $no
        }
        $get = { param($n) if ($Env -and $Env.ContainsKey($n)) { [string]$Env[$n] } else { [string][Environment]::GetEnvironmentVariable($n) } }
        $read = $Seams['ReadSecret']
        if (-not $read) {
            $sqVault = & $get 'SI_UPDATER_KEY_VAULT'
            # no GetNewClosure(): a closure is bound to its own module scope and cannot see helpers loaded in the caller's
            # scope (Get-SIKeyVaultSecretValue, dot-sourced by the updater) -- the same fault 6044a3ac07 fixed for setup;
            # $sqVault is read from this function's scope when the block runs
            $read = { param([string]$Name) if ($sqVault -and (Get-Command -Name Get-SIKeyVaultSecretValue -ErrorAction SilentlyContinue)) { [string](Get-SIKeyVaultSecretValue -VaultName $sqVault -Name $Name) } else { '' } }
        }
        # -NoKey (3.1.123, Invardia: "never sent without its yes"): a Community installation that did not say yes to "Connect this install to
        # Invardia" and has no licence that counts here -- the stored key is not read and nothing is sent, as for an install without one
        $key = ''; if (-not $NoKey) { try { $key = ([string](& $read 'SI-Invardia-InstallKey')).Trim() } catch { $key = '' } }
        if (-not (Get-Command -Name Get-SIInvardiaInstallId -ErrorAction SilentlyContinue) -and $SIRoot) {
            $idLib = [IO.Path]::Combine($SIRoot, 'engine', '_shared', 'SI-InvardiaInstallId.ps1'); if (Test-Path -LiteralPath $idLib) { . $idLib }
        }
        $iid = if (Get-Command -Name Get-SIInvardiaInstallId -ErrorAction SilentlyContinue) { Get-SIInvardiaInstallId -ReadSecret $read } else { '' }
        $a = @{ ObjectId = $ObjectId; InstallKey = $key; InstallId = $iid; BaseUrl = (Get-SIUpdaterBaseUrl) }
        if ($Seams['Http']) { $a.Http = $Seams['Http'] }
        $r = Register-SISupportQueryIdentity @a
        $key = $null
        $line = if ($r.Warn) { 'WARNING: ' + $r.Line } else { [string]$r.Line }
        if ($PassThru) { [pscustomobject]@{ Ok = [bool]$r.Ok; Warn = [bool]$r.Warn; Status = $r.Status; Line = $line } } else { $line }
    } catch {
        $line = 'WARNING: support query: the read identity is not registered at Invardia ({0}) -- the next update registers it again (si-upd-0820)' -f $_.Exception.GetType().Name
        if ($PassThru) { [pscustomobject]@{ Ok = $false; Warn = $true; Status = 0; Line = $line } } else { $line }
    }
}

function Get-SIUpdaterSupportQueryRegisterSql {
    <# PURE. The registration's record in cfg.InstallState 'SupportQueryRegister' -- written by the updater only (the engine is
       refused every change of it: cfg.TR_InstallState_UpdaterRows), read by the heartbeat (si-upd-0820). -Read: one row,
       Value ('' = none / no table). Else the ONE write (@Value). #>
    param([switch]$Read)
    if ($Read) { return "SELECT CASE WHEN OBJECT_ID(N'cfg.InstallState') IS NULL THEN N'' ELSE ISNULL((SELECT Value FROM cfg.InstallState WHERE Name = N'SupportQueryRegister' AND UpdatedBy = N'caj-si-updater'), N'') END AS Value;" }
@'
IF OBJECT_ID('cfg.InstallState') IS NOT NULL
BEGIN
    SET XACT_ABORT ON;
    BEGIN TRAN;
    IF EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'SupportQueryRegister')
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'caj-si-updater' WHERE Name = N'SupportQueryRegister';
    ELSE
        INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'SupportQueryRegister', @Value, NULL, N'caj-si-updater');
    COMMIT;
END
'@
}

function Invoke-SIUpdaterSupportQueryRegisterStep {
    <#
        3.1.100 (framework PRIVATE-SUPPORT-READ-1): the read identity's registration at Invardia on EVERY updater run -- the
        15-minute image check, the nightly run with nothing to roll, the post-roll / second-pass / forced / apply-settings runs
        -- never only inside a version roll (the roll that installs a version runs in the OLD updater's code, so a freshly
        updated install was not registered until its next roll). ONE registration per run (the roll no longer registers).
          * the identity id-si-support-read is READ ONLY here (the same ARM GET Set-SISupportQueryIdentity reads it with) --
            never made or changed outside the roll; not there yet / no object id = not registered, said;
          * Invoke-SIUpdaterSupportQueryRegister: the key and the install's lasting id from the install's Key Vault, the PUT;
          * every outcome is ONE updater log line (Write-UpdLog); the key is never said;
          * the outcome is recorded in cfg.InstallState 'SupportQueryRegister' ({ state = registered | not-registered;
            code; sinceUtc; checkedUtc; status }) -- not registered (no key, no install id, no identity, a refusal, no answer)
            puts si-upd-0820 in the heartbeat's Warnings (engine\_shared\SI-HeartbeatFields.ps1) until a run registers it.
        NEVER throws, never fails or holds the run. Seams (tests): -Arm { param($Method, $Path, $Body) }, -Seams (ReadSecret,
        Http: Invoke-SIUpdaterSupportQueryRegister's), -Log { param($Line) } (default Write-UpdLog), -NowUtc.
        Returns @{ Ok; State; Status; Line; Recorded }.
    #>
    param([string]$SIRoot = '', $Store, [string]$SubscriptionId = '', [string]$ResourceGroup = '', [hashtable]$Env = @{},
          [scriptblock]$Arm, [hashtable]$Seams = @{}, [scriptblock]$Log, [Nullable[datetime]]$NowUtc = $null)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $now = if ($null -ne $NowUtc) { ([datetime]$NowUtc).ToUniversalTime() } else { [datetime]::UtcNow }
    $say = { param($l) if ($Log) { & $Log $l } elseif (Get-Command -Name Write-UpdLog -ErrorAction SilentlyContinue) { Write-UpdLog $l } else { Write-Host $l } }
    $res = $null
    try {
        if ($SIRoot -and -not (Get-Command -Name Register-SISupportQueryIdentity -ErrorAction SilentlyContinue)) {
            $sqLib = [IO.Path]::Combine($SIRoot, 'setup', '_shared', 'SI-SupportQuerySetup.ps1'); if (Test-Path -LiteralPath $sqLib) { . $sqLib }
        }
        # the identity, READ ONLY (never made or changed here)
        $oid = ''; $why = ''
        if (Get-Command -Name Get-SISupportQueryNames -ErrorAction SilentlyContinue) {
            $c = Get-SISupportQueryNames
            if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, $Body) Invoke-SIUpdaterArm -Method $Method -Path $Path -Body $Body -AllowNotFound:($Method -eq 'GET') } }
            if ($SubscriptionId -and $ResourceGroup) {
                $path = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{2}?api-version={3}' -f $SubscriptionId, $ResourceGroup, $c.Identity, $c.MiApi
                try {
                    $mi = & $Arm 'GET' $path $null
                    if ($mi) { $oid = [string](Get-SISupportQueryProp $mi @('properties', 'principalId')) } else { $why = 'the identity {0} is not there yet' -f $c.Identity }
                } catch { $why = 'the identity {0} could not be read ({1})' -f $c.Identity, $(if ("$($_.Exception.Message)" -match 'HTTP (\d{3})') { 'HTTP ' + $Matches[1] } else { $_.Exception.GetType().Name }) }
            } else { $why = 'the install''s subscription / resource group is not known to this run' }
        }
        if ($why) {
            $res = [pscustomobject]@{ Ok = $false; Warn = $true; Status = 0; Line = ('WARNING: support query: the read identity is not registered at Invardia: {0} -- the next update registers it again (si-upd-0820)' -f $why) }
        } else {
            $rqLic = $null
            if (Get-Command -Name Get-SIUpdaterForceLicence -ErrorAction SilentlyContinue) {
                $rqSeams = @{}; if ($Seams['Edition']) { $rqSeams['Edition'] = $Seams['Edition'] }; if ($Seams['Licence']) { $rqSeams['Licence'] = $Seams['Licence'] }
                $rqLic = Get-SIUpdaterForceLicence -Env $Env -Store $Store -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -CommunityOnly -Seams $rqSeams
            }
            $res = Invoke-SIUpdaterSupportQueryRegister -ObjectId $oid -SIRoot $SIRoot -Env $Env -Seams $Seams -PassThru -NoKey:([bool]($rqLic -and -not $rqLic.UseKey))
        }
    } catch {
        $res = [pscustomobject]@{ Ok = $false; Warn = $true; Status = 0; Line = ('WARNING: support query: the read identity is not registered at Invardia ({0}) -- the next update registers it again (si-upd-0820)' -f $_.Exception.GetType().Name) }
    }
    $ok = [bool]$res.Ok
    $line = [string]$res.Line
    # the record the heartbeat reads (si-upd-0820 while not registered); since = when it first was not registered
    $recorded = $false
    if ($Store -and $Store.Invoke) {
        try {
            $prev = $null
            try {
                $row = @(& $Store.Invoke (Get-SIUpdaterSupportQueryRegisterSql -Read) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
                $pv = if ($row -is [System.Collections.IDictionary]) { [string]$row['Value'] } elseif ($row -and $row.PSObject.Properties['Value']) { [string]$row.Value } else { '' }
                if ($pv.Trim()) { $prev = $pv | ConvertFrom-Json -ErrorAction Stop }
            } catch { $prev = $null }
            $stamp = $now.ToString('yyyy-MM-ddTHH:mm:ssZ', $inv)
            $rec = if ($ok) { [ordered]@{ state = 'registered'; checkedUtc = $stamp; status = 200 } } else {
                $since = $stamp
                if ($prev -and "$($prev.state)" -eq 'not-registered' -and $prev.PSObject.Properties['sinceUtc'] -and "$($prev.sinceUtc)".Trim()) {
                    # PowerShell 7's ConvertFrom-Json reads the ISO time as a date already: written back in the same ISO form
                    $ps = $prev.sinceUtc
                    $since = if ($ps -is [datetime]) { $(if ($ps.Kind -eq 'Unspecified') { [datetime]::SpecifyKind($ps, 'Utc') } else { $ps.ToUniversalTime() }).ToString('yyyy-MM-ddTHH:mm:ssZ', $inv) } else { "$ps".Trim() }
                }
                [ordered]@{ state = 'not-registered'; code = 'si-upd-0820'; sinceUtc = $since; checkedUtc = $stamp; status = [int]$res.Status }
            }
            $null = & $Store.Invoke (Get-SIUpdaterSupportQueryRegisterSql) @{ Value = (ConvertTo-Json -Compress -InputObject $rec) } 'nonquery'
            $recorded = $true
        } catch { $line = $line + (' (not recorded in the database: {0})' -f $_.Exception.GetType().Name) }
    }
    # the 15-minute image check HOLDS its lines and drops them when it finds nothing (#1344): a registration that did NOT
    # succeed is said even then (as the auto-raise guard's WARNING); a registered one stays with the held lines
    if (-not $Log -and -not $ok -and $global:SI_UpdaterQuiet -is [System.Collections.Generic.List[string]]) { Write-Host ("[{0:u}] {1}" -f [datetime]::UtcNow, $line) }
    else { & $say $line }
    [pscustomobject]@{ Ok = $ok; State = $(if ($ok) { 'registered' } else { 'not-registered' }); Status = $res.Status; Line = $line; Recorded = $recorded }
}

function Invoke-SIUpdaterDbJob {
    <#
        Framework SEC-08 (Invardia DESIGN ch 12, points 2, 5, 7, 9, 10) and §4.5 SQL-ADMIN-GROUP G2-G5: THE DATABASE SETUP JOB
        caj-si-dbinit on every update, BEFORE the database step (the release's setup\_shared\SI-DbInitJob.ps1 holds the
        design). In order:
          1. the job's identity id-si-dbinit and the job itself are kept present (ARM, Contributor on the resource group): the
             identity made when it is not there, the job PUT with the engine jobs' image, environment and pull identity and
             today's list of product identities (existing installs reach the new-install state through the update);
          1b. G5: the updater's own Microsoft Graph permissions CHECKED (its token's roles) -- a missing one is a warning naming
             who grants it; never a hold. G5a (#1253): the retired PIM-for-Groups permissions it still holds are only
             named: an update takes no permission away;
          1c. G5a: the job identity's membership of the SQL admin group READ ONLY (memberOf) -- never added, never renewed;
             missing = a support step (the support partner adds it again through the Support app). The membership is written
             as its own row cfg.InstallState 'DbJobMembership';
          2. is the membership proven? A row the JOB wrote (state ok / failed), or the membership read in 1c. Neither: a
             'waiting' row is written, the heartbeat's setup step db-job asks for the one membership, and the update goes on
             on today's path (point 10). A membership that a run of the job PROVED, now GONE and not restorable, HOLDS the
             update (the job could not run: the installed version keeps running);
          3. the job is started (SI_DBINIT_BY updater, its own run id) and waited for; the run counts only when the execution
             Succeeded AND the row it wrote carries THIS run's id with state ok. A membership made in THIS run may not have
             reached the identity's token yet (live 2026-11-05: a run minutes after the PIM assignment failed, one 20 minutes
             later succeeded): a run that could not sign in is started again after a growing wait (-SettleWaits, said in the
             log); when they are used up the update goes on on today's path ('waiting'). Any other failed run HOLDS THE UPDATE
             (Ok = $false: nothing is rolled, the old version keeps running -- point 9).
        Anything the updater may not do itself (an ARM refusal, no engine job to take the image from) is one warning and the
        update goes on. Never throws. -Arm / -Lists / -Graph / -GraphRoles / -Sleep / -Now are test seams.
        Returns @{ Ok; Action = skipped | waiting | not-ready | ok | failed; Reason; Started (an execution of the job was started) }.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, $Store, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$SubscriptionId,
          [scriptblock]$Arm, [scriptblock]$Lists, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [int]$TimeoutSeconds = 1500,
          [scriptblock]$Graph, [scriptblock]$GraphRoles, [int[]]$SettleWaits = @(300, 600, 900), [scriptblock]$Now = { [datetime]::UtcNow },
          # 3.1.124: '<client id>|<user>' of the Support app (a support level run only, Invoke-SIUpdaterSupportLevelDbInit)
          [string]$SupportSetup = '',
          # the job's environment read before the process's own (a test seam: SI_UPDATER_SQL_LEAST_PRIVILEGE, the switches)
          [hashtable]$Env = @{},
          # how long a Failed execution's run may still write its own result (0 = not waited for)
          [int]$LateResultSeconds = 300, [int]$LateResultPollSeconds = 15,
          # 3.1.92 (the post-roll run, Invoke-SIUpdaterPostRollDbInit): the image the job runs, pinned by its registry digest
          # ('' = the engine jobs' image, as before the roll)
          [string]$Image = '',
          # 3.1.99: the support-query registration's seams -- kept so callers bind; unused since 3.1.100 (the registration runs
          # on every updater run, Invoke-SIUpdaterSupportQueryRegisterStep)
          [hashtable]$SupportQuerySeams = @{})
    $started = $false
    $res = { param($ok, $a, $why) [pscustomobject]@{ Ok = $ok; Action = $a; Reason = $why; Started = $started } }
    try {
        if (-not $Store -or -not $Store.Invoke) { return (& $res $true 'skipped' 'no Pro database on this install') }
        $file = [IO.Path]::Combine($SIRoot, 'setup', '_shared', 'SI-DbInitJob.ps1')
        if (-not (Test-Path -LiteralPath $file)) { return (& $res $true 'skipped' 'this release carries no database setup job') }
        . $file
        # G5a (#1253): the updater never adds a group member -- the add-and-wait policy (SI-GroupMemberAdd.ps1) is not loaded here
        # the release's two install switches (SI_Setup_SignedGrantProcedure, SI_Setup_EngineLeastPrivilege) -- pure files
        foreach ($f in 'SI-GrantProcedure.ps1', 'SI-EngineGrants.ps1') { $p = [IO.Path]::Combine($SIRoot, 'engine', 'pro-settings', $f); if (Test-Path -LiteralPath $p) { . $p } }
        # framework §12.23 (Invardia 2026-11-20): SQL least privilege through the updater, and the who-asked rule of every
        # control-plane value -- the release's own files, dot-sourced HERE so the helpers below see them
        foreach ($f in 'SI-SqlLeastPrivilege.ps1', 'SI-ControlPlaneValues.ps1') { $p = [IO.Path]::Combine($SIRoot, 'setup', '_shared', $f); if (Test-Path -LiteralPath $p) { . $p } }
        $n = Get-SIDbInitNames
        if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, $Body) Invoke-SIUpdaterArm -Method $Method -Path $Path -Body $Body -AllowNotFound:($Method -eq 'GET') } }
        if (-not $Lists) {
            $Lists = {
                param([string]$Kind)
                $prov = switch ($Kind) { 'jobs' { 'Microsoft.App/jobs' } 'apps' { 'Microsoft.App/containerApps' } default { 'Microsoft.ManagedIdentity/userAssignedIdentities' } }
                $api = if ($Kind -eq 'identities') { $n.MiApi } else { $n.AppApi }
                @(Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider $prov) -ApiVersion $api -List | Where-Object { $_ })
            }
        }
        # ---- 1. the identity and the job, kept present ----
        $jobs = @(& $Lists 'jobs'); $apps = @(& $Lists 'apps'); $ids = @(& $Lists 'identities')
        $tpl = Get-SIDbInitTemplateJob -Jobs $jobs
        if (-not $tpl.Ok) { $why = 'WARNING: the database setup job: {0} -- it is checked again at the next update' -f $tpl.Problem; Write-UpdLog $why; return (& $res $true 'not-ready' $why) }
        $mi = Set-SIDbInitIdentity -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Location $tpl.Location -Sleep $Sleep
        if (-not $mi.Ok) { $why = 'WARNING: the database setup job: {0} -- checked again at the next update' -f $mi.Problem; Write-UpdLog $why; return (& $res $true 'not-ready' $why) }
        if ($mi.Made) { Write-UpdLog ('the database setup job: its identity {0} was made' -f $n.Identity) }
        $nm = { param($role, $def) $v = ''; if (Get-Command -Name Get-SIInstallName -ErrorAction SilentlyContinue) { try { $v = [string](Get-SIInstallName -Role $role) } catch { $v = '' } }; if ("$v".Trim()) { "$v".Trim() } else { $def } }
        # #1755: asset tagging by role -- the identity its own job signs in as, else the candidate names (record, the declared
        # earlier names, the standard id-si-tagging); never a literal here
        $tagNames = @(); if (Get-Command -Name Get-SIInstallNameCandidates -ErrorAction SilentlyContinue) { try { $tagNames = @(Get-SIInstallNameCandidates -Role taggingIdentity) } catch { $tagNames = @() } }
        $principals = @(Get-SIDbInitPrincipals -Identities $ids -Jobs $jobs -Apps $apps -WebApp @((& $nm 'web' 'ca-si-management')) -McpApp @((& $nm 'mcp' 'ca-si-mcp')) `
                            -UpdaterJob @((& $nm 'updater' 'caj-si-updater')) -TaggingIdentity $tagNames)
        # #1755: the install record names each role's identity (fill only; logged) -- an existing install reaches the new-install
        # state without a rename, so every later reader (the web app's commands included) finds its REAL identity by role
        # ONLY identities matched by client id (the record is never overwritten: a guessed name would stick)
        $signedIn = @(Get-SIDbInitPrincipals -Identities $ids -Jobs $jobs -Apps $apps -WebApp @((& $nm 'web' 'ca-si-management')) -McpApp @((& $nm 'mcp' 'ca-si-mcp')) `
                            -UpdaterJob @((& $nm 'updater' 'caj-si-updater')) -TaggingIdentity $tagNames -ByClientIdOnly)
        $null = Invoke-SIUpdaterIdentityRecordFill -Store $Store -Principals $signedIn
        if (-not @($principals | Where-Object { $_.component -eq 'engine' }).Count) { $why = 'WARNING: the database setup job: the engine identity was not found on the engine jobs -- checked again at the next update'; Write-UpdLog $why; return (& $res $true 'not-ready' $why) }
        $signed = $false; $roleOnly = $false
        try { if (Get-Command -Name Test-SIGrantProcedureSetup -ErrorAction SilentlyContinue) { $signed = [bool](Test-SIGrantProcedureSetup -Env (Get-SIUpdaterSqlLpEnv -Env $Env -Name 'SI_Setup_SignedGrantProcedure')) } } catch { }
        try { if (Get-Command -Name Test-SIEngineLeastPrivilegeSetup -ErrorAction SilentlyContinue) { $roleOnly = [bool](Test-SIEngineLeastPrivilegeSetup -Env (Get-SIUpdaterSqlLpEnv -Env $Env -Name 'SI_Setup_EngineLeastPrivilege')) } } catch { }
        # framework §12.23 (Invardia 2026-11-20): GAP 1 -- the switches in force are kept in the store, so an update never adds
        # the broad roles back once least privilege is on; GAP 2 -- SI_UPDATER_SQL_LEAST_PRIVILEGE handed to the job
        $lp = Get-SIUpdaterSqlLpInput -SIRoot $SIRoot -Store $Store -Env $Env -EnvEngineOn $roleOnly -EnvSignedOn $signed -Principals $principals
        $envEngineOn = $roleOnly; $envSignedOn = $signed
        if ($lp.Decision) { $roleOnly = [bool]$lp.Decision.EngineRoleOnly; $signed = [bool]$lp.Decision.SignedGrants; foreach ($l in @($lp.Decision.Lines)) { Write-UpdLog $l } }
        $server = if ($Store.PSObject.Properties['Server'] -and $Store.Server) { [string]$Store.Server } else { '' }
        if (-not $server) { $why = 'WARNING: the database setup job: the database server is not known to this run -- checked again at the next update'; Write-UpdLog $why; return (& $res $true 'not-ready' $why) }
        $db = if ($Store.PSObject.Properties['Database'] -and $Store.Database) { [string]$Store.Database } else { $n.ProDatabase }
        # the job's lines reach the install's Log Analytics workspace (a warning only, never a hold)
        if (Get-Command -Name Set-SIDbInitEnvironmentLogs -ErrorAction SilentlyContinue) { Write-UpdLog ((Set-SIDbInitEnvironmentLogs -Arm $Arm -EnvironmentId $tpl.EnvironmentId -WorkspaceResourceId $tpl.WorkspaceResourceId).Line) }
        $body = Get-SIDbInitJobBody -Location $tpl.Location -EnvironmentId $tpl.EnvironmentId -Image $(if ("$Image".Trim()) { "$Image".Trim() } else { $tpl.Image }) -RegistryServer $tpl.RegistryServer -PullIdentityId $tpl.PullIdentityId `
                    -IdentityId $mi.Id -IdentityClientId $mi.ClientId -Server $server -Database $db -LedgerDatabase $n.LedgerDatabase -Principals $principals -SignedGrants $signed -EngineRoleOnly $roleOnly
        # the marks of the image it runs (which version it was built from): this release's when its own image is named, else the
        # version of the engine job whose image it takes
        if (Get-Command -Name Set-SIBodyImageMarks -ErrorAction SilentlyContinue) {
            $cv = if ("$Image".Trim()) { [string](Get-SIUpdaterReleaseVersion -SIRoot $SIRoot) } else { Get-SIResourceTag -Resource (@($jobs | Where-Object { [string](Get-SIDbInitProp $_ @('name')) -eq $tpl.Name })[0]) -Name (Get-SIImageMarkNames).Code }
            Set-SIBodyImageMarks -Body $body -CodeVersion $cv
        }
        $job = Set-SIDbInitJob -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Body $body -Sleep $Sleep
        if (-not $job.Ok) { $why = 'WARNING: the database setup job: {0} -- checked again at the next update' -f $job.Problem; Write-UpdLog $why; return (& $res $true 'not-ready' $why) }
        # ---- 1b. G5: the updater's own Graph permissions, checked (never granted here; never a hold); G5a: the retired
        #      PIM-for-Groups permissions are said and stay ----
        $nowUtc = & $Now
        if (-not $Graph) { $Graph = { param([string]$Method, [string]$Uri, $Body) Invoke-SIRestJson -Rest (Get-SIUpdaterRest) -Method $Method -Uri $Uri -Body $Body -Resource 'https://graph.microsoft.com/' } }
        $null = Test-SIUpdaterGraphRights -GraphRoles $GraphRoles -Graph $Graph -Sleep $Sleep
        # ---- 1c. G5a: the job identity's membership of the SQL admin group, READ ONLY (never added, never renewed) ----
        $mem = Invoke-SIUpdaterDbJobMembership -Arm $Arm -Graph $Graph -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Server $server -PrincipalId $mi.PrincipalId -Sleep $Sleep -NowUtc $nowUtc
        if ($mem.Member -eq $true) {
            Write-UpdLog ('the database setup job {0}: {1}' -f $n.Job, $mem.Detail)
            Save-SIUpdaterDbJobMembership -Store $Store -State 'ok' -Via $mem.State -NowUtc $nowUtc
        } elseif ($mem.State -eq 'unknown') {
            Write-UpdLog ('the database setup job {0}: its membership of the SQL admin group was not checked ({1}) -- the job''s own last result decides' -f $n.Job, $mem.Detail)
        } else {
            Write-UpdLog ('WARNING: the database setup job {0}: {1}' -f $n.Job, (Get-SIDbInitMembershipSupportStep))
        }
        # ---- 2. is the membership proven (a row the JOB wrote, or read above)? ----
        $row = @(& $Store.Invoke (Get-SIDbInitRecordReadSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        $rec = ConvertFrom-SIDbInitRecordValue -Value ([string](Get-SIDbInitProp $row @('Value')))
        $proven = [bool]($rec -and [string]$rec.state -in 'ok', 'failed')
        if ($proven -and $mem.Member -eq $false) {
            # a membership a run of the job PROVED is gone (G5a: the updater never adds it): the job cannot sign in -- held
            Save-SIUpdaterDbJobMembership -Store $Store -State 'gone' -Why $mem.Detail -NowUtc $nowUtc
            $why = 'the database setup job {0}: its identity {1} is no longer a member of the SQL admin group ({2}) -- the update is held, the installed version keeps running; Invardia is told, the support partner adds it again through the Support app, and the next update run then starts the job by itself' -f $n.Job, $n.Identity, $mem.Detail
            Write-UpdLog ('WARNING: ' + $why)
            return (& $res $false 'failed' $why)
        }
        if (-not $proven -and $mem.Member -ne $true) {
            if ($mem.Member -eq $false) { Save-SIUpdaterDbJobMembership -Store $Store -State 'missing' -Why $mem.Detail -NowUtc $nowUtc }
            if (-not $rec) {
                try { & $Store.Invoke (Get-SIDbInitRecordSql) @{ Value = (New-SIDbInitRecordValue -State 'waiting' -By 'updater' -Why 'not run yet: the identity of the job must be added once to the SQL admin group'); Version = $null; By = 'caj-si-updater' } 'nonquery' } catch { }
            }
            $why = 'the database setup job {0} is ready, but has not run yet: its identity {1} must be added once to the SQL admin group (the guided install, or the support partner through the Support app); until then this update keeps today''s path' -f $n.Job, $n.Identity
            Write-UpdLog $why
            return (& $res $true 'waiting' $why)
        }
        # ---- 3. the run (a failure holds the update; a run after a NEW membership is given time to reach the token) ----
        # G5a: the updater never makes the membership -- a NEW one (made by the guided install or the support partner, not yet
        # proven by a run of the job) is given time to reach the identity's token, as before
        $fresh = [bool]($mem.JustAdded -or (-not $proven -and $mem.Member -eq $true))
        Write-UpdLog ('the database setup job {0}: started ({1})' -f $n.Job, $(if ($fresh) { 'its identity is a member of the SQL admin group, read back; no run of the job has proven it yet' } elseif ($mem.Member -eq $true) { 'its identity is a member of the SQL admin group, read back' } else { 'its identity is a member of the SQL admin group since its run of ' + [string]$rec.at }))
        # #1151 (1) SEC-01: the recorded Support app named to the run, so the job READS whether it holds a standing db_owner
        # (setup\_shared\SI-SupportStandingUpdate.ps1); an update takes no right away (3.1.124)
        $so = Get-SIUpdaterSupportStandingInput -SIRoot $SIRoot -Store $Store
        $extra = @{}; if ($so.ClientId) { $extra['SI_DBINIT_SUPPORT_STANDING_OFF'] = $so.ClientId }
        if ($so.Why) { Write-UpdLog $so.Why }
        # #1775 (SUPPORT-ACCESS-1): the support level set in the Invardia portal -- None: the job removes the Support app's and
        # the support read's users; a change back: it makes them again (Get-SIUpdaterSupportLevelInput)
        $slIn = Get-SIUpdaterSupportLevelInput -Store $Store
        if ($slIn.Value) { $extra['SI_DBINIT_SUPPORT_LEVEL'] = $slIn.Value; Write-UpdLog ('support level: {0} handed to the database setup job ({1})' -f $slIn.Value.Split('|')[0], $slIn.Why) }
        # #1637 (framework PRIVATE-SUPPORT-READ-1): the support read identity id-si-support-read kept present (made, read back)
        # BEFORE the run, and named to it -- the job makes its user, the journal, the views and exactly its approved rights
        # (setup\_shared\SI-SupportReadSql.ps1). Never a hold: a failure is one line, the next update tries again.
        $sqLib = [IO.Path]::Combine($SIRoot, 'setup', '_shared', 'SI-SupportQuerySetup.ps1')
        if (Test-Path -LiteralPath $sqLib) {
            try {
                . $sqLib
                $sqMi = Set-SISupportQueryIdentity -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Location $tpl.Location -Sleep $Sleep
                if ($sqMi.Ok) {
                    $extra['SI_DBINIT_SUPPORT_READ'] = $sqMi.ClientId; if ($sqMi.Made) { Write-UpdLog ('support query: the read identity {0} was made, and read back' -f (Get-SISupportQueryNames).Identity) }
                    # 3.1.100: the registration at Invardia is NOT made here -- it runs once on EVERY updater run
                    # (Invoke-SIUpdaterSupportQueryRegisterStep, Start-SIUpdater.ps1 Invoke-SIUpdaterCore), roll or not
                }
                else { Write-UpdLog ('WARNING: support query: {0} -- the database setup job leaves the support read out this time; the next update tries again' -f $sqMi.Problem) }
            } catch { Write-UpdLog ('WARNING: support query: the read identity was not checked ({0}) -- the next update tries again' -f $_.Exception.Message) }
        }
        # SECURE-WEB-1 "no leftovers": a web app that reads back SWITCHED to Microsoft's built-in sign-in no longer uses the
        # earlier sign-in front's database store -- the job no longer makes it and drops it (read back from its own row)
        $global:SI_UpdaterSigninDrop = $null
        $webSw = $null
        if ($n.Contains('SigninDropRecord')) {
            $webSw = Test-SIUpdaterWebSwitched -Arm $Arm -WebAppId ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/containerApps/{2}' -f $SubscriptionId, $ResourceGroup, (& $nm 'web' 'ca-si-management'))
            if ($webSw.Switched -eq $true) { $extra['SI_DBINIT_SIGNIN_DROP'] = '1' }
        }
        # framework §12.23: the least-privilege mode for THIS run (only with a usable reason), the install's recorded names
        $global:SI_UpdaterSqlLp = $null
        if ($lp.Decision -and $lp.Decision.Mode) {
            $extra['SI_DBINIT_SQLLP'] = $lp.Decision.Mode
            if ($lp.Names) { $extra['SI_DBINIT_SQLLP_NAMES'] = $lp.Names }
            if ($lp.Reason) { $extra['SI_DBINIT_SQLLP_REASON'] = $lp.Reason }
            Write-UpdLog ('SQL least privilege: {0} handed to the database setup job {1} ({2}={0}; engine role only {3}, signed grants {4})' -f $lp.Decision.Mode, $n.Job, (Get-SISqlLpNames).Variable, $roleOnly, $signed)
        }
        $settle = @($SettleWaits | Where-Object { $_ -gt 0 })
        $try = 0
        while ($true) {
            # #1463: when this run was started (whole seconds, as the job's row records its time) -- a row of another run written
            # after it ran BESIDE this update; one written before it is an EARLIER run
            $runStart = ([datetime](& $Now)).ToUniversalTime(); $runStart = $runStart.AddTicks(-($runStart.Ticks % [TimeSpan]::TicksPerSecond))
            $r = Start-SIDbInitRun -Arm $Arm -JobId $job.JobId -Job $job.Job -By 'updater' -Support $SupportSetup -TimeoutSeconds $TimeoutSeconds -Sleep $Sleep -Extra $extra
            if ($r.Execution) { $started = $true }
            # #1146: THIS run's result -- the updater's own row first (DbJobUpdater: a support run started beside this update
            # writes its own row and can never overwrite it), else the shared row; a row of another run is never taken
            $after = $null; $other = $null
            $readRow = { param($nm) try { $x = @(& $Store.Invoke (Get-SIDbInitRecordReadSql -Name $nm) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1; ConvertFrom-SIDbInitRecordValue -Value ([string](Get-SIDbInitProp $x @('Value'))) } catch { $null } }
            foreach ($nm in @($(if (Get-Command -Name Get-SIDbInitCallerRecordName -ErrorAction SilentlyContinue) { Get-SIDbInitCallerRecordName -By 'updater' }), '') | Select-Object -Unique) {
                $cand = & $readRow $nm
                if ($cand -and $cand.PSObject.Properties['run'] -and [string]$cand.run -eq $r.Run) { $after = $cand; break }
                if (-not $nm -and $cand) { $other = $cand }
            }
            if (-not $after) { $after = $other }
            $mine = [bool]($after -and $after.PSObject.Properties['run'] -and [string]$after.run -eq $r.Run)
            # Azure can mark the execution Failed (BackoffLimitExceeded) while its pod is still
            # pulling the image; the container then runs and exits 0 a minute later. So a Failed execution whose run has not
            # written its result yet is given a BOUNDED wait (-LateResultSeconds) for THIS run's own row -- the job's proof
            # (#1146). Only a row with this run's id and state ok counts; another run's row never does; nothing in time = held.
            # A NEW membership ($fresh) keeps its own path: a run that could not sign in is started again after -SettleWaits.
            # #1463: a Stopped execution the same (one install 2026-11-26: Stopped while its run still wrote its result).
            if (-not $r.Ok -and ([string]$r.Status -in @('Failed', 'Stopped')) -and $r.Execution -and -not $mine -and -not $fresh -and $LateResultSeconds -gt 0) {
                $poll = [Math]::Max(1, $LateResultPollSeconds); $waited = 0
                Write-UpdLog ('the database setup job {0}: Azure reports execution {1} {3} before this run wrote its result -- waiting up to {2} s for this run''s own result (only a result of this run counts)' -f $n.Job, $r.Execution, $LateResultSeconds, $r.Status)
                while ($waited -lt $LateResultSeconds) {
                    & $Sleep $poll; $waited += $poll
                    $late = $null
                    foreach ($nm in @($(if (Get-Command -Name Get-SIDbInitCallerRecordName -ErrorAction SilentlyContinue) { Get-SIDbInitCallerRecordName -By 'updater' }), '') | Select-Object -Unique) {
                        $cand = & $readRow $nm
                        if ($cand -and $cand.PSObject.Properties['run'] -and [string]$cand.run -eq $r.Run) { $late = $cand; break }
                    }
                    if ($late) { $after = $late; $mine = $true; break }
                }
                if ($mine -and [string]$after.state -eq 'ok') {
                    Write-UpdLog ('the database setup job {0}: this run wrote its result (ok) {1} s after Azure reported execution {2} {3} -- the run''s own result is taken' -f $n.Job, $waited, $r.Execution, $r.Status)
                    $r.Ok = $true
                } elseif (-not $mine) {
                    Write-UpdLog ('the database setup job {0}: no result of this run within {1} s after Azure reported execution {2} {3}' -f $n.Job, $LateResultSeconds, $r.Execution, $r.Status)
                }
            }
            if ($r.Ok -and $mine -and [string]$after.state -eq 'ok') {
                Write-UpdLog ('the database setup job {0}: every identity read back ({1}; execution {2})' -f $n.Job, [string]$after.n, $r.Execution)
                if ($extra.Contains('SI_DBINIT_SIGNIN_DROP')) {
                    $sdRow = & $readRow $n.SigninDropRecord
                    if ($sdRow -and $sdRow.PSObject.Properties['run'] -and [string]$sdRow.run -eq $r.Run) {
                        $global:SI_UpdaterSigninDrop = [pscustomobject]@{ Run = $r.Run; State = [string]$sdRow.state }
                        $sdLine = Get-SIDbInitSigninDropLine -State ([string]$sdRow.state) -Why $(if ($sdRow.PSObject.Properties['why']) { [string]$sdRow.why } else { '' })
                        # an information line in every state: SecurityInsight removes the tables itself (the next update tries again)
                        Write-UpdLog $sdLine
                    }
                }
                if ($so.ClientId) { $null = Invoke-SIUpdaterSupportStanding -Store $Store -Graph $Graph -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Server $server -ClientId $so.ClientId -Run $r.Run -NowUtc (& $Now) -SIRoot $SIRoot }
                # framework §12.23: the job's least-privilege result for THIS run (its own row), said; the switches kept (gap 1)
                if ($lp.Decision) { $null = Complete-SIUpdaterSqlLp -Store $Store -Lp $lp -Run $r.Run -EnvEngineOn $envEngineOn -EnvSignedOn $envSignedOn -NowUtc (& $Now) }
                return (& $res $true 'ok' ('every identity read back (execution {0})' -f $r.Execution))
            }
            if (-not ($fresh -and (Test-SIUpdaterDbJobSignInFailure -Mine $mine -Record $after))) { break }
            if ($try -ge $settle.Count) {
                $why = 'the database setup job {0}: its membership of the SQL admin group is new, but after {1} runs the membership has still not reached its sign-in (last execution {2}) -- this update keeps today''s path; the next update runs it again' -f $n.Job, ($try + 1), $(if ($r.Execution) { $r.Execution } else { 'not started' })
                Write-UpdLog ('WARNING: ' + $why)
                return (& $res $true 'waiting' $why)
            }
            $w = [int]$settle[$try]; $try++
            Write-UpdLog ('the database setup job {0}: run {1} could not sign in yet -- its membership of the SQL admin group is new (no run of the job has proven it) and has not reached its token; started again in {2} s (try {3} of {4})' -f $n.Job, $(if ($r.Execution) { $r.Execution } else { '(not started)' }), $w, ($try + 1), ($settle.Count + 1))
            & $Sleep $w
        }
        $why = 'the database setup job {0} did not complete (execution {1}: {2}{3}) -- the update is held, the installed version keeps running; Invardia is told, and the next update run starts the job again by itself; {4}' -f $n.Job, $(if ($r.Execution) { $r.Execution } else { 'not started' }), $r.Status,
                   $(if ($mine -and $after.PSObject.Properties['why'] -and [string]$after.why) { '; ' + [string]$after.why } elseif (-not $mine -and $after -and $after.PSObject.Properties['run'] -and [string]$after.run) { '; it recorded no result for this run -- ' + (Get-SIUpdaterDbJobOtherRunText -Record $after -RunStartUtc $runStart) } elseif (-not $mine) { '; it recorded no result for this run' } else { '' }), (Get-SIDbInitLogText -ResourceGroup $ResourceGroup -Execution $r.Execution)
        Write-UpdLog ('WARNING: ' + $why)
        & $res $false 'failed' $why
    } catch {
        $why = 'WARNING: the database setup job could not be checked ({0}) -- checked again at the next update' -f $_.Exception.Message
        Write-UpdLog $why
        & $res $true 'not-ready' $why
    }
}

# 3.1.92 THE DATABASE SETUP JOB AGAIN IN THE POST-ROLL RUN: si-upd-0814 = it did not run in the release's own code
$script:SIUpdaterPostRollDbInit = @{ Code = 'si-upd-0814'; Repo = 'si-orchestrator'; Mark = 'DbJobPostRoll' }

function Get-SIUpdaterReleaseOrchestratorImage {
    <#
        The release's engine image for the jobs the updater writes beside the roll (the database setup job, the support query
        job): THE IMAGE THE ENGINE JOBS RUN NOW, read back, pinned by its digest -- <login>/si-orchestrator@sha256:<...>. Never worked
        out from the files here: the updater's own container holds only a part of the release, so a hash over them never names
        the image the update built.
        FAIL CLOSED -- Ok only when ALL of this holds, else Why says both values and nothing may be started:
          1. the install's jobs are read, and every engine job (Test-SIUpdaterEngineJob; not the two jobs above and not a one-off
             support job -- their image is written by other steps) names si-orchestrator in the install's OWN registry;
          2. each one is THIS release (-Version): its tag v<version>-<hash> says so -- or, for an image named by its digest alone, its
             mark invardia-code-version (a mark beside a tag is not asked: an updater from before the mark leaves it behind);
          3. they all run the SAME image (digest);
          4. THE REGISTRY says so too: it names that digest by a tag v<version>-<hash>, or as the security image update's build of this
             version (Get-SISharedImageState). A job's own image and tags alone are never enough -- whoever may change an engine
             job could write them, and these jobs run as other identities.
        -Jobs: the jobs, ARM shape (else read: -ResourceGroup, -SubscriptionId). Seams: -Digest { param($LoginServer, $Repo, $Tag) },
        -TagsOf { param($Repo, $Digest) } -> @{ Found; Tags }, -BaseCheck. Returns @{ Ok; Image; Digest; Why }. Never throws.
    #>
    param([AllowEmptyString()][string]$RegistryServer, [AllowEmptyString()][string]$Version, [AllowNull()][object[]]$Jobs, [string]$ResourceGroup = '', [string]$SubscriptionId = '',
          [scriptblock]$Digest, [scriptblock]$TagsOf, [scriptblock]$BaseCheck)
    $no = { param($w) [pscustomobject]@{ Ok = $false; Image = ''; Digest = ''; Why = [string]$w } }
    $short = { param($e) (("$($e.Exception.Message)") -split "`n")[0] }
    try {
        $login = "$RegistryServer".Trim().ToLowerInvariant(); $ver = "$Version".Trim(); $repo = [string]$script:SIUpdaterPostRollDbInit.Repo
        if (-not $login) { return (& $no 'the install''s registry is not known to this run') }
        if ($ver -notmatch '^\d+\.\d+\.\d+(\.\d+)?$') { return (& $no 'the version of this release is not known to this run') }
        if (-not $PSBoundParameters.ContainsKey('Jobs')) {
            try { $Jobs = @(Get-SIUpdaterJobs -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId) } catch { return (& $no ('the engine jobs could not be read ({0})' -f (& $short $_))) }
        }
        $isBuild = { param($v) $v -ceq $ver -or $v -cmatch ('^' + [regex]::Escape($ver) + '\.\d{8,}$') }   # (a mark may name the build: 3.0.0.202610142040)
        $tagRx = '^v' + [regex]::Escape($ver) + '-[0-9a-f]{12}$'
        $rx = '^' + [regex]::Escape($login) + '/' + [regex]::Escape($repo) + '(?::(?<t>[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}))?(?:@(?<d>sha256:[0-9a-f]{64}))?$'
        $rows = New-Object System.Collections.Generic.List[object]; $tagDigest = @{}
        foreach ($j in @($Jobs | Where-Object { $_ })) {
            $name = [string]$j.name
            if ($name -in 'caj-si-dbinit', 'caj-si-support-query', 'caj-si-supportsql', 'caj-si-supportread') { continue }
            $img = ''; try { $img = ([string]@($j.properties.template.containers | Where-Object { $_ })[0].image).Trim() } catch { $img = '' }
            if (-not $img -and $name -like 'caj-si-*') { return (& $no ('the image of {0} could not be read' -f $(if ($name) { $name } else { 'a job' }))) }
            if (-not (Test-SIUpdaterEngineJob -Name $name -Image $img -ImageMark (Get-SIUpdaterJobMark -Job $j -Name 'invardia-image') -LoginServer $login)) { continue }
            $m = [regex]::Match($img, $rx)
            if (-not $m.Success -or (-not $m.Groups['t'].Success -and -not $m.Groups['d'].Success)) { return (& $no ('{0} runs {1}, which is not an image of {2}/{3}' -f $name, $img, $login, $repo)) }
            $tag = [string]$m.Groups['t'].Value; $dg = [string]$m.Groups['d'].Value
            $mark = (Get-SIUpdaterJobMark -Job $j -Name 'invardia-code-version').Trim()
            $tv = if ($tag -match '^v(\d+(?:\.\d+){1,3})-') { $Matches[1] } else { '' }
            if (-not $tag -and $mark -and -not (& $isBuild $mark)) { return (& $no ('{0} runs SecurityInsight {1} ({2}), this release is {3}' -f $name, $mark, $img, $ver)) }
            if ($tag -and $tag -cnotmatch $tagRx) { return (& $no ('{0} runs {1}{2}, this release is {3}' -f $name, $(if ($tv) { "SecurityInsight $tv, " } else { '' }), $img, $ver)) }
            if (-not $mark -and -not $tag) { return (& $no ('which version {0} runs is not known ({1}), this release is {2}' -f $name, $img, $ver)) }
            if (-not $dg) {
                if (-not $tagDigest.ContainsKey($tag)) {
                    if (-not $Digest) { $Digest = { param($LoginServer, $Repo, $ImageTag) Get-SIAcrManifestDigest -Rest (Get-SIUpdaterRest) -LoginServer $LoginServer -Repo $Repo -Tag $ImageTag -ExpectedLoginServer $LoginServer } }
                    $x = ''; try { $x = ([string](& $Digest $login $repo $tag)).Trim().ToLowerInvariant() } catch { return (& $no ('the registry''s digest of {0}:{1}, which {2} runs, could not be read ({3})' -f $repo, $tag, $name, (& $short $_))) }
                    if ($x -cnotmatch '^sha256:[0-9a-f]{64}$') { return (& $no ('the registry has no digest for {0}:{1}, which {2} runs' -f $repo, $tag, $name)) }
                    $tagDigest[$tag] = $x
                }
                $dg = $tagDigest[$tag]
            }
            $rows.Add([pscustomobject]@{ Name = $name; Job = $j; Image = $img; Digest = $dg; Mark = $(if ($mark -and -not $tag) { $mark } else { $ver }) })
        }
        if (-not $rows.Count) { return (& $no ('no engine job of {0}/{1} was found at this install' -f $login, $repo)) }
        $first = $rows[0]
        $other = @($rows | Where-Object { $_.Digest -cne $first.Digest })[0]
        if ($other) { return (& $no ('the engine jobs run different images: {0} runs {1}, {2} runs {3}' -f $first.Name, $first.Image, $other.Name, $other.Image)) }
        # the registry's own word for that digest (a tag read there above is that already)
        if (@($tagDigest.Values) -cnotcontains $first.Digest) {
            if (-not $TagsOf) { $TagsOf = { param($Repo, $ImageDigest) Get-SIAcrDigestTags -Rest (Get-SIUpdaterRest) -LoginServer $login -Repo $Repo -Digest $ImageDigest -ExpectedLoginServer $login } }
            $t = $null; try { $t = & $TagsOf $repo $first.Digest } catch { return (& $no ('the registry could not say which image {0} runs ({1})' -f $first.Name, (& $short $_))) }
            if (-not @(@($t.Tags) | Where-Object { [string]$_ -cmatch $tagRx }).Count) {
                $sa = @{ Resource = $first.Job; LoginServer = $login; Repo = $repo; CodeVersion = $first.Mark; TagsOf = $TagsOf }; if ($BaseCheck) { $sa.BaseCheck = $BaseCheck }
                $st = if (Get-Command -Name Get-SIUpdaterSharedImage -ErrorAction SilentlyContinue) { Get-SIUpdaterSharedImage @sa } else { $null }
                if (-not $st -or -not $st.Ok) { return (& $no ('{0} runs {1}, and the registry does not name it as a build of {2}{3}' -f $first.Name, $first.Image, $ver, $(if ($st -and $st.Why) { " ($($st.Why))" } else { '' }))) }
            }
        }
        [pscustomobject]@{ Ok = $true; Image = ('{0}/{1}@{2}' -f $login, $repo, $first.Digest); Digest = $first.Digest; Why = '' }
    } catch { & $no ('the image the engine jobs run could not be told ({0})' -f (& $short $_)) }
}

function Get-SIUpdaterDbInitRunning {
    <# The execution of caj-si-dbinit that runs NOW (ARM: the job's executions; Running / Processing, no end, started within
       -LimitSeconds + 15 minutes -- an older one is a leftover): its name, or ''. Throws when the executions cannot be read. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$JobId, [int]$LimitSeconds = 1500, [datetime]$NowUtc = [datetime]::UtcNow)
    $ex = & $Arm 'GET' ('{0}/executions?api-version={1}' -f $JobId, (Get-SIDbInitNames).AppApi) $null
    $hit = Get-SIDbInitUpdaterRunning -Executions @(Get-SIDbInitProp $ex @('value')) -NowUtc $NowUtc -LimitSeconds ([Math]::Max(60, $LimitSeconds))
    if ($hit) { [string]$hit.Name } else { '' }
}

function Get-SIUpdaterPostRollDbInitMarkSql {
    <# PURE. The mark's row in cfg.UpdaterWakeState 'DbJobPostRoll' -- the updater's OWN table (the engine is DENIED every write
       there: engine\pro-settings\SI-EngineGrants.ps1), read only when the updater wrote it (UpdatedBy = caj-si-updater).
       -Read: one row, Value ('' = none / no table). Else the ONE write (@Value). #>
    param([switch]$Read)
    $n = if ($script:SIUpdaterPostRollDbInit) { $script:SIUpdaterPostRollDbInit.Mark } else { 'DbJobPostRoll' }
    if ($Read) { return "SELECT CASE WHEN OBJECT_ID(N'cfg.UpdaterWakeState') IS NULL THEN N'' ELSE ISNULL((SELECT Value FROM cfg.UpdaterWakeState WHERE Name = N'$n' AND UpdatedBy = N'caj-si-updater'), N'') END AS Value;" }
@"
IF OBJECT_ID(N'cfg.UpdaterWakeState') IS NOT NULL
BEGIN
    IF EXISTS (SELECT 1 FROM cfg.UpdaterWakeState WHERE Name = N'$n')
        UPDATE cfg.UpdaterWakeState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'caj-si-updater' WHERE Name = N'$n';
    ELSE INSERT cfg.UpdaterWakeState (Name, Value, UpdatedBy) VALUES (N'$n', @Value, N'caj-si-updater');
END
"@
}

function Get-SIUpdaterPostRollDbInitMark {
    <# The post-roll run's database setup mark (cfg.UpdaterWakeState 'DbJobPostRoll', written only by the updater): @{ version;
       state = pending | done; since; at; lastTry; why; tries } or $null (none, or not readable). Never throws. #>
    param($Store)
    try {
        if (-not $Store -or -not $Store.Invoke) { return $null }
        $row = @(& $Store.Invoke (Get-SIUpdaterPostRollDbInitMarkSql -Read) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        $v = [string](Get-SIDbInitProp $row @('Value'))
        if (-not $v.Trim()) { return $null }
        $o = $v | ConvertFrom-Json -ErrorAction Stop
        if (-not $o.PSObject.Properties['state'] -or -not $o.PSObject.Properties['version']) { return $null }
        $o
    } catch { $null }
}

function Save-SIUpdaterPostRollDbInitMark {
    <# The mark written ('pending' with why it did not run / 'done'), at most 400 characters. A failure to write is a log line. #>
    param($Store, [Parameter(Mandatory)][ValidateSet('pending', 'done')][string]$State, [string]$Version = '', [string]$Why = '', [int]$Tries = 0, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $w = [regex]::Replace("$Why", '\s+', ' ').Trim(); if ($w.Length -gt 200) { $w = $w.Substring(0, 197) + '...' }
        $t = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        # since: when this version first became pending (kept across tries -- the heartbeat's si-upd-0814 since)
        $since = $t
        if ($State -eq 'pending') { $p = Get-SIUpdaterPostRollDbInitMark -Store $Store; if ($p -and [string]$p.state -eq 'pending' -and [string]$p.version -eq $Version -and $p.PSObject.Properties['since'] -and "$($p.since)") { $since = if ($p.since -is [datetime]) { ([datetime]$p.since).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { [string]$p.since } } }
        $v = ConvertTo-Json -Compress -InputObject ([ordered]@{ version = $Version; state = $State; since = $since; at = $t; lastTry = $t; tries = $Tries; why = $w })
        $null = & $Store.Invoke (Get-SIUpdaterPostRollDbInitMarkSql) @{ Value = $v } 'nonquery'
        $true
    } catch { Write-UpdLog ('WARNING: the post-roll database setup''s mark could not be written ({0})' -f $_.Exception.Message); $false }
}

function Invoke-SIUpdaterPostRollDbInitPending {
    <#
        3.1.92: a post-roll database setup that did not run (the gate said wait, a run of the job still ran, the digest could
        not be read, the run failed) STAYS PENDING -- the mark 'DbJobPostRoll' state pending for <version>. The updater's NEXT
        RUN OF ANY KIND (the 15-minute image check, a plain or scheduled run, an apply-settings run) calls this first: when the
        mark is pending for THIS code's version, Invoke-SIUpdaterPostRollDbInit runs again (the same gate, busy check, image
        and read-back); it clears the mark only when the job's own result row for this run reads back. A mark of another
        version is left alone (that version's own post-roll run writes it). After a run that FAILED, the next try waits
        -RetryFailedMinutes (a failing job is not started every 15 minutes); a skip (gate / busy / image) is tried at once.
        Never a rollback; each try that does not complete raises si-upd-0814 again. Never throws. -Invoke: test seam for the
        run. Returns the run's result, or $null when nothing was pending.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, $Store, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$SubscriptionId,
          [hashtable]$Env = @{}, [scriptblock]$Now = { [datetime]::UtcNow }, [int]$RetryFailedMinutes = 60, [hashtable]$Seams = @{})
    try {
        if (-not $Store -or -not $Store.Invoke) { return $null }
        $file = [IO.Path]::Combine($SIRoot, 'setup', '_shared', 'SI-DbInitJob.ps1')
        if (-not (Test-Path -LiteralPath $file)) { return $null }
        . $file
        $m = Get-SIUpdaterPostRollDbInitMark -Store $Store
        if (-not $m -or [string]$m.state -ne 'pending') { return $null }
        $ver = Get-SIUpdaterReleaseVersion -SIRoot $SIRoot
        # fix request 922d624b (d): a mark of an IMAGE-ONLY version of the release this code is (<ver>.<n>: the same code, only
        # Microsoft's image moved) is closed -- the database setup of this code is the same one; it is never started for it, and
        # never tried for ever (each try raised si-upd-0814 again)
        if ($ver -and $ver -match '^\d+\.\d+\.\d+$' -and "$($m.version)" -match ('^' + [regex]::Escape($ver) + '\.\d{1,9}$')) {
            $nowC = ([datetime](& $Now)).ToUniversalTime()
            $null = Save-SIUpdaterPostRollDbInitMark -Store $Store -State done -Version ([string]$m.version) -Why 'skipped: image-only (code-identical)' -Tries ([int]$m.tries) -NowUtc $nowC
            Write-UpdLog ('the post-roll database setup pending for {0} is closed: an image-only version of SecurityInsight {1} (the same code) -- not started' -f [string]$m.version, $ver)
            return [pscustomobject]@{ Ok = $true; Action = 'skipped'; Reason = 'image-only (code-identical)'; Image = '' }
        }
        if (-not $ver -or [string]$m.version -ne $ver) { return $null }
        $last = [datetime]::MinValue
        if ($m.PSObject.Properties['lastTry']) { $raw = $m.lastTry; if ($raw -is [datetime]) { $last = $raw.ToUniversalTime() } else { $null = [datetime]::TryParse("$raw", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$last) } }
        $nowUtc = ([datetime](& $Now)).ToUniversalTime()
        if ("$($m.why)" -match '^failed:' -and ($nowUtc - $last).TotalMinutes -lt $RetryFailedMinutes) {
            Write-UpdLog ('the post-roll database setup of SecurityInsight {0} is still pending (its last run failed at {1:yyyy-MM-dd HH:mm}Z) -- tried again {2} minutes after it' -f $ver, $last, $RetryFailedMinutes)
            return $null
        }
        Write-UpdLog ('the post-roll database setup of SecurityInsight {0} is pending ({1}) -- run now, by this updater run' -f $ver, ([string]$m.why -replace '^(failed|skipped): ', ''))
        $a = @{ SIRoot = $SIRoot; Store = $Store; ResourceGroup = $ResourceGroup; SubscriptionId = $SubscriptionId; Env = $Env; Now = $Now; Tries = ([int]$m.tries) }
        foreach ($k in @($Seams.Keys)) { $a[$k] = $Seams[$k] }
        Invoke-SIUpdaterPostRollDbInit @a
    } catch { Write-UpdLog ('WARNING: the pending post-roll database setup could not be checked ({0}) -- the next updater run tries again' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterPostRollDbInit {
    <#
        THE MARK (coordinator 2026-12-13): every outcome is recorded in cfg.UpdaterWakeState 'DbJobPostRoll' (the updater's own
        table: the engine may not write it; while pending for the installed release the heartbeat carries si-upd-0814) -- 'done' after a run
        that read back (or nothing to do: no job / membership not there yet), else 'pending' for this version with why; a
        pending mark is run again by the updater's next run of any kind (Invoke-SIUpdaterPostRollDbInitPending), not the next
        update.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, $Store, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$SubscriptionId,
          [hashtable]$Env = @{}, [scriptblock]$Arm, [scriptblock]$Lists, [scriptblock]$Graph, [scriptblock]$GraphRoles,
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [scriptblock]$Now = { [datetime]::UtcNow }, [int]$TimeoutSeconds = 1500,
          [string]$Image = '', [AllowNull()]$RegistryServer = $null, [string]$Tag = '', [scriptblock]$Digest,
          [scriptblock]$Gate, [scriptblock]$ExitGate, [int[]]$SettleWaits = @(300, 600, 900), [int]$LateResultSeconds = 300, [int]$Tries = 0)
    $a = @{}; foreach ($k in $PSBoundParameters.Keys) { if ($k -ne 'Tries') { $a[$k] = $PSBoundParameters[$k] } }
    $r = Invoke-SIUpdaterPostRollDbInitOnce @a
    # a pending mark that could not be written is raised in the run report (si-upd-0814), not only a log line: without the
    # mark the updater's next run does not know the setup is still to do (data-quality review of 3.1.92)
    $markLost = { param($why)
        $t = 'the post-roll database setup is still to do, but its pending mark could not be written ({0}) -- the updater''s next run may not try it again; the next update runs it' -f $why
        Write-UpdLog ('WARNING: {0}: {1}' -f $script:SIUpdaterPostRollDbInit.Code, $t)
        if (Get-Command -Name Add-SIUpdaterFailureIf -ErrorAction SilentlyContinue) { Add-SIUpdaterFailureIf 'post-roll' $t $script:SIUpdaterPostRollDbInit.Code } }
    $pendingOutcome = ($r -and [string]$r.Action -notin 'ok', 'skipped', 'waiting')
    try {
        $dbf = [IO.Path]::Combine($SIRoot, 'setup', '_shared', 'SI-DbInitJob.ps1')
        if ((Test-Path -LiteralPath $dbf) -and -not (Get-Command -Name Get-SIDbInitRecordSql -ErrorAction SilentlyContinue)) { . $dbf }
        if ($Store -and $Store.Invoke -and $r -and (Get-Command -Name Get-SIDbInitRecordSql -ErrorAction SilentlyContinue)) {
            $ver = Get-SIUpdaterReleaseVersion -SIRoot $SIRoot
            $nowUtc = ([datetime](& $Now)).ToUniversalTime()
            if ([string]$r.Action -in 'ok', 'skipped', 'waiting') {
                $prev = Get-SIUpdaterPostRollDbInitMark -Store $Store
                if (-not $prev -or [string]$prev.state -ne 'done' -or [string]$prev.version -ne $ver) { $null = Save-SIUpdaterPostRollDbInitMark -Store $Store -State done -Version $ver -Why ([string]$r.Action) -Tries ($Tries + 1) -NowUtc $nowUtc }
                if ($Tries -gt 0 -and [string]$r.Action -eq 'ok') { Write-UpdLog ('the post-roll database setup of SecurityInsight {0} ran and read back (after {1} earlier try/tries) -- no longer pending' -f $ver, $Tries) }
            } else {
                $kind = if ([string]$r.Action -in 'failed', 'not-ready') { 'failed' } else { 'skipped' }
                $saved = Save-SIUpdaterPostRollDbInitMark -Store $Store -State pending -Version $ver -Why ('{0}: {1}' -f $kind, [string]$r.Action) -Tries ($Tries + 1) -NowUtc $nowUtc
                if (-not $saved) { $pendingOutcome = $false; & $markLost 'cfg.UpdaterWakeState could not be written' }
                Write-UpdLog ('the post-roll database setup of SecurityInsight {0} stays pending ({1}) -- the updater''s next run tries it again' -f $ver, [string]$r.Action)
            }
        }
    } catch {
        Write-UpdLog ('WARNING: the post-roll database setup''s mark could not be kept ({0})' -f $_.Exception.Message)
        if ($pendingOutcome) { & $markLost $_.Exception.Message }
    }
    $r
}

function Invoke-SIUpdaterPostRollDbInitOnce {
    <#
        3.1.92 (found by a read-only check at the internal install: the support read's SQL of 3.1.90 landed one release late).
        On a version change the RUNNING (old) updater runs the database setup job before the roll -- on the engine jobs' image
        of that moment (the old one) and with the settings its own (old) code hands the job. So THE POST-ROLL RUN (the
        release's own updater image, #1262) starts caj-si-dbinit ONCE MORE, on every post-roll run (no version compare):
          * on the release's engine image: the one the engine jobs run now, read back, all of them on this release and on one
            digest the registry names (Get-SIUpdaterReleaseOrchestratorImage); anything else = not started (a warning,
            si-upd-0814, with both values) -- never another image;
          * with the settings THIS code hands it (the same Invoke-SIUpdaterDbJob the update runs: the principals, the switches,
            the support read identity, least privilege, the sign-in store drop) -- so a grant or DENY new in the release lands
            in the SAME update; with the signed grant procedure off, the engine's grants (its role, its read right on the
            database's own load), the web / MCP grants and asset tagging's come through this run too (the job's own batches);
          * under the install's lock (the run gate: never beside a pipeline run) -- a WAIT is a warning, never a run beside it;
          * never a second run beside one: a running execution of the job is waited for (-TimeoutSeconds), still running =
            not started (a warning);
          * read back: the run counts only with its own result row (Invoke-SIUpdaterDbJob). A run that did not complete is a
            LOUD warning (the run report, step post-roll, si-upd-0814) -- never a silent pass, never a rollback of the release
            (it is installed; the job is tried again at the updater's next run -- the pending mark).
        The job is idempotent (every batch reads first and changes only what differs). Never throws.
        Seams (tests): -Arm, -Lists, -Graph, -GraphRoles, -Sleep, -Now, -Env, -Image (the pinned image), -RegistryServer, -TagsOf,
        -Digest, -Gate { param($Holder) } -> the gate's answer, -ExitGate { param($Holder) }, -SettleWaits, -LateResultSeconds.
        Returns @{ Ok; Action = skipped | no-image | waits | busy | ok | waiting | not-ready | failed; Reason; Image; Started (an
        execution of the job was started) }.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, $Store, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$SubscriptionId,
          [hashtable]$Env = @{}, [scriptblock]$Arm, [scriptblock]$Lists, [scriptblock]$Graph, [scriptblock]$GraphRoles,
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [scriptblock]$Now = { [datetime]::UtcNow }, [int]$TimeoutSeconds = 1500,
          [string]$Image = '', [AllowNull()]$RegistryServer = $null, [scriptblock]$Digest, [scriptblock]$TagsOf,
          [scriptblock]$Gate, [scriptblock]$ExitGate, [int[]]$SettleWaits = @(300, 600, 900), [int]$LateResultSeconds = 300,
          # #1775: 'support-level' = the same run for a support level change (None / back): its words say so, and a run that
          # does not complete is a warning only (never si-upd-0814 -- the support level try mark retries it)
          [ValidateSet('post-roll', 'support-level')][string]$Purpose = 'post-roll',
          # 3.1.124: SI_DBINIT_SUPPORT for this run -- only a 'support-level' run has it, so what fails there never holds an update
          [string]$SupportSetup = '')
    $c = $script:SIUpdaterPostRollDbInit
    $dj = $null
    $res = { param($ok, $a, $why, $img = '') [pscustomobject]@{ Ok = [bool]$ok; Action = $a; Reason = [string]$why; Image = [string]$img; Started = [bool]($dj -and $dj.Started) } }
    $loud = { param($why)
        if ($Purpose -eq 'support-level') { Write-UpdLog ('WARNING: support level: ' + ($why -replace 'in the post-roll run', 'for the support level change')); return }
        $l = 'WARNING: {0}: {1}' -f $c.Code, $why
        Write-UpdLog $l
        if (Get-Command -Name Add-SIUpdaterFailureIf -ErrorAction SilentlyContinue) { Add-SIUpdaterFailureIf 'post-roll' $why $c.Code } }
    if (-not $Store -or -not $Store.Invoke) { return (& $res $true 'skipped' 'no Pro database on this install') }
    $holder = ''; $gateHeld = $false; $beatSet = $false
    try {
        $file = [IO.Path]::Combine($SIRoot, 'setup', '_shared', 'SI-DbInitJob.ps1')
        if (-not (Test-Path -LiteralPath $file)) { return (& $res $true 'skipped' 'this release carries no database setup job') }
        . $file
        $n = Get-SIDbInitNames
        $ver = Get-SIUpdaterReleaseVersion -SIRoot $SIRoot
        $what = if ($ver) { "SecurityInsight $ver" } else { 'this release' }
        if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, $Body) Invoke-SIUpdaterArm -Method $Method -Path $Path -Body $Body -AllowNotFound:($Method -eq 'GET') } }
        # ---- 1. the release's own image, by its registry digest ----
        $img = "$Image".Trim()
        if (-not $img) {
            if ($null -eq $RegistryServer) {
                $RegistryServer = ''
                $acr = [string]$(if (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue) { Get-SIInstallTopology -Key acr })   # DATA-SI3-043: the install record
                if ("$acr".Trim() -and (Get-Command -Name Get-SIUpdaterRegistry -ErrorAction SilentlyContinue)) { try { $RegistryServer = [string](Get-SIUpdaterRegistry -AcrName $acr.Trim() -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup).loginServer } catch { $RegistryServer = '' } }
            }
            # the image the engine jobs RUN, read back, when they all run THIS release (Get-SIUpdaterReleaseOrchestratorImage)
            $ra = @{ RegistryServer = [string]$RegistryServer; Version = $ver; ResourceGroup = $ResourceGroup; SubscriptionId = $SubscriptionId }
            if ($Digest) { $ra.Digest = $Digest }; if ($TagsOf) { $ra.TagsOf = $TagsOf }
            $ri = $null
            if ($Lists) { try { $ra.Jobs = @(& $Lists 'jobs' | ForEach-Object { $_ }) } catch { $ri = [pscustomobject]@{ Ok = $false; Image = ''; Why = ('the engine jobs could not be read ({0})' -f (("$($_.Exception.Message)") -split "`n")[0]) } } }
            if (-not $ri) { $ri = Get-SIUpdaterReleaseOrchestratorImage @ra }
            if (-not $ri.Ok) { $why = 'the database setup job {0} was not started in the post-roll run: {1} -- it is never started on another image; it is tried again at the updater''s next run' -f $n.Job, $ri.Why; & $loud $why; return (& $res $false 'no-image' $why) }
            $img = $ri.Image
        }
        if ($img -notmatch '@sha256:[0-9a-f]{64}$') { $why = 'the database setup job {0} was not started in the post-roll run: the image {1} is not pinned by its digest' -f $n.Job, $img; & $loud $why; return (& $res $false 'no-image' $why) }
        # ---- 2. the install's lock: never beside a pipeline run ----
        $holder = if (Get-Command -Name Get-SIUpdaterRunGateHolder -ErrorAction SilentlyContinue) { Get-SIUpdaterRunGateHolder -Env $Env } else { 'caj-si-updater:post-roll' }
        $g = if ($Gate) { & $Gate $holder }
             elseif (Get-Command -Name Invoke-SIUpdaterRunGate -ErrorAction SilentlyContinue) { Invoke-SIUpdaterRunGate -Store $Store -Holder $holder -What 'an update of SecurityInsight: the database setup job' -Sleep $Sleep }
             else { [pscustomobject]@{ Go = $true; LockTaken = $false; Reason = 'no run gate in this image' } }
        if (-not $g -or -not $g.Go) {
            $why = 'the database setup job {0} was not started in the post-roll run ({1}) -- it never runs beside a pipeline run; it is tried again at the updater''s next run' -f $n.Job, $(if ($g) { [string]$g.Reason } else { 'the run gate gave no answer' })
            & $loud $why; return (& $res $false 'waits' $why $img)
        }
        $gateHeld = [bool]$g.LockTaken
        # the lock is beaten while the job runs (a lock 15 minutes old is taken by the pipeline runner): -Sleep beats it
        if ($gateHeld -and -not $Gate -and (Get-Command -Name Register-SIUpdaterLockBeat -ErrorAction SilentlyContinue)) { Register-SIUpdaterLockBeat -Store $Store -Holder $holder -Real; $beatSet = $true }
        # ---- 3. never a second run beside one ----
        $jobId = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs/{2}' -f $SubscriptionId, $ResourceGroup, $n.Job
        $running = ''
        # executions that cannot be read = BUSY (data-quality review of 3.1.92): a run may be going that this run cannot see --
        # nothing is started, the mark stays pending, warned (si-upd-0814)
        $runsErr = ''
        try { $running = Get-SIUpdaterDbInitRunning -Arm $Arm -JobId $jobId -LimitSeconds $TimeoutSeconds -NowUtc ([datetime](& $Now)) } catch { $running = ''; $runsErr = [string]$_.Exception.Message; if (-not $runsErr) { $runsErr = 'no answer' } }
        if ($runsErr) {
            $why = 'the database setup job {0} was not started in the post-roll run: the database setup job''s runs could not be read ({1}) -- a second run is never started beside one; it is tried again at the updater''s next run' -f $n.Job, $runsErr
            & $loud $why; return (& $res $false 'busy' $why $img)
        }
        if ($running) {
            Write-UpdLog ('the database setup job {0}: execution {1} runs now -- waited for (up to {2} s); a second run is never started beside it' -f $n.Job, $running, $TimeoutSeconds)
            $w = Wait-SIDbInitExecution -Arm $Arm -JobId $jobId -Execution $running -TimeoutSeconds $TimeoutSeconds -Sleep $Sleep
            if ($w.Status -notin 'Succeeded', 'Failed', 'Stopped', 'Degraded') {
                $why = 'the database setup job {0} was not started in the post-roll run: execution {1} still runs after {2} s -- a second run is never started beside it; it is tried again at the updater''s next run' -f $n.Job, $running, $w.Seconds
                & $loud $why; return (& $res $false 'busy' $why $img)
            }
        }
        # (the job is written whole, its image with it: only while the shared image update is kept away)
        if ((Get-Command -Name Test-SIUpdaterMayWriteImages -ErrorAction SilentlyContinue) -and -not (Test-SIUpdaterMayWriteImages -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -What 'the database setup job')) {
            $why = 'the database setup job {0} was not started in the post-roll run: the mark that keeps the security image update away could not be written -- it is tried again at the updater''s next run' -f $n.Job
            & $loud $why; return (& $res $false 'busy' $why $img)
        }
        # ---- 4. the run, in THIS code, on the release's image, read back ----
        Write-UpdLog ('post-roll run: the database setup job {0} runs once more in {1}''s own code, on its image {2}' -f $n.Job, $what, $img)
        $a = @{ SIRoot = $SIRoot; Store = $Store; ResourceGroup = $ResourceGroup; SubscriptionId = $SubscriptionId; Arm = $Arm; Sleep = $Sleep; Now = $Now
                TimeoutSeconds = $TimeoutSeconds; Env = $Env; Image = $img; SettleWaits = $SettleWaits; LateResultSeconds = $LateResultSeconds }
        foreach ($k in 'Lists', 'Graph', 'GraphRoles') { $v = Get-Variable -Name $k -ValueOnly; if ($v) { $a[$k] = $v } }
        if ($Purpose -eq 'support-level' -and $SupportSetup) { $a.SupportSetup = $SupportSetup }
        $dj = Invoke-SIUpdaterDbJob @a
        switch ([string]$dj.Action) {
            'ok' { Write-UpdLog ('post-roll run: the database setup job {0} ran in {1}''s own code and read back ({2})' -f $n.Job, $what, $dj.Reason); return (& $res $true 'ok' $dj.Reason $img) }
            'skipped' { return (& $res $true 'skipped' $dj.Reason $img) }
            # the membership is not there yet: the heartbeat's setup step db-job asks for it (said by the job step itself)
            'waiting' { return (& $res $true 'waiting' $dj.Reason $img) }
        }
        $why = 'the database setup job {0} did not complete in the post-roll run of {1} ({2}) -- the release stays installed; the job is tried again at the updater''s next run' -f $n.Job, $what, ([string]$dj.Reason -replace '^WARNING: ', '')
        & $loud $why
        & $res $false $(if ([string]$dj.Action -eq 'failed') { 'failed' } else { 'not-ready' }) $why $img
    } catch {
        $why = 'the database setup job could not be run in the post-roll run ({0}) -- it is tried again at the updater''s next run' -f $_.Exception.Message
        & $loud $why
        & $res $false 'failed' $why
    } finally {
        if ($gateHeld -and $holder) {
            if ($ExitGate) { $null = & $ExitGate $holder }
            elseif (Get-Command -Name Exit-SIUpdaterRunGate -ErrorAction SilentlyContinue) { $null = Exit-SIUpdaterRunGate -Store $Store -Holder $holder }
            # only the install lock's beat is let go: the run's own sign of life (its 'updater' row) stays
            if ($beatSet) { $global:SI_UpdaterLockBeat = $null }
        }
    }
}

function Get-SIUpdaterSupportStandingInput {
    <#
        #1151 (1) SEC-01, step 1 (setup\_shared\SI-SupportStandingUpdate.ps1): the Support app the updater names to its run of
        the database setup job -- the one recorded on the install, never after a deliberate rollback. Returns @{ ClientId
        ('' = none); Why }. Never throws: anything unreadable = none (the job then changes nothing of the Support app).
        The file is dot-sourced into THIS function's scope; the step-3 call loads it again in its own (pure functions only).
    #>
    param([Parameter(Mandatory)][string]$SIRoot, $Store)
    try {
        $lib = [IO.Path]::Combine($SIRoot, 'setup', '_shared', 'SI-SupportStandingUpdate.ps1')
        if (-not $Store -or -not $Store.Invoke -or -not (Test-Path -LiteralPath $lib)) { return [pscustomobject]@{ ClientId = ''; Why = '' } }
        . $lib
        $row = @(& $Store.Invoke (Get-SISupportStandingInputSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        $get = { param($k) if ($null -eq $row) { '' } elseif ($row -is [System.Collections.IDictionary]) { [string]$row[$k] } elseif ($row -is [System.Data.DataRow]) { $x = $row[$k]; if ($x -is [System.DBNull]) { '' } else { [string]$x } } elseif ($row.PSObject.Properties[$k]) { [string]$row.$k } else { '' } }
        Get-SISupportStandingOffInput -SupportApp (& $get 'SupportApp') -Cutover (& $get 'Cutover')
    } catch { [pscustomobject]@{ ClientId = ''; Why = ('support standing access: not checked ({0}) -- checked again at the next update' -f $_.Exception.Message) } }
}

function Get-SIUpdaterSupportLevelReadSql {
    <# PURE. READ ONLY, one row on the Pro database (#1775): the portal's level (the marker), the job's support level row, the
       TRUSTED Support app id, whether its user / the support read's user is in this database now, whether the support
       grant procedures are signed, and Consent ('1' / '0' = the customer's consent is / is not there, '' = no table for it).
       A customer's withdrawal of support access stays until the customer grants again: Level is then none. @AnswerApp: the Support
       app id Invardia named in THIS run's answer ('' = none). Security review 3.1.113 B1: the client id the database setup job
       acts on is ONLY that answer's, else cfg.SupportConsent.AppId (written by the updater from Invardia's answer or by the
       install's admin, guarded by its trigger), else cfg.SupportQueryInstall.SupportAppId (Invardia's answer kept by the
       updater; the engine is denied every write) -- NEVER cfg.InstallState 'SupportApp'. #>
@'
SET NOCOUNT ON;
DECLARE @app uniqueidentifier = TRY_CONVERT(uniqueidentifier, NULLIF(LTRIM(RTRIM(@AnswerApp)), N''));
IF @app IS NULL AND OBJECT_ID(N'cfg.SupportConsent') IS NOT NULL SELECT @app = AppId FROM cfg.SupportConsent WHERE Id = 1;
-- the third source (B1, coordinator 2026-12-23): the Support app Invardia named, kept by the updater only (the engine is denied
-- every write) -- at level None the consent row is gone and an answer may carry no appId, yet the Support app's user must go
IF @app IS NULL AND OBJECT_ID(N'cfg.SupportQueryInstall') IS NOT NULL SELECT @app = TRY_CONVERT(uniqueidentifier, NULLIF(LTRIM(RTRIM(SupportAppId)), N'')) FROM cfg.SupportQueryInstall WHERE Id = 1;
DECLARE @wk nvarchar(16) = N'', @cs nvarchar(1) = N'';
IF OBJECT_ID(N'cfg.SupportWithdrawal') IS NOT NULL SELECT TOP (1) @wk = Kind FROM cfg.SupportWithdrawal ORDER BY Id DESC;
IF OBJECT_ID(N'cfg.SupportConsent') IS NOT NULL SELECT @cs = CASE WHEN EXISTS (SELECT 1 FROM cfg.SupportConsent WHERE Id = 1) THEN N'1' ELSE N'0' END;
IF OBJECT_ID(N'cfg.InstallState') IS NULL SELECT N'' AS Level, N'' AS TrustedApp, N'' AS Record, N'' AS AppUser, 0 AS ReadUser, N'' AS GrantSigned, N'' AS Consent;
ELSE SELECT
    CASE WHEN @wk = N'withdrawn' THEN N'none' ELSE ISNULL((SELECT CASE WHEN ISJSON(Value) = 1 THEN LEFT(JSON_VALUE(Value, N'$.level'), 16) END FROM cfg.InstallState WHERE Name = N'SupportConsentPortal'), N'') END AS Level,
    @cs AS Consent,
    ISNULL(CONVERT(nvarchar(36), @app), N'') AS TrustedApp,
    ISNULL((SELECT Value FROM cfg.InstallState WHERE Name = N'DbJobSupportLevel'), N'') AS Record,
    CASE WHEN @app IS NOT NULL AND EXISTS (SELECT 1 FROM sys.database_principals WHERE sid = CAST(@app AS varbinary(16))) THEN N'1'
         WHEN ISNULL(HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'VIEW DEFINITION'), 0) = 0 THEN N'' ELSE N'0' END AS AppUser,   -- '' = this identity may not see users
    CASE WHEN DATABASE_PRINCIPAL_ID(N'id-si-support-read') IS NOT NULL THEN 1 ELSE 0 END AS ReadUser,
    -- '1' / '0' = the support grant procedures are / are not there and signed; '' = this identity may not see it
    CASE WHEN ISNULL(HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'VIEW DEFINITION'), 0) = 0 THEN N''
         WHEN EXISTS (SELECT 1 FROM sys.crypt_properties WHERE class = 1 AND major_id = OBJECT_ID(N'cfg.SupportGrantOpen')) THEN N'1' ELSE N'0' END AS GrantSigned;
'@
}

function Get-SIUpdaterSupportLevelOpen {
    <# PURE. The sessions of support that the job's row (DbJobSupportLevel) says are still open after the removal, in words; '' = none, or a row of
       an older job, which has no such field. #>
    param($Record)
    if (-not $Record) { return '' }
    $g = { param($k) if ($Record.PSObject.Properties[$k]) { [string]$Record.$k } else { '' } }
    $all = @(foreach ($p in @((& $g 'left') -split ';' | Where-Object { $_ -match ':' })) { $i = $p.LastIndexOf(':'); [pscustomobject]@{ Of = 'the Support app in {0}' -f $p.Substring(0, $i); N = $p.Substring($i + 1) } })
    if (& $g 'readLeft') { $all += [pscustomobject]@{ Of = 'the support read'; N = (& $g 'readLeft') } }
    (@($all | Where-Object { $_.N -ne '0' } | ForEach-Object { if ($_.N -match '^[0-9]+$') { '{0} session(s) of {1} still open' -f $_.N, $_.Of } else { 'whether a session of {0} is still open is not known' -f $_.Of } }) -join '; ')
}

function Get-SIUpdaterSupportLevelLine {
    <#
        PURE. What the customer's change log says about the job's row (-Record). -Ran: this run started the job and it did its work. -Told: what the
        newest line about it said is open ('' = nothing; $null = it could not be read, then only a run that did the work writes). Returns @{ Text; Open },
        or $null: nothing new to say. What is still open is said once for as long as it is the same, and that it is gone is said once.
    #>
    param($Record, [bool]$Ran, [AllowNull()]$Told)
    if (-not $Record) { return $null }
    $level = [string]$Record.level; $state = [string]$Record.state
    $line = { param($t, $o) [pscustomobject]@{ Text = $t; Open = $o } }
    $has = { param($k) [bool]($Record.PSObject.Properties[$k] -and [string]$Record.$k) }
    if ($level -eq 'none') {
        $open = Get-SIUpdaterSupportLevelOpen -Record $Record
        if ($open) {
            if (($null -eq $Told -and -not $Ran) -or [string]$Told -in $open, (ConvertTo-SIAuditText -Text $open -Max 2000)) { return $null }   # (as the change log keeps it)
            return (& $line ('support level None: {0}, but not everything is ended: {1}. The next runs try again' -f $(if ($state -in 'removed', 'absent') { 'the database users of Invardia support are gone from every SecurityInsight database' } else { 'a database user of Invardia support is still there' }), $open) $open)
        }
        # gone = counted: the row has the count of what was said to be open. Without it nothing is said
        if ([string]$Told -and (($Told -match 'the support read' -and -not (& $has 'readLeft')) -or ($Told -match 'the Support app' -and -not (& $has 'left')) -or -not ((& $has 'readLeft') -or (& $has 'left')))) { return $null }
        if ([string]$Told -and $state -in 'removed', 'absent') { return (& $line 'support level None: the sessions of Invardia support that were still open are gone; none is left, counted in every SecurityInsight database' '') }
        if ($Ran -and $state -eq 'removed') { return (& $line 'support level None: the Invardia Support app''s read-only user and the support read''s user removed from every SecurityInsight database, read back' '') }
        return $null
    }
    if ($Ran -and $state -eq 'restored') { return (& $line 'support level no longer None: the Invardia Support app''s read-only user made again where None removed it, read back' '') }
    if ($Ran -and $state -eq 'removed') { return (& $line ('support level {0}: {1}' -f $level, $state) '') }
    $null
}

function Write-SIUpdaterSupportLevelAudit {
    <# The line of Get-SIUpdaterSupportLevelLine in the change log (cfg.AuditEvent), from the job's row, every run: also what a run of the job behind an
       update did is said. Never throws. Returns the text written, or ''. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [bool]$Ran = $false)
    try {
        $first = { param($q) [string](@(& $Invoke $q @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { $_['Value'] } else { $_.Value } }) | Select-Object -First 1) }
        $v = & $first "IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'DbJobSupportLevel';"
        if (-not $v) { return '' }
        $rec = $v | ConvertFrom-Json
        $told = $null
        try { $told = & $first "IF OBJECT_ID(N'cfg.AuditEvent') IS NOT NULL SELECT ISNULL((SELECT TOP (1) CASE WHEN ISJSON(AfterJson) = 1 THEN JSON_VALUE(AfterJson, N'$.open') END FROM cfg.AuditEvent WHERE Action = N'support.consent.applied' AND AfterJson LIKE N'%""app"":%' ORDER BY TsUtc DESC, Id DESC), N'') AS Value;" } catch { $told = $null }
        $l = Get-SIUpdaterSupportLevelLine -Record $rec -Ran $Ran -Told $told
        if (-not $l) { return '' }
        $after = [ordered]@{ level = [string]$rec.level; state = [string]$rec.state; app = [string]$rec.app; read = $(if ($rec.PSObject.Properties['read']) { [string]$rec.read } else { '' }) }
        if ($l.Open) { $after.open = $l.Open }
        $null = Write-SIAuditEvent -Invoke $Invoke -Action 'support.consent.applied' -Actor 'caj-si-updater' -ActorSource 'job' -Target '/cfg/SupportConsent' -Reason 'the level set in the Invardia portal' -OutcomeText $l.Text -After $after
        $l.Text
    } catch { Write-UpdLog ('support level: the audit row could not be written ({0})' -f $_.Exception.Message); '' }
}

function Get-SIUpdaterSupportLevelDecision {
    <#
        PURE (#1775, framework SUPPORT-ACCESS-1). The value the updater hands the database setup job (SI_DBINIT_SUPPORT_LEVEL),
        from one row of Get-SIUpdaterSupportLevelReadSql. Returns @{ Value ('' = no level to hand on); Support ('' = nothing;
        '<client id>|<user>' = SI_DBINIT_SUPPORT); Why; Slow (both users are gone and no session is counted,
        only one that is not known: once a day is enough after three tries) }.
          None      'none|<Support app client id or ->' while a user is still there, or the job's row is not a complete
                    removal for None (absent / removed), or says that a session of support is still open
          read / troubleshoot / setup
                    'restore|<client id or ->|<user or ->' while the job's row says None removed something (or a restore
                    failed) -- the support read's user comes back in the same run
          the customer allows support, but the way in was never made (an install set up without the Support app, 3.1.124):
                    read = 'restore|<client id>|-' (the read-only user only); troubleshoot / setup, no user or procedures that
                    are not signed = Support (user, record, procedures signed, as setup makes them). Only with a TRUSTED app id.
          troubleshoot / setup recorded, but the customer's consent is no longer there: nothing is made, nothing taken away
          no level  nothing (Invardia not read yet: the last level stays)
    #>
    param($Row)
    $g = { param($k) if ($null -eq $Row) { '' } elseif ($Row -is [System.Collections.IDictionary]) { [string]$Row[$k] } elseif ($Row -is [System.Data.DataRow]) { $x = $Row[$k]; if ($x -is [System.DBNull]) { '' } else { [string]$x } } elseif ($Row.PSObject.Properties[$k]) { [string]$Row.$k } else { '' } }
    $out = { param($v, $w, $s = '', $slow = $false) [pscustomobject]@{ Value = $v; Support = $s; Why = $w; Slow = [bool]$slow } }
    $level = (& $g 'Level').Trim().ToLowerInvariant()
    # security review 3.1.113 B1: the TRUSTED app id only (Invardia's answer of this run, else cfg.SupportConsent.AppId) -- a row
    # the engine could write ('SupportApp') never names the principal the database setup job (dbo) removes or adds
    $gd = [guid]::Empty; $app = if ([guid]::TryParse((& $g 'TrustedApp').Trim(), [ref]$gd) -and $gd -ne [guid]::Empty) { $gd.ToString() } else { '' }
    $rec = $null; try { if ((& $g 'Record').Trim()) { $rec = (& $g 'Record') | ConvertFrom-Json -ErrorAction Stop } } catch { $rec = $null }
    $rl = if ($rec -and $rec.PSObject.Properties['level']) { [string]$rec.level } else { '' }
    $rs = if ($rec -and $rec.PSObject.Properties['state']) { [string]$rec.state } else { '' }
    $ru = if ($rec -and $rec.PSObject.Properties['user']) { [string]$rec.user } else { '' }
    $appUser = (& $g 'AppUser') -eq '1'; $noUser = (& $g 'AppUser') -eq '0'; $readUser = (& $g 'ReadUser') -eq '1'
    if ($level -eq 'none') {
        if ($appUser -or $readUser) { return (& $out ('none|{0}' -f $(if ($app) { $app } else { '-' })) ('the level is None and {0} is still in the Pro database' -f $(if ($appUser -and $readUser) { 'the Support app''s and the support read''s user' } elseif ($appUser) { 'the Support app''s user' } else { 'the support read''s user' }))) }
        if ($rl -ne 'none' -or $rs -notin 'removed', 'absent') { return (& $out ('none|{0}' -f $(if ($app) { $app } else { '-' })) 'the level is None and the job has not yet removed them from every database') }
        $open = Get-SIUpdaterSupportLevelOpen -Record $rec
        if ($open) { return (& $out ('none|{0}' -f $(if ($app) { $app } else { '-' })) ('the level is None and both users are removed, but not everything is ended: {0}' -f $open) '' ($open -notmatch '(^|; )[0-9]+ session\(s\) of ')) }
        return (& $out '' 'the level is None; both users are removed, read back')
    }
    if ($level -in 'troubleshoot', 'setup' -and (& $g 'Consent') -eq '0') {
        return (& $out '' ('the level {0} is recorded, but the customer''s consent is no longer there -- nothing is made and nothing is taken away' -f $level))
    }
    if ($level -in 'read', 'troubleshoot', 'setup') {
        if ($rl -eq 'none' -or ($rl -eq 'restore' -and $rs -eq 'failed')) {
            $u = if ($ru -match '^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,127}$') { $ru } else { '-' }
            return (& $out ('restore|{0}|{1}' -f $(if ($app) { $app } else { '-' }), $u) ('the level is {0} again: what None removed is made again' -f $level))
        }
        if ($app -and $level -eq 'read' -and $noUser) { return (& $out ('restore|{0}|-' -f $app) 'the level is read and the Support app has no user in the Pro database yet') }
        if ($app -and $level -ne 'read' -and ($noUser -or (& $g 'GrantSigned') -eq '0')) {
            return (& $out '' ('the level is {0} and {1}' -f $level, $(if ($noUser) { 'the Support app has no user in the Pro database yet' } else { 'the support grant procedures are not signed yet' })) ('{0}|invardia-support-app' -f $app))
        }
    }
    & $out '' ''
}

function Get-SIUpdaterSupportLevelInput {
    <# #1775: Get-SIUpdaterSupportLevelDecision over one read of the Pro database. Never throws (anything unreadable = nothing). #>
    param($Store, [AllowEmptyString()][string]$AnswerAppId = $(if ($global:SI_UpdaterInvardiaSupportAppId) { [string]$global:SI_UpdaterInvardiaSupportAppId } else { '' }))
    try {
        if (-not $Store -or -not $Store.Invoke) { return [pscustomobject]@{ Value = ''; Support = ''; Why = '' } }
        $row = @(& $Store.Invoke (Get-SIUpdaterSupportLevelReadSql) @{ AnswerApp = "$AnswerAppId".Trim() } 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        Get-SIUpdaterSupportLevelDecision -Row $row
    } catch { [pscustomobject]@{ Value = ''; Support = ''; Why = ('support level: not read ({0}) -- read again at the next run' -f (($_.Exception.Message -split "`n")[0])) } }
}

function Invoke-SIUpdaterSupportLevelDbInit {
    <#
        #1775 (framework SUPPORT-ACCESS-1): the support level CHANGED to or from None between updates -- the updater's next FULL run
        (review 3.1.113 A2: never the 15-minute image check, which returns before the support consent step; so it acts at the next
        full updater run, not within 15 minutes) starts the database setup job ONCE, right after it applied the portal's level,
        through the same gate, busy check, pinned image and read-back as the post-roll run (Invoke-SIUpdaterPostRollDbInitOnce;
        never beside a pipeline run, never beside a run of the job). Nothing to do = no ARM call. A try that did not finish the
        job's work waits -RetryMinutes before the next, a day after three (cfg.UpdaterWakeState 'DbJobSupportLevelTry', the updater's own row).
        Never throws, never holds anything. -Invoke: the run (test seam). Returns the run's result, or $null.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, $Store, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$SubscriptionId,
          [hashtable]$Env = @{}, [scriptblock]$Now = { [datetime]::UtcNow }, [int]$RetryMinutes = 60, [scriptblock]$Invoke, [hashtable]$Seams = @{})
    try {
        if (-not $Store -or -not $Store.Invoke) { return $null }
        $d = Get-SIUpdaterSupportLevelInput -Store $Store
        $key = if ($d.Value) { [string]$d.Value } elseif ([string]$d.Support) { 'support|' + [string]$d.Support } else { '' }
        if (-not $key) { return $null }
        $mk = 'DbJobSupportLevelTry'
        $nowUtc = ([datetime](& $Now)).ToUniversalTime()
        $last = $null; $tries = 0; $v = ''
        try {
            $v = [string](@(& $Store.Invoke ("SELECT CASE WHEN OBJECT_ID(N'cfg.UpdaterWakeState') IS NULL THEN N'' ELSE ISNULL((SELECT Value FROM cfg.UpdaterWakeState WHERE Name = N'$mk' AND UpdatedBy = N'caj-si-updater'), N'') END AS Value;") @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { $_['Value'] } elseif ($_.PSObject.Properties['Value']) { $_.Value } else { '' } }) | Select-Object -First 1)
            if ($v.Trim()) { $o = $v | ConvertFrom-Json -ErrorAction Stop; if ($o.PSObject.Properties['value'] -and [string]$o.value -eq $key) { $t = [datetime]::MinValue; if ([datetime]::TryParse([string]$o.at, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$t)) { $last = $t; $tries = 1; if ($o.PSObject.Properties['tries']) { $tries = [Math]::Max(1, [int]$o.tries) } } } }
        } catch { $last = $null; $tries = 0 }
        if ($last -and $last -gt $nowUtc) { $last = $null; $tries = 0 }   # a time that is still to come says nothing
        # the same work not complete after three tries: once a day from then on (each try takes the install's lock) -- never for
        # None, the customer's own closing of the access, unless all that is left of it is a session that is not known (Slow). Two quiet days = counted from the start again.
        if ($last -and ($nowUtc - $last).TotalHours -ge 48) { $tries = 0 }
        if ($tries -ge 3 -and ($key -notlike 'none|*' -or $d.Slow)) { $RetryMinutes = [Math]::Max($RetryMinutes, 1440) }
        if ($last -and ($nowUtc - $last).TotalMinutes -lt $RetryMinutes) {
            Write-UpdLog ('support level: the database setup job was started for this ({0}) at {1:yyyy-MM-dd HH:mm}Z and its work is not complete yet -- tried again {2} minutes after it' -f $d.Why, $last, $RetryMinutes)
            return $null
        }
        $keep = { param([string]$Value)
            $null = & $Store.Invoke ("IF OBJECT_ID(N'cfg.UpdaterWakeState') IS NOT NULL BEGIN IF EXISTS (SELECT 1 FROM cfg.UpdaterWakeState WHERE Name = N'$mk') UPDATE cfg.UpdaterWakeState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'caj-si-updater' WHERE Name = N'$mk'; ELSE INSERT cfg.UpdaterWakeState (Name, Value, UpdatedBy) VALUES (N'$mk', @Value, N'caj-si-updater'); END") @{ Value = $Value } 'nonquery' }
        try { & $keep (ConvertTo-Json -Compress -InputObject ([ordered]@{ value = $key; at = $nowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); tries = $tries + 1 })) }
        catch { Write-UpdLog ('WARNING: support level: the try could not be recorded ({0})' -f $_.Exception.Message) }
        Write-UpdLog ('support level: {0} -- the database setup job is started now, by this updater run' -f $d.Why)
        $ran = if ($Invoke) { & $Invoke $d } else {
            $a = @{ SIRoot = $SIRoot; Store = $Store; ResourceGroup = $ResourceGroup; SubscriptionId = $SubscriptionId; Env = $Env; Now = $Now; Purpose = 'support-level'; SupportSetup = [string]$d.Support }
            foreach ($k in @($Seams.Keys)) { $a[$k] = $Seams[$k] }
            Invoke-SIUpdaterPostRollDbInitOnce @a
        }
        # written before the start, so that a run that breaks off counts; no execution was started = no try: what stood there before stands there again
        if ($ran -and $ran.PSObject.Properties['Started'] -and -not $ran.Started) {
            try { & $keep $v } catch { Write-UpdLog ('WARNING: support level: that the job was not started could not be recorded ({0})' -f $_.Exception.Message) }
        }
        $ran
    } catch { Write-UpdLog ('WARNING: support level: the database setup job was not started ({0}) -- the next updater run tries again' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterSupportStanding {
    <#
        #1151 (1) SEC-01, step 3 (setup\_shared\SI-SupportStandingUpdate.ps1, Invoke-SISupportStandingCheck): after THIS run of
        the database setup job -- its standing-off row read, the Support app's membership of the SQL admin group read from the
        member's side (the updater's read-only Graph rights), the state row and the cut-over record written, every line said.
        The group = the SQL server's Entra administrator (ARM). The update never removes a member and never touches the
        server's administrator. Never throws, never holds the update.
        -Recheck: step 4, the read-only re-check of every run (Invoke-SIUpdaterSupportStandingRecheck) -- no job run behind it.
    #>
    param([Parameter(Mandatory)]$Store, [scriptblock]$Graph, [scriptblock]$Arm, [string]$SubscriptionId, [string]$ResourceGroup, [string]$Server,
          [Parameter(Mandatory)][string]$ClientId, [string]$Run = '', [datetime]$NowUtc = [datetime]::UtcNow, [string]$SIRoot = '', [switch]$Recheck)
    try {
        $lib =if ($SIRoot) { [IO.Path]::Combine($SIRoot, 'setup', '_shared', 'SI-SupportStandingUpdate.ps1') } else { '' }
        if ($lib -and (Test-Path -LiteralPath $lib)) { . $lib }
        if (-not (Get-Command -Name Invoke-SISupportStandingCheck -ErrorAction SilentlyContinue)) { return $null }
        $gid = ''; $gname = 'the SQL admin group'; $asid = ''
        try {
            $name = (($Server -split '\.')[0]).Trim()
            if ($Arm -and $name -match '^[a-z0-9][a-z0-9-]{0,62}$') {
                $srv = & $Arm 'GET' ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.Sql/servers/{2}?api-version={3}' -f $SubscriptionId, $ResourceGroup, $name, (Get-SIDbInitNames).SqlApi) $null
                $gid = [string](Get-SIDbInitAdminGroupId -Server $srv)
                $login = [string](Get-SIDbInitProp $srv @('properties', 'administrators', 'login')); if ($login) { $gname = $login }
                $asid = [string](Get-SIDbInitProp $srv @('properties', 'administrators', 'sid'))
            }
        } catch { $gid = '' }
        $v = Invoke-SISupportStandingCheck -Store $Store -Graph $Graph -ClientId $ClientId -Run $Run -GroupId $gid -GroupName $gname -ResourceGroup $ResourceGroup -NowUtc $NowUtc -Recheck:$Recheck -ServerAdminSid $asid
        foreach ($l in @($v.Lines)) { Write-UpdLog $l }
        $v
    } catch { Write-UpdLog ('support standing access: not checked ({0}) -- checked again at the next update' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterSupportStandingRecheck {
    <#
        #1151 (1) SEC-01, step 4 (setup\_shared\SI-SupportStandingUpdate.ps1): the state row 'SupportStanding' re-checked on
        EVERY updater run -- also one that installs nothing (live 2026-11-09: the row stayed 'missing' for hours after Invardia
        support removed the standing admin, because only an update that installed a release, after its database setup job,
        refreshed it). READ ONLY and WITHOUT the database setup job: the membership of the SQL admin group read now (the
        updater's read-only Graph rights), db_owner from the newest read-back on record. Only for the Support app recorded on
        the install; never after a deliberate rollback (Get-SIUpdaterSupportStandingInput names none then). The update never
        removes a member, never touches a role or the server's administrator. Never throws, never holds the update.
        -Arm / -Graph are test seams (the updater's own REST calls otherwise).
    #>
    param([Parameter(Mandatory)][string]$SIRoot, $Store, [string]$SubscriptionId, [string]$ResourceGroup, [string]$Server,
          [scriptblock]$Arm, [scriptblock]$Graph, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        if (-not $Store -or -not $Store.Invoke) { return $null }
        $so = Get-SIUpdaterSupportStandingInput -SIRoot $SIRoot -Store $Store
        if ($so.Why) { Write-UpdLog $so.Why }
        if (-not $so.ClientId) { return $null }
        # the server's Entra administrator group is read with the database setup job's pure helpers (no job is run)
        $dj = [IO.Path]::Combine($SIRoot, 'setup', '_shared', 'SI-DbInitJob.ps1'); if (Test-Path -LiteralPath $dj) { . $dj }
        if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, $Body) Invoke-SIUpdaterArm -Method $Method -Path $Path -Body $Body -AllowNotFound:($Method -eq 'GET') } }
        if (-not $Graph) { $Graph = { param([string]$Method, [string]$Uri, $Body) Invoke-SIRestJson -Rest (Get-SIUpdaterRest) -Method $Method -Uri $Uri -Body $Body -Resource 'https://graph.microsoft.com/' } }
        Invoke-SIUpdaterSupportStanding -Store $Store -Graph $Graph -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Server $Server -ClientId $so.ClientId -NowUtc $NowUtc -SIRoot $SIRoot -Recheck
    } catch { Write-UpdLog ('support standing access: not re-checked ({0}) -- checked again at the next update' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterSupportProcedureCheck {
    <#
        #1547 (Invardia 2026-12-04): THE SUPPORT PROCEDURES OLDER THAN THIS RELEASE, reported on EVERY run. A changed signed
        procedure reaches an install ONLY through the admin re-sign (the updater is DENIED ALTER on them and holds no
        db_owner), so the updater READS, per product database (the Pro database and the list it records, cfg.InstallState
        'SupportGrantDatabases'), which release's text each of the four procedures carries (engine\pro-settings\
        SI-SupportGrantSql.ps1 Get-SISupportGrantVersionSql -- its catalog read needs VIEW DEFINITION, which si_updater holds;
        a text it cannot read is "not checked"). An EARLIER release's text = one plain line + a Support-app step (Invardia
        re-signs them through the Support app, no support session open: release\handover\3.1.82-support-resign.md). This
        release's text everywhere = nothing said. READ ONLY; never throws, never fails or holds the update.
        -Open { param([string]$Database) } -> the query seam of that database (the same server); -Store: the Pro database.
        Returns @{ Lines; Support; Results } or $null when nothing could be read.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, $Store, [scriptblock]$Open)
    try {
        if (-not $Store -or -not $Store.Invoke) { return $null }
        if (-not (Get-Command -Name Get-SISupportGrantVersionSql -ErrorAction SilentlyContinue)) {
            $lib = [IO.Path]::Combine($SIRoot, 'engine', 'pro-settings', 'SI-SupportGrantSql.ps1')
            if (-not (Test-Path -LiteralPath $lib)) { return $null }
            . $lib
        }
        $lines = [System.Collections.Generic.List[string]]::new(); $support = [System.Collections.Generic.List[string]]::new()
        $results = [System.Collections.Generic.List[object]]::new()
        $read = { param([scriptblock]$Sql, [string]$Name)
            $rows = @(& $Sql (Get-SISupportGrantVersionSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
            ConvertFrom-SISupportGrantVersion -Database $Name -Rows $rows }
        $pro = & $read $Store.Invoke ''
        $results.Add($pro)
        foreach ($d in @($pro.Databases)) {
            if ($d -ieq $pro.Database) { continue }
            if (-not $Open) { $lines.Add(('support procedures: {0} not checked (it could not be opened here)' -f $d)); continue }
            try { $results.Add((& $read (& $Open $d) $d)) }
            catch { $lines.Add(('support procedures: {0} not checked ({1}) -- checked again at the next update' -f $d, (($_.Exception.Message -split "`n")[0]))) }
        }
        foreach ($v in $results) {
            $w = Get-SISupportGrantVersionLine -Version $v
            if ($w.Line) { $lines.Add($w.Line) }
            if ($w.Support) {
                $support.Add($w.Support)
                if (Get-Command -Name Add-SIUpdaterCustomerAction -ErrorAction SilentlyContinue) { Add-SIUpdaterCustomerAction -Step 'post-roll' -Text ('Support-app step: ' + $w.Support) -Class 'arm-403' }
            }
        }
        foreach ($l in $lines) { Write-UpdLog $l }
        [pscustomobject]@{ Lines = $lines.ToArray(); Support = $support.ToArray(); Results = $results.ToArray() }
    } catch { try { Write-UpdLog ('support procedures: not checked ({0}) -- checked again at the next update' -f (($_.Exception.Message -split "`n")[0])) } catch { }; $null }
}

function Invoke-SIUpdaterSupportAppRecord {
    <#
        #1161 (agreed with Invardia 2026-11-10): on EVERY run of an install (Pro and Community alike -- support is never
        Pro-only, framework PRO-COMMUNITY-SAME), the Invardia Support app's client id is
        recorded (cfg.InstallState 'SupportApp') where that record is missing -- read from the install's own Support app
        database user (its SID), checked, written once (insert only), read back (setup\_shared\SI-SupportAppRecordUpdate.ps1).
        RECORDS ONLY: never a role, a grant, a user or a group membership (the just-in-time cut-over holds). Runs before the
        standing re-check, which reads that record. No database opened this run = nothing done, nothing said.
        -ExpectedClientId: an id Invardia names for the install -- Invardia sends none to the updater today, so Start-SIUpdater
        passes none. Never throws, never holds the update.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, $Store, [string]$ExpectedClientId = '')
    try {
        if (-not $Store -or -not $Store.Invoke) { return $null }
        $lib = [IO.Path]::Combine($SIRoot, 'setup', '_shared', 'SI-SupportAppRecordUpdate.ps1')
        if (-not (Test-Path -LiteralPath $lib)) { return $null }
        . $lib
        $r = Invoke-SISupportAppRecordStep -Store $Store -ExpectedClientId $ExpectedClientId
        foreach ($l in @($r.Lines)) { Write-UpdLog $l }
        $r
    } catch { Write-UpdLog ('support app record: not checked ({0}) -- checked again at the next update' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterIndexBuildJob {
    <#
        #1111 (owner 2026-11-05: "why not split this into 2 jobs" / "we cannot have env that doesnt upd suddently"): THE INDEX
        BUILD JOB caj-si-index-build kept present on every Pro run -- new installs and existing ones alike -- and READ BACK
        (engine\index-build\SI-IndexBuildJob.ps1, Invoke-SIIndexBuildJobEnsure): the engine jobs' image, environment and pull
        identity, THIS updater's own managed identity (the identity the index builds have always run as: no new grant), the
        Pro database. The pipeline runner's idle wake-up starts it; the updater itself never builds a waiting index and has
        run mode for it -- an update never waits for an index build (the run gate takes that job's lock at once).
        One line; never throws, never fails or holds the update. -Arm / -Lists / -Sleep are test seams.
    #>
    param([string]$SIRoot, $Store, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$UpdaterJob = 'caj-si-updater',
          [scriptblock]$Arm, [scriptblock]$Lists, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    try {
        if (-not $Store) { return [pscustomobject]@{ Ok = $true; Action = 'skipped'; Reason = 'no Pro database on this install' } }
        # #1385 (owner 2026-11-25: "are the indexes done" / "and statistics"): live at internal (3.1.50) the updater image did
        # not carry engine/index-build/SI-IndexBuildJob.ps1, so this step returned 'skipped' WITHOUT A LINE -- the job
        # caj-si-index-build was never made AND the two steps below (which need only SI-IndexBuild.ps1) never ran: cfg.IndexBuild
        # stayed empty and the history's page indexes were never even queued. Now: the steps' own library is the only file they
        # need; a missing job file is a WARNING line (never silent) and the steps still record what waits.
        $ixLib = if ($SIRoot) { [IO.Path]::Combine($SIRoot, 'engine', '_shared', 'SI-IndexBuild.ps1') } else { '' }
        if (-not $ixLib -or -not (Test-Path -LiteralPath $ixLib)) {
            $why = 'WARNING: the index build job could not be checked -- this updater image carries no engine/_shared/SI-IndexBuild.ps1; checked again at the next update'
            Write-UpdLog $why
            return [pscustomobject]@{ Ok = $false; Action = 'skipped'; Reason = $why }
        }
        . $ixLib
        $missing = New-Object System.Collections.Generic.List[string]
        foreach ($rel in @('setup/_shared/SI-DbInitJob.ps1', 'engine/index-build/SI-IndexBuildJob.ps1')) {
            $f = [IO.Path]::Combine($SIRoot, $rel)
            if (Test-Path -LiteralPath $f) { . $f } else { $missing.Add($rel) }
        }
        if ($missing.Count) {
            $r = [pscustomobject]@{ Ok = $false; Action = 'skipped'; Reason = ('WARNING: the index build job caj-si-index-build could not be checked -- this updater image carries no {0}; the waiting indexes are still recorded below, and the job is made at the next update whose image carries it' -f ($missing -join ', ')) }
        } else {
            $api = (Get-SIIndexBuildJobNames).AppApi
            # (the paths carry their api-version, as the database setup job's do)
            if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, $Body) Invoke-SIUpdaterArm -Method $Method -Path $Path -Body $Body -AllowNotFound:($Method -eq 'GET') } }
            if (-not $Lists) { $Lists = { param([string]$Kind) @(Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider 'Microsoft.App/jobs') -ApiVersion $api -List | Where-Object { $_ }) } }
            $server = if ($Store.PSObject.Properties['Server'] -and $Store.Server) { [string]$Store.Server } else { '' }
            $db = if ($Store.PSObject.Properties['Database'] -and $Store.Database) { [string]$Store.Database } else { '' }
            $r = Invoke-SIIndexBuildJobEnsure -Arm $Arm -Lists $Lists -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Server $server -Database $db -UpdaterJob $UpdaterJob -Sleep $Sleep
        }
        Write-UpdLog $r.Reason
        # #1316: the columnstore indexes of the read-heavy tables (SI_Data_ColumnstoreIndexes, on by default) recorded for
        # THIS job when on, undone when off -- never built here; its own try: it never costs the job's check
        if ((Get-Command -Name Invoke-SIColumnstoreIndexStep -ErrorAction SilentlyContinue) -and $Store.Invoke) {
            try { $null = Invoke-SIColumnstoreIndexStep -Invoke $Store.Invoke -Log { param($m) Write-UpdLog $m } }
            catch { Write-UpdLog ('WARNING: columnstore indexes: not checked ({0}) -- the next update looks again' -f $_.Exception.Message) }
        }
        # #1332: the finding history's page indexes recorded for THIS job (never built here; until they are there the stored
        # rows serve the pages)
        if ((Get-Command -Name Invoke-SIHistoryIndexStep -ErrorAction SilentlyContinue) -and $Store.Invoke) {
            try { $null = Invoke-SIHistoryIndexStep -Invoke $Store.Invoke -Log { param($m) Write-UpdLog $m } }
            catch { Write-UpdLog ('WARNING: finding history indexes: not checked ({0}) -- the next update looks again' -f $_.Exception.Message) }
        }
        # #1321 (S2): the findings' order index with the finding's key recorded for THIS job (never built here); once it is there
        # the index it replaces is removed. Until it is there rows of equal score are read in the order they were written
        if ((Get-Command -Name Invoke-SIRaOrderIndexStep -ErrorAction SilentlyContinue) -and $Store.Invoke) {
            try { $null = Invoke-SIRaOrderIndexStep -Invoke $Store.Invoke -Log { param($m) Write-UpdLog $m } }
            catch { Write-UpdLog ('WARNING: findings order index: not checked ({0}) -- the next update looks again' -f $_.Exception.Message) }
        }
        # 2026-12-03: the read indexes of large tables (IX_CiFindingState_Closed) recorded for THIS job (never built here; until
        # they are there the reads are the same, only slower)
        if ((Get-Command -Name Invoke-SIReadIndexStep -ErrorAction SilentlyContinue) -and $Store.Invoke) {
            try { $null = Invoke-SIReadIndexStep -Invoke $Store.Invoke -Log { param($m) Write-UpdLog $m } }
            catch { Write-UpdLog ('WARNING: read indexes: not checked ({0}) -- the next update looks again' -f $_.Exception.Message) }
        }
        $r
    } catch {
        $why = 'WARNING: the index build job could not be checked ({0}) -- checked again at the next update' -f $_.Exception.Message
        Write-UpdLog $why
        [pscustomobject]@{ Ok = $false; Action = 'failed'; Reason = $why }
    }
}
