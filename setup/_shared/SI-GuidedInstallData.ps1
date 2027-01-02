#Requires -Version 5.1
<#
.SYNOPSIS
    The guided install's database and web app steps -- in BOTH versions (owner 2026-10-18: the free version has the
    database and the web app; paid features are switched off by the licence, never left out as files).

.DESCRIPTION
    Loaded by setup\Install-SecurityInsight.ps1 next to SI-GuidedInstall.ps1, in every package. Every step calls the
    product's own, live-proven script, in the order the ring-1 Pro build proved:
      preflight-sql-region  the region accepts a new Azure SQL server
      pro-sql        the SQL server, Entra-only, created with the person installing as its admin; then
                     Set-SISqlAdminGroup makes the role-assignable 'grp-si-sql-admins' the admin (that person a member)
      pro-schema     Initialize-SIVulnTargetSql, Initialize-SIDataSql, the identity ledger through the SCHEMA-1 gate
                     (SI-SchemaGate.ps1), and the managed identity's database users
      pro-templates  Publish-SITemplates -InstallDefault          -- BEFORE the settings: the importer compares with
                                                                    the published templates
      pro-settings   Import-SIProSettings -Apply -CreateSchema
      web-app        New-SIManagementAppRegistration + Deploy-SIManagement, the MCP server included in every edition (it answers only with a Pro licence on record -- its licence gate, owner 2026-10-27)
      updater-job    Install-SIUpdaterJob -Source invardia -UpdateRing <updateRing> -UseManagedIdentity -GrantSql (#417).
                     Only where the package carries the Invardia update client: the free version's update channel is
                     built separately, and until then the step says so and is skipped.
      db-job         framework SEC-08: the database setup job caj-si-dbinit (setup\_shared\SI-DbInitJob.ps1) -- its own
                     identity id-si-dbinit made, added to the SQL admin group and READ BACK from its memberOf, the job made
                     and started once, waited for, its result read (Invoke-SIInstallDbJob).
    The step ids keep their names (pro-sql, pro-schema, ...): the status page and support tickets refer to them.

    The engine jobs of every install (Get-SIInstallProEngines: the paid engines' jobs too -- each asks the licence when it
    runs) and the Invardia Support app's database access are here, the same in both editions (framework
    PRO-COMMUNITY-SAME). Only the licence steps (the licence, the v2.2 CMDB migration) stay in SI-GuidedInstallPro.ps1.

    The SQL scripts reach the database as the engine identity. In a guided install that is the person signed in to
    Cloud Shell: the install lends them a token through the same hook the container uses (Get-SIManagedIdentityToken),
    for the length of the call only.
#>

$script:SIInstallProDatabase    = 'sqldb-si-pro'
# asset tagging's own identity (#236): the install steps read the install's own name from the names table
# (Get-SISetupComponentName -Key TaggingIdentity); #1755 removed the unused old-name variable that stood here
$script:SIInstallLedgerDatabase = 'sqldb-si-identity'
# #507 / #509: the databases' size (never Basic: the Pro database S3 -- S2 until 2026-10-11 -- the identity ledger S1) -- Get-SISqlDatabaseTier
. ([IO.Path]::Combine($PSScriptRoot, 'SI-SqlTier.ps1'))
# #695: a new database administrator is waited for before the first sign-in (Invoke-SISqlLoginRetry, Test-SISqlLoginNotReady)
. ([IO.Path]::Combine($PSScriptRoot, 'SI-SqlAdminReady.ps1'))
# framework SEC-08: the database setup job caj-si-dbinit (step db-job) and the one add-and-wait policy for a group member
. ([IO.Path]::Combine($PSScriptRoot, 'SI-DbInitJob.ps1'))
if (-not (Get-Command -Name Invoke-SIGroupMemberAddRetry -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-GroupMemberAdd.ps1')) }
# #1257 AI without a key: the engine's and the web chat's right on the Azure OpenAI resource -- read only (Get-SIOpenAIRightsState)
if (-not (Get-Command -Name Get-SIOpenAIRightsState -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-OpenAIRights.ps1')) }

# ---- PRO-COMMUNITY-SAME (owner 2026-11-11): the engine jobs of every install, and the Invardia Support app's database
# access at install -- the SAME in both editions (moved here from SI-GuidedInstallPro.ps1, which keeps only the licence and
# the v2.2 CMDB migration). A paid engine's job is made in both editions and asks the licence when it runs.
# the Invardia Support app's database access: its own READ-ONLY database user; admin only just in time (framework SECAUDIT-1a, #1374)
if (-not (Get-Command -Name Invoke-SISupportAppReadOnlyAccess -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-SupportAppDatabase.ps1')) }

function Get-SIInstallProEngines {
    <# PURE. The paid engines that get a container job in EVERY install, both editions (framework PRO-COMMUNITY-SAME, Invardia
       C6 2026-11-11: the job set is the same; each paid engine asks the licence when it runs and ends with one line without
       it; a package that does not carry a paid engine's code ends that job with one line too -- container\Start-SIInContainer.ps1).
       (The ServiceNow connector only when an instance was given.) The CI
       build (asset-correlation) and asset tagging (#236) are NOT here any more: they are in the Community edition and every
       install gets them (SI-GuidedInstall.ps1 $SIInstallCommunityEngines; owner 2026-10-27, #750 (1) and (2)). The template
       release job (#235/#250, caj-si-templates) always: the web app's Template releases page starts it. No asset-properties
       job (#412): the profilers publish the full asset metadata themselves. The mail job (#714, caj-si-close-loop-mail)
       always: it sends every mail SecurityInsight sends (the test mail, department sign-ins, governance, tasks,
       exemptions, management summaries, the daily close-loop mail) and records the mail restriction check -- the web app
       starts it for each of them. Until 2026-10-16 this list left it out, so no guided Pro install had it and no mail
       was ever sent (the web app: "'caj-si-close-loop-mail' is not one of this installation's jobs").
       #715: with a ServiceNow instance given, BOTH ServiceNow connectors' jobs -- the CMDB connector (caj-si-asset-cmdb)
       and the vulnerability connector (caj-si-asset-vulns-servicenow, which the web app starts for a ServiceNow
       vulnerability connector: Run once, the send log, the guard releases). The instance URL does not say which
       direction the customer will set up in the web app afterwards, so both; without an instance neither (#269: the
       ServiceNow jobs exist only where ServiceNow is used -- a connector set up later gets its job from the next update).
       Bootstrap drops a ServiceNow job no setting asks for, so the install also passes -ServiceNowCmdb and
       -ServiceNowVulnerabilities (Get-SIInstallServiceNowSwitches).
       #718: the hourly status report to Invardia (caj-si-heartbeat) always -- its own timer, never a pipeline step, so the
       install reports every hour whether or not a pipeline runs (Bootstrap also adds it whatever the engine list). #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Values)
    # (the data sync, asset-datasync, is in every install: SI-GuidedInstall.ps1's engine list)
    $e = @('asset-vulnerabilities', 'asset-cmdb-sql', 'close-loop-mail', 'templates-publish', 'heartbeat')
    if ("$($Values['serviceNowUrl'])".Trim()) { $e += @('asset-cmdb', 'asset-vulnerabilities-servicenow') }
    $e
}

function Get-SIInstallServiceNowSwitches {
    <# PURE. #715: the Bootstrap switches that keep the ServiceNow jobs of -Engines -- Bootstrap's Select-SIBootstrapServiceNowEngines
       drops asset-cmdb / asset-vulnerabilities-servicenow unless a setting or these switches say ServiceNow is used, and
       the guided install writes no such setting (the connectors live in the Pro database, which setup does not read).
       Returns an ordered hashtable of the switches to pass (empty when the list has no ServiceNow job). #>
    param([string[]]$Engines = @())
    $s = [ordered]@{}
    if (@($Engines) -contains 'asset-cmdb') { $s['ServiceNowCmdb'] = $true }
    if (@($Engines) -contains 'asset-vulnerabilities-servicenow') { $s['ServiceNowVulnerabilities'] = $true }
    $s
}

function Get-SIInstallSupportAppAdminGroupId {
    <# The database server's admin group for this install: the customer's own group (the sqlAdminGroupId answer), else
       the group by the name this install uses (Get-SIInstallSqlAdminGroupName). '' when the directory has none (or more than one) of that name. THROWS when
       the directory cannot be read. #>
    param([Parameter(Mandatory)]$Ctx)
    $given = ([string]$Ctx.Values['sqlAdminGroupId']).Trim()
    if ($given) { return $given }
    # CR5 (#655 item 5): by ANY of its names -- grp-si-sql-admins, "SecurityInsight SQL admins", its mailNickname
    if (-not (Get-Command -Name Find-SISqlAdminGroup -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-DisplayNames.ps1')) }
    $fg = Find-SISqlAdminGroup -Graph { param($m, $u, $b) Invoke-SIInstallGraph -Ctx $Ctx -Uri $u } -GroupName (Get-SIInstallSqlAdminGroupName -Names $Ctx.Names)
    if (-not $fg.Group) { return '' }
    [string]$fg.Group.Id
}

function Get-SIInstallSupportGrantSignedSql {
    <# PURE. READS ONLY, one value: how many of the four support grant procedures are signed by a support signer whose private
       key is removed ('0'..'4') -- the scalar read-back of the just-in-time path in the guided install. #>
    $c = Get-SISupportGrantContract
    $names = (@($c.Procedures | ForEach-Object { "(N'$_')" })) -join ', '
    "SELECT CONVERT(nvarchar(10), COUNT(*)) AS Value FROM (VALUES $names) AS w(n) WHERE EXISTS (SELECT 1 FROM sys.crypt_properties AS cp JOIN sys.certificates AS c ON c.thumbprint = cp.thumbprint WHERE cp.major_id = OBJECT_ID(w.n) AND c.name LIKE N'$($c.SignerPrefix)%' AND c.pvt_key_encryption_type = 'NA');"
}

function Set-SIInstallSupportAppDatabase {
    <#
        THE INVARDIA SUPPORT APP AFTER THE INSTALL: A STANDING READ-ONLY USER, ADMIN ONLY JUST IN TIME (framework SECAUDIT-1a;
        owner 2026-11-04 point 3 and 2026-11-25, #1374) -- whoever runs the install: a person in Azure Cloud Shell, or the
        Support app itself. Only when the answers name a Support app (supportAppId); without one NOTHING is done and nothing
        is reported ($null).
          1. THE JUST-IN-TIME SUPPORT GRANT in the Pro database and the identity ledger -- the support grant's admin steps
             (engine\pro-settings\SI-SupportGrantSql.ps1: its tables, the Support app's OWN database user from its client id
             in the read-only role si_support_read, the customer's consent at the chosen level, the four SIGNED procedures,
             the engine's EXECUTE), made while the install is still the server's administrator;
          2. the read-only user READ BACK (made here when a grant step could not make it): its own user, in si_support_read,
             and NOT in db_owner; the four procedures read back signed;
          3. the client id is recorded in the Pro database, so the heartbeat knows which application to report on.
        NEVER db_owner for the Support app, NEVER a member of the SQL admin group: its membership is only READ (a standing
        membership of an earlier release is said, with who removes it: setup\Remove-SISupportStandingAccess.ps1).
        -CheckOnly reads only (the end-of-install check). Never throws.
        Returns @{ Ok; Member; Databases; Message; Unchecked }. Member.State: not-member | standing | unchecked.
        Databases: Invoke-SISupportAppReadOnlyAccess's rows + Signed (0..4, -1 = not read). Ok = the just-in-time database
        state: every database read-only, no db_owner, 4 procedures signed. A membership of the SQL admin group is said
        (Member 'standing'), not part of Ok: this step never makes one and cannot remove one.
    #>
    param([Parameter(Mandatory)]$Ctx, [switch]$CheckOnly)
    $app = ''; try { $app = ([string]$Ctx.Values['supportAppId']).Trim() } catch { }
    if (-not $app) { return $null }
    $out = [ordered]@{ Ok = $false; Member = $null; Databases = @(); Message = ''; Unchecked = ''; LevelNone = $false }
    try {
        if (-not [string]$Ctx.Facts['sqlServerId']) {
            $out.Unchecked = 'could not be checked: this install has no Pro database server yet'; $out.Message = 'The Invardia Support app''s database access ' + $out.Unchecked + '.'
            return [pscustomobject]$out
        }
        $__siSupCtx = $Ctx; $__siSupFqdn = Get-SIInstallSqlFqdn -Ctx $Ctx
        # NOT closures: a GetNewClosure() block cannot see the functions of a dot-sourced file; these run inside the calls
        # below and find the two variables above in this function's scope
        $graph = { param([string]$Method, [string]$Uri, $Body) Invoke-SIInstallGraph -Ctx $__siSupCtx -Method $Method -Uri $Uri -Body $Body }
        $sql = { param([string]$Database, [string]$Query) Invoke-SIInstallSql -Ctx $__siSupCtx -Server $__siSupFqdn -Database $Database -Query $Query -Mode 'scalar' }
        # ---- the application in this tenant (its name for the database user; its object id for the group) ----
        $sp = $null; $spWhy = ''
        try { $sp = Get-SISupportAppServicePrincipal -Graph $graph -ClientId $app } catch { $spWhy = 'could not be checked: the directory did not answer ({0})' -f $_.Exception.Message }
        if (-not $sp -and -not $spWhy) { $spWhy = 'the tenant has no service principal for the application {0}' -f $app }
        # whose app is it: only Invardia's own gets access (Get-SISupportAppOwnership)
        $script:SIInstallSupportOwn = $null
        if ($sp) { $script:SIInstallSupportOwn = Get-SISupportAppOwnership -App $sp -ClientId $app -TenantId ([string]$Ctx.Values['tenantId']) }
        if (-not (Get-Command -Name Get-SISupportGrantAdminSteps -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'engine', 'pro-settings', 'SI-SupportGrantSql.ps1')) }
        # ---- 1. the just-in-time support grant, with the read-only user (needs no directory: the SID is the client id) ----
        $dbs = @($script:SIInstallProDatabase, $script:SIInstallLedgerDatabase)
        $name = $(if ($sp -and $sp.DisplayName) { $sp.DisplayName } else { 'invardia-support-app' })
        $script:SIInstallSupportDbResult = @()
        # #1775 (SUPPORT-ACCESS-1): while the support level set in the Invardia portal is None, the guided install makes NO
        # Invardia access -- no support grant, no read-only user (the updater's database setup job removes what is there)
        $script:SIInstallSupportLevelNone = $false
        # access is made only for an application that is in THIS tenant, and only when the support level could be read: a level
        # that can't be read can be None. What is there already stays as it is
        $script:SIInstallSupportNoMake = $(if ($sp) { '' } else { $spWhy })
        Use-SIInstallUserSqlToken -Ctx $Ctx -Action {
            if ($sp -and $script:SIInstallSupportOwn.State -eq 'no-tag') {
                # the install's own record: an app it already uses is not refused for a missing tag
                $rec = ''; try { $rec = ([string](& $sql $script:SIInstallProDatabase (Get-SISupportAppRecordReadSql))).Trim() } catch { $rec = '' }
                $script:SIInstallSupportOwn = Get-SISupportAppOwnership -App $sp -ClientId $app -TenantId ([string]$Ctx.Values['tenantId']) -RecordedAppId $rec
            }
            if ($sp -and -not $script:SIInstallSupportOwn.Ok) { $script:SIInstallSupportNoMake = $script:SIInstallSupportOwn.Text }
            elseif ($sp -and $script:SIInstallSupportOwn.Text) { Write-SIInstallConsole -Ctx $Ctx -Text ('      the Support app: {0}' -f $script:SIInstallSupportOwn.Text) -Color 'Yellow' }
            # (None set in the Invardia portal stands in the Pro database; support access the customer took away in any of them)
            try { foreach ($lvDb in $dbs) { if (([string](& $sql $lvDb (Get-SISupportLevelNoneCheckSql))).Trim() -eq 'level-none') { $script:SIInstallSupportLevelNone = $true; break } } }
            catch { $script:SIInstallSupportLevelNone = $false; if (-not $script:SIInstallSupportNoMake) { $script:SIInstallSupportNoMake = 'the support level could not be read ({0}), and it can be None' -f ($_.Exception.Message -split "`n")[0] } }
            # before the first change: nothing that is not the product's runs with what is made here
            if (-not $CheckOnly -and -not $script:SIInstallSupportLevelNone -and -not $script:SIInstallSupportNoMake) {
                try { $script:SIInstallSupportNoMake = Get-SIInstallForeignTriggerText -Ctx $Ctx -Databases $dbs }
                catch { $script:SIInstallSupportNoMake = 'the databases could not be looked at first ({0})' -f ($_.Exception.Message -split "`n")[0] }
            }
            if (-not $CheckOnly -and $script:SIInstallSupportLevelNone) { Write-SIInstallConsole -Ctx $Ctx -Text '      the support level is None: no Invardia support access is made (the customer''s choice)' -Color 'Gray' }
            elseif (-not $CheckOnly -and $script:SIInstallSupportNoMake) { Write-SIInstallConsole -Ctx $Ctx -Text ('      no Invardia support access is made now: {0}. Run this step again when that is put right' -f $script:SIInstallSupportNoMake) -Color 'Yellow' }
            if (-not $CheckOnly -and -not $script:SIInstallSupportLevelNone -and -not $script:SIInstallSupportNoMake) {
                # 3. recorded for the heartbeat; a record that cannot be written is a line, never a failed step
                try { $null = & $sql $script:SIInstallProDatabase (Get-SISupportAppRecordSql -ClientId $app -By 'guided install') }
                catch { Write-SIInstallConsole -Ctx $Ctx -Text ('      the Support app''s client id could not be recorded in the Pro database ({0})' -f $_.Exception.Message) -Color 'Yellow' }
                # #1021 / #1374: the JUST-IN-TIME support grant, made NOW while the install is the databases' owner -- the
                # tables, the Support app's own user in the standing read-only role, the customer's consent at the chosen level
                # and the four signed procedures, in each product database. NO db_owner, NO group. A step that fails is a line,
                # never a failed install: setup\Install-SISupportGrantProcedure.ps1 puts it in place later through a Support session.
                try {
                    $sgLevel = if ($Ctx.Values['supportAccess']) { [string]$Ctx.Values['supportAccess'] } else { 'troubleshoot' }
                    foreach ($sgDb in $dbs) {
                        foreach ($sgStep in @(Get-SISupportGrantAdminSteps -ClientId $app -UserName $name -Level $sgLevel -Source customer -By 'guided install')) {
                            try { $null = & $sql $sgDb $sgStep.Sql }
                            catch { Write-SIInstallConsole -Ctx $Ctx -Text ('      the support grant ({0}) could not be put in place in {1}: {2} -- setup\Install-SISupportGrantProcedure.ps1 does it later' -f $sgStep.Step, $sgDb, $_.Exception.Message) -Color 'Yellow'; break }
                        }
                    }
                } catch { Write-SIInstallConsole -Ctx $Ctx -Text ('      the support grant was not put in place ({0})' -f $_.Exception.Message) -Color 'Yellow' }
            }
            # 2. READ BACK (both modes): its own user in the read-only role, no db_owner (made here when a grant step above could
            # not make it -- the read-only role only, never more), and the four procedures signed
            $rows = @(Invoke-SISupportAppReadOnlyAccess -Sql $sql -Databases $dbs -ClientId $app -UserName $name -Apply:(-not $CheckOnly -and -not $script:SIInstallSupportNoMake))
            foreach ($r in $rows) {
                $signed = -1
                if ($r.State -in 'present', 'granted') { try { $signed = [int]([string](& $sql $r.Database (Get-SIInstallSupportGrantSignedSql))).Trim() } catch { $signed = -1 } }
                $r | Add-Member -NotePropertyName Signed -NotePropertyValue $signed -Force
            }
            $script:SIInstallSupportDbResult = $rows
        }
        $res = @($script:SIInstallSupportDbResult); $script:SIInstallSupportDbResult = $null
        $noMake = [string]$script:SIInstallSupportNoMake; $script:SIInstallSupportNoMake = $null
        $own = $script:SIInstallSupportOwn; $script:SIInstallSupportOwn = $null
        $notOurs = [bool]($own -and -not $own.Ok)
        $out.Databases = $res
        $dbOk = [bool]($res.Count -gt 0 -and @($res | Where-Object { $_.State -in 'present', 'granted' -and -not $_.Owner -and $_.Signed -eq 4 }).Count -eq $res.Count)
        # #1775: at None "in place" = no Invardia access -- the read-only user is NOT there (nor db_owner)
        $levelNone = [bool]$script:SIInstallSupportLevelNone; $script:SIInstallSupportLevelNone = $null; $out.LevelNone = $levelNone
        if ($levelNone) { $dbOk = [bool]($res.Count -gt 0 -and @($res | Where-Object { $_.State -eq 'missing' -and -not $_.Owner }).Count -eq $res.Count) }
        # ---- the SQL admin group: READ ONLY -- the Support app is never added (SECAUDIT-1a) ----
        $member = $null
        if ($sp -and $sp.Id) {
            $gid = ''; $gWhy = ''
            try { $gid = Get-SIInstallSupportAppAdminGroupId -Ctx $Ctx } catch { $gWhy = 'could not be checked: the directory did not answer ({0})' -f $_.Exception.Message }
            if ($gid) {
                try {
                    if (Test-SISupportAppGroupMember -Graph $graph -GroupId $gid -ServicePrincipalId $sp.Id) { $member = [pscustomobject]@{ State = 'standing'; Detail = $(if (Test-SIInstallRunsAsSupportApp -Ctx $Ctx) { 'a member of the database admin group only while this install runs AS the Support app (the database server step makes the installing identity a member) -- the hand-back at the end of the install takes it out again (#1374)' } else { 'still a STANDING member of the database admin group (an earlier release) -- not added by this step; Invardia support removes it (setup\Remove-SISupportStandingAccess.ps1)' }) } }
                    else { $member = [pscustomobject]@{ State = 'not-member'; Detail = 'not a member of the database admin group -- admin only just in time' } }
                } catch { $member = [pscustomobject]@{ State = 'unchecked'; Detail = ('could not be checked: the directory did not answer whether it is a member ({0})' -f $_.Exception.Message) } }
            }
            elseif ($gWhy) { $member = [pscustomobject]@{ State = 'unchecked'; Detail = $gWhy } }
            else { $member = [pscustomobject]@{ State = 'not-member'; Detail = 'no database admin group was found in the directory -- the Support app is in none' } }
        } else { $member = [pscustomobject]@{ State = $(if ($spWhy -like 'could not be checked*') { 'unchecked' } else { 'failed' }); Detail = $(if ($spWhy) { $spWhy } else { 'the Support app''s service principal was not found' }) } }
        $out.Member = $member
        # Ok = the just-in-time DATABASE state this step makes (the read-only user, no db_owner, the signed grant). A group
        # membership is never made here; one that is there is SAID (Member, the message, the end check's note), never
        # repaired by running this step again -- it is not this step's to remove (Remove-SISupportStandingAccess is)
        # (a tenant without the Support app -- 'failed' -- is not in place: the just-in-time grant has no application to serve)
        $out.Ok = [bool]($dbOk -and $member.State -ne 'failed' -and ($levelNone -or -not $notOurs))
        if ($out.Ok) { $Ctx.Facts['supportAppDatabase'] = 'ok' } elseif (-not $CheckOnly) { $Ctx.Facts['supportAppDatabase'] = 'not in place' }
        $out.Unchecked = (@(@($res | Where-Object { $_.State -eq 'unchecked' } | ForEach-Object { '{0}: {1}' -f $_.Database, $_.Detail }) + @($(if ($member.State -eq 'unchecked') { 'the admin group: ' + $member.Detail })) | Where-Object { $_ }) -join '; ')
        $sgText = { param($r) if ($r.Signed -eq 4) { 'the 4 support grant procedures signed' } elseif ($r.Signed -ge 0) { '{0} of the 4 support grant procedures signed' -f $r.Signed } else { 'the support grant procedures not read' } }
        $stillText = $(if ($levelNone) { Get-SIInstallSupportStillThereText -Databases $res } else { '' })
        if ($stillText) { $out.Message = '{0} {1}.' -f $stillText, $member.Detail }
        elseif ($levelNone) { $out.Message = ('The support level is None: no Invardia support access -- {0}. {1}.' -f ((@($res | ForEach-Object { '{0}: {1}' -f $_.Database, $_.Detail })) -join '; '), $member.Detail) } else {
        $out.Message = ('The Invardia Support app''s database access, just in time -- its own read-only database user: {0}. {1}.' -f
            ((@($res | ForEach-Object { '{0}: {1}; {2}' -f $_.Database, $_.Detail, (& $sgText $_) })) -join '; '), $member.Detail)
        if ($noMake -and -not $CheckOnly -and -not $dbOk) { $out.Message += (' Nothing was made: {0}. Run this step again when that is put right.' -f $noMake) }
        elseif ($notOurs) { $out.Message += (' {0}. A user it has in the database is left as it is.' -f ($own.Text.Substring(0, 1).ToUpperInvariant() + $own.Text.Substring(1))) }
        elseif ($own -and $own.Text) { $out.Message += (' {0}.' -f ($own.Text.Substring(0, 1).ToUpperInvariant() + $own.Text.Substring(1))) } }
    } catch {
        $out.Ok = $false; $out.Unchecked = 'could not be checked: {0}' -f $_.Exception.Message
        $out.Message = 'The Invardia Support app''s database access ' + $out.Unchecked + '.'
    }
    [pscustomobject]$out
}
function Get-SIInstallSupportAppDatabaseCommand {
    <# PURE apart from reading $Ctx. The repair command (#1374, SECAUDIT-1a): the just-in-time support grant's install step --
       the Support app's read-only database user, the signed procedures and the consent -- never standing admin. In a Support session Invardia support runs
       setup\Install-SISupportGrantProcedure.ps1 instead. #>
    param([Parameter(Mandatory)]$Ctx)
    $lvl = if ([string]$Ctx.Values['supportAccess']) { [string]$Ctx.Values['supportAccess'] } else { 'troubleshoot' }
    './setup/Grant-SISupportAccess.ps1 -AppId {0} -Level {1}' -f ([string]$Ctx.Values['supportAppId']), $lvl
}

function Confirm-SIInstallSupportAppSignIn {
    <#
        THE END OF THE INSTALL, once the admin group has the server back: does the Support app get in READ-ONLY (the
        just-in-time state, SECAUDIT-1a)?
          * READ BACK from the server: its administrator is the admin group, and the server records it as kind Group.
          * THE PROOF, WHERE IT CAN BE MADE: an install that ran AS the Support app signs in to each product database
            with the Support app's own token and asks who it is there -- PROVEN only as its own database user WITHOUT the
            owner role; dbo (through the admin group) or the owner role is standing admin, said as such. One try per
            database: a server whose administrator changed a moment ago may not answer yet, and that is said as "could
            not be checked", never as "missing". A person's install cannot make this proof (it has no token of the
            Support app); it says what it read back and that the sign-in was not made.
        Reads only. Never throws. Returns $null (nothing to say here), or @{ Proven; Text }.
    #>
    param([Parameter(Mandatory)]$Ctx)
    try {
        $facts = $null; try { $facts = $Ctx.Facts } catch { }
        if (-not ($facts -is [System.Collections.IDictionary])) { return $null }
        $app = ([string]$Ctx.Values['supportAppId']).Trim()
        if (-not $app -or [string]$facts['supportAppDatabase'] -ne 'ok' -or [bool]$facts['supportAppSignInProven']) { return $null }
        $asSupportApp = (Test-SIInstallSignedInAsApp -Ctx $Ctx) -and ([string]$facts['account'] -ieq $app)
        if ($asSupportApp -and [bool]$facts['sqlAdminIsInstallApp']) {
            return [pscustomobject]@{ Proven = $false; Text = 'A database sign-in as the Invardia Support app could not be checked: it is still the database server''s administrator.' }
        }
        # ---- the server's administrator, read back: the admin group, as a group ----
        $adminOk = $false; $adminText = ''
        $cur = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SISqlServerEntraAdmin' -Arguments ([ordered]@{ ResourceGroupName = $Ctx.Names.ResourceGroup; Name = $Ctx.Names.SqlServer })
        $sid = ''; $kind = ''; $login = ''
        if ($cur.Ok -and $cur.Value) { $sid = [string](Get-SIInstallProp $cur.Value 'Sid'); $kind = [string](Get-SIInstallProp $cur.Value 'PrincipalType'); $login = [string](Get-SIInstallProp $cur.Value 'Login') }
        $gid = ''; try { $gid = [string](Get-SIInstallSupportAppAdminGroupId -Ctx $Ctx) } catch { $gid = '' }
        if ($sid -and $gid) {
            if ($sid -ieq $gid -and $kind -ieq 'Group') { $adminOk = $true; $adminText = 'the database server''s administrator is the admin group, recorded as a group (read back)' }
            elseif ($sid -ieq $gid) { $adminText = 'the database server names its admin group as "{0}", not as a group' -f $kind }
            else { $adminText = 'the database server''s administrator is {0}, not the admin group' -f $login }
        }
        if (-not $asSupportApp) {
            # a person's install: nothing is said unless the server's administrator could be read
            if (-not $adminText) { return $null }
            return [pscustomobject]@{ Proven = $adminOk; Text = ('The Invardia Support app''s database access: {0}; the Support app is NOT a member of that group and has its own read-only database user in each product database (admin only just in time). A database sign-in as the Support app was not made (this install was not run as it).' -f $adminText) }
        }
        $fqdn = Get-SIInstallSqlFqdn -Ctx $Ctx; $said = New-Object System.Collections.Generic.List[string]; $all = $true
        foreach ($db in $script:SIInstallProDatabase, $script:SIInstallLedgerDatabase) {
            try {
                $tok = [string](& $Ctx.Seams.Token 'https://database.windows.net/' $true)
                $who = ([string](& $Ctx.Seams.Sql $fqdn $db (Get-SISupportAppWhoAmISql) 'scalar' $tok)).Trim()
                $p = ConvertFrom-SISupportAppDatabaseAnswer $who
                $isDbo = ([string]$p.User).Trim() -ieq 'dbo'
                if ($p.User -and -not $isDbo -and -not $p.Owner) { $said.Add(('{0}: signed in as {1}, read-only (no owner role: admin only just in time)' -f $db, (Get-SISupportAppSignedInName $p.User))) }
                elseif ($p.User) { $all = $false; $said.Add(('{0}: signed in as {1}, WITH the owner role -- standing admin, not the just-in-time state' -f $db, (Get-SISupportAppSignedInName $p.User))) }
                else { $all = $false; $said.Add(('{0}: no database user answered' -f $db)) }
            } catch { $all = $false; $said.Add(('{0}: could not be checked: {1}' -f $db, $_.Exception.Message)) }
        }
        if ($all) { $facts['supportAppSignInProven'] = $true }
        [pscustomobject]@{ Proven = $all; Text = ('A database sign-in as the Invardia Support app, after the admin group took the server back{0} -- {1}.' -f $(if ($adminText) { ' (' + $adminText + ')' } else { '' }), ($said.ToArray() -join '; ')) }
    } catch { $null }
}

function Get-SIInstallSupportStillThereText {
    <# PURE. At the support level None: the sentence for the databases where the Support app still has a user of its own; '' = none was
       seen. -Databases: the rows of Set-SIInstallSupportAppDatabase. #>
    param([AllowEmptyCollection()][object[]]$Databases = @())
    $there = @($Databases | Where-Object { $_ -and "$($_.User)".Trim() } | ForEach-Object { [string]$_.Database })
    if (-not $there.Count) { return '' }
    'The support level is None, but the Invardia Support app still has its own database user in {0}. The install took nothing away: an update of SecurityInsight removes that user while the level is None.' -f ($there -join ', ')
}

function Get-SIInstallSupportEndCheck {
    <# THE END-OF-INSTALL CHECK's support part (Get-SIInstallEndCheck calls it where this file is loaded): the Invardia
       Support app in the JUST-IN-TIME state (SECAUDIT-1a, #1374) -- READ from each product database: its own database user
       in the read-only role si_support_read, NOT in db_owner, the four support grant procedures signed; READ from the
       directory: NOT a member of the database admin group. Not in place = said ('support-app-access|...': its step runs
       again, it makes only the read-only user and the grant). Standing admin found (db_owner / the group, an earlier
       release) = said with who removes it. What could not be read is kept as a note for the health check ("could not be
       checked: ..."), never reported as missing. No Support app in the answers = nothing checked, nothing said. Never throws. #>
    param([Parameter(Mandatory)]$Ctx)
    $bad = New-Object System.Collections.Generic.List[string]
    try {
        $v = $Ctx.Values
        $done = @($Ctx.State['completed']) + @($Ctx.State['pending'].Keys)
        $from = 'support-app-access'
        try { $Ctx.Facts.Remove('supportAppDatabaseNote'); $Ctx.Facts.Remove('supportAppStillAdmin'); $Ctx.Facts.Remove('supportAppStillThere') } catch { }
        if ($done -contains 'support-app-access' -and $done -contains 'pro-schema' -and ([string]$v['supportAppId']).Trim()) {
            $sd = Set-SIInstallSupportAppDatabase -Ctx $Ctx -CheckOnly
            if ($sd) {
                # (at the support level None the user is meant not to be there: that is no fault)
                foreach ($d in @($sd.Databases | Where-Object { $_.State -eq 'missing' -and -not $sd.LevelNone })) { $bad.Add($from + '|' + ('the Invardia Support app has no read-only database user in {0}: {1}' -f $d.Database, $d.Detail)) }
                foreach ($d in @($sd.Databases | Where-Object { $_.State -in 'present', 'granted' -and $_.Signed -ge 0 -and $_.Signed -lt 4 })) { $bad.Add($from + '|' + ('the just-in-time support grant is not in place in {0}: {1} of the 4 procedures are signed' -f $d.Database, $d.Signed)) }
                $owners = @($sd.Databases | Where-Object { $_.Owner } | ForEach-Object { $_.Database })
                if ($owners.Count) { $bad.Add($from + '|' + ('the Invardia Support app still holds STANDING db_owner in {0} -- not the just-in-time state; the update takes it off where the just-in-time grant reads back, else Invardia support (setup\Remove-SISupportStandingAccess.ps1)' -f ($owners -join ', '))) }
                # #1374 (owner 2026-11-25 point 8): an install run AS the Support app has taken it out of the admin group by now
                # (the hand-back, Exit-SIInstallSupportAppAdminGroup) -- still a member = the check FAILS (its step runs again)
                $asSup = Test-SIInstallRunsAsSupportApp -Ctx $Ctx
                if ($asSup -and $sd.Member -and $sd.Member.State -eq 'standing') { $bad.Add($from + '|the Invardia Support app this install runs as is still a member of the database admin group -- the end of the install takes it out (the next run tries again)') }
                $memberNote = if ($sd.Member -and $sd.Member.State -eq 'standing' -and -not $asSup) { ' The Support app is ' + [string]$sd.Member.Detail + '.' } else { '' }
                if ($memberNote) { $Ctx.Facts['supportAppStillAdmin'] = $true }
                # at the level None a user that is still there is said, and left: an install takes nothing away
                $stillText = $(if ($sd.LevelNone) { Get-SIInstallSupportStillThereText -Databases $sd.Databases } else { '' })
                if ($stillText) { $Ctx.Facts['supportAppStillThere'] = $true }
                $Ctx.Facts['supportAppDatabaseNote'] = $(if ($sd.Unchecked) { $(if ($stillText) { $stillText + ' ' } else { '' }) + 'The Invardia Support app''s database access -- ' + [string]$sd.Unchecked + '.' + $memberNote }
                                                         elseif ($stillText) { $stillText + $memberNote }
                                                         elseif ($sd.LevelNone) { ('The support level is None: no Invardia support access.' + $memberNote) }
                                                         elseif ($sd.Ok -and -not $memberNote) { 'The Invardia Support app is in the just-in-time state: its own read-only database user (si_support_read, no db_owner) and the 4 signed support grant procedures were read back from both databases, and the directory says it is not a member of the database admin group.' }
                                                         elseif ($sd.Ok) { 'The Invardia Support app''s own read-only database user (si_support_read, no db_owner) and the 4 signed support grant procedures were read back from both databases.' + $memberNote }
                                                         else { $memberNote.Trim() })
            }
        }
    } catch { try { $Ctx.Facts['supportAppDatabaseNote'] = 'The Invardia Support app''s database access could not be checked: {0}.' -f $_.Exception.Message } catch { } }
    $bad.ToArray()
}

function Set-SIInstallSqlAdminSetAt {
    <# #695: the moment the database server's Entra administrator was set by this install (UTC, round-trip text), so the
       first sign-in after it may wait out a server that does not know its new administrator yet. #>
    param([Parameter(Mandatory)]$Ctx)
    try {
        $now = $(if ($Ctx.Seams -and $Ctx.Seams.Now) { & $Ctx.Seams.Now } else { [datetime]::UtcNow })
        $Ctx.Facts['sqlAdminSetAt'] = ([datetime]$now).ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    } catch { }
}

function Invoke-SIInstallSqlScriptAfterAdmin {
    <# #695 (customer B 2026-10-15): a database script that signs in right after the server's administrator was set. The
       refusal of a token sign-in ("Login failed for user '<token-identified principal>'") that arrives within the first
       minutes after the administrator was set is waited out (30 s at a time, up to 5 minutes, one plain line); every other
       error comes back at once. Returns the script's result. #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$RelativePath, [System.Collections.IDictionary]$Arguments = @{})
    $__siLoginCtx = $Ctx; $__siLoginRel = $RelativePath; $__siLoginArgs = $Arguments
    $setAt = $null; try { $setAt = $Ctx.Facts['sqlAdminSetAt'] } catch { }
    $nowFn = $null; try { $nowFn = $Ctx.Seams.Now } catch { }
    # NOT closures: they run inside Invoke-SISqlLoginRetry and find the variables above in this function's scope
    Invoke-SISqlLoginRetry -Action { Invoke-SIInstallScript -Ctx $__siLoginCtx -RelativePath $__siLoginRel -Arguments $__siLoginArgs } `
        -AdminSetAt $setAt -Now $nowFn -Sleep $Ctx.Seams.Sleep -Print { param([string]$Text) Write-SIInstallConsole -Ctx $__siLoginCtx -Text $Text -Color 'DarkYellow' } `
        -WaitSec 300 -StepSec 30 -WindowSec 900
}

function ConvertTo-SIInstallAlwaysOnText {
    <# PURE (WEBAPP-ONDEMAND-1). The install parameter webAppAlwaysOn as Deploy-SIManagement's -WebAppAlwaysOn: 'true' | 'false',
       '' when it was not given (the product's default applies). #>
    param([System.Collections.IDictionary]$Values)
    if (-not $Values -or -not $Values.Contains('webAppAlwaysOn') -or $null -eq $Values['webAppAlwaysOn'] -or "$($Values['webAppAlwaysOn'])".Trim() -eq '') { return '' }
    $t = "$($Values['webAppAlwaysOn'])".Trim().ToLowerInvariant()
    if ($t -in @('true', '1', 'yes', 'on', '$true')) { return 'true' }
    if ($t -in @('false', '0', 'no', 'off', '$false')) { return 'false' }
    ''
}

function Get-SIInstallSqlTier {
    <#
        #507: the size the Pro databases are created at. The tenant's directory counts (Graph $count: users, groups, service
        principals, devices -- the counts setup sizes the collection jobs by) through the install's Graph seam; a count that
        cannot be read = S1, said in the step's message. A size the customer gives a database later (the portal) is kept:
        the update step never lowers one (Invoke-SISqlTierUpgrade).
    #>
    param([Parameter(Mandatory)]$Ctx)
    $counts = @{}
    foreach ($k in @(@{ N = 'Users'; P = 'users' }, @{ N = 'Groups'; P = 'groups' }, @{ N = 'ServicePrincipals'; P = 'servicePrincipals' }, @{ N = 'Devices'; P = 'devices' })) {
        try {
            $r = Invoke-SIInstallGraph -Ctx $Ctx -Uri ('https://graph.microsoft.com/v1.0/{0}/$count' -f $k.P)
            $n = 0L
            if ($null -ne $r -and [long]::TryParse(("$r" -replace '[^\d]', ''), [ref]$n)) { $counts[$k.N] = $n } else { $counts = $null; break }
        } catch { $counts = $null; break }
    }
    # #1510 (owner 2026-11-29): by tenant size -- a small tenant's Pro database S2, any other (or one not counted) S3; the
    # identity database S0. The same rule the update uses (setup\_shared\SI-SizingRule.ps1 Get-SISizingTenantBand)
    $band = if (Get-Command -Name Get-SISizingTenantBand -ErrorAction SilentlyContinue) { Get-SISizingTenantBand -Counts $counts } else { 'unknown' }
    Get-SISqlDatabaseTier -Objects (Get-SISqlTierObjectCount -Counts $counts) -Band $band
}

function Invoke-SIInstallSqlTierRestCall {
    <#
        #521: the -Rest seam of SI-SqlTier.ps1 (param($Method, $Uri, $Body, $Resource, $Headers) -> @{ Status; Body; Headers },
        setup/_shared/SI-UpdateRest.ps1's contract) answered over ARM through the install's Az seam (Invoke-SIArm) -- so the
        size step of an existing database runs as the person installing (or the support session), and the fake world answers
        it through the seam. ARM only: any other audience is refused (Status 0, said). Never throws: Azure's refusal comes back
        as its HTTP status and message.
    #>
    param([Parameter(Mandatory)]$Ctx, [string]$Method = 'GET', [Parameter(Mandatory)][string]$Uri, $Body, [AllowEmptyString()][string]$Resource = 'https://management.azure.com/', [hashtable]$Headers)
    if ("$Resource" -notlike 'https://management.*' -or $Uri -notlike 'https://management.azure.com/*') {
        return [pscustomobject]@{ Status = 0; Body = ('not an Azure Resource Manager call: {0}' -f $Uri); Headers = @{} }
    }
    $x = [ordered]@{ Method = $Method.ToUpperInvariant(); Path = $Uri }
    if ($null -ne $Body) { $x['Body'] = $(if ($Body -is [string]) { $Body } else { ConvertTo-Json -InputObject $Body -Depth 30 -Compress }) }
    try {
        $o = Invoke-SIInstallAz -Ctx $Ctx -Command 'Invoke-SIArm' -Arguments $x
        [pscustomobject]@{ Status = 200; Body = $(if ($null -ne $o) { ConvertTo-Json -InputObject $o -Depth 30 -Compress } else { '' }); Headers = @{} }
    } catch {
        $st = 0; $resp = $_.Exception.PSObject.Properties['Response']
        if ($resp -and $resp.Value -and $resp.Value.PSObject.Properties['StatusCode']) { try { $st = [int]$resp.Value.StatusCode } catch { $st = 0 } }
        if (-not $st -and "$($_.Exception.Message)" -match 'HTTP Status: (\d{3})') { $st = [int]$Matches[1] }
        [pscustomobject]@{ Status = $st; Body = [string]$_.Exception.Message; Headers = @{} }
    }
}

function Test-SIInstallConnectToInvardia {
    <# PURE. Did this install say yes to "Connect this install to Invardia: health reports + updates on request"? Pro: always
       (its licence is the agreement); Community: the answer connectToInvardia (-ConnectToInvardia), off by default. #>
    param([Parameter(Mandatory)]$Ctx)
    if ([string]$Ctx.Edition -eq 'pro') { return $true }
    [bool]($Ctx.Values -and $Ctx.Values.Contains('connectToInvardia') -and [bool]$Ctx.Values['connectToInvardia'])
}

function Invoke-SIInstallInvardiaKey {
    <#
        #240 -- the install's Invardia install key, at install time. NEVER fails the install; never echoes the key. The SAME
        step for both editions (framework PRO-COMMUNITY-SAME): a Pro install claims with its licence; a Community install claims
        ONLY when its user said yes to "Connect this install to Invardia: health reports + updates on request"
        (connectToInvardia / -ConnectToInvardia) -- { product, tenantId, edition: 'community' }, no licence; without the yes
        NOTHING is sent (no call at all) and the install stays anonymous.
          * the bundle carried installKey -> the key-vault step stored it; no claim;
          * otherwise CLAIM it with the licence: POST /api/install-keys/claim { product, tenantId, licence }, the tenant being
            the 'tid' of the installing person's own Azure token (never config). Stored in the Key Vault (SI-Invardia-InstallKey);
            the returned updates endpoint/header go into the update state (SI-Update-State) for the updater.
        A refused claim is reported (a 409 = another installation of the tenant holds the key: Get-SIInvardiaKeyExistsText); the updater also claims a key when none is stored.
        Seams (tests): $ctx.Seams.InvardiaClaimHttp { param($Uri, $Body) } replaces the HTTP call.
        Returns @{ Message; Warn }.
    #>
    param([Parameter(Mandatory)]$Ctx)
    # a Community install without the yes: no call at all (framework PRO-COMMUNITY-SAME, opt-in)
    if ([string]$Ctx.Edition -ne 'pro' -and -not (Test-SIInstallConnectToInvardia -Ctx $Ctx)) {
        return [pscustomobject]@{ Message = 'Not connected to Invardia (the default): nothing that identifies this install is sent; it still takes the release of its update ring every night. Connect it later with the setting SI_Invardia_Connect.'; Warn = $false; Skipped = $true }
    }
    if ($Ctx.InstallKey) {
        if ($Ctx.Facts['installKeyStored']) { return [pscustomobject]@{ Message = 'The Invardia install key from your installation page is in the Key Vault; no key was claimed.'; Warn = $false } }
        return [pscustomobject]@{ Message = 'The Invardia install key from your installation page was not stored (see the Key Vault step).'; Warn = $true }
    }
    try {
        $client = [IO.Path]::Combine($Ctx.SIRoot, 'engine', '_shared', 'SI-InvardiaUpdate.ps1')
        if (-not (Test-Path -LiteralPath $client)) { return [pscustomobject]@{ Message = 'This package has no Invardia update client; no install key was claimed.'; Warn = $false } }
        . $client
        $vault = $Ctx.Names.KeyVault
        $c = $Ctx
        $s = @{
            ReadSecret  = {
                param([string]$Name)
                $sec = Invoke-SIInstallAz -Ctx $c -Command 'Get-SIAzKeyVaultSecret' -Arguments ([ordered]@{ VaultName = $vault; Name = $Name; ErrorAction = 'SilentlyContinue' })
                $v = Get-SIInstallProp $sec 'SecretValue'
                if ($v -is [System.Security.SecureString]) { return (New-Object System.Net.NetworkCredential('', $v)).Password }
                $null
            }
            WriteSecret = {
                param([string]$Name, [string]$Value)
                $null = Invoke-SIInstallAz -Ctx $c -Command 'Set-SIAzKeyVaultSecret' -Arguments ([ordered]@{ VaultName = $vault; Name = $Name; SecretValue = (ConvertTo-SecureString -String $Value -AsPlainText -Force); ErrorAction = 'Stop' })
            }
            # the REAL tenant: the 'tid' of the installing person's own token, never config
            TenantId    = {
                $tok = [string](& $c.Seams.Token 'https://management.azure.com/')
                try { $p = $tok.Split('.')[1].Replace('-', '+').Replace('_', '/'); while ($p.Length % 4) { $p += '=' }; [string](([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json).tid) } catch { $null }
            }
        }
        if ($Ctx.Seams['InvardiaClaimHttp']) { $s.ClaimHttp = $Ctx.Seams['InvardiaClaimHttp'] }
        # framework UPDATE-RETRY-AFTER-1: a 503 / 429 claim is asked again -- the person sees each wait (and tests never sleep)
        $s.RetryOnWait = { param($st, $sec, $att) Write-SIInstallConsole -Ctx $c -Text ('      Invardia is busy -- asking again in {0} s (attempt {1} of 3)' -f $sec, ($att + 1)) -Color 'Yellow' }
        if ($Ctx.Seams['Sleep']) { $s.RetrySleep = { param($sec) & $c.Seams.Sleep $sec } }
        $community = ([string]$Ctx.Edition -ne 'pro')
        $lic = if ($community) { '' } else { [IO.File]::ReadAllText($Ctx.LicencePath).Trim() }
        $state = ConvertFrom-SIInvardiaUpdateState -Json (& $s.ReadSecret 'SI-Update-State')
        $r = Request-SIInvardiaInstallKey -State $state -Seams $s -Licence $lic -Community:$community -NowUtc (& $Ctx.Seams.Now)
        $lic = $null
        if ($r.Action -ne 'present') { try { & $s.WriteSecret 'SI-Update-State' (ConvertTo-SIInvardiaUpdateStateJson -State $state) } catch { } }
        $Ctx.Facts['installKeyClaim'] = $r.Action
        switch ($r.Action) {
            'claimed' { return [pscustomobject]@{ Message = 'The Invardia install key was claimed and stored in the Key Vault; updates come from Invardia.'; Warn = $false } }
            'present' { return [pscustomobject]@{ Message = 'The Invardia install key is in the Key Vault already.'; Warn = $false } }
            'tenant-known' { return [pscustomobject]@{ Message = ('This install was not connected to Invardia: {0}.' -f $r.Reason); Warn = $true } }
            'exists' { return [pscustomobject]@{ Message = ('{0}.' -f $r.Reason.TrimEnd('.')); Warn = (-not $r.HasKey) } }
            'waiting' { return [pscustomobject]@{ Message = 'Invardia asked to try the connection again later -- the updater claims the install key on a later run.'; Warn = $false } }
            { $_ -in 'conflict', 'forbidden', 'invalid' } { return [pscustomobject]@{ Message = ('The Invardia install key was NOT claimed: {0}' -f $r.Reason); Warn = $true } }
            # an earlier refusal, not asked again: this install gets no key by itself, so nobody may read that it comes later
            'held' { return [pscustomobject]@{ Message = ('The Invardia install key was NOT claimed: {0}' -f $r.Reason); Warn = $true } }
            default { return [pscustomobject]@{ Message = ('The Invardia install key was not claimed now ({0}); the updater claims it on its first run.' -f $r.Reason); Warn = $false } }
        }
    } catch {
        [pscustomobject]@{ Message = ('The Invardia install key was not claimed now ({0}); the updater claims it on its first run.' -f (Protect-SIInstallText $_.Exception.Message)); Warn = $false }
    }
}

function Invoke-SIInstallSupportQueryRegister {
    <#
        3.1.99 (framework PRIVATE-SUPPORT-READ-1, SUPPORT-QUERY): THE SETUP'S registration of the read identity at Invardia
        (Register-SISupportQueryIdentity, setup\_shared\SI-SupportQuerySetup.ps1), right after the identity is read back. The
        install key: the one from the installation page (in memory), else the one stored in the install's Key Vault
        (SI-Invardia-InstallKey, as the key claim reads it); the install's lasting id: SI-InstallId, read only. Never fails the
        install, never says the key; the next update registers it again. -Ctx.Seams (tests): SupportQueryReadSecret
        { param($Name) }, SupportQueryHttp (Register-SISupportQueryIdentity's -Http). Returns its result, or $null.
    #>
    param([Parameter(Mandatory)]$Ctx, [AllowEmptyString()][string]$ObjectId = '')
    try {
        if (-not (Get-Command -Name Register-SISupportQueryIdentity -ErrorAction SilentlyContinue)) { return $null }
        $c = $Ctx
        $read = $Ctx.Seams['SupportQueryReadSecret']
        if (-not $read) {
            $vault = [string]$Ctx.Names.KeyVault
            $read = {
                param([string]$Name)
                $sec = Invoke-SIInstallAz -Ctx $c -Command 'Get-SIAzKeyVaultSecret' -Arguments ([ordered]@{ VaultName = $vault; Name = $Name; ErrorAction = 'SilentlyContinue' })
                $v = Get-SIInstallProp $sec 'SecretValue'
                if ($v -is [System.Security.SecureString]) { return (New-Object System.Net.NetworkCredential('', $v)).Password }
                $null
            }   # no GetNewClosure(): a closure cannot see the install's dot-sourced helpers (SetupLessons564); $c/$vault are read from this function's scope
        }
        # 3.1.123: a key -- given to this run or stored -- only at Pro, or with this run's yes to "Connect this install to Invardia"; else the updater registers it by the full
        # rule (a yes given earlier, a licence that counts here) at its next run
        $key = ''; $mayKey = [bool](Test-SIInstallConnectToInvardia -Ctx $Ctx)
        if ($mayKey) { $key = ([string]$Ctx.InstallKey).Trim() }
        if ($mayKey -and -not $key) { try { $key = ([string](& $read 'SI-Invardia-InstallKey')).Trim() } catch { $key = '' } }
        if (-not (Get-Command -Name Get-SIInvardiaInstallId -ErrorAction SilentlyContinue)) {
            $idLib = [IO.Path]::Combine($Ctx.SIRoot, 'engine', '_shared', 'SI-InvardiaInstallId.ps1'); if (Test-Path -LiteralPath $idLib) { . $idLib }
        }
        $iid = if (Get-Command -Name Get-SIInvardiaInstallId -ErrorAction SilentlyContinue) { Get-SIInvardiaInstallId -ReadSecret $read } else { '' }
        $a = @{ ObjectId = $ObjectId; InstallKey = $key; InstallId = $iid }
        if ($Ctx.Seams['SupportQueryHttp']) { $a.Http = $Ctx.Seams['SupportQueryHttp'] }
        $r = Register-SISupportQueryIdentity @a
        $key = $null
        $r
    } catch { [pscustomobject]@{ Ok = $false; Warn = $true; Line = ('support query: the read identity is not registered at Invardia ({0}) -- the next update registers it again (si-upd-0820)' -f $_.Exception.GetType().Name) } }
}

function Get-SIInstallUpdateSource {
    <# The updater job's -Source: ONE update client for both editions (framework PRO-COMMUNITY-SAME) -- the package carries it
       (container\updater\_shared\SI-UpdaterInvardia.ps1, Test-Path only, never loaded here) and -Edition only records which
       manifest address an unlicensed install asks: 'community' for a Community install, 'invardia' otherwise; '' when the
       package carries no update client. Never decided by which other files the package carries. #>
    param([Parameter(Mandatory)][string]$SIRoot, [AllowEmptyString()][string]$Edition = '')
    if (-not (Test-Path -LiteralPath ([IO.Path]::Combine($SIRoot, 'container', 'updater', '_shared', 'SI-UpdaterInvardia.ps1')))) { return '' }
    if ("$Edition".Trim().ToLowerInvariant() -eq 'community') { return 'community' }
    'invardia'
}

function Test-SIInstallUpdateClientPresent {
    <# Does this package carry the update client (one for both editions)? Install-SIUpdaterJob refuses without it. Looked up with Test-Path only -- never loaded here. #>
    param([Parameter(Mandatory)][string]$SIRoot)
    [bool](Get-SIInstallUpdateSource -SIRoot $SIRoot)
}

function Get-SIInstallSqlFqdn { param([Parameter(Mandatory)]$Ctx) '{0}.database.windows.net' -f $Ctx.Names.SqlServer }

function Get-SIInstallProConfigSettings {
    <# PURE apart from reading $ctx. The Pro database settings in the install's config (names are known before the server exists). #>
    param([Parameter(Mandatory)]$Ctx)
    $fqdn = Get-SIInstallSqlFqdn -Ctx $Ctx
    $s = [ordered]@{
        SI_ProSqlServer         = $fqdn
        SI_ProSqlDatabase       = $script:SIInstallProDatabase
        SI_LedgerSqlServer      = $fqdn
        SI_LedgerDatabase       = $script:SIInstallLedgerDatabase
        SI_VulnSync_Target      = 'Sql'
        SI_VulnSync_SqlServer   = $fqdn
        SI_VulnSync_SqlDatabase = $script:SIInstallProDatabase
    }
    if ($Ctx.Facts['webAppId']) { $s['SI_Management_AppId'] = [string]$Ctx.Facts['webAppId'] }
    # #417: the update ring the install follows (the wizard's updateRing; none = 3), and the updater job once it exists
    # INSTALL-1 point 4: only a KNOWN ring is written (given, on record, or read and none = 3); not read yet / not readable = none
    $ringNow = Get-SIInstallUpdateRing -Ctx $Ctx
    if ($null -ne $ringNow) { $s['SI_UpdateRing'] = $ringNow }
    if ($Ctx.Facts['updaterJob']) { $s['SI_Bootstrap_UpdaterJob'] = [string]$Ctx.Facts['updaterJob'] }
    # framework PRO-COMMUNITY-SAME (opt-in, owner 2026-11-11): "Connect this install to Invardia: health reports + updates on
    # request" -- ON for a Pro install (its licence is the agreement), for a Community install only when the answers say yes
    # (connectToInvardia: the installer's question, -ConnectToInvardia unattended). Off = nothing that
    # identifies the install leaves it (engine\_shared\SI-InvardiaConnect.ps1).
    # (DATA-SI3-030: the edition this install IS is RECORDED in the database -- cfg.InstallState 'Edition' through
    # cfg.InstallEditionSet, Write-SIInstallSettingsToDatabase -- never a setting)
    $s['SI_Invardia_Connect'] = $(if ([string]$Ctx.Edition -eq 'pro' -or ($Ctx.Values -and $Ctx.Values.Contains('connectToInvardia') -and [bool]$Ctx.Values['connectToInvardia'])) { $true } else { $false })
    $s
}

function Get-SIInstallUpdateRing {
    <#
        PURE apart from reading -Ctx. #417 + framework INSTALL-1 point 4 (changed 2026-12-06: "-UpdateRing has no literal
        default"): the release ring this install run records --
          1. the updateRing GIVEN for this run (-UpdateRing / config.json; the Pro launcher passes the ring Invardia has on
             record for the installation), else
          2. the ring the install already has ON RECORD in its own database (Read-SIInstallRecordedRing, kept for THIS run
             only in Ctx.Cache['recordedRing']) -- a RE-RUN never resets an existing ring, else
          3. ring 3 (broad) -- ONLY when that read SUCCEEDED and found nothing (a new install).
        $null = NOT KNOWN: the read was not done yet, or it FAILED -- then NO ring is written anywhere (the caller skips the
        ring record and the configuration's ring; the updater job gets none and uses the ring on record).
        -Values alone (no -Ctx): the answer in -Values, else 3 (the older call shape).
    #>
    param([System.Collections.IDictionary]$Values, $Ctx)
    if ($Ctx) {
        $Values = $Ctx.Values
        $given = @($Ctx.Explicit) -contains 'updateRing' -and $Values -and "$($Values['updateRing'])".Trim()
        if ($given) { return [int]$Values['updateRing'] }
        $c = $null; if ($Ctx.Cache -and $Ctx.Cache.Contains('recordedRing')) { $c = "$($Ctx.Cache['recordedRing'])".Trim() }
        if ($null -eq $c -or $c -eq 'failed') { return $null }
        if ($c -match '^[0-3]$') { return [int]$c }
        return 3
    }
    if (-not $Values) { return 3 }
    $r = $Values['updateRing']
    if ($null -eq $r -or "$r".Trim() -eq '') { return 3 }
    [int]$r
}

function ConvertFrom-SIInstallRecordedRingText {
    <# PURE. The database's answer of Get-SIInstallRecordedRingSql -> 0..3, or $null: 'R|<cfg.InstallState Ring JSON>' (the
       ring on record, { "ring": n, ... }) or 'S|<SI_UpdateRing ValueJson>' (the admin's setting). #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $t = "$Text".Trim()
    if ($t -notmatch '^(?<k>[RS])\|(?<v>.*)$') { return $null }
    $v = $Matches['v']; $o = $null
    try { $o = $v | ConvertFrom-Json -ErrorAction Stop } catch { $o = $v }
    if ($Matches['k'] -eq 'R') { if ($o -and $o.PSObject.Properties['ring']) { $o = $o.ring } else { return $null } }
    $s = "$o".Trim().ToLowerInvariant() -replace '^(ring\s*|r)', ''
    if ($s -match '^[0-3]$') { return [int]$s }
    $null
}

function Get-SIInstallRecordedRingSql {
    <# The install's ring on record, in ONE scalar: the cfg.InstallState 'Ring' row first (what the install / its updater
       recorded), else the admin's SI_UpdateRing setting; NULL when neither (a new database). Reads only. #>
    @'
SET NOCOUNT ON;
DECLARE @r nvarchar(max) = NULL;
IF OBJECT_ID('cfg.InstallState') IS NOT NULL SELECT TOP (1) @r = N'R|' + Value FROM cfg.InstallState WHERE Name = N'Ring';
IF @r IS NULL AND OBJECT_ID('cfg.Setting') IS NOT NULL SELECT TOP (1) @r = N'S|' + ValueJson FROM cfg.Setting WHERE Name = N'SI_UpdateRing' AND Scope = N'solution';
SELECT @r;
'@
}

function Read-SIInstallRecordedRing {
    <#
        Framework INSTALL-1 point 4 (2026-12-06): the ring this install already has on record, read from its own Pro database
        (Get-SIInstallRecordedRingSql) as the person installing (inside Use-SIInstallUserSqlToken -- also for an install
        that runs as an application) and kept for THIS RUN ONLY in Ctx.Cache['recordedRing'] (never in the saved state: a
        -Resume reads it again, so a ring changed in between is followed): '0'-'3' = on record, '' = read and nothing on
        record (ring 3), 'failed' = NOT read -- then no ring is written in this run (Get-SIInstallUpdateRing answers $null),
        said once -- except on a database THIS run created (a first install: nothing can be on record, ring 3). Not read when -UpdateRing was given. -Query { param($Sql) } -> the scalar (tests). Never throws. Returns
        the ring on record or $null.
    #>
    param([Parameter(Mandatory)]$Ctx, [scriptblock]$Query)
    if (@($Ctx.Explicit) -contains 'updateRing' -and $Ctx.Values -and "$($Ctx.Values['updateRing'])".Trim()) { return $null }
    if (-not $Ctx.Cache) { $Ctx.Cache = [ordered]@{} }
    if ($Ctx.Cache.Contains('recordedRing')) { $k = "$($Ctx.Cache['recordedRing'])".Trim(); if ($k -match '^[0-3]$') { return [int]$k } else { return $null } }
    $ring = $null
    try {
        if (-not $Query) { $Query = { param($Sql) Use-SIInstallUserSqlToken -Ctx $Ctx -Action { Invoke-SIInstallSql -Ctx $Ctx -Server (Get-SIInstallSqlFqdn -Ctx $Ctx) -Database $script:SIInstallProDatabase -Mode 'scalar' -Query $Sql } } }
        $ring = ConvertFrom-SIInstallRecordedRingText -Text ([string](@(& $Query (Get-SIInstallRecordedRingSql)) | Select-Object -Last 1))
        $Ctx.Cache['recordedRing'] = $(if ($null -ne $ring) { [string]$ring } else { '' })
    } catch {
        $ring = $null
        if ($Ctx.Cache['sqlServerCreatedThisRun']) {
            # a database this very run created cannot hold another ring: nothing on record (ring 3), as a read that found none
            $Ctx.Cache['recordedRing'] = ''
        } else {
            $Ctx.Cache['recordedRing'] = 'failed'
            Write-SIInstallConsole -Ctx $Ctx -Text ('The update ring on record could not be read ({0}) -- this run writes NO update ring: the install keeps the ring it has. To set one: setup\Set-SIInstallRing.ps1 -Ring <1-3>, or run the install again with -UpdateRing <1-3>.' -f $_.Exception.Message) -Color Yellow
        }
    }
    $ring
}

function Get-SIInstallUpdateRingNote {
    <#
        PURE apart from reading $Ctx. #564 (PIM's install at customer I: a managed install silently fell to ring 3): the update ring
        comes from the CLAIMED install's configuration (config.json from Invardia: the installation page's answer). When it
        carried none, the ring on record is kept (INSTALL-1 point 4, 2026-12-06) and SAID; with none on record ring 3 is used
        and SAID; a ring that could not be read is SAID -- never a silent default. '' when it was given.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $given = @($Ctx.Explicit) -contains 'updateRing' -and "$($Ctx.Values['updateRing'])".Trim()
    if ($given) { return '' }
    $rec = $null; if ($Ctx.Cache -and $Ctx.Cache.Contains('recordedRing')) { $rec = "$($Ctx.Cache['recordedRing'])".Trim() }
    if ($rec -match '^[0-3]$') { return (' No update ring was given, so the install keeps update ring {0} it has on record -- -UpdateRing changes it.' -f $rec) }
    if ($rec -eq 'failed') { return ' The update ring on record could not be read, so no update ring was written in this run -- the install keeps the ring it has (setup\Set-SIInstallRing.ps1 -Ring <1-3> sets one).' }
    ' The installation''s configuration carried no update ring, so ring 3 (broad) is used -- change it on the Settings page (Update ring) if this install should get releases earlier.'
}

function Get-SIInstallSqlSid {
    <# PURE. An Entra principal's SQL SID from its client id: the 16 bytes in [guid]::ToByteArray() order, as hex. #>
    param([Parameter(Mandatory)][string]$ClientId)
    '0x' + ((([guid]$ClientId).ToByteArray() | ForEach-Object { $_.ToString('X2') }) -join '')
}

function Set-SIInstallSqlAppAdmin {
    <#
        #616 (a new install through the Invardia Support app, 2026-10-12). An install signed in as an APPLICATION is made
        the database server's Entra administrator ITSELF for the install's database steps. Azure SQL did not accept the
        application as administrator through the admin GROUP it had just been added to: it signed in to master as an
        ordinary principal and every product database answered "Login failed for user '<token-identified principal>'",
        20 minutes on, with the group in the token. The group is made the administrator again when the last database
        step is done (Restore-SIInstallSqlAdminGroup). A person installing is not touched (a person signs in through the
        group). Safe to repeat; a server that cannot be read is left as it is.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $facts = $null; try { $facts = $Ctx.Facts } catch { }
    if (-not ($facts -is [System.Collections.IDictionary]) -or -not $Ctx.Names) { return }
    if (-not (Test-SIInstallSignedInAsApp -Ctx $Ctx)) { return }
    $acct = [string]$Ctx.Facts['account']
    if ($acct -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { return }
    # (the sign-in step refused it already: this holds it for every other way here)
    $supNo = Get-SIInstallSupportAppRefusal -Ctx $Ctx
    if ($supNo) { throw (New-SIInstallFailure -Message $supNo -ActionText 'Run the same command signed in as a person who has the rights at the customer (Owner of the subscription):' -Command $Ctx.ResumeCommand) }
    $n = $Ctx.Names
    $cur = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SISqlServerEntraAdmin' -Arguments ([ordered]@{ ResourceGroupName = $n.ResourceGroup; Name = $n.SqlServer })
    if (-not $cur.Ok) {
        # "could not read" is not "none set": said, and the server is left as it is
        Write-SIInstallConsole -Ctx $Ctx -Text ('      the administrator of the database server {0} could not be read ({1}) -- it is left as it is' -f $n.SqlServer, $cur.Error) -Color 'Yellow'
        return
    }
    if (-not $cur.Value) { return }
    # the application by its client id AND recorded as an application (a server that names it under another kind is set again)
    $kind = [string](Get-SIInstallProp $cur.Value 'PrincipalType')
    if ([string]$cur.Value.Sid -ieq $acct -and (-not $kind -or $kind -ieq 'Application')) { $Ctx.Facts['sqlAdminIsInstallApp'] = $true; return }
    $upn = [string]$Ctx.Facts['userPrincipalName']
    $r = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Set-SISqlServerEntraAdmin' -Arguments ([ordered]@{ ResourceGroupName = $n.ResourceGroup; Name = $n.SqlServer
            AdminName = $(if ($upn) { $upn } else { $acct }); AdminSid = $acct; AdminType = 'Application' })
    if (-not $r.Ok) {
        throw (New-SIInstallFailure -Message ('The application this install runs as could not be made the administrator of the database server {0} for the install''s database steps: {1}' -f $n.SqlServer, $r.Error) `
            -ActionText 'Run the install command again: it continues from this step.' -Command $Ctx.ResumeCommand)
    }
    $Ctx.Facts['sqlAdminIsInstallApp'] = $true
    Set-SIInstallSqlAdminSetAt -Ctx $Ctx   # #695
    Write-SIInstallConsole -Ctx $Ctx -Text ('      the application this install runs as is the administrator of {0} for the install''s database steps (was {1}); the admin group is the administrator again when they are done' -f $n.SqlServer, [string]$cur.Value.Login)
    # the server takes a moment to know its new administrator
    & $Ctx.Seams.Sleep 30
}

function Set-SIInstallSqlAzureServicesRule {
    <#
        #616: the database server's rule that lets Azure services in (AllowAllWindowsAzureIps, 0.0.0.0) -- the install's
        own jobs and its web app reach the database through it; there is no public rule for anything else. SET AND
        CHECKED: its result used to be thrown away, and on a new customer install it was sent while the server was still
        being made -- no rule existed, the web app answered "Something went wrong" (SQL 40615, "Client with IP address
        ... is not allowed") and every job failed on its settings. Safe to repeat; throws with the reason when it cannot
        be set.
    #>
    param([Parameter(Mandatory)]$Ctx)
    # #866 (owner: "we will not allow fw option or exceptions"): a PRIVATE install's database has no public access and gets
    # NO firewall rule -- its jobs and web app reach it through its private endpoint
    if ([bool]$Ctx.Values['privateNetwork']) { return }
    $n = $Ctx.Names
    $a = [ordered]@{ ResourceGroupName = $n.ResourceGroup; ServerName = $n.SqlServer; Name = 'AllowAllWindowsAzureIps'; StartIpAddress = '0.0.0.0'; EndIpAddress = '0.0.0.0'
                     SubscriptionId = [string]$Ctx.Values['subscriptionId'] }
    $r = $null; $why = ''
    for ($try = 1; $try -le 4; $try++) {
        $r = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Set-SISqlFirewallRule' -Arguments $a
        if ($r.Ok) {
            # READ BACK: the rule Azure HAS, not the request it accepted
            $back = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SISqlFirewallRule' -Arguments ([ordered]@{ ResourceGroupName = $a.ResourceGroupName; ServerName = $a.ServerName; Name = $a.Name; SubscriptionId = $a.SubscriptionId })
            if ($back.Ok -and [string](Get-SIInstallProp (Get-SIInstallProp $back.Value 'properties') 'startIpAddress') -eq '0.0.0.0') { return }
            $why = $(if ($back.Ok) { 'Azure accepted the rule, but it is not there when read back' } else { 'the rule could not be read back: ' + $back.Error })
        } else {
            $why = [string]$r.Error
            # a refusal is not waited for: only a server that is not there yet / still busy is tried again
            if ($why -match '(?i)AuthorizationFailed|does not have authorization|HTTP Status: 40[13]\b|RequestDisallowedByPolicy') { break }
        }
        if ($try -lt 4) { & $Ctx.Seams.Sleep 15 }
    }
    throw (New-SIInstallFailure -Message ('The database server {0} could not be opened to the install''s own jobs and web app (the rule AllowAllWindowsAzureIps): {1}' -f $n.SqlServer, $why) `
        -ActionText 'Run the install command again: it continues from this step.' -Command $Ctx.ResumeCommand)
}

function Get-SIInstallSqlPrivateShapeCheck {
    <#
        #1091: the end-of-install check of a PRIVATE install's database server -- the private shape, never the public rule:
          * NO AllowAllWindowsAzureIps rule (its presence lets every Azure address in -- owner: "we cannot have anything public");
          * public network access Disabled, and a private endpoint whose connection is Approved (once the private-network
            step has run: before it, the server is still open by design).
        -RuleRead = the result of the rule's read (Invoke-SIInstallArmTry Get-SISqlFirewallRule). Each problem is
        'private-network|<sentence>' -- that step closes the server and takes the rule away. Something that could not be
        READ is not reported. Never throws.
    #>
    param([Parameter(Mandatory)]$Ctx, $RuleRead, [string[]]$Done = @())
    $out = New-Object System.Collections.Generic.List[string]
    try {
        $n = $Ctx.Names; $srv = [string]$n.SqlServer
        if ($RuleRead -and $RuleRead.Ok -and $RuleRead.Value) {
            $out.Add('private-network|' + ('the database server {0} has the rule AllowAllWindowsAzureIps, which lets every Azure address in -- a private install must not have it (its jobs and web app reach the database through its private endpoint)' -f $srv))
        }
        if (@($Done) -contains 'private-network') {
            $s = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SISqlServerNetworkShape' -Arguments ([ordered]@{ ResourceGroupName = [string]$n.ResourceGroup; ServerName = $srv })
            if (-not $s.Ok) { $Ctx.Facts['sqlShapeNotRead'] = $true }
            if ($s.Ok -and $s.Value) {
                $pna = [string](Get-SIInstallProp $s.Value 'PublicNetworkAccess')
                if ($pna -ne 'Disabled') { $out.Add('private-network|' + ('the database server {0} still accepts connections from outside your network (public network access {1}) -- a private install has it Disabled' -f $srv, $(if ($pna) { $pna } else { 'not set, which Azure takes as Enabled' }))) }
                $ok = @(@(Get-SIInstallProp $s.Value 'PrivateEndpoints') | Where-Object { $_ -and [string](Get-SIInstallProp $_ 'Status') -eq 'Approved' })
                if (-not $ok.Count) { $out.Add('private-network|' + ('the database server {0} has no approved private endpoint -- the install''s jobs and web app cannot reach it from inside your network' -f $srv)) }
            }
        }
    } catch { }
    $out.ToArray()
}

function Remove-SIInstallSqlAzureServicesRule {
    <#
        #1091: a PRIVATE install's database server carries NO AllowAllWindowsAzureIps rule. The install never makes it on a
        private install (Set-SIInstallSqlAzureServicesRule, the web app's deploy, the updater: none of them); one that is
        there anyway (left from before the install went private) is taken away by the private-network step once the
        server's public access is closed, and READ BACK. Returns a line for the step's result ('' = nothing to do); a
        removal that fails says so -- never throws.
    #>
    param([Parameter(Mandatory)]$Ctx)
    try {
        if (-not [bool]$Ctx.Values['privateNetwork']) { return '' }
        $a = [ordered]@{ ResourceGroupName = [string]$Ctx.Names.ResourceGroup; ServerName = [string]$Ctx.Names.SqlServer; Name = 'AllowAllWindowsAzureIps' }
        $have = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SISqlFirewallRule' -Arguments $a
        if (-not $have.Ok) { return ('the database server''s rule AllowAllWindowsAzureIps could not be read: {0}' -f $have.Error) }
        if (-not $have.Value) { return '' }
        $rm = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Remove-SISqlFirewallRule' -Arguments $a
        $back = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SISqlFirewallRule' -Arguments $a
        if ($rm.Ok -and $back.Ok -and -not $back.Value) { return ('the database server {0}: the rule AllowAllWindowsAzureIps removed (read back) -- a private install has no public rule' -f $a.ServerName) }
        ('the database server {0} still has the rule AllowAllWindowsAzureIps -- it could not be removed{1}' -f $a.ServerName, $(if (-not $rm.Ok) { ': ' + $rm.Error } else { '' }))
    } catch { [string]$_.Exception.Message }
}

function Add-SIInstallSqlAdminGroupTrust {
    <# SQLADMIN-SUPPORT-NEVER-1 (H1): what setup/Set-SISqlAdminGroup.ps1 needs to tell the Support app apart at THIS install -- the
       Support app id the answers record (-SupportAppId) and, when the install runs as its OWN application (never the Support
       app), that application confirmed as the current administrator it set itself (-ConfirmCurrentAdmin = its client id, the
       sid the server records). -Arguments is changed and returned. #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][System.Collections.IDictionary]$Arguments)
    $sup = ''; try { $sup = ([string]$Ctx.Values['supportAppId']).Trim() } catch { }
    if ($sup) { $Arguments['SupportAppId'] = @($sup) }
    $asApp = $false; try { $asApp = (Test-SIInstallSignedInAsApp -Ctx $Ctx) -and -not (Test-SIInstallRunsAsSupportApp -Ctx $Ctx) } catch { $asApp = $false }
    $acct = ''; try { $acct = ([string]$Ctx.Facts['account']).Trim() } catch { }
    # its client id (the sid the server records) -- never 'MSI' (a system-assigned identity whose id could not be read): then the
    # login name this install gave the server's administrator (its UPN, else its object id), which the script takes too
    $confirm = if ($acct -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { $acct } else {
        $upn = ''; try { $upn = ([string]$Ctx.Facts['userPrincipalName']).Trim() } catch { }
        $oid = ''; try { $oid = ([string]$Ctx.Facts['userObjectId']).Trim() } catch { }
        if ($upn) { $upn } else { $oid } }
    if ($asApp -and $confirm) { $Arguments['ConfirmCurrentAdmin'] = $confirm }
    $Arguments
}

function Get-SIInstallSqlAdminGroupArgs {
    <# The arguments of setup/Set-SISqlAdminGroup.ps1 for this install: the admin group (grp-si-sql-admins, or the
       customer's own group by its id) with the installing identity as a member. Throws when a named group is not found. #>
    param([Parameter(Mandatory)]$Ctx)
    $v = $Ctx.Values; $n = $Ctx.Names
    $ga = [ordered]@{ SqlServerName = $n.SqlServer; ResourceGroupName = $n.ResourceGroup; SubscriptionId = [string]$v['subscriptionId']; MemberObjectIds = @([string]$Ctx.Facts['userObjectId']) }
    if ($v['sqlAdminGroupId']) {
        $g = $null; try { $g = Invoke-SIInstallGraph -Ctx $Ctx -Uri ('https://graph.microsoft.com/v1.0/groups/{0}?$select=id,displayName' -f $v['sqlAdminGroupId']) } catch { }
        if (-not $g) { throw (New-SIInstallFailure -Message ('The database admin group {0} was not found (or your account cannot read it).' -f $v['sqlAdminGroupId']) -ActionText 'Check the group id in the wizard, or leave it empty to use grp-si-sql-admins.') }
        $ga.GroupName = [string](Get-SIInstallProp $g 'displayName')
    }
    # framework §5.5 / §12.11c (Invardia ruling 2026-11-07): a NEW group is created under its STANDARD name from the start --
    # grp-si-sql-admins in both editions (framework PRO-COMMUNITY-SAME) -- never a display name of its own. A display name
    # is passed only when an install record carries one that differs (an install from before keeps what it has).
    elseif ($n -is [System.Collections.IDictionary]) {
        # the names table's group (an existing Community install recorded grp-si-community-sql-admins and keeps it)
        $gn = Get-SIInstallSqlAdminGroupName -Names $n
        if ($gn -cne 'grp-si-sql-admins') { $ga.GroupName = $gn }
        if ($n.Contains('SqlAdminGroupDisplayName') -and [string]$n['SqlAdminGroupDisplayName'] -and [string]$n['SqlAdminGroupDisplayName'] -cne $gn) { $ga.DisplayName = [string]$n['SqlAdminGroupDisplayName'] }
    }
    Add-SIInstallSqlAdminGroupTrust -Ctx $Ctx -Arguments $ga
}

function Get-SIInstallSqlAdminGroupName {
    <# PURE. The name this install's SQL admin group is looked up and created by: the names table's SqlAdminGroupName
       (grp-si-sql-admins for every new install, both editions -- framework PRO-COMMUNITY-SAME; an existing Community install's
       record keeps grp-si-community-sql-admins), else grp-si-sql-admins (a table made before the key existed). #>
    param([AllowNull()]$Names)
    $g = ''
    if ($Names -is [System.Collections.IDictionary]) { if ($Names.Contains('SqlAdminGroupName')) { $g = [string]$Names['SqlAdminGroupName'] } }
    elseif ($null -ne $Names -and $Names.PSObject.Properties['SqlAdminGroupName']) { $g = [string]$Names.SqlAdminGroupName }
    if ("$g".Trim()) { "$g".Trim() } else { 'grp-si-sql-admins' }
}

function Restore-SIInstallSqlAdminGroup {
    <# #616: after the last database step of an install that ran as an application, the admin GROUP is the database
       server's administrator again (Set-SISqlAdminGroup, safe to repeat). Returns '' when done or not needed, else the
       reason it could not be done -- the install does not fail on it; the application stays the administrator until
       the command is run again. #>
    param([Parameter(Mandatory)]$Ctx)
    $facts = $null; try { $facts = $Ctx.Facts } catch { }
    if (-not ($facts -is [System.Collections.IDictionary])) { return '' }
    if (-not (Test-SIInstallSignedInAsApp -Ctx $Ctx)) { return '' }
    # only when this install (this run or an earlier one -- the fact is kept in the state) made the application the administrator
    if (-not [bool]$facts['sqlAdminIsInstallApp']) { return '' }
    try {
        $r = Invoke-SIInstallScript -Ctx $Ctx -RelativePath 'setup/Set-SISqlAdminGroup.ps1' -Arguments (Get-SIInstallSqlAdminGroupArgs -Ctx $Ctx)
        if ($r.Error) { return [string]$r.Error }
        $Ctx.Facts['sqlAdminIsInstallApp'] = $false
        # #1374 (owner 2026-11-25, point 8: "Remove it at install end"): the hand-back keeps today's administrator as a member
        # of the group -- the Support app this install runs as leaves it again here
        $null = Exit-SIInstallSupportAppAdminGroup -Ctx $Ctx
        ''
    } catch { [string]$_.Exception.Message }
}

function Test-SIInstallRunsAsSupportApp {
    <# PURE apart from reading $Ctx. $true when this install is signed in AS the Invardia Support app: an application whose
       client id is the answers' supportAppId, or the Support session's own sign-in (signInMethod Support). #>
    param([Parameter(Mandatory)]$Ctx)
    try {
        if (-not (Test-SIInstallSignedInAsApp -Ctx $Ctx)) { return $false }
        $acct = ([string]$Ctx.Facts['account']).Trim()
        $sup = ''; try { $sup = ([string]$Ctx.Values['supportAppId']).Trim() } catch { }
        [bool](($acct -and $sup -and $acct -ieq $sup) -or ([string]$Ctx.Facts['signInMethod'] -ieq 'Support'))
    } catch { $false }
}

function Get-SIInstallSupportAppRefusal {
    <#
        framework SQLADMIN-SUPPORT-NEVER-1 (decisions 2e3e8e43 / d533f910; agreed with Invardia 2026-12-17): an install -- new, or run
        again on an install that is there -- never runs AS the Invardia Support app: its database step makes whoever runs it a member
        of the SQL admin group, and the steps after it the server's administrator for a while. The Support app may be neither, at no
        time. Returns '' (not the Support app) or the one plain line. Asked right after the sign-in, before anything is created, and
        again where the server's administrator would be set. (Until the install does its database steps through its own database
        setup job. The tests of that path open it with the seam SupportAppInstall -- in a test session only.)
    #>
    param([Parameter(Mandatory)]$Ctx)
    if (-not (Test-SIInstallRunsAsSupportApp -Ctx $Ctx)) { return '' }
    $seams = $null; try { $seams = $Ctx.Seams } catch { }
    if ((Get-Module -Name Pester) -and $seams -is [System.Collections.IDictionary] -and $seams.Contains('SupportAppInstall') -and $seams['SupportAppInstall']) { return '' }
    'SecurityInsight cannot be installed as the Invardia Support app, because the database steps need rights the Support app never gets. Nothing was created or changed.'
}

function Exit-SIInstallSupportAppAdminGroup {
    <#
        #1374 (framework SECAUDIT-1a; owner 2026-11-25 point 8: "Remove it at install end"). An install that runs AS the
        Invardia Support app is a member of the database admin group ONLY while it runs (the database server step and the
        hand-back make the installing identity a member -- setup\Set-SISqlAdminGroup.ps1): at every hand-back and at the
        end of the run it takes ITSELF out of the group (members/<its object id>/$ref DELETE) and READS IT BACK from its own
        side. Nothing else is ever taken out: the install's own identities (id-si-dbinit, id-si-sql) stay; the break-glass
        member is added by hand on the owner's word. An install run as anyone else: nothing ($null).
        Returns $null (not this case) | '' (not a member, read back) | the reason it is still a member (said as a warning on
        the Support access step; the end check fails on it, and the next run tries again). Never throws.
    #>
    param([Parameter(Mandatory)]$Ctx)
    try {
        if (-not (Test-SIInstallRunsAsSupportApp -Ctx $Ctx)) { return $null }
        $spId = ([string]$Ctx.Facts['userObjectId']).Trim()
        if (-not $spId) { return (& { $w = 'the Support app''s own object id is not known, so it could not take itself out of the database admin group'; $null = Send-SIInstallEvent -Ctx $Ctx -StepId 'support-app-access' -State 'warning' -Message $w -Action ([ordered]@{ text = 'Run the install command again: it takes the Support app out of the group at its end.'; command = $Ctx.ResumeCommand }); $w }) }
        $gid = Get-SIInstallSupportAppAdminGroupId -Ctx $Ctx
        if (-not $gid) { return '' }
        $__siLeaveCtx = $Ctx
        $graph = { param([string]$Method, [string]$Uri, $Body) Invoke-SIInstallGraph -Ctx $__siLeaveCtx -Method $Method -Uri $Uri -Body $Body }
        if (-not (Test-SISupportAppGroupMember -Graph $graph -GroupId $gid -ServicePrincipalId $spId)) { $Ctx.Facts['supportAppAdminGroupLeft'] = $true; return '' }
        $null = & $graph 'DELETE' ('https://graph.microsoft.com/v1.0/groups/{0}/members/{1}/$ref' -f $gid, $spId) $null
        $gone = $false
        foreach ($w in @(0, 10, 20, 30)) {
            if ($w) { & $Ctx.Seams.Sleep $w }
            if (-not (Test-SISupportAppGroupMember -Graph $graph -GroupId $gid -ServicePrincipalId $spId)) { $gone = $true; break }
        }
        if ($gone) {
            $Ctx.Facts['supportAppAdminGroupLeft'] = $true
            Write-SIInstallConsole -Ctx $Ctx -Text '      the Invardia Support app this install runs as left the database admin group again (read back) -- it keeps only its read-only database user; admin only just in time' -Color 'DarkGray'
            return ''
        }
        $why = 'the Invardia Support app this install runs as was taken out of the database admin group, but is still read back as a member'
    } catch { $why = 'the Invardia Support app this install runs as could not take itself out of the database admin group: {0}' -f $_.Exception.Message }
    $Ctx.Facts['supportAppAdminGroupLeft'] = $false
    $null = Send-SIInstallEvent -Ctx $Ctx -StepId 'support-app-access' -State 'warning' -Message $why `
        -Action ([ordered]@{ text = 'Run the install command again: it takes the Support app out of the group at its end.'; command = $Ctx.ResumeCommand })
    $why
}

function Get-SIInstallEndCheck {
    <#
        THE END-OF-INSTALL CHECK (Pro): what the steps reported is READ BACK from Azure once more, so an install is never
        "in place" on something that is not there -- the two databases, the rule that lets the install's own jobs and web
        app reach the database server, the web app's address and its reply address on the sign-in registration, the updater
        job and its right to change the install, and the identity on every worker job's queue rule (without it the workers
        never start). Reads only. Returns the problems as plain sentences (none = @()); something that could not be READ
        is not reported as missing: it is kept by name in Facts.endCheckNotRead, and the health check says it. Never throws.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $bad = New-Object System.Collections.Generic.List[string]
    $open = New-Object System.Collections.Generic.List[string]
    try {
        $n = $Ctx.Names; $v = $Ctx.Values; $rg = [string]$n.ResourceGroup
        $done = @($Ctx.State['completed']) + @($Ctx.State['pending'].Keys)
        # each problem is '<the step that makes it>|<the sentence>': the install runs that step again on the next run
        $from = 'pro-sql'
        if ($done -contains 'pro-sql') {
            foreach ($db in 'sqldb-si-pro', 'sqldb-si-identity') {
                # $true / $false; a read that fails throws (Ok = $false) and is then NOT taken for "missing"
                $r = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Test-SISqlDatabasePresent' -Arguments ([ordered]@{ ResourceGroupName = $rg; ServerName = $n.SqlServer; DatabaseName = $db })
                if ($r.Ok -and $r.Value -eq $false) { $bad.Add($from + '|' + ('the database {0} is not on {1}' -f $db, $n.SqlServer)) }
                elseif (-not $r.Ok) { $open.Add(('the database {0} on {1}' -f $db, $n.SqlServer)) }
            }
            $r = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SISqlFirewallRule' -Arguments ([ordered]@{ ResourceGroupName = $rg; ServerName = $n.SqlServer; Name = 'AllowAllWindowsAzureIps' })
            if (-not $r.Ok) { $open.Add(('the rules of the database server {0}' -f $n.SqlServer)) }
            if ([bool]$v['privateNetwork']) {
                # #1091 (a private Pro install on 3.0.31): a PRIVATE install's database has its public access closed and its
                # jobs and web app reach it through its private endpoint -- the rule must NOT be there (owner: "we cannot have
                # anything public"). Its PRESENCE is the problem; the private-network step takes it away.
                $Ctx.Facts['sqlShapeNotRead'] = $false
                foreach ($x in @(Get-SIInstallSqlPrivateShapeCheck -Ctx $Ctx -RuleRead $r -Done $done)) { $bad.Add([string]$x) }
                if ($Ctx.Facts['sqlShapeNotRead']) { $open.Add(('whether the database server {0} is closed to the internet' -f $n.SqlServer)) }
            }
            elseif ($r.Ok -and -not $r.Value) { $bad.Add($from + '|' + ('the database server {0} has no rule that lets the install''s own jobs and web app in (AllowAllWindowsAzureIps)' -f $n.SqlServer)) }
        }
        $from = 'web-app'
        if ($done -contains 'web-app' -and [bool]$v['webApp']) {
            $r = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SIContainerApp' -Arguments ([ordered]@{ ResourceGroupName = $rg; Name = (Get-SISetupComponentName -Names $n -Key WebApp) })
            $fqdn = ([string](Get-SIInstallProp (Get-SIInstallProp (Get-SIInstallProp (Get-SIInstallProp $r.Value 'properties') 'configuration') 'ingress') 'fqdn')).Trim()
            if ($r.Ok -and -not $fqdn) { $bad.Add($from + '|the web app has no address') }
            elseif (-not $r.Ok) { $open.Add('the web app') }
            if ($fqdn -and [string]$Ctx.Facts['webAppId']) {
                $reg = $null; try { $reg = Invoke-SIInstallGraph -Ctx $Ctx -Uri ("https://graph.microsoft.com/v1.0/applications(appId='{0}')?`$select=web" -f $Ctx.Facts['webAppId']) } catch { $reg = $null }
                $web = Get-SIInstallProp $reg 'web'
                if ($web -and $null -ne (Get-SIInstallProp $web 'redirectUris')) {
                    $want = 'https://{0}/signin-oidc' -f $fqdn
                    if (@(@(Get-SIInstallProp $web 'redirectUris') | Where-Object { [string]$_ -ieq $want }).Count -eq 0) { $bad.Add($from + '|' + ('the web app''s sign-in registration does not list its reply address {0} -- nobody can sign in' -f $want)) }
                } else { $open.Add('the reply address of the web app''s sign-in registration') }
            }
        }
        $from = 'updater-job'
        if ($done -contains 'updater-job') {
            $r = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SIContainerAppJob' -Arguments ([ordered]@{ ResourceGroupName = $rg; Name = (Get-SISetupComponentName -Names $n -Key UpdaterJob) })
            if (-not $r.Ok) { $open.Add('the updater job') }
            if ($r.Ok -and -not $r.Value) { $bad.Add($from + '|' + ('the updater job {0} is not there' -f (Get-SISetupComponentName -Names $n -Key UpdaterJob))) }
            elseif ($r.Ok) {
                $ua = Get-SIInstallProp (Get-SIInstallProp $r.Value 'identity') 'userAssignedIdentities'
                $first = $null
                if ($ua -is [System.Collections.IDictionary]) { $first = @($ua.Values)[0] } elseif ($ua) { $first = @($ua.PSObject.Properties | ForEach-Object { $_.Value })[0] }
                $pid_ = [string](Get-SIInstallProp $first 'principalId')
                if ($pid_) {
                    $scope = '/subscriptions/{0}/resourceGroups/{1}' -f [string]$v['subscriptionId'], $rg
                    $ra = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Test-SIRoleAssignmentPresent' -Arguments ([ordered]@{ ObjectId = $pid_; Scope = $scope; RoleDefinitionName = 'Contributor' })
                    if ($ra.Ok -and $ra.Value -eq $false) { $bad.Add($from + '|' + ('the updater''s identity has no Contributor right on {0} -- it cannot update this install' -f $rg)) }
                    elseif (-not $ra.Ok) { $open.Add('the updater''s right to change this install') }
                }
            }
        }
        $from = 'container-jobs'
        if ($done -contains 'container-jobs') {
            $jobs = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SIContainerAppJobList' -Arguments ([ordered]@{ ResourceGroupName = $rg })
            if (-not $jobs.Ok) { $open.Add('the worker jobs') }
            foreach ($j in @($jobs.Value | Where-Object { $_ })) {
                $rules = @(Get-SIInstallProp (Get-SIInstallProp (Get-SIInstallProp (Get-SIInstallProp (Get-SIInstallProp $j 'properties') 'configuration') 'eventTriggerConfig') 'scale') 'rules' | Where-Object { $_ })
                foreach ($rule in $rules) {
                    if ([string](Get-SIInstallProp $rule 'type') -match '(?i)queue' -and -not ([string](Get-SIInstallProp $rule 'identity')).Trim() -and -not @(Get-SIInstallProp $rule 'auth' | Where-Object { $_ }).Count) {
                        $bad.Add($from + '|' + ('the worker job {0} has a queue rule without an identity -- its workers never start' -f [string](Get-SIInstallProp $j 'name')))
                    }
                }
            }
        }
        # The Invardia Support app's database access (both editions: Get-SIInstallSupportEndCheck)
        if (Get-Command -Name Get-SIInstallSupportEndCheck -ErrorAction SilentlyContinue) { foreach ($x in @(Get-SIInstallSupportEndCheck -Ctx $Ctx)) { if ($x) { $bad.Add([string]$x) } } }
    } catch { $open.Add(('a part of this check that stopped ({0})' -f $_.Exception.Message)) }
    try { $Ctx.Facts['endCheckNotRead'] = $open.ToArray() } catch { }
    $bad.ToArray()
}

function Start-SIInstallUpdaterOnce {
    <# THE END OF A FINISHED INSTALL: the updater job is started ONCE (as the first run is), so the licence record the web
       app reads exists now and not only after the night's run -- until then the Licence page said "Community". Only when
       the updater was installed and was not started by an earlier run. A start that fails is a line; the nightly schedule
       runs it. Returns $true when it was started now. Never throws. #>
    param([Parameter(Mandatory)]$Ctx)
    try {
        $job = [string]$Ctx.Facts['updaterJob']
        if (-not $job -or [string]$Ctx.Facts['updaterStarted']) { return $false }
        $r = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Start-SIContainerAppJob' -Arguments ([ordered]@{ ResourceGroupName = [string]$Ctx.Names.ResourceGroup; Name = $job })
        if (-not $r.Ok) {
            Write-SIInstallConsole -Ctx $Ctx -Text ('The updater job {0} could not be started now ({1}); it runs tonight on its own schedule. Until then the Licence page of the web app can say "Community".' -f $job, $r.Error) -Color Yellow
            return $false
        }
        $exec = [string](Get-SIInstallProp $r.Value 'name')
        $Ctx.Facts['updaterStarted'] = $(if ($exec) { $exec } else { $job })
        Write-SIInstallConsole -Ctx $Ctx -Text ('The updater job {0} was started once, so the licence is recorded for the web app now.' -f $job) -Color Green
        return $true
    } catch { return $false }
}

function Get-SIInstallSecondIdentityNames {
    <# PURE. The names a run of 3.1.111 - 3.1.114 gave a SECOND identity of -Role (engineIdentity | taggingIdentity | updaterIdentity)
       beside the install's own standard one: the declared earlier names, and the engine's name of the earlier pattern (both editions). #>
    param([Parameter(Mandatory)][string]$Role)
    $x = @(Get-SIInstallOldIdentityNames -Role $Role)
    if ($Role -eq 'engineIdentity') { foreach ($e in 'pro', 'community') { $x += [string](Get-SISetupResourceNames -Ring 'prod' -Edition $e -Hosting 'ca').ManagedIdentity } }
    @($x | Where-Object { $_ -and $_ -cne (Get-SIInstallStandardIdentityName -Role $Role) } | Select-Object -Unique)
}

$script:SIInstallIdentityRoles = [ordered]@{   # the name key of the install -> the identity role and its name in the move record
    ManagedIdentity = @{ Role = 'engineIdentity'; Move = 'engine' }; WebIdentity = @{ Role = 'webIdentity'; Move = 'web' }; McpIdentity = @{ Role = 'mcpIdentity'; Move = 'mcp' }
    UpdaterIdentity = @{ Role = 'updaterIdentity'; Move = 'updater' }; TaggingIdentity = @{ Role = 'taggingIdentity'; Move = 'tagging' }
}

function Get-SIInstallIdentityMoveSql {
    <# PURE. Every row of the identity move (cfg.InstallState: IdentityMoveMode, IdentityMove, IdentityMove.<role>) as one JSON text. #>
    "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.InstallState') IS NULL SELECT N'[]'; ELSE SELECT ISNULL((SELECT Name, Value FROM cfg.InstallState WHERE Name IN (N'IdentityMoveMode', N'IdentityMove') OR Name LIKE N'IdentityMove.%' FOR JSON PATH), N'[]');"
}

function ConvertFrom-SIInstallIdentityMoveRows {
    <# PURE. Those rows (-Text) -> @{ Apply (the move is approved at this install); Roles: <role> -> 'made' (not switched: the jobs
       sign in as the earlier identity) | 'switched' (the earlier one is still the way back) }. A finished move (cleanedUtc) is
       left out. A row that is no JSON throws: it is not known, never "no move". #>
    param([AllowEmptyString()][string]$Text)
    $rows = @(if ("$Text".Trim()) { ConvertFrom-Json -InputObject $Text } ) | ForEach-Object { $_ } | Where-Object { $_ }
    $out = @{ Apply = $false; Roles = @{} }; $rec = @{}
    foreach ($r in @($rows | Sort-Object { [string]$_.Name })) {   # the older whole-install row first, a role's own row wins
        $v = [string]$r.Value
        if ([string]$r.Name -eq 'IdentityMoveMode') { $out.Apply = ($v.Trim().Trim('"') -ieq 'apply'); continue }
        if (-not $v.Trim()) { continue }
        $o = ConvertFrom-Json -InputObject $v -ErrorAction Stop
        if ([string]$r.Name -eq 'IdentityMove') { $rs = Get-SIInstallProp $o 'roles'; if ($rs) { foreach ($p in @($rs.PSObject.Properties)) { $rec[$p.Name] = $p.Value } } }
        else { $rec[([string]$r.Name).Substring('IdentityMove.'.Length)] = $o }
    }
    foreach ($k in @($rec.Keys)) {
        if ([string](Get-SIInstallProp $rec[$k] 'cleanedUtc')) { $out.Roles[$k] = 'finished'; continue }
        $out.Roles[$k] = if ([string](Get-SIInstallProp $rec[$k] 'switchedUtc')) { 'switched' } else { 'made' }
    }
    $out
}

function Read-SIInstallIdentityMoves {
    <# The identity moves under way at this install, from its own database -> @{ Read ($false = not known); Why; Apply; Roles }. An
       install without a database server has none. Kept for the run once it was read. Never throws. -AsInstall: with the install's
       database sign-in (a step after the checks). #>
    param([Parameter(Mandatory)]$Ctx, [switch]$AsInstall)
    if ($Ctx.Cache -and $Ctx.Cache.Contains('identityMoves')) { return $Ctx.Cache['identityMoves'] }
    if (-not [string]$Ctx.Names.SqlServer) { return [pscustomobject]@{ Read = $true; Why = ''; Apply = $false; Roles = @{} } }
    try {
        $ask = { [string](Invoke-SIInstallSql -Ctx $Ctx -Server (Get-SIInstallSqlFqdn -Ctx $Ctx) -Database $script:SIInstallProDatabase -Mode 'scalar' -Query (Get-SIInstallIdentityMoveSql)) }
        $text = if ($AsInstall) { [string](@(Use-SIInstallUserSqlToken -Ctx $Ctx -Action $ask)[-1]) } else { & $ask }
        if (-not $text.Trim()) { throw 'the database gave no answer' }
        $m = ConvertFrom-SIInstallIdentityMoveRows -Text $text
        $r = [pscustomobject]@{ Read = $true; Why = ''; Apply = [bool]$m.Apply; Roles = $m.Roles }
        if ($Ctx.Cache) { $Ctx.Cache['identityMoves'] = $r }
        $r
    } catch { [pscustomobject]@{ Read = $false; Why = (("$($_.Exception.Message)") -split "`n")[0]; Apply = $false; Roles = @{} } }
}

function Get-SIInstallMoveState {
    <# PURE. '' (no move) | made | switched, for the role -Move of -Moves (Read-SIInstallIdentityMoves), at an install where BOTH its
       identities are there. No row yet but the move is approved (apply) = made: the row comes with the first step that finishes. #>
    param([Parameter(Mandatory)]$Moves, [Parameter(Mandatory)][string]$Move)
    $s = [string]$Moves.Roles[$Move]
    if ($s -eq 'finished') { return '' }
    if ($s) { return $s }
    if ($Moves.Apply) { 'made' } else { '' }
}

function Get-SIInstallMovingIdentityNames {
    <# U3 / F3: name key -> the EARLIER identity to keep, for each role of -Keys whose two identities are both in the resource group
       (-InRg) and whose identity move is made but not switched. An empty table when there is none -- the database is asked only when
       a role has both. Throws the install's own stop when it cannot be read. #>
    param([Parameter(Mandatory)]$Ctx, [AllowNull()][AllowEmptyCollection()][object[]]$InRg = @(), [AllowEmptyCollection()][string[]]$Keys = @())
    $out = [ordered]@{}; $both = [ordered]@{}
    $of = { param($t) @($InRg | Where-Object { $_ -and ([string](Get-SIInstallProp $_ 'ResourceType') -eq $t -or [string](Get-SIInstallProp $_ 'Type') -eq $t) }) }
    $ids = @(& $of 'Microsoft.ManagedIdentity/userAssignedIdentities' | ForEach-Object { [string](Get-SIInstallProp $_ 'Name') })
    foreach ($k in $script:SIInstallIdentityRoles.Keys) {
        if ($Keys -notcontains $k) { continue }
        $role = $script:SIInstallIdentityRoles[$k].Role; $old = @(Get-SIInstallSecondIdentityNames -Role $role)
        $hit = @($ids | Where-Object { $old -contains $_ -or ($role -eq 'engineIdentity' -and $_ -match '^id-si-(r0|r1|r2|prod)-(community|pro)-(ca|vm)$') })
        if ($hit.Count) { $both[$k] = [string]$hit[0] }
    }
    # no database of SecurityInsight in the group yet (a first run that stopped early): no move can be recorded, none is under way
    $dbs = @(& $of 'Microsoft.Sql/servers/databases' | Where-Object { ([string](Get-SIInstallProp $_ 'Name') -split '/')[-1] -ieq $script:SIInstallProDatabase })
    if (-not $both.Count -or -not $dbs.Count) { return $out }
    # the firewall rule for this machine is opened by the server's id, which a run knows only later: given for this one read
    $had = [string]$Ctx.Facts['sqlServerId']
    if ($Ctx.PreflightOnly) { $had = 'checks only: no rule is opened' }
    if (-not $had) { $Ctx.Facts['sqlServerId'] = ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.Sql/servers/{2}' -f [string]$Ctx.Values['subscriptionId'], [string]$Ctx.Names.ResourceGroup, [string]$Ctx.Names.SqlServer) }
    try { $moves = Read-SIInstallIdentityMoves -Ctx $Ctx } finally { if (-not $had) { $Ctx.Facts.Remove('sqlServerId') } }
    if (-not $moves.Read) {
        throw (New-SIInstallFailure -Message ('This installation has an earlier and a new identity ({0}), and its database could not be read ({1}), so setup cannot tell which one the jobs must use. Nothing was changed.' -f (@($both.Values) -join ', '), $moves.Why) `
            -ActionText 'Run the install command from a computer that reaches the database, signed in as a member of the SQL administrators group of the installation:' -Command $Ctx.ResumeCommand)
    }
    foreach ($k in @($both.Keys)) { if ((Get-SIInstallMoveState -Moves $moves -Move $script:SIInstallIdentityRoles[$k].Move) -eq 'made') { $out[$k] = $both[$k] } }
    $out
}

function Repair-SIInstallSecondIdentity {
    <#
        3.1.115 (live 2026-12-24): the install command run again with an installer of 3.1.111 - 3.1.114 put a second identity on every
        job of an install made with the new names. This run gave the jobs their own identity back; while the second one is still
        attached the queue start and the job rights cannot tell which one the engine is. So: a job that carries BOTH its own standard
        identity and the second one, and names the second one nowhere else, gets the second one taken off (read back). The identity
        itself is NEVER deleted: it is named for the administrator. Only when this install uses the standard names. Never throws.
        Returns the lines to say.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $lines = New-Object System.Collections.Generic.List[string]
    try {
        $rg = [string]$Ctx.Names.ResourceGroup
        $roles = [ordered]@{ engineIdentity = 'ManagedIdentity'; taggingIdentity = 'TaggingIdentity'; updaterIdentity = 'UpdaterIdentity' }
        $pairs = @(foreach ($r in $roles.Keys) {
            $std = Get-SIInstallStandardIdentityName -Role $r
            if ([string]$Ctx.Names[$roles[$r]] -ceq $std) { foreach ($o in @(Get-SIInstallSecondIdentityNames -Role $r)) { [pscustomobject]@{ Own = $std; Second = $o; Move = $script:SIInstallIdentityRoles[$roles[$r]].Move } } }
        })
        if (-not $pairs.Count) { return @() }
        $jobs = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SIContainerAppJobList' -Arguments ([ordered]@{ ResourceGroupName = $rg })
        $off = @{}; $moves = $null; $said = @{}
        foreach ($j in @($jobs.Value | Where-Object { $_ })) {
            $ua = Get-SIInstallProp (Get-SIInstallProp $j 'identity') 'userAssignedIdentities'
            if (-not $ua) { continue }
            $ids = if ($ua -is [System.Collections.IDictionary]) { @($ua.Keys | ForEach-Object { [pscustomobject]@{ Id = [string]$_; V = $ua[$_] } }) } else { @($ua.PSObject.Properties | ForEach-Object { [pscustomobject]@{ Id = [string]$_.Name; V = $_.Value } }) }
            $jn = [string](Get-SIInstallProp $j 'name')
            foreach ($p in $pairs) {
                $own = @($ids | Where-Object { (($_.Id -split '/')[-1]) -ieq $p.Own }); $two = @($ids | Where-Object { (($_.Id -split '/')[-1]) -ieq $p.Second })
                if (-not $own.Count -or -not $two.Count) { continue }
                # 3.1.121 (U4): between the switch and the clean-up of an identity move the earlier identity is the way back: it stays,
                # and so it does when the move's record cannot be read
                if ($null -eq $moves) { $moves = Read-SIInstallIdentityMoves -Ctx $Ctx -AsInstall }
                if (-not $moves.Read -or (Get-SIInstallMoveState -Moves $moves -Move $p.Move)) {
                    if (-not $said[$p.Second]) {
                        $said[$p.Second] = $true
                        $lines.Add($(if ($moves.Read) { 'The identity {0} belongs to an identity change that is not finished: it stays on the jobs.' -f $p.Second } else { 'Whether the identity {0} is still needed could not be read ({1}): it stays on the jobs.' -f $p.Second, $moves.Why }))
                    }
                    continue
                }
                $text = ConvertTo-Json -InputObject (Get-SIInstallProp $j 'properties') -Depth 30 -Compress
                $cid = [string](Get-SIInstallProp $two[0].V 'clientId')
                if (-not $cid -or $text.IndexOf($two[0].Id, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or $text.IndexOf($cid, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    $lines.Add(('{0} still uses the second identity {1}: it is left on the job' -f $jn, $p.Second)); continue
                }
                $u = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Update-SIContainerAppJob' -Arguments ([ordered]@{ ResourceGroupName = $rg; Name = $jn; RemoveIdentity = $two[0].Id })
                if (-not $u.Ok) { $lines.Add(('{0}: the second identity {1} could not be taken off ({2})' -f $jn, $p.Second, $u.Error)); continue }
                $back = (Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SIContainerAppJob' -Arguments ([ordered]@{ ResourceGroupName = $rg; Name = $jn })).Value
                $bu = Get-SIInstallProp (Get-SIInstallProp $back 'identity') 'userAssignedIdentities'
                $bids = if ($bu -is [System.Collections.IDictionary]) { @($bu.Keys) } elseif ($bu) { @($bu.PSObject.Properties | ForEach-Object { $_.Name }) } else { @() }
                if ($bids.Count -and -not @($bids | Where-Object { [string]$_ -ieq $two[0].Id }).Count) { $off[$p.Second] = 1 + [int]$off[$p.Second] }
                else { $lines.Add(('{0}: the second identity {1} is still on the job' -f $jn, $p.Second)) }
            }
        }
        foreach ($k in @($off.Keys | Sort-Object)) { $lines.Add(('An earlier run of the install command had made a second identity, {0}: taken off {1} job(s).' -f $k, $off[$k])) }
    } catch { $lines.Add(('the check for a second identity did not finish ({0})' -f (("$($_.Exception.Message)") -split "`n")[0])) }
    $lines.ToArray()
}

function Get-SIInstallExtraIdentityText {
    <#
        3.1.115 (review B, F1): the extra identities an earlier run left in the resource group, for ALL five roles, each with what
        to do -- one that no job and no app of the install carries still holds its rights, so an administrator deletes it; one that
        is still attached is left alone. Reads only; a job list or an app that could not be read = nothing is called unused.
        Only for a role whose own identity has the standard name. Never throws. Returns the sentences.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $out = New-Object System.Collections.Generic.List[string]
    try {
        $rg = [string]$Ctx.Names.ResourceGroup
        $roles = [ordered]@{ engineIdentity = 'ManagedIdentity'; webIdentity = 'WebIdentity'; mcpIdentity = 'McpIdentity'; updaterIdentity = 'UpdaterIdentity'; taggingIdentity = 'TaggingIdentity' }
        $found = @(foreach ($r in $roles.Keys) {
            if ([string]$Ctx.Names[$roles[$r]] -cne (Get-SIInstallStandardIdentityName -Role $r)) { continue }
            foreach ($o in @(Get-SIInstallSecondIdentityNames -Role $r)) {
                $i = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SIUserAssignedIdentity' -Arguments ([ordered]@{ ResourceGroupName = $rg; Name = $o; ErrorAction = 'SilentlyContinue' })
                if ($i.Ok -and $i.Value -and [string](Get-SIInstallProp $i.Value 'Name') -ieq $o) { [pscustomobject]@{ Name = $o; Move = $script:SIInstallIdentityRoles[$roles[$r]].Move } }
            }
        })
        if (-not $found.Count) { return @() }
        # 3.1.121 (U4): one that belongs to an identity move under way is never called extra; a move record not read = nothing is unused
        $moves = Read-SIInstallIdentityMoves -Ctx $Ctx -AsInstall
        foreach ($f in @($found | Where-Object { $moves.Read -and (Get-SIInstallMoveState -Moves $moves -Move $_.Move) })) { $out.Add(('The identity {0} belongs to an identity change that is not finished: leave it.' -f $f.Name)) }
        $found = @($found | Where-Object { -not $moves.Read -or -not (Get-SIInstallMoveState -Moves $moves -Move $_.Move) } | ForEach-Object { $_.Name })
        if (-not $found.Count) { return $out.ToArray() }
        $jobs = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SIContainerAppJobList' -Arguments ([ordered]@{ ResourceGroupName = $rg })
        $all = @($jobs.Value | Where-Object { $_ }); $read = $jobs.Ok -and $all.Count -gt 0 -and $moves.Read
        foreach ($k in 'WebApp', 'McpApp') {
            $a = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SIContainerApp' -Arguments ([ordered]@{ ResourceGroupName = $rg; Name = (Get-SISetupComponentName -Names $Ctx.Names -Key $k) })
            if (-not $a.Ok) { $read = $false } elseif ($a.Value) { $all += $a.Value }
        }
        foreach ($o in $found) {
            $on = @(foreach ($x in $all) {
                $ua = Get-SIInstallProp (Get-SIInstallProp $x 'identity') 'userAssignedIdentities'
                $ids = if ($ua -is [System.Collections.IDictionary]) { @($ua.Keys) } elseif ($ua) { @($ua.PSObject.Properties | ForEach-Object { $_.Name }) } else { @() }
                if (@($ids | Where-Object { (([string]$_ -split '/')[-1]) -ieq $o }).Count) { [string](Get-SIInstallProp $x 'name') }
            })
            if ($on.Count) { $out.Add(('The extra identity {0} is still attached to {1}: leave it for now.' -f $o, ($on -join ', '))) }
            elseif ($read) { $out.Add(('The extra identity {0} is not used by this installation, but still holds rights: an administrator should delete it (Azure portal: resource group {1} > {0} > Delete).' -f $o, $rg)) }
            else { $out.Add(('There is an extra identity {0}; whether it is still used could not be read: leave it for now.' -f $o)) }
        }
    } catch { }
    $out.ToArray()
}

function Test-SIInstallUpdaterStarts {
    <#
        3.1.115 (live 2026-12-24): an install ended well while its updater and its image check failed on every run. The end of a run
        now proves both: (1) each job HOLDS the identity it is told to sign in as (SI_UPDATER_CLIENT_ID among its attached
        identities); (2) the updater's one run of this install, and one run of the image check started here, did not end as Failed.
        A failed run is started ONCE more and only a second failure counts (a passing fault, or a run of an earlier attempt).
        A run still going after the wait has started well. Something that could not be READ is never a failure.
        Returns @{ Bad (sentences); Hard ($true = a wrong sign-in, never a missing grant); }. Never throws.
        -ReadStatus { param($Job, $Execution) } is the tests' seam.
    #>
    param([Parameter(Mandatory)]$Ctx, [scriptblock]$ReadStatus, [ValidateRange(1, 60)][int]$MaxMinutes = 8, [ValidateRange(1, 300)][int]$PollSeconds = 15)
    $bad = New-Object System.Collections.Generic.List[string]; $hard = $false
    try {
        $rg = [string]$Ctx.Names.ResourceGroup; $upd = [string]$Ctx.Facts['updaterJob']; $img = 'caj-si-image-check'
        if (-not $upd) { return [pscustomobject]@{ Bad = @(); Hard = $false } }
        if (-not $ReadStatus) {
            $ReadStatus = {
                param($Job, $Execution)
                $path = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs/{2}/executions/{3}?api-version=2025-01-01' -f [string]$Ctx.Values['subscriptionId'], $rg, $Job, $Execution
                $r = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Invoke-SIArm' -Arguments ([ordered]@{ Method = 'GET'; Path = $path; AllowNotFound = $true })
                if ($r.Ok -and $r.Value) { [string](Get-SIInstallProp (Get-SIInstallProp $r.Value 'properties') 'status') } else { '' }
            }
        }
        $there = @{}
        foreach ($jn in $upd, $img) {
            $r = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SIContainerAppJob' -Arguments ([ordered]@{ ResourceGroupName = $rg; Name = $jn })
            if (-not $r.Ok -or -not $r.Value) { continue }
            $there[$jn] = $true
            $c0 = @(Get-SIInstallProp (Get-SIInstallProp (Get-SIInstallProp $r.Value 'properties') 'template') 'containers' | Where-Object { $_ }) | Select-Object -First 1
            $want = ''; $mi = $false
            foreach ($e in @(Get-SIInstallProp $c0 'env' | Where-Object { $_ })) {
                if ([string](Get-SIInstallProp $e 'name') -eq 'SI_UPDATER_CLIENT_ID') { $want = ([string](Get-SIInstallProp $e 'value')).Trim() }
                if ([string](Get-SIInstallProp $e 'name') -eq 'SI_UPDATER_AUTH' -and [string](Get-SIInstallProp $e 'value') -eq 'ManagedIdentity') { $mi = $true }
            }
            $ua = Get-SIInstallProp (Get-SIInstallProp $r.Value 'identity') 'userAssignedIdentities'
            $vals = if ($ua -is [System.Collections.IDictionary]) { @($ua.Values) } elseif ($ua) { @($ua.PSObject.Properties | ForEach-Object { $_.Value }) } else { @() }
            $have = @($vals | ForEach-Object { ([string](Get-SIInstallProp $_ 'clientId')).Trim() } | Where-Object { $_ })
            if ($mi -and $want -and $have.Count -and $have -notcontains $want) { $hard = $true; $bad.Add(('{0} is told to sign in as an identity it does not have' -f $jn)) }
        }
        if (-not $hard) {
            $runs = New-Object System.Collections.Generic.List[object]
            $ue = [string]$Ctx.Facts['updaterStarted']; if ($ue -and $ue -ne $upd) { $runs.Add([pscustomobject]@{ Job = $upd; Exec = $ue; Again = $false }) }
            if ($there[$img]) {
                $s = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Start-SIContainerAppJob' -Arguments ([ordered]@{ ResourceGroupName = $rg; Name = $img })
                $ie = [string](Get-SIInstallProp $s.Value 'name'); if ($s.Ok -and $ie) { $runs.Add([pscustomobject]@{ Job = $img; Exec = $ie; Again = $false }) }
            }
            if ($runs.Count) { Write-SIInstallConsole -Ctx $Ctx -Text ('   checking that the updater and the image check run -- at most {0} minutes' -f $MaxMinutes) -Color 'DarkGray' }
            $left = @($runs.ToArray()); $waited = 0; $unread = 0
            while ($left.Count) {
                $next = @(); $anyRead = $false
                foreach ($x in $left) {
                    $st = ''; try { $st = ([string](& $ReadStatus $x.Job $x.Exec)).Trim() } catch { $st = '' }
                    if ($st) { $anyRead = $true }
                    if ($st -in 'Failed', 'Degraded') {
                        $again = ''
                        if (-not $x.Again) {
                            $s2 = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Start-SIContainerAppJob' -Arguments ([ordered]@{ ResourceGroupName = $rg; Name = $x.Job })
                            if ($s2.Ok) { $again = [string](Get-SIInstallProp $s2.Value 'name') }
                        }
                        if ($again) { if ($x.Job -eq $upd) { $Ctx.Facts['updaterStarted'] = $again }; $next += [pscustomobject]@{ Job = $x.Job; Exec = $again; Again = $true } }
                        else { $bad.Add(('the run {0} of {1} failed' -f $x.Exec, $x.Job)) }
                    }
                    elseif (-not $st -or $st -in 'Running', 'Processing', 'Pending', 'Starting') { $next += $x }
                }
                $left = @($next); if ($anyRead) { $unread = 0 } else { $unread++ }
                if (-not $left.Count -or $unread -ge 4 -or $waited -ge ($MaxMinutes * 60)) { break }
                & $Ctx.Seams.Sleep $PollSeconds; $waited += $PollSeconds
            }
        }
    } catch { }
    [pscustomobject]@{ Bad = $bad.ToArray(); Hard = $hard }
}

function Save-SIInstallReleaseRow {
    <#
        3.1.122: writes what this install READ BACK that it installed (version, commit, digest of the updater's image) to
        cfg.UpdaterWakeState 'InstalledRelease', for the updater's next run to compare and record (SI-UpdaterWakeSetup.ps1
        Get-SIUpdaterInstalledReleaseDecision). Only when the engine jobs, the updater, the web app and the MCP server all run this
        release; else nothing is written and the reason is returned. The digest: the registry's own record of the build (readable at a
        private registry too), else the registry itself. Returns @{ Saved; Why }. Never throws.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $ans = { param([bool]$ok, [string]$why) [pscustomobject]@{ Saved = $ok; Why = $why } }
    try {
        $lib = [IO.Path]::Combine($Ctx.SIRoot, 'setup', '_shared')
        foreach ($p in @(@('Get-SISetupRelease', 'SI-UpdaterJobPlan.ps1'), @('Get-SIImageUpdateResources', 'SI-ImageUpdateJob.ps1'), @('Get-SIInstalledReleaseRowSql', 'SI-UpdaterWakeSetup.ps1'), @('Get-SIAcrManifestDigest', 'SI-AcrBuild.ps1'))) {
            if (-not (Get-Command -Name $p[0] -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($lib, $p[1])) }
        }
        $rel = Get-SISetupRelease -SolutionRoot $Ctx.SIRoot
        $rg = [string]$Ctx.Names.ResourceGroup; $acr = ([string]$Ctx.Names.Acr).ToLowerInvariant(); $login = '{0}.azurecr.io' -f $acr
        $rgPath = '/subscriptions/{0}/resourceGroups/{1}' -f [string]$Ctx.Values['subscriptionId'], $rg
        $jobs = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SIContainerAppJobList' -Arguments ([ordered]@{ ResourceGroupName = $rg })
        $apps = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Invoke-SIArm' -Arguments ([ordered]@{ Path = ('{0}/providers/Microsoft.App/containerApps' -f $rgPath); ApiVersion = (Get-SIImageUpdateJobNames).AppApi; List = $true })
        if (-not $jobs.Ok -or -not $apps.Ok) { return (& $ans $false 'the apps and jobs of the install could not be read') }
        $res = @(Resolve-SIImageUpdateCodeVersions -Version $rel.Version -Resources @(Get-SIImageUpdateResources -Jobs @($jobs.Value) -Apps @($apps.Value) -LoginServer $login))
        foreach ($need in 'engine', 'updater') { if (-not @($res | Where-Object { $_.Component -eq $need }).Count) { return (& $ans $false ('no job of the {0} was found' -f $need)) } }
        # (caj-si-updater-wake and caj-si-image-update follow the updater by themselves, the first only AFTER this record is there:
        # waiting for them would keep both the record and that job on the older release for ever)
        $off = @($res | Where-Object { [string]$_.CodeVersion -cne $rel.Version -and [string]$_.Name -notin 'caj-si-updater-wake', 'caj-si-image-update' })
        if ($off.Count) { return (& $ans $false ('not on release {0}: {1}' -f $rel.Version, (@($off | ForEach-Object { '{0} ({1})' -f $_.Name, $(if ($_.CodeVersion) { $_.CodeVersion } else { 'release not read' }) }) -join ', '))) }
        $digest = ''
        $runs = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Invoke-SIArm' -Arguments ([ordered]@{ Method = 'GET'; Path = ('{0}/providers/Microsoft.ContainerRegistry/registries/{1}/runs?api-version={2}&$top=100' -f $rgPath, $acr, (Get-SIAcrTasksApi)) })
        # (the newest build of that tag: the registry lists its builds newest first)
        foreach ($r in @(Get-SIInstallProp $runs.Value 'value' | Where-Object { $_ })) {
            $rp = Get-SIInstallProp $r 'properties'
            if ([string](Get-SIInstallProp $rp 'status') -ne 'Succeeded') { continue }
            foreach ($o in @(Get-SIInstallProp $rp 'outputImages' | Where-Object { $_ })) {
                if (-not $digest -and [string](Get-SIInstallProp $o 'repository') -ceq 'si-updater' -and [string](Get-SIInstallProp $o 'tag') -ceq $rel.Tag) { $digest = ([string](Get-SIInstallProp $o 'digest')).Trim().ToLowerInvariant() }
            }
            if ($digest) { break }
        }
        if ($digest -cnotmatch '^sha256:[0-9a-f]{64}$') {
            $d = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SIAcrManifestDigest' -Arguments ([ordered]@{ Rest = (New-SIUpdateRestSeam); LoginServer = $login; Repo = 'si-updater'; Tag = $rel.Tag; ExpectedLoginServer = $login })
            $digest = "$($d.Value)".Trim().ToLowerInvariant()
        }
        if ($digest -cnotmatch '^sha256:[0-9a-f]{64}$') { return (& $ans $false ('the image si-updater:{0} could not be read from the registry' -f $rel.Tag)) }
        $now = if ($Ctx.Seams -and $Ctx.Seams.Now) { & $Ctx.Seams.Now } else { [datetime]::UtcNow }
        $json = ConvertTo-Json -Compress -InputObject ([ordered]@{ version = $rel.Version; commit = $rel.Commit; digest = $digest; utc = ([datetime]$now).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) })
        $q = @{ Ctx = $Ctx; Server = (Get-SIInstallSqlFqdn -Ctx $Ctx); Database = $script:SIInstallProDatabase }
        $null = Invoke-SIInstallSql @q -Mode 'nonquery' -Query (Get-SIInstalledReleaseRowSql -Value $json)
        if ([string](Invoke-SIInstallSql @q -Mode 'scalar' -Query (Get-SIInstalledReleaseRowSql -Read)) -cne $json) { return (& $ans $false 'it did not read back from the database') }
        & $ans $true ''
    } catch { & $ans $false (("$($_.Exception.Message)") -split "`n")[0] }
}

function Test-SIInstallJobStarts {
    <#
        3.1.122: THE LAST CHECK of an install: can SecurityInsight start its five jobs of another identity by itself (the updater, the
        image check, the database setup, the index build, asset tagging)? Each needs: the queue start on; the updater's own read-back
        record naming the job's queue as ready (the engine's right to send, the receiver's two roles); the queue there; and the
        receiver job started by it. And the updater must not be an older release than this one. Something that could NOT be read is
        said as that and is never "complete". The updater's record counts only when it is from the run THIS install started (its time
        is not before that run's start, both of Azure's clock), from the release the updater job runs, and read then (not kept from an
        earlier check); that run is waited for. An install without an updater has nothing to check. Returns @{ Jobs (names that
        can't be started); Why }. Never throws. -Queue: the seam for Wait-SIInstallQueueStartOn's answer (tests).
    #>
    param([Parameter(Mandatory)]$Ctx, $Queue)
    $names = [ordered]@{ 'si-wake-updater' = 'the updater'; 'si-wake-image-check' = 'the image check'; 'si-wake-dbinit' = 'the database setup'; 'si-wake-index-build' = 'the index build'; 'si-wake-asset-tagging' = 'asset tagging' }
    $all = @($names.Values)
    $ans = { param($j, [string]$why) [pscustomobject]@{ Jobs = @($j); Why = $why } }
    if (-not [string]$Ctx.Facts['updaterJob']) { return (& $ans @() '') }
    try {
        # (a short wait: the first-run step has waited already, unless that step was skipped or done in an earlier run)
        if (-not $Queue) { $Queue = Wait-SIInstallQueueStartOn -Ctx $Ctx -MaxMinutes 15 }
        if ($Queue.State -eq 'unread') { return (& $ans $all 'the queue start could not be read from the database') }
        if (-not $Queue.On) { return (& $ans $all $Queue.Why) }
        foreach ($p in @(@('Get-SIUpdaterImageVersion', 'setup', 'SI-UpdaterJobPlan.ps1'), @('Get-SIUpdaterWakeSetupContract', 'setup', 'SI-UpdaterWakeSetup.ps1'), @('Get-SIWakeReadySql', 'engine', 'SI-WakeSend.ps1'))) {
            if (-not (Get-Command -Name $p[0] -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($Ctx.SIRoot, $p[1], '_shared', $p[2])) }
        }
        $rg = [string]$Ctx.Names.ResourceGroup; $c = Get-SIUpdaterWakeSetupContract; $acct = [string]$Queue.Account
        $rgPath = '/subscriptions/{0}/resourceGroups/{1}/providers' -f [string]$Ctx.Values['subscriptionId'], $rg
        # an updater of an older release (or one whose release can't be read) stays behind this install
        $job = [string]$Ctx.Facts['updaterJob']
        $u = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SIContainerAppJob' -Arguments ([ordered]@{ ResourceGroupName = $rg; Name = [string]$Ctx.Facts['updaterJob'] })
        $uv = Get-SIUpdaterImageVersion -Job $u.Value; $have = $null; $want = $null
        if (-not [version]::TryParse($uv, [ref]$have)) { return (& $ans $all 'the release of the updater could not be read') }
        if ([version]::TryParse([string]$Ctx.Version, [ref]$want) -and $have -lt $want) { return (& $ans $all ('the updater is still release {0}' -f $uv)) }
        # the updater's run this install started: its state and its start, as Azure has them ($null = not read)
        $utc = { param($t) $d = [datetime]::MinValue; if ($t -is [datetime]) { $t.ToUniversalTime() } elseif ([datetime]::TryParse("$t", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$d)) { $d } else { $null } }
        $readRun = {
            $exec = [string]$Ctx.Facts['updaterStarted']; if (-not $exec -or $exec -eq $job) { return $null }
            $x = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Invoke-SIArm' -Arguments ([ordered]@{ Method = 'GET'; Path = ('{0}/Microsoft.App/jobs/{1}/executions/{2}?api-version={3}' -f $rgPath, $job, $exec, $c.JobsApi); AllowNotFound = $true })
            $xp = Get-SIInstallProp $x.Value 'properties'; $at = & $utc (Get-SIInstallProp $xp 'startTime')
            if ($at) { @{ State = [string](Get-SIInstallProp $xp 'status'); Start = $at.AddTicks(-($at.Ticks % [TimeSpan]::TicksPerSecond)) } } else { $null }
        }
        # (an updater set up again since its last start, or a run Azure no longer has: started now)
        if (-not (& $readRun)) {
            $before = [string]$Ctx.Facts['updaterStarted']; $Ctx.Facts['updaterStarted'] = ''
            if (-not (Start-SIInstallUpdaterOnce -Ctx $Ctx)) { $Ctx.Facts['updaterStarted'] = $before; return (& $ans $all 'the updater could not be started now') }
        }
        $ready = @(); $stale = ''
        for ($waited = 0; ; $waited += 20) {
            $run = & $readRun; $recT = $null; $rec = $null
            try { $recT = [string](Invoke-SIInstallSql -Ctx $Ctx -Server (Get-SIInstallSqlFqdn -Ctx $Ctx) -Database $script:SIInstallProDatabase -Mode 'scalar' -Query (Get-SIWakeReadySql)); if ($recT.Trim()) { $rec = $recT | ConvertFrom-Json -ErrorAction Stop } }
            catch { return (& $ans $all 'the check of the rights could not be read from the database') }
            # (the time is read from the text itself: PowerShell 7 turns it into a date of its own)
            $at = if ("$recT" -match '"checkedUtc":"([0-9TZ:.-]+)"') { & $utc $Matches[1] } else { $null }
            $by = [string](Get-SIInstallProp $rec 'release')
            $stale = if (-not $run) { 'the start of the updater''s run could not be read' }
                     elseif (-not $rec) { 'the updater has not checked the rights yet' }
                     elseif (-not $at -or $at -lt $run.Start) { 'the updater''s last check of the rights is older than its run of this install' }
                     elseif (-not $by -or ($uv -cne $by -and -not $uv.StartsWith($by + '.', [StringComparison]::Ordinal))) { 'the rights were checked by release {0} of the updater, not by {1}' -f $(if ($by) { $by } else { '(not known)' }), $uv }
                     elseif ((Get-SIInstallProp $rec 'kept') -ne $false) { 'the updater could not check the rights in its run of this install' }
                     else { '' }
            if (-not $stale) { $ready = @(Get-SIInstallProp $rec 'ready' | Where-Object { $_ } | ForEach-Object { [string]$_ }); break }
            # the run has ended (asked before the record was read), or the time is used: this is the answer
            if (($run -and $run.State -and $run.State -notin 'Running', 'Processing', 'Pending', 'Starting') -or $waited -ge 1800) { return (& $ans $all $stale) }
            & $Ctx.Seams.Sleep 20
        }
        $ql = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Invoke-SIArm' -Arguments ([ordered]@{ Method = 'GET'; Path = ('{0}/Microsoft.Storage/storageAccounts/{1}/queueServices/default/queues?api-version={2}' -f $rgPath, $acct, $c.StorageApi) })
        $wj = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Invoke-SIArm' -Arguments ([ordered]@{ Method = 'GET'; Path = ('{0}/Microsoft.App/jobs/{1}?api-version={2}' -f $rgPath, $c.Job, $c.JobsApi); AllowNotFound = $true })
        if (-not $ql.Ok -or $null -eq $ql.Value) { return (& $ans $all 'the queues could not be read') }
        if (-not $wj.Ok) { return (& $ans $all ('the job {0} could not be read' -f $c.Job)) }
        $queues = @(Get-SIInstallProp $ql.Value 'value' | Where-Object { $_ } | ForEach-Object { [string](Get-SIInstallProp $_ 'name') })
        $rules = @(@(Get-SIUpdaterWakeProp $wj.Value @('properties', 'configuration', 'eventTriggerConfig', 'scale', 'rules')) | Where-Object { $_ -and [string](Get-SIUpdaterWakeProp $_ @('metadata', 'accountName')) -ieq $acct } | ForEach-Object { [string](Get-SIUpdaterWakeProp $_ @('metadata', 'queueName')) })
        $bad = New-Object System.Collections.Generic.List[string]; $why = New-Object System.Collections.Generic.List[string]
        foreach ($q in $names.Keys) {
            $w = if ($queues -cnotcontains $q) { 'the queue {0} is not there' -f $q } elseif ($rules -cnotcontains $q) { 'the job {0} does not listen to the queue {1}' -f $c.Job, $q } elseif ($ready -cnotcontains $q) { 'the rights on the queue {0} are not complete' -f $q } else { '' }
            if ($w) { $bad.Add($names[$q]); $why.Add($w) }
        }
        & $ans $bad.ToArray() ($why.ToArray() -join '; ')
    } catch { & $ans $all ('it could not be checked: {0}' -f (("$($_.Exception.Message)") -split "`n")[0]) }
}

function Wait-SIInstallQueueStartOn {
    <#
        3.1.107 (owner decision 3ef43d9b; Invardia's option 2): a new install gives the engine NO job right on the resource group, so
        it starts a job of ANOTHER identity (the updater, the image check, dbinit, the index build, asset tagging) only through that
        job's queue -- and the queue start is switched on by the UPDATER's own run (setup\_shared\SI-UpdaterWakeSetup.ps1, the
        switch cfg.UpdaterWakeState 'UpdaterWakeQueue', written by the updater only). So BEFORE the first pipeline run the install
        starts the updater ONCE (Start-SIInstallUpdaterOnce: the same single start the end of the install made until now, never a
        second) and WAITS for that run to end (at most -MaxMinutes), then reads the switch back.
        (Option 1 -- the converge of setup\Install-SIUpdaterJob.ps1 step 3c with the database -- cannot turn it on: the switch needs
        the updater's release record, the registry digest of its image and its run gate, which only an updater run has.)
        3.1.122: what this install read back that it installed is written BEFORE that run (Save-SIInstallReleaseRow): the updater
        records its release from it, without which the switch never came on. And the read of the switch has THREE answers: on, off,
        could not be read (tried 3 times) -- the last is never told as "off".
        Returns @{ On (bool); Started (bool); Why; State = on | off | unread; Account }. Never throws, never fails the install: a switch that is not on after the wait
        is said; the pipeline still starts (its default steps are all the engine's own jobs).
        Seams (tests): -SaveRelease { } -> @{ Saved; Why }; -ReadSwitch { } -> the switch value ('' = off); -Start { } -> $true when the updater was started now;
        -State { } -> the execution's status ('Running', 'Succeeded', 'Failed', ...; '' = not known); -Sleep { param($s) }.
    #>
    param([Parameter(Mandatory)]$Ctx, [scriptblock]$ReadSwitch, [scriptblock]$Start, [scriptblock]$State, [scriptblock]$Sleep, [scriptblock]$SaveRelease,
          [ValidateRange(1, 120)][int]$MaxMinutes = 30, [ValidateRange(1, 300)][int]$PollSeconds = 20)
    $out = { param([bool]$on, [bool]$st, [string]$why, [string]$state = '', [string]$acct = '') [pscustomobject]@{ On = $on; Started = $st; Why = $why; State = $(if ($on) { 'on' } elseif ($state) { $state } else { 'off' }); Account = $acct } }
    try {
        if (-not $ReadSwitch) {
            if (-not (Get-Command -Name Get-SIWakeSwitchSql -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($Ctx.SIRoot, 'engine', '_shared', 'SI-WakeSend.ps1')) }
            $ReadSwitch = { [string](Invoke-SIInstallSql -Ctx $Ctx -Server (Get-SIInstallSqlFqdn -Ctx $Ctx) -Database $script:SIInstallProDatabase -Mode 'scalar' -Query (Get-SIWakeSwitchSql)) }
        }
        if (-not $Start) { $Start = { Start-SIInstallUpdaterOnce -Ctx $Ctx } }
        if (-not $State) {
            $State = {
                $exec = [string]$Ctx.Facts['updaterStarted']; $job = [string]$Ctx.Facts['updaterJob']
                if (-not $exec -or $exec -eq $job) { return '' }
                $path = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs/{2}/executions/{3}?api-version=2025-01-01' -f [string]$Ctx.Values['subscriptionId'], [string]$Ctx.Names.ResourceGroup, $job, $exec
                $r = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Invoke-SIArm' -Arguments ([ordered]@{ Method = 'GET'; Path = $path; AllowNotFound = $true })
                if (-not $r.Ok -or -not $r.Value) { return '' }
                [string](Get-SIInstallProp (Get-SIInstallProp $r.Value 'properties') 'status')
            }
        }
        if (-not $Sleep) { $Sleep = { param($s) if ($Ctx.Seams -and $Ctx.Seams.Sleep) { & $Ctx.Seams.Sleep $s } else { Start-Sleep -Seconds $s } } }
        # the switch: @{ State = on | off | unread; Account }. On = the name of a storage account; any other answer is no answer
        $read = {
            for ($n = 1; $n -le 3; $n++) {
                try {
                    $v = & $ReadSwitch
                    if ($null -ne $v -and -not "$v".Trim()) { return @{ State = 'off'; Account = '' } }
                    if ("$v".Trim() -cmatch '^[a-z0-9]{3,24}$') { return @{ State = 'on'; Account = "$v".Trim() } }
                } catch { }
                if ($n -lt 3) { & $Sleep 5 }
            }
            @{ State = 'unread'; Account = '' }
        }
        if (-not [string]$Ctx.Facts['updaterJob']) { return (& $out $false $false 'no updater job at this install') }
        if (-not $SaveRelease) { $SaveRelease = { Save-SIInstallReleaseRow -Ctx $Ctx } }
        $saved = & $SaveRelease
        if ($saved -and -not $saved.Saved) { Write-SIInstallConsole -Ctx $Ctx -Text ('   the installed release is not recorded for the updater yet: {0}' -f $saved.Why) -Color 'Yellow' }
        $sw0 = & $read
        if ($sw0.State -eq 'on') { return (& $out $true $false 'the queue start is on already' 'on' $sw0.Account) }
        # (an install run again after the updater was started once: that run is waited for, never a second start)
        $started = if ([string]$Ctx.Facts['updaterStarted']) { $true } else { [bool](& $Start) }
        if (-not $started) { return (& $out $false $false 'the updater could not be started now') }
        Write-SIInstallConsole -Ctx $Ctx -Text ('   the updater runs once before the first pipeline run (it switches on the queue start of the jobs of another identity) -- waiting for it, at most {0} minutes' -f $MaxMinutes) -Color 'DarkGray'
        $waited = 0; $st = ''
        while ($waited -lt ($MaxMinutes * 60)) {
            try { $st = ([string](& $State)).Trim() } catch { $st = '' }
            if ($st -and $st -notin 'Running', 'Processing', 'Pending', 'Starting') { break }
            & $Sleep $PollSeconds; $waited += $PollSeconds
        }
        $sw1 = & $read
        if ($sw1.State -eq 'on') { return (& $out $true $true ('the updater''s run ({0}) switched on the queue start' -f $(if ($st) { $st } else { 'its state not read' })) 'on' $sw1.Account) }
        if ($sw1.State -eq 'unread') { return (& $out $false $true 'whether the queue start is on could not be read from the database' 'unread') }
        & $out $false $true ('the updater''s run ({0}) has not switched on the queue start yet -- the pipeline starts; a job of another identity waits for the queue start' -f $(if (-not $st -or $st -in 'Running', 'Processing', 'Pending', 'Starting') { 'still running after {0} minutes' -f $MaxMinutes } else { $st }))
    } catch { & $out $false $false ('the queue start was not checked ({0})' -f (("$($_.Exception.Message)") -split "`n")[0]) 'unread' }
}

function Complete-SIInstallSqlAdmin {
    <# THE END OF THE RUN (a finished install AND a failed step): an install that ran as an application hands the database
       server's administration back to the admin group -- whichever database step ran last. A hand-back that fails is a
       WARNING with the command to run again, never a failed install; the fact stays in the state, so the next run tries
       again. Returns $true when the group is the administrator (or nothing was to do). Never throws. #>
    param([Parameter(Mandatory)]$Ctx)
    try {
        $back = Restore-SIInstallSqlAdminGroup -Ctx $Ctx
        # #1374: the END of the run -- an install run AS the Support app leaves the database admin group also when no
        # hand-back was needed now (a membership the database server step gave it)
        if (-not $back) { $null = Exit-SIInstallSupportAppAdminGroup -Ctx $Ctx; return $true }
        $null = Send-SIInstallEvent -Ctx $Ctx -StepId 'pro-sql' -State 'warning' `
            -Message ('The database server''s administrator is still the application this install runs as, not the admin group: {0}' -f $back) `
            -Action ([ordered]@{ text = 'Run the install command again: it sets the admin group at its end.'; command = $Ctx.ResumeCommand })
        return $false
    } catch { return $false }
}

function Use-SIInstallUserSqlToken {
    <#
        Runs -Action with the SQL scripts' token hook pointing at the signed-in person (the Token seam). The scripts take
        the managed-identity path ($global:SI_UseManagedIdentity) and ask Get-SIManagedIdentityToken for the token; both
        are restored afterwards, so nothing outlives the call.
    #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][scriptblock]$Action)
    # #564: the scripts below reach the database from THIS machine -- the install-owned AllowSetupHost rule first
    Open-SIInstallSqlHostWindow -Ctx $Ctx
    # #616: an install that runs as an APPLICATION does its database steps as the server's own administrator
    Set-SIInstallSqlAppAdmin -Ctx $Ctx
    $tok = $Ctx.Seams.Token
    $oldFn = $null
    $have = Get-Command -Name Get-SIManagedIdentityToken -CommandType Function -ErrorAction SilentlyContinue
    if ($have) { $oldFn = $have.ScriptBlock }
    $hadVar = Test-Path -Path 'variable:global:SI_UseManagedIdentity'; $oldVar = $null; if ($hadVar) { $oldVar = $global:SI_UseManagedIdentity }
    $hook = { param([string]$Resource, [string]$ClientId, [switch]$ForceRefresh, [scriptblock]$Invoke, [scriptblock]$ReadFile) & $tok $Resource }.GetNewClosure()
    Set-Item -Path 'function:global:Get-SIManagedIdentityToken' -Value $hook
    $global:SI_UseManagedIdentity = $true
    # Live 2026-10-06 (customer I ring-2 Pro, AzContext sign-in, on an Azure VM): the global hook above is NOT enough. SI-SetupAzure.ps1
    # dot-sources auth/SI-ManagedIdentity.ps1 into the install's own scope, and that Get-SIManagedIdentityToken SHADOWS the
    # global hook for every script the install runs -- the SQL token came from the VM's IMDS identity ("Login failed for
    # user '<token-identified principal>'"). THE explicit provider: Get-SIManagedIdentityToken (every copy) and the az-token
    # grant scripts ask $global:SI_InstallTokenProvider FIRST, so no helper probes an identity endpoint during the install.
    $hadProv = Test-Path -Path 'variable:global:SI_InstallTokenProvider'; $oldProv = $null; if ($hadProv) { $oldProv = $global:SI_InstallTokenProvider }
    $global:SI_InstallTokenProvider = { param([string]$Resource) & $tok $Resource }.GetNewClosure()
    try { & $Action }
    finally {
        if ($hadProv) { $global:SI_InstallTokenProvider = $oldProv } else { Remove-Variable -Name SI_InstallTokenProvider -Scope Global -ErrorAction SilentlyContinue }
        # ('function:global:X' is a valid path for Set-Item but NOT for Remove-Item, which then silently removes nothing)
        if ($oldFn) { Set-Item -Path 'function:global:Get-SIManagedIdentityToken' -Value $oldFn } else { Remove-Item -Path 'function:Get-SIManagedIdentityToken' -Force -ErrorAction SilentlyContinue }
        if ($hadVar) { $global:SI_UseManagedIdentity = $oldVar } else { Remove-Variable -Name SI_UseManagedIdentity -Scope Global -ErrorAction SilentlyContinue }
    }
}

function Get-SIInstallSqlArgs {
    <# The arguments the Pro SQL scripts take. They check that an identity is named; the token comes from the hook, so the thumbprint is a label only. #>
    param([Parameter(Mandatory)]$Ctx, [string]$Database = $script:SIInstallProDatabase)
    [ordered]@{ Server = (Get-SIInstallSqlFqdn -Ctx $Ctx); Database = $Database; AppId = [string]$Ctx.Facts['identityClientId']
                TenantId = [string]$Ctx.Values['tenantId']; CertThumbprint = 'signed-in-user' }
}

function Assert-SIInstallScriptOk {
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)]$Result, [Parameter(Mandatory)][string]$What)
    if ($Result.Error) {
        $hint = if ($Result.Error -match '(?i)firewall|not allowed to access the server|40615') {
            # #564: the install sets the rule itself (AllowSetupHost, this machine's current address); the hand step is the portal
            ('This shell cannot reach the database. The install sets the firewall rule {0} for this machine''s address itself; if that was not possible here, add it -- {1} > Add your client IPv4 address -- then run the install command again.' -f $script:SIInstallSqlHostRule, (Get-SIInstallSqlHostPortalText -Ctx $Ctx))
        } else { 'Fix the cause, then run the install command again: it continues from this step.' }
        throw (New-SIInstallFailure -Message ('{0} failed: {1}' -f $What, $Result.Error) -ActionText $hint -Command $Ctx.ResumeCommand -Detail @{ log = (Get-SIInstallTail $Result.Text) })
    }
}

function Invoke-SIInstallBuiltInAuth {
    <#
        SECURE-WEB-1 (3.1.82, owner + Invardia: ON BY DEFAULT for every new install, NO OPT-OUT -- as PIM and EPS): Microsoft's
        built-in sign-in in front of the web app from the START, with the installer's own rights. The SAME converge the
        updater runs on every update (setup\_shared\SI-BuiltInAuth.ps1 Invoke-SIBuiltInAuthConverge), in mode apply: the
        platform's callback on the sign-in app registration, the token store, the authConfig (read back), an anonymous
        request refused, then the switch -- or everything put back as it was. NEVER THROWS: returns @{ Ok; State; Lines;
        Support } (the step says a refusal at its end as a warning; the updater applies it again on every update).
        -Converge / -Probe: test seams (default: the converge with the install's ARM and Graph seams, a real anonymous probe).
    #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [Parameter(Mandatory)][string]$AppName, [string]$IdentityName = 'id-si-web', [scriptblock]$Converge, [scriptblock]$Probe)
    try {
        if (-not $Converge) {
            if (-not (Get-Command -Name Invoke-SIBuiltInAuthConverge -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-BuiltInAuth.ps1')) }
            $Converge = { param($a) Invoke-SIBuiltInAuthConverge @a }
        }
        $__biaCtx = $Ctx
        # NOT closures: a GetNewClosure() block cannot see the functions of a dot-sourced file; these run inside the converge
        # call below and find the variable above in this function's scope
        $arm = { param([string]$Method, [string]$Path, $Body)
            if ($Method -eq 'GET') { Invoke-SIInstallAz -Ctx $__biaCtx -Command 'Invoke-SIArm' -Arguments ([ordered]@{ Method = 'GET'; Path = $Path; AllowNotFound = $true }) }
            else { Invoke-SIInstallAz -Ctx $__biaCtx -Command 'Invoke-SIArm' -Arguments ([ordered]@{ Method = $Method; Path = $Path; Body = $Body }) } }
        $graph = { param([string]$Method, [string]$Uri, $Body) Invoke-SIInstallGraph -Ctx $__biaCtx -Method $Method -Uri $Uri -Body $Body }
        # WEBAPP-ONDEMAND-1 point 6: the hosts that answered (an on-demand app's FIRST request allows a cold start, 90 s; the
        # converge asks again on no answer -- ProbeTries -- so that first call has its retry; once answered, 30 s)
        $__biaAnswered = @{}
        if (-not $Probe) {
            $seamProbe = $null; try { $seamProbe = $Ctx.Seams.Probe } catch { $seamProbe = $null }
            $Probe = if ($seamProbe -is [scriptblock]) { $seamProbe } else {
                { param([string]$Url)
                    # ONE request without a sign-in, no redirect followed (the platform answers 302 to Entra / 401)
                    # (review round 2: Windows PowerShell 5.1 does not load System.Net.Http by itself)
                    try { Add-Type -AssemblyName System.Net.Http -ErrorAction Stop } catch { }
                    $hk = ''; try { $hk = ([Uri]$Url).Host.ToLowerInvariant() } catch { $hk = '' }
                    $h = [System.Net.Http.HttpClientHandler]::new(); $h.AllowAutoRedirect = $false
                    $c = [System.Net.Http.HttpClient]::new($h); $c.Timeout = [TimeSpan]::FromSeconds($(if ($hk -and $__biaAnswered.ContainsKey($hk)) { 30 } else { 90 }))
                    try {
                        $m = [System.Net.Http.HttpRequestMessage]::new('GET', $Url); [void]$m.Headers.TryAddWithoutValidation('Accept', 'text/html')
                        $r = $c.SendAsync($m).GetAwaiter().GetResult()
                        if ($hk -and [int]$r.StatusCode -lt 500) { $__biaAnswered[$hk] = $true }
                        [pscustomobject]@{ Status = [int]$r.StatusCode; Location = "$($r.Headers.Location)" }
                    } finally { $c.Dispose() } } }
        }
        $appId = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/containerApps/{2}' -f $SubscriptionId, $ResourceGroup, $AppName
        $a = @{ Arm = $arm; Graph = $graph; Mode = 'apply'; AppId = $appId; IdentityName = $IdentityName; MagicLinksOn = $false; Probe = $Probe }
        $r = & $Converge $a
        if (-not $r) { return [pscustomobject]@{ Ok = $false; State = 'failed'; Lines = @('Microsoft''s sign-in: the check gave no answer -- the updater applies it on its next run'); Support = @() } }
        $r
    } catch {
        [pscustomobject]@{ Ok = $false; State = 'failed'; Lines = @(('Microsoft''s sign-in could not be applied ({0}) -- the updater applies it on its next run' -f ($_.Exception.Message -replace '\s+', ' '))); Support = @() }
    }
}

function Invoke-SIInstallWebQueueRight {
    <#
        The web app sends its job requests (Run now, Stop, schedule changes, template release, Send now on mail) to the queue
        si-job-requests; its identity needs the ONE right to add a message there. Given HERE, with the installing person's
        sign-in: the updater of a new install may not give roles (setup\_shared\SI-JobRequestsUpdate.ps1 Set-SIJobRequestQueueRight
        -- the queue first, then the right on that queue only, each read back, with a limit).
        THROWS a named failure with the next step when the queue is not there or the right is refused; a second run finds what is
        there and goes on. Returns the sentence the step says when the right is new ('' = it was there already).
    #>
    param([Parameter(Mandatory)]$Ctx, [AllowEmptyString()][string]$PrincipalId = '', [Parameter(Mandatory)][string]$IdentityName)
    $lost = 'Until then Run now, Stop, schedule changes, template release and Send now on mail do nothing in the web app.'
    $sa = [string]$Ctx.Names.StorageAccount; $rg = [string]$Ctx.Names.ResourceGroup
    if ($PrincipalId -notmatch '^[0-9a-fA-F-]{36}$') {
        throw (New-SIInstallFailure -Message ('The web app is deployed, but its identity {0} could not be read, so it has no right to send job requests yet. {1}' -f $IdentityName, $lost) `
            -ActionText 'Run the install command again: it continues from this step.' -Command $Ctx.ResumeCommand)
    }
    if (-not (Get-Command -Name Set-SIJobRequestQueueRight -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-JobRequestsUpdate.ps1')) }
    $__wqCtx = $Ctx
    # NOT closures (see Invoke-SIInstallBuiltInAuth): they run inside the call below and find the variable above
    $arm = { param([string]$Method, [string]$Path, $Body)
        if ($Method -eq 'GET') { Invoke-SIInstallAz -Ctx $__wqCtx -Command 'Invoke-SIArm' -Arguments ([ordered]@{ Method = 'GET'; Path = $Path; AllowNotFound = $true }) }
        else { Invoke-SIInstallAz -Ctx $__wqCtx -Command 'Invoke-SIArm' -Arguments ([ordered]@{ Method = $Method; Path = $Path; Body = $Body }) } }
    $sleep = { param($s) & $__wqCtx.Seams.Sleep $s }
    $r = Set-SIJobRequestQueueRight -Arm $arm -SubscriptionId ([string]$Ctx.Values['subscriptionId']) -ResourceGroup $rg -StorageAccount $sa -PrincipalId $PrincipalId -Sleep $sleep
    if ($r.Failed -eq 'queue') {
        throw (New-SIInstallFailure -Message ('The web app is deployed, but the queue for its job requests (si-job-requests in the storage account {0}) could not be made or read: {1}. {2}' -f $sa, $r.Why, $lost) `
            -ActionText ('Check that the storage account {0} is in the resource group {1} and that you may change it (Contributor or Owner on the resource group), then run the install command again: it continues from this step.' -f $sa, $rg) -Command $Ctx.ResumeCommand)
    }
    if (-not $r.Ok) {
        $act = if ($r.Refused) { 'Someone who may give roles in the resource group {1} (Owner or User Access Administrator) gives it: Azure portal > Storage accounts > {0} > Queues > si-job-requests > Access Control (IAM) > Add role assignment > "Storage Queue Data Message Sender" > managed identity {2}. Then run the install command again: it finds the right and goes on.' -f $sa, $rg, $IdentityName }
               else { 'Run the install command again: it continues from this step.' }
        throw (New-SIInstallFailure -Message ('The web app is deployed, but its identity {0} did not get the right "Storage Queue Data Message Sender" on the queue si-job-requests in the storage account {1}: {2}. {3}' -f $IdentityName, $sa, $r.Why, $lost) `
            -ActionText $act -Command $Ctx.ResumeCommand)
    }
    Write-SIInstallConsole -Ctx $Ctx -Text ('      job requests: {0} holds "Storage Queue Data Message Sender" on the queue si-job-requests only ({1}, read back)' -f $IdentityName, $(if ($r.Role -eq 'granted') { 'given now' } else { 'there already' })) -Color Gray
    if ($r.Role -ne 'granted') { return '' }
    'Run now, Stop and the other job buttons work after the next run of the updater; Azure can need up to 10 minutes before the new right for them works.'
}

function Get-SIInstallArmError {
    <# PURE. "<code>: <message>" from an ARM error response (Invoke-SIAzRestMethod shape), or '' when it carries none. #>
    param($Response)
    $b = $null; try { $b = [string](Get-SIInstallProp $Response 'Content') | ConvertFrom-Json } catch { }
    $e = Get-SIInstallProp $b 'error'
    if (-not $e) { return '' }
    $code = [string](Get-SIInstallProp $e 'code'); $msg = [string](Get-SIInstallProp $e 'message')
    (@($code, $msg) | Where-Object { $_ }) -join ': '
}

function Test-SIInstallArmUnregistered {
    <# PURE. True when ARM refused a provider call because the resource provider is not registered on the subscription
       (MissingSubscriptionRegistration / SubscriptionNotRegistered; SubscriptionNotFound is what a name check answers then). #>
    param($Response)
    if ([int](Get-SIInstallProp $Response 'StatusCode') -lt 400) { return $false }
    (Get-SIInstallArmError -Response $Response) -match '^(MissingSubscriptionRegistration|SubscriptionNotRegistered|SubscriptionNotFound)\b'
}

function Test-SIInstallSqlUnregistered {
    <# True when preflight-providers found Microsoft.Sql not registered yet (the install registers it before pro-sql) and the
       resource-group step has not registered it since (providersRegisteredNow: framework 12.11d, the name is checked then). #>
    param($Ctx)
    if (@($Ctx.Facts['providersRegisteredNow'] | Where-Object { $_ }) -contains 'Microsoft.Sql') { return $false }
    @($Ctx.Facts['providersToRegister'] | Where-Object { $_ }) -contains 'Microsoft.Sql'
}

function Get-SIInstallDbJobAdminGroup {
    <# The SQL admin group's object id for the database setup job: the server's Entra administrator when it is a group, else
       the install's own group (the answer sqlAdminGroupId, else the group by the name the install gave it). '' = not found. #>
    param([Parameter(Mandatory)]$Ctx)
    $cur = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SISqlServerEntraAdmin' -Arguments ([ordered]@{ ResourceGroupName = $Ctx.Names.ResourceGroup; Name = $Ctx.Names.SqlServer })
    if ($cur.Ok -and $cur.Value -and [string](Get-SIInstallProp $cur.Value 'PrincipalType') -ieq 'Group' -and [string](Get-SIInstallProp $cur.Value 'Sid')) { return [string](Get-SIInstallProp $cur.Value 'Sid') }
    $gid = ([string]$Ctx.Values['sqlAdminGroupId']).Trim()
    if ($gid) { return $gid }
    $names = @((Get-SIInstallSqlAdminGroupName -Names $Ctx.Names))
    if ($Ctx.Names -is [System.Collections.IDictionary] -and $Ctx.Names.Contains('SqlAdminGroupDisplayName') -and [string]$Ctx.Names['SqlAdminGroupDisplayName']) { $names += [string]$Ctx.Names['SqlAdminGroupDisplayName'] }
    foreach ($nm in @($names | Select-Object -Unique)) {
        try {
            $g = Invoke-SIInstallGraph -Ctx $Ctx -Uri ("https://graph.microsoft.com/v1.0/groups?`$filter=displayName eq '{0}'&`$select=id,displayName" -f $nm.Replace("'", "''"))
            $one = @(Get-SIInstallProp $g 'value' | Where-Object { $_ })
            if ($one.Count -eq 1) { return [string](Get-SIInstallProp $one[0] 'id') }
        } catch { }
    }
    ''
}

function Set-SIInstallSupportReadIdentity {
    <# #1637: the support read identity id-si-support-read made (read back) and registered at Invardia. A failure is a line, never a
       failed install (every update makes it again). Returns Set-SISupportQueryIdentity's result, or $null. #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$Location)
    $sub = [string]$Ctx.Values['subscriptionId']; $rg = [string]$Ctx.Names.ResourceGroup; $sleep = $Ctx.Seams.Sleep
    $sqLib = [IO.Path]::Combine($Ctx.SIRoot, 'setup', '_shared', 'SI-SupportQuerySetup.ps1')
    if (-not (Test-Path -LiteralPath $sqLib)) { return $null }
    $sqMi = $null
    try {
        . $sqLib
        $sqMi = Set-SISupportQueryIdentity -Arm $arm -SubscriptionId $sub -ResourceGroup $rg -Location $Location -Sleep $sleep
        if ($sqMi.Ok) {
            # 3.1.99 (PRIVATE-SUPPORT-READ-1): registered at Invardia at setup (a refusal is a line, never a failed install)
            $sqReg = Invoke-SIInstallSupportQueryRegister -Ctx $Ctx -ObjectId $sqMi.PrincipalId
            if ($sqReg -and $sqReg.Line) { Write-SIInstallConsole -Ctx $Ctx -Text ('   ' + $sqReg.Line) -Color $(if ($sqReg.Warn) { 'Yellow' } else { 'DarkGray' }) }
        }
        else { Write-SIInstallConsole -Ctx $Ctx -Text ('   support query: {0} -- the next update makes it' -f $sqMi.Problem) -Color 'Yellow' }
    } catch { Write-SIInstallConsole -Ctx $Ctx -Text ('   support query: not set up ({0}) -- the next update makes it' -f $_.Exception.Message) -Color 'Yellow' }
    $sqMi
}

function Set-SIInstallSupportReadAzure {
    <#
        #1637: the support read's Azure side -- its queue, the read identity's three rights, the job caj-si-support-query (the same
        converge every update runs; the Support app's right and the install's support level and ids are the updater's, from the
        install's stored state, at its first run) and the updater's two conditioned rights for it. None of it needs the database's
        admin group (3.1.123). -ReadIdentity / -UpdaterPrincipalId: what the step has already; else made / read here. Never throws,
        never fails the install: what is not in place is a line.
    #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][scriptblock]$Arm, [object[]]$Jobs = @(), [Parameter(Mandatory)]$Template, [AllowNull()]$ReadIdentity, [AllowEmptyString()][string]$UpdaterPrincipalId = '')
    $n = $Ctx.Names; $tpl = $Template; $updPid = $UpdaterPrincipalId; $sleep = $Ctx.Seams.Sleep; $__siDbCtx = $Ctx
    $sub = [string]$Ctx.Values['subscriptionId']; $rg = [string]$n.ResourceGroup
    try {
        $sqMi = $ReadIdentity
        if (-not $sqMi) { $sqMi = Set-SIInstallSupportReadIdentity -Ctx $Ctx -Arm $Arm -Location $tpl.Location }
        if (-not $sqMi -or -not $sqMi.Ok) { return }
        . ([IO.Path]::Combine($Ctx.SIRoot, 'setup', '_shared', 'SI-SupportQuerySetup.ps1'))
        if (-not $updPid) {
            $r = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SIUserAssignedIdentity' -Arguments ([ordered]@{ ResourceGroupName = $rg; Name = (Get-SISetupComponentName -Names $n -Key 'UpdaterIdentity'); ErrorAction = 'SilentlyContinue' })
            if ($r.Ok -and $r.Value) { $updPid = [string](Get-SIInstallProp $r.Value 'PrincipalId') }
        }
        $app = ''; try { $app = ([string]$Ctx.Values['supportAppId']).Trim() } catch { $app = '' }
        $tplJob = @($jobs | Where-Object { [string](Get-SIInstallProp $_ 'name') -eq $tpl.Name })[0]
        $sqAcct = ''
        foreach ($c0 in @(Get-SIDbInitProp $tplJob @('properties', 'template', 'containers'))) { foreach ($e0 in @(Get-SIDbInitProp $c0 @('env'))) { if ([string](Get-SIDbInitProp $e0 @('name')) -eq 'SI_STORAGE_ACCOUNT' -and ([string](Get-SIDbInitProp $e0 @('value'))).Trim()) { $sqAcct = ([string](Get-SIDbInitProp $e0 @('value'))).Trim() } } }
        # THE RELEASE'S OWN IMAGE on the install's own registry (never another job's): <login>/si-orchestrator:<this release's tag>
        $sqReg = & $arm 'GET' ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.ContainerRegistry/registries/{2}?api-version=2023-07-01' -f $sub, $rg, [string]$n.Acr) $null
        $sqLogin = [string](Get-SIDbInitProp $sqReg @('properties', 'loginServer'))
        if (-not (Get-Command -Name Get-SIContainerImageTag -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($Ctx.SIRoot, 'setup', '_shared', 'SI-ContainerUpdate.ps1')) }
        $sqTag = Get-SIContainerImageTag -Version ([IO.File]::ReadAllText([IO.Path]::Combine($Ctx.SIRoot, 'VERSION')).Trim()) -ContentHash (Get-SIContainerContentHash -SolutionRoot $Ctx.SIRoot)
        # by its DIGEST, as the updater pins it (SecurityInsight's own REST client and this install's sign-in); not in the
        # registry yet = the job is not written now (the first update writes it)
        $sqImage = ''; $sqSkip = $false
        try {
            foreach ($lib in 'SI-UpdateRest.ps1', 'SI-AcrBuild.ps1') { $lp = [IO.Path]::Combine($Ctx.SIRoot, 'setup', '_shared', $lib); if ((Test-Path -LiteralPath $lp) -and -not (Get-Command -Name $(if ($lib -eq 'SI-AcrBuild.ps1') { 'Get-SIAcrManifestDigest' } else { 'New-SIUpdateRestSeam' }) -ErrorAction SilentlyContinue)) { . $lp } }
            $sqDg = [string](Get-SIAcrManifestDigest -Rest (New-SIUpdateRestSeam) -LoginServer $sqLogin -Repo 'si-orchestrator' -Tag $sqTag)
            if ($sqDg -match '^sha256:[0-9a-f]{64}$') { $sqImage = '{0}/si-orchestrator@{1}' -f $sqLogin, $sqDg }
        } catch { $sqImage = '' }
        if (-not $sqImage) { $sqSkip = $true; $sqImage = '{0}/si-orchestrator:{1}' -f $sqLogin, $sqTag; Write-SIInstallConsole -Ctx $__siDbCtx -Text '   support query: the release''s image digest could not be read -- the job is made by the first update' -Color 'Yellow' }
        $sq = Invoke-SISupportQueryConverge -Arm $arm -SubscriptionId $sub -ResourceGroup $rg -Location $tpl.Location -EnvironmentId $tpl.EnvironmentId -Image $sqImage -SkipJob:$sqSkip `
                  -RegistryServer $sqLogin -StorageAccount $sqAcct -Server (Get-SIInstallSqlFqdn -Ctx $Ctx) -Database $script:SIInstallProDatabase -Sleep $sleep -WorkloadProfileName ([string](Get-SIDbInitProp $tplJob @('properties', 'workloadProfileName')))
        foreach ($l in @($sq.Lines)) { Write-SIInstallConsole -Ctx $__siDbCtx -Text ('   ' + $l.Text) -Color $(if ($l.Level -eq 'warn') { 'Yellow' } else { 'DarkGray' }) }
        # the updater's CONDITIONED rights for it (exactly these role / scope / principal-type combinations), given here with
        # the installing person's sign-in; an existing install gets them once through the Support app with the release
        # the Support app's service principal (when this install names one): the condition's delete clause names it
        $sqSp = ''
        if ($app -match '^[0-9a-fA-F-]{36}$') { try { $spAns = Invoke-SIInstallGraph -Ctx $Ctx -Method 'GET' -Uri ("https://graph.microsoft.com/v1.0/servicePrincipals?`$filter=appId eq '{0}'&`$select=id" -f $app) -Body $null; $sqSp = [string](@($spAns.value)[0].id) } catch { $sqSp = '' } }
        if ($updPid -and $sqLogin -and $sqAcct) {
            foreach ($cd in @(Get-SISupportQueryUpdaterConditions -QueueScope (Get-SISupportQueryQueueScope -SubscriptionId $sub -ResourceGroup $rg -StorageAccount $sqAcct) -RegistryId ([string](Get-SIDbInitProp $sqReg @('id'))) -ReadPrincipalId $sqMi.PrincipalId -SupportPrincipalId $sqSp)) {
                try {
                    $cdPath = '{0}/providers/Microsoft.Authorization/roleAssignments/{1}?api-version=2022-04-01' -f $cd.Scope, (Get-SISupportQueryAssignmentName -Scope $cd.Scope -PrincipalId $updPid -RoleId $cd.RoleDefinitionId)
                    $null = & $arm 'PUT' $cdPath ([ordered]@{ properties = [ordered]@{ roleDefinitionId = ('/subscriptions/{0}/providers/Microsoft.Authorization/roleDefinitions/{1}' -f $sub, $cd.RoleDefinitionId); principalId = $updPid; principalType = 'ServicePrincipal'; condition = $cd.Condition; conditionVersion = $cd.ConditionVersion } })
                    Write-SIInstallConsole -Ctx $__siDbCtx -Text ('   support query: the updater may now {0} (a conditioned right)' -f $cd.Why) -Color 'DarkGray'
                } catch { Write-SIInstallConsole -Ctx $__siDbCtx -Text ('   support query: the updater''s conditioned right was not given ({0}) -- Invardia gives it through the Support app' -f $_.Exception.Message) -Color 'Yellow' }
            }
        }
    } catch { Write-SIInstallConsole -Ctx $Ctx -Text ('   support query: not set up ({0}) -- the next update makes it' -f $_.Exception.Message) -Color 'Yellow' }
}

function Get-SIInstallAdminGroupUpdaterText {
    <# PURE. 3.1.123: what goes with the database's admin group -- once a GROUP administers the server, the updater must be able to read
       that the engine is not in it, or the start of its jobs through their queue stays off (si-upd-0817). -Short: for the check before
       the install, whose one message names everything that is for someone else. #>
    param([AllowNull()]$Names, [switch]$Short)
    if ($Short) { return ('the updater identity {0} needs the Microsoft Graph application permission GroupMember.Read.All (a Privileged Role Administrator), or the updater''s jobs do not start through their queue' -f (Get-SISetupComponentName -Names $Names -Key 'UpdaterIdentity')) }
    'the updater identity {0} also needs the Microsoft Graph application permission GroupMember.Read.All: without it the updater cannot check the new group and SecurityInsight cannot start the updater''s jobs through their queue (si-upd-0817). The install command gives it when a person who may grant application permissions (a Privileged Role Administrator) runs it' -f (Get-SISetupComponentName -Names $Names -Key 'UpdaterIdentity')
}

function Get-SIInstallSqlAdminGroupCommand {
    <# PURE. The one command that makes the admin group the database server's administrator, with this install's own values
       (-Arguments: what the install itself passes to setup/Set-SISqlAdminGroup.ps1). #>
    param([Parameter(Mandatory)]$Arguments)
    $a = $Arguments
    $c = './setup/Set-SISqlAdminGroup.ps1 -SqlServerName {0} -ResourceGroupName {1} -SubscriptionId {2} -MemberObjectIds {3}' -f $a.SqlServerName, $a.ResourceGroupName, $a.SubscriptionId, (@($a.MemberObjectIds) -join ',')
    if ($a.Contains('GroupName')) { $c += " -GroupName '" + ([string]$a.GroupName).Replace("'", "''") + "'" }
    if ($a.Contains('SupportAppId')) { $c += ' -SupportAppId ' + (@($a.SupportAppId) -join ',') }
    if ($a.Contains('ConfirmCurrentAdmin')) { $c += " -ConfirmCurrentAdmin '" + ([string]$a.ConfirmCurrentAdmin).Replace("'", "''") + "'" }
    $c
}

function Get-SIInstallSqlAdminBlock {
    <#
        Can the person who installs open the database of a server that is ALREADY there? Reads only, never throws.
        Returns $null (yes, or it could not be read: the database steps then say it), else @{ Login; Kind; Command }: who the
        server's administrator really is and the one command that lets this person in. 2026-12-27: an install run again by
        another person than the server's administrator said "you are the database's administrator" and stopped at the tables,
        12 minutes on, with SQL's own "Login failed".
        Let in: the person is the administrator; a member or an owner of the admin group; or somebody who may make that group
        (the database step then does it). An install that runs as an application makes itself the administrator.
    #>
    param([Parameter(Mandatory)]$Ctx)
    try {
        if (Test-SIInstallSignedInAsApp -Ctx $Ctx) { return $null }
        $oid = ([string]$Ctx.Facts['userObjectId']).Trim(); if (-not $oid) { return $null }
        $cur = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SISqlServerEntraAdmin' -Arguments ([ordered]@{ ResourceGroupName = $Ctx.Names.ResourceGroup; Name = $Ctx.Names.SqlServer })
        if (-not $cur.Ok) { return $null }
        $sid = [string](Get-SIInstallProp $cur.Value 'Sid'); $kind = [string](Get-SIInstallProp $cur.Value 'PrincipalType')
        if ($sid -ieq $oid -or [bool]$Ctx.Facts['isDirectoryAdmin']) { return $null }
        # the install's admin group when the directory has it (the database step makes it the administrator), and the administrator itself
        $groups = @(@((Get-SIInstallSupportAppAdminGroupId -Ctx $Ctx), $(if ($kind -notin 'User', 'Application') { $sid })) | Where-Object { $_ } | Select-Object -Unique)
        if ($groups.Count) {
            $next = 'https://graph.microsoft.com/beta/me/transitiveMemberOf/microsoft.graph.group?$select=id&$top=999'
            for ($i = 0; $next -and $i -lt 20; $i++) {
                $page = Invoke-SIInstallGraph -Ctx $Ctx -Uri $next
                if (@(Get-SIInstallProp $page 'value' | Where-Object { $_ -and $groups -contains [string](Get-SIInstallProp $_ 'id') }).Count) { return $null }
                $next = [string](Get-SIInstallProp $page '@odata.nextLink')
            }
            foreach ($g in $groups) {
                $own = $null; try { $own = Invoke-SIInstallGraph -Ctx $Ctx -Uri ('https://graph.microsoft.com/beta/groups/{0}/owners?$select=id' -f $g) } catch { }
                if (@(Get-SIInstallProp $own 'value' | Where-Object { $_ -and [string](Get-SIInstallProp $_ 'id') -ieq $oid }).Count) { return $null }
            }
        }
        @{ Login = $(if ($sid) { [string](Get-SIInstallProp $cur.Value 'Login') } else { '' }); Kind = $kind; Command = (Get-SIInstallSqlAdminGroupCommand -Arguments (Get-SIInstallSqlAdminGroupArgs -Ctx $Ctx)) }
    } catch { $null }
}

function Get-SIInstallSqlAdminNowText {
    <# Who administers the database server NOW, read from Azure, as the end of a sentence -- never assumed. #>
    param([Parameter(Mandatory)]$Ctx)
    $cur = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SISqlServerEntraAdmin' -Arguments ([ordered]@{ ResourceGroupName = $Ctx.Names.ResourceGroup; Name = $Ctx.Names.SqlServer })
    if (-not $cur.Ok) { return 'the server keeps the administrator it has (it could not be read)' }
    $sid = [string](Get-SIInstallProp $cur.Value 'Sid'); $login = [string](Get-SIInstallProp $cur.Value 'Login')
    if (-not $sid) { return 'the server has no administrator' }
    if ($sid -ieq [string]$Ctx.Facts['userObjectId']) { return 'you are the database''s administrator' }
    if ((Test-SIInstallSignedInAsApp -Ctx $Ctx) -and $sid -ieq [string]$Ctx.Facts['account']) { return ('the application this install runs as ({0}) is the database''s administrator' -f $login) }
    'the database''s administrator is {0}, not you' -f $login
}

function Set-SIInstallIndexBuildJob {
    <# #1864: the index build job made, or brought to the version this setup installs, with the updater's own step
       (Invoke-SIIndexBuildJobEnsure -EngineImage) and read back. Its line only: nothing here stops an install, the next update looks again. #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][scriptblock]$Arm, [object[]]$Jobs = @())
    try {
        $f = [IO.Path]::Combine($Ctx.SIRoot, 'engine', 'index-build', 'SI-IndexBuildJob.ps1')
        if (-not (Test-Path -LiteralPath $f)) { return $null }
        . $f
        $__siIxJobs = $Jobs
        $r = Invoke-SIIndexBuildJobEnsure -Arm $Arm -Lists { param($Kind) $__siIxJobs } -SubscriptionId ([string]$Ctx.Values['subscriptionId']) -ResourceGroup ([string]$Ctx.Names.ResourceGroup) `
                -Server (Get-SIInstallSqlFqdn -Ctx $Ctx) -Database $script:SIInstallProDatabase -UpdaterJob (Get-SISetupComponentName -Names $Ctx.Names -Key 'UpdaterJob') -Sleep $Ctx.Seams.Sleep -EngineImage
        Write-SIInstallConsole -Ctx $Ctx -Text ('   {0}' -f $r.Reason) -Color $(if ($r.Ok) { 'DarkGray' } else { 'Yellow' })
        $r
    } catch { Write-SIInstallConsole -Ctx $Ctx -Text ('   the index build job was not checked ({0}) -- the next update does it' -f $_.Exception.Message) -Color 'Yellow'; $null }
}

function Invoke-SIInstallDbJob {
    <#
        framework SEC-08 (Invardia DESIGN ch 12 points 1-3, 7, 8): the guided install's database setup job.
          1. the job's OWN identity id-si-dbinit in the install's resource group (made, read back);
          2. a member of the install's SQL admin group (the server's Entra administrator) -- added with the person's sign-in
             (an Entra step, not SQL: the one rights step a person does) and READ BACK from the identity's memberOf BEFORE
             the job is started (a managed identity's token is cached for hours: started too early, it would keep a token
             without the group);
          3. the job caj-si-dbinit made with the engine jobs' image, environment and pull identity and the install's
             product identities, started ONCE (SI_DBINIT_BY installer, the Invardia Support app when the install names one),
             waited for; its result = the execution's own status (the job exits 0 only when every identity read back).
        Returns a step result. Anything that could not be done is a WARNING with what to do, never a failed install: the
        steps before it gave the same database rights with the person's sign-in on this version.
        3.1.123: the support read identity, its rights and the updater's two conditioned rights need neither the group nor the run:
        they are made on every way out of this step (finally), so a missing admin group does not leave them out. The updater's
        Microsoft Graph permissions need neither: given first; refused = named, with who gives them, whatever else the step says.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $n = $Ctx.Names; $nn = Get-SIDbInitNames
    $sub = [string]$Ctx.Values['subscriptionId']; $rg = [string]$n.ResourceGroup
    # NOT closures: they run inside the shared functions and find $__siDbCtx in this function's scope
    $__siDbCtx = $Ctx
    $arm = { param([string]$Method, [string]$Path, $Body)
        $a = [ordered]@{ Method = $Method; Path = $Path }
        if ($null -ne $Body) { $a['Body'] = $Body }
        if ($Method -eq 'GET') { $a['AllowNotFound'] = $true }
        Invoke-SIInstallAz -Ctx $__siDbCtx -Command 'Invoke-SIArm' -Arguments $a }
    $graph = { param([string]$Method, [string]$Uri, $Body) Invoke-SIInstallGraph -Ctx $__siDbCtx -Method $Method -Uri $Uri -Body $Body }
    $sleep = $Ctx.Seams.Sleep
    $warn = { param($msg, $what) New-SIInstallResult -State 'warning' -Message ('The database setup job: {0}{1}' -f $msg, $g5Note) -Action ([ordered]@{ text = ($what + $g5Ask); command = $Ctx.ResumeCommand }) }
    $jobs = @(); $tpl = $null; $sqMi = $null; $updPid = ''; $sqDone = $false; $g5 = $null; $g5Note = ''; $g5Ask = ''
    try {
        # framework §4.5 G5: the updater identity's Microsoft Graph permissions -- read only (G5a: no PIM-for-Groups assignment right; the earlier ones taken off), granted
        # here with the person's sign-in (the updater cannot grant itself) and read back. First (3.1.123): nothing below is needed for it
        $updName = Get-SISetupComponentName -Names $n -Key 'UpdaterIdentity'
        $r = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SIUserAssignedIdentity' -Arguments ([ordered]@{ ResourceGroupName = $rg; Name = $updName; ErrorAction = 'SilentlyContinue' })
        if ($r.Ok -and $r.Value) { $updPid = [string](Get-SIInstallProp $r.Value 'PrincipalId') }
        if ($updPid) {
            $g5 = Grant-SIDbInitUpdaterGraphRoles -Graph $graph -PrincipalId $updPid -Sleep $sleep
            Write-SIInstallConsole -Ctx $__siDbCtx -Text ('   {0}' -f $g5.Detail) -Color $(if ($g5.Ok) { 'DarkGray' } else { 'Yellow' })
            if (-not $g5.Ok) {
                $g5Note = '. Also: {0}' -f $g5.Detail
                $g5Ask = ' A Privileged Role Administrator gives the updater identity {0} (object id {1}) the Microsoft Graph application permissions {2}, or runs the install command again.' -f $updName, $updPid, (@(Get-SIDbInitUpdaterGraphRoleNames | Where-Object { $_.Required } | ForEach-Object { $_.Value }) -join ' and ')
            }
        }
        $jobs = @((Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SIContainerAppJobList' -Arguments ([ordered]@{ ResourceGroupName = $rg })).Value | Where-Object { $_ })
        $tpl = Get-SIDbInitTemplateJob -Jobs $jobs
        # an install signed in as an application made itself the server's administrator for its own steps (#616): the job
        # signs in through the GROUP, so the group is the administrator again first (a later step sets the app again)
        if ([bool]$Ctx.Facts['sqlAdminIsInstallApp']) { $back = Restore-SIInstallSqlAdminGroup -Ctx $Ctx; if ($back) { return (& $warn ('the admin group could not be made the database server''s administrator again ({0}), so the job was not started' -f $back) 'Run the install command again: it continues from this step.') } }
        # 1. the identity
        if (-not $tpl.Ok) { return (& $warn $tpl.Problem 'Run the install command again once the engine jobs are there; or the next update makes the job.') }
        $mi = Set-SIDbInitIdentity -Arm $arm -SubscriptionId $sub -ResourceGroup $rg -Location $tpl.Location -Sleep $sleep
        if (-not $mi.Ok) { return (& $warn $mi.Problem 'Run the install command again: it continues from this step.') }
        # 2. the membership, read back from the identity's side
        $gid = Get-SIInstallDbJobAdminGroup -Ctx $Ctx
        if (-not $gid) { return (& $warn ('the SQL admin group of {0} was not found, so its identity {1} could not be made a member' -f $n.SqlServer, $nn.Identity) ('Make the admin group the database server''s administrator (setup\Set-SISqlAdminGroup.ps1), then run the install command again.{0}' -f $(if ($g5) { '' } else { ' With the group, {0}.' -f (Get-SIInstallAdminGroupUpdaterText -Names $n) }))) }
        # framework §4.5 SQL-ADMIN-GROUP G2 + G5a: a DIRECT, PERMANENT member, made with the installing person's sign-in and
        # read back -- never a PIM-for-Groups assignment (nobody renews one; it would end and stop the job later). Refused =
        # a warning and a Support-app step. The updater only READS it on every update.
        $m = Sync-SIDbInitMembership -Graph $graph -PrincipalId $mi.PrincipalId -GroupId $gid -Sleep $sleep -Print { param($t) Write-SIInstallConsole -Ctx $__siDbCtx -Text $t -Color 'DarkGray' }
        if ($m.State -notin 'already', 'added') {
            return (& $warn ('its identity {0} is not a member of the SQL admin group ({1}), so the job was not started -- the product starts it once the membership is there' -f $nn.Identity, $m.Detail) `
                ('Support-app step: the support partner adds the managed identity {0} to the SQL admin group as a direct member through the Support app; the next update then runs the job.' -f $nn.Identity))
        }
        # 3. the job, one run, its result
        $principals = New-Object System.Collections.Generic.List[object]
        $addP = { param($c, $name, $cid) if ($name -and "$cid" -match '^[0-9a-fA-F-]{36}$' -and -not @($principals | Where-Object { $_.clientId -ieq $cid -or $_.component -eq $c }).Count) { $principals.Add([ordered]@{ component = $c; name = [string]$name; clientId = [string]$cid }) } }
        & $addP 'engine' ([string]$n.ManagedIdentity) ([string]$Ctx.Facts['identityClientId'])
        foreach ($k in @(@{ C = 'updater'; K = 'UpdaterIdentity' }, @{ C = 'web'; K = 'WebIdentity' }, @{ C = 'mcp'; K = 'McpIdentity' }, @{ C = 'tagging'; K = 'TaggingIdentity' })) {
            $idName = Get-SISetupComponentName -Names $n -Key $k.K
            $r = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SIUserAssignedIdentity' -Arguments ([ordered]@{ ResourceGroupName = $rg; Name = $idName; ErrorAction = 'SilentlyContinue' })
            if ($r.Ok -and $r.Value) {
                & $addP $k.C $idName ([string](Get-SIInstallProp $r.Value 'ClientId'))
            }
        }
        if (-not @($principals | Where-Object { $_.component -eq 'engine' }).Count) { return (& $warn 'the engine identity''s client id is not known to this run' 'Run the install command again: it continues from this step.') }
        . ([IO.Path]::Combine($Ctx.SIRoot, 'engine', 'pro-settings', 'SI-GrantProcedure.ps1'))
        . ([IO.Path]::Combine($Ctx.SIRoot, 'engine', 'pro-settings', 'SI-EngineGrants.ps1'))
        # the job's lines reach the install's Log Analytics workspace (a warning only, never a stop)
        $wsId = $tpl.WorkspaceResourceId; if (-not $wsId) { try { $wsId = [string](Get-SIInstallInfra -Ctx $Ctx)['WorkspaceResourceId'] } catch { $wsId = '' } }
        $lg = Set-SIDbInitEnvironmentLogs -Arm $arm -EnvironmentId $tpl.EnvironmentId -WorkspaceResourceId $wsId
        Write-SIInstallConsole -Ctx $Ctx -Text ('   ' + $lg.Line) -Color $(if ($lg.Ok) { 'DarkGray' } else { 'Yellow' })
        $body = Get-SIDbInitJobBody -Location $tpl.Location -EnvironmentId $tpl.EnvironmentId -Image $tpl.Image -RegistryServer $tpl.RegistryServer -PullIdentityId $tpl.PullIdentityId `
                    -IdentityId $mi.Id -IdentityClientId $mi.ClientId -Server (Get-SIInstallSqlFqdn -Ctx $Ctx) -Database $script:SIInstallProDatabase -LedgerDatabase $script:SIInstallLedgerDatabase `
                    -Principals $principals.ToArray() -SignedGrants ([bool](Test-SIGrantProcedureSetup -Values $Ctx.Values)) -EngineRoleOnly ([bool](Test-SIEngineLeastPrivilegeSetup -Values $Ctx.Values))
        $job = Set-SIDbInitJob -Arm $arm -SubscriptionId $sub -ResourceGroup $rg -Body $body -Sleep $sleep
        if (-not $job.Ok) { return (& $warn $job.Problem 'Run the install command again: it continues from this step.') }
        $app = ''; try { $app = ([string]$Ctx.Values['supportAppId']).Trim() } catch { $app = '' }
        $support = if ($app -match '^[0-9a-fA-F-]{36}$') { '{0}|{1}' -f $app, 'invardia-support-app' } else { '' }
        if ($support) {
            # only Invardia's own app gets its user (Get-SISupportAppOwnership); the rest of the run goes on without it
            $spObj = $null; $spBad = ''
            $spGraph = { param([string]$Method, [string]$Uri, $Body) Invoke-SIInstallGraph -Ctx $__siDbCtx -Method $Method -Uri $Uri -Body $Body }
            try { $spObj = Get-SISupportAppServicePrincipal -Graph $spGraph -ClientId $app } catch { $spBad = 'the directory did not answer ({0})' -f $_.Exception.Message }
            $spOwn = Get-SISupportAppOwnership -App $spObj -ClientId $app -TenantId ([string]$Ctx.Values['tenantId']) -ReadProblem $spBad
            if ($spOwn.State -eq 'no-tag') {
                $spRec = ''; try { $spRec = ([string](Invoke-SIInstallSql -Ctx $Ctx -Server (Get-SIInstallSqlFqdn -Ctx $Ctx) -Database $script:SIInstallProDatabase -Query (Get-SISupportAppRecordReadSql) -Mode 'scalar')).Trim() } catch { $spRec = '' }
                $spOwn = Get-SISupportAppOwnership -App $spObj -ClientId $app -TenantId ([string]$Ctx.Values['tenantId']) -RecordedAppId $spRec
            }
            if ($spOwn.Text) { Write-SIInstallConsole -Ctx $Ctx -Text ('   the Support app: {0}{1}' -f $spOwn.Text, $(if ($spOwn.Ok) { '' } else { '. No Invardia support access is made now; a user that is there is left as it is' })) -Color 'Yellow' }
            if (-not $spOwn.Ok) { $support = '' }
        }
        # #1637 (framework PRIVATE-SUPPORT-READ-1): the support read identity made (read back) and named to the run -- the job
        # makes its user, the journal, the views and exactly its approved rights; the Azure side follows below.
        $sqExtra = @{}
        $sqMi = Set-SIInstallSupportReadIdentity -Ctx $Ctx -Arm $arm -Location $tpl.Location
        if ($sqMi -and $sqMi.Ok) { $sqExtra['SI_DBINIT_SUPPORT_READ'] = $sqMi.ClientId }
        $run = Start-SIDbInitRun -Arm $arm -JobId $job.JobId -Job $job.Job -By 'installer' -Support $support -Sleep $sleep -Extra $sqExtra
        $Ctx.Facts['dbJobExecution'] = $run.Execution
        if (-not $run.Ok) {
            return (& $warn ('the run {0} ended {1} -- its lines: {2}' -f $(if ($run.Execution) { $run.Execution } else { '(not started)' }), $run.Status, (Get-SIDbInitLogText -ResourceGroup $rg -Execution $run.Execution)) `
                'Fix the cause the job''s lines name, then run the install command again; the next update also runs it.')
        }
        # #1637: the support read's Azure side (3.1.123: every other way out of this step makes it too, see finally)
        $sqDone = $true
        $null = Set-SIInstallSupportReadAzure -Ctx $Ctx -Arm $arm -Jobs $jobs -Template $tpl -ReadIdentity $sqMi -UpdaterPrincipalId $updPid
        if ($g5 -and -not $g5.Ok) {
            $what = $g5Ask.Trim(); $g5Note = ''; $g5Ask = ''
            return (& $warn ('it ran (execution {0}), but {1} -- without them the updater cannot read the job identity''s membership of the SQL admin group' -f $run.Execution, $g5.Detail) `
                $what)
        }
        New-SIInstallResult -Message ('The database setup job {0} ran as its own identity {1} (a member of the SQL admin group, read back): every database user of the install was made and read back (execution {2}). Updates run it again; nobody needs database admin rights for it.' -f $nn.Job, $nn.Identity, $run.Execution)
    } catch {
        & $warn ('it could not be set up: {0}' -f $_.Exception.Message) 'Run the install command again: it continues from this step.'
    } finally {
        # (its lines only: the step's result is the one above)
        if (-not $sqDone -and $tpl -and $tpl.Ok) { $null = Set-SIInstallSupportReadAzure -Ctx $Ctx -Arm $arm -Jobs $jobs -Template $tpl -ReadIdentity $sqMi -UpdaterPrincipalId $updPid }
        if ($tpl -and $tpl.Ok) { $null = Set-SIInstallIndexBuildJob -Ctx $Ctx -Arm $arm -Jobs $jobs }
    }
}

function Get-SIInstallDataStepTable {
    $t = @{}

    $t['preflight-names-pro'] = {
        param($ctx)
        $n = $ctx.Names
        # (Microsoft.Sql never switched on in this subscription: Azure refuses this look in a group that exists, and no server is there)
        $srv = $null
        try { $srv = Invoke-SIInstallAz -Ctx $ctx -Command 'Get-SISqlServer' -Arguments ([ordered]@{ ResourceGroupName = $n.ResourceGroup; ServerName = $n.SqlServer; ErrorAction = 'SilentlyContinue' }) }
        catch { if ($_.Exception.Message -notmatch '\b(MissingSubscriptionRegistration|SubscriptionNotRegistered)\b') { throw } }
        if ($srv) { $ctx.Facts['sqlServerExisted'] = $true; return @() }
        # Before Microsoft.Sql is registered ARM refuses the name check (MissingSubscriptionRegistration): the resource-group
        # step runs this check again right after it registers the provider, before anything is created (framework 12.11d);
        # a create refused for the name is caught and said in plain words (Get-SIInstallNameConflictFailure).
        if (Test-SIInstallSqlUnregistered -Ctx $ctx) { return @() }
        $chk = Invoke-SIInstallAz -Ctx $ctx -Command 'Invoke-SIAzRestMethod' -Arguments ([ordered]@{ Method = 'POST'
            Path = ('/subscriptions/{0}/providers/Microsoft.Sql/checkNameAvailability?api-version=2021-11-01' -f $ctx.Values['subscriptionId'])
            Payload = (@{ name = $n.SqlServer; type = 'Microsoft.Sql/servers' } | ConvertTo-Json -Compress) })
        $body = $null; try { $body = [string](Get-SIInstallProp $chk 'Content') | ConvertFrom-Json } catch { }
        # SQL server names are DNS names (<name>.database.windows.net): unique across ALL of Azure, so say whose it is
        if (Test-SIInstallArmUnregistered -Response $chk) { return @() }
        # only a real answer ({"available":false}) says the name is taken -- an ARM error body is not one
        if ($body -and $null -ne (Get-SIInstallProp $body 'available') -and -not [bool](Get-SIInstallProp $body 'available')) { return @((Get-SIInstallNameTakenText -Ctx $ctx -What 'database server' -Name $n.SqlServer -Type 'Microsoft.Sql/servers')) }
        @()
    }

    $t['preflight-sql-region'] = {
        param($ctx)
        $loc = [string]$ctx.Values['sqlLocation']
        # an install that goes on: everything this person may not change is said together, now, each with its one step
        $noApp = Get-SIInstallSigninAppBlock -Ctx $ctx
        $appWho = if ($noApp) { 'you are not an owner of the web app''s sign-in registration "{0}" ({1})' -f $noApp.Name, $noApp.AppId } else { '' }
        $appStep = if ($noApp) { 'An Application Administrator adds you ({0}) as an owner in the Microsoft Entra admin center, in two places: App registrations > {1} > Owners, and Enterprise applications > {1} > Owners.' -f $(if ([string]$ctx.Facts['userPrincipalName']) { $ctx.Facts['userPrincipalName'] } else { $ctx.Facts['userObjectId'] }), $noApp.Name } else { '' }
        if ($noApp -and -not [bool]$ctx.Facts['sqlServerExisted']) { throw (New-SIInstallFailure -Message ('This install was begun by somebody else, and {0}. Nothing was changed.' -f $appWho) -ActionText ($appStep + ' Then run the install command again:') -Command $ctx.ResumeCommand) }
        if ([bool]$ctx.Facts['sqlServerExisted']) {
            $there = 'The database server {0} already exists' -f $ctx.Names.SqlServer
            $no = Get-SIInstallSqlAdminBlock -Ctx $ctx
            if (-not $no -and $noApp) { throw (New-SIInstallFailure -Message ('This install was begun by somebody else, and {0}. Nothing was changed.' -f $appWho) -ActionText ($appStep + ' Then run the install command again:') -Command $ctx.ResumeCommand) }
            if (-not $no) { return (New-SIInstallResult -Message ($there + '.')) }
            $who = if ($no.Login) { 'its administrator is {0}, and you are not in the group that administers it' -f $no.Login } else { 'it has no administrator' }
            $act = [ordered]@{ text = 'Ask a Privileged Role Administrator to run this in Azure Cloud Shell, in this install''s folder. Then sign in again and run the install command again:'; command = $no.Command }
            # the tables are done and no newer version waits for them: nothing here needs the database's administrator
            if (-not $noApp -and @($ctx.State['completed']) -contains 'pro-schema') { return (New-SIInstallResult -State 'warning' -Message ('{0}; {1}. The install goes on; a step that needs the database can stop.' -f $there, $who) -Action $act) }
            throw (New-SIInstallFailure -Message ('{0}, but this sign-in cannot open its databases: {1}. Nothing was changed.' -f $there, $(if ($noApp) { $who + '; and ' + $appWho } else { $who })) -ActionText $(if ($noApp) { '1. ' + $appStep + ' 2. ' + $act.text } else { $act.text }) -Command $act.command)
        }
        # Live 2026-10-07 (a fresh subscription): before Microsoft.Sql is registered ARM refuses the capabilities call
        # (MissingSubscriptionRegistration) -- that says nothing about the region. The install registers the provider
        # itself, so the region is checked when the server is created (pro-sql names the region if Azure refuses it).
        $later = 'The region {0} is checked when the database server is created, after the install registers Microsoft.Sql.' -f $loc
        if (Test-SIInstallSqlUnregistered -Ctx $ctx) { return (New-SIInstallResult -Message $later) }
        $r = Invoke-SIInstallAz -Ctx $ctx -Command 'Invoke-SIAzRestMethod' -Arguments ([ordered]@{ Method = 'GET'
            Path = ('/subscriptions/{0}/providers/Microsoft.Sql/locations/{1}/capabilities?api-version=2021-11-01' -f $ctx.Values['subscriptionId'], $loc) })
        if (Test-SIInstallArmUnregistered -Response $r) { return (New-SIInstallResult -Message $later) }
        $cap = $null; try { $cap = [string](Get-SIInstallProp $r 'Content') | ConvertFrom-Json } catch { }
        $status = [string](Get-SIInstallProp $cap 'status')
        # No real capabilities answer (another ARM error, an empty body): the region could not be checked -- not a refusal.
        if ([int](Get-SIInstallProp $r 'StatusCode') -ge 400 -or -not $status) {
            $err = Get-SIInstallArmError -Response $r
            return (New-SIInstallResult -State 'warning' -Message ('The region {0} could not be checked now{1}; it is checked when the database server is created.' -f $loc, $(if ($err) { " ($err)" } else { '' })))
        }
        # Only a real answer refuses: a status other than Available/Default/Visible, or a reason that says so.
        $reason = [string](Get-SIInstallProp $cap 'reason')
        if ($status -notin 'Available', 'Default', 'Visible' -or $reason -match '(?i)not available|restricted|not allowed|not accept|disabled') {
            $act = Get-SIInstallChangeAnswer -Ctx $ctx -PageField 'Region for the database' -Set ([ordered]@{ SqlLocation = '' }) -Lead 'Choose another region for the database; another region in the same geography works.'
            throw (New-SIInstallFailure -Message ('Azure SQL does not accept new servers in {0} for this subscription{1}.' -f $loc, $(if ($reason) { " ($reason)" } else { " (status $status)" })) `
                @act)
        }
        New-SIInstallResult -Message ('{0} accepts the database.' -f $loc)
    }

    $t['pro-sql'] = {
        param($ctx)
        $v = $ctx.Values; $n = $ctx.Names; $sub = [string]$v['subscriptionId']
        $oid = [string]$ctx.Facts['userObjectId']; $upn = [string]$ctx.Facts['userPrincipalName']
        $created = @()
        $srv = Invoke-SIInstallAz -Ctx $ctx -Command 'Get-SISqlServer' -Arguments ([ordered]@{ ResourceGroupName = $n.ResourceGroup; ServerName = $n.SqlServer; ErrorAction = 'SilentlyContinue' })
        if (-not $srv) {
            # Entra-only from the first second. The person installing is the first admin so the next steps can build the
            # schema; Set-SISqlAdminGroup below hands the admin to the group, with that person a member. An install signed
            # in as an application (#413, the Invardia Support app) is the first admin AS an Application -- SQL names an
            # app by its client id -- and a member of the group the same way (a group may contain service principals).
            $asApp = Test-SIInstallSignedInAsApp -Ctx $ctx
            $acct = [string]$ctx.Facts['account']
            $sid = if ($asApp -and $acct -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { $acct } else { $oid }
            # #521: ARM PUT, Entra-only from the first second (New-SISqlServerEntraOnly) -- no az CLI
            $r = Invoke-SIInstallArmTry -Ctx $ctx -Command 'New-SISqlServerEntraOnly' -Arguments ([ordered]@{ ResourceGroupName = $n.ResourceGroup; Name = $n.SqlServer
                Location = [string]$v['sqlLocation']; AdminType = $(if ($asApp) { 'Application' } else { 'User' }); AdminName = $(if ($upn) { $upn } else { $oid }); AdminSid = $sid; SubscriptionId = $sub
                # #866: a private install CREATES the server with no public access; its private endpoint follows at once
                PublicNetworkAccess = $(if ([bool]$v['privateNetwork']) { 'Disabled' } else { 'Enabled' }) })
            if (-not $r.Ok) {
                # The region check deferred from preflight (Microsoft.Sql was not registered yet) lands here: say it plainly.
                if ([string]$r.Error -match '(?i)RegionDoesNotAllowProvisioning|ProvisioningDisabled|LocationNotAvailable|not accepting creation|is not available for (this )?subscription|provisioning is restricted') {
                    $act = Get-SIInstallChangeAnswer -Ctx $ctx -PageField 'Region for the database' -Set ([ordered]@{ SqlLocation = '' }) -Lead 'Choose another region for the database; another region in the same geography works.'
                    throw (New-SIInstallFailure -Message ('Azure SQL does not accept new servers in {0} for this subscription: {1}' -f $v['sqlLocation'], $r.Error) `
                        @act)
                }
                throw (New-SIInstallFailure -Message ('The database server could not be created: {0}' -f $r.Error) `
                    -ActionText 'If the region does not accept new servers, choose another database region (-SqlLocation ''<another region>''); otherwise run the install command again.' -Command $ctx.ResumeCommand)
            }
            # a server that was there after all (its read above failed) is waited for, never created over
            if (-not [bool](Get-SIInstallProp $r.Value 'SIExisted')) {
                $created += 'server'
                # recorded (and kept for a resume): the security baseline below touches only a server THIS install created
                $ctx.Facts['sqlServerCreatedAt'] = (& $ctx.Seams.Now).ToString('o')
                # 3.1.83 INSTALL-1 point 4: a database created in THIS run holds no ring (Read-SIInstallRecordedRing)
                if ($ctx.Cache) { $ctx.Cache['sqlServerCreatedThisRun'] = $true }
            }
        }
        # Azure services (Cloud Shell, the jobs, the web app) reach it; there is no public rule for anything else.
        Set-SIInstallSqlAzureServicesRule -Ctx $ctx
        # #507 / #509: never Basic -- the Pro database S3 at any size (S2 until 2026-10-11), the ledger S1 (2026-10-09, a 23,000-user tenant: Basic's log writes peaked at 98 %)
        # the identity ledger (identifiers only) is S1 at any tenant size; the Pro database takes the record writes
        $sizes = New-Object System.Collections.Generic.List[string]
        $existing = 0
        foreach ($db in $script:SIInstallProDatabase, $script:SIInstallLedgerDatabase) {
            $have = Invoke-SIInstallAz -Ctx $ctx -Command 'Get-SISqlDatabase' -Arguments ([ordered]@{ ResourceGroupName = $n.ResourceGroup; ServerName = $n.SqlServer; DatabaseName = $db; ErrorAction = 'SilentlyContinue' })
            if ($have) { $existing++; continue }
            $sqlTier = if ($db -eq $script:SIInstallLedgerDatabase) { Get-SISqlDatabaseTier -Objects $null -Role Ledger } else { Get-SIInstallSqlTier -Ctx $ctx }
            # #521: ARM PUT at the tier's size (sku + maxSizeBytes), local backup redundancy (New-SISqlDatabaseArm -Target)
            $r = Invoke-SIInstallArmTry -Ctx $ctx -Command 'New-SISqlDatabaseArm' -Arguments ([ordered]@{ ResourceGroupName = $n.ResourceGroup; ServerName = $n.SqlServer
                Name = $db; Target = $sqlTier; Location = [string]$v['sqlLocation']; SubscriptionId = $sub })
            if (-not $r.Ok) { throw (New-SIInstallFailure -Message ('The database {0} could not be created: {1}' -f $db, $r.Error) -Command $ctx.ResumeCommand -ActionText 'Run the install command again: it continues from this step.') }
            # New-SISqlDatabaseArm never creates over a database that exists: one that was there after all (its read
            # above failed) keeps its size and gets the size rule of an existing database below
            if ([bool](Get-SIInstallProp $r.Value 'SIExisted')) { $existing++; continue }
            $created += $db
            $sizes.Add(('{0} is {1}' -f $db, $sqlTier.Reason))
        }
        # #511: a database that ALREADY exists (a re-run, a resume, an install over an older one) gets the same size rule as
        # every update -- never Basic, S0 at least, 250 GB -- instead of being left as it is (customer G / customer A 2026-10-09:
        # Basic, 2 GB). Raises only; never throws: a database that cannot be changed is a line, and the install goes on.
        if ($existing) {
            # #521: SI-SqlTier's -Rest seam answered over ARM, every call through the Az seam (no az process).
            # NOT a closure: a GetNewClosure() block cannot see the functions of a dot-sourced (script-scope) file; this one
            # runs inside Invoke-SISqlTierUpgrade's call and finds the variable below in this step's scope.
            $__siSqlTierCtx = $ctx
            $sqlRest = { param([string]$Method, [string]$Uri, $Body, [string]$Resource, [hashtable]$Headers) Invoke-SIInstallSqlTierRestCall -Ctx $__siSqlTierCtx -Method $Method -Uri $Uri -Body $Body -Resource $Resource -Headers $Headers }
            try {
                $up = Invoke-SISqlTierUpgrade -Rest $sqlRest -SubscriptionId $sub -ResourceGroup $n.ResourceGroup -ServerFqdns @(('{0}.database.windows.net' -f $n.SqlServer)) `
                        -DatabaseNames @($script:SIInstallProDatabase) -LedgerDatabaseNames @($script:SIInstallLedgerDatabase) -Objects (Get-SIInstallSqlTier -Ctx $ctx).Objects `
                        -Edition $(if ([string]$ctx.Edition -eq 'pro') { 'pro' } else { 'community' })
                foreach ($x in @($up.Results)) { if ($x.Database -and $x.Action -ne 'keep') { $sizes.Add(($x.Line -replace '^SQL database size: ', '')) } }
            } catch { $sizes.Add(('the size of the existing databases was not checked ({0}) -- the next update checks it' -f $_.Exception.Message)) }
        }
        $ctx.Facts['sqlServerId'] = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.Sql/servers/{2}' -f $sub, $n.ResourceGroup, $n.SqlServer
        # #866: a PRIVATE install -- the server's private endpoint and zone RIGHT AFTER it is made, then the DNS check from
        # this machine BEFORE any statement is sent to it (the install waits for the hub's DNS record otherwise)
        if ([bool]$v['privateNetwork'] -and (Get-Command -Name Invoke-SIInstallPrivateDataGate -ErrorAction SilentlyContinue)) {
            $null = Invoke-SIInstallPrivateDataGate -Ctx $ctx -SqlServerId ([string]$ctx.Facts['sqlServerId']) -What 'the Pro database server'
        }
        # The admin = ONE role-assignable group (grp-si-sql-admins, or the customer's own group), never a person.
        $ga = [ordered]@{ SqlServerName = $n.SqlServer; ResourceGroupName = $n.ResourceGroup; SubscriptionId = $sub; MemberObjectIds = @($oid) }
        if ($v['sqlAdminGroupId']) {
            $g = $null; try { $g = Invoke-SIInstallGraph -Ctx $ctx -Uri ('https://graph.microsoft.com/v1.0/groups/{0}?$select=id,displayName' -f $v['sqlAdminGroupId']) } catch { }
            if (-not $g) { throw (New-SIInstallFailure -Message ('The database admin group {0} was not found (or your account cannot read it).' -f $v['sqlAdminGroupId']) -ActionText 'Check the group id in the wizard, or leave it empty to use grp-si-sql-admins.') }
            $ga.GroupName = [string](Get-SIInstallProp $g 'displayName')
        } else {
            # SI #750: a new Community edition install creates / finds ITS OWN group, under its own names -- never the group of a
            # Pro install in the same tenant (an install with today's names keeps grp-si-sql-admins: nothing is passed)
            $gn = Get-SIInstallSqlAdminGroupName -Names $n
            if ($gn -cne 'grp-si-sql-admins') {
                $ga.GroupName = $gn
                if ([string]$n['SqlAdminGroupDisplayName'] -and [string]$n['SqlAdminGroupDisplayName'] -cne $gn) { $ga.DisplayName = [string]$n['SqlAdminGroupDisplayName'] }
            }
        }
        $ga = Add-SIInstallSqlAdminGroupTrust -Ctx $ctx -Arguments $ga
        $r = Invoke-SIInstallScript -Ctx $ctx -RelativePath 'setup/Set-SISqlAdminGroup.ps1' -Arguments $ga
        # A group created seconds ago is not yet known everywhere: a "not found" (404) is waited for and tried again -- the
        # script is idempotent (customer H 2026-10-08: 404 on the first try, set without trouble on the resume).
        for ($try = 1; $r.Error -and "$($r.Error)" -match '(?i)\b404\b|not found|does not exist' -and $try -le 6; $try++) {
            & $ctx.Seams.Sleep 30
            $r = Invoke-SIInstallScript -Ctx $ctx -RelativePath 'setup/Set-SISqlAdminGroup.ps1' -Arguments $ga
        }
        # #695: the first sign-in after this may wait out a server that does not know its new administrator yet
        if (-not $r.Error) { Set-SIInstallSqlAdminSetAt -Ctx $ctx }
        $msg ='Database server {0} ({1}), Entra sign-in only{2}.' -f $n.SqlServer, $v['sqlLocation'], $(if ($created.Count) { '; created ' + ($created -join ', ') } else { '' })
        if ($sizes.Count) { $msg += (' ' + ($sizes -join '; ') + '.') }
        # SECURITY BASELINE (setup\_shared\SI-SecurityBaseline.ps1; ON by default since 2026-10-31,
        # SI_SECURITY_BASELINE_NEW_INSTALL=0 turns it off): SQL auditing of the server to the install's workspace, 90 days --
        # ONLY for a server THIS install created (sqlServerCreatedAt, kept for a resume): running the install command again
        # over a live install never changes its server (2026-11-01). Never fails the step -- a refusal is one line, and
        # setup\Set-SISecurityBaseline.ps1 turns it on later (an existing install: one environment at a time).
        if (Test-SISecurityBaselineAppliesTo -CreatedByThisInstall ([bool][string]$ctx.Facts['sqlServerCreatedAt'])) {
            $wsId = [string]$ctx.Facts['workspaceResourceId']
            if (-not $wsId) { $wsId = [string](Get-SIInstallInfra -Ctx $ctx)['WorkspaceResourceId'] }
            $au = Invoke-SIInstallArmTry -Ctx $ctx -Command 'Set-SISqlServerAuditSetup' -Arguments ([ordered]@{ ServerId = [string]$ctx.Facts['sqlServerId']; WorkspaceResourceId = $wsId; IdentityResourceGroup = [string]$n.ResourceGroup; TenantId = [string]$ctx.Values['tenantId'] })
            $msg += $(if ($au.Ok -and $au.Value -and $au.Value.Ok) { ' SQL auditing is on to the install''s workspace.' } else { (' SQL auditing is NOT on yet ({0}).' -f $(if ($au.Ok -and $au.Value) { @($au.Value.Lines) -join '; ' } else { $au.Error })) })
        }
        if ($r.Error) {
            $cmd = Get-SIInstallSqlAdminGroupCommand -Arguments $ga
            return (New-SIInstallResult -State 'warning' -Message ($msg + (' The admin group is not set yet; until then {0}: {1}' -f (Get-SIInstallSqlAdminNowText -Ctx $ctx), $r.Error)) `
                -Action ([ordered]@{ text = ('With the group, {0}. Ask a Privileged Role Administrator to run, in Azure Cloud Shell in this install''s folder:' -f (Get-SIInstallAdminGroupUpdaterText -Names $n)); command = $cmd }) -Detail @{ log = (Get-SIInstallTail $r.Text) })
        }
        New-SIInstallResult -Message ($msg + (' Its administrator is the group {0}.' -f $(if ($ga.Contains('GroupName')) { $ga.GroupName } else { 'grp-si-sql-admins' })))
    }

    $t['pro-schema'] = {
        param($ctx)
        $n = $ctx.Names; $fqdn = Get-SIInstallSqlFqdn -Ctx $ctx
        # #616: the tables go into databases that EXIST. A database the server step reported and Azure never made (its
        # create was rejected after it was accepted) is made here, so a resume repairs it. A sign-in to a database that
        # is not there answers "Login failed" -- never chase the administrator before this is known.
        $sub = [string]$ctx.Values['subscriptionId']
        # the same for the rule that lets the install's own jobs and web app reach the server: set again and checked
        Set-SIInstallSqlAzureServicesRule -Ctx $ctx
        foreach ($db in $script:SIInstallProDatabase, $script:SIInstallLedgerDatabase) {
            $have = Invoke-SIInstallAz -Ctx $ctx -Command 'Get-SISqlDatabase' -Arguments ([ordered]@{ ResourceGroupName = $n.ResourceGroup; ServerName = $n.SqlServer; DatabaseName = $db; ErrorAction = 'SilentlyContinue' })
            if ($have) { continue }
            # created only when Azure says "not found" twice (New-SISqlDatabaseArm); never over a database that is there
            Write-SIInstallConsole -Ctx $ctx -Text ('      the database {0} was not found on {1} -- it is created if it really is not there' -f $db, $n.SqlServer)
            $sqlTier = if ($db -eq $script:SIInstallLedgerDatabase) { Get-SISqlDatabaseTier -Objects $null -Role Ledger } else { Get-SIInstallSqlTier -Ctx $ctx }
            $r = Invoke-SIInstallArmTry -Ctx $ctx -Command 'New-SISqlDatabaseArm' -Arguments ([ordered]@{ ResourceGroupName = $n.ResourceGroup; ServerName = $n.SqlServer
                Name = $db; Target = $sqlTier; Location = [string]$ctx.Values['sqlLocation']; SubscriptionId = $sub })
            if (-not $r.Ok) { throw (New-SIInstallFailure -Message ('The database {0} could not be created: {1}' -f $db, $r.Error) -Command $ctx.ResumeCommand -ActionText 'Run the install command again: it continues from this step.') }
        }
        Assert-SIInstallNoForeignTrigger -Ctx $ctx
        Use-SIInstallUserSqlToken -Ctx $ctx -Action {
            # #695: the first sign-ins after the administrator was set wait out a server that does not know it yet
            Assert-SIInstallScriptOk -Ctx $ctx -What 'The vulnerability tables' -Result (Invoke-SIInstallSqlScriptAfterAdmin -Ctx $ctx -RelativePath 'setup/Initialize-SIVulnTargetSql.ps1' -Arguments (Get-SIInstallSqlArgs -Ctx $ctx))
            Assert-SIInstallScriptOk -Ctx $ctx -What 'The data tables' -Result (Invoke-SIInstallSqlScriptAfterAdmin -Ctx $ctx -RelativePath 'setup/Initialize-SIDataSql.ps1' -Arguments (Get-SIInstallSqlArgs -Ctx $ctx))
        }
        # The identity ledger, through the SCHEMA-1 gate. The approval is the person running this install, now, for this
        # tenant and this schema version -- recorded in the database next to the version it approved.
        . ([IO.Path]::Combine($ctx.SIRoot, 'engine', '_shared', 'SI-SchemaGate.ps1'))
        $sqlText = [IO.File]::ReadAllText([IO.Path]::Combine($ctx.SIRoot, 'sql', 'si-identity-schema.sql'))
        $who = if ($ctx.Facts['userPrincipalName']) { [string]$ctx.Facts['userPrincipalName'] } else { [string]$ctx.Facts['userObjectId'] }
        $approval = [pscustomobject]@{ TenantId = [string]$ctx.Values['tenantId']; SchemaVersion = $ctx.Version
            ApprovedAt = (& $ctx.Seams.Now).ToString('yyyy-MM-dd'); ApprovedBy = ('{0} (guided install {1})' -f $who, $ctx.InstallId) }
        $applied = @()
        try {
            $agg = [string](Invoke-SIInstallSql -Ctx $ctx -Server $fqdn -Database $script:SIInstallLedgerDatabase -Query "IF OBJECT_ID('si.SchemaVersion') IS NULL SELECT '' ELSE SELECT STRING_AGG(SchemaVersion, ',') FROM si.SchemaVersion")
            $applied = @($agg -split ',' | Where-Object { $_ })
        } catch { throw (New-SIInstallFailure -Message ('The identity ledger database cannot be reached: {0}' -f $_.Exception.Message) -ActionText ('The install sets the firewall rule {0} for this machine''s address itself; if that was not possible here, add it -- {1} > Add your client IPv4 address -- then run the install command again.' -f $script:SIInstallSqlHostRule, (Get-SIInstallSqlHostPortalText -Ctx $ctx)) -Command $ctx.ResumeCommand) }
        $plan = Get-SISchemaApplyPlan -Sql $sqlText -TenantId ([string]$ctx.Values['tenantId']) -SchemaVersion $ctx.Version -Approvals @($approval) -AppliedVersions $applied
        if ($plan.Action -eq 'refuse') {
            # #277: a refused schema is a guard trip (mail + telemetry; never instead of the refusal)
            try { if (-not (Get-Command -Name Send-SIGuardEvent -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($ctx.SIRoot, 'engine', '_shared', 'SI-Guard.ps1')) }; $null = Send-SIGuardEvent -GuardId 'schema.gate.refused' -Outcome 'refused' -Source 'setup' -Engine 'setup' -Subject 'sql/si-identity-schema.sql' -Detail $plan.Reason } catch { }
        }
        if ($plan.Action -eq 'refuse') { throw (New-SIInstallFailure -Message $plan.Reason -ActionText 'Contact Invardia support (support@invardia.com, or https://portal.invardia.com/ > Support) with this message; nothing was applied.') }
        $ledger = 'already up to date'
        if ($plan.Action -eq 'apply') {
            $k = 0
            foreach ($batch in ($sqlText -split '(?m)^\s*$') | Where-Object { ($_ -replace '(?m)^\s*--.*$', '').Trim() }) { $null = Invoke-SIInstallSql -Ctx $ctx -Server $fqdn -Database $script:SIInstallLedgerDatabase -Query $batch -Mode 'nonquery'; $k++ }
            $q = { param($s) "N'" + ([string]$s).Replace("'", "''") + "'" }
            $null = Invoke-SIInstallSql -Ctx $ctx -Server $fqdn -Database $script:SIInstallLedgerDatabase -Mode 'nonquery' -Query ("IF NOT EXISTS (SELECT 1 FROM si.SchemaVersion WHERE SchemaVersion = {0}) INSERT si.SchemaVersion (SchemaVersion, AppliedAt, AppliedBy, ApprovedBy, ApprovalRef) VALUES ({0}, SYSUTCDATETIME(), N'SecurityInsight guided install', {1}, {2})" -f (& $q $ctx.Version), (& $q $approval.ApprovedBy), (& $q ('guided install ' + $ctx.InstallId)))
            $ledger = ('applied ({0} batches) and recorded' -f $k)
        }
        # The engine identity's users (from its client id -- the server needs no directory identity).
        $mi = $n.ManagedIdentity.Replace(']', ']]'); $sid = Get-SIInstallSqlSid -ClientId ([string]$ctx.Facts['identityClientId'])
        # #672 (framework §12.23 P3): in the Pro database the engine gets its least-privilege role si_engine. REMOVE-ME: until a
        # fresh test install has proven the role alone, SI_Setup_EngineLeastPrivilege is OFF by default and the engine ALSO
        # keeps today's db_datareader + db_datawriter (the role is then harmless and prepares the cut-over); ON = si_engine
        # only. The cfg tables come with the settings step: it applies the same grants again.
        . ([IO.Path]::Combine($ctx.SIRoot, 'engine', 'pro-settings', 'SI-EngineGrants.ps1'))
        $engineRoleOnly = Test-SIEngineLeastPrivilegeSetup -Values $ctx.Values
        $null = Invoke-SIInstallSql -Ctx $ctx -Server $fqdn -Database $script:SIInstallProDatabase -Mode 'nonquery' -Query (Get-SIEngineDatabaseAccessSql -UserName $n.ManagedIdentity -ClientId ([string]$ctx.Facts['identityClientId']) -KeepBroadRoles:(-not $engineRoleOnly))
        # the identity ledger (its own database, si.*): not in #672's first step -- its rights stay as they were
        $null = Invoke-SIInstallSql -Ctx $ctx -Server $fqdn -Database $script:SIInstallLedgerDatabase -Mode 'nonquery' -Query ("IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'{0}') CREATE USER [{0}] WITH SID = {1}, TYPE = E; ALTER ROLE db_datareader ADD MEMBER [{0}]; ALTER ROLE db_datawriter ADD MEMBER [{0}];" -f $mi, $sid)
        # Asset tagging runs under its OWN identity (#236) and reads its settings from the Pro database like every Pro
        # engine: a read-only user for it (fix request 85bd728f -- without it the daily run stops at the settings check).
        $tagName = Get-SISetupComponentName -Names $n -Key TaggingIdentity
        $tagId = Invoke-SIInstallAz -Ctx $ctx -Command 'Get-SIUserAssignedIdentity' -Arguments ([ordered]@{ ResourceGroupName = $n.ResourceGroup; Name = $tagName; ErrorAction = 'SilentlyContinue' })
        $tagNote = ''
        if ($tagId) {
            . ([IO.Path]::Combine($ctx.SIRoot, 'engine', 'pro-settings', 'SI-ProSchema.ps1'))
            $null = Invoke-SIInstallSql -Ctx $ctx -Server $fqdn -Database $script:SIInstallProDatabase -Mode 'nonquery' -Query (Get-SITaggingDatabaseAccessSql -UserName $tagName -ClientId ([string](Get-SIInstallProp $tagId 'ClientId')))
            $tagNote = ('; {0} (asset tagging) reads its settings' -f $tagName)
        }
        New-SIInstallResult -Message ('Vulnerability and data tables ready; identity ledger {0}; {1} works in the database {2} and reads and writes the identity ledger{3}.' -f $ledger, $n.ManagedIdentity, $(if ($engineRoleOnly) { 'through its least-privilege role si_engine only' } else { 'with db_datareader + db_datawriter and the role si_engine (prepared for the cut-over)' }), $tagNote)
    }

    $t['pro-templates'] = {
        param($ctx)
        # #250: the schema (cfg.TemplatePackStaged included), names and CMDB ownership carried over to configuration (#251),
        # and the default templates installed -- or adopted -- as template pack 1.0, so the web app shows what runs.
        $res = $null
        Assert-SIInstallNoForeignTrigger -Ctx $ctx
        Use-SIInstallUserSqlToken -Ctx $ctx -Action {
            $a = Get-SIInstallSqlArgs -Ctx $ctx; $a.InstallDefault = $true; $a.PassThru = $true
            $r = Invoke-SIInstallScript -Ctx $ctx -RelativePath 'setup/Publish-SITemplates.ps1' -Arguments $a
            Assert-SIInstallScriptOk -Ctx $ctx -What 'Installing the default templates' -Result $r
            $script:SIInstallTemplateResult = @($r.Objects | Where-Object { $_ -and $_.PSObject.Properties['Mode'] }) | Select-Object -Last 1
        }
        $res = $script:SIInstallTemplateResult; $script:SIInstallTemplateResult = $null
        $name = if ($res -and [string]$res.PackName) { [string]$res.PackName } else { 'The default templates' }
        $msg = switch ([string]$(if ($res) { $res.Decision } else { '' })) {
            'adopt-customised' { '{0}: your templates differ from it, so they are kept -- it is offered on the Template releases page.' -f $name }
            'newer-installed'  { 'Template pack {0} is installed (newer than {1}) -- nothing to change.' -f $res.InstalledPack, $name }
            'shipped-differs'  { '{0} is installed; your templates are kept.' -f $name }
            default            { '{0} {1} installed -- shown as installed on the Template releases page.' -f $name, $(if ($res -and $res.Decision -eq 'adopt') { 'is recorded as' } else { 'is' }) }
        }
        New-SIInstallResult -Message $msg
    }

    $t['pro-settings'] = {
        param($ctx)
        # framework INSTALL-1 point 4 (2026-12-06): a RE-RUN keeps the install's update ring -- the ring on record is read
        # BEFORE the settings import writes the configuration's ring; one on record goes into the configuration first, so the
        # import and the ring recorded below carry it (never ring 3 over it). A new database has none: ring 3, as before. A
        # read that FAILED writes no ring at all (the configuration's ring is left out, the ring record is not written).
        $null = Read-SIInstallRecordedRing -Ctx $ctx
        Assert-SIInstallNoForeignTrigger -Ctx $ctx
        # DATA-SI3-B004 (framework DATA-IN-SQL-1): the install's settings go into the DATABASE -- never a file. The table the guided
        # install keeps (its answers over the shipped base) is written through the import's guard (DATA-SI3-019): a value changed
        # in the web app since the last run is KEPT, an import-owned row is rewritten; the edition is recorded (one way). Every
        # later step that changes the table (the web app's and the updater's names) writes again.
        Update-SIInstallConfigFile -Ctx $ctx -BlockOnly
        try { $imp = Write-SIInstallSettingsToDatabase -Ctx $ctx -CreateSchema }
        catch { throw (New-SIInstallFailure -Message ('Writing the settings into the database failed: {0}' -f $_.Exception.Message) -ActionText 'Fix the cause, then run the install command again: it continues from this step.' -Command $ctx.ResumeCommand) }
        $ctx.Cache['settingsInDatabase'] = $true
        # #672: the cfg tables exist now -- the engine role's grants once more (idempotent), so si_engine reaches them too
        . ([IO.Path]::Combine($ctx.SIRoot, 'engine', 'pro-settings', 'SI-EngineGrants.ps1'))
        $null = Invoke-SIInstallSql -Ctx $ctx -Server (Get-SIInstallSqlFqdn -Ctx $ctx) -Database $script:SIInstallProDatabase -Mode 'nonquery' -Query (Get-SIEngineGrantSql -UserName $ctx.Names.ManagedIdentity)
        # asset tagging's identity once more, now that cfg.AuditEvent exists: its INSERT there (the settings layer's audit rows)
        try {
            $tagName = Get-SISetupComponentName -Names $ctx.Names -Key TaggingIdentity
            $tagId = Invoke-SIInstallAz -Ctx $ctx -Command 'Get-SIUserAssignedIdentity' -Arguments ([ordered]@{ ResourceGroupName = $ctx.Names.ResourceGroup; Name = $tagName; ErrorAction = 'SilentlyContinue' })
            if ($tagId) {
                . ([IO.Path]::Combine($ctx.SIRoot, 'engine', 'pro-settings', 'SI-ProSchema.ps1'))
                $null = Invoke-SIInstallSql -Ctx $ctx -Server (Get-SIInstallSqlFqdn -Ctx $ctx) -Database $script:SIInstallProDatabase -Mode 'nonquery' -Query (Get-SITaggingDatabaseAccessSql -UserName $tagName -ClientId ([string](Get-SIInstallProp $tagId 'ClientId')))
            }
        } catch { Write-SIInstallConsole -Ctx $ctx -Text ('Asset tagging''s audit right was not granted ({0}) -- setup\Grant-SITaggingDatabase.ps1 -Apply grants it.' -f $_.Exception.Message) -Color Yellow }
        # #881 the role's read right on the database's own load: a batch of its own; refused = said, never a stop
        try {
            $dg = Invoke-SIInstallSql -Ctx $ctx -Server (Get-SIInstallSqlFqdn -Ctx $ctx) -Database $script:SIInstallProDatabase -Mode 'scalar' -Query ((Get-SIEngineDatabaseGrantSql).Replace('SELECT @g AS Granted, @why AS Reason;', 'SELECT CONVERT(nvarchar(10), @g) + N''|'' + @why;'))
            $dgp = ([string]$dg) -split '\|', 2
            $dgl = Format-SIEngineDatabaseGrantLine -Granted $dgp[0] -Reason $(if ($dgp.Count -gt 1) { $dgp[1] } else { '' })
            if ($dgl -like 'WARNING:*') { Write-SIInstallConsole -Ctx $ctx -Text $dgl -Color Yellow }
        } catch { Write-SIInstallConsole -Ctx $ctx -Text ('The engine''s read right on the database''s own load was not granted ({0}) -- it paces its large writes on its own measured time.' -f $_.Exception.Message) -Color Yellow }
        # the nightly schedule: the settings above carry 19:00 in the region's zone already (Update-SIInstallConfigFile) -- the
        # markers say so, so the first update's one-time steps have nothing to move (SI-NightlySchedule.ps1). Never fails the install.
        try {
            $nz = Get-SINightlyNewInstallSchedule -Region ([string]$ctx.Values['location'])
            $null = Invoke-SIInstallSql -Ctx $ctx -Server (Get-SIInstallSqlFqdn -Ctx $ctx) -Database $script:SIInstallProDatabase -Mode 'nonquery' -Query (Get-SINightlyInstallMarkerSql -Marker $nz.Marker)
        } catch { Write-SIInstallConsole -Ctx $ctx -Text ('The nightly schedule was not recorded in the database ({0}) -- the first update checks it.' -f $_.Exception.Message) -Color Yellow }
        # #830: a new install has the copy of the report rows to Log Analytics off already (the default) -- the marker says so,
        # so the first update's one-time step has nothing to move (SI-ReportCopyDefault.ps1). Never fails the install.
        try {
            if (-not (Get-Command -Name Get-SIReportCopyInstallMarkerSql -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($ctx.SIRoot, 'setup', '_shared', 'SI-ReportCopyDefault.ps1')) }
            $null = Invoke-SIInstallSql -Ctx $ctx -Server (Get-SIInstallSqlFqdn -Ctx $ctx) -Database $script:SIInstallProDatabase -Mode 'nonquery' -Query (Get-SIReportCopyInstallMarkerSql)
        } catch { Write-SIInstallConsole -Ctx $ctx -Text ('The report-row copy default was not recorded in the database ({0}) -- the first update checks it.' -f $_.Exception.Message) -Color Yellow }
        # #308 / #417: the install's update ring, recorded now (cfg.InstallState 'Ring') so the web app shows it before the
        # first update: the wizard's updateRing (no answer = 3), given as -Ring so it always writes. Never fails the install.
        $script:SIInstallRingResult = $null
        # INSTALL-1 point 4: the ring of this run ($null = the ring on record could not be read: NO ring is written)
        $runRing = Get-SIInstallUpdateRing -Ctx $ctx
        if ($null -ne $runRing) { Use-SIInstallUserSqlToken -Ctx $ctx -Action {
            $a = Get-SIInstallSqlArgs -Ctx $ctx; $a.Ring = [string]$runRing
            # rings 0-3 for both editions (framework PRO-COMMUNITY-SAME, SI #1207): the ring answered is recorded as given;
            # the channel recorded is the install's edition (the one update client reads the Community route for a Community
            # install without a licence, the install route otherwise)
            $viaInvardia = ("$($ctx.Edition)".Trim() -ine 'community')
            $a.ResourceGroupName = [string]$ctx.Names.ResourceGroup; $a.Channel = $(if ($viaInvardia) { 'invardia' } else { 'community' }); $a.SetBy = 'guided install'; $a.PassThru = $true
            $r = Invoke-SIInstallScript -Ctx $ctx -RelativePath 'setup/Set-SIInstallRing.ps1' -Arguments $a
            $script:SIInstallRingResult = @($r.Objects | Where-Object { $_ -and $_.PSObject.Properties['Ring'] }) | Select-Object -Last 1
        } }
        $ring = $script:SIInstallRingResult; $script:SIInstallRingResult = $null
        # the tenant's own name (Entra organization through Microsoft Graph, as the person installing), recorded so the web
        # app's header shows TENANT by name -- never typed by hand. Never fails the install: the header then shows the
        # tenant's domain or "not recorded".
        try {
            Use-SIInstallUserSqlToken -Ctx $ctx -Action {
                $a = Get-SIInstallSqlArgs -Ctx $ctx; $a.SetBy = 'guided install'; $a.PassThru = $true
                [void](Invoke-SIInstallScript -Ctx $ctx -RelativePath 'setup/Set-SIInstallTenant.ps1' -Arguments $a)
            }
        } catch { Write-SIInstallConsole -Ctx $ctx -Text ('The tenant name was not recorded: {0}' -f $_.Exception.Message) -Color Yellow }
        # #750 (7), owner 2026-10-27: a Pro install VERIFIES AND RECORDS ITS LICENCE ITSELF (cfg.InstallState 'Licence', the
        # record the web app's licence gate and the MCP server read), so its paid pages are on at once -- not only after the
        # updater's first run. Pro package only (SI-GuidedInstallPro.ps1); never fails the install.
        if ($ctx.Pro -and -not $ctx.AwaitLicence -and (Get-Command -Name Save-SIInstallLicenceRecord -ErrorAction SilentlyContinue)) {
            $lr = Save-SIInstallLicenceRecord -Ctx $ctx
            Write-SIInstallConsole -Ctx $ctx -Text $lr.Text -Color $(if ($lr.Ok) { 'Gray' } else { 'Yellow' })
        }
        if ($null -eq $runRing) { return (New-SIInstallResult -State 'warning' -Message ('The settings are in the database; change them in the web app.' + (Get-SIInstallUpdateRingNote -Ctx $ctx))) }
        if (-not $ring -or $null -eq $ring.Ring) {
            # UPDATE-1.7: SI decides the ring -- the updater asks Invardia for nothing until one is set (it no longer learns it from Invardia)
            return (New-SIInstallResult -Message 'The settings are in the database; change them in the web app. No update ring is set yet: set "Update ring" on the Settings page (or run setup\Set-SIInstallRing.ps1 -Ring <0-3>) -- until then the updater asks Invardia for no update.')
        }
        New-SIInstallResult -Message (('The settings are in the database; change them in the web app. Update ring {0} recorded.' -f $ring.Ring) + (Get-SIInstallUpdateRingNote -Ctx $ctx))
    }

    $t['web-app'] = {
        param($ctx)
        $v = $ctx.Values; $n = $ctx.Names
        if (-not [bool]$v['webApp']) { return (New-SIInstallResult -State 'skipped' -Message 'The web app was not chosen; it can be installed later.') }
        # the person who runs setup is the web app's first SuperAdmin (the bootstrap: a SuperAdmin assigns every other role
        # and scope in the web app); the administrators named in the install are Admins.
        # An install signed in as an APPLICATION (#413: the Invardia Support app, a service principal, a managed identity)
        # cannot sign in to the web app -- live 2026-10-06, customer I ring-2 Pro: the Support app's object id as SuperAdmin ->
        # Graph 400 "Not a valid reference update". It is never given a web app role: the administrators named in the
        # install become the SuperAdmins (the bootstrap still needs one), and naming none stops here, before any write.
        $named = @(@($v['webAppAdmins']) | Where-Object { $_ } | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
        if (Test-SIInstallSignedInAsApp -Ctx $ctx) {
            if (-not $named.Count) {
                throw (New-SIInstallFailure -Message 'Name at least one web app administrator (webAppAdmins): the install runs as an application, which cannot sign in to the web app.' `
                    -ActionText 'Add the people who administer the web app under "Web app administrators" (webAppAdmins in config.json), then run the install command again:' -Command $ctx.ResumeCommand)
            }
            $superAdmins = $named; $admins = @()
        }
        else {
            $installer = if ($ctx.Facts['userPrincipalName']) { [string]$ctx.Facts['userPrincipalName'] } else { [string]$ctx.Facts['userObjectId'] }
            $superAdmins = @(@($installer) | Where-Object { $_ })
            $admins = @($named | Where-Object { $superAdmins -notcontains $_ })
        }
        $reg = [ordered]@{ TenantId = [string]$v['tenantId']; DisplayName = $n.WebAppDisplayName; SuperAdminUser = $superAdmins; AdminUser = $admins; Apply = $true }
        # The name is product-level (the same for every install), so a resumed run names the app by the id it recorded.
        if ([string]$ctx.Facts['webAppId']) { $reg['AppId'] = [string]$ctx.Facts['webAppId'] }
        $regResult = Invoke-SIInstallScript -Ctx $ctx -RelativePath 'pro-management/deploy/New-SIManagementAppRegistration.ps1' -Arguments $reg
        Assert-SIInstallScriptOk -Ctx $ctx -What 'The web app''s sign-in registration' -Result $regResult
        # the app id from the script's own result -- never a second look-up by the (shared) name
        $appId = [string](@($regResult.Objects | Where-Object { $_ -and $_.PSObject.Properties['AppId'] -and "$($_.AppId)" -match '^[0-9a-fA-F-]{36}$' } | Select-Object -Last 1 | ForEach-Object { $_.AppId }) | Select-Object -First 1)
        if (-not $appId) { throw (New-SIInstallFailure -Message ('The app registration "{0}" did not report its id.' -f $n.WebAppDisplayName) -Command $ctx.ResumeCommand -ActionText 'Run the install command again: it continues from this step.') }
        $ctx.Facts['webAppId'] = $appId
        $ws = Invoke-SIInstallAz -Ctx $ctx -Command 'Get-SIAzOperationalInsightsWorkspace' -Arguments ([ordered]@{ ResourceGroupName = $n.WorkspaceResourceGroup; Name = $n.Workspace; ErrorAction = 'Stop' })
        $dep = [ordered]@{
            SubscriptionId = [string]$v['subscriptionId']; ResourceGroup = $n.ResourceGroup; RegistryName = $n.Acr; EnvironmentName = $n.ContainerEnv
            Location = [string]$v['location']; TenantId = [string]$v['tenantId']; SignInClientId = $appId
            SqlServer = (Get-SIInstallSqlFqdn -Ctx $ctx); SqlDatabase = $script:SIInstallProDatabase
            WorkspaceId = [string](Get-SIInstallProp $ws 'CustomerId'); WorkspaceResourceId = [string](Get-SIInstallProp $ws 'ResourceId')
            # #681: in an INTERNAL environment (private networking) "External" ingress is reachable from the customer's
            # virtual network only -- there is no public address; "Internal" would be reachable from nowhere
            SqlAllowAzureServices = (-not [bool]$v['privateNetwork']); GrantSql = $true; Ingress = $(if ([bool]$v['privateNetwork']) { 'External' } elseif ([string]$v['webAppAccess'] -eq 'internal') { 'Internal' } else { 'External' })
            JobsResourceGroup = $n.ResourceGroup; Apply = $true
            # WEBAPP-ONDEMAND-1: the install parameter webAppAlwaysOn -> the web app's minimum replicas + its tag invardia-webapp-alwayson
            WebAppAlwaysOn = (ConvertTo-SIInstallAlwaysOnText -Values $v)
            # CR5 step 1 (#655): the components' names from the install's names table, never a literal in this step
            AppName = (Get-SISetupComponentName -Names $n -Key WebApp); IdentityName = (Get-SISetupComponentName -Names $n -Key WebIdentity)
            McpAppName = (Get-SISetupComponentName -Names $n -Key McpApp); McpIdentityName = (Get-SISetupComponentName -Names $n -Key McpIdentity)
            # CR5 step 2: the web app's Jobs page knows the install's own updater job (Jobs__UpdaterJob)
            UpdaterJobName = (Get-SISetupComponentName -Names $n -Key UpdaterJob)
            # #852: the shared sign-in front's store (its key in the install's vault, its schema in the Pro database), made
            # here with the installer's rights -- the front 1.3.0 then finds everything when the update moves the web app
            SigninStoreKeyVaultName = [string]$n.KeyVault
            # Microsoft's built-in sign-in keeps its tokens in the install's own storage account (step 4f: its blob
            # container + the web identity's data right on that container only -- the updater cannot grant it later)
            AuthTokenStorageAccountName = [string]$n.StorageAccount
        }
        # the MCP server (AI tools over the data) is Pro by its LICENCE GATE, not by the install (owner 2026-10-27, SI #750 (3)):
        # every install deploys it, and it answers /mcp only while the licence the updater verified (cfg.InstallState 'Licence')
        # names a Pro edition in force -- a licence bought later switches it on, a removed one off, with no redeploy
        # (pro-management/src/SI.Management.Core/Licensing/McpLicenceGate.cs). No edition check here.
        if ([bool]$v['aiClassification'] -and $v['openAiEndpoint']) { $dep.ChatEndpoint = [string]$v['openAiEndpoint']; $dep.ChatDeployment = [string]$v['openAiDeployment'] }
        $script:SIInstallLastDeployResult = $null
        Use-SIInstallUserSqlToken -Ctx $ctx -Action {
            $script:SIInstallLastDeployResult = Invoke-SIInstallScript -Ctx $ctx -RelativePath 'pro-management/deploy/Deploy-SIManagement.ps1' -Arguments $dep
            Assert-SIInstallScriptOk -Ctx $ctx -What 'Deploying the web app' -Result $script:SIInstallLastDeployResult
        }
        $depResult = $script:SIInstallLastDeployResult
        # #1098: what the web app's sign-in key step could not do with the installer's rights (a refused role write on the key
        # = not known) -- a CUSTOMER TASK at the end of this step, never a stop
        $keyRingTasks = @(@($(if ($depResult) { $depResult.Objects })) | Where-Object { $_ -and $_.PSObject.Properties['WebKeyRingTasks'] } | ForEach-Object { @($_.WebKeyRingTasks) } | Where-Object { $_ } | ForEach-Object { [string]$_ })
        # #521: ARM reads (Get-SIContainerApp, Get-SIUserAssignedIdentity) -- no az CLI
        # The web app's ADDRESS is what the sign-in registration needs next: without it nobody can sign in. It is read until
        # Azure shows it (6 tries, 10 s apart); no address is NOT a finished step -- the step stops, and a resume runs it again.
        $fqdn = ''; $appRead = $null
        foreach ($try in 1..6) {
            $appRead = Invoke-SIInstallArmTry -Ctx $ctx -Command 'Get-SIContainerApp' -Arguments ([ordered]@{ ResourceGroupName = $n.ResourceGroup; Name = (Get-SISetupComponentName -Names $n -Key WebApp) })
            $fqdn = ([string](Get-SIInstallProp (Get-SIInstallProp (Get-SIInstallProp (Get-SIInstallProp $appRead.Value 'properties') 'configuration') 'ingress') 'fqdn')).Trim()
            if ($fqdn) { break }
            if ($try -lt 6) { & $ctx.Seams.Sleep 10 }
        }
        if (-not $fqdn) {
            throw (New-SIInstallFailure -Message ('The web app is deployed, but its address could not be read{0} -- so its sign-in address is not registered yet and nobody can sign in.' -f $(if ($appRead -and -not $appRead.Ok) { ' (' + $appRead.Error + ')' } else { ' (Azure shows none yet)' })) `
                -ActionText 'Run the install command again: it continues from this step and registers the address.' -Command $ctx.ResumeCommand)
        }
        # #443 (a): the app registration trusts the web app's identity (a federated credential, no secret) -- the Set up mail
        # click flow; the guard below turns the web app's credential settings on only once that credential reads back.
        $wp = (Invoke-SIInstallArmTry -Ctx $ctx -Command 'Get-SIUserAssignedIdentity' -Arguments ([ordered]@{ ResourceGroupName = $n.ResourceGroup; Name = (Get-SISetupComponentName -Names $n -Key WebIdentity); ErrorAction = 'SilentlyContinue' })).Value
        $webPrincipal = ([string](Get-SIInstallProp $wp 'PrincipalId')).Trim()
        if ($webPrincipal -match '^[0-9a-fA-F-]{36}$') { $reg.WebIdentityPrincipalId = $webPrincipal }
        # #1257 AI without a key: with AI on, the web identity (web chat inference -- the named exception, scoped to the chat
        # resource) and the engine's identity need "Cognitive Services OpenAI User" on the Azure OpenAI resource the endpoint
        # names. CHECKED ONLY (READ, never granted: the customer or Invardia gives it on the control plane, owner 2026-11-15);
        # a missing one is a support step at the end of this step, never a stop (the updater checks again on every update).
        $oaiSupport = @()
        if ([bool]$v['aiClassification'] -and [string]$v['openAiEndpoint']) {
            $oaiPrincipals = @()
            if ($webPrincipal -match '^[0-9a-fA-F-]{36}$') { $oaiPrincipals += [pscustomobject]@{ PrincipalId = $webPrincipal; Name = 'web'; Identity = (Get-SISetupComponentName -Names $n -Key WebIdentity) } }
            $enginePrincipal = ([string]$ctx.Facts['identityPrincipalId']).Trim()
            if ($enginePrincipal -match '^[0-9a-fA-F-]{36}$') { $oaiPrincipals += [pscustomobject]@{ PrincipalId = $enginePrincipal; Name = 'engine'; Identity = [string]$n.ManagedIdentity } }
            $__oaiCtx = $ctx
            # a READ seam: GET only (Get-SIOpenAIRightsState sends nothing else; anything else is refused here too)
            $oaiArm = { param([string]$Method, [string]$Path, [string]$ApiVersion, $Body)
                if ($Method -ne 'GET') { throw ('the Azure OpenAI rights check only reads (refused: {0})' -f $Method) }
                Invoke-SIInstallAz -Ctx $__oaiCtx -Command 'Invoke-SIArm' -Arguments ([ordered]@{ Method = 'GET'; Path = $Path; ApiVersion = $ApiVersion; AllowNotFound = $true }) }
            $oai = Get-SIOpenAIRightsState -Arm $oaiArm -SubscriptionId ([string]$v['subscriptionId']) -Endpoint ([string]$v['openAiEndpoint']) -Principals $oaiPrincipals
            foreach ($l in @($oai.Lines)) { Write-SIInstallConsole -Ctx $ctx -Text $l -Color $(if ($l -match 'support step|NOT CHECKED') { 'Yellow' } else { 'Gray' }) }
            if ($oai.ResourceId) { $ctx.Facts['openAiResourceId'] = [string]$oai.ResourceId }
            $oaiSupport = @($oai.Support | Where-Object { $_ })
            if ($oai.State -eq 'not-checked' -and -not $oaiSupport.Count) { $oaiSupport += @($oai.Lines | Where-Object { $_ -match 'NOT CHECKED' }) }
        }
        $reg.Fqdn = $fqdn
        $regResult2 = Invoke-SIInstallScript -Ctx $ctx -RelativePath 'pro-management/deploy/New-SIManagementAppRegistration.ps1' -Arguments $reg
        Assert-SIInstallScriptOk -Ctx $ctx -What 'The web app''s sign-in address' -Result $regResult2
        $ctx.Facts['portalUrl'] = 'https://{0}/' -f $fqdn
        # what the registration says about itself (its last result object): the organisation-wide consent, the credential
        $regInfo = @(@($regResult2.Objects) + @($regResult.Objects) | Where-Object { $_ -and $_.PSObject.Properties['SignInConsent'] }) | Select-Object -First 1
        $consentFailed = [string](Get-SIInstallProp $regInfo 'SignInConsent') -eq 'failed'
        $notes = New-Object System.Collections.Generic.List[string]
        if ($reg.Contains('WebIdentityPrincipalId')) {
            # not fatal: without it the mail page hands over setup\Set-SIMail.ps1, and sign-in is never put at risk.
            # -ExpectCredential: the registration just made (or found) the credential -- a list that does not show it yet
            # is read again, instead of leaving the Set up mail button off without a word
            $credArgs = [ordered]@{ TenantId = [string]$v['tenantId']; SubscriptionId = [string]$v['subscriptionId']; ResourceGroup = $n.ResourceGroup; SignInClientId = $appId; Apply = $true
                # CR5 step 2 (#655): the web app and its identity by the install's names table (its defaults are today's names)
                AppName = (Get-SISetupComponentName -Names $n -Key WebApp); IdentityName = (Get-SISetupComponentName -Names $n -Key WebIdentity) }
            if ([bool](Get-SIInstallProp $regInfo 'WebFederatedCredential')) { $credArgs.ExpectCredential = $true }
            $cred = Invoke-SIInstallScript -Ctx $ctx -RelativePath 'pro-management/deploy/Set-SIManagementSignInCredential.ps1' -Arguments $credArgs
            $credInfo = @($cred.Objects | Where-Object { $_ -and $_.PSObject.Properties['ClickFlow'] }) | Select-Object -Last 1
            if ($cred.ExitCode -or $cred.Error -or ($credInfo -and -not [bool]$credInfo.ClickFlow)) {
                Write-SIInstallConsole -Ctx $ctx -Text 'The Set up mail button could not be turned on now (the mail page hands over setup\Set-SIMail.ps1 instead).' -Color Yellow
                $notes.Add('The Set up mail button is off (the mail page hands over setup\Set-SIMail.ps1 instead).')
            }
        }
        # PEOPLE-SEARCH-1 (3.1.82): a NEW install grants the web identity NO Microsoft Graph permission and switches no Graph lookup
        # on -- names, the people picker, group membership and the sign-in app's role holders come from SecurityInsight's own
        # tables, filled by the engine.
        # SECURE-WEB-1 (3.1.82): Microsoft's built-in sign-in in front of the web app from the start (no opt-out); the updater
        # applies it again on every update. A refusal is a warning at the end of this step, never a stop.
        $bia = Invoke-SIInstallBuiltInAuth -Ctx $ctx -SubscriptionId ([string]$v['subscriptionId']) -ResourceGroup $n.ResourceGroup `
                   -AppName (Get-SISetupComponentName -Names $n -Key WebApp) -IdentityName (Get-SISetupComponentName -Names $n -Key WebIdentity)
        foreach ($l in @($bia.Lines)) { if ("$l".Trim()) { Write-SIInstallConsole -Ctx $ctx -Text ('      ' + "$l") -Color $(if ($bia.Ok) { 'Gray' } else { 'Yellow' }) } }
        $biaSupport = @(@($bia.Support) | Where-Object { "$_".Trim() })
        if (-not $bia.Ok) { $notes.Add('Microsoft''s sign-in is not in front of the web app yet -- the updater applies it on its next run.') }
        Update-SIInstallConfigFile -Ctx $ctx -BlockOnly
        # the web app's one right on its job request queue: a named failure of this step when it cannot be given (a new right = one sentence)
        $queueNote = Invoke-SIInstallWebQueueRight -Ctx $ctx -PrincipalId $webPrincipal -IdentityName (Get-SISetupComponentName -Names $n -Key WebIdentity)
        if ($queueNote) { $notes.Add($queueNote) }
        $msg = 'The web app runs at https://{0}/ ({1}, Entra sign-in).' -f $fqdn, $(if ([bool]$v['privateNetwork']) { 'from your network only' } else { $dep.Ingress.ToLowerInvariant() })
        if ($dep.Ingress -eq 'External' -and -not [bool]$v['privateNetwork']) { $msg += ' Add a Conditional Access policy for it.' }
        if ($notes.Count) { $msg += ' ' + ($notes.ToArray() -join ' ') }
        if ($consentFailed) {
            # a tenant that does not let users consent stops the first sign-in at "Approval required": said as a WARNING
            # (a resume runs the step again and tries the consent again), with what an administrator does
            return (New-SIInstallResult -State 'warning' -Message ($msg + (' The web app''s sign-in permissions could NOT be consented to for the organisation ({0}): if your tenant does not let users consent, the first sign-in says "Approval required".' -f [string](Get-SIInstallProp $regInfo 'SignInConsentError'))) `
                -Action ([ordered]@{ text = ('An administrator grants it once -- Entra admin center > Enterprise applications > {0} > Permissions > Grant admin consent. Or, after the support app has the permission to consent, run the install command again:' -f $n.WebAppDisplayName); command = $ctx.ResumeCommand }))
        }
        if ($keyRingTasks.Count) {
            return (New-SIInstallResult -State 'warning' -Message ($msg + ' The web app''s sign-in keys are not protected with its Key Vault key yet: you may not give the web app its role on the key.') `
                -Action ([ordered]@{ text = ($keyRingTasks -join "`n"); command = $ctx.ResumeCommand }))
        }
        if (@($biaSupport).Count) {
            # SECURE-WEB-1: what Microsoft's sign-in still needs that the installer may not do here (a Support-app step)
            return (New-SIInstallResult -State 'warning' -Message ($msg + ' Microsoft''s sign-in could not be put in front of the web app yet: the steps below are needed (your support partner can do them); the updater then applies it.') `
                -Action ([ordered]@{ text = (@($biaSupport) -join "`n"); command = $ctx.ResumeCommand }))
        }
        if (@($oaiSupport).Count) {
            # #1257: AI answers once this role is given (a legacy key, when one is set, is used meanwhile); the updater checks on every update
            return (New-SIInstallResult -State 'warning' -Message ($msg + ' The AI features may not sign in to your Azure OpenAI resource with their own identity yet: give them the role below on the resource (your support partner can do it for you).') `
                -Action ([ordered]@{ text = (@($oaiSupport) -join "`n"); command = $ctx.ResumeCommand }))
        }
        New-SIInstallResult -Message $msg
    }

    $t['updater-job'] = {
        param($ctx)
        # The updater takes its releases from Invardia through the update client (Pro), or -- the Community edition (#750 (b))
        # -- from the signed Community channel, in the cloud as Pro. A package without either installs no updater -- said,
        # never a failed step; the next run of the install command installs it once the package carries a client.
        $src = Get-SIInstallUpdateSource -SIRoot $ctx.SIRoot -Edition ([string]$ctx.Edition)
        if (-not $src) {
            return (New-SIInstallResult -State 'skipped' -Message 'This package does not carry an update client, so no updater job was installed. Update with the install command of a newer release.')
        }
        # #417: a Pro install UPDATES ITSELF through Invardia -- the updater job (caj-si-updater) on the install's ring, signed
        # in as its own managed identity, with the Pro database it applies each release's schema to. After the licence (the
        # vault holds SI-License), the install key (stored from the bundle, or claimed with the licence) and the ring
        # (pro-settings). A bundle key that is not in the vault yet is stored now; until it is, NO updater is installed --
        # its first run would claim a second key, and a bundle key is never replaced by a claim.
        $v = $ctx.Values; $n = $ctx.Names
        if ($src -eq 'invardia' -and $ctx.InstallKey -and -not [bool]$ctx.Facts['installKeyStored']) {
            if (-not (Save-SIInstallBundleKey -Ctx $ctx)) {
                throw (New-SIInstallFailure -Message ('The Invardia install key from your installation page is not in Key Vault {0} yet, so the updater was not installed (it would claim another key).' -f $n.KeyVault) `
                    -ActionText 'Wait a minute for your Key Vault access to take effect, then run the install command again: it continues from this step.' -Command $ctx.ResumeCommand)
            }
        }
        $null = Read-SIInstallRecordedRing -Ctx $ctx   # INSTALL-1 point 4: a re-run keeps the ring on record (read once per run)
        $ring = Get-SIInstallUpdateRing -Ctx $ctx
        # $null = the ring on record could not be read: the job gets NO ring (-UpdateRing -1) and its updater follows the ring on record
        $ringArg = $(if ($null -ne $ring) { [int]$ring } else { -1 })
        $ringText = $(if ($null -ne $ring) { [string]$ring } else { 'on record (not changed)' })
        # framework PRO-COMMUNITY-SAME: a Community install that said yes to "Connect this install to Invardia" gets its own install
        # key now (the same claim as Pro, without a licence) -- BEFORE the updater, which then uses it; no yes = no call at all
        $connectText = ''
        if ([string]$ctx.Edition -ne 'pro' -and (Test-SIInstallConnectToInvardia -Ctx $ctx)) { try { $connectText = ' ' + [string](Invoke-SIInstallInvardiaKey -Ctx $ctx).Message } catch { $connectText = '' } }
        # rings 0-3 for both editions (framework PRO-COMMUNITY-SAME): the ring answered is the ring used
        $ringNote = ''
        $job = Get-SISetupComponentName -Names $n -Key UpdaterJob
        $a = [ordered]@{
            SubscriptionId = [string]$v['subscriptionId']; ResourceGroupName = $n.ResourceGroup; AcrName = $n.Acr; EnvName = $n.ContainerEnv
            KeyVaultName = $n.KeyVault; TenantId = [string]$v['tenantId']; Source = $src; UpdateRing = $ringArg
            ProSqlServer = (Get-SIInstallSqlFqdn -Ctx $ctx); ProSqlDatabase = $script:SIInstallProDatabase; JobName = $job
            UseManagedIdentity = $true; GrantSpnRoles = $true; GrantSql = $true; Apply = $true
            # CR5 step 1 (#655): the names the job records for the install (SI_UPDATER_WEB_APP / _MCP_APP / _JOB_NAME)
            IdentityName = (Get-SISetupComponentName -Names $n -Key UpdaterIdentity); WebAppName = (Get-SISetupComponentName -Names $n -Key WebApp)
            McpAppName = (Get-SISetupComponentName -Names $n -Key McpApp)
            # the nightly update at 23:00 in the local time of the install's Azure region, from the start (owner 2026-10-15)
            Region = [string]$v['location']
        }
        # 3.1.115: a second identity left on the jobs by an earlier run is taken off BEFORE the updater step reads whose job is whose
        foreach ($l in @(Repair-SIInstallSecondIdentity -Ctx $ctx)) { if ($l) { Write-SIInstallConsole -Ctx $ctx -Text ('   ' + $l) -Color Yellow } }
        # -GrantSql opens the Pro database as the person installing: the install's sign-in, never this host's identity
        $r = Use-SIInstallUserSqlToken -Ctx $ctx -Action { Invoke-SIInstallScript -Ctx $ctx -RelativePath 'setup/Install-SIUpdaterJob.ps1' -Arguments $a }
        if ($r.Error -or $r.ExitCode -ne 0) {
            $why = if ($r.Error) { $r.Error } else { 'exit code {0}' -f $r.ExitCode }
            throw (New-SIInstallFailure -Message ('The updater job was not installed: {0}' -f $why) `
                -ActionText 'Fix the cause, then run the install command again: it continues from this step (the updater setup is safe to repeat).' -Command $ctx.ResumeCommand -Detail @{ log = (Get-SIInstallTail $r.Text) })
        }
        # ... and once more after it: the updater job's own second identity (its registry entry names the right one only now)
        foreach ($l in @(Repair-SIInstallSecondIdentity -Ctx $ctx)) { if ($l) { Write-SIInstallConsole -Ctx $ctx -Text ('   ' + $l) -Color Yellow } }
        $ctx.Facts['updaterStarted'] = ''   # the updater was set up now: the check at the end judges a NEW run, never one from before
        $ctx.Facts['updaterJob'] = $job; if ($null -ne $ring) { $ctx.Facts['updateRing'] = $ring }
        # recorded in the install's own block, so Update-SecurityInsight / Invoke-SIContainerUpdate leave the containers to the job
        Update-SIInstallConfigFile -Ctx $ctx -BlockOnly
        $key = if ([bool]$ctx.Facts['installKeyStored']) { 'the install key from your installation page' }
               elseif ([string]$ctx.Facts['installKeyClaim'] -in 'claimed', 'present') { 'the install key claimed with your licence' }
               else { 'an install key it claims on its first run' }
        $nz = Get-SINightlyNewInstallSchedule -Region ([string]$v['location'])
        $done = if ($src -eq 'community') {
            ('{0} keeps SecurityInsight up to date from Invardia''s signed release of update ring {1} (the same updater as every install), daily at {2}, as its own managed identity (no licence).' -f $job, $ringText, (Get-SINightlyScheduleText -Zone $nz.Zone -Known $nz.Known -At $nz.UpdaterAt)) + $ringNote + (Get-SIInstallUpdateRingNote -Ctx $ctx)
        } else {
            ('{0} keeps SecurityInsight up to date from Invardia on update ring {1}, daily at {3}, as its own managed identity, with {2}.' -f $job, $ringText, $key, (Get-SINightlyScheduleText -Zone $nz.Zone -Known $nz.Known -At $nz.UpdaterAt)) + (Get-SIInstallUpdateRingNote -Ctx $ctx)
        }        $done += $connectText
        $extra = @(Get-SIInstallExtraIdentityText -Ctx $ctx); if ($extra.Count) { $done += ' ' + ($extra -join ' ') }

        # The database server's administration goes back to the admin group at the END OF THE RUN (Complete-SIInstallSqlAdmin,
        # called by the install next to where it closes its database firewall rule) -- not here: a resume that runs
        # another database step and skips this one would leave the application as the administrator.
        New-SIInstallResult -Message $done
    }

    # framework SEC-08: the database setup job (its identity in the SQL admin group, read back; one run; its result)
    $t['db-job'] = {
        param($ctx)
        Invoke-SIInstallDbJob -Ctx $ctx
    }
    $t
}
