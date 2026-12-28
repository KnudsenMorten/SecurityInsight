#Requires -Version 5.1
<#
    SecurityInsight (setup + updater) -- THE ENGINE IDENTITY'S JOB RIGHT, PER JOB (#1672; owner decision 3ef43d9b 2026-12-11: "A)
    Narrow it to the engine's own jobs"; framework RIGHTS-1). The engine identity gets "Container Apps Jobs Contributor" as ONE
    role assignment PER ENGINE-OWN JOB (engine\_shared\SI-EngineJobScope.ps1: a caj-si-* job that runs as the engine identity
    only) -- never on caj-si-updater, caj-si-support-query or any job that runs as another identity:
      * the assignment's NAME is stable (a GUID from scope, principal and role): a second run PUTs the same one, never a second;
      * every assignment is READ BACK (by its name; an equal assignment Azure already holds under another name counts);
      * the result is recorded in cfg.UpdaterWakeState 'EngineJobGrants' (when a database seam is given; written by the
        updater only -- the engine is DENIED every write there, B-M3; until 3.1.91 it was cfg.InstallState 'EngineJobGrants',
        which the engine could write);
      * framework RIGHTS-1 7b (Invardia agreed 2026-12-18): the UPDATER removes the old resource-group-wide assignment itself
        (Invoke-SIEngineJobRgRightRemove, -RemoveRgRight) -- only when every per-job assignment reads back again, the queue
        starts of the jobs of another identity are ready AND (owner 2026-12-18) Invardia's shared image-update job has run green
        at the install at least once (Get-SIEngineJobImageGreen); otherwise it is kept and nothing more changes (si-upd-0821 when a
        per-job right did not read back). Its outcome is in the record ('EngineJobGrants'.rgRight). Setup never removes it.
        That right never holds the image-update job itself: it only warns there (SI-ImageUpdateJob.ps1, si-upd-0821).
      * the engine identity is the one the queue start PINNED (cfg.UpdaterWakeState 'UpdaterWakeRights'.engine, B-M3) -- caj-si-flow's
        live identity only before the first pin; a caj-si-flow that runs as another identity gets nothing and is said.
    Run by Bootstrap-ContainerAppJob.ps1 (after its jobs are made), setup\Grant-SIIdentity.ps1 (its plan rows) and the updater on
    every run (container\updater\Start-SIUpdater.ps1: a job made by the update -- a missing job, a Risk Analysis worker, a queue
    worker -- gets its assignment then). The updater already holds Role Based Access Control Administrator on the install's
    resource group (updater.azure.RoleAssignmentWrite): no new right. NEVER throws. PS 5.1 and 7.
#>

if (-not (Get-Command -Name Get-SIEngineJobScope -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'engine', '_shared', 'SI-EngineJobScope.ps1')) }

$script:SIEngineJobGrants = [ordered]@{
    Role     = '4e3d2b60-56ae-4dc6-a233-09c8e5a82e68'   # Container Apps Jobs Contributor
    RoleName = 'Container Apps Jobs Contributor'
    AuthApi  = '2022-04-01'
    JobsApi  = '2025-01-01'
    Row      = 'EngineJobGrants'
    OwnJob   = 'caj-si-flow'                            # every container install has it; it runs as the engine identity
    # the queues the engine starts the jobs of another identity through (setup\_shared\SI-UpdaterWakeSetup.ps1 Queues): all of
    # them ready (cfg.UpdaterWakeState 'UpdaterWakeRights'.ready) before the resource-group right goes (Invoke-SIEngineJobRgRightRemove)
    WakeQueues = @('si-wake-updater', 'si-wake-image-check', 'si-wake-dbinit', 'si-wake-index-build', 'si-wake-asset-tagging')
    RgRightCode = 'si-upd-0821'                         # the resource-group right kept because a per-job right did not read back
    # owner 2026-12-18: the resource-group right goes only after Invardia's shared image-update job has run green at the install
    # (Get-SIEngineJobImageGreen): its own recorded result (the tool's tag) is one of these
    ImageJob       = 'caj-si-image-update'
    ImageResultTag = 'invardia-iu-result'
    ImageGreen     = @('applied', 'nothing-new', 'nothing-to-move')
    # built-in roles that let their holder change Container Apps jobs (Get-SIEngineJobRgRightState; any other role: its definition is read)
    JobRoles = [ordered]@{ '4e3d2b60-56ae-4dc6-a233-09c8e5a82e68' = 'Container Apps Jobs Contributor'; 'b24988ac-6180-42a0-ab88-20f7382dd24c' = 'Contributor'; '8e3af657-a8ff-443c-a75c-2fe8c4bcb635' = 'Owner' }
    # built-in roles that do not, by their id (no definition is read for them): Reader, the storage data roles the engine holds, and
    # (the last two) Monitoring Contributor and Monitoring Metrics Publisher, which the engine holds on the resource group
    NoJobRoles = @('acdd72a7-3385-48ef-bd42-f606fba81ae7', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe', '0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3', '974c5e8b-45b9-4653-ba55-5f855dd0fb88', '19e7f393-937e-4f77-808e-94535e297925',
                   '749f88d5-cbae-40b8-bcfc-e573ddc772fa', '3913510d-42f4-4e42-8a64-420c390055eb')
}

function Get-SIEngineJobGrantsContract { $script:SIEngineJobGrants }

function Get-SIEngineJobGrantName {
    <# PURE. The stable role assignment name (a GUID) of the engine's job right on one job: (scope, principal, role). #>
    param([Parameter(Mandatory)][string]$Scope, [Parameter(Mandatory)][string]$PrincipalId, [string]$RoleId = $script:SIEngineJobGrants.Role)
    $md5 = [System.Security.Cryptography.MD5]::Create()
    try { $b = $md5.ComputeHash([Text.Encoding]::UTF8.GetBytes(('si-engine-job|{0}|{1}|{2}' -f $Scope.TrimEnd('/').ToLowerInvariant(), $PrincipalId.Trim().ToLowerInvariant(), $RoleId.ToLowerInvariant()))) } finally { $md5.Dispose() }
    ([guid]::new([byte[]]$b)).ToString()
}

function Get-SIEngineJobGrantPlan {
    <#
        PURE. The per-job grant rows for -Jobs (ARM shape) and the engine principal -PrincipalId: one row per ENGINE-OWN job --
        @{ Kind = 'AzureRole'; Role; RoleId; Scope (the job's id); AssignmentName (stable); ReadBack = $true; Job; Why } -- in the
        shape of the setup grant plans (setup\Grant-SIIdentity.ps1). Every other caj-si-* job is named in Skipped (@{ Job; Why }).
    #>
    param([AllowEmptyCollection()][object[]]$Jobs = @(), [Parameter(Mandatory)][string]$PrincipalId)
    $c = $script:SIEngineJobGrants
    $own = @(Get-SIEngineOwnJobs -Jobs $Jobs -PrincipalId $PrincipalId)
    $ownNames = @($own | ForEach-Object { "$(Get-SIEngineJobField $_ 'name')" })
    $rows = @(foreach ($j in $own) {
        $id = "$(Get-SIEngineJobField $j 'id')".Trim().TrimEnd('/')
        if (-not $id) { continue }
        [pscustomobject]@{ Kind = 'AzureRole'; Role = $c.RoleName; RoleId = $c.Role; Scope = $id; AssignmentName = (Get-SIEngineJobGrantName -Scope $id -PrincipalId $PrincipalId)
                           ReadBack = $true; Job = "$(Get-SIEngineJobField $j 'name')"
                           Why = ('the engine starts, follows and re-limits its own job {0} (per job, #1672)' -f "$(Get-SIEngineJobField $j 'name')") }
    })
    $skipped = @(@($Jobs) | Where-Object { "$(Get-SIEngineJobField $_ 'name')" -like 'caj-si-*' -and $ownNames -notcontains "$(Get-SIEngineJobField $_ 'name')" } | ForEach-Object {
        $n = "$(Get-SIEngineJobField $_ 'name')"
        [pscustomobject]@{ Job = $n; Why = $(if ((Get-SIEngineJobScopeContract).Never -contains $n) { 'runs as another identity by design' } else { 'does not run as the engine identity only' }) } })
    [pscustomobject]@{ Rows = $rows; Skipped = $skipped }
}

function Get-SIEngineJobGrantsRowSql {
    <# PURE. B-M3: -Read: the record's value ('' none, or not written by the updater); else the ONE write of
       cfg.UpdaterWakeState 'EngineJobGrants' (@Value) -- the table the engine is DENIED every write to. #>
    param([switch]$Read)
    $n = $script:SIEngineJobGrants.Row
    if ($Read) { return "SELECT CASE WHEN OBJECT_ID(N'cfg.UpdaterWakeState') IS NULL THEN N'' ELSE ISNULL((SELECT Value FROM cfg.UpdaterWakeState WHERE Name = N'$n' AND UpdatedBy = N'caj-si-updater'), N'') END AS Value;" }
    @"
IF OBJECT_ID(N'cfg.UpdaterWakeState') IS NOT NULL
BEGIN
    IF EXISTS (SELECT 1 FROM cfg.UpdaterWakeState WHERE Name = N'$n')
        UPDATE cfg.UpdaterWakeState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'caj-si-updater' WHERE Name = N'$n' AND (Value <> @Value OR UpdatedBy <> N'caj-si-updater');
    ELSE INSERT cfg.UpdaterWakeState (Name, Value, UpdatedBy) VALUES (N'$n', @Value, N'caj-si-updater');
END
"@
}

function Get-SIEngineJobPinnedSql {
    <# PURE. B-M3: the engine identity the queue start pinned (cfg.UpdaterWakeState 'UpdaterWakeRights', the updater's own row). #>
    "SELECT CASE WHEN OBJECT_ID(N'cfg.UpdaterWakeState') IS NULL THEN N'' ELSE ISNULL((SELECT Value FROM cfg.UpdaterWakeState WHERE Name = N'UpdaterWakeRights' AND UpdatedBy = N'caj-si-updater'), N'') END AS Value;"
}

function Test-SIEngineJobGrantMatches {
    <# PURE. Is -Assignment (ARM shape) exactly the engine's job right: the role, the principal and the scope? #>
    param($Assignment, [Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)][string]$Scope)
    $p = Get-SIEngineJobField $Assignment 'properties'
    if (-not $p) { return $false }
    ("$(Get-SIEngineJobField $p 'roleDefinitionId')").ToLowerInvariant().EndsWith('/' + $script:SIEngineJobGrants.Role) -and
    ("$(Get-SIEngineJobField $p 'principalId')").Trim() -ieq $PrincipalId.Trim() -and
    ("$(Get-SIEngineJobField $p 'scope')").TrimEnd('/') -ieq $Scope.TrimEnd('/')
}

function Read-SIEngineJobRowValue {
    <# The one Value of reader statement -Query through -Sql ('' = no row). THROWS when the read fails. #>
    param([Parameter(Mandatory)][scriptblock]$Sql, [Parameter(Mandatory)][string]$Query)
    [string](@(& $Sql $Query @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { $_['Value'] } elseif ($_ -and $_.PSObject.Properties['Value']) { $_.Value } })[0])
}

function Get-SIEngineJobArmList {
    <# Every item of ARM list -Path through -Arm, every page (nextLink). THROWS when a page cannot be read or the list does not
       end within -MaxPages: a part of a list is never taken for the list. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$Path, [int]$MaxPages = 20)
    $out = [System.Collections.Generic.List[object]]::new(); $next = $Path; $pages = 0
    while ($next) {
        if ($pages -ge $MaxPages) { throw ('the list did not end within {0} pages' -f $MaxPages) }
        $pages++
        $pg = & $Arm 'GET' $next $null
        if ($null -eq $pg) { throw 'no answer' }
        foreach ($x in @(Get-SIEngineJobField $pg 'value')) { if ($x) { $out.Add($x) } }
        $next = "$(Get-SIEngineJobField $pg 'nextLink')".Trim()
        if ($next -match '^https://management\.azure\.com(/.*)$') { $next = $Matches[1] } elseif ($next -and $next -notlike '/*') { throw 'the next page is not at Azure Resource Manager' }
    }
    $out.ToArray()
}

function Get-SIEngineJobScopeKind {
    <# PURE. Where an assignment at -Scope sits for the resource group -RgId: 'group' (the resource group itself), 'above' (its
       subscription, a management group, the root) or 'below' (one resource, or another place). #>
    param([AllowEmptyString()][string]$Scope, [Parameter(Mandatory)][string]$RgId)
    $s = "$Scope".Trim().TrimEnd('/'); $rg = $RgId.TrimEnd('/')
    if ($s -ieq $rg) { return 'group' }
    if ($s -eq '' -or $s -like '/providers/Microsoft.Management/managementGroups/*' -or $rg.StartsWith($s + '/', [StringComparison]::OrdinalIgnoreCase)) { return 'above' }
    'below'
}

function Test-SIEngineJobRoleChangesJobs {
    <# PURE. Do role definition permissions -Permissions (ARM: actions / notActions) let their holder write, delete, start or
       stop a Container Apps job? #>
    param([AllowEmptyCollection()][object[]]$Permissions = @())
    $hit = { param($list, $act) @(@($list) | Where-Object { $_ -and $act -like [string]$_ }).Count -gt 0 }
    foreach ($p in @($Permissions)) {
        foreach ($act in 'Microsoft.App/jobs/write', 'Microsoft.App/jobs/delete', 'Microsoft.App/jobs/start/action', 'Microsoft.App/jobs/stop/action') {
            if ((& $hit (Get-SIEngineJobField $p 'actions') $act) -and -not (& $hit (Get-SIEngineJobField $p 'notActions') $act)) { return $true }
        }
    }
    $false
}

function Get-SIEngineJobRgRightState {
    <#
        THE READ-BACK: is the engine's resource-group-wide job right GONE at this install? READ ONLY, live from Azure (never from
        a record). Returns @{ Gone = 'yes' | 'no' | 'unknown'; Why; PrincipalIds; Assignments (the ids that still give it) }.
          yes      every role assignment of the engine identity that reaches the resource group was read, and none of them, at
                   the resource group or above it, lets it write, start, stop or delete a Container Apps job (so also at an
                   install that never had the right);
          no       at least one does: "Container Apps Jobs Contributor", Contributor, Owner or any other role with such an action;
          unknown  something could not be read (the engine identity, the assignments, a role's definition) -- never guessed.
        A caller that needs the right gone goes on ONLY with 'yes'.
        The engine identity: caj-si-flow's own identity AND the one the queue start pinned (with -Sql) AND -PrincipalId: each one
        known is checked. An assignment given to a GROUP the engine is a member of is not seen here (no directory read).
        -Arm { param([string]$Method, [string]$Path, $Body) } -> the parsed answer ($null for a GET that is 404; paths carry
        their api-version; throws otherwise). -Sql { param($Query, $Params, $Mode) } (optional). NEVER throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [string]$PrincipalId = '', [scriptblock]$Sql)
    $c = $script:SIEngineJobGrants
    $guid = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
    $ids = [System.Collections.Generic.List[string]]::new()
    $add = { param($x) $y = "$x".Trim().ToLowerInvariant(); if ($y -and -not $ids.Contains($y)) { $ids.Add($y) } }
    $short = { param($e) (("$($e.Exception.Message)") -split "`n")[0] }
    $fin = { param($g, $w, $a = @()) [pscustomobject]@{ Gone = $g; Why = $w; PrincipalIds = $ids.ToArray(); Assignments = @($a) } }
    try {
        $rg = '/subscriptions/{0}/resourceGroups/{1}' -f $SubscriptionId, $ResourceGroup
        & $add $PrincipalId
        $flow = $null
        try { $flow = & $Arm 'GET' ('{0}/providers/Microsoft.App/jobs/{1}?api-version={2}' -f $rg, $c.OwnJob, $c.JobsApi) $null }
        catch { return (& $fin 'unknown' ('{0} could not be read ({1})' -f $c.OwnJob, (& $short $_))) }
        if ($flow) {
            $live = @(Get-SIJobIdentityPrincipals -Job $flow)
            if (-not $live.Count) { return (& $fin 'unknown' ('the identity of {0} could not be read' -f $c.OwnJob)) }
            foreach ($p in $live) { & $add $p }
        }
        if ($Sql) {
            try { $pv = Read-SIEngineJobRowValue -Sql $Sql -Query (Get-SIEngineJobPinnedSql); if ($pv) { $po = $pv | ConvertFrom-Json -ErrorAction Stop; if ($po.PSObject.Properties['engine'] -and "$($po.engine)" -match $guid) { & $add $po.engine } } }
            catch { return (& $fin 'unknown' ('the recorded engine identity could not be read ({0})' -f (& $short $_))) }
        }
        if (-not $ids.Count) { return (& $fin 'unknown' 'the engine identity is not known at this install') }
        $still = [System.Collections.Generic.List[string]]::new(); $names = [System.Collections.Generic.List[string]]::new(); $defs = @{}
        $unread = ''
        foreach ($p in $ids.ToArray()) {
            $all = @()
            try { $all = @(Get-SIEngineJobArmList -Arm $Arm -Path ('{0}/providers/Microsoft.Authorization/roleAssignments?api-version={1}&$filter={2}' -f $rg, $c.AuthApi, [uri]::EscapeDataString("principalId eq '$p'"))) }
            catch { $unread = ('the engine''s role assignments could not be read ({0})' -f (& $short $_)); continue }
            foreach ($a in $all) {
                $pr = Get-SIEngineJobField $a 'properties'
                if ("$(Get-SIEngineJobField $pr 'principalId')".Trim() -ine $p) { continue }
                if ((Get-SIEngineJobScopeKind -Scope "$(Get-SIEngineJobField $pr 'scope')" -RgId $rg) -eq 'below') { continue }
                $role = (("$(Get-SIEngineJobField $pr 'roleDefinitionId')") -split '/')[-1].ToLowerInvariant()
                if (@($c.NoJobRoles) -contains $role) { continue }
                if (-not $c.JobRoles.Contains($role)) {
                    if (-not $defs.ContainsKey($role)) {
                        $perm = $null
                        try { $d = & $Arm 'GET' ('{0}/providers/Microsoft.Authorization/roleDefinitions/{1}?api-version={2}' -f $rg, $role, $c.AuthApi) $null; $perm = Get-SIEngineJobField (Get-SIEngineJobField $d 'properties') 'permissions' } catch { $perm = $null }
                        $defs[$role] = if (-not @($perm | Where-Object { $_ }).Count) { 'unknown' } elseif (Test-SIEngineJobRoleChangesJobs -Permissions @($perm)) { 'yes' } else { 'no' }
                    }
                    if ($defs[$role] -eq 'no') { continue }
                    if ($defs[$role] -eq 'unknown') { $unread = ('what the role {0} of the engine allows could not be read' -f $role); continue }
                }
                $still.Add("$(Get-SIEngineJobField $a 'id')")
                $names.Add(('"{0}" at {1}' -f $(if ($c.JobRoles.Contains($role)) { $c.JobRoles[$role] } else { $role }), "$(Get-SIEngineJobField $pr 'scope')"))
            }
        }
        if ($still.Count) { return (& $fin 'no' ('the engine identity still holds {0}' -f ($names -join ', ')) $still.ToArray()) }
        if ($unread) { return (& $fin 'unknown' $unread) }
        & $fin 'yes' 'no role assignment of the engine identity at the resource group or above lets it change a Container Apps job'
    } catch { & $fin 'unknown' ('not read ({0})' -f (& $short $_)) }
}

function Get-SIEngineJobRgGrantDecision {
    <#
        MAY SETUP GIVE the engine "Container Apps Jobs Contributor" on the install's RESOURCE GROUP? Returns @{ Give; Why }:
          * -Restore (the named switch -RestoreEngineGroupJobRight of Bootstrap-ContainerAppJob.ps1 / setup\Grant-SIIdentity.ps1): yes,
            on purpose only;
          * otherwise NO -- at every install, a new one included (3.1.107, owner decision 3ef43d9b "A) Narrow it to the engine's own
            jobs"; until 3.1.106 a new install got it until the updater had proven its queues). A new install starts per job only:
            the per-job grants (Get-SIEngineJobGrantPlan / Invoke-SIEngineJobGrants, after the jobs are made) and the engine's
            Sender per wake queue (setup\Install-SIUpdaterJob.ps1 step 3c, Invoke-SIUpdaterWakeConverge) -- so it never carries
            si-upd-0821. Nothing is read (-Arm, -SubscriptionId and -ResourceGroup are kept for the callers). NEVER throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [switch]$Restore)
    $c = $script:SIEngineJobGrants
    if ($Restore) { return [pscustomobject]@{ Give = $true; Why = 'asked for with -RestoreEngineGroupJobRight' } }
    [pscustomobject]@{ Give = $false; Why = ('not given: the engine holds "{0}" per job on its own jobs only, also at a new install (owner decision 3ef43d9b); run setup with -RestoreEngineGroupJobRight to give it on purpose' -f $c.RoleName) }
}
function Get-SIEngineJobWakeReadyState {
    <# Are the queue starts of the jobs of ANOTHER identity on and ready at this install (the updater's own rows: cfg.UpdaterWakeState
       'UpdaterWakeQueue' names the storage account, and 'UpdaterWakeRights'.ready names every queue the engine starts through)?
       Then the engine needs no job right beyond its own jobs (.ops seclane-engine-job-rights section 2). @{ Ok; Why }. Never throws. #>
    param([scriptblock]$Sql)
    if (-not $Sql) { return [pscustomobject]@{ Ok = $false; Why = 'the install''s database is not reachable in this run, so the queue starts cannot be read' } }
    try {
        $row = { param($n) Read-SIEngineJobRowValue -Sql $Sql -Query ("SELECT CASE WHEN OBJECT_ID(N'cfg.UpdaterWakeState') IS NULL THEN N'' ELSE ISNULL((SELECT Value FROM cfg.UpdaterWakeState WHERE Name = N'$n' AND UpdatedBy = N'caj-si-updater'), N'') END AS Value;") }
        if (-not "$(& $row 'UpdaterWakeQueue')".Trim()) { return [pscustomobject]@{ Ok = $false; Why = 'the queue start of the jobs of another identity is not on yet' } }
        $rv = "$(& $row 'UpdaterWakeRights')".Trim()
        $ready = @(); if ($rv) { $o = $rv | ConvertFrom-Json -ErrorAction Stop; if ($o -and $o.PSObject.Properties['ready']) { $ready = @($o.ready | ForEach-Object { [string]$_ }) } }
        $want = @($script:SIEngineJobGrants.WakeQueues)
        $miss = @($want | Where-Object { $ready -cnotcontains $_ })
        if ($miss.Count) { return [pscustomobject]@{ Ok = $false; Why = ('the queue start is not proven ready for {0}' -f ($miss -join ', ')) } }
        [pscustomobject]@{ Ok = $true; Why = '' }
    } catch { [pscustomobject]@{ Ok = $false; Why = ('the queue starts could not be read ({0})' -f (("$($_.Exception.Message)") -split "`n")[0]) } }
}

function Test-SIEngineJobPipelineIdle {
    <# #1712 (b): does NO pipeline run go now (cfg.FlowRun)? The engine's resource-group right is never taken away under a running
       run: a step of it could lose a start half way. @{ Idle; Why }; not readable = not idle (kept, the next update looks again). Never throws. #>
    param([scriptblock]$Sql)
    try {
        if (-not $Sql) { throw 'the install''s database is not reachable in this run' }
        $n = "$(Read-SIEngineJobRowValue -Sql $Sql -Query "SELECT CASE WHEN OBJECT_ID(N'cfg.FlowRun') IS NULL THEN N'0' ELSE (SELECT CAST(COUNT(*) AS NVARCHAR(20)) FROM cfg.FlowRun WHERE State IN (N'Running', N'Starting')) END AS Value;")".Trim()
        if ($n -notmatch '^\d+$') { throw 'no answer' }
        if ([long]$n -gt 0) { return [pscustomobject]@{ Idle = $false; Why = 'a pipeline run is going now' } }
        [pscustomobject]@{ Idle = $true; Why = '' }
    } catch { [pscustomobject]@{ Idle = $false; Why = ('whether a pipeline run is going could not be read ({0})' -f (("$($_.Exception.Message)") -split "`n")[0]) } }
}

function Get-SIEngineJobImageGreen {
    <#
        Owner 2026-12-18 (relayed by Invardia: "it is blocking rollouts more than it protects"): has Invardia's shared image-update
        job (caj-si-image-update) run GREEN at least once at this install? Read from what the job itself records -- its tag
        invardia-iu-result, written by the tool at the end of each execution -- and kept: the first time it is seen green is
        carried in the updater's record (cfg.UpdaterWakeState 'EngineJobGrants'.rgRight.imageGreenUtc), so a later red run does not
        undo it. Green = exactly 'applied', 'nothing-new' or 'nothing-to-move'. Returns @{ Green; SinceUtc ('' = never); Why }.
        -Arm as Invoke-SIEngineJobGrants; -Sql optional; -NowText the time written when it is first seen. NEVER throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [scriptblock]$Sql, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [string]$NowText = ([datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)))
    $c = $script:SIEngineJobGrants
    $out = { param($g, $s, $w) [pscustomobject]@{ Green = [bool]$g; SinceUtc = "$s"; Why = $w } }
    # 1. the record: green once already
    if ($Sql) {
        try {
            $pv = Read-SIEngineJobRowValue -Sql $Sql -Query (Get-SIEngineJobGrantsRowSql -Read)
            if ($pv) {
                $po = $pv | ConvertFrom-Json -ErrorAction Stop
                if ($po.PSObject.Properties['rgRight'] -and $po.rgRight -and $po.rgRight.PSObject.Properties['imageGreenUtc']) {
                    $ps = $po.rgRight.imageGreenUtc
                    $t = if ($ps -is [datetime]) { $ps.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } elseif ("$ps" -match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$') { "$ps" } else { '' }
                    if ($t) { return (& $out $true $t ('{0} ran green at this install ({1})' -f $c.ImageJob, $t)) }
                }
            }
        } catch { }
    }
    # 2. the job's own recorded result, read live
    try {
        $j = & $Arm 'GET' ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs/{2}?api-version={3}' -f $SubscriptionId, $ResourceGroup, $c.ImageJob, $c.JobsApi) $null
        if (-not $j) { return (& $out $false '' ('{0} is not at this install' -f $c.ImageJob)) }
        $tags = Get-SIEngineJobField $j 'tags'
        $res = "$(Get-SIEngineJobField $tags $c.ImageResultTag)".Trim()
        if (@($c.ImageGreen) -ccontains $res) { return (& $out $true $NowText ('{0} ran green at this install (its result: {1})' -f $c.ImageJob, $res)) }
        & $out $false '' ('its last result is {0}' -f $(if ($res) { $res } else { 'not there yet' }))
    } catch { & $out $false '' ('{0} could not be read ({1})' -f $c.ImageJob, (("$($_.Exception.Message)") -split "`n")[0]) }
}

function Invoke-SIEngineJobRgRightRemove {
    <#
        Framework RIGHTS-1 point 7b (Invardia agreed 2026-12-18; owner decision 3ef43d9b "A) Narrow it to the engine's own jobs"):
        The ENGINE identity's "Container Apps Jobs Contributor" on the install's RESOURCE GROUP is narrowed to its own jobs. The
        updater (Role Based Access Control Administrator on the resource group: no new right) takes that ONE assignment off -- the
        same right stays held per engine-own job -- ONLY when ALL of these read back right now:
          1. the per-job step (-Grants, Invoke-SIEngineJobGrants -Apply) is 'done': every engine-own job has its assignment;
          2. each of those assignments, read again by name just before the removal, is there (role, principal, scope);
          3. the queue starts of the jobs of another identity are on and ready (Get-SIEngineJobWakeReadyState) -- else the
             engine's direct starts of those jobs, its way back, would fail;
          4. (owner 2026-12-18, relayed by Invardia: "it is blocking rollouts more than it protects") Invardia's shared
             image-update job has run GREEN at this install at least once (Get-SIEngineJobImageGreen: its own recorded result,
             kept in the record as rgRight.imageGreenUtc) -- never before. Not yet = kept, no code (nothing failed).
        The right never holds that job: it is made and runs while the right is still there (a warning, si-upd-0821).
        Anything not proven = the resource-group assignment is KEPT, nothing more is changed (never a half state). A per-job
        right that does not read back is a WARNING (si-upd-0821). Only an assignment of that role at EXACTLY the resource group
        is removed (never one above it, never another role); each removal is read back (gone). Idempotent: none there = 'absent'.
        Returns @{ State = removed | absent | kept | failed | not-applicable; Code ('' or si-upd-0821); Removed (ids); Why;
        Lines = @(@{ Level; Text }) }. -Arm as Invoke-SIEngineJobGrants (DELETE too). NEVER throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [scriptblock]$Sql, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          $Grants, [int]$Tries = 12, [int]$WaitSeconds = 10, [scriptblock]$Sleep, [string]$NowText = '')
    $c = $script:SIEngineJobGrants
    if (-not $Sleep) { $Sleep = { param($s) if ($s -gt 0) { Start-Sleep -Seconds $s } } }
    if (-not $NowText) { $NowText = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    $lines = New-Object System.Collections.Generic.List[object]
    $removed = New-Object System.Collections.Generic.List[string]
    $img = [pscustomobject]@{ Green = $false; SinceUtc = ''; Why = '' }
    # (Invardia 2026-12-18) the engine's job right at a scope ABOVE the resource group (its subscription, a management group): not the
    # updater's to remove (its right is the resource group's, and it gets no new one) -- NAMED with its scope on every outcome after
    # the read, as a warning (si-upd-0821), so Invardia removes it by hand; never removed here, never a failed update
    $aboveTxt = ''
    $out = { param($st, $why, $code = '') if ($aboveTxt) { $why = '{0}; {1}' -f $why, $aboveTxt; if (-not $code) { $code = $c.RgRightCode } }; $lines.Add([pscustomobject]@{ Level = $(if ($code -or $st -eq 'failed') { 'warn' } else { 'info' }); Text = ('engine job rights: {0}{1}' -f $why, $(if ($code) { " ($code)" } else { '' })) })
             [pscustomobject]@{ State = $st; Code = $code; Removed = $removed.ToArray(); Why = $why; ImageGreenUtc = "$($img.SinceUtc)"; Lines = $lines.ToArray() } }
    $kept = 'the "{0}" of the engine identity on the resource group is KEPT -- {1}; nothing else was changed, the next update checks again'
    try {
        $rg = '/subscriptions/{0}/resourceGroups/{1}' -f $SubscriptionId, $ResourceGroup
        if (-not $Grants -or "$($Grants.State)" -in 'none', 'off', '' -or -not "$($Grants.PrincipalId)".Trim()) { return (& $out 'not-applicable' 'no engine-own job here -- the resource-group right is not looked at') }
        # 4. (owner 2026-12-18) has the shared image-update job run green here? Read FIRST, so a green run is recorded whatever
        #    else holds the removal back; it is a condition only for the DELETE below
        $img = Get-SIEngineJobImageGreen -Arm $Arm -Sql $Sql -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -NowText $NowText
        $principal = "$($Grants.PrincipalId)".Trim()
        $rows = @($Grants.Jobs | Where-Object { $_ })
        if ("$($Grants.State)" -ne 'done' -or -not $rows.Count) {
            $bad = @($rows | Where-Object { "$($_.State)" -notin 'present', 'granted' } | ForEach-Object { $_.Job })
            return (& $out 'kept' ($kept -f $c.RoleName, ('the per-job right does not read back on {0}' -f $(if ($bad.Count) { $bad -join ', ' } else { 'every engine-own job' }))) $c.RgRightCode)
        }
        # 2. every per-job assignment read AGAIN, by name, right before anything is removed
        foreach ($r in $rows) {
            $a = $null
            try { $a = & $Arm 'GET' ('{0}/providers/Microsoft.Authorization/roleAssignments/{1}?api-version={2}' -f "$($r.Scope)".TrimEnd('/'), $r.Assignment, $c.AuthApi) $null } catch { $a = $null }
            if (-not $a -or -not (Test-SIEngineJobGrantMatches -Assignment $a -PrincipalId $principal -Scope "$($r.Scope)")) {
                return (& $out 'kept' ($kept -f $c.RoleName, ('the per-job right on {0} does not read back' -f $r.Job)) $c.RgRightCode)
            }
        }
        # the assignments of that role at EXACTLY the resource group
        $all = @()
        try { $all = @(Get-SIEngineJobArmList -Arm $Arm -Path ('{0}/providers/Microsoft.Authorization/roleAssignments?api-version={1}&$filter={2}' -f $rg, $c.AuthApi, [uri]::EscapeDataString("principalId eq '$principal'"))) }
        catch { return (& $out 'kept' ($kept -f $c.RoleName, ('the engine''s role assignments could not be read ({0})' -f (("$($_.Exception.Message)") -split "`n")[0]))) }
        # only an assignment AT a scope above the group, of a built-in role that changes jobs (never one on a single job, never Reader)
        $above = @(foreach ($x in $all) {
            $p = Get-SIEngineJobField $x 'properties'
            $rl = (("$(Get-SIEngineJobField $p 'roleDefinitionId')") -split '/')[-1].ToLowerInvariant()
            $sc = "$(Get-SIEngineJobField $p 'scope')".TrimEnd('/')
            if ("$(Get-SIEngineJobField $p 'principalId')".Trim() -ieq $principal -and $c.JobRoles.Contains($rl) -and (Get-SIEngineJobScopeKind -Scope $sc -RgId $rg) -eq 'above') {
                '"{0}" at {1}' -f $c.JobRoles[$rl], $(if ($sc) { $sc } else { '/' }) } })
        if ($above.Count) { $aboveTxt = ('the engine identity also holds {0} (above the resource group): the updater cannot remove it -- Invardia removes it by hand' -f ($above -join ', ')) }
        # #1712 (f): another built-in role AT the resource group that changes jobs too (Contributor, Owner): the updater takes away only
        # the one role SecurityInsight gave -- the other is NAMED the same way, so "per job only" is never said while it is there
        $other = @(foreach ($x in $all) {
            $p = Get-SIEngineJobField $x 'properties'
            $rl = (("$(Get-SIEngineJobField $p 'roleDefinitionId')") -split '/')[-1].ToLowerInvariant()
            if ("$(Get-SIEngineJobField $p 'principalId')".Trim() -ieq $principal -and $rl -ne $c.Role -and $c.JobRoles.Contains($rl) -and "$(Get-SIEngineJobField $p 'scope')".TrimEnd('/') -ieq $rg) { '"{0}"' -f $c.JobRoles[$rl] } })
        if ($other.Count) { $aboveTxt = @($aboveTxt, ('the engine identity also holds {0} on the resource group, which SecurityInsight did not give -- Invardia removes it by hand' -f ((@($other) | Select-Object -Unique) -join ', ')) | Where-Object { $_ }) -join '; ' }
        $rgOnes = @($all | Where-Object {
            $p = Get-SIEngineJobField $_ 'properties'
            "$(Get-SIEngineJobField $p 'principalId')".Trim() -ieq $principal -and "$(Get-SIEngineJobField $p 'scope')".TrimEnd('/') -ieq $rg -and
            "$(Get-SIEngineJobField $p 'roleDefinitionId')".ToLowerInvariant().EndsWith('/' + $c.Role) })
        if (-not $rgOnes.Count) { return (& $out 'absent' ('the engine identity holds no "{0}" on the resource group (per job only)' -f $c.RoleName)) }
        # 3.1.107 (owner decision 3ef43d9b "A) Narrow it to the engine's own jobs"; SI conformance): the declared scope is PER JOB
        # (si-identity-rights.json engine.azure.ContainerAppsJobsContributor: engine-jobs). The resource-group assignment READ here is
        # BROADER than that -- whatever holds its removal back below, it is a FINDING with its code (si-upd-0821), never said as fine
        # 3. the queue starts of the jobs of another identity
        $wk = Get-SIEngineJobWakeReadyState -Sql $Sql
        if (-not $wk.Ok) { return (& $out 'kept' ($kept -f $c.RoleName, $wk.Why) $c.RgRightCode) }
        # 4. only after Invardia's shared image-update job has run green at this install (never before)
        if (-not $img.Green) { return (& $out 'kept' ($kept -f $c.RoleName, ('{0} has not run green at this install yet ({1})' -f $c.ImageJob, $img.Why)) $c.RgRightCode) }
        # 5. never under a running pipeline (the next update looks again)
        $pi = Test-SIEngineJobPipelineIdle -Sql $Sql
        if (-not $pi.Idle) { return (& $out 'kept' ($kept -f $c.RoleName, $pi.Why) $c.RgRightCode) }
        foreach ($a in $rgOnes) {
            $id = "$(Get-SIEngineJobField $a 'id')".Trim()
            if ($id -notmatch '^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.Authorization/roleAssignments/[0-9a-fA-F-]{36}$') { return (& $out 'failed' ('the resource-group assignment has an id that is not one ({0}) -- nothing removed' -f $id) $c.RgRightCode) }
            try { $null = & $Arm 'DELETE' ('{0}?api-version={1}' -f $id, $c.AuthApi) $null }
            catch {
                $em = "$($_.Exception.Message)"
                # framework UPDATER-LEAST-PRIV-1: refused = the updater's role-assignment right allows no delete -- ONE line naming
                # the assignment (the caller logs a 'warn' line as WARNING); the outcome and its code are unchanged
                if ($em -notmatch '(?i)\b404\b|NotFound' -and $em -match '(?i)\b401\b') { return (& $out 'failed' ('cleanup pending -- the updater could not sign in to delete the role assignment "{0}" of {1} at {2} (401); the next update tries again.' -f $c.RoleName, $principal, $rg) $c.RgRightCode) }
                if ($em -notmatch '(?i)\b404\b|NotFound' -and $em -match '(?i)\b403\b|AuthorizationFailed|Forbidden') { return (& $out 'failed' ('cleanup pending -- the updater may not delete the role assignment "{0}" of {1} at {2}: its role-assignment right allows no delete. A later release moves this removal to the installer; until then it stays.' -f $c.RoleName, $principal, $rg) $c.RgRightCode) }
                if ($em -notmatch '(?i)\b404\b|NotFound') { return (& $out 'failed' ('the "{0}" of the engine identity on the resource group could not be removed ({1}) -- the per-job rights stay; the next update tries again' -f $c.RoleName, ($em -split "`n")[0]) $c.RgRightCode) }
            }
            # READ BACK: gone
            $gone = $false
            for ($i = 1; $i -le [Math]::Max(1, $Tries); $i++) {
                $b = 'x'; try { $b = & $Arm 'GET' ('{0}?api-version={1}' -f $id, $c.AuthApi) $null } catch { $b = 'x' }
                if ($null -eq $b) { $gone = $true; break }
                if ($i -lt $Tries) { & $Sleep $WaitSeconds }
            }
            if (-not $gone) { return (& $out 'failed' ('the "{0}" of the engine identity on the resource group was removed but still reads back -- the next update checks again' -f $c.RoleName) $c.RgRightCode) }
            $removed.Add($id)
        }
        & $out 'removed' ('removed "{0}" of the engine identity {1} on the resource group {2} (read back: gone) -- it keeps the same right per job on its {3} own job(s), each read back (framework RIGHTS-1 7b)' -f $c.RoleName, $principal, $ResourceGroup, $rows.Count)
    } catch { & $out 'failed' ('the resource-group right was not checked ({0}) -- kept; the next update tries again' -f (("$($_.Exception.Message)") -split "`n")[0]) $c.RgRightCode }
}

function Invoke-SIEngineJobGrants {
    <#
        THE STEP (see the header). -Arm { param([string]$Method, [string]$Path, $Body) } -> the parsed answer ($null for a 404 on
        a GET; paths carry their api-version). -Sql { param($Query, $Params, $Mode) } (optional): the record. -Apply: without it
        nothing is written (the plan, read only). Returns @{ State (done | partial | none | off); PrincipalId; Jobs = @(@{ Job;
        Assignment; State = present | granted | refused | no-read | planned }); Skipped; Record; Lines = @(@{ Level; Text }) }.
        NEVER throws; a refusal is a line and the next run tries again. The resource-group-wide assignment is touched ONLY with
        -RemoveRgRight (the updater, framework RIGHTS-1 7b): Invoke-SIEngineJobRgRightRemove after every per-job right read back;
        its outcome is RgRight (@{ State; Code; Removed; Why }) and goes into the record (rgRight).
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [scriptblock]$Sql, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [switch]$Apply, [int]$Tries = 12, [int]$WaitSeconds = 10, [scriptblock]$Sleep, [scriptblock]$Now, [switch]$RemoveRgRight)
    $c = $script:SIEngineJobGrants
    if (-not $Sleep) { $Sleep = { param($s) if ($s -gt 0) { Start-Sleep -Seconds $s } } }
    if (-not $Now) { $Now = { [datetime]::UtcNow } }
    # the rows live in a plain list (an @() over a generic list held in the ordered dictionary throws "Argument types do not match")
    $jobRows = New-Object System.Collections.Generic.List[object]
    $res = [ordered]@{ State = 'off'; PrincipalId = ''; Skipped = @(); Record = 'none'; RgRight = $null; Lines = (New-Object System.Collections.Generic.List[object]) }
    $say = { param($lv, $t) $res.Lines.Add([pscustomobject]@{ Level = $lv; Text = $t }) }
    $done = { [pscustomobject]@{ State = $res.State; PrincipalId = $res.PrincipalId; Jobs = $jobRows.ToArray(); Skipped = $res.Skipped; Record = $res.Record; RgRight = $res.RgRight; Lines = $res.Lines.ToArray() } }
    try {
        $rg = '/subscriptions/{0}/resourceGroups/{1}' -f $SubscriptionId, $ResourceGroup
        # ---- the jobs (every page) ----
        $jobs = New-Object System.Collections.Generic.List[object]
        $next = '{0}/providers/Microsoft.App/jobs?api-version={1}' -f $rg, $c.JobsApi; $pages = 0
        while ($next -and $pages -lt 20) {
            $pages++
            $page = $null
            try { $page = & $Arm 'GET' $next $null } catch { & $say 'warn' ('engine job rights: the jobs could not be read ({0}) -- nothing was changed; the next run tries again' -f $_.Exception.Message); return (& $done) }
            foreach ($j in @(Get-SIEngineJobField $page 'value')) { if ($j) { $jobs.Add($j) } }
            $next = "$(Get-SIEngineJobField $page 'nextLink')".Trim()
        }
        if ($next) { & $say 'warn' 'engine job rights: the job list did not end within 20 pages -- nothing was changed; the next run tries again'; return (& $done) }
        if (-not @($jobs | Where-Object { "$(Get-SIEngineJobField $_ 'name')" -like 'caj-si-*' }).Count) { $res.State = 'none'; return (& $done) }
        # ---- the engine identity: the one identity of caj-si-flow ----
        $scope = Get-SIEngineJobScope -Jobs $jobs.ToArray() -OwnJob $c.OwnJob
        # B-M3: the engine identity the queue start PINNED wins over caj-si-flow's live one (the engine's own job)
        $pinned = ''
        if ($Sql) {
            try {
                $pv = [string](@(& $Sql (Get-SIEngineJobPinnedSql) @{} 'reader' | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { $_['Value'] } elseif ($_ -and $_.PSObject.Properties['Value']) { $_.Value } })[0])
                if ($pv) { $po = $pv | ConvertFrom-Json -ErrorAction Stop; if ($po.PSObject.Properties['engine'] -and "$($po.engine)" -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { $pinned = "$($po.engine)".ToLowerInvariant() } }
            } catch { $pinned = '' }
        }
        $principal = ''
        if ($pinned) {
            $principal = $pinned
            if ($scope.Ok -and "$($scope.PrincipalId)".ToLowerInvariant() -ne $pinned) { & $say 'warn' ('engine job rights: {0} runs as {1}, not the engine identity the queue start recorded ({2}) -- the rights go to the recorded one only' -f $c.OwnJob, $scope.PrincipalId, $pinned) }
        } elseif ($scope.Ok) { $principal = [string]$scope.PrincipalId }
        # B-L3: an unknown job scope is said in the run line, never a quiet "nothing to do"
        if (-not $principal) { & $say 'warn' ('engine job rights: the engine identity is not known ({0}) -- the job scope is UNKNOWN; nothing was changed, the next run tries again' -f $scope.Why); return (& $done) }
        $res.PrincipalId = $principal
        $scope = [pscustomobject]@{ Ok = $true; PrincipalId = $principal; Why = '' }
        $plan = Get-SIEngineJobGrantPlan -Jobs $jobs.ToArray() -PrincipalId $scope.PrincipalId
        $res.Skipped = @($plan.Skipped)
        $roleDef = '/subscriptions/{0}/providers/Microsoft.Authorization/roleDefinitions/{1}' -f $SubscriptionId, $c.Role
        foreach ($g in @($plan.Rows)) {
            $aPath = '{0}/providers/Microsoft.Authorization/roleAssignments/{1}?api-version={2}' -f $g.Scope, $g.AssignmentName, $c.AuthApi
            $state = ''; $name = $g.AssignmentName
            $have = $null; try { $have = & $Arm 'GET' $aPath $null } catch { $have = $null }
            if ($have -and (Test-SIEngineJobGrantMatches -Assignment $have -PrincipalId $scope.PrincipalId -Scope $g.Scope)) { $state = 'present' }
            elseif (-not $Apply) { $state = 'planned' }
            else {
                $exists = $false
                try { $null = & $Arm 'PUT' $aPath ([ordered]@{ properties = [ordered]@{ roleDefinitionId = $roleDef; principalId = $scope.PrincipalId; principalType = 'ServicePrincipal' } }) }
                catch {
                    if ("$($_.Exception.Message)" -match '(?i)RoleAssignmentExists|already exists') { $exists = $true }
                    else { $state = 'refused'; & $say 'warn' ('engine job rights: "{0}" on {1} was refused ({2}) -- the next run tries again' -f $c.RoleName, $g.Job, (("$($_.Exception.Message)") -split "`n")[0]) }
                }
                if (-not $state) {
                    # READ BACK: the assignment by its name -- or, when Azure holds an equal one under another name, that one
                    $ok = $false
                    for ($i = 1; $i -le [Math]::Max(1, $Tries); $i++) {
                        if ($exists) {
                            $lst = $null; try { $lst = & $Arm 'GET' ('{0}/providers/Microsoft.Authorization/roleAssignments?api-version={1}&$filter={2}' -f $g.Scope, $c.AuthApi, [uri]::EscapeDataString("principalId eq '$($scope.PrincipalId)'")) $null } catch { $lst = $null }
                            $m = @(@(Get-SIEngineJobField $lst 'value') | Where-Object { $_ -and (Test-SIEngineJobGrantMatches -Assignment $_ -PrincipalId $scope.PrincipalId -Scope $g.Scope) })[0]
                            if ($m) { $ok = $true; $name = "$(Get-SIEngineJobField $m 'name')"; break }
                        } else {
                            $a = $null; try { $a = & $Arm 'GET' $aPath $null } catch { $a = $null }
                            if ($a -and (Test-SIEngineJobGrantMatches -Assignment $a -PrincipalId $scope.PrincipalId -Scope $g.Scope)) { $ok = $true; break }
                        }
                        if ($i -lt $Tries) { & $Sleep $WaitSeconds }
                    }
                    $state = if ($ok) { $(if ($exists) { 'present' } else { 'granted' }) } else { 'no-read' }
                    if (-not $ok) { & $say 'warn' ('engine job rights: "{0}" on {1} was given but does not read back yet -- the next run checks again' -f $c.RoleName, $g.Job) }
                }
            }
            $jobRows.Add([pscustomobject]@{ Job = $g.Job; Assignment = $name; Scope = $g.Scope; State = $state })
        }
        $n = $jobRows.Count
        $good = @($jobRows.ToArray() | Where-Object { $_.State -in 'present', 'granted' }).Count
        $res.State = if (-not $Apply) { 'planned' } elseif ($good -eq $n) { 'done' } else { 'partial' }
        & $say 'info' ('engine job rights: "{0}" per job on {1} of the engine''s {2} own job(s){3}; {4} other job(s) get none (they run as another identity){5}' -f `
            $c.RoleName, $good, $n, $(if ($Apply) { ', read back' } else { ' (planned, nothing written)' }), @($res.Skipped).Count, $(if ($Apply -and $RemoveRgRight) { '' } else { '; the resource-group-wide assignment is left as it is' }))
        # ---- framework RIGHTS-1 7b: the resource-group-wide assignment, only after every per-job right read back ----
        if ($Apply -and $RemoveRgRight) {
            $rr = Invoke-SIEngineJobRgRightRemove -Arm $Arm -Sql $Sql -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Grants (& $done) -Tries $Tries -WaitSeconds $WaitSeconds -Sleep $Sleep `
                    -NowText ((& $Now).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture))
            $res.RgRight = $rr
            foreach ($l in @($rr.Lines)) { $res.Lines.Add($l) }
        }
        # ---- the record Invardia's Support app reads ----
        if ($Sql -and $Apply) {
            $rec = [ordered]@{ checkedUtc = (& $Now).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); principalId = $res.PrincipalId; role = $c.RoleName
                               readBack = ($res.State -eq 'done'); jobs = @($jobRows.ToArray() | ForEach-Object { [ordered]@{ job = $_.Job; assignment = $_.Assignment; state = $_.State } }) }
            if ($res.RgRight) {
                # since: when the resource-group right was first KEPT with its code (si-upd-0821) -- carried from the record before
                $nowTxt = $rec.checkedUtc; $since = ''
                if ($res.RgRight.Code) {
                    try { $pv = Read-SIEngineJobRowValue -Sql $Sql -Query (Get-SIEngineJobGrantsRowSql -Read); if ($pv) { $po = $pv | ConvertFrom-Json -ErrorAction Stop; if ($po.PSObject.Properties['rgRight'] -and $po.rgRight -and "$($po.rgRight.code)" -eq $res.RgRight.Code) {
                        # pwsh 7 reads an ISO time as a DateTime: written back in the record's own form, never as local text
                        $ps = $po.rgRight.sinceUtc
                        if ($ps -is [datetime]) { $since = $ps.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
                        elseif ("$ps" -match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$') { $since = "$ps" } } } } catch { $since = '' }
                    if (-not $since) { $since = $nowTxt }
                }
                # imageGreenUtc: when the shared image-update job was first seen green here (owner 2026-12-18; kept once set)
                $ig = if ($res.RgRight.PSObject.Properties['ImageGreenUtc']) { "$($res.RgRight.ImageGreenUtc)".Trim() } else { '' }
                $rec.rgRight = [ordered]@{ state = $res.RgRight.State; code = $res.RgRight.Code; sinceUtc = $(if ($since) { $since } else { $null }); removed = @($res.RgRight.Removed).Count; why = $res.RgRight.Why
                                           imageGreenUtc = $(if ($ig) { $ig } else { $null }) }
            }
            $value = ConvertTo-Json -InputObject $rec -Depth 5 -Compress
            try {
                $null = & $Sql (Get-SIEngineJobGrantsRowSql) @{ Value = $value } 'nonquery'
                $back = [string](@(& $Sql (Get-SIEngineJobGrantsRowSql -Read) @{} 'reader' | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { $_['Value'] } elseif ($_.PSObject.Properties['Value']) { $_.Value } })[0])
                $res.Record = if ($back -ceq $value) { 'written' } else { 'failed' }
            } catch { $res.Record = 'failed' }
            if ($res.Record -ne 'written') { & $say 'warn' ('engine job rights: cfg.UpdaterWakeState ''{0}'' could not be written -- the next run tries again' -f $c.Row) }
        }
        & $done
    } catch { & $say 'warn' ('engine job rights: not checked ({0}) -- the next run tries again' -f $_.Exception.Message); & $done }
}
