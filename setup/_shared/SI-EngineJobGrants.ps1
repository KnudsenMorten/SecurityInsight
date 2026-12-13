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
        which the engine could write) -- the signal Invardia's Support app reads before it removes the old resource-group-wide
        assignment ONCE per install. SI NEVER removes it.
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

function Invoke-SIEngineJobGrants {
    <#
        THE STEP (see the header). -Arm { param([string]$Method, [string]$Path, $Body) } -> the parsed answer ($null for a 404 on
        a GET; paths carry their api-version). -Sql { param($Query, $Params, $Mode) } (optional): the record. -Apply: without it
        nothing is written (the plan, read only). Returns @{ State (done | partial | none | off); PrincipalId; Jobs = @(@{ Job;
        Assignment; State = present | granted | refused | no-read | planned }); Skipped; Record; Lines = @(@{ Level; Text }) }.
        NEVER throws; a refusal is a line and the next run tries again. The resource-group-wide assignment is never touched.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [scriptblock]$Sql, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [switch]$Apply, [int]$Tries = 12, [int]$WaitSeconds = 10, [scriptblock]$Sleep, [scriptblock]$Now)
    $c = $script:SIEngineJobGrants
    if (-not $Sleep) { $Sleep = { param($s) if ($s -gt 0) { Start-Sleep -Seconds $s } } }
    if (-not $Now) { $Now = { [datetime]::UtcNow } }
    # the rows live in a plain list (an @() over a generic list held in the ordered dictionary throws "Argument types do not match")
    $jobRows = New-Object System.Collections.Generic.List[object]
    $res = [ordered]@{ State = 'off'; PrincipalId = ''; Skipped = @(); Record = 'none'; Lines = (New-Object System.Collections.Generic.List[object]) }
    $say = { param($lv, $t) $res.Lines.Add([pscustomobject]@{ Level = $lv; Text = $t }) }
    $done = { [pscustomobject]@{ State = $res.State; PrincipalId = $res.PrincipalId; Jobs = $jobRows.ToArray(); Skipped = $res.Skipped; Record = $res.Record; Lines = $res.Lines.ToArray() } }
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
        & $say 'info' ('engine job rights: "{0}" per job on {1} of the engine''s {2} own job(s){3}; {4} other job(s) get none (they run as another identity); the resource-group-wide assignment is left as it is' -f `
            $c.RoleName, $good, $n, $(if ($Apply) { ', read back' } else { ' (planned, nothing written)' }), @($res.Skipped).Count)
        # ---- the record Invardia's Support app reads ----
        if ($Sql -and $Apply) {
            $rec = [ordered]@{ checkedUtc = (& $Now).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); principalId = $res.PrincipalId; role = $c.RoleName
                               readBack = ($res.State -eq 'done'); jobs = @($jobRows.ToArray() | ForEach-Object { [ordered]@{ job = $_.Job; assignment = $_.Assignment; state = $_.State } }) }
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
