#Requires -Version 5.1
<#
    SecurityInsight -- WHICH JOBS ARE THE ENGINE'S OWN (#1672, owner decision 3ef43d9b 2026-12-11: "A) Narrow it to the engine's
    own jobs"; framework RIGHTS-1). ONE rule, used by the grants (setup\_shared\SI-EngineJobGrants.ps1: the engine identity's
    "Container Apps Jobs Contributor" as PER-JOB assignments) and by the two paths that act on other jobs for a person
    (the runner's trigger requests, caj-si-job-requests).

    An ENGINE-OWN job is a caj-si-* job of the install that runs as the engine identity ONLY: the managed identities it carries
    are exactly the engine's (a job that also carries another identity -- caj-si-index-build and caj-si-dbinit carry the engine
    only to pull their image -- runs as that other identity and is never the engine's), and its name is not one of the jobs
    that run as another identity by design:
      * NEVER the engine's: caj-si-updater, caj-si-image-check, caj-si-index-build (the updater identity), caj-si-dbinit (the
        dbinit identity), caj-si-support-query (the support read identity), caj-si-supportsql / caj-si-supportread (the SQL
        identity, one-off), caj-si-asset-tagging (the tagging identity), caj-si-signin-methods (retired), and the vendor jobs
        caj-si-image-patch / caj-si-watch, and Invardia's shared image-update job caj-si-image-update (the updater identity).
      * STARTED THROUGH ITS QUEUE (framework RIGHTS-1 7b, decision d9d532f5): the updater, image-check, index-build, dbinit and
        asset-tagging. The request paths accept them (Run now, a schedule change). A start (or asset tagging's stop) is ONE
        request on the job's own si-wake-* queue, answered by caj-si-updater-wake as the updater identity; a schedule change is
        left in cfg.JobTriggerRequest for the updater's own step (Invoke-SIUpdaterJobTriggerStep, -OnlyJobs = this list), which
        the runner asks for with an apply-settings request. While a job's queue is not proven ready at the install
        (engine\_shared\SI-WakeSend.ps1 Get-SIWakeAccount -Target), a start falls back to the direct start, made with the engine's
        right on the resource group until Invardia takes that off. SIv3-EngineDirectStarts names every such place.
      * KEPT (the engine can only start or change the job itself): NONE. Every OTHER job that is not the engine's own is refused.
    PURE. PS 5.1 and 7.
#>

$script:SIEngineJobScope = [ordered]@{
    Never = @('caj-si-updater', 'caj-si-image-check', 'caj-si-index-build', 'caj-si-dbinit', 'caj-si-support-query', 'caj-si-supportsql',
              'caj-si-supportread', 'caj-si-asset-tagging', 'caj-si-signin-methods', 'caj-si-image-patch', 'caj-si-watch',
              # d9d532f5: the wake receiver runs as the UPDATER identity -- never the engine's, never touched by its requests
              'caj-si-updater-wake',
              # 3.1.94: Invardia's shared image-update job runs as the UPDATER identity -- never the engine's, and no queue starts it
              'caj-si-image-update')
    # the jobs of another identity the engine asks for through their queue (and the updater changes the schedule of)
    QueueStart = @('caj-si-updater', 'caj-si-image-check', 'caj-si-index-build', 'caj-si-dbinit', 'caj-si-asset-tagging')
    # WHO MAKES THE START: 'si' = SecurityInsight by itself (the pipeline, the heartbeat, the data sync); 'person' = only a person's Run
    # now in the web app (engine\job-requests). The per-install report uses it (setup\_shared\SI-WakeReport.ps1);
    # SIv3-EngineDirectStarts checks it against the code.
    StartedBy = [ordered]@{ 'caj-si-updater' = 'si'; 'caj-si-image-check' = 'person'; 'caj-si-index-build' = 'si'; 'caj-si-dbinit' = 'person'; 'caj-si-asset-tagging' = 'si' }
    # EMPTY: no job of another identity is left that the engine can only start or change itself
    Kept  = @()
}

function Test-SIEngineJobQueueStart {
    <# PURE. Is -Job one of the jobs of another identity that are started through their queue (and changed by the updater)? #>
    param([string]$Job)
    @($script:SIEngineJobScope.QueueStart) -contains ([string]$Job).Trim().ToLowerInvariant()
}

function Get-SIEngineJobScopeContract { $script:SIEngineJobScope }

function Get-SIEngineJobField {
    <# PURE. One field of an ARM object (hashtable or object); $null when absent. #>
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { return $Object[$Name] }
    if ($Object.PSObject.Properties[$Name]) { return $Object.$Name }
    $null
}

function Get-SIJobIdentityPrincipals {
    <# PURE. The principal ids (lower case, unique) of every managed identity job -Job (ARM shape) carries: its user-assigned
       identities and a system-assigned one. #>
    param($Job)
    $out = New-Object System.Collections.Generic.List[string]
    $id = Get-SIEngineJobField $Job 'identity'
    if ($null -eq $id) { return @() }
    $sp = "$(Get-SIEngineJobField $id 'principalId')".Trim().ToLowerInvariant(); if ($sp -and -not $out.Contains($sp)) { $out.Add($sp) }
    $ua = Get-SIEngineJobField $id 'userAssignedIdentities'
    if ($ua) {
        $vals = if ($ua -is [System.Collections.IDictionary]) { @($ua.Values) } else { @($ua.PSObject.Properties | ForEach-Object { $_.Value }) }
        foreach ($v in $vals) { $p = "$(Get-SIEngineJobField $v 'principalId')".Trim().ToLowerInvariant(); if ($p -and -not $out.Contains($p)) { $out.Add($p) } }
    }
    @($out.ToArray())
}

function Test-SIJobWithoutIdentity {
    <# PURE. Does Azure say that job -Job (ARM shape) carries no managed identity at all? An identity whose principal id is not
       there is not "none": that is not known. #>
    param($Job)
    $id = Get-SIEngineJobField $Job 'identity'
    if ($null -eq $id) { return $true }
    ("$(Get-SIEngineJobField $id 'type')".Trim() -in '', 'None') -and -not (Get-SIEngineJobField $id 'userAssignedIdentities') -and -not "$(Get-SIEngineJobField $id 'principalId')".Trim()
}

function Get-SIEngineOwnJobs {
    <# PURE. The engine-own jobs among -Jobs (ARM shape) for the engine principal -PrincipalId (see the header): caj-si-*, not
       a NEVER name, carrying exactly that one identity. Returns the job objects. #>
    param([AllowEmptyCollection()][object[]]$Jobs = @(), [Parameter(Mandatory)][string]$PrincipalId)
    $p = $PrincipalId.Trim().ToLowerInvariant()
    if (-not $p) { return @() }
    @(@($Jobs) | Where-Object {
        $n = "$(Get-SIEngineJobField $_ 'name')"
        $n -like 'caj-si-*' -and $script:SIEngineJobScope.Never -notcontains $n.ToLowerInvariant() -and
        (@(Get-SIJobIdentityPrincipals -Job $_) -join ',') -eq $p })
}

function Get-SIEngineJobScope {
    <#
        PURE. The engine's job scope as a job of the engine sees it: -OwnJob is a job that runs as the engine (caj-si-flow for the
        runner, caj-si-job-requests for job requests); its ONE identity is the engine principal. Returns @{ Ok; PrincipalId; Own
        (names); Kept (the KEPT names the install has); Why } -- Ok = $false (the callers then refuse what they can't judge) when the
        own job is not in -Jobs or does not carry exactly one identity.
        ByApp: an install whose jobs sign in with their own app (a certificate or a secret, Resolve-SIBootstrapAuthChoice) has no managed
        identity on any of the engine's jobs. When the own job carries none, the caj-si-* jobs that carry none either are the
        engine's; a job of another identity carries that identity and is not among them. Ok stays $false: there is no engine
        principal to give rights to.
    #>
    param([AllowEmptyCollection()][object[]]$Jobs = @(), [Parameter(Mandatory)][string]$OwnJob)
    $me = @(@($Jobs) | Where-Object { "$(Get-SIEngineJobField $_ 'name')" -eq $OwnJob })[0]
    if (-not $me) { return [pscustomobject]@{ Ok = $false; PrincipalId = ''; Own = @(); Kept = @(); Why = ('{0} is not in the job list' -f $OwnJob) } }
    $ps = @(Get-SIJobIdentityPrincipals -Job $me)
    $byApp = @(if ($ps.Count -eq 0 -and (Test-SIJobWithoutIdentity -Job $me)) {
        @($Jobs) | Where-Object { $n = "$(Get-SIEngineJobField $_ 'name')"; $n -like 'caj-si-*' -and $script:SIEngineJobScope.Never -notcontains $n.ToLowerInvariant() -and (Test-SIJobWithoutIdentity -Job $_) } | ForEach-Object { "$(Get-SIEngineJobField $_ 'name')" } })
    if ($ps.Count -ne 1) { return [pscustomobject]@{ Ok = $false; PrincipalId = ''; Own = @(); Kept = @(); ByApp = $byApp; Why = ('{0} carries {1} identities, not one -- the engine identity is not known' -f $OwnJob, $ps.Count) } }
    $names = @(@($Jobs) | ForEach-Object { "$(Get-SIEngineJobField $_ 'name')" })
    [pscustomobject]@{ Ok = $true; PrincipalId = $ps[0]
                       Own = @(Get-SIEngineOwnJobs -Jobs $Jobs -PrincipalId $ps[0] | ForEach-Object { "$(Get-SIEngineJobField $_ 'name')" })
                       Kept = @($script:SIEngineJobScope.Kept | Where-Object { $names -contains $_ }); Why = '' }
}

function Test-SIEngineJobInScope {
    <# PURE. May a person's request act on job -Job through the engine? Engine-own = yes; KEPT FOR NOW = yes (said why); any other
       job = no. -Scope: Get-SIEngineJobScope's answer; with one that is not Ok nobody knows which jobs are the engine's, so only the
       jobs of the fixed lists below are taken. No scope given = not asked (a caller without the job list). #>
    param([Parameter(Mandatory)][string]$Job, $Scope)
    if (-not $Scope) { return @{ Ok = $true; Why = '' } }
    if ($Scope.Ok -and @($Scope.Own) -contains $Job) { return @{ Ok = $true; Why = '' } }
    # an install that signs in with its own app: its jobs carry no identity, and that is read, not guessed
    if (-not $Scope.Ok -and @(Get-SIEngineJobField $Scope 'ByApp') -contains $Job) { return @{ Ok = $true; Why = '' } }
    if (@($script:SIEngineJobScope.Kept) -contains $Job) { return @{ Ok = $true; Why = ('{0} runs as another identity; it is still started here until the owner decides its design (#1672)' -f $Job) } }
    if (@($script:SIEngineJobScope.QueueStart) -contains $Job) { return @{ Ok = $true; Why = ('{0} runs as another identity; it is started through its queue and its schedule is changed by the updater (RIGHTS-1 7b)' -f $Job) } }
    if (-not $Scope.Ok) { return @{ Ok = $false; Why = ('it could not be checked whether {0} is one of SecurityInsight''s own jobs ({1}) -- nothing was started or changed; try again in a few minutes, and if it stays so ask SecurityInsight support' -f $Job, $Scope.Why) } }
    @{ Ok = $false; Why = ('{0} does not run as the engine identity -- the engine acts only on its own jobs (#1672)' -f $Job) }
}
