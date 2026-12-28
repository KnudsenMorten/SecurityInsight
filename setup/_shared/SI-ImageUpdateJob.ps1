#Requires -Version 5.1
<#
    SecurityInsight -- INVARDIA'S SHARED IMAGE-UPDATE JOB AT EVERY INSTALL: caj-si-image-update (3.1.94; framework
    SHARED-METHOD-1 pick 1, IMAGE-NO-VERSION-1 v3, IMAGE-PATCH-FOR-RUNNING-CODE-1, SEC-LANGUAGE-1 goal b).

    THE JOB. Every 15 minutes ('*/15 * * * *' UTC -- the design note's "install's own 15-min schedule"; the tool ships no
    README and its sample map names no schedule), one execution at a time, the job runs Invardia's tool exactly as vendored
    (engine\_shared\vendor\image-update\Invoke-SharedImageUpdate.ps1, byte for byte). The tool takes Microsoft's newest base
    image on the code the install RUNS: it reads each resource the map names, groups them by (component, code version),
    builds the image of THAT code from its own release archive in the install's registry (context '.', the solution root),
    swaps it in by digest (with IU_IMAGE_DIGEST), proves it and rolls back on a failed step. An image that already runs the
    newest base is left exactly as it is (no write). No product version, no <base>.N (IMAGE-NO-VERSION-1).

    WHAT SECURITYINSIGHT SUPPLIES (and nothing else -- the logic is Invardia's):
      * the job, made from the updater job (Get-SIImageUpdateJobBody): the updater's IMAGE (it carries the vendored tool at
        /si/engine/_shared/vendor/image-update), the updater's user-assigned identity and registry pull identity -- NO new
        identity and NO new right (the updater identity holds Contributor on the install's resource group, AcrPull on its
        registry and Key Vault Secrets User on its vault: the reads, the ACR runs, the minimal PATCHes and the install key
        read the tool needs). No secret is copied: the install key is read by the tool from the vault by its URI
        (IU_INSTALL_KEY_SECRET, Key Vault only -- 0.2.6), as IU_CLIENT_ID = the updater identity.
      * the image map (si-image-map.json beside this file: generic, no customer and no tenant value), rendered for the
        install (New-SIImageUpdateMap): each component lists every job and app of the install that runs its repository in
        the install's own registry -- this job itself excepted; a Community install reads the public zip (flat).
      * IU_STAGE = the updater's EFFECTIVE ring (RING-AUTHORITY-1: Invardia's /head record), IU_CHANNEL pro | community.
      * the tags the tool reads (exact names, tool 0.2.1): invardia-image + invardia-code-version on each mapped resource --
        the version THAT resource's image was built from (the roll writes it in the same write as the image; here only a
        resource that has none yet gets it, from its own image: Resolve-SIImageUpdateCodeVersions). A resource whose version
        is not known is left out of the map. invardia-updater-phase on the updater job: rolling while SecurityInsight's own
        update changes images -- the tool waits -- idle after it.
      * IU_ACR_AGENT_POOL when the install's image builds run on a build pool (a private registry), decided as every
        SecurityInsight build decides it (SI-AcrBuild.ps1 Resolve-SIAcrAgentPool).
      * a registry in ABAC repository-permission mode: one WARNING line si-upd-0815 (the tool's reads would fail there);
        never a failed update, never a right added.

    WHETHER IT MAY BE MADE is decided in ONE place, Test-SIImageUpdateJobMayBeMade: the updater signs in as its managed identity
    (SI_UPDATER_AUTH = ManagedIdentity), the install has its Invardia install key and its ring is known. Otherwise one line
    says why and nothing is made. The engine identity's job right on the resource group (read live, Get-SIEngineJobRgRightState)
    only WARNS (si-upd-0821; owner 2026-12-18, relayed by Invardia: "it is blocking rollouts more than it protects"): the job
    is made all the same, and the updater takes that right off once this job has run green at the install
    (SI-EngineJobGrants.ps1 Invoke-SIEngineJobRgRightRemove). A job that is there is compared and kept right all the same.
    KEPT RIGHT (every 15 minutes, by the image check, and at the end of every update): the whole job as Azure has it is compared
    with the job written here (Compare-SIImageUpdateJob) -- its image, command, arguments, environment, containers, volumes,
    secrets, registries, identity, timer, limits and size. A difference is said and put back. The job is never written while
    one of its own executions runs (the tool keeps its state in the job's tags), and its tags invardia-iu-* always stay.
    PURE except Invoke-SIImageUpdateJobEnsure / Set-SIImageUpdatePhase (their ARM calls go through -Arm). PS 5.1 and 7.
#>

# #1413: only live identities are carried into the job (as caj-si-image-check)
# the customer CA layer (framework CUSTOMER-TRUST-LAYER-1): its own entries on the job are never a difference, and a write carries them
if (-not (Get-Command -Name Copy-SICustomerTrustLayer -ErrorAction SilentlyContinue)) { $__siIuCt = Join-Path $PSScriptRoot 'SI-CustomerTrustCarry.ps1'; if (Test-Path -LiteralPath $__siIuCt) { . $__siIuCt } }
# the marks of an image on its resource, and how the install's builds pick their build pool
if (-not (Get-Command -Name Get-SIImageMarkNames -ErrorAction SilentlyContinue)) { $__siIuRs = Join-Path $PSScriptRoot 'SI-UpdateRest.ps1'; if (Test-Path -LiteralPath $__siIuRs) { . $__siIuRs } }
if (-not (Get-Command -Name Resolve-SIAcrAgentPool -ErrorAction SilentlyContinue)) { $__siIuAb = Join-Path $PSScriptRoot 'SI-AcrBuild.ps1'; if (Test-Path -LiteralPath $__siIuAb) { . $__siIuAb } }
if (-not (Get-Command -Name Select-SILiveIdentityKeys -ErrorAction SilentlyContinue)) { $__siIuLi = Join-Path $PSScriptRoot 'SI-LiveIdentities.ps1'; if (Test-Path -LiteralPath $__siIuLi) { . $__siIuLi } }

# the live read-back of the engine's job right on the resource group (Get-SIEngineJobRgRightState): a WARNING when it is not gone (si-upd-0821), never a hold
if (-not (Get-Command -Name Get-SIEngineJobRgRightState -ErrorAction SilentlyContinue)) { $__siIuEg = Join-Path $PSScriptRoot 'SI-EngineJobGrants.ps1'; if (Test-Path -LiteralPath $__siIuEg) { . $__siIuEg } }

function Get-SIImageUpdateJobNames {
    <# PURE. The job's fixed names and values. #>
    [ordered]@{
        Job         = 'caj-si-image-update'
        Container   = 'imageupdate'
        Cron        = '*/15 * * * *'      # the install's own 15-min schedule (design note: "one execution every 15 min, one at a time")
        AppApi      = '2025-01-01'        # framework ACA-WRITE-API-1 (the tool reads and writes at the same version)
        AcrApi      = '2023-07-01'
        TagsApi     = '2021-04-01'
        RunLimit    = 3600                # above the tool's hard stop (IU_HARD_STOP_MINUTES default 55) and its 40-min budget
        # THE SIZE, from what the job holds in memory while it builds: the release archive is about 43 MB packed and 131 MB
        # unpacked (3.1.94); the tool keeps the unpacked files, fills a build context with them again and packs that in memory,
        # beside PowerShell itself -- about 1 to 1.3 GiB at its peak. SecurityInsight's own build step ran out of memory at
        # 0.5 CPU / 1 GiB on the same files (2026-10-10). The sizing rule's headroom (2 x the peak) gives the step 2 CPU / 4 GiB.
        Cpu         = 2
        Memory      = '4Gi'
        WriteWait   = 300                 # seconds a write of the job waits for its own execution to end before it is left to the next check
        Entry       = '/si/engine/_shared/vendor/image-update/Invoke-SharedImageUpdate.ps1'
        ReportHook  = '/si/engine/_shared/SI-ImageJobReportAnswer.ps1'   # #1713: may the job send its status? the customer's setting, read at every run
        MapFile     = 'si-image-map.json'
        SpecTag     = 'si-imageupdate-spec'
        TagName     = 'si-component'
        TagValue    = 'imageupdate'
        KeySecret   = 'SI-Invardia-InstallKey'
        AbacCode    = 'si-upd-0815'
        # the repositories SecurityInsight builds, and the map component each one is
        Repos       = [ordered]@{ 'si-orchestrator' = 'engine'; 'si-updater' = 'updater'; 'si-management' = 'web'; 'si-management-mcp' = 'mcp' }
        TagImage    = 'invardia-image'
        TagCode     = 'invardia-code-version'
        TagPhase    = 'invardia-updater-phase'
        TagSeen     = 'si-image-update-seen'   # on the updater job: when SecurityInsight first saw an execution that has no time of its own
        TagPending  = 'invardia-updater-pending'
        TagSelf     = 'invardia-iu-self'          # tool 1.1.0: the job's own swap "<seq>|<state>|<time>[|...]" (written by the tool)
        TagPutBack  = 'si-image-update-putback'   # tool 1.1.0: the updater put the released image back: "<release tag>|<digest>"
    }
}

function Get-SIIuProp {
    <# PURE. A nested property (PSCustomObject or dictionary); $null when any step is missing. #>
    param($Object, [string[]]$Names)
    $o = $Object
    foreach ($n in $Names) {
        if ($null -eq $o) { return $null }
        if ($o -is [System.Collections.IDictionary]) { if ($o.Contains($n)) { $o = $o[$n] } else { return $null }; continue }
        $p = $o.PSObject.Properties[$n]
        if (-not $p) { return $null }
        $o = $p.Value
    }
    $o
}

function Get-SIIuKeys {
    param($Object)
    if ($null -eq $Object) { return @() }
    if ($Object -is [System.Collections.IDictionary]) { return @($Object.Keys | ForEach-Object { [string]$_ }) }
    @($Object.PSObject.Properties | ForEach-Object { $_.Name })
}

function Get-SIImageMapText {
    <# The generic image map shipped beside this file (JSON text). #>
    param([string]$Path = (Join-Path $PSScriptRoot (Get-SIImageUpdateJobNames).MapFile))
    [IO.File]::ReadAllText($Path)
}

function Get-SIImageRefRepo {
    <# PURE. The repository of -Image when it is in the install's own registry (-LoginServer), else ''. #>
    param([AllowEmptyString()][string]$Image, [AllowEmptyString()][string]$LoginServer)
    $i = "$Image".Trim(); $ls = "$LoginServer".Trim().ToLowerInvariant()
    if (-not $i -or -not $ls) { return '' }
    if (-not $i.ToLowerInvariant().StartsWith($ls + '/')) { return '' }
    $rest = $i.Substring($ls.Length + 1)
    $at = $rest.IndexOf('@'); if ($at -ge 0) { $rest = $rest.Substring(0, $at) }
    $colon = $rest.LastIndexOf(':'); if ($colon -ge 0) { $rest = $rest.Substring(0, $colon) }
    $rest.ToLowerInvariant()
}

function Get-SIImageUpdateResources {
    <#
        PURE. -Jobs / -Apps (ARM shape): every job and app whose FIRST container runs a repository SecurityInsight builds, in the
        install's own registry -> @{ Name; Kind (job | app); Component; Repo; Image; Id; Tags }. The image update job ITSELF
        (-SelfJob) is listed too, as a job of the entry whose image it runs (tool 1.1.0, IMAGE-JOB-SELF-SWAP-1: the tool swaps its
        own image last, by name only).
    #>
    param([AllowEmptyCollection()][object[]]$Jobs = @(), [AllowEmptyCollection()][object[]]$Apps = @(), [Parameter(Mandatory)][string]$LoginServer, [string]$SelfJob = (Get-SIImageUpdateJobNames).Job)
    $n = Get-SIImageUpdateJobNames
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($pair in @(@{ Kind = 'job'; List = $Jobs }, @{ Kind = 'app'; List = $Apps })) {
        foreach ($r in @($pair.List)) {
            if (-not $r) { continue }
            $name = [string](Get-SIIuProp $r @('name'))
            if (-not $name -or ($name -eq $SelfJob -and $pair.Kind -ne 'job')) { continue }
            $c0 = @(Get-SIIuProp $r @('properties', 'template', 'containers'))[0]
            $img = [string](Get-SIIuProp $c0 @('image'))
            $repo = Get-SIImageRefRepo -Image $img -LoginServer $LoginServer
            if (-not $repo -or -not $n.Repos.Contains($repo)) { continue }
            $out.Add([pscustomobject]@{ Name = $name; Kind = $pair.Kind; Component = [string]$n.Repos[$repo]; Repo = $repo; Image = $img; Id = [string](Get-SIIuProp $r @('id')); Tags = (Get-SIIuProp $r @('tags')) })
        }
    }
    @($out | Sort-Object Kind, Name)
}

function New-SIImageUpdateMap {
    <#
        PURE. The map the job gets (IU_IMAGE_MAP): the generic map (-MapJson) with each component's resources = the install's
        own (-Resources, Get-SIImageUpdateResources); a component nothing runs is left out. -Channel community: the public zip
        (SecurityInsight-v<version>.zip, the solution at the zip's root -- release\Update-SICommunityInstaller.ps1). Returns
        @{ Ok; Map (ordered); Json; Problem }.
    #>
    param([Parameter(Mandatory)][string]$MapJson, [AllowEmptyCollection()][object[]]$Resources = @(), [ValidateSet('pro', 'community')][string]$Channel = 'pro')
    $m = $MapJson | ConvertFrom-Json
    $comps = [System.Collections.Generic.List[object]]::new()
    foreach ($c in @($m.components)) {
        $rs = @($Resources | Where-Object { $_.Component -eq [string]$c.component } | ForEach-Object { [ordered]@{ name = [string]$_.Name; kind = [string]$_.Kind } })
        if (-not $rs.Count) { continue }
        $e = [ordered]@{ component = [string]$c.component; kind = [string]$c.kind; dockerfile = [string]$c.dockerfile; context = [string]$c.context }
        if ($c.PSObject.Properties['health'] -and $c.health) { $e.health = [ordered]@{ path = [string]$c.health.path; ok = @($c.health.ok | ForEach-Object { [int]$_ }) } }
        # how long the tool waits for an app that sleeps (on demand: no replica) before its silence counts -- the web app needs up to 90 s
        if ($c.PSObject.Properties['wakeSeconds'] -and $c.wakeSeconds) { $e.wakeSeconds = [int]$c.wakeSeconds }
        $e.resources = $rs
        # a component listed as job-only that also runs an app (or the reverse) is 'mixed' (the tool's closed vocabulary)
        $kinds = @($rs | ForEach-Object { $_.kind } | Select-Object -Unique)
        if ($kinds.Count -gt 1) { $e.kind = 'mixed' } elseif ($kinds[0] -ne $e.kind -and $e.kind -ne 'mixed') { $e.kind = $kinds[0] }
        $comps.Add($e)
    }
    if (-not $comps.Count) { return [pscustomobject]@{ Ok = $false; Map = $null; Json = ''; Problem = 'no job or app of this install runs an image SecurityInsight builds in its own registry' } }
    $map = [ordered]@{ schema = [string]$m.schema; product = [string]$m.product; job = [ordered]@{ name = [string]$m.job.name; identity = [string]$m.job.identity }; tool = [ordered]@{ version = [string]$m.tool.version } }
    $map.archive = if ($Channel -eq 'community') { [ordered]@{ name = 'SecurityInsight-v{version}.zip' } } else { [ordered]@{ name = [string]$m.archive.name; root = [string]$m.archive.root } }
    $map.components = $comps.ToArray()
    foreach ($k in 'proofJobMayStart', 'proofMaxMinutes', 'pruneUntagged') { if ($m.PSObject.Properties[$k]) { $map[$k] = $m.$k } }
    $upd = [string]$m.updaterComponent
    if ($upd -and @($comps | Where-Object { $_.component -eq $upd -and @($_.resources | Where-Object { $_.kind -eq 'job' }).Count }).Count) { $map.updaterComponent = $upd }
    [pscustomobject]@{ Ok = $true; Map = $map; Json = (ConvertTo-Json -InputObject $map -Depth 10 -Compress); Problem = '' }
}

function ConvertTo-SIImageMapEnvValue {
    <# PURE. IU_IMAGE_MAP = base64 of the map's UTF-8 JSON (the tool decodes it). #>
    param([Parameter(Mandatory)][string]$Json)
    [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Json))
}

function Test-SIRegistryAbacMode {
    <#
        PURE. The install registry (ARM GET shape): is it in ABAC repository-permission mode (properties.roleAssignmentMode =
        AbacRepositoryPermissions)? There the updater identity's Contributor + AcrPull give no data-plane read and the tool's
        reads fail. -> @{ Abac; Line } -- Line = the WARNING with si-upd-0815, '' when the registry is in the normal mode (or
        the mode cannot be read: nothing is said, the tool's own read reports a real failure).
    #>
    param($Registry)
    $mode = [string](Get-SIIuProp $Registry @('properties', 'roleAssignmentMode'))
    if ($mode -ieq 'AbacRepositoryPermissions') {
        return [pscustomobject]@{ Abac = $true; Line = ('WARNING: {0}: the container registry {1} uses repository permissions (ABAC) -- the security image update may not read its images; the update goes on, no right was added' -f (Get-SIImageUpdateJobNames).AbacCode, [string](Get-SIIuProp $Registry @('name'))) }
    }
    [pscustomobject]@{ Abac = $false; Line = '' }
}

function Resolve-SIImageUpdateCodeVersions {
    <#
        PURE. The SecurityInsight version each resource's image was built from -- per resource, never one version for all:
          * the image is named by a release tag (v<version>-<hash>: the engine jobs, the updater's) -> that version; -Version when
            it is a build of it (3.0.0 -> 3.0.0.202610142040). The updater image setup builds carries the version alone
            (si-updater:v<version>, Install-SIUpdaterJob.ps1): that version;
          * the image is named by another tag (the web app's and the MCP server's src-<hash>) -> its own mark; none yet = the
            install's record (-Installed, si-installed on the updater job), which is written only after those apps read back on it;
          * the image is named by its digest alone -> its own mark; none = the version of a resource that runs exactly the same
            image;
          * otherwise '' -- not known, and never guessed.
        Returns -Resources with CodeVersion set.
    #>
    param([AllowEmptyCollection()][object[]]$Resources = @(), [AllowEmptyString()][string]$Installed = '', [AllowEmptyString()][string]$Version = '')
    $n = Get-SIImageUpdateJobNames; $rx = '^\d+(\.\d+){2,3}$'
    $rec = "$Installed".Trim(); if ($rec -notmatch $rx) { $rec = '' }
    $ver = "$Version".Trim(); if ($ver -notmatch $rx) { $ver = '' }
    $byImage = @{}
    foreach ($r in @($Resources)) {
        if (-not $r) { continue }
        $img = ([string]$r.Image) -replace '@sha256:[0-9a-fA-F]{64}$', ''
        $m = [regex]::Match($img, ':([^:/]+)$'); $tag = if ($m.Success) { $m.Groups[1].Value } else { '' }
        $own = [string](Get-SIIuProp $r.Tags @($n.TagCode)); if ($own -notmatch $rx) { $own = '' }
        $v = ''
        if ($tag -match $(if ($r.Component -eq 'updater') { '^v(\d+(?:\.\d+){2,3})(?:-|$)' } else { '^v(\d+(?:\.\d+){2,3})-' })) { $v = $Matches[1]; foreach ($b in $own, $ver) { if ($b -and $b.StartsWith($v + '.', [StringComparison]::Ordinal)) { $v = $b; break } } }
        elseif ($tag -and -not $own -and $r.Component -in 'web', 'mcp') { $v = $rec }
        else { $v = $own }
        $r | Add-Member -NotePropertyName CodeVersion -NotePropertyValue $v -Force
        if ($v) { $byImage[([string]$r.Component + '|' + [string]$r.Image)] = $v }
    }
    foreach ($r in @($Resources)) { if ($r -and -not $r.CodeVersion -and ([string]$r.Image) -match '@sha256:') { $k = [string]$r.Component + '|' + [string]$r.Image; if ($byImage.ContainsKey($k)) { $r.CodeVersion = $byImage[$k] } } }
    @($Resources | Where-Object { $_ })
}

function Get-SIImageUpdateTagPlan {
    <#
        PURE. The tags the tool reads, per resource of Resolve-SIImageUpdateCodeVersions: invardia-image = its component,
        invardia-code-version = the version ITS image was built from (its CodeVersion; '' = not known, that tag is left as it
        is). Only resources whose tags differ. -> @{ Id; Name; Tags }
    #>
    param([AllowEmptyCollection()][object[]]$Resources = @())
    $n = Get-SIImageUpdateJobNames
    @(foreach ($r in @($Resources)) {
        if (-not $r -or -not "$($r.Id)") { continue }
        $want = [ordered]@{ $n.TagImage = [string]$r.Component }
        $cv = if ($r.PSObject.Properties['CodeVersion']) { "$($r.CodeVersion)".Trim() } else { '' }
        if ($cv) { $want[$n.TagCode] = $cv }
        $diff = [ordered]@{}
        foreach ($k in $want.Keys) { if ([string](Get-SIIuProp $r.Tags @($k)) -cne [string]$want[$k]) { $diff[$k] = $want[$k] } }
        if ($diff.Count) { [pscustomobject]@{ Id = [string]$r.Id; Name = [string]$r.Name; Tags = $diff } }
    })
}

function New-SITagMergeBody {
    <# PURE. Microsoft.Resources/tags/default, operation Merge: ONLY these tags change, every other tag stays. #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Tags)
    [ordered]@{ operation = 'Merge'; properties = [ordered]@{ tags = $Tags } }
}

function Get-SIImageUpdateJobBody {
    <#
        PURE. caj-si-image-update made from the updater job (-UpdaterJob, ARM GET shape): its location, environment, user-assigned
        identity (live ones only), registries and image; the command the vendored tool; the IU_* environment; a timer of the
        Cron, one execution at a time. -CurrentJob: its tags are kept (the tool's own state lives in them: invardia-iu-*).
        -Stage '' = the current job's IU_STAGE is kept. Returns @{ Ok; Body; Image; Problem; IdentityLines }.
    #>
    param($UpdaterJob, [Parameter(Mandatory)][string]$MapEnvValue, [AllowEmptyString()][string]$Stage = '', [ValidateSet('pro', 'community')][string]$Channel = 'pro',
          [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$Registry,
          $CurrentJob = $null, $LiveIdentities = $null, [string]$UpdaterName = 'caj-si-updater', [AllowEmptyString()][string]$AgentPool = '',
          [AllowEmptyString()][string]$Image = '', [ValidateSet('', 'on', 'off', 'hook')][string]$Report = '')
    # -Image (tool 1.1.0): the image the job keeps instead of the updater's -- the one the shared update gave it itself, or the
    # released one the updater put back (Invoke-SIImageUpdateJobEnsure decides); named by its digest, IU_IMAGE_DIGEST goes with it
    $n = Get-SIImageUpdateJobNames
    $no = { param($p) [pscustomobject]@{ Ok = $false; Body = $null; Image = ''; Problem = $p; IdentityLines = @() } }
    if (-not $UpdaterJob) { return (& $no ('the updater job {0} is not there' -f $UpdaterName)) }
    $c0 = @(Get-SIIuProp $UpdaterJob @('properties', 'template', 'containers'))[0]
    # (PowerShell names ignore case: $image below IS the parameter -Image, so whether one was given is kept first)
    $keepsOwnImage = [bool]"$Image".Trim()
    $image = if ("$Image".Trim()) { "$Image".Trim() } else { [string](Get-SIIuProp $c0 @('image')) }
    if (-not $image.Trim()) { return (& $no 'the updater job has no image') }
    $envId = [string](Get-SIIuProp $UpdaterJob @('properties', 'environmentId'))
    if (-not $envId.Trim()) { $envId = [string](Get-SIIuProp $UpdaterJob @('properties', 'managedEnvironmentId')) }
    if (-not $envId.Trim()) { return (& $no 'the updater job names no Container Apps environment') }
    $uenv = @{}; foreach ($e in @(Get-SIIuProp $c0 @('env'))) { if ($e -and -not [string](Get-SIIuProp $e @('secretRef'))) { $uenv[[string](Get-SIIuProp $e @('name'))] = [string](Get-SIIuProp $e @('value')) } }
    if ([string]$uenv['SI_UPDATER_AUTH'] -ne 'ManagedIdentity') { return (& $no 'the updater signs in with a certificate, not its managed identity -- the image update job runs only as the managed identity (Move-SIEngineToLeastPrivilege / the identity move gives it one)') }
    $clientId = "$($uenv['SI_UPDATER_CLIENT_ID'])".Trim()
    if ($clientId -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { return (& $no 'the updater job carries no client id of its identity (SI_UPDATER_CLIENT_ID)') }
    $vault = "$($uenv['SI_UPDATER_KEY_VAULT'])".Trim().ToLowerInvariant()
    if ($vault -notmatch '^[a-z0-9-]{3,24}$') { return (& $no 'the updater job names no Key Vault (SI_UPDATER_KEY_VAULT)') }
    if (-not "$Stage".Trim() -and $CurrentJob) {
        $cc0 = @(Get-SIIuProp $CurrentJob @('properties', 'template', 'containers'))[0]
        foreach ($e in @(Get-SIIuProp $cc0 @('env'))) { if ($e -and [string](Get-SIIuProp $e @('name')) -eq 'IU_STAGE') { $Stage = [string](Get-SIIuProp $e @('value')) } }
    }
    if ("$Stage" -notin 'ring0', 'ring1', 'ring2', 'ring3') { return (& $no 'the install''s update ring is not known yet') }
    $registries = @(@(Get-SIIuProp $UpdaterJob @('properties', 'configuration', 'registries')) | Where-Object { $_ -and -not [string](Get-SIIuProp $_ @('passwordSecretRef')) } | ForEach-Object {
        $r = [ordered]@{ server = [string](Get-SIIuProp $_ @('server')) }
        $ri = [string](Get-SIIuProp $_ @('identity')); if ($ri) { $r.identity = $ri }
        $r })
    $env = @(
        [ordered]@{ name = 'IU_IMAGE_MAP'; value = $MapEnvValue }
        [ordered]@{ name = 'IU_CHANNEL'; value = $Channel }
        [ordered]@{ name = 'IU_STAGE'; value = $Stage }
        [ordered]@{ name = 'IU_SUBSCRIPTION'; value = $SubscriptionId }
        [ordered]@{ name = 'IU_RESOURCE_GROUP'; value = $ResourceGroup }
        [ordered]@{ name = 'IU_SELF_JOB'; value = $n.Job }
        [ordered]@{ name = 'IU_CLIENT_ID'; value = $clientId }
        [ordered]@{ name = 'IU_REGISTRY'; value = $Registry }
        [ordered]@{ name = 'IU_INSTALL_KEY_SECRET'; value = ('https://{0}.vault.azure.net/secrets/{1}' -f $vault, $n.KeySecret) }
        # a private registry builds on its own pool (its shared agents are refused): the tool names it on every build it starts
        if ("$AgentPool".Trim()) { [ordered]@{ name = 'IU_ACR_AGENT_POOL'; value = "$AgentPool".Trim() } }
        # may the job report its status to Invardia (the customer's setting)? Only 'on' sends; off or not there = images are updated as before, no report
        if ($Report) { [ordered]@{ name = 'IU_REPORT'; value = $(if ($Report -eq 'on') { 'on' } else { 'off' }) } }
        # 'hook' (tool 1.2.5, SI #1713): the tool asks SecurityInsight's own script at every run, which reads the customer's setting itself --
        # so an "off" always arrives. IU_REPORT stays off beside it: 1.2.5 ignores it then, and an older tool (after a put-back) knows no hook
        # and must not send. The script needs only the database the updater names (names, no secret): DATA-SI3-030, the telemetry
        # and the consent settings are read from that database, never copied onto the job
        if ($Report -eq 'hook') {
            [ordered]@{ name = 'IU_REPORT_HOOK'; value = $n.ReportHook }
            foreach ($x in 'SI_UPDATER_PRO_SQL_SERVER', 'SI_UPDATER_PRO_SQL_DATABASE') { if ("$($uenv[$x])".Trim()) { [ordered]@{ name = $x; value = "$($uenv[$x])".Trim() } } }
        }
        # the random start of its run (tool 1.2.4; not there = the tool's own 0-60 s): a value set on the job is kept
        if ("$(Get-SIImageUpdateStartJitter -Job $CurrentJob)") { [ordered]@{ name = 'IU_START_JITTER_SEC'; value = (Get-SIImageUpdateStartJitter -Job $CurrentJob) } }
        # an image named by its digest carries it (as the tool and every other SecurityInsight write leave it)
        if ((Get-Command -Name Get-SIImageRefDigest -ErrorAction SilentlyContinue) -and (Get-SIImageRefDigest -Image $image)) { [ordered]@{ name = 'IU_IMAGE_DIGEST'; value = (Get-SIImageRefDigest -Image $image) } }
    )
    $ident = Get-SIIuProp $UpdaterJob @('identity')
    $uaKeys = @(Get-SIIuKeys (Get-SIIuProp $ident @('userAssignedIdentities')))
    $idLines = @()
    if ($LiveIdentities -and (Get-Command -Name Select-SILiveIdentityKeys -ErrorAction SilentlyContinue)) { $sel = Select-SILiveIdentityKeys -Keys $uaKeys -Live $LiveIdentities -Name $n.Job; $uaKeys = @($sel.Keep); $idLines = @($sel.Lines) }
    if (-not $uaKeys.Count) { return (& $no 'the updater job has no user-assigned identity') }
    # the tags: the current job's (the tool's state invardia-iu-* lives there -- a PUT replaces tags), then SI's own
    $tags = [ordered]@{}
    foreach ($k in @(Get-SIIuKeys (Get-SIIuProp $CurrentJob @('tags')))) { if ($k -ne $n.SpecTag) { $tags[$k] = ConvertTo-SITagText (Get-SIIuProp $CurrentJob @('tags', $k)) } }
    $tags['product'] = 'securityinsight'; $tags[$n.TagName] = $n.TagValue
    # on the updater's image (no -Image: none is kept) the version mark is the updater's too -- the mark of the image before would group the job
    # under the earlier version, and the shared update could build that old code again
    if (-not $keepsOwnImage) {
        $uv = if ($image -match ':v(\d+(?:\.\d+){2,3})-[0-9A-Za-z]+$') { $Matches[1] } else { ConvertTo-SITagText (Get-SIIuProp $UpdaterJob @('tags', 'invardia-code-version')) }
        if ("$uv" -match '^\d+(\.\d+){2,3}$') { $tags['invardia-code-version'] = "$uv"; $tags['invardia-image'] = 'updater' }
    }    $ua = [ordered]@{}; foreach ($k in $uaKeys) { $ua[$k] = [ordered]@{} }
    $cfg = [ordered]@{
        triggerType = 'Schedule'; replicaTimeout = $n.RunLimit; replicaRetryLimit = 0
        scheduleTriggerConfig = [ordered]@{ cronExpression = $n.Cron; parallelism = 1; replicaCompletionCount = 1 }
    }
    if ($registries.Count) { $cfg.registries = $registries }
    $body = [ordered]@{
        location   = [string](Get-SIIuProp $UpdaterJob @('location'))
        tags       = $tags
        identity   = [ordered]@{ type = 'UserAssigned'; userAssignedIdentities = $ua }
        properties = [ordered]@{
            environmentId = $envId
            configuration = $cfg
            template      = [ordered]@{ containers = @([ordered]@{ name = $n.Container; image = $image; command = @('pwsh', '-NoProfile', '-NonInteractive', '-File', $n.Entry); resources = [ordered]@{ cpu = $n.Cpu; memory = $n.Memory }; env = $env }) }
        }
    }
    $tags[$n.SpecTag] = Get-SIImageUpdateJobFingerprint -Body $body
    [pscustomobject]@{ Ok = $true; Body = $body; Image = $image; Problem = ''; IdentityLines = [string[]]$idLines }
}

function Get-SIImageUpdateStartJitter {
    <# PURE. IU_START_JITTER_SEC as the job has it (one plain whole number the tool takes: 0 = no wait, at most 120 seconds); anything else = ''. #>
    param($Job)
    $c0 = @(Get-SIIuProp $Job @('properties', 'template', 'containers'))[0]
    $e = @(@(Get-SIIuProp $c0 @('env')) | Where-Object { $_ -and [string](Get-SIIuProp $_ @('name')) -ceq 'IU_START_JITTER_SEC' })
    if ($e.Count -ne 1 -or [string](Get-SIIuProp $e[0] @('secretRef'))) { return '' }
    $v = [string](Get-SIIuProp $e[0] @('value'))
    if ($v -match '^\d{1,3}\z' -and [int]$v -le 120) { $v } else { '' }
}

function Get-SIImageUpdateLayerKind {
    <# PURE. Is -Entry (a secret / volume / env / mount of the job) the customer CA layer's own -- never a difference here. #>
    param([Parameter(Mandatory)][ValidateSet('Secret', 'Volume', 'Env', 'Mount')][string]$Kind, $Entry)
    [bool]((Get-Command -Name ('Test-SICustomerTrustLayer' + $Kind) -ErrorAction SilentlyContinue) -and (& ('Test-SICustomerTrustLayer' + $Kind) $Entry))
}

function Test-SIImageUpdateLayerMayStay {
    <# May a write of the job carry the customer CA layer it has? Only where its Container Apps environment is internal in a
       subnet, and no vault of the install carries setup's removal marker. A read that fails = not carried (the layer's own
       step puts it back on its next run). #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)]$Job, [Parameter(Mandatory)][string]$ResourceGroupId)
    try {
        $envId = [string](Get-SIIuProp $Job @('properties', 'environmentId')); if (-not $envId) { return $false }
        $cae = & $Arm 'GET' $envId $null (Get-SIImageUpdateJobNames).AppApi
        if (-not [string](Get-SIIuProp $cae @('properties', 'vnetConfiguration', 'infrastructureSubnetId')) -or (Get-SIIuProp $cae @('properties', 'vnetConfiguration', 'internal')) -ne $true) { return $false }
        $kv = & $Arm 'GET' ('{0}/providers/Microsoft.KeyVault/vaults' -f $ResourceGroupId) $null '2023-07-01'
        -not (Test-SICustomerTrustRemovalMarked -Vaults @(Get-SIIuProp $kv @('value')))
    } catch { $false }
}

function Get-SIImageUpdateJobFingerprint {
    <# PURE. What the job must be, as one short hash: identities, env, registries, command, timer, run limit, size (not the image, not the customer CA layer). #>
    param([Parameter(Mandatory)]$Body)
    $ids = @(Get-SIIuKeys (Get-SIIuProp $Body @('identity', 'userAssignedIdentities')) | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object)
    $c0 = @(Get-SIIuProp $Body @('properties', 'template', 'containers'))[0]
    # (IU_IMAGE_DIGEST follows the image, which is not part of the fingerprint either; IU_START_JITTER_SEC is the job's own, never SecurityInsight's)
    $env = @(@(Get-SIIuProp $c0 @('env')) | Where-Object { $_ -and -not (Get-SIImageUpdateLayerKind -Kind Env -Entry $_) -and [string](Get-SIIuProp $_ @('name')) -cnotin 'IU_IMAGE_DIGEST', 'IU_START_JITTER_SEC' } | ForEach-Object { '{0}={1}' -f [string](Get-SIIuProp $_ @('name')), [string](Get-SIIuProp $_ @('value')) } | Sort-Object)
    $cfg = Get-SIIuProp $Body @('properties', 'configuration')
    $reg = @(@(Get-SIIuProp $cfg @('registries')) | Where-Object { $_ } | ForEach-Object { '{0}>{1}' -f [string](Get-SIIuProp $_ @('server')), ([string](Get-SIIuProp $_ @('identity'))).ToLowerInvariant() } | Sort-Object)
    $txt = 'ids:{0}|env:{1}|reg:{2}|cmd:{3}|cron:{4}|limit:{5}|cpu:{6}|mem:{7}' -f ($ids -join ','), ($env -join ';'), ($reg -join ','), (@(Get-SIIuProp $c0 @('command')) -join ' '),
           [string](Get-SIIuProp $cfg @('scheduleTriggerConfig', 'cronExpression')), [string](Get-SIIuProp $cfg @('replicaTimeout')), [string](Get-SIIuProp $c0 @('resources', 'cpu')), [string](Get-SIIuProp $c0 @('resources', 'memory'))
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { (($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($txt)) | Select-Object -First 8 | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $sha.Dispose() }
}

function Compare-SIImageUpdateJob {
    <#
        PURE. The WHOLE job as ARM returns it (-Job) against the one SecurityInsight writes (-Body): the containers (exactly one:
        its name, image, command, arguments, every variable with its value and kind, mounts, probes, size), init containers,
        volumes, secrets, registries, identities, the environment, the trigger (type, timer, one at a time), the limits and SI's
        own tags. Only the customer CA layer's own entries are not counted. A tag's word for what the job is counts for nothing.
        Returns @(@{ Text; Own }) -- Own = $true: a value SecurityInsight itself changes from run to run (the image, the map, the
        ring, the edition, the build pool, the size); $false: one it writes once and never changes. Empty = the same.
    #>
    param([Parameter(Mandatory)]$Job, [Parameter(Mandatory)]$Body)
    $n = Get-SIImageUpdateJobNames
    $out = [System.Collections.Generic.List[object]]::new()
    $add = { param([string]$t, [bool]$own = $false) $out.Add([pscustomobject]@{ Text = $t; Own = $own }) }
    $p = { param($o, [string[]]$x) Get-SIIuProp $o $x }
    $lst = { param($o, [string[]]$x) @(@(Get-SIIuProp $o $x) | Where-Object { $null -ne $_ }) }
    $safe = { param($v) $s = "$v" -replace '[^\w./:@-]', '?'; if ($s.Length -gt 80) { $s.Substring(0, 80) } else { $s } }
    $seq = { param($a) (@($a | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ }) -join [string][char]31) }
    $jt = & $p $Job @('properties', 'template'); $bt = & $p $Body @('properties', 'template')
    $jcs = @(& $lst $jt @('containers')); $bc = @(& $lst $bt @('containers'))[0]
    if ($jcs.Count -ne 1) { & $add ('it has {0} containers, not one' -f $jcs.Count) }
    $jc = $jcs[0]
    if (@(& $lst $jt @('initContainers')).Count) { & $add 'it has an init container' }
    if (@(@(& $lst $jt @('volumes')) | Where-Object { -not (Get-SIImageUpdateLayerKind -Kind Volume -Entry $_) }).Count) { & $add 'it has a volume' }
    if ([string](& $p $jc @('name')) -cne [string](& $p $bc @('name'))) { & $add ('its container is named {0}' -f (& $safe (& $p $jc @('name')))) }
    if ([string](& $p $jc @('image')) -cne [string](& $p $bc @('image'))) { & $add ('its image is {0}, not the updater''s' -f (& $safe (& $p $jc @('image')))) $true }
    if ((& $seq (& $p $jc @('command'))) -cne (& $seq (& $p $bc @('command')))) { & $add 'its command is not the shared image update' }
    if ((& $seq (& $p $jc @('args'))) -cne (& $seq (& $p $bc @('args')))) { & $add 'it has arguments' }
    if (@(@(& $lst $jc @('volumeMounts')) | Where-Object { -not (Get-SIImageUpdateLayerKind -Kind Mount -Entry $_) }).Count) { & $add 'its container has a mount' }
    if (@(& $lst $jc @('probes')).Count) { & $add 'its container has a probe' }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $num = { param($v) $d = 0.0; if ([double]::TryParse([string]$v, [Globalization.NumberStyles]::Float, $inv, [ref]$d)) { $d } else { -1.0 } }
    if ((& $num (& $p $jc @('resources', 'cpu'))) -ne (& $num (& $p $bc @('resources', 'cpu'))) -or [string](& $p $jc @('resources', 'memory')) -ne [string](& $p $bc @('resources', 'memory'))) { & $add ('its size is {0} CPU / {1}' -f (& $safe (& $p $jc @('resources', 'cpu'))), (& $safe (& $p $jc @('resources', 'memory')))) $true }
    # the environment: every name once, every value and kind
    # (SI_TELEMETRY_ENABLED and the two consent names: written by releases before DATA-SI3-030 -- still SecurityInsight's own, so a
    # job that carries them is put right, never reported as someone else's change)
    $ownEnv = @('IU_IMAGE_MAP', 'IU_STAGE', 'IU_CHANNEL', 'IU_ACR_AGENT_POOL', 'IU_IMAGE_DIGEST', 'IU_REPORT', 'IU_START_JITTER_SEC',
        'IU_REPORT_HOOK', 'SI_UPDATER_PRO_SQL_SERVER', 'SI_UPDATER_PRO_SQL_DATABASE', 'SI_TELEMETRY_ENABLED', 'SI_CFG_SI_Invardia_Connect', 'SI_INVARDIA_CONNECT')
    $want = [ordered]@{}; foreach ($e in @(& $lst $bc @('env'))) { if (-not (Get-SIImageUpdateLayerKind -Kind Env -Entry $e)) { $want[[string](& $p $e @('name'))] = [string](& $p $e @('value')) } }
    $seen = @{}
    foreach ($e in @(& $lst $jc @('env'))) {
        if (Get-SIImageUpdateLayerKind -Kind Env -Entry $e) { continue }
        $en = [string](& $p $e @('name'))
        if ($seen.ContainsKey($en)) { & $add ('its variable {0} is given twice' -f (& $safe $en)); continue }
        $seen[$en] = 1
        if (-not $want.Contains($en)) { & $add ('it has the variable {0}' -f (& $safe $en)) ($ownEnv -ccontains $en) }
        elseif ([string](& $p $e @('secretRef'))) { & $add ('its variable {0} is a secret reference' -f $en) }
        elseif ([string](& $p $e @('value')) -cne $want[$en]) { & $add ('its variable {0} has another value' -f $en) ($ownEnv -ccontains $en -and $en -cne 'IU_REPORT_HOOK') }   # another script path is never SecurityInsight's own change
    }
    foreach ($en in @($want.Keys)) { if (-not $seen.ContainsKey($en)) { & $add ('its variable {0} is missing' -f $en) ($ownEnv -ccontains $en) } }
    $jf = & $p $Job @('properties', 'configuration'); $bf = & $p $Body @('properties', 'configuration')
    foreach ($s in @(& $lst $jf @('secrets'))) { if (-not (Get-SIImageUpdateLayerKind -Kind Secret -Entry $s)) { & $add ('it has the secret {0}' -f (& $safe (& $p $s @('name')))) } }
    $rk = { param($o) (@(@(& $lst $o @('registries')) | ForEach-Object { '{0}|{1}|{2}|{3}' -f ([string](& $p $_ @('server'))).ToLowerInvariant(), ([string](& $p $_ @('identity'))).ToLowerInvariant(), [string](& $p $_ @('passwordSecretRef')), [string](& $p $_ @('username')) } | Sort-Object) -join ';') }
    if ((& $rk $jf) -cne (& $rk $bf)) { & $add 'its registries are not the updater''s' }
    $ik = { param($o) (@(Get-SIIuKeys (& $p $o @('identity', 'userAssignedIdentities')) | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object) -join ';') }
    if ((& $ik $Job) -cne (& $ik $Body)) { & $add 'its identities are not the updater''s' }
    if ([string](& $p $Job @('identity', 'type')) -match '(?i)SystemAssigned') { & $add 'it has a system-assigned identity' }
    $je = [string](& $p $Job @('properties', 'environmentId')); if (-not $je) { $je = [string](& $p $Job @('properties', 'managedEnvironmentId')) }
    if ($je -and $je -ine [string](& $p $Body @('properties', 'environmentId'))) { & $add 'it runs in another Container Apps environment' }
    if ([string](& $p $jf @('triggerType')) -ne 'Schedule') { & $add ('its trigger is {0}, not its timer' -f (& $safe (& $p $jf @('triggerType')))) }
    foreach ($k in 'manualTriggerConfig', 'eventTriggerConfig') { if ($null -ne (& $p $jf @($k))) { & $add ('it has a {0}' -f $k) } }
    if ((([string](& $p $jf @('scheduleTriggerConfig', 'cronExpression'))).Trim() -replace '\s+', ' ') -ne $n.Cron) { & $add ('its timer is not ''{0}''' -f $n.Cron) }
    foreach ($k in 'parallelism', 'replicaCompletionCount') { if ([string](& $p $jf @('scheduleTriggerConfig', $k)) -ne [string](& $p $bf @('scheduleTriggerConfig', $k))) { & $add ('its {0} is {1}' -f $k, (& $safe (& $p $jf @('scheduleTriggerConfig', $k)))) } }
    foreach ($k in 'replicaTimeout', 'replicaRetryLimit') { if ([string](& $p $jf @($k)) -ne [string](& $p $bf @($k))) { & $add ('its {0} is {1}, not {2}' -f $k, (& $safe (& $p $jf @($k))), [string](& $p $bf @($k))) } }
    foreach ($k in 'product', $n.TagName) { if ([string](& $p $Job @('tags', $k)) -cne [string](& $p $Body @('tags', $k))) { & $add ('its tag {0} is not SecurityInsight''s' -f $k) $true } }
    $out.ToArray()
}

function Test-SIImageUpdateJobReadBack {
    <# PURE. Is the job as ARM returns it the one -Body describes: there, made, and the same in every part (Compare-SIImageUpdateJob)? @{ Ok; Problem; Diff } #>
    param($Job, [Parameter(Mandatory)]$Body)
    if (-not $Job) { return [pscustomobject]@{ Ok = $false; Problem = 'it is not there'; Diff = @() } }
    $d = @(Compare-SIImageUpdateJob -Job $Job -Body $Body)
    $ps = [string](Get-SIIuProp $Job @('properties', 'provisioningState'))
    $txt = @($d | ForEach-Object { $_.Text }); if ($ps -and $ps -ne 'Succeeded') { $txt = @(('Azure shows {0}' -f $ps)) + $txt }
    [pscustomobject]@{ Ok = (-not $txt.Count); Problem = ($txt -join '; '); Diff = $d }
}

function Test-SIImageUpdateJobMayBeMade {
    <#
        THE ONE DECISION whether caj-si-image-update may be MADE at this install (a job that is there already is kept right
        without it): the updater job is there and signs in as its managed identity, the install has its Invardia install key and
        its update ring is known. The engine identity's job right on the whole resource group is read live from Azure
        (Get-SIEngineJobRgRightState, SI-EngineJobGrants.ps1) and is a WARNING only (owner 2026-12-18: a rights check may warn
        but never blocks an image update): any answer but 'yes' -- 'no', 'unknown', another answer, an error, an image without
        that function -- = Ok with Warn (si-upd-0821). Asked last, so nothing is read where another condition fails.
        Every further condition for making the job belongs here, and nowhere else. Reads only (-Arm, as the ensure's; -Sql: the
        recorded engine identity is checked too). @{ Ok; Why; Warn }. Never throws.
    #>
    param([AllowNull()]$UpdaterJob, [AllowEmptyString()][string]$Stage = '', [bool]$HasInstallKey = $false, [string]$UpdaterName = 'caj-si-updater',
          [scriptblock]$Arm, [string]$SubscriptionId = '', [string]$ResourceGroup = '', [scriptblock]$Sql)
    $no = { param($w) [pscustomobject]@{ Ok = $false; Why = $w; Warn = '' } }
    if (-not $UpdaterJob) { return (& $no ('the updater job {0} is not there' -f $UpdaterName)) }
    if (-not $HasInstallKey) { return (& $no 'this install has no Invardia install key yet -- made once it has one') }
    $c0 = @(Get-SIIuProp $UpdaterJob @('properties', 'template', 'containers'))[0]
    $auth = [string](@(@(Get-SIIuProp $c0 @('env')) | Where-Object { $_ -and [string](Get-SIIuProp $_ @('name')) -ceq 'SI_UPDATER_AUTH' } | ForEach-Object { [string](Get-SIIuProp $_ @('value')) })[0])
    if ($auth -cne 'ManagedIdentity') { return (& $no 'the updater signs in with a certificate, not its managed identity -- the image update job runs only as the managed identity') }
    if ("$Stage" -notin 'ring0', 'ring1', 'ring2', 'ring3') { return (& $no 'the install''s update ring is not known yet') }
    # owner 2026-12-18 (relayed by Invardia: "it is blocking rollouts more than it protects"): the engine's job right on the
    # resource group is a WARNING (si-upd-0821), never a reason not to make the job. The updater takes that right off only after
    # this job has run green at the install (SI-EngineJobGrants.ps1 Invoke-SIEngineJobRgRightRemove).
    $code = 'si-upd-0821'
    $warn = { param($head) [pscustomobject]@{ Ok = $true; Why = ''; Warn = ('{0} ({1}) -- the image update job is made all the same; the engine''s right on the whole resource group is taken off once this job has run green' -f $head, $code) } }
    if (-not (Get-Command -Name Get-SIEngineJobRgRightState -ErrorAction SilentlyContinue)) { return (& $warn 'whether the engine identity can still change every job of the resource group cannot be checked in this image') }
    if (-not $Arm) { return (& $warn 'whether the engine identity can still change every job of the resource group was not checked (no sign-in to Azure)') }
    $gone = ''; $why = ''
    try {
        # (its -Arm carries the api-version in the path; the ensure's takes it on its own -- another name: the callee has an $Arm too)
        $iuArm4 = $Arm
        $a = @{ SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup
                Arm = { param([string]$Method, [string]$Path, $Body) & $iuArm4 $Method $Path $Body ([regex]::Match($Path, '[?&]api-version=([^&]+)').Groups[1].Value) } }
        if ($Sql) { $a.Sql = $Sql }
        $st = @(Get-SIEngineJobRgRightState @a)
        if ($st.Count -eq 1 -and $st[0]) { if ($st[0].Gone -is [string]) { $gone = $st[0].Gone }; $why = "$($st[0].Why)" }
    } catch { $gone = ''; $why = (("$($_.Exception.Message)") -split "`n")[0] }
    if ($gone -cne 'yes') {
        $head = if ($gone -ceq 'no') { 'the engine identity can still change every job of the resource group' } else { 'it could not be read that the engine identity''s job right on the resource group is gone' }
        return (& $warn ('{0}{1}' -f $head, $(if ($why.Trim()) { ' ({0})' -f (($why.Trim() -split "`n")[0]) } else { '' })))
    }
    [pscustomobject]@{ Ok = $true; Why = ''; Warn = '' }
}

function Resolve-SIImageUpdateAgentPool {
    <#
        The build pool the install's image builds run on, decided as every SecurityInsight build decides it
        (SI-AcrBuild.ps1 Resolve-SIAcrAgentPool): the pool the updater job names (SI_UPDATER_ACR_AGENT_POOL), else -- for a
        registry with public access Disabled -- its first agent pool, else '' (the registry's shared agents). Reads only; the
        pool's size is never changed here. Returns @{ Pool; Line } (Line: a private registry whose pool could not be told).
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [AllowNull()]$Registry, [AllowNull()]$UpdaterJob)
    $c0 = @(Get-SIIuProp $UpdaterJob @('properties', 'template', 'containers'))[0]
    $named = [string](@(@(Get-SIIuProp $c0 @('env')) | Where-Object { $_ -and [string](Get-SIIuProp $_ @('name')) -ceq 'SI_UPDATER_ACR_AGENT_POOL' } | ForEach-Object { ([string](Get-SIIuProp $_ @('value'))).Trim() } | Where-Object { $_ })[0])
    if ($named) { return [pscustomobject]@{ Pool = $named; Line = '' } }
    $access = [string](Get-SIIuProp $Registry @('properties', 'publicNetworkAccess'))
    $pool = ''
    if (Get-Command -Name Resolve-SIAcrAgentPool -ErrorAction SilentlyContinue) {
        $rest = { param([string]$Method, [string]$Uri, $Body, [string]$Resource, $Headers)
            $u = [uri]$Uri; $v = [regex]::Match($u.Query, '[?&]api-version=([^&]+)').Groups[1].Value
            $a = & $Arm $Method $u.AbsolutePath $Body $v
            @{ Status = 200; Body = (ConvertTo-Json -InputObject $a -Depth 20 -Compress) } }
        $pool = ([string](Resolve-SIAcrAgentPool -Rest $rest -Registry ([pscustomobject]@{ Id = [string](Get-SIIuProp $Registry @('id')); PublicNetworkAccess = $access }))).Trim()
    }
    [pscustomobject]@{ Pool = $pool; Line = $(if ($access -ieq 'Disabled' -and -not $pool) { 'WARNING: the image update job: the container registry is private and its build pool could not be read -- the job keeps the pool it names; checked again at the next check' } else { '' }) }
}

function Get-SIImageUpdateJobRunning {
    <# The execution of caj-si-image-update that runs now (its name), '' = none; 'unknown' when Azure did not say (then nothing
       is written). One older than its run limit + 10 minutes is a leftover. Its age: the start time Azure gives; without one (or one in the
       future) the minute number in the name of a scheduled execution, as the tool reads it; without that the first time SecurityInsight saw
       it (Get-SIImageUpdateFirstSeen) -- so no answer of Azure counts as running for ever. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$JobPath, [datetime]$NowUtc = [datetime]::UtcNow, [string]$UpdaterJob = 'caj-si-updater')
    $n = Get-SIImageUpdateJobNames
    $now = $NowUtc.ToUniversalTime(); $limit = $n.RunLimit + 600
    try { $ex = & $Arm 'GET' ($JobPath + '/executions') $null $n.AppApi } catch { return 'unknown' }
    $undated = @()
    foreach ($e in @(Get-SIIuProp $ex @('value'))) {
        if (-not $e -or [string](Get-SIIuProp $e @('properties', 'status')) -notin 'Running', 'Processing', 'Unknown') { continue }
        $st = [datetime]::MinValue
        $ok = [datetime]::TryParse((ConvertTo-SITagText (Get-SIIuProp $e @('properties', 'startTime'))), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$st)
        $name = [string](Get-SIIuProp $e @('name'))
        if (-not $ok -or $st.Year -lt 2020 -or $st -gt $now.AddMinutes(10)) {
            $num = [regex]::Match($name, ('^' + [regex]::Escape($n.Job) + '-([0-9]{7,10})$')).Groups[1].Value
            $st = if ($num) { [datetime]::SpecifyKind([datetime]'1970-01-01', [DateTimeKind]::Utc).AddMinutes([double]$num) } else { [datetime]::MinValue }
            if ($st.Year -lt 2020 -or $st -gt $now.AddMinutes(10)) { $undated += $name; continue }
        }
        if (($now - $st).TotalSeconds -gt $limit) { continue }
        return $(if ($name) { $name } else { 'an execution without a name' })
    }
    if ($undated.Count) {
        $seen = Get-SIImageUpdateFirstSeen -Arm $Arm -JobPath $JobPath -UpdaterJob $UpdaterJob -Names $undated -NowUtc $now
        foreach ($name in $undated) { if (($now - [datetime]$seen[$name]).TotalSeconds -le $limit) { return $(if ($name) { $name } else { 'an execution without a name' }) } }
    }
    ''
}

function Get-SIImageUpdateFirstSeen {
    <# When SecurityInsight first saw each of -Names, executions of the image update job without any time of their own: kept in ONE tag of
       the updater job (si-image-update-seen = <8 hex of the name's hash>:<minutes since 1970>;..., a tag merge), so a later run goes on
       counting. A name not there, or with a time in the future = seen now, written; a name that no longer runs is dropped. More than 12
       (a tag holds 256 characters) = one time for all of them. Not writable: $global:SI_ImageUpdateSeen keeps it for this process.
       Returns @{ <name> = <UTC time> }. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$JobPath, [string]$UpdaterJob = 'caj-si-updater',
          [AllowEmptyString()][string[]]$Names = @(), [Parameter(Mandatory)][datetime]$NowUtc)
    $n = Get-SIImageUpdateJobNames; $id = $JobPath.Substring(0, $JobPath.LastIndexOf('/') + 1) + $UpdaterJob
    $zero = [datetime]::SpecifyKind([datetime]'1970-01-01', [DateTimeKind]::Utc); $nowMin = [long][Math]::Floor(($NowUtc.ToUniversalTime() - $zero).TotalMinutes)
    if ($global:SI_ImageUpdateSeen -isnot [hashtable]) { $global:SI_ImageUpdateSeen = @{} }
    $sha = [Security.Cryptography.SHA256]::Create(); $keys = @{}
    foreach ($nm in $Names) { $keys["$nm"] = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("$nm"))) -replace '-', '').Substring(0, 8).ToLowerInvariant() }
    if ($keys.Count -gt 12) { foreach ($nm in @($keys.Keys)) { $keys[$nm] = 'all' } }
    $val = ''; try { $val = [string](Get-SIIuProp (& $Arm 'GET' $id $null $n.AppApi) @('tags', $n.TagSeen)) } catch { $val = '' }
    $had = @{}; foreach ($m in [regex]::Matches($val, '(?:^|;)([0-9a-f]{8}|all):([0-9]{7,9})(?=;|$)')) { $had[$m.Groups[1].Value] = [long]$m.Groups[2].Value }
    $at = [ordered]@{}
    foreach ($k in @($keys.Values | Sort-Object -Unique)) {
        $t = $nowMin
        foreach ($src in $had, $global:SI_ImageUpdateSeen) { if ($src.ContainsKey($k) -and [long]$src[$k] -lt $t) { $t = [long]$src[$k] } }
        $at[$k] = $t; $global:SI_ImageUpdateSeen[$k] = $t
    }
    $new = @($at.Keys | ForEach-Object { '{0}:{1}' -f $_, $at[$_] }) -join ';'
    if ($new -cne $val) { try { $null = & $Arm 'PATCH' ($id + '/providers/Microsoft.Resources/tags/default') (New-SITagMergeBody -Tags ([ordered]@{ $n.TagSeen = $new })) $n.TagsApi } catch { } }
    $out = @{}; foreach ($nm in @($keys.Keys)) { $out[$nm] = $zero.AddMinutes([double]$at[$keys[$nm]]) }
    $out
}
function Test-SIImageUpdateTickNear {
    <# PURE. Is the job's next start (every quarter of an hour) less than 45 s away, or the last one less than 20 s ago (Azure may
       not list that execution yet)? A write then waits. #>
    param([Parameter(Mandatory)][datetime]$NowUtc)
    $s = ($NowUtc.ToUniversalTime().Minute % 15) * 60 + $NowUtc.Second
    ($s -lt 20) -or ($s -gt 855)
}
function Set-SIImageUpdatePhase {
    <#
        The updater's phase marker for the tool (invardia-updater-phase on the updater job; the tool WAITS while it is anything
        but '' / idle / done): 'rolling|<UTC time>' before SecurityInsight changes any image -- written again with the new time while
        it goes on (the tool counts a mark older than 6 hours as left behind) --, 'idle' after it. ONE tag merge, never throws.
        -ReadBack: the mark is read again and must be there. -Arm { param([string]$Method, [string]$Path, $Body, [string]$ApiVersion) }.
        -> $true when written (and read back).
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [string]$UpdaterJob = 'caj-si-updater', [ValidateSet('rolling', 'idle')][string]$Phase = 'idle', [switch]$ReadBack, [datetime]$NowUtc = [datetime]::UtcNow)
    $n = Get-SIImageUpdateJobNames
    $val = if ($Phase -eq 'rolling') { 'rolling|' + $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { $Phase }
    try {
        $id = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs/{2}' -f $SubscriptionId, $ResourceGroup, $UpdaterJob
        $null = & $Arm 'PATCH' ($id + '/providers/Microsoft.Resources/tags/default') (New-SITagMergeBody -Tags ([ordered]@{ $n.TagPhase = $val })) $n.TagsApi
        if ($ReadBack) { return ([string](Get-SIIuProp (& $Arm 'GET' $id $null $n.AppApi) @('tags', $n.TagPhase)) -ceq $val) }
        $true
    } catch { $false }
}

function Get-SIImageUpdateJobKeptImage {
    <#
        Tool 1.1.0 (IMAGE-JOB-SELF-SWAP-1): the image caj-si-image-update KEEPS although it is not the updater's -- '' = it runs the
        updater's image (as before). Kept only when its first container is named by a digest of the updater's repository in the
        install's registry with IU_IMAGE_DIGEST = that digest (Test-SISharedImageMark), AND the registry says what it is:
          * the released image the updater put back (Invoke-SIImageUpdateJobPutBack): its mark si-image-update-putback names the
            release tag the updater runs (si-updater-image) and that digest, and -Digest gives exactly that digest for the tag; or
          * the shared update's own build of it, or its way back (-SharedImage -> Ok; SI-AcrBuild.ps1 Get-SISharedImageState).
        Anything not proven = '' (the updater's image is written, as before). Never throws.
    #>
    param([AllowNull()]$Job, [AllowNull()]$UpdaterJob, [AllowEmptyString()][string]$LoginServer, [scriptblock]$SharedImage, [scriptblock]$Digest)
    try {
        if (-not $Job -or -not $UpdaterJob -or -not "$LoginServer".Trim()) { return '' }
        $n = Get-SIImageUpdateJobNames
        $ji = [string](Get-SIIuProp (@(Get-SIIuProp $Job @('properties', 'template', 'containers'))[0]) @('image'))
        $ui = [string](Get-SIIuProp (@(Get-SIIuProp $UpdaterJob @('properties', 'template', 'containers'))[0]) @('image'))
        if (-not $ji -or $ji -ceq $ui) { return '' }
        $repo = Get-SIImageRefRepo -Image $ui -LoginServer $LoginServer
        if (-not $repo -or -not (Get-Command -Name Test-SISharedImageMark -ErrorAction SilentlyContinue)) { return '' }
        $mk = Test-SISharedImageMark -Resource $Job -LoginServer $LoginServer -Repo $repo
        if (-not $mk.Ok) { return '' }
        $rt = ConvertTo-SITagText (Get-SIIuProp $UpdaterJob @('tags', 'si-updater-image'))
        $pb = ConvertTo-SITagText (Get-SIIuProp $Job @('tags', $n.TagPutBack))
        if ($Digest -and $rt -and $pb -and $pb -ceq ('{0}|{1}' -f $rt, $mk.Digest)) {
            $d = ''; try { $d = "$(& $Digest $LoginServer.Trim().ToLowerInvariant() $repo $rt)".Trim().ToLowerInvariant() } catch { $d = '' }
            if ($d -ceq $mk.Digest) { return $ji }
        }
        if ($SharedImage) { $s = $null; try { $s = & $SharedImage $Job $LoginServer.Trim().ToLowerInvariant() $repo } catch { $s = $null }; if ($s -and $s.Ok) { return $ji } }
        ''
    } catch { '' }
}

function Invoke-SIImageUpdateJobPutBack {
    <#
        Tool 1.1.0 (IMAGE-JOB-SELF-SWAP-1, framework IMAGE-NO-VERSION-1 pt 5): THE UPDATER'S FALLBACK for the job's own image. The
        job rolls itself back to its anchor when its new image breaks; this is for when it cannot. When caj-si-image-update's
        image is NOT the released one (the release the updater runs: its tag si-updater-image, resolved by the registry to a
        digest through -Digest { param($LoginServer, $Repo, $Tag) }) AND
          * its own record invardia-iu-self says broken, OR
          * that record still says swapped (the new image has not passed its own check yet) and its last 3 executions since that record's
            time (the change) all failed. After ok a failed execution is about something else (a group that failed on this set, the sign-in),
            never about the job's own image,
        the released image is written back BY DIGEST: ONE template PATCH of the job's own template (its image, IU_IMAGE_DIGEST),
        tags MERGED (every tag kept; the marks invardia-image / invardia-code-version of the released image, and
        si-image-update-putback = <release tag>|<digest>, so the keeper keeps it), read back. Never while one of its executions
        runs. No new right (the updater already writes this job). Returns @{ Ok; Action = absent | healthy | released | unknown |
        waiting | put-back | failed; Reason; Lines }. -Arm as Invoke-SIImageUpdateJobEnsure. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [Parameter(Mandatory)][string]$AcrName, [string]$UpdaterJob = 'caj-si-updater', [scriptblock]$Digest, [scriptblock]$Now = { [datetime]::UtcNow })
    $n = Get-SIImageUpdateJobNames
    $lines = [System.Collections.Generic.List[string]]::new()
    $res = { param($ok, $a, $why) [pscustomobject]@{ Ok = [bool]$ok; Action = $a; Reason = $why; Lines = $lines.ToArray() } }
    $short = { param($e) (("$($e.Exception.Message)") -split "`n")[0] }
    $utc = { param($v) $t = [datetime]::MinValue; if ($v -is [datetime]) { return $v.ToUniversalTime() }; if ([datetime]::TryParse((ConvertTo-SITagText $v), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$t)) { $t } else { $null } }
    try {
        $rg = '/subscriptions/{0}/resourceGroups/{1}' -f $SubscriptionId, $ResourceGroup
        $path = '{0}/providers/Microsoft.App/jobs/{1}' -f $rg, $n.Job
        $job = & $Arm 'GET' $path $null $n.AppApi
        if (-not $job) { return (& $res $true 'absent' ('the image update job {0} is not at this install' -f $n.Job)) }
        # 1. does anything say its own image broke? (its record, or its last 3 executions since the change)
        $self = ConvertTo-SITagText (Get-SIIuProp $job @('tags', $n.TagSelf))
        $m = [regex]::Match("$self", '^(\d{1,18})\|([a-z]+)\|([^|]+)')
        $state = if ($m.Success) { $m.Groups[2].Value } else { '' }
        $since = if ($m.Success) { & $utc $m.Groups[3].Value } else { $null }
        $why = ''
        if ($state -ceq 'broken') { $why = 'its own record says its new image is broken' }
        elseif ($state -ceq 'swapped' -and $since) {
            $ex = $null; try { $ex = & $Arm 'GET' ($path + '/executions') $null $n.AppApi } catch { $ex = $null }
            $after = @(@(Get-SIIuProp $ex @('value')) | Where-Object { $_ } | ForEach-Object {
                $st = & $utc (Get-SIIuProp $_ @('properties', 'startTime'))
                if ($st -and $st -ge $since) { [pscustomobject]@{ At = $st; Status = [string](Get-SIIuProp $_ @('properties', 'status')) } } } | Sort-Object At -Descending | Select-Object -First 3)
            if ($after.Count -eq 3 -and @($after | Where-Object { $_.Status -in 'Failed', 'Degraded' }).Count -eq 3) { $why = 'its last 3 executions since its image changed failed' }
        }
        if (-not $why) { return (& $res $true 'healthy' ('the image update job {0}: nothing says its own image is broken' -f $n.Job)) }
        # 2. the released image: the release tag the updater runs, by the registry's digest
        $reg = & $Arm 'GET' ('{0}/providers/Microsoft.ContainerRegistry/registries/{1}' -f $rg, $AcrName) $null $n.AcrApi
        $login = [string](Get-SIIuProp $reg @('properties', 'loginServer')); if (-not $login) { $login = ('{0}.azurecr.io' -f $AcrName.ToLowerInvariant()) }
        $login = $login.Trim().ToLowerInvariant()
        $upd = & $Arm 'GET' ('{0}/providers/Microsoft.App/jobs/{1}' -f $rg, $UpdaterJob) $null $n.AppApi
        $rt = ConvertTo-SITagText (Get-SIIuProp $upd @('tags', 'si-updater-image'))
        $ji = [string](Get-SIIuProp (@(Get-SIIuProp $job @('properties', 'template', 'containers'))[0]) @('image'))
        $repo = Get-SIImageRefRepo -Image ([string](Get-SIIuProp (@(Get-SIIuProp $upd @('properties', 'template', 'containers'))[0]) @('image'))) -LoginServer $login
        if (-not $repo) { $repo = Get-SIImageRefRepo -Image $ji -LoginServer $login }
        $unk = { param($w) $lines.Add(('WARNING: the image update job {0}: {1} and the released image could not be told ({2}) -- not put back; the next check tries again' -f $n.Job, $why, $w)); & $res $false 'unknown' $lines[$lines.Count - 1] }
        if ($rt -notmatch '^v(\d+(?:\.\d+){2,3})-[A-Za-z0-9]+$') { return (& $unk 'the updater names no release tag') }
        $ver = $Matches[1]
        if (-not $repo) { return (& $unk 'the updater''s repository is not in the install''s registry') }
        if (-not $Digest) { return (& $unk 'the registry is not read in this run') }
        $dg = ''; try { $dg = "$(& $Digest $login $repo $rt)".Trim().ToLowerInvariant() } catch { return (& $unk (& $short $_)) }
        if ($dg -notmatch '^sha256:[0-9a-f]{64}$') { return (& $unk ('the registry gives no digest for {0}:{1}' -f $repo, $rt)) }
        $rel = '{0}/{1}@{2}' -f $login, $repo, $dg
        if ($ji -ceq $rel -or $ji -ceq ('{0}/{1}:{2}' -f $login, $repo, $rt) -or ((Get-SIImageRefDigest -Image $ji) -ceq $dg -and (Get-SIImageRefRepo -Image $ji -LoginServer $login) -ceq $repo)) {
            return (& $res $true 'released' ('the image update job {0} runs the released image {1}:{2}' -f $n.Job, $repo, $rt)) }
        # 3. never while it runs
        $run = Get-SIImageUpdateJobRunning -Arm $Arm -JobPath $path -NowUtc ([datetime](& $Now)) -UpdaterJob $UpdaterJob
        if ($run) { return (& $res $true 'waiting' ('the image update job {0}: {1}; it is put back on the released image when it does not run ({2})' -f $n.Job, $why, $run)) }
        # 4. ONE template PATCH by digest, tags merged
        $tpl = ConvertTo-Json -InputObject (Get-SIIuProp $job @('properties', 'template')) -Depth 60 | ConvertFrom-Json
        $c0 = @($tpl.containers)[0]
        $c0.image = $rel
        Update-SIContainerImageDigestEnv -Container $c0
        foreach ($c in (@($tpl.containers) + @($tpl.initContainers))) {
            if (-not $c) { continue }
            if ($c.PSObject.Properties['resources'] -and $c.resources -and $c.resources.PSObject.Properties['ephemeralStorage']) { $c.resources.PSObject.Properties.Remove('ephemeralStorage') }
            if ($c.PSObject.Properties['imageType'] -and ([string]$c.imageType -in '', 'ContainerImage')) { $c.PSObject.Properties.Remove('imageType') }
        }
        $tags = Get-SIImageMarkTags -Tags (Get-SIIuProp $job @('tags')) -Image $rel -CodeVersion $ver
        $tags[$n.TagPutBack] = '{0}|{1}' -f $rt, $dg
        $body = [ordered]@{ tags = $tags; properties = [ordered]@{ template = $tpl } }
        try { $null = & $Arm 'PATCH' $path $body $n.AppApi }
        catch { $lines.Add(('WARNING: the image update job {0}: {1}; putting the released image back was refused ({2}) -- the next check tries again' -f $n.Job, $why, (& $short $_))); return (& $res $false 'failed' $lines[$lines.Count - 1]) }
        # READ BACK
        $back = & $Arm 'GET' $path $null $n.AppApi
        $bc = @(Get-SIIuProp $back @('properties', 'template', 'containers'))[0]
        $bd = @(@(Get-SIIuProp $bc @('env')) | Where-Object { $_ -and [string](Get-SIIuProp $_ @('name')) -ceq 'IU_IMAGE_DIGEST' } | ForEach-Object { [string](Get-SIIuProp $_ @('value')) })
        if ([string](Get-SIIuProp $bc @('image')) -cne $rel -or $bd.Count -ne 1 -or $bd[0] -cne $dg) {
            $lines.Add(('WARNING: the image update job {0}: {1}; the released image was written back but does not read back -- the next check tries again' -f $n.Job, $why)); return (& $res $false 'failed' $lines[$lines.Count - 1]) }
        & $res $true 'put-back' ('the image update job {0} was put back on the released image {1}:{2} by its digest ({3}; read back) -- its next execution runs it' -f $n.Job, $repo, $rt, $why)
    } catch { $lines.Add(('WARNING: the image update job could not be checked for a put-back ({0}) -- the next check tries again' -f (& $short $_))); & $res $false 'failed' $lines[$lines.Count - 1] }
}

function Invoke-SIImageUpdateJobEnsure {
    <#
        KEEPS caj-si-image-update RIGHT and its inputs true (the file header). Never throws; nothing here holds or fails an update.
        Steps: the registry's mode (si-upd-0815 warning), the install's jobs and apps read (what runs an SI image, and the version
        each one's image was built from), their tags merged where they differ, the updater's phase marker (-Phase; '' = not
        touched: the caller holds it), then the job: the WHOLE job as Azure has it compared with the one written here. The same =
        left alone ('kept'). Different = said, and ONE PUT, read back in every part -- never while an execution of the job runs
        (waited for up to -WaitSeconds, then left to the next check: 'waiting'), the customer CA layer and the tool's state tags
        (invardia-iu-*) carried as they are read right before the write.
        -Arm { param([string]$Method, [string]$Path, $Body, [string]$ApiVersion) } -- GET answers $null for not found.
        -Stage: ring0..ring3 ('' = keep the job's); -Channel pro | community ('' = keep the job's); -HasInstallKey: the install
        key is in the vault ($null = not known in this run: a job that is not there is not made, Action 'not-known'); -OnlyExisting: a job that is not there is not made (the check between two updates); -JobOnly: the job
        itself only -- no tag of another resource is written (an update may be changing them now).
        -Sql { param($Query, $Params, $Mode) } (optional): the Pro database, for the engine identity recorded there.
        -Now / -Sleep / -Polls: test seams. Returns @{ Ok; Action = kept | made | updated | waiting | absent | plan | not-ready |
        failed; Reason; Lines (warnings and tag lines); Changed (the differences SecurityInsight did not make) }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [Parameter(Mandatory)][string]$AcrName, [string]$UpdaterJob = 'caj-si-updater', [AllowEmptyString()][string]$Stage = '',
          [ValidateSet('pro', 'community', '')][string]$Channel = 'pro', [AllowEmptyString()][string]$Version = '', [AllowNull()][object]$HasInstallKey = $true,
          [string]$MapJson, [switch]$WhatIf, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [int]$Polls = 30, $LiveIdentities = $null,
          [ValidateSet('idle', '')][string]$Phase = 'idle', [switch]$OnlyExisting, [switch]$JobOnly, [int]$WaitSeconds = (Get-SIImageUpdateJobNames).WriteWait, [scriptblock]$Now = { [datetime]::UtcNow }, [scriptblock]$Sql,
          [scriptblock]$SharedImage, [scriptblock]$Digest, [ValidateSet('', 'on', 'off', 'unknown', 'hook')][string]$Report = '')
    # -Report (tool 1.2.2, Invardia ruling 2026-12-18): does the customer let the job report its status to Invardia (the setting
    # SI_Telemetry_Enabled)? on / off = IU_REPORT on the job; unknown (the setting could not be read now) or '' (not asked) = the job keeps
    # the value it has. The tool sends only on 'on': no value = no report, never one against the customer's choice. 'hook' (tool 1.2.5) =
    # IU_REPORT off and the tool asks SI-ImageJobReportAnswer.ps1 at every run (IU_REPORT_HOOK), and that script reads the setting itself
    # tool 1.1.0 (IMAGE-JOB-SELF-SWAP-1): the job's OWN image is kept when it is not the updater's but one of these, each read
    # from the registry: -SharedImage { param($Job, $LoginServer, $Repo) } -> @{ Ok } (the shared update's own build / way back
    # of it, SI-AcrBuild.ps1 Get-SISharedImageState), or the released image the updater put back (Invoke-SIImageUpdateJobPutBack:
    # its mark names the release the updater runs, and -Digest { param($LoginServer, $Repo, $Tag) } gives that release's digest)
    $n = Get-SIImageUpdateJobNames
    $lines = [System.Collections.Generic.List[string]]::new(); $changed = [System.Collections.Generic.List[string]]::new()
    $res = { param($ok, $a, $why) [pscustomobject]@{ Ok = $ok; Action = $a; Reason = $why; Lines = $lines.ToArray(); Changed = $changed.ToArray() } }
    try {
        if (-not $MapJson) { $MapJson = Get-SIImageMapText }
        $rg = '/subscriptions/{0}/resourceGroups/{1}' -f $SubscriptionId, $ResourceGroup
        $base = '{0}/providers/Microsoft.App/jobs' -f $rg
        $path = '{0}/{1}' -f $base, $n.Job
        # its read: a job Azure answers 404 for is not there ($null); any other failure of the read THROWS and is said with its own
        # reason below (never taken for "not there") -- so a line says which of the two it was
        $cur = $null
        try { $cur = & $Arm 'GET' $path $null $n.AppApi }
        catch { return (& $res $false 'failed' ('WARNING: the image update job {0} could not be read ({1}) -- nothing was written; the next check tries again' -f $n.Job, (("$($_.Exception.Message)") -split "`n")[0])) }
        if ($OnlyExisting -and -not $cur) { return (& $res $true 'absent' ('the image update job {0} is not at this install (its read answered not found)' -f $n.Job)) }
        if (-not $cur) { $lines.Add(('the image update job {0}: its read answered not found (404) -- it is made' -f $n.Job)) }
        # 1. the registry: its login server, and the mode warning (si-upd-0815; never a failure)
        $reg = & $Arm 'GET' ('{0}/providers/Microsoft.ContainerRegistry/registries/{1}' -f $rg, $AcrName) $null $n.AcrApi
        if (-not $reg) { return (& $res $true 'not-ready' ('the image update job {0}: the registry {1} was not found -- checked again at the next update' -f $n.Job, $AcrName)) }
        $abac = Test-SIRegistryAbacMode -Registry $reg
        if ($abac.Abac) { $lines.Add($abac.Line) }
        $login = [string](Get-SIIuProp $reg @('properties', 'loginServer')); if (-not $login) { $login = ('{0}.azurecr.io' -f $AcrName.ToLowerInvariant()) }
        # 2. what runs an SI image (ONE list of jobs, ONE of apps), and the version each image was built from
        $list = { param($p)
            $all = [System.Collections.Generic.List[object]]::new(); $next = $p
            for ($pg = 0; $next -and $pg -lt 50; $pg++) {
                $page = & $Arm 'GET' $next $null $n.AppApi
                foreach ($v in @(Get-SIIuProp $page @('value'))) { if ($v) { $all.Add($v) } }
                $next = [string](Get-SIIuProp $page @('nextLink'))
                if ($next -and -not $next.StartsWith('https://management.azure.com/', [StringComparison]::OrdinalIgnoreCase)) { throw 'a list page pointed outside Azure Resource Manager' }
            }
            # unrolled on purpose: @(& $list ...) collects the items (a ", array" would arrive as ONE item -- the job list lost)
            $all.ToArray() }
        $jobs = @(& $list $base)
        $apps = @(& $list ('{0}/providers/Microsoft.App/containerApps' -f $rg))
        $upd = & $Arm 'GET' ('{0}/{1}' -f $base, $UpdaterJob) $null $n.AppApi
        $resources = @(Resolve-SIImageUpdateCodeVersions -Resources @(Get-SIImageUpdateResources -Jobs $jobs -Apps $apps -LoginServer $login) -Installed (ConvertTo-SITagText (Get-SIIuProp $upd @('tags', 'si-installed'))) -Version $Version)
        # tool 1.1.0: the job names ITSELF in the entry whose image it runs -- the updater's. Not made yet: listed as the job it will
        # be (the updater's image and version; no id, so no tag is written to it before it is there)
        if ($upd -and -not @($resources | Where-Object { $_.Name -eq $n.Job }).Count) {
            $u0 = @($resources | Where-Object { $_.Name -eq $UpdaterJob -and $_.Kind -eq 'job' })[0]
            if ($u0) { $resources = @(@($resources) + @([pscustomobject]@{ Name = $n.Job; Kind = 'job'; Component = $u0.Component; Repo = $u0.Repo; Image = $u0.Image; Id = ''; Tags = $null; CodeVersion = $u0.CodeVersion }) | Sort-Object Kind, Name) }
        }
        # 3. the tags the tool reads, then the updater's phase marker. A mark that cannot be written is a WARNING, and the resource
        #    is left out of the map: the tool never rebuilds a resource from a version its image was not built from
        if (-not $WhatIf -and -not $JobOnly) {
            foreach ($t in @(Get-SIImageUpdateTagPlan -Resources $resources)) {
                try { $null = & $Arm 'PATCH' ($t.Id + '/providers/Microsoft.Resources/tags/default') (New-SITagMergeBody -Tags $t.Tags) $n.TagsApi }
                catch {
                    $lines.Add(('WARNING: the image update tags of {0} could not be written ({1}) -- it is left out of the image update until they are; the next check tries again' -f $t.Name, $_.Exception.Message))
                    foreach ($r in $resources) { if ([string]$r.Id -eq $t.Id) { $r.CodeVersion = '' } }
                }
            }
            if ($Phase) { $null = Set-SIImageUpdatePhase -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -UpdaterJob $UpdaterJob -Phase $Phase }
        }
        $known = @($resources | Where-Object { $_.CodeVersion }); $left = @($resources | Where-Object { -not $_.CodeVersion })
        if ($left.Count) { $lines.Add(('the image update: the version the image of {0} was built from is not known yet -- left out until the next SecurityInsight update writes it' -f (@($left | ForEach-Object { $_.Name }) -join ', '))) }
        # 4. the job
        $curEnv = @{}; foreach ($e in @(Get-SIIuProp (@(Get-SIIuProp $cur @('properties', 'template', 'containers'))[0]) @('env'))) { if ($e) { $curEnv[[string](Get-SIIuProp $e @('name'))] = [string](Get-SIIuProp $e @('value')) } }
        $chan = if ($Channel) { $Channel } elseif ($curEnv['IU_CHANNEL'] -in 'pro', 'community') { $curEnv['IU_CHANNEL'] } else { 'pro' }
        $map = New-SIImageUpdateMap -MapJson $MapJson -Resources $known -Channel $chan
        if (-not $map.Ok) { return (& $res $true 'not-ready' ('the image update job {0}: {1} -- checked again at the next update' -f $n.Job, $map.Problem)) }
        if (-not $cur) {
            if ($null -eq $HasInstallKey) { return (& $res $true 'not-known' ('the image update job {0} is not at this install yet; whether it may be made is decided by the next image check (every 15 minutes)' -f $n.Job)) }
            $may = Test-SIImageUpdateJobMayBeMade -UpdaterJob $upd -Stage $Stage -HasInstallKey ([bool]$HasInstallKey) -UpdaterName $UpdaterJob -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Sql $Sql
            if (-not $may.Ok) { return (& $res $true 'not-ready' ('the image update job {0}: {1} -- checked again at the next update' -f $n.Job, $may.Why)) }
            # a rights finding only WARNS (si-upd-0821, owner 2026-12-18): the job is made all the same
            if ($may.PSObject.Properties['Warn'] -and "$($may.Warn)".Trim()) { $lines.Add(('WARNING: the image update job {0}: {1}' -f $n.Job, "$($may.Warn)".Trim())) }
        }
        $pool = Resolve-SIImageUpdateAgentPool -Arm $Arm -Registry $reg -UpdaterJob $upd
        if ($pool.Line) { $lines.Add($pool.Line); if ($curEnv['IU_ACR_AGENT_POOL'] -match '^[A-Za-z0-9-]{3,50}$') { $pool.Pool = $curEnv['IU_ACR_AGENT_POOL'] } }
        $repVal = if ($Report -in 'on', 'off', 'hook') { $Report } elseif ($cur -and $curEnv.ContainsKey('IU_REPORT')) { if ("$($curEnv['IU_REPORT'])" -ceq 'on') { 'on' } else { 'off' } } else { '' }
        $keepImg = Get-SIImageUpdateJobKeptImage -Job $cur -UpdaterJob $upd -LoginServer $login -SharedImage $SharedImage -Digest $Digest
        $make = { param($now0) Get-SIImageUpdateJobBody -UpdaterJob $upd -UpdaterName $UpdaterJob -MapEnvValue (ConvertTo-SIImageMapEnvValue -Json $map.Json) -Stage $Stage -Channel $chan `
                    -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Registry $AcrName -CurrentJob $now0 -LiveIdentities $LiveIdentities -AgentPool $pool.Pool -Image $keepImg -Report $repVal }
        $plan = & $make $cur
        if (-not $plan.Ok) { return (& $res $true 'not-ready' ('the image update job {0}: {1} -- checked again at the next update' -f $n.Job, $plan.Problem)) }
        $what = ''
        if ($cur) {
            $rb0 = Test-SIImageUpdateJobReadBack -Job $cur -Body $plan.Body
            if ($rb0.Ok) { return (& $res $true 'kept' ('the image update job {0} is there as it must be (every 15 minutes, ''{1}'' UTC; read back)' -f $n.Job, $n.Cron)) }
            $what = $rb0.Problem
            # a difference SecurityInsight did not make: a part it never changes -- or any part, when the job is not the one its own mark says was written
            $asWritten = (Get-SIImageUpdateJobFingerprint -Body $cur) -ceq [string](Get-SIIuProp $cur @('tags', $n.SpecTag))
            foreach ($d in @($rb0.Diff)) { if (-not $d.Own -or -not $asWritten) { $changed.Add($d.Text) } }
            if ($changed.Count) { $lines.Add(('WARNING: the image update job {0} was changed outside SecurityInsight: {1}' -f $n.Job, ($changed.ToArray() -join '; '))) }
        }
        if ($WhatIf) { return (& $res $true 'plan' ('the image update job {0} would be {1}: every 15 minutes it takes Microsoft''s newest base image on the code this install runs (re-run with -Apply)' -f $n.Job, $(if ($cur) { 'brought up to date' } else { 'made' }))) }
        if ($cur) {
            # never written while it runs: the tool keeps its state in the job's tags and reads its own job
            $tries = [int][Math]::Max(0, [Math]::Floor($WaitSeconds / 15)); $run = ''
            for ($i = 0; ; $i++) {
                $at = [datetime](& $Now)
                $run = Get-SIImageUpdateJobRunning -Arm $Arm -JobPath $path -NowUtc $at -UpdaterJob $UpdaterJob
                if (-not $run -and (Test-SIImageUpdateTickNear -NowUtc $at)) { $run = 'its next start' }
                if (-not $run -or $i -ge $tries) { break }
                & $Sleep 15
            }
            if ($run) { return (& $res $true 'waiting' ('the image update job {0} differs from what SecurityInsight writes ({1}) -- not written while it runs ({2}); the next check, in 15 minutes, puts it right' -f $n.Job, $what, $run)) }
            # its tags and its customer CA layer as they are NOW
            $cur = & $Arm 'GET' $path $null $n.AppApi
            $plan = & $make $cur
            if (-not $plan.Ok) { return (& $res $true 'not-ready' ('the image update job {0}: {1} -- checked again at the next update' -f $n.Job, $plan.Problem)) }
            if (Get-Command -Name Copy-SICustomerTrustLayer -ErrorAction SilentlyContinue) {
                $layer = @(@(Get-SIIuProp $cur @('properties', 'configuration', 'secrets')) | Where-Object { $_ -and (Get-SIImageUpdateLayerKind -Kind Secret -Entry $_) })
                # (as the image check job: on a private install only, and never while setup takes the layer off)
                if ($layer.Count -and (Test-SIImageUpdateLayerMayStay -Arm $Arm -Job $cur -ResourceGroupId $rg)) {
                    $vals = @{}
                    try { $ls = & $Arm 'POST' ($path + '/listSecrets') $null $n.AppApi; foreach ($v in @(Get-SIIuProp $ls @('value'))) { if ($v) { $vals[[string](Get-SIIuProp $v @('name'))] = $v } } } catch { $vals = @{} }
                    $cp = Copy-SICustomerTrustLayer -From $cur -To $plan.Body -SecretValues $vals
                    if (-not $cp.Carried) { $lines.Add(('the image update job: the customer''s certificate layer was not carried ({0})' -f $cp.Problem)) }
                }
            }
        }
        $null = & $Arm 'PUT' $path $plan.Body $n.AppApi
        $rb = $null; $job = $null
        for ($i = 0; $i -lt [Math]::Max(1, $Polls); $i++) {
            $job = & $Arm 'GET' $path $null $n.AppApi
            $rb = Test-SIImageUpdateJobReadBack -Job $job -Body $plan.Body
            $ps = [string](Get-SIIuProp $job @('properties', 'provisioningState'))
            if ($rb.Ok -or $ps -in 'Failed', 'Canceled') { break }
            & $Sleep 10
        }
        $idl = if (@($plan.IdentityLines).Count) { '; ' + (@($plan.IdentityLines) -join '; ') } else { '' }
        if (-not $rb.Ok) { return (& $res $false 'failed' ('WARNING: the image update job {0} did not read back right ({1}) -- the next update tries again{2}' -f $n.Job, $rb.Problem, $idl)) }
        $lost = @(@($plan.Body.tags.Keys) | Where-Object { $_ -like 'invardia-iu-*' -and $null -eq (Get-SIIuProp $job @('tags', $_)) })
        if ($lost.Count -and -not (Get-SIImageUpdateJobRunning -Arm $Arm -JobPath $path -NowUtc ([datetime](& $Now)) -UpdaterJob $UpdaterJob)) { return (& $res $false 'failed' ('WARNING: the image update job {0} lost its own state in the write ({1}) -- the next check tries again' -f $n.Job, ($lost -join ', '))) }
        & $res $true $(if ($cur) { 'updated' } else { 'made' }) ('the image update job {0} was {1} and read back: every 15 minutes (''{2}'' UTC) Invardia''s shared image update takes Microsoft''s newest base image on the code this install runs, as the updater''s identity{3}{4}' -f $n.Job, $(if ($cur) { 'brought up to date' } else { 'made' }), $n.Cron, $(if ($what) { ' (it differed: ' + $what + ')' } else { '' }), $idl)
    } catch {
        & $res $false 'failed' ('WARNING: the image update job could not be kept present ({0}) -- the next update tries again' -f $_.Exception.Message)
    }
}
