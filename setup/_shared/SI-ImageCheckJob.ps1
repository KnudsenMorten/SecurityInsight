#Requires -Version 5.1
<#
    SecurityInsight -- THE IMAGE CHECK JOB caj-si-image-check (SI #1344; owner IMAGE-30MIN-1 2026-11-24: "chg security agent to
    chk img every30 min" / "goal is to get img upd faster when security cve detected in img"; then, the same day: "lets chg so
    agent checks ever 15 min and solutions checks every 15 min"; framework SEC-LANE-1 G5: every 15 minutes, was 30, hourly
    before).

    Every 15 minutes ('*/15 * * * *' UTC) the install asks Invardia ONE question: does its ring have a newer IMAGE-ONLY
    (security) release than the release the install runs? Only that release is applied here -- at once, through the updater's
    own image-only path (container\updater\_shared\SI-UpdaterImageOnly.ps1). A code release is never applied by this job; it
    stays on the nightly update (caj-si-updater, 18:30 in the region's zone).

    THE JOB IS A SECOND SCHEDULE OF THE UPDATER, not a new program: the SAME image (si-updater), the SAME identity, registry
    pull identity and Key Vault references as caj-si-updater, the same environment -- plus SI_UPDATER_MODE = image-check and
    SI_UPDATER_JOB_NAME = the updater job (so every part the update names is the updater's). No new right is given: it can
    do exactly what the updater can, and in this mode does less. Its size is 0.5 CPU / 1 GiB (#1510, a tiny 15-minute job --
    the images are built by the registry, not in the job; the sizing rule's guard raises it after an out-of-memory run and
    that size, or the customer's override tag, is kept here); one replica, no retry; it runs at most 2 hours. It also runs the
    sizing rule's AUTO-RAISE GUARD every 15 minutes (container\updater\_shared\SI-UpdaterImageCheck.ps1).

    KEPT PRESENT (new installs and existing ones alike, read back): setup\Install-SIUpdaterJob.ps1 makes it with the updater;
    the release's update script (setup\Invoke-SIContainerUpdate.ps1, step 9c) and every updater run
    (container\updater\Start-SIUpdater.ps1) keep it as it must be -- also its IMAGE, which follows the updater's, so the
    check always runs the code the updater runs. A job that already is what it must be is left alone.
    PURE except Invoke-SIImageCheckJobEnsure (its ARM calls go through -Arm). PS 5.1 and 7. No module.
#>

# #1413: only live identities are carried into the job (Read-SILiveIdentities / Select-SILiveIdentityKeys)
if (-not (Get-Command -Name Select-SILiveIdentityKeys -ErrorAction SilentlyContinue)) { $__siLiF = Join-Path $PSScriptRoot 'SI-LiveIdentities.ps1'; if (Test-Path -LiteralPath $__siLiF) { . $__siLiF } }
# #1510: the sizing rule's kept size (an auto-raise, the customer's override tag) -- Get-SISizingKeptSize
# 3.1.69 (live at two installs, 3.1.68): the functions may already be defined by ANOTHER script (the updater's own Start-SIUpdater.ps1 loads
# them through SI-ImageCheckJob.ps1) -- their $script:SISizing then does not exist in THIS script's scope and every tag read got an empty
# name ('Cannot bind argument to parameter ''Name''') -- so the file is loaded again whenever this scope lacks its contract
if (-not (Get-Command -Name Get-SISizingKeptSize -ErrorAction SilentlyContinue) -or $null -eq $script:SISizing) { $__siSrF = Join-Path $PSScriptRoot 'SI-SizingRule.ps1'; if (Test-Path -LiteralPath $__siSrF) { . $__siSrF } }
# #1639: the customer CA layer's own entries on the updater are NOT copied from it (the layer's converge puts it on this job by
# its own route) -- Test-SICustomerTrustLayerSecret / Test-SICustomerTrustLayerEnv
if (-not (Get-Command -Name Test-SICustomerTrustLayerSecret -ErrorAction SilentlyContinue)) { $__siCtF = Join-Path $PSScriptRoot 'SI-CustomerTrustCarry.ps1'; if (Test-Path -LiteralPath $__siCtF) { . $__siCtF } }
# an image Invardia's shared image update put on is kept (Get-SIImageCheckKeepImage): the mark (SI-UpdateRest.ps1) and the
# registry's word (SI-AcrBuild.ps1 Get-SISharedImageState) -- loaded as SI-ImageUpdateJob.ps1 loads them
if (-not (Get-Command -Name Test-SISharedImageMark -ErrorAction SilentlyContinue)) { $__siIcRs = Join-Path $PSScriptRoot 'SI-UpdateRest.ps1'; if (Test-Path -LiteralPath $__siIcRs) { . $__siIcRs } }
if (-not (Get-Command -Name Get-SISharedImageState -ErrorAction SilentlyContinue)) { $__siIcAb = Join-Path $PSScriptRoot 'SI-AcrBuild.ps1'; if (Test-Path -LiteralPath $__siIcAb) { . $__siIcAb } }

function Get-SIImageCheckJobNames {
    <# PURE. The job's fixed names and values (a function: a caller that dot-sources this file inside a function sees it). #>
    [ordered]@{
        Job       = 'caj-si-image-check'
        Container = 'image-check'
        Mode      = 'image-check'
        Cron      = '*/15 * * * *'      # every 15 minutes, UTC (framework SEC-LANE-1 G5; IMAGE-30MIN-1)
        TickMinutes = 15                # the timer's interval: the step-aside window after a nightly start is SHORTER than it (one tick at most)
        TagName   = 'si-component'
        TagValue  = 'image-check'
        SpecTag   = 'si-image-check-spec'
        AppApi    = '2025-07-01'
        RunLimit  = 7200                # seconds: an image-only swap (the registry builds + the swap) fits well inside
        # #1510 (owner 2026-11-29): a tiny 15-minute job, 0.5 CPU / 1 GiB (the images are built by the registry, not in the job);
        # an out-of-memory run raises it one step by itself (the sizing rule's guard) and that size is kept here
        Cpu       = 0.5
        Memory    = '1Gi'
    }
}

function Get-SIImageCheckProp {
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

function Get-SIImageCheckKeys {
    <# PURE. The keys of a dictionary or the property names of an object; @() for $null. #>
    param($Object)
    if ($null -eq $Object) { return @() }
    if ($Object -is [System.Collections.IDictionary]) { return @($Object.Keys | ForEach-Object { [string]$_ }) }
    @($Object.PSObject.Properties | ForEach-Object { $_.Name })
}

function Get-SIImageCheckJobBody {
    <#
        PURE. caj-si-image-check as the updater job (-UpdaterJob, ARM GET shape) describes it: its location, environment,
        identity, registries, Key Vault-referenced secrets, image and environment variables -- the trigger a timer of
        -Cron, the size the floor, SI_UPDATER_MODE = image-check, SI_UPDATER_JOB_NAME = the updater job. A secret of the
        updater that is NOT a Key Vault reference cannot be copied (its value is never read here): the job is then not made,
        said why. Returns @{ Ok; Body; Image; Problem }.
    #>
    # -LiveIdentities (#1413): Read-SILiveIdentities (setup\_shared\SI-LiveIdentities.ps1) -- an identity of the resource group
    # that no longer exists is not carried; not given / not read = every identity, as before
    # -CurrentJob (#1510): the job as it is now -- the size the sizing rule gave it (its mark si-sizing) or the customer's override
    # tag is KEPT, and those tags are carried into the new body (a PUT replaces the tags)
    # -KeepImage (framework: never an older image over one Invardia's shared image update put in): the image the job runs now,
    # kept instead of the updater's (Get-SIImageCheckKeepImage) -- with its IU_IMAGE_DIGEST and its version marks
    param($UpdaterJob, [string]$UpdaterName = 'caj-si-updater', $LiveIdentities = $null, $CurrentJob = $null, [AllowEmptyString()][string]$KeepImage = '')
    $n = Get-SIImageCheckJobNames
    $sizeCpu = $n.Cpu; $sizeMem = $n.Memory; $carryTags = [ordered]@{}
    if ($CurrentJob -and (Get-Command -Name Get-SISizingKeptSize -ErrorAction SilentlyContinue)) {
        $ks = Get-SISizingKeptSize -Job $CurrentJob
        if ($ks) { $sizeCpu = [double]$ks.Cpu; $sizeMem = [string]$ks.Memory }
        foreach ($tn in @((Get-SISizingConfig).OverrideTag, (Get-SISizingConfig).StateTag)) { $tv = Get-SISizingTag -Resource $CurrentJob -Name $tn; if ($tv) { $carryTags[$tn] = $tv } }
    }
    $no = { param($p) [pscustomobject]@{ Ok = $false; Body = $null; Image = ''; Problem = $p } }
    if (-not $UpdaterJob) { return (& $no ('the updater job {0} is not there' -f $UpdaterName)) }
    $c0 = @(Get-SIImageCheckProp $UpdaterJob @('properties', 'template', 'containers'))[0]
    $image = [string](Get-SIImageCheckProp $c0 @('image'))
    if (-not $image.Trim()) { return (& $no 'the updater job has no image') }
    $keepDigest = ''
    if ("$KeepImage".Trim()) { $image = "$KeepImage".Trim(); $keepDigest = [regex]::Match($image, '@(sha256:[0-9a-f]{64})$').Groups[1].Value }
    $envId = [string](Get-SIImageCheckProp $UpdaterJob @('properties', 'environmentId'))
    if (-not $envId.Trim()) { $envId = [string](Get-SIImageCheckProp $UpdaterJob @('properties', 'managedEnvironmentId')) }
    if (-not $envId.Trim()) { return (& $no 'the updater job names no Container Apps environment') }
    $cfg = Get-SIImageCheckProp $UpdaterJob @('properties', 'configuration')
    # the secrets: Key Vault references only (name + keyVaultUrl + identity), exactly as the updater carries them
    $secrets = New-Object System.Collections.Generic.List[object]
    foreach ($s in @(Get-SIImageCheckProp $cfg @('secrets'))) {
        if (-not $s) { continue }
        # #1639: the customer CA layer's secret is the layer's own (carried by its converge, by value) -- never copied here
        if ((Get-Command -Name Test-SICustomerTrustLayerSecret -ErrorAction SilentlyContinue) -and (Test-SICustomerTrustLayerSecret $s)) { continue }
        $sn = [string](Get-SIImageCheckProp $s @('name')); $kv = [string](Get-SIImageCheckProp $s @('keyVaultUrl'))
        if (-not $sn) { continue }
        if (-not $kv.Trim()) { return (& $no ('the updater''s secret {0} is not a Key Vault reference -- its value is never copied; run setup\Install-SIUpdaterJob.ps1 once (it keeps the certificate in the Key Vault)' -f $sn)) }
        $secrets.Add([ordered]@{ name = $sn; keyVaultUrl = $kv; identity = [string](Get-SIImageCheckProp $s @('identity')) })
    }
    $registries = @(@(Get-SIImageCheckProp $cfg @('registries')) | Where-Object { $_ } | ForEach-Object {
        $r = [ordered]@{ server = [string](Get-SIImageCheckProp $_ @('server')) }
        $ri = [string](Get-SIImageCheckProp $_ @('identity')); if ($ri) { $r.identity = $ri }
        $rp = [string](Get-SIImageCheckProp $_ @('passwordSecretRef')); if ($rp) { $r.passwordSecretRef = $rp; $r.username = [string](Get-SIImageCheckProp $_ @('username')) }
        $r })
    # the environment: the updater's, without the mode and the job name (set below)
    $env = New-Object System.Collections.Generic.List[object]
    foreach ($e in @(Get-SIImageCheckProp $c0 @('env'))) {
        if (-not $e) { continue }
        $en = [string](Get-SIImageCheckProp $e @('name'))
        if (-not $en -or $en -in @('SI_UPDATER_MODE', 'SI_UPDATER_JOB_NAME')) { continue }
        # a kept image keeps ITS digest record (the updater's names the updater's image)
        if ($keepDigest -and $en -ceq 'IU_IMAGE_DIGEST') { continue }
        # #1639: the layer's own env (exactly its values) goes with the layer, not with the copy
        if ((Get-Command -Name Test-SICustomerTrustLayerEnv -ErrorAction SilentlyContinue) -and (Test-SICustomerTrustLayerEnv $e)) { continue }
        $sr = [string](Get-SIImageCheckProp $e @('secretRef'))
        if ($sr) { $env.Add([ordered]@{ name = $en; secretRef = $sr }) } else { $env.Add([ordered]@{ name = $en; value = [string](Get-SIImageCheckProp $e @('value')) }) }
    }
    if ($keepDigest) { $env.Add([ordered]@{ name = 'IU_IMAGE_DIGEST'; value = $keepDigest }) }
    $env.Add([ordered]@{ name = 'SI_UPDATER_MODE'; value = $n.Mode })
    $env.Add([ordered]@{ name = 'SI_UPDATER_JOB_NAME'; value = $UpdaterName })
    $ident = Get-SIImageCheckProp $UpdaterJob @('identity')
    # #1413: only the updater's identities that still exist (a deleted one makes Azure refuse the whole PUT)
    $uaKeys = @(Get-SIImageCheckKeys (Get-SIImageCheckProp $ident @('userAssignedIdentities')))
    $idLines = @()
    if ($LiveIdentities -and (Get-Command -Name Select-SILiveIdentityKeys -ErrorAction SilentlyContinue)) {
        $sel = Select-SILiveIdentityKeys -Keys $uaKeys -Live $LiveIdentities -Name $n.Job
        $uaKeys = @($sel.Keep); $idLines = @($sel.Lines)
    }
    $tags = [ordered]@{ product = 'securityinsight' }; $tags[$n.TagName] = $n.TagValue
    foreach ($k in @($carryTags.Keys)) { $tags[$k] = $carryTags[$k] }
    $c = [ordered]@{
        triggerType = 'Schedule'; replicaTimeout = $n.RunLimit; replicaRetryLimit = 0
        scheduleTriggerConfig = [ordered]@{ cronExpression = $n.Cron; parallelism = 1; replicaCompletionCount = 1 }
    }
    if ($registries.Count) { $c.registries = $registries }
    if ($secrets.Count) { $c.secrets = $secrets.ToArray() }
    $body = [ordered]@{ location = [string](Get-SIImageCheckProp $UpdaterJob @('location')); tags = $tags }
    if ($ident -and [string](Get-SIImageCheckProp $ident @('type'))) {
        $ua = [ordered]@{}; foreach ($k in $uaKeys) { $ua[$k] = [ordered]@{} }
        $id = [ordered]@{ type = [string](Get-SIImageCheckProp $ident @('type')) }; if ($ua.Count) { $id.userAssignedIdentities = $ua }
        $body.identity = $id
    }
    $body.properties = [ordered]@{
        environmentId = $envId
        configuration = $c
        template = [ordered]@{ containers = @([ordered]@{ name = $n.Container; image = $image; resources = [ordered]@{ cpu = $sizeCpu; memory = $sizeMem }; env = $env.ToArray() }) }
    }
    $tags[$n.SpecTag] = Get-SIImageCheckJobFingerprint -Body $body
    # the marks of the image it runs (a PUT replaces the tags; Invardia's shared image update reads them): the updater's, or a
    # kept image's own
    $markFrom = if ($keepDigest -and $CurrentJob) { $CurrentJob } else { $UpdaterJob }
    foreach ($mk in 'invardia-image', 'invardia-code-version') { $mv = [string](Get-SIImageCheckProp $markFrom @('tags', $mk)); if ($mv) { $tags[$mk] = $mv } }
    [pscustomobject]@{ Ok = $true; Body = $body; Image = $image; Problem = ''; IdentityLines = [string[]]$idLines }
}

function Get-SIImageCheckCodeVersion {
    <# PURE. The SecurityInsight version the updater job's image is built from: its image tag v<version>-<commit>, else (an image
       named by its digest) the job's own invardia-code-version. '' = not known. #>
    param($UpdaterJob)
    $img = [string](Get-SIImageCheckProp (@(Get-SIImageCheckProp $UpdaterJob @('properties', 'template', 'containers'))[0]) @('image'))
    if ($img -notmatch '@sha256:' -and $img -match ':v(\d+(?:\.\d+){2,3})-([0-9a-f]{1,12}|build)$') { return $Matches[1] }
    "$([string](Get-SIImageCheckProp $UpdaterJob @('tags', 'invardia-code-version')))".Trim()
}

function Get-SIImageCheckKeepImage {
    <#
        Framework (owner): Invardia's shared image update swaps images; SecurityInsight never puts an older image back over one it
        set. caj-si-image-check runs the si-updater repository and is in the shared update's map, so it can run a newer image
        than caj-si-updater (the updater's own swap may still be pending). Its image is KEPT when
          * it is an image the shared update put there for the version the updater runs (SI-AcrBuild.ps1 Get-SISharedImageState
            -- the same rule as the updater, the web app and the engine jobs: the registry's word), or
          * it looks like one (Test-SISharedImageMark) and the registry could not be read (Known = $false): what runs is kept and
            a WARNING says so -- never rolled blind.
        Otherwise (SecurityInsight's own image, another version, a forged mark) it follows the updater as before.
        -Rest: the SI REST seam the registry is read with; -TagsOf / -BaseCheck: Get-SISharedImageState's seams.
        Returns @{ Keep; Image; Warning }. Never throws.
    #>
    param($UpdaterJob, $CurrentJob, [scriptblock]$Rest, [scriptblock]$TagsOf, [scriptblock]$BaseCheck)
    $no = [pscustomobject]@{ Keep = $false; Image = ''; Warning = '' }
    $have = ''; $looks = $false
    try {
        if (-not $UpdaterJob -or -not $CurrentJob) { return $no }
        $want = [string](Get-SIImageCheckProp (@(Get-SIImageCheckProp $UpdaterJob @('properties', 'template', 'containers'))[0]) @('image'))
        $have = [string](Get-SIImageCheckProp (@(Get-SIImageCheckProp $CurrentJob @('properties', 'template', 'containers'))[0]) @('image'))
        if (-not $have.Trim() -or $have -ceq $want -or $have -notmatch '/si-updater@sha256:[0-9a-f]{64}$') { return $no }
        # the install's registry: the one the updater pulls from
        $login = ($want.Trim() -split '/')[0].ToLowerInvariant()
        if (-not $login -or -not (Get-Command -Name Test-SISharedImageMark -ErrorAction SilentlyContinue)) { return $no }
        if (-not (Test-SISharedImageMark -Resource $CurrentJob -LoginServer $login -Repo 'si-updater').Ok) { return $no }
        $looks = $true
        $code = Get-SIImageCheckCodeVersion -UpdaterJob $UpdaterJob
        $st = $null
        if (-not (Get-Command -Name Get-SISharedImageState -ErrorAction SilentlyContinue)) { $st = [pscustomobject]@{ Ok = $false; Known = $false; Why = 'this script cannot ask the registry' } }
        elseif (-not $TagsOf -and -not $Rest) { $st = [pscustomobject]@{ Ok = $false; Known = $false; Why = 'no registry reader in this run' } }
        else {
            $a = @{ Resource = $CurrentJob; LoginServer = $login; Repo = 'si-updater'; CodeVersion = $code }
            if ($TagsOf) { $a.TagsOf = $TagsOf } else { $a.Rest = $Rest }
            if ($BaseCheck) { $a.BaseCheck = $BaseCheck } elseif (Get-Command -Name Get-SIUpdaterSignedBaseCheck -ErrorAction SilentlyContinue) { $a.BaseCheck = Get-SIUpdaterSignedBaseCheck }
            $st = Get-SISharedImageState @a
        }
        if ($st.Ok) { return [pscustomobject]@{ Keep = $true; Image = $have; Warning = '' } }
        # not known: kept ONLY when its own version mark is the updater's version -- an image of an earlier version is never kept past a code release
        if (-not $st.Known -and $code -and [string](Get-SIImageCheckProp $CurrentJob @('tags', 'invardia-code-version')) -ceq $code) {
            return [pscustomobject]@{ Keep = $true; Image = $have; Warning = ('WARNING: the image check job {0} runs an image the shared image update may have put in ({1}); the registry could not say which ({2}) -- it keeps the image it runs, never rolled blind; the next update checks again' -f (Get-SIImageCheckJobNames).Job, ($have -split '/')[-1], $st.Why) }
        }
        $no
    } catch {
        if (-not $looks) { return $no }
        [pscustomobject]@{ Keep = $true; Image = $have; Warning = ('WARNING: the image check job {0} runs an image the shared image update may have put in; it could not be checked ({1}) -- it keeps the image it runs; the next update checks again' -f (Get-SIImageCheckJobNames).Job, $_.Exception.Message) }
    }
}

function Get-SIImageCheckJobFingerprint {
    <# PURE. What the job must be, as one short hash: its identities, environment, secrets, registries, timer, run limit and
       size -- NOT its image, nor IU_IMAGE_DIGEST, the digest of that image (they follow the updater's image;
       Test-SIImageCheckJobReadBack compares the image on its own). #>
    param([Parameter(Mandatory)]$Body)
    $ids = @(Get-SIImageCheckKeys (Get-SIImageCheckProp $Body @('identity', 'userAssignedIdentities')) | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object)
    $c0 = @(Get-SIImageCheckProp $Body @('properties', 'template', 'containers'))[0]
    $env = @(@(Get-SIImageCheckProp $c0 @('env')) | Where-Object { $_ -and [string](Get-SIImageCheckProp $_ @('name')) -cne 'IU_IMAGE_DIGEST' } | ForEach-Object {
        $sr = [string](Get-SIImageCheckProp $_ @('secretRef'))
        '{0}={1}' -f [string](Get-SIImageCheckProp $_ @('name')), $(if ($sr) { 'secretref:' + $sr } else { [string](Get-SIImageCheckProp $_ @('value')) }) } | Sort-Object)
    $cfg = Get-SIImageCheckProp $Body @('properties', 'configuration')
    $sec = @(@(Get-SIImageCheckProp $cfg @('secrets')) | Where-Object { $_ } | ForEach-Object { '{0}>{1}' -f [string](Get-SIImageCheckProp $_ @('name')), [string](Get-SIImageCheckProp $_ @('keyVaultUrl')) } | Sort-Object)
    $reg = @(@(Get-SIImageCheckProp $cfg @('registries')) | Where-Object { $_ } | ForEach-Object { '{0}>{1}' -f [string](Get-SIImageCheckProp $_ @('server')), ([string](Get-SIImageCheckProp $_ @('identity'))).ToLowerInvariant() } | Sort-Object)
    $txt = 'ids:{0}|env:{1}|sec:{2}|reg:{3}|cron:{4}|limit:{5}|cpu:{6}|mem:{7}|type:{8}' -f ($ids -join ','), ($env -join ';'), ($sec -join ','), ($reg -join ','),
           [string](Get-SIImageCheckProp $cfg @('scheduleTriggerConfig', 'cronExpression')), [string](Get-SIImageCheckProp $cfg @('replicaTimeout')),
           [string](Get-SIImageCheckProp $c0 @('resources', 'cpu')), [string](Get-SIImageCheckProp $c0 @('resources', 'memory')), [string](Get-SIImageCheckProp $Body @('identity', 'type'))
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { (($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($txt)) | Select-Object -First 8 | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $sha.Dispose() }
}

function Test-SIImageCheckJobReadBack {
    <# PURE. Is the job as ARM returns it the one -Body describes -- made, its spec, its timer, its mode and its image? @{ Ok; Problem }. #>
    param($Job, [Parameter(Mandatory)]$Body)
    $n = Get-SIImageCheckJobNames
    if (-not $Job) { return [pscustomobject]@{ Ok = $false; Problem = 'it is not there' } }
    $ps = [string](Get-SIImageCheckProp $Job @('properties', 'provisioningState'))
    if ($ps -and $ps -ne 'Succeeded') { return [pscustomobject]@{ Ok = $false; Problem = ('Azure shows {0}' -f $ps) } }
    if ([string](Get-SIImageCheckProp $Job @('tags', $n.SpecTag)) -ne [string](Get-SIImageCheckProp $Body @('tags', $n.SpecTag))) { return [pscustomobject]@{ Ok = $false; Problem = 'its settings are not the ones written' } }
    $cfg = Get-SIImageCheckProp $Job @('properties', 'configuration')
    if ([string](Get-SIImageCheckProp $cfg @('triggerType')) -ne 'Schedule' -or (([string](Get-SIImageCheckProp $cfg @('scheduleTriggerConfig', 'cronExpression'))).Trim() -replace '\s+', ' ') -ne $n.Cron) { return [pscustomobject]@{ Ok = $false; Problem = ('its timer is not ''{0}''' -f $n.Cron) } }
    $c0 = @(Get-SIImageCheckProp $Job @('properties', 'template', 'containers'))[0]
    if (-not @(@(Get-SIImageCheckProp $c0 @('env')) | Where-Object { $_ -and [string](Get-SIImageCheckProp $_ @('name')) -eq 'SI_UPDATER_MODE' -and [string](Get-SIImageCheckProp $_ @('value')) -eq $n.Mode }).Count) { return [pscustomobject]@{ Ok = $false; Problem = ('it does not carry SI_UPDATER_MODE = {0}' -f $n.Mode) } }
    $want = [string](@(Get-SIImageCheckProp $Body @('properties', 'template', 'containers'))[0].image)
    if ([string](Get-SIImageCheckProp $c0 @('image')) -ne $want) { return [pscustomobject]@{ Ok = $false; Problem = ('it does not run the updater''s image {0}' -f $want) } }
    [pscustomobject]@{ Ok = $true; Problem = '' }
}

function Invoke-SIImageCheckJobEnsure {
    <#
        KEEPS caj-si-image-check PRESENT (the file header): the updater job read, the job's body made from it, the job read;
        what it must be already = left alone ('kept', nothing said by a caller that is quiet about it); otherwise ONE PUT,
        then READ BACK until Azure has made it. -WhatIf: the plan only. Never throws; nothing here holds an update.
        -Arm { param([string]$Method, [string]$Path, $Body) } -- GET answers $null for not found; the path carries no
        api-version (the caller adds Get-SIImageCheckJobNames AppApi). -Sleep / -Polls: test seams.
        Returns @{ Ok; Action = kept | made | updated | plan | not-ready | failed; Reason; Cron }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [string]$UpdaterJob = 'caj-si-updater', [switch]$WhatIf, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [int]$Polls = 30,
          # #1413: the SI REST seam -- the resource group's identities are read once and a deleted one is not carried into the job
          [scriptblock]$Rest,
          # the registry's answer for a kept image (Get-SIImageCheckKeepImage): test seams of Get-SISharedImageState
          [scriptblock]$TagsOf, [scriptblock]$BaseCheck)
    $n = Get-SIImageCheckJobNames
    $keepLine = ''
    $res = { param($ok, $a, $why) [pscustomobject]@{ Ok = $ok; Action = $a; Reason = $(if ($keepLine) { '{0}; {1}' -f $why, $keepLine } else { $why }); Cron = $n.Cron } }
    try {
        $base = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs' -f $SubscriptionId, $ResourceGroup
        $upd = & $Arm 'GET' ('{0}/{1}' -f $base, $UpdaterJob) $null
        $live = $null
        if ($Rest -and (Get-Command -Name Read-SILiveIdentities -ErrorAction SilentlyContinue)) { $live = Read-SILiveIdentities -Rest $Rest -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup }
        $path = '{0}/{1}' -f $base, $n.Job
        $cur = & $Arm 'GET' $path $null
        # framework (owner): never an older image over one Invardia's shared image update put in -- that image is kept; the
        # updater's image is put on only for SecurityInsight's own change (another version, its own image)
        $keep = Get-SIImageCheckKeepImage -UpdaterJob $upd -CurrentJob $cur -Rest $Rest -TagsOf $TagsOf -BaseCheck $BaseCheck
        $keepLine = [string]$keep.Warning
        $plan = Get-SIImageCheckJobBody -UpdaterJob $upd -UpdaterName $UpdaterJob -LiveIdentities $live -CurrentJob $cur -KeepImage $(if ($keep.Keep) { $keep.Image } else { '' })
        if (-not $plan.Ok) { return (& $res $true 'not-ready' ('the image check job {0}: {1} -- checked again at the next update' -f $n.Job, $plan.Problem)) }
        if ($cur -and (Test-SIImageCheckJobReadBack -Job $cur -Body $plan.Body).Ok) { return (& $res $true $(if ($keepLine) { 'kept-unchecked' } else { 'kept' }) ('the image check job {0} is there as it must be (every 15 minutes, ''{1}'' UTC; read back){2}' -f $n.Job, $n.Cron, $(if ($keep.Keep -and -not $keepLine) { ' -- on the newer Microsoft base the security image update put in' } else { '' }))) }
        if ($WhatIf) { return (& $res $true 'plan' ('the image check job {0} would be {1}: every 15 minutes (''{2}'' UTC), the updater''s image, identity and settings, image-only releases of its ring only (re-run with -Apply)' -f $n.Job, $(if ($cur) { 'brought up to date' } else { 'made' }), $n.Cron)) }
        # #1639: the whole PUT keeps the customer CA layer the job carries now (its own route, put on by the layer's converge) --
        # its value read back with listSecrets; a read that fails carries nothing (the converge puts it back on its next run),
        # and the reason of this step says so: until then the job does not trust the customer's own certificates
        $trustLine = ''
        if ($cur -and (Get-Command -Name Copy-SICustomerTrustLayer -ErrorAction SilentlyContinue) -and @(@(Get-SIImageCheckProp $cur @('properties', 'configuration', 'secrets')) | Where-Object { Test-SICustomerTrustLayerSecret $_ }).Count) {
            try {
                # re-check S3: on a PRIVATE install only (its environment internal in a subnet -- the same check as
                # Set-SIContainerAppJob's); a public one, or an environment that cannot be read, carries nothing
                $envId = [string](Get-SIImageCheckProp $cur @('properties', 'environmentId'))
                $cae = if ($envId) { & $Arm 'GET' $envId $null } else { $null }
                $isPrivate = [bool]([string](Get-SIImageCheckProp $cae @('properties', 'vnetConfiguration', 'infrastructureSubnetId'))) -and ((Get-SIImageCheckProp $cae @('properties', 'vnetConfiguration', 'internal')) -eq $true)
                # nit: a -Remove in progress (the install's vault carries the removal marker) = nothing carried
                $marked = $false
                if ($isPrivate) { $kvs = & $Arm 'GET' ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.KeyVault/vaults?api-version=2023-07-01' -f $SubscriptionId, $ResourceGroup) $null; $kl = Get-SIImageCheckProp $kvs @('value'); $marked = Test-SICustomerTrustRemovalMarked -Vaults @(if ($null -ne $kl) { $kl } else { $kvs }) }
                if ($isPrivate -and -not $marked) {
                    $ls = & $Arm 'POST' ($path + '/listSecrets') $null
                    $vals = @{}; foreach ($v in @(Get-SIImageCheckProp $ls @('value'))) { if ($v) { $vals[[string](Get-SIImageCheckProp $v @('name'))] = $v } }
                    $trustLine = [string](Copy-SICustomerTrustLayer -From $cur -To $plan.Body -SecretValues $vals).Problem
                }
            } catch { $trustLine = [string]$_.Exception.Message }
            if ($trustLine) { $keepLine = @($keepLine, ('WARNING: the customer CA certificates are off the job {0} until the update puts them back ({1})' -f $n.Job, $trustLine) | Where-Object { $_ }) -join '; ' }
        }
        $null = & $Arm 'PUT' $path $plan.Body
        $rb = $null
        for ($i = 0; $i -lt [Math]::Max(1, $Polls); $i++) {
            $job = & $Arm 'GET' $path $null
            $rb = Test-SIImageCheckJobReadBack -Job $job -Body $plan.Body
            $ps = [string](Get-SIImageCheckProp $job @('properties', 'provisioningState'))
            if ($rb.Ok -or $ps -in 'Failed', 'Canceled') { break }
            & $Sleep 10
        }
        if (-not $rb.Ok) { return (& $res $false 'failed' ('WARNING: the image check job {0} did not read back right ({1}) -- the next update tries again; the nightly update still installs every release{2}' -f $n.Job, $rb.Problem, $(if (@($plan.IdentityLines).Count) { '; ' + (@($plan.IdentityLines) -join '; ') } else { '' }))) }
        & $res $true $(if ($cur) { 'updated' } else { 'made' }) ('the image check job {0} was {1} and read back: every 15 minutes (''{2}'' UTC) it asks Invardia for a newer image-only (security) release of its ring and installs only that, at once; it runs as the updater''s identity on the updater''s image{3}' -f $n.Job, $(if ($cur) { 'brought up to date' } else { 'made' }), $n.Cron, $(if (@($plan.IdentityLines).Count) { '; ' + (@($plan.IdentityLines) -join '; ') } else { '' }))
    } catch {
        & $res $false 'failed' ('WARNING: the image check job could not be kept present ({0}) -- the next update tries again' -f $_.Exception.Message)
    }
}
