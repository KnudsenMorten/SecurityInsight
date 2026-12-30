#Requires -Version 5.1
<#
    caj-si-updater -- INVARDIA'S SHARED IMAGE-UPDATE JOB KEPT RIGHT, AND THE TWO NEVER WRITING AT ONCE (3.1.94; setup\_shared\
    SI-ImageUpdateJob.ps1, framework SHARED-METHOD-1 pick 1, IMAGE-NO-VERSION-1 v3). Dot-sourced by Start-SIUpdater.ps1.
      * Enter-SIUpdaterImageWrites / Exit-SIUpdaterImageWrites: THE ROLLING MARK. Every step of SecurityInsight that writes an
        image (or a whole job) runs between them: an update run takes the mark before its first such step and lets it go at its
        very end; the 15-minute image check takes it only when it is about to write. Invardia's tool reads the mark right before
        each of its own writes and waits. A mark that does not read back = nothing is written, and no roll starts.
      * Invoke-SIUpdaterImageUpdateJob: the job caj-si-image-update compared in full and kept right -- by every image check (every
        15 minutes) and at the end of every update run: the updater's identity and image, IU_STAGE = the ring this run resolved
        (Invardia's /head record), the tags the tool reads.
      * Get-SIUpdaterSharedImage: is the image a job or app runs one the shared image update put there? Then a nightly step keeps
        it (and says no change). The registry answers that, never a job's own tags (SI-AcrBuild.ps1 Get-SISharedImageState).
    Never throws. -Arm: test seam. PS 5.1 and 7. No module.
#>

if (-not (Get-Command -Name Get-SIImageUpdateJobNames -ErrorAction SilentlyContinue)) {
    foreach ($__siIuF in @('/si/setup/_shared/SI-ImageUpdateJob.ps1', [IO.Path]::Combine($PSScriptRoot, '..', '..', '..', 'setup', '_shared', 'SI-ImageUpdateJob.ps1'))) { if (Test-Path -LiteralPath $__siIuF) { . $__siIuF; break } }
}

# how often the image update job is compared with what SecurityInsight writes: every image check (docs/DESIGN.md names this number)
$script:SIUpdaterImageJobCheckMinutes = 15

function Get-SIUpdaterImageUpdateArm {
    <# The updater's ARM seam in the shape SI-ImageUpdateJob.ps1 takes: { param($Method, $Path, $Body, $ApiVersion) }, GET 404 = $null. #>
    { param([string]$Method, [string]$Path, $Body, [string]$ApiVersion) Invoke-SIUpdaterArm -Method $Method -Path $Path -ApiVersion $ApiVersion -Body $Body -AllowNotFound:($Method -eq 'GET') }
}

function ConvertTo-SIUpdaterImageUpdateStage {
    <# PURE. The ring this run resolved (0..3) -> 'ring0'..'ring3'; anything else = '' (the job keeps the stage it has). #>
    param($Ring)
    if ($null -ne $Ring -and "$Ring".Trim() -match '^[0-3]$') { 'ring' + "$Ring".Trim() } else { '' }
}

function Wait-SIUpdaterImageUpdateEnded {
    <# The rolling mark keeps an execution of caj-si-image-update from its next write, but one that started before the mark may be past its
       own look at it (it swaps, or cleans up old images): wait until none runs. Bounded: -Polls x 15 s. Returns '' = none runs, else
       why nothing may be written now: still running, or Azure did not say three times in a row. Nothing is stopped. Never throws.
       -NoWait (3.1.101, the 15-minute image check): one that runs is NOT waited for -- the answer at once (its name in
       $global:SI_UpdaterImageUpdateRunsNow). Why: while it proves a new Microsoft image it waits for an execution of the
       updater's image to end, and the image check is that execution -- a check that waited for it ended after its proof
       window, and the new image was rolled back. The next check, 15 minutes later, writes what this one did not. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [int]$Polls = 240, [string]$UpdaterJob = 'caj-si-updater', [switch]$NoWait)
    $log = { param($m) if (Get-Command -Name Write-UpdLog -ErrorAction SilentlyContinue) { Write-UpdLog $m } }
    $path = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs/{2}' -f $SubscriptionId, $ResourceGroup, (Get-SIImageUpdateJobNames).Job
    $first = ''; $unread = 0
    for ($i = 0; ; $i++) {
        $run = 'unknown'; try { $run = [string](Get-SIImageUpdateJobRunning -Arm $Arm -JobPath $path -UpdaterJob $UpdaterJob) } catch { $run = 'unknown' }
        if (-not $run) { if ($first) { & $log ('the security image update {0} has ended -- the update goes on' -f $first) }; return '' }
        if ($run -eq 'unknown') { $unread++; if ($unread -ge 3) { return 'whether the security image update (caj-si-image-update) runs now could not be read' } } else { $unread = 0 }
        if ($NoWait -and $run -ne 'unknown') { $global:SI_UpdaterImageUpdateRunsNow = $run; return ('the security image update {0} runs now -- the image check does not wait for it (it may be proving a new image with this very check)' -f $run) }
        if ($i -ge $Polls) { return ('the security image update {0} still runs after {1} min' -f $run, [int][Math]::Floor($Polls / 4)) }
        if ($run -ne 'unknown' -and -not $first) { $first = $run }
        # the update's own sign of life goes on while it waits (at most once a minute; the mark's time with it)
        if (Get-Command -Name Invoke-SIUpdaterLockBeat -ErrorAction SilentlyContinue) { $null = Invoke-SIUpdaterLockBeat -What 'waiting for the security image update to end' }
        # (a line every 5 minutes)
        if ($run -ne 'unknown' -and $i % 20 -eq 0) { & $log ('the security image update {0} runs -- waiting for it to end before an image is changed (it is not stopped)' -f $run) }
        $null = Update-SIUpdaterImageMark
        & $Sleep 15
    }
}

function Enter-SIUpdaterImageWrites {
    <#
        Takes the rolling mark (read back, tried up to 3 times). $true = SecurityInsight may write images now. Held already by
        this run = $true at once. It could not be taken: $true only when the image update job is read as NOT at this install
        (nothing to keep apart from); else $false -- the caller writes nothing. With the mark taken, an execution of the image
        update that runs now is waited for (Wait-SIUpdaterImageUpdateEnded: up to an hour, 10 minutes in an apply-settings run,
        NOT AT ALL in the 15-minute image check -- 3.1.101, -NoWait); it does not end, or cannot be read = the mark is let go and $false, for the rest of this run. Why: $global:SI_UpdaterImageWritesWhy.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$UpdaterJob = 'caj-si-updater',
          [scriptblock]$Arm, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    if ($global:SI_UpdaterImageWrites -is [hashtable] -and $global:SI_UpdaterImageWrites.Held) { $null = Update-SIUpdaterImageMark; return $true }
    # this run waited already and it did not help: no second wait, the same answer (Invoke-SIUpdater starts every run without it)
    if ("$global:SI_UpdaterImageWritesRefused".Trim()) { $global:SI_UpdaterImageWritesWhy = "$global:SI_UpdaterImageWritesRefused"; return $false }
    $log = { param($m) if (Get-Command -Name Write-UpdLog -ErrorAction SilentlyContinue) { Write-UpdLog $m } }
    if (-not (Get-Command -Name Set-SIImageUpdatePhase -ErrorAction SilentlyContinue)) { return $true }   # an image without the job's file: the job is not kept here either
    if (-not $Arm) { $Arm = Get-SIUpdaterImageUpdateArm }
    $a = @{ Arm = $Arm; SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; UpdaterJob = $UpdaterJob }
    $global:SI_UpdaterImageWritesWhy = ''
    for ($i = 1; $i -le 3; $i++) {
        if (Set-SIImageUpdatePhase @a -Phase 'rolling' -ReadBack) {
            $global:SI_UpdaterImageWrites = @{ Held = $true; Args = $a; AtUtc = [datetime]::UtcNow }
            $busy = Wait-SIUpdaterImageUpdateEnded -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Sleep $Sleep -UpdaterJob $UpdaterJob -Polls $(if ("$env:SI_UPDATER_MODE".Trim() -eq 'apply-settings') { 40 } else { 240 }) -NoWait:("$env:SI_UPDATER_MODE".Trim() -eq 'image-check')
            if (-not $busy) { return $true }
            Exit-SIUpdaterImageWrites
            $global:SI_UpdaterImageWritesWhy = $busy; $global:SI_UpdaterImageWritesRefused = $busy
            & $log ('{0}{1} -- no image is changed now; the next run tries again' -f $(if ("$global:SI_UpdaterImageUpdateRunsNow".Trim()) { '' } else { 'WARNING: ' }), $busy)
            return $false
        }
        if ($i -lt 3) { & $Sleep 5 }
    }
    $there = $true
    try { $n = Get-SIImageUpdateJobNames; $there = [bool](& $Arm 'GET' ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs/{2}' -f $SubscriptionId, $ResourceGroup, $n.Job) $null $n.AppApi) } catch { $there = $true }
    if (-not $there) { return $true }
    & $log 'WARNING: the mark that keeps the security image update away (invardia-updater-phase) could not be written and read back -- no image is changed now; the next run tries again'
    $false
}

function Update-SIUpdaterImageMark {
    <# The mark this run holds written again with the time of now, at most every -MinMinutes: from every step that asks for the
       mark and from every sign of life of the update (its build and roll waits), so a long update never looks left behind.
       A write that fails changes nothing (the next one tries again). $true = written. Never throws. #>
    param([int]$MinMinutes = 10, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $h = $global:SI_UpdaterImageWrites
        if (-not ($h -is [hashtable]) -or -not $h.Held -or -not $h.Args) { return $false }
        if ($h.AtUtc -and ($NowUtc - [datetime]$h.AtUtc).TotalMinutes -lt $MinMinutes) { return $false }
        $a = $h.Args
        if (-not (Set-SIImageUpdatePhase @a -Phase 'rolling' -NowUtc $NowUtc)) { return $false }
        $h.AtUtc = $NowUtc; $true
    } catch { $false }
}

function Exit-SIUpdaterImageWrites {
    <# Lets the rolling mark go (idle), when this run holds it. Never throws. #>
    $h = $global:SI_UpdaterImageWrites
    $global:SI_UpdaterImageWrites = $null
    if (-not ($h -is [hashtable]) -or -not $h.Held) { return }
    $a = $h.Args
    # another update runs now (the post-roll run this one started waits for this one to end; an update that went on): the mark
    # stays -- that run takes it again and lets it go at its own end
    try {
        if (Get-Command -Name Get-SIImageCheckRunningOther -ErrorAction SilentlyContinue) {
            $ex = & $a.Arm 'GET' ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs/{2}/executions' -f $a.SubscriptionId, $a.ResourceGroup, $a.UpdaterJob) $null (Get-SIImageUpdateJobNames).AppApi
            $other = Get-SIImageCheckRunningOther -Executions @(Get-SIIuProp $ex @('value')) -Self "$([Environment]::GetEnvironmentVariable('CONTAINER_APP_JOB_EXECUTION_NAME'))".Trim()
            if ($other) { return }
        }
    } catch { }
    foreach ($i in 1..3) { if (Set-SIImageUpdatePhase @a -Phase 'idle' -ReadBack) { return }; if ($i -lt 3 -and -not (Get-Module -Name Pester)) { Start-Sleep -Seconds 5 } }
    if (Get-Command -Name Write-UpdLog -ErrorAction SilentlyContinue) { Write-UpdLog 'WARNING: the mark that keeps the security image update away could not be set back to idle -- the next image check does it' }
}

function Invoke-SIUpdaterImageUpdatePhase {
    <# The phase marker the tool reads: 'rolling' = Enter-SIUpdaterImageWrites, 'idle' = Exit-SIUpdaterImageWrites. $false = not written. Never throws. #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$UpdaterJob = 'caj-si-updater',
          [ValidateSet('rolling', 'idle')][string]$Phase = 'rolling', [scriptblock]$Arm)
    try {
        if ($Phase -eq 'idle') { Exit-SIUpdaterImageWrites; return $true }
        $a = @{ SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; UpdaterJob = $UpdaterJob }; if ($Arm) { $a.Arm = $Arm }
        Enter-SIUpdaterImageWrites @a
    } catch { $false }
}

function Test-SIUpdaterMayWriteImages {
    <# A step that writes a job's image asks this first: the rolling mark is held, or can be taken now. $false = the step leaves
       the job as it is (said). A test session without the mark's state = $true (its fakes are not asked). #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$UpdaterJob = 'caj-si-updater', [string]$What = 'this step')
    if ($global:SI_UpdaterImageWrites -is [hashtable]) { if ($global:SI_UpdaterImageWrites.Held) { return $true } }
    elseif (Get-Module -Name Pester) { return $true }
    $ok = Enter-SIUpdaterImageWrites -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -UpdaterJob $UpdaterJob
    if (-not $ok -and (Get-Command -Name Write-UpdLog -ErrorAction SilentlyContinue)) { Write-UpdLog ('{0}: not done now -- no image is written without the mark; the next run tries again' -f $What) }
    [bool]$ok
}

function Clear-SIUpdaterStaleImageMark {
    <# An update that ended without letting the mark go (its execution was stopped): called by an image check that found NO update
       running -- a mark still 'rolling' that this run does not hold is set to idle. -UpdaterResource: the updater job as read. #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$UpdaterJob = 'caj-si-updater', [scriptblock]$Arm)
    try {
        if ($global:SI_UpdaterImageWrites -is [hashtable] -and $global:SI_UpdaterImageWrites.Held) { return $false }
        if (-not (Get-Command -Name Set-SIImageUpdatePhase -ErrorAction SilentlyContinue)) { return $false }
        if (-not $Arm) { $Arm = Get-SIUpdaterImageUpdateArm }
        $n = Get-SIImageUpdateJobNames
        $u = & $Arm 'GET' ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs/{2}' -f $SubscriptionId, $ResourceGroup, $UpdaterJob) $null $n.AppApi
        if ([string](Get-SIIuProp $u @('tags', $n.TagPhase)) -in '', 'idle', 'done') { return $false }
        $null = Set-SIImageUpdatePhase -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -UpdaterJob $UpdaterJob -Phase 'idle'
        if (Get-Command -Name Write-UpdLog -ErrorAction SilentlyContinue) { Write-UpdLog 'the mark an earlier update left (invardia-updater-phase) is set back to idle: no update runs now' }
        $true
    } catch { $false }
}

# ---- the image a job or app runs: one the shared image update put there? -----------------------------------------------------
# ($script: is read in the script that CALLS a function, not in this file: a job started from another script finds the function
# there already, so this file is not loaded again and its variables are empty. The state is therefore made where it is missing.)
function Get-SIUpdaterSignedBaseReader {
    <# The read of the signed list, run on its own (a script block). #>
    if ($null -eq $script:SIUpdaterSignedBaseReader) {
        $script:SIUpdaterSignedBaseReader = {
    # runs in a runspace of its own: the vendored tool's functions only (-Library), its own signature check, its own reads
    param([string]$Tool, [hashtable]$IuEnv, [string]$Image)
    $was = @{}
    try {
        foreach ($k in @($IuEnv.Keys)) { $was[$k] = [Environment]::GetEnvironmentVariable($k); [Environment]::SetEnvironmentVariable($k, [string]$IuEnv[$k]) }
        . $Tool -Library
        Initialize-IuConfig
        $bs = Get-IuBaseSet
        if (-not $bs.Ok) { return [pscustomobject]@{ Known = $false; Ok = $false; Why = "the signed set was not read: $($bs.Why)" } }
        $r = Get-IuRunningBase -Image $Image -Set $bs.Set
        if ($r.Base) { return [pscustomobject]@{ Known = $true; Ok = $true; Why = '' } }
        [pscustomobject]@{ Known = (-not $r.Transient); Ok = $false; Why = [string]$r.Why }
    } catch { [pscustomobject]@{ Known = $false; Ok = $false; Why = (("$($_.Exception.Message)") -split "`n")[0] } }
    finally { foreach ($k in @($was.Keys)) { [Environment]::SetEnvironmentVariable($k, $was[$k]) } }
}
    }
    $script:SIUpdaterSignedBaseReader
}
$null = Get-SIUpdaterSignedBaseReader

function Get-SIUpdaterSignedBase {
    <#
        Does -Image sit on a Microsoft base of the set Invardia signed for this install's ring? Invardia's own tool answers (its
        signature check over the set, its comparison of the image's layers with Microsoft's), with the updater's own rights: the
        install key in the vault, a pull of the image, Microsoft's public registry. Nothing is written, and no tag is read. The
        ring and the settings come from the updater's own run, never from the image update job. Asked once per image and run.
        Returns @{ Known ($false = it could not be told this run); Ok; Why }. -Reader: test seam. Never throws.
    #>
    param([Parameter(Mandatory)][string]$Image, [scriptblock]$Reader, [string]$Tool = '', [int]$TimeoutSeconds = 180)
    $no = { param($w) [pscustomobject]@{ Known = $false; Ok = $false; Why = $w } }
    if (-not ($global:SI_UpdaterSignedBases -is [hashtable])) { $global:SI_UpdaterSignedBases = @{} }
    if ($global:SI_UpdaterSignedBases.ContainsKey($Image)) { return $global:SI_UpdaterSignedBases[$Image] }
    $ps = $null; $ans = $null
    try {
        $g = { param($k) "$([Environment]::GetEnvironmentVariable($k))".Trim() }
        if (-not $Reader) {
            if (Get-Module -Name Pester) { return (& $no 'not read in a test') }
            if ((& $g 'SI_UPDATER_AUTH') -cne 'ManagedIdentity') { return (& $no 'the updater does not sign in as its managed identity') }
            if (-not $Tool) { foreach ($p in @('/si/engine/_shared/vendor/image-update/Invoke-SharedImageUpdate.ps1', [IO.Path]::Combine($PSScriptRoot, '..', '..', '..', 'engine', '_shared', 'vendor', 'image-update', 'Invoke-SharedImageUpdate.ps1'))) { if (Test-Path -LiteralPath $p) { $Tool = $p; break } } }
            if (-not $Tool) { return (& $no 'the shared image update is not in this image') }
            $stage = ConvertTo-SIUpdaterImageUpdateStage $global:SI_UpdaterResolvedRing
            # DATA-SI3-B011: the ring this run resolved, else the install's recorded ring -- never the job's environment
            if (-not $stage -and (Get-Command -Name Get-SIUpdaterRecordedRing -ErrorAction SilentlyContinue)) { $stage = ConvertTo-SIUpdaterImageUpdateStage (Get-SIUpdaterRecordedRing -Store $script:SIUpdaterProStore) }
            if (-not $stage) { return (& $no 'the install''s update ring is not known in this step') }
        } else { $stage = 'ring0' }
        $n = Get-SIImageUpdateJobNames
        $iu = @{ IU_IMAGE_MAP = (ConvertTo-SIImageMapEnvValue -Json (Get-SIImageMapText)); IU_CHANNEL = $(if ((Get-Command -Name Get-SIUpdaterInstallEdition -ErrorAction SilentlyContinue) -and (Get-SIUpdaterInstallEdition) -eq 'community') { 'community' } else { 'pro' }); IU_STAGE = $stage
                 IU_SUBSCRIPTION = (& $g 'SI_UPDATER_SUBSCRIPTION_ID'); IU_RESOURCE_GROUP = (& $g 'SI_UPDATER_RESOURCE_GROUP'); IU_REGISTRY = [string]$(if (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue) { Get-SIInstallTopology -Key acr }); IU_SELF_JOB = $n.Job
                 IU_CLIENT_ID = (& $g 'SI_UPDATER_CLIENT_ID'); IU_INSTALL_KEY_SECRET = ('https://{0}.vault.azure.net/secrets/{1}' -f (& $g 'SI_UPDATER_KEY_VAULT').ToLowerInvariant(), $n.KeySecret) }
        if ($Reader) { $ans = & $Reader $Tool $iu $Image }
        else {
            $ps = [powershell]::Create()
            $null = $ps.AddScript((Get-SIUpdaterSignedBaseReader).ToString()).AddArgument($Tool).AddArgument($iu).AddArgument($Image)
            $h = $ps.BeginInvoke()
            if (-not $h.AsyncWaitHandle.WaitOne($TimeoutSeconds * 1000)) { $ans = & $no ('no answer in {0} s' -f $TimeoutSeconds) }
            else { $ans = @($ps.EndInvoke($h) | Where-Object { $_ -and $_.PSObject.Properties['Known'] })[-1] }
        }
        if (-not $ans) { $ans = & $no 'no answer' }
    } catch { $ans = & $no ((("$($_.Exception.Message)") -split "`n")[0]) }
    finally { if ($ps) { try { $ps.Dispose() } catch { } } }
    # (only an answer is kept: a step later in the run, when the ring is known, asks again)
    if ($ans.Known) { $global:SI_UpdaterSignedBases[$Image] = $ans }
    $ans
}

function Get-SIUpdaterSignedBaseCheck { <# The check as Get-SISharedImageState takes it. #> { param($Image) Get-SIUpdaterSignedBase -Image $Image } }

function Get-SIUpdaterSharedImage {
    <# SI-AcrBuild.ps1 Get-SISharedImageState with the updater's own REST and its signed-base check; the registry's answers are kept
       for the run. @{ Ok; Known; Image; Digest; Kind; Why }. Never throws. #>
    param([AllowNull()]$Resource, [AllowEmptyString()][string]$LoginServer, [Parameter(Mandatory)][string]$Repo, [AllowEmptyString()][string]$CodeVersion, [scriptblock]$TagsOf, [scriptblock]$BaseCheck)
    if (-not (Get-Command -Name Get-SISharedImageState -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ Ok = $false; Known = $false; Image = ''; Digest = ''; Kind = ''; Why = 'this updater cannot tell a shared image update' } }
    if (-not ($global:SI_UpdaterSharedTags -is [hashtable])) { $global:SI_UpdaterSharedTags = @{} }
    $a = @{ Resource = $Resource; LoginServer = $LoginServer; Repo = $Repo; CodeVersion = $CodeVersion; Cache = $global:SI_UpdaterSharedTags; BaseCheck = $(if ($BaseCheck) { $BaseCheck } else { Get-SIUpdaterSignedBaseCheck }) }
    if ($TagsOf) { $a.TagsOf = $TagsOf } else { try { $a.Rest = Get-SIUpdaterRest } catch { return [pscustomobject]@{ Ok = $false; Known = $false; Image = ''; Digest = ''; Kind = ''; Why = 'the updater is not signed in' } } }
    Get-SISharedImageState @a
}

# ---- the job ------------------------------------------------------------------------------------------------------------------
function Invoke-SIUpdaterPostRollImageJob {
    <# The image update job at the end of a post-roll run: made / kept right by the code of the release just installed. That run
       reads no manifest, so the ring is not known to it: a job that is there keeps its ring; one that is not is made by the next
       image check (at most 15 minutes later), which reads the ring. -Arm: test seam. Never throws. #>
    param([hashtable]$Env = @{}, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [scriptblock]$Arm, $SettingsStore)
    if (-not $Arm -and (Get-Module -Name Pester)) { return $null }
    $get = { param($k) if ($Env.ContainsKey($k)) { "$($Env[$k])".Trim() } else { "$([Environment]::GetEnvironmentVariable($k))".Trim() } }
    $acr = [string]$(if (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue) { Get-SIInstallTopology -Key acr }); if (-not $acr) { return $null }   # DATA-SI3-043: the install record
    $upd = 'caj-si-updater'; try { $upd = [string](Get-SIUpdaterInstallName -Role updater -Env $Env) } catch { }
    $a = @{ SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; AcrName = $acr; UpdaterJob = $upd; Channel = ''; HasInstallKey = $null; Quiet = $true; SettingsStore = $SettingsStore }; if ($Arm) { $a.Arm = $Arm }
    Invoke-SIUpdaterImageUpdateJob @a
}

# SEC-LANE-1 / HEARTBEAT-FIELDS: the base of each running image, as Invardia's shared image update job measures it
# (its own Get-IuHeartbeat, the tool vendored byte for byte) -- kept in the updater's record cfg.InstallState 'ImageBases'
# (Save-SIUpdaterInstallStateValue), read by the heartbeat as Update.runningImages[].baseDigest. Keyed by the IMAGE digest: an image
# digest always has the same base, so an entry never goes stale; a new image digest is simply not known until measured.
$script:SIUpdaterImageBases = @{
    Row       = 'ImageBases'
    MaxChars  = 4000        # the row's value stays small: entries dropped from the end (the oldest) until it fits
    Minutes   = 4           # the measuring child process ends itself after this long (the tool's own hard stop)
    DigestRx  = '^sha256:[0-9a-f]{64}$'
    # Invardia's contract for Update.runningImages[].baseRepo (the tool gives mcr.microsoft.com/<repo>)
    BaseRepoRx = '^(mcr\.microsoft\.com\/)?[a-z0-9][a-z0-9._/-]{0,150}(:[A-Za-z0-9._-]{1,128})?$'
    # an image named by tag only (no digest to compare) is measured again at most this often
    UnpinnedHours = 24
    # the job's own settings the tool reads (plain values only; a secret reference is never copied)
    EnvNames  = @('IU_IMAGE_MAP', 'IU_CHANNEL', 'IU_STAGE', 'IU_SUBSCRIPTION', 'IU_RESOURCE_GROUP', 'IU_SELF_JOB', 'IU_CLIENT_ID', 'IU_REGISTRY', 'IU_INSTALL_KEY_SECRET', 'IU_ACR_AGENT_POOL')
    Tool      = '/si/engine/_shared/vendor/image-update/Invoke-SharedImageUpdate.ps1'
    Marker    = 'SI-IMAGE-BASES:'
}

function ConvertTo-SIUpdaterUtcText {
    <# PURE. A time as ConvertFrom-Json may give it (a date, or the text) -> 'yyyy-MM-ddTHH:mm:ssZ' (UTC); other text as it is. #>
    param($Value)
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    "$Value"
}

function ConvertTo-SIUpdaterImageBases {
    <# PURE. The tool's heartbeat answer (Get-IuHeartbeat: runningImages[] { component, repo, digest, baseRepo, baseDigest }) and
       the record kept so far (-PreviousText) -> the row's new value: { readUtc, measured, bases { <image digest> = { r = baseRepo,
       d = baseDigest } } } -- Invardia's consumers use the two together, so an entry is kept only with BOTH well-formed; what was
       measured now first, then the earlier entries of other image digests; at most MaxChars (the oldest dropped). '' = nothing
       measured now and nothing kept (the row is then not written). #>
    param($Heartbeat, [AllowEmptyString()][string]$PreviousText = '', [datetime]$NowUtc = [datetime]::UtcNow, [AllowEmptyCollection()][string[]]$Asked = @(),
          # L2: a record with no entry at all is kept too (its readUtc holds the back-off of a failed tag-only measure)
          [switch]$KeepEmpty)
    $c = $script:SIUpdaterImageBases
    $get = { param($x, $k) if ($null -eq $x) { return $null }; if ($x -is [System.Collections.IDictionary]) { if ($x.Contains($k)) { $x[$k] } } elseif ($x.PSObject.Properties[$k]) { $x.$k } }
    $b = [ordered]@{}
    foreach ($e in @(& $get $Heartbeat 'runningImages')) {
        if ($null -eq $e) { continue }
        $d = "$(& $get $e 'digest')"; $bd = "$(& $get $e 'baseDigest')"; $br = "$(& $get $e 'baseRepo')"
        if ($d -cmatch $c.DigestRx -and $bd -cmatch $c.DigestRx -and $br.Length -le 200 -and $br -cmatch $c.BaseRepoRx -and -not $b.Contains($d)) { $b[$d] = [ordered]@{ r = $br; d = $bd } }
    }
    $measured = $b.Count
    $now = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    # an image the job measured WITHOUT a base it could name: remembered with the time, so it is not measured again every check (M2)
    $none = [ordered]@{}
    foreach ($e in @(& $get $Heartbeat 'runningImages')) {
        if ($null -eq $e) { continue }
        $d = "$(& $get $e 'digest')"
        if ($d -cmatch $c.DigestRx -and -not $b.Contains($d) -and -not $none.Contains($d)) { $none[$d] = $now }
    }
    # a digest this check asked about (-Asked) that the job's answer does not name at all: remembered the same way
    foreach ($d in @($Asked)) { if ("$d" -cmatch $c.DigestRx -and -not $b.Contains("$d") -and -not $none.Contains("$d")) { $none["$d"] = $now } }
    $prev = $null; if ("$PreviousText".Trim()) { try { $prev = $PreviousText | ConvertFrom-Json -ErrorAction Stop } catch { $prev = $null } }
    if ($prev -and $prev.PSObject.Properties['bases'] -and $prev.bases) {
        foreach ($p in @($prev.bases.PSObject.Properties)) {
            $v = $p.Value
            if ($p.Name -cmatch $c.DigestRx -and $v -and $v.PSObject.Properties['r'] -and $v.PSObject.Properties['d'] -and "$($v.d)" -cmatch $c.DigestRx -and "$($v.r)".Length -le 200 -and "$($v.r)" -cmatch $c.BaseRepoRx -and -not $b.Contains($p.Name)) {
                $b[$p.Name] = [ordered]@{ r = "$($v.r)"; d = "$($v.d)" }
            }
        }
    }
    if ($prev -and $prev.PSObject.Properties['none'] -and $prev.none) {
        foreach ($p in @($prev.none.PSObject.Properties)) { $pv = ConvertTo-SIUpdaterUtcText $p.Value; if ($p.Name -cmatch $c.DigestRx -and $pv -match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$' -and -not $b.Contains($p.Name) -and -not $none.Contains($p.Name)) { $none[$p.Name] = $pv } }
    }
    if (-not $b.Count -and -not $none.Count -and -not $KeepEmpty) { return '' }
    $o = [ordered]@{ readUtc = $now; measured = $measured; bases = $b; none = $none }
    $json = ConvertTo-Json -InputObject $o -Depth 5 -Compress
    while ($json.Length -gt $c.MaxChars -and $none.Count) { $none.RemoveAt($none.Count - 1); $json = ConvertTo-Json -InputObject $o -Depth 5 -Compress }
    while ($json.Length -gt $c.MaxChars -and $b.Count) { $b.RemoveAt($b.Count - 1); $json = ConvertTo-Json -InputObject $o -Depth 5 -Compress }
    if (-not $b.Count -and -not $none.Count -and -not $KeepEmpty) { return '' }
    $json
}

function Get-SIUpdaterRunningImageRefs {
    <# PURE. Every container image the install's jobs and apps run (-Jobs / -Apps, ARM shape) -> @(image references). #>
    param([AllowEmptyCollection()][object[]]$Jobs = @(), [AllowEmptyCollection()][object[]]$Apps = @())
    @(foreach ($r in @(@($Jobs) + @($Apps))) {
        if (-not $r) { continue }
        $cs = @(); try { $cs = @($r.properties.template.containers | Where-Object { $_ }) } catch { $cs = @() }
        foreach ($ct in $cs) { if ("$($ct.image)".Trim()) { "$($ct.image)".Trim() } }
    })
}

function Test-SIUpdaterImageBasesDue {
    <# PURE. M2 (cost): measure ONLY when needed. The record is keyed by image digest and never goes stale for a digest, so the
       child that runs the shared tool is started only when a running image of the install's registry (-LoginServer) carries a
       digest the record does not know -- or, for an image named by tag only (no digest to compare), when the record is older than
       UnpinnedHours. -> @{ Due; Why }. #>
    param([AllowEmptyCollection()][string[]]$Images = @(), [AllowEmptyString()][string]$RecordText = '', [AllowEmptyString()][string]$LoginServer = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $c = $script:SIUpdaterImageBases
    $known = @{}; $read = $null
    $o = $null; if ("$RecordText".Trim()) { try { $o = $RecordText | ConvertFrom-Json -ErrorAction Stop } catch { $o = $null } }
    # an entry counts only in the shape the heartbeat takes it (both r and d well-formed) -- a wrong-shaped one is measured again
    if ($o -and $o.PSObject.Properties['bases'] -and $o.bases) {
        foreach ($p in @($o.bases.PSObject.Properties)) {
            $v = $p.Value
            if ($p.Name -cmatch $c.DigestRx -and $v -and $v.PSObject.Properties['r'] -and $v.PSObject.Properties['d'] -and "$($v.d)" -cmatch $c.DigestRx -and "$($v.r)".Length -le 200 -and "$($v.r)" -cmatch $c.BaseRepoRx) { $known[$p.Name] = $true }
        }
    }
    # measured without a base: known until UnpinnedHours have passed, then measured once more
    if ($o -and $o.PSObject.Properties['none'] -and $o.none) {
        foreach ($p in @($o.none.PSObject.Properties)) {
            $w = [datetime]::MinValue
            if ([datetime]::TryParse((ConvertTo-SIUpdaterUtcText $p.Value), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$w) -and ($NowUtc.ToUniversalTime() - $w).TotalHours -lt $c.UnpinnedHours) { $known[$p.Name] = $true }
        }
    }
    if ($o -and $o.PSObject.Properties['readUtc']) { $t = [datetime]::MinValue; if ([datetime]::TryParse((ConvertTo-SIUpdaterUtcText $o.readUtc), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$t)) { $read = $t } }
    $ls = "$LoginServer".Trim().ToLowerInvariant()
    $ours = @(@($Images) | Where-Object { $_ -and (-not $ls -or "$_".ToLowerInvariant().StartsWith($ls + '/')) })
    if (-not $ours.Count) { return [pscustomobject]@{ Due = $false; Why = 'no running image of the install''s own registry' } }
    $new = @($ours | ForEach-Object { if ("$_" -match '@(sha256:[0-9a-f]{64})$') { $Matches[1] } } | Where-Object { -not $known.ContainsKey($_) } | Select-Object -Unique)
    if ($new.Count) { return [pscustomobject]@{ Due = $true; Why = ('{0} running image digest(s) not measured yet' -f $new.Count); Digests = @($new) } }
    $unpinned = @($ours | Where-Object { "$_" -notmatch '@sha256:[0-9a-f]{64}$' })
    if ($unpinned.Count -and (-not $read -or ($NowUtc.ToUniversalTime() - $read).TotalHours -ge $c.UnpinnedHours)) { return [pscustomobject]@{ Due = $true; Why = ('{0} image(s) named by tag only, last measured over {1} h ago' -f $unpinned.Count, $c.UnpinnedHours) } }
    [pscustomobject]@{ Due = $false; Why = 'every running image digest is measured already'; Digests = @() }
}

function Get-SIUpdaterImageBasesEnv {
    <# PURE. The plain IU_* values of the shared job's own definition (ARM GET shape) the tool reads -> @{ name = value }. A value
       given as a secret reference is never taken (the tool reads the install key from Key Vault itself, IU_INSTALL_KEY_SECRET). #>
    param($Job)
    $out = @{}
    $cs = @(); try { $cs = @($Job.properties.template.containers | Where-Object { $_ }) } catch { $cs = @() }
    if (-not $cs.Count) { return $out }
    foreach ($e in @($cs[0].env)) {
        if ($null -eq $e) { continue }
        $n = [string]$e.name
        if ($script:SIUpdaterImageBases.EnvNames -cnotcontains $n) { continue }
        if ($e.PSObject.Properties['secretRef'] -and "$($e.secretRef)") { continue }
        if ($e.PSObject.Properties['value'] -and "$($e.value)".Trim()) { $out[$n] = "$($e.value)" }
    }
    $out
}

function Read-SIUpdaterImageBases {
    <# The shared job's own measure of the running images' bases: Invardia's tool, as vendored, in a CHILD PowerShell (nothing of
       it is loaded into the updater) under the job's own IU_* settings -- Initialize-IuConfig, the signed base set read with the
       install key (Get-IuBaseSet), Get-IuHeartbeat. Only inside an Azure job (the managed identity's endpoint) and only when the
       job definition carries its settings. Bounded: the child ends itself after Minutes. -> the tool's answer or $null. Never
       throws. -Run: test seam { param($Tool, $Env) } -> @{ Lines; Exit } (the child's output lines and its exit code). The answer is
       taken ONLY from the child's LAST line, and only when the child exited 0: a child that died gives nothing, never an earlier line. #>
    param([Parameter(Mandatory)]$Job, [string]$Tool = $script:SIUpdaterImageBases.Tool, [scriptblock]$Run)
    $c = $script:SIUpdaterImageBases
    try {
        $envs = Get-SIUpdaterImageBasesEnv -Job $Job
        if (-not $envs['IU_IMAGE_MAP'] -or -not $envs['IU_CLIENT_ID']) { return $null }
        if (-not $Run) {
            if (-not "$env:IDENTITY_ENDPOINT" -or -not (Test-Path -LiteralPath $Tool)) { return $null }
            $Run = {
                param($T, $E)
                $child = @"
`$ErrorActionPreference = 'Stop'
. '$($T -replace "'", "''")' -Library
Initialize-IuConfig
`$null = Start-IuHardStop -Minutes $($c.Minutes) -ExitCode 124
`$bs = try { Get-IuBaseSet } catch { `$null }
`$hb = Get-IuHeartbeat -Set `$(if (`$bs -and `$bs.Ok) { `$bs.Set })
'$($c.Marker)' + (ConvertTo-Json -InputObject `$hb -Depth 8 -Compress)
"@
                $file = Join-Path ([IO.Path]::GetTempPath()) ('si-image-bases-{0}.ps1' -f [guid]::NewGuid().ToString('n'))
                $saved = @{}
                try {
                    [IO.File]::WriteAllText($file, $child, [Text.UTF8Encoding]::new($false))
                    foreach ($k in @($c.EnvNames + 'IU_INSTALL_KEY')) { $saved[$k] = [Environment]::GetEnvironmentVariable($k); [Environment]::SetEnvironmentVariable($k, $(if ($E.ContainsKey($k)) { $E[$k] } else { $null })) }
                    $out = @(& pwsh -NoProfile -NonInteractive -File $file 2>$null)
                    [pscustomobject]@{ Lines = $out; Exit = $LASTEXITCODE }
                } finally {
                    foreach ($k in @($saved.Keys)) { [Environment]::SetEnvironmentVariable($k, $saved[$k]) }
                    Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
                }
            }
        }
        $res = & $Run $Tool $envs
        if ($null -eq $res -or -not $res.PSObject.Properties['Exit'] -or $res.Exit -ne 0) { return $null }
        $last = @(@($res.Lines) | ForEach-Object { "$_" } | Where-Object { $_.Trim() }) | Select-Object -Last 1
        $line = if ("$last".StartsWith($c.Marker)) { $last } else { '' }
        if (-not $line) { return $null }
        $line.Substring($c.Marker.Length) | ConvertFrom-Json -ErrorAction Stop
    } catch { $null }
}

function Save-SIUpdaterImageBases {
    <# The 15-minute image check (after it decided not to step aside): the shared job's measure of the running images' bases
       (Read-SIUpdaterImageBases) merged into the updater's record cfg.InstallState 'ImageBases' (ConvertTo-SIUpdaterImageBases;
       Save-SIUpdaterInstallStateValue, UpdatedBy caj-si-updater). M2: the child is started ONLY when a running image digest is not
       in the record yet (Test-SIUpdaterImageBasesDue) -- the same digests again start nothing. No job, no measure or no database =
       nothing written (the heartbeat then sends runningImages without the base). -> 'saved' | 'unchanged' | 'known' | 'none' |
       'failed'. Never throws. Seams: -Job (the job's definition), -Images (the running image references), -LoginServer,
       -Read { param($Job) }, -Store.Invoke. #>
    param([string]$SubscriptionId, [string]$ResourceGroup, $Job, [string[]]$Images, [string]$LoginServer = '', [scriptblock]$Read, $Store, [datetime]$NowUtc = [datetime]::UtcNow)
    $log = { param($m) if (Get-Command -Name Write-UpdLog -ErrorAction SilentlyContinue) { Write-UpdLog $m } }
    try {
        if (-not $Store -or -not $Store.Invoke -or -not (Get-Command -Name Save-SIUpdaterInstallStateValue -ErrorAction SilentlyContinue)) { return 'none' }
        $rowName = $script:SIUpdaterImageBases.Row
        # the updater's own record only (L2)
        $q = "SELECT CASE WHEN OBJECT_ID(N'cfg.InstallState') IS NULL THEN N'' ELSE ISNULL((SELECT Value FROM cfg.InstallState WHERE Name = N'$rowName' AND UpdatedBy = N'caj-si-updater'), N'') END AS Value;"
        $prev = [string](@(& $Store.Invoke $q @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { $_['Value'] } elseif ($_ -and $_.PSObject.Properties['Value']) { $_.Value } })[0])
        $arm = ($SubscriptionId -and $ResourceGroup -and (Get-Command -Name Invoke-SIUpdaterArm -ErrorAction SilentlyContinue))
        $rg = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App' -f $SubscriptionId, $ResourceGroup
        if ($null -eq $Images) {
            if (-not $arm) { return 'none' }
            $Images = @(Get-SIUpdaterRunningImageRefs -Jobs @(Invoke-SIUpdaterArm -Path ($rg + '/jobs') -List) -Apps @(Invoke-SIUpdaterArm -Path ($rg + '/containerApps') -List))
        }
        $due = Test-SIUpdaterImageBasesDue -Images $Images -RecordText $prev -LoginServer $LoginServer -NowUtc $NowUtc
        if (-not $due.Due) { return 'known' }
        if (-not $Job) {
            if (-not $arm) { return 'none' }
            $Job = Invoke-SIUpdaterArm -Path ('{0}/jobs/{1}' -f $rg, (Get-SIImageUpdateJobNames).Job) -AllowNotFound
        }
        if (-not $Job) { return 'none' }
        & $log ('the base images of the running images are measured: {0}' -f $due.Why)
        $asked = @($(if ($due.PSObject.Properties['Digests']) { $due.Digests }))
        $hb = $null; $why = ''
        try { $hb = if ($Read) { & $Read $Job } else { Read-SIUpdaterImageBases -Job $Job } } catch { $hb = $null; $why = $_.Exception.Message }
        if (-not $hb) {
            # M3 (re-review): a failed measure (the child ended non-zero, at its hard stop, or threw) is remembered too -- the digests
            # it was asked about, with the time -- so a broken tool is tried again a day later, never every 15 minutes
            & $log ('the security image update''s measure of the base images could not be read{0} -- tried again in {1} h; the heartbeat sends what it knew' -f $(if ($why) { " ($why)" } else { '' }), $script:SIUpdaterImageBases.UnpinnedHours)
            $rec = ConvertTo-SIUpdaterImageBases -Heartbeat $null -PreviousText $prev -NowUtc $NowUtc -Asked $asked -KeepEmpty
            if ($rec) { $null = Save-SIUpdaterInstallStateValue -Store $Store -Name $rowName -Value $rec }
            return 'none'
        }
        $new = ConvertTo-SIUpdaterImageBases -Heartbeat $hb -PreviousText $prev -NowUtc $NowUtc -Asked $asked
        if (-not $new) { return 'none' }
        $same = $false
        try { $a = $prev | ConvertFrom-Json -ErrorAction Stop; $b = $new | ConvertFrom-Json; $same = (ConvertTo-Json @($a.bases, $a.none) -Compress -Depth 4) -ceq (ConvertTo-Json @($b.bases, $b.none) -Compress -Depth 4) } catch { $same = $false }
        # (the same bases and the same unmeasurable images: written anyway when a tag-only image made it due, so its read time moves on)
        if ($same -and $due.Why -notmatch 'named by tag only') { return 'unchanged' }
        if (Save-SIUpdaterInstallStateValue -Store $Store -Name $rowName -Value $new) { 'saved' } else { 'failed' }
    } catch { & $log ('WARNING: the base images of the running images could not be recorded ({0}) -- the heartbeat sends what it knew' -f $_.Exception.Message); 'failed' }
}

$script:SIImageJobOwnReport = $true   # SI #1713: on only with the shared tool 1.2.5 or newer (it asks IU_REPORT_HOOK at every run); an older tool knows no hook

function Get-SIUpdaterRunningCodeVersion {
    <# The SecurityInsight version of the code that runs NOW: the VERSION file of this image (/si; the repository root in a test), never a
       tag -- a tag on a job can be written by whoever may write the job. '' = not readable. Never throws. #>
    param([string[]]$Candidates)
    if (-not $Candidates) { $Candidates = @('/si', [IO.Path]::Combine($PSScriptRoot, '..', '..', '..')) }
    foreach ($root in $Candidates) {
        try { $v = ([IO.File]::ReadAllText([IO.Path]::Combine($root, 'VERSION'))).Trim().TrimStart([char]0xFEFF); if ($v -match '^\d+\.\d+\.\d+(\.\d+)?$') { return $v } } catch { }
    }
    ''
}

function Save-SIUpdaterImageJobOwnWrite {
    <#
        #1731: SecurityInsight wrote caj-si-image-update itself (a new image map): what the job ran with BEFORE that write goes into the
        updater's own record (cfg.UpdaterWakeState 'UpdaterWakeExecutions', key image-update@was; the engine may not write it), so
        an execution that started before the write is not read as one with a start override. -Before: the job as it was. Never throws.
    #>
    param($Store, [Parameter(Mandatory)]$Before, [Parameter(Mandatory)][datetime]$NowUtc, [string]$Lib = '')
    try {
        if (-not $Store -or -not $Store.Invoke) { return $false }
        if (-not (Get-Command -Name Add-SIUpdaterWakeOwnWrite -ErrorAction SilentlyContinue)) {
            if (-not $Lib -and $siAutoRoot) { $Lib = [IO.Path]::Combine($siAutoRoot, 'setup', '_shared', 'SI-UpdaterWakeSetup.ps1') }
            if (-not $Lib -or -not (Test-Path -LiteralPath $Lib)) { return $false }
            . $Lib
        }
        $hash = Get-SIUpdaterWakeSpecFingerprint -Resource $Before
        if (-not $hash) { return $false }
        $row = @(& $Store.Invoke (Get-SIUpdaterWakeRowSql -Name 'UpdaterWakeExecutions' -Read) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $_ })[0]
        $o = [ordered]@{}; $txt = if ($row) { [string]$row.Value } else { '' }
        if ($txt.Trim()) { foreach ($p in ($txt | ConvertFrom-Json -ErrorAction Stop).PSObject.Properties) { $o[$p.Name] = $(if ($p.Value -is [datetime]) { $p.Value.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { [string]$p.Value }) } }
        $o['image-update@was'] = Add-SIUpdaterWakeOwnWrite -Value $(if ($o.Contains('image-update@was')) { [string]$o['image-update@was'] } else { '' }) -Hash $hash -AtUtc $NowUtc
        $null = & $Store.Invoke (Get-SIUpdaterWakeRowSql -Name 'UpdaterWakeExecutions') ([ordered]@{ Value = (ConvertTo-Json -Compress -InputObject $o) }) 'nonquery'
        $true
    } catch { $false }
}

function Invoke-SIUpdaterImageUpdateJob {
    <# caj-si-image-update compared in full and kept right (Invoke-SIImageUpdateJobEnsure). Quiet when it is as it must be; a change
       made outside SecurityInsight is a WARNING line and goes to the run's failure report. The rolling mark is not touched here.
       -OnlyExisting: the check between two updates (never makes the job, never waits for its run). Never throws. #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$AcrName,
          [string]$UpdaterJob = 'caj-si-updater', $Ring = $null, [ValidateSet('pro', 'community', '')][string]$Channel = 'pro',
          [AllowEmptyString()][string]$Version = '', [AllowNull()][object]$HasInstallKey = $true, [scriptblock]$Arm, [switch]$Quiet, [switch]$OnlyExisting, [switch]$JobOnly, [scriptblock]$Now, $Store,
          [scriptblock]$Digest, [scriptblock]$SharedImage, $SettingsStore)
    $log = { param($m) if (Get-Command -Name Write-UpdLog -ErrorAction SilentlyContinue) { Write-UpdLog $m } }
    try {
        if (-not (Get-Command -Name Invoke-SIImageUpdateJobEnsure -ErrorAction SilentlyContinue)) { & $log 'the image update job: not in this updater image (setup\_shared\SI-ImageUpdateJob.ps1 not loaded) -- nothing checked'; return $null }
        if (-not $Arm) { $Arm = Get-SIUpdaterImageUpdateArm }
        # tool 1.1.0 (IMAGE-JOB-SELF-SWAP-1): the registry's answers -- the digest of a release tag, and whether the job's own image is
        # the shared update's build of it -- through the updater's own REST (seams: -Digest, -SharedImage)
        if (-not $Digest -and (Get-Command -Name Get-SIAcrManifestDigest -ErrorAction SilentlyContinue)) {
            $Digest = { param($LoginServer, $Repo, $Tag) Get-SIAcrManifestDigest -Rest (Get-SIUpdaterRest) -LoginServer $LoginServer -Repo $Repo -Tag $Tag -ExpectedLoginServer $LoginServer } }
        if (-not $SharedImage) {
            # ... a build of the version THIS code is (IMAGE-NO-VERSION-1 pt 7): a build of an earlier version is not kept, so the job follows a
            # code release. Never the job's own version tag: it says what the job ran, not what the install runs
            # The registry could not say (Known = $false): the image stays when the job's own mark is this version -- never written over blind
            $SharedImage = { param($Job, $LoginServer, $Repo)
                $rv = Get-SIUpdaterRunningCodeVersion
                $st = Get-SIUpdaterSharedImage -Resource $Job -LoginServer $LoginServer -Repo $Repo -CodeVersion $rv
                if ($st -and -not $st.Ok -and -not $st.Known -and $rv -and [string](Get-SIIuProp $Job @('tags', (Get-SIImageMarkNames).Code)) -ceq $rv) { return [pscustomobject]@{ Ok = $true; Known = $false; Why = $st.Why } }
                $st } }
        # the updater's FALLBACK, BEFORE the keeper: the job's own new image broke and it could not roll itself back -> the released
        # image by digest (framework IMAGE-NO-VERSION-1 pt 5)
        if (Get-Command -Name Invoke-SIImageUpdateJobPutBack -ErrorAction SilentlyContinue) {
            $pa = @{ Arm = $Arm; SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; AcrName = $AcrName; UpdaterJob = $UpdaterJob }
            if ($Digest) { $pa.Digest = $Digest }; if ($Now) { $pa.Now = $Now }
            $pb = Invoke-SIImageUpdateJobPutBack @pa
            foreach ($l in @($pb.Lines)) { & $log $l }
            if ($pb.Action -in 'put-back', 'waiting') { & $log $pb.Reason }
            if ($pb.Action -eq 'put-back' -and (Get-Command -Name Add-SIUpdaterFailureIf -ErrorAction SilentlyContinue)) { Add-SIUpdaterFailureIf 'settings' ([string]$pb.Reason) 'si-upd-0824' }
        }
        $a = @{ Arm = $Arm; SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; AcrName = $AcrName; UpdaterJob = $UpdaterJob; Phase = ''
                Stage = (ConvertTo-SIUpdaterImageUpdateStage $Ring); Channel = $Channel; Version = $Version; HasInstallKey = $HasInstallKey; SharedImage = $SharedImage }
        if ($Digest) { $a.Digest = $Digest }
        # the job's OWN status report to Invardia (SI #1713): the job asks SecurityInsight's script at EVERY run whether the customer lets it
        # send (engine/_shared/SI-ImageJobReportAnswer.ps1 reads SI_Telemetry_Enabled itself), so an "off" arrives also while this check is
        # stopped or disabled. Switched off = nothing is sent; the heartbeat carries a new result at once either way
        $a.Report = if ($script:SIImageJobOwnReport) { 'hook' } else { 'off' }
        if ($OnlyExisting) { $a.OnlyExisting = $true; $a.WaitSeconds = 0 }
        if ($JobOnly) { $a.JobOnly = $true }
        if ($Now) { $a.Now = $Now }
        if ($Store -and $Store.Invoke) { $a.Sql = { param($Query, $Params, $Mode) & $Store.Invoke $Query $Params $Mode | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [pscustomobject]$_ } else { $_ } } } }
        # #1731: the job as it was read right before SecurityInsight's own write of it
        $armAsked = $a.Arm; $ownWrite = @{ Read = $null; Before = $null; AtUtc = $null }
        $a.Arm = { param([string]$Method, [string]$Path, $Body, [string]$Api)
            $ans = & $armAsked $Method $Path $Body $Api
            if ($Path -match '/jobs/caj-si-image-update(\?|$)') {
                if ($Method -eq 'GET') { $ownWrite.Read = $ans } elseif ($Method -in 'PUT', 'PATCH' -and $ownWrite.Read -and -not $ownWrite.Before) { $ownWrite.Before = $ownWrite.Read; $ownWrite.AtUtc = [datetime]::UtcNow }
            }
            $ans }
        $r = Invoke-SIImageUpdateJobEnsure @a
        # (a job that was changed outside SecurityInsight is never recorded as its own earlier values)
        if ($r -and $ownWrite.Before -and $r.Action -eq 'updated' -and -not @($r.Changed).Count) {
            $ownStore = if ($SettingsStore) { $SettingsStore } else { $Store }
            $null = Save-SIUpdaterImageJobOwnWrite -Store $ownStore -Before $ownWrite.Before -NowUtc $ownWrite.AtUtc
        }
        # not made at this install yet: why, for the heartbeat (cfg.InstallState 'ImageUpdateJob'; it sends it only while the job is not there)
        if ($Store -and $r.Action -in 'not-ready', 'made', 'updated', 'kept', 'waiting' -and (Get-Command -Name Save-SIUpdaterInstallStateValue -ErrorAction SilentlyContinue)) {
            $nr = $r.Action -eq 'not-ready'
            $null = Save-SIUpdaterInstallStateValue -Store $Store -Name 'ImageUpdateJob' -Value (ConvertTo-Json -Compress -InputObject ([ordered]@{ state = $(if ($nr) { 'not-ready' } else { 'there' }); why = $(if ($nr) { [string]$r.Reason } else { '' }) }))
        }
        $loud = @($r.Lines | Where-Object { $_ -match '^WARNING' }).Count -or $r.Action -in 'made', 'updated', 'failed', 'waiting'
        if ($loud -and $global:SI_UpdaterQuiet -and (Get-Command -Name Stop-SIUpdaterQuiet -ErrorAction SilentlyContinue)) { Stop-SIUpdaterQuiet -Flush }
        foreach ($l in @($r.Lines)) { & $log $l }
        if (-not ($Quiet -and $r.Action -in 'kept', 'absent')) { & $log $r.Reason }
        if (Get-Command -Name Add-SIUpdaterFailureIf -ErrorAction SilentlyContinue) {
            if (@($r.Changed).Count) { Add-SIUpdaterFailureIf 'settings' ('SECURITY: the image update job caj-si-image-update was changed outside SecurityInsight ({0}): {1}' -f $(if ($r.Action -eq 'updated') { 'put back' } else { $r.Action }), (@($r.Changed) -join '; ')) }
            foreach ($l in @($r.Lines | Where-Object { $_ -match 'image update tags of' })) { Add-SIUpdaterFailureIf 'settings' ($l -replace '^WARNING: ', '') }
            # an install whose updater signs in with a certificate gets no image update job (it runs only as the managed identity): never silent
            if ($r.Action -eq 'not-ready' -and $r.Reason -match 'signs in with a certificate') { Add-SIUpdaterFailureIf 'settings' ('{0} -- Microsoft''s newest images reach this install only with a SecurityInsight release (si-upd-0825)' -f $r.Reason) 'si-upd-0825' }
        }
        $r
    } catch { & $log ('WARNING: the image update job could not be checked ({0}) -- the next update tries again' -f $_.Exception.Message); $null }
}
function Invoke-SIUpdaterImageResultHeartbeat {
    <#
        Invardia ruling 2026-12-18 (security): an image-update result never waits for the half-hour heartbeat. Every image check
        reads caj-si-image-update's OWN result (its tags invardia-iu-phase / -result / -seq, written by Invardia's tool); when a
        run has ENDED (phase '' or done) with a result or sequence this updater has not had sent yet, ONE extra execution of the
        heartbeat job goes at once (SI_HEARTBEAT_EXTRA = image-result: the full heartbeat, outside the half hour's claim). The
        sequence + result sent are recorded (cfg.InstallState 'ImageResultHeartbeat', the updater's own row) only when the start
        was taken -- one extra send per new result, never a loop; a start that did not happen is tried at the next check.
        -Arm as Invoke-SIImageUpdateJobEnsure's; -Store.Invoke the Pro database; -Start { param($Base) } -> @{ Started } (test
        seam; default Start-SIHeartbeatEdge -Edge image-result). Returns @{ Action = none | running | known | sent | failed; Key }.
        Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, $Store, [scriptblock]$Start)
    $out = { param($a, $k) [pscustomobject]@{ Action = $a; Key = [string]$k } }
    try {
        if (-not $Store -or -not $Store.Invoke) { return (& $out 'none' '') }
        $n = Get-SIImageUpdateJobNames
        $base = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs' -f $SubscriptionId, $ResourceGroup
        $job = & $Arm 'GET' ('{0}/{1}' -f $base, $n.Job) $null $n.AppApi
        if (-not $job) { return (& $out 'none' '') }
        $tag = { param($k) "$(ConvertTo-SITagText (Get-SIIuProp $job @('tags', $k)))".Trim() }
        $phase = & $tag 'invardia-iu-phase'; $result = & $tag 'invardia-iu-result'; $seq = & $tag 'invardia-iu-seq'
        if (-not $result -and -not $seq) { return (& $out 'none' '') }
        if ($phase -and $phase -ne 'done') { return (& $out 'running' '') }
        $key = '{0}|{1}' -f $seq, $result
        $row = 'ImageResultHeartbeat'
        $last = [string](@(& $Store.Invoke ("SELECT CASE WHEN OBJECT_ID(N'cfg.InstallState') IS NULL THEN N'' ELSE ISNULL((SELECT Value FROM cfg.InstallState WHERE Name = N'$row' AND UpdatedBy = N'caj-si-updater'), N'') END AS Value;") @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { $_['Value'] } elseif ($_ -and $_.PSObject.Properties['Value']) { $_.Value } })[0])
        if ($last -ceq $key) { return (& $out 'known' $key) }
        if (-not $Start) {
            if (-not (Get-Command -Name Start-SIHeartbeatEdge -ErrorAction SilentlyContinue)) { return (& $out 'failed' $key) }
            $Start = { param($B) Start-SIHeartbeatEdge -Base $B -Edge 'image-result' -Arm { param($m, $p, $b) Invoke-SIUpdaterArm -Method $m -Path $p -Body $b -ApiVersion '2025-07-01' -AllowNotFound:($m -eq 'GET') } }
        }
        $s = $null; try { $s = & $Start $base } catch { $s = $null }
        if (-not $s -or -not $s.Started) { return (& $out 'failed' $key) }
        $null = & $Store.Invoke "IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL BEGIN IF EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = @Name) UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'caj-si-updater' WHERE Name = @Name; ELSE INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (@Name, @Value, N'caj-si-updater'); END" @{ Name = $row; Value = $key } 'nonquery'
        if (Get-Command -Name Write-UpdLog -ErrorAction SilentlyContinue) { Write-UpdLog ('the security image update has a new result ({0}, run {1}) -- the heartbeat was sent at once' -f $result, $seq) }
        & $out 'sent' $key
    } catch { & $out 'failed' '' }
}
