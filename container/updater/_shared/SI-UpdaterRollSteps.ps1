#Requires -Version 5.1
<#
    caj-si-updater -- THE ROLL STEPS of the one update client (SI #750 (b), 2026-10-27; framework PRO-COMMUNITY-SAME): dot-
    sourced by _shared/SI-UpdaterInvardia.ps1, which runs them for every install, Pro and Community, the same way:
      Resolve-SIUpdaterRunningRelease    the release the jobs run (the recorded applied version when it is a build of it)
      Get-SIUpdaterNeedsQuiet            a release that must be installed while no SI job runs (UPDATE-NEEDS-QUIET.txt)
      Invoke-SIUpdaterInvardiaPreRoll    the manual-deploy mark + the quiet wait, before a roll (name kept: Pro tests call it)
      New-SIUpdaterSelfMovePlan          the updater's own move, planned before the release's update script runs
      Invoke-SIUpdaterSelfMoveAfterEngine  the updater itself, right after the engine roll read back healthy (that script's 4b)
      Invoke-SIUpdaterInvardiaPostRoll   the web app, the installed record (the updater itself only when not moved already)
      Invoke-SIUpdaterInvardiaSelfRetry  an earlier self-roll that is owed
      Save-SIUpdaterInvardiaStateRow     the compact update state into cfg.InstallState 'UpdateState' (the Settings page)
    Nothing here reads the Invardia update client (the Pro-only engine client). PS 5.1 and 7.
#>
function Resolve-SIUpdaterRunningRelease {
    <#
        PURE. The release the jobs run, for the forward-only version rule and the update record's from-version. -Deployed is what
        the environment says (the recorded release, else the image tags' base version, e.g. '3.0.0'); -AppliedVersion is
        what this updater recorded when it last applied an Invardia release (e.g. '3.0.0.202610142040'). The applied
        version is taken ONLY when it is a build OF the deployed version (it starts with it plus a dot) -- the deployed
        one stays for anything else (a manual deploy of another release, no record, a record of an older release).
    #>
    param([AllowEmptyString()][AllowNull()][string]$Deployed, [AllowEmptyString()][AllowNull()][string]$AppliedVersion)
    $d = "$Deployed".Trim(); $a = "$AppliedVersion".Trim()
    if ($d -and $a -match '^\d+(?:\.\d+){1,3}$' -and $a.StartsWith($d + '.', [StringComparison]::Ordinal)) { return $a }
    $d
}

function Get-SIUpdaterNeedsQuiet {
    <#
        PURE (reads one file). Must this release be installed while NO SecurityInsight job runs? Only when the release says
        so itself: a file UPDATE-NEEDS-QUIET.txt at its root, holding the reason in plain words (a database change the
        version before it cannot run against). Returns the reason, '' = no (the normal case: it installs at once).
    #>
    param([string]$SIRoot = '')
    if (-not $SIRoot) { return '' }
    $f = Join-Path $SIRoot 'UPDATE-NEEDS-QUIET.txt'
    if (-not (Test-Path -LiteralPath $f)) { return '' }
    $t = ''; try { $t = "$([IO.File]::ReadAllText($f))".Trim() } catch { }
    if ($t) { ($t -split "`r?`n")[0].Trim() } else { 'the release asks for it' }
}

function Invoke-SIUpdaterInvardiaPreRoll {
    <#
        Before a code roll from Invardia: a manual deploy in progress (tag si-deploy-running on the updater job) = do not
        roll now. A PIPELINE RUN IN PROGRESS HOLDS THE UPDATE (owner 2026-10-23: "Should the rolls skip installs that are
        mid-run (large installs pick up the new build at their next run)?" -> "yes to both"; this REPLACES the rule of
        2026-10-12, "an SI run in progress does not hold the update"): that is decided AFTER this check, from the install's
        state store, by the run gate (SI-UpdaterRunGate.ps1) -- the update waits, and the pipeline runner starts it again
        between the run and the next one. The SI jobs' executions read here are only said in the log. A release that says
        it must be installed while nothing runs at all (Get-SIUpdaterNeedsQuiet) still waits for the running jobs, up to
        -WaitMinutes, then for the next updater run (what an updater image without the run gate honours).
        Returns @{ Go; Reason; Environment } (Environment = Get-SIUpdaterEnvironment, for the post-roll). A machine
        without the channel helpers (an older image) = Go with no environment. Never throws.
    #>
    param([Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$AcrName, [Parameter(Mandatory)][string]$SubscriptionId,
          [string]$UpdaterJob = 'caj-si-updater', [int]$WaitMinutes = 60, [string]$SIRoot = '',
          # SEC-LANE-1: an image-only release never waits for running jobs -- only the manual-deploy mark is honoured
          [switch]$NoQuietWait)
    if (-not (Get-Command -Name Get-SIUpdaterEnvironment -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ Go = $true; Reason = ''; Environment = $null } }
    try {
        $envNow = Get-SIUpdaterEnvironment -ResourceGroup $ResourceGroup -AcrName $AcrName -SubscriptionId $SubscriptionId -UpdaterJob $UpdaterJob
        $lock = Test-SIUpdaterDeployLock -Value $envNow.DeployLock
        if ($lock.Reason) { Write-UpdLog $lock.Reason }
        if ($lock.Locked) { return [pscustomobject]@{ Go = $false; Reason = $lock.Reason; Environment = $envNow } }
        # this run's own mark, from here to its end (Invoke-SIUpdater takes it away on every way out)
        if ($envNow.UpdaterId -and (Get-Command -Name Enter-SIUpdaterDeployMark -ErrorAction SilentlyContinue)) {
            try { Enter-SIUpdaterDeployMark -JobId $envNow.UpdaterId -Arm { param($Method, $Path, $Body) if ($Body) { Invoke-SIUpdaterArm -Method $Method -Path $Path -Body (ConvertTo-Json -InputObject $Body -Depth 6 -Compress) } else { Invoke-SIUpdaterArm -Method $Method -Path $Path } } }
            catch { Write-UpdLog ("the mark that says this update works could not be written ({0}) -- the update goes on" -f $_.Exception.Message) }
        }
        if ($NoQuietWait) { return [pscustomobject]@{ Go = $true; Reason = ''; Environment = $envNow } }
        $quiet = Get-SIUpdaterNeedsQuiet -SIRoot $SIRoot
        if ($quiet) {
            Write-UpdLog ("this release is installed only while no SecurityInsight job runs: {0}" -f $quiet)
            if (-not (Wait-SIUpdaterPipelineIdle -JobNames @($envNow.JobNames) -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId -Minutes $WaitMinutes)) {
                return [pscustomobject]@{ Go = $false; Reason = ("an SI run was in progress and this release must be installed while nothing runs ({0}) -- the update waits for the next updater run" -f $quiet); Environment = $envNow }
            }
        } else {
            $busy = @(); try { $busy = @(Get-SIUpdaterBusyJobs -JobNames @($envNow.JobNames) -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId) } catch { }
            if ($busy.Count) { Write-UpdLog ("SI jobs are running ({0}) -- whether a pipeline run is going is read from the state store next (the run gate)" -f ($busy -join ', ')) }
        }
        [pscustomobject]@{ Go = $true; Reason = ''; Environment = $envNow }
    } catch { [pscustomobject]@{ Go = $true; Reason = ("the environment could not be read ({0}) -- rolling without the deploy-lock check" -f $_.Exception.Message); Environment = $null } }
}

function New-SIUpdaterSelfMovePlan {
    <#
        PURE. The updater's own move, planned by the run BEFORE the release's setup\Invoke-SIContainerUpdate.ps1 runs (live
        2026-11-12: the move was the run's LAST step, so an update stopped in the steps after the engine roll left the updater on
        its old image). The release's script carries it out right after its engine roll READ BACK HEALTHY, through
        Invoke-SIUpdaterSelfMoveAfterEngine; the post-roll then only reports it. Kept in $global:SI_UpdaterSelfMove for the run.
        -SelfRoll: test seam { param($Plan, $Tag) } -> the self-roll result.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, [Parameter(Mandatory)][string]$Version, [string]$Commit = '', $Environment,
          [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$AcrName, [Parameter(Mandatory)][string]$SubscriptionId,
          [string]$UpdaterJob = 'caj-si-updater', [switch]$SelfOff, [scriptblock]$SelfRoll)
    [pscustomobject]@{ SIRoot = $SIRoot; Version = $Version; Commit = $Commit; Environment = $Environment; ResourceGroup = $ResourceGroup
                       AcrName = $AcrName; SubscriptionId = $SubscriptionId; UpdaterJob = $UpdaterJob; SelfOff = [bool]$SelfOff; SelfRoll = $SelfRoll
                       Done = $false; Tried = $false; Result = $null }
}

function Invoke-SIUpdaterSelfMoveAfterEngine {
    <#
        Called by the release's setup\Invoke-SIContainerUpdate.ps1 (step 4b) ONLY after every engine job read back on the
        release's image: the updater's own job onto the release's updater image NOW (Invoke-SIUpdaterSelfRoll: built when the
        registry lacks it, one PATCH, read back, recorded) -- before the steps that follow the roll, so an update stopped in
        them still leaves the updater on the new image. Tried once per run. Only a move that did NOT fail marks the plan done;
        one that FAILED (it threw, or its result says failed) leaves it NOT done, so the post-roll tries the move again LAST,
        as before 3.1.16 -- and that try's own failure path marks it pending on the job for the next run. No plan / no
        environment = nothing done, $null (the post-roll then moves it last, as before). Never throws; returns the result.
    #>
    $p = $global:SI_UpdaterSelfMove
    if (-not $p -or $p.Done) { return $null }
    if ($p.PSObject.Properties['Tried'] -and $p.Tried) { return $null }
    if (-not $p.SelfRoll -and (-not $p.Environment -or -not (Get-Command -Name Invoke-SIUpdaterSelfRoll -ErrorAction SilentlyContinue))) { return $null }
    if ($p.PSObject.Properties['Tried']) { $p.Tried = $true } else { $p | Add-Member -NotePropertyName Tried -NotePropertyValue $true -Force }
    $res = $null
    try {
        $tag = New-SIUpdaterBuildTag -Version $p.Version -Commit $p.Commit
        Write-UpdLog 'updater: the engine jobs read back healthy -- the updater moves itself now, before the steps that follow'
        $res = if ($p.SelfRoll) { & $p.SelfRoll $p $tag }
               else { Invoke-SIUpdaterSelfRoll -SIRoot $p.SIRoot -ResourceGroup $p.ResourceGroup -AcrName $p.AcrName -SubscriptionId $p.SubscriptionId -LoginServer $p.Environment.LoginServer `
                          -Tag $tag -JobName $p.UpdaterJob -JobId $p.Environment.UpdaterId -CurrentImage $p.Environment.UpdaterImage -Disabled:([bool]$p.SelfOff) }
        if ($res) { Write-UpdLog ("updater: {0} -- {1}" -f $res.Action, $res.Reason) }
    } catch {
        $res = [pscustomobject]@{ Action = 'failed'; Reason = ("the updater could not be moved now ({0}) -- SecurityInsight IS updated; the update tries it again at its end" -f $_.Exception.Message) }
        Write-UpdLog ("NOTE: updater: {0}" -f $res.Reason)
    }
    $p.Result = $res
    # a failed early move is NOT done: the post-roll moves the updater again, last (its failure marks it pending)
    $p.Done = [bool]($res -and [string]$res.Action -ne 'failed')
    $res
}

function Test-SIUpdaterSelfMovedEarly {
    <# PURE (reads the run's plan). Did the updater already move itself onto the release this run (the early move, right
       after the engine jobs read back healthy)? -Plan: default $global:SI_UpdaterSelfMove. #>
    param($Plan = $global:SI_UpdaterSelfMove)
    [bool]($Plan -and $Plan.Done -and $Plan.Result -and @('rolled', 'current') -contains [string]$Plan.Result.Action)
}

function Get-SIUpdaterUpdateFailedLine {
    <# PURE. The log line of an update whose release script ended with exit -Code <> 0 and whose failed job restores all
       succeeded. When the updater had ALREADY moved itself (-SelfMoved), the engine jobs and the updater run the new release
       and only a later step failed -- "every changed job was restored" would not be true then. #>
    param([int]$Code, [switch]$SelfMoved)
    if ($SelfMoved) { return ("the update FAILED (exit {0}) in a step after the move -- the engine jobs and the updater run the new release; the failed step is tried again by the next run" -f $Code) }
    "the update FAILED (exit $Code) -- every changed job was restored to its previous image"
}

function Invoke-SIUpdaterInvardiaPostRoll {
    <#
        After the engine jobs rolled to a release from Invardia -- what the ring channel does after its roll (#350), so an
        environment that takes its updates from Invardia (Pro customers, and ring 1 once it moves there) gets the SAME update:
          1. Pro: the web app + MCP server onto the release (Invoke-SIUpdaterAppRoll: build, roll, health-check, restore);
          2. what now runs, as tags on the updater job (si-installed / si-installed-commit);
          3. the updater's own job onto the release's updater image (Invoke-SIUpdaterSelfRoll; SI_UPDATER_SELF_UPDATE=0 = off) --
             since 2026-11-12 done already by the release's own script right after the engine roll read back healthy
             (Invoke-SIUpdaterSelfMoveAfterEngine): then only reported here. A release whose script does not do it (an older
             one -- a rollback to the release before, say): moved here, LAST, as before.
        Returns @{ Code (0 ok / 1 the web app failed); Text }. A failure of 3. never fails the run (retried next run).
    #>
    param([Parameter(Mandatory)][string]$SIRoot, [Parameter(Mandatory)][string]$Version, [string]$Commit = '', $Environment,
          [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$AcrName, [Parameter(Mandatory)][string]$SubscriptionId,
          [string]$UpdaterJob = 'caj-si-updater', [string]$WebApp = 'ca-si-management', [string]$McpApp = 'ca-si-mcp', [switch]$SelfOff)
    if (-not $Environment -or -not (Get-Command -Name New-SIUpdaterBuildTag -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ Code = 0; Text = 'no environment record -- the web app and the updater itself were not rolled' } }
    $tag = New-SIUpdaterBuildTag -Version $Version -Commit $Commit
    $apps = if (Get-Command -Name Invoke-SIUpdaterAppRoll -ErrorAction SilentlyContinue) {
        $ar = @{ SIRoot = $SIRoot; ResourceGroup = $ResourceGroup; AcrName = $AcrName; SubscriptionId = $SubscriptionId; LoginServer = $Environment.LoginServer; Tag = $tag; WebApp = $WebApp; McpApp = $McpApp }
        if ((Get-Command -Name Invoke-SIUpdaterAppRoll).Parameters.ContainsKey('CodeVersion')) { $ar['CodeVersion'] = $Version }
        Invoke-SIUpdaterAppRoll @ar
    } else { [pscustomobject]@{ Code = 0; Text = 'no web app in this edition' } }
    Write-UpdLog ("web app: {0}" -f $apps.Text)
    if ($apps.Code -ne 0) { return [pscustomobject]@{ Code = 1; Text = ("the engine jobs run {0}, but the web app was NOT updated: {1}" -f $Version, $apps.Text) } }
    if (Get-Command -Name Save-SIUpdaterInstalledRecord -ErrorAction SilentlyContinue) { $null = Save-SIUpdaterInstalledRecord -ResourceId $Environment.UpdaterId -Version $Version -Commit $Commit -SubscriptionId $SubscriptionId }
    $self = $null
    $early = $global:SI_UpdaterSelfMove
    if ($early -and $early.Done -and "$($early.Version)" -eq $Version) {
        $self = $early.Result
        if ($self) { Write-UpdLog ("updater: moved right after the engine jobs read back healthy -- {0}" -f $self.Action) }
    }
    elseif (Get-Command -Name Invoke-SIUpdaterSelfRoll -ErrorAction SilentlyContinue) {
        $self = Invoke-SIUpdaterSelfRoll -SIRoot $SIRoot -ResourceGroup $ResourceGroup -AcrName $AcrName -SubscriptionId $SubscriptionId -LoginServer $Environment.LoginServer `
                    -Tag $tag -JobName $UpdaterJob -JobId $Environment.UpdaterId -CurrentImage $Environment.UpdaterImage -Disabled:$SelfOff
        Write-UpdLog ("updater: {0} -- {1}" -f $self.Action, $self.Reason)
    }
    # SI #1414 THE LAST STEP: nothing old answers -- one active revision per container app with an ingress, read back. Not
    # proven = RevisionsOk $false (the caller fails the run and says why; the failure report is written by the step)
    $rv = Invoke-SIUpdaterSingleRevisionStep -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId -Apps @($WebApp, $McpApp)
    # SelfAction 'rolled' = the updater now runs this release's image: its update steps run in the second update
    [pscustomobject]@{ Code = 0; Text = ("this environment now runs SecurityInsight {0}" -f $Version); SelfAction = $(if ($self) { [string]$self.Action } else { '' })
                       RevisionsOk = [bool](-not $rv -or $rv.Ok); RevisionsText = $(if ($rv) { [string]$rv.Text } else { '' }) }
}

function Invoke-SIUpdaterSingleRevisionStep {
    <#
        SI #1414 (framework SEC-PATCH-PIPELINE-1 point 6, owner 2026-11-26: "will an attacker see the new or old image if they
        try to attack ?"): THE LAST STEP of an update -- every container app of the install with an ingress in Single revision
        mode with exactly one active revision, its newest, proven healthy, 100 % of the traffic, no label; read back
        (setup\_shared\SI-SingleRevision.ps1, Invoke-SISingleRevision). Called ONLY after the web app roll read back healthy
        (never deactivates the only healthy revision: an app whose newest revision is not proven healthy is not changed).
        A result that is not proven is LOUD: the update's failure report (step post-roll, which Invardia's uplink knows) and
        a WARNING line; the caller fails the run. -Apps: the install's names (looked after even when the list misses them).
        -Step: test seam { param($ResourceGroup, $SubscriptionId, $Apps) } -> the step's result. Returns the result, or $null
        when this image has no such step (nothing said). Never throws.
    #>
    param([Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$SubscriptionId, [string[]]$Apps = @(), [scriptblock]$Step)
    $r = $null
    # tests: the run-wide seam $global:SI_SingleRevisionSeam; a test session without a seam never calls Azure
    if (-not $Step -and $global:SI_SingleRevisionSeam -is [scriptblock]) { $Step = $global:SI_SingleRevisionSeam }
    if (-not $Step -and (Get-Module -Name Pester)) { return $null }
    try {
        if ($Step) { $r = & $Step $ResourceGroup $SubscriptionId @($Apps) }
        else {
            if (-not (Get-Command -Name Invoke-SISingleRevision -ErrorAction SilentlyContinue)) {
                foreach ($f in @('/si/setup/_shared/SI-SingleRevision.ps1', [IO.Path]::Combine($PSScriptRoot, '..', '..', '..', 'setup', '_shared', 'SI-SingleRevision.ps1'))) {
                    if (Test-Path -LiteralPath $f) { . $f; break }
                }
            }
            if (-not (Get-Command -Name Invoke-SISingleRevision -ErrorAction SilentlyContinue) -or -not (Get-Command -Name Get-SIUpdaterRest -ErrorAction SilentlyContinue)) { return $null }
            $r = Invoke-SISingleRevision -Rest (Get-SIUpdaterRest) -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Apps @($Apps) -Log { param($m) Write-UpdLog $m }
        }
    } catch {
        $r = [pscustomobject]@{ Ok = $false; Text = ('one active revision NOT proven: the step stopped ({0}) -- an older revision may still answer' -f $_.Exception.Message); Apps = @(); Failures = @($_.Exception.Message); Changed = @() }
    }
    if (-not $r) { return $null }
    if ($r.Ok) { $global:SI_UpdaterRevisionsChecked = $true; Write-UpdLog ([string]$r.Text) }
    else {
        Write-UpdLog ('WARNING: ' + [string]$r.Text)
        if (Get-Command -Name Add-SIUpdaterFailureIf -ErrorAction SilentlyContinue) { Add-SIUpdaterFailureIf 'post-roll' ([string]$r.Text) }
        elseif (Get-Command -Name Add-SIUpdaterFailure -ErrorAction SilentlyContinue) { Add-SIUpdaterFailure -Step 'post-roll' -Text ([string]$r.Text) }
    }
    $r
}

function Get-SIUpdaterImageTagVersion {
    <# PURE. The version in an image's tag ('v3.1.90-<commit>', 'v3.1.90.1-<commit>', also with more behind it) as numbers; -Image: a
       whole image name or the tag alone. An image named by its digest only: -Mark, the version written beside it. '' = none to read. #>
    param([AllowEmptyString()][AllowNull()][string]$Image, [AllowEmptyString()][AllowNull()][string]$Mark = '')
    $name = ("$Image".Trim() -split '/')[-1]
    $byDigest = $name -match '@sha256:[0-9a-f]{64}$'; $name = ($name -split '@')[0]
    $tag = if ($name -match ':') { ($name -split ':')[-1] } elseif ($byDigest) { "$Mark".Trim() } else { $name }
    if ($tag -match '^v?(\d{1,18}(?:\.\d{1,18}){2,3})(?:-[0-9A-Za-z][0-9A-Za-z._-]*)?$') { $Matches[1] } else { '' }
}

function Invoke-SIUpdaterInvardiaSelfRetry {
    <#
        #350 (c): an earlier run updated SecurityInsight but could not move the updater's own job (tag si-updater-pending =
        the image tag it owes). Retried with the image already in the registry; when it is not there (its build failed) the
        updater keeps its image until the next release, which builds it. Returns the self-roll result, or $null when nothing
        is owed. Never throws.
        What is owed is dropped when it is not higher than the version the updater runs: an update may have passed it. Only the
        version of a signed step back that is installed now (-StepBackTo) may be lower. A version that can't be read: no move, said.
    #>
    param([Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$AcrName, [Parameter(Mandatory)][string]$SubscriptionId,
          [string]$UpdaterJob = 'caj-si-updater', [AllowEmptyString()][AllowNull()][string]$StepBackTo = '')
    if (-not (Get-Command -Name Get-SIUpdaterEnvironment -ErrorAction SilentlyContinue)) { return $null }
    try {
        $envNow = Get-SIUpdaterEnvironment -ResourceGroup $ResourceGroup -AcrName $AcrName -SubscriptionId $SubscriptionId -UpdaterJob $UpdaterJob
        $pending = "$($envNow.SelfPending)".Trim()
        if (-not $pending) { return $null }
        $owed = Get-SIUpdaterImageTagVersion -Image $pending
        $has = Get-SIUpdaterImageTagVersion -Image ([string]$envNow.UpdaterImage) -Mark $(if ($envNow.PSObject.Properties['UpdaterCode']) { [string]$envNow.UpdaterCode } else { '' })
        if (-not $owed -or -not $has) {
            $why = 'an earlier run left a move to {0}, but the version of {1} can not be read -- the updater is not moved' -f $pending, $(if ($owed) { 'the image it runs' } else { 'that image' })
            Write-UpdLog ("WARNING: updater: {0}" -f $why)
            return [pscustomobject]@{ Action = 'skipped'; Reason = $why }
        }
        $back = [bool]("$StepBackTo".Trim() -and (Compare-SIInvardiaVersion $owed "$StepBackTo".Trim()) -eq 0)
        if ((Compare-SIInvardiaVersion $owed $has) -le 0 -and -not ($back -and $owed -ne $has)) {
            $why = 'the move to {0} that an earlier run left is dropped: the updater runs {1}, which is not older' -f $pending, $has
            Write-UpdLog ("updater: {0}" -f $why)
            $null = Save-SIUpdaterSelfRecord -ResourceId $envNow.UpdaterId -SubscriptionId $SubscriptionId -Tags @{ 'si-updater-pending' = ''; 'invardia-updater-pending' = '' }
            return [pscustomobject]@{ Action = 'dropped'; Reason = $why }
        }
        Write-UpdLog ("updater: an earlier run could not move the updater to {0} -- trying again" -f $pending)
        $sr = Invoke-SIUpdaterSelfRoll -SIRoot '' -ResourceGroup $ResourceGroup -AcrName $AcrName -SubscriptionId $SubscriptionId -LoginServer $envNow.LoginServer `
            -Tag $pending -JobName $UpdaterJob -JobId $envNow.UpdaterId -CurrentImage $envNow.UpdaterImage
        # the updater runs what it owed already: nothing is owed any more
        if ($sr -and [string]$sr.Action -eq 'current' -and (Get-Command -Name Save-SIUpdaterSelfRecord -ErrorAction SilentlyContinue)) { $null = Save-SIUpdaterSelfRecord -ResourceId $envNow.UpdaterId -SubscriptionId $SubscriptionId -Tags @{ 'si-updater-pending' = ''; 'invardia-updater-pending' = '' } }
        $sr
    } catch { Write-UpdLog ("NOTE: updater: the pending self-update could not be retried ({0}) -- next run" -f $_.Exception.Message); $null }
}

function Save-SIUpdaterHeldState {
    <# 3.1.121: a run that ends on purpose before the update state is read (si-upd-0831: no usable registry): the web app's copy of the
       state says it is held -- only its error and the time of this check are changed, and only while the row stays within its 400
       characters; the next normal run writes the whole row again. Never throws. #>
    param($Store, [Parameter(Mandatory)][string]$Text)
    if (-not $Store -or -not $Store.Invoke) { return $false }
    $sql = @'
IF OBJECT_ID('cfg.InstallState') IS NOT NULL
BEGIN
    SET XACT_ABORT ON;
    BEGIN TRAN;
    IF EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'UpdateState' AND ISJSON(Value) = 1)
        UPDATE cfg.InstallState SET Value = JSON_MODIFY(JSON_MODIFY(Value, '$.error', @E), '$.lastCheckUtc', @T), UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By
         WHERE Name = N'UpdateState' AND LEN(JSON_MODIFY(JSON_MODIFY(Value, '$.error', @E), '$.lastCheckUtc', @T)) <= 400;
    ELSE IF NOT EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'UpdateState')
        INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'UpdateState', JSON_MODIFY(JSON_MODIFY(N'{}', '$.lastCheckUtc', @T), '$.error', @E), NULL, @By);
    COMMIT;
END
'@
    try { $null = & $Store.Invoke $sql ([ordered]@{ E = $Text; T = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); By = 'caj-si-updater' }) 'nonquery'; $true } catch { $false }
}

function Save-SIUpdaterInvardiaStateRow {
    <# The compact update state into cfg.InstallState 'UpdateState' (the web app's Settings page reads it). #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$Json)
    $sql = @'
IF OBJECT_ID('cfg.InstallState') IS NOT NULL
BEGIN
    SET XACT_ABORT ON;
    BEGIN TRAN;
    IF EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'UpdateState')
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By WHERE Name = N'UpdateState';
    ELSE
        INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'UpdateState', @Value, NULL, @By);
    COMMIT;
END
'@
    & $Store.Invoke $sql ([ordered]@{ Value = $Json; By = 'caj-si-updater' }) 'nonquery'
}
