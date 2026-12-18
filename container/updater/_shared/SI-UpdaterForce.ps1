#Requires -Version 5.1
<#
    caj-si-updater -- A FORCED UPDATE (framework UPDATE-NOW; owner via Invardia 2026-11-29 "a forced update reaches EVERY
    install, private ones included"; Invardia 1.0.1472: force + forceReason at the TOP level of the environment signal).

    WHERE IT IS READ: on the 15-minute image check (caj-si-image-check, SI_UPDATER_MODE = image-check -- the same check that
    pulls security updates, inside the install's own network): Invoke-SIUpdaterForceCheck asks Invardia's update-now signal
    (GET /api/updates/securityinsight/signal?ring=N, the install key in X-Ait-Uplink-Code -- the heartbeat's own ask) and acts
    on force:true of an ENVIRONMENT signal only (engine\_shared\SI-ForceUpdate.ps1 Get-SIForceDecision):
      * the customer's own off-switch -> reported ONCE: "NOT updated: <why>" (a force reaches every install: owner 2026-12-16);
      * otherwise claimed ONCE per raisedAt and caj-si-updater started with SI_UPDATER_MODE = force-update.
    THE FORCED RUN (Invoke-SIUpdaterForceRun, SI_UPDATER_MODE = force-update), in this order, each step read back:
      a. the off-switches read again (a switch set since the check wins);
      b. HOLD new runs (cfg.InstallState 'UpdateForce' phase holding -- the pipeline runner honours it; never for ever);
      c. clear the queue (the product's own statements);
      d. cancel the running run the product's way (setup\_shared\SI-StopRunAndUpdate.ps1, -SkipUpdate, the cancel marked
         forced) -- confirmed by the run record AND the job executions; after the cancel's grace the leftover executions are
         stopped here (steps / workers first, then the runner), read back, and the product's cancel asked once more so the
         run record is closed. Anything still executing = NOT updated -- never an update under a live worker;
      e. clear the queue again;
      f. the update: the normal update client, ONLY the ring's signed manifest, and only when it serves the signal's version;
         the release's update script folds its one-step data sync into the full run (#1520 b, SI_UPDATE_FULL_RUN_FOLLOWS);
      g. read back the installed version;
      h. clear the queue again, queue ONE full pipeline run, release the hold, start the runner once (the queued full run is
         the run that executes);
      i. report at once, once per raisedAt (the update tracking run's message: "updated + full run started" / "NOT updated").
    A force NEVER overrides the customer's updates-off switch. A hold is released on every way out. PS 5.1 and 7. No module.
#>

$script:SIUpdaterForce = @{ ArmApi = '2025-07-01'; StopApi = '2025-07-01'; PollSeconds = 30; StartedBy = 'caj-si-image-check'
    # the heartbeat's update-now signal reader: the image's copy under /si, else this checkout's
    SignalFiles = @('/si/engine/_shared/SI-UpdateNowSignal.ps1', [IO.Path]::Combine($PSScriptRoot, '..', '..', '..', 'engine', '_shared', 'SI-UpdateNowSignal.ps1')) }

function Get-SIUpdaterForceGet {
    <# A reader of this run's values: -Env first, then the process environment; '' when not set. #>
    param([hashtable]$Env = @{})
    { param($k) $v = if ($Env.ContainsKey($k)) { $Env[$k] } else { [Environment]::GetEnvironmentVariable($k) }; if ([string]::IsNullOrWhiteSpace($v)) { '' } else { "$v".Trim() } }.GetNewClosure()
}

function Get-SIUpdaterForceSettings {
    <# The settings the forced path reads: @{ UpdatesSwitch (Get-SIProAutoSwitches' SI_InvardiaUpdate_Enabled); UpdateNow (the
       SI_UpdateNow_Enabled value) }. The Pro database first, then the job's values. #>
    param([hashtable]$Env = @{}, $Store, $Switches)
    $get = Get-SIUpdaterForceGet -Env $Env
    $vals = @{}
    if ($Store -and (Get-Command -Name Read-SIProSolutionSettings -ErrorAction SilentlyContinue)) { try { $vals = (Read-SIProSolutionSettings -Store $Store).Values } catch { $vals = @{} } }
    $pick = { param($name, $envName) if ($vals -and $vals.ContainsKey($name) -and $null -ne $vals[$name] -and "$($vals[$name])".Trim()) { $vals[$name] } else { $e = & $get $envName; if ($e) { $e } else { $null } } }
    $un = & $pick 'SI_UpdateNow_Enabled' 'SI_UPDATENOW_ENABLED'
    [pscustomobject]@{ UpdatesSwitch = $(if ($Switches) { $Switches['SI_InvardiaUpdate_Enabled'] } else { $null }); UpdateNow = $un }
}

function Read-SIUpdaterForceSignal {
    <#
        Asks Invardia's update-now signal (the heartbeat's own GET, engine\_shared\SI-UpdateNowSignal.ps1) with this install's
        key. @{ Signal (ConvertFrom-SIUpdateNowSignal's shape with Force / ForceReason, or $null); Why }. Never throws.
        -Http { param($Uri, $AccessCode) } -> @{ Status; Body } (tests; default Invoke-SIUpdateNowSignalHttp). A 503 / 429 is
        asked again after Retry-After (at most 120 s; 30 s without one), at most 3 attempts (Invoke-SIInvardiaRetry, engine\_shared\
        SI-InvardiaRetry.ps1); -Sleep { param($Seconds) } is the wait (tests; default Start-Sleep).
    #>
    param([AllowEmptyString()][string]$InstallKey, [AllowNull()]$Ring, [AllowEmptyString()][string]$BaseUrl = '', [scriptblock]$Http, [scriptblock]$Sleep)
    try {
        if ("$InstallKey".Trim() -notmatch '^inv-') { return [pscustomobject]@{ Signal = $null; Why = 'no install key' } }
        # the heartbeat's signal reader, loaded HERE (this function's own scope) -- the updater never carries it beside its own
        # functions (a heartbeat file in the updater's scope changes what other loaders find)
        if (-not (Get-Command -Name ConvertFrom-SIUpdateNowSignal -ErrorAction SilentlyContinue)) {
            $sf = @($script:SIUpdaterForce.SignalFiles | Where-Object { $_ -and (Test-Path -LiteralPath $_) })[0]
            if (-not $sf) { return [pscustomobject]@{ Signal = $null; Why = 'this image does not carry the update-now signal reader' } }
            . $sf
        }
        $uri = Get-SIUpdateNowSignalUri -Endpoint $(if ("$BaseUrl".Trim()) { "$BaseUrl".Trim() } else { 'https://invardia.com' }) -Ring $Ring
        if (-not $uri) { return [pscustomobject]@{ Signal = $null; Why = 'the update ring of this install is not known' } }
        if (-not $Http) {
            if (Get-Module -Name Pester) { return [pscustomobject]@{ Signal = $null; Why = 'a test session never asks Invardia' } }
            $Http = { param($Uri, $AccessCode) Invoke-SIUpdateNowSignalHttp -Uri $Uri -AccessCode $AccessCode -ETag '' }
        }
        $ans = Invoke-SIInvardiaRetry -Call { & $Http $uri "$InstallKey".Trim() } -Sleep $Sleep
        $code = if ($ans) { [int]$ans.Status } else { 0 }
        if ($code -lt 200 -or $code -ge 300) { return [pscustomobject]@{ Signal = $null; Why = $(if ($code) { "HTTP $code" } else { 'no answer' }) } }
        [pscustomobject]@{ Signal = (ConvertFrom-SIUpdateNowSignal -Body $ans.Body); Why = '' }
    } catch { [pscustomobject]@{ Signal = $null; Why = $_.Exception.Message } }
}

function Set-SIUpdaterForceReport {
    <#
        The report to Invardia (CLOSED wire contract: no new key -- the update tracking run's own message): the open tracking
        run of this updater run carries -Line at its end (Stop-SIUpdateTrack); with none open, one is opened from -Deployed to
        -Version. -Track { param($Line, $From, $To) } (tests). Never throws. Returns $true when the line is on its way.
    #>
    param([Parameter(Mandatory)][string]$Line, [AllowEmptyString()][string]$Deployed = '', [AllowEmptyString()][string]$Version = '', [AllowNull()]$Ring,
          [AllowEmptyString()][string]$InstallKey = '', [AllowEmptyString()][string]$BaseUrl = '', $Store, [hashtable]$Env = @{}, [scriptblock]$Track)
    try {
        if ($Track) { $null = & $Track $Line $Deployed $Version; return $true }
        if (-not (Get-Command -Name Get-SIUpdateTrack -ErrorAction SilentlyContinue)) { return $false }
        $t = Get-SIUpdateTrack
        if (-not $t.Open -and -not $t.Closed) {
            $null = Start-SIUpdateTrack -On (Test-SIUpdateTrackOn -Store $Store -Env $Env) -InstallKey $InstallKey -BaseUrl $BaseUrl -Ring $Ring -FromVersion $Deployed -ToVersion $Version `
                        -CheckStartedUtc $global:SI_UpdaterRunStartedUtc -Log { param($m) Write-UpdLog $m }
        }
        Set-SIUpdateTrackForceLine -Line $Line
        [bool](Get-SIUpdateTrack).Open
    } catch { $false }
}

function Invoke-SIUpdaterForceCheck {
    <#
        THE 15-MINUTE CHECK of a forced update (called by the image check, after its own step-aside checks and BEFORE its
        "updates from Invardia are off" return). Returns @{ Action (Get-SIForceDecision's, or 'started' / 'start-failed' /
        'unavailable'); Line; Execution }. Never throws: a failure is one line, the image check goes on.
        -Seams (tests): Signal { } -> the parsed signal; InstallKey { }; Deployed { }; Start { param($EnvValues) } -> the
        execution name; Report { param($Line, $From, $To) }.
    #>
    param([hashtable]$Env = @{}, $Store, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [AllowEmptyString()][string]$AcrName = '', $Switches, [string[]]$Blocked = @(), [hashtable]$Seams = @{}, [datetime]$NowUtc = [datetime]::UtcNow,
          # an execution of the updater that runs now ('' = none; the image check steps aside before it calls this when one runs)
          [AllowEmptyString()][string]$UpdaterRunning = '')
    $get = Get-SIUpdaterForceGet -Env $Env
    $out = { param($a, $l, $x = '') [pscustomobject]@{ Action = $a; Line = $l; Execution = $x } }
    try {
        if (-not (Get-Command -Name Get-SIForceDecision -ErrorAction SilentlyContinue)) { return (& $out 'none' '') }
        $key = ''
        if ($Seams['InstallKey']) { $key = [string](& $Seams.InstallKey) }
        elseif ((& $get 'SI_UPDATER_KEY_VAULT') -and (Get-Command -Name Get-SIKeyVaultSecretValue -ErrorAction SilentlyContinue)) { try { $key = ([string](Get-SIKeyVaultSecretValue -VaultName (& $get 'SI_UPDATER_KEY_VAULT') -Name 'SI-Invardia-InstallKey')).Trim() } catch { $key = '' } }
        if (-not $key -and -not $Seams['InstallKey'] -and (Get-Command -Name New-SIInvardiaUpdateSeams -ErrorAction SilentlyContinue)) { try { $ks = New-SIInvardiaUpdateSeams -VaultName (& $get 'SI_UPDATER_KEY_VAULT') -Mode Rest -SubscriptionId $SubscriptionId; $key = "$(& $ks.ReadSecret 'SI-Invardia-InstallKey')".Trim() } catch { $key = '' } }
        $ring = $null; $er = & $get 'SI_UPDATER_RING'
        if ($er -match '^[0-3]$') { $ring = [int]$er } elseif ($Store -and (Get-Command -Name Read-SIInstallRing -ErrorAction SilentlyContinue)) { try { $rr = Read-SIInstallRing -Store $Store; if ($rr -and $null -ne $rr.Ring) { $ring = [int]$rr.Ring } } catch { } }
        # review 3.1.60: A FORCED UPDATER THAT DIED (replica timeout, out of memory, a stop) left its hold -- found here: a hold in
        # phase holding / installing while NO updater execution runs is ended now, whatever the signal says: the hold released,
        # "NOT updated: ..." said once, and one full run on the version that runs (never an install left without its run)
        $st0 = Read-SIForceState -Invoke $(if ($Store) { $Store.Invoke } else { $null })
        if ($st0 -and "$($st0.phase)" -in @((Get-SIForceUpdateContract).LiveHoldPhases) -and -not "$UpdaterRunning".Trim()) {
            if ($global:SI_UpdaterQuiet -and (Get-Command -Name Stop-SIUpdaterQuiet -ErrorAction SilentlyContinue)) { Stop-SIUpdaterQuiet -Flush }
            return (Invoke-SIUpdaterForceRecover -State $st0 -Store $Store -Env $Env -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -AcrName $AcrName -InstallKey $key -Ring $ring -Seams $Seams -NowUtc $NowUtc)
        }
        $sg = if ($Seams.ContainsKey('Signal')) { [pscustomobject]@{ Signal = (& $Seams.Signal); Why = '' } } else { Read-SIUpdaterForceSignal -InstallKey $key -Ring $ring -BaseUrl (& $get 'SI_UPDATER_INVARDIA_BASE_URL') }
        $sig = $sg.Signal
        if (-not $sig -and "$($sg.Why)".Trim()) {
            # a check that could not be made is said, every time: a forced update is never missed in silence -- except where there is
            # no install key BY DESIGN: the Community edition with no licence installed (the same rule as the update's route)
            if (-not $key) {
                $lic = $false
                if ($Seams.ContainsKey('HasLicence')) { $lic = [bool](& $Seams.HasLicence) }
                elseif ((& $get 'SI_UPDATER_KEY_VAULT') -and (Get-Command -Name Get-SIKeyVaultSecretValue -ErrorAction SilentlyContinue)) { try { $lic = [bool]"$(Get-SIKeyVaultSecretValue -VaultName (& $get 'SI_UPDATER_KEY_VAULT') -Name 'SI-License')".Trim() } catch { $lic = $false } }
                $ed = if ($Seams.ContainsKey('Edition')) { [string](& $Seams.Edition) } elseif (-not (Get-Module -Name Pester) -and (Get-Command -Name Get-SIUpdaterInstallEdition -ErrorAction SilentlyContinue)) { Get-SIUpdaterInstallEdition -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup } else { '' }
                if ((Get-Command -Name Resolve-SIUpdaterUpdateRoute -ErrorAction SilentlyContinue) -and (Resolve-SIUpdaterUpdateRoute -HasLicence $lic -Edition $ed -Source (& $get 'SI_UPDATER_SOURCE')).Route -eq 'community') { return (& $out 'none' '') }
            }
            if ($global:SI_UpdaterQuiet -and (Get-Command -Name Stop-SIUpdaterQuiet -ErrorAction SilentlyContinue)) { Stop-SIUpdaterQuiet -Flush }
            $wl = 'WARNING: forced update: not checked -- {0}' -f "$($sg.Why)".Trim(); Write-UpdLog $wl; return (& $out 'none' $wl)
        }
        if (-not $sig -or -not ($sig.PSObject.Properties['Force'] -and $sig.Force)) { return (& $out 'none' '') }
        # from here the check acts: its held lines are written (the image check holds them until it has work)
        if ($global:SI_UpdaterQuiet -and (Get-Command -Name Stop-SIUpdaterQuiet -ErrorAction SilentlyContinue)) { Stop-SIUpdaterQuiet -Flush }
        $dep = if ($Seams['Deployed']) { [string](& $Seams.Deployed) } elseif ($AcrName) { try { [string](Get-SIUpdaterDeployed -ResourceGroup $ResourceGroup -AcrName $AcrName -SubscriptionId $SubscriptionId -Env $Env) } catch { '' } } else { '' }
        $st = Read-SIForceState -Invoke $(if ($Store) { $Store.Invoke } else { $null })
        $set = Get-SIUpdaterForceSettings -Env $Env -Store $Store -Switches $Switches
        $off = Get-SIForceOffSwitch -UpdatesSwitch $set.UpdatesSwitch -UpdateNowValue $set.UpdateNow -Blocked $Blocked
        $dec = Get-SIForceDecision -Signal $sig -Installed $dep -State $st -OffSwitch $off -NowUtc $NowUtc
        if ($dec.Action -in @('none', 'done')) { return (& $out $dec.Action $dec.Line) }
        if ($dec.Action -in @('expired', 'wait')) { Write-UpdLog $dec.Line; return (& $out $dec.Action $dec.Line) }
        $inv = if ($Store) { $Store.Invoke } else { $null }
        if ($dec.Action -in @('report', 'gave-up')) {
            # reported ONCE per raisedAt: the row says so before the line goes (a second check says nothing)
            $null = Save-SIForceState -Invoke $inv -By $script:SIUpdaterForce.StartedBy -Value (New-SIForceStateValue -RaisedAt $dec.RaisedAt -Version $dec.Version -Reason $dec.Reason -Phase 'not-updated' -Attempts $dec.Attempts -Result 'not-updated' -Line $dec.Line -ReportedUtc $NowUtc)
            Write-UpdLog ('forced update: {0}' -f $dec.Line)
            $null = Set-SIUpdaterForceReport -Line $dec.Line -Deployed $dep -Version $dec.Version -Ring $ring -InstallKey $key -BaseUrl (& $get 'SI_UPDATER_INVARDIA_BASE_URL') -Store $Store -Env $Env -Track $Seams['Report']
            return (& $out $dec.Action $dec.Line)
        }
        # start: claimed first (once per raisedAt), then the updater started once in force-update mode
        if (-not $inv) { Write-UpdLog ('forced update to {0}: not started -- the Pro database is not open here, so once per force could not be kept; the next check tries again' -f $dec.Version); return (& $out 'unavailable' '') }
        $claimV = New-SIForceStateValue -RaisedAt $dec.RaisedAt -Version $dec.Version -Reason $dec.Reason -Phase 'started' -StartedUtc $NowUtc -Attempts ($dec.Attempts + 1)
        if (-not (Invoke-SIForceClaim -Invoke $inv -RaisedAt $dec.RaisedAt -Value $claimV)) { return (& $out 'done' '') }
        Write-UpdLog $dec.Line
        $ev = [ordered]@{ SI_UPDATER_MODE = (Get-SIForceUpdateContract).Mode; SI_UPDATER_FORCE_RAISEDAT = [string]$dec.RaisedAt; SI_UPDATER_FORCE_VERSION = [string]$dec.Version; SI_UPDATER_FORCE_REASON = [string]$dec.Reason }
        $exec = ''
        try {
            if ($Seams['Start']) { $exec = [string](& $Seams.Start $ev) }
            else {
                $updJob = if (Get-Command -Name Get-SIUpdaterInstallName -ErrorAction SilentlyContinue) { Get-SIUpdaterInstallName -Role updater -Env $Env } else { 'caj-si-updater' }
                $jp = Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider ('Microsoft.App/jobs/' + $updJob)
                $job = Invoke-SIUpdaterArm -Path $jp
                $r = Invoke-SIUpdaterArm -Method POST -Path ($jp + '/start') -Body (New-SIJobStartTemplate -Job $job -Env $ev -What 'the updater job')
                $exec = if ($r -and $r.PSObject.Properties['name'] -and $r.name) { [string]$r.name } elseif ($r -and $r.PSObject.Properties['id'] -and $r.id) { ([string]$r.id -split '/')[-1] } else { '(started)' }
            }
        } catch {
            # the start was refused: nothing ran -- the claim stays 'started' without an execution, so the next check claims it again (at most 3 times)
            $why = $_.Exception.Message
            Write-UpdLog ('WARNING: forced update to {0}: the updater could not be started ({1}) -- the next check tries again' -f $dec.Version, $why)
            return (& $out 'start-failed' $why)
        }
        $null = Save-SIForceState -Invoke $inv -By $script:SIUpdaterForce.StartedBy -Value (New-SIForceStateValue -RaisedAt $dec.RaisedAt -Version $dec.Version -Reason $dec.Reason -Phase 'started' -StartedUtc $NowUtc -Execution $exec -Attempts ($dec.Attempts + 1))
        Write-UpdLog ('forced update to {0}: the updater was started in forced mode -- execution {1}' -f $dec.Version, $exec)
        & $out 'started' $dec.Line $exec
    } catch { Write-UpdLog ('WARNING: forced update: not checked this time ({0}) -- the next check looks again' -f $_.Exception.Message); & $out 'error' $_.Exception.Message }
}

function Test-SIUpdaterForceExecutionAlive {
    <# PURE. Is an execution of the updater ALIVE -- not ended and not in a final state: Running, Processing and every state
       before it runs (Pending, Starting, Scheduled, an unknown one). Returns the first alive execution's name, or ''. #>
    param([AllowEmptyCollection()][object[]]$Executions = @())
    foreach ($e in @($Executions)) {
        if ($null -eq $e) { continue }
        $p = if ($e.PSObject.Properties['properties']) { $e.properties } else { $e }
        if ($p.PSObject.Properties['endTime'] -and "$($p.endTime)".Trim()) { continue }
        if ("$($p.status)" -in @('Succeeded', 'Failed', 'Stopped', 'Degraded', 'Cancelled', 'Canceled')) { continue }
        return $(if ($e.PSObject.Properties['name'] -and $e.name) { [string]$e.name } else { 'an execution' })
    }
    ''
}

function Test-SIUpdaterForceWarnOnce {
    <# ONE warning per raisedAt for a hold that could not be released (review 3.1.60 B#6): the updater job's tag
       si-force-release-warned holds the raisedAt already warned about. $true = warn now (also when the tag cannot be read or
       written: better a second line than none). Never throws. #>
    param([Parameter(Mandatory)][string]$RaisedAt, [string]$SubscriptionId = '', [string]$ResourceGroup = '', [hashtable]$Env = @{})
    try {
        $updJob = if (Get-Command -Name Get-SIUpdaterInstallName -ErrorAction SilentlyContinue) { Get-SIUpdaterInstallName -Role updater -Env $Env } else { 'caj-si-updater' }
        $j = Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider ('Microsoft.App/jobs/' + $updJob)) -AllowNotFound
        if (-not $j) { return $true }
        $cur = ''; if ($j.tags -and $j.tags.PSObject.Properties['si-force-release-warned']) { $cur = [string]$j.tags.'si-force-release-warned' }
        if ($cur -eq $RaisedAt) { return $false }
        Update-SIUpdaterTags -ResourceId ([string]$j.id) -Tags @{ 'si-force-release-warned' = $RaisedAt }
        $true
    } catch { $true }
}

function Invoke-SIUpdaterForceRecover {
    <#
        Review 3.1.60: the end of a forced update whose updater DIED with its hold on (-State: the UpdateForce row in phase
        holding / installing). RIGHT BEFORE it acts (review B#1), the updater's executions are read again -- Running,
        Processing AND every not-yet-started state count as ALIVE: then nothing is done (the forced updater carries on) -- and
        the row is read again: it is ended only while it is still the same row (raisedAt and phase unchanged).
        Then: the hold RELEASED FIRST (written; a failed write tried once more). A release that could not be written changes
        NOTHING else (review B#6: no queue clear, no run queued -- the 6-hour expiry ends the hold), said in ONE warning per
        raisedAt. Released: ONE full run on the version that runs (the queue cleared first, the runner started), and the
        outcome reported ONCE: "NOT updated: the forced update to <v> stopped before it finished".
        -Seams: UpdaterExecutions { }, WarnOnce { param($RaisedAt) } -> bool, Deployed { }, StartFlow { }, Report { param($Line,
        $From, $To) }, Arm. Returns @{ Action = recovered | alive | changed | release-failed; Line; Execution }.
    #>
    param($State, $Store, [hashtable]$Env = @{}, [string]$SubscriptionId = '', [string]$ResourceGroup = '', [string]$AcrName = '',
          [AllowEmptyString()][string]$InstallKey = '', [AllowNull()]$Ring, [hashtable]$Seams = @{}, [datetime]$NowUtc = [datetime]::UtcNow)
    $get = Get-SIUpdaterForceGet -Env $Env
    $inv = if ($Store) { $Store.Invoke } else { $null }
    $ver = [string]$State.version; $raised = ConvertTo-SIForceUtc $State.raisedAt
    $out = { param($a, $l, $x = '') [pscustomobject]@{ Action = $a; Line = $l; Execution = $x } }
    # B#1: the forced updater may be alive although the image check saw none Running (Pending, Starting): read again, now
    $ux = @()
    try {
        $ux = if ($Seams['UpdaterExecutions']) { @(& $Seams.UpdaterExecutions) }
              else { $updJob = if (Get-Command -Name Get-SIUpdaterInstallName -ErrorAction SilentlyContinue) { Get-SIUpdaterInstallName -Role updater -Env $Env } else { 'caj-si-updater' }
                     @(Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider ('Microsoft.App/jobs/{0}/executions' -f $updJob)) -List) }
    } catch {
        # executions that cannot be read are NOT read as "none alive": nothing is ended this time
        $l = 'forced update: the hold of {0} was not ended now -- the updater''s executions could not be read ({1}); the next check looks again' -f $ver, $_.Exception.Message
        Write-UpdLog $l; return (& $out 'alive' $l)
    }
    $alive = Test-SIUpdaterForceExecutionAlive -Executions $ux
    if ($alive) { $l = 'forced update: the updater {0} is alive (running or about to) -- its hold on new runs stays' -f $alive; Write-UpdLog $l; return (& $out 'alive' $l) }
    $again = Read-SIForceState -Invoke $inv
    if (-not $again -or (ConvertTo-SIForceUtc $again.raisedAt) -ne $raised -or "$($again.phase)" -ne "$($State.phase)") { return (& $out 'changed' '') }
    $line = 'NOT updated: the forced update to {0} stopped before it finished (its updater ended while it was {1}; it no longer runs)' -f $(if ($ver) { $ver } else { 'a new version' }), [string]$State.phase
    # the hold RELEASED FIRST -- nothing else when it cannot be written (B#6)
    $ok = Save-SIUpdaterForceStateSure -Invoke $inv -By $script:SIUpdaterForce.StartedBy -What 'the release of the forced update''s hold' -Value (New-SIForceStateValue -RaisedAt $raised -Version $ver -Reason ([string]$State.reason) -Phase 'not-updated' -Attempts ([int]$State.attempts) -Result 'not-updated' -Line $line -ReportedUtc $NowUtc)
    if (-not $ok) {
        $first = if ($Seams['WarnOnce']) { [bool](& $Seams.WarnOnce $raised) } else { Test-SIUpdaterForceWarnOnce -RaisedAt $raised -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Env $Env }
        $l = 'WARNING: forced update: the hold of the forced update to {0} (its updater no longer runs) could not be released -- nothing else is done; it ends at its own time (6 hours at the most)' -f $ver
        if ($first) { Write-UpdLog $l }
        return (& $out 'release-failed' $l)
    }
    $dep = if ($Seams['Deployed']) { [string](& $Seams.Deployed) } elseif ($AcrName) { try { [string](Get-SIUpdaterDeployed -ResourceGroup $ResourceGroup -AcrName $AcrName -SubscriptionId $SubscriptionId -Env $Env) } catch { '' } } else { '' }
    $arm = if ($Seams['Arm']) { $Seams['Arm'] } else { Get-SIUpdaterForceArmSeam }
    $sf = if ($Seams['StartFlow']) { $Seams['StartFlow'] } else { { Start-SIUpdaterForceFlow -Arm $arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup } }
    Write-UpdLog ('forced update: {0} -- its hold on new pipeline runs is released' -f $line)
    $fr = Start-SIUpdaterForceFullRun -Invoke $inv -Version $(if ($dep) { $dep } else { 'the running version' }) -StartFlow $sf
    $full = '{0} -- the run it cancelled is replaced: {1}' -f $line, $fr.Line
    Write-UpdLog ('forced update: {0}' -f $full)
    $null = Set-SIUpdaterForceReport -Line $full -Deployed $dep -Version $ver -Ring $Ring -InstallKey $InstallKey -BaseUrl (& $get 'SI_UPDATER_INVARDIA_BASE_URL') -Store $Store -Env $Env -Track $Seams['Report']
    & $out 'recovered' $full ([string]$fr.Execution)
}
function Get-SIUpdaterForceArmSeam {
    <# The stop engine's ARM seam { param($Method, $Path, $Body) } over the updater's REST client (a path carrying its own
       api-version keeps it; a GET that finds nothing is $null). #>
    {
        param([string]$Method, [string]$Path, $Body)
        $api = $script:SIUpdaterForce.ArmApi; $p = $Path
        if ($Path -match '^(?<p>[^?]+)\?api-version=(?<v>[^&]+)$') { $p = $Matches['p']; $api = $Matches['v'] }
        if ($Method -eq 'GET') { return (Invoke-SIUpdaterArm -Path $p -ApiVersion $api -AllowNotFound) }
        Invoke-SIUpdaterArm -Method $Method -Path $p -ApiVersion $api -Body $(if ($null -ne $Body) { $Body } else { @{} })
    }
}

function Stop-SIUpdaterForceLeftovers {
    <#
        After the cancel's own grace (framework UPDATE-NOW; a large install 2026-11-29: the run read Cancelled while the runner and an
        identity worker went on executing past 30 min): every execution of a job of the run that still executes is STOPPED
        here -- the step / worker executions first, then the runner's -- and read back until none executes (up to
        -Minutes). Returns @{ Ok; Stopped; Still; Lines }. -Arm: the stop engine's ARM seam. Never throws.
        ONLY THE PIPELINE'S EXECUTIONS (review 3.1.60): the runner (caj-si-flow) and the jobs that are steps of the pipeline
        (Test-SIUpdaterForcePipelineJob: in the pipeline's map and never a job on its own) -- never the updater, the heartbeat,
        the image check, the sign-in methods read, support, the config backup or the job requests; and with -RunStartedUtc
        only an execution that started with or after the cancelled run (10 minutes' grace for the runner's own start).
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [int]$Minutes = 10, [int]$PollSeconds = 30, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [scriptblock]$Now = { [datetime]::UtcNow },
          $RunStartedUtc, $Map)
    $lines = New-Object System.Collections.Generic.List[string]; $stopped = New-Object System.Collections.Generic.List[string]
    try {
        $inst = Read-SIStopRunInstall -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        $flow = (Get-SIForceUpdateContract).FlowJob
        if ($null -eq $Map -and (Get-Command -Name Get-SIJobFlowMap -ErrorAction SilentlyContinue)) { try { $Map = Get-SIJobFlowMap } catch { $Map = $null } }
        $watch = @(@($inst.StepJobs | Where-Object { Test-SIUpdaterForcePipelineJob -Name ([string]$_) -Map $Map }) + @($(if ($inst.Flow) { $flow })) | Where-Object { $_ })
        $since = $null
        if ($RunStartedUtc) { try { $since = ([datetime]$RunStartedUtc).ToUniversalTime().AddMinutes(-10) } catch { $since = $null } }
        $deadline = ([datetime](& $Now)).ToUniversalTime().AddMinutes($Minutes)
        $askedStop = @{}
        while ($true) {
            $ex = Read-SIStopRunExecutions -Arm $Arm -Base $inst.Base -JobNames $watch
            $live = New-Object System.Collections.Generic.List[object]
            foreach ($job in @($ex.Map.Keys)) { foreach ($e in @($ex.Map[$job] | Where-Object { $_ -and $_.Running -and ($null -eq $since -or ($_.StartUtc -and $_.StartUtc -ge $since)) })) { $live.Add([pscustomobject]@{ Job = [string]$job; Execution = [string]$e.Name }) } }
            # a wake-up of the runner (younger than 5 minutes) while no step executes is not a leftover of a run -- it ends by itself
            if (-not @($live | Where-Object { $_.Job -ne $flow }).Count) {
                $nowL = ([datetime](& $Now)).ToUniversalTime()
                $wakes = @(@($ex.Map[$flow]) | Where-Object { $_ -and $_.Running -and $_.StartUtc -and ($nowL - $_.StartUtc).TotalMinutes -lt 5 } | ForEach-Object { [string]$_.Name })
                if ($wakes.Count) { $keep = @($live | Where-Object { -not ($_.Job -eq $flow -and $wakes -contains $_.Execution) }); $live = New-Object System.Collections.Generic.List[object]; foreach ($k in $keep) { $live.Add($k) } }
            }
            $bad = @($ex.Unreadable)
            if (-not $live.Count -and -not $bad.Count) { return [pscustomobject]@{ Ok = $true; Stopped = $stopped.ToArray(); Still = @(); Lines = $lines.ToArray() } }
            # steps / workers first, then the runner -- each asked once
            $order = @(@($live | Where-Object { $_.Job -ne $flow }) + @($live | Where-Object { $_.Job -eq $flow }))
            foreach ($x in $order) {
                $k = '{0}/{1}' -f $x.Job, $x.Execution
                if ($askedStop.ContainsKey($k)) { continue }
                $askedStop[$k] = $true
                try {
                    $null = & $Arm 'POST' ('{0}/{1}/executions/{2}/stop?api-version={3}' -f $inst.Base, $x.Job, $x.Execution, $script:SIUpdaterForce.StopApi) @{}
                    $stopped.Add($k); $lines.Add(('forced update: stopped the leftover execution {0} {1}' -f $x.Job, $x.Execution))
                } catch { $lines.Add(('forced update: the leftover execution {0} {1} could not be stopped ({2})' -f $x.Job, $x.Execution, $_.Exception.Message)) }
            }
            if (([datetime](& $Now)).ToUniversalTime() -ge $deadline) {
                $still = @(@($live | ForEach-Object { '{0} {1}' -f $_.Job, $_.Execution }) + @($bad | ForEach-Object { 'NOT READ ' + $_ }))
                return [pscustomobject]@{ Ok = $false; Stopped = $stopped.ToArray(); Still = $still; Lines = $lines.ToArray() }
            }
            & $Sleep $PollSeconds
        }
    } catch { [pscustomobject]@{ Ok = $false; Stopped = $stopped.ToArray(); Still = @("the executions could not be read ($($_.Exception.Message))"); Lines = $lines.ToArray() } }
}

function Test-SIUpdaterForcePipelineJob {
    <# PURE. Is -Name (caj-si-<key>[-producer|-worker]) a step of the pipeline -- its key in the pipeline's map (-Map,
       Get-SIJobFlowMap) and not a job on its own (NeverInFlow: own schedule, retired, never in the flow)? The updater, the
       heartbeat, the image check, the sign-in methods read, support, the config backup and the job requests never are.
       No map = no job counts (nothing is stopped by a guess). #>
    # -AutoMap: no -Map given = the pipeline's own map (Get-SIJobFlowMap), read once per process (the forced cancel's filter)
    param([AllowEmptyString()][string]$Name, $Map, [switch]$AutoMap)
    if ($null -eq $Map -and $AutoMap) {
        if ($null -eq $script:SIUpdaterForce.Map -and (Get-Command -Name Get-SIJobFlowMap -ErrorAction SilentlyContinue)) { try { $script:SIUpdaterForce.Map = Get-SIJobFlowMap } catch { $script:SIUpdaterForce.Map = $null } }
        $Map = $script:SIUpdaterForce.Map
    }
    $n = "$Name".Trim().ToLowerInvariant()
    if (-not $n -or $n -notmatch '^caj-si-') { return $false }
    if ($n -match '(-updater$|heartbeat|image-check|signin-methods|support|config-backup|job-requests?)') { return $false }
    if (-not $Map -or -not $Map.Jobs) { return $false }
    # the Risk Analysis queue workers (caj-si-raworker-detailed / -summary) build the reports of the risk-analysis step: part of the run
    if ($n -match '^caj-si-raworker-') { return $true }
    $k = ($n -replace '^caj-si-', '') -replace '-(producer|worker)$', ''
    if (-not $Map.Jobs.Contains($k)) { return $false }
    -not [bool]$Map.Jobs[$k].NeverInFlow
}

function Start-SIUpdaterForceFlow {
    <# The runner started once with its own container (the product's start body, no value added): the execution name.
       -Arm: the stop engine's ARM seam. Throws when it cannot be read or started. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup)
    $c = Get-SIForceUpdateContract
    $fb = '{0}/{1}' -f (Get-SIStopRunJobsPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup), $c.FlowJob
    $fj = & $Arm 'GET' ('{0}?api-version={1}' -f $fb, $script:SIUpdaterForce.ArmApi) $null
    if (-not $fj) { throw ('{0} could not be read' -f $c.FlowJob) }
    $r = & $Arm 'POST' ('{0}/start?api-version={1}' -f $fb, $script:SIUpdaterForce.ArmApi) (New-SIJobStartTemplate -Job $fj -Env ([ordered]@{}) -What $c.FlowJob)
    Get-SIStopRunExecName $r
}

function Save-SIUpdaterForceStateSure {
    <# The state row written; a write that fails is tried ONCE more, and if it still fails it is one WARNING line (a hold that
       could not be released then ends at its own time, said by the runner). Returns $true when written. #>
    param([scriptblock]$Invoke, [Parameter(Mandatory)][string]$Value, [string]$By = 'caj-si-updater', [string]$What = 'the forced update''s state')
    if (Save-SIForceState -Invoke $Invoke -Value $Value -By $By) { return $true }
    if (Save-SIForceState -Invoke $Invoke -Value $Value -By $By) { return $true }
    Write-UpdLog ('WARNING: forced update: {0} could not be written to the database (tried twice) -- a hold it should release ends at its own time' -f $What)
    $false
}

function Invoke-SIUpdaterForceUnfold {
    <# #1520 (b), review 3.1.60: the update FOLDED its one-step data sync into the full run that should follow
       ($global:SI_UpdateSummaryRebuild.Action 'folded'), but that full run was NOT queued -- the one-step data sync is queued
       now as before (the pipeline's own statement, its dedup). Returns the line, or '' when nothing was folded. Never throws. #>
    param([scriptblock]$Invoke)
    try {
        $r = $global:SI_UpdateSummaryRebuild
        if (-not $r -or [string]$r.Action -ne 'folded') { return '' }
        if (-not $Invoke -or -not (Get-Command -Name Get-SIPipelineSqlText -ErrorAction SilentlyContinue)) { return 'summary views: the full run was not queued and the data sync could not be queued either -- the next data sync writes them' }
        $q = & $Invoke (Get-SIPipelineSqlText 'Enqueue') ([ordered]@{ Scope = 'step'; Target = 'asset-datasync'; Trg = 'manual'; RequestedBy = 'SecurityInsight update'; SlotUtc = $null; Note = 'the update changed the Summary views: the data sync writes them again' }) 'reader'
        $global:SI_UpdateSummaryRebuild = [pscustomobject]@{ Action = 'queued'; Lines = @() }
        'summary views: the full run was not queued, so the data sync is queued on its own to write them again ({0})' -f ([string](Get-SIForceRowValue $q 'Outcome')).ToLowerInvariant()
    } catch { 'summary views: the data sync could not be queued ({0}) -- the next data sync writes them' -f $_.Exception.Message }
}

function Start-SIUpdaterForceFullRun {
    <#
        After the update was read back: the queue cleared once more (the update's own queued step, a slot queued meanwhile),
        ONE full pipeline run queued (the pipeline's own statement: Scope pipeline, Trg manual), and the runner started once
        (a plain start of its own container) so the queued full run starts now. The hold is released by the caller BETWEEN the
        queue and the start. Returns @{ Ok; Queue; QueuedOutcome; Execution; Line }. Never throws.
        -StartFlow { } -> the execution name (tests); -ReleaseHold { } (the caller's).
    #>
    param([scriptblock]$Invoke, [Parameter(Mandatory)][string]$Version, [scriptblock]$StartFlow, [scriptblock]$ReleaseHold)
    $c = Get-SIForceUpdateContract
    try {
        $clr = Invoke-SIForceQueueClear -Invoke $Invoke -When 'after the update'
        Write-UpdLog $clr.Line
        if (-not (Get-Command -Name Get-SIPipelineSqlText -ErrorAction SilentlyContinue)) { throw 'the pipeline''s queue statement is not loaded' }
        $q = & $Invoke (Get-SIPipelineSqlText 'Enqueue') ([ordered]@{ Scope = 'pipeline'; Target = ''; Trg = 'manual'; RequestedBy = $c.By; SlotUtc = $null; Note = ('the full run after the forced update to {0}' -f $Version) }) 'reader'
        $qo = [string](Get-SIForceRowValue $q 'Outcome')
        if ($qo -notin @('Queued', 'Deduplicated')) { throw ('the full run could not be queued ({0})' -f $(if ($qo) { $qo } else { 'no answer' })) }
        if ($ReleaseHold) { $null = & $ReleaseHold }
        $exec = ''
        try { $exec = [string](& $StartFlow) } catch { $exec = '' ; Write-UpdLog ('WARNING: forced update: the pipeline runner could not be started now ({0}) -- its next wake-up (every 5 minutes) starts the queued full run' -f $_.Exception.Message) }
        [pscustomobject]@{ Ok = $true; Queue = $clr; QueuedOutcome = $qo; Execution = $exec; Line = ('one full pipeline run is queued ({0}){1}' -f $qo.ToLowerInvariant(), $(if ($exec) { " and the pipeline runner started ($exec)" } else { ' -- the runner''s next wake-up starts it' })) }
    } catch {
        $why = $_.Exception.Message
        if ($ReleaseHold) { try { $null = & $ReleaseHold } catch { } }
        # the update folded its one-step data sync into THIS run: it is queued on its own now (review 3.1.60)
        $uf = Invoke-SIUpdaterForceUnfold -Invoke $Invoke
        if ($uf) { Write-UpdLog $uf }
        [pscustomobject]@{ Ok = $false; Queue = $null; QueuedOutcome = ''; Execution = ''; Line = ('the full run was NOT started ({0}) -- the normal schedule goes on{1}' -f $why, $(if ($uf) { '; ' + $uf } else { '' })) }
    }
}

function Invoke-SIUpdaterForceRun {
    <#
        THE FORCED RUN (SI_UPDATER_MODE = force-update; steps a-i in the file header). Returns the exit code (0 = updated, or
        not updated for a reason that is no failure: an off-switch, not named, already current; 1 = it could not be done).
        -Seams (tests, every one optional): Arm (the stop engine's ARM seam), StopRun { param($A) } (default
        Invoke-SIStopRunAndUpdate @A), Leftovers { } (default Stop-SIUpdaterForceLeftovers), Update { } -> exit code (default
        the normal update client), Deployed { } -> the version that runs, StartFlow { } -> execution, Report { param($Line,
        $From, $To) }, InstallKey { }.
    #>
    param([hashtable]$Env = @{}, $Store, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [AllowEmptyString()][string]$AcrName = '', [string[]]$Blocked = @(), $Switches, [hashtable]$Seams = @{}, [scriptblock]$Now = { [datetime]::UtcNow })
    $c = Get-SIForceUpdateContract
    $get = Get-SIUpdaterForceGet -Env $Env
    $inv = if ($Store) { $Store.Invoke } else { $null }
    $raised = ConvertTo-SIForceUtc (& $get 'SI_UPDATER_FORCE_RAISEDAT'); $ver = & $get 'SI_UPDATER_FORCE_VERSION'; $why = & $get 'SI_UPDATER_FORCE_REASON'
    $nowU = { ([datetime](& $Now)).ToUniversalTime() }
    $global:SI_UpdaterStep = 'check'
    $state = [pscustomobject]@{ Phase = 'started'; Line = ''; Updated = $false; Hold = $false; Cancelled = $false; Idle = $false; StartFlow = $null; Attempts = 1; Execution = (& $get 'CONTAINER_APP_JOB_EXECUTION_NAME'); From = ''; Ring = $null; Key = '' }
    $save = { param($phase, [string]$line = '', [switch]$Reported)
        $state.Phase = $phase
        $hu = if ($phase -in $c.LiveHoldPhases) { (& $nowU).AddMinutes($c.HoldMinutes) } else { $null }
        $null = Save-SIUpdaterForceStateSure -Invoke $inv -By 'caj-si-updater' -What ('the forced update''s state ({0})' -f $phase) -Value (New-SIForceStateValue -RaisedAt $raised -Version $ver -Reason $why -Phase $phase -StartedUtc (& $nowU) -Execution $state.Execution -Attempts $state.Attempts -HoldUntilUtc $hu -Result $(if ($phase -in $c.FinalPhases) { $phase } else { '' }) -Line $line -ReportedUtc $(if ($Reported) { & $nowU } else { $null }))
    }
    $finish = { param([string]$line, [bool]$updated, [int]$rc)
        # a run this forced update CANCELLED, and nothing of it executes any more, but the update did not install: the install is
        # never left without its run -- ONE full run on the version it runs is queued and started (the hold released first)
        if (-not $updated -and $state.Cancelled -and $state.Idle -and $state.StartFlow) {
            $frN = Start-SIUpdaterForceFullRun -Invoke $inv -Version $(if ($state.From) { $state.From } else { 'the running version' }) -StartFlow $state.StartFlow -ReleaseHold { & $save 'not-updated' ''; $state.Hold = $false }
            $line = '{0} -- the run it cancelled is replaced: {1}' -f $line, $frN.Line
        } elseif (-not $updated) {
            # no full run follows: an update that folded its one-step data sync gets it queued on its own (review 3.1.60)
            $uf = Invoke-SIUpdaterForceUnfold -Invoke $inv
            if ($uf) { Write-UpdLog $uf }
        }
        $state.Line = $line; $state.Updated = $updated
        & $save $(if ($updated) { 'done' } else { 'not-updated' }) $line -Reported
        $state.Hold = $false
        Write-UpdLog ('forced update: {0}' -f $line)
        # a forced update that could not be done is a failure Invardia hears about (the run's failure report), as every update's
        if ($rc -ne 0 -and (Get-Command -Name Add-SIUpdaterFailure -ErrorAction SilentlyContinue)) { Add-SIUpdaterFailure -Step 'updater' -Text ('forced update: {0}' -f $line) }
        $null = Set-SIUpdaterForceReport -Line $line -Deployed $state.From -Version $ver -Ring $state.Ring -InstallKey $state.Key -BaseUrl (& $get 'SI_UPDATER_INVARDIA_BASE_URL') -Store $Store -Env $Env -Track $Seams['Report']
        $rc
    }
    try {
        if (-not $raised -or -not $ver) { Write-UpdLog 'forced update: this run names no force (SI_UPDATER_FORCE_RAISEDAT / SI_UPDATER_FORCE_VERSION) -- nothing is done'; return 0 }
        if (-not $inv) { Write-UpdLog ('forced update to {0}: NOT done -- the Pro database is not open, so new runs could not be held; the nightly update runs as always' -f $ver); return 1 }
        $row = Read-SIForceState -Invoke $inv
        if ($row -and (ConvertTo-SIForceUtc $row.raisedAt) -eq $raised) {
            if ("$($row.phase)" -in $c.FinalPhases) { Write-UpdLog ('forced update to {0}: already finished for the force raised {1} ({2}) -- nothing more' -f $ver, $raised, $row.phase); return 0 }
            if ($row.PSObject.Properties['attempts']) { $state.Attempts = [int]$row.attempts }
        }
        if ($Seams['InstallKey']) { $state.Key = [string](& $Seams.InstallKey) }
        elseif ((& $get 'SI_UPDATER_KEY_VAULT') -and (Get-Command -Name Get-SIKeyVaultSecretValue -ErrorAction SilentlyContinue)) { try { $state.Key = ([string](Get-SIKeyVaultSecretValue -VaultName (& $get 'SI_UPDATER_KEY_VAULT') -Name 'SI-Invardia-InstallKey')).Trim() } catch { } }
        if (-not $state.Key -and -not $Seams['InstallKey'] -and (Get-Command -Name New-SIInvardiaUpdateSeams -ErrorAction SilentlyContinue)) { try { $ks = New-SIInvardiaUpdateSeams -VaultName (& $get 'SI_UPDATER_KEY_VAULT') -Mode Rest -SubscriptionId $SubscriptionId; $state.Key = "$(& $ks.ReadSecret 'SI-Invardia-InstallKey')".Trim() } catch { } }
        $er = & $get 'SI_UPDATER_RING'; if ($er -match '^[0-3]$') { $state.Ring = [int]$er } elseif ($Store -and (Get-Command -Name Read-SIInstallRing -ErrorAction SilentlyContinue)) { try { $rr = Read-SIInstallRing -Store $Store; if ($rr) { $state.Ring = $rr.Ring } } catch { } }
        $depOf = { if ($Seams['Deployed']) { [string](& $Seams.Deployed) } else { [string](Get-SIUpdaterDeployed -ResourceGroup $ResourceGroup -AcrName $AcrName -SubscriptionId $SubscriptionId -Env $Env) } }
        $state.From = & $depOf
        Write-UpdLog ('forced update to {0} (raised {1}; reason: {2}) -- this install runs {3}' -f $ver, $raised, $(if ($why) { $why } else { 'none given' }), $(if ($state.From) { $state.From } else { 'an unknown release' }))

        # a. the off-switches, read again
        $set = Get-SIUpdaterForceSettings -Env $Env -Store $Store -Switches $Switches
        $off = Get-SIForceOffSwitch -UpdatesSwitch $set.UpdatesSwitch -UpdateNowValue $set.UpdateNow -Blocked $Blocked
        if ($off) { return (& $finish $off.Line $false 0) }
        $cmp = Compare-SIForceVersion -A $ver -B $state.From
        if ($null -ne $cmp -and $cmp -le 0) { return (& $finish ('NOT updated: this install already runs {0} (the force names {1}) -- nothing was cancelled, no run was started' -f $state.From, $ver) $false 0) }

        # b. HOLD new runs (renewed at every phase; released on every way out)
        & $save 'holding'; $state.Hold = $true
        Write-UpdLog ('forced update: new pipeline runs are held until {0} is installed (at most {1} hours)' -f $ver, [int]($c.HoldMinutes / 60))
        # c. the queue
        Write-UpdLog (Invoke-SIForceQueueClear -Invoke $inv -When 'before the cancel').Line
        # d. the running run, the product's way -- confirmed by the run record AND the executions
        $global:SI_UpdaterStep = 'check'
        $arm = if ($Seams['Arm']) { $Seams['Arm'] } else { Get-SIUpdaterForceArmSeam }
        $say = { param([string]$Line, [string]$Color) Write-UpdLog $Line }
        # the pipeline set (the same rule as the leftovers'); self-contained: it reads the pipeline's map itself, once
        $pipeFilter = { param($JobName) Test-SIUpdaterForcePipelineJob -Name $JobName -AutoMap }   # (no closure: it calls this file's function)
        $stopArgs = @{ Arm = $arm; SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; Reason = ('forced update to {0}: {1}' -f $ver, $(if ($why) { $why } else { 'Invardia forced the update' })); SkipUpdate = $true; Apply = $true
                       TargetVersion = $ver; TimeoutMinutes = $c.CancelGraceMinutes; By = $c.By; Sql = $inv; Say = $say; CancelEnv = @{ SI_FLOW_CANCEL_FORCED = '1' }
                       # review 3.1.60 B#2: the stop is confirmed by the SAME pipeline set the leftovers stop uses, the run's own executions
                       StepFilter = $pipeFilter; OnlyRunExecutions = $true }
        $stop = if ($Seams['StopRun']) { & $Seams.StopRun $stopArgs } else { Invoke-SIStopRunAndUpdate @stopArgs }
        Write-UpdLog ('forced update: the running run: {0} -- {1}' -f $stop.Outcome, $stop.Summary)
        if ($stop.Outcome -in @('refused', 'refused-run-unread')) { return (& $finish ('NOT updated: the running run could not be cancelled -- {0}' -f $stop.Summary) $false 1) }
        if ($stop.Outcome -in @('stopped', 'timeout')) { $state.Cancelled = $true }
        if ($stop.Outcome -eq 'already-current') { return (& $finish ('NOT updated: this install already runs {0} -- nothing was cancelled, no run was started' -f $ver) $false 0) }
        # after the cancel's grace (or a record that reads Cancelled while executions go on): the leftovers, stopped here -- ONLY
        # the pipeline's executions of the cancelled run, and NOTHING when no run was going (review 3.1.60)
        $runStart = $null; try { if ($stop.PSObject.Properties['Plan'] -and $stop.Plan -and $stop.Plan.Run) { $runStart = $stop.Plan.Run.StartedUtc } } catch { $runStart = $null }
        # review 3.1.60 B#3: also when the record reads ended ('nothing-to-stop') -- a runner or worker of that run still
        # executing is a leftover (the 2026-11-29 pattern) and is stopped before the install, steps / workers first
        $lo = if ($Seams['Leftovers']) { & $Seams.Leftovers $runStart }
              else { Stop-SIUpdaterForceLeftovers -Arm $arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Minutes $c.LeftoverMinutes -RunStartedUtc $runStart }
        foreach ($l in @($lo.Lines)) { Write-UpdLog $l }
        if (-not $lo.Ok) { return (& $finish ('NOT updated: a live worker could not be stopped ({0}) -- the update never runs under a live worker' -f (@($lo.Still) -join ', ')) $false 1) }
        if (@($lo.Stopped).Count) { $state.Cancelled = $true }
        if ($stop.Outcome -eq 'timeout' -or @($lo.Stopped).Count) {
            # the run record closed the product's way once more (nothing executes now, so the cancel can finish)
            $stopArgs.TimeoutMinutes = $c.LeftoverMinutes
            $stop2 = if ($Seams['StopRun']) { & $Seams.StopRun $stopArgs } else { Invoke-SIStopRunAndUpdate @stopArgs }
            Write-UpdLog ('forced update: the run record after the leftovers were stopped: {0} -- {1}' -f $stop2.Outcome, $stop2.Summary)
            if ($stop2.Outcome -notin @('stopped', 'nothing-to-stop')) { return (& $finish ('NOT updated: the cancelled run was not confirmed closed after its leftovers were stopped -- {0}' -f $stop2.Summary) $false 1) }
        }
        # the runner's start (the full run after the update -- or the run that replaces a cancelled one when the update did not install)
        $startFlow = if ($Seams['StartFlow']) { $Seams['StartFlow'] } else { { Start-SIUpdaterForceFlow -Arm $arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup } }
        $state.StartFlow = $startFlow
        $state.Idle = $true
        # e. the queue again (requests made while the run ended)
        Write-UpdLog (Invoke-SIForceQueueClear -Invoke $inv -When 'after the cancel').Line
        # f. the update: the ring's signed manifest only, and only the signal's version; the one-step data sync folded (#1520 b)
        & $save 'installing'
        $global:SI_UpdaterForce = @{ Version = $ver; Refused = '' }
        [Environment]::SetEnvironmentVariable('SI_UPDATE_FULL_RUN_FOLLOWS', '1')
        $urc = 1
        try {
            $urc = if ($Seams['Update']) { [int]@(& $Seams.Update)[-1] }
                   else { [int]@(Invoke-SIUpdaterFromInvardia -Env $Env -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -AcrName $AcrName -Blocked $Blocked -Store $Store -Deployed $state.From -AcceptFingerprint (& $get 'SI_UPDATER_ACCEPT_TEMPLATE_FINGERPRINT'))[-1] }
        } finally { [Environment]::SetEnvironmentVariable('SI_UPDATE_FULL_RUN_FOLLOWS', $null) }
        $refused = [string]$global:SI_UpdaterForce.Refused
        # g. read back
        $readBack = & $depOf
        if ((Compare-SIForceVersion -A $readBack -B $ver) -ne 0) {
            $whyNot = if ($refused) { $refused } else { 'the update ended with exit code {0} and this install still runs {1}' -f $urc, $(if ($readBack) { $readBack } else { 'an unknown release' }) }
            return (& $finish ('NOT updated: {0}' -f $whyNot) $false 1)
        }
        Write-UpdLog ('forced update: {0} is installed (read back)' -f $ver)
        # h. the queue once more, ONE full run, the hold released, the runner started
        $rel = { & $save 'done' ''; $state.Hold = $false; Write-UpdLog 'forced update: new pipeline runs are no longer held' }
        $fr = Start-SIUpdaterForceFullRun -Invoke $inv -Version $ver -StartFlow $startFlow -ReleaseHold $rel
        if (-not $fr.Ok) { return (& $finish ('{0} installed (from {1}), but {2}' -f $ver, $state.From, $fr.Line) $true 1) }
        # i. the report, once per raisedAt
        & $finish ('{0} installed (from {1}) -- updated + full run started: {2}' -f $ver, $state.From, $fr.Line) $true 0
    } catch {
        $m = $_.Exception.Message
        if ($state.Phase -notin $c.FinalPhases) { return (& $finish ('NOT updated: the forced update stopped ({0})' -f $m) $false 1) }
        Write-UpdLog ('WARNING: forced update: {0}' -f $m); 1
    } finally {
        $global:SI_UpdaterForce = $null
        # never a hold that outlives this run (a way out that did not finish released it above; this is the last guard)
        if ($state.Hold -and $state.Phase -in $c.LiveHoldPhases) { try { & $save 'not-updated' 'the forced run ended without finishing' -Reported } catch { } }
    }
}
