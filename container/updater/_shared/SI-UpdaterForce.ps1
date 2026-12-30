#Requires -Version 5.1
<#
    caj-si-updater -- A FORCED UPDATE (framework UPDATE-NOW; owner via Invardia 2026-11-29 "a forced update reaches EVERY
    install, private ones included"; Invardia 1.0.1472: force + forceReason at the TOP level of the environment signal).

    WHERE IT IS READ: on the 15-minute image check (caj-si-image-check, SI_UPDATER_MODE = image-check -- the same check that
    pulls security updates, inside the install's own network): Invoke-SIUpdaterForceCheck asks Invardia's update-now signal
    (GET /api/updates/securityinsight/signal?ring=N, the install key in X-Ait-Uplink-Code -- the heartbeat's own ask) and acts
    on force:true of an ENVIRONMENT signal only (engine\_shared\SI-ForceUpdate.ps1 Get-SIForceDecision):
      * the customer's own off-switch -> reported ONCE: "NOT updated: <why>" (a force reaches every install: owner 2026-12-16);
      * otherwise claimed ONCE per raisedAt and caj-si-updater started with SI_UPDATER_MODE = force-update; a force that
        WAITS for a running run (phase waiting) is claimed again at every check until the version reads back (v4);
      * a waiting force whose signal no longer forces that raisedAt (withdrawn, replaced, older than 24 h) releases its hold.
    🔒 FRAMEWORK UPDATE-NOW v4 (2026-12-23, owner: "running jobs will continue to run, as we rip and replace the image";
    Invardia ruling for every update): AN UPDATE, FORCED OR NOT, NEVER STOPS A RUNNING RUN. The forced path cancels no run
    and stops no execution -- the cancel, the leftover stops and their second cancel of v3 are gone. A run that DIED or
    STALLED is ended by SI's own rules (the runner's dead-execution rule, ROLL-HUNG-1), never by an update.
    THE FORCED RUN (Invoke-SIUpdaterForceRun, SI_UPDATER_MODE = force-update), in this order, each step read back:
      a. the off-switches read again (a switch set since the check wins); already current = nothing;
      b. HOLD new runs (cfg.InstallState 'UpdateForce' phase holding -- the pipeline runner honours it; never for ever) and
         empty the queue of runs not yet started (the product's own statements);
      c. WAIT for the running run (the run gate's read-only peek, every 30 s) within the updater's own wait budget
         (SI_Updater_WaitMinutes, default 60). Still running at the end = "NOT updated: the pipeline run is still running ..."
         reported (once per raisedAt), phase waiting: the hold stays (45 min, renewed by every try) and the next 15-minute
         check tries again;
      d. the run ended: clear the queue again;
      e. the update: the normal update client, ONLY the ring's signed manifest, and only when it serves the signal's version;
         the release's update script folds its one-step data sync into the full run (#1520 b);
      f. read back the installed version;
      g. clear the queue again, queue ONE full pipeline run, release the hold, start the runner once (the queued full run is
         the run that executes);
      h. report at once, once per raisedAt (the update tracking run's message: "updated + full run started" / "NOT updated").
    A force NEVER overrides the customer's updates-off switch. A hold is released on every way out but "still running".
    PS 5.1 and 7. No module.
#>

$script:SIUpdaterForce = @{ ArmApi = '2025-07-01'; PollSeconds = 30; StartedBy = 'caj-si-image-check'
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

function Get-SIUpdaterForceLicence {
    <#
        The install's recorded edition and "is a licence installed" as the update's route asks them (Get-SIUpdaterInstalledLicence,
        SI-UpdaterInvardia.ps1), for the forced update's check: @{ Edition; Installed; UseKey; NotKnown; Why } (NotKnown: not known this
        time -- at a recorded Community install no key is sent; never "no licence"). -CommunityOnly: any other edition is
        answered without reading the vault. -Seams (tests): Edition { }; HasLicence { }, or Licence @{ ReadSecret; TenantId;
        CurrentLicence }. Never throws.
    #>
    param([hashtable]$Env = @{}, $Store, [string]$SubscriptionId, [string]$ResourceGroup, [hashtable]$Seams = @{}, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$CommunityOnly)
    $ed = ''; $r = $null; $flWhy = ''
    try {
        $ed = if ($Seams.ContainsKey('Edition')) { [string](& $Seams.Edition) } elseif (-not (Get-Module -Name Pester) -and (Get-Command -Name Get-SIUpdaterInstallEdition -ErrorAction SilentlyContinue)) { Get-SIUpdaterInstallEdition -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Store $Store } else { '' }
        # 3.1.123: '' is "no edition recorded" only when the row could be read -- a read that failed is not known, and no key is sent on it
        $edRow = if ($Seams['EditionRow']) { $Seams.EditionRow } elseif (-not $Seams.ContainsKey('Edition') -and -not (Get-Module -Name Pester) -and $Store -and $Store.Invoke -and (Get-Command -Name Read-SIRecordedEditionRow -ErrorAction SilentlyContinue)) { { Read-SIRecordedEditionRow -Store $Store } } else { $null }
        if (-not $ed -and $edRow) {
            try { $ed = "$(& $edRow)".Trim().ToLowerInvariant(); if ($ed -notin 'community', 'pro') { $ed = '' } }
            catch { return [pscustomobject]@{ Edition = ''; Installed = $false; UseKey = $false; NotKnown = $true; Why = ('the recorded edition could not be read: {0}' -f (("$($_.Exception.Message)" -split "`n")[0])) } }
        }
        if ($CommunityOnly -and $ed -ne 'community') { return [pscustomobject]@{ Edition = $ed; Installed = $false; UseKey = $true; NotKnown = $false } }
        if ($Seams.ContainsKey('HasLicence')) { return [pscustomobject]@{ Edition = $ed; Installed = [bool](& $Seams.HasLicence); UseKey = $true; NotKnown = $false } }
        $flSeams = @{}
        if ($Seams['Licence']) { $flSeams = $Seams['Licence'] }
        else {
            $flGet = Get-SIUpdaterForceGet -Env $Env; $flVault = & $flGet 'SI_UPDATER_KEY_VAULT'
            if ($flVault -and (Get-Command -Name Get-SIKeyVaultSecretValue -ErrorAction SilentlyContinue)) {
                $flSeams['ReadSecret'] = { param($Name) Get-SIKeyVaultSecretValue -VaultName $flVault -Name $Name }
                # the tenant of the identity's own token, as the licence step proves it (only a Community install's licence is looked at)
                if ($ed -eq 'community' -and (Get-Command -Name Find-SIUpdaterLicenceRoot -ErrorAction SilentlyContinue)) {
                    try { . ([IO.Path]::Combine((Find-SIUpdaterLicenceRoot), 'engine', '_shared', 'SI-LicenceRequest.ps1')); $flSeams['TenantId'] = (New-SILicenceRequestSeams -VaultName $flVault -Mode Rest -SubscriptionId $SubscriptionId).TenantId } catch { }
                }
            }
        }
        if (Get-Command -Name Get-SIUpdaterInstalledLicence -ErrorAction SilentlyContinue) { $r = Get-SIUpdaterInstalledLicence -Edition $ed -SaidYes (Test-SIUpdaterInvardiaConnected -Route 'community') -Seams $flSeams -NowUtc $NowUtc }
    } catch { $r = $null; $flWhy = "$($_.Exception.Message)" }
    [pscustomobject]@{ Edition = $ed; Why = $(if ($r -and $r.PSObject.Properties['Why']) { [string]$r.Why } else { $flWhy }); Installed = [bool]($r -and $r.Installed); UseKey = $(if ($r) { [bool]$r.UseKey } else { $ed -ne 'community' }); NotKnown = [bool]((-not $r) -or $r.NotKnown) }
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
        # 3.1.122: recorded Community, no yes to "Connect this install to Invardia", and no licence that counts here (or none at all): the
        # stored key is not used (the signal's ask and the reports carry it); it stays in the vault as it is
        $fl = if ($key) { Get-SIUpdaterForceLicence -Env $Env -Store $Store -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Seams $Seams -NowUtc $NowUtc -CommunityOnly } else { $null }
        if ($fl -and -not $fl.UseKey) { $key = '' }
        # DATA-SI3-B011: the install's recorded ring (never the job's environment)
        $ring = if ($Seams['InstallRing']) { $rr = "$(& $Seams.InstallRing)".Trim(); if ($rr -match '^[0-3]$') { [int]$rr } else { $null } }   # (tests: the recorded ring)
            elseif (Get-Command -Name Get-SIUpdaterRecordedRing -ErrorAction SilentlyContinue) { Get-SIUpdaterRecordedRing -Store $Store } else { $null }
        # review 3.1.60: A FORCED UPDATER THAT DIED (replica timeout, out of memory, a stop) left its hold -- found here: a hold in
        # phase holding / installing while NO updater execution runs is ended now, whatever the signal says: the hold released,
        # "NOT updated: ..." said once, and one full run on the version that runs (never an install left without its run)
        $st0 = Read-SIForceState -Invoke $(if ($Store) { $Store.Invoke } else { $null })
        if ($st0 -and "$($st0.phase)" -in @((Get-SIForceUpdateContract).LiveHoldPhases) -and -not "$UpdaterRunning".Trim()) {
            if ($global:SI_UpdaterQuiet -and (Get-Command -Name Stop-SIUpdaterQuiet -ErrorAction SilentlyContinue)) { Stop-SIUpdaterQuiet -Flush }
            return (Invoke-SIUpdaterForceRecover -State $st0 -Store $Store -Env $Env -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -AcrName $AcrName -InstallKey $key -Ring $ring -Seams $Seams -NowUtc $NowUtc)
        }
        $sg = if ($Seams.ContainsKey('Signal')) { [pscustomobject]@{ Signal = (& $Seams.Signal); Why = '' } } else { Read-SIUpdaterForceSignal -InstallKey $key -Ring $ring -BaseUrl (Get-SIUpdaterBaseUrl) }
        $sig = $sg.Signal
        # v4: a force that WAITS for a running run holds new runs between two checks -- released here when its signal no longer
        # forces that raisedAt (withdrawn, replaced, older than 24 h); a signal that could not be read releases nothing
        $stW = Read-SIForceState -Invoke $(if ($Store) { $Store.Invoke } else { $null })
        $relW = Get-SIForceWaitRelease -State $stW -Signal $sig -SignalRead (-not (-not $sig -and "$($sg.Why)".Trim())) -NowUtc $NowUtc
        if ($relW) {
            if ($global:SI_UpdaterQuiet -and (Get-Command -Name Stop-SIUpdaterQuiet -ErrorAction SilentlyContinue)) { Stop-SIUpdaterQuiet -Flush }
            $okW = Save-SIUpdaterForceStateSure -Invoke $Store.Invoke -By $script:SIUpdaterForce.StartedBy -What 'the release of the forced update''s hold' -Value (New-SIForceStateValue -RaisedAt ([string]$stW.raisedAt) -Version ([string]$stW.version) -Reason ([string]$stW.reason) -Phase 'not-updated' -Attempts 0 -Result 'not-updated' -Line $relW -ReportedUtc $NowUtc -WaitReportedUtc $stW.waitReportedUtc)
            if (-not $okW) { return (& $out 'release-failed' $relW) }
            Write-UpdLog ('forced update: {0}' -f $relW)
            $null = Set-SIUpdaterForceReport -Line $relW -Deployed '' -Version ([string]$stW.version) -Ring $ring -InstallKey $key -BaseUrl (Get-SIUpdaterBaseUrl) -Store $Store -Env $Env -Track $Seams['Report']
            return (& $out 'released' $relW)
        }
        # security review 3.1.113 S1: a WAITING force (or its try again, phase started WITH a hold time) whose hold is no longer
        # valid -- passed, further ahead than a force may hold, or raised in the future -- with no updater running is ended here
        # too (the signal could not release it: unread, or still forcing): the same recovery as a dead forced updater
        if ($stW -and ("$($stW.phase)" -eq (Get-SIForceUpdateContract).WaitPhase -or ("$($stW.phase)" -eq 'started' -and (ConvertTo-SIForceUtc $stW.holdUntilUtc))) -and (Get-SIForceHoldState -State $stW -NowUtc $NowUtc).Expired -and -not "$UpdaterRunning".Trim()) {
            if ($global:SI_UpdaterQuiet -and (Get-Command -Name Stop-SIUpdaterQuiet -ErrorAction SilentlyContinue)) { Stop-SIUpdaterQuiet -Flush }
            return (Invoke-SIUpdaterForceRecover -State $stW -Store $Store -Env $Env -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -AcrName $AcrName -InstallKey $key -Ring $ring -Seams $Seams -NowUtc $NowUtc)
        }
        if (-not $sig -and "$($sg.Why)".Trim()) {
            # a check that could not be made is said, every time: a forced update is never missed in silence -- except where there is
            # no install key BY DESIGN: the Community edition with no licence installed (the same rule as the update's route)
            if (-not $key) {
                if (-not $fl) { $fl = Get-SIUpdaterForceLicence -Env $Env -Store $Store -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Seams $Seams -NowUtc $NowUtc }
                # not known is never "no licence": then no key is not "by design", and the warning says both
                if ($fl.NotKnown) { $sg = [pscustomobject]@{ Signal = $null; Why = '{0}; the licence could not be read either ({1}) -- not known' -f "$($sg.Why)".Trim(), $(if ("$($fl.Why)".Trim()) { ("$($fl.Why)".Trim() -split "`n")[0] } else { 'no answer' }) } }
                elseif ((Get-Command -Name Resolve-SIUpdaterUpdateRoute -ErrorAction SilentlyContinue) -and (Resolve-SIUpdaterUpdateRoute -HasLicence $fl.Installed -Edition $fl.Edition -Source $(if (Get-Command -Name Get-SIUpdaterSettingText -ErrorAction SilentlyContinue) { Get-SIUpdaterSettingText -Name 'SI_Updater_Source' } else { '' })).Route -eq 'community') { return (& $out 'none' '') }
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
            $null = Set-SIUpdaterForceReport -Line $dec.Line -Deployed $dep -Version $dec.Version -Ring $ring -InstallKey $key -BaseUrl (Get-SIUpdaterBaseUrl) -Store $Store -Env $Env -Track $Seams['Report']
            return (& $out $dec.Action $dec.Line)
        }
        # start: claimed first (once per raisedAt), then the updater started once in force-update mode
        if (-not $inv) { Write-UpdLog ('forced update to {0}: not started -- the Pro database is not open here, so once per force could not be kept; the next check tries again' -f $dec.Version); return (& $out 'unavailable' '') }
        # v4: a try again of a force that WAITS for a running run keeps its hold on new runs (and its "still running" report
        # already made) across the start of the forced updater
        $again = [bool]($st -and (ConvertTo-SIForceUtc $st.raisedAt) -eq (ConvertTo-SIForceUtc $dec.RaisedAt) -and "$($st.phase)" -eq (Get-SIForceUpdateContract).WaitPhase)
        $holdU = if ($again) { $NowUtc.ToUniversalTime().AddMinutes((Get-SIForceUpdateContract).WaitHoldMinutes) } else { $null }
        # (told once per order, also for one whose start was refused before)
        $waitRep = if ($st -and (ConvertTo-SIForceUtc $st.raisedAt) -eq (ConvertTo-SIForceUtc $dec.RaisedAt)) { $st.waitReportedUtc } else { $null }
        $claimV = New-SIForceStateValue -RaisedAt $dec.RaisedAt -Version $dec.Version -Reason $dec.Reason -Phase 'started' -StartedUtc $NowUtc -Attempts ($dec.Attempts + 1) -HoldUntilUtc $holdU -WaitReportedUtc $waitRep
        if (-not (Invoke-SIForceClaim -Invoke $inv -RaisedAt $dec.RaisedAt -Value $claimV)) { return (& $out 'done' '') }
        if ($again) { Write-UpdLog ('forced update to {0}: the run it waits for was still running at the last try -- tried again now (nothing is cancelled)' -f $dec.Version) }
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
            # the start was refused: nothing ran, so it counts as no attempt -- the next check claims it again, until the order is too old (a hold
            # it carried ends at its own time). Support is told once when the order can't begin for a while.
            $why = $_.Exception.Message
            $tell = Test-SIForceSayNotBegun -RaisedAt $dec.RaisedAt -WaitReportedUtc $waitRep -NowUtc $NowUtc
            if ($tell) { $waitRep = $NowUtc }
            $nbLine = 'NOT updated yet: the forced update to {0} could not be started ({1}) -- it is tried again at every 15-minute check' -f $dec.Version, $why
            $null = Save-SIUpdaterForceStateSure -Invoke $inv -By $script:SIUpdaterForce.StartedBy -What 'the forced update''s state (start refused)' -Value (New-SIForceStateValue -RaisedAt $dec.RaisedAt -Version $dec.Version -Reason $dec.Reason -Phase $(if ($again) { (Get-SIForceUpdateContract).WaitPhase } else { 'started' }) -StartedUtc $NowUtc -Attempts $dec.Attempts -HoldUntilUtc $holdU -Line $nbLine -WaitReportedUtc $waitRep)
            if ($tell) { $null = Set-SIUpdaterForceReport -Line $nbLine -Deployed $dep -Version $dec.Version -Ring $ring -InstallKey $key -BaseUrl (Get-SIUpdaterBaseUrl) -Store $Store -Env $Env -Track $Seams['Report'] }
            Write-UpdLog ('WARNING: forced update to {0}: the updater could not be started ({1}) -- the next check tries again' -f $dec.Version, $why)
            return (& $out 'start-failed' $why)
        }
        $null = Save-SIForceState -Invoke $inv -By $script:SIUpdaterForce.StartedBy -Value (New-SIForceStateValue -RaisedAt $dec.RaisedAt -Version $dec.Version -Reason $dec.Reason -Phase 'started' -StartedUtc $NowUtc -Execution $exec -Attempts ($dec.Attempts + 1) -HoldUntilUtc $holdU -WaitReportedUtc $waitRep)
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
        raisedAt. Released, and the outcome reported ONCE: "NOT updated: the forced update to <v> stopped before it finished".
        v4: died while installing = ONE full run on the version that runs (the queue cleared first, the runner started); died
        while it held / waited = the release only (no run was cancelled -- the run that was going goes on).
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
    Write-UpdLog ('forced update: {0} -- its hold on new pipeline runs is released' -f $line)
    if ("$($State.phase)" -ne 'installing') {
        # v4: it died while it WAITED for the running run -- nothing was cancelled and nothing installed: the hold released is
        # all (the running run goes on; the normal schedule follows it)
        $l0 = '{0} -- nothing was cancelled; the run that was going goes on and new pipeline runs start as scheduled' -f $line
        $null = Set-SIUpdaterForceReport -Line $l0 -Deployed $dep -Version $ver -Ring $Ring -InstallKey $InstallKey -BaseUrl (Get-SIUpdaterBaseUrl) -Store $Store -Env $Env -Track $Seams['Report']
        return (& $out 'recovered' $l0)
    }
    $arm = if ($Seams['Arm']) { $Seams['Arm'] } else { Get-SIUpdaterForceArmSeam }
    $sf = if ($Seams['StartFlow']) { $Seams['StartFlow'] } else { { Start-SIUpdaterForceFlow -Arm $arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup } }
    $fr = Start-SIUpdaterForceFullRun -Invoke $inv -Version $(if ($dep) { $dep } else { 'the running version' }) -StartFlow $sf
    $full = '{0} -- it died while it installed, so ONE full run follows on the version that runs: {1}' -f $line, $fr.Line
    Write-UpdLog ('forced update: {0}' -f $full)
    $null = Set-SIUpdaterForceReport -Line $full -Deployed $dep -Version $ver -Ring $Ring -InstallKey $InstallKey -BaseUrl (Get-SIUpdaterBaseUrl) -Store $Store -Env $Env -Track $Seams['Report']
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

# v4 (framework UPDATE-NOW, 2026-12-23): the leftover stops (Stop-SIUpdaterForceLeftovers) and their job filter
# (Test-SIUpdaterForcePipelineJob) are GONE -- an update, forced or not, never stops a running run or one of its executions.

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

function Get-SIUpdaterForceWaitWhat {
    <# PURE. The plain "what runs" of a run gate peek's answer (its Reason without "update waits: " and the tail after " -- "). #>
    param($Peek)
    $r = if ($Peek -and $Peek.PSObject.Properties['Reason']) { "$($Peek.Reason)".Trim() } else { '' }
    $r = $r -replace '^update waits:\s*', ''
    $i = $r.IndexOf(' -- '); if ($i -gt 0) { $r = $r.Substring(0, $i) }
    if (-not $r) { $r = 'a pipeline run is going' }
    $r
}

function Get-SIUpdaterForceRunnerDead {
    <#
        Review 3.1.113 A3: the dead-runner rule for the forced wait (engine\_shared\SI-ExecutionLiveness.ps1, "NO FRESH BEAT =
        DEAD"): the install lock of the run being waited for carries no beat for BeatStaleMinutes (15)
        while the lock rows read fine. Returns the reason ('' = alive, or not known: anything unreadable is NOT dead). The forced
        updater itself never holds that lock while it waits (its peek takes none). Never throws.
    #>
    param($Store, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        if (-not $Store -or -not $Store.Invoke -or -not (Get-Command -Name Read-SIExecutionLocks -ErrorAction SilentlyContinue) -or -not (Get-Command -Name New-SIExecutionLockStore -ErrorAction SilentlyContinue)) { return '' }
        $c = Get-SIExecutionLivenessContract
        $lr = Read-SIExecutionLocks -Store (New-SIExecutionLockStore -Invoke $Store.Invoke)
        if (-not $lr.Known) { return '' }
        $row = @(@($lr.Rows) | Where-Object { $_ -and [string]$_.LockName -eq $c.InstallLock -and "$($_.Holder)".Trim() })[0]
        if (-not $row) { return '' }   # (no row: not known which run it was -- never called dead)
        $hb = $row.HeartbeatUtc
        if ($null -eq $hb) { return '' }
        $age = ($NowUtc.ToUniversalTime() - ([datetime]$hb).ToUniversalTime()).TotalMinutes
        if ($age -gt $c.BeatStaleMinutes) { return ('its runner has not beaten for {0:N0} minutes (more than {1})' -f $age, $c.BeatStaleMinutes) }
        ''
    } catch { '' }
}

function Wait-SIUpdaterForceRunEnded {
    <#
        v4 (framework UPDATE-NOW 2026-12-23): the forced update WAITS for the running pipeline run -- it never cancels it and
        never stops one of its executions. Asks the run gate's read-only peek (Invoke-SIUpdaterRunGatePeek: no lock taken, no
        row written) every -PollSeconds until no run is going (Go / Fresh) or -Minutes (the updater's own wait budget) have
        passed. A store that cannot be read counts as still running (never an update on a guess). A run that DIED or STALLED
        is ended by SI's own rules (the runner's dead-execution rule, ROLL-HUNG-1), after which the gate reads it ended. One
        line every -SayEveryMinutes (it beats the update's own sign of life). Returns @{ Ended; Waited (minutes); Verdict;
        RunId; What }. -Peek { } (tests), -Sleep { param($s) }, -Now { }. Never throws.
        A run that has ended but whose runner still holds the install with a fresh heartbeat (it writes the copies the pages
        read) counts as still running; a lock with an old heartbeat does not (the peek's own rule). -Holder: this update's own
        name on that lock, never a reason to wait.
    #>
    param($Store, [int]$Minutes = 60, [int]$PollSeconds = 30, [scriptblock]$Peek, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s },
          [scriptblock]$Now = { [datetime]::UtcNow }, [int]$SayEveryMinutes = 5, [string]$Version = '', [string]$Holder = 'caj-si-updater:force-wait',
          # review 3.1.113 A3 (UPDATE-NOW v4: "a run that has DIED or STALLED is not a running run"): the normal path's rules, here
          # too, at most every -SayEveryMinutes: -HungCheck { param($RunId) } (ROLL-HUNG-1: stops a HUNG step; default
          # Invoke-SIUpdaterHungStepGate), -RunnerDead { param($RunId) } (the run's runner no longer beats: its reason, else '')
          [scriptblock]$HungCheck, [scriptblock]$RunnerDead, [string]$ResourceGroup = '', [string]$SubscriptionId = '')
    $nowU = { ([datetime](& $Now)).ToUniversalTime() }
    $start = & $nowU; $deadline = $start.AddMinutes([Math]::Max(0, $Minutes)); $lastSay = $start; $said = $false; $lastRule = $null
    # (a test session never reaches Log Analytics or ARM: it brings its own -HungCheck, as the other seams of this file)
    if (-not $HungCheck -and $ResourceGroup -and $SubscriptionId -and -not (Get-Module -Name Pester) -and (Get-Command -Name Invoke-SIUpdaterHungStepGate -ErrorAction SilentlyContinue)) { $HungCheck = { param($r) Invoke-SIUpdaterHungStepGate -Store $Store -RunId $r -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId } }
    if (-not $RunnerDead) { $RunnerDead = { param($r) Get-SIUpdaterForceRunnerDead -Store $Store -NowUtc (& $nowU) } }
    while ($true) {
        $p = $null
        try {
            $p = if ($Peek) { & $Peek }
                 elseif (Get-Command -Name Invoke-SIUpdaterRunGatePeek -ErrorAction SilentlyContinue) { Invoke-SIUpdaterRunGatePeek -Store $Store -Holder $Holder -BusyRetries 0 }   # (this loop asks again itself)
                 else { [pscustomobject]@{ Verdict = 'Unreadable'; Reason = 'update waits: this updater carries no run gate'; RunId = '' } }
        } catch { $p = [pscustomobject]@{ Verdict = 'Unreadable'; Reason = ('update waits: whether a run is going could not be read ({0})' -f $_.Exception.Message); RunId = '' } }
        $v = if ($p -and $p.PSObject.Properties['Verdict']) { [string]$p.Verdict } else { 'Unreadable' }
        $t = & $nowU; $w = [int][Math]::Floor(($t - $start).TotalMinutes)
        $rid = if ($p -and $p.PSObject.Properties['RunId']) { [string]$p.RunId } else { '' }
        if ($v -in @('Go', 'Fresh')) { return [pscustomobject]@{ Ended = $true; Waited = $w; Verdict = $v; RunId = $rid; What = '' } }
        # review 3.1.113 A3: a run that DIED or STALLED is not a running run -- the normal path's rules, at most every few minutes
        if ($v -eq 'Wait' -and $rid -and (-not $lastRule -or ($t - $lastRule).TotalMinutes -ge $SayEveryMinutes)) {
            $lastRule = $t
            $hung = $null; try { if ($HungCheck) { $hung = & $HungCheck $rid } } catch { $hung = $null }
            if ($hung -and $hung.PSObject.Properties['Stopped'] -and @($hung.Stopped).Count) { Write-UpdLog ('forced update: a HUNG step of run {0} was stopped (ROLL-HUNG-1) -- the run gate is asked again' -f $rid); continue }
            $dead = ''; try { $dead = [string](& $RunnerDead $rid) } catch { $dead = '' }
            if ($dead.Trim()) {
                Write-UpdLog ('forced update: run {0} is not a running run -- {1} (UPDATE-NOW v4: a run that died is not waited for); the runner resumes or closes it after the update' -f $rid, $dead.Trim())
                return [pscustomobject]@{ Ended = $true; Waited = $w; Verdict = 'Died'; RunId = $rid; What = $dead.Trim() }
            }
        }
        $what = Get-SIUpdaterForceWaitWhat $p
        if ($t -ge $deadline) { return [pscustomobject]@{ Ended = $false; Waited = $w; Verdict = $v; RunId = $rid; What = $what } }
        if (-not $said) { $said = $true; $lastSay = $t; Write-UpdLog ('forced update{0}: waits for the running run ({1}) -- it is never cancelled; at most {2} min now, then the next 15-minute check tries again' -f $(if ($Version) { " to $Version" } else { '' }), $what, $Minutes) }
        elseif (($t - $lastSay).TotalMinutes -ge $SayEveryMinutes) { Write-UpdLog ('forced update: still waiting for the running run ({0}) -- {1} of {2} min' -f $what, $w, $Minutes); $lastSay = $t }
        & $Sleep $PollSeconds
    }
}

function Invoke-SIUpdaterForceRun {
    <#
        THE FORCED RUN (SI_UPDATER_MODE = force-update; steps a-h in the file header). Returns the exit code (0 = updated, or
        not updated for a reason that is no failure: an off-switch, already current, the run still running (tried again at
        the next check); 1 = it could not be done). It NEVER cancels a run or stops an execution (UPDATE-NOW v4).
        -Seams (tests, every one optional): RunPeek { } -> the run gate peek's answer (default Invoke-SIUpdaterRunGatePeek),
        Sleep { param($s) }, WaitMinutes { } -> the wait budget (default SI_Updater_WaitMinutes, else 60), Arm (the ARM seam
        of the runner's start), Update { } -> exit code (default the normal update client), Deployed { } -> the version that
        runs, StartFlow { } -> execution, Report { param($Line, $From, $To) }, InstallKey { }.
    #>
    param([hashtable]$Env = @{}, $Store, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [AllowEmptyString()][string]$AcrName = '', [string[]]$Blocked = @(), $Switches, [hashtable]$Seams = @{}, [scriptblock]$Now = { [datetime]::UtcNow })
    $c = Get-SIForceUpdateContract
    $get = Get-SIUpdaterForceGet -Env $Env
    $inv = if ($Store) { $Store.Invoke } else { $null }
    $raised = ConvertTo-SIForceUtc (& $get 'SI_UPDATER_FORCE_RAISEDAT'); $ver = & $get 'SI_UPDATER_FORCE_VERSION'; $why = & $get 'SI_UPDATER_FORCE_REASON'
    $nowU = { ([datetime](& $Now)).ToUniversalTime() }
    $global:SI_UpdaterStep = 'check'
    $state = [pscustomobject]@{ Phase = 'started'; Line = ''; Updated = $false; Hold = $false; Attempts = 1; Execution = (& $get 'CONTAINER_APP_JOB_EXECUTION_NAME'); From = ''; Ring = $null; Key = ''; WaitReported = $null }
    $save = { param($phase, [string]$line = '', [switch]$Reported)
        $state.Phase = $phase
        $hu = if ($phase -in $c.LiveHoldPhases) { (& $nowU).AddMinutes($c.HoldMinutes) } else { $null }
        $null = Save-SIUpdaterForceStateSure -Invoke $inv -By 'caj-si-updater' -What ('the forced update''s state ({0})' -f $phase) -Value (New-SIForceStateValue -RaisedAt $raised -Version $ver -Reason $why -Phase $phase -StartedUtc (& $nowU) -Execution $state.Execution -Attempts $state.Attempts -HoldUntilUtc $hu -Result $(if ($phase -in $c.FinalPhases) { $phase } else { '' }) -Line $line -ReportedUtc $(if ($Reported) { & $nowU } else { $null }) -WaitReportedUtc $state.WaitReported)
    }
    # v4: the run is STILL RUNNING when the wait budget ends -- nothing cancelled, nothing installed; "NOT updated: ... still
    # running" said (reported to Invardia once per raisedAt), the hold on NEW runs kept (phase waiting, renewed by every try)
    # and the next 15-minute check tries again until the version reads back
    $stillRunning = { param($w)
        $job = if ("$($w.RunId)".Trim()) { 'pipeline run ' + "$($w.RunId)".Trim() } else { 'the pipeline is' }
        $line = 'NOT updated: {0} still running ({1}) -- waited {2} min within the update''s wait budget; nothing was cancelled, new pipeline runs stay held, and the forced update to {3} is tried again at the next 15-minute check' -f $job, $w.What, $w.Waited, $ver
        $first = -not "$($state.WaitReported)".Trim()
        if ($first) { $state.WaitReported = & $nowU }
        $state.Phase = $c.WaitPhase; $state.Line = $line
        $null = Save-SIUpdaterForceStateSure -Invoke $inv -By 'caj-si-updater' -What 'the forced update''s state (waiting)' -Value (New-SIForceStateValue -RaisedAt $raised -Version $ver -Reason $why -Phase $c.WaitPhase -StartedUtc (& $nowU) -Execution $state.Execution -Attempts 0 -HoldUntilUtc ((& $nowU).AddMinutes($c.WaitHoldMinutes)) -Line $line -WaitReportedUtc $state.WaitReported)
        # the hold stays ON in the row on purpose: this way out is not a release (the next check renews or releases it)
        $state.Hold = $false
        Write-UpdLog ('forced update: {0}' -f $line)
        if ($first) { $null = Set-SIUpdaterForceReport -Line $line -Deployed $state.From -Version $ver -Ring $state.Ring -InstallKey $state.Key -BaseUrl (Get-SIUpdaterBaseUrl) -Store $Store -Env $Env -Track $Seams['Report'] }
        else { Write-UpdLog ('forced update: "still running" was reported for this force at {0} -- not again; the outcome is reported when the update is in' -f (ConvertTo-SIForceUtc $state.WaitReported)) }
        0
    }
    $finish = { param([string]$line, [bool]$updated, [int]$rc)
        # (v4: this forced update cancelled nothing, so there is never a cancelled run to replace)
        if (-not $updated) {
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
        $null = Set-SIUpdaterForceReport -Line $line -Deployed $state.From -Version $ver -Ring $state.Ring -InstallKey $state.Key -BaseUrl (Get-SIUpdaterBaseUrl) -Store $Store -Env $Env -Track $Seams['Report']
        $rc
    }
    # NOT DONE FOR A REASON THAT MAY PASS: the order stays open and the next check tries again, with no hold on new runs meanwhile.
    # -NotCounted: the update could not even begin (Invardia's answer was not read) -- no attempt, tried until the order is too old, and
    # support is told once when that lasts. Else at most MaxAttempts tries, and the last one closes the order with its report ($finish).
    $laterOrFinish = { param([string]$line, [bool]$notCounted)
        if (-not $notCounted -and $state.Attempts -ge $c.MaxAttempts) { return (& $finish $line $false 1) }
        $uf = Invoke-SIUpdaterForceUnfold -Invoke $inv
        if ($uf) { Write-UpdLog $uf }
        if ($notCounted) { $state.Attempts = [Math]::Max(0, $state.Attempts - 1) }
        $tell = $notCounted -and (Test-SIForceSayNotBegun -RaisedAt $raised -WaitReportedUtc $state.WaitReported -NowUtc (& $nowU))
        if ($tell) { $state.WaitReported = & $nowU }
        $l2 = '{0} -- the forced update to {1} is tried again at the next 15-minute check' -f $line, $ver
        $state.Phase = 'started'; $state.Line = $l2
        $null = Save-SIUpdaterForceStateSure -Invoke $inv -By 'caj-si-updater' -What 'the forced update''s state (tried again)' -Value (New-SIForceStateValue -RaisedAt $raised -Version $ver -Reason $why -Phase 'started' -StartedUtc (& $nowU) -Execution $state.Execution -Attempts $state.Attempts -Line $l2 -WaitReportedUtc $state.WaitReported)
        $state.Hold = $false
        Write-UpdLog ('forced update: {0}' -f $l2)
        if (Get-Command -Name Add-SIUpdaterFailure -ErrorAction SilentlyContinue) { Add-SIUpdaterFailure -Step 'updater' -Text ('forced update: {0}' -f $l2) }
        if ($tell) { $null = Set-SIUpdaterForceReport -Line $l2 -Deployed $state.From -Version $ver -Ring $state.Ring -InstallKey $state.Key -BaseUrl (Get-SIUpdaterBaseUrl) -Store $Store -Env $Env -Track $Seams['Report'] }
        1
    }
    try {
        if (-not $raised -or -not $ver) { Write-UpdLog 'forced update: this run names no force (SI_UPDATER_FORCE_RAISEDAT / SI_UPDATER_FORCE_VERSION) -- nothing is done'; return 0 }
        if (-not $inv) { Write-UpdLog ('forced update to {0}: NOT done -- the Pro database is not open, so new runs could not be held; the nightly update runs as always' -f $ver); return 1 }
        $row = Read-SIForceState -Invoke $inv
        if ($row -and (ConvertTo-SIForceUtc $row.raisedAt) -eq $raised) {
            if ("$($row.phase)" -in $c.FinalPhases) { Write-UpdLog ('forced update to {0}: already finished for the force raised {1} ({2}) -- nothing more' -f $ver, $raised, $row.phase); return 0 }
            if ($row.PSObject.Properties['attempts']) { $state.Attempts = [int]$row.attempts }
            # v4: "still running" already reported for this force (an earlier try) -- never again
            if ($row.PSObject.Properties['waitReportedUtc'] -and "$($row.waitReportedUtc)".Trim()) { $state.WaitReported = $row.waitReportedUtc }
        }
        if ($Seams['InstallKey']) { $state.Key = [string](& $Seams.InstallKey) }
        elseif ((& $get 'SI_UPDATER_KEY_VAULT') -and (Get-Command -Name Get-SIKeyVaultSecretValue -ErrorAction SilentlyContinue)) { try { $state.Key = ([string](Get-SIKeyVaultSecretValue -VaultName (& $get 'SI_UPDATER_KEY_VAULT') -Name 'SI-Invardia-InstallKey')).Trim() } catch { } }
        if (-not $state.Key -and -not $Seams['InstallKey'] -and (Get-Command -Name New-SIInvardiaUpdateSeams -ErrorAction SilentlyContinue)) { try { $ks = New-SIInvardiaUpdateSeams -VaultName (& $get 'SI_UPDATER_KEY_VAULT') -Mode Rest -SubscriptionId $SubscriptionId; $state.Key = "$(& $ks.ReadSecret 'SI-Invardia-InstallKey')".Trim() } catch { } }
        # 3.1.122: the check's rule for the run too -- a recorded Community install without its yes and without a licence that counts here does
        # not send its stored key (here it only carries the report of the outcome; the update itself never reads it from here)
        if ($state.Key) {
            $rl = Get-SIUpdaterForceLicence -Env $Env -Store $Store -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Seams $Seams -NowUtc (& $nowU) -CommunityOnly
            if (-not $rl.UseKey) { $state.Key = '' }
        }
        if ($Seams['InstallRing']) { $rr = "$(& $Seams.InstallRing)".Trim(); if ($rr -match '^[0-3]$') { $state.Ring = [int]$rr } }   # (tests: the recorded ring)
    elseif (Get-Command -Name Get-SIUpdaterRecordedRing -ErrorAction SilentlyContinue) { $state.Ring = Get-SIUpdaterRecordedRing -Store $Store }   # DATA-SI3-B011: never the job's environment
        $depOf = { if ($Seams['Deployed']) { [string](& $Seams.Deployed) } else { [string](Get-SIUpdaterDeployed -ResourceGroup $ResourceGroup -AcrName $AcrName -SubscriptionId $SubscriptionId -Env $Env) } }
        $state.From = & $depOf
        Write-UpdLog ('forced update to {0} (raised {1}; reason: {2}) -- this install runs {3}' -f $ver, $raised, $(if ($why) { $why } else { 'none given' }), $(if ($state.From) { $state.From } else { 'an unknown release' }))

        # a. the off-switches, read again
        $set = Get-SIUpdaterForceSettings -Env $Env -Store $Store -Switches $Switches
        $off = Get-SIForceOffSwitch -UpdatesSwitch $set.UpdatesSwitch -UpdateNowValue $set.UpdateNow -Blocked $Blocked
        if ($off) { return (& $finish $off.Line $false 0) }
        $cmp = Compare-SIForceVersion -A $ver -B $state.From
        if ($null -ne $cmp -and $cmp -le 0) { return (& $finish ('NOT updated: this install already runs {0} (the force names {1}) -- nothing was cancelled, no run was started' -f $state.From, $ver) $false 0) }

        # b. HOLD new runs (renewed at every phase; released on every way out but "still running") + the queue of runs not
        #    yet started emptied, so the update lands the moment the running run ends
        & $save 'holding'; $state.Hold = $true
        Write-UpdLog ('forced update: new pipeline runs are held until {0} is installed (at most {1} hours) -- the running run is never cancelled' -f $ver, [int]($c.HoldMinutes / 60))
        Write-UpdLog (Invoke-SIForceQueueClear -Invoke $inv -When 'before the wait for the running run').Line
        # c. the running run: WAITED FOR within the updater's own wait budget -- never cancelled, never stopped (UPDATE-NOW v4)
        $global:SI_UpdaterStep = 'check'
        $budget = $c.WaitMinutes
        if ($Seams['WaitMinutes']) { $budget = [int](& $Seams.WaitMinutes) }
        elseif (Get-Command -Name Get-SIUpdaterSettingText -ErrorAction SilentlyContinue) { $bm = 0; if ([int]::TryParse("$(Get-SIUpdaterSettingText -Name 'SI_Updater_WaitMinutes')".Trim(), [ref]$bm) -and $bm -gt 0) { $budget = $bm } }
        $peek = $Seams['RunPeek']
        $ownHolder = if (Get-Command -Name Get-SIUpdaterRunGateHolder -ErrorAction SilentlyContinue) { Get-SIUpdaterRunGateHolder -Env $Env } else { 'caj-si-updater:force-wait' }
        $sleep = if ($Seams['Sleep']) { $Seams['Sleep'] } else { { param($s) Start-Sleep -Seconds $s } }
        $wt = Wait-SIUpdaterForceRunEnded -Store $Store -Minutes $budget -PollSeconds $c.WaitPollSeconds -Holder $ownHolder -Peek $peek -Sleep $sleep -Now $Now -Version $ver -HungCheck $Seams['HungCheck'] -RunnerDead $Seams['RunnerDead'] -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId
        if (-not $wt.Ended) { return (& $stillRunning $wt) }
        Write-UpdLog ('forced update: no pipeline run is going{0} -- the update goes first' -f $(if ($wt.Waited) { " (it ended after $($wt.Waited) min of waiting)" } else { '' }))
        $arm = if ($Seams['Arm']) { $Seams['Arm'] } else { Get-SIUpdaterForceArmSeam }
        # the runner's start (the full run after the update)
        $startFlow = if ($Seams['StartFlow']) { $Seams['StartFlow'] } else { { Start-SIUpdaterForceFlow -Arm $arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup } }
        # d. the queue again (requests made while the run ended)
        Write-UpdLog (Invoke-SIForceQueueClear -Invoke $inv -When 'after the running run ended').Line
        # e. the update: the ring's signed manifest only, and only the signal's version; the one-step data sync folded (#1520 b)
        & $save 'installing'
        $global:SI_UpdaterForce = @{ Version = $ver; Refused = ''; NotRead = $false }
        $global:SI_UpdateFullRunFollows = $true   # DATA-SI3-B011: an in-process hand-over for this update only, never the environment
        $urc = 1
        try {
            $urc = if ($Seams['Update']) { [int]@(& $Seams.Update)[-1] }
                   else { [int]@(Invoke-SIUpdaterFromInvardia -Env $Env -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -AcrName $AcrName -Blocked $Blocked -Store $Store -Deployed $state.From)[-1] }   # (DATA-SI3-B011: a template change is accepted on the Template releases page only)
        } finally { $global:SI_UpdateFullRunFollows = $false }
        $refused = [string]$global:SI_UpdaterForce.Refused
        $waits = $global:SI_UpdaterForce['Waits']   # what the update client itself waited for ($null = it did not wait)
        # f. read back
        $readBack = & $depOf
        if ((Compare-SIForceVersion -A $readBack -B $ver) -ne 0) {
            # the update client's own run gate deferred for a run that started meanwhile (a runner that was starting): that is
            # still running, never a failure -- the next check tries again (nothing was changed: the gate defers first)
            if (-not $refused) {
                $w2 = Wait-SIUpdaterForceRunEnded -Store $Store -Minutes 0 -Holder $ownHolder -Peek $peek -Sleep $sleep -Now $Now -Version $ver -HungCheck $Seams['HungCheck'] -RunnerDead $Seams['RunnerDead'] -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId
                if (-not $w2.Ended) { $w2.Waited = $wt.Waited; return (& $stillRunning $w2) }
                # the client waited, and what it waited for let go of the install before this second look: the order still stands
                if ($waits) { return (& $stillRunning ([pscustomobject]@{ Ended = $false; Waited = $wt.Waited; Verdict = 'Wait'; RunId = [string]$waits.RunId; What = (Get-SIUpdaterForceWaitWhat $waits) })) }
            }
            $whyNot = if ($refused) { $refused } else { 'the update ended with exit code {0} and this install still runs {1}' -f $urc, $(if ($readBack) { $readBack } else { 'an unknown release' }) }
            # a version this ring does not offer stays "no"; everything else may pass
            if ($refused -and -not $global:SI_UpdaterForce.NotRead) { return (& $finish ('NOT updated: {0}' -f $whyNot) $false 1) }
            return (& $laterOrFinish ('NOT updated: {0}' -f $whyNot) ([bool]$global:SI_UpdaterForce.NotRead))
        }
        Write-UpdLog ('forced update: {0} is installed (read back)' -f $ver)
        # g. the queue once more, ONE full run, the hold released, the runner started
        $rel = { & $save 'done' ''; $state.Hold = $false; Write-UpdLog 'forced update: new pipeline runs are no longer held' }
        $fr = Start-SIUpdaterForceFullRun -Invoke $inv -Version $ver -StartFlow $startFlow -ReleaseHold $rel
        if (-not $fr.Ok) { return (& $finish ('{0} installed (from {1}), but {2}' -f $ver, $state.From, $fr.Line) $true 1) }
        # h. the report, once per raisedAt
        & $finish ('{0} installed (from {1}) -- updated + full run started: {2}' -f $ver, $state.From, $fr.Line) $true 0
    } catch {
        $m = $_.Exception.Message
        if ($state.Phase -notin $c.FinalPhases) { return (& $laterOrFinish ('NOT updated: the forced update stopped ({0})' -f $m) $false) }
        Write-UpdLog ('WARNING: forced update: {0}' -f $m); 1
    } finally {
        $global:SI_UpdaterForce = $null
        # never a hold that outlives this run (a way out that did not finish released it above; this is the last guard)
        if ($state.Hold -and $state.Phase -in $c.LiveHoldPhases) { try { & $save 'not-updated' 'the forced run ended without finishing' -Reported } catch { } }
    }
}
