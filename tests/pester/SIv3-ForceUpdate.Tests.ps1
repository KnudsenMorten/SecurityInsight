#Requires -Version 7.0
<#
    framework UPDATE-NOW -- A FORCED UPDATE (owner via Invardia 2026-11-29 "a forced update reaches EVERY install, private ones
    included"; Invardia 1.0.1472: force + forceReason at the TOP level of the environment signal answer) + #1520 (b) the fold.
    What these tests keep true:
      * the signal: force only from an ENVIRONMENT signal and only as the JSON boolean true; forceReason kept; the heartbeat
        starts NOTHING for a forced signal (the image check's);
      * the decision: no force / expired / done once per raisedAt / an off-switch (each of the three) / already current / gave up (a force reaches every install: no large-install rule since 3.1.96);
      * the 15-minute image check reads the force BEFORE its updates-off return, starts caj-si-updater in force-update mode
        once (claimed), reports a refusal once;
      * THE FORCED RUN, in order: hold -> queue clear -> WAIT for the running run (UPDATE-NOW v4: never cancelled, never an
        execution stopped) -> queue clear -> the update (only the signal's version, the fold on) -> read back -> queue clear
        -> ONE full run queued -> hold off -> the runner started -> the report; every way out releases the hold and reports
        "NOT updated: <why>" -- except "still running": reported once per raisedAt, the hold kept (phase waiting), tried
        again at the next 15-minute check until the version reads back; a withdrawn / expired force releases that hold;
      * the runner honours the hold (live = held, past = a warning, unreadable = nothing held) and the cancel's run record
        (Outcome warning, ErrorClass force-cancelled, Reports si-flow-1207 / force-cancelled) is only sent for a forced cancel;
      * the closed lists carry force-cancelled (ErrorClass, CauseClass, its generic code, the catalogue);
      * #1520 (b): a full run that follows folds the update's one-step data sync -- nothing queued;
      * REAL SQL (the runner's SQL Server): the claim once per raisedAt, the queue clear's statements, the hold read back from
        the row, the full run queued once with the update's own step cancelled.
    Offline (seams / fakes) apart from the REAL-SQL block. PS 7.
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:LocalSql = $false
    try { $script:LocalSql = [bool]$env:SI_TEST_LOCALSQL -and $null -ne ('System.Data.SqlClient.SqlConnection' -as [type]) } catch { $script:LocalSql = $false }
}

BeforeAll {
    $env:SI_Setup_NewInstallNames = 'false'
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine\_shared\SI-TelemetrySend.ps1')
    . (Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1') -DefineOnly
    . (Join-Path $script:SIRoot 'setup\_shared\SI-SummaryGroupsRebuild.ps1')
    # the heartbeat's signal reader (the updater loads it only inside its own check; the tests use it directly)
    . (Join-Path $script:SIRoot 'engine\_shared\SI-UpdateNowSignal.ps1')
    $script:Now = [datetime]::SpecifyKind([datetime]'2026-11-30T05:10:00', 'Utc')
    $script:Raised = '2026-11-30T05:00:00Z'

    function script:Sig([bool]$Force = $true, [string]$Scope = 'environment', [string]$Version = '3.1.60', [string]$RaisedAt = $script:Raised, [string]$Reason = 'owner: fix now') {
        ConvertFrom-SIUpdateNowSignal -Body (([ordered]@{ updateNow = $true; version = $Version; raisedAt = $RaisedAt; by = 'owner'; scope = $Scope; force = $Force; forceReason = $Reason }) | ConvertTo-Json -Compress)
    }
    # the Pro database: the UpdateForce row, the settings, the environment record; every statement the forced path sends logged
    function script:New-ForceStore([string]$Row = '', [hashtable]$Settings = @{}, [string]$EnvRow = '{"handle":"cust-prod","name":"Customer Prod"}') {
        $s = [pscustomobject]@{ Row = $Row; Settings = $Settings; EnvRow = $EnvRow; Log = (New-Object System.Collections.Generic.List[string]); Claims = 0 }
        $inv = {
            param($sql, $p, $mode)
            if ($sql -match 'SELECT @ok AS Claimed') { $s.Claims++; $s.Row = [string]$p.Value; $s.Log.Add('claim'); return , @(@{ Claimed = 1 }) }
            if ($sql -match 'SELECT @n AS Updated') { $s.Row = [string]$p.Value; $s.Log.Add('phase:' + ([string]$p.Value | ConvertFrom-Json).phase); return , @(@{ Updated = 1 }) }
            if ($sql -match "SELECT Value FROM cfg\.InstallState WHERE Name = N'UpdateForce'") { if ($s.Row) { return , @(@{ Value = $s.Row }) }; return , @() }
            if ($sql -match 'SELECT @q AS Queued') { $s.Log.Add('clear'); return , @(@{ Queued = 2; Requests = 1 }) }
            if ($sql -match 'INSERT cfg\.PipelineQueue') { $s.Log.Add(('enqueue:{0}:{1}' -f $p.Scope, $p.RequestedBy)); return , @(@{ Id = 9; Outcome = 'Queued' }) }
            if ($sql -match 'FROM cfg\.Setting') { return , @(foreach ($k in $s.Settings.Keys) { @{ Name = $k; ValueJson = ($s.Settings[$k] | ConvertTo-Json -Compress); KeyVaultSecretName = '' } }) }
            if ($sql -match "Name = N'InvardiaEnvironment'") { return , @(@{ Value = $s.EnvRow }) }
            , @()
        }.GetNewClosure()
        $s | Add-Member -NotePropertyName Invoke -NotePropertyValue $inv
        $s
    }
    function script:Invoke-Force($Store, [hashtable]$Seams = @{}, $Switches = $null, [string[]]$Blocked = @(), [string]$Reason = 'owner: fix now', [string]$Version = '3.1.60', [string]$From = '3.1.59', [hashtable]$EnvExtra = @{}) {
        $log = $Store.Log
        $env = @{ SI_UPDATER_FORCE_RAISEDAT = $script:Raised; SI_UPDATER_FORCE_VERSION = $Version; SI_UPDATER_FORCE_REASON = $Reason; SI_UPDATER_RING = '1'; CONTAINER_APP_JOB_EXECUTION_NAME = 'caj-si-updater-f1' }
        foreach ($k in $EnvExtra.Keys) { $env[$k] = $EnvExtra[$k] }
        $installed = @{ V = $From }
        # a fake clock: the wait for the running run sleeps on it (never a real sleep)
        $clock = @{ T = $script:Now }
        $base = @{
            InstallKey = { 'inv-TESTKEY0123456789abcdefghij' }
            InstallRing = { '1' }   # DATA-SI3-B011: the recorded ring (the job's SI_UPDATER_RING is never read)
            Deployed   = { $installed.V }.GetNewClosure()
            # v4: the run gate's read-only peek -- no run going by default
            RunPeek    = { $log.Add('peek'); [pscustomobject]@{ Verdict = 'Go'; Reason = 'no pipeline run is going'; RunId = '' } }.GetNewClosure()
            Sleep      = { param($s) $clock.T = $clock.T.AddSeconds($s) }.GetNewClosure()
            WaitMinutes = { 60 }
            Update     = { $log.Add(('update:{0}:{1}' -f $(if ($global:SI_UpdateFullRunFollows) { '1' } else { '' }), $global:SI_UpdaterForce.Version)); $installed.V = $Version; 0 }.GetNewClosure()
            StartFlow  = { $log.Add('startflow'); 'caj-si-flow-full1' }.GetNewClosure()
            Report     = { param($Line, $FromV, $To) $log.Add('report:' + $Line) }.GetNewClosure()
        }
        foreach ($k in $Seams.Keys) { $base[$k] = $Seams[$k] }
        $rc = Invoke-SIUpdaterForceRun -Env $env -Store $Store -SubscriptionId 'sub-1' -ResourceGroup 'rg-si-cust' -AcrName 'acr' -Blocked $Blocked -Switches $Switches -Seams $base -Now { $clock.T }.GetNewClosure()
        [pscustomobject]@{ Rc = @($rc)[-1]; Log = @($log); Row = $(if ($Store.Row) { $Store.Row | ConvertFrom-Json } else { $null }); Installed = $installed.V; Clock = $clock.T }
    }
    # v4: a peek that answers "run run-8 is going" -- $Until calls, then no run (0 = always going)
    function script:New-RunningPeek($Log, [int]$Until = 0) {
        $n = @{ C = 0 }
        { $Log.Add('peek'); $n.C++
          if ($Until -gt 0 -and $n.C -gt $Until) { return [pscustomobject]@{ Verdict = 'Go'; Reason = 'no pipeline run is going'; RunId = '' } }
          [pscustomobject]@{ Verdict = 'Wait'; RunId = 'run-8'; Reason = 'update waits: run run-8 is running since 2026-11-30 01:00Z, step caj-si-identity -- the update is installed when it has ended, before the next run starts' } }.GetNewClosure()
    }
    function script:Pos([string[]]$Log, [string]$Like, [int]$From = 0) { for ($i = $From; $i -lt $Log.Count; $i++) { if ($Log[$i] -like $Like) { return $i } }; -1 }
}

Describe 'the signal: force only from an environment signal, as the JSON boolean true' -Tag 'database' {
    It 'force + forceReason at the top level of an environment signal' {
        $s = Sig
        $s.Force | Should -BeTrue
        $s.ForceReason | Should -Be 'owner: fix now'
        $s.Version | Should -Be '3.1.60'; $s.RaisedAt | Should -Be $script:Raised
    }
    It 'NEGATIVE: a ring signal, a text "true", force false, updateNow false, no force -- never a force' {
        (Sig -Scope 'ring').Force | Should -BeFalse
        (Sig -Force $false).Force | Should -BeFalse
        (ConvertFrom-SIUpdateNowSignal -Body '{"updateNow":true,"version":"3.1.60","raisedAt":"2026-11-30T05:00:00Z","scope":"environment","force":"true"}').Force | Should -BeFalse
        (ConvertFrom-SIUpdateNowSignal -Body '{"updateNow":false,"version":"3.1.60","raisedAt":"2026-11-30T05:00:00Z","scope":"environment","force":true}').Force | Should -BeFalse
        $n = ConvertFrom-SIUpdateNowSignal -Body '{"updateNow":true,"version":"3.1.60","raisedAt":"2026-11-30T05:00:00Z","scope":"environment"}'
        $n.Force | Should -BeFalse; $n.ForceReason | Should -Be ''
    }
    It 'the heartbeat starts nothing for a forced signal: proven in SIv3-UpdateNowSignal (its own store and ARM fakes)' {
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-UpdateNowSignal.ps1')) | Should -Match ([regex]::Escape('if ($sig.PSObject.Properties[''Force''] -and $sig.Force) { return (& $out ''forced'''))
    }
}

Describe 'who a force is for (pure)' {
    It 'the off-switches: updates-enabled off, update-now off, the updater blocking code updates -- each named; none = $null' {
        (Get-SIForceOffSwitch -UpdatesSwitch ([pscustomobject]@{ On = $false })).Line | Should -Be 'NOT updated: updates are switched off at this install (SI_InvardiaUpdate_Enabled = off)'
        (Get-SIForceOffSwitch -UpdateNowValue $false).Setting | Should -Be 'SI_UpdateNow_Enabled = off'
        (Get-SIForceOffSwitch -UpdateNowValue 'off').Setting | Should -Be 'SI_UpdateNow_Enabled = off'
        (Get-SIForceOffSwitch -Blocked @('engine-image')).Setting | Should -Be 'SI_UPDATER_BLOCK = engine-image'
        Get-SIForceOffSwitch -UpdatesSwitch ([pscustomobject]@{ On = $true }) -UpdateNowValue '0,1' -Blocked @('templates') | Should -BeNullOrEmpty
    }
    It 'the decision: none, expired, start, done once per raisedAt, off, already current, gave up' {
        (Get-SIForceDecision -Signal (Sig -Force $false) -Installed '3.1.59' -NowUtc $script:Now).Action | Should -Be 'none'
        (Get-SIForceDecision -Signal (Sig -RaisedAt '2026-11-28T05:00:00Z') -Installed '3.1.59' -NowUtc $script:Now).Action | Should -Be 'expired'
        $start = Get-SIForceDecision -Signal (Sig) -Installed '3.1.59' -NowUtc $script:Now
        $start.Action | Should -Be 'start'; $start.Version | Should -Be '3.1.60'; $start.Reason | Should -Be 'owner: fix now'
        $done = New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase 'done' | ConvertFrom-Json
        (Get-SIForceDecision -Signal (Sig) -Installed '3.1.59' -State $done -NowUtc $script:Now).Action | Should -Be 'done'
        $rep = New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase 'started' -ReportedUtc $script:Now | ConvertFrom-Json
        (Get-SIForceDecision -Signal (Sig) -Installed '3.1.59' -State $rep -NowUtc $script:Now).Action | Should -Be 'done'
        $off = Get-SIForceDecision -Signal (Sig) -Installed '3.1.59' -OffSwitch (Get-SIForceOffSwitch -UpdatesSwitch ([pscustomobject]@{ On = $false })) -NowUtc $script:Now
        $off.Action | Should -Be 'report'; $off.Line | Should -Match '^NOT updated: updates are switched off at this install \(SI_InvardiaUpdate_Enabled = off\)$'
        $cur = Get-SIForceDecision -Signal (Sig) -Installed '3.1.60' -NowUtc $script:Now
        $cur.Action | Should -Be 'report'; $cur.Line | Should -Match 'already runs 3\.1\.60'
        $tried = New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase 'started' -Attempts 3 | ConvertFrom-Json
        (Get-SIForceDecision -Signal (Sig) -Installed '3.1.59' -State $tried -NowUtc $script:Now).Action | Should -Be 'gave-up'
        (Get-SIForceDecision -Signal (Sig) -Installed '3.1.59' -UpdaterRunning 'caj-si-updater-x' -NowUtc $script:Now).Action | Should -Be 'wait'
        # v4: a force that WAITS for a running run (its "still running" already reported) is tried again -- never done, never given up
        $waiting = New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase 'waiting' -Attempts 0 -WaitReportedUtc $script:Now.AddHours(-3) -HoldUntilUtc $script:Now.AddMinutes(30) | ConvertFrom-Json
        (Get-SIForceDecision -Signal (Sig) -Installed '3.1.59' -State $waiting -NowUtc $script:Now).Action | Should -Be 'start'
    }
    It 'the hold: live while holding / installing and ahead; past its time = nothing held and a warning; a final phase = nothing' {
        $h = Get-SIForceHoldState -State (New-SIForceStateValue -Version '3.1.60' -Phase 'holding' -HoldUntilUtc $script:Now.AddHours(1) | ConvertFrom-Json) -NowUtc $script:Now
        $h.Held | Should -BeTrue; $h.Text | Should -Match '^a forced update to 3\.1\.60 waits for the running run to end: no new pipeline run starts .*the running run goes on'
        $hi = Get-SIForceHoldState -State (New-SIForceStateValue -Version '3.1.60' -Phase 'installing' -HoldUntilUtc $script:Now.AddMinutes(5) | ConvertFrom-Json) -NowUtc $script:Now
        $hi.Held | Should -BeTrue; $hi.Text | Should -Match '^a forced update to 3\.1\.60 is being installed: no new pipeline run starts'
        # v4: a force that waits between two checks holds new runs; a try again keeps it (started WITH a hold time); a first start holds nothing
        (Get-SIForceHoldState -State (New-SIForceStateValue -Version '3.1.60' -Phase 'waiting' -HoldUntilUtc $script:Now.AddMinutes(45) | ConvertFrom-Json) -NowUtc $script:Now).Held | Should -BeTrue
        (Get-SIForceHoldState -State (New-SIForceStateValue -Version '3.1.60' -Phase 'started' -HoldUntilUtc $script:Now.AddMinutes(45) | ConvertFrom-Json) -NowUtc $script:Now).Held | Should -BeTrue
        $fs = Get-SIForceHoldState -State (New-SIForceStateValue -Version '3.1.60' -Phase 'started' | ConvertFrom-Json) -NowUtc $script:Now
        $fs.Held | Should -BeFalse; $fs.Expired | Should -BeFalse -Because 'a first start says nothing'
        $x = Get-SIForceHoldState -State (New-SIForceStateValue -Version '3.1.60' -Phase 'holding' -HoldUntilUtc $script:Now.AddMinutes(-1) | ConvertFrom-Json) -NowUtc $script:Now
        $x.Held | Should -BeFalse; $x.Expired | Should -BeTrue; $x.Text | Should -Match '^WARNING:'
        (Get-SIForceHoldState -State (New-SIForceStateValue -Version '3.1.60' -Phase 'done' -HoldUntilUtc $script:Now.AddHours(1) | ConvertFrom-Json) -NowUtc $script:Now).Held | Should -BeFalse
        (Get-SIForceHoldState -State $null -NowUtc $script:Now).Held | Should -BeFalse
        # a row that cannot be read holds nothing
        (Read-SIForceUpdateHold -Invoke { throw 'the database does not answer' } -NowUtc $script:Now).Held | Should -BeFalse
    }
}

Describe 'the 15-minute image check reads the force' {
    It 'the ask: the signal route of this install''s ring with its install key in the uplink''s header; no key / no ring / not 2xx = no signal' {
        $seen = New-Object System.Collections.Generic.List[string]
        $http = { param($Uri, $AccessCode) $seen.Add("$Uri|$AccessCode"); [pscustomobject]@{ Status = 200; Body = '{"updateNow":true,"version":"3.1.60","raisedAt":"2026-11-30T05:00:00Z","scope":"environment","force":true,"forceReason":"all"}' } }.GetNewClosure()
        $r = Read-SIUpdaterForceSignal -InstallKey 'inv-TESTKEY0123456789abcdefghij' -Ring 1 -BaseUrl 'https://invardia.test' -Http $http
        $r.Signal.Force | Should -BeTrue; $r.Signal.ForceReason | Should -Be 'all'
        $seen[0] | Should -Be 'https://invardia.test/api/updates/securityinsight/signal?ring=1|inv-TESTKEY0123456789abcdefghij'
        (Read-SIUpdaterForceSignal -InstallKey '' -Ring 1 -Http $http).Signal | Should -BeNullOrEmpty
        (Read-SIUpdaterForceSignal -InstallKey 'inv-x' -Ring $null -Http $http).Why | Should -Match 'ring'
        (Read-SIUpdaterForceSignal -InstallKey 'inv-x' -Ring 1 -Http { param($u, $k) [pscustomobject]@{ Status = 404; Body = '' } }).Why | Should -Be 'HTTP 404'
    }
    It 'starts caj-si-updater ONCE in force-update mode (claimed), with the signal''s raisedAt, version and reason' {
        $st = New-ForceStore
        $started = New-Object System.Collections.Generic.List[object]
        $seams = @{ Signal = { Sig }; InstallKey = { 'inv-TESTKEY0123456789abcdefghij' }; Deployed = { '3.1.59' }; Start = { param($Ev) $started.Add($Ev); 'caj-si-updater-f1' }.GetNewClosure() }
        $r = Invoke-SIUpdaterForceCheck -Store $st -SubscriptionId 'sub-1' -ResourceGroup 'rg-si-cust' -Seams $seams -NowUtc $script:Now
        $r.Action | Should -Be 'started'; $r.Execution | Should -Be 'caj-si-updater-f1'
        $st.Claims | Should -Be 1
        $started.Count | Should -Be 1
        $started[0]['SI_UPDATER_MODE'] | Should -Be 'force-update'
        $started[0]['SI_UPDATER_FORCE_RAISEDAT'] | Should -Be $script:Raised
        $started[0]['SI_UPDATER_FORCE_VERSION'] | Should -Be '3.1.60'
        $started[0]['SI_UPDATER_FORCE_REASON'] | Should -Be 'owner: fix now'
        ($st.Row | ConvertFrom-Json).execution | Should -Be 'caj-si-updater-f1'
    }
    It 'the customer''s updates-off switch: nothing started, reported ONCE "NOT updated: updates are switched off ..." (a second check says nothing)' {
        $st = New-ForceStore
        $rep = New-Object System.Collections.Generic.List[string]
        $seams = @{ Signal = { Sig }; InstallKey = { 'inv-x' }; Deployed = { '3.1.59' }; Start = { throw 'must not start' }; Report = { param($l, $f, $t) $rep.Add($l) }.GetNewClosure() }
        $sw = @{ SI_InvardiaUpdate_Enabled = [pscustomobject]@{ On = $false; Text = 'off' } }
        $r = Invoke-SIUpdaterForceCheck -Store $st -SubscriptionId 's' -ResourceGroup 'rg' -Switches $sw -Seams $seams -NowUtc $script:Now
        $r.Action | Should -Be 'report'
        $rep.Count | Should -Be 1
        $rep[0] | Should -Be 'NOT updated: updates are switched off at this install (SI_InvardiaUpdate_Enabled = off)'
        ($st.Row | ConvertFrom-Json).phase | Should -Be 'not-updated'
        (Invoke-SIUpdaterForceCheck -Store $st -SubscriptionId 's' -ResourceGroup 'rg' -Switches $sw -Seams $seams -NowUtc $script:Now).Action | Should -Be 'done'
        $rep.Count | Should -Be 1
    }
    It '3.1.96: the 15-minute check reads the install key ITSELF (the update client is not loaded yet) and acts on a force' {
        # the image check runs before the update client (and its New-SIInvardiaUpdateSeams) is loaded: that function is taken away here
        $saved = ${function:New-SIInvardiaUpdateSeams}; if ($saved) { Remove-Item -Path 'function:New-SIInvardiaUpdateSeams' }
        $script:SIFTKeyReads = New-Object System.Collections.Generic.List[string]
        if (-not (Get-Command -Name Get-SIKeyVaultSecretValue -ErrorAction SilentlyContinue)) { function global:Get-SIKeyVaultSecretValue { param([string]$VaultName, [string]$Name) } }
        Mock Get-SIKeyVaultSecretValue { $script:SIFTKeyReads.Add("$VaultName|$Name"); if ($Name -eq 'SI-Invardia-InstallKey') { 'inv-TESTKEY0123456789abcdefghij' } }
        Mock Read-SIUpdaterForceSignal { if ("$InstallKey" -match '^inv-') { [pscustomobject]@{ Signal = (Sig); Why = '' } } else { [pscustomobject]@{ Signal = $null; Why = 'no install key' } } }
        try {
            Get-Command -Name New-SIInvardiaUpdateSeams -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
            $st = New-ForceStore; $script:SIFTStarted = New-Object System.Collections.Generic.List[object]
            $r = Invoke-SIUpdaterForceCheck -Env @{ SI_UPDATER_KEY_VAULT = 'kv-si-test'; SI_UPDATER_RING = '1' } -Store $st -SubscriptionId 's' -ResourceGroup 'rg' -NowUtc $script:Now `
                     -Seams @{ InstallRing = { '1' }; Deployed = { '3.1.59' }; Start = { param($Ev) $script:SIFTStarted.Add($Ev); 'caj-si-updater-f9' } }
            @($script:SIFTKeyReads) | Should -Contain 'kv-si-test|SI-Invardia-InstallKey'
            Should -Invoke Read-SIUpdaterForceSignal -Times 1 -ParameterFilter { $InstallKey -eq 'inv-TESTKEY0123456789abcdefghij' -and $Ring -eq 1 }
            $r.Action | Should -Be 'started' -Because 'a force is never missed because the key was not read'
            $script:SIFTStarted[0]['SI_UPDATER_MODE'] | Should -Be 'force-update'
        } finally {
            if ($saved) { Set-Item -Path 'function:global:New-SIInvardiaUpdateSeams' -Value $saved }
            Remove-Variable -Name SIFTKeyReads -Scope Script -ErrorAction SilentlyContinue
        }
    }
    It '3.1.96: a signal that could not be read is said in one warning line -- never a silent none' {
        $script:SIFTSaid = New-Object System.Collections.Generic.List[string]; $said = $script:SIFTSaid
        Mock Write-UpdLog { $script:SIFTSaid.Add([string]$m) }
        Mock Read-SIUpdaterForceSignal { [pscustomobject]@{ Signal = $null; Why = 'HTTP 503' } }
        $r = Invoke-SIUpdaterForceCheck -Env @{ SI_UPDATER_RING = '1' } -Store (New-ForceStore) -SubscriptionId 's' -ResourceGroup 'rg' -NowUtc $script:Now -Seams @{ InstallKey = { 'inv-x' }; InstallRing = { '1' } }
        $r.Action | Should -Be 'none'
        @($said | Where-Object { $_ -like 'WARNING: forced update: not checked -- *' }) | Should -Be @('WARNING: forced update: not checked -- HTTP 503')
        Mock Read-SIUpdaterForceSignal { [pscustomobject]@{ Signal = $null; Why = '' } }
        $said.Clear(); $null = Invoke-SIUpdaterForceCheck -Env @{ SI_UPDATER_RING = '1' } -Store (New-ForceStore) -SubscriptionId 's' -ResourceGroup 'rg' -NowUtc $script:Now -Seams @{ InstallKey = { 'inv-x' }; InstallRing = { '1' } }
        @($said | Where-Object { $_ -like 'WARNING: forced update*' }).Count | Should -Be 0 -Because 'no signal (and nothing failed) says nothing'
    }
    It '3.1.96: no install key BY DESIGN (Community, no licence) says nothing; a Pro install without its key warns' {
        # the route rule as it ships (only this function, from the update client's syntax tree: the file's load-time code does not run here)
        $ra = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterInvardia.ps1'), [ref]$null, [ref]$null)
        $rf = $ra.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Resolve-SIUpdaterUpdateRoute' }, $true)
        $rf | Should -Not -BeNullOrEmpty
        . ([scriptblock]::Create($rf.Extent.Text))
        $script:SIFTSaid = New-Object System.Collections.Generic.List[string]; $said = $script:SIFTSaid
        Mock Write-UpdLog { $script:SIFTSaid.Add([string]$m) }
        Mock Read-SIUpdaterForceSignal { [pscustomobject]@{ Signal = $null; Why = 'no install key' } }
        $run = { param($Seams, $Env = @{ SI_UPDATER_RING = '1' }) $Seams['InstallRing'] = { '1' }; $said.Clear(); $null = Invoke-SIUpdaterForceCheck -Env $Env -Store (New-ForceStore) -SubscriptionId 's' -ResourceGroup 'rg' -NowUtc $script:Now -Seams $Seams; @($said | Where-Object { $_ -like 'WARNING: forced update: not checked*' }).Count }
        (& $run @{ InstallKey = { '' }; HasLicence = { $false }; Edition = { 'community' } }) | Should -Be 0 -Because 'the Community edition has no key by design'
        (& $run @{ InstallKey = { '' }; HasLicence = { $false }; Edition = { '' } } @{ SI_UPDATER_RING = '1'; SI_UPDATER_SOURCE = 'community' }) | Should -Be 1 -Because 'DATA-SI3-030: the job''s SI_UPDATER_SOURCE decides nothing -- only the recorded edition'
        (& $run @{ InstallKey = { '' }; HasLicence = { $true }; Edition = { 'community' } }) | Should -Be 1 -Because 'a licence is installed: its key must be there'
        (& $run @{ InstallKey = { '' }; HasLicence = { $false }; Edition = { 'pro' } }) | Should -Be 1 -Because 'a Pro install without its key warns'
        (& $run @{ InstallKey = { '' }; HasLicence = { $false }; Edition = { '' } }) | Should -Be 1 -Because 'an edition that is not known is not Community'
        (& $run @{ InstallKey = { '' }; HasLicence = { throw 'HTTP 503' }; Edition = { 'community' } }) | Should -Be 1 -Because '3.1.122: a licence that could not be read is not "no licence"'
        @($said | Where-Object { $_ -like '*no install key; the licence could not be read either (HTTP 503) -- not known' }).Count | Should -Be 1
    }
    It '3.1.122: the check''s licence rule for the stored key -- recorded Community without a yes and without a licence that counts does not use it; Pro always does' {
        # (the update client is not loaded here: its two answers, as functions of this test)
        function Get-SIUpdaterInstalledLicence { param($Edition, $SaidYes, $Seams, $NowUtc) [pscustomobject]@{ Installed = $false; Refused = $false; UseKey = $script:SIFTUseKey } }
        function Test-SIUpdaterInvardiaConnected { param($Route) $false }
        $ask = { param($Ed, $Use) $script:SIFTUseKey = $Use
                 (Get-SIUpdaterForceLicence -Env @{} -Store $null -SubscriptionId 's' -ResourceGroup 'rg' -CommunityOnly -Seams @{ Edition = { $Ed }.GetNewClosure(); Licence = @{ x = 1 } }).UseKey }
        (& $ask 'community' $false) | Should -BeFalse
        (& $ask 'community' $true) | Should -BeTrue -Because 'its yes, or a licence that counts here'
        (& $ask 'pro' $false) | Should -BeTrue -Because 'an installation recorded as Pro stays as it is'
        # 3.1.123: the edition row could not be read -- not known, so no key; read and empty -- as before
        $x = Get-SIUpdaterForceLicence -Env @{} -Store $null -SubscriptionId 's' -ResourceGroup 'rg' -CommunityOnly -Seams @{ Edition = { '' }; EditionRow = { throw 'HTTP 503' } }
        $x.UseKey | Should -BeFalse; $x.NotKnown | Should -BeTrue; $x.Why | Should -Match 'edition could not be read: HTTP 503'
        (Get-SIUpdaterForceLicence -Env @{} -Store $null -SubscriptionId 's' -ResourceGroup 'rg' -CommunityOnly -Seams @{ Edition = { '' }; EditionRow = { '' } }).UseKey | Should -BeTrue
        # ... and the forced RUN applies it to the key it reports with, after both ways of reading that key
        $f = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterForce.ps1'))
        $run = $f.Substring($f.IndexOf('function Invoke-SIUpdaterForceRun'))
        $rule = $run.IndexOf('if (-not $rl.UseKey) { $state.Key = '''' }')
        $rule | Should -BeGreaterThan $run.IndexOf('$ks = New-SIInvardiaUpdateSeams')
        $run.Substring(0, $rule) | Should -Match 'Get-SIUpdaterForceLicence .*-CommunityOnly'
    }
    It '3.1.96: at an install the check finds the route rule -- the update client is dot-sourced in the scope that runs the image check, before it' {
        $P = [System.Management.Automation.Language.Parser]
        $scopeOf = { param($n) $p = $n.Parent; while ($p -and $p -isnot [System.Management.Automation.Language.ScriptBlockAst]) { $p = $p.Parent }; $p }
        $fnOf = { param($n) $p = $n.Parent; while ($p -and $p -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $p = $p.Parent }; if ($p) { $p.Name } else { '' } }
        $sa = $P::ParseFile((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'), [ref]$null, [ref]$null)
        # the one place the update client is loaded: $hook = ... 'SI-UpdaterInvardia.ps1', then ". $hook"
        $sets = @($sa.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$hook' }, $true))
        $sets.Count | Should -Be 1; $sets[0].Right.Extent.Text | Should -Match "_shared/SI-UpdaterInvardia\.ps1'"
        $dots = @($sa.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.InvocationOperator -eq 'Dot' -and $n.CommandElements[0].Extent.Text -eq '$hook' }, $true))
        $dots.Count | Should -Be 1
        $calls = @($sa.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Invoke-SIUpdaterImageCheckRun' }, $true))
        $calls.Count | Should -Be 1
        $dotScope = & $scopeOf $dots[0]; $callScope = & $scopeOf $calls[0]
        (& $scopeOf $sets[0]) | Should -Be $dotScope -Because 'the path and the load are in one scope'
        $sets[0].Extent.StartOffset | Should -BeLessThan $dots[0].Extent.StartOffset
        (& $fnOf $dots[0]) | Should -Be 'Invoke-SIUpdaterCore'; (& $fnOf $calls[0]) | Should -Be 'Invoke-SIUpdaterCore'
        $up = $callScope; $found = $false; while ($up) { if ($up -eq $dotScope) { $found = $true; break }; $up = & $scopeOf $up }
        $found | Should -BeTrue -Because 'the image check runs in the scope the update client was loaded into (or one below it)'
        $dots[0].Extent.StartOffset | Should -BeLessThan $calls[0].Extent.StartOffset -Because 'the update client is loaded before the image check'
        # nothing between the load and its scope makes it conditional
        $up = $dots[0].Parent; while ($up -and $up -ne $dotScope) { $up | Should -Not -BeOfType ([System.Management.Automation.Language.IfStatementAst]); $up | Should -Not -BeOfType ([System.Management.Automation.Language.LoopStatementAst]); $up | Should -Not -BeOfType ([System.Management.Automation.Language.SwitchStatementAst]); $up = $up.Parent }
        # the route rule is in that client, and the force check is reached from the image check run
        $ra = $P::ParseFile((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterInvardia.ps1'), [ref]$null, [ref]$null)
        @($ra.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Resolve-SIUpdaterUpdateRoute' -and -not ($n.Parent -and (& $fnOf $n)) }, $true)).Count | Should -Be 1
        $ia = $P::ParseFile((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterImageCheck.ps1'), [ref]$null, [ref]$null)
        $fc = @($ia.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Invoke-SIUpdaterForceCheck' }, $true))
        $fc.Count | Should -BeGreaterThan 0
        foreach ($c in $fc) { (& $fnOf $c) | Should -Be 'Invoke-SIUpdaterImageCheckRun' }
    }
    It '3.1.96: the large-install switch is gone -- a force reaches every install' {
        (Get-Command -Name Get-SIForceDecision).Parameters.Keys | Should -Not -Contain 'NamedOnly'
        Get-Command -Name Test-SIForceNamesInstall -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        (Get-SIForceUpdateContract).Contains('NamedOnlySetting') | Should -BeFalse
        foreach ($p in 'container\updater\_shared\SI-UpdaterForce.ps1', 'engine\_shared\SI-ForceUpdate.ps1', 'config\SecurityInsight.custom.sample.reference.ps1') { [IO.File]::ReadAllText((Join-Path $script:SIRoot $p)) | Should -Not -Match 'SI_Update_ForceNamedOnly' -Because $p }
        $cat = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'config\settings.catalog.locked.json')) | ConvertFrom-Json
        @($cat.settings | Where-Object { $_.name -eq 'SI_Update_ForceNamedOnly' }).Count | Should -Be 0
        @($cat.retired) | Should -Contain 'SI_Update_ForceNamedOnly'
        # a large install that still has the switch set is forced like any other
        $st = New-ForceStore -Settings @{ SI_Update_ForceNamedOnly = $true } -EnvRow '{"handle":"big-at-prod"}'
        (Invoke-SIUpdaterForceCheck -Store $st -SubscriptionId 's' -ResourceGroup 'rg' -NowUtc $script:Now -Seams @{ Signal = { Sig -Reason 'owner: the others' }; InstallKey = { 'inv-x' }; Deployed = { '3.1.59' }; Start = { 'caj-si-updater-f3' } }).Action | Should -Be 'started'
    }
    It 'no force: nothing, nothing said; the image check reads the force BEFORE its updates-off return and ends when it started one' {
        $st = New-ForceStore
        (Invoke-SIUpdaterForceCheck -Store $st -SubscriptionId 's' -ResourceGroup 'rg' -Seams @{ Signal = { Sig -Force $false } } -NowUtc $script:Now).Action | Should -Be 'none'
        $st.Log.Count | Should -Be 0
        $ic = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterImageCheck.ps1'))
        $ic.IndexOf('Invoke-SIUpdaterForceCheck -Env') | Should -BeGreaterThan 0
        $ic.IndexOf('Invoke-SIUpdaterForceCheck -Env') | Should -BeLessThan $ic.IndexOf("updates from Invardia are off on this install -- nothing checked")
        $reached = @{ Invardia = $false }
        $rc = Invoke-SIUpdaterImageCheckRun -Env @{} -Store $null -SubscriptionId 's' -ResourceGroup 'rg' -AcrName 'acr' -NowUtc $script:Now `
                  -Seams @{ UpdaterCron = { '' }; UpdaterExecutions = { @() }; OwnExecutions = { @() }; Force = { param($sw) [pscustomobject]@{ Action = 'started' } }; Deployed = { $reached.Invardia = $true; '3.1.59' }.GetNewClosure() }
        @($rc)[-1] | Should -Be 0
        $reached.Invardia | Should -BeFalse -Because 'a check that started the forced updater changes nothing else'
    }
}

Describe 'THE FORCED RUN: hold, clear, wait for the running run (never cancel it), clear, update, read back, clear, ONE full run, release, report' {
    It 'in this order; the running run is waited for (the run gate''s peek), never cancelled; the fold is on; ONE full run; the hold off BEFORE the runner starts' {
        $st = New-ForceStore
        $r = Invoke-Force -Store $st
        $r.Rc | Should -Be 0
        $l = $r.Log
        # each step found AFTER the one before it (the queue is cleared three times)
        $o = New-Object System.Collections.Generic.List[int]; $at = 0
        foreach ($want in 'phase:holding', 'clear', 'peek', 'clear', 'phase:installing', 'update:1:3.1.60', 'clear', 'enqueue:pipeline:SecurityInsight update (forced)', 'phase:done', 'startflow', 'report:*') { $x = Pos $l $want $at; $o.Add($x); if ($x -ge 0) { $at = $x + 1 } }
        $o | Should -Not -Contain -1 -Because ($l -join ' | ')
        for ($i = 1; $i -lt $o.Count; $i++) { $o[$i] | Should -BeGreaterThan $o[$i - 1] -Because ($l -join ' | ') }
        @($l | Where-Object { $_ -like 'enqueue:*' }).Count | Should -Be 1
        @($l | Where-Object { $_ -like 'startflow' }).Count | Should -Be 1
        @($l | Where-Object { $_ -like 'report:*' })[0] | Should -Match '^report:3\.1\.60 installed \(from 3\.1\.59\) -- updated \+ full run started: one full pipeline run is queued \(queued\) and the pipeline runner started \(caj-si-flow-full1\)$'
        $r.Row.phase | Should -Be 'done'; [string]$r.Row.reportedUtc | Should -Not -BeNullOrEmpty
        $global:SI_UpdateFullRunFollows | Should -BeFalse -Because 'the fold is for this update only'
        $global:SI_UpdaterForce | Should -BeNullOrEmpty
    }
    It 'NEVER past the customer''s off-switch: nothing held, nothing cancelled, nothing installed -- "NOT updated: ... (<setting>)"' {
        foreach ($case in @(
            @{ Sw = @{ SI_InvardiaUpdate_Enabled = [pscustomobject]@{ On = $false } }; B = @(); S = @{}; Want = 'SI_InvardiaUpdate_Enabled = off' }
            @{ Sw = $null; B = @('engine-image'); S = @{}; Want = 'SI_UPDATER_BLOCK = engine-image' }
            @{ Sw = $null; B = @(); S = @{ SI_UpdateNow_Enabled = 'off' }; Want = 'SI_UpdateNow_Enabled = off' })) {
            $st = New-ForceStore -Settings $case.S
            $r = Invoke-Force -Store $st -Switches $case.Sw -Blocked $case.B
            $r.Rc | Should -Be 0
            $r.Log | Should -Not -Contain 'phase:holding'
            @($r.Log | Where-Object { $_ -like 'stop:*' -or $_ -like 'update:*' -or $_ -eq 'startflow' }).Count | Should -Be 0
            @($r.Log | Where-Object { $_ -like 'report:*' })[0] | Should -Be ('report:NOT updated: updates are switched off at this install ({0})' -f $case.Want)
            $r.Row.phase | Should -Be 'not-updated'
        }
    }
    It 'v4: a forced update with a RUNNING run never cancels it -- waits within the budget, reports "NOT updated: ... still running" ONCE, keeps the hold (waiting), installs nothing' {
        $st = New-ForceStore
        $r = Invoke-Force -Store $st -Seams @{ RunPeek = (New-RunningPeek $st.Log) }
        $r.Rc | Should -Be 0 -Because 'still running is no failure: the next check tries again'
        @($r.Log | Where-Object { $_ -like 'update:*' -or $_ -like 'enqueue:*' -or $_ -eq 'startflow' }).Count | Should -Be 0 -Because ($r.Log -join ' | ')
        # held, the not-started queue emptied, then the wait -- over the whole budget (60 min, a read every 30 s)
        (Pos $r.Log 'phase:holding') | Should -BeLessThan (Pos $r.Log 'clear')
        (Pos $r.Log 'clear') | Should -BeLessThan (Pos $r.Log 'peek')
        @($r.Log | Where-Object { $_ -eq 'peek' }).Count | Should -Be 121
        ($r.Clock - $script:Now).TotalMinutes | Should -Be 60
        $rep = @($r.Log | Where-Object { $_ -like 'report:*' })
        $rep.Count | Should -Be 1
        $rep[0] | Should -Match '^report:NOT updated: pipeline run run-8 still running \(run run-8 is running since 2026-11-30 01:00Z, step caj-si-identity\) -- waited 60 min within the update''s wait budget; nothing was cancelled, new pipeline runs stay held, and the forced update to 3\.1\.60 is tried again at the next 15-minute check$'
        $r.Row.phase | Should -Be 'waiting'
        $r.Row.attempts | Should -Be 0 -Because 'a try that found the run going never counts toward the 3 starts'
        [string]$r.Row.waitReportedUtc | Should -Not -BeNullOrEmpty
        [string]$r.Row.reportedUtc | Should -BeNullOrEmpty -Because 'the force is not finished'
        $h = Get-SIForceHoldState -State $r.Row -NowUtc $r.Clock
        $h.Held | Should -BeTrue -Because 'new runs stay held between two checks'
        ([datetime]$r.Row.holdUntilUtc).ToUniversalTime() | Should -Be $r.Clock.AddMinutes(45)
        $global:SI_UpdaterForce | Should -BeNullOrEmpty
    }
    It 'v4: the next 15-minute check tries again (claims the waiting force, starts the forced updater, keeps the hold) -- a try that still finds it running reports nothing new' {
        $st = New-ForceStore
        $r1 = Invoke-Force -Store $st -Seams @{ RunPeek = (New-RunningPeek $st.Log) }
        $r1.Row.phase | Should -Be 'waiting'
        $started = New-Object System.Collections.Generic.List[object]
        $c = Invoke-SIUpdaterForceCheck -Store $st -SubscriptionId 'sub-1' -ResourceGroup 'rg-si-cust' -NowUtc $script:Now.AddMinutes(75) `
                 -Seams @{ Signal = { Sig }; InstallKey = { 'inv-x' }; InstallRing = { '1' }; Deployed = { '3.1.59' }; UpdaterExecutions = { @() }; Start = { param($Ev) $started.Add($Ev); 'caj-si-updater-f2' }.GetNewClosure() }
        $c.Action | Should -Be 'started'
        $started.Count | Should -Be 1; $started[0]['SI_UPDATER_MODE'] | Should -Be 'force-update'
        $row = $st.Row | ConvertFrom-Json
        $row.phase | Should -Be 'started'; $row.attempts | Should -Be 1
        (Get-SIForceHoldState -State $row -NowUtc $script:Now.AddMinutes(75)).Held | Should -BeTrue -Because 'the hold is kept while the forced updater starts'
        [string]$row.waitReportedUtc | Should -Be ([string]$r1.Row.waitReportedUtc)
        # the second try: still running -- nothing reported again, still waiting
        $before = @($st.Log | Where-Object { $_ -like 'report:*' }).Count
        $r2 = Invoke-Force -Store $st -Seams @{ RunPeek = (New-RunningPeek $st.Log) }
        $r2.Rc | Should -Be 0
        @($st.Log | Where-Object { $_ -like 'report:*' }).Count | Should -Be $before -Because '"still running" is reported once per raisedAt'
        $r2.Row.phase | Should -Be 'waiting'
        @($st.Log | Where-Object { $_ -like 'update:*' }).Count | Should -Be 0
    }
    It 'v4: it updates once the running run ends -- updated + ONE full run, the hold released' {
        $st = New-ForceStore
        $r = Invoke-Force -Store $st -Seams @{ RunPeek = (New-RunningPeek $st.Log -Until 4) }
        $r.Rc | Should -Be 0
        ($r.Clock - $script:Now).TotalMinutes | Should -Be 2 -Because 'four reads that found the run going, 30 s apart'
        (Pos $r.Log 'peek') | Should -BeLessThan (Pos $r.Log 'update:*')
        @($r.Log | Where-Object { $_ -like 'enqueue:*' }).Count | Should -Be 1
        @($r.Log | Where-Object { $_ -eq 'startflow' }).Count | Should -Be 1
        @($r.Log | Where-Object { $_ -like 'report:*' })[0] | Should -Match '^report:3\.1\.60 installed \(from 3\.1\.59\) -- updated \+ full run started'
        $r.Row.phase | Should -Be 'done'
        (Get-SIForceHoldState -State $r.Row -NowUtc $r.Clock).Held | Should -BeFalse
    }
    It 'v4: after a waiting try, the run ends -- the next try updates and reports the outcome (the "still running" report stays the only other one)' {
        $st = New-ForceStore
        $null = Invoke-Force -Store $st -Seams @{ RunPeek = (New-RunningPeek $st.Log) }
        $r = Invoke-Force -Store $st
        $r.Rc | Should -Be 0
        $rep = @($r.Log | Where-Object { $_ -like 'report:*' })
        $rep.Count | Should -Be 2
        $rep[0] | Should -Match 'still running'; $rep[1] | Should -Match '^report:3\.1\.60 installed'
        $r.Row.phase | Should -Be 'done'
    }
    It 'v4: the update client deferred for a run that started meanwhile = still running (waiting), never a failure' {
        $st = New-ForceStore
        $n = @{ C = 0 }
        $peek = { $st.Log.Add('peek'); $n.C++; if ($n.C -eq 1) { return [pscustomobject]@{ Verdict = 'Go'; Reason = ''; RunId = '' } }; [pscustomobject]@{ Verdict = 'Wait'; RunId = 'run-9'; Reason = 'update waits: run run-9 is running -- x' } }.GetNewClosure()
        $r = Invoke-Force -Store $st -Seams @{ RunPeek = $peek; Update = { $st.Log.Add('update:deferred'); 0 }.GetNewClosure() }
        $r.Rc | Should -Be 0
        $r.Row.phase | Should -Be 'waiting'
        @($r.Log | Where-Object { $_ -like 'report:*' })[0] | Should -Match '^report:NOT updated: pipeline run run-9 still running'
        @($r.Log | Where-Object { $_ -like 'enqueue:*' -or $_ -eq 'startflow' }).Count | Should -Be 0
    }
    It 'v4: a store that cannot be read counts as still running (never an update on a guess)' {
        $st = New-ForceStore
        $r = Invoke-Force -Store $st -Seams @{ RunPeek = { throw 'the database does not answer' }; WaitMinutes = { 1 } }
        $r.Rc | Should -Be 0
        @($r.Log | Where-Object { $_ -like 'update:*' }).Count | Should -Be 0
        $r.Row.phase | Should -Be 'waiting'
        @($r.Log | Where-Object { $_ -like 'report:*' })[0] | Should -Match 'still running \(whether a run is going could not be read \(the database does not answer\)\)'
    }
    It 'ONLY the signal''s version from the ring''s signed manifest: a manifest that serves another one installs nothing -- NOT updated with why, no run started (nothing was cancelled)' {
        $st = New-ForceStore
        $upd = { $global:SI_UpdaterForce.Refused = 'the ring''s signed manifest serves 3.1.61, not the 3.1.60 the force names -- nothing was installed'; 0 }
        $r = Invoke-Force -Store $st -Seams @{ Update = $upd }
        $r.Rc | Should -Be 1
        @($r.Log | Where-Object { $_ -like 'enqueue:*' -or $_ -eq 'startflow' }).Count | Should -Be 0 -Because 'v4: no run was cancelled, so there is none to replace'
        @($r.Log | Where-Object { $_ -like 'report:*' })[0] | Should -Match "^report:NOT updated: the ring's signed manifest serves 3\.1\.61, not the 3\.1\.60"
        $r.Row.phase | Should -Be 'not-updated'
        (Get-SIForceHoldState -State $r.Row).Held | Should -BeFalse
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterInvardia.ps1'))
        $u | Should -Match ([regex]::Escape('(Compare-SIInvardiaVersion "$($code.Version)" $fv) -ne 0'))
        $u.IndexOf('$global:SI_UpdaterForce.Refused = $fWhy') | Should -BeLessThan $u.IndexOf('$pkg = & $fetchCode $code $Work') -Because 'refused before anything is downloaded'
    }
    It 'the run ended and the update did not install: NOT updated, NO run started, the hold released' {
        $st = New-ForceStore
        $r = Invoke-Force -Store $st -Seams @{ Update = { 1 } }
        $r.Rc | Should -Be 1
        @($r.Log | Where-Object { $_ -like 'report:*' })[0] | Should -Match '^report:NOT updated: the update ended with exit code 1 and this install still runs 3\.1\.59'
        @($r.Log | Where-Object { $_ -like 'enqueue:*' -or $_ -eq 'startflow' }).Count | Should -Be 0
        $r.Row.phase | Should -Be 'not-updated'
    }
    It 'v4: the forced path stops nothing -- no cancel, no execution stop, no forced cancel mark, no leftover stop left in the code' {
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterForce.ps1'))
        $code = [System.Management.Automation.Language.Parser]::ParseInput($u, [ref]$null, [ref]$null)
        $cmds = @($code.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ })
        foreach ($no in 'Invoke-SIStopRunAndUpdate', 'Stop-SIUpdaterForceLeftovers', 'Invoke-SIPipelineCancelRun', 'Invoke-SIExecutionDeadStop') { $cmds | Should -Not -Contain $no -Because $no }
        $strings = @($code.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true) | ForEach-Object { $_.Value })
        @($strings | Where-Object { $_ -match '/stop\b' -or $_ -match 'SI_FLOW_CANCEL' }).Count | Should -Be 0
        Get-Command -Name Stop-SIUpdaterForceLeftovers -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        Get-Command -Name Test-SIUpdaterForcePipelineJob -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        (Get-SIForceUpdateContract).Contains('CancelGraceMinutes') | Should -BeFalse
        (Get-SIForceUpdateContract).Contains('LeftoverMinutes') | Should -BeFalse
    }
    It 'a throw anywhere after the hold: NOT updated, the hold released, the process variable of the fold gone' {
        $st = New-ForceStore
        $r = Invoke-Force -Store $st -Seams @{ Update = { throw 'the roll broke' } }
        $r.Rc | Should -Be 1
        $r.Row.phase | Should -Be 'not-updated'
        @($r.Log | Where-Object { $_ -like 'report:*' })[0] | Should -Match 'the roll broke'
        $global:SI_UpdateFullRunFollows | Should -BeFalse
    }
    It 'already current, or this raisedAt already finished: nothing is cancelled' {
        $st = New-ForceStore
        $r = Invoke-Force -Store $st -From '3.1.60'
        @($r.Log | Where-Object { $_ -like 'stop*' }).Count | Should -Be 0
        @($r.Log | Where-Object { $_ -like 'report:*' })[0] | Should -Match 'already runs 3\.1\.60'
        $st2 = New-ForceStore -Row (New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase 'done')
        $r2 = Invoke-Force -Store $st2
        $r2.Log.Count | Should -Be 0
    }
    It 'the updater dispatches force-update to the forced run, after the settings steps, before the normal update' {
        $s = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        $s | Should -Match "if \(\`$updMode -eq 'force-update'\) \{"
        $s.IndexOf("if (`$updMode -eq 'force-update')") | Should -BeGreaterThan $s.IndexOf("if (`$updMode -eq 'post-roll') { return (Invoke-SIUpdaterPostRollRun")
        $s.IndexOf("if (`$updMode -eq 'force-update')") | Should -BeLessThan $s.IndexOf('$rcInvardia = (Invoke-SIUpdaterFromInvardia')
        foreach ($f in 'SI-ForceUpdate.ps1', 'SI-StopRunAndUpdate.ps1', '_shared/SI-UpdaterForce.ps1') { $s | Should -Match ([regex]::Escape($f)) }
        # the heartbeat's signal file is NOT loaded into the updater's scope (other loaders' Get-Command guards would see it)
        $s | Should -Not -Match ([regex]::Escape("@('engine', '_shared', 'SI-UpdateNowSignal.ps1')"))
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterForce.ps1')) | Should -Match ([regex]::Escape("SignalFiles = @('/si/engine/_shared/SI-UpdateNowSignal.ps1'"))
        Compare-SIForceVersion -A '3.1.60' -B '3.1.59' | Should -Be 1; Compare-SIForceVersion -A '3.1.60' -B '3.1.60' | Should -Be 0; Compare-SIForceVersion -A '3.1.9' -B '3.1.10' | Should -Be -1; Compare-SIForceVersion -A 'x' -B '3.1.1' | Should -BeNullOrEmpty
        $d = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Dockerfile'))
        $d | Should -Match 'COPY engine/pro-settings/SI-Audit\.ps1 /si/engine/pro-settings/'
        $d | Should -Match 'COPY config/audit-actions\.locked\.json /si/config/'
    }
}

Describe 'the runner honours the hold, and the forced cancel''s run record' {
    It 'the runner reads the hold after the signed-request hold, never for the cancel, and holds NEW runs through the same -StartHold' {
        $f = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\flow\Invoke-SIJobFlowRun.ps1'))
        $f | Should -Match ([regex]::Escape("if (`$proStore -and -not `$housekeepingOnly -and -not `$Cancel) {"))
        $f | Should -Match ([regex]::Escape('$fh = Read-SIForceUpdateHold -Invoke $proStore.Invoke'))
        $f | Should -Match ([regex]::Escape('if ($fh.Held) { $forceHold = $true; if (-not $signedHold.Text) { $signedHold.Text = [string]$fh.Text }'))
        $f.IndexOf('$fh = Read-SIForceUpdateHold') | Should -BeLessThan $f.IndexOf('Invoke-SIJobTriggerRequests -Invoke') -Because 'the trigger and start requests wait too'
        $f.IndexOf('$fh = Read-SIForceUpdateHold') | Should -BeLessThan $f.IndexOf('$startHold = { [string]$signedHold.Text }')
    }
    It 'a hold in the queue loop: no new run starts (Invoke-SIPipelineDrain -StartHold answers the hold text)' {
        $p = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-Pipeline.ps1'))
        $p | Should -Match ([regex]::Escape('if ($StartHold) {'))
        $p.IndexOf('if ($StartHold) {') | Should -BeLessThan $p.IndexOf('$req = $Control.NextQueued()')
    }
    It 'the record of a forced cancel: Outcome warning, ErrorClass force-cancelled, FailedStep run, ONE Reports item si-flow-1207 / force-cancelled' {
        $cap = New-Object System.Collections.Generic.List[object]
        $tr = { param($Record, $Endpoint, $AccessCode, $TimeoutSec) $cap.Add($Record); [pscustomobject]@{ Status = 'ok' } }.GetNewClosure()
        $ctx = [pscustomobject]@{ Mode = 'identified'; Endpoint = 'https://uplink.test'; AccessCode = ('inv-TESTKEY-' + '0123456789'); Edition = 'pro'; LicenceState = 'valid'
                                  Version = '3.1.60'; Hosting = 'container'; RuntimeIdentity = 'mi-container'; InstallId = ''; TenantId = '11111111-2222-3333-4444-555555555555'; StateDirectory = $TestDrive; Ring = 1 }
        $global:SI_TelemetryHalted = $false; $global:SI_Telemetry_Enabled = $true
        # no closure: Send-SITelemetryRunEnd is a function of this script's scope (a closure would not find it)
        $script:FcCtx = $ctx; $script:FcTr = $tr
        $send = { param($Ctx2, $ExitReason, $Message) Send-SITelemetryRunEnd -RunContext $Ctx2 -ExitReason $ExitReason -ErrorMessage $Message -Context $script:FcCtx -Transport $script:FcTr -NoHeartbeat -OutboxInvoke { , @() } }
        $r = Send-SIForceCancelledRunRecord -FlowRunId 'run-8' -StartedUtc $script:Now.AddHours(-5) -Reason 'forced update to 3.1.60: owner' -Send $send
        $cap.Count | Should -Be 1 -Because ($r | ConvertTo-Json -Compress)
        $w = $cap[0]
        $w.Job | Should -Be 'si-flow'
        $w.Outcome | Should -Be 'warning'
        $w.ErrorClass | Should -Be 'force-cancelled'
        $w.FailedStep | Should -Be 'run'
        @($w.Reports).Count | Should -Be 1
        $w.Reports[0].Code | Should -Be 'si-flow-1207'
        $w.Reports[0].CauseClass | Should -Be 'force-cancelled'
    }
    It 'sent ONLY by a cancel marked forced (SI_FLOW_CANCEL_FORCED=1) that cancelled -- v4: the forced update never marks (never makes) a cancel; the mark stays for an operator''s stop' {
        $f = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\flow\Invoke-SIJobFlowRun.ps1'))
        $f | Should -Match ([regex]::Escape("if (`$cx.Outcome -eq 'Cancelled' -and `"`$env:SI_FLOW_CANCEL_FORCED`" -in @('1', 'true', 'yes')) {"))
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterForce.ps1'))
        $u | Should -Not -Match ([regex]::Escape("CancelEnv = @{ SI_FLOW_CANCEL_FORCED = '1' }"))
    }
    It 'the closed lists carry force-cancelled: ErrorClass, CauseClass, its generic code, the catalogue (both copies)' {
        @(Get-SIErrorClasses) | Should -Contain 'force-cancelled'
        $c = Get-SIUplinkCausesContract
        $c.CauseClasses | Should -Contain 'force-cancelled'
        $c.GenericCodes['force-cancelled'] | Should -Be 'si-flow-1207'
        $c.Severity['force-cancelled'] | Should -BeGreaterThan 0
        $cat = Get-Content -Raw (Join-Path $script:SIRoot 'data-model\errors.locked.json') | ConvertFrom-Json
        $e = @($cat | Where-Object code -eq 'si-flow-1207')[0]
        $e.causeClass | Should -Be 'force-cancelled'; $e.opensTicket | Should -BeFalse; $e.whoActs | Should -Be 'nobody'
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'pro-management\src\SI.Management.Core\ProData\DataModel\errors.locked.json')) | Should -BeExactly ([IO.File]::ReadAllText((Join-Path $script:SIRoot 'data-model\errors.locked.json')))
    }
}

Describe 'the product''s cancel carries the forced mark' {
    It '-CancelEnv adds SI_FLOW_CANCEL_FORCED to the cancel execution and never replaces the cancel''s own values' {
        $t = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\_shared\SI-StopRunAndUpdate.ps1'))
        $t | Should -Match ([regex]::Escape('foreach ($ck in @($CancelEnv.Keys)) { if (-not $envC.Contains([string]$ck)) { $envC[[string]$ck] = [string]$CancelEnv[$ck] } }'))
        $t.IndexOf('foreach ($ck in @($CancelEnv.Keys))') | Should -BeLessThan $t.IndexOf("(New-SIJobStartTemplate -Job `$flowJob -Env `$envC -What `$c.FlowJob)")
        # a copy without the audit writer (the updater image before 3.1.60) says "not written" instead of throwing
        $t | Should -Match ([regex]::Escape("if (-not (Get-Command -Name Write-SIAuditEvent -ErrorAction SilentlyContinue)) { return ('{0} not written (the audit writer is not in this copy)"))
    }
}

Describe '#1520 (b) the fold: a full run that follows the update writes the Summary views -- no separate data sync' {
    It 'the plan says folded and queues nothing; without a full run that follows, it queues as before' {
        $p = Get-SISummaryGroupsRebuildPlan -Stale 3 -FullRunFollows
        $p.Action | Should -Be 'folded'
        $p.Lines[0] | Should -Match 'the full pipeline run that starts right after this update writes them again; no separate data sync is queued'
        (Get-SISummaryGroupsRebuildPlan -Stale 3).Action | Should -Be 'queue'
        (Get-SISummaryGroupsRebuildPlan -Stale 0 -FullRunFollows).Action | Should -Be 'none'
    }
    It 'over the SQL seams: nothing inserted into the queue when a full run follows' {
        $calls = New-Object System.Collections.Generic.List[string]
        $data = { param($q, $p, $m) , @(@{ Stale = 2 }) }
        $pro = { param($q, $p, $m) $calls.Add($q); if ($q -match 'INSERT') { return , @(@{ Id = 1; Outcome = 'Queued' }) }; , @(@{ Kind = 'flow'; Scope = 'flow'; Target = ''; HasQueue = 1 }) }.GetNewClosure()
        $r = Invoke-SISummaryGroupsRebuild -DataSql $data -Sql $pro -Hash 'h' -FullRunFollows
        $r.Action | Should -Be 'folded'
        @($calls | Where-Object { $_ -match 'INSERT cfg\.PipelineQueue' }).Count | Should -Be 0
    }
    It 'the update script passes it from $global:SI_UpdateFullRunFollows (set only by the forced path, for its own update; DATA-SI3-B011: never the environment)' {
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Invoke-SIContainerUpdate.ps1'))
        $u | Should -Match ([regex]::Escape('-FullRunFollows:([bool]$global:SI_UpdateFullRunFollows)'))
        $u | Should -Not -Match 'SI_UPDATE_FULL_RUN_FOLLOWS'
        $f = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterForce.ps1'))
        $f | Should -Match ([regex]::Escape('$global:SI_UpdateFullRunFollows = $true'))
        $f | Should -Match ([regex]::Escape('} finally { $global:SI_UpdateFullRunFollows = $false }'))
    }
}

Describe 'the update tracking carries the forced outcome (no new wire key)' {
    It 'NOT updated: the run ends with a warning + done/completed whose message is the line; updated: done/completed with it' {
        $posted = New-Object System.Collections.Generic.List[object]
        Reset-SIUpdateTrack
        $tr = { param($u, $h, $b) $posted.Add(($b | ConvertFrom-Json)); if ($u -match '/runs$') { return [pscustomobject]@{ Status = 201; Body = '{"runId":"r1","token":"it-abcdefghijklmnopqrstuvwxyz","eventsUrl":"https://invardia.test/api/install/events"}' } }; [pscustomobject]@{ Status = 200; Body = '' } }.GetNewClosure()
        $null = Start-SIUpdateTrack -On $true -InstallKey 'inv-TESTKEY0123456789abcdefghij' -BaseUrl 'https://invardia.test' -Ring 1 -FromVersion '3.1.59' -ToVersion '3.1.60' -Transport $tr
        Set-SIUpdateTrackForceLine -Line 'NOT updated: updates are switched off at this install (SI_InvardiaUpdate_Enabled = off)'
        $null = Stop-SIUpdateTrack -ExitCode 0 -Failures @()
        $ev = @($posted | Where-Object { $_.PSObject.Properties['state'] })
        @($ev | Where-Object { $_.state -eq 'warning' })[0].message | Should -Be 'forced update: NOT updated: updates are switched off at this install (SI_InvardiaUpdate_Enabled = off)'
        @($ev | Where-Object { $_.step.id -eq 'done' -and $_.state -eq 'completed' }).Count | Should -Be 1
        foreach ($e in $ev) { @($e.PSObject.Properties.Name | Where-Object { $_ -notin 'seq', 'step', 'state', 'at', 'durationMs', 'message', 'errorClass' }) | Should -BeNullOrEmpty }
        $posted.Clear(); Reset-SIUpdateTrack
        $null = Start-SIUpdateTrack -On $true -InstallKey 'inv-TESTKEY0123456789abcdefghij' -BaseUrl 'https://invardia.test' -Ring 1 -FromVersion '3.1.59' -ToVersion '3.1.60' -Transport $tr
        Set-SIUpdateTrackForceLine -Line '3.1.60 installed (from 3.1.59) -- updated + full run started'
        $null = Stop-SIUpdateTrack -ExitCode 0 -Failures @()
        @($posted | Where-Object { $_.PSObject.Properties['step'] -and $_.step.id -eq 'done' })[0].message | Should -Be 'forced update: 3.1.60 installed (from 3.1.59) -- updated + full run started'
        Reset-SIUpdateTrack
    }
}

Describe 'on a real SQL Server: the claim, the queue clear, the hold, the full run' {
    BeforeAll {
        $script:Inv = {
            param([string]$Db, [string]$sql, $p, [string]$mode)
            $cn = New-Object System.Data.SqlClient.SqlConnection("Server=$($env:SI_TEST_LOCALSQL);Database=$Db;$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=True"); $cn.Open()
            try {
                $c = $cn.CreateCommand(); $c.CommandTimeout = 300; $c.CommandText = $sql
                if ($p) { foreach ($k in @($p.Keys)) { [void]$c.Parameters.AddWithValue('@' + $k, $(if ($null -eq $p[$k]) { [DBNull]::Value } else { $p[$k] })) } }
                if ($mode -eq 'nonquery') { return $c.ExecuteNonQuery() }
                if ($mode -eq 'scalar') { return $c.ExecuteScalar() }
                $r = $c.ExecuteReader(); $out = New-Object System.Collections.Generic.List[object]
                while ($r.Read()) { $h = [ordered]@{}; for ($i = 0; $i -lt $r.FieldCount; $i++) { $h[$r.GetName($i)] = $(if ($r.IsDBNull($i)) { $null } else { $r.GetValue($i) }) }; $out.Add([pscustomobject]$h) }
                # every row, unwrapped (a caller's @() then counts rows, never one array)
                $r.Close(); return $out.ToArray()
            } finally { $cn.Close() }
        }
        $script:Schema = {
            param([string]$Db)
            $pro = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'sql\si-pro-settings.sql'))
            $parts = @(
                [regex]::Match($pro, '(?s)CREATE TABLE cfg\.InstallState \(.*?\n\);').Value
                [regex]::Match($pro, "(?s)CREATE TABLE cfg\.PipelineQueue \(.*?\n\);").Value
                [regex]::Match($pro, 'CREATE UNIQUE INDEX UX_PipelineQueue_Waiting ON cfg\.PipelineQueue[^\r\n]*').Value
                [regex]::Match($pro, '(?s)CREATE TABLE cfg\.JobTriggerRequest \(.*?\n\);').Value
            )
            foreach ($x in $parts) { $x | Should -Not -BeNullOrEmpty }
            [void](& $script:Inv $Db "IF SCHEMA_ID(N'cfg') IS NULL EXEC (N'CREATE SCHEMA cfg');" @{} 'nonquery')
            foreach ($x in $parts) { [void](& $script:Inv $Db $x @{} 'nonquery') }
            foreach ($m in [regex]::Matches($pro, "IF COL_LENGTH\('cfg\.JobTriggerRequest', '(EnvJson|ExecutionName)'\) IS NULL\r?\nALTER TABLE[^\r\n]*")) { [void](& $script:Inv $Db $m.Value @{} 'nonquery') }
            # the wider action list (start-env) as the schema adds it
            $ck = [regex]::Match($pro, "(?s)IF COL_LENGTH\('cfg\.JobTriggerRequest', 'Action'\) IS NOT NULL AND EXISTS.*?NOCHECK CONSTRAINT CK_JobTriggerRequest_Action;").Value
            $ck2 = [regex]::Match($pro, "(?s)IF COL_LENGTH\('cfg\.JobTriggerRequest', 'Action'\) IS NOT NULL AND \(SELECT COUNT.*?CK_JobTriggerRequest_Actions CHECK \([^;]*;").Value
            [void](& $script:Inv $Db $ck @{} 'nonquery'); [void](& $script:Inv $Db $ck2 @{} 'nonquery')
        }
    }
    It 'claims once per raisedAt; a start that did not finish is taken again only after its 10 minutes; a final phase never; a new force always' -Skip:(-not $script:LocalSql) {
        $db = 'siforce_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        [void](& $script:Inv 'master' "CREATE DATABASE [$db]" @{} 'nonquery')
        try {
            & $script:Schema $db
            $iv = $script:Inv; $seam = { param($Query, $Params, $Mode) & $iv $db $Query $Params 'reader' }.GetNewClosure()
            $v = { param($ph, $at, $min = 0) New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase $ph -StartedUtc ([datetime]::UtcNow.AddMinutes(-$min)) -Attempts $at }
            Invoke-SIForceClaim -Invoke $seam -RaisedAt $script:Raised -Value (& $v 'started' 1) | Should -BeTrue
            Invoke-SIForceClaim -Invoke $seam -RaisedAt $script:Raised -Value (& $v 'started' 2) | Should -BeFalse -Because 'the start is younger than 10 minutes'
            [void](& $script:Inv $db "UPDATE cfg.InstallState SET Value = @v WHERE Name = N'UpdateForce'" @{ v = (& $v 'started' 1 11) } 'nonquery')
            Invoke-SIForceClaim -Invoke $seam -RaisedAt $script:Raised -Value (& $v 'started' 2) | Should -BeTrue -Because 'a start that did not finish 11 minutes ago is taken again'
            [void](& $script:Inv $db "UPDATE cfg.InstallState SET Value = @v WHERE Name = N'UpdateForce'" @{ v = (& $v 'started' 3 30) } 'nonquery')
            Invoke-SIForceClaim -Invoke $seam -RaisedAt $script:Raised -Value (& $v 'started' 4) | Should -BeFalse -Because 'at most 3 starts'
            $null = Save-SIForceState -Invoke $seam -Value (& $v 'done' 1 30)
            Invoke-SIForceClaim -Invoke $seam -RaisedAt $script:Raised -Value (& $v 'started' 2) | Should -BeFalse -Because 'a finished force is never started again'
            # review 3.1.113 S1: no hold outlives its raisedAt by 24 h -- this force is raised now (real time, as its holds)
            $raNow = ConvertTo-SIForceUtc ([datetime]::UtcNow.AddMinutes(-30))
            Invoke-SIForceClaim -Invoke $seam -RaisedAt $raNow -Value (New-SIForceStateValue -RaisedAt $raNow -Version '3.1.61' -Phase 'started' -StartedUtc ([datetime]::UtcNow) -Attempts 1) | Should -BeTrue
            (Read-SIForceState -Invoke $seam).version | Should -Be '3.1.61'
            # v4: a force that WAITS for a running run is claimed again at the very next check (however many tries before), once per check
            $null = Save-SIForceState -Invoke $seam -Value (New-SIForceStateValue -RaisedAt $raNow -Version '3.1.61' -Phase 'waiting' -StartedUtc ([datetime]::UtcNow) -Attempts 0 -HoldUntilUtc ([datetime]::UtcNow.AddMinutes(45)) -WaitReportedUtc ([datetime]::UtcNow))
            (Read-SIForceUpdateHold -Invoke $seam).Held | Should -BeTrue -Because 'a waiting force holds new runs between two checks'
            Invoke-SIForceClaim -Invoke $seam -RaisedAt $raNow -Value (New-SIForceStateValue -RaisedAt $raNow -Version '3.1.61' -Phase 'started' -StartedUtc ([datetime]::UtcNow) -Attempts 1 -HoldUntilUtc ([datetime]::UtcNow.AddMinutes(45))) | Should -BeTrue
            (Read-SIForceUpdateHold -Invoke $seam).Held | Should -BeTrue -Because 'the try again keeps the hold'
            Invoke-SIForceClaim -Invoke $seam -RaisedAt $raNow -Value (New-SIForceStateValue -RaisedAt $raNow -Version '3.1.61' -Phase 'started' -StartedUtc ([datetime]::UtcNow) -Attempts 2) | Should -BeFalse -Because 'a second check while the try just started takes nothing'
            # the hold, read back as the runner reads it
            $null = Save-SIForceState -Invoke $seam -Value (New-SIForceStateValue -RaisedAt $raNow -Version '3.1.61' -Phase 'holding' -HoldUntilUtc ([datetime]::UtcNow.AddHours(1)))
            (Read-SIForceUpdateHold -Invoke $seam).Held | Should -BeTrue
            $null = Save-SIForceState -Invoke $seam -Value (New-SIForceStateValue -RaisedAt $raNow -Version '3.1.61' -Phase 'done')
            (Read-SIForceUpdateHold -Invoke $seam).Held | Should -BeFalse
        } finally { try { [void](& $script:Inv 'master' "ALTER DATABASE [$db] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$db]" @{} 'nonquery') } catch { } }
    }
    It 'the queue clear: every WAITING request cancelled the web app''s way, waiting caj-si-flow start requests closed; nothing running or other touched; nothing deleted' -Skip:(-not $script:LocalSql) {
        $db = 'siforce_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        [void](& $script:Inv 'master' "CREATE DATABASE [$db]" @{} 'nonquery')
        try {
            & $script:Schema $db
            $q = "INSERT cfg.PipelineQueue (Scope, Target, Trg, RequestedBy, State) VALUES (N'pipeline', N'', N'catch-up', N'runner', N'Queued'), (N'step', N'asset-datasync', N'manual', N'SecurityInsight update', N'Queued'), (N'pipeline', N'x', N'schedule', N'runner', N'Running'), (N'pipeline', N'y', N'schedule', N'runner', N'Done');"
            [void](& $script:Inv $db $q @{} 'nonquery')
            $j = "INSERT cfg.JobTriggerRequest (JobName, Action, RequestedBy) VALUES (N'caj-si-flow', N'start-env', N'a person'), (N'caj-si-mail', N'start-env', N'a person');
                  INSERT cfg.JobTriggerRequest (JobName, Action, RequestedBy, ExecutionName) VALUES (N'caj-si-flow', N'start-env', N'a person', N'caj-si-flow-taken');"
            [void](& $script:Inv $db $j @{} 'nonquery')
            $iv = $script:Inv; $seam = { param($Query, $Params, $Mode) & $iv $db $Query $Params 'reader' }.GetNewClosure()
            $r = Invoke-SIForceQueueClear -Invoke $seam -When 'test'
            $r.Ok | Should -BeTrue -Because $r.Line
            $r.Queued | Should -Be 2; $r.Requests | Should -Be 1
            $rows = @(& $script:Inv $db 'SELECT Scope, Target, State, CancelledBy, EndedUtc FROM cfg.PipelineQueue ORDER BY Id' @{} 'reader')
            $rows.Count | Should -Be 4
            $rows[0].State | Should -Be 'Cancelled'; $rows[0].CancelledBy | Should -Be 'SecurityInsight update (forced)'; $rows[0].EndedUtc | Should -Not -BeNullOrEmpty
            $rows[1].State | Should -Be 'Cancelled'
            $rows[2].State | Should -Be 'Running'; $rows[3].State | Should -Be 'Done'
            $t = @(& $script:Inv $db 'SELECT JobName, AppliedUtc, Outcome, Detail, ExecutionName FROM cfg.JobTriggerRequest ORDER BY RequestId' @{} 'reader')
            $t[0].Outcome | Should -Be 'cancelled'; $t[0].AppliedUtc | Should -Not -BeNullOrEmpty; $t[0].Detail | Should -Be 'SecurityInsight update (forced)'
            $t[1].AppliedUtc | Should -BeNullOrEmpty -Because 'another job''s request is not the runner''s'
            $t[2].AppliedUtc | Should -BeNullOrEmpty -Because 'a request already taken is never touched'
            (Invoke-SIForceQueueClear -Invoke $seam).Queued | Should -Be 0 -Because 'a second clear finds nothing'
        } finally { try { [void](& $script:Inv 'master' "ALTER DATABASE [$db] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$db]" @{} 'nonquery') } catch { } }
    }
    It 'after the update: the update''s own queued step cancelled, ONE full run queued (Scope pipeline, manual, by the forced update), the hold released before the runner starts' -Skip:(-not $script:LocalSql) {
        $db = 'siforce_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        [void](& $script:Inv 'master' "CREATE DATABASE [$db]" @{} 'nonquery')
        try {
            & $script:Schema $db
            [void](& $script:Inv $db "INSERT cfg.PipelineQueue (Scope, Target, Trg, RequestedBy) VALUES (N'step', N'asset-datasync', N'manual', N'SecurityInsight update');" @{} 'nonquery')
            $iv = $script:Inv; $seam = { param($Query, $Params, $Mode) & $iv $db $Query $Params 'reader' }.GetNewClosure()
            $order = New-Object System.Collections.Generic.List[string]
            $fr = Start-SIUpdaterForceFullRun -Invoke $seam -Version '3.1.60' -ReleaseHold { $order.Add('release') }.GetNewClosure() -StartFlow { $order.Add('start'); 'caj-si-flow-full1' }.GetNewClosure()
            $fr.Ok | Should -BeTrue -Because $fr.Line
            $fr.QueuedOutcome | Should -Be 'Queued'
            ($order -join ',') | Should -Be 'release,start'
            $w = @(& $script:Inv $db "SELECT Scope, Target, Trg, RequestedBy, Note FROM cfg.PipelineQueue WHERE State = N'Queued'" @{} 'reader')
            $w.Count | Should -Be 1
            $w[0].Scope | Should -Be 'pipeline'; $w[0].Target | Should -Be ''; $w[0].Trg | Should -Be 'manual'; $w[0].RequestedBy | Should -Be 'SecurityInsight update (forced)'
            $w[0].Note | Should -Match 'the full run after the forced update to 3\.1\.60'
            @(& $script:Inv $db "SELECT 1 AS X FROM cfg.PipelineQueue WHERE Scope = N'step' AND State = N'Cancelled'" @{} 'reader').Count | Should -Be 1
        } finally { try { [void](& $script:Inv 'master' "ALTER DATABASE [$db] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$db]" @{} 'nonquery') } catch { } }
    }
}

Describe 'framework UPDATE-NOW point 8: the heartbeat says what RUNS, however the run was started' {
    BeforeAll {
        # the heartbeat job's own load chain (its fields and their time helpers)
        . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
        function script:Ex([string]$Name, [int]$AgoMin, [string]$Status = 'Running') {
            [pscustomobject]@{ name = $Name; properties = [pscustomobject]@{ status = $Status; startTime = $script:Now.AddMinutes(-$AgoMin).ToString('o'); endTime = $(if ($Status -eq 'Running') { $null } else { $script:Now.ToString('o') }) } }
        }
        # the live case: the record names the run the forced update cancelled; a full run started over ARM 40 min ago executes
        $script:Cancelled = [pscustomobject]@{ runId = 'run-8'; state = 'idle'; startedUtc = $script:Now.AddHours(-6).ToString('yyyy-MM-ddTHH:mm:ssZ'); step = 'identity'; stepSinceUtc = $null
                                               lastEndedUtc = $script:Now.AddMinutes(-50).ToString('yyyy-MM-ddTHH:mm:ssZ'); nextStartUtc = $null; version = '3.1.58' }
    }
    It 'the record says idle (last run cancelled), the runner and a step execute since after it: running, that step, no run id' {
        $r = Resolve-SIHeartbeatPipelineByExecutions -Pipeline $script:Cancelled -RunnerExecutions @((Ex 'caj-si-flow-full' 40)) -StepExecutions @{ ptc = @((Ex 'caj-si-ptc-1' 38 'Succeeded')); identity = @((Ex 'caj-si-identity-2' 20)) } -NowUtc $script:Now
        $r.state | Should -Be 'running'
        $r.step | Should -Be 'identity'
        $r.runId | Should -BeNullOrEmpty -Because 'no run record names this run'
        $r.startedUtc | Should -Be ($script:Now.AddMinutes(-40).ToString('yyyy-MM-ddTHH:mm:ssZ'))
        $r.lastEndedUtc | Should -Be $script:Cancelled.lastEndedUtc
        Test-SIHeartbeatField -Name 'Pipeline' -Value $r | Should -BeNullOrEmpty
    }
    It 'NEGATIVE: a wake-up of the runner, a leftover of the run the record names, no step, or a record that says running -- as the record says' {
        Resolve-SIHeartbeatPipelineByExecutions -Pipeline $script:Cancelled -RunnerExecutions @((Ex 'caj-si-flow-wake' 2)) -StepExecutions @{ identity = @((Ex 'caj-si-identity-2' 1)) } -NowUtc $script:Now | Should -BeNullOrEmpty
        Resolve-SIHeartbeatPipelineByExecutions -Pipeline $script:Cancelled -RunnerExecutions @((Ex 'caj-si-flow-full' 40)) -StepExecutions @{ identity = @((Ex 'caj-si-identity-old' 120)) } -NowUtc $script:Now | Should -BeNullOrEmpty -Because 'a worker that outlived the cancelled run is not a new run'
        Resolve-SIHeartbeatPipelineByExecutions -Pipeline $script:Cancelled -RunnerExecutions @((Ex 'caj-si-flow-full' 40)) -StepExecutions @{} -NowUtc $script:Now | Should -BeNullOrEmpty
        $run = [pscustomobject]@{ runId = 'run-9'; state = 'running'; startedUtc = $null; step = 'ptc'; stepSinceUtc = $null; lastEndedUtc = $null; nextStartUtc = $null; version = $null }
        Resolve-SIHeartbeatPipelineByExecutions -Pipeline $run -RunnerExecutions @((Ex 'caj-si-flow-full' 40)) -StepExecutions @{ identity = @((Ex 'caj-si-identity-2' 20)) } -NowUtc $script:Now | Should -BeNullOrEmpty
    }
    It 'the heartbeat reads the runner''s executions (one read) only when the record says not running, the steps'' only then, in its own try' {
        $h = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatFields.ps1'))
        $h | Should -Match ([regex]::Escape("if (`$null -ne `$pv -and [string]`$pv.state -ne 'running' -and `$Arm -and `$scope.Sub -and `$scope.Rg -and `$null -ne `$armJobs) {"))
        $h | Should -Match ([regex]::Escape('$px = Resolve-SIHeartbeatPipelineByExecutions -Pipeline $pv -RunnerExecutions $rx -StepExecutions $sx -NowUtc $NowUtc'))
        $h.IndexOf('Resolve-SIHeartbeatPipelineByExecutions -Pipeline $pv') | Should -BeLessThan $h.IndexOf('Get-SIHeartbeatStalledSteps -Rows $CfgRows')
    }
    It 'the runner started WITHOUT the job''s own environment (an execution template replaced it): no pointer, nothing is run (DATA-SI3-B004)' {
        . (Join-Path $script:SIRoot 'container\_shared\SI-ContainerConfig.ps1')
        $only = @{ SI_FLOW_FORCE = '1'; SI_FLOW_TRIGGER = 'manual' }
        $p = Resolve-SIContainerPointer -Environment $only
        $p.Ok | Should -BeFalse
        $p.Line | Should -Match 'does nothing'
        $p.Line | Should -Match 'start the job plainly'
        (Resolve-SIContainerPointer -Environment @{ SI_SQL_SERVER = 'srv'; SI_SQL_DATABASE = 'db' }).Ok | Should -BeTrue
        $f = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\flow\Invoke-SIJobFlowRun.ps1'))
        $f.IndexOf('this runner has no database pointer') | Should -BeGreaterThan 0
        $f.IndexOf('this runner has no database pointer') | Should -BeLessThan $f.IndexOf('$runStore = $sqlFlow') -Because 'it refuses before a run record is kept anywhere'
    }
}
Describe 'v4: a waiting force is released when its signal no longer forces it, and is never taken for a dead updater' {
    BeforeAll {
        function script:New-WaitingStore([string]$RaisedAt = $script:Raised) {
            New-ForceStore -Row (New-SIForceStateValue -RaisedAt $RaisedAt -Version '3.1.60' -Phase 'waiting' -Attempts 0 -HoldUntilUtc $script:Now.AddMinutes(45) -WaitReportedUtc $script:Now.AddMinutes(-30) -Line 'NOT updated: pipeline run run-8 still running')
        }
    }
    It 'withdrawn (no force), replaced (another raisedAt) or older than 24 hours: the hold released, reported once, nothing started' {
        foreach ($case in @(
            @{ Sig = { Sig -Force $false }; Now = $script:Now; Want = 'was withdrawn while it waited for the running run' }
            @{ Sig = { Sig -RaisedAt '2026-11-30T05:05:00Z' }; Now = $script:Now; Want = 'was withdrawn while it waited for the running run' }
            @{ Sig = { Sig }; Now = $script:Now.AddHours(25); Want = 'ended after 24 hours -- the run it waited for was still running' })) {
            $st = New-WaitingStore
            $rep = New-Object System.Collections.Generic.List[string]
            $r = Invoke-SIUpdaterForceCheck -Store $st -SubscriptionId 's' -ResourceGroup 'rg' -NowUtc $case.Now `
                     -Seams @{ Signal = $case.Sig; InstallKey = { 'inv-x' }; InstallRing = { '1' }; Deployed = { '3.1.59' }; UpdaterExecutions = { @() }; Start = { throw 'never started' }; Report = { param($l, $f, $t) $rep.Add($l) }.GetNewClosure() }
            $r.Action | Should -Be 'released' -Because $case.Want
            $row = $st.Row | ConvertFrom-Json
            $row.phase | Should -Be 'not-updated'
            (Get-SIForceHoldState -State $row -NowUtc $case.Now).Held | Should -BeFalse
            $rep.Count | Should -Be 1
            $rep[0] | Should -Match ([regex]::Escape($case.Want))
            $rep[0] | Should -Match 'nothing was cancelled|no longer held'
        }
    }
    It 'a signal that could not be read releases nothing (the hold ends at its own time); the same force asked keeps waiting' {
        $st = New-WaitingStore
        Mock Read-SIUpdaterForceSignal { [pscustomobject]@{ Signal = $null; Why = 'HTTP 503' } }
        $r = Invoke-SIUpdaterForceCheck -Store $st -SubscriptionId 's' -ResourceGroup 'rg' -NowUtc $script:Now -Seams @{ InstallKey = { 'inv-x' }; InstallRing = { '1' }; UpdaterExecutions = { @() } }
        $r.Action | Should -Be 'none'
        ($st.Row | ConvertFrom-Json).phase | Should -Be 'waiting'
        (Get-SIForceWaitRelease -State ($st.Row | ConvertFrom-Json) -Signal (Sig) -NowUtc $script:Now) | Should -Be ''
    }
    It 'a waiting force with no updater running is NOT a dead updater: tried again, never "recovered"' {
        $st = New-WaitingStore
        $r = Invoke-SIUpdaterForceCheck -Store $st -SubscriptionId 's' -ResourceGroup 'rg' -NowUtc $script:Now `
                 -Seams @{ Signal = { Sig }; InstallKey = { 'inv-x' }; InstallRing = { '1' }; Deployed = { '3.1.59' }; UpdaterExecutions = { @() }; StartFlow = { throw 'no run is started for a waiting force' }; Start = { 'caj-si-updater-f3' } }
        $r.Action | Should -Be 'started'
        @($st.Log | Where-Object { $_ -match '^(clear|enqueue)' }).Count | Should -Be 0
        # the version arrived by the normal update meanwhile: reported and the hold released
        $st2 = New-WaitingStore
        $r2 = Invoke-SIUpdaterForceCheck -Store $st2 -SubscriptionId 's' -ResourceGroup 'rg' -NowUtc $script:Now -Seams @{ Signal = { Sig }; InstallKey = { 'inv-x' }; InstallRing = { '1' }; Deployed = { '3.1.60' }; UpdaterExecutions = { @() }; Start = { throw 'never' }; Report = { param($l, $f, $t) } }
        $r2.Action | Should -Be 'report'
        (Get-SIForceHoldState -State ($st2.Row | ConvertFrom-Json) -NowUtc $script:Now).Held | Should -BeFalse
    }
}

Describe 'review 3.1.60: a dead forced updater, the fold, the runner''s settings' {
    It 'a hold left by a forced updater that DIED (holding / installing, no updater runs): released, reported once; ONE full run only when it died while installing (v4: nothing was cancelled)' {
        foreach ($ph in 'holding', 'installing') {
            $st = New-ForceStore -Row (New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase $ph -HoldUntilUtc $script:Now.AddHours(5) -Attempts 1)
            $log = $st.Log; $rep = New-Object System.Collections.Generic.List[string]
            $seams = @{ UpdaterExecutions = { @() }; Signal = { Sig }; InstallKey = { 'inv-x' }; Deployed = { '3.1.59' }; StartFlow = { $log.Add('startflow'); 'caj-si-flow-r1' }.GetNewClosure(); Start = { throw 'never a forced start here' }; Report = { param($l, $f, $t) $rep.Add($l) }.GetNewClosure() }
            $r = Invoke-SIUpdaterForceCheck -Store $st -SubscriptionId 's' -ResourceGroup 'rg' -Seams $seams -NowUtc $script:Now
            $r.Action | Should -Be 'recovered'
            if ($ph -eq 'installing') {
                $o = New-Object System.Collections.Generic.List[int]; $at = 0
                foreach ($want in 'phase:not-updated', 'clear', 'enqueue:pipeline:SecurityInsight update (forced)', 'startflow') { $x = Pos @($log) $want $at; $o.Add($x); if ($x -ge 0) { $at = $x + 1 } }
                $o | Should -Not -Contain -1 -Because (@($log) -join ' | ')
            } else {
                @($log | Where-Object { $_ -match '^(clear|enqueue)' -or $_ -eq 'startflow' }).Count | Should -Be 0 -Because 'it died while it waited: the running run goes on, no run is added'
                $rep[0] | Should -Match 'nothing was cancelled; the run that was going goes on'
            }
            ($st.Row | ConvertFrom-Json).phase | Should -Be 'not-updated'
            [string]($st.Row | ConvertFrom-Json).reportedUtc | Should -Not -BeNullOrEmpty
            (Get-SIForceHoldState -State ($st.Row | ConvertFrom-Json) -NowUtc $script:Now).Held | Should -BeFalse
            $rep.Count | Should -Be 1
            $rep[0] | Should -Match ('^NOT updated: the forced update to 3\.1\.60 stopped before it finished \(its updater ended while it was {0}' -f $ph)
            # the next check: reported already -- nothing more
            (Invoke-SIUpdaterForceCheck -Store $st -SubscriptionId 's' -ResourceGroup 'rg' -Seams $seams -NowUtc $script:Now).Action | Should -Be 'done'
            $rep.Count | Should -Be 1
        }
    }
    It 'NEGATIVE: a hold while an updater execution runs is left alone; a finished force is never recovered' {
        $st = New-ForceStore -Row (New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase 'installing' -HoldUntilUtc $script:Now.AddHours(5))
        $seams = @{ UpdaterExecutions = { @() }; Signal = { Sig -Force $false }; InstallKey = { 'inv-x' }; StartFlow = { throw 'no start' } }
        (Invoke-SIUpdaterForceCheck -Store $st -SubscriptionId 's' -ResourceGroup 'rg' -Seams $seams -UpdaterRunning 'caj-si-updater-f1' -NowUtc $script:Now).Action | Should -Be 'none'
        ($st.Row | ConvertFrom-Json).phase | Should -Be 'installing'
        $st2 = New-ForceStore -Row (New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase 'done')
        (Invoke-SIUpdaterForceCheck -Store $st2 -SubscriptionId 's' -ResourceGroup 'rg' -Seams $seams -NowUtc $script:Now).Action | Should -Be 'none'
    }
    It 'a release write that fails is tried ONCE more; still failing = one WARNING line, never a throw' {
        $n = @{ Calls = 0; FailFirst = 1 }
        $inv = { param($s, $p, $m) $n.Calls++; if ($n.Calls -le $n.FailFirst) { throw 'the database does not answer' }; , @(@{ Updated = 1 }) }.GetNewClosure()
        Save-SIUpdaterForceStateSure -Invoke $inv -Value '{}' | Should -BeTrue
        $n.Calls | Should -Be 2
        $n.Calls = 0; $n.FailFirst = 9
        Save-SIUpdaterForceStateSure -Invoke $inv -Value '{}' | Should -BeFalse
        $n.Calls | Should -Be 2
        $f = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterForce.ps1'))
        $f | Should -Match ([regex]::Escape("Write-UpdLog ('WARNING: forced update: {0} could not be written to the database (tried twice)"))
        $f | Should -Match ([regex]::Escape('$null = Save-SIUpdaterForceStateSure -Invoke $inv -By ''caj-si-updater'''))
    }
    It 'the fold holds only when the full run is queued: a full run that is NOT queued gets the one-step data sync queued as before' {
        $log = New-Object System.Collections.Generic.List[string]
        $inv = { param($sql, $p, $m)
            if ($sql -match 'SELECT @q AS Queued') { return , @(@{ Queued = 0; Requests = 0 }) }
            if ($sql -match 'INSERT cfg\.PipelineQueue') { $log.Add(('enqueue:{0}:{1}' -f $p.Scope, $p.Target)); if ($p.Scope -eq 'pipeline') { return , @(@{ Id = 0; Outcome = 'Missing' }) }; return , @(@{ Id = 3; Outcome = 'Queued' }) }
            , @() }.GetNewClosure()
        $global:SI_UpdateSummaryRebuild = [pscustomobject]@{ Action = 'folded'; Lines = @() }
        try {
            $fr = Start-SIUpdaterForceFullRun -Invoke $inv -Version '3.1.60' -StartFlow { 'x' } -ReleaseHold { }
            $fr.Ok | Should -BeFalse
            ($log -join ',') | Should -Be 'enqueue:pipeline:,enqueue:step:asset-datasync'
            $fr.Line | Should -Match 'the data sync is queued on its own to write them again \(queued\)'
            # nothing was folded: nothing extra is queued
            $log.Clear(); $global:SI_UpdateSummaryRebuild = [pscustomobject]@{ Action = 'none'; Lines = @() }
            $null = Start-SIUpdaterForceFullRun -Invoke $inv -Version '3.1.60' -StartFlow { 'x' } -ReleaseHold { }
            ($log -join ',') | Should -Be 'enqueue:pipeline:'
        } finally { $global:SI_UpdateSummaryRebuild = $null }
    }
}

Describe 'review 3.1.60 (b74217bb6): the hold end never beside a live updater, one stop list, the record that reads ended, a release that fails' {
    BeforeAll {
        function script:New-FailSaveStore([string]$Row) {
            $inner = New-ForceStore -Row $Row
            $s = [pscustomobject]@{ Inner = $inner; Log = $inner.Log; Row = $Row }
            $iv = $inner.Invoke
            $s | Add-Member -NotePropertyName Invoke -NotePropertyValue ({ param($sql, $p, $mode) if ($sql -match 'SELECT @n AS Updated') { $s.Log.Add('save-failed'); throw 'the database refused the write' }; & $iv $sql $p $mode }.GetNewClosure())
            $s
        }
        function script:Ux([string]$Status, [switch]$Ended) { [pscustomobject]@{ name = "caj-si-updater-$Status"; properties = [pscustomobject]@{ status = $Status; startTime = $script:Now.AddMinutes(-1).ToString('o'); endTime = $(if ($Ended) { $script:Now.ToString('o') } else { $null }) } } }
    }
    It 'B#1: an updater execution that is Running, Processing or NOT YET STARTED (Pending / Starting / Scheduled) is alive -- the hold stays, nothing queued' {
        foreach ($stat in 'Running', 'Processing', 'Pending', 'Starting', 'Scheduled') {
            $st = New-ForceStore -Row (New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase 'holding' -HoldUntilUtc $script:Now.AddHours(5))
            $ux = @(Ux $stat)
            $r = Invoke-SIUpdaterForceRecover -State ($st.Row | ConvertFrom-Json) -Store $st -Seams @{ UpdaterExecutions = { $ux }.GetNewClosure(); StartFlow = { throw 'no start' }; Deployed = { '3.1.59' } } -NowUtc $script:Now
            $r.Action | Should -Be 'alive' -Because $stat
            ($st.Row | ConvertFrom-Json).phase | Should -Be 'holding'
            @($st.Log | Where-Object { $_ -match '^(clear|enqueue)' }).Count | Should -Be 0
        }
        Test-SIUpdaterForceExecutionAlive -Executions @((Ux 'Succeeded' -Ended), (Ux 'Failed' -Ended), (Ux 'Stopped')) | Should -Be ''
        $bad = New-ForceStore -Row (New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase 'holding')
        (Invoke-SIUpdaterForceRecover -State ($bad.Row | ConvertFrom-Json) -Store $bad -Seams @{ UpdaterExecutions = { throw 'ARM does not answer' } } -NowUtc $script:Now).Action | Should -Be 'alive' -Because 'executions that cannot be read are never read as none alive'
    }
    It 'B#1: the row is read again -- ended only while it is still the same row (raisedAt and phase unchanged)' {
        $st = New-ForceStore -Row (New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase 'holding' -HoldUntilUtc $script:Now.AddHours(5))
        $state0 = $st.Row | ConvertFrom-Json
        # meanwhile the forced updater moved on to installing
        $st.Row = New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase 'installing' -HoldUntilUtc $script:Now.AddHours(5)
        $r = Invoke-SIUpdaterForceRecover -State $state0 -Store $st -Seams @{ UpdaterExecutions = { @() }; StartFlow = { throw 'no start' } } -NowUtc $script:Now
        $r.Action | Should -Be 'changed'
        ($st.Row | ConvertFrom-Json).phase | Should -Be 'installing'
        @($st.Log | Where-Object { $_ -match '^(clear|enqueue|phase:)' }).Count | Should -Be 0
    }
    It 'B#6: a hold that cannot be released changes NOTHING else (no queue clear, no run) -- one warning per raisedAt' {
        $row = New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase 'holding' -HoldUntilUtc $script:Now.AddHours(5)
        $st = New-FailSaveStore $row
        $warned = New-Object System.Collections.Generic.List[string]
        $seams = @{ UpdaterExecutions = { @() }; StartFlow = { throw 'no start' }; WarnOnce = { param($ra) $first = -not $warned.Contains($ra); $warned.Add($ra); $first }.GetNewClosure() }
        $r1 = Invoke-SIUpdaterForceRecover -State ($row | ConvertFrom-Json) -Store $st -Seams $seams -NowUtc $script:Now
        $r1.Action | Should -Be 'release-failed'
        $r1.Line | Should -Match '^WARNING: forced update: the hold of the forced update to 3\.1\.60 .* could not be released -- nothing else is done'
        @($st.Log | Where-Object { $_ -match '^(clear|enqueue)' }).Count | Should -Be 0
        @($st.Log | Where-Object { $_ -eq 'save-failed' }).Count | Should -Be 2 -Because 'tried once more'
        (Invoke-SIUpdaterForceRecover -State ($row | ConvertFrom-Json) -Store $st -Seams $seams -NowUtc $script:Now).Action | Should -Be 'release-failed'
        @($st.Log | Where-Object { $_ -match '^(clear|enqueue)' }).Count | Should -Be 0 -Because 'a later check never clears the queue or queues a run again'
        $warned.Count | Should -Be 2; $warned[0] | Should -Be $warned[1]
    }
}

Describe 'security review 3.1.113 S1: a forced update''s hold is bounded whoever wrote the row, and a started / waiting hold is released' {
    It 'a hold further ahead than its phase may hold, or with a raisedAt in the future, holds nothing (a WARNING); no hold outlives raisedAt + 24 h' {
        $far = Get-SIForceHoldState -State (New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase 'started' -HoldUntilUtc ([datetime]'2099-01-01T00:00:00Z') | ConvertFrom-Json) -NowUtc $script:Now
        $far.Held | Should -BeFalse; $far.Expired | Should -BeTrue; $far.Text | Should -Match '^WARNING: .*further ahead than a forced update may hold \(45 minutes\)'
        (Get-SIForceHoldState -State (New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase 'waiting' -HoldUntilUtc $script:Now.AddMinutes(46) | ConvertFrom-Json) -NowUtc $script:Now).Held | Should -BeFalse
        (Get-SIForceHoldState -State (New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase 'waiting' -HoldUntilUtc $script:Now.AddMinutes(45) | ConvertFrom-Json) -NowUtc $script:Now).Held | Should -BeTrue
        (Get-SIForceHoldState -State (New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase 'installing' -HoldUntilUtc $script:Now.AddMinutes(361) | ConvertFrom-Json) -NowUtc $script:Now).Held | Should -BeFalse
        (Get-SIForceHoldState -State (New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase 'installing' -HoldUntilUtc $script:Now.AddMinutes(360) | ConvertFrom-Json) -NowUtc $script:Now).Held | Should -BeTrue
        $fut = Get-SIForceHoldState -State (New-SIForceStateValue -RaisedAt '2099-01-01T00:00:00Z' -Version '3.1.60' -Phase 'waiting' -HoldUntilUtc $script:Now.AddMinutes(30) | ConvertFrom-Json) -NowUtc $script:Now
        $fut.Held | Should -BeFalse; $fut.Text | Should -Match 'names a time in the future'
        (Get-SIForceHoldState -State (New-SIForceStateValue -RaisedAt '2026-11-30T05:14:00Z' -Version '3.1.60' -Phase 'waiting' -HoldUntilUtc $script:Now.AddMinutes(30) | ConvertFrom-Json) -NowUtc $script:Now).Held | Should -BeTrue -Because 'a few minutes of clock skew are allowed'
        # raisedAt 23 h 50 min ago, holding 6 h ahead: held only until raisedAt + 24 h
        $old = Get-SIForceHoldState -State (New-SIForceStateValue -RaisedAt $script:Now.AddHours(-23).AddMinutes(-50) -Version '3.1.60' -Phase 'installing' -HoldUntilUtc $script:Now.AddHours(5) | ConvertFrom-Json) -NowUtc $script:Now
        $old.Held | Should -BeTrue; $old.Text | Should -Match ([regex]::Escape((ConvertTo-SIForceUtc $script:Now.AddMinutes(10))))
        (Get-SIForceHoldState -State (New-SIForceStateValue -RaisedAt $script:Now.AddHours(-23).AddMinutes(-50) -Version '3.1.60' -Phase 'installing' -HoldUntilUtc $script:Now.AddHours(5) | ConvertFrom-Json) -NowUtc $script:Now.AddMinutes(11)).Held | Should -BeFalse
    }
    It 'a signal raised in the future is ignored (never a force that cannot age out); a waiting force with a future raisedAt is released' {
        $d = Get-SIForceDecision -Signal (Sig -RaisedAt '2099-01-01T00:00:00Z') -Installed '3.1.59' -State $null -OffSwitch $null -NowUtc $script:Now
        $d.Action | Should -Be 'none'; $d.Line | Should -Match 'time in the future'
        $w = New-SIForceStateValue -RaisedAt '2099-01-01T00:00:00Z' -Version '3.1.60' -Phase 'waiting' -HoldUntilUtc $script:Now.AddMinutes(45) | ConvertFrom-Json
        Get-SIForceWaitRelease -State $w -Signal (Sig -RaisedAt '2099-01-01T00:00:00Z') -NowUtc $script:Now | Should -Match 'names a time in the future'
    }
    It 'the try again of a waiting force (started WITH a hold time) is released like a waiting one when the force is withdrawn' {
        $s = New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase 'started' -HoldUntilUtc $script:Now.AddMinutes(45) | ConvertFrom-Json
        Get-SIForceWaitRelease -State $s -Signal (Sig -Force $false) -NowUtc $script:Now | Should -Match 'was withdrawn'
        Get-SIForceWaitRelease -State $s -Signal (Sig) -NowUtc $script:Now | Should -Be '' -Because 'the same force still asked: it goes on'
        $first = New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase 'started' | ConvertFrom-Json
        Get-SIForceWaitRelease -State $first -Signal (Sig -Force $false) -NowUtc $script:Now | Should -Be '' -Because 'a first start holds nothing to release'
    }
    It 'the image check ends a started / waiting row whose hold is no longer valid, with no updater running -- also when the signal cannot be read' {
        foreach ($ph in 'started', 'waiting') {
            $st = New-ForceStore -Row (New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase $ph -HoldUntilUtc ([datetime]'2099-01-01T00:00:00Z') -Attempts 1)
            Mock Read-SIUpdaterForceSignal { [pscustomobject]@{ Signal = $null; Why = 'HTTP 503' } }
            $rep = New-Object System.Collections.Generic.List[string]
            $r = Invoke-SIUpdaterForceCheck -Store $st -SubscriptionId 's' -ResourceGroup 'rg' -NowUtc $script:Now `
                     -Seams @{ InstallKey = { 'inv-x' }; InstallRing = { '1' }; Deployed = { '3.1.59' }; UpdaterExecutions = { @() }; Start = { throw 'never started' }; StartFlow = { throw 'no run for a released hold' }; Report = { param($l, $f, $t) $rep.Add($l) }.GetNewClosure() }
            $r.Action | Should -Be 'recovered' -Because $ph
            $row = $st.Row | ConvertFrom-Json
            $row.phase | Should -Be 'not-updated'
            (Get-SIForceHoldState -State $row -NowUtc $script:Now).Held | Should -BeFalse
            $rep.Count | Should -Be 1
        }
        # a valid waiting hold is left alone (the next check tries again)
        $ok = New-ForceStore -Row (New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase 'waiting' -HoldUntilUtc $script:Now.AddMinutes(30) -Attempts 0)
        Mock Read-SIUpdaterForceSignal { [pscustomobject]@{ Signal = $null; Why = 'HTTP 503' } }
        (Invoke-SIUpdaterForceCheck -Store $ok -SubscriptionId 's' -ResourceGroup 'rg' -NowUtc $script:Now -Seams @{ InstallKey = { 'inv-x' }; InstallRing = { '1' }; UpdaterExecutions = { @() } }).Action | Should -Be 'none'
        ($ok.Row | ConvertFrom-Json).phase | Should -Be 'waiting'
    }
}

Describe 'an ordered update that meets the page update keeps its order' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterRunGate.ps1')
        $script:PgRow = { param($Verdict) @{ Verdict = $Verdict; RunId = 'run-8'; RunState = 'Succeeded'; RunStartedUtc = $script:Now; StepJob = $null; StepState = $null; LockHolder = 'caj-si-flow-a1'; LockWhat = 'run run-8: the CI and asset pages are updated to the run shown'; LockHeartbeatUtc = $script:Now; IdlePass = $false } }
        # -Busy reads that find the runner still holding the install, then free
        $script:PgPeek = { param($Log, [int]$Busy) $n = @{ C = 0 }
            { $Log.Add('peek'); $n.C++; if ($n.C -gt $Busy) { return [pscustomobject]@{ Verdict = 'Go'; Reason = ''; RunId = '' } }
              [pscustomobject]@{ Verdict = 'Wait'; RunId = ''; Reason = 'update waits: the pipeline runner holds the install (caj-si-flow-a1, run run-8: the CI and asset pages are updated to the run shown) -- x' } }.GetNewClosure() }
    }
    It 'the pages are updated for two hours after the run: the order waits (its hold renewed), is tried again, and installs right after it' {
        $st = New-ForceStore
        $a = Invoke-Force -Store $st -Seams @{ RunPeek = (& $script:PgPeek $st.Log 999) }
        $a.Rc | Should -Be 0; $a.Row.phase | Should -Be 'waiting'; @($a.Log | Where-Object { $_ -like 'update:*' }).Count | Should -Be 0
        ([datetime]$a.Row.holdUntilUtc).ToUniversalTime() | Should -Be $a.Clock.AddMinutes(45)
        @($a.Log | Where-Object { $_ -like 'report:*' })[0] | Should -Match '^report:NOT updated: the pipeline is still running \(the pipeline runner holds the install \(caj-si-flow-a1, run run-8'
        # the next try: another hour to go, 120 reads of 30 seconds
        $b = Invoke-Force -Store $st -Seams @{ RunPeek = (& $script:PgPeek $st.Log 119) }
        $b.Rc | Should -Be 0; $b.Row.phase | Should -Be 'done'; ($b.Clock - $script:Now).TotalMinutes | Should -BeLessOrEqual 60
        @($b.Log | Where-Object { $_ -like 'report:*' })[-1] | Should -Match '^report:3\.1\.60 installed'
    }
    It 'the update client waited for the pages, and they were done before the order looked again: still waiting, never closed' {
        $st = New-ForceStore; $log = $st.Log
        $r = Invoke-Force -Store $st -Seams @{ Update = { $log.Add('update:deferred'); $global:SI_UpdaterForce.Waits = [pscustomobject]@{ RunId = ''; Reason = 'update waits: the pipeline runner holds the install (caj-si-flow-a1, the pages) -- x' }; 0 }.GetNewClosure() }
        $r.Rc | Should -Be 0; $r.Row.phase | Should -Be 'waiting'; @($r.Log | Where-Object { $_ -like 'enqueue:*' -or $_ -eq 'startflow' }).Count | Should -Be 0
    }
    It 'NEGATIVE: an update that failed without waiting for anything ends the order, as before' {
        $st = New-ForceStore; $log = $st.Log
        $r = Invoke-Force -Store $st -Seams @{ Update = { $log.Add('update:failed'); 1 }.GetNewClosure() }
        $r.Rc | Should -Be 1; $r.Row.phase | Should -Be 'not-updated'
    }
    It 'the order asks the lock itself: a live runner = waits (one read, no wait inside it), an old heartbeat = goes on; its own name holds nothing' {
        $c = @{ V = 'Busy'; N = 0; P = $null }; $row = $script:PgRow
        $store = [pscustomobject]@{ Invoke = { param($q, $p, $m) $c.N++; $c.P = $p; , @((& $row $c.V)) }.GetNewClosure() }
        $w = Wait-SIUpdaterForceRunEnded -Store $store -Minutes 0 -Holder 'caj-si-updater:f1' -Sleep { throw 'no sleep' } -Now { $script:Now } -HungCheck { throw 'not asked' } -RunnerDead { throw 'not asked' }
        $w.Ended | Should -BeFalse; $w.What | Should -Match 'holds the install'; $c.N | Should -Be 1; $c.P.Holder | Should -Be 'caj-si-updater:f1'
        $c.V = 'Go'   # (what the statement answers for a heartbeat older than 15 minutes: SIv3-UpdateWaitsRun (e3), on a real SQL Server)
        (Wait-SIUpdaterForceRunEnded -Store $store -Minutes 0 -Holder 'caj-si-updater:f1' -Now { $script:Now }).Ended | Should -BeTrue
    }
    It 'an order that waited for the pages longer than 24 hours ends as today' {
        $st = New-ForceStore
        $a = Invoke-Force -Store $st -Seams @{ RunPeek = (& $script:PgPeek $st.Log 999) }
        Get-SIForceWaitRelease -State $a.Row -Signal (Sig) -NowUtc $script:Now.AddHours(23) | Should -Be ''
        Get-SIForceWaitRelease -State $a.Row -Signal (Sig) -NowUtc $script:Now.AddHours(25) | Should -Match 'ended after 24 hours'
    }
}

Describe 'review 3.1.113 A3: the forced wait does not wait for a run that DIED or STALLED (UPDATE-NOW v4) -- the normal path''s rules' {
    BeforeAll {
        if (-not (Get-Command -Name Read-SIExecutionLocks -ErrorAction SilentlyContinue)) { . (Join-Path $script:SIRoot 'engine\_shared\SI-ExecutionLiveness.ps1') }
        $script:A3Now = [datetime]::SpecifyKind([datetime]'2026-12-23T10:00:00', 'Utc')
        function script:A3Clock { $s = @{ t = $script:A3Now }; [pscustomobject]@{ Now = { $s.t }.GetNewClosure(); Sleep = { param($x) $s.t = $s.t.AddSeconds($x) }.GetNewClosure() } }
        $script:A3Wait = { [pscustomobject]@{ Verdict = 'Wait'; Reason = 'update waits: pipeline run run-8 is going'; RunId = 'run-8' } }
    }
    It 'a HUNG step is stopped (ROLL-HUNG-1) and the run gate is asked again at once: the wait ends when the run ends' {
        $ck = A3Clock; $peeks = @{ n = 0 }; $hung = @{ n = 0 }
        $waitPeek = $script:A3Wait   # (a closure does not see $script: of this file)
        $peek = { $peeks.n++; if ($hung.n -gt 0) { [pscustomobject]@{ Verdict = 'Go'; Reason = ''; RunId = '' } } else { & $waitPeek } }.GetNewClosure()
        $r = Wait-SIUpdaterForceRunEnded -Store $null -Minutes 60 -PollSeconds 30 -Peek $peek -Sleep $ck.Sleep -Now $ck.Now -HungCheck { param($rid) $hung.n++; [pscustomobject]@{ Stopped = @('caj-si-asset-datasync-x') } }.GetNewClosure() -RunnerDead { param($rid) '' }
        $r.Ended | Should -BeTrue; $r.Verdict | Should -Be 'Go'
        $hung.n | Should -Be 1; $peeks.n | Should -Be 2 -Because 'asked again right after the stop, no sleep in between'
    }
    It 'a DEAD runner (no beat on the install lock for more than 15 minutes): not a running run -- the wait ends at once, nothing cancelled' {
        $ck = A3Clock; $slept = @{ n = 0 }
        $r = Wait-SIUpdaterForceRunEnded -Store $null -Minutes 60 -PollSeconds 30 -Peek $script:A3Wait -Sleep { param($x) $slept.n++ }.GetNewClosure() -Now $ck.Now -HungCheck { param($rid) $null } -RunnerDead { param($rid) 'its runner has not beaten for 40 minutes (more than 15)' }
        $r.Ended | Should -BeTrue; $r.Verdict | Should -Be 'Died'; $r.RunId | Should -Be 'run-8'
        $slept.n | Should -Be 0
        # the same with no wait budget left (the read-back's second look)
        (Wait-SIUpdaterForceRunEnded -Store $null -Minutes 0 -Peek $script:A3Wait -Sleep { param($x) } -Now $ck.Now -RunnerDead { param($rid) 'dead' }).Ended | Should -BeTrue
    }
    It 'a live run (it beats, no hung step) is waited for to the end of the budget, the rules asked at most every 5 minutes' {
        $ck = A3Clock; $asked = @{ h = 0; d = 0 }
        $r = Wait-SIUpdaterForceRunEnded -Store $null -Minutes 20 -PollSeconds 30 -Peek $script:A3Wait -Sleep $ck.Sleep -Now $ck.Now -HungCheck { param($rid) $asked.h++; $null }.GetNewClosure() -RunnerDead { param($rid) $asked.d++; '' }.GetNewClosure()
        $r.Ended | Should -BeFalse
        $asked.d | Should -BeLessOrEqual 5; $asked.d | Should -BeGreaterOrEqual 4
        $asked.h | Should -Be $asked.d
    }
    It 'the dead-runner rule reads the install lock: a beat older than 15 minutes = dead; a fresh beat, no row or unreadable rows = not dead' {
        $mk = { param($rows) [pscustomobject]@{ Invoke = { param($q, $p, $m) , @($rows) }.GetNewClosure() } }
        $old = & $mk @(@{ LockId = 'install'; Holder = 'caj-si-flow-abc:run-8'; HeartbeatUtc = $script:A3Now.AddMinutes(-40) })
        Get-SIUpdaterForceRunnerDead -Store $old -NowUtc $script:A3Now | Should -Match 'has not beaten for 40 minutes \(more than 15\)'
        $fresh = & $mk @(@{ LockId = 'install'; Holder = 'caj-si-flow-abc:run-8'; HeartbeatUtc = $script:A3Now.AddMinutes(-2) })
        Get-SIUpdaterForceRunnerDead -Store $fresh -NowUtc $script:A3Now | Should -Be ''
        Get-SIUpdaterForceRunnerDead -Store (& $mk @()) -NowUtc $script:A3Now | Should -Be ''
        Get-SIUpdaterForceRunnerDead -Store ([pscustomobject]@{ Invoke = { param($q, $p, $m) throw 'SQL down' } }) -NowUtc $script:A3Now | Should -Be ''
        Get-SIUpdaterForceRunnerDead -Store $null -NowUtc $script:A3Now | Should -Be ''
    }
    It 'the forced run hands its seams and its resource group to the wait (wiring)' {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterForce.ps1'))
        ([regex]::Matches($src, "Wait-SIUpdaterForceRunEnded -Store \`$Store [^\r\n]*-HungCheck \`$Seams\['HungCheck'\] -RunnerDead \`$Seams\['RunnerDead'\] -ResourceGroup \`$ResourceGroup -SubscriptionId \`$SubscriptionId")).Count | Should -Be 2
        $src | Should -Match 'Invoke-SIUpdaterHungStepGate -Store \$Store -RunId \$r'
    }
}
