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
      * THE FORCED RUN, in order: hold -> queue clear -> the product's cancel (marked forced) -> leftovers -> queue clear ->
        the update (only the signal's version, the fold on) -> read back -> queue clear -> ONE full run queued -> hold off ->
        the runner started -> the report; every way out releases the hold and reports "NOT updated: <why>"; never an update
        under a live worker; the leftovers stopped steps first, then the runner;
      * the runner honours the hold (live = held, past = a warning, unreadable = nothing held) and the cancel's run record
        (Outcome warning, ErrorClass force-cancelled, Reports si-flow-1207 / force-cancelled) is only sent for a forced cancel;
      * the closed lists carry force-cancelled (ErrorClass, CauseClass, its generic code, the catalogue);
      * #1520 (b): a full run that follows folds the update's one-step data sync -- nothing queued;
      * REAL SQL (the runner's SQL Server): the claim once per raisedAt, the queue clear's statements, the hold read back from
        the row, the full run queued once with the update's own step cancelled.
    Offline (seams / fakes) apart from the REAL-SQL block. PS 7.
#>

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
        $base = @{
            InstallKey = { 'inv-TESTKEY0123456789abcdefghij' }
            Deployed   = { $installed.V }.GetNewClosure()
            StopRun    = { param($A) $log.Add('stop:' + [string]$A.CancelEnv['SI_FLOW_CANCEL_FORCED'] + ':' + [string]$A.SkipUpdate + ':' + [string]$A.Apply); [pscustomobject]@{ Outcome = 'stopped'; Summary = 'stopped run run-8' } }.GetNewClosure()
            Leftovers  = { $log.Add('leftovers'); [pscustomobject]@{ Ok = $true; Stopped = @(); Still = @(); Lines = @() } }.GetNewClosure()
            Update     = { $log.Add(('update:{0}:{1}' -f [Environment]::GetEnvironmentVariable('SI_UPDATE_FULL_RUN_FOLLOWS'), $global:SI_UpdaterForce.Version)); $installed.V = $Version; 0 }.GetNewClosure()
            StartFlow  = { $log.Add('startflow'); 'caj-si-flow-full1' }.GetNewClosure()
            Report     = { param($Line, $FromV, $To) $log.Add('report:' + $Line) }.GetNewClosure()
        }
        foreach ($k in $Seams.Keys) { $base[$k] = $Seams[$k] }
        $rc = Invoke-SIUpdaterForceRun -Env $env -Store $Store -SubscriptionId 'sub-1' -ResourceGroup 'rg-si-cust' -AcrName 'acr' -Blocked $Blocked -Switches $Switches -Seams $base
        [pscustomobject]@{ Rc = @($rc)[-1]; Log = @($log); Row = $(if ($Store.Row) { $Store.Row | ConvertFrom-Json } else { $null }); Installed = $installed.V }
    }
    function script:Pos([string[]]$Log, [string]$Like, [int]$From = 0) { for ($i = $From; $i -lt $Log.Count; $i++) { if ($Log[$i] -like $Like) { return $i } }; -1 }
}

Describe 'the signal: force only from an environment signal, as the JSON boolean true' {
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
    }
    It 'the hold: live while holding / installing and ahead; past its time = nothing held and a warning; a final phase = nothing' {
        $h = Get-SIForceHoldState -State (New-SIForceStateValue -Version '3.1.60' -Phase 'holding' -HoldUntilUtc $script:Now.AddHours(1) | ConvertFrom-Json) -NowUtc $script:Now
        $h.Held | Should -BeTrue; $h.Text | Should -Match '^a forced update to 3\.1\.60 is being installed: no new pipeline run starts'
        (Get-SIForceHoldState -State (New-SIForceStateValue -Version '3.1.60' -Phase 'installing' -HoldUntilUtc $script:Now.AddMinutes(5) | ConvertFrom-Json) -NowUtc $script:Now).Held | Should -BeTrue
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
                     -Seams @{ Deployed = { '3.1.59' }; Start = { param($Ev) $script:SIFTStarted.Add($Ev); 'caj-si-updater-f9' } }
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
        $r = Invoke-SIUpdaterForceCheck -Env @{ SI_UPDATER_RING = '1' } -Store (New-ForceStore) -SubscriptionId 's' -ResourceGroup 'rg' -NowUtc $script:Now -Seams @{ InstallKey = { 'inv-x' } }
        $r.Action | Should -Be 'none'
        @($said | Where-Object { $_ -like 'WARNING: forced update: not checked -- *' }) | Should -Be @('WARNING: forced update: not checked -- HTTP 503')
        Mock Read-SIUpdaterForceSignal { [pscustomobject]@{ Signal = $null; Why = '' } }
        $said.Clear(); $null = Invoke-SIUpdaterForceCheck -Env @{ SI_UPDATER_RING = '1' } -Store (New-ForceStore) -SubscriptionId 's' -ResourceGroup 'rg' -NowUtc $script:Now -Seams @{ InstallKey = { 'inv-x' } }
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
        $run = { param($Seams, $Env = @{ SI_UPDATER_RING = '1' }) $said.Clear(); $null = Invoke-SIUpdaterForceCheck -Env $Env -Store (New-ForceStore) -SubscriptionId 's' -ResourceGroup 'rg' -NowUtc $script:Now -Seams $Seams; @($said | Where-Object { $_ -like 'WARNING: forced update: not checked*' }).Count }
        (& $run @{ InstallKey = { '' }; HasLicence = { $false }; Edition = { 'community' } }) | Should -Be 0 -Because 'the Community edition has no key by design'
        (& $run @{ InstallKey = { '' }; HasLicence = { $false }; Edition = { '' } } @{ SI_UPDATER_RING = '1'; SI_UPDATER_SOURCE = 'community' }) | Should -Be 0 -Because 'an install made before the edition tag says so in its job'
        (& $run @{ InstallKey = { '' }; HasLicence = { $true }; Edition = { 'community' } }) | Should -Be 1 -Because 'a licence is installed: its key must be there'
        (& $run @{ InstallKey = { '' }; HasLicence = { $false }; Edition = { 'pro' } }) | Should -Be 1 -Because 'a Pro install without its key warns'
        (& $run @{ InstallKey = { '' }; HasLicence = { $false }; Edition = { '' } }) | Should -Be 1 -Because 'an edition that is not known is not Community'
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

Describe 'THE FORCED RUN: hold, clear, cancel, leftovers, clear, update, read back, clear, ONE full run, release, report' {
    It 'in this order; the cancel is the product''s, marked forced, -SkipUpdate; the fold is on; ONE full run; the hold off BEFORE the runner starts' {
        $st = New-ForceStore
        $r = Invoke-Force -Store $st
        $r.Rc | Should -Be 0
        $l = $r.Log
        # each step found AFTER the one before it (the queue is cleared three times)
        $o = New-Object System.Collections.Generic.List[int]; $at = 0
        foreach ($want in 'phase:holding', 'clear', 'stop:1:True:True', 'leftovers', 'clear', 'phase:installing', 'update:1:3.1.60', 'clear', 'enqueue:pipeline:SecurityInsight update (forced)', 'phase:done', 'startflow', 'report:*') { $x = Pos $l $want $at; $o.Add($x); if ($x -ge 0) { $at = $x + 1 } }
        $o | Should -Not -Contain -1 -Because ($l -join ' | ')
        for ($i = 1; $i -lt $o.Count; $i++) { $o[$i] | Should -BeGreaterThan $o[$i - 1] -Because ($l -join ' | ') }
        @($l | Where-Object { $_ -like 'enqueue:*' }).Count | Should -Be 1
        @($l | Where-Object { $_ -like 'startflow' }).Count | Should -Be 1
        @($l | Where-Object { $_ -like 'report:*' })[0] | Should -Match '^report:3\.1\.60 installed \(from 3\.1\.59\) -- updated \+ full run started: one full pipeline run is queued \(queued\) and the pipeline runner started \(caj-si-flow-full1\)$'
        $r.Row.phase | Should -Be 'done'; [string]$r.Row.reportedUtc | Should -Not -BeNullOrEmpty
        [Environment]::GetEnvironmentVariable('SI_UPDATE_FULL_RUN_FOLLOWS') | Should -BeNullOrEmpty -Because 'the fold is for this update only'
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
    It 'after the cancel''s grace (timeout): the leftovers are stopped here, then the product''s cancel once more closes the record -- then the update' {
        $st = New-ForceStore
        $log = $st.Log; $n = @{ Stop = 0 }
        $stop = { param($A) $n.Stop++; $log.Add('stop' + $n.Stop + ':' + $A.TimeoutMinutes); if ($n.Stop -eq 1) { [pscustomobject]@{ Outcome = 'timeout'; Summary = 'not confirmed' } } else { [pscustomobject]@{ Outcome = 'nothing-to-stop'; Summary = 'run-8 reads Cancelled' } } }.GetNewClosure()
        $left = { $log.Add('leftovers'); [pscustomobject]@{ Ok = $true; Stopped = @('caj-si-identity/caj-si-identity-s1', 'caj-si-flow/caj-si-flow-runner'); Still = @(); Lines = @('stopped') } }.GetNewClosure()
        $r = Invoke-Force -Store $st -Seams @{ StopRun = $stop; Leftovers = $left }
        $r.Rc | Should -Be 0
        (Pos $r.Log 'stop1:30') | Should -BeLessThan (Pos $r.Log 'leftovers')
        (Pos $r.Log 'leftovers') | Should -BeLessThan (Pos $r.Log 'stop2:10')
        (Pos $r.Log 'stop2:10') | Should -BeLessThan (Pos $r.Log 'update:*')
    }
    It 'NEVER an update under a live worker: a leftover that cannot be stopped = NOT updated, the hold released, the update never run' {
        $st = New-ForceStore
        $left = { [pscustomobject]@{ Ok = $false; Stopped = @(); Still = @('caj-si-identity-worker caj-si-identity-worker-w9'); Lines = @() } }
        $r = Invoke-Force -Store $st -Seams @{ Leftovers = $left }
        $r.Rc | Should -Be 1
        @($r.Log | Where-Object { $_ -like 'update:*' }).Count | Should -Be 0
        @($r.Log | Where-Object { $_ -like 'enqueue:*' -or $_ -eq 'startflow' }).Count | Should -Be 0 -Because 'no run is started beside a live worker'
        @($r.Log | Where-Object { $_ -like 'report:*' })[0] | Should -Match '^report:NOT updated: a live worker could not be stopped \(caj-si-identity-worker caj-si-identity-worker-w9\)'
        $r.Row.phase | Should -Be 'not-updated' -Because 'the hold is released on every way out'
        (Get-SIForceHoldState -State $r.Row).Held | Should -BeFalse
    }
    It 'the run record could not be read (refused-run-unread): NOT updated, nothing installed, hold released' {
        $st = New-ForceStore
        $r = Invoke-Force -Store $st -Seams @{ StopRun = { param($A) [pscustomobject]@{ Outcome = 'refused-run-unread'; Summary = 'the run record could not be read' } } }
        $r.Rc | Should -Be 1
        @($r.Log | Where-Object { $_ -like 'update:*' }).Count | Should -Be 0
        $r.Row.phase | Should -Be 'not-updated'
    }
    It 'ONLY the signal''s version from the ring''s signed manifest: a manifest that serves another one installs nothing -- NOT updated with why' {
        $st = New-ForceStore
        $upd = { $global:SI_UpdaterForce.Refused = 'the ring''s signed manifest serves 3.1.61, not the 3.1.60 the force names -- nothing was installed'; 0 }
        $r = Invoke-Force -Store $st -Seams @{ Update = $upd }
        $r.Rc | Should -Be 1
        # the run it cancelled is replaced: ONE full run on the version it runs (never an install left without its run)
        @($r.Log | Where-Object { $_ -like 'enqueue:*' }).Count | Should -Be 1
        @($r.Log | Where-Object { $_ -eq 'startflow' }).Count | Should -Be 1
        @($r.Log | Where-Object { $_ -like 'report:*' })[0] | Should -Match "^report:NOT updated: the ring's signed manifest serves 3\.1\.61, not the 3\.1\.60.* -- the run it cancelled is replaced: one full pipeline run is queued"
        $r.Row.phase | Should -Be 'not-updated'
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterInvardia.ps1'))
        $u | Should -Match ([regex]::Escape('(Compare-SIInvardiaVersion "$($code.Version)" $fv) -ne 0'))
        $u.IndexOf('$global:SI_UpdaterForce.Refused = $fWhy') | Should -BeLessThan $u.IndexOf('$pkg = & $fetchCode $code $Work') -Because 'refused before anything is downloaded'
    }
    It 'nothing was cancelled (no run was going) and the update did not install: NOT updated, NO run started (nothing to replace)' {
        $st = New-ForceStore
        $r = Invoke-Force -Store $st -Seams @{ StopRun = { param($A) [pscustomobject]@{ Outcome = 'nothing-to-stop'; Summary = 'no pipeline run is running' } }; Update = { 1 } }
        $r.Rc | Should -Be 1
        @($r.Log | Where-Object { $_ -like 'enqueue:*' -or $_ -eq 'startflow' }).Count | Should -Be 0
        $r.Row.phase | Should -Be 'not-updated'
    }
    It 'an update that did not install (read back) after a cancel: NOT updated, the cancelled run replaced by ONE full run, hold released' {
        $st = New-ForceStore
        $r = Invoke-Force -Store $st -Seams @{ Update = { 1 } }
        $r.Rc | Should -Be 1
        @($r.Log | Where-Object { $_ -like 'report:*' })[0] | Should -Match '^report:NOT updated: the update ended with exit code 1 and this install still runs 3\.1\.59'
        @($r.Log | Where-Object { $_ -like 'enqueue:*' }).Count | Should -Be 1
        (Pos $r.Log 'enqueue:*') | Should -BeLessThan (Pos $r.Log 'startflow')
        $r.Row.phase | Should -Be 'not-updated'
    }
    It 'a throw anywhere after the hold: NOT updated, the hold released, the process variable of the fold gone' {
        $st = New-ForceStore
        $r = Invoke-Force -Store $st -Seams @{ Update = { throw 'the roll broke' } }
        $r.Rc | Should -Be 1
        $r.Row.phase | Should -Be 'not-updated'
        @($r.Log | Where-Object { $_ -like 'report:*' })[0] | Should -Match 'the roll broke'
        [Environment]::GetEnvironmentVariable('SI_UPDATE_FULL_RUN_FOLLOWS') | Should -BeNullOrEmpty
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

Describe 'the leftovers: steps / workers first, then the runner, read back' {
    BeforeAll {
        function script:New-LeftWorld([switch]$NeverStop) {
            $w = [pscustomobject]@{ Calls = (New-Object System.Collections.Generic.List[string]); Never = [bool]$NeverStop; Clock = $script:Now
                Ex = @{ 'caj-si-flow' = @([pscustomobject]@{ name = 'caj-si-flow-runner'; properties = [pscustomobject]@{ status = 'Running'; startTime = $script:Now.AddHours(-3).ToString('o'); endTime = $null } })
                        'caj-si-identity-worker' = @([pscustomobject]@{ name = 'caj-si-identity-worker-w1'; properties = [pscustomobject]@{ status = 'Running'; startTime = $script:Now.AddHours(-1).ToString('o'); endTime = $null } })
                        'caj-si-heartbeat' = @([pscustomobject]@{ name = 'caj-si-heartbeat-h1'; properties = [pscustomobject]@{ status = 'Running'; startTime = $script:Now.ToString('o'); endTime = $null } })
                        'caj-si-updater' = @() } }
            $arm = {
                param([string]$Method, [string]$Path, $Body)
                $w.Calls.Add("$Method $Path")
                $p = $Path -replace '\?.*$', ''
                if ($Method -eq 'GET' -and $p -match '/jobs$') { return [pscustomobject]@{ value = @(foreach ($k in $w.Ex.Keys) { [pscustomobject]@{ name = $k } }) } }
                if ($Method -eq 'GET' -and $p -match '/jobs/([^/]+)/executions$') { return [pscustomobject]@{ value = @($w.Ex[$Matches[1]]) } }
                if ($Method -eq 'POST' -and $p -match '/jobs/([^/]+)/executions/([^/]+)/stop$') {
                    $j = $Matches[1]; $x = $Matches[2]
                    if (-not $w.Never) { foreach ($e in @($w.Ex[$j] | Where-Object { $_.name -eq $x })) { $e.properties.status = 'Stopped'; $e.properties.endTime = $w.Clock.ToString('o') } }
                    return $null
                }
                throw "unexpected ARM call: $Method $Path"
            }.GetNewClosure()
            $w | Add-Member -NotePropertyName Arm -NotePropertyValue $arm
            $w
        }
    }
    It 'stops the worker before the runner, never a job that is not a step of a run (the heartbeat), and reads back none executing' {
        $w = New-LeftWorld
        $r = Stop-SIUpdaterForceLeftovers -Arm $w.Arm -SubscriptionId 'sub-1' -ResourceGroup 'rg-si' -Sleep { param($s) } -Now { $script:Now }
        $r.Ok | Should -BeTrue
        $stops = @($w.Calls | Where-Object { $_ -like 'POST*' })
        $stops.Count | Should -Be 2
        $stops[0] | Should -Match '/caj-si-identity-worker/executions/caj-si-identity-worker-w1/stop\?api-version='
        $stops[1] | Should -Match '/caj-si-flow/executions/caj-si-flow-runner/stop\?api-version='
        @($w.Calls | Where-Object { $_ -match 'heartbeat.*stop' }).Count | Should -Be 0
    }
    It 'executions that never stop: NOT ok after the limit, each named (the caller never updates)' {
        $w = New-LeftWorld -NeverStop
        $clock = @{ T = $script:Now }
        $r = Stop-SIUpdaterForceLeftovers -Arm $w.Arm -SubscriptionId 'sub-1' -ResourceGroup 'rg-si' -Minutes 2 -PollSeconds 60 -Sleep { param($s) $clock.T = $clock.T.AddSeconds($s) }.GetNewClosure() -Now { $clock.T }.GetNewClosure()
        $r.Ok | Should -BeFalse
        ($r.Still -join ', ') | Should -Match 'caj-si-identity-worker caj-si-identity-worker-w1'
        ($r.Still -join ', ') | Should -Match 'caj-si-flow caj-si-flow-runner'
        @($w.Calls | Where-Object { $_ -like 'POST*' }).Count | Should -Be 2 -Because 'each execution is asked to stop once'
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
    It 'sent ONLY by a cancel marked forced (SI_FLOW_CANCEL_FORCED=1) that cancelled -- the forced path marks its cancel' {
        $f = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\flow\Invoke-SIJobFlowRun.ps1'))
        $f | Should -Match ([regex]::Escape("if (`$cx.Outcome -eq 'Cancelled' -and `"`$env:SI_FLOW_CANCEL_FORCED`" -in @('1', 'true', 'yes')) {"))
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterForce.ps1'))
        $u | Should -Match ([regex]::Escape("CancelEnv = @{ SI_FLOW_CANCEL_FORCED = '1' }"))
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
    It 'the update script passes it from SI_UPDATE_FULL_RUN_FOLLOWS (set only by the forced path, for its own update)' {
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Invoke-SIContainerUpdate.ps1'))
        $u | Should -Match ([regex]::Escape("-FullRunFollows:(`"`$([Environment]::GetEnvironmentVariable('SI_UPDATE_FULL_RUN_FOLLOWS'))`".Trim() -eq '1')"))
        $f = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterForce.ps1'))
        $f | Should -Match ([regex]::Escape("[Environment]::SetEnvironmentVariable('SI_UPDATE_FULL_RUN_FOLLOWS', '1')"))
        $f | Should -Match ([regex]::Escape("finally { [Environment]::SetEnvironmentVariable('SI_UPDATE_FULL_RUN_FOLLOWS', `$null) }"))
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
            Invoke-SIForceClaim -Invoke $seam -RaisedAt '2026-11-30T09:00:00Z' -Value (New-SIForceStateValue -RaisedAt '2026-11-30T09:00:00Z' -Version '3.1.61' -Phase 'started' -StartedUtc ([datetime]::UtcNow) -Attempts 1) | Should -BeTrue
            (Read-SIForceState -Invoke $seam).version | Should -Be '3.1.61'
            # the hold, read back as the runner reads it
            $null = Save-SIForceState -Invoke $seam -Value (New-SIForceStateValue -RaisedAt '2026-11-30T09:00:00Z' -Version '3.1.61' -Phase 'holding' -HoldUntilUtc ([datetime]::UtcNow.AddHours(1)))
            (Read-SIForceUpdateHold -Invoke $seam).Held | Should -BeTrue
            $null = Save-SIForceState -Invoke $seam -Value (New-SIForceStateValue -RaisedAt '2026-11-30T09:00:00Z' -Version '3.1.61' -Phase 'done')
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
        . (Join-Path $script:SIRoot 'engine\_shared\SI-RunnerSettings.ps1')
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
    It 'the runner started WITHOUT the job''s own database settings (an execution template replaced them): named, and nothing is run' {
        $job = [pscustomobject]@{ properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'flow'; env = @(
            [pscustomobject]@{ name = 'SI_ProSqlServer'; value = 'srv' }, [pscustomobject]@{ name = 'SI_CFG_SI_ProSqlDatabase'; value = 'db' }, [pscustomobject]@{ name = 'SI_FLOW_TRIGGER'; value = 'schedule' }) }) } } }
        $only = @{ SI_FLOW_FORCE = '1'; SI_FLOW_TRIGGER = 'manual' }
        $m = @(Get-SIRunnerMissingSettings -Job $job -Present { param($n) $only[$n] }.GetNewClosure())
        $m | Should -Be @('SI_ProSqlServer', 'SI_CFG_SI_ProSqlDatabase')
        (Get-SIRunnerMissingSettingsLine -Missing $m) | Should -Match 'NOTHING is run'
        $all = @{ SI_ProSqlServer = 'srv'; SI_CFG_SI_ProSqlDatabase = 'db' }
        @(Get-SIRunnerMissingSettings -Job $job -Present { param($n) $all[$n] }.GetNewClosure()).Count | Should -Be 0
        @(Get-SIRunnerMissingSettings -Job $null).Count | Should -Be 0 -Because 'a job that cannot be read changes nothing'
        $f = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\flow\Invoke-SIJobFlowRun.ps1'))
        $f.IndexOf('$rsMiss = @(Get-SIRunnerMissingSettings -Job $ownJob)') | Should -BeGreaterThan 0
        $f.IndexOf('$rsMiss = @(Get-SIRunnerMissingSettings -Job $ownJob)') | Should -BeLessThan $f.IndexOf('$runStore = New-SIJobFlowBlobStore') -Because 'it refuses before a run record is kept anywhere else'
    }
}

Describe 'review 3.1.60: a dead forced updater, only the pipeline''s executions, the fold, the runner''s settings' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'engine\_shared\SI-RunnerSettings.ps1')
        $script:Map = [pscustomobject]@{ Jobs = [ordered]@{ 'identity' = [pscustomobject]@{ NeverInFlow = $false }; 'ptc' = [pscustomobject]@{ NeverInFlow = $false }; 'config-backup' = [pscustomobject]@{ NeverInFlow = $true }; 'job-requests' = [pscustomobject]@{ NeverInFlow = $true } } }
    }
    It 'a hold left by a forced updater that DIED (holding / installing, no updater runs): released, reported once, ONE full run on the running version' {
        foreach ($ph in 'holding', 'installing') {
            $st = New-ForceStore -Row (New-SIForceStateValue -RaisedAt $script:Raised -Version '3.1.60' -Phase $ph -HoldUntilUtc $script:Now.AddHours(5) -Attempts 1)
            $log = $st.Log; $rep = New-Object System.Collections.Generic.List[string]
            $seams = @{ UpdaterExecutions = { @() }; Signal = { Sig }; InstallKey = { 'inv-x' }; Deployed = { '3.1.59' }; StartFlow = { $log.Add('startflow'); 'caj-si-flow-r1' }.GetNewClosure(); Start = { throw 'never a forced start here' }; Report = { param($l, $f, $t) $rep.Add($l) }.GetNewClosure() }
            $r = Invoke-SIUpdaterForceCheck -Store $st -SubscriptionId 's' -ResourceGroup 'rg' -Seams $seams -NowUtc $script:Now
            $r.Action | Should -Be 'recovered'
            $o = New-Object System.Collections.Generic.List[int]; $at = 0
            foreach ($want in 'phase:not-updated', 'clear', 'enqueue:pipeline:SecurityInsight update (forced)', 'startflow') { $x = Pos @($log) $want $at; $o.Add($x); if ($x -ge 0) { $at = $x + 1 } }
            $o | Should -Not -Contain -1 -Because (@($log) -join ' | ')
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
    It 'only the pipeline''s jobs are stopped as leftovers: never the image check, the config backup, the job requests, the updater, the heartbeat; no map = none' {
        foreach ($yes in 'caj-si-identity', 'caj-si-identity-worker', 'caj-si-ptc-producer', 'caj-si-raworker-detailed', 'caj-si-raworker-summary') { Test-SIUpdaterForcePipelineJob -Name $yes -Map $script:Map | Should -BeTrue -Because $yes }
        foreach ($no in 'caj-si-image-check', 'caj-si-config-backup', 'caj-si-job-requests', 'caj-si-updater', 'caj-si-heartbeat', 'caj-si-signin-methods', 'caj-si-support-grant', 'caj-si-mail', 'other') { Test-SIUpdaterForcePipelineJob -Name $no -Map $script:Map | Should -BeFalse -Because $no }
        Test-SIUpdaterForcePipelineJob -Name 'caj-si-identity' -Map $null | Should -BeFalse
        $w = New-LeftWorld
        foreach ($k in 'caj-si-image-check', 'caj-si-config-backup') { $w.Ex[$k] = @([pscustomobject]@{ name = "$k-x1"; properties = [pscustomobject]@{ status = 'Running'; startTime = $script:Now.AddMinutes(-2).ToString('o'); endTime = $null } }) }
        # a worker that started long before the cancelled run is not the run's
        $w.Ex['caj-si-ptc-worker'] = @([pscustomobject]@{ name = 'caj-si-ptc-worker-old'; properties = [pscustomobject]@{ status = 'Running'; startTime = $script:Now.AddHours(-9).ToString('o'); endTime = $null } })
        $r = Stop-SIUpdaterForceLeftovers -Arm $w.Arm -SubscriptionId 'sub-1' -ResourceGroup 'rg-si' -Map $script:Map -RunStartedUtc $script:Now.AddHours(-4) -Sleep { param($s) } -Now { $script:Now }
        $r.Ok | Should -BeTrue
        $stops = @($w.Calls | Where-Object { $_ -like 'POST*' })
        @($stops | Where-Object { $_ -match 'image-check|config-backup|heartbeat|updater|ptc-worker-old' }).Count | Should -Be 0 -Because ($stops -join ' | ')
        @($stops | Where-Object { $_ -match 'caj-si-identity-worker-w1/stop' }).Count | Should -Be 1
        @($stops | Where-Object { $_ -match 'caj-si-flow-runner/stop' }).Count | Should -Be 1
    }
    It 'the record reads ended (nothing-to-stop): the pipeline set''s executions are STILL read and a leftover stopped before the install (review B#3)' {
        $st = New-ForceStore
        $r = Invoke-Force -Store $st -Seams @{ StopRun = { param($A) [pscustomobject]@{ Outcome = 'nothing-to-stop'; Summary = 'no pipeline run is running' } } }
        $r.Rc | Should -Be 0
        (Pos $r.Log 'leftovers') | Should -BeGreaterThan -1
        (Pos $r.Log 'leftovers') | Should -BeLessThan (Pos $r.Log 'update:*')
        $r.Log | Should -Contain 'startflow'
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
    It 'the runner''s settings check: a setting the job carries EMPTY is not missing; one with a value or a secret reference is' {
        $job = [pscustomobject]@{ properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'flow'; env = @(
            [pscustomobject]@{ name = 'SI_ProSqlServer'; value = '' }, [pscustomobject]@{ name = 'SI_ProSqlDatabase'; secretRef = 'pro-db' }, [pscustomobject]@{ name = 'SI_CFG_SI_ProSqlServer'; value = 'srv' }) }) } } }
        @(Get-SIRunnerMissingSettings -Job $job -Present { param($n) '' }) | Should -Be @('SI_ProSqlDatabase', 'SI_CFG_SI_ProSqlServer')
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
    It 'B#2: the forced cancel is confirmed by the SAME pipeline set the leftovers use, the run''s own executions' {
        $st = New-ForceStore
        $seen = @{}
        $r = Invoke-Force -Store $st -Seams @{ StopRun = { param($A) $seen.A = $A; [pscustomobject]@{ Outcome = 'stopped'; Summary = 'stopped run run-8' } }.GetNewClosure() }
        $r.Rc | Should -Be 0
        $seen.A.OnlyRunExecutions | Should -BeTrue
        $seen.A.StepFilter | Should -BeOfType [scriptblock]
        foreach ($no in 'caj-si-config-backup', 'caj-si-job-requests', 'caj-si-image-check', 'caj-si-updater') { [bool](& $seen.A.StepFilter $no) | Should -BeFalse -Because $no }
        [bool](& $seen.A.StepFilter 'caj-si-identity') | Should -BeTrue
        [bool](& $seen.A.StepFilter 'caj-si-raworker-0') | Should -BeTrue
    }
    It 'B#3: a young wake-up of the runner while no step executes is not a leftover; the runner of a run is' {
        $w = New-LeftWorld
        $w.Ex['caj-si-identity-worker'] = @()
        $w.Ex['caj-si-flow'] = @([pscustomobject]@{ name = 'caj-si-flow-wake'; properties = [pscustomobject]@{ status = 'Running'; startTime = $script:Now.AddMinutes(-2).ToString('o'); endTime = $null } })
        $r = Stop-SIUpdaterForceLeftovers -Arm $w.Arm -SubscriptionId 'sub-1' -ResourceGroup 'rg-si' -Sleep { param($s) } -Now { $script:Now }
        $r.Ok | Should -BeTrue
        @($w.Calls | Where-Object { $_ -like 'POST*' }).Count | Should -Be 0
        $w2 = New-LeftWorld
        $r2 = Stop-SIUpdaterForceLeftovers -Arm $w2.Arm -SubscriptionId 'sub-1' -ResourceGroup 'rg-si' -Sleep { param($s) } -Now { $script:Now }
        @($w2.Calls | Where-Object { $_ -match 'caj-si-flow-runner/stop' }).Count | Should -Be 1
    }
}
