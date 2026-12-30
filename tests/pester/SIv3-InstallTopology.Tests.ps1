#Requires -Version 5.1
<#
    DATA-SI3-043 (Invardia ruling 2026-12-22 Q1; framework DATA-IN-SQL-1 point 1: an environment value holds only a bootstrap
    pointer). WHERE the install's parts are -- the jobs' subscription and resource group, the storage account, the workspace,
    the data collection endpoint / rule group, the registry and its build pool, the web app / MCP server / updater names --
    lives in the install record (cfg.InstallState 'InstallNames'), read through ONE reader (engine\_shared\SI-InstallNames.ps1
    Get-SIInstallTopology), written only by setup and the updater. What these tests keep true:
      * every reader takes the value from the record, also when the process environment names ANOTHER value;
      * the settings move imports what the jobs carry once (fill only), holds on a difference with nothing written, and does
        nothing again once moved;
      * the web app's header reads the record (HeaderFallbackTests), the guard's moved names are on no allowed class
        (SIv3-DataInSql.Guard).
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\_shared\SI-InstallNames.ps1')
    . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterDataMove.ps1')
    function script:Read-SI([string]$Rel) { [IO.File]::ReadAllText((Join-Path $script:SIRoot $Rel)) }
    # the process environment carries OTHER values than the record: a reader that still read it would answer them
    $script:EnvTrap = [ordered]@{
        SI_FLOW_SUBSCRIPTIONID = 'sub-from-env'; SI_FLOW_RESOURCEGROUP = 'rg-from-env'; SI_JOBS_SUBSCRIPTIONID = 'sub-from-env'; SI_JOBS_RESOURCEGROUP = 'rg-from-env'
        SI_STORAGE_ACCOUNT = 'stfromenv'; SI_WORKSPACE_RESOURCEID = '/subscriptions/sub-from-env/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law-env'
        SI_UPDATER_ACR = 'acrfromenv'; SI_UPDATER_ACR_AGENT_POOL = 'pool-from-env'; SI_UPDATER_WEB_APP = 'ca-si-from-env'; SI_UPDATER_MCP_APP = 'ca-si-mcp-env'
        SI_UPDATER_WORKSPACE_RESOURCE_ID = '/subscriptions/sub-from-env/x'; SI_PLATFORM_CONFIG = 'off'
    }
    $script:SavedEnv = @{}; foreach ($n in $script:EnvTrap.Keys) { $script:SavedEnv[$n] = [Environment]::GetEnvironmentVariable($n); [Environment]::SetEnvironmentVariable($n, $script:EnvTrap[$n]) }
    $script:SavedRecord = $global:SI_InstallNames
    $script:Record = [pscustomobject]@{ web = 'ca-si-management'; mcp = 'ca-si-mcp'; updater = 'caj-si-updater'
        jobsSubscriptionId = '00000000-0000-0000-0000-0000000000c1'; jobsResourceGroup = 'rg-rec'; storageAccount = 'strec'; workspaceResourceId = '/subscriptions/00000000-0000-0000-0000-0000000000c4/resourceGroups/rg-rec/providers/Microsoft.OperationalInsights/workspaces/law-rec'
        acr = 'acrrec'; acrAgentPool = 'pool-rec' }

    # cfg.InstallState 'InstallNames' in memory, with the move's one-key merge (JSON_MODIFY) and its result rows
    function script:New-RecordStore([string]$Value = '', [switch]$NoReadBack) {
        $st = [pscustomobject]@{ Value = $Value; Merges = (New-Object System.Collections.Generic.List[string]); Results = 0; NoReadBack = [bool]$NoReadBack }
        $inv = {
            param([string]$sql, $p, [string]$mode)
            if ($sql -match 'JSON_MODIFY') {
                $o = if ($st.Value) { $st.Value | ConvertFrom-Json } else { [pscustomobject]@{} }
                $k = ([string]$p['Key']).Substring(2)
                if (-not $st.NoReadBack) { $o | Add-Member -NotePropertyName $k -NotePropertyValue ([string]$p['KeyValue']) -Force }
                $st.Value = ($o | ConvertTo-Json -Compress); $st.Merges.Add($k); return
            }
            if ($sql -match 'INSERT cfg\.DataMoveResult') { $st.Results++; return }
            if ($sql -match "N'InstallNames'") { if ($st.Value) { return , @([pscustomobject]@{ Value = $st.Value }) } else { return , @() } }
            , @()
        }.GetNewClosure()
        [pscustomobject]@{ Name = 'fake'; Invoke = $inv; State = $st }
    }
    function script:New-Job([string]$Name, [hashtable]$Env) {
        $e = @(foreach ($k in $Env.Keys) { [pscustomobject]@{ name = $k; value = $Env[$k] } })
        [pscustomobject]@{ name = $Name; properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = $Name; env = $e }) } } }
    }
    $script:Jobs = @(
        (New-Job 'caj-si-flow' @{ SI_ENGINE = 'flow'; SI_FLOW_SUBSCRIPTIONID = '00000000-0000-0000-0000-0000000000c5'; SI_FLOW_RESOURCEGROUP = 'rg-si'; SI_STORAGE_ACCOUNT = 'stsi'; SI_WORKSPACE_RESOURCEID = '/subscriptions/00000000-0000-0000-0000-0000000000c5/resourceGroups/rg-si/providers/Microsoft.OperationalInsights/workspaces/law-si' })
        (New-Job 'caj-si-endpoint' @{ SI_ENGINE = 'endpoint'; SI_JOBS_SUBSCRIPTIONID = '00000000-0000-0000-0000-0000000000c5'; SI_JOBS_RESOURCEGROUP = 'RG-SI'; SI_STORAGE_ACCOUNT = 'stsi'; SI_DCE_NAME = 'dce-si'; SI_DCR_RESOURCEGROUP = 'rg-si' })
        (New-Job 'caj-si-updater' @{ SI_UPDATER_SUBSCRIPTION_ID = '00000000-0000-0000-0000-0000000000c5'; SI_UPDATER_RESOURCE_GROUP = 'rg-si'; SI_UPDATER_ACR = 'acrsi'; SI_UPDATER_WEB_APP = 'ca-si-management'; SI_UPDATER_JOB_NAME = 'caj-si-updater' })
    )
}

AfterAll {
    foreach ($n in $script:SavedEnv.Keys) { [Environment]::SetEnvironmentVariable($n, $script:SavedEnv[$n]) }
    $global:SI_InstallNames = $script:SavedRecord
}

Describe 'THE ONE READER: Get-SIInstallTopology' -Tag 'none' {
    BeforeEach { $global:SI_InstallNames = $null }
    It 'answers the record (given, else the process''s), never the environment; nothing recorded = ''''; an unknown key throws' {
        Get-SIInstallTopology -Key jobsSubscriptionId -Record $script:Record | Should -BeExactly '00000000-0000-0000-0000-0000000000c1'
        Get-SIInstallTopology -Key storageAccount | Should -BeExactly '' -Because 'no record: never SI_STORAGE_ACCOUNT'
        $global:SI_InstallNames = $script:Record
        Get-SIInstallTopology -Key jobsResourceGroup | Should -BeExactly 'rg-rec'
        Get-SIInstallTopology -Key acr | Should -BeExactly 'acrrec'
        Get-SIInstallTopology -Key jobsSubscriptionId -Record '{"jobsSubscriptionId":" 00000000-0000-0000-0000-0000000000c2 "}' | Should -BeExactly '00000000-0000-0000-0000-0000000000c2'
        { Get-SIInstallTopology -Key 'jobSubscription' } | Should -Throw '*unknown key*'
    }
    It 'with a store and no record loaded: reads cfg.InstallState once and keeps it for the process' {
        $s = New-RecordStore -Value '{"jobsSubscriptionId":"00000000-0000-0000-0000-0000000000c3","storageAccount":"stdb"}'
        Get-SIInstallTopology -Key jobsSubscriptionId -Store $s | Should -BeExactly '00000000-0000-0000-0000-0000000000c3'
        $global:SI_InstallNames.storageAccount | Should -BeExactly 'stdb'
        Get-SIInstallTopology -Key storageAccount | Should -BeExactly 'stdb'
    }
    It 'the key list names every job value it replaces; setup''s table gives the keys it knows' {
        $k = Get-SIInstallTopologyKeys
        @($k.Keys) | Should -Be @('jobsSubscriptionId', 'jobsResourceGroup', 'storageAccount', 'workspaceResourceId', 'dceName', 'dcrResourceGroup', 'acr', 'acrAgentPool', 'updaterSubscriptionId', 'updaterResourceGroup', 'updaterTenantId')
        @($k['jobsSubscriptionId']) | Should -Be @('SI_FLOW_SUBSCRIPTIONID', 'SI_JOBS_SUBSCRIPTIONID')
        $t = Get-SIInstallTopologyNamesFrom -Table @{ SI_Bootstrap_SubscriptionId = 's'; SI_Bootstrap_ResourceGroupName = 'rg'; SI_StorageAccount = 'st'; SI_Bootstrap_AcrName = ''; SI_DceName = 'dce' }
        $t['jobsSubscriptionId'] | Should -Be 's'; $t['jobsResourceGroup'] | Should -Be 'rg'; $t['storageAccount'] | Should -Be 'st'; $t['dceName'] | Should -Be 'dce'
        $t.ContainsKey('acr') | Should -BeFalse -Because 'an empty value is left out'
    }
    It 'the app / job names: the record, else today''s name -- SI_UPDATER_WEB_APP / _MCP_APP in the environment change nothing' {
        Get-SIInstallName -Role web | Should -BeExactly 'ca-si-management'
        Get-SIInstallName -Role mcp | Should -BeExactly 'ca-si-mcp'
        Get-SIInstallName -Role web -Record @{ web = 'ca-si-web' } | Should -BeExactly 'ca-si-web'
    }
    It 'the settings layer keeps the record it reads as this process''s record (Set-SIInstallWiringGlobals)' {
        $s = New-RecordStore -Value '{"jobsResourceGroup":"rg-layer"}'
        $null = Set-SIInstallWiringGlobals -Store $s
        Get-SIInstallTopology -Key jobsResourceGroup | Should -BeExactly 'rg-layer'
    }
}

Describe '3.1.116: the lists are read the same from ANOTHER script (an engine a container starts)' {
    It 'loaded in one script and read from another (as container\Start-SIInContainer.ps1 loads it and an engine reads it): the value, the format check, the wiring' {
        # PowerShell resolves $script: at run time, in the CALLING script: the engine finds the functions loaded and skips its own load
        $checker = Join-Path $TestDrive 'read-topology.ps1'
        Set-Content -LiteralPath $checker -Encoding utf8 -Value @'
$global:SI_InstallNames = [pscustomobject]@{ acr = 'acrrec'; storageAccount = 'Not A Name'; ledgerSqlServer = 'sql-si' }
$o = [ordered]@{ Acr = ''; Bad = 'x'; Keys = 0; Wiring = ''; Error = '' }
try {
    $o.Acr = Get-SIInstallTopology -Key acr
    $o.Bad = Get-SIInstallTopology -Key storageAccount 3>$null
    $o.Keys = @((Get-SIInstallTopologyKeys).Keys).Count
    $o.Wiring = [string](Get-SIInstallWiringKeys)['ledgerSqlServer']
} catch { $o.Error = $_.Exception.Message }
[pscustomobject]$o | ConvertTo-Json -Compress
'@
        $cmd = ". '{0}'; & '{1}'" -f (Join-Path $script:SIRoot 'engine\_shared\SI-InstallNames.ps1').Replace("'", "''"), $checker.Replace("'", "''")
        $out = @(& pwsh -NoProfile -NonInteractive -Command $cmd 2>&1 | ForEach-Object { [string]$_ })
        $line = @($out | Where-Object { $_.TrimStart().StartsWith('{') }) | Select-Object -Last 1
        $line | Should -Not -BeNullOrEmpty -Because ($out -join ' | ')
        $r = $line | ConvertFrom-Json
        $r.Error | Should -BeExactly ''
        $r.Acr | Should -BeExactly 'acrrec'
        $r.Bad | Should -BeExactly '' -Because 'a value that does not fit is refused there too'
        $r.Keys | Should -Be 11; $r.Wiring | Should -BeExactly 'SI_LedgerSqlServer'
    }
    It 'the container start loads this file before it starts the engine (the route), and no list of it is a $script: constant' {
        (Read-SI 'launcher\_lib\Publish-LauncherTranscript.ps1') | Should -Match 'SI-InstallNames\.ps1'
        (Read-SI 'container\Start-SIInContainer.ps1') | Should -Match 'Publish-LauncherTranscript\.ps1'
        $code = @((Read-SI 'engine\_shared\SI-InstallNames.ps1') -split "`r?`n" | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
        $code | Should -Not -Match '\$script:SIInstall(TopologyKeys|TopologyRules|TopologyGuid|TopologyRg|WiringKeys)\b'
    }
}

Describe 'every reader takes the value from the record, never the job''s environment' {
    BeforeEach { $global:SI_InstallNames = $script:Record }
    AfterEach { $global:SI_InstallNames = $null }
    It 'data out and the paused-build guard: where the jobs are' {
        . (Join-Path $script:SIRoot 'engine\data-out\SI-DataOutJob.ps1')
        . (Join-Path $script:SIRoot 'engine\pro-data\_shared\SI-DataPausedBuild.ps1')
        $d = Get-SIDataOutJobTarget
        $d.SubscriptionId | Should -BeExactly '00000000-0000-0000-0000-0000000000c1'; $d.ResourceGroup | Should -BeExactly 'rg-rec'
        $p = Get-SIDataPausedBuildTarget
        $p.Base | Should -BeExactly '/subscriptions/00000000-0000-0000-0000-0000000000c1/resourceGroups/rg-rec/providers/Microsoft.App/jobs'
        (Get-SIDataPausedBuildTarget -Record @{}).Base | Should -BeExactly '' -Because 'an empty record knows nothing -- and the environment is not asked'
    }
    It 'the heartbeat''s ARM scope and the run-health subscription' {
        . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
        $saved = @{ Sub = $global:SI_AzSubscriptionId; Rg = $global:SI_Bootstrap_ResourceGroupName; Ws = $global:SI_WorkspaceResourceId }
        try {
            $global:SI_AzSubscriptionId = $null; $global:SI_Bootstrap_ResourceGroupName = $null; $global:SI_WorkspaceResourceId = $null
            $a = Get-SIHeartbeatArmScope
            $a.Sub | Should -BeExactly '00000000-0000-0000-0000-0000000000c1'; $a.Rg | Should -BeExactly 'rg-rec'
            . (Join-Path $script:SIRoot 'engine\asset-profiling\shared\Send-SIRunHealthRow.ps1')
            Resolve-SIRunHealthSubscriptionId | Should -BeExactly '00000000-0000-0000-0000-0000000000c4' -Because 'the record''s workspace names its subscription first'
        } finally { $global:SI_AzSubscriptionId = $saved.Sub; $global:SI_Bootstrap_ResourceGroupName = $saved.Rg; $global:SI_WorkspaceResourceId = $saved.Ws }
    }
    It 'the performance samples: where the jobs are; no record = the settings, and the environment is not asked' {
        . (Join-Path $script:SIRoot 'engine\_shared\SI-PerfSample.ps1')
        $saved = @{ Sub = $global:SI_AzSubscriptionId; Rg = $global:SI_Bootstrap_ResourceGroupName }
        try {
            $global:SI_AzSubscriptionId = 'sub-setting'; $global:SI_Bootstrap_ResourceGroupName = 'rg-setting'
            $t = Get-SIPerfSampleTargets
            $t.Sub | Should -BeExactly '00000000-0000-0000-0000-0000000000c1'; $t.Rg | Should -BeExactly 'rg-rec'
            $global:SI_InstallNames = [pscustomobject]@{ web = 'ca-si-management' }
            $t = Get-SIPerfSampleTargets
            $t.Sub | Should -BeExactly 'sub-setting'; $t.Rg | Should -BeExactly 'rg-setting'
            $global:SI_AzSubscriptionId = $null; $global:SI_Bootstrap_ResourceGroupName = $null
            $t = Get-SIPerfSampleTargets
            $t.Sub | Should -BeExactly ''; $t.Rg | Should -BeExactly ''
        } finally { $global:SI_AzSubscriptionId = $saved.Sub; $global:SI_Bootstrap_ResourceGroupName = $saved.Rg }
    }
    It 'the support access heartbeat start: the record''s scope; no record = not started, and the environment is not asked' {
        . (Join-Path $script:SIRoot 'engine\support-grant\SI-SupportGrant.ps1')
        $paths = New-Object System.Collections.Generic.List[string]
        $null = Start-SISupportAccessHeartbeat -Arm { param($m, $p, $b) $paths.Add([string]$p); $null }.GetNewClosure()
        @($paths)[0] | Should -Match '^/subscriptions/00000000-0000-0000-0000-0000000000c1/resourceGroups/rg-rec/'
        $global:SI_InstallNames = $null
        $r = Start-SISupportAccessHeartbeat -Arm { param($m, $p, $b) throw 'not called' }
        $r.Started | Should -BeFalse; $r.Why | Should -Match 'install record'
    }
    It 'the build pool (setup and the updater): the record''s acrAgentPool' {
        . (Join-Path $script:SIRoot 'setup\_shared\SI-AcrBuild.ps1')
        Resolve-SIAcrAgentPool -Rest { throw 'not called' } -Registry ([pscustomobject]@{ Id = 'x'; PublicNetworkAccess = 'Enabled' }) | Should -BeExactly 'pool-rec'
    }
    It 'the platform switch of the guided install is a flag of the run, never SI_PLATFORM_CONFIG' {
        . (Join-Path $script:SIRoot 'auth\SI-PlatformConnect.ps1')
        $prev = Get-Variable -Name SI_PlatformConfigOff -Scope Global -ValueOnly -ErrorAction Ignore
        try {
            Remove-Variable -Name SI_PlatformConfigOff -Scope Global -ErrorAction SilentlyContinue
            Test-SIPlatformConfigDisabled | Should -BeFalse -Because 'SI_PLATFORM_CONFIG = off in the environment is not read'
            $global:SI_PlatformConfigOff = $true
            Test-SIPlatformConfigDisabled | Should -BeTrue
        } finally { if ($null -eq $prev) { Remove-Variable -Name SI_PlatformConfigOff -Scope Global -ErrorAction SilentlyContinue } else { $global:SI_PlatformConfigOff = $prev } }
    }
    It 'the readers that were moved name the one reader (wiring, checked in the source)' {
        foreach ($f in 'engine\_shared\data-sql\SI-SqlPacing.ps1', 'engine\_shared\SI-StepPhase.ps1', 'engine\_shared\SI-SupportSqlAccess.ps1', 'engine\_shared\SI-AiBudget.ps1',
                       'engine\flow\Invoke-SIJobFlowRun.ps1', 'engine\job-requests\Invoke-SIJobRequests.ps1', 'engine\verification\Invoke-SIVerification.ps1',
                       'launcher\_lib\Publish-LauncherTranscript.ps1', 'container\updater\Start-SIUpdater.ps1', 'container\updater\_shared\SI-UpdaterDatabase.ps1',
                       'container\updater\_shared\SI-UpdaterImageCheck.ps1', 'container\updater\_shared\SI-UpdaterImageUpdate.ps1', 'setup\Invoke-SIContainerUpdate.ps1') {
            # (the load check reads it inside a closure, where a function travels as a value)
            Read-SI $f | Should -Match '(Get-SIInstallTopology|& \$topoFn) -Key' -Because $f
        }
        Read-SI 'engine\flow\Invoke-SIJobFlowRun.ps1' | Should -Match ([regex]::Escape('$sub = Get-SIInstallTopology -Key jobsSubscriptionId -Store $proStore'))
        $u = Read-SI 'container\updater\Start-SIUpdater.ps1'
        $u | Should -Match ([regex]::Escape('$acrName = Get-SIInstallTopology -Key acr -Store $proStore'))
        $u.IndexOf('$acrName = Get-SIInstallTopology -Key acr -Store $proStore') | Should -BeGreaterThan $u.IndexOf('$proStore = New-SIUpdaterProStore') -Because 'the registry is read once the database is open'
    }
}

Describe '3.1.115 review A-S4 / B-S2: no registry readable = the image check and the update end on purpose with si-upd-0831' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1') -DefineOnly
        $script:Core = [regex]::Match((Read-SI 'container\updater\Start-SIUpdater.ps1'), '(?s)function Invoke-SIUpdaterCore \{.*?\r?\n\}').Value
    }
    It 'the hold (pure): the database not read, no registry in the record, a problem with the named one -- each named; a registry = go on' {
        $h = Get-SIUpdaterRegistryHold -AcrName '' -StoreError 'Login failed for user ''<token-identified principal>''.'
        $h.Code | Should -Be 'si-upd-0831'
        $h.Text | Should -Match '^this run stops on purpose: the database could not be read \(Login failed'
        (Get-SIUpdaterRegistryHold -AcrName '').Text | Should -Match 'the install record names no registry -- the registry is read only from the install record, never guessed'
        (Get-SIUpdaterRegistryHold -AcrName 'acrsi' -Problem 'no registry ''acrsi'' is in the install''s own resource group').Text | Should -Match 'acrsi'
        Get-SIUpdaterRegistryHold -AcrName 'acrsi' | Should -BeNullOrEmpty
    }
    It 'the stop: exit code 1, one failure on the run report with the catalogue code (never a parameter-binding error)' {
        $global:SI_UpdaterFailures = $null
        $rc = Stop-SIUpdaterForRegistry -Hold (Get-SIUpdaterRegistryHold -AcrName '' -StoreError 'the server was not found')
        $rc | Should -Be 1
        $global:SI_UpdaterFailures.Count | Should -Be 1
        $global:SI_UpdaterFailures[0].Code | Should -Be 'si-upd-0831'
        $global:SI_UpdaterFailures[0].Step | Should -Be 'settings'
        $global:SI_UpdaterFailures = $null
        # the cause: '' to the mandatory -AcrName is refused at binding -- what the image check met before this hold
        { Invoke-SIUpdaterImageCheckRun -SubscriptionId 's' -ResourceGroup 'r' -AcrName '' } | Should -Throw '*AcrName*'
    }
    It 'WIRING: the hold is asked right before each of the three users of the registry -- the image check, the forced update, the update' {
        foreach ($use in 'return (Invoke-SIUpdaterImageCheckRun -Env $Env', '$rcForce = Invoke-SIUpdaterForceRun -Env $Env', '$rcInvardia = (Invoke-SIUpdaterFromInvardia -Env $Env') {
            $u = $script:Core.IndexOf($use); $u | Should -BeGreaterThan 0 -Because $use
            $h = $script:Core.LastIndexOf('$acrHold = Get-SIUpdaterRegistryHold -AcrName $acrName -StoreError $proStoreError -Problem $acrProblem', $u)
            $h | Should -BeGreaterThan 0 -Because $use
            $script:Core.Substring($h, $u - $h) | Should -Match ([regex]::Escape($(if ($use -like '*ImageCheckRun*') { 'if ($acrHold) { return (Stop-SIUpdaterForRegistry -Hold $acrHold) }' } else { 'if ($acrHold) { return (Stop-SIUpdaterForRegistry -Hold $acrHold -Store $proStore) }' }))) -Because 'the updates say it in the web app, the 15-minute check does not'
        }
        ([regex]::Matches($script:Core, '\$acrHold = Get-SIUpdaterRegistryHold')).Count | Should -Be 3
    }
    It 'the code is in SI''s errors catalogue (both copies, the same entry)' {
        foreach ($f in 'data-model\errors.locked.json', 'pro-management\src\SI.Management.Core\ProData\DataModel\errors.locked.json') {
            $e = @((Read-SI $f | ConvertFrom-Json) | Where-Object { $_.code -eq 'si-upd-0831' })
            $e.Count | Should -Be 1 -Because $f
            $e[0].since | Should -Be '3.1.121'; $e[0].whoActs | Should -Be 'support'; $e[0].opensTicket | Should -BeFalse
            $e[0].title | Should -Match 'not found or not the only one'; $e[0].customerText | Should -Match 'was not found, or the jobs use more than one'; ($e | ConvertTo-Json -Depth 6) | Should -Not -Match 'not in the install''s own resource group|guided install'
        }
        # neither the lock nor the record of a rebuild readable has a code of its own: a warning, never why an update failed
        $x = @((Read-SI 'data-model\errors.locked.json' | ConvertFrom-Json) | Where-Object { $_.code -eq 'si-upd-0834' }); $x.Count | Should -Be 1; $x[0].since | Should -Be '3.1.121'; $x[0].opensTicket | Should -BeFalse
        Read-SI 'pro-management\src\SI.Management.Core\ProData\DataModel\errors.locked.json' | Should -BeExactly (Read-SI 'data-model\errors.locked.json')
        Read-SI 'container\updater\_shared\SI-UpdaterTelemetry.ps1' | Should -Match "Codes = @\([^)]*'si-upd-0834'"
    }
}

Describe 'the settings move imports the topology once, compare-or-hold (Invoke-SIDataMoveTopology)' {
    It 'imports what the jobs carry into a record that lacks it (fill only), reads it back, records the move -- and never again' {
        $s = New-RecordStore -Value '{"web":"ca-si-management","ledgerDatabase":"sqldb-si-identity"}'
        $r = Invoke-SIDataMoveTopology -Store $s -Jobs $script:Jobs -Release '3.1.113' -Apply
        $r.Hold | Should -BeFalse; $r.State | Should -Be 'done'
        $rec = $s.State.Value | ConvertFrom-Json
        $rec.jobsSubscriptionId | Should -Be '00000000-0000-0000-0000-0000000000c5'
        $rec.jobsResourceGroup | Should -Be 'rg-si' -Because 'SI_FLOW_* and SI_JOBS_* name the same group (case ignored); the first is kept'
        $rec.storageAccount | Should -Be 'stsi'; $rec.dceName | Should -Be 'dce-si'; $rec.dcrResourceGroup | Should -Be 'rg-si'
        $rec.acr | Should -Be 'acrsi'; $rec.updaterSubscriptionId | Should -Be '00000000-0000-0000-0000-0000000000c5'; $rec.updaterResourceGroup | Should -Be 'rg-si'
        $rec.updater | Should -Be 'caj-si-updater'
        $rec.web | Should -Be 'ca-si-management'; $rec.ledgerDatabase | Should -Be 'sqldb-si-identity' -Because 'every other key is kept'
        $rec.topologyMovedRelease | Should -Be '3.1.113'
        @($s.State.Merges) | Should -Not -Contain 'web' -Because 'a key the record names is never written'
        $s.State.Results | Should -Be 1 -Because 'the compare is kept in cfg.DataMoveResult'
        $n = $s.State.Merges.Count
        $again = Invoke-SIDataMoveTopology -Store $s -Jobs $script:Jobs -Release '3.1.115' -Apply
        $again.State | Should -Be 'moved'; $s.State.Merges.Count | Should -Be $n
    }
    It 'jobs that disagree HOLD (si-upd-0828) with nothing written' {
        $jobs = @($script:Jobs) + @(New-Job 'caj-si-identity' @{ SI_ENGINE = 'identity'; SI_STORAGE_ACCOUNT = 'stother' })
        $s = New-RecordStore
        $r = Invoke-SIDataMoveTopology -Store $s -Jobs $jobs -Release '3.1.113' -Apply
        $r.Hold | Should -BeTrue; $r.Code | Should -Be 'si-upd-0828'
        @($r.Differences | ForEach-Object { $_.Name }) | Should -Be @('storageAccount')
        $s.State.Merges.Count | Should -Be 0
        $r.Text | Should -Match 'the update is held'
    }
    It 'a record that already names ANOTHER value HOLDS -- it is never changed' {
        $s = New-RecordStore -Value '{"jobsResourceGroup":"rg-other"}'
        $r = Invoke-SIDataMoveTopology -Store $s -Jobs $script:Jobs -Release '3.1.113' -Apply
        $r.Hold | Should -BeTrue; $r.Code | Should -Be 'si-upd-0828'
        @($r.Differences | ForEach-Object { $_.Name }) | Should -Be @('jobsResourceGroup')
        ($s.State.Value | ConvertFrom-Json).jobsResourceGroup | Should -Be 'rg-other'
        $s.State.Merges.Count | Should -Be 0
    }
    It 'a record that does not read back what was written HOLDS; a store that fails holds si-upd-0829; without -Apply nothing is written' {
        $bad = New-RecordStore -NoReadBack
        (Invoke-SIDataMoveTopology -Store $bad -Jobs $script:Jobs -Release '3.1.113' -Apply).Code | Should -Be 'si-upd-0828'
        $fail = [pscustomobject]@{ Invoke = { param($sql, $p, $mode) throw 'Login failed' } }
        $f = Invoke-SIDataMoveTopology -Store $fail -Jobs $script:Jobs -Release '3.1.113' -Apply
        $f.Hold | Should -BeTrue; $f.Code | Should -Be 'si-upd-0829'
        $plan = New-RecordStore
        $p = Invoke-SIDataMoveTopology -Store $plan -Jobs $script:Jobs -Release '3.1.113'
        $p.Hold | Should -BeFalse; $p.State | Should -Be 'compared'; $plan.State.Merges.Count | Should -Be 0
    }
    It 'the pre-roll''s own logger works: a block that calls ITS $log (the pre-roll''s $say) never finds the step''s variables (runner red of 1ee08ecb9a: call depth overflow)' {
        $lines = New-Object System.Collections.Generic.List[string]
        $log = { param($m) $lines.Add([string]$m) }   # no closure: resolved by dynamic scope, as the pre-roll's own blocks are
        $say = { param($m) & $log ('settings move: ' + $m) }
        $s = New-RecordStore
        $r = Invoke-SIDataMoveTopology -Store $s -Jobs $script:Jobs -Release '3.1.113' -Apply -TopologyLogger $say
        $r.Hold | Should -BeFalse; $r.State | Should -Be 'done'
        @($lines | Where-Object { $_ -like "settings move: the install's topology: * compared, * written, 0 differ" }).Count | Should -Be 1
    }
    It 'a Key Vault reference is never read; a job value that is empty is not a value' {
        $j = [pscustomobject]@{ name = 'caj-x'; properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'x'; env = @(
            [pscustomobject]@{ name = 'SI_STORAGE_ACCOUNT'; secretRef = 'st-secret' }, [pscustomobject]@{ name = 'SI_DCE_NAME'; value = '  ' }) }) } } }
        (Get-SIDataMoveTopologyValues -Jobs @($j)).Count | Should -Be 0
    }
    It 'the hold text names both cases when the route is not known (no report goes out when not connected)' {
        $s = New-RecordStore -Value '{"jobsResourceGroup":"rg-other"}'
        (Invoke-SIDataMoveTopology -Store $s -Jobs $script:Jobs -Release '3.1.115' -Apply -Connected $null).Text | Should -Match 'if it is not connected, no report goes out'
    }
    It 'the pre-roll runs it BEFORE "moved already" and before the snapshot; a hold returns at once' {
        $m = Read-SI 'container\updater\_shared\SI-UpdaterDataMove.ps1'
        $i = $m.IndexOf('$topo = Invoke-SIDataMoveTopology -Store $Store -Jobs @($jobs)')
        $i | Should -BeGreaterThan 0
        # the move's record is read first (one that cannot be read holds), then the place is compared, then "moved already"
        $m.IndexOf('$prior = Read-SIDataMoveState -Store $Store -Strict') | Should -BeLessThan $i
        $i | Should -BeLessThan $m.IndexOf('& $say (''moved already (release {0})')
        $i | Should -BeLessThan $m.IndexOf('INSERT cfg.DataMoveSnapshot')
        $m | Should -Match ([regex]::Escape('if ($topo.Hold) { return (& $hold $topo.Code $topo.Text $topo.Differences) }'))
        # 3.1.115: that first call only compares; the record is written once nothing holds -- before the first import
        $m.Substring($i, $m.IndexOf("`n", $i) - $i) | Should -Not -Match '-Apply' -Because 'a held settings move writes nothing (review 3.1.114 N2)'
        $w = $m.IndexOf('elseif ($Apply -and $topo.State -eq ''compared'') { $topo = & $topoWrite')
        $w | Should -BeGreaterThan $m.IndexOf('if ($preHeld) { & $say')
        $w | Should -BeLessThan $m.IndexOf('# d. the import (an existing row is never changed)')
    }
}

Describe '3.1.115 review 2 B-N1 / B-N2: the move is recorded last; the jobs'' place must be the updating run''s own' {
    It 'B-N1: -LeaveOpen writes the values and leaves the move OPEN; a job value corrected before the next try is compared again; Complete records it' {
        $s = New-RecordStore
        $r = Invoke-SIDataMoveTopology -Store $s -Jobs $script:Jobs -Release '3.1.115' -Apply -LeaveOpen
        $r.Hold | Should -BeFalse; $r.State | Should -Be 'written'
        ($s.State.Value | ConvertFrom-Json).storageAccount | Should -Be 'stsi'
        @($s.State.Merges) | Should -Not -Contain 'topologyMovedRelease' -Because 'the caller can still hold: the move is not done yet'
        # support corrects the storage account on every job before the next try: it is compared, not skipped
        $fixed = @(New-Job 'caj-si-endpoint' @{ SI_ENGINE = 'endpoint'; SI_STORAGE_ACCOUNT = 'stcorrected' })
        (Invoke-SIDataMoveTopology -Store $s -Jobs $fixed -Release '3.1.115').Code | Should -Be 'si-upd-0828'
        $d = Complete-SIDataMoveTopology -Store $s -Release '3.1.115'
        $d.Hold | Should -BeFalse; $d.State | Should -Be 'done'
        ($s.State.Value | ConvertFrom-Json).topologyMovedRelease | Should -Be '3.1.115'
        (Invoke-SIDataMoveTopology -Store $s -Jobs $script:Jobs -Release '3.1.115' -Apply).State | Should -Be 'moved'
    }
    It 'B-N1: a mark that cannot be written HOLDS with si-upd-0829, never a throw' {
        $c = Complete-SIDataMoveTopology -Store ([pscustomobject]@{ Invoke = { param($sql, $p, $mode) throw 'the connection was closed' } }) -Release '3.1.115'
        $c.Hold | Should -BeTrue; $c.Code | Should -Be 'si-upd-0829'; $c.Text | Should -Match 'the connection was closed'
    }
    It 'B-N1 WIRING: the pre-roll writes with -LeaveOpen and records the move after the pointer step, on both ways out' {
        $m = Read-SI 'container\updater\_shared\SI-UpdaterDataMove.ps1'
        $m | Should -Match ([regex]::Escape('$topoWrite = { Invoke-SIDataMoveTopology -Store $Store -Jobs @($jobs) -Release $Release -Apply -LeaveOpen'))
        # both ways out: the pointer step, then the mark as the LAST thing before the answer (one saves the move's record in between, which can hold too)
        $p = @([regex]::Matches($m, '\$ph = & \$pointerStep; if \(\$ph\) \{ return \$ph \}')); $d = @([regex]::Matches($m, '\$th = & \$topoDone; if \(\$th\) \{ return \$th \}\s+(return )?\[pscustomobject\]@\{ Hold = \$false'))
        $p.Count | Should -Be 2; $d.Count | Should -Be 2
        @([regex]::Matches($m, '& \$pointerStep')).Count | Should -Be 2; @([regex]::Matches($m, '& \$topoDone')).Count | Should -Be 2
        $p[0].Index | Should -BeLessThan $d[0].Index; $d[0].Index | Should -BeLessThan $p[1].Index; $p[1].Index | Should -BeLessThan $d[1].Index
        $m.IndexOf('Set-SIDataMoveStateHeld -Store $Store -State $st', $p[1].Index) | Should -BeLessThan $d[1].Index
    }
    It 'B-N2: the jobs name another resource group than the update runs in = HOLD, nothing written; the same place (case ignored) goes on' {
        $own = @{ jobsSubscriptionId = '00000000-0000-0000-0000-0000000000c5'; jobsResourceGroup = 'Rg-Si'; acr = 'ACRSI' }
        $ok = New-RecordStore
        (Invoke-SIDataMoveTopology -Store $ok -Jobs $script:Jobs -Release '3.1.115' -Apply -Place $own).State | Should -Be 'done'
        foreach ($bad in @{ jobsResourceGroup = 'rg-own' }, @{ jobsSubscriptionId = '00000000-0000-0000-0000-0000000000ff' }, @{ acr = 'acrown' }) {
            $k = @($bad.Keys)[0]; $s = New-RecordStore; $p = @{} + $own; $p[$k] = $bad[$k]
            $r = Invoke-SIDataMoveTopology -Store $s -Jobs $script:Jobs -Release '3.1.115' -Apply -Place $p
            $r.Hold | Should -BeTrue -Because $k; $r.Code | Should -Be 'si-upd-0828'
            @($r.Differences | ForEach-Object { $_.Name }) | Should -Be @($k)
            $s.State.Merges.Count | Should -Be 0 -Because 'a hold writes no key'
        }
    }
    It 'B-N2: a value only the record names is compared with the run''s own place too; an own value that is not known is no difference' {
        $s = New-RecordStore -Value '{"acr":"acrother"}'
        $jobs = @(New-Job 'caj-si-endpoint' @{ SI_ENGINE = 'endpoint'; SI_STORAGE_ACCOUNT = 'stsi' })
        $r = Invoke-SIDataMoveTopology -Store $s -Jobs $jobs -Release '3.1.115' -Apply -Place @{ acr = 'acrsi' }
        $r.Hold | Should -BeTrue; @($r.Differences | ForEach-Object { $_.Name }) | Should -Be @('acr')
        (Invoke-SIDataMoveTopology -Store $s -Jobs $jobs -Release '3.1.115' -Apply -Place @{ acr = ''; jobsResourceGroup = $null }).Hold | Should -BeFalse
    }
    It 'B-N2 WIRING: the pre-roll takes -Place and hands it to the compare and the write' {
        (Get-Command Invoke-SIDataMovePreRoll).Parameters.ContainsKey('Place') | Should -BeTrue
        @([regex]::Matches((Read-SI 'container\updater\_shared\SI-UpdaterDataMove.ps1'), 'Invoke-SIDataMoveTopology -Store \$Store -Jobs @\(\$jobs\)[^\r\n]* -Place \$Place')).Count | Should -Be 2
    }
}

Describe '3.1.115 review 2 L2: after the move the jobs'' own storage / workspace / data collection is compared with the record at every update' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1') -DefineOnly
        $script:MovedRecord = '{"topologyMovedRelease":"3.1.115","storageAccount":"stsi","dceName":"dce-si","dcrResourceGroup":"rg-si","workspaceResourceId":"/subscriptions/00000000-0000-0000-0000-0000000000c5/resourceGroups/rg-si/providers/Microsoft.OperationalInsights/workspaces/law-si"}'
    }
    BeforeEach { $global:SI_UpdaterFailures = $null }
    AfterAll { $global:SI_UpdaterFailures = $null }
    It 'the same values (case ignored) = no difference; another workspace on one job = that job and key; before the move nothing is compared' {
        @(Get-SIDataMoveTopologyDrift -Jobs $script:Jobs -Record ($script:MovedRecord | ConvertFrom-Json)).Count | Should -Be 0
        $jobs = @($script:Jobs) + @(New-Job 'caj-si-identity' @{ SI_STORAGE_ACCOUNT = 'stsi'; SI_WORKSPACE_RESOURCEID = '/subscriptions/00000000-0000-0000-0000-0000000000c5/resourceGroups/rg-si/providers/Microsoft.OperationalInsights/workspaces/law-other' })
        $d = @(Get-SIDataMoveTopologyDrift -Jobs $jobs -Record ($script:MovedRecord | ConvertFrom-Json))
        $d.Count | Should -Be 1; $d[0].Job | Should -Be 'caj-si-identity'; $d[0].Key | Should -Be 'workspaceResourceId'
        @(Get-SIDataMoveTopologyDrift -Jobs $jobs -Record ([pscustomobject]@{ storageAccount = 'stx' })).Count | Should -Be 0 -Because 'not moved yet: the settings move compares'
    }
    It 'the updater says it: one entry on the run report with the job and the key, no value; no difference = none; a list that fails never throws' {
        $s = New-RecordStore -Value $script:MovedRecord
        # never $jobs: inside the function that name is the -Jobs block itself
        $listed = @($script:Jobs) + @(New-Job 'caj-si-identity' @{ SI_STORAGE_ACCOUNT = 'stother' })
        $null = Invoke-SIUpdaterTopologyCheck -Store $s -Jobs { $listed } 6>$null
        # (through the pipeline: PowerShell 7 throws "Argument types do not match" for @( ) around a wrapped generic list)
        $said = @($global:SI_UpdaterFailures | Where-Object { $_ })
        $said.Count | Should -Be 1
        $said[0].Step | Should -Be 'settings'
        $said[0].Text | Should -Match 'caj-si-identity \(storageAccount\)'
        $said[0].Text | Should -Not -Match 'stother|stsi' -Because 'names of jobs and keys only'
        $global:SI_UpdaterFailures = $null
        $null = Invoke-SIUpdaterTopologyCheck -Store $s -Jobs { $script:Jobs } 6>$null
        @($global:SI_UpdaterFailures | Where-Object { $_ }).Count | Should -Be 0
        { Invoke-SIUpdaterTopologyCheck -Store $s -Jobs { throw 'HTTP 503' } 6>$null } | Should -Not -Throw
        @($global:SI_UpdaterFailures | Where-Object { $_ }).Count | Should -Be 0
        $s.State.Merges.Count | Should -Be 0 -Because 'it changes nothing'
    }
    It 'WIRING: the normal update run asks it, after the install names' {
        $c = [regex]::Match((Read-SI 'container\updater\Start-SIUpdater.ps1'), '(?s)function Invoke-SIUpdaterCore \{.*?\r?\n\}').Value
        $i = $c.IndexOf('if (-not $updMode) { $null = Invoke-SIUpdaterTopologyCheck -Store $proStore -SubscriptionId $sub -ResourceGroup $rg }')
        $i | Should -BeGreaterThan $c.IndexOf('$null = Invoke-SIUpdaterInstallNames -Env $Env -Store $proStore')
    }
}

Describe '3.1.115 review 2 L3: setup never moves an install to another place without a word' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'setup\_shared\SI-SetupInstallTarget.ps1')
        $script:Recorded = '{"jobsSubscriptionId":"00000000-0000-0000-0000-0000000000c5","jobsResourceGroup":"rg-si","storageAccount":"stsi","acr":"acrsi"}'
    }
    It 'another subscription or resource group than the database names: refused before anything is written, both places named' {
        foreach ($n in @{ jobsResourceGroup = 'rg-wrong' }, @{ jobsSubscriptionId = '00000000-0000-0000-0000-0000000000aa' }) {
            $s = New-RecordStore -Value $script:Recorded; $names = @{ storageAccount = 'stnew' } + $n; $v = @($n.Values)[0]
            { Save-SIContainerHostingSql -Store $s -By 'test' -Catalog @([pscustomobject]@{ name = 'x' }) -Names $names } | Should -Throw '*nothing was written*'
            $e = ''; try { Assert-SIInstallTopologyPlace -Store $s -Names $names } catch { $e = $_.Exception.Message }
            $e | Should -Match ([regex]::Escape($v)); $e | Should -Match 'recorded (rg-si|00000000-0000-0000-0000-0000000000c5)'
            $s.State.Merges.Count | Should -Be 0; $s.State.Value | Should -BeExactly $script:Recorded
        }
    }
    It 'another storage account: written, and the line says before and after; the same place (case ignored) and a new database go on' {
        $s = New-RecordStore -Value $script:Recorded
        $r = Save-SIContainerHostingSql -Store $s -By 'test' -Catalog @([pscustomobject]@{ name = 'x' }) -Names @{ jobsResourceGroup = 'RG-SI'; storageAccount = 'stnew'; acr = 'acrsi' }
        @($r.Lines) | Should -Contain 'install record: storageAccount changed: stsi -> stnew'
        @($r.Lines) | Should -Contain 'install record: acr = acrsi'
        ($s.State.Value | ConvertFrom-Json).storageAccount | Should -Be 'stnew'
        $new = New-RecordStore
        $null = Save-SIContainerHostingSql -Store $new -By 'test' -Catalog @([pscustomobject]@{ name = 'x' }) -Names @{ jobsResourceGroup = 'rg-new' }
        ($new.State.Value | ConvertFrom-Json).jobsResourceGroup | Should -Be 'rg-new'
    }
    It 'a record that cannot be read writes nothing' {
        $w = New-Object System.Collections.Generic.List[string]
        $f = [pscustomobject]@{ Invoke = { param($sql, $p, $mode) if ($mode -ne 'reader' -or $sql -match 'JSON_MODIFY') { $w.Add('write') }; throw 'Login failed' }.GetNewClosure() }
        { Save-SIContainerHostingSql -Store $f -By 'test' -Catalog @([pscustomobject]@{ name = 'x' }) -Names @{ storageAccount = 'st1' } } | Should -Throw '*Login failed*'
        $w.Count | Should -Be 0
    }
    It 'WIRING: the guided install checks it before the first setting is written, and prints a changed value' {
        $g = Read-SI 'setup\_shared\SI-GuidedInstall.ps1'
        $i = $g.IndexOf('$null = Assert-SIInstallTopologyPlace -Store $store -Names $hostNames')
        $i | Should -BeGreaterThan 0
        $i | Should -BeLessThan $g.IndexOf('$script:SIInstallImportResult = Invoke-SIProImportWrites')
        $g | Should -Match ([regex]::Escape('@($hosting.Lines | Where-Object {')) -Because 'the before / after lines reach the person'
    }
}

Describe '3.1.115 review B-S1: every topology key is checked against its format; the registry is the install''s own resource group''s; ARM paths are escaped' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1') -DefineOnly
        $script:CoreB = [regex]::Match((Read-SI 'container\updater\Start-SIUpdater.ps1'), '(?s)function Invoke-SIUpdaterCore \{.*?\r?\n\}').Value
    }
    It 'the one reader: a value that does not fit its key is not known ('''') -- a forged registry, a path in a name, a wrong id' {
        $bad = [pscustomobject]@{ acr = 'evil/../x'; jobsResourceGroup = 'rg/other?x=1'; jobsSubscriptionId = 'sub-1'; storageAccount = 'StSi'; dcrResourceGroup = 'rg.'
                                  workspaceResourceId = '/subscriptions/00000000-0000-0000-0000-000000000009/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/st'
                                  updaterTenantId = 'tenant'; dceName = 'dce si'; acrAgentPool = '-pool'; updaterResourceGroup = ('r' * 91); updaterSubscriptionId = 'x' }
        foreach ($k in @((Get-SIInstallTopologyKeys).Keys)) {
            $bad.$k | Should -Not -BeNullOrEmpty -Because ('every key has a bad sample: {0}' -f $k)
            Get-SIInstallTopology -Key $k -Record $bad 3>$null | Should -BeExactly '' -Because ('{0} = {1}' -f $k, $bad.$k)
        }
        $good = [pscustomobject]@{ acr = 'acrSI01'; jobsResourceGroup = 'rg_si.(prod)-1'; jobsSubscriptionId = '00000000-0000-0000-0000-00000000000A'; storageAccount = 'stsi01'
                                   workspaceResourceId = '/subscriptions/00000000-0000-0000-0000-000000000009/resourcegroups/RG/providers/microsoft.operationalinsights/workspaces/law-si'
                                   dceName = 'dce-si-01'; acrAgentPool = 'pool-si'; updaterTenantId = '00000000-0000-0000-0000-000000000001' }
        foreach ($p in $good.PSObject.Properties) { Get-SIInstallTopology -Key $p.Name -Record $good | Should -BeExactly $p.Value -Because $p.Name }
    }
    It 'the import: a job value that does not fit is never imported -- said in the log, the rest moves' {
        $lines = New-Object System.Collections.Generic.List[string]
        $log = { param($m) $lines.Add([string]$m) }
        $jobs = @($script:Jobs) + @(New-Job 'caj-si-x' @{ SI_UPDATER_ACR = 'acrsi/../evil' })
        $s = New-RecordStore
        $r = Invoke-SIDataMoveTopology -Store $s -Jobs $jobs -Release '3.1.115' -Apply -TopologyLogger $log
        $r.Hold | Should -BeFalse -Because 'the bad value is left out; the good one (acrsi) is the only one'
        ($s.State.Value | ConvertFrom-Json).acr | Should -Be 'acrsi'
        @($lines | Where-Object { $_ -like "*not imported: acr -- the jobs carry acrsi/../evil, which is not a valid acr value*" }).Count | Should -Be 1
    }
    It '3.1.121 the registry of the install: <Name>' -TestCases @(
        @{ Name = 'in the install''s own resource group: found there, nothing else is read'; Own = $true; Images = @('acrsi.azurecr.io'); All = @(); Rg = 'rg-si' }
        @{ Name = 'in another resource group, the one every job pulls from: found by its address'; Images = @('acrsi.azurecr.io'); All = @('acrsi|acrsi.azurecr.io', 'acrx|acrx.azurecr.io'); Rg = 'rg-reg' }
        @{ Name = 'the same name with another address: never taken'; Images = @('acrsi.azurecr.io'); All = @('acrsi|acrsi-h4x.azurecr.io'); Text = 'was not found in this subscription' }
        @{ Name = 'the jobs pull from two registries'; Images = @('acrsi.azurecr.io', 'acrother.azurecr.io'); All = @('acrsi|acrsi.azurecr.io', 'acrother|acrother.azurecr.io'); Text = 'more than one registry' }
        @{ Name = 'nowhere'; Images = @('acrsi.azurecr.io'); All = @(); Text = 'was not found in this subscription' }
        @{ Name = 'no job names one'; Images = @(); All = @('acrsi|acrsi.azurecr.io'); Text = 'no job of this install names the registry' }
        @{ Name = 'the registries cannot be read'; Images = @('acrsi.azurecr.io'); All = $null; Text = 'registries of the subscription could not be read \(HTTP 403' }
        @{ Name = '#1842 every other job pulls from it, the updater''s own job was not read'; Images = @('acrsi.azurecr.io'); All = @('acrsi|acrsi.azurecr.io'); NoUpdater = $true; Text = 'the updater job''s own image does not name a registry' }
        @{ Name = 'the jobs pull from another one'; Images = @('acrother.azurecr.io'); All = @('acrother|acrother.azurecr.io'); Text = 'pull their images from another one' }
    ) {
        param($Name, $Own, $Images, $All, $Rg, $Text, $NoUpdater)
        $script:RegCase = @{ Own = $Own; Images = $Images; All = $All; Updater = $(if ($Images.Count -and -not $NoUpdater) { $Images[0] } else { '' }); Paths = (New-Object System.Collections.Generic.List[string]) }
        Mock Write-UpdLog { }
        Mock Invoke-SIUpdaterArm {
            $script:RegCase.Paths.Add([string]$Path); $c = $script:RegCase
            $mk = { param($N, $S, $G) [pscustomobject]@{ id = "/subscriptions/sub/resourceGroups/$G/providers/Microsoft.ContainerRegistry/registries/$N"; name = $N; properties = [pscustomobject]@{ loginServer = $S } } }
            if ($Path -match '/Microsoft\.App/jobs$') { return @($c.Images | ForEach-Object { [pscustomobject]@{ name = 'j'; properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ image = "$_/si-orchestrator:1" }) } } } }) + @(if ($c.Updater) { [pscustomobject]@{ name = 'u'; properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ image = "$($c.Updater)/si-updater:1" }) } } } }) + [pscustomobject]@{ name = 'theirs'; properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ image = 'other.azurecr.io/their-tool:1' }) } } } }
            if ($Path -match '^/subscriptions/sub/providers/') { if ($null -eq $c.All) { throw 'HTTP 403: AuthorizationFailed' }; return @($c.All | ForEach-Object { $p = $_ -split '\|'; & $mk $p[0] $p[1] 'rg-reg' }) }
            if ($c.Own) { return (& $mk 'acrsi' 'acrsi.azurecr.io' 'rg-si') }
            $null
        }
        if ($Rg) {
            $r = Get-SIUpdaterRegistry -AcrName 'acrsi' -SubscriptionId 'sub' -ResourceGroup 'rg-si'
            $r.name | Should -BeExactly 'acrsi'; $r.resourceGroup | Should -BeExactly $Rg; $r.id | Should -Match "/resourceGroups/$Rg/"; $r.loginServer | Should -BeExactly 'acrsi.azurecr.io'
            Get-SIUpdaterRegistryProblem -AcrName 'acrsi' -SubscriptionId 'sub' -ResourceGroup 'rg-si' | Should -BeExactly ''
            if ($Own) { @($script:RegCase.Paths | Select-Object -Unique).Count | Should -Be 1 }
        } else {
            $p = Get-SIUpdaterRegistryProblem -AcrName 'acrsi' -SubscriptionId 'sub' -ResourceGroup 'rg-si'
            $p | Should -Match $Text; $p | Should -Not -Match 'acr(si|other)|rg-si' -Because 'the report names no registry'
            $h = Get-SIUpdaterRegistryHold -AcrName 'acrsi' -Problem $p
            $h.Code | Should -Be 'si-upd-0831'; $h.Text | Should -Match 'If it stays, SecurityInsight support puts it right; nothing is needed from you'
        }
    }
    It 'the updater: one ARM path segment is escaped; the registry is looked for in the install''s resource group first, elsewhere only by the address the jobs pull from; a non-name never reaches ARM' {
        ConvertTo-SIUpdaterArmSegment 'rg/x?y#z%' | Should -BeExactly 'rg%2Fx%3Fy%23z%25'
        ConvertTo-SIUpdaterArmSegment 'rg_si.(prod)-1' | Should -BeExactly 'rg_si.(prod)-1'
        Get-SIUpdaterRgPath -SubscriptionId 's/../x' -ResourceGroup 'rg/x' -Provider 'Microsoft.App/jobs' | Should -BeExactly '/subscriptions/s%2F..%2Fx/resourceGroups/rg%2Fx/providers/Microsoft.App/jobs'
        $script:ArmPaths = New-Object System.Collections.Generic.List[string]
        Mock Invoke-SIUpdaterArm { $script:ArmPaths.Add([string]$Path); $null }
        { Get-SIUpdaterRegistry -AcrName 'acrsi' -SubscriptionId 'sub' -ResourceGroup 'rg-si' } | Should -Throw "*not found in the install's own resource group rg-si*"
        @($script:ArmPaths) | Should -Be @('/subscriptions/sub/resourceGroups/rg-si/providers/Microsoft.ContainerRegistry/registries/acrsi', '/subscriptions/sub/resourceGroups/rg-si/providers/Microsoft.App/jobs') -Because 'no job names an address: no registry list is asked for'
        { Get-SIUpdaterRegistry -AcrName 'acr/../evil' -SubscriptionId 'sub' -ResourceGroup 'rg-si' } | Should -Throw '*is not a container registry name*'
        @($script:ArmPaths).Count | Should -Be 2 -Because 'a non-name is refused before any call'
        $keep = $global:SI_UpdaterResourceGroup
        try { $global:SI_UpdaterResourceGroup = ''; { Get-SIUpdaterRegistry -AcrName 'acrsi' -SubscriptionId 'sub' } | Should -Throw "*the install's resource group is not known*" } finally { $global:SI_UpdaterResourceGroup = $keep }
        Get-SIUpdaterRegistryProblem -AcrName 'acrsi' -SubscriptionId 'sub' -ResourceGroup 'rg-si' | Should -BeExactly "the registry the install record names is not usable: the container registry it names was not found in the install's own resource group, and no job of this install names the registry it pulls from" -Because 'the text goes on the report: no name in it (3.1.121; the update log has it)'
        (Get-Command Get-SIUpdaterRegistry).Definition | Should -Not -Match '/providers/Microsoft\.ContainerRegistry/registries''' -Because 'no subscription-wide list of registries'
    }
    It 'WIRING: the run checks the record''s registry in its own resource group before the hold is asked; a failed check stops it (si-upd-0831)' {
        $c = $script:CoreB
        $chk = $c.IndexOf('if ($acrName) { $acrProblem = Get-SIUpdaterRegistryProblem -AcrName $acrName -SubscriptionId $sub -ResourceGroup $rg -Keep }')
        $chk | Should -BeGreaterThan 0
        $chk | Should -BeGreaterThan $c.IndexOf('$acrName = Get-SIInstallTopology -Key acr -Store $proStore')
        $chk | Should -BeLessThan $c.IndexOf('$acrHold = Get-SIUpdaterRegistryHold')
        $c | Should -Match ([regex]::Escape('$global:SI_UpdaterResourceGroup = $rg'))
        # 3.1.121: a record that names none is filled again BEFORE the check, for every kind of run (one place, above all three users)
        $fill = $c.IndexOf('Restore-SIUpdaterRecordedPlace -Store $proStore -SubscriptionId $sub -ResourceGroup $rg'); $fill | Should -BeGreaterThan 0
        $fill | Should -BeLessThan $chk; $fill | Should -BeGreaterThan $c.IndexOf('$global:SI_UpdaterResourceGroup = $rg')
    }
}
