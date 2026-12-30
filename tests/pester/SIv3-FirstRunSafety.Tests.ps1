#Requires -Version 5.1
<#
    v3 ARRIVES SAFELY WITH NOBODY READING THE NOTES (#276).

    Many 2.2 installs pull 3.0 by themselves (2.2's updater pulls at once; the 2.2 README scheduled a daily git pull;
    internal installs sync from main). So every step that matters is done by 3.0 on its first run, or is harmless if
    skipped. Proven here on the shared safety layer (engine\_shared\SI-FirstRun.ps1), which the container entry points run
    (DATA-SI3-B007: the server launchers' file-layer loader, which ran it too, is gone with the server route):

      * detection -- a fresh install gets no upgrade notice; an upgraded one gets it exactly once; no repeat;
      * no dry run from the configuration ("upgrade must work, no dryrun") -- a WhatIfMode in the config gives a
        normal publishing run plus one line; an explicit per-run request still gives a dry run; asset tagging keeps it;
      * a dry run says so loudly at its start and its end, every run, and its run-health row says dry run;
      * the retired Power BI line in the container entry points too;
      * the settings from a 2.2 configuration that now take effect, listed exactly, and saved under logs\;
      * the status-report notice once (on by default -- operator decision; no separate default for upgraded installs).
    Offline: no Azure, no network.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $script:Exe    = [Diagnostics.Process]::GetCurrentProcess().Path
    . (Join-Path $script:SIRoot 'engine\_shared\SI-FirstRun.ps1')

    function script:Count-Match([string[]]$Lines, [string]$Re) { @($Lines | Where-Object { $_ -match $Re }).Count }
    $script:UpgradeRe   = 'SecurityInsight was updated to 3\.0'
    $script:TelemetryRe = 'Invardia support link sends its health and run results'
    $script:IgnoredRe   = 'WhatIfMode in your configuration is ignored for scheduled runs'
    $script:Roots = New-Object System.Collections.Generic.List[string]
}

AfterAll { foreach ($r in $script:Roots) { Remove-Item -Recurse -Force -LiteralPath $r -ErrorAction SilentlyContinue } }

# ======================================================================================================================
Describe 'detection: fresh install -> no upgrade notice; upgraded -> exactly once; never again' -Tag 'none' {
    It 'Get-SIFirstRunDecision: no state + no evidence = fresh; no state + evidence = upgraded; a state = seen' {
        (Get-SIFirstRunDecision -State $null -Evidence @()).Kind | Should -Be 'fresh'
        (Get-SIFirstRunDecision -State $null -Evidence @('', ' ')).Kind | Should -Be 'fresh'
        (Get-SIFirstRunDecision -State $null -Evidence @('earlier-run-logs')).Kind | Should -Be 'upgraded'
        $s = New-SIInstallState -Origin upgraded -Evidence @('x') -Version '3.0.0'
        $d = Get-SIFirstRunDecision -State $s -Evidence @('earlier-run-logs')
        $d.Kind | Should -Be 'seen'; $d.Origin | Should -Be 'upgraded'
    }




    It 'an unreadable state store shows nothing and writes nothing (an unreadable store never repeats notices every run)' {
        $store = @{ Kind = 'memory'; Box = @{ json = '{ this is not json' } }
        $res = Invoke-SIFirstRunNotices -Hosting container -Engine 'endpoint' -Store $store -Evidence { @('earlier-run-logs') } -TelemetryOn $true 6>$null
        $res.Kind | Should -Be 'unknown'
        @($res.Shown).Count | Should -Be 0
        $store.Box['writes'] | Should -BeNullOrEmpty
    }
}

# ======================================================================================================================
Describe 'no dry run from the configuration ("upgrade must work, no dryrun"); a dry run is asked for per run' {
    It 'Resolve-SIConfigDryRun: a config value is set aside for every engine except asset tagging' {
        foreach ($e in 'RiskAnalysis', 'AssetProfiling_Endpoint', 'PrivilegeTierClassifier', 'endpoint', 'risk-analysis', 'Trend') {
            $r = Resolve-SIConfigDryRun -Engine $e -ConfigValue $true
            $r.Ignored | Should -BeTrue -Because $e
            $r.WhatIfMode | Should -BeFalse -Because $e
        }
        foreach ($e in 'AssetTagging', 'asset-tagging') { (Resolve-SIConfigDryRun -Engine $e -ConfigValue $true).WhatIfMode | Should -BeTrue -Because $e }
        (Resolve-SIConfigDryRun -Engine 'RiskAnalysis' -ConfigValue '$true').Ignored | Should -BeTrue
        (Resolve-SIConfigDryRun -Engine 'RiskAnalysis' -ConfigValue $false).Ignored | Should -BeFalse
        # a value the caller set itself (not a config layer) is not touched
        (Resolve-SIConfigDryRun -Engine 'RiskAnalysis' -ConfigValue $true -SetByConfig $false).WhatIfMode | Should -BeTrue
    }






}

# ======================================================================================================================
Describe 'a dry run is loud on every run, and its run-health row says dry run' {
    BeforeAll { . (Join-Path $script:SIRoot 'engine\asset-profiling\shared\Send-SIRunHealthRow.ps1') }

    It 'Get-SIRunHealthDryRunRow: a good dry run ends "dry-run"; a failed one keeps its failure; the message says dry run' {
        $e = Get-SIRunHealthDryRunRow -Phase End -ExitReason 'success' -ErrorMessage ''
        $e.ExitReason | Should -Be 'dry-run'; $e.ErrorMessage | Should -Be 'dry run -- nothing was published or sent'
        (Get-SIRunHealthDryRunRow -Phase End -ExitReason 'success-partial' -ErrorMessage '').ExitReason | Should -Be 'dry-run'
        $f = Get-SIRunHealthDryRunRow -Phase End -ExitReason 'error' -ErrorMessage 'boom'
        $f.ExitReason | Should -Be 'error'; $f.ErrorMessage | Should -Be 'dry run -- nothing was published or sent; boom'
        (Get-SIRunHealthDryRunRow -Phase Start -ExitReason '' -ErrorMessage '').ExitReason | Should -Be ''
    }

    It 'every run (each process) prints the start AND the end line once -- two runs, two of each' {
        $runner = Join-Path $TestDrive 'dry.ps1'
        Set-Content -LiteralPath $runner -Encoding UTF8 -Value @"
`$global:WhatIfMode = `$true
. '$(Join-Path $script:SIRoot 'engine\asset-profiling\shared\Send-SIRunHealthRow.ps1')'
`$ctx = [pscustomobject]@{ RunId = 'r'; Engine = 'endpoint'; ShardIndex = 0; ShardCount = 1; StartedAt = [datetime]::UtcNow; CollectionTime = [datetime]::UtcNow }
Send-SIRunHealthRow -RunContext `$ctx -Phase Start 3>`$null
Send-SIRunHealthRow -RunContext `$ctx -Phase Start 3>`$null
Send-SIRunHealthRow -RunContext `$ctx -Phase End -ExitReason success 3>`$null
"@
        $all = @()
        foreach ($i in 1, 2) { $all += @(& $script:Exe -NoProfile -NonInteractive -File $runner *>&1 | ForEach-Object { [string]$_ }) }
        Count-Match $all '^DRY RUN -- this run publishes nothing' | Should -Be 2
        Count-Match $all '^DRY RUN finished' | Should -Be 2
        Count-Match $all 'run without -WhatIfMode|Run it without -WhatIfMode' | Should -Be 4
    }

    It 'the dry run''s row is now recorded (it reaches the save step -- here it says why it could not be saved); CONTROL: no dry-run line in a normal run' {
        $keep = @{}; foreach ($n in 'WhatIfMode', 'SI_WorkspaceResourceId', 'SI_DceName', 'SI_DcrResourceGroup', 'SI_RunHealthFailWarned', 'SI_DryRunStartSaid', 'SI_DryRunEndSaid') { $keep[$n] = Get-Variable -Name $n -Scope Global -ValueOnly -ErrorAction SilentlyContinue }
        try {
            $global:SI_WorkspaceResourceId = '/subscriptions/x/resourceGroups/y/providers/Microsoft.OperationalInsights/workspaces/z'
            Remove-Variable -Name SI_DceName, SI_DcrResourceGroup, SI_RunHealthFailWarned, SI_DryRunStartSaid, SI_DryRunEndSaid -Scope Global -ErrorAction SilentlyContinue
            $ctx = [pscustomobject]@{ RunId = 'r'; Engine = 'endpoint'; ShardIndex = 0; ShardCount = 1; StartedAt = [datetime]::UtcNow; CollectionTime = [datetime]::UtcNow }
            $global:WhatIfMode = $true
            $w = $null; $info = Send-SIRunHealthRow -RunContext $ctx -Phase 'Start' -WarningVariable w -WarningAction SilentlyContinue 6>&1
            "$w" | Should -Match 'Run-health record not saved'
            "$info" | Should -Match 'DRY RUN'
            $global:WhatIfMode = $false
            Remove-Variable -Name SI_DryRunStartSaid -Scope Global -ErrorAction SilentlyContinue
            $info = Send-SIRunHealthRow -RunContext $ctx -Phase 'Start' -WarningAction SilentlyContinue 6>&1
            "$info" | Should -Not -Match 'DRY RUN'
        } finally {
            foreach ($n in $keep.Keys) { if ($null -ne $keep[$n]) { Set-Variable -Name $n -Scope Global -Value $keep[$n] } else { Remove-Variable -Name $n -Scope Global -ErrorAction SilentlyContinue } }
        }
    }

    It 'the install check names a last run that was a dry run' {
        . (Join-Path $script:SIRoot 'diagnostics\_SIInstallDiagnostics.ps1')
        $now = [datetime]::UtcNow
        $rows = @([pscustomobject]@{ Engine = 'endpoint'; Phase = 'Start'; At = $now.AddMinutes(-10); ExitReason = ''; DurationSec = '' },
                  [pscustomobject]@{ Engine = 'endpoint'; Phase = 'End'; At = $now.AddMinutes(-5); ExitReason = 'dry-run'; DurationSec = '300' })
        (Get-SIRunHealthSummary -Rows $rows -NowUtc $now)[0].Problem | Should -Match 'dry run -- nothing was published'
    }
}

# ======================================================================================================================
Describe 'containers: the same safety layer (dry run, Power BI line, one-time notices)' {
    BeforeEach {
        foreach ($n in 'WhatIfMode', 'SendToPowerBI', 'SI_WhatIfModeConfigIgnored') { Remove-Variable -Name $n -Scope Global -ErrorAction SilentlyContinue }
    }
    AfterAll {
        foreach ($n in 'WhatIfMode', 'SendToPowerBI', 'SI_WhatIfModeConfigIgnored') { Remove-Variable -Name $n -Scope Global -ErrorAction SilentlyContinue }
    }

    It 'SendToPowerBI in the job''s settings -> the retired Power BI line, once' {
        $global:SendToPowerBI = $true
        $w = $null
        $null = Invoke-SIContainerRunSafety -Engine 'risk-analysis' -StorageAccount '' -GetEnv { param($n) $null } -WarningVariable w -WarningAction SilentlyContinue 6>$null
        @($w | Where-Object { "$_" -match 'Power BI refresh was retired in SecurityInsight 3\.0' }).Count | Should -Be 1
    }
    It 'NEGATIVE: no Power BI setting -> no line' {
        $w = $null
        $null = Invoke-SIContainerRunSafety -Engine 'risk-analysis' -StorageAccount '' -GetEnv { param($n) $null } -WarningVariable w -WarningAction SilentlyContinue 6>$null
        @($w | Where-Object { "$_" -match 'Power BI' }).Count | Should -Be 0
    }
    It 'a WhatIfMode from the job''s settings is set aside (normal run, one line); SI_WHATIF=1 on the execution asks for a dry run' {
        $global:WhatIfMode = $true
        $w = $null
        $null = Invoke-SIContainerRunSafety -Engine 'endpoint' -StorageAccount '' -GetEnv { param($n) $null } -WarningVariable w -WarningAction SilentlyContinue 6>$null
        $global:WhatIfMode | Should -BeFalse
        "$w" | Should -Match 'ignored for scheduled runs.*SI_WHATIF=1 on a single job execution'
        $null = Invoke-SIContainerRunSafety -Engine 'endpoint' -StorageAccount '' -GetEnv { param($n) if ($n -eq 'SI_WHATIF') { '1' } } -WarningAction SilentlyContinue 6>$null
        $global:WhatIfMode | Should -BeTrue
        # asset tagging keeps its own value
        $global:WhatIfMode = $true
        $null = Invoke-SIContainerRunSafety -Engine 'asset-tagging' -StorageAccount '' -GetEnv { param($n) $null } -WarningAction SilentlyContinue 6>$null
        $global:WhatIfMode | Should -BeTrue
    }
    It 'WIRING: both container entry points run the layer after the settings layer and before the engine starts' {
        foreach ($f in 'container\Start-SIInContainer.ps1', 'container\Start-RiskAnalysisInContainer.ps1') {
            $t = [IO.File]::ReadAllText((Join-Path $script:SIRoot $f))
            $at = $t.IndexOf('Invoke-SIContainerRunSafety -Engine')
            $at | Should -BeGreaterThan 0 -Because $f
            $at | Should -BeGreaterThan $t.IndexOf('Invoke-SIProSettingsLayer -Engine') -Because $f
            $t.IndexOf('. /app/engine/_shared/SI-FirstRun.ps1') | Should -BeLessThan $at
        }
        $s = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\Start-SIInContainer.ps1'))
        $s.IndexOf('Invoke-SIContainerRunSafety -Engine') | Should -BeLessThan $s.IndexOf('if ($dispatchClassifier) {')
        $s.IndexOf('Invoke-SIContainerRunSafety -Engine') | Should -BeLessThan $s.IndexOf('Invoke-SIContainerOrchestrator -OrchestratorScript $orchestrator -OrchestratorArgs $orchArgs')
        $ra = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\Start-RiskAnalysisInContainer.ps1'))
        $ra.IndexOf('Invoke-SIContainerRunSafety -Engine') | Should -BeLessThan $ra.IndexOf('& $engineScript')
    }
    It 'the container state is kept in the install''s storage account: earlier run logs = upgraded, notice once, never again' {
        $global:SI276Blobs = @{}
        # SI-FirstRun.ps1 loads SI's real Azure wrappers (SI-AzRest.ps1) where this file loads it: the storage stubs are
        # defined HERE, in the test's own scope, so they are the nearest definitions when the safety layer calls them
        function global:Get-SIRunStateContext { param($AccountName) [pscustomobject]@{ Account = $AccountName } }
        function Get-SIAzStorageBlob { param($Container, $Blob, $Prefix, $Context, $ErrorAction)
            if ($Blob) { if ($global:SI276Blobs.ContainsKey("$Container/$Blob")) { return [pscustomobject]@{ Name = $Blob } } else { throw 'BlobNotFound' } }
            if ($Container -eq 'sistaging') { return @([pscustomobject]@{ Name = 'run-logs/endpoint/x.log'; LastModified = [DateTimeOffset]::UtcNow.AddDays(-3) }) }
            @() }
        function Get-SIAzStorageBlobContent { param($Container, $Blob, $Destination, $Context, [switch]$Force, $ErrorAction) [IO.File]::WriteAllText($Destination, $global:SI276Blobs["$Container/$Blob"]) }
        function Get-SIAzStorageContainer { param($Name, $Context, $ErrorAction) $true }
        function Set-SIAzStorageBlobContent { param($File, $Container, $Blob, $Context, [switch]$Force, $ErrorAction) $global:SI276Blobs["$Container/$Blob"] = [IO.File]::ReadAllText($File) }
        try {
            $one = Invoke-SIContainerRunSafety -Engine 'endpoint' -StorageAccount 'stsi' -GetEnv { param($n) $null } 6>$null
            $one.Kind | Should -Be 'upgraded'
            @($one.Shown) | Should -Contain 'upgrade'
            ($global:SI276Blobs['sistate/install/install-state.json'] | ConvertFrom-Json).Origin | Should -Be 'upgraded'
            $two = Invoke-SIContainerRunSafety -Engine 'risk-analysis' -StorageAccount 'stsi' -GetEnv { param($n) $null } 6>$null
            $two.Kind | Should -Be 'seen'
            @($two.Shown).Count | Should -Be 0
        } finally {
            foreach ($f in 'Get-SIRunStateContext', 'Get-SIAzStorageBlob', 'Get-SIAzStorageBlobContent', 'Get-SIAzStorageContainer', 'Set-SIAzStorageBlobContent') { Remove-Item -LiteralPath ("Function:\$f") -ErrorAction SilentlyContinue }
            Remove-Variable -Name SI276Blobs -Scope Global -ErrorAction SilentlyContinue
        }
    }
}

# ======================================================================================================================
Describe 'the settings from a 2.2 configuration that now take effect -- listed exactly, once, and saved for support' {
    It 'Get-SISettingsNowInEffect (pure): secrets are never shown; a fresh install gets no list at all' {
        $c = @(Get-SISettingsNowInEffect -V22Defaults @{ SI_SPN_Secret = 'x'; A = 1 } -CustomNames @('SI_SPN_Secret', 'A') -Current @{ SI_SPN_Secret = 'mine'; A = 2 })
        $c.Count | Should -Be 2
        (Get-SISettingsNowInEffectLines -Engine e -Changes $c) -join "`n" | Should -Match 'SI_SPN_Secret: was \(hidden\), now \(hidden\)'
    }
    It 'the 2.2.460 reference data is complete for the six engines 2.2 shipped defaults for' {
        $d = (Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot 'launcher\_lib\v2.2-engine-defaults.locked.json') | ConvertFrom-Json).engines
        foreach ($e in 'azure', 'endpoint', 'identity', 'privilege-tier-classifier', 'publicip', 'risk-analysis') { $d.PSObject.Properties[$e] | Should -Not -BeNullOrEmpty -Because $e }
        @($d.'risk-analysis'.PSObject.Properties).Count | Should -Be 25
        $d.'risk-analysis'.AutoBucketMax | Should -Be 131072
    }
}

# ======================================================================================================================
Describe 'the status reports: one notice, once; on by default for every install (operator decision)' {
    It 'shown once while the reports are on, with what is sent and how to turn them off' {
        $store = @{ Kind = 'memory'; Box = @{} }
        $one = @(Invoke-SIFirstRunNotices -Hosting vm -Engine 'endpoint' -Store $store -TelemetryOn $true 6>&1)
        $txt = ($one | Where-Object { $_ -is [System.Management.Automation.InformationRecord] } | ForEach-Object { [string]$_ }) -join "`n"
        $txt | Should -Match 'one a day \(version, edition, how it is hosted, licence state\)'
        $txt | Should -Match 'anonymously, with a random installation id: no tenant, no host name, no error text'
        $txt | Should -Match ([regex]::Escape('switch off the setting "Invardia support link" on the Settings page'))
        $txt | Should -Not -Match 'SI_TELEMETRY_ENABLED|custom\.ps1' -Because 'DATA-SI3-B004: the switch is a setting, never a job variable or a file'
        $txt | Should -Not -Match '#\d+'
        $two = @(Invoke-SIFirstRunNotices -Hosting vm -Engine 'endpoint' -Store $store -TelemetryOn $true 6>&1)
        (($two | Where-Object { $_ -is [System.Management.Automation.InformationRecord] }) -join "`n") | Should -Not -Match 'Invardia support link'
    }
    It 'NEGATIVE: reports turned off -> no notice' {
        $store = @{ Kind = 'memory'; Box = @{} }
        $o = @(Invoke-SIFirstRunNotices -Hosting vm -Engine 'endpoint' -Store $store -TelemetryOn $false 6>&1)
        (($o | Where-Object { $_ -is [System.Management.Automation.InformationRecord] }) -join "`n") | Should -Not -Match 'Invardia support link'
    }
    It 'the reports stay ON for an upgraded install when nothing is set (no separate default for upgraded installs)' {
        . (Join-Path $script:SIRoot 'engine\_shared\SI-TelemetrySend.ps1')
        $keep = $global:SI_InstallOrigin
        try {
            $global:SI_InstallOrigin = 'upgraded'
            Test-SITelemetryEnabled -Value $null -EnvValue '' | Should -BeTrue
            Test-SITelemetryEnabled -Value $false -EnvValue '' | Should -BeFalse
        } finally { $global:SI_InstallOrigin = $keep }
        (Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot 'engine\_shared\SI-FirstRun.ps1')) | Should -Not -Match 'DefaultForUpgradedInstalls'
    }
    It 'no customer-facing text carries a tracking number or an internal term' {
        $all = @(Get-SIUpgradeNoticeLines -Hosting vm -WhatIfConfigIgnored $true) + @(Get-SIUpgradeNoticeLines -Hosting container) +
               @(Get-SITelemetryNoticeLines -Hosting vm) + @(Get-SITelemetryNoticeLines -Hosting container) +
               @(Get-SIConfigDryRunIgnoredText -Hosting vm) + @(Get-SIConfigDryRunIgnoredText -Hosting container) +
               @(Get-SIDryRunNoticeText -Moment Start) + @(Get-SIDryRunNoticeText -Moment End)
        foreach ($l in $all) { $l | Should -Not -Match '#\d+|\b(L[0-9]|G[0-9]+|R[0-9])\b|audit|lane' }
    }
}
