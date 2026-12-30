#Requires -Version 5.1
<#
    THE HEARTBEAT KEY ScopedDirectory (Invardia 2026-12-05: a soft top-level key for every product; PEOPLE-SEARCH-1
    expand-then-contract) -- engine\_shared\SI-HeartbeatFields.ps1. Invardia's contract carries it (SCOPED_DIRECTORY_STATE_CONTRACT,
    soft), so #1624 (owner 2026-12-08: "health telemetry must be on acrosss all solutions") sends it on EVERY ring (ONE line: its ConfirmedRings).
      * THE SHAPE: EXACTLY { complete, groupsNamed, groupsFresh, appState, oldestCompleteUtc, graphLookup, checkedUtc } in that
        order -- a good block passes Test-SIHeartbeatField; every way off it (a key renamed -- 'app' -- missing, extra, out of
        order; a value outside its list or range; complete while a part is not fresh) is refused;
      * the block built from the read-only completeness record passes the shape;
      * ON (#1624): every ring sends it on 'auto' (an identified install with an unknown ring too); its switch 'off' turns it
        off; the tick carries it, checked; it is one of the optional fields a refused heartbeat drops.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
    # Invardia's accepted shape (2026-12-05), written out here on purpose: the product's list must match it key for key
    $script:Shape = @('complete', 'groupsNamed', 'groupsFresh', 'appState', 'oldestCompleteUtc', 'graphLookup', 'checkedUtc')
    function script:Good {
        [pscustomobject][ordered]@{ complete = $true; groupsNamed = [long]3; groupsFresh = [long]3; appState = 'fresh'
            oldestCompleteUtc = '2026-12-05T10:00:00Z'; graphLookup = $null; checkedUtc = '2026-12-05T11:00:00Z' }
    }
    function script:With([hashtable]$Change, [string[]]$Drop = @(), [hashtable]$Add = @{}) {
        $o = [ordered]@{}
        foreach ($p in (Good).PSObject.Properties) { if ($Drop -notcontains $p.Name) { $o[$p.Name] = $(if ($Change.ContainsKey($p.Name)) { $Change[$p.Name] } else { $p.Value }) } }
        foreach ($k in $Add.Keys) { $o[$k] = $Add[$k] }
        [pscustomobject]$o
    }
}

Describe 'ScopedDirectory: the agreed shape (Invardia 2026-12-05)' -Tag 'none' {
    It 'the product''s key list IS Invardia''s shape, key for key and in order (appState, never app)' {
        @((Get-SIHeartbeatFieldsContract).Fields.ScopedDirectory) | Should -Be $script:Shape
        @((Get-SIHeartbeatFieldsContract).Names) | Should -Contain 'ScopedDirectory'
        Test-SIHeartbeatField -Name 'ScopedDirectory' -Value (Good) | Should -BeNullOrEmpty
        Test-SIHeartbeatField -Name 'ScopedDirectory' -Value (With @{ complete = $false; groupsFresh = [long]1; appState = 'stale'; oldestCompleteUtc = $null; graphLookup = $true }) | Should -BeNullOrEmpty
    }
    It 'every way off the shape is refused' {
        $bad = @(
            @{ Why = 'the old name app'; V = (With @{} -Drop 'appState' -Add @{ app = 'fresh' }) }
            @{ Why = 'a key missing'; V = (With @{} -Drop 'checkedUtc') }
            @{ Why = 'an extra key'; V = (With @{} -Add @{ extra = 1 }) }
            @{ Why = 'out of order'; V = [pscustomobject][ordered]@{ groupsNamed = [long]1; complete = $true; groupsFresh = [long]1; appState = 'fresh'; oldestCompleteUtc = $null; graphLookup = $null; checkedUtc = '2026-12-05T11:00:00Z' } }
            @{ Why = 'complete not a bool'; V = (With @{ complete = 'yes' }) }
            @{ Why = 'a negative count'; V = (With @{ groupsNamed = [long]-1 }) }
            @{ Why = 'a count over 10000'; V = (With @{ groupsNamed = [long]10001; groupsFresh = [long]1; complete = $false }) }
            @{ Why = 'more fresh than named'; V = (With @{ groupsNamed = [long]1; groupsFresh = [long]2; complete = $false }) }
            @{ Why = 'appState outside its list'; V = (With @{ appState = 'Fresh' }) }
            @{ Why = 'a local time'; V = (With @{ oldestCompleteUtc = '2026-12-05 10:00' }) }
            @{ Why = 'graphLookup a word'; V = (With @{ graphLookup = 'on' }) }
            @{ Why = 'no checkedUtc'; V = (With @{ checkedUtc = $null }) }
            @{ Why = 'complete while a group is stale'; V = (With @{ groupsFresh = [long]2 }) }
            @{ Why = 'complete while the application is not fresh'; V = (With @{ appState = 'unknown' }) }
            @{ Why = 'a dictionary, not an object'; V = [ordered]@{ complete = $true } }
        )
        foreach ($b in $bad) { Test-SIHeartbeatField -Name 'ScopedDirectory' -Value $b.V | Should -Not -BeNullOrEmpty -Because $b.Why }
        Test-SIHeartbeatField -Name 'ScopedDirectory' -Value $null | Should -Not -BeNullOrEmpty
    }
    It 'the block built from the read-only completeness record is exactly the shape and passes it' {
        $now = [datetime]::SpecifyKind([datetime]'2026-12-05T11:00:00', [DateTimeKind]::Utc)
        $rec = [ordered]@{ complete = $false; groupsNamed = 2; groupsFresh = 1; appState = 'fresh'; graphLookup = $true; oldestCompleteUtc = '2026-12-05T08:00:00Z' }
        $v = ConvertTo-SIHeartbeatScopedDirectory -Value $rec -NowUtc $now
        @($v.PSObject.Properties.Name) | Should -Be $script:Shape
        $v.checkedUtc | Should -Be '2026-12-05T11:00:00Z'
        Test-SIHeartbeatField -Name 'ScopedDirectory' -Value $v | Should -BeNullOrEmpty
        # nothing recorded yet: graphLookup null, no oldest read -- still the shape
        $v2 = ConvertTo-SIHeartbeatScopedDirectory -Value ([ordered]@{ complete = $false; groupsNamed = 0; groupsFresh = 0; appState = 'unknown'; graphLookup = $null; oldestCompleteUtc = $null }) -NowUtc $now
        Test-SIHeartbeatField -Name 'ScopedDirectory' -Value $v2 | Should -BeNullOrEmpty
        ConvertTo-SIHeartbeatScopedDirectory -Value $null | Should -BeNullOrEmpty -Because 'not known = the key is left out'
    }
}

Describe 'ScopedDirectory: ON on every ring (#1624, Invardia''s contract carries it)' {
    It 'every ring sends it on auto, an identified install with an unknown ring too; its switch off turns it off; the ONE place is its ConfirmedRings' {
        @((Get-SIHeartbeatFieldsContract).ConfirmedRings['ScopedDirectory']) | Should -Be @(0, 1, 2, 3)
        foreach ($ring in 0, 1, 2, 3) { (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'ScopedDirectory' -Ring $ring -Value $null -EnvValue '').On | Should -BeTrue -Because "ring $ring" }
        (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'ScopedDirectory' -Ring $null -Value $null -EnvValue '' -RingUnknownOn).On | Should -BeTrue -Because 'identified, the ring not known'
        (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'ScopedDirectory' -Ring 1 -Value 'off' -EnvValue '').On | Should -BeFalse -Because 'the per-install off stays'
        (Get-SIHeartbeatFieldsContract).AlwaysSentFields | Should -Not -Contain 'ScopedDirectory'
    }
    It 'with its switch on the tick carries it, checked; off it is not there; a block off the shape is left out' {
        $now = [datetime]::SpecifyKind([datetime]'2026-12-05T11:00:00', [DateTimeKind]::Utc)
        $rec = [ordered]@{ complete = $true; groupsNamed = 1; groupsFresh = 1; appState = 'fresh'; graphLookup = $false; oldestCompleteUtc = '2026-12-05T10:00:00Z' }
        $sw = @{}; foreach ($n in (Get-SIHeartbeatFieldsContract).Names) { $sw[$n] = ($n -eq 'ScopedDirectory') }
        $out = New-SIHeartbeatFields -Ring 1 -NowUtc $now -Switch $sw -ScopedDirectory $rec -Log { param($l) }
        @($out.Keys) | Should -Be @('ScopedDirectory')
        @($out['ScopedDirectory'].PSObject.Properties.Name) | Should -Be $script:Shape
        $sw['ScopedDirectory'] = $false
        $off = New-SIHeartbeatFields -Ring 1 -NowUtc $now -Switch $sw -ScopedDirectory $rec -Log { param($l) }
        @($off.Keys) | Should -Not -Contain 'ScopedDirectory'
        $sw['ScopedDirectory'] = $true
        $global:SI_HeartbeatFieldProblemsSaid = $false
        $left = New-SIHeartbeatFields -Ring 1 -NowUtc $now -Switch $sw -ScopedDirectory ([ordered]@{ complete = $true; groupsNamed = 2; groupsFresh = 1; appState = 'fresh' }) -Log { param($l) }
        @($left.Keys) | Should -Not -Contain 'ScopedDirectory' -Because 'complete while a group is not fresh: never sent half-right'
    }
    It 'a refused heartbeat drops it like every optional field' {
        Get-SITelemetryOptionalFields | Should -Contain 'ScopedDirectory'
        (Get-SIHeartbeatFieldDropOrder) | Should -Contain 'ScopedDirectory'
    }
}

Describe 'ScopedDirectory: Invardia''s own contract, where its repository is here' -Tag 'Live' {
    BeforeDiscovery {
        $script:InvTs = @(@($env:SI_INVARDIA_HEARTBEATSTATE, 'C:\claude-sessions\Invardia\packages\core\src\heartbeatstate.ts') | Where-Object { $_ -and (Test-Path -LiteralPath $_) })[0]
    }
    It 'heartbeatstate.ts carries ScopedDirectory with EXACTLY these names, complete and checkedUtc required (skipped where the Invardia repository is not here)' -Skip:(-not $script:InvTs) {
        $ts = [IO.File]::ReadAllText($script:InvTs)
        $m = [regex]::Match($ts, '(?s)ScopedDirectory:\s*soft\(\{\s*t:\s*''obj'',\s*fields:\s*\{(.*?)\}\s*\}\)')
        $m.Success | Should -BeTrue -Because 'Invardia''s contract holds the key'
        $body = $m.Groups[1].Value
        $names = @([regex]::Matches($body, '(?m)(?:^|,|\{)\s*([A-Za-z]+):') | ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ -notin 't', 'req' })
        $names | Should -Be @((Get-SIHeartbeatFieldsContract).Fields.ScopedDirectory)
        $body | Should -Match 'complete:\s*\{\s*t:\s*''bool'',\s*req:\s*true\s*\}'
        $body | Should -Match 'checkedUtc:\s*iso\(true\)'
        $body | Should -Match "appState:\s*oneOf\(\['fresh', 'stale', 'unknown'\]\)"
    }
}