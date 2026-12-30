#Requires -Version 5.1
<#
    #1624 (3.1.86) HEALTH TELEMETRY ON BY DEFAULT (owner 2026-12-08: "health telemetry must be on acrosss all solutions").
    Every IDENTIFIED install sends its health telemetry by default; an ANONYMOUS install (Community: no install key,
    Get-SITelemetryContext Mode 'anonymous') sends none of it. What must hold:
      * THE UNKNOWN RING: a field Invardia takes from every ring (its ConfirmedRings = 0, 1, 2, 3) is ON in 'auto' for an
        identified caller also when the install's ring is not known (-RingUnknownOn) -- the heartbeat fields, Collections,
        supportSqlAccess's JIT keys, SignedRequests, Pipeline's progress / 'stopped', the hold fields, the release fields and
        the guard-heal outcomes; no field waits for Invardia any more (ResourceGroup, normalRunMinutes, RunProgress: live in 3.1.97); 'off' still turns any of it off;
        without -RingUnknownOn (the anonymous paths) nothing changes;
      * the identified callers pass it (executed: New-SIHeartbeatFields with no ring carries ScopedDirectory); the heartbeat
        job sends nothing for an anonymous install; the release fields are never read for one;
      * THE GENERIC RUN CODES (R1): on by default (Invardia's generic splitting is on its main), identified only;
      * THE SETUP REPORT'S PERMISSIONS: on by default -- the INSTALL's (every engine's newest run-end check, newest per
        identity, ConvertTo-SISetupPermissionsFromRuns), only Invardia's fields; anonymous: no setup report, no read.
    Nothing contacts Azure, Log Analytics or Invardia: every send goes to a stub transport, every read to a seam.
#>

BeforeAll {
    $script:SavedInvardiaConnect = $global:SI_Invardia_Connect; $global:SI_Invardia_Connect = 'on'
    $script:SavedEndpointEnv = $env:SI_TELEMETRY_ENDPOINT
    $env:SI_TELEMETRY_ENDPOINT = 'https://127.0.0.1:9/api/uplink/v1/report'
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-SetupUplink.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-PermissionCheck.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-Guard.ps1')
    $script:Catalog = Get-SISetupCatalog -SIRoot $script:SIRoot
    $script:Now = [datetime]::SpecifyKind([datetime]'2026-12-08T10:00:00', [DateTimeKind]::Utc)
    # Invardia's validator (packages/core/src/uplink.ts SETUP_FIELDS / setup.ts validateSetupReport)
    $script:SetupFields = @('Schema', 'Kind', 'Product', 'Version', 'Ring', 'Edition', 'LastSeenUtc', 'GetStarted', 'Findings', 'Permissions', 'MissingIds', 'Controls')
    function script:New-Ctx([string]$Mode = 'identified', [string]$Dir, $Ring = $null) {
        [pscustomobject]@{ Mode = $Mode; Endpoint = 'https://stub.example.test/report'
                           AccessCode = $(if ($Mode -eq 'anonymous') { 'invardia-community-telemetry-v1' } else { 'inv-TESTKEYabcdefghijklmnopqrstuvwxyz' })
                           Edition = $(if ($Mode -eq 'anonymous') { 'community' } else { 'pro' }); LicenceState = $(if ($Mode -eq 'anonymous') { 'none' } else { 'valid' })
                           Version = '3.1.86'; Hosting = 'container'; RuntimeIdentity = 'mi-container'
                           InstallId = $(if ($Mode -eq 'anonymous') { '0f3c9a2e-5b7d-4c1a-9e8f-1a2b3c4d5e6f' } else { '' })
                           TenantId = $(if ($Mode -eq 'anonymous') { '' } else { '7f3e2a10-4b5c-4d6e-8f90-a1b2c3d4e5f6' }); StateDirectory = $Dir
                           Ring = $Ring; RingSource = $(if ($null -ne $Ring) { 'setting' } else { '' }); EnvironmentName = ''; LicenceId = ''; Endpoints = @(); AnonymousReason = '' }
    }
    function script:New-RunCtx([string]$Engine = 'identity') {
        [pscustomobject]@{ RunId = [guid]::NewGuid().ToString(); Engine = $Engine; ShardIndex = 0; ShardCount = 1; StartedAt = [datetime]'2026-12-08T06:00:00Z'; FailedStep = 'run' }
    }
    $script:Posts = New-Object System.Collections.Generic.List[object]
    $script:StubOk = { param($Record, $Endpoint, $AccessCode, $TimeoutSec) $script:Posts.Add($Record); [pscustomobject]@{ Status = 'ok'; Reason = 'accepted' } }
    function script:Reset-Telemetry {
        $global:SI_TelemetryHalted = $null; $global:SI_TelemetryWarned = $null; $global:SI_TelemetryContext = $null; $global:SI_Telemetry_Enabled = $null
        $global:SI_Telemetry_SetupControls = $null; $global:SI_InstallRingFacts = $null; $global:SI_RunNoteCodes = $null; $script:Posts.Clear()
    }
    # one engine's run-end record as SI_RunHealth_CL keeps it (ConvertTo-SIPermissionGapsJson)
    function script:New-GapsRow([string]$Engine, [string]$Identity, [string]$At, [object[]]$Items) {
        [pscustomobject]@{ Engine = $Engine; At = $At
            Gaps = (ConvertTo-SIPermissionGapsJson -Check ([pscustomobject]@{ Engine = $Engine; Identity = $Identity; Label = ''; Error = ''; Checked = $Items })) }
    }
    function script:New-PermItem([string]$Area, [string]$Item, [string]$State) { [pscustomobject]@{ Area = $Area; Item = $Item; State = $State; Fix = '' } }
}

AfterAll {
    $global:SI_Invardia_Connect = $script:SavedInvardiaConnect
    $env:SI_TELEMETRY_ENDPOINT = $script:SavedEndpointEnv
    Reset-Telemetry
}

Describe '#1624 the unknown ring: an identified caller''s every-ring field is ON; partial rings, off and the anonymous paths are unchanged' -Tag 'none' {
    It 'Resolve-SIUplinkFieldSwitch: every ring confirmed + -RingUnknownOn = on; without it, a partial list or off = off' {
        (Resolve-SIUplinkFieldSwitch -Name 'X' -Value $null -EnvValue '' -Ring $null -ConfirmedRings @(0, 1, 2, 3) -RingUnknownOn).On | Should -BeTrue
        (Resolve-SIUplinkFieldSwitch -Name 'X' -Value $null -EnvValue '' -Ring $null -ConfirmedRings @(0, 1, 2, 3)).On | Should -BeFalse -Because 'not identified: as before'
        (Resolve-SIUplinkFieldSwitch -Name 'X' -Value $null -EnvValue '' -Ring $null -ConfirmedRings @(0, 1) -RingUnknownOn).On | Should -BeFalse -Because 'a field not yet taken on every ring waits'
        (Resolve-SIUplinkFieldSwitch -Name 'X' -Value $null -EnvValue '' -Ring $null -ConfirmedRings @() -RingUnknownOn).On | Should -BeFalse
        (Resolve-SIUplinkFieldSwitch -Name 'X' -Value 'off' -EnvValue '' -Ring $null -ConfirmedRings @(0, 1, 2, 3) -RingUnknownOn).On | Should -BeFalse -Because 'the per-install off stays'
        (Resolve-SIUplinkFieldSwitch -Name 'X' -Value $null -EnvValue '' -Ring 2 -ConfirmedRings @(0, 1, 2, 3) -RingUnknownOn).On | Should -BeTrue
    }
    It 'every heartbeat field (each confirmed on every ring) is on for an identified install with no known ring' {
        # JobEnds waits for Invardia (framework JOB-ENDS-1, server first): off while its ring list is empty, held by SIv3-HeartbeatJobEnds
        $waits = @('JobEnds' | Where-Object { -not @((Get-SIHeartbeatFieldsContract).ConfirmedRings[$_]).Count })
        foreach ($f in @((Get-SIHeartbeatFieldsContract).Names | Where-Object { $_ -notin $waits })) {
            Test-SIUplinkEveryRing -Rings @((Get-SIHeartbeatFieldsContract).ConfirmedRings[$f]) | Should -BeTrue -Because "$f is taken on every ring"
            (Resolve-SIUplinkHeartbeatFieldSwitch -Field $f -Ring $null -Value $null -EnvValue '' -RingUnknownOn).On | Should -BeTrue -Because $f
        }
        (Resolve-SIUplinkPipelineEtaSwitch -Ring $null -Value $null -EnvValue '' -RingUnknownOn).On | Should -BeTrue
        (Resolve-SIUplinkPipelineStoppedSwitch -Ring $null -Value $null -EnvValue '' -RingUnknownOn).On | Should -BeTrue
        (Resolve-SIUplinkCollectionsSwitch -Value $null -EnvValue '' -Ring $null -RingUnknownOn).On | Should -BeTrue
        (Resolve-SIUplinkSupportSqlAccessJitSwitch -Value $null -EnvValue '' -Ring $null -RingUnknownOn).On | Should -BeTrue
        (Resolve-SIUplinkSignedRequestsSwitch -Value $null -EnvValue '' -Ring $null -RingUnknownOn).On | Should -BeTrue
        (Resolve-SIUplinkHoldFieldsSwitch -Ring $null -Value $null -EnvValue '' -RingUnknownOn).On | Should -BeTrue
        (Resolve-SIReleaseControlSwitch -Value $null -EnvValue '' -Ring $null -RingUnknownOn).On | Should -BeTrue
        (Resolve-SIGuardHealOutcomesSwitch -Value $null -EnvValue '' -Ring $null -RingUnknownOn).On | Should -BeTrue
        Get-Command -Name Resolve-SIUplinkRunProgressSwitch -ErrorAction SilentlyContinue | Should -BeNullOrEmpty -Because 'RunProgress: live at Invardia since 3.1.97 (HEARTBEAT-FIELDS v15) -- sent on every heartbeat, no switch'
    }
    It 'without -RingUnknownOn (anonymous / not identified) the unknown ring still sends nothing' {
        (Resolve-SIUplinkHoldFieldsSwitch -Ring $null -Value $null -EnvValue '').On | Should -BeFalse
        (Resolve-SIReleaseControlSwitch -Value $null -EnvValue '' -Ring $null).On | Should -BeFalse
        (Resolve-SIGuardHealOutcomesSwitch -Value $null -EnvValue '' -Ring $null).On | Should -BeFalse
        (Resolve-SIUplinkCollectionsSwitch -Value $null -EnvValue '' -Ring $null).On | Should -BeFalse
    }
}

Describe '#1624 the identified callers pass it; an anonymous install sends none of it' {
    It 'New-SIHeartbeatFields (the identified heartbeat job) with NO known ring carries ScopedDirectory without a forced switch' {
        $rec = [ordered]@{ complete = $true; groupsNamed = 1; groupsFresh = 1; appState = 'fresh'; graphLookup = $false; oldestCompleteUtc = '2026-12-08T09:00:00Z' }
        foreach ($ring in @($null, 2)) {
            $out = New-SIHeartbeatFields -Ring $ring -NowUtc $script:Now -ScopedDirectory $rec -Log { param($l) }
            @($out.Keys) | Should -Contain 'ScopedDirectory' -Because "ring '$ring'"
        }
    }
    It 'the half-hourly heartbeat sends nothing for an anonymous install (the transport is never called)' {
        $sent = New-Object System.Collections.Generic.List[object]
        $tx = { param($Record, $Endpoint, $AccessCode, $TimeoutSec) $sent.Add($Record); [pscustomobject]@{ Status = 'ok'; Reason = 'ok'; SupersededBy = '' } }.GetNewClosure()
        $r = Send-SIHeartbeatTick -Context (New-Ctx anonymous $TestDrive) -Transport $tx -Now $script:Now -ClaimInvoke { param($s, $p, $m) @{ Claimed = 1 } } -HeartbeatCounts { @{} } -FieldSwitch @{}
        $r.Status | Should -Be 'skipped'
        $sent.Count | Should -Be 0
    }
    It 'the release fields: identified with no known ring passes the switch; anonymous never' {
        Reset-Telemetry
        (Get-SITelemetryReleaseFields -Context (New-Ctx anonymous $TestDrive) -NowUtc $script:Now).Reason | Should -Be 'anonymous: never'
        (Get-SITelemetryReleaseFields -Context (New-Ctx identified $TestDrive $null) -NowUtc $script:Now).Reason | Should -Not -Match 'ring is not known' -Because 'the unknown ring no longer holds them back'
    }
    It 'the source: every identified caller passes -RingUnknownOn; the run report''s hold fields only when not anonymous' {
        $hj = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1'))
        foreach ($fn in 'SupportSqlAccessJit', 'SignedRequests', 'Collections') { $hj | Should -Match ([regex]::Escape("(Resolve-SIUplink$($fn)Switch -Ring `$ring -RingUnknownOn)")) -Because $fn }
        $hf = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatFields.ps1'))
        $hf | Should -Match ([regex]::Escape('(Resolve-SIUplinkHeartbeatFieldSwitch -Field $n -Ring $Ring -RingUnknownOn).On'))
        $ts = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-TelemetrySend.ps1'))
        ([regex]::Matches($ts, [regex]::Escape('-RingUnknownOn:(-not $anon)'))).Count | Should -Be 3 -Because 'the run report''s hold fields twice, and #1664''s head code reads Reports[0] with the SAME hold switch'
        $g = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-Guard.ps1')) + [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-GuardHeal.ps1'))
        ([regex]::Matches($g, [regex]::Escape('-RingUnknownOn:([string]$ctx.Mode -eq ''identified'')'))).Count | Should -Be 3
    }
}

Describe '#1624 the generic run codes: ON by default, identified only' {
    BeforeEach { Reset-Telemetry }
    It 'an identified run refused by Graph carries ONE si-flow-1211 item; an anonymous one carries none' {
        Test-SIRunGenericCodesOn | Should -BeTrue
        $text = 'GET https://graph.microsoft.com/v1.0/users: The remote server returned an error: (403) Forbidden.'
        $null = Send-SITelemetryRunEnd -RunContext (New-RunCtx) -ExitReason 'success-partial' -ErrorMessage $text -AssetCount 10 -Context (New-Ctx identified $TestDrive 2) -Transport $script:StubOk -Now $script:Now -NoHeartbeat
        $run = @($script:Posts | Where-Object { "$($_.Kind)" -eq 'run' })[0]
        @($run.Reports | Where-Object { $_ } | ForEach-Object Code) | Should -Be @('si-flow-1211')
        Reset-Telemetry
        $null = Send-SITelemetryRunEnd -RunContext (New-RunCtx) -ExitReason 'success-partial' -ErrorMessage $text -AssetCount 10 -Context (New-Ctx anonymous $TestDrive 2) -Transport $script:StubOk -Now $script:Now -NoHeartbeat
        $anon = @($script:Posts | Where-Object { "$($_.Kind)" -eq 'run' })[0]
        @($anon.Reports | Where-Object { $_ } | ForEach-Object Code) | Should -BeNullOrEmpty
    }
}

Describe '#1624 the setup report''s Permissions: the INSTALL''s, on by default' {
    It 'the run-end record says how many it could tell (checked = ok + missing)' {
        $j = ConvertTo-SIPermissionGapsJson -Check ([pscustomobject]@{ Engine = 'e'; Identity = 'id-1'; Label = ''; Error = ''; Checked = @(
            (New-PermItem 'Microsoft Graph' 'User.Read.All' 'ok'), (New-PermItem 'Microsoft Graph' 'AuditLog.Read.All' 'missing'),
            (New-PermItem 'Azure' 'Reader' 'not-checked'), (New-PermItem 'Defender' 'Machine.Read.All' 'support-step')) }) | ConvertFrom-Json
        $j.checked | Should -Be 2; $j.missing | Should -Be 1; $j.notChecked | Should -Be 1
    }
    It 'newest per identity, summed over identities; ids unique; old (no checked), failed and unreadable records do not count' {
        $rows = @(
            (New-GapsRow 'identity' 'id-1' '2026-12-07T06:00:00Z' @((New-PermItem 'Microsoft Graph' 'User.Read.All' 'ok'), (New-PermItem 'Microsoft Graph' 'AuditLog.Read.All' 'missing'))),
            # the same identity, newer: this one counts for id-1
            (New-GapsRow 'endpoint' 'id-1' '2026-12-08T06:00:00Z' @((New-PermItem 'Microsoft Graph' 'User.Read.All' 'ok'), (New-PermItem 'Microsoft Graph' 'Device.Read.All' 'ok'), (New-PermItem 'Microsoft Graph' 'AuditLog.Read.All' 'missing'))),
            (New-GapsRow 'tagging' 'id-2' '2026-12-08T05:00:00Z' @((New-PermItem 'Azure' 'Tag Contributor (/subscriptions/0000)' 'missing'), (New-PermItem 'Microsoft Graph' 'AuditLog.Read.All' 'missing'))),
            [pscustomobject]@{ Engine = 'old'; At = '2026-12-08T07:00:00Z'; Gaps = '{"v":1,"engine":"old","identity":"id-3","missing":1,"notChecked":0,"items":[{"area":"Microsoft Graph","item":"X.Read.All","state":"missing"}],"more":0}' },
            [pscustomobject]@{ Engine = 'broken'; At = '2026-12-08T07:00:00Z'; Gaps = '{"v":1,"engine":"broken","identity":"id-4","missing":0,"notChecked":0,"checked":0,"items":[],"more":0,"error":"could not run"}' },
            [pscustomobject]@{ Engine = 'junk'; At = '2026-12-08T07:00:00Z'; Gaps = 'not json' })
        $p = ConvertTo-SISetupPermissionsFromRuns -Rows $rows
        $p.Permissions.expected | Should -Be 5 -Because 'id-1 newest (3) + id-2 (2)'
        $p.Permissions.missing | Should -Be 3 -Because 'id-1 newest (1) + id-2 (2)'
        @($p.MissingIds) | Should -Be @('AuditLog.Read.All', 'Tag-Contributor')
        @($p.Permissions.PSObject.Properties.Name) | Should -Be @('expected', 'missing')
        ConvertTo-SISetupPermissionsFromRuns -Rows @() | Should -BeNullOrEmpty
        ConvertTo-SISetupPermissionsFromRuns -Rows @($rows[3], $rows[4], $rows[5]) | Should -BeNullOrEmpty -Because 'no record that counts = left out, never guessed'
        Get-SISetupPermissionsFromRuns -RunQuery { param($k) throw 'workspace not readable' } | Should -BeNullOrEmpty
        Get-SISetupPermissionsKql | Should -Match 'ago\(8d\)'
    }
    It 'identified: the setup report carries Permissions + MissingIds from the engines'' records, only Invardia''s fields; anonymous: no setup report and no read' {
        Reset-Telemetry
        (Get-SISetupUplinkState).SendPermissions | Should -BeTrue
        $rows = @((New-GapsRow 'identity' 'id-1' '2026-12-08T06:00:00Z' @((New-PermItem 'Microsoft Graph' 'User.Read.All' 'ok'), (New-PermItem 'Microsoft Graph' 'AuditLog.Read.All' 'missing'))))
        $asked = New-Object System.Collections.Generic.List[string]
        $q = { param($Kql) $asked.Add([string]$Kql); $rows }.GetNewClosure()
        $null = Send-SITelemetryRunEnd -RunContext (New-RunCtx) -ExitReason 'success' -Context (New-Ctx identified (Join-Path $TestDrive 'p1') 2) -Transport $script:StubOk -Now $script:Now -HeartbeatCounts { @{} } -SetupCatalog $script:Catalog -PermissionRuns $q
        $setup = @($script:Posts | Where-Object { "$($_.Kind)" -eq 'setup' })
        $setup.Count | Should -Be 1
        $setup[0].Permissions.expected | Should -Be 2; $setup[0].Permissions.missing | Should -Be 1
        @($setup[0].MissingIds) | Should -Be @('AuditLog.Read.All')
        @($setup[0].PSObject.Properties.Name | Where-Object { $script:SetupFields -cnotcontains $_ }) | Should -BeNullOrEmpty
        $asked.Count | Should -Be 1
        Reset-Telemetry; $asked.Clear()
        $null = Send-SITelemetryRunEnd -RunContext (New-RunCtx) -ExitReason 'success' -Context (New-Ctx anonymous (Join-Path $TestDrive 'p2') 2) -Transport $script:StubOk -Now $script:Now -SetupCatalog $script:Catalog -PermissionRuns $q
        @($script:Posts | Where-Object { "$($_.Kind)" -eq 'setup' }).Count | Should -Be 0
        $asked.Count | Should -Be 0 -Because 'an anonymous install never reads them'
    }
    It 'a read that fails costs only the Permissions: the setup report still goes, without them' {
        Reset-Telemetry
        $null = Send-SITelemetryRunEnd -RunContext (New-RunCtx) -ExitReason 'success' -Context (New-Ctx identified (Join-Path $TestDrive 'p3') 2) -Transport $script:StubOk -Now $script:Now -HeartbeatCounts { @{} } -SetupCatalog $script:Catalog -PermissionRuns { param($k) throw 'not readable' }
        $setup = @($script:Posts | Where-Object { "$($_.Kind)" -eq 'setup' })
        $setup.Count | Should -Be 1
        $setup[0].PSObject.Properties['Permissions'] | Should -BeNullOrEmpty
    }
    It 'the report the HEARTBEAT owns (#1618) carries the same Permissions + MissingIds; a failed read sends it without them' {
        Reset-Telemetry
        $rows = @((New-GapsRow 'identity' 'id-1' '2026-12-08T06:00:00Z' @((New-PermItem 'Microsoft Graph' 'User.Read.All' 'ok'), (New-PermItem 'Microsoft Graph' 'AuditLog.Read.All' 'missing'))))
        $asked = New-Object System.Collections.Generic.List[string]
        $q = { param($Kql) $asked.Add([string]$Kql); $rows }.GetNewClosure()
        $claim = { param($sql, $p, $mode)
            if ($sql -match "N'SetupReport'" -and $sql -match 'UPDATE cfg\.InstallState') { return @{ Done = 1 } }
            if ($sql -match 'cfg\.AccessAssignment' -and $sql -match "N'SetupReport'") { return , @([pscustomobject]@{ K = 'admins'; Name = $null; N = 1; Txt = $null }) }
            if ($sql -match 'HeartbeatJob') { return @{ Claimed = 1 } } }
        $tick = { param($rq) Send-SIHeartbeatTick -Context (New-Ctx identified (Join-Path $TestDrive 'hb') 1) -Transport $script:StubOk -Now $script:Now -HeartbeatCounts { @{} } -CollectionRows @() `
                    -ClaimInvoke $claim -Collections $false -RunProgress $false -SetupReport $true -SetupCatalog $script:Catalog -SetupGlobals @{} -SetupCiStatus $null -SetupPermissionRuns $rq 3>$null 6>$null }
        $null = & $tick $q
        $setup = @($script:Posts | Where-Object { "$($_.Kind)" -eq 'setup' })
        $setup.Count | Should -Be 1
        $setup[0].Permissions.expected | Should -Be 2; $setup[0].Permissions.missing | Should -Be 1
        @($setup[0].MissingIds) | Should -Be @('AuditLog.Read.All')
        @($setup[0].PSObject.Properties.Name | Where-Object { $script:SetupFields -cnotcontains $_ }) | Should -BeNullOrEmpty
        $asked.Count | Should -Be 1
        Reset-Telemetry
        $null = & $tick { param($Kql) throw 'workspace not readable' }
        $setup = @($script:Posts | Where-Object { "$($_.Kind)" -eq 'setup' })
        $setup.Count | Should -Be 1 -Because 'a read that fails costs only the Permissions'
        $setup[0].PSObject.Properties['Permissions'] | Should -BeNullOrEmpty
    }
}
