#Requires -Version 5.1
<#
    DATA-SI3-034 -- THE EDITION IS READ FROM THE EDITION, NEVER FROM "HAS A DATABASE".

    Since 2026-10-18 every install has the database, Community too, so every reader that took "a database is configured /
    this run read it" for "Pro" named Community installs Pro: the mail header, the first-run Pro notice, the telemetry
    edition, the updater's telemetry (connected = pro) and the Risk Analysis AI summary default. They all ask ONE seam now,
    Get-SIRecordedEdition (engine\_shared\SI-InstallEdition.ps1): SI_InstallEdition, then SI_Edition, then the job's
    SI_CFG_SI_Edition, else "no record" (each reader's documented default). DATA-SI3-030 since: SI_InstallEdition (the settings
    layer's copy of cfg.InstallState 'Edition') or the row through -Store only -- never SI_Edition, never the job. Offline. PS 5.1 and pwsh 7.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . ([IO.Path]::Combine($script:SIRoot, 'engine', '_shared', 'SI-InstallEdition.ps1'))
    $script:Names = 'SI_InstallEdition', 'SI_Edition', 'SI_ProSqlServer', 'SI_ProSqlDatabase', 'SI_ProSettingsVersion'
    function script:Clear-EditionGlobals { foreach ($n in $script:Names) { Remove-Variable -Name $n -Scope Global -ErrorAction SilentlyContinue } }
    $script:NoEnv = { param($n) $null }
}

AfterAll { foreach ($n in $script:Names) { Remove-Variable -Name $n -Scope Global -ErrorAction SilentlyContinue } }

Describe 'the seam: Get-SIRecordedEdition' -Tag 'none' {
    BeforeEach { Clear-EditionGlobals }
    It 'DATA-SI3-030: reads the recorded row only -- SI_InstallEdition (the settings layer''s copy of cfg.InstallState ''Edition''), then -Store; never SI_Edition, never the job''s SI_CFG_SI_Edition' {
        $env1 = { param($n) if ($n -eq 'SI_CFG_SI_Edition') { 'pro' } }
        (Get-SIRecordedEdition -GetEnv $env1).Edition | Should -Be '' -Because 'the job''s variable is never read'
        $global:SI_Edition = 'Community'
        (Get-SIRecordedEdition -GetEnv $env1).Edition | Should -Be '' -Because 'SI_Edition from a settings file is never read'
        $global:SI_InstallEdition = ' PRO '
        $r = Get-SIRecordedEdition -GetEnv $env1
        ($r.Edition, $r.Source) | Should -Be @('pro', 'install-state')
        Remove-Variable -Name SI_InstallEdition -Scope Global
        $store = [pscustomobject]@{ Invoke = { param($q, $p, $m) if ($q -match "cfg\.InstallState WHERE Name = N'Edition'") { [pscustomobject]@{ Value = 'community' } } } }
        $r = Get-SIRecordedEdition -Store $store
        ($r.Edition, $r.Source) | Should -Be @('community', 'install-state')
    }
    It 'a value other than community / pro is skipped; nothing at all is "no record"' {
        $global:SI_InstallEdition = 'enterprise'; $global:SI_Edition = 'pro'
        $r = Get-SIRecordedEdition -GetEnv { param($n) 'trial' }
        ($r.Edition, $r.Source) | Should -Be @('', 'none')
    }
    It 'THE DEFECT: a configured database and a settings version decide NOTHING' {
        $global:SI_ProSqlServer = 'sql.example.invalid'; $global:SI_ProSqlDatabase = 'sqldb-si-pro'; $global:SI_ProSettingsVersion = 'v1'
        $env2 = { param($n) @{ SI_CFG_SI_ProSqlServer = 'sql.example.invalid'; SI_CFG_SI_ProSqlDatabase = 'db' }[$n] }
        (Get-SIRecordedEdition -GetEnv $env2).Edition | Should -Be ''
        $global:SI_InstallEdition = 'community'
        (Get-SIRecordedEdition -GetEnv $env2).Edition | Should -Be 'community'
    }
    It '-Globals reads a settings table instead of the live globals' {
        $global:SI_InstallEdition = 'pro'
        (Get-SIRecordedEdition -Globals @{ SI_InstallEdition = 'community' } -GetEnv $script:NoEnv).Edition | Should -Be 'community'
        (Get-SIRecordedEdition -Globals @{ SI_Edition = 'pro' } -GetEnv $script:NoEnv).Edition | Should -Be '' -Because 'SI_Edition is never read'
    }
    It 'Resolve-SIEditionOrDefault: the record wins; no record -> the caller''s default; a failing default -> community' {
        Resolve-SIEditionOrDefault -Recorded ([pscustomobject]@{ Edition = 'community' }) -Default { 'pro' } | Should -Be 'community'
        Resolve-SIEditionOrDefault -Recorded ([pscustomobject]@{ Edition = '' }) -Default { 'pro' } | Should -Be 'pro'
        Resolve-SIEditionOrDefault -Recorded ([pscustomobject]@{ Edition = '' }) -Default { throw 'x' } | Should -Be 'community'
        Resolve-SIEditionOrDefault -Recorded ([pscustomobject]@{ Edition = '' }) | Should -Be 'community'
    }
}

Describe 'the readers on the seam' {
    BeforeEach { Clear-EditionGlobals }
    It 'MAIL: a Community install with a database is COMMUNITY (it said PRO); recorded pro is PRO; a settings table without a record reads no licence' {
        . ([IO.Path]::Combine($script:SIRoot, 'engine', '_shared', 'SI-MailTransport.ps1'))
        (Get-SIMailEnvironment -Globals @{ SI_UpdateRing = 2; SI_ProSqlServer = 'sql.example'; SI_InstallEdition = 'community' }).Display | Should -Be 'your SecurityInsight (ring 2, COMMUNITY)'
        (Get-SIMailEnvironment -Globals @{ SI_UpdateRing = 2; SI_ProSqlServer = 'sql.example'; SI_InstallEdition = 'pro' }).Display | Should -Be 'your SecurityInsight (ring 2, PRO)'
        function global:Get-SIEdition { 'Pro' }
        try { (Get-SIMailEnvironment -Globals @{ SI_UpdateRing = 2 }).Display | Should -Be 'your SecurityInsight (ring 2, COMMUNITY)' -Because 'given -Globals the environment is pure: no record = Community, the live licence is not read' }
        finally { Remove-Item Function:\global:Get-SIEdition -ErrorAction SilentlyContinue }
    }
    It 'FIRST RUN: a Community install with a database gets no Pro notice; recorded pro does' {
        . ([IO.Path]::Combine($script:SIRoot, 'engine', '_shared', 'SI-FirstRun.ps1'))
        $global:SI_ProSqlServer = 'sql.example.invalid'; $global:SI_ProSqlDatabase = 'sidb'; $global:SI_InstallEdition = 'community'
        (Get-SIFirstRunProAuto).Pro | Should -BeFalse
        $global:SI_InstallEdition = 'pro'
        (Get-SIFirstRunProAuto).Pro | Should -BeTrue
    }
    It 'UPDATER TELEMETRY: connected without a key is community (it said pro); a key with no record is pro; the record wins' {
        . ([IO.Path]::Combine($script:SIRoot, 'container', 'updater', '_shared', 'SI-UpdaterTelemetry.ps1'))
        $global:SI_UpdaterConnected = $true
        try {
            Resolve-SIUpdaterTelemetryEdition -InstallKey '' -Recorded ([pscustomobject]@{ Edition = ''; Source = 'none' }) | Should -Be 'community'
            Resolve-SIUpdaterTelemetryEdition -InstallKey 'inv-0123456789abcdef' -Recorded ([pscustomobject]@{ Edition = ''; Source = 'none' }) | Should -Be 'pro'
            Resolve-SIUpdaterTelemetryEdition -InstallKey 'inv-0123456789abcdef' -Recorded ([pscustomobject]@{ Edition = 'community'; Source = 'install-state' }) | Should -Be 'community'
            Resolve-SIUpdaterTelemetryEdition -InstallKey '' -Recorded ([pscustomobject]@{ Edition = 'pro'; Source = 'install-state' }) | Should -Be 'pro'
        } finally { Remove-Variable -Name SI_UpdaterConnected -Scope Global -ErrorAction SilentlyContinue }
    }
}

Describe 'round 2: the updater with its REAL job environment (setup\Install-SIUpdaterJob.ps1)' {
    BeforeAll {
        . ([IO.Path]::Combine($script:SIRoot, 'container', 'updater', '_shared', 'SI-UpdaterTelemetry.ps1'))
        # the updater job's environment exactly as the installer writes it: every NAME=value of its $envArgs list (and the
        # sign-in variable it adds)
        $src = [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'setup', 'Install-SIUpdaterJob.ps1'))
        $block = [regex]::Match($src, '(?s)\$envArgs = @\((.*?)\r?\n\)').Groups[1].Value
        $script:JobEnvNames = @([regex]::Matches($block, '"([A-Z][A-Z0-9_]+)=') | ForEach-Object { $_.Groups[1].Value }) + @('SI_UPDATER_AUTH')
        function script:New-UpdaterJobEnv([string]$Source) {
            $e = @{}; foreach ($n in $script:JobEnvNames) { $e[$n] = 'x' }
            $e['SI_UPDATER_SOURCE'] = $Source; $e['SI_UPDATER_AUTH'] = 'ManagedIdentity'
            { param($n) $e[$n] }.GetNewClosure()
        }
        function script:New-EditionStore([string]$Edition) {
            [pscustomobject]@{ Invoke = { param($q, $p, $m) if ($Edition -and $q -match "cfg\.InstallState WHERE Name = N'Edition'") { [pscustomobject]@{ Value = $Edition } } }.GetNewClosure() }
        }
    }
    BeforeEach { Clear-EditionGlobals }
    It 'DATA-SI3-030: the job carries neither SI_UPDATER_SOURCE nor a recorded edition -- the edition is the database row' {
        $script:JobEnvNames | Should -Not -Contain 'SI_UPDATER_SOURCE'
        $script:JobEnvNames | Should -Not -Contain 'SI_CFG_SI_Edition'
        (Get-SIRecordedEdition -GetEnv (New-UpdaterJobEnv 'community')).Edition | Should -Be ''
    }
    It 'THE BLOCKER: a CONNECTED Community install (its own install key) reports community from the updater -- from its recorded row' {
        $global:SI_UpdaterConnected = $true
        try { Resolve-SIUpdaterTelemetryEdition -InstallKey 'inv-0123456789abcdef' -Store (New-EditionStore 'community') -GetEnv (New-UpdaterJobEnv 'invardia') | Should -Be 'community' }
        finally { Remove-Variable -Name SI_UpdaterConnected -Scope Global -ErrorAction SilentlyContinue }
    }
    It 'no recorded row: the key decides (pro with a key, community without); the job''s source decides nothing' {
        Resolve-SIUpdaterTelemetryEdition -InstallKey 'inv-0123456789abcdef' -Store (New-EditionStore '') -GetEnv (New-UpdaterJobEnv 'community') | Should -Be 'pro'
        Resolve-SIUpdaterTelemetryEdition -InstallKey '' -Store (New-EditionStore '') -GetEnv (New-UpdaterJobEnv 'invardia') | Should -Be 'community'
    }
    It 'a recorded edition still wins' {
        Resolve-SIUpdaterTelemetryEdition -InstallKey '' -Store (New-EditionStore 'pro') -GetEnv (New-UpdaterJobEnv 'community') | Should -Be 'pro'
    }
}

Describe 'round 2: a RECORDED community wins over a valid Pro licence (by design)' {
    BeforeAll { . ([IO.Path]::Combine($script:SIRoot, 'engine', '_shared', 'SI-TelemetrySend.ps1')) }
    BeforeEach { Clear-EditionGlobals }
    It 'telemetry: recorded community + a valid Pro licence reports community -- the one-way community->pro flip on a valid Pro licence is the updater''s (Invoke-SIUpdaterEditionFromLicence), never a reader''s' {
        $lic = [pscustomobject]@{ Status = 'Valid'; Sku = 'Pro' }
        $global:SI_InstallEdition = 'community'
        $c = Get-SITelemetryContext -License $lic -InstallKey '' -StateDirectory (Join-Path $TestDrive 'rw1') -GetEnv { param($n) $null } -Version '3.0.0' -Endpoints @() -EnvironmentName 'x'
        $c.Edition | Should -Be 'community'
        $c.LicenceState | Should -Be 'valid' -Because 'the licence is still reported as it is; only the edition follows the record'
        (& { [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'engine', '_shared', 'SI-TelemetrySend.ps1')) }) | Should -Match 'one-way community -> pro'
    }
}
Describe 'why a recorded Community install reports without its key: true for the licence it has (3.1.122)' {
    BeforeAll {
        . ([IO.Path]::Combine($script:SIRoot, 'engine', '_shared', 'SI-TelemetrySend.ps1'))
        $script:T1 = '11111111-2222-3333-4444-555555555555'
        function script:Get-Why($Status, $Sku, $Tenants, [string]$Tid = $script:T1, [string]$Reason = '') {
            $global:SI_InstallEdition = 'community'
            $lic = [pscustomobject]@{ Status = $Status; Sku = $Sku; TenantIds = $Tenants; Reason = $Reason }
            $c = Get-SITelemetryContext -License $lic -TenantId $Tid -StateDirectory (Join-Path $TestDrive 'why') -GetEnv { param($n) $null } -Version '3.0.0' -Endpoints @() -EnvironmentName 'x'
            $c.Mode | Should -Be 'anonymous'; $c.Edition | Should -Be 'community'
            [string]$c.AnonymousReason
        }
    }
    BeforeEach { Clear-EditionGlobals; $script:SavedConn = $global:SI_Invardia_Connect; $global:SI_Invardia_Connect = $null }
    AfterEach { $global:SI_Invardia_Connect = $script:SavedConn }
    It 'THE FAULT: a valid Pro licence for this tenant is never called "no licence in force" -- recorded as Community, the next update records Pro' {
        $w = Get-Why 'Valid' 'Pro-Enterprise' @($script:T1) -Reason 'valid until 2027-12-31'
        $w | Should -Be 'this installation is recorded as Community although a valid SecurityInsight Pro licence is installed -- the next update records it as Pro'
    }
    It 'Pro is promised only when the update will do it: a tenant not known in this run, another tenant, a licence past its end date' {
        Get-Why 'Valid' 'Pro' @($script:T1) -Tid 'unproven-managed-identity-tenant' | Should -Match 'records it as Pro when the licence names this tenant$'
        foreach ($t in @('99999999-8888-7777-6666-555555555555'), @()) { $w = Get-Why 'Valid' 'Pro' $t; $w | Should -Match 'does not name this tenant$'; $w | Should -Not -Match 'next update' }
        $g = Get-Why 'Grace' 'Pro' @($script:T1); $g | Should -Match 'no longer valid \(licence: Grace\)'; $g | Should -Not -Match 'next update'
    }
    It 'no Pro licence: the sentence as before' {
        Get-Why 'Missing' '' @() -Reason 'no licence file' | Should -Be 'no SecurityInsight Pro licence is in force (licence: Missing -- no licence file)'
        Get-Why 'Valid' 'Community' @($script:T1) | Should -Be 'no SecurityInsight Pro licence is in force (licence: Valid)'
        Get-SITelemetryNoProText -License $null | Should -Match 'no SecurityInsight Pro licence could be read'
    }
}

Describe 'the reports'' "connected": a Community install''s licence counts only where it counts (3.1.122)' {
    # recorded edition x yes x licence -> connected, and whether the install key is used. Changed = it answered otherwise before.
    # ON PURPOSE the update's route and the reports still differ in six cells (RouteDiffers): recorded Pro, said no or not set, licence expired,
    # unreadable or none. The updater keeps the install route and the key there; the reports stay not connected, as before.
    # Decided 25 December (2026): Invardia watches expired licences on its own side.
    BeforeDiscovery {
        $cells = @(foreach ($rec in 'pro', 'community', 'none') { foreach ($yes in 'yes', 'no', 'not set') { foreach ($lic in 'valid', 'expired', 'grace', 'other tenant', 'unreadable', 'none') {
            $holds = $lic -in 'valid', 'grace', 'other tenant'     # what the licence alone said before
            $was = $yes -eq 'yes' -or $holds -or ($rec -eq 'none' -and $yes -eq 'not set')
            $now = if ($rec -eq 'community') { $yes -eq 'yes' -or $lic -in 'valid', 'grace' } else { $was }
            @{ Rec = $rec; Yes = $yes; Lic = $lic; Connected = $now; Key = ($rec -ne 'community' -or $yes -eq 'yes'); Changed = ($was -ne $now); RouteDiffers = ($rec -eq 'pro' -and -not $now) }
        } } })
        # the cells that move, by name: a Community install holding another tenant's licence
        $moved = @($cells | Where-Object { $_.Changed } | ForEach-Object { '{0} / {1} / {2}' -f $_.Rec, $_.Yes, $_.Lic })
        $differ = @($cells | Where-Object { $_.RouteDiffers } | ForEach-Object { '{0} / {1} / {2}' -f $_.Rec, $_.Yes, $_.Lic })
    }
    BeforeAll {
        . ([IO.Path]::Combine($script:SIRoot, 'engine', '_shared', 'SI-TelemetrySend.ps1'))
        $script:T1 = '11111111-2222-3333-4444-555555555555'; $script:K1 = 'inv-ABCDEFGHIJKLMNOPQRSTUVWXYZ012345'
        $script:Lics = @{ 'valid' = @{ Status = 'Valid'; TenantIds = @($script:T1) }; 'expired' = @{ Status = 'Expired'; TenantIds = @($script:T1) }; 'grace' = @{ Status = 'Grace'; TenantIds = @($script:T1) }
                          'other tenant' = @{ Status = 'Valid'; TenantIds = @('99999999-8888-7777-6666-555555555555') }; 'unreadable' = @{ Status = 'Invalid'; TenantIds = @() } }
    }
    BeforeEach { Clear-EditionGlobals; $script:SavedConn = $global:SI_Invardia_Connect; $script:SavedEp = $env:SI_TELEMETRY_ENDPOINT; $env:SI_TELEMETRY_ENDPOINT = $null }
    AfterEach { $global:SI_Invardia_Connect = $script:SavedConn; $env:SI_TELEMETRY_ENDPOINT = $script:SavedEp }
    It 'recorded <Rec>, said yes: <Yes>, licence: <Lic> -> connected: <Connected>, key used: <Key> (changed: <Changed>)' -ForEach $cells {
        if ($Rec -ne 'none') { $global:SI_InstallEdition = $Rec }
        $global:SI_Invardia_Connect = $(if ($Yes -eq 'yes') { 'on' } elseif ($Yes -eq 'no') { 'off' } else { $null })
        $l = if ($Lic -eq 'none') { $null } else { [pscustomobject](@{ Sku = 'Pro'; Reason = ''; LicenseId = '' } + $script:Lics[$Lic]) }
        $c = Get-SITelemetryContext -License $l -InstallKey $script:K1 -TenantId $script:T1 -StateDirectory (Join-Path $TestDrive 'conn') -GetEnv { param($n) $null } -Version '3.0.0' -Endpoints @() -EnvironmentName 'x'
        $c.Connected | Should -Be $Connected
        ($c.AccessCode -eq $script:K1) | Should -Be $Key
        $c.Edition | Should -Be $(if ($Rec -eq 'none') { 'pro' } else { $Rec }) -Because 'the edition reported is as before (no record: the install key says Pro)'
    }
    It 'exactly these cells changed, and exactly these recorded Pro cells keep an answer the update''s route does not share (on purpose)' -ForEach @(@{ Moved = $moved; Differ = $differ }) {
        $Moved | Sort-Object | Should -Be @('community / no / other tenant', 'community / not set / other tenant')
        $Differ | Sort-Object | Should -Be @('pro / no / expired', 'pro / no / none', 'pro / no / unreadable', 'pro / not set / expired', 'pro / not set / none', 'pro / not set / unreadable')
    }
    It 'Get-SILicenceHere: a tenant that is not proven, no licence, a licence not valid yet, a licence that names no tenant do not count' {
        $v = [pscustomobject]@{ Status = 'Valid'; TenantIds = @($script:T1.ToUpperInvariant()) }
        (Get-SILicenceHere -License $v -TenantId $script:T1).Counts | Should -BeTrue
        foreach ($t in '', 'unproven-managed-identity-tenant') { (Get-SILicenceHere -License $v -TenantId $t).Why | Should -Match 'could not be proven' }
        foreach ($x in $null, [pscustomobject]@{ Status = 'NotYetValid'; TenantIds = @($script:T1) }, [pscustomobject]@{ Status = 'Valid'; TenantIds = @() }) { $r = Get-SILicenceHere -License $x -TenantId $script:T1; $r.Counts | Should -BeFalse; $r.Why | Should -Not -BeNullOrEmpty }
    }
}

Describe 'GUARD: no edition reader decides from "has a database"' {
    It 'the five readers ask the seam and none of them tests SI_ProSqlServer / SI_ProSettingsVersion / the connection for the edition' {
        $read = { param([string[]]$p) [IO.File]::ReadAllText([IO.Path]::Combine([string[]](@($script:SIRoot) + $p))) }
        $mail = & $read 'engine', '_shared', 'SI-MailTransport.ps1'
        $mail | Should -Not -Match "\`$edition = if \(\(& \`$g 'SI_ProSqlServer'\)"
        $mail | Should -Match ([regex]::Escape('Resolve-SIEditionOrDefault -Recorded (Get-SIRecordedEdition -Globals $Globals)'))
        $fr = & $read 'engine', '_shared', 'SI-FirstRun.ps1'
        $fr | Should -Not -Match '\$pro = \[bool\]\("\$\(\$global:SI_ProSqlServer\)"'
        $fr | Should -Match ([regex]::Escape('$pro = (Resolve-SIEditionOrDefault -Recorded (Get-SIRecordedEdition)'))
        $tel = & $read 'engine', '_shared', 'SI-TelemetrySend.ps1'
        $tel | Should -Not -Match 'function Test-SITelemetryProInstall'
        $tel | Should -Match ([regex]::Escape('$recorded = Get-SIRecordedEdition -GetEnv $GetEnv'))
        $ut = & $read 'container', 'updater', '_shared', 'SI-UpdaterTelemetry.ps1'
        $ut | Should -Not -Match "SI_UpdaterConnected -eq \`$true\) \{ 'pro' \}"
        $ra = & $read 'engine', 'risk-analysis', 'Invoke-RiskAnalysis.ps1'
        $ra | Should -Not -Match 'Get-RAAISummaryEdition -ProSettingsVersion'
        # the seam itself never reads a database setting or the licence for the record
        $seam = [regex]::Match((& $read 'engine', '_shared', 'SI-InstallEdition.ps1'), '(?s)function Get-SIRecordedEdition \{.*?\r?\n\}').Value
        $seam | Should -Not -Match 'SI_ProSql|SI_ProSettingsVersion|Get-SIEdition|Get-SILicense'
    }
    It 'the updater image carries the seam (engine\_shared is copied whole)' {
        [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'container', 'updater', 'Dockerfile')) | Should -Match '(?m)^COPY engine/_shared/ /si/engine/_shared/'
    }
}

Describe 'review 3.1.112 S5 + security finding 5: only a valid Pro licence naming this tenant makes Pro (DATA-SI3-030)' {
    It 'Test-SIProLicenceSummary: Valid / Grace + tenant proven + a Pro sku only' {
        Test-SIProLicenceSummary -Summary '{"status":"Valid","sku":"Pro-Enterprise","tenantOk":true}' | Should -BeTrue
        Test-SIProLicenceSummary -Summary '{"status":"Grace","sku":"MSP","tenantOk":true}' | Should -BeTrue
        foreach ($bad in '', 'not json', '{"status":"Valid","sku":"Pro","tenantOk":null}', '{"status":"Valid","sku":"Pro","tenantOk":false}',
                         '{"status":"Expired","sku":"Pro","tenantOk":true}', '{"status":"Missing"}', '{"status":"Valid","sku":"Community","tenantOk":true}') {
            Test-SIProLicenceSummary -Summary $bad | Should -BeFalse -Because $bad
        }
        Test-SIProLicenceSummary -Summary $null | Should -BeFalse
    }
    It 'the same rule as the settings move''s backfill (Resolve-SIDataMoveEdition) on every case' {
        . ([IO.Path]::Combine($script:SIRoot, 'container', 'updater', '_shared', 'SI-UpdaterDataMove.ps1'))
        foreach ($c in '{"status":"Valid","sku":"Pro-Enterprise","tenantOk":true}', '{"status":"Grace","sku":"trial","tenantOk":true}', '{"status":"Valid","sku":"Pro","tenantOk":null}',
                       '{"status":"Expired","sku":"Pro","tenantOk":true}', '{"status":"Valid","sku":"Community","tenantOk":true}', '{"status":"Valid","sku":"msp-x","tenantOk":true}') {
            $move = (Resolve-SIDataMoveEdition -Licence $c).Edition -eq 'pro'
            (Test-SIProLicenceSummary -Summary $c) | Should -Be $move -Because $c
        }
    }
    It 'Install-SIUpdaterJob: no -Source = nothing recorded; -Source invardia without a licence = nothing; community = community; a valid licence = pro' {
        Get-SIEditionToRecordForUpdater -SourceGiven $false -Source 'invardia' -LicenceSummary '{"status":"Valid","sku":"Pro","tenantOk":true}' | Should -Be '' -Because 'the parameter default never decides'
        Get-SIEditionToRecordForUpdater -SourceGiven $true -Source 'invardia' -LicenceSummary '' | Should -Be ''
        Get-SIEditionToRecordForUpdater -SourceGiven $true -Source 'feed' -LicenceSummary '{"status":"Invalid"}' | Should -Be ''
        Get-SIEditionToRecordForUpdater -SourceGiven $true -Source 'community' -LicenceSummary '' | Should -Be 'community'
        Get-SIEditionToRecordForUpdater -SourceGiven $true -Source 'invardia' -LicenceSummary '{"status":"Valid","sku":"Pro","tenantOk":true}' | Should -Be 'pro'
        $src = [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'setup', 'Install-SIUpdaterJob.ps1'))
        $src | Should -Match ([regex]::Escape("if (`$PSBoundParameters.ContainsKey('Source') -and -not [string](Get-SIRecordedEdition -Store `$ijStore).Edition)"))
        $src | Should -Match ([regex]::Escape('Get-SIEditionToRecordForUpdater -SourceGiven $true'))
        $src | Should -Not -Match ([regex]::Escape("`$ed = if (`$Source -eq 'community') { 'community' } else { 'pro' }"))
    }
    It 'Upgrade-SIToPro records pro only behind the licence rule' {
        $src = [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'setup', 'Upgrade-SIToPro.ps1'))
        $i = $src.IndexOf('if (Test-SIProLicenceSummary -Summary (Read-SIInstallLicenceSummary -Store $inst.Store)) {')
        $i | Should -BeGreaterThan 0
        $src.IndexOf('Set-SIRecordedEdition -Store $inst.Store -Edition pro') | Should -BeGreaterThan $i
        @([regex]::Matches($src, 'Set-SIRecordedEdition')).Count | Should -Be 1
        $src | Should -Match 'the edition is NOT recorded as Pro'
    }
    It 'Read-SIInstallLicenceSummary reads cfg.InstallState ''Licence'' and never throws' {
        $st = [pscustomobject]@{ Invoke = { param($sql, $p, $mode) if ($sql -match "Name = N'Licence'") { , @(@{ Value = '{"status":"Valid"}' }) } else { , @() } } }
        Read-SIInstallLicenceSummary -Store $st | Should -Be '{"status":"Valid"}'
        Read-SIInstallLicenceSummary -Store ([pscustomobject]@{ Invoke = { throw 'down' } }) | Should -Be ''
        Read-SIInstallLicenceSummary -Store $null | Should -Be ''
    }
}
