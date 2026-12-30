#Requires -Version 5.1
<#
    THE INSTALL RECORD THAT GOT LOST, ON REAL SQL (3.1.121). cfg.InstallState 'InstallNames' names the install's registry and place.
      * a record that names no registry is filled again by the updater itself (Restore-SIUpdaterRecordedPlace) -- only when every
        SecurityInsight job, the updater's own among them, runs from ONE registry that is in the install's own resource group, and no job
        names another registry, subscription or resource group; one that disagrees or cannot be read = nothing written, the hold's reason;
      * a second run writes nothing; a record that names a registry is never touched;
      * a record that could not be READ is never written over by one of the writers of the names.
    And two of a customer's own risk index rows that become one row by the new key: both are kept (SI-ProOverrideMigration.ps1).
    The shipped schema (sql\si-pro-settings.sql) in a database of its own; Azure answers from the fixture.
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery { $script:HasSql = [bool]($env:SI_TEST_LOCALSQL) }

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine/pro-settings/SI-ProSettings.ps1')
    . (Join-Path $script:SIRoot 'setup/_shared/SI-SettingStoreCurrent.ps1')
    if (-not (Get-Command -Name Invoke-SIProOverrideMigration -ErrorAction SilentlyContinue)) { . (Join-Path $script:SIRoot 'engine/pro-settings/SI-ProOverrideMigration.ps1') }
    . (Join-Path $script:SIRoot 'container/updater/Start-SIUpdater.ps1') -DefineOnly
    foreach ($f in 'engine/_shared/SI-InstallNames.ps1', 'container/updater/_shared/SI-UpdaterDataMove.ps1', 'container/updater/_shared/SI-UpdaterDatabase.ps1') { . (Join-Path $script:SIRoot $f) }
    $script:KeepNames = $global:SI_InstallNames
    $script:Sub = '00000000-0000-0000-0000-0000000000c5'
    function script:Invoke-Sql([string]$Db, [string]$Sql, $P = @{}, [string]$Mode = 'reader') {
        $c = New-Object System.Data.SqlClient.SqlConnection ("Server=$($env:SI_TEST_LOCALSQL);Database=$Db;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"); $c.Open()
        try {
            $cmd = $c.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 300
            if ($P) { foreach ($k in @($P.Keys)) { [void]$cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $P[$k]) { [DBNull]::Value } else { $P[$k] })) } }
            if ($Mode -eq 'nonquery') { [void]$cmd.ExecuteNonQuery(); return }
            $rd = $cmd.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
            do { while ($rd.Read()) { $h = [ordered]@{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; $rows.Add([pscustomobject]$h) } } while ($rd.NextResult())
            $rd.Close(); if ($Mode -eq 'scalar') { return $(if ($rows.Count) { @($rows[0].PSObject.Properties)[0].Value }) }
            $rows.ToArray()
        } finally { $c.Dispose() }
    }
}
AfterAll { $global:SI_InstallNames = $script:KeepNames }

Describe 'REAL SQL: the install record and the customer''s own rows' -Tag 'database' -Skip:(-not $script:HasSql) {
    BeforeAll {
        $script:Db = 'sirec' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        Invoke-Sql 'master' "CREATE DATABASE [$($script:Db)]" @{} 'nonquery'
        foreach ($b in @(([IO.File]::ReadAllText((Join-Path $script:SIRoot 'sql/si-pro-settings.sql')) -split '(?m)^\s*$') | Where-Object { ($_ -replace '(?m)^\s*--.*$', '').Trim() })) { Invoke-Sql $script:Db $b @{} 'nonquery' }
        # -Refuse: a statement that matches it is refused by the database (a read that fails)
        function script:New-Store([string]$Refuse = '') {
            $db = $script:Db; $run = ${function:Invoke-Sql}; $w = New-Object System.Collections.Generic.List[string]
            [pscustomobject]@{ Name = $db; Writes = $w; Invoke = {
                param($Sql, $Params, $Mode)
                if ($Refuse -and $Sql -match $Refuse) { throw 'Execution Timeout Expired.' }
                if ($Sql -match '(?i)\b(INSERT|UPDATE|MERGE|DELETE)\b') { $w.Add($Sql) }
                & $run $db $Sql $Params $(if ($Mode) { $Mode } else { 'reader' })
            }.GetNewClosure() }
        }
        function script:Set-Record([string]$Value) {
            Invoke-Sql $script:Db "DELETE cfg.InstallState WHERE Name = N'InstallNames';" @{} 'nonquery'
            if ($Value) { Invoke-Sql $script:Db "INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'InstallNames', @V, N't');" @{ V = $Value } 'nonquery' }
        }
        function script:Get-RecordText { [string](Invoke-Sql $script:Db "SELECT Value FROM cfg.InstallState WHERE Name = N'InstallNames';" @{} 'scalar') }
        function script:New-ImageJob([string]$Name, [string]$Image, [hashtable]$Env = @{}) {
            [pscustomobject]@{ name = $Name; properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = $Name; image = $Image
                env = @(foreach ($k in $Env.Keys) { [pscustomobject]@{ name = $k; value = [string]$Env[$k] } }) }) } } }
        }
        function script:New-Jobs {
            @((New-ImageJob 'caj-si-updater' 'acrsi.azurecr.io/si-updater:3.1.117' @{ SI_UPDATER_SUBSCRIPTION_ID = $script:Sub; SI_UPDATER_RESOURCE_GROUP = 'rg-si'; SI_UPDATER_ACR = 'acrsi' }),
              (New-ImageJob 'caj-si-endpoint' 'acrsi.azurecr.io/si-orchestrator:3.1.116' @{ SI_STORAGE_ACCOUNT = 'stsi' }),
              (New-ImageJob 'caj-customer' 'other.azurecr.io/their-tool:1'))
        }
        # one run of the updater's step; -Jobs / -Registry: what Azure answers
        function script:Invoke-Restore($Store, [object[]]$Jobs = (New-Jobs), [scriptblock]$ReadJobs, [scriptblock]$Registry) {
            $a = @{ Store = $Store; SubscriptionId = $script:Sub; ResourceGroup = 'rg-si' }
            $a.Jobs = if ($ReadJobs) { $ReadJobs } else { { $Jobs }.GetNewClosure() }
            $a.Registry = if ($Registry) { $Registry } else { { param($Name) if ($Name -ne 'acrsi') { throw 'not found' }; [pscustomobject]@{ name = 'acrsi'; loginServer = 'acrsi.azurecr.io' } } }
            Restore-SIUpdaterRecordedPlace @a
        }
    }
    AfterAll { try { Invoke-Sql 'master' "ALTER DATABASE [$($script:Db)] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$($script:Db)];" @{} 'nonquery' } catch { } }
    BeforeEach { $global:SI_InstallNames = $null; $script:Said = New-Object System.Collections.Generic.List[string]; Mock Write-UpdLog { $script:Said.Add([string]$m) } }

    It 'RECORD LOST (<Name>), every job agrees: it is filled again, one line says from where -- and a second run changes nothing' -TestCases @(
        @{ Name = 'no row'; Value = '' }, @{ Name = 'the names only'; Value = '{"web":"ca-own-name","mcp":"ca-si-mcp"}' }, @{ Name = 'the import was recorded as done'; Value = '{"web":"ca-own-name","topologyMovedRelease":"3.1.117"}' }, @{ Name = 'no JSON'; Value = 'x' }
    ) {
        param($Name, $Value)
        Set-Record $Value; $st = New-Store
        $r = Invoke-Restore $st
        $r.Why | Should -BeExactly ''; $r.Name | Should -BeExactly 'acrsi'; $r.Written | Should -BeTrue
        $o = Get-RecordText | ConvertFrom-Json
        $o.acr | Should -BeExactly 'acrsi'
        if ($Value -match 'ca-own-name') { $o.web | Should -BeExactly 'ca-own-name' -Because 'every other key is kept' }
        if ($Value -notmatch 'topologyMovedRelease') { $o.storageAccount | Should -BeExactly 'stsi' -Because 'the rest of the place comes back with it' }
        $global:SI_InstallNames.acr | Should -BeExactly 'acrsi'
        Get-SIInstallTopology -Key acr -Store $st | Should -BeExactly 'acrsi' -Because 'the run goes on with it'
        @($script:Said | Where-Object { $_ -match 'acrsi was written, taken from the images' }).Count | Should -Be 1
        $before = Get-RecordText; $two = New-Store
        $r2 = Invoke-Restore $two
        $r2.Name | Should -BeExactly 'acrsi'; $r2.Written | Should -BeFalse; $two.Writes.Count | Should -Be 0; Get-RecordText | Should -BeExactly $before
    }
    It 'HELD, nothing written: <Name>' -TestCases @(
        @{ Name = 'one job names another registry'; Text = 'names another one than'; Log = 'acrother'; Change = { param($J) $J[1] = New-ImageJob 'caj-si-endpoint' 'acrsi.azurecr.io/si-orchestrator:1' @{ SI_UPDATER_ACR = 'acrother' }; $J } }
        @{ Name = 'one job runs its image from another registry'; Text = 'from different ones'; Log = 'acrother.azurecr.io'; Change = { param($J) $J[1] = New-ImageJob 'caj-si-endpoint' 'acrother.azurecr.io/si-orchestrator:1'; $J } }
        @{ Name = 'the updater''s own job is not among them'; Text = 'own image could not be read'; Change = { param($J) @($J[1]) } }
        @{ Name = 'no job'; Text = 'own image could not be read'; Change = { param($J) @() } }
        @{ Name = 'a job names another subscription'; Text = 'another subscription or resource group'; Change = { param($J) $J[1] = New-ImageJob 'caj-si-endpoint' 'acrsi.azurecr.io/si-orchestrator:1' @{ SI_JOBS_SUBSCRIPTIONID = '00000000-0000-0000-0000-0000000000ff' }; $J } }
        @{ Name = 'a job names another resource group'; Text = 'another subscription or resource group'; Change = { param($J) $J[1] = New-ImageJob 'caj-si-endpoint' 'acrsi.azurecr.io/si-orchestrator:1' @{ SI_JOBS_RESOURCEGROUP = 'rg-other' }; $J } }
    ) {
        param($Name, $Text, $Log, $Change)
        Set-Record '{"web":"ca-si-management"}'; $st = New-Store
        $r = Invoke-Restore $st -Jobs @(& $Change @(New-Jobs))
        $r.Name | Should -BeExactly ''; $r.Why | Should -Match $Text; $st.Writes.Count | Should -Be 0; Get-RecordText | Should -BeExactly '{"web":"ca-si-management"}'
        # 3.1.121: the reason goes on the report and names no registry; what was found is in the update log
        $r.Why | Should -Not -Match 'acr(si|other)|azurecr|rg-si'
        if ($Log) { ($script:Said -join "`n") | Should -Match ([regex]::Escape($Log)) }
        # the run then stops as it did: si-upd-0831 with this reason
        (Get-SIUpdaterRegistryHold -AcrName $r.Name -Problem $r.Why).Code | Should -Be 'si-upd-0831'
    }
    It '3.1.121 the record names a registry that is nowhere: <Name>' -TestCases @(
        @{ Name = 'the one every job pulls from is recorded, the old and the new one are said'; All = @('acrnew|acrnew.azurecr.io'); Images = @('acrnew.azurecr.io/si-updater:1', 'acrnew.azurecr.io/si-orchestrator:1') }
        @{ Name = 'HELD, it is there in another resource group'; All = @('acrnew|acrnew.azurecr.io', 'acrold|acrold.azurecr.io'); Images = @('acrnew.azurecr.io/si-updater:1'); Text = 'it is there, in another resource group' }
        @{ Name = 'HELD, the jobs pull from two'; All = @('acrnew|acrnew.azurecr.io'); Images = @('acrnew.azurecr.io/si-updater:1', 'acrtwo.azurecr.io/si-orchestrator:1'); Text = 'more than one registry' }
        @{ Name = 'HELD, the one they pull from is not found'; All = @(); Images = @('acrnew.azurecr.io/si-updater:1'); Text = 'was not found in this subscription' }
        @{ Name = 'HELD, the updater''s own image is not among them'; All = @('acrnew|acrnew.azurecr.io'); Images = @('acrnew.azurecr.io/si-orchestrator:1'); Text = 'the updater job''s own image' }
        @{ Name = 'HELD, the registries cannot be read'; All = $null; Images = @('acrnew.azurecr.io/si-updater:1'); Text = 'could not be read \(HTTP 403' }
    ) {
        param($Name, $All, $Images, $Text)
        $script:RegCase = @{ All = $All; Images = $Images }
        Mock Invoke-SIUpdaterArm {
            if ($Path -match '/Microsoft\.App/jobs$') { return @($script:RegCase.Images | ForEach-Object { New-ImageJob 'j' $_ }) }
            if ($Path -match '^/subscriptions/[^/]+/providers/') { if ($null -eq $script:RegCase.All) { throw 'HTTP 403: AuthorizationFailed' }; return @($script:RegCase.All | ForEach-Object { $p = $_ -split '\|'; [pscustomobject]@{ id = "/subscriptions/s/resourceGroups/rg-reg/providers/Microsoft.ContainerRegistry/registries/$($p[0])"; name = $p[0]; properties = [pscustomobject]@{ loginServer = $p[1] } } }) }
            $null
        }
        Set-Record '{"web":"ca-si-management","acr":"acrold"}'; $st = New-Store; $global:SI_UpdaterRegistryNote = ''
        $r = Repair-SIUpdaterRecordedRegistry -Store $st -AcrName 'acrold' -SubscriptionId $script:Sub -ResourceGroup 'rg-si'
        if ($Text) {
            $r.Written | Should -BeFalse; $r.Why | Should -Match $Text; $r.Why | Should -Not -Match 'acr(old|new|two)|rg-si'
            $st.Writes.Count | Should -Be 0; Get-RecordText | Should -BeExactly '{"web":"ca-si-management","acr":"acrold"}'; $global:SI_UpdaterRegistryNote | Should -BeNullOrEmpty
        } else {
            $r.Why | Should -BeExactly ''; $r.Written | Should -BeTrue; $r.Name | Should -BeExactly 'acrnew'
            $o = Get-RecordText | ConvertFrom-Json; $o.acr | Should -BeExactly 'acrnew'; $o.web | Should -BeExactly 'ca-si-management'
            $global:SI_InstallNames.acr | Should -BeExactly 'acrnew'
            $global:SI_UpdaterRegistryNote | Should -Match 'named the container registry acrold, which was not found or cannot be read; it names acrnew in the resource group rg-reg now'; $global:SI_UpdaterRegistryNote | Should -Not -Match '/subscriptions/'
            $global:SI_UpdaterRegistryNote = ''
        }
    }
    It 'HELD, nothing written: the jobs, the registry or the record cannot be read' {
        Set-Record '{"web":"ca-si-management"}'
        $st = New-Store; (Invoke-Restore $st -ReadJobs { throw 'HTTP Status: 503' }).Why | Should -Match 'the jobs could not be read \(HTTP Status: 503'; $st.Writes.Count | Should -Be 0
        $st = New-Store; (Invoke-Restore $st -Registry { param($Name) throw 'was not found in the install''s own resource group' }).Why | Should -Match 'not usable'; $st.Writes.Count | Should -Be 0
        $st = New-Store; (Invoke-Restore $st -Registry { param($Name) [pscustomobject]@{ name = $Name; loginServer = 'acrsi-x1.azurecr.io' } }).Why | Should -Match 'is not the one'; $st.Writes.Count | Should -Be 0
        $st = New-Store "N'InstallNames'"; $r = Invoke-Restore $st
        $r.Name | Should -BeExactly ''; $r.Why | Should -Match 'the install record could not be read \(Execution Timeout'; $st.Writes.Count | Should -Be 0
        Get-RecordText | Should -BeExactly '{"web":"ca-si-management"}'
    }
    It '3.1.121: a run that ends on purpose for the registry says it in the web app''s state row -- the rest of the row stays; a row that would get too long, or an unreachable database, is left alone' {
        . (Join-Path $script:SIRoot 'container/updater/_shared/SI-UpdaterRollSteps.ps1')
        $row = { [string](Invoke-Sql $script:Db "SELECT Value FROM cfg.InstallState WHERE Name = N'UpdateState';" @{} 'scalar') }
        $put = { param($V) Invoke-Sql $script:Db "DELETE cfg.InstallState WHERE Name = N'UpdateState'; IF LEN(@V) > 0 INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'UpdateState', @V, N't');" @{ V = $V } 'nonquery' }
        $hold = Get-SIUpdaterRegistryHold -AcrName ''
        & $put '{"source":"invardia","lastCheckUtc":"2026-12-01T01:00:00Z","code":{"version":"3.1.120","sequence":40,"ring":1,"action":"up-to-date","applied":40,"hold":""},"error":""}'
        Stop-SIUpdaterForRegistry -Hold $hold -Store (New-Store) | Should -Be 1
        $o = & $row | ConvertFrom-Json
        $o.error | Should -BeExactly 'held si-upd-0831'; $o.code.applied | Should -Be 40; $o.source | Should -BeExactly 'invardia'
        (& $row) | Should -Not -Match '2026-12-01T01:00:00Z' -Because 'the time of this check'
        & $put ''
        $null = Stop-SIUpdaterForRegistry -Hold $hold -Store (New-Store); ((& $row) | ConvertFrom-Json).error | Should -BeExactly 'held si-upd-0831'
        # the 15-minute check gives no store: nothing written
        & $put '{"source":"invardia","error":""}'; $null = Stop-SIUpdaterForRegistry -Hold $hold; & $row | Should -BeExactly '{"source":"invardia","error":""}'
        $long = '{"source":"invardia","x":"' + ('y' * 360) + '"}'; & $put $long
        $null = Stop-SIUpdaterForRegistry -Hold $hold -Store (New-Store); & $row | Should -BeExactly $long
        Stop-SIUpdaterForRegistry -Hold $hold -Store (New-Store "N'UpdateState'") | Should -Be 1
        $global:SI_UpdaterFailures = $null
    }
    It 'a record that names a registry is never replaced, whatever the jobs say; one that is no registry name holds' {
        Set-Record '{"acr":"acrother"}'; $st = New-Store
        (Invoke-Restore $st).Name | Should -BeExactly 'acrother'; $st.Writes.Count | Should -Be 0
        Set-Record '{"acr":"a/../b"}'; $st = New-Store; $r = Invoke-Restore $st
        $r.Name | Should -BeExactly ''; $r.Why | Should -Match 'is not a registry name'; $st.Writes.Count | Should -Be 0
    }
    It 'a record that could not be READ is not written over: the names step and the identity names' {
        $full = '{"web":"ca-own-name","acr":"acrsi","storageAccount":"stsi","topologyMovedRelease":"3.1.117"}'
        Set-Record $full
        # the read fails, the write right after it would work
        $st = New-Store '(?s)^(?!.*\b(INSERT|UPDATE|MERGE)\b).*N''InstallNames'''
        $null = Invoke-SIUpdaterInstallNames -Env @{ CONTAINER_APP_JOB_NAME = 'caj-si-updater' } -Store $st
        Get-RecordText | Should -BeExactly $full; @($script:Said | Where-Object { $_ -match 'could not be read .* nothing is written to it' }).Count | Should -Be 1
        $n = Invoke-SIUpdaterIdentityRecordFill -Store $st -Principals @([pscustomobject]@{ Role = 'engine'; Name = 'id-si-engine' })
        $n.Count | Should -Be 0; Get-RecordText | Should -BeExactly $full
        { Read-SIInstallNamesRecord -Store $st -Strict } | Should -Throw '*Timeout*'; Read-SIInstallNamesRecord -Store $st | Should -BeNullOrEmpty
        # counter-check: with a read that works the names step fills what is missing and keeps the rest
        $null = Invoke-SIUpdaterInstallNames -Env @{ CONTAINER_APP_JOB_NAME = 'caj-si-updater' } -Store (New-Store)
        $o = Get-RecordText | ConvertFrom-Json; $o.updater | Should -BeExactly 'caj-si-updater'; $o.acr | Should -BeExactly 'acrsi'; $o.web | Should -BeExactly 'ca-own-name'
    }
    It 'a setup script of this release on 3.1.111''s own schema stops with one plain line and changes nothing; on this release''s schema it goes on' {
        $old = 'sirecold' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        Invoke-Sql 'master' "CREATE DATABASE [$old]" @{} 'nonquery'
        try {
            foreach ($b in @(([IO.File]::ReadAllText((Join-Path $script:SIRoot 'tests/fixtures/data-move/reader-3.1.111/schema.sql.txt')) -split '(?m)^\s*$') | Where-Object { ($_ -replace '(?m)^\s*--.*$', '').Trim() })) { Invoke-Sql $old $b @{} 'nonquery' }
            Invoke-Sql $old "INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'SchemaVersion', N'{}', N'3.1.110', N't'), (N'EngineFingerprint', @E, NULL, N't');" @{ E = '{"version":"3.1.111"}' } 'nonquery'
            $run = ${function:Invoke-Sql}
            $st = [pscustomobject]@{ Name = $old; Invoke = { param($Sql, $Params, $Mode) & $run $old $Sql $Params $(if ($Mode) { $Mode } else { 'reader' }) }.GetNewClosure() }
            $before = [int](Invoke-Sql $old 'SELECT COUNT(*) AS N FROM cfg.Setting;' @{} 'scalar')
            { & (Join-Path $script:SIRoot 'setup/Set-SIProSetting.ps1') -Name 'AI_MaxAttempts' -Value '7' -Reason 'the test of an older install' -Apply -Store $st 6>$null 3>$null } | Should -Throw 'This install runs 3.1.111. Update it first, then run this again.*'
            [int](Invoke-Sql $old 'SELECT COUNT(*) AS N FROM cfg.Setting;' @{} 'scalar') | Should -Be $before
            { Assert-SISettingStoreCurrent -Store (New-Store) } | Should -Not -Throw
        } finally { try { Invoke-Sql 'master' "ALTER DATABASE [$old] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$old];" @{} 'nonquery' } catch { } }
    }
    It 'two of the customer''s risk index rows with the same new key: both contents are still there after the update, and after the next one; one line names the one not used' {
        $row = { param($Severity, $Score) ConvertTo-Json -Compress -InputObject ([ordered]@{ SecurityDomain = 'Endpoint'; Category = 'Security controls'; SubCategory = 'EDR'; ConfigurationId = 'scid-2002'; SecuritySeverity = $Severity
            RiskConsequenceScore_SecuritySeverity = $Score; CriticalityTierLevel = ''; RiskProbablityScore_CriticialityTierLevel = ''; Comments = "mine $Severity"; Precedence = '4' }) }
        foreach ($s in @('Critical', '5'), @('Very High', '3')) {
            Invoke-Sql $script:Db "INSERT cfg.ItemOverride (Kind, ItemKey, State, BodyJson, Format, UpdatedBy) VALUES (N'riskindex', @K, N'override', @B, N'json', N'a person');" @{ K = ('row/Endpoint|Security controls|EDR|scid-2002|{0}|' -f $s[0]); B = (& $row $s[0] $s[1]) } 'nonquery'
        }
        foreach ($run in 1, 2) {
            $r = Invoke-SIProOverrideMigration -Store (New-Store) -SIRoot $script:SIRoot -ChangedBy 'SecurityInsight update'
            $rows = @(Invoke-Sql $script:Db "SELECT ItemKey, BodyJson FROM cfg.ItemOverride WHERE Kind = N'riskindex';")
            $rows.Count | Should -Be 2 -Because "update $run"
            (@($rows | ForEach-Object { ($_.BodyJson | ConvertFrom-Json).Comments } | Sort-Object) -join ';') | Should -BeExactly 'mine Critical;mine Very High'
            @($r.Refused).Count | Should -Be 1; $r.Refused[0].Reason | Should -Match 'has the same new key|gets the same new key'; $r.Refused[0].Action.OldKey | Should -Match 'Critical|Very High'
        }
    }
}
