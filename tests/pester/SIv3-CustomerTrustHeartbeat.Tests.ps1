#Requires -Version 7.2
<#
    #1639 THE CUSTOMER CA LAYER ON THE HEARTBEAT AND IN THE UPDATER (framework CUSTOMER-TRUST-LAYER-1 points 6 / 7 / 13,
    HEARTBEAT-FIELDS TrustLayer -- LIVE at Invardia, soft):
      * TrustLayer is sent on every ring from the updater's record (cfg.InstallState 'TrustLayer'), in the agreed shape, NEVER
        the PEM; a record read more than 24 h ago is not sent (Invardia: "not known");
      * the validator refuses what Invardia refuses (unknown key, a list over its cap, a repeated thumbprint, names while off);
      * Warnings: si-trust-1801 (within 30 days), 1802 (expired), 1803 (not mounted), 1804 (unreadable / invalid / a fallback
        from the Key Vault reference) -- each in the error catalogue, a support action without a ticket;
      * the updater's step stores the record, mails each condition ONCE (the shared texts), and never fails the update;
        the 15-minute image check runs it at most hourly.
    OFFLINE.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine/_shared/SI-HeartbeatJob.ps1')
    $script:Now = [datetime]::SpecifyKind([datetime]'2026-12-11T12:00:00', [DateTimeKind]::Utc)
    $script:TpA = 'a' * 64; $script:TpB = 'b' * 64
    function script:New-Rec { param([string]$ReadUtc = '2026-12-11T11:30:00Z', [string]$NotAfterB = '2027-06-01T00:00:00Z', [string[]]$NotMounted = @(), [int]$Invalid = 0, [string]$State = '', [object[]]$Fallback = @())
        $b = [ordered]@{ enabled = $true; certs = @([ordered]@{ subject = 'CN=Root CA, O=Example'; thumbprint = $script:TpA; notAfter = '2030-01-01T00:00:00Z' }, [ordered]@{ subject = 'CN=Issuing CA'; thumbprint = $script:TpB; notAfter = $NotAfterB })
                          notMounted = $NotMounted; invalidBlocks = $Invalid }
        if ($State) { $b['state'] = $State; $b['reason'] = 'Key Vault answered 403' }
        $b['readUtc'] = $ReadUtc
        [ordered]@{ block = $b; decision = 'carry'; private = $true; fallback = $Fallback; checkedUtc = $ReadUtc } | ConvertTo-Json -Depth 10 -Compress
    }
    function script:StateRow([string]$Txt) { [pscustomobject]@{ K = 'state'; Name = 'TrustLayer'; S = $null; T1 = $script:Now; T2 = $null; T3 = $null; T4 = $null; N1 = $null; Txt = $Txt; Txt2 = $null } }
    $script:Cat = @(Get-Content -LiteralPath (Join-Path $script:SIRoot 'data-model/errors.locked.json') -Raw | ConvertFrom-Json)
}

Describe 'the field TrustLayer: on every ring, the agreed shape, never the PEM' -Tag 'none' {
    It 'is a field of the heartbeat, confirmed on every ring (LIVE at Invardia), dropped late over the size limit' {
        $c = Get-SIHeartbeatFieldsContract
        $c.Names | Should -Contain 'TrustLayer'
        @($c.ConfirmedRings['TrustLayer']) | Should -Be @(0, 1, 2, 3)
        foreach ($r in 0, 1, 2, 3) { (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'TrustLayer' -Ring $r -Value $null -EnvValue '').On | Should -BeTrue }
        (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'TrustLayer' -Ring 1 -Value 'off').On | Should -BeFalse
        $d = @(Get-SIHeartbeatFieldDropOrder); [array]::IndexOf($d, 'TrustLayer') | Should -BeGreaterThan ([array]::IndexOf($d, 'Jobs'))
        $d[-1] | Should -Be 'Pipeline'
    }
    It 'from the updater''s record: the keys in the agreed order, times as ISO UTC text, and it passes the validator' {
        $v = ConvertTo-SIHeartbeatTrustLayer -Record (New-Rec | ConvertFrom-Json) -NowUtc $script:Now
        @($v.PSObject.Properties.Name) | Should -Be @('enabled', 'certs', 'notMounted', 'invalidBlocks', 'readUtc')
        $v.readUtc | Should -BeExactly '2026-12-11T11:30:00Z'
        @($v.certs)[0].notAfter | Should -BeExactly '2030-01-01T00:00:00Z'
        Test-SIHeartbeatField -Name 'TrustLayer' -Value $v | Should -BeNullOrEmpty
        ($v | ConvertTo-Json -Depth 6) | Should -Not -Match 'BEGIN CERTIFICATE'
        $u = ConvertTo-SIHeartbeatTrustLayer -Record (New-Rec -State 'unreadable' | ConvertFrom-Json) -NowUtc $script:Now
        @($u.PSObject.Properties.Name) | Should -Be @('enabled', 'certs', 'notMounted', 'invalidBlocks', 'state', 'reason', 'readUtc')
        Test-SIHeartbeatField -Name 'TrustLayer' -Value $u | Should -BeNullOrEmpty
    }
    It 'a record read more than 24 h ago is NOT sent (not known), nor one without a block' {
        ConvertTo-SIHeartbeatTrustLayer -Record (New-Rec -ReadUtc '2026-12-10T11:00:00Z' | ConvertFrom-Json) -NowUtc $script:Now | Should -BeNullOrEmpty
        ConvertTo-SIHeartbeatTrustLayer -Record ('{"decision":"carry"}' | ConvertFrom-Json) -NowUtc $script:Now | Should -BeNullOrEmpty
    }
    It 'the validator refuses what Invardia refuses: <Name>' -ForEach @(
        @{ Name = 'an unknown key'; Change = { param($x) $x | Add-Member -NotePropertyName pem -NotePropertyValue 'x' }; Want = '.' }
        @{ Name = 'a repeated thumbprint'; Change = { param($x) $x.certs = [object[]]@(@($x.certs)[0], @($x.certs)[0]) }; Want = 'repeats' }
        @{ Name = 'more than 10 certificates'; Change = { param($x) $x.certs = [object[]]@(1..11 | ForEach-Object { [pscustomobject][ordered]@{ subject = "CN=$_"; thumbprint = ('{0:x64}' -f $_).PadLeft(64, '0'); notAfter = '2030-01-01T00:00:00Z' } }) }; Want = 'at most 10' }
        @{ Name = 'a name that is not an app / job name'; Change = { param($x) $x.notMounted = [object[]]@('Caj-Bad Name') }; Want = 'not an app' }
        @{ Name = 'certificates listed while off'; Change = { param($x) $x.enabled = $false }; Want = 'while off' }
        @{ Name = 'invalid blocks while off'; Change = { param($x) $x.enabled = $false; $x.certs = [object[]]@(); $x.invalidBlocks = 2 }; Want = 'while off' }
        @{ Name = 'an upper-case thumbprint'; Change = { param($x) @($x.certs)[0].thumbprint = ('A' * 64) }; Want = 'SHA-256' }
        @{ Name = 'a subject outside the allow-list'; Change = { param($x) @($x.certs)[0].subject = 'CN=<script>' }; Want = 'allowed set' }
    ) {
        $x = ConvertTo-SIHeartbeatTrustLayer -Record (New-Rec | ConvertFrom-Json) -NowUtc $script:Now
        & $Change $x
        Test-SIHeartbeatField -Name 'TrustLayer' -Value $x | Should -Match $Want
    }
    It 'the subject allow-list takes Invardia''s characters' {
        $x = ConvertTo-SIHeartbeatTrustLayer -Record (New-Rec | ConvertFrom-Json) -NowUtc $script:Now
        @($x.certs)[0].subject = 'CN=Root CA - Ålborg (2026) "#1" & co!?, O=Example; OU=IT/Sec [*] @+=%'
        Test-SIHeartbeatField -Name 'TrustLayer' -Value $x | Should -BeNullOrEmpty
    }
    It 'New-SIHeartbeatFields sends it from this tick''s settings read' {
        $only = @{}; foreach ($n in (Get-SIHeartbeatFieldsContract).Names) { $only[$n] = ($n -eq 'TrustLayer') }
        $f = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch $only -CfgRows @(StateRow (New-Rec))
        $f.Contains('TrustLayer') | Should -BeTrue
        $f['TrustLayer'].enabled | Should -BeTrue
        $g = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch $only -CfgRows @()
        $g.Contains('TrustLayer') | Should -BeFalse -Because 'no record = left out, never made up'
    }
}

Describe 'Warnings: si-trust-1801..1804 from the record' {
    It 'Warnings: <Name>' -ForEach @(
        @{ Name = 'none for a healthy record'; Rec = { New-Rec }; Codes = @() }
        @{ Name = 'within 30 days = si-trust-1801'; Rec = { New-Rec -NotAfterB '2026-12-20T00:00:00Z' }; Codes = @('si-trust-1801') }
        @{ Name = 'expired = si-trust-1802'; Rec = { New-Rec -NotAfterB '2026-12-01T00:00:00Z' }; Codes = @('si-trust-1802') }
        @{ Name = 'not mounted = si-trust-1803'; Rec = { New-Rec -NotMounted @('caj-si-flow') }; Codes = @('si-trust-1803') }
        @{ Name = 'unreadable = si-trust-1804'; Rec = { New-Rec -State 'unreadable' }; Codes = @('si-trust-1804') }
        @{ Name = 'invalid blocks = si-trust-1804'; Rec = { New-Rec -Invalid 2 }; Codes = @('si-trust-1804') }
        @{ Name = 'a recent fallback = si-trust-1804'; Rec = { New-Rec -Fallback @(@{ name = 'caj-si-flow'; atUtc = '2026-12-10T00:00:00Z' }) }; Codes = @('si-trust-1804') }
        @{ Name = 'a fallback older than 7 days says nothing'; Rec = { New-Rec -Fallback @(@{ name = 'caj-si-flow'; atUtc = '2026-11-01T00:00:00Z' }) }; Codes = @() }
        @{ Name = 'a stale record says nothing'; Rec = { New-Rec -ReadUtc '2026-12-09T00:00:00Z' -State 'unreadable' }; Codes = @() }
    ) {
        @(Get-SIHeartbeatTrustWarnings -Record (& $Rec | ConvertFrom-Json) -NowUtc $script:Now | ForEach-Object Code) | Should -Be $Codes
    }
    It 'Warnings: without a first-seen time, within 30 days counts from 30 days before the expiry' {
        @(Get-SIHeartbeatTrustWarnings -Record (New-Rec -NotAfterB '2026-12-20T00:00:00Z' | ConvertFrom-Json) -NowUtc $script:Now)[0].Since | Should -Be ([datetime]'2026-11-20T00:00:00')
    }
    It 'B-S4: the since is when the updater FIRST saw the condition (the record''s seen), not recomputed' {
        $o = New-Rec -NotAfterB '2026-12-20T00:00:00Z' | ConvertFrom-Json
        $o | Add-Member -NotePropertyName seen -NotePropertyValue ([pscustomobject]@{ expiring = '2026-11-25T08:00:00Z' })
        @(Get-SIHeartbeatTrustWarnings -Record $o -NowUtc $script:Now)[0].Since | Should -Be ([datetime]'2026-11-25T08:00:00')
    }
    It 'Get-SIHeartbeatWarnings raises them from the settings read' {
        $codes = @($script:Cat | ForEach-Object code)
        @(Get-SIHeartbeatWarnings -Rows @(StateRow (New-Rec -NotAfterB '2026-12-01T00:00:00Z' -NotMounted @('ca-si-mcp'))) -NowUtc $script:Now -Catalogue $codes).code | Should -Be @('si-trust-1802', 'si-trust-1803')
    }
    It 'each code is in the error catalogue (both copies equal): a support action, no ticket (Invardia''s control opens its own task)' {
        $wc = (Get-SIHeartbeatFieldsContract).WarningCodes
        foreach ($k in 'TrustExpiring', 'TrustExpired', 'TrustNotMounted', 'TrustUnusable') {
            $e = @($script:Cat | Where-Object code -eq $wc[$k])
            $e.Count | Should -Be 1 -Because $k
            $e[0].whoActs | Should -Be 'support'; $e[0].action | Should -Be 'support'; $e[0].opensTicket | Should -BeFalse; $e[0].causeClass | Should -Be 'customer-config'
            $e[0].customerText | Should -Not -Match '#\d{3}'
        }
        (Get-FileHash (Join-Path $script:SIRoot 'data-model/errors.locked.json')).Hash | Should -Be (Get-FileHash (Join-Path $script:SIRoot 'pro-management/src/SI.Management.Core/ProData/DataModel/errors.locked.json')).Hash
    }
}

Describe 'the updater''s step: recorded, mailed once, never failing the update' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'container/updater/Start-SIUpdater.ps1') -DefineOnly
        . (Join-Path $script:SIRoot 'setup/_shared/SI-CustomerTrust.ps1')
        function Write-UpdLog([string]$m) { $script:Logged.Add($m) }
        function Add-SIUpdaterFailure { param([string]$Step, [string]$Text, [string]$Code, [string]$Transient) $script:Fails.Add([pscustomobject]@{ Step = $Step; Text = $Text; Code = $Code }) }
        function script:New-Store {
            $s = @{ Rows = @{}; Invoke = $null }
            $script:StoreRows = $s.Rows
            $s.Invoke = { param([string]$Sql, $P, [string]$Mode)
                if ($Sql -match '^\s*IF OBJECT_ID\(''cfg\.InstallState''\) IS NOT NULL SELECT Value' -and $script:FailRead -contains $P['Name']) { throw 'HTTP 500 (the database read failed)' }
                if ($Sql -match '^\s*IF OBJECT_ID\(''cfg\.InstallState''\) IS NOT NULL SELECT Value') { if ($script:StoreRows.ContainsKey($P['Name'])) { return @(@{ Value = $script:StoreRows[$P['Name']] }) }; return @() }
                if ($Sql -match 'UPDATE cfg\.InstallState') { $script:StoreRows[$P['Name']] = $P['Value']; return $null }
                $null }
            $s
        }
    }
    BeforeEach { $script:Logged = [System.Collections.Generic.List[string]]::new(); $script:Fails = [System.Collections.Generic.List[object]]::new(); $script:Mailed = [System.Collections.Generic.List[object]]::new(); $script:FailRead = @() }
    It 'stores the record, mails each condition ONCE, reports a fallback as si-trust-1804' {
        $store = New-Store
        $rec = (New-Rec -NotAfterB '2026-12-01T00:00:00Z' -Fallback @(@{ name = 'caj-si-flow'; atUtc = '2026-12-11T11:00:00Z' })) | ConvertFrom-Json -AsHashtable
        $conv = { param($a) [pscustomobject]@{ Record = $rec; Block = $rec.block; Lines = @('customer CA certificate: x'); Failures = @('customer CA certificate: the Key Vault reference on job caj-si-flow did not resolve [si-trust-1804]'); Changed = $true } }.GetNewClosure()
        $mail = { param($n) $script:Mailed.Add($n); $true }
        $now = [DateTimeOffset]::Parse('2026-12-11T12:00:00Z')
        $r = Invoke-SIUpdaterCustomerTrustStep -Store $store -SubscriptionId 's' -ResourceGroup 'rg' -Rest { } -Converge $conv -Mail $mail -Now $now
        $r | Should -Not -BeNullOrEmpty
        ($script:StoreRows['TrustLayer'] | ConvertFrom-Json).block.enabled | Should -BeTrue
        @($script:Mailed).Subject | Should -Be @('A customer CA certificate in SecurityInsight has expired')
        @($script:Fails | Where-Object Code -eq 'si-trust-1804').Count | Should -Be 1
        # the next run: the same condition is not mailed again
        $null = Invoke-SIUpdaterCustomerTrustStep -Store $store -SubscriptionId 's' -ResourceGroup 'rg' -Rest { } -Converge $conv -Mail $mail -Now $now
        @($script:Mailed).Count | Should -Be 1
    }
    It 're-check nit: Read-SIUpdaterCustomerTrustState tells NONE (no row: $null) from FAILED (-Strict throws)' {
        $store = New-Store
        Read-SIUpdaterCustomerTrustState -Store $store -Name 'TrustLayer' -Strict | Should -BeNullOrEmpty
        $script:FailRead = @('TrustLayer')
        { Read-SIUpdaterCustomerTrustState -Store $store -Name 'TrustLayer' -Strict } | Should -Throw 'the record TrustLayer could not be read'
        $script:StoreRows['TrustLayer'] = '{not json'; $script:FailRead = @()
        { Read-SIUpdaterCustomerTrustState -Store $store -Name 'TrustLayer' -Strict } | Should -Throw 'the record TrustLayer could not be read'
    }
    It 're-check nit: the last record could NOT be read -- the run never saves over it (and mails nothing)' {
        $store = New-Store
        $script:StoreRows['TrustLayer'] = '{"keep":"me"}'
        $script:FailRead = @('TrustLayer')
        $rec = (New-Rec -NotAfterB '2026-12-01T00:00:00Z') | ConvertFrom-Json -AsHashtable
        $conv = { param($a) [pscustomobject]@{ Record = $rec; Block = $rec.block; Lines = @(); Failures = @(); Changed = $false } }.GetNewClosure()
        $null = Invoke-SIUpdaterCustomerTrustStep -Store $store -SubscriptionId 's' -ResourceGroup 'rg' -Rest { } -Converge $conv -Mail { param($n) $script:Mailed.Add($n); $true } -Now ([DateTimeOffset]::Parse('2026-12-11T12:00:00Z'))
        $script:StoreRows['TrustLayer'] | Should -Be '{"keep":"me"}'
        @($script:Mailed).Count | Should -Be 0
        ($script:Logged -join "`n") | Should -Match 'the last record could not be read'
    }
    It 're-check nit: the mails sent could NOT be read -- the record is saved, no mail goes out, the mail state is not saved over' {
        $store = New-Store
        $script:StoreRows['TrustLayerMail'] = '{"expired:x":"2026-12-10T00:00:00Z"}'
        $script:FailRead = @('TrustLayerMail')
        $rec = (New-Rec -NotAfterB '2026-12-01T00:00:00Z') | ConvertFrom-Json -AsHashtable
        $conv = { param($a) [pscustomobject]@{ Record = $rec; Block = $rec.block; Lines = @(); Failures = @(); Changed = $false } }.GetNewClosure()
        $null = Invoke-SIUpdaterCustomerTrustStep -Store $store -SubscriptionId 's' -ResourceGroup 'rg' -Rest { } -Converge $conv -Mail { param($n) $script:Mailed.Add($n); $true } -Now ([DateTimeOffset]::Parse('2026-12-11T12:00:00Z'))
        $script:StoreRows['TrustLayer'] | Should -Not -BeNullOrEmpty
        @($script:Mailed).Count | Should -Be 0
        $script:StoreRows['TrustLayerMail'] | Should -Be '{"expired:x":"2026-12-10T00:00:00Z"}'
    }
    It 'the 15-minute image check runs it at most hourly' {
        $store = New-Store
        $script:StoreRows['TrustLayer'] = '{"block":null,"checkedUtc":"2026-12-11T11:40:00Z"}'
        $script:Ran = 0
        $conv = { param($a) $script:Ran++; $null }
        $null = Invoke-SIUpdaterCustomerTrustStep -Store $store -SubscriptionId 's' -ResourceGroup 'rg' -Rest { } -Converge $conv -Now ([DateTimeOffset]::Parse('2026-12-11T12:00:00Z')) -MinMinutesSinceLast 55
        $script:Ran | Should -Be 0
        $null = Invoke-SIUpdaterCustomerTrustStep -Store $store -SubscriptionId 's' -ResourceGroup 'rg' -Rest { } -Converge $conv -Now ([DateTimeOffset]::Parse('2026-12-11T12:40:00Z')) -MinMinutesSinceLast 55 -UpdateRunning { $false }
        $script:Ran | Should -Be 1
    }
    It 'A-S5: the image check never converges while an update run is going on, nor when that cannot be read' -ForEach @(
        @{ Name = 'an update runs'; Seam = { $true } }
        @{ Name = 'the executions cannot be read'; Seam = { throw 'HTTP 403' } }
    ) {
        $store = New-Store
        $script:StoreRows['TrustLayer'] = '{"block":null,"checkedUtc":"2026-12-11T10:00:00Z"}'
        $script:Ran = 0
        $null = Invoke-SIUpdaterCustomerTrustStep -Store $store -SubscriptionId 's' -ResourceGroup 'rg' -Rest { } -Converge { param($a) $script:Ran++; $null } -Now ([DateTimeOffset]::Parse('2026-12-11T12:40:00Z')) -MinMinutesSinceLast 55 -UpdateRunning $Seam
        $script:Ran | Should -Be 0 -Because $Name
    }
    It 'NEVER fails the update: a converge that throws is one line' {
        $null = Invoke-SIUpdaterCustomerTrustStep -Store (New-Store) -SubscriptionId 's' -ResourceGroup 'rg' -Rest { } -Converge { param($a) throw 'boom' }
        ($script:Logged -join "`n") | Should -Match 'customer CA certificate: not checked \(an unexpected error \(RuntimeException\)\)'
        ($script:Logged -join "`n") | Should -Not -Match 'boom' -Because 'an exception''s own text is never said (Invardia 2026-12-11)'
    }
    It 'WIRING: every update run (before the support query step and after the job ensures), after the roll (before the support query step), and the image check (hourly)' {
        $t = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container/updater/Start-SIUpdater.ps1'))
        ([regex]::Matches($t, 'Invoke-SIUpdaterCustomerTrustStep -Env \$Env')).Count | Should -Be 4
        $t | Should -Match '(?s)Invoke-SIUpdaterPruneSwitchClear.{0,1200}Invoke-SIUpdaterCustomerTrustStep -Env \$Env -Store \$proStore'
        # re-check S1: the layer is converged BEFORE each support query step (in the run and after the roll)
        $t | Should -Match '(?s)Invoke-SIUpdaterCustomerTrustStep -Env \$Env -Store \$proStore -SubscriptionId \$sub -ResourceGroup \$rg \}\s+# #1637: the support read[^\n]*\s+\$null = Invoke-SIUpdaterSupportQueryStep -Env \$Env -Store \$proStore'
        $t | Should -Match '(?s)Invoke-SIUpdaterCustomerTrustStep -Env \$Env -Store \$Store -SubscriptionId \$SubscriptionId -ResourceGroup \$ResourceGroup \}\s+# #1637: once more after the update[^\n]*\s+\$null = Invoke-SIUpdaterSupportQueryStep -Env \$Env -Store \$Store'
        $t | Should -Match 'MinMinutesSinceLast 55'
    }
}
