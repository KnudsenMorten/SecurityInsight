#Requires -Version 7.0
<#
    #1548 THE DAILY SIZING REPORT (framework WEBAPP-ONDEMAND-1 point 4; owner 2026-12-04 "make sure all solutions report it
    daily") -- engine/_shared/SI-HeartbeatFields.ps1: Get-SIHeartbeatSizing, ConvertTo-SIHeartbeatSizingItem,
    Get-SIHeartbeatWebAppLive, Resolve-SIHeartbeatWebAppAlwaysOn, the Sizing switch and the drop order.

    What must hold (no database, no ARM, no network -- every reader is a seam):
      - EVERY Sizing block SI can build passes a COPY OF INVARDIA'S VALIDATOR, written here (packages/core/src/heartbeatstate.ts
        :91-121 SIZING + check() :538-590): Invardia's wire contract is closed and Sizing is soft, so ONE unknown or bad value
        drops the whole block silently -- the copy proves SI never sends one (and that the 3.1.80 shape, an item's alwaysOn,
        WAS refused);
      - the web app's values are LIVE: minReplicas and the reserved size from its ARM record, webAppAlwaysOn = the setting /
        the tag / the default as setup\_shared\SI-JobSizing.ps1 Resolve-SIWebAppAlwaysOn decides it (the engine's copy of the
        rule gives the same answer for every input); a record value is never sent for them;
      - Sizing goes out from every install on every ring (an unknown one too) -- SI_Uplink_SendSizing 'off' does not stop it;
      - at most 12 000 bytes; over the 48 KB heartbeat limit it is NOT the first field dropped.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatFields.ps1')
    . (Join-Path $script:SIRoot 'setup\_shared\SI-JobSizing.ps1')
    $script:T0 = [datetime]::new(2026, 12, 4, 6, 0, 0, [DateTimeKind]::Utc)
    $script:Iso = { param([datetime]$d) $d.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }

    # ------------------------------------------------------------------ A COPY OF INVARDIA'S VALIDATOR (heartbeatstate.ts)
    # the spec language (:25-47) as hashtables; SIZING exactly as :91-121 writes it
    $num = { param($max) @{ t = 'num'; max = $max } }
    $size = { param([bool]$req) @{ t = 'str'; max = 20; re = '^(\d{1,2}(\.\d{1,3})?/\d{1,3}(\.\d{1,3})?|[A-Za-z][A-Za-z0-9_]{0,19})$'; req = $req } }
    $item = {
        param([string[]]$kinds, [int]$raisesMax, [bool]$sqlLoad)
        $f = [ordered]@{
            name = @{ t = 'str'; max = 63; re = '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$'; req = $true }; kind = @{ t = 'enum'; values = $kinds; req = $true }
            reservedCpu = (& $num 64); reservedMemGi = (& $num 512); sku = (& $size $false)
            peakCpu7d = (& $num 64); peakMemGi7d = (& $num 512); dtuP95Pct7d = (& $num 100); dtuMaxPct7d = (& $num 100) }
        if ($sqlLoad) { $f.dtuAvgPct7d = (& $num 100); $f.cpuAvgPct7d = (& $num 100); $f.cpuMaxPct7d = (& $num 100) }
        $f.autoRaises = @{ t = 'arr'; max = $raisesMax; item = @{ t = 'obj'; fields = [ordered]@{
            atUtc = @{ t = 'iso'; req = $true }; from = (& $size $true); to = (& $size $true); reason = @{ t = 'enum'; values = @('oom-restart', 'cpu-sustained', 'other'); req = $true } } } }
        $f.minReplicas = @{ t = 'int'; max = 30 }
        $f.overridePinned = @{ t = 'bool' }
        @{ t = 'obj'; fields = $f }
    }
    $script:InvSizing = @{ t = 'obj'; dropOverBytes = 12000; fields = [ordered]@{
        countedUtc = @{ t = 'iso' }; webAppAlwaysOn = @{ t = 'bool' }
        # HEARTBEAT-FIELDS v9 (WEBAPP-ONDEMAND-1 v3 point 9)
        webAppAlwaysOnSource = @{ t = 'enum'; values = @('default', 'install', 'settings', 'support') }; webAppIdleHours24h = @{ t = 'int'; max = 24 }
        items = @{ t = 'arr'; max = 20; item = @{ t = 'either'; req = $true; of = @((& $item @('app', 'job') 3 $false), (& $item @('sql') 0 $true)) } } } }
    # check() (:538-590): $v is the value AS PARSED FROM THE WIRE (numbers are doubles, as in JavaScript)
    function script:Invoke-InvCheck($v, $spec, [string]$path, $errors) {
        if ($null -eq $v) { if ($spec.req) { $errors.Add($path) }; return }
        switch ($spec.t) {
            'obj' {
                if (-not ($v -is [System.Management.Automation.PSCustomObject])) { $errors.Add($path); return }
                if ($spec.dropOverBytes -and [Text.Encoding]::UTF8.GetByteCount((ConvertTo-Json -InputObject $v -Depth 20 -Compress)) -gt $spec.dropOverBytes) { $errors.Add($path); return }
                $given = @{}
                foreach ($p in @($v.PSObject.Properties)) {
                    $n = $p.Name.Substring(0, 1).ToLowerInvariant() + $p.Name.Substring(1)
                    if (-not $spec.fields.Contains($n)) { $errors.Add("$path.$($p.Name)"); continue }
                    if (-not $given.ContainsKey($n)) { $given[$n] = $p.Value }
                }
                foreach ($k in @($spec.fields.Keys)) { Invoke-InvCheck $given[$k] $spec.fields[$k] "$path.$k" $errors }
            }
            'arr' {
                if (-not ($v -is [array]) -or @($v).Count -gt $spec.max) { $errors.Add($path); return }
                if ($spec.item.t -eq 'obj' -and @($v | Where-Object { -not ($_ -is [System.Management.Automation.PSCustomObject]) }).Count) { $errors.Add($path); return }
                foreach ($x in $v) { Invoke-InvCheck $x $spec.item $path $errors }
            }
            'enum' { if (-not ($v -is [string] -and @($spec.values) -ccontains $v)) { $errors.Add($path) } }
            'iso' {
                $ok = $v -is [string] -and $v.Length -le 40 -and $v -cmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,7})?)?(Z|[+-]\d{2}:\d{2})$'
                if ($ok) { $d = [datetimeoffset]::MinValue; $ok = [datetimeoffset]::TryParse($v, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$d) }
                if (-not $ok) { $errors.Add($path) }
            }
            'int' { if (-not ($v -is [double] -and [Math]::Floor($v) -eq $v -and [Math]::Abs($v) -le 9007199254740991 -and $v -ge 0 -and ($null -eq $spec.max -or $v -le $spec.max))) { $errors.Add($path) } }
            'num' { if (-not ($v -is [double] -and -not [double]::IsNaN($v) -and -not [double]::IsInfinity($v) -and $v -ge 0 -and ($null -eq $spec.max -or $v -le $spec.max))) { $errors.Add($path) } }
            'str' { if (-not ($v -is [string] -and $v.Length -ge 1 -and $v.Length -le $spec.max -and $v -cmatch $spec.re)) { $errors.Add($path) } }
            'bool' { if (-not ($v -is [bool])) { $errors.Add($path) } }
            'either' {
                foreach ($s in $spec.of) { $own = New-Object System.Collections.Generic.List[string]; Invoke-InvCheck $v $s $path $own; if (-not $own.Count) { return } }
                $errors.Add($path)
            }
        }
    }
    # the wire: SI's value as JSON, parsed back as JavaScript sees it (System.Text.Json; no date conversion, numbers double)
    function script:ConvertFrom-Wire([System.Text.Json.JsonElement]$e) {
        switch ($e.ValueKind) {
            'Object' { $o = [ordered]@{}; foreach ($p in $e.EnumerateObject()) { $o[$p.Name] = (ConvertFrom-Wire $p.Value) }; return [pscustomobject]$o }
            'Array' { $a = New-Object System.Collections.Generic.List[object]; foreach ($x in $e.EnumerateArray()) { $a.Add((ConvertFrom-Wire $x)) }; return , [object[]]$a.ToArray() }
            'String' { return $e.GetString() }
            'Number' { return $e.GetDouble() }
            'True' { return $true }
            'False' { return $false }
            default { return $null }
        }
    }
    # Invardia's verdict on a Sizing value as SI would send it: the error paths ('' none = taken)
    function script:Test-InvSizing($Value) {
        $json = ConvertTo-Json -InputObject $Value -Depth 20 -Compress
        $doc = [System.Text.Json.JsonDocument]::Parse($json)
        try { $wire = ConvertFrom-Wire $doc.RootElement } finally { $doc.Dispose() }
        $errors = New-Object System.Collections.Generic.List[string]
        Invoke-InvCheck $wire $script:InvSizing 'Sizing' $errors
        # unrolled: none = nothing (a caller's @() counts 0)
        $errors.ToArray()
    }
    # #1548 review 1: a WHOLE heartbeat record serialized at the real send depth (SI-TelemetrySend.ps1 / SI-UplinkOutbox.ps1:
    # ConvertTo-Json -Depth 6), its Sizing as Invardia parses it -> the error paths (none = taken) + the wire JSON of Sizing
    function script:Test-InvSizingInRecord($Sizing) {
        $rec = [pscustomobject][ordered]@{ Schema = 2; Kind = 'heartbeat'; Product = 'securityinsight'; Sizing = $Sizing }
        $json = $rec | ConvertTo-Json -Depth 6 -Compress
        $doc = [System.Text.Json.JsonDocument]::Parse($json)
        try { $el = $doc.RootElement.GetProperty('Sizing'); $wire = ConvertFrom-Wire $el; $raw = $el.GetRawText() } finally { $doc.Dispose() }
        $errors = New-Object System.Collections.Generic.List[string]
        Invoke-InvCheck $wire $script:InvSizing 'Sizing' $errors
        [pscustomobject]@{ Errors = $errors.ToArray(); Json = $raw }
    }
    # the real wiring: New-SIHeartbeatFields with only Sizing, a fake ARM (-Arm) and the install's scope
    $script:SavedScope = @{ Sub = $global:SI_AzSubscriptionId; Rg = $global:SI_Bootstrap_ResourceGroupName; ESub = $env:SI_FLOW_SUBSCRIPTIONID; ERg = $env:SI_FLOW_RESOURCEGROUP
                            Names = $global:SI_InstallNames; Live = $global:SI_Uplink_SizingLiveRead; Cfg = $global:WebAppAlwaysOn; Env = $env:SI_UPDATER_WEBAPP_ALWAYSON }
    $global:SI_AzSubscriptionId = '00000000-0000-0000-0000-000000001548'; $global:SI_Bootstrap_ResourceGroupName = 'rg-si-test'
    $env:SI_FLOW_SUBSCRIPTIONID = $null; $env:SI_FLOW_RESOURCEGROUP = $null
    . (Join-Path $script:SIRoot 'engine\_shared\SI-InstallNames.ps1')
    $script:OnlySizing = @{}; foreach ($n in (Get-SIHeartbeatFieldsContract).Names) { $script:OnlySizing[$n] = ($n -eq 'Sizing') }
    function script:Invoke-Tick([object[]]$CfgRows, [scriptblock]$Arm) {
        $global:SI_HeartbeatFieldProblemsSaid = $null
        $lines = New-Object System.Collections.Generic.List[string]
        $f = New-SIHeartbeatFields -Ring 0 -NowUtc $script:T0 -Switch $script:OnlySizing -CfgRows $CfgRows -Arm $Arm -Log { param($l) $lines.Add($l) }.GetNewClosure()
        [pscustomobject]@{ Sizing = $f['Sizing']; Lines = $lines.ToArray() }
    }

    function script:New-StateRow([string]$Json) { [pscustomobject]@{ K = 'state'; Name = 'Sizing'; S = $null; T1 = $script:T0; T2 = $null; T3 = $null; T4 = $null; N1 = $null; N2 = $null; Txt = $Json; Txt2 = $null } }
    function script:New-SettingRow([string]$ValueJson) { [pscustomobject]@{ K = 'setting'; Name = 'WebAppAlwaysOn'; S = $null; T1 = $null; T2 = $null; T3 = $null; T4 = $null; N1 = $null; N2 = $null; Txt = $ValueJson; Txt2 = $null } }
    function script:New-WebApp([AllowNull()]$MinReplicas = 0, [string]$Tag = '', $Cpu = 1, [string]$Memory = '2Gi', [string]$Name = 'ca-si-management') {
        $tags = [pscustomobject]@{ 'invardia-sizing-override' = 'x' }
        if ($Tag) { $tags | Add-Member -NotePropertyName 'invardia-webapp-alwayson' -NotePropertyValue $Tag }
        $scale = [pscustomobject]@{ maxReplicas = 2 }; if ($null -ne $MinReplicas) { $scale | Add-Member -NotePropertyName minReplicas -NotePropertyValue $MinReplicas }
        [pscustomobject]@{ name = $Name; tags = $tags; properties = [pscustomobject]@{ template = [pscustomobject]@{ scale = $scale
            containers = @([pscustomobject]@{ name = 'web'; resources = [pscustomobject]@{ cpu = $Cpu; memory = $Memory } }, [pscustomobject]@{ name = 'front'; resources = [pscustomobject]@{ cpu = 0.25; memory = '0.5Gi' } }) } } }
    }
    # a record as the updater writes it (setup\_shared\SI-SizingRule.ps1), with the keys and values Invardia refuses mixed in
    function script:New-Record([int]$Jobs = 3, [bool]$WebAlwaysOn = $true, [int]$WebMinReplicas = 1) {
        $raise = { param([int]$h, [string]$reason = 'oom-restart') [ordered]@{ atUtc = (& $script:Iso $script:T0.AddHours(-$h)); from = '0.5/1'; to = '1/2'; reason = $reason } }
        $items = @([ordered]@{ name = 'ca-si-management'; kind = 'app'; reservedCpu = 4; reservedMemGi = 8; peakCpu7d = 0.31; peakMemGi7d = 1.2; overridePinned = $false; alwaysOn = $WebAlwaysOn; minReplicas = $WebMinReplicas })
        $items += @(1..$Jobs | ForEach-Object { [ordered]@{ name = "caj-si-job$_"; kind = 'job'; reservedCpu = 2; reservedMemGi = 4; peakCpu7d = 0.5; peakMemGi7d = 1.5
                     autoRaises = @((& $raise 1 'sql-load'), (& $raise 2), (& $raise 3 'cpu-sustained'), (& $raise 4), (& $raise 5)); overridePinned = $false } })
        $items += [ordered]@{ name = 'sqldb-si-pro'; kind = 'sql'; sku = 'S2'; dtuP95Pct7d = 12.5; dtuMaxPct7d = 100; autoRaises = @((& $raise 1)); overridePinned = $true }
        ConvertTo-Json -InputObject ([ordered]@{ countedUtc = (& $script:Iso $script:T0.AddDays(-3)); webAppAlwaysOn = $WebAlwaysOn; items = $items }) -Depth 8 -Compress
    }
}

Describe 'the copy of Invardia''s validator is a real one' -Tag 'none' {
    It 'refuses the 3.1.80 shape (an item''s alwaysOn: an unknown key) -- the whole block would have been dropped' {
        $old = [pscustomobject]@{ countedUtc = (& $script:Iso $script:T0); webAppAlwaysOn = $true
            items = @([pscustomobject]@{ name = 'ca-si-management'; kind = 'app'; alwaysOn = $true; minReplicas = 1 }) }
        # an item that fits neither shape is refused at its list (Invardia's either() names the path only)
        @(Test-InvSizing $old) | Should -Contain 'Sizing.items'
        $old.items[0].PSObject.Properties.Remove('alwaysOn')
        @(Test-InvSizing $old).Count | Should -Be 0 -Because 'without alwaysOn the same block is taken: alwaysOn alone was refused'
    }
    It 'refuses each value outside its limits, and takes the plain good one' {
        $ok = [pscustomobject]@{ countedUtc = (& $script:Iso $script:T0); items = @([pscustomobject]@{ name = 'caj-si-x'; kind = 'job'; minReplicas = 0 }) }
        @(Test-InvSizing $ok).Count | Should -Be 0
        $bad = @(
            [pscustomobject]@{ items = @(1..21 | ForEach-Object { [pscustomobject]@{ name = "a$_"; kind = 'job' } }) }
            [pscustomobject]@{ items = @([pscustomobject]@{ name = 'a'; kind = 'job'; minReplicas = 31 }) }
            [pscustomobject]@{ items = @([pscustomobject]@{ name = 'a'; kind = 'job'; reservedCpu = 65 }) }
            [pscustomobject]@{ items = @([pscustomobject]@{ name = ('a' * 64); kind = 'job' }) }
            [pscustomobject]@{ items = @([pscustomobject]@{ name = 'a'; kind = 'job'; sku = '1x' }) }
            [pscustomobject]@{ items = @([pscustomobject]@{ name = 'a'; kind = 'job'; dtuAvgPct7d = 3 }) }
            [pscustomobject]@{ items = @([pscustomobject]@{ name = 'd'; kind = 'sql'; autoRaises = @([pscustomobject]@{ atUtc = (& $script:Iso $script:T0); from = 'S1'; to = 'S2'; reason = 'other' }) }) }
            [pscustomobject]@{ items = @([pscustomobject]@{ name = 'a'; kind = 'job'; autoRaises = @([pscustomobject]@{ atUtc = (& $script:Iso $script:T0); from = '1/2'; to = '2/4'; reason = 'sql-load' }) }) }
            [pscustomobject]@{ items = @([pscustomobject]@{ name = 'a'; kind = 'job'; autoRaises = @([pscustomobject]@{ atUtc = (& $script:Iso $script:T0); from = '1/2'; reason = 'other' }) }) }
            # 20 valid items, over 12 000 bytes as a whole
            [pscustomobject]@{ items = @(1..20 | ForEach-Object { [pscustomobject]@{ name = ('caj-si-' + ('x' * 54) + ('{0:D2}' -f $_)); kind = 'job'; reservedCpu = 1.25; reservedMemGi = 2.5; sku = 'Abcdefghijklmnopqrst'
                                  peakCpu7d = 0.75; peakMemGi7d = 1.75; dtuP95Pct7d = 99.99; dtuMaxPct7d = 99.99
                                  autoRaises = @(1..3 | ForEach-Object { [pscustomobject]@{ atUtc = '2026-12-04T06:00:00.1234567Z'; from = '12.125/123.125'; to = '12.125/123.125'; reason = 'oom-restart' } }); minReplicas = 30; overridePinned = $false } }) }
        )
        # the big one is valid item by item: it is refused ONLY for its size
        $big = $bad[-1]; $one = [pscustomobject]@{ items = @($big.items[0]) }
        @(Test-InvSizing $one).Count | Should -Be 0
        [Text.Encoding]::UTF8.GetByteCount((ConvertTo-Json -InputObject $big -Depth 8 -Compress)) | Should -BeGreaterThan 12000
        foreach ($b in $bad) { @(Test-InvSizing $b).Count | Should -BeGreaterThan 0 -Because (($b | ConvertTo-Json -Depth 6 -Compress) -replace '^(.{0,120}).*$', '$1') }
    }
}

Describe 'Get-SIHeartbeatSizing: every field SI sends passes Invardia''s validator' {
    It 'a full record (alwaysOn on an item, an unknown reason, 5 raises, a raise on SQL) + the live web app: nothing Invardia refuses' {
        $rows = @((New-StateRow (New-Record -Jobs 3)), (New-SettingRow 'false'))
        $s = Get-SIHeartbeatSizing -Rows $rows -WebApp (New-WebApp -MinReplicas 0 -Tag 'true') -WebAppName 'ca-si-management' -NowUtc $script:T0
        @(Test-InvSizing $s).Count | Should -Be 0 -Because ((Test-InvSizing $s) -join ', ')
        Test-SIHeartbeatField -Name 'Sizing' -Value $s | Should -BeNullOrEmpty
        @($s.PSObject.Properties.Name) | Should -Be @('countedUtc', 'webAppAlwaysOn', 'webAppAlwaysOnSource', 'items')
        $s.countedUtc | Should -Be (& $script:Iso $script:T0.AddDays(-3)) -Because 'when the record''s reserved / peak values were counted'
        @($s.items | ForEach-Object { $_.PSObject.Properties['alwaysOn'] } | Where-Object { $_ }).Count | Should -Be 0
        $job = @($s.items | Where-Object { $_.name -eq 'caj-si-job1' })[0]
        @($job.autoRaises).Count | Should -Be 3
        $job.autoRaises[0].reason | Should -Be 'other' -Because '''sql-load'' is not in Invardia''s list'
        $job.autoRaises[2].reason | Should -Be 'cpu-sustained'
        $sql = @($s.items | Where-Object { $_.kind -eq 'sql' })[0]
        $sql.PSObject.Properties['autoRaises'] | Should -BeNullOrEmpty -Because 'an sql item carries no raise (SQL is never auto-raised)'
        $sql.sku | Should -Be 'S2'; $sql.overridePinned | Should -BeTrue
    }
    It 'values Invardia would refuse are left out one by one, never the block (names, caps, sizes, the sql-only keys)' {
        $json = ConvertTo-Json -InputObject ([ordered]@{ countedUtc = (& $script:Iso $script:T0); items = @(
            [ordered]@{ name = ('a' * 64); kind = 'job' },
            [ordered]@{ name = 'caj-si-big'; kind = 'job'; reservedCpu = 65; reservedMemGi = 600; peakCpu7d = 3; sku = '1x'; minReplicas = 31; dtuAvgPct7d = 4 },
            [ordered]@{ name = 'caj-si-raise'; kind = 'job'; autoRaises = @([ordered]@{ atUtc = (& $script:Iso $script:T0); from = '1/2'; reason = 'oom-restart' }, [ordered]@{ atUtc = 'yesterday'; from = '1/2'; to = '2/4'; reason = 'other' }) },
            [ordered]@{ name = 'sqldb-si-pro'; kind = 'sql'; sku = 'GP_S_Gen5_2'; dtuAvgPct7d = 4; cpuAvgPct7d = 7; cpuMaxPct7d = 101 }) }) -Depth 8 -Compress
        $s = Get-SIHeartbeatSizing -Rows @((New-StateRow $json)) -NowUtc $script:T0
        @(Test-InvSizing $s).Count | Should -Be 0 -Because ((Test-InvSizing $s) -join ', ')
        @($s.items.name) | Should -Be @('sqldb-si-pro', 'caj-si-big', 'caj-si-raise') -Because 'ranked: the database before the jobs'
        @($s.items[1].PSObject.Properties.Name) | Should -Be @('name', 'kind', 'peakCpu7d')
        $s.items[2].PSObject.Properties['autoRaises'] | Should -BeNullOrEmpty -Because 'a raise without every key is left out'
        @($s.items[0].PSObject.Properties.Name) | Should -Be @('name', 'kind', 'sku', 'dtuAvgPct7d', 'cpuAvgPct7d')
    }
    It 'at most 20 items and at most 12 000 bytes (the last items go; the web app''s stays first)' {
        $items = @(1..40 | ForEach-Object { [ordered]@{ name = ('caj-si-' + ('x' * 54) + ('{0:D2}' -f $_)); kind = 'job'; reservedCpu = 1.25; reservedMemGi = 2.5; sku = 'Abcdefghijklmnopqrst'
            peakCpu7d = 0.75; peakMemGi7d = 1.75; dtuP95Pct7d = 99.99; dtuMaxPct7d = 99.99
            autoRaises = @(1..3 | ForEach-Object { [ordered]@{ atUtc = (& $script:Iso $script:T0.AddHours(-$_)); from = '12.125/123.125'; to = '12.125/123.125'; reason = 'oom-restart' } }); minReplicas = 30; overridePinned = $false } })
        # review 2: the databases and the MCP app recorded AFTER the jobs (the updater's order) are kept by the byte trim too
        $items += @([ordered]@{ name = 'sqldb-si-pro'; kind = 'sql'; sku = 'S3'; dtuP95Pct7d = 20; dtuMaxPct7d = 90 }, [ordered]@{ name = 'sqldb-si-ledger'; kind = 'sql'; sku = 'S1' }, [ordered]@{ name = 'ca-si-mcp'; kind = 'app'; reservedCpu = 0.5; reservedMemGi = 1; minReplicas = 0 })
        $json = ConvertTo-Json -InputObject ([ordered]@{ countedUtc = (& $script:Iso $script:T0); items = $items }) -Depth 8 -Compress
        $left = New-Object System.Collections.Generic.List[string]
        $s = Get-SIHeartbeatSizing -Rows @((New-StateRow $json)) -WebApp (New-WebApp) -WebAppName 'ca-si-management' -NowUtc $script:T0 -LeftOut $left
        @($s.items).Count | Should -BeLessOrEqual 20
        @($s.items.name)[0..3] | Should -Be @('ca-si-management', 'sqldb-si-pro', 'sqldb-si-ledger', 'ca-si-mcp')
        [int]$left[0] | Should -Be (44 - @($s.items).Count) -Because 'every item cut is counted (40 jobs + 2 databases + MCP + the live web app = 44)'
        [Text.Encoding]::UTF8.GetByteCount((ConvertTo-Json -InputObject $s -Depth 8 -Compress)) | Should -BeLessOrEqual 12000
        $s.items[0].name | Should -Be 'ca-si-management'
        @(Test-InvSizing $s).Count | Should -Be 0 -Because ((Test-InvSizing $s) -join ', ')
    }
}

Describe 'the web app''s values are LIVE, never from the record' {
    It 'minReplicas and the reserved size from the app as it is now; the record''s (stale) 24 x 7 and minReplicas are not used' {
        $s = Get-SIHeartbeatSizing -Rows @((New-StateRow (New-Record -WebAlwaysOn $true -WebMinReplicas 1))) -WebApp (New-WebApp -MinReplicas 0 -Tag 'false' -Cpu 1 -Memory '2Gi') -WebAppName 'ca-si-management' -NowUtc $script:T0
        $w = $s.items[0]
        $w.name | Should -Be 'ca-si-management'; $w.kind | Should -Be 'app'
        $w.minReplicas | Should -Be 0; $w.reservedCpu | Should -Be 1; $w.reservedMemGi | Should -Be 2
        $w.peakMemGi7d | Should -Be 1.2 -Because 'the 7-day peak is the record''s measurement'
        $s.webAppAlwaysOn | Should -BeFalse -Because 'the app''s tag says on demand, no setting'
        @(Test-InvSizing $s).Count | Should -Be 0
    }
    It 'the daily report: webAppAlwaysOn + the web item named EXACTLY ca-si-management, kind app, with minReplicas -- also for an app the install named otherwise (owner decision 2026-12-04)' {
        $script:SIHeartbeatFields.WebAppItemName | Should -BeExactly 'ca-si-management'
        foreach ($appName in 'ca-si-management', 'ca-si-web-custom') {
            $rec = (New-Record) -replace '"ca-si-management"', ('"{0}"' -f $appName)
            $s = Get-SIHeartbeatSizing -Rows @((New-StateRow $rec)) -WebApp (New-WebApp -MinReplicas 1 -Name $appName) -WebAppName $appName -NowUtc $script:T0
            $s.PSObject.Properties['webAppAlwaysOn'] | Should -Not -BeNullOrEmpty
            $s.webAppAlwaysOn | Should -BeOfType [bool]
            $web = @($s.items | Where-Object { $_.name -ceq 'ca-si-management' })
            $web.Count | Should -Be 1 -Because "app '$appName': one web item, under the name Invardia matches"
            $web[0].kind | Should -BeExactly 'app'
            $web[0].minReplicas | Should -Be 1
            $web[0].peakMemGi7d | Should -Be 1.2 -Because 'the record''s item of that app was merged into it'
            @($s.items | Where-Object { $_.name -ceq 'ca-si-web-custom' }).Count | Should -Be 0
            @(Test-InvSizing $s).Count | Should -Be 0
        }
        # through the tick: the same name and kind
        $f = New-SIHeartbeatFields -Ring 0 -NowUtc $script:T0 -CfgRows @((New-StateRow (New-Record))) -SizingWebApp (New-WebApp -MinReplicas 1) -Log { param($l) }
        $w = @($f['Sizing'].items | Where-Object { $_.name -ceq 'ca-si-management' })[0]
        $w.kind | Should -BeExactly 'app'; $w.minReplicas | Should -Be 1; $f['Sizing'].webAppAlwaysOn | Should -BeOfType [bool]
    }
    It 'webAppAlwaysOn: the setting wins over the tag, else the tag, else the product''s default; the config value when the database has none' {
        $app = New-WebApp -MinReplicas 1 -Tag 'true'
        (Get-SIHeartbeatSizing -Rows @((New-SettingRow '"false"')) -WebApp $app -NowUtc $script:T0).webAppAlwaysOn | Should -BeFalse
        (Get-SIHeartbeatSizing -Rows @((New-SettingRow 'null')) -WebApp $app -NowUtc $script:T0).webAppAlwaysOn | Should -BeTrue -Because 'no setting: the tag'
        (Get-SIHeartbeatSizing -Rows @() -WebApp (New-WebApp -MinReplicas 0) -ConfigSetting 'false' -NowUtc $script:T0).webAppAlwaysOn | Should -BeFalse
        $d = Get-SIHeartbeatSizing -Rows @() -WebApp (New-WebApp -MinReplicas $null) -NowUtc $script:T0
        $d.webAppAlwaysOn | Should -Be ([bool]$script:SIWebAppAlwaysOnDefault) -Because 'no setting, no tag: the product''s default'
        $d.items[0].minReplicas | Should -Be 0 -Because 'minReplicas not set on the app = 0, the platform''s default'
        $d.countedUtc | Should -Be (& $script:Iso $script:T0) -Because 'no record: the heartbeat''s own time'
        @(Test-InvSizing $d).Count | Should -Be 0
    }
    It 'the engine''s rule is the updater''s rule (Resolve-SIWebAppAlwaysOn) for every setting / tag, the same default' {
        $script:SIHeartbeatFields.WebAppAlwaysOnDefault | Should -Be $script:SIWebAppAlwaysOnDefault
        $script:SIHeartbeatFields.WebAppAlwaysOnTag | Should -Be $script:SIWebAppAlwaysOnTag
        foreach ($set in @($null, '', 'true', 'false', '"false"', '1', '0', 'on', 'off', 'yes', 'no', 'maybe', $true, $false)) {
            foreach ($tag in @('', 'true', 'false', 'junk')) {
                (Resolve-SIHeartbeatWebAppAlwaysOn -Setting $set -Tag $tag).On | Should -Be (Resolve-SIWebAppAlwaysOn -Setting $set -Tag $tag).On -Because "setting '$set', tag '$tag'"
            }
        }
    }
    It 'no live read (ARM down, or no web app): the record''s web minReplicas and webAppAlwaysOn are LEFT OUT, the rest still goes' {
        $s = Get-SIHeartbeatSizing -Rows @((New-StateRow (New-Record))) -WebApp $null -WebAppName 'ca-si-management' -NowUtc $script:T0
        $s.PSObject.Properties['webAppAlwaysOn'] | Should -BeNullOrEmpty
        $s.items[0].name | Should -Be 'ca-si-management'
        $s.items[0].PSObject.Properties['minReplicas'] | Should -BeNullOrEmpty
        @($s.items).Count | Should -Be 5
        @(Test-InvSizing $s).Count | Should -Be 0
    }
}

Describe 'sent by every install, every heartbeat (the switch no longer turns it off)' {
    BeforeAll { $script:SavedSet = $global:SI_Uplink_SendSizing; $script:SavedEnv = $env:SI_UPLINK_SENDSIZING }
    AfterAll { $global:SI_Uplink_SendSizing = $script:SavedSet; $env:SI_UPLINK_SENDSIZING = $script:SavedEnv }
    It 'New-SIHeartbeatFields carries Sizing with SI_Uplink_SendSizing ''off'' and an unknown ring; the web app from the seam' {
        $global:SI_Uplink_SendSizing = 'off'; $env:SI_UPLINK_SENDSIZING = 'off'
        foreach ($ring in @($null, 0, 3)) {
            $f = New-SIHeartbeatFields -Ring $ring -NowUtc $script:T0 -CfgRows @((New-StateRow (New-Record)), (New-SettingRow 'false')) -SizingWebApp (New-WebApp -MinReplicas 0) -Log { param($l) }
            $f.Contains('Sizing') | Should -BeTrue -Because "ring '$ring'"
            $f['Sizing'].webAppAlwaysOn | Should -BeFalse
            $f['Sizing'].items[0].minReplicas | Should -Be 0
            @(Test-InvSizing $f['Sizing']).Count | Should -Be 0
        }
    }
    It 'over 48 KB Sizing is NOT the first field dropped -- the fields before it in the order go first' {
        $order = @(Get-SIHeartbeatFieldDropOrder)
        $order[0] | Should -Not -Be 'Sizing'
        $order.IndexOf('Sizing') | Should -BeGreaterThan $order.IndexOf('Database')
        $s = Get-SIHeartbeatSizing -Rows @((New-StateRow (New-Record))) -WebApp (New-WebApp) -NowUtc $script:T0
        $rec = [pscustomobject][ordered]@{ Kind = 'heartbeat'; Jobs = ('j' * 12000); BuildPool = ('b' * 12000); Security = ('s' * 12000); Sizing = $s; Pipeline = ('p' * 12000) }
        $lim = Limit-SIHeartbeatRecordSize -Record $rec
        @($lim.Dropped) | Should -Not -Contain 'Sizing'
        @($lim.Dropped)[0] | Should -Be 'Jobs'
        $lim.Record.PSObject.Properties['Sizing'] | Should -Not -BeNullOrEmpty
        $lim.Bytes | Should -BeLessOrEqual (48 * 1024)
    }
}


Describe 'the real wiring: the web app found by every name it may have, the read short, one item (#1548 review 1)' {
    BeforeEach { $global:SI_InstallNames = $null; $global:SI_Uplink_SizingLiveRead = $null; $global:WebAppAlwaysOn = $null; $env:SI_UPDATER_WEBAPP_ALWAYSON = $null }
    BeforeAll {
        # a fake ARM: the install's container apps list (one page), every call counted
        function script:New-AppsArm([object[]]$Apps, [switch]$NoAnswer, [string]$Throw) {
            $calls = New-Object System.Collections.Generic.List[string]
            $arm = { param($Path) $calls.Add([string]$Path)
                     if ($Throw) { throw $Throw }
                     if ($NoAnswer) { return $null }
                     if ($Path -match '/providers/Microsoft\.App/containerApps\?') { return [pscustomobject]@{ value = @($Apps) } }
                     $null }.GetNewClosure()
            [pscustomobject]@{ Arm = $arm; Calls = $calls }
        }
        # a record with the web app under TWO names (before and after a rename) -- each with its own minReplicas / peak
        function script:New-TwoNameRecord([string]$Other) {
            ConvertTo-Json -InputObject ([ordered]@{ countedUtc = (& $script:Iso $script:T0.AddDays(-1)); items = @(
                [ordered]@{ name = 'ca-si-management'; kind = 'app'; reservedCpu = 1; reservedMemGi = 2; peakMemGi7d = 0.4; alwaysOn = $true; minReplicas = 1 },
                [ordered]@{ name = $Other; kind = 'app'; reservedCpu = 2; reservedMemGi = 4; peakMemGi7d = 2.5; alwaysOn = $true; minReplicas = 1 },
                [ordered]@{ name = 'ca-si-mcp'; kind = 'app'; reservedCpu = 0.5; reservedMemGi = 1; minReplicas = 0 },
                [ordered]@{ name = 'caj-si-flow'; kind = 'job'; reservedCpu = 0.5; reservedMemGi = 1 }) }) -Depth 6 -Compress
        }
    }
    It 'a RENAMED web app (the install record names it): found, sent ONCE as ca-si-management with its live minReplicas -- the old name never as a second app item' {
        $global:SI_InstallNames = [pscustomobject]@{ web = 'ca-si-web-contoso' }
        (Get-SIHeartbeatWebAppNames)[0] | Should -Be 'ca-si-web-contoso'
        $a = New-AppsArm -Apps @((New-WebApp -Name 'ca-si-mcp' -MinReplicas 0), (New-WebApp -Name 'ca-si-web-contoso' -MinReplicas 0 -Tag 'false' -Cpu 2 -Memory '4Gi'))
        $r = Invoke-Tick -CfgRows @((New-StateRow (New-TwoNameRecord 'ca-si-web-contoso'))) -Arm $a.Arm
        @($a.Calls | Where-Object { $_ -match 'containerApps\?' }).Count | Should -Be 1 -Because 'one list per tick'
        $web = @($r.Sizing.items | Where-Object { $_.kind -eq 'app' -and $_.name -in 'ca-si-management', 'ca-si-web-contoso' })
        $web.Count | Should -Be 1
        $web[0].name | Should -BeExactly 'ca-si-management'
        $web[0].minReplicas | Should -Be 0 -Because 'live, not the record''s 1'
        $web[0].reservedCpu | Should -Be 2
        $web[0].peakMemGi7d | Should -Be 2.5 -Because 'the record item under the LIVE app''s name is the web app''s'
        $r.Sizing.webAppAlwaysOn | Should -BeFalse
        @($r.Sizing.items | Where-Object { $_.name -eq 'ca-si-mcp' }).Count | Should -Be 1 -Because 'another app is still its own item'
        @(Test-InvSizing $r.Sizing).Count | Should -Be 0
    }
    It 'an install moved to ca-si-web with no record: found by the name after the move' {
        $a = New-AppsArm -Apps @((New-WebApp -Name 'ca-si-web' -MinReplicas 1 -Tag 'true'))
        $r = Invoke-Tick -CfgRows @((New-StateRow (New-TwoNameRecord 'ca-si-web'))) -Arm $a.Arm
        $web = @($r.Sizing.items | Where-Object { $_.kind -eq 'app' -and $_.name -in 'ca-si-management', 'ca-si-web' })
        $web.Count | Should -Be 1; $web[0].name | Should -BeExactly 'ca-si-management'; $web[0].minReplicas | Should -Be 1
        $r.Sizing.webAppAlwaysOn | Should -BeTrue
        $r.Lines.Count | Should -Be 0 -Because 'nothing was left out'
    }
    It 'NO web app in the list: the block still goes, without the web values; the record''s web items are ONE item without minReplicas; said once' {
        $a = New-AppsArm -Apps @((New-WebApp -Name 'ca-si-mcp' -MinReplicas 0))
        $r = Invoke-Tick -CfgRows @((New-StateRow (New-TwoNameRecord 'ca-si-web'))) -Arm $a.Arm
        $r.Sizing | Should -Not -BeNullOrEmpty
        $r.Sizing.PSObject.Properties['webAppAlwaysOn'] | Should -BeNullOrEmpty
        $web = @($r.Sizing.items | Where-Object { $_.kind -eq 'app' -and $_.name -in 'ca-si-management', 'ca-si-web' })
        $web.Count | Should -Be 1; $web[0].PSObject.Properties['minReplicas'] | Should -BeNullOrEmpty
        $r.Lines.Count | Should -Be 1; $r.Lines[0] | Should -Match 'no web app named ca-si-management / ca-si-web'
        @(Test-InvSizing $r.Sizing).Count | Should -Be 0
    }
    It 'a read that answers nothing, or a 403: the block still goes without the web values, the reason said once' {
        foreach ($case in @(@{ A = (New-AppsArm -NoAnswer); Re = 'answered nothing' }, @{ A = (New-AppsArm -Throw 'Azure Resource Manager GET failed. HTTP Status: 403 (Forbidden) AuthorizationFailed'); Re = 'could not be read \(.*403' })) {
            $r = Invoke-Tick -CfgRows @((New-StateRow (New-Record))) -Arm $case.A.Arm
            $r.Sizing | Should -Not -BeNullOrEmpty
            $r.Sizing.PSObject.Properties['webAppAlwaysOn'] | Should -BeNullOrEmpty
            $r.Sizing.items[0].name | Should -BeExactly 'ca-si-management'; $r.Sizing.items[0].PSObject.Properties['minReplicas'] | Should -BeNullOrEmpty
            $r.Lines.Count | Should -Be 1; $r.Lines[0] | Should -Match $case.Re
            @($case.A.Calls).Count | Should -Be 1 -Because 'one attempt'
        }
    }
    It 'SI_Uplink_SizingLiveRead off: no ARM call, the record without the web values, said; the block still goes' {
        $global:SI_Uplink_SizingLiveRead = 'off'
        $a = New-AppsArm -Apps @((New-WebApp -MinReplicas 0))
        $r = Invoke-Tick -CfgRows @((New-StateRow (New-Record))) -Arm $a.Arm
        $a.Calls.Count | Should -Be 0
        $r.Sizing | Should -Not -BeNullOrEmpty; $r.Sizing.PSObject.Properties['webAppAlwaysOn'] | Should -BeNullOrEmpty
        $r.Lines[0] | Should -Match 'SI_Uplink_SizingLiveRead'
        (Resolve-SIHeartbeatSizingLiveRead -Value $null -EnvValue $null) | Should -BeTrue -Because 'on unless turned off'
        (Resolve-SIHeartbeatSizingLiveRead -Value $null -EnvValue 'false') | Should -BeFalse
        # review 3: an 'off' from ANY route wins (the setting, SI_UPLINK_SIZINGLIVEREAD)
        (Resolve-SIHeartbeatSizingLiveRead -Value 'on' -EnvValue 'off') | Should -BeFalse -Because 'a job variable''s off wins over the config''s on'
        (Resolve-SIHeartbeatSizingLiveRead -Value 'off' -EnvValue @('on', 'on')) | Should -BeFalse -Because 'the config''s off wins'
        (Resolve-SIHeartbeatSizingLiveRead -Value $null -EnvValue @('on', 'off')) | Should -BeFalse -Because 'the second job variable''s off wins'
        (Resolve-SIHeartbeatSizingLiveRead -Value $false -EnvValue @($null, '')) | Should -BeFalse
        (Resolve-SIHeartbeatSizingLiveRead -Value 'on' -EnvValue @('', 'yes')) | Should -BeTrue
    }
    It 'the production read is SHORT: one attempt, a 20-second limit, no Retry-After wait; the page Update read is reused' {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatFields.ps1'))
        $src | Should -Match 'Invoke-SIAzRestRequest -Method GET -Uri \$u -MaxAttempts 1 -TimeoutSec \(\[int\]\$script:SIHeartbeatFields\.SizingArmTimeoutSec\)'
        $script:SIHeartbeatFields.SizingArmTimeoutSec | Should -BeLessOrEqual 20
        $src | Should -Match 'Get-SIHeartbeatRunningImages -Arm \$armApps'
        $src | Should -Match 'Get-SIHeartbeatRevisions -Arm \$armApps'
        $src | Should -Match 'if \(\$hbArmCache\.ContainsKey\(\$next\)\)'
        # review 3: no short reader = no live read, said -- never the long default reader
        $src | Should -Match 'elseif \(\$armBound\) \{ \$Arm \} else \{ \$null \}'
        $src | Should -Match 'the short reader for the web app is not loaded'
        # Invoke-SIAzRestRequest with -MaxAttempts 1 never waits: a transient answer throws at once
        $az = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-AzRest.ps1'))
        $az | Should -Match 'if \(\$transient -and \$attempt -lt \$MaxAttempts\)'
    }
    It 'the setting read as the updater reads it: an empty setting (''"''"'', null) falls through to the config, then the job variable, then the tag' {
        $app = New-WebApp -MinReplicas 1 -Tag 'true'
        (Get-SIHeartbeatSizing -Rows @((New-SettingRow '""')) -WebApp $app -ConfigSetting 'false' -NowUtc $script:T0).webAppAlwaysOn | Should -BeFalse -Because 'an empty setting is not set: the config answers'
        (Get-SIHeartbeatSizing -Rows @((New-SettingRow '""')) -WebApp $app -ConfigSetting '' -EnvSetting 'false' -NowUtc $script:T0).webAppAlwaysOn | Should -BeFalse -Because 'then the updater''s job variable'
        (Get-SIHeartbeatSizing -Rows @((New-SettingRow 'null')) -WebApp $app -ConfigSetting '""' -EnvSetting '' -NowUtc $script:T0).webAppAlwaysOn | Should -BeTrue -Because 'then the tag'
        (Get-SIHeartbeatSizing -Rows @((New-SettingRow '"true"')) -WebApp (New-WebApp -Tag 'false') -ConfigSetting 'false' -NowUtc $script:T0).webAppAlwaysOn | Should -BeTrue -Because 'the database''s setting first'
        # the job reads the updater's variable
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatFields.ps1')) | Should -Match "WebAppAlwaysOnEnv\s+= 'SI_UPDATER_WEBAPP_ALWAYSON'"
        # DATA-SI3-B011: the UPDATE reads the setting from the database only (WebAppAlwaysOn, then SI_Updater_WebAppAlwaysOn) -- never a job variable
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Invoke-SIContainerUpdate.ps1'))
        $u | Should -Match ([regex]::Escape('$webOn = Get-SIUpdateSetting -Name ''WebAppAlwaysOn''; if (-not $webOn) { $webOn = Get-SIUpdateSetting -Name ''SI_Updater_WebAppAlwaysOn'' }'))
        $u | Should -Not -Match "-EnvName 'SI_UPDATER_WEBAPP_ALWAYSON'"
    }
    It 'the 20-item cut in the UPDATER''S REAL ORDER (25 jobs, 2 databases, then the web app and MCP): web, both databases and MCP kept; only jobs cut, counted in the line' {
        $items = @(1..25 | ForEach-Object { [ordered]@{ name = ('caj-si-job{0:D2}' -f $_); kind = 'job'; reservedCpu = 0.5; reservedMemGi = 1 } })
        $items += @([ordered]@{ name = 'sqldb-si-pro'; kind = 'sql'; sku = 'S3' }, [ordered]@{ name = 'sqldb-si-ledger'; kind = 'sql'; sku = 'S1' })
        $items += @([ordered]@{ name = 'ca-si-management'; kind = 'app'; reservedCpu = 1; reservedMemGi = 2; alwaysOn = $true; minReplicas = 1 }, [ordered]@{ name = 'ca-si-mcp'; kind = 'app'; reservedCpu = 0.5; reservedMemGi = 1; minReplicas = 0 })
        $rec = ConvertTo-Json -InputObject ([ordered]@{ countedUtc = (& $script:Iso $script:T0); items = $items }) -Depth 6 -Compress
        $a = New-AppsArm -Apps @((New-WebApp -MinReplicas 1), (New-WebApp -Name 'ca-si-mcp' -MinReplicas 0))
        $r = Invoke-Tick -CfgRows @((New-StateRow $rec)) -Arm $a.Arm
        @($r.Sizing.items).Count | Should -Be 20
        @($r.Sizing.items.name)[0..3] | Should -Be @('ca-si-management', 'sqldb-si-pro', 'sqldb-si-ledger', 'ca-si-mcp')
        @($r.Sizing.items | Where-Object { $_.kind -eq 'job' }).Count | Should -Be 16
        @($r.Sizing.items | Where-Object { $_.kind -eq 'job' })[0].name | Should -Be 'caj-si-job01' -Because 'the jobs keep the record''s order; the last ones are cut'
        $r.Lines.Count | Should -Be 1; $r.Lines[0] | Should -Match 'Sizing has room for 20 items within 11000 bytes -- 9 item\(s\) not in it'
        @(Test-InvSizing $r.Sizing).Count | Should -Be 0
    }
    It 'the production reader really makes ONE short call: Invoke-SIAzRestRequest -MaxAttempts 1 -TimeoutSec 20 (no Retry-After wait)' {
        # Pester's Mock replaces the real Invoke-SIAzRestRequest (the run's sign-in is never reached); every call is recorded
        $global:SzAzSeen = New-Object System.Collections.Generic.List[object]
        Mock Invoke-SIAzRestRequest {
            $global:SzAzSeen.Add([pscustomobject]@{ Method = $Method; Uri = $Uri; MaxAttempts = $MaxAttempts; TimeoutSec = $TimeoutSec })
            [pscustomobject]@{ StatusCode = 200; Content = '{"value":[{"name":"ca-si-management"}]}' }
        }
        $reader = New-SIHeartbeatSizingReader
        $reader | Should -Not -BeNullOrEmpty
        $page = & $reader '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/containerApps?api-version=2025-07-01'
        $page.value[0].name | Should -Be 'ca-si-management'
        Should -Invoke Invoke-SIAzRestRequest -Times 1 -Exactly -ParameterFilter { $MaxAttempts -eq 1 -and $TimeoutSec -eq 20 -and $Method -eq 'GET' }
        $global:SzAzSeen.Count | Should -Be 1
        $global:SzAzSeen[0].Uri | Should -Match '^https://management\.azure\.com/subscriptions/s/'
        # the transient path of the real one never waits with one attempt
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-AzRest.ps1')) | Should -Match 'if \(\$transient -and \$attempt -lt \$MaxAttempts\)'
    }
    It 'ONE containerApps list per tick: Update.revisions reads it, the Sizing block reuses that page' {
        $a = New-AppsArm -Apps @((New-WebApp -MinReplicas 0 -Tag 'false'))
        $global:SI_HeartbeatFieldProblemsSaid = $null
        $sw = @{}; foreach ($n in (Get-SIHeartbeatFieldsContract).Names) { $sw[$n] = ($n -in 'Update', 'Sizing') }
        $f = New-SIHeartbeatFields -Ring 0 -NowUtc $script:T0 -Switch $sw -CfgRows @((New-StateRow (New-Record))) -Arm $a.Arm -Installed '3.1.81' -ReadRevisionsInTest -Log { param($l) }
        $f['Update'].PSObject.Properties['revisions'] | Should -Not -BeNullOrEmpty -Because 'the revisions read ran (it reads the list first)'
        $f['Sizing'].items[0].minReplicas | Should -Be 0
        @($a.Calls | Where-Object { $_ -match '/providers/Microsoft\.App/containerApps\?' }).Count | Should -Be 1 -Because 'the Sizing block took the page Update read'
    }
    It 'the job loads the install''s names BEFORE the first send (Invoke-SIHeartbeat.ps1)' {
        $hb = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\heartbeat\Invoke-SIHeartbeat.ps1'))
        $load = $hb.IndexOf('$global:SI_InstallNames = Read-SIInstallNamesRecord')
        $send = $hb.IndexOf('$r = Send-SIHeartbeatTick')
        $load | Should -BeGreaterThan 0; $send | Should -BeGreaterThan 0
        $load | Should -BeLessThan $send
    }
}

Describe 'the wire as it is sent, and Invardia''s constants (#1548 review 1)' {
    BeforeAll {
        # SecurityInsight's own limits against the text of Invardia's heartbeatstate.ts (the file itself, or the dated copy)
        function script:Assert-InvSizingLimits([string]$src) {
            $c = $script:SIHeartbeatFields
            [int]([regex]::Match($src, 'SIZING_ITEMS_MAX\s*=\s*(\d+)').Groups[1].Value) | Should -Be $c.MaxSizingItems
            [int]([regex]::Match($src, 'SIZING_RAISES_MAX\s*=\s*(\d+)').Groups[1].Value) | Should -Be $c.MaxSizingRaises
            [int](([regex]::Match($src, 'SIZING_MAX_BYTES\s*=\s*([\d_]+)').Groups[1].Value) -replace '_', '') | Should -Be $c.SizingMaxBytes
            ([regex]::Match($src, 'SIZING_NAME\s*=\s*/(.+?)/;').Groups[1].Value) | Should -BeExactly $c.SizingNameRe
            (([regex]::Match($src, 'SIZING_SIZE\s*=\s*/(.+?)/;').Groups[1].Value) -replace '\\/', '/') | Should -BeExactly $c.SizingSizeRe
            $reasons = @([regex]::Matches([regex]::Match($src, 'SIZING_RAISE_REASONS\s*=\s*\[([^\]]*)\]').Groups[1].Value, "'([^']+)'") | ForEach-Object { $_.Groups[1].Value })
            $reasons | Should -Be @($c.SizingReasons)
            $kinds = @([regex]::Matches([regex]::Match($src, 'SIZING_KINDS\s*=\s*\[([^\]]*)\]').Groups[1].Value, "'([^']+)'") | ForEach-Object { $_.Groups[1].Value })
            $kinds | Should -Be @($c.SizingKinds)
        }
    }
    It 'SI''s caps, patterns and reasons equal the dated copy of Invardia''s limits (tests\fixtures); one that differs is found' {
        $copy = [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'tests', 'fixtures', 'invardia-sizing-limits-2026-12-25.ts.txt'))
        Assert-InvSizingLimits $copy
        { Assert-InvSizingLimits ($copy -replace 'SIZING_RAISES_MAX = 3', 'SIZING_RAISES_MAX = 4') } | Should -Throw
    }
    It 'a WHOLE record at the real send depth (ConvertTo-Json -Depth 6) carries a Sizing Invardia takes -- raises and all' {
        foreach ($s in @(
            (Get-SIHeartbeatSizing -Rows @((New-StateRow (New-Record -Jobs 3)), (New-SettingRow 'false')) -WebApp (New-WebApp -MinReplicas 0) -NowUtc $script:T0),
            (Get-SIHeartbeatSizing -Rows @((New-StateRow (New-Record))) -NowUtc $script:T0))) {
            $w = Test-InvSizingInRecord $s
            @($w.Errors).Count | Should -Be 0 -Because ($w.Errors -join ', ')
            $w.Json | Should -Be (ConvertTo-Json -InputObject $s -Depth 20 -Compress) -Because 'nothing is cut at the send depth'
            $w.Json | Should -Match '"autoRaises":\[\{"atUtc"'
        }
    }
    # Tag Live: it needs the Invardia repo on the host, which a test runner never has -- every gate leaves it out and names it as
    # not run (Invoke-FastGate Get-SIFastGateExcludeTags), never a skip (a skip is not a pass). It runs where the repo is.
    It 'SI''s caps, patterns and reasons still equal Invardia''s heartbeatstate.ts (skipped, said, where the Invardia repo is not here)' -Tag 'Live' {
        $ts = @($env:INVARDIA_REPO, 'C:\claude-sessions\Invardia', (Join-Path $script:SIRoot '..\..\..\Invardia')) | Where-Object { $_ } | ForEach-Object { [IO.Path]::Combine([string]$_, 'packages', 'core', 'src', 'heartbeatstate.ts') } | Where-Object { [IO.File]::Exists($_) } | Select-Object -First 1
        if (-not $ts) { Set-ItResult -Skipped -Because 'the Invardia repo (packages/core/src/heartbeatstate.ts) is not on this machine'; return }
        Assert-InvSizingLimits ([IO.File]::ReadAllText($ts))
    }
}

AfterAll {
    $global:SI_AzSubscriptionId = $script:SavedScope.Sub; $global:SI_Bootstrap_ResourceGroupName = $script:SavedScope.Rg
    $env:SI_FLOW_SUBSCRIPTIONID = $script:SavedScope.ESub; $env:SI_FLOW_RESOURCEGROUP = $script:SavedScope.ERg
    $global:SI_InstallNames = $script:SavedScope.Names; $global:SI_Uplink_SizingLiveRead = $script:SavedScope.Live
    $global:WebAppAlwaysOn = $script:SavedScope.Cfg; $env:SI_UPDATER_WEBAPP_ALWAYSON = $script:SavedScope.Env
    $global:SI_HeartbeatFieldProblemsSaid = $null
}
