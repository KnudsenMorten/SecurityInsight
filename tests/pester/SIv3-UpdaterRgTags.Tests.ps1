#Requires -Version 5.1
<#
    #1296 -- THE INSTALL'S RESOURCE GROUP CARRIES ITS TAGS AT EXISTING INSTALLS TOO (Invardia NAM-01 rg-tags-missing, ruling
    2026-12-09, task ab638ef4): the UPDATER sets every MISSING tag with the guided installer's value when that value is PROVEN,
    merged and READ BACK; a tag with a value is never changed; ring / edition / hosting from the resource group's own name
    (rg-si-<ring>-<edition>-<hosting>), else the edition the updater knows, else missing (never guessed); the owner ONLY from
    the owner tag of the install's OWN resources (exactly one distinct value). Owner missing: the record cfg.InstallState
    'RgOwnerTag' -> the heartbeat's Warnings carry si-upd-0807 (once); the update's own run result is never changed.
    On a fake ARM and a fake Pro database. OFFLINE.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:Lib = Join-Path $script:SIRoot 'setup\_shared\SI-RgTags.ps1'
    . $script:Lib
    . (Join-Path $script:SIRoot 'setup\_shared\SI-SetupNaming.ps1')
    $script:Sub = '00000000-0000-0000-0000-0000000000aa'
    $script:Tid = '11111111-2222-3333-4444-555555555555'
    $script:Si = @{ product = 'si'; purpose = 'SecurityInsight' }
    # a fake ARM: the resource group's tags (PATCH merges unless -NoMerge), its resources, the tenant list; every call recorded
    function script:New-FakeArm([string]$Rg = 'rg-si-prod-pro-ca', [hashtable]$Tags = @{}, [object[]]$Resources = @(), [switch]$NoMerge, [switch]$PatchThrows, [switch]$ResourcesThrow, [string]$Domain = 'contoso.onmicrosoft.com') {
        $f = [pscustomobject]@{ Rg = $Rg; Tags = $Tags; Calls = (New-Object System.Collections.Generic.List[string]); Bodies = (New-Object System.Collections.Generic.List[object]) }
        $res = $Resources; $tid = $script:Tid; $rgp = "/subscriptions/$($script:Sub)/resourceGroups/$Rg"
        $f | Add-Member -NotePropertyName Arm -NotePropertyValue ({
            param([string]$Method, [string]$Path, $Body)
            $f.Calls.Add("$Method $Path")
            if ($Method -eq 'PATCH') {
                if ($PatchThrows) { throw 'Azure Resource Manager PATCH failed. HTTP Status: 403 (Forbidden) AuthorizationFailed' }
                $f.Bodies.Add($Body)
                if (-not $NoMerge) { foreach ($k in @($Body.properties.tags.Keys)) { $f.Tags[$k] = $Body.properties.tags[$k] } }
                return [pscustomobject]@{ properties = [pscustomobject]@{ tags = [pscustomobject]$f.Tags } }
            }
            if ($Path.StartsWith('/tenants?')) { return [pscustomobject]@{ value = @([pscustomobject]@{ tenantId = $tid; defaultDomain = $Domain }) } }
            if ($Path.StartsWith("$rgp/resources?")) { if ($ResourcesThrow) { throw 'HTTP 403' }; return [pscustomobject]@{ value = $res } }
            if ($Path.StartsWith("$rgp`?")) { return [pscustomobject]@{ name = $f.Rg; tags = $(if ($f.Tags.Count) { [pscustomobject]$f.Tags } else { $null }) } }
            $null
        }.GetNewClosure())
        $f
    }
    function script:Res([string]$Name, [hashtable]$Tags) { [pscustomobject]@{ name = $Name; tags = $(if ($Tags) { [pscustomobject]$Tags } else { $null }) } }
    function script:Own([string]$Owner) { $h = @{} + $script:Si; if ($Owner) { $h['owner'] = $Owner }; $h }
    function script:Converge($fake, [string]$Edition = '') { Invoke-SIRgTagConverge -Arm $fake.Arm -SubscriptionId $script:Sub -ResourceGroup $fake.Rg -TenantId $script:Tid -Edition $Edition }
}

Describe '#1296: the updater sets the MISSING resource-group tags with PROVEN values, merged and read back' -Tag 'none' {
    It 'a resource group named by the installer''s pattern: every missing tag gets the installer''s value (owner from the ONE owner on the install''s own resources)' {
        $f = New-FakeArm -Resources @((Res 'kv-si' (Own 'secops@contoso.example')), (Res 'ca-si-management' (Own 'SECOPS@contoso.example ')), (Res 'st' $null))
        $r = Converge $f
        $r.Ok | Should -BeTrue
        $r.OwnerMissing | Should -BeFalse
        @($f.Calls | Where-Object { $_ -like 'PATCH *' }).Count | Should -Be 1
        $f.Bodies[0].operation | Should -Be 'Merge'
        $t = $f.Bodies[0].properties.tags
        @($t.Keys) | Should -Be @('product', 'ring', 'edition', 'hosting', 'tenant', 'owner', 'purpose')
        # the SAME values the guided installer sets for a new install (Get-SIResourceGroupTags)
        $inst = Get-SIResourceGroupTags -Ring 'prod' -Edition 'pro' -Hosting 'ca' -Tenant 'contoso.onmicrosoft.com' -Owner 'secops@contoso.example'
        foreach ($k in $inst.Keys) { $t[$k] | Should -BeExactly $inst[$k] -Because $k }
        ($r.Lines -join "`n") | Should -Match 'set on rg-si-prod-pro-ca and read back: product=si, ring=r?prod'
        # the name's other values: rg-si-r1-community-vm-test
        $g = New-FakeArm -Rg 'rg-si-r1-community-vm-test' -Resources @((Res 'kv' (Own 'o@contoso.example')))
        $null = Converge $g
        $g.Bodies[0].properties.tags.ring | Should -Be 'r1'; $g.Bodies[0].properties.tags.edition | Should -Be 'community'; $g.Bodies[0].properties.tags.hosting | Should -Be 'vm'
    }
    It 'NEVER a guessed value (review A3 / B S7): a name that does not record the ring leaves it missing; the edition only when the caller knows it' {
        $f = New-FakeArm -Rg 'rg-si' -Resources @((Res 'kv' (Own 'o@contoso.example')))
        $r = Converge $f
        $f.Bodies[0].properties.tags.Contains('ring') | Should -BeFalse
        $f.Bodies[0].properties.tags.Contains('edition') | Should -BeFalse
        @($r.Missing) | Should -Be @('ring', 'edition')
        ($r.Why -join '; ') | Should -Match 'ring \(the resource group''s name does not record it'
        $g = New-FakeArm -Rg 'rg-si'
        $null = Converge $g 'pro'
        $g.Bodies[0].properties.tags.edition | Should -Be 'pro'
        $g.Bodies[0].properties.tags.Contains('ring') | Should -BeFalse
        # a name that records the edition wins over what the caller says
        $h = New-FakeArm -Rg 'rg-si-prod-community-ca'
        $null = Converge $h 'pro'
        $h.Bodies[0].properties.tags.edition | Should -Be 'community'
    }
    It 'a tag that has a value is NEVER changed -- only the missing / empty ones are sent' {
        $f = New-FakeArm -Tags @{ product = 'si'; ring = 'r1'; edition = 'pro'; hosting = 'ca'; tenant = 'custom.example'; Owner = 'it-team'; purpose = '' } -Resources @((Res 'kv' (Own 'someone-else@contoso.example')))
        $r = Converge $f
        @($f.Bodies[0].properties.tags.Keys) | Should -Be @('purpose') -Because 'owner (any case of the name), ring, edition and tenant carry values'
        $f.Tags.ring | Should -Be 'r1'; $f.Tags.edition | Should -Be 'pro'; $f.Tags.Owner | Should -Be 'it-team'
        $r.OwnerMissing | Should -BeFalse
        $f2 = New-FakeArm -Tags @{ product = 'si'; ring = 'prod'; edition = 'pro'; hosting = 'ca'; tenant = 't'; owner = 'o'; purpose = 'SecurityInsight' }
        $r2 = Converge $f2
        @($f2.Calls | Where-Object { $_ -like 'PATCH *' }).Count | Should -Be 0
        @($r2.Set).Count | Should -Be 0
        $r2.Ok | Should -BeTrue
    }
    It 'the owner is NEVER guessed: only the install''s OWN resources count (review A7); none, or several different owners = left missing' {
        # a customer's other resource in the group (no SI tag) is never the owner source
        $cust = Converge (New-FakeArm -Resources @((Res 'vm-customer' @{ owner = 'someone@customer.example' }), (Res 'kv-si' (Own ''))))
        $cust.OwnerMissing | Should -BeTrue
        ($cust.Why -join '; ') | Should -Match 'owner \(no owner is recorded on the install''s own resources -- a person is never guessed\)'
        Test-SIRgTagOwnResource -Tags @{ product = 'SecurityInsight' } | Should -BeTrue
        Test-SIRgTagOwnResource -Tags @{ purpose = 'securityinsight' } | Should -BeTrue
        Test-SIRgTagOwnResource -Tags @{ owner = 'x' } | Should -BeFalse
        $two = New-FakeArm -Resources @((Res 'kv' (Own 'a@contoso.example')), (Res 'st' (Own 'b@contoso.example')))
        $r2 = Converge $two
        $r2.OwnerMissing | Should -BeTrue
        $two.Bodies[0].properties.tags.Contains('owner') | Should -BeFalse
        ($r2.Why -join '; ') | Should -Match 'different owners \(a@contoso\.example, b@contoso\.example\) -- none is chosen'
        $u = New-FakeArm -ResourcesThrow
        $ru = Converge $u
        $ru.OwnerMissing | Should -BeTrue
        ($ru.Lines -join "`n") | Should -Match 'the install''s resources could not be read'
        @($u.Calls | Where-Object { $_ -match '(?i)eventtypes|activitylog|Microsoft\.Insights' }).Count | Should -Be 0
        [IO.File]::ReadAllText($script:Lib) | Should -Not -Match '(?i)microsoft\.insights/eventtypes'
    }
    It 'READ BACK: a tag that does not read back is said (not Ok), a refused PATCH is said -- never thrown; the tenant falls back to its id' {
        $f = New-FakeArm -NoMerge -Resources @((Res 'kv' (Own 'secops@contoso.example')))
        $r = Converge $f
        $r.Ok | Should -BeFalse
        ($r.Lines -join "`n") | Should -Match 'NOT read back: product, ring, edition, hosting, tenant, owner, purpose'
        { $script:Rt = Converge (New-FakeArm -PatchThrows) } | Should -Not -Throw
        $script:Rt.Ok | Should -BeFalse
        ($script:Rt.Lines -join "`n") | Should -Match 'not checked \(Azure Resource Manager PATCH failed'
        $g = New-FakeArm -Domain '' -Resources @((Res 'kv' (Own 'o@contoso.example')))
        $null = Converge $g
        $g.Bodies[0].properties.tags.tenant | Should -Be $script:Tid
    }
}

Describe '#1296: the UPDATER STEP -- the record for the heartbeat''s Warnings, the run result never changed' {
    BeforeAll {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
        $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-SIUpdaterRgTagStep' }, $true)
        . ([scriptblock]::Create($fn.Extent.Text))
        . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterTelemetry.ps1')
        $script:UpdLog = New-Object System.Collections.Generic.List[string]
        function script:Write-UpdLog([string]$m) { $script:UpdLog.Add($m) }
        # a fake Pro database: cfg.InstallState 'RgOwnerTag'
        function script:New-FakeStore([string]$Value = '') {
            $s = [pscustomobject]@{ Value = $Value; Writes = (New-Object System.Collections.Generic.List[object]) }
            $s | Add-Member -NotePropertyName Invoke -NotePropertyValue ({ param($q, $p, $m) if ($m -eq 'reader') { return , @([pscustomobject]@{ Value = $s.Value }) }; $s.Writes.Add($p); $s.Value = [string]$p.Value; 1 }.GetNewClosure())
            $s
        }
        $script:Step = { param($fake, $store, [hashtable]$Env = @{}, $Licensed = $null, [datetime]$Now = [datetime]'2026-12-10T22:00:00Z')
            $a = @{ Env = $Env; SubscriptionId = $script:Sub; ResourceGroup = $fake.Rg; TenantId = $script:Tid; Arm = $fake.Arm; List = { param($p) @() }; Lib = $script:Lib; NowUtc = $Now }
            if ($store) { $a.Store = $store }; if ($Licensed) { $a.Licensed = $Licensed }
            Invoke-SIUpdaterRgTagStep @a }
    }
    BeforeEach { $script:UpdLog.Clear(); $global:SI_UpdaterFailures = $null }
    AfterAll { $global:SI_UpdaterFailures = $null }
    It 'no owner: a WARNING line on every update; the record RgOwnerTag state missing (since kept); the run result stays success (no failure, no partial report)' {
        $store = New-FakeStore
        $null = & $script:Step (New-FakeArm) $store
        ($script:UpdLog -join "`n") | Should -Match '(?m)^WARNING: resource group tags: left missing on rg-si-prod-pro-ca: owner \(.*\) -- the status report says it \(si-upd-0807\)'
        $store.Writes.Count | Should -Be 1
        $rec = $store.Value | ConvertFrom-Json
        $rec.state | Should -Be 'missing'
        $store.Value | Should -Match '"sinceUtc":"2026-12-10T22:00:00Z"'; $store.Value | Should -Match '"checkedUtc":"2026-12-10T22:00:00Z"'
        @($rec.missing) | Should -Be @('owner')
        @(Get-SIUpdaterFailures).Count | Should -Be 0 -Because 'never a failure (Invardia: a partial result is not-normal and breaks the clean-run count)'
        Get-Command -Name Add-SIUpdaterNote -ErrorAction SilentlyContinue | Should -BeNullOrEmpty -Because 'no partial-report path is left'
        # (fix requests 922d624b / 2f73f655, Invardia 2026-12-18: a WARNING record goes out as a warning -- -Partial on that path
        # only; the owner tag is never a record at all)
        $tl = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterTelemetry.ps1'))
        $tl | Should -Not -Match 'si-upd-0807'
        $tl | Should -Match ([regex]::Escape('if ($rep.Outcome -ne ''failed'' -and -not $ca) { $codeArgs.Partial = $true }'))
        # the next nightly update: since kept, checked moves
        $script:UpdLog.Clear()
        $null = & $script:Step (New-FakeArm) $store -Now ([datetime]'2026-12-11T22:00:00Z')
        ($script:UpdLog -join "`n") | Should -Match 'WARNING: resource group tags: left missing'
        $rec2 = $store.Value | ConvertFrom-Json
        $store.Value | Should -Match '"sinceUtc":"2026-12-10T22:00:00Z"' -Because 'since kept, in the same ISO form'
        $store.Value | Should -Match '"checkedUtc":"2026-12-11T22:00:00Z"'
        # the owner set by hand: the record says ok
        $null = & $script:Step (New-FakeArm -Tags @{ owner = 'it-team' }) $store
        ($store.Value | ConvertFrom-Json).state | Should -Be 'ok'
    }
    It 'no Pro database (S6): nothing is recorded or sent -- the run log says it' {
        $null = & $script:Step (New-FakeArm) $null
        ($script:UpdLog -join "`n") | Should -Match 'the install''s database is not open, so nothing is sent; only this line says it'
        @(Get-SIUpdaterFailures).Count | Should -Be 0
    }
    It 'other tags left missing are said ONCE (when the set changes), never on every update' {
        $store = New-FakeStore
        $null = & $script:Step (New-FakeArm -Rg 'rg-si' -Resources @()) $store
        @($script:UpdLog | Where-Object { $_ -match '^resource group tags: left missing on rg-si: ring' }).Count | Should -Be 1
        $script:UpdLog.Clear()
        $null = & $script:Step (New-FakeArm -Rg 'rg-si') $store
        @($script:UpdLog | Where-Object { $_ -match '^resource group tags: left missing on rg-si: ring' }).Count | Should -Be 0 -Because 'said once'
    }
    It 'the edition the updater knows: the RECORDED edition (DATA-SI3-030); no record: Pro only with the Pro database AND an installed licence' {
        if (-not (Get-Command -Name Get-SIRecordedEdition -ErrorAction SilentlyContinue)) { function script:Get-SIRecordedEdition { param($Store) [pscustomobject]@{ Edition = ''; Source = 'none' } } }
        $script:RecEd = 'community'
        Mock Get-SIRecordedEdition { [pscustomobject]@{ Edition = $script:RecEd; Source = 'sql' } }
        $f = New-FakeArm -Rg 'rg-si'
        $null = & $script:Step $f (New-FakeStore) -Licensed { $true }
        $f.Bodies[0].properties.tags.edition | Should -Be 'community' -Because 'the record wins over a licence (the label follows the record)'
        # the job's SI_UPDATER_SOURCE is never read for the edition
        $script:RecEd = ''
        $e = New-FakeArm -Rg 'rg-si'
        $null = & $script:Step $e (New-FakeStore) -Env @{ SI_UPDATER_SOURCE = 'community' } -Licensed { $false }
        $e.Bodies[0].properties.tags.Contains('edition') | Should -BeFalse -Because 'the job environment never names the edition'
        $g = New-FakeArm -Rg 'rg-si'
        $null = & $script:Step $g (New-FakeStore) -Env @{ SI_UPDATER_SOURCE = '' } -Licensed { $true }
        $g.Bodies[0].properties.tags.edition | Should -Be 'pro'
        $h = New-FakeArm -Rg 'rg-si'
        $null = & $script:Step $h (New-FakeStore) -Env @{ SI_UPDATER_SOURCE = '' } -Licensed { $false }
        $h.Bodies[0].properties.tags.Contains('edition') | Should -BeFalse
        # 3.1.122: a licence that could not be READ is not "no licence" but not known: no label, and the log says so
        $script:UpdLog.Clear(); $u = New-FakeArm -Rg 'rg-si'
        $null = & $script:Step $u (New-FakeStore) -Licensed { throw 'HTTP 503' }
        $u.Bodies[0].properties.tags.Contains('edition') | Should -BeFalse
        @($script:UpdLog | Where-Object { $_ -like 'WARNING: resource group tags: whether a licence is installed could not be read (HTTP 503) -- not known*' }).Count | Should -Be 1
        $k = New-FakeArm -Rg 'rg-si'
        $null = & $script:Step $k $null -Env @{ SI_UPDATER_SOURCE = '' } -Licensed { $true }
        $k.Bodies[0].properties.tags.Contains('edition') | Should -BeFalse -Because 'no Pro database: Pro is not proven'
        { $null = Invoke-SIUpdaterRgTagStep -SubscriptionId $script:Sub -ResourceGroup 'rg' -Arm { throw 'down' } -List { throw 'down' } -Lib $script:Lib } | Should -Not -Throw
        Invoke-SIUpdaterRgTagStep -SubscriptionId $script:Sub -ResourceGroup 'rg' -Lib (Join-Path $TestDrive 'missing.ps1') | Should -BeNullOrEmpty
    }
    It 'WIRING: every update run (not apply-settings) runs the step, after the SQL auditing step' {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        $iApply = $src.IndexOf("Write-UpdLog 'apply-settings run: the settings handed over in the web app were applied -- nothing else runs'")
        $iSql = $src.IndexOf('$null = Invoke-SIUpdaterSqlAuditStep -Env $Env -SubscriptionId $sub -ResourceGroup $rg')
        $iStep = $src.IndexOf('$null = Invoke-SIUpdaterRgTagStep -Env $Env -SubscriptionId $sub -ResourceGroup $rg -TenantId $tenant -Store $proStore')
        $iStep | Should -BeGreaterThan $iApply
        $iStep | Should -BeGreaterThan $iSql
    }
}

Describe '#1296: the heartbeat''s Warnings carry si-upd-0807 ONCE while the owner is missing' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
        $script:HbNow = [datetime]::SpecifyKind([datetime]'2026-12-11T06:00:00', 'Utc')
        $script:RecRow = { param([string]$State, [datetime]$Checked) @(@{ K = 'state'; Name = 'RgOwnerTag'; T1 = $Checked; Txt = (Get-SIRgTagStateJson -OwnerMissing ($State -eq 'missing') -Missing @(if ($State -eq 'missing') { 'owner' }) -NowUtc $Checked) }) }
    }
    It 'state missing, checked by the nightly update: ONE Warnings item si-upd-0807 with its since; ok or a record older than 3 days: none' {
        $rows = & $script:RecRow 'missing' $script:HbNow.AddHours(-8)
        $w = @(Get-SIHeartbeatWarnings -Rows (@($rows) + @($rows)) -NowUtc $script:HbNow -Catalogue @('si-upd-0807'))
        @($w | ForEach-Object code) | Should -Be @('si-upd-0807') -Because 'once'
        $w[0].sinceUtc | Should -Be '2026-12-10T22:00:00Z'
        @(Get-SIHeartbeatWarnings -Rows (& $script:RecRow 'ok' $script:HbNow.AddHours(-8)) -NowUtc $script:HbNow -Catalogue @('si-upd-0807')).Count | Should -Be 0
        @(Get-SIHeartbeatWarnings -Rows (& $script:RecRow 'missing' $script:HbNow.AddDays(-4)) -NowUtc $script:HbNow -Catalogue @('si-upd-0807')).Count | Should -Be 0 -Because 'an update that stopped running keeps no old record alive'
        (Get-SIHeartbeatFieldsContract).WarningCodes.RgOwnerTagMissing | Should -Be 'si-upd-0807'
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatFields.ps1')) | Should -Match "N'SecretHandover', N'RgOwnerTag'," -Because 'the heartbeat''s settings read carries the record'
    }
    It 'si-upd-0807 is in the error catalogue (warning, Action none, nobody acts, no ticket), identical in both copies' {
        $a = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'data-model\errors.locked.json'))
        $b = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'pro-management\src\SI.Management.Core\ProData\DataModel\errors.locked.json'))
        $b | Should -BeExactly $a
        $e = @($a | ConvertFrom-Json | ForEach-Object { $_ } | Where-Object { $_.code -eq 'si-upd-0807' })
        $e.Count | Should -Be 1
        $e[0].action | Should -Be 'none'; $e[0].opensTicket | Should -BeFalse; $e[0].whoActs | Should -Be 'nobody'; $e[0].priority | Should -Be 'P4'
        $a | Should -Not -Match '\},  \{' -Because 'each entry on its own line, as its siblings'
    }
}
