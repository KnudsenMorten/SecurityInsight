#Requires -Version 5.1
<#
    3.1.122: A WHOLE UPDATE OF AN INSTALL WHOSE CONTAINER REGISTRY IS IN ANOTHER RESOURCE GROUP -- the updater's own functions
    (Invoke-SIUpdaterRoll, then Invoke-SIUpdaterInvardiaPostRoll) around the release's real setup\Invoke-SIContainerUpdate.ps1, against a
    fake Azure that builds what it is asked to build: the engine jobs, the web app, the MCP server and the updater's own job all end on
    the release. Before: the engine was rolled and the web app and the updater could not find the registry -- half updated for good.
    And: a registry that is gone before the update starts = nothing is changed; one that goes away after the engine roll = the next run
    finishes what is left. Offline: no Azure, no network, no database.
#>
BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'container/updater/Start-SIUpdater.ps1') -DefineOnly
    . (Join-Path $script:SIRoot 'container/updater/_shared/SI-UpdaterInvardia.ps1')
    . (Join-Path $script:SIRoot 'setup/_shared/SI-ContainerUpdate.ps1')
    $script:Sub = '00000000-0000-0000-0000-000000000001'; $script:Addr = 'regexample.azurecr.io'
    $script:RegId = "/subscriptions/$($script:Sub)/resourceGroups/rg-reg/providers/Microsoft.ContainerRegistry/registries/acrelse"
    $script:Version = ([IO.File]::ReadAllText((Join-Path $script:SIRoot 'VERSION'))).Trim(); $script:Commit = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678'

    function global:Invoke-ReFake([string]$Method, [string]$Uri, $Body) {
        $z = $global:ReAz; $z.Calls.Add(('{0} {1}' -f $Method, $Uri)); $rx = '/resourceGroups/rg-x/providers/Microsoft\.App'
        $j = { param($o) [pscustomobject]@{ Status = 200; Content = (ConvertTo-Json -InputObject $o -Depth 12 -Compress) } }
        $none = [pscustomobject]@{ Status = 404; Content = '{"error":{"code":"NotFound","message":"not in this fake"}}' }
        $reg = @{ id = $z.RegId; name = 'acrelse'; properties = @{ loginServer = 'regexample.azurecr.io'; publicNetworkAccess = 'Enabled' } }
        $res = { param($Kind, $n)
            $rid = '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-x/providers/Microsoft.App/{0}/{1}' -f $Kind, $n
            $p = @{ provisioningState = 'Succeeded'; template = @{ containers = @(@{ name = 'c'; image = $z.Images[$n]; env = @(@{ name = 'X'; value = '1' }); resources = @{ cpu = 4; memory = '8Gi' } }) }; configuration = @{ ingress = @{ fqdn = 'web.example' } } }
            if ($Kind -eq 'containerApps') { $p.latestRevisionName = "$n--r"; $p.latestReadyRevisionName = "$n--r" }
            @{ id = $rid; name = $n; tags = $z.Tags[$n]; properties = $p } }
        if ($Method -eq 'GET' -and $Uri -match '/subscriptions/[^/]+/providers/Microsoft\.ContainerRegistry/registries\?') { return (& $j @{ value = @(if ($z.There) { $reg }) }) }
        if ($Uri -match '/providers/Microsoft\.ContainerRegistry/') {
            if (-not $z.There -or $Uri -notmatch '/resourceGroups/rg-reg/providers/Microsoft\.ContainerRegistry/registries/acrelse') { return $none }
            if ($Method -eq 'GET' -and $Uri -match '/registries/acrelse\?') { return (& $j $reg) }
            if ($Uri -match '/listBuildSourceUploadUrl\?') { return (& $j @{ uploadUrl = 'https://fake-upload.example/ctx?sig=x'; relativePath = 'src/ctx.tar.gz' }) }
            if ($Uri -match '/scheduleRun\?') { $img = [string](([string]$Body | ConvertFrom-Json).imageNames[0]); $z.Built.Add($img); return (& $j @{ runId = ('run{0}' -f $z.Built.Count) }) }
            if ($Method -eq 'GET' -and $Uri -match '/runs/run\d+\?') { return (& $j @{ properties = @{ status = 'Succeeded' } }) }
            return $none
        }
        if ($Uri -eq 'https://regexample.azurecr.io/oauth2/exchange') { return (& $j @{ refresh_token = 'r' }) }
        if ($Uri -eq 'https://regexample.azurecr.io/oauth2/token') { return (& $j @{ access_token = 'a' }) }
        if ($Method -eq 'HEAD' -and $Uri -match '^https://regexample\.azurecr\.io/v2/([^/]+)/manifests/(.+)$') { return [pscustomobject]@{ Status = $(if ($z.There -and $z.Built.Contains(('{0}:{1}' -f $Matches[1], $Matches[2]))) { 200 } else { 404 }); Content = '' } }
        if ($Method -eq 'PUT' -and $Uri -like 'https://fake-upload.example/*') { return [pscustomobject]@{ Status = 201; Content = '' } }
        if ($Method -eq 'PATCH' -and $Uri -match '/Microsoft\.App/(?:jobs|containerApps)/([^/?]+)/providers/Microsoft\.Resources/tags/default') {
            $n = $Matches[1]; foreach ($t in ([string]$Body | ConvertFrom-Json).properties.tags.PSObject.Properties) { $z.Tags[$n][$t.Name] = [string]$t.Value }
            return (& $j @{})
        }
        if ($Method -eq 'GET' -and $Uri -match ($rx + '/jobs\?')) { return (& $j @{ value = @($z.Images.Keys | Where-Object { $_ -like 'caj-*' } | Sort-Object | ForEach-Object { & $res 'jobs' $_ }) }) }
        if ($Method -eq 'GET' -and $Uri -match ($rx + '/containerApps\?')) { return (& $j @{ value = @($z.Images.Keys | Where-Object { $_ -like 'ca-*' } | Sort-Object | ForEach-Object { & $res 'containerApps' $_ }) }) }
        if ($Method -eq 'GET' -and $Uri -match ($rx + '/containerApps/([^/?]+)/revisions/')) { return (& $j @{ properties = @{ provisioningState = 'Provisioned'; healthState = 'Healthy'; runningState = 'Running'; template = @{ containers = @(@{ image = $z.Images[$Matches[1]] }) } } }) }
        if ($Uri -match ($rx + '/(jobs|containerApps)/([^/?]+)\?')) {
            $k = $Matches[1]; $n = $Matches[2]; if (-not $z.Images.ContainsKey($n)) { return $none }
            if ($Method -eq 'GET') { return (& $j (& $res $k $n)) }
            if ($Method -eq 'PATCH') {
                $b = [string]$Body | ConvertFrom-Json
                $z.Images[$n] = [string]$b.properties.template.containers[0].image; $z.Rolled.Add($n)
                if ($b.PSObject.Properties['tags'] -and $b.tags) { foreach ($t in $b.tags.PSObject.Properties) { $z.Tags[$n][$t.Name] = [string]$t.Value } }
                if ($z.GoneAfterEngine -and $n -eq 'caj-si-endpoint') { $z.There = $false }
                return (& $j @{})
            }
        }
        $none
    }
    # (in this file's own scope: the updater's files above brought the real REST client)
    function Invoke-SIAzRestRequest {
        param([string]$Method = 'GET', [string]$Uri, [string]$Audience = 'Arm', $Body, [string]$ContentType, [hashtable]$Headers, [switch]$AllowNotFound,
              [int[]]$AllowStatus = @(), [switch]$AsBytes, [int]$TimeoutSec, [int]$MaxAttempts, [string]$What, [hashtable]$Auth)
        $r = Invoke-ReFake $Method $Uri $Body
        [pscustomobject]@{ StatusCode = $r.Status; Content = $r.Content; Bytes = $null; Headers = @{}; RetryAfter = '' }
    }
    function Invoke-SIAzRestHttp {
        param([string]$Method, [string]$Uri, [hashtable]$Headers, $Body, [string]$ContentType, [int]$TimeoutSec = 300, [switch]$AsBytes)
        $r = Invoke-ReFake $Method $Uri $Body
        [pscustomobject]@{ StatusCode = $r.Status; Content = $r.Content; Bytes = $null; Headers = @{}; RetryAfter = '' }
    }
    function Get-SIAzRestState { if (-not ($global:FakeRestState -is [hashtable])) { $global:FakeRestState = @{ Connection = @{ Mode = 'Fake' }; SubscriptionId = $null; TenantId = $null; Cache = @{} } }; $global:FakeRestState }
    function Get-SIAzureToken { param($Audience, $Resource, $Auth, [switch]$ForceRefresh) 'fake-token' }
    Mock Invoke-WebRequest { throw 'no network in tests' }; Mock Invoke-RestMethod { throw 'no network in tests' }
    # what comes after the web app's images is not this test's
    Mock Wait-SIUpdaterWebHealthy { [pscustomobject]@{ Ok = $true; Why = '' } }
    Mock Invoke-SIUpdaterSigninFrontAdopt { [pscustomobject]@{ Code = 0; Text = ''; Action = '' } }
    Mock Test-SIUpdaterSigninConsent { [pscustomobject]@{ Text = ''; Missing = $false } }
    Mock Set-SIUpdaterSignInOpen { [pscustomobject]@{ Text = ''; Missing = $false } }

    function script:New-ReInstall {
        $old = "$($script:Addr)/{0}:old"
        $global:ReAz = @{ RegId = $script:RegId; There = $true; GoneAfterEngine = $false; Calls = (New-Object System.Collections.Generic.List[string]); Built = (New-Object System.Collections.Generic.List[string]); Rolled = (New-Object System.Collections.Generic.List[string])
                          Images = @{ 'caj-si-endpoint' = ($old -f 'si-orchestrator'); 'caj-si-identity' = ($old -f 'si-orchestrator'); 'caj-si-updater' = ($old -f 'si-updater'); 'ca-si-management' = ($old -f 'si-management'); 'ca-si-mcp' = ($old -f 'si-management-mcp') }
                          Tags = @{ 'caj-si-endpoint' = @{}; 'caj-si-identity' = @{}; 'caj-si-updater' = @{}; 'ca-si-management' = @{}; 'ca-si-mcp' = @{} } }
        $global:ReAz.Record = '{"acr":"acrelse"}'   # (global: the release's update script reads it from its own script scope)
    }
    # the start of an updater run: the registry is proven (as Invoke-SIUpdater does it), every run a process of its own
    function script:Start-ReRun {
        $global:SI_UpdaterResourceGroup = 'rg-x'; $global:SI_InstallRegistry = $null; $script:SIAcrRegistryCache = @{}; $global:SIUpdaterQueued = @{}
        $global:SI_UpdaterFailures = New-Object System.Collections.Generic.List[object]; $global:SI_UpdateFailures = $null
        $k = @{}; if ((Get-Command -Name Get-SIUpdaterRegistryProblem).Parameters.ContainsKey('Keep')) { $k.Keep = $true }
        Get-SIUpdaterRegistryProblem -AcrName 'acrelse' -SubscriptionId $script:Sub -ResourceGroup 'rg-x' @k
    }
    # -PostOnly: what the next run does when the engine is on the release already (SIv3-UpdaterPostRollRun proves that decision)
    function script:Invoke-ReUpdate([switch]$PostOnly) {
        $global:SI_UpdateTestSettings = @{ '(installstore)' = [pscustomobject]@{ Name = 'fake'; Invoke = { param([string]$sql, $p, [string]$mode) if ($sql -match "N'InstallNames'") { return , @([pscustomobject]@{ Value = $global:ReAz.Record }) }; , @() } } }
        $env0 = [pscustomobject]@{ LoginServer = $script:Addr; UpdaterId = "/subscriptions/$($script:Sub)/resourceGroups/rg-x/providers/Microsoft.App/jobs/caj-si-updater"; UpdaterImage = $global:ReAz.Images['caj-si-updater'] }
        $a = @{ SIRoot = $script:SIRoot; Version = $script:Version; Commit = $script:Commit; ResourceGroup = 'rg-x'; AcrName = 'acrelse'; SubscriptionId = $script:Sub }
        $global:SI_UpdaterSelfMove = New-SIUpdaterSelfMovePlan @a -Environment $env0
        $all = @(if ($PostOnly) { [pscustomobject]@{ Code = 0; Held = $false; Reason = '' } } else { Invoke-SIUpdaterRoll @a -Store $null *>&1 | ForEach-Object { $_ } })
        $roll = @($all | Where-Object { $_ -and $_.PSObject.Properties['TemplatesPending'] })[-1]; if (-not $roll) { $roll = @($all | Where-Object { $_ -and $_.PSObject.Properties['Held'] })[-1] }
        $post = $null
        if ($roll -and $roll.Code -eq 0) {
            $al2 = @(Invoke-SIUpdaterInvardiaPostRoll @a -Environment $env0 *>&1 | ForEach-Object { $_ }); $all += $al2
            $post = @($al2 | Where-Object { $_ -and $_.PSObject.Properties['Code'] -and $_.PSObject.Properties['Text'] })[-1]
        }
        [pscustomobject]@{ Roll = $roll; Post = $post; Log = (@($all | ForEach-Object { "$_" }) -join "`n") }
    }
    $script:AllNew = {
        $m = $global:ReAz.Images
        foreach ($x in 'caj-si-endpoint', 'caj-si-identity') { $m[$x] | Should -Match '^regexample\.azurecr\.io/si-orchestrator[:@](?!old)' }
        $m['ca-si-management'] | Should -Match '^regexample\.azurecr\.io/si-management:(?!old)'; $m['ca-si-mcp'] | Should -Match '^regexample\.azurecr\.io/si-management-mcp:(?!old)'
        $m['caj-si-updater'] | Should -Match ('^regexample\.azurecr\.io/si-updater:v{0}-' -f [regex]::Escape($script:Version))
        $global:ReAz.Tags['caj-si-updater']['si-installed'] | Should -BeExactly $script:Version
    }
}
AfterAll {
    Remove-Variable -Name ReAz, SI_InstallRegistry, SI_UpdateTestSettings, SI_UpdaterSelfMove, SI_UpdaterResourceGroup, SIUpdaterQueued, SI_UpdaterFailures, SI_UpdateFailures, FakeRestState -Scope Global -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath 'Function:\Invoke-ReFake' -ErrorAction SilentlyContinue
}

Describe '3.1.122: a whole update of an install whose registry is in another resource group' -Tag 'none' {
    It 'EVERY PART ENDS ON THE RELEASE: the engine jobs, the web app, the MCP server and the updater itself, built in that registry; the release is recorded' {
        New-ReInstall
        Start-ReRun | Should -BeExactly ''
        $r = Invoke-ReUpdate
        $r.Roll.Code | Should -Be 0 -Because $r.Log
        $r.Post.Code | Should -Be 0 -Because $r.Log
        . $script:AllNew
        foreach ($repo in 'si-orchestrator', 'si-management', 'si-management-mcp', 'si-updater') { @($global:ReAz.Built | Where-Object { $_ -like "$($repo):*" }).Count | Should -Be 1 -Because "$repo is built once: $($global:ReAz.Built -join ', ')" }
        @($global:SI_UpdaterFailures | Where-Object { $_ -and "$($_.Code)" -eq 'si-upd-0831' }).Count | Should -Be 0
    }
    It 'THE REGISTRY IS GONE WHEN THE UPDATE STARTS: held before the first change -- no build, no job, no app, no database step; the text says who acts' {
        New-ReInstall
        Start-ReRun | Should -BeExactly ''
        $global:ReAz.There = $false; $before = $global:ReAz.Images.Clone()
        $r = Invoke-ReUpdate
        $r.Roll.Code | Should -Be 1 -Because $r.Log
        $r.Roll.Reason | Should -Match '^the update is held: the container registry of this install could not be found or read for the engine image, the web app''s and the updater''s own image -- nothing was built or rolled'
        $r.Roll.Reason | Should -Not -Match 'acrelse|rg-reg|regexample'
        @($global:SI_UpdaterFailures | Where-Object { $_ -and "$($_.Code)" -eq 'si-upd-0831' }).Count | Should -Be 1
        $global:ReAz.Built.Count | Should -Be 0; $global:ReAz.Rolled.Count | Should -Be 0
        foreach ($n in $before.Keys) { $global:ReAz.Images[$n] | Should -BeExactly $before[$n] }
    }
    It 'THE REGISTRY GOES AWAY AFTER THE ENGINE ROLL: the update fails and is not recorded as installed; the next run, with the registry back, brings every part to the release' {
        New-ReInstall
        Start-ReRun | Should -BeExactly ''
        $global:ReAz.GoneAfterEngine = $true
        $r = Invoke-ReUpdate
        ($r.Roll.Code -ne 0 -or $r.Post.Code -ne 0) | Should -BeTrue -Because $r.Log
        $global:ReAz.Images['caj-si-endpoint'] | Should -Not -Match ':old$' -Because 'the engine was rolled before the registry went away'
        $global:ReAz.Tags['caj-si-updater'].ContainsKey('si-installed') | Should -BeFalse -Because 'a half update is never recorded as installed'
        $global:ReAz.GoneAfterEngine = $false; $global:ReAz.There = $true
        Start-ReRun | Should -BeExactly ''
        $r.Roll.Code | Should -Be 0 -Because $r.Log; $global:ReAz.Rolled.Clear()
        $r2 = Invoke-ReUpdate -PostOnly
        @($global:ReAz.Rolled | Where-Object { $_ -in 'caj-si-endpoint', 'caj-si-identity' }).Count | Should -Be 0 -Because 'the engine is not rolled again'
        $r2.Roll.Code | Should -Be 0 -Because $r2.Log; $r2.Post.Code | Should -Be 0 -Because $r2.Log
        . $script:AllNew
    }
}

Describe '3.1.122: ONE place gives the registry of an update' {
    It 'nothing below the proof looks for a registry by its own rule: every reader answers with the one that was proven, for this install only' {
        New-ReInstall; Start-ReRun | Should -BeExactly ''
        $n = $global:ReAz.Calls.Count
        $u = Get-SIUpdaterRegistry -AcrName 'acrelse' -SubscriptionId $script:Sub -ResourceGroup 'rg-x'
        $u.id | Should -BeExactly $script:RegId; $u.resourceGroup | Should -BeExactly 'rg-reg'; $global:ReAz.Calls.Count | Should -Be $n -Because 'it is not looked for again'
        (Get-SIAcrRegistry -Rest (Get-SIUpdaterRest) -SubscriptionId $script:Sub -AcrName 'acrelse' -ResourceGroup 'rg-x').Id | Should -BeExactly $script:RegId
        Get-SIInstallRegistry -SubscriptionId $script:Sub -InstallGroup 'rg-other' -AcrName 'acrelse' | Should -BeNullOrEmpty
        Get-SIInstallRegistry -SubscriptionId $script:Sub -InstallGroup 'rg-x' -AcrName 'another' | Should -BeNullOrEmpty
        # the same name with another address is not the one that was proven
        $global:SI_InstallRegistry.LoginServer = 'moved.azurecr.io'; $script:SIAcrRegistryCache = @{}
        Get-SIAcrRegistry -Rest (Get-SIUpdaterRest) -SubscriptionId $script:Sub -AcrName 'acrelse' -ResourceGroup 'rg-x' -AllowNotFound | Should -BeNullOrEmpty
    }
    It 'WIRING: proven anew at the start of every run; asked for every step before the database step, the build and the image-only path' {
        $c = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container/updater/Start-SIUpdater.ps1'))
        $clear = $c.IndexOf("{ Set-SIInstallRegistry }"); $clear | Should -BeGreaterThan 0
        $clear | Should -BeLessThan $c.IndexOf('$acrBack = Restore-SIUpdaterRecordedPlace')
        $f = (Get-Command -Name Invoke-SIUpdaterRoll).Definition
        $h = $f.IndexOf('Get-SIUpdaterRegistryStepsHold'); $h | Should -BeGreaterThan 0
        foreach ($s in 'Invoke-SIUpdaterDbJob -SIRoot', 'Start-SIUpdaterPrebuilds -SIRoot', 'setup/Invoke-SIContainerUpdate.ps1''') { $h | Should -BeLessThan $f.IndexOf($s) }
        $i = (Get-Command -Name Invoke-SIUpdaterImageOnly).Definition
        $i.IndexOf('Get-SIUpdaterRegistryStepsHold') | Should -BeGreaterThan 0; $i.IndexOf('Get-SIUpdaterRegistryStepsHold') | Should -BeLessThan $i.IndexOf("`$parts.Add('engine jobs')")
    }
}
