#Requires -Version 5.1
<#
    A CONTAINER-HOSTED INSTALL RUNS THE CODE THE SYNC PULLED (#107).

    Operator ruling 2026-09-29: "use the same flow as PIM is doing, that is proven and works". The sync runs
    SI's deploy hook after a change; setup/Invoke-SIContainerUpdate.ps1 builds the engine image from the
    synced tree, points every SI Container Apps Job at it, verifies, and restores each changed job's previous
    image on failure. These tests run the real script end to end against a fake Azure behind SecurityInsight's own REST
    client (#521: no az CLI) -- the client's two seams (Invoke-SIAzRestRequest with a token, Invoke-SIAzRestHttp without)
    are replaced globally, so the script's REST layer (setup/_shared/SI-UpdateRest.ps1) talks to the fake; every call is
    recorded as '<METHOD> <url>'.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $script:Updater = Join-Path $script:SIRoot 'setup\Invoke-SIContainerUpdate.ps1'
    # DATA-SI3-B011 / B004: the update reads the install's database or HOLDS -- the tests' database is the script's Pester-gated
    # seam ($global:SI_UpdateTestSettings: the stored values; empty = a database with nothing set). A test about the hold removes it.
    $global:SI_UpdateTestSettings = @{}
    . (Join-Path $script:SIRoot 'setup\_shared\SI-ContainerUpdate.ps1')

    # A fake Azure: answers the handful of calls the update makes, from $global:FakeAz state.
    function global:Invoke-SIFakeAzure {
        param([string]$Method, [string]$Uri, $Body)
        $global:AzCalls.Add(('{0} {1}' -f $Method, $Uri))
        $j = { param($o) [pscustomobject]@{ Status = 200; Content = (ConvertTo-Json -InputObject $o -Depth 10 -Compress) } }
        $jobList = { @($global:FakeAz.Jobs.GetEnumerator() | ForEach-Object {
                        $img = if ($global:FakeAz.VerifyLies -and $global:FakeAz.Patched) { 'regexample.azurecr.io/si-orchestrator:wrong' } else { $_.Value }
                        @{ name = $_.Key; tags = $(if ($global:FakeAz.JobTags -and $global:FakeAz.JobTags[$_.Key]) { $global:FakeAz.JobTags[$_.Key] } else { @{} }); properties = @{ provisioningState = 'Succeeded'; template = @{ containers = @(@{ name = 'c'; image = $img; imageType = 'ContainerImage'; env = @(@{ name = 'X'; value = '1' }; if ($global:FakeAz.JobEnv -and $global:FakeAz.JobEnv[$_.Key]) { foreach ($jk in @($global:FakeAz.JobEnv[$_.Key].Keys)) { @{ name = [string]$jk; value = [string]$global:FakeAz.JobEnv[$_.Key][$jk] } } }; if ($img -match '@(sha256:[0-9a-f]{64})$') { @{ name = 'IU_IMAGE_DIGEST'; value = $Matches[1] } }) }) } } } }) }
        # regexes, not -like: in -like '?' is ANY one character, so '.../registries/acrx?*' also matched '.../registries/acrx/runs/<id>?...'
        # and answered the run-status poll with the registry (found on the test VM, 2026-10-09: the poll then waited out its 30 min)
        if ($Method -eq 'GET' -and $Uri -match '/resourceGroups/rg-x/providers/Microsoft\.ContainerRegistry/registries/(?<acr>acrx|acrsix)\?api-version=') { $rn = $Matches['acr']; return (& $j @{ id = ('/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-x/providers/Microsoft.ContainerRegistry/registries/' + $rn); name = $rn; properties = @{ loginServer = 'regexample.azurecr.io'; publicNetworkAccess = 'Enabled' } }) }
        # one of them read where it is (the proven one: its own resource group), as Azure answers it
        if ($Method -eq 'GET' -and $global:SIFakeSubRegistries -ne 'refused' -and $Uri -match '/resourceGroups/(?<g>[^/]+)/providers/Microsoft\.ContainerRegistry/registries/(?<a>[^?/]+)\?api-version=') {
            $ga = $Matches['a']; $gg = $Matches['g']
            foreach ($one in @($global:SIFakeSubRegistries | Where-Object { $_ })) { $sp = $one -split '\|'; if ($sp[0] -ieq $ga -and $sp[2] -ieq $gg) { return (& $j @{ id = ('/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/{0}/providers/Microsoft.ContainerRegistry/registries/{1}' -f $sp[2], $sp[0]); name = $sp[0]; properties = @{ loginServer = $sp[1]; publicNetworkAccess = 'Enabled' } }) } }
        }
        # 3.1.121: every registry of the subscription ('name|address|group'; $null = refused)
        if ($Method -eq 'GET' -and $Uri -match '/subscriptions/[^/]+/providers/Microsoft\.ContainerRegistry/registries\?api-version=') {
            if ($global:SIFakeSubRegistries -eq 'refused') { return [pscustomobject]@{ Status = 403; Content = '{"error":{"code":"AuthorizationFailed","message":"no"}}' } }
            return (& $j @{ value = @($global:SIFakeSubRegistries | Where-Object { $_ } | ForEach-Object { $sp = $_ -split '\|'; @{ id = ('/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/{0}/providers/Microsoft.ContainerRegistry/registries/{1}' -f $sp[2], $sp[0]); name = $sp[0]; properties = @{ loginServer = $sp[1]; publicNetworkAccess = 'Enabled' } } }) })
        }
        # #416 (live 2026-10-06): the roll reads the jobs with the PATCH's own api-version
        if ($Method -eq 'GET' -and $Uri -match '/providers/Microsoft\.App/jobs\?api-version=') { return (& $j @{ value = @(& $jobList) }) }
        # #756: the install's SQL server with its Pro database (New-FakeState -SqlObjective), the identity's rights, the size PATCH
        if ($global:FakeAz.SqlObjective) {
            $srvId = '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-x/providers/Microsoft.Sql/servers/sql-x'
            if ($Method -eq 'GET' -and $Uri -match '/resourceGroups/rg-x/providers/Microsoft\.Sql/servers\?api-version=') { return (& $j @{ value = @(@{ id = $srvId; name = 'sql-x'; properties = @{ fullyQualifiedDomainName = 'sql-x.db.example' } }) }) }
            if ($Method -eq 'GET' -and $Uri -match '/servers/sql-x/databases\?api-version=') { return (& $j @{ value = @(@{ id = "$srvId/databases/sqldb-si-pro"; name = 'sqldb-si-pro'; sku = @{ name = $global:FakeAz.SqlObjective; tier = 'Standard'; capacity = 100 }; properties = @{ currentServiceObjectiveName = $global:FakeAz.SqlObjective; maxSizeBytes = 268435456000; elasticPoolId = '' } }) }) }
            if ($Method -eq 'GET' -and $Uri -match '/servers/sql-x/providers/Microsoft\.Authorization/permissions\?') { return (& $j @{ value = @(@{ actions = @('*'); notActions = @() }) }) }
            if ($Method -eq 'PATCH' -and $Uri -match '/servers/sql-x/databases/([^?]+)\?') { $global:FakeAz.SqlPatches[$Matches[1]] = [string]$Body; return [pscustomobject]@{ Status = 202; Content = '' } }
        }
        # #416: the parallel swap -- one ARM PATCH of properties.template per job, never configuration
        if ($Method -eq 'PATCH' -and $Uri -match '/Microsoft\.App/jobs/([^?]+)\?') {
            $n = $Matches[1]; $bodyText = [string]$Body
            if ($bodyText -match '"imageType"') { return [pscustomobject]@{ Status = 400; Content = 'Bad Request: Unknown properties imageType in ContainerAppContainer are not supported' } }
            $b = $bodyText | ConvertFrom-Json
            $global:FakeAz.Bodies[$n] = $b
            if ($global:FakeAz.FailOn -eq $n) { $global:FakeAz.FailOn = ''; return [pscustomobject]@{ Status = 400; Content = ('{"error":{"code":"InvalidParameterValue","message":"the job ''' + $n + ''' refused the change"}}') } }
            $global:FakeAz.Patched = $true
            $global:FakeAz.Jobs[$n] = [string]$b.properties.template.containers[0].image
            if ($b.PSObject.Properties['tags']) { $global:FakeAz.JobTags[$n] = $b.tags }
            return [pscustomobject]@{ Status = 200; Content = '' }
        }
        # the tag check: the registry's own token exchange, then the manifest
        if ($Uri -eq 'https://regexample.azurecr.io/oauth2/exchange') { return (& $j @{ refresh_token = 'r' }) }
        if ($Uri -eq 'https://regexample.azurecr.io/oauth2/token') { return (& $j @{ access_token = 'a' }) }
        if ($Method -eq 'HEAD' -and $Uri -match '^https://regexample\.azurecr\.io/v2/[^/]+/manifests/(.+)$') { return [pscustomobject]@{ Status = $(if (@($global:FakeAz.Tags) -contains $Matches[1]) { 200 } else { 404 }); Content = '' } }
        # which image a digest is: the registry's own manifest list
        if ($Method -eq 'GET' -and $Uri -like 'https://regexample.azurecr.io/acr/v1/si-orchestrator/_manifests*') {
            if ($global:FakeAz.ManifestsFail) { return [pscustomobject]@{ Status = 503; Content = '{"errors":[{"code":"UNAVAILABLE","message":"the registry is not available"}]}' } }
            return (& $j @{ manifests = @($global:FakeAz.Manifests | Where-Object { $_ }) }) }
        # NO test here expects a build. One that happens anyway (the tree's tag moved under the suite -- the test VM,
        # 2026-10-07: the gate's dotnet build wrote into pro-management\ beside it) FAILS AT ONCE: it used to get no run
        # id, and Wait-SIAcrBuilds polled every 15 s of real time for 30 minutes -- the batch passed its 1,200 s timeout
        if ($Uri -match '/listBuildSourceUploadUrl\?') { return (& $j @{ uploadUrl = 'https://fake-upload.example/ctx?sig=x'; relativePath = 'src/ctx.tar.gz' }) }
        if ($Method -eq 'PUT' -and $Uri -like 'https://fake-upload.example/*') { return [pscustomobject]@{ Status = 201; Content = '' } }
        if ($Uri -match '/scheduleRun\?') { return (& $j @{ runId = 'unexpectedbuild1' }) }
        if ($Method -eq 'GET' -and $Uri -match '/runs/unexpectedbuild1\?') { return (& $j @{ properties = @{ runId = 'unexpectedbuild1'; status = 'Failed' } }) }
        # #1266: the failed build's log (only when a test sets $global:FakeAz.BuildLog)
        if ($global:FakeAz.BuildLog -and $Uri -match '/runs/unexpectedbuild1/listLogSasUrl\?') { return (& $j @{ logLink = 'https://fake-log.example/run.log?sig=x' }) }
        if ($global:FakeAz.BuildLog -and $Uri -like 'https://fake-log.example/*') { return [pscustomobject]@{ Status = 200; Content = [string]$global:FakeAz.BuildLog } }
        [pscustomobject]@{ Status = 404; Content = '{"error":{"code":"NotFound","message":"not in this fake"}}' }
    }
    function global:Invoke-SIAzRestRequest {
        param([string]$Method = 'GET', [string]$Uri, [string]$Audience = 'Arm', $Body, [string]$ContentType, [hashtable]$Headers, [switch]$AllowNotFound,
              [int[]]$AllowStatus = @(), [switch]$AsBytes, [int]$TimeoutSec, [int]$MaxAttempts, [string]$What, [hashtable]$Auth)
        if ($global:FakeAz.NotSignedIn) { throw 'No sign-in is configured for Azure access over REST: set a managed identity or SI_SPN_AppId ...' }
        $r = Invoke-SIFakeAzure -Method $Method -Uri $Uri -Body $Body
        [pscustomobject]@{ StatusCode = $r.Status; Content = $r.Content; Bytes = $null; Headers = @{}; RetryAfter = '' }
    }
    function global:Invoke-SIAzRestHttp {
        param([string]$Method, [string]$Uri, [hashtable]$Headers, $Body, [string]$ContentType, [int]$TimeoutSec = 300, [switch]$AsBytes)
        if ($Headers -and $Headers.ContainsKey('Authorization') -and $Uri -like 'https://fake-upload.example/*') { throw 'a SAS upload must never carry a bearer token' }
        $r = Invoke-SIFakeAzure -Method $Method -Uri $Uri -Body $Body
        [pscustomobject]@{ StatusCode = $r.Status; Content = $r.Content; Bytes = $null; Headers = @{}; RetryAfter = '' }
    }
    # the REST client's sign-in, as the updater left it (a recorded identity), its tokens, and no other Azure layer
    function global:Get-SIAzRestState { if (-not ($global:FakeRestState -is [hashtable])) { $global:FakeRestState = @{ Connection = @{ Mode = 'Fake' }; SubscriptionId = $null; TenantId = $null; Cache = @{} } }; $global:FakeRestState }
    function global:Get-SIAzureToken { param($Audience, $Resource, $Auth, [switch]$ForceRefresh) 'fake-token' }
    function global:Invoke-SIArm { throw 'the update does not use Invoke-SIArm' }
    function script:New-FakeState([hashtable]$Jobs, [string[]]$Tags = @(), [switch]$VerifyLies, [string]$FailOn = '', [string]$SqlObjective = '') {
        $global:AzCalls = New-Object System.Collections.Generic.List[string]
        $global:FakeAz = @{ Jobs = $Jobs; JobTags = @{}; Tags = $Tags; VerifyLies = [bool]$VerifyLies; FailOn = $FailOn; Bodies = @{}; Patched = $false; SqlObjective = $SqlObjective; SqlPatches = @{} }
    }
    # every ARM call names the install's subscription in its URL (never a default context)
    function script:Get-ArmCallsOutsideSubscription { @($global:AzCalls | Where-Object { $_ -match ' https://management\.azure\.com/' -and $_ -notmatch '/subscriptions/00000000-0000-0000-0000-000000000001/' }) }
    $script:HookLibs = 'SI-ContainerUpdate.ps1', 'SI-BuildStage.ps1', 'SI-FastRoll.ps1', 'SI-ScriptRun.ps1', 'SI-UpdateRest.ps1', 'SI-AcrBuild.ps1', 'SI-UpdateSqlBeat.ps1'
    $script:Tag = Get-SIContainerImageTag -Version ((Get-Content -Raw (Join-Path $script:SIRoot 'VERSION')).Trim()) -ContentHash (Get-SIContainerContentHash -SolutionRoot $script:SIRoot)
    $script:NewImage = "regexample.azurecr.io/si-orchestrator:$($script:Tag)"
    $script:Common = @{ ResourceGroupName = 'rg-x'; AcrName = 'acrx'; SubscriptionId = '00000000-0000-0000-0000-000000000001' }
}

AfterAll {
    Remove-Variable -Name SI_UpdateTestSettings -Scope Global -ErrorAction SilentlyContinue
    foreach ($f in 'Invoke-SIFakeAzure', 'Invoke-SIAzRestRequest', 'Invoke-SIAzRestHttp', 'Get-SIAzRestState', 'Get-SIAzureToken', 'Invoke-SIArm') { Remove-Item -LiteralPath ("Function:\{0}" -f $f) -ErrorAction SilentlyContinue }
    Remove-Variable -Name FakeRestState -Scope Global -ErrorAction SilentlyContinue
}

Describe 'where the container hosting is' -Tag 'none' {
    It 'nothing configured = a VM install = $null (no update, no default infrastructure)' {
        Resolve-SIContainerUpdateTarget -Globals @{} | Should -BeNullOrEmpty
    }
    It 'half configured is refused, not guessed' {
        { Resolve-SIContainerUpdateTarget -Globals @{ SI_Bootstrap_ResourceGroupName = 'rg' } } | Should -Throw '*half configured*'
    }
    It 'reads the customer''s own setup globals, parameters win, subscription falls back to the workspace id' {
        $g = @{ SI_Bootstrap_ResourceGroupName = 'rg-cfg'; SI_Bootstrap_AcrName = 'acrcfg'; SI_WorkspaceResourceId = '/subscriptions/1111/resourceGroups/r/providers/x/workspaces/w' }
        $t = Resolve-SIContainerUpdateTarget -AcrName 'acrparam' -Globals $g
        $t.ResourceGroupName | Should -Be 'rg-cfg'
        $t.AcrName | Should -Be 'acrparam'
        $t.SubscriptionId | Should -Be '1111'
    }
    It 'the updater ships no default resource names' {
        $src = Get-Content -Raw -LiteralPath $script:Updater
        $src | Should -Not -Match "\[string\]\`$(ResourceGroupName|AcrName)\s*=\s*'"
    }
}

Describe 'the image tag follows the content, not the clock' {
    It 'is v(VERSION)-(12 hex) and identical on two computations of the same tree' {
        $script:Tag | Should -Match '^v[0-9A-Za-z._-]+-[0-9a-f]{12}$'
        Get-SIContainerContentHash -SolutionRoot $script:SIRoot | Should -Be (Get-SIContainerContentHash -SolutionRoot $script:SIRoot)
    }
    It 'changes when an engine file changes, and ignores logs / customer config' {
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ('sicu-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        try {
            New-Item -ItemType Directory -Force (Join-Path $tmp 'engine'), (Join-Path $tmp 'logs'), (Join-Path $tmp 'config') | Out-Null
            Set-Content (Join-Path $tmp 'engine\a.ps1') 'one'
            $h1 = Get-SIContainerContentHash -SolutionRoot $tmp
            Set-Content (Join-Path $tmp 'logs\run.log') 'noise'
            Set-Content (Join-Path $tmp 'config\SecurityInsight.custom.ps1') '$global:x = 1'
            Get-SIContainerContentHash -SolutionRoot $tmp | Should -Be $h1
            Set-Content (Join-Path $tmp 'engine\a.ps1') 'two'
            Get-SIContainerContentHash -SolutionRoot $tmp | Should -Not -Be $h1
        } finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    }
    It 'build output (bin / obj / node_modules at any depth) never changes the tag -- and a clean tree hashes EXACTLY as the earlier algorithm did' {
        # the test VM, 2026-10-07: the gate's dotnet build of pro-management\ left thousands of build files in the tree and
        # every end-to-end run below hashed them all on 5.1 -- the batch passed its 1,200 s timeout
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ('sicu-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        try {
            foreach ($d in 'engine\x', 'webapp\src\App', 'tests', 'docs', '.hidden') { New-Item -ItemType Directory -Force (Join-Path $tmp $d) | Out-Null }
            Set-Content (Join-Path $tmp 'engine\x\a.ps1') 'one'; Set-Content (Join-Path $tmp 'engine\x\b.yaml') 'k: v'
            Set-Content (Join-Path $tmp 'webapp\src\App\Page.cs') 'class P {}'; Set-Content (Join-Path $tmp 'VERSION') '3.0.0'
            Set-Content (Join-Path $tmp 'tests\t.ps1') 'test'; Set-Content (Join-Path $tmp 'docs\d.md') 'doc'; Set-Content (Join-Path $tmp '.hidden\h.txt') 'h'
            (Get-Item -LiteralPath (Join-Path $tmp '.hidden\h.txt') -Force).Attributes = 'Hidden'
            # the algorithm before 2026-10-07 (Get-ChildItem -Recurse -Force + Get-FileHash), on the same clean tree
            $old = {
                param($Root)
                $skip = @('logs', 'output', 'staging', 'internal', 'tests', 'docs', 'analyzer-web', '.git', 'demo')
                $root = (Resolve-Path -LiteralPath $Root).Path.TrimEnd('\', '/'); $l = New-Object System.Collections.Generic.List[string]
                foreach ($f in Get-ChildItem -LiteralPath $root -Recurse -File -Force) {
                    $rel = $f.FullName.Substring($root.Length).TrimStart('\', '/') -replace '\\', '/'
                    if ($skip -contains ($rel -split '/')[0].ToLowerInvariant()) { continue }
                    $l.Add(('{0}|{1}' -f $rel, (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash))
                }
                $a = $l.ToArray(); [Array]::Sort($a, [StringComparer]::Ordinal); $s = [System.Security.Cryptography.SHA256]::Create()
                ([BitConverter]::ToString($s.ComputeHash([System.Text.Encoding]::UTF8.GetBytes(($a -join "`n")))) -replace '-', '').ToLowerInvariant()
            }
            $h = Get-SIContainerContentHash -SolutionRoot $tmp
            $h | Should -Be (& $old $tmp)
            foreach ($b in 'webapp\src\App\bin\Release', 'webapp\src\App\obj', 'engine\x\node_modules\m', 'bin') {
                New-Item -ItemType Directory -Force (Join-Path $tmp $b) | Out-Null; Set-Content (Join-Path $tmp "$b\out.dll") 'built'
            }
            Get-SIContainerContentHash -SolutionRoot $tmp | Should -Be $h
            Set-Content (Join-Path $tmp 'webapp\src\App\Page.cs') 'class P { int x; }'
            Get-SIContainerContentHash -SolutionRoot $tmp | Should -Not -Be $h -Because 'the source next to the build output still counts'
        } finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'which jobs move' {
    It 'only this registry''s si-orchestrator jobs; already-current ones are left alone' {
        $jobs = @(
            [pscustomobject]@{ Name = 'caj-si-endpoint'; Image = 'regexample.azurecr.io/si-orchestrator:old' }
            [pscustomobject]@{ Name = 'caj-si-identity'; Image = 'regexample.azurecr.io/si-orchestrator:new' }
            [pscustomobject]@{ Name = 'someone-elses';   Image = 'regexample.azurecr.io/other:1' }
            [pscustomobject]@{ Name = 'other-registry';  Image = 'elsewhere.io/si-orchestrator:old' }
        )
        $plan = @(Get-SIContainerUpdatePlan -Jobs $jobs -LoginServer 'regexample.azurecr.io' -TargetImage 'regexample.azurecr.io/si-orchestrator:new')
        ($plan | ForEach-Object { "$($_.Name)=$($_.Action)" }) -join ',' | Should -Be 'caj-si-endpoint=update,caj-si-identity=current'
    }
}

Describe 'the updater, end to end against a fake az' {
    It 'a build nobody expected fails in seconds, never a real-time wait (the fake''s 1,200 s batch on the test VM, 2026-10-07)' {
        New-FakeState -Jobs @{ 'caj-si-endpoint' = 'regexample.azurecr.io/si-orchestrator:old' } -Tags @()   # the tag is NOT in the registry
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $err = $null
        try { & $script:Updater @script:Common -Apply *> $null } catch { $err = $_ }
        $sw.Stop()
        "$err" | Should -Match 'build did not succeed \(Failed\)\. No job was changed'
        @($global:AzCalls | Where-Object { $_ -like '*scheduleRun*' }).Count | Should -BeGreaterThan 0
        @($global:AzCalls | Where-Object { $_ -like 'PATCH *' }).Count | Should -Be 0 -Because 'a failed build changes no job'
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 120 -Because 'no 15-second poll for 30 minutes'
    }
    It '#1266: a build that failed on a registry timeout says so in its failure -- and no job is changed' {
        New-FakeState -Jobs @{ 'caj-si-endpoint' = 'regexample.azurecr.io/si-orchestrator:old' } -Tags @()
        $global:FakeAz.BuildLog = "Step 1/9 : FROM mcr.microsoft.com/powershell:7.6-ubuntu-24.04`nGet `"https://mcr.microsoft.com/v2/`": net/http: request canceled while waiting for connection (Client.Timeout exceeded while awaiting headers)`nRun ID: unexpectedbuild1 failed after 31s."
        $err = $null
        try { & $script:Updater @script:Common -Apply *> $null } catch { $err = $_ }
        "$err" | Should -Match 'build did not succeed \(Failed: Get "https://mcr\.microsoft\.com/v2/": .*Client\.Timeout exceeded.*\)\. No job was changed'
        @($global:AzCalls | Where-Object { $_ -like 'PATCH *' }).Count | Should -Be 0 -Because 'a failed build changes no job'
        . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterTelemetry.ps1')
        Get-SIUpdaterTransientCause -Step 'build' -Text "$err" | Should -Be 'image-pull-timeout'
    }
    It '#1266: a build whose log names no registry timeout is a real failure (no transient cause)' {
        New-FakeState -Jobs @{ 'caj-si-endpoint' = 'regexample.azurecr.io/si-orchestrator:old' } -Tags @()
        $global:FakeAz.BuildLog = "Step 5/9 : RUN pwsh -File /si/build.ps1`nerror: the build script failed with exit code 1"
        $err = $null
        try { & $script:Updater @script:Common -Apply *> $null } catch { $err = $_ }
        # #1735 B (3.1.106): a failed build says why from its log (Get-SIAcrBuildWhy), also when the log names no registry timeout
        "$err" | Should -Match 'build did not succeed \(Failed: error: the build script failed with exit code 1\)\. No job was changed'
        . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterTelemetry.ps1')
        Get-SIUpdaterTransientCause -Step 'build' -Text "$err" | Should -Be ''
    }
    It 'detect-only (the default) reports and changes nothing' {
        New-FakeState -Jobs @{ 'caj-si-endpoint' = 'regexample.azurecr.io/si-orchestrator:old' } -Tags @($script:Tag)
        & $script:Updater @script:Common *> $null
        $LASTEXITCODE | Should -Be 0
        @($global:AzCalls | Where-Object { $_ -like 'PATCH *' -or $_ -like '*scheduleRun*' }).Count | Should -Be 0
        $global:FakeAz.Jobs['caj-si-endpoint'] | Should -Be 'regexample.azurecr.io/si-orchestrator:old'
    }
    It '-Apply points every SI job at the image of this tree, verifies, and passes --subscription on every call' {
        New-FakeState -Jobs @{ 'caj-si-endpoint' = 'regexample.azurecr.io/si-orchestrator:old'; 'caj-si-risk-analysis' = 'regexample.azurecr.io/si-orchestrator:old' } -Tags @($script:Tag)
        & $script:Updater @script:Common -Apply *> $null
        $LASTEXITCODE | Should -Be 0
        $global:FakeAz.Jobs['caj-si-endpoint'] | Should -Be $script:NewImage
        $global:FakeAz.Jobs['caj-si-risk-analysis'] | Should -Be $script:NewImage
        @(Get-ArmCallsOutsideSubscription).Count | Should -Be 0
    }
    It 'the version mark goes with the image, read back; a job the shared image update moved for THIS version keeps its newer base -- one it did not is rolled' {
        $ver = (Get-Content -Raw (Join-Path $script:SIRoot 'VERSION')).Trim()
        $new = 'regexample.azurecr.io/si-orchestrator@sha256:' + ('b' * 64); $odd = 'regexample.azurecr.io/si-orchestrator@sha256:' + ('e' * 64)
        New-FakeState -Jobs @{ 'caj-si-endpoint' = $new; 'caj-si-azure' = $odd; 'caj-si-identity' = 'regexample.azurecr.io/si-orchestrator:old' } -Tags @($script:Tag)
        $global:FakeAz.JobTags['caj-si-azure'] = @{ 'invardia-code-version' = $ver; 'invardia-image' = 'engine' }   # its own marks say the same -- they are not asked
        $global:FakeAz.Manifests = @(@{ digest = 'sha256:' + ('b' * 64); tags = @("$ver-iu49") }, @{ digest = 'sha256:' + ('e' * 64); tags = @('something-else') })
        & $script:Updater @script:Common -Apply *> $null
        $LASTEXITCODE | Should -Be 0
        $global:FakeAz.Jobs['caj-si-endpoint'] | Should -Be $new -Because 'an older base is never put back under the same version'
        $global:FakeAz.Jobs['caj-si-azure'] | Should -Be $script:NewImage
        $global:FakeAz.Jobs['caj-si-identity'] | Should -Be $script:NewImage
        $global:FakeAz.Bodies['caj-si-identity'].tags.'invardia-code-version' | Should -Be $ver
        $global:FakeAz.Bodies['caj-si-identity'].tags.'invardia-image' | Should -Be 'engine'
    }
    It 'the registry cannot say which image a digest-pinned job runs (an outage): that job KEEPS what runs when its mark is this version, it is said; one on an EARLIER version and the others roll' {
        $ver = (Get-Content -Raw (Join-Path $script:SIRoot 'VERSION')).Trim()
        $new = 'regexample.azurecr.io/si-orchestrator@sha256:' + ('b' * 64)
        New-FakeState -Jobs @{ 'caj-si-endpoint' = $new; 'caj-si-azure' = $new; 'caj-si-identity' = 'regexample.azurecr.io/si-orchestrator:old' } -Tags @($script:Tag)
        $global:FakeAz.JobTags['caj-si-endpoint'] = @{ 'invardia-code-version' = $ver; 'invardia-image' = 'engine' }
        $global:FakeAz.JobTags['caj-si-azure'] = @{ 'invardia-code-version' = '3.1.1'; 'invardia-image' = 'engine' }
        $global:FakeAz.ManifestsFail = $true
        $out = & $script:Updater @script:Common -Apply *>&1 | Out-String
        $LASTEXITCODE | Should -Be 0
        $global:FakeAz.Jobs['caj-si-endpoint'] | Should -Be $new -Because 'never rolled blind over an image the shared image update may have put in'
        $global:FakeAz.Jobs['caj-si-identity'] | Should -Be $script:NewImage
        $global:FakeAz.Jobs['caj-si-azure'] | Should -Be $script:NewImage -Because 'old code is never recorded as updated'
        $out | Should -Match 'caj-si-endpoint runs an image the security image update may have put in, and the registry could not say which'
    }
    It 'a re-run with nothing changed is a no-op' {
        New-FakeState -Jobs @{ 'caj-si-endpoint' = $script:NewImage } -Tags @($script:Tag)
        & $script:Updater @script:Common -Apply *> $null
        $LASTEXITCODE | Should -Be 0
        @($global:AzCalls | Where-Object { $_ -like 'PATCH *' }).Count | Should -Be 0
    }
    It 'a roll that fails midway restores every changed job that still runs THIS update''s image, and exits 1' {
        $jobs = [ordered]@{ 'caj-si-azure' = 'regexample.azurecr.io/si-orchestrator:old1'; 'caj-si-endpoint' = 'regexample.azurecr.io/si-orchestrator:old2' }
        New-FakeState -Jobs $jobs -Tags @($script:Tag)
        $order = @($jobs.Keys); $global:AzCalls.Clear()
        $global:FakeAz.FailOn = $order[-1]
        & $script:Updater @script:Common -Apply *> $null
        $LASTEXITCODE | Should -Be 1
        $global:FakeAz.Jobs['caj-si-azure'] | Should -Be 'regexample.azurecr.io/si-orchestrator:old1'
        $global:FakeAz.Jobs['caj-si-endpoint'] | Should -Be 'regexample.azurecr.io/si-orchestrator:old2'
    }
    It '#350: a job someone ELSE moved meanwhile is NOT rolled back over their image (found live: a manual deploy at the same minute)' {
        New-FakeState -Jobs @{ 'caj-si-endpoint' = 'regexample.azurecr.io/si-orchestrator:old1'; 'caj-si-azure' = 'regexample.azurecr.io/si-orchestrator:old2' } -Tags @($script:Tag) -VerifyLies
        & $script:Updater @script:Common -Apply *> $null
        $LASTEXITCODE | Should -Be 1
        # the fake reads every job back as a third image -- someone else's: left as it is, never reset to the old one
        @($global:AzCalls | Where-Object { $_ -like 'PATCH *' }).Count | Should -Be 2   # the swap of both jobs, and NO restore
    }
    It 'the rollback plan: restore what still runs this update''s image; skip what someone else moved; restore all without a read-back' {
        $u = @([pscustomobject]@{ Name = 'a'; PreviousImage = 'r/x:1' }, [pscustomobject]@{ Name = 'b'; PreviousImage = 'r/x:2' })
        $p = @(Get-SIContainerRollbackPlan -Updated $u -NewImage 'r/x:new' -Current @{ a = 'r/x:new'; b = 'r/x:theirs' })
        ($p | ForEach-Object { "$($_.Name)=$($_.Action)" }) -join ',' | Should -Be 'a=restore,b=skip'
        @(Get-SIContainerRollbackPlan -Updated $u | Where-Object { $_.Action -eq 'restore' }).Count | Should -Be 2
    }
}

# #756 (live 2026-10-19): S2 was set, the updater found its release applied already, and the database stayed S3 -- the size
# steps ran only with a roll. -SizingOnly runs them with the code current: nothing built, nothing rolled.
Describe 'the code is current, the sizes still follow the settings (-SizingOnly, #756)' {
    # DATA-SI3-B011: the size is the install's stored setting (SI_Bootstrap_SqlServiceObjective) -- the tests' database seam
    # ($global:SI_UpdateTestSettings, gated on Pester in the script), never the job's SI_UPDATER_SQL_SERVICE_OBJECTIVE
    BeforeEach { $global:SI_UpdateTestSettings = @{}; $global:SI_UpdateSqlTier = '' }
    AfterEach { $global:SI_UpdateTestSettings = @{} }
    It 'current code + S2 set: the Pro database S3 -> S2 by ONE sku PATCH; no image built, no job rolled, exit 0' {
        # the jobs run another image and its tag is NOT in the registry: a roll or a build would show at once
        New-FakeState -Jobs @{ 'caj-si-endpoint' = 'regexample.azurecr.io/si-orchestrator:old' } -Tags @() -SqlObjective 'S3'
        $global:SI_UpdateTestSettings = @{ SI_Bootstrap_SqlServiceObjective = 'S2' }
        $out = (& $script:Updater @script:Common -Apply -SizingOnly *>&1 | Out-String)
        $LASTEXITCODE | Should -Be 0
        @($global:FakeAz.SqlPatches.Keys) | Should -Be @('sqldb-si-pro')
        $global:FakeAz.SqlPatches['sqldb-si-pro'] | Should -BeExactly '{"sku":{"name":"S2","tier":"Standard"}}'
        $out | Should -Match 'sqldb-si-pro lowered S3 -> S2'
        $global:SI_UpdateSqlTier | Should -Match 'sqldb-si-pro lowered to S2' -Because 'the updater records this line in cfg.InstallState ''SqlTier'''
        $out | Should -Match 'the code is current -- the SQL database, job and web app sizes were checked'
        # NEGATIVE: no image is built or rolled, the registry is not even read
        @($global:AzCalls | Where-Object { $_ -match 'scheduleRun|listBuildSourceUploadUrl|/registries/|regexample\.azurecr\.io' }) | Should -BeNullOrEmpty
        $global:FakeAz.Jobs['caj-si-endpoint'] | Should -Not -Be $script:NewImage
        @($global:FakeAz.Bodies.Values | Where-Object { "$($_.properties.template.containers[0].image)" -eq $script:NewImage }) | Should -BeNullOrEmpty
        @(Get-ArmCallsOutsideSubscription).Count | Should -Be 0
    }
    It 'NEGATIVE: current code + no size set -- the S3 database is kept, nothing is sent to it' {
        New-FakeState -Jobs @{ 'caj-si-endpoint' = $script:NewImage } -Tags @($script:Tag) -SqlObjective 'S3'
        $out = (& $script:Updater @script:Common -Apply -SizingOnly *>&1 | Out-String)
        $LASTEXITCODE | Should -Be 0
        $global:FakeAz.SqlPatches.Count | Should -Be 0
        $out | Should -Match 'sqldb-si-pro stays S3'
        $global:SI_UpdateSqlTier | Should -Match 'sqldb-si-pro kept'
        @($global:AzCalls | Where-Object { $_ -match 'scheduleRun|/registries/' }) | Should -BeNullOrEmpty
    }
    It 'without -Apply it plans only: S2 set would lower, nothing is sent' {
        New-FakeState -Jobs @{ 'caj-si-endpoint' = $script:NewImage } -SqlObjective 'S3'
        $global:SI_UpdateTestSettings = @{ SI_Bootstrap_SqlServiceObjective = 'S2' }
        $out = (& $script:Updater @script:Common -SizingOnly *>&1 | Out-String)
        $LASTEXITCODE | Should -Be 0
        $global:FakeAz.SqlPatches.Count | Should -Be 0
        $out | Should -Match 'would be lowered S3 -> S2'
        @($global:AzCalls | Where-Object { $_ -like 'PATCH *' }) | Should -BeNullOrEmpty
    }
    It 'every Azure call refused (no sign-in): exit 0, nothing sent -- the size check never fails the run' {
        New-FakeState -Jobs @{ 'caj-si-endpoint' = $script:NewImage } -SqlObjective 'S3'
        $global:FakeAz.NotSignedIn = $true
        $global:SI_UpdateTestSettings = @{ SI_Bootstrap_SqlServiceObjective = 'S2' }
        { $script:OutNs = (& $script:Updater @script:Common -Apply -SizingOnly *>&1 | Out-String) } | Should -Not -Throw
        $LASTEXITCODE | Should -Be 0
        $global:FakeAz.SqlPatches.Count | Should -Be 0
    }
}

Describe 'setup SAVES where the containers live, so later updates find them (#166)' {
    # Until 2026-09-30 nothing wrote SI_Bootstrap_*: the hook said "no container hosting is configured",
    # exited 0, and a container install stayed on its old image forever -- with no error anywhere.

    BeforeAll {
        # Read a config file the way the hook does: dot-sourced in a child scope, only the names it needs.
        function script:Read-HostingGlobals([string]$Path) {
            & {
                . $Path
                $h = @{}
                foreach ($n in 'SI_Bootstrap_ResourceGroupName', 'SI_Bootstrap_AcrName', 'SI_Bootstrap_SubscriptionId',
                               'SI_Bootstrap_EnvName', 'SI_Bootstrap_Location', 'SI_WorkspaceResourceId', 'SI_Keep') {
                    $v = Get-Variable -Name $n -Scope Global -ValueOnly -ErrorAction SilentlyContinue
                    if ($null -ne $v) { $h[$n] = $v }
                    Remove-Variable -Name $n -Scope Global -ErrorAction SilentlyContinue
                }
                $h
            }
        }
        function script:New-TempDir {
            $d = Join-Path ([IO.Path]::GetTempPath()) ('si166-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
            New-Item -ItemType Directory -Force $d | Out-Null
            $d
        }
        # A throwaway copy of the hook, so the real config is never touched. Its own tree = its own tag.
        function script:New-HookCopy {
            $d = New-TempDir
            New-Item -ItemType Directory -Force (Join-Path $d 'setup\_shared'), (Join-Path $d 'config') | Out-Null
            Copy-Item $script:Updater (Join-Path $d 'setup\Invoke-SIContainerUpdate.ps1')
            Copy-Item (Join-Path $script:SIRoot 'setup\_shared\SI-ContainerUpdate.ps1') (Join-Path $d 'setup\_shared\')
            foreach ($lib in $script:HookLibs) { Copy-Item (Join-Path $script:SIRoot ('setup\_shared\' + $lib)) (Join-Path $d 'setup\_shared\') }
            # framework ACA-WRITE-API-1: SI-UpdateRest.ps1 loads its write check from engine/_shared (shipped beside it everywhere)
            New-Item -ItemType Directory -Force (Join-Path $d 'engine\_shared') | Out-Null; Copy-Item (Join-Path $script:SIRoot 'engine\_shared\SI-AcaWriteApi.ps1') (Join-Path $d 'engine\_shared\')
            Copy-Item (Join-Path $script:SIRoot 'VERSION') $d
            $d
        }
        $script:Keep = ('$global:SI_Keep = ' + "'yes'" + "`r`n")
    }

    It 'the block round-trips: every value reads back exactly, including a quote, and empty values are left out' {
        $rg = 'rg-o' + [char]0x27 + 'brien'
        $b = Get-SIContainerHostingBlock -SubscriptionId 'sub-1' -ResourceGroupName $rg -AcrName 'acr1' -EnvName '' -Location 'westeurope'
        $b | Should -Not -Match 'SI_Bootstrap_EnvName'
        $d = New-TempDir
        try {
            $f = Join-Path $d 'c.ps1'
            [IO.File]::WriteAllText($f, $b, [Text.UTF8Encoding]::new($true))
            $g = Read-HostingGlobals $f
            $g.SI_Bootstrap_ResourceGroupName | Should -BeExactly $rg
            $g.SI_Bootstrap_AcrName | Should -BeExactly 'acr1'
            $g.SI_Bootstrap_SubscriptionId | Should -BeExactly 'sub-1'
            $g.SI_Bootstrap_Location | Should -BeExactly 'westeurope'
        } finally { Remove-Item -Recurse -Force $d }
    }

    It 'appends to an existing config and leaves every other byte alone; a re-run replaces, never duplicates' {
        $orig = $script:Keep + "# customer comment`r`n"
        $one = Merge-SIContainerHostingBlock -Text $orig -Block (Get-SIContainerHostingBlock -SubscriptionId 's' -ResourceGroupName 'rg-a' -AcrName 'acra')
        $one.StartsWith($orig) | Should -BeTrue
        $two = Merge-SIContainerHostingBlock -Text $one -Block (Get-SIContainerHostingBlock -SubscriptionId 's' -ResourceGroupName 'rg-b' -AcrName 'acrb')
        $two.StartsWith($orig) | Should -BeTrue
        ([regex]::Matches($two, 'container hosting -- written by setup')).Count | Should -Be 1
        $two | Should -Match 'rg-b'
        $two | Should -Not -Match 'rg-a'
        (Merge-SIContainerHostingBlock -Text $two -Block (Get-SIContainerHostingBlock -SubscriptionId 's' -ResourceGroupName 'rg-b' -AcrName 'acrb')) | Should -BeExactly $two
    }

    It 'two hand-copied blocks collapse into one' {
        $b = Get-SIContainerHostingBlock -SubscriptionId 's' -ResourceGroupName 'rg-a' -AcrName 'acra'
        $twice = "x`r`n" + $b + "`r`n" + "y`r`n" + $b + "`r`n"
        $m = Merge-SIContainerHostingBlock -Text $twice -Block (Get-SIContainerHostingBlock -SubscriptionId 's' -ResourceGroupName 'rg-c' -AcrName 'acrc')
        ([regex]::Matches($m, 'container hosting -- written by setup')).Count | Should -Be 1
        $m | Should -Match '^x'
        $m | Should -Match 'y'
        $m | Should -Match 'rg-c'
    }

    It 'saving writes UTF-8 with a BOM, keeps a backup, keeps non-ASCII values, and does not rewrite an unchanged file' {
        $d = New-TempDir
        try {
            $f = Join-Path $d 'SecurityInsight.custom.ps1'
            $nonAscii = [string][char]0xE6 + [char]0xF8 + [char]0xE5
            [IO.File]::WriteAllText($f, ('$global:SI_Keep = ' + "'" + $nonAscii + "'`r`n"), [Text.UTF8Encoding]::new($true))
            $r = Save-SIContainerHostingConfig -ConfigPath $f -SubscriptionId 's' -ResourceGroupName 'rg' -AcrName 'acr'
            $r.Changed | Should -BeTrue
            Test-Path -LiteralPath $r.Backup | Should -BeTrue
            $bytes = [IO.File]::ReadAllBytes($f)
            ($bytes[0], $bytes[1], $bytes[2]) -join ',' | Should -Be '239,187,191'
            (Read-HostingGlobals $f).SI_Keep | Should -BeExactly $nonAscii
            (Save-SIContainerHostingConfig -ConfigPath $f -SubscriptionId 's' -ResourceGroupName 'rg' -AcrName 'acr').Changed | Should -BeFalse
        } finally { Remove-Item -Recurse -Force $d }
    }

    It 'DATA-SI3-B004: -Save records the containers in the install''s DATABASE (never a file); a run without them is a clean no-op' {
        $d = New-HookCopy
        try {
            $hook = Join-Path $d 'setup\Invoke-SIContainerUpdate.ps1'
            $tag  = Get-SIContainerImageTag -Version ((Get-Content -Raw (Join-Path $d 'VERSION')).Trim()) -ContentHash (Get-SIContainerContentHash -SolutionRoot $d)
            # nothing given: no container hosting -- nothing changed, exit 0
            New-FakeState -Jobs @{ 'caj-si-endpoint' = 'regexample.azurecr.io/si-orchestrator:old' } -Tags @($tag)
            & $hook -Apply *> $null
            $LASTEXITCODE | Should -Be 0
            $global:FakeAz.Jobs['caj-si-endpoint'] | Should -Be 'regexample.azurecr.io/si-orchestrator:old'
            # -Save: into the database (the tests' seam records it)
            $global:SI_UpdateTestSaved = New-Object System.Collections.Generic.List[object]; $global:SI_UpdateTestSettings = @{}
            & $hook @script:Common -Save *> $null
            $LASTEXITCODE | Should -Be 0
            $global:SI_UpdateTestSaved.Count | Should -Be 1
            $global:SI_UpdateTestSaved[0].AcrName | Should -Be 'acrx'
            Test-Path -LiteralPath (Join-Path $d 'config\SecurityInsight.custom.ps1') | Should -BeFalse -Because 'no settings file is written'
            # the update with the install's names rolls the job
            New-FakeState -Jobs @{ 'caj-si-endpoint' = 'regexample.azurecr.io/si-orchestrator:old' } -Tags @($tag)
            & $hook @script:Common -Apply *> $null
            $LASTEXITCODE | Should -Be 0
            $global:FakeAz.Jobs['caj-si-endpoint'] | Should -Be ('regexample.azurecr.io/si-orchestrator:' + $tag)
            @(Get-ArmCallsOutsideSubscription).Count | Should -Be 0
        } finally { Remove-Item -Recurse -Force $d; Remove-Variable -Name SI_UpdateTestSaved -Scope Global -ErrorAction SilentlyContinue; $global:SI_UpdateTestSettings = @{} }
    }
    It '-Save with nothing to save is refused, not silently a no-op' {
        $d = New-HookCopy
        try {
            { & (Join-Path $d 'setup\Invoke-SIContainerUpdate.ps1') -Save *> $null } | Should -Throw '*-Save needs*'
        } finally { Remove-Item -Recurse -Force $d }
    }

    It 'WIRING (DATA-SI3-B004): the container location is saved in the install''s database -- the guided install and -Save' {
        foreach ($f in 'setup\_shared\SI-GuidedInstall.ps1', 'setup\Invoke-SIContainerUpdate.ps1') {
            $src = Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot $f)
            $code = (($src -split "`r?`n") | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
            $code | Should -Match 'Save-SIContainerHostingSql' -Because "$f must save the container location in the database"
        }
        Test-Path -LiteralPath (Join-Path $script:SIRoot 'setup\ConfigWizard\backend\Initialize-SIContainerInfra.ps1') | Should -BeFalse -Because 'DATA-SI3-B007: the server-install route is retired'
    }
}

Describe '3.1.116: the update checks its registry BEFORE anything changes (the updated updater accepts only the one the install record names, in the install''s own resource group)' {
    BeforeAll {
        # the install record behind the script's Pester-gated seam: the settings move's one-key merge, in memory
        function script:New-RegistryStore([string]$Value = '', [switch]$NoReadBack, [switch]$Unreadable) {
            $st = [pscustomobject]@{ Value = $Value; Merges = (New-Object System.Collections.Generic.List[string]); NoReadBack = [bool]$NoReadBack; Unreadable = [bool]$Unreadable; CallsAtMerge = @() }
            $inv = {
                param([string]$sql, $p, [string]$mode)
                if ($st.Unreadable) { throw 'the database is waking' }
                if ($sql -match 'JSON_MODIFY') {
                    $k = ([string]$p['Key']).Substring(2); $st.Merges.Add(('{0}={1}' -f $k, $p['KeyValue'])); $st.CallsAtMerge = @($global:AzCalls)
                    if (-not $st.NoReadBack) { $o = if ($st.Value) { $st.Value | ConvertFrom-Json } else { [pscustomobject]@{} }; $o | Add-Member -NotePropertyName $k -NotePropertyValue ([string]$p['KeyValue']) -Force; $st.Value = ($o | ConvertTo-Json -Compress) }
                    return
                }
                if ($sql -match "N'InstallNames'" -and $st.Value) { return , @([pscustomobject]@{ Value = $st.Value }) }
                , @()
            }.GetNewClosure()
            [pscustomobject]@{ Name = 'fake'; Invoke = $inv; State = $st }
        }
        $script:RegJobs = { @{ 'caj-si-endpoint' = 'regexample.azurecr.io/si-orchestrator:old'; 'caj-si-updater' = 'regexample.azurecr.io/si-updater:old' } }
        function script:Invoke-RegUpdate([hashtable]$With = @{}, $Store, [hashtable]$Jobs, [hashtable]$JobEnv, [switch]$NoApply) {
            New-FakeState -Jobs $(if ($Jobs) { $Jobs } else { & $script:RegJobs }) -Tags @($script:Tag)
            if ($JobEnv) { $global:FakeAz.JobEnv = $JobEnv }
            $global:SI_UpdateTestSettings = @{}; if ($Store) { $global:SI_UpdateTestSettings['(installstore)'] = $Store }
            $global:SI_UpdateFailures = New-Object System.Collections.Generic.List[object]
            $a = @{} + $script:Common; $a.AcrName = 'acrsix'; foreach ($k in $With.Keys) { $a[$k] = $With[$k] }
            if (-not $NoApply) { $a.Apply = $true }
            $err = ''
            $out = try { & $script:Updater @a *>&1 | Out-String } catch { $err = "$_"; '' }
            [pscustomobject]@{ Code = $LASTEXITCODE; Out = $out; Error = $err; Fail = @($global:SI_UpdateFailures | ForEach-Object { $_ }); Rolled = ($global:FakeAz.Jobs['caj-si-endpoint'] -eq $script:NewImage)
                               Changes = @($global:AzCalls | Where-Object { $_ -match '^(PUT|PATCH|DELETE) ' -or $_ -match '^POST https://management' }) }
        }
        function script:Assert-RegHeld($R, [string]$Code, [string]$Text, $Store) {
            $R.Error | Should -BeExactly ''
            $R.Code | Should -Be 1 -Because $R.Out
            @($R.Fail).Count | Should -Be 1; $R.Fail[0].Step | Should -Be 'roll'; $R.Fail[0].Code | Should -Be $Code
            $R.Fail[0].Text | Should -Match '^the update is held: '; $R.Fail[0].Text | Should -Match $Text
            $R.Rolled | Should -BeFalse; @($R.Changes).Count | Should -Be 0 -Because ('nothing is built or changed: ' + ($R.Changes -join ' | '))
            if ($Store) { $Store.State.Merges.Count | Should -Be 0 -Because 'a held update writes nothing into the record' }
        }
    }
    AfterEach { $global:SI_UpdateTestSettings = @{}; Remove-Variable -Name SI_UpdateTestSaved, SI_UpdateFailures -Scope Global -ErrorAction SilentlyContinue }

    It 'a registry that is not in the install''s own resource group holds the update: <Name>' -TestCases @(
        @{ Name = 'another registry name'; With = @{ AcrName = 'acrother' } }
        @{ Name = 'another resource group'; With = @{ ResourceGroupName = 'rg-y' } }
        @{ Name = 'an image-only update'; With = @{ AcrName = 'acrother'; ImageOnly = $true } }
        @{ Name = 'a run by hand with -Force'; With = @{ AcrName = 'acrother'; Force = $true } }
    ) {
        param($Name, $With)
        $s = New-RegistryStore '{"acr":"acrsix"}'
        Assert-RegHeld (Invoke-RegUpdate -With $With -Store $s) 'si-upd-0831' "is not in the install's own resource group .*nothing was built or rolled; the install keeps the version it runs" $s
    }
    It '3.1.121 a registry in another resource group: <Name>' -TestCases @(
        @{ Name = 'the one every job pulls from: the update goes on'; All = @('acrelse|regexample.azurecr.io|rg-reg') }
        @{ Name = 'HELD, the same name with another address'; All = @('acrelse|acrelse.azurecr.io|rg-reg'); Text = 'is not in the install''s own resource group' }
        @{ Name = 'HELD, the jobs pull from two'; All = @('acrelse|regexample.azurecr.io|rg-reg'); Two = $true; Text = 'more than one' }
        @{ Name = '#1842 HELD, the updater''s own job names no registry'; All = @('acrelse|regexample.azurecr.io|rg-reg'); NoUpdater = $true; Text = 'the updater job''s own image does not name a registry' }
        @{ Name = 'no updater job at all: the update goes on'; All = @('acrelse|regexample.azurecr.io|rg-reg'); GoneUpdater = $true; Text = '' }
        @{ Name = 'HELD, the registries cannot be read'; All = 'refused'; Text = 'the registries of the subscription could not be read' }
    ) {
        param($Name, $All, $Two, $Text, $NoUpdater, $GoneUpdater)
        $global:SIFakeSubRegistries = $All; $s = New-RegistryStore '{"acr":"acrelse"}'
        $jobs = & $script:RegJobs; if ($Two) { $jobs['caj-si-identity'] = 'elsewhere.azurecr.io/si-orchestrator:old' }; if ($NoUpdater) { $jobs['caj-si-updater'] = 'mcr.microsoft.com/k8se/quickstart-jobs:latest' }; if ($GoneUpdater) { $jobs.Remove('caj-si-updater') }
        try {
            $r = Invoke-RegUpdate -With @{ AcrName = 'acrelse' } -Store $s -Jobs $jobs
            if ($Text) { Assert-RegHeld $r 'si-upd-0831' $Text $s; $r.Fail[0].Text | Should -Match 'SecurityInsight support puts it right; nothing is needed from you' }
            else { $r.Code | Should -Be 0 -Because ($r.Error + $r.Out); $r.Rolled | Should -BeTrue; $s.State.Merges.Count | Should -Be 0; $r.Out | Should -Match "'acrelse' is in the resource group 'rg-reg'" }
        } finally { $global:SIFakeSubRegistries = $null }
    }
    It '3.1.121 the record names a registry that is nowhere and every job pulls from this update''s own: it is recorded, before the roll; one that is there elsewhere = held' {
        $s = New-RegistryStore '{"acr":"acrgone","web":"x"}'
        $r = Invoke-RegUpdate -Store $s
        $r.Code | Should -Be 0 -Because ($r.Error + $r.Out); $r.Rolled | Should -BeTrue; @($s.State.Merges) | Should -Be @('acr=acrsix'); $r.Out | Should -Match 'it named acrgone, which was not found'
        $global:SIFakeSubRegistries = @('acrgone|acrgone.azurecr.io|rg-reg'); $s = New-RegistryStore '{"acr":"acrgone"}'
        try { Assert-RegHeld (Invoke-RegUpdate -Store $s) 'si-upd-0831' "the install record names is not in the install's own resource group" $s } finally { $global:SIFakeSubRegistries = $null }
    }
    It '-Save with such a registry saves nothing; -DetectOnly says the plan would be held and ends with 0' {
        $global:SI_UpdateTestSaved = New-Object System.Collections.Generic.List[object]
        $r = Invoke-RegUpdate -With @{ AcrName = 'acrother'; Save = $true } -NoApply
        $r.Code | Should -Be 1; $r.Fail[0].Code | Should -Be 'si-upd-0831'; $global:SI_UpdateTestSaved.Count | Should -Be 0
        $d = Invoke-RegUpdate -With @{ AcrName = 'acrother'; DetectOnly = $true }
        $d.Code | Should -Be 0 -Because $d.Error; @($d.Fail).Count | Should -Be 0; $d.Out | Should -Match 'the plan only -- on -Apply the update is held'; @($d.Changes).Count | Should -Be 0
    }
    It 'the record names the install''s registry: the update goes on and writes nothing into the record' {
        $s = New-RegistryStore '{"acr":"ACRSIX","web":"ca-si-management"}'
        $r = Invoke-RegUpdate -Store $s
        $r.Code | Should -Be 0 -Because ($r.Error + $r.Out); $r.Rolled | Should -BeTrue; $s.State.Merges.Count | Should -Be 0
    }
    It 'an install with no updater job is asked for no record (nothing reads one there)' {
        $r = Invoke-RegUpdate -Jobs @{ 'caj-si-endpoint' = 'regexample.azurecr.io/si-orchestrator:old' }
        $r.Code | Should -Be 0 -Because ($r.Error + $r.Out); $r.Rolled | Should -BeTrue
    }
    It 'FILL IN: the record names none, the registry is the install''s own and every job runs from it -- written once, read back, said in one line, before the roll' {
        $s = New-RegistryStore '{"web":"ca-si-management"}'
        $r = Invoke-RegUpdate -Store $s
        $r.Code | Should -Be 0 -Because ($r.Error + $r.Out); $r.Rolled | Should -BeTrue
        @($s.State.Merges) | Should -Be @('acr=acrsix')
        # 3.1.121: ... and the rest of THIS run reads the record as it is now (the process held the older one)
        $global:SI_InstallNames.acr | Should -BeExactly 'acrsix'; $global:SI_InstallNames.web | Should -BeExactly 'ca-si-management'
        ($s.State.Value | ConvertFrom-Json).web | Should -Be 'ca-si-management' -Because 'every other key is kept'
        @($s.State.CallsAtMerge | Where-Object { $_ -match '^PATCH |scheduleRun' }).Count | Should -Be 0
        @([regex]::Matches($r.Out, 'the install record names the container registry now: acrsix')).Count | Should -Be 1
        # the next update finds it: nothing written again
        (Invoke-RegUpdate -Store $s).Code | Should -Be 0; $s.State.Merges.Count | Should -Be 1
    }
    It '3.1.121: what the settings move recorded (a build pool, the workspace) is read into the process right after it, before the build; unreadable = held' {
        $u = [IO.File]::ReadAllText($script:Updater)
        $a = $u.IndexOf('$syncWhy = Sync-SIUpdateInstallRecord'); $a | Should -BeGreaterThan $u.IndexOf('$dm = Invoke-SIDataMovePreRoll'); $a | Should -BeLessThan $u.IndexOf("Step '2. BUILD'")
        $u.IndexOf('if ($syncWhy) { Stop-SIUpdateDataMoveHold -Code ''si-upd-0829''') | Should -BeGreaterThan $a
        $fn = [System.Management.Automation.Language.Parser]::ParseInput($u, [ref]$null, [ref]$null).Find({ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq 'Sync-SIUpdateInstallRecord' }, $true)
        $fn | Should -Not -BeNullOrEmpty
        $keep = $global:SI_InstallNames
        try {
            . ([scriptblock]::Create($fn.Extent.Text))
            function Get-SIUpdateRecordStore { [pscustomobject]@{ Invoke = { } } }
            function Get-SIDataMoveInstallRecord { param($Store) [pscustomobject]@{ web = 'ca'; acrAgentPool = 'pool-now' } }
            $global:SI_InstallNames = [pscustomobject]@{ web = 'ca' }
            Sync-SIUpdateInstallRecord | Should -BeExactly ''; $global:SI_InstallNames.acrAgentPool | Should -BeExactly 'pool-now'
            function Get-SIDataMoveInstallRecord { param($Store) throw 'timeout' }
            Sync-SIUpdateInstallRecord | Should -Match '^the update is held: .*timeout'; $global:SI_InstallNames.acrAgentPool | Should -BeExactly 'pool-now'
        } finally { $global:SI_InstallNames = $keep }
    }
    It 'FILL IN: not on -DetectOnly' {
        $s = New-RegistryStore '{"web":"x"}'
        $r = Invoke-RegUpdate -With @{ DetectOnly = $true } -Store $s
        $r.Code | Should -Be 0 -Because $r.Error; $s.State.Merges.Count | Should -Be 0; $r.Rolled | Should -BeFalse
    }
    It 'FILL IN: a value that does not read back holds the update before the roll (si-upd-0829)' {
        $s = New-RegistryStore '{"web":"x"}' -NoReadBack
        $r = Invoke-RegUpdate -Store $s
        $r.Code | Should -Be 1; $r.Fail[0].Code | Should -Be 'si-upd-0829'; $r.Fail[0].Text | Should -Match 'could not be recorded'; $r.Rolled | Should -BeFalse
    }
    It 'FILL IN only after nothing else holds: an update the settings move holds writes no registry into the record' {
        $s = New-RegistryStore '{"web":"x"}'
        # a job that carries a setting while the settings move has no database: step 1d holds
        $r = Invoke-RegUpdate -Store $s -JobEnv @{ 'caj-si-endpoint' = @{ SI_CFG_SI_Environment = 'x' } }
        Assert-RegHeld $r 'si-upd-0829' 'the settings move could not reach the database' $s
        # and the step itself sits after the last hold and before the build
        $u = [IO.File]::ReadAllText($script:Updater)
        $i = $u.IndexOf('Set-SIUpdateRecordedRegistry -Name $script:SIUpdateRegistryFill')
        $i | Should -BeGreaterThan $u.IndexOf('if ($noPtr.Count) { Stop-SIUpdateDataMoveHold')
        $i | Should -BeLessThan $u.IndexOf("Step '2. BUILD'")
        $u.IndexOf('Stop-SIUpdateDataMoveHold', $i + 400) | Should -Be -1 -Because 'no hold comes after it'
    }
    It 'HELD, nothing written: <Name>' -TestCases @(
        @{ Name = 'the record''s value is no registry name'; Record = '{"acr":"acr/../x"}'; Text = 'names is not a registry name' }
        @{ Name = 'the record names a registry that is nowhere and a job runs from another one'; Record = '{"acr":"acrother"}'; Other = $true; Text = "the install record names is not in the install's own resource group" }
        @{ Name = 'the jobs name different registries'; Record = '{"topologyMovedRelease":"3.1.115"}'; Env = @{ 'caj-si-updater' = @{ SI_UPDATER_ACR = 'acrsix' }; 'caj-si-endpoint' = @{ SI_UPDATER_ACR = 'acrother' } }; Text = 'the jobs name different ones' }
        @{ Name = 'the jobs name another registry'; Record = '{"topologyMovedRelease":"3.1.115"}'; Env = @{ 'caj-si-updater' = @{ SI_UPDATER_ACR = 'acrother' } }; Text = 'the jobs name another one than this update uses' }
        @{ Name = 'the jobs name no valid registry'; Record = '{"web":"x"}'; Env = @{ 'caj-si-updater' = @{ SI_UPDATER_ACR = 'a/b' } }; Text = 'the one the jobs name is not a registry name' }
        @{ Name = 'a job runs its image from another registry'; Record = '{"web":"x"}'; Other = $true; Text = 'the jobs run their images from another one' }
    ) {
        param($Name, $Record, $Env, $Other, $Text)
        $s = New-RegistryStore $Record
        $jobs = & $script:RegJobs; if ($Other) { $jobs['caj-si-identity'] = 'elsewhere.azurecr.io/si-orchestrator:old' }
        Assert-RegHeld (Invoke-RegUpdate -Store $s -Jobs $jobs -JobEnv $Env) 'si-upd-0831' $Text $s
    }
    It 'HELD: no database configured (si-upd-0831); a record that cannot be read (si-upd-0829)' {
        Assert-RegHeld (Invoke-RegUpdate) 'si-upd-0831' 'no database is configured' $null
        $s = New-RegistryStore -Unreadable
        Assert-RegHeld (Invoke-RegUpdate -Store $s) 'si-upd-0829' 'the install record could not be read' $s
    }
    It 'WIRING: the settings move is told the place this update runs in' {
        [IO.File]::ReadAllText($script:Updater) | Should -Match ([regex]::Escape('$dmPlace.Place = [ordered]@{ jobsSubscriptionId = $sub; jobsResourceGroup = $target.ResourceGroupName; acr = [string]$acr.Name }'))
    }
}

Describe 'DATA-SI3-B011: no database, no update -- a pointer not known or a database that cannot be read HOLDS it' {
    AfterEach { $global:SI_UpdateTestSettings = @{}; foreach ($n in 'SI_UPDATER_PRO_SQL_SERVER', 'SI_UPDATER_PRO_SQL_DATABASE') { [Environment]::SetEnvironmentVariable($n, $null) } }
    It 'no pointer (none on the job, none given): exit 1, one hold line, the failure on the run report -- nothing built, nothing rolled' {
        Remove-Variable -Name SI_UpdateTestSettings -Scope Global -ErrorAction SilentlyContinue
        $global:SI_UpdateFailures = New-Object System.Collections.Generic.List[object]
        New-FakeState -Jobs @{ 'caj-si-endpoint' = 'regexample.azurecr.io/si-orchestrator:old' } -Tags @()
        $out = (& $script:Updater @script:Common -Apply *>&1 | Out-String)
        $LASTEXITCODE | Should -Be 1
        $out | Should -Match 'the update is held: the install''s database is not known'
        @($global:SI_UpdateFailures | Where-Object { $_.Text -match 'the update is held' }).Count | Should -Be 1
        @($global:AzCalls | Where-Object { $_ -match 'scheduleRun|listBuildSourceUploadUrl' -or $_ -like 'PATCH *' }).Count | Should -Be 0
        $global:FakeAz.Jobs['caj-si-endpoint'] | Should -Be 'regexample.azurecr.io/si-orchestrator:old'
    }
    It 'a pointer whose database cannot be read: exit 1, the hold names the database -- never fallback values' {
        Remove-Variable -Name SI_UpdateTestSettings -Scope Global -ErrorAction SilentlyContinue
        New-FakeState -Jobs @{ 'caj-si-endpoint' = 'regexample.azurecr.io/si-orchestrator:old' } -Tags @()
        $out = (& $script:Updater @script:Common -SqlServer 'sql-si-nowhere' -SqlDatabase 'sqldb-si-pro' -Apply *>&1 | Out-String)
        $LASTEXITCODE | Should -Be 1
        $out | Should -Match 'the update is held: (its database sql-si-nowhere|no sign-in for the install''s database)'
        @($global:AzCalls | Where-Object { $_ -match 'scheduleRun' -or $_ -like 'PATCH *' }).Count | Should -Be 0
    }
    It 'WIRING: the hold sits before the build, and no step reads a default when the database was not read' {
        $code = (((Get-Content -Raw -LiteralPath $script:Updater) -split "`r?`n") | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
        $code.IndexOf('the update is held: {0}') | Should -BeGreaterThan 0
        # (the overlay publish went with the file route, DATA-SI3-B004: the settings move's step 1d, before the build, is the next step)
        $code.IndexOf('the update is held: {0}') | Should -BeLessThan $code.IndexOf("Step '1d. SETTINGS MOVE")
        $code.IndexOf('the update is held: {0}') | Should -BeLessThan $code.IndexOf('si-upd-0829')
        $code.IndexOf('si-upd-0829') | Should -BeLessThan $code.IndexOf("Step '1d. SETTINGS MOVE")
        $code | Should -Not -Match 'each step uses its own default'
    }
}

Describe 'a VM that manages container hosting: sign-in and a stable tag (#178)' {
    It 'not signed in: a clear line naming the cause, exit 1, and nothing is built or rolled' {
        New-FakeState -Jobs @{ 'caj-si-endpoint' = 'regexample.azurecr.io/si-orchestrator:old' } -Tags @($script:Tag)
        $global:FakeAz.NotSignedIn = $true
        $out = (& $script:Updater @script:Common -Apply *>&1 | Out-String)
        $LASTEXITCODE | Should -Be 1
        $out | Should -Match 'cannot reach Azure with access to subscription'
        @($global:AzCalls | Where-Object { $_ -like '*scheduleRun*' -or $_ -like 'PATCH *' }).Count | Should -Be 0
    }
    It 'the community launchers do not change the image tag (the VM sync does not carry them; a release archive does)' {
        $d = Join-Path ([IO.Path]::GetTempPath()) ('si178-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        try {
            New-Item -ItemType Directory -Force (Join-Path $d 'engine'), (Join-Path $d 'launcher\endpoint') | Out-Null
            Set-Content -LiteralPath (Join-Path $d 'engine\x.ps1') -Value 'engine'
            Set-Content -LiteralPath (Join-Path $d 'launcher\endpoint\launcher.internal-vm.ps1') -Value 'internal'
            $h1 = Get-SIContainerContentHash -SolutionRoot $d
            Set-Content -LiteralPath (Join-Path $d 'launcher\endpoint\launcher.community-vm.ps1') -Value 'community'
            Get-SIContainerContentHash -SolutionRoot $d | Should -Be $h1
            Set-Content -LiteralPath (Join-Path $d 'engine\x.ps1') -Value 'engine changed'
            Get-SIContainerContentHash -SolutionRoot $d | Should -Not -Be $h1
        } finally { Remove-Item -Recurse -Force $d }
    }
}

Describe 'container setup works in ONE subscription, named explicitly on every az call (live 2026-10-02)' {
    # Measured: setup read the Az PowerShell context (one subscription) while every az call ran unqualified against
    # az's own default (another) -- and step 0 died on `.Trim()` of an az stderr warning.
    It 'the install''s config decides: saved hosting, then SI_AzSubscriptionId, then the workspace id; the Az context last' {
        (Resolve-SIBootstrapSubscription -Globals @{ SI_Bootstrap_SubscriptionId = 'saved'; SI_AzSubscriptionId = 'cfg' } -ContextSubscriptionId 'ctx').SubscriptionId | Should -Be 'saved'
        (Resolve-SIBootstrapSubscription -Globals @{ SI_AzSubscriptionId = 'cfg' } -ContextSubscriptionId 'ctx').Source | Should -Be 'SI_AzSubscriptionId'
        (Resolve-SIBootstrapSubscription -Globals @{ SI_WorkspaceResourceId = '/subscriptions/ws-sub/resourceGroups/r/x' } -ContextSubscriptionId 'ctx').SubscriptionId | Should -Be 'ws-sub'
        (Resolve-SIBootstrapSubscription -ContextSubscriptionId 'ctx').Source | Should -Be 'the signed-in Azure context'
        (Resolve-SIBootstrapSubscription).SubscriptionId | Should -BeNullOrEmpty
    }
    It 'an explicit -SubscriptionId (the guided install''s own answer) wins over every global (live 2026-10-06: ring 1''s was used)' {
        $r = Resolve-SIBootstrapSubscription -Globals @{ SI_Bootstrap_SubscriptionId = 'saved'; SI_AzSubscriptionId = 'ring1' } -ContextSubscriptionId 'ctx' -Explicit ' mine '
        $r.SubscriptionId | Should -Be 'mine'
        $r.Source | Should -Be 'the -SubscriptionId parameter'
        $b = Get-Content -Raw (Join-Path $script:SIRoot 'Bootstrap-ContainerAppJob.ps1')
        $b | Should -Match '\[Parameter\(\)\]\[string\]\$SubscriptionId'
        $b | Should -Match '-ContextSubscriptionId \$azCtxSubId -Explicit \$SubscriptionId'
        $b | Should -Not -Match '\[string\]\$ConfigPath' -Because 'DATA-SI3-B004: Bootstrap reads no settings file -- its settings are parameters'
        $b | Should -Match '\[hashtable\]\$Settings'
    }
    It 'every subscription-scoped az call gets --subscription; directory / REST / account calls do not; one already named is kept' {
        @(Add-SIAzSubscriptionArg -AzArgs @('containerapp', 'job', 'list') -SubscriptionId 's1')[-2..-1] | Should -Be @('--subscription', 's1')
        @(Add-SIAzSubscriptionArg -AzArgs @('provider', 'show', '--namespace', 'Microsoft.App') -SubscriptionId 's1') | Should -Contain '--subscription'
        foreach ($v in 'ad', 'rest', 'account') { @(Add-SIAzSubscriptionArg -AzArgs @($v, 'x') -SubscriptionId 's1') | Should -Not -Contain '--subscription' }
        @(Add-SIAzSubscriptionArg -AzArgs @('acr', 'show', '--subscription', 'mine') -SubscriptionId 's1' | Where-Object { $_ -eq '--subscription' }).Count | Should -Be 1
    }
    It 'WIRING -- setup resolves the subscription once, sets the REST sign-in to it, and every ARM call names it (#521: no az wrapper left)' {
        $b = Get-Content -Raw (Join-Path $script:SIRoot 'Bootstrap-ContainerAppJob.ps1')
        $b | Should -Not -Match '\$subId\s*=\s*\(Get-(SISetup)?Az(ure)?Context\)\.Subscription\.Id'
        $b | Should -Match '\$subPick = Resolve-SIBootstrapSubscription'
        $b | Should -Match 'Set-SIAzContext -Subscription \$subId'
        $b | Should -Not -Match 'Invoke-Az\b|Invoke-SIAzCliJson'
        $b.IndexOf('$script:SIBootstrapSubscriptionId = $subId') | Should -BeLessThan $b.IndexOf('Get-SIResourceProvider -ProviderNamespace $rp -SubscriptionId $subId')
        $b | Should -Match 'Get-SIContainerAppJob -ResourceGroupName \$ResourceGroupName -Name \$jobName -SubscriptionId \$subId'
    }
    It 'a managed-identity job pulls AS the identity; admin credentials otherwise; a disabled admin is a clear refusal (live 2026-10-02: null-index crash)' {
        @(Get-SIRegistryPullArgs -Mode 'ManagedIdentity' -IdentityResourceId '/sub/x/uami') | Should -Be @('--registry-identity', '/sub/x/uami')
        { Get-SIRegistryPullArgs -Mode 'ManagedIdentity' -IdentityResourceId '' } | Should -Throw '*could not pull*'
        @(Get-SIRegistryPullArgs -Mode 'Secret' -AdminCredential ([pscustomobject]@{ username = 'u'; passwords = @([pscustomobject]@{ value = 'p' }) })) | Should -Be @('--registry-username', 'u', '--registry-password', 'p')
        { Get-SIRegistryPullArgs -Mode 'Secret' -AdminCredential $null -AcrName 'acr1' } | Should -Throw "*'acr1' gives no admin credentials*"
        # the way on is the managed identity, and only that
        $said = ''; try { $null = Get-SIRegistryPullArgs -Mode 'Secret' -AdminCredential $null -AcrName 'acr1' } catch { $said = "$($_.Exception.Message)" }
        $said | Should -Match '-UseManagedIdentity'
        $said | Should -Not -Match '(?i)\benable\b|turn(ed)? on'
        $b = Get-Content -Raw (Join-Path $script:SIRoot 'Bootstrap-ContainerAppJob.ps1')
        $b | Should -Not -Match "--registry-password',\`$acrPass"
        # the worker pulls with its job's arguments ($engRegistry: the collection's, or asset tagging's own identity, #236); the producer with the collection's;
        # #742: a Risk Analysis job's queue worker (caj-si-raworker-*) runs the same engine and pulls exactly as its job does
        @([regex]::Matches($b, '\+= \$registryAuthArgs')).Count | Should -Be 1
        @([regex]::Matches($b, '\+= \$engRegistry')).Count | Should -Be 2
        $b | Should -Match '\$createArgs \+= \$engRegistry'
        $b | Should -Match '\$raWorkerArgs \+= \$engRegistry'
        $b | Should -Match '\$engRegistry = if \(\$isAssetTagging\) \{ \$taggingRegistryArgs \} else \{ \$registryAuthArgs \}'
        $b | Should -Match ([regex]::Escape("`$upd['RegistryServer'] = [string]`$acr.loginServer; `$upd['RegistryIdentity'] = [string]`$engAuth.IdentityResourceId"))
        $b | Should -Match '-AcrRegistryId'
    }
}

Describe 'no settings file is read by the update (DATA-SI3-B004; #182 retired with it)' {
    It 'the update script loads no config file and the unattended sample is gone' {
        $code = (((Get-Content -Raw -LiteralPath $script:Updater) -split "`r?`n") | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
        $code | Should -Not -Match 'SecurityInsight\.custom\.ps1'
        Test-Path -LiteralPath (Join-Path $script:SIRoot 'config\setup-unattended.sample.json') | Should -BeFalse
    }}
