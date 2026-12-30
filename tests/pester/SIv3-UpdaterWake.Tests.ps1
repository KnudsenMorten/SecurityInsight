#Requires -Version 7.2
# SI-TestScope: PrivateRepo -- the queue start of the jobs that run as another identity (vendor setup + updater + engine)
<#
    SecurityInsight -- THE QUEUE START (owner decision d9d532f5 "A) Queue start - the existing wake pattern"; framework
    RIGHTS-1 7b; Invardia's three conditions 2026-12-11; the 3.1.91 security review's should-fix items). Part A: the updater,
    the image check and dbinit. What must hold:
      (1) THE CHECK (container\updater\_shared\SI-WakeValidate.ps1, pwsh 7 only): the allow-list is exactly the reviewed table;
          a message may only START the queue's own job, "values" may only PICK one of the fixed choices; every name is matched
          case-sensitively and returned canonical; every other message is refused, each with its own reason;
      (2) THE RECEIVER (SI-UpdaterWake.ps1): delete first and never start what was not deleted; one line per message; only the
          chosen values; one start per job and mode per execution; a request id answered once; only an updater job name;
          its REAL start path (Invoke-SIUpdaterWakeRun) through a fake ARM and a fake queue;
      (3) THE SETUP (setup\_shared\SI-UpdaterWakeSetup.ps1): the condition (only si-wake-* and si-support-query), written only
          where there is none; the read-back finding (si-upd-0811) with its residual; the receiver pinned to the release's
          digest; the start-override check of the executions (si-upd-0812); the receiver's two roles only READ by the updater
          ("waiting for Invardia's grant") and granted only by the installer; the state where the engine may not write;
      (4) THE SENDER (engine\_shared\SI-WakeSend.ps1) agrees with the receiver;
      (5) THE WIRING (the updater, the runner, the heartbeat, the job requests, the installer, the catalogue, the schema).
    OFFLINE: ARM and the queues are fakes. NO EMOJI IN THIS FILE.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'container\updater\_shared\SI-WakeValidate.ps1')
    . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterWake.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-UpdaterStart.ps1')
    . (Join-Path $script:SIRoot 'setup\_shared\SI-UpdaterWakeSetup.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-WakeSend.ps1')
    . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterChannel.ps1')
    $script:Now = [datetime]::SpecifyKind([datetime]'2026-12-11T12:00:00', 'Utc')
    $script:Fresh = $script:Now.AddMinutes(-2)
    function script:Msg([string]$Json, [string]$Queue = 'si-wake-updater', $At = $script:Fresh) { ConvertFrom-SIWakeMessage -Queue $Queue -Text $Json -InsertedUtc $At -NowUtc $script:Now }
    $script:Sub = '00000000-0000-0000-0000-000000000001'; $script:Rg = 'rg-si-test'; $script:Acct = 'stsitest01'
    $script:Engine = 'aaaaaaaa-0000-0000-0000-00000000000e'; $script:Upd = 'bbbbbbbb-0000-0000-0000-00000000000b'
    $script:RgId = "/subscriptions/$($script:Sub)/resourceGroups/$($script:Rg)"
    $script:AcctScope = "$($script:RgId)/providers/Microsoft.Storage/storageAccounts/$($script:Acct)"
    $script:UpdId = "$($script:RgId)/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-si-updater"
    $script:Digest = 'sha256:' + ('b' * 64)
    $script:Pinned = 'crsi.azurecr.io/si-updater@' + $script:Digest
    function script:New-WKUpdaterJob([string]$Image = 'crsi.azurecr.io/si-updater:v3.1.91-abcdef123456', [string[]]$Command = @(), [switch]$Cert) {
        # what setup\Install-SIUpdaterJob.ps1 step 3 writes: managed identity mode by default; -Cert = certificate mode (the
        # service principal's client id, SI_UPDATER_CERT_PFX_B64 a reference to the Key Vault secret cert-pfx; the managed
        # identity is attached for that reference only)
        $envL = @([pscustomobject]@{ name = 'SI_UPDATER_TENANT_ID'; value = '11111111-2222-3333-4444-555555555555' }, [pscustomobject]@{ name = 'SI_UPDATER_CLIENT_ID'; value = $(if ($Cert) { '99999999-1111-2222-3333-444444444444' } else { 'c-upd' }) },
            [pscustomobject]@{ name = 'SI_UPDATER_SUBSCRIPTION_ID'; value = $script:Sub }, [pscustomobject]@{ name = 'SI_UPDATER_RESOURCE_GROUP'; value = $script:Rg }, [pscustomobject]@{ name = 'SI_UPDATER_ACR'; value = 'crsi' },
            [pscustomobject]@{ name = 'SI_UPDATER_BLOCK'; value = 'pro' }, [pscustomobject]@{ name = 'SI_UPDATER_KEY_VAULT'; value = 'kv-si' }, [pscustomobject]@{ name = 'SI_UPDATER_SOURCE'; value = 'invardia' },
            [pscustomobject]@{ name = 'SI_UPDATER_RING'; value = '1' }, [pscustomobject]@{ name = 'SI_UPDATER_WEB_APP'; value = 'ca-si-management' }, [pscustomobject]@{ name = 'SI_UPDATER_MCP_APP'; value = 'ca-si-mcp' },
            [pscustomobject]@{ name = 'SI_UPDATER_JOB_NAME'; value = 'caj-si-updater' })
        $envL = @($envL) + $(if ($Cert) { @([pscustomobject]@{ name = 'SI_UPDATER_CERT_PFX_B64'; secretRef = 'cert-pfx' }) } else { @([pscustomobject]@{ name = 'SI_UPDATER_AUTH'; value = 'ManagedIdentity' }) })
        $c0 = [ordered]@{ name = 'updater'; image = $Image; env = $envL }
        if ($Command.Count) { $c0.command = $Command }
        $ua = [ordered]@{}; $ua[$script:UpdId] = [pscustomobject]@{ principalId = $script:Upd; clientId = 'c-upd' }
        [pscustomobject]@{ name = 'caj-si-updater'; location = 'westeurope'; tags = [pscustomobject]@{ 'si-installed' = '3.1.91'; 'si-installed-commit' = 'abcdef1234567890aa' }
            identity = [pscustomobject]@{ type = 'UserAssigned'; userAssignedIdentities = [pscustomobject]$ua }
            properties = [pscustomobject]@{ environmentId = "$($script:RgId)/providers/Microsoft.App/managedEnvironments/cae-si"; provisioningState = 'Succeeded'
                configuration = [pscustomobject]@{ triggerType = 'Schedule'; registries = @([pscustomobject]@{ server = 'crsi.azurecr.io'; identity = $script:UpdId })
                                                   secrets = @(if ($Cert) { [pscustomobject]@{ name = 'cert-pfx'; keyVaultUrl = 'https://kv-si.vault.azure.net/secrets/si-updater-cert'; identity = $script:UpdId } }) }
                template = [pscustomobject]@{ containers = @([pscustomobject]$c0) } } }
    }
    # what the converge reads through ARM in the install's resource group (the TRUSTED side of the updater job's compare)
    function script:New-WKTrusted {
        @{ SubscriptionId = $script:Sub; ResourceGroup = $script:Rg; JobName = 'caj-si-updater'; IdentityId = $script:UpdId; ClientIds = @('c-upd')
           LoginServer = 'crsi.azurecr.io'; AcrName = 'crsi'; Vaults = @([pscustomobject]@{ name = 'kv-si'; uri = 'https://kv-si.vault.azure.net/' }); SqlServers = @([pscustomobject]@{ name = 'sql-si'; fqdn = ('sql-si' + '.database.windows.net'); id = "$($script:RgId)/providers/Microsoft.Sql/servers/sql-si" }) }
    }
    function script:New-WKFlowJob {
        $ua = [ordered]@{}; $ua["$($script:RgId)/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-si-engine"] = [pscustomobject]@{ principalId = $script:Engine; clientId = 'c-eng' }
        [pscustomobject]@{ name = 'caj-si-flow'; identity = [pscustomobject]@{ type = 'UserAssigned'; userAssignedIdentities = [pscustomobject]$ua }
            properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'flow'; env = @([pscustomobject]@{ name = 'SI_STORAGE_ACCOUNT'; value = $script:Acct }) }) } } }
    }
    function script:New-WKAssign([string]$Scope, [string]$Principal, [string]$Role, [string]$Name = '', [string]$Condition = '') {
        $p = [ordered]@{ roleDefinitionId = "/subscriptions/$($script:Sub)/providers/Microsoft.Authorization/roleDefinitions/$Role"; principalId = $Principal; scope = $Scope }
        if ($Condition) { $p.condition = $Condition; $p.conditionVersion = '2.0' }
        [pscustomobject]@{ name = $(if ($Name) { $Name } else { [guid]::NewGuid().ToString() }); properties = [pscustomobject]$p }
    }
    function script:Get-WKQueueScope([string]$Q) { Get-SIUpdaterWakeQueueScope -SubscriptionId $script:Sub -ResourceGroup $script:Rg -StorageAccount $script:Acct -Queue $Q }
    # the receiver's two roles as Invardia's Support app gives them (one per queue, at the queue)
    function script:Get-WKReceiverGrants {
        $r = (Get-SIUpdaterWakeSetupContract).Roles
        @(foreach ($q in (Get-SIUpdaterWakeSetupContract).Queues) { New-WKAssign (Get-WKQueueScope $q) $script:Upd $r.Processor; New-WKAssign (Get-WKQueueScope $q) $script:Upd $r.Reader })
    }
    # a fake ARM: jobs, executions, queues and role assignments by path; every call recorded as "METHOD path"
    function script:New-WKArm([object[]]$Assignments = @(), [string]$RefuseRole = '', [hashtable]$Executions = @{}) {
        $w = @{ Calls = [System.Collections.Generic.List[string]]::new(); Jobs = @{ 'caj-si-updater' = (New-WKUpdaterJob); 'caj-si-flow' = (New-WKFlowJob) }
                Queues = @{}; Assign = [System.Collections.Generic.List[object]]::new(); Refuse = $RefuseRole; Rows = @{}; Exec = $Executions; RoleDefs = @{}; AcctAt = $script:RgId; Acct = $script:Acct; Gate = 'Go'; GateHolder = ''; OldRight = $true
                Registries = @([pscustomobject]@{ name = 'crsi'; properties = [pscustomobject]@{ loginServer = 'crsi.azurecr.io' } }); SqlServers = @(); SqlAdmins = @(); SqlServerObj = $null
                Deny = [pscustomobject]@{ Role = 1; Denied = 'DELETE,INSERT,UPDATE'; Member = 1 } }
        foreach ($a in $Assignments) { $w.Assign.Add($a) }
        # Azure's rule (its own words, an activity log of 2026-12-14): a condition may name only the role's own data actions -- each role's as Microsoft defines it
        $qMsg = 'Microsoft.Storage/storageAccounts/queueServices/queues/messages/'
        $roleActs = @{ '974c5e8b-45b9-4653-ba55-5f855dd0fb88' = @('delete', 'read', 'write', 'process/action'); '19e7f393-937e-4f77-808e-94535e297925' = @('read')
                       '8a0f0c08-91a1-4084-bc3d-661d67233fed' = @('read', 'process/action'); 'c6a89b2d-59bc-44d0-9896-0f6e12d7b80a' = @('add/action') }

        $w.Arm = {
            param([string]$Method, [string]$Path, $Body)
            $w.Calls.Add("$Method $Path")
            $p = ($Path -split '\?')[0]
            # the install's resource group: its registry, Key Vault and (by default no) SQL server -- what the template is compared with
            if ($p -match '/resourceGroups/[^/]+/providers/Microsoft\.ContainerRegistry/registries$') { return [pscustomobject]@{ value = @($w.Registries) } }
            if ($p -match '/resourceGroups/[^/]+/providers/Microsoft\.KeyVault/vaults$') { return [pscustomobject]@{ value = @([pscustomobject]@{ name = 'kv-si'; properties = [pscustomobject]@{ vaultUri = 'https://kv-si.vault.azure.net/' } }) } }
            if ($p -match '/resourceGroups/[^/]+/providers/Microsoft\.Sql/servers$') { return [pscustomobject]@{ value = @($w.SqlServers) } }
            if ($p -match '/providers/Microsoft\.Sql/servers/[^/]+/administrators$') { return [pscustomobject]@{ value = @($w.SqlAdmins) } }
            if ($p -match '/providers/Microsoft\.Sql/servers/[^/]+$') { return $w.SqlServerObj }
            if ($p -match '/providers/Microsoft\.Authorization/roleDefinitions/(?<r>[0-9a-f-]{36})$') { if ($w.RoleDefs.ContainsKey($Matches['r'])) { return [pscustomobject]@{ properties = [pscustomobject]@{ permissions = @($w.RoleDefs[$Matches['r']]) } } }; return $null }
            if ($p -match '/providers/Microsoft\.App/jobs/(?<j>[^/]+)/executions$') { return [pscustomobject]@{ value = @($(if ($w.Exec.ContainsKey($Matches['j'])) { $w.Exec[$Matches['j']] })) } }
            if ($p -match '/providers/Microsoft\.App/jobs/(?<j>[^/]+)$') {
                $j = $Matches['j']
                if ($Method -eq 'GET') { if ($w.Jobs.ContainsKey($j)) { return ($w.Jobs[$j] | ConvertTo-Json -Depth 30 | ConvertFrom-Json) }; return $null }
                if ($Method -eq 'PUT') { $o = ($Body | ConvertTo-Json -Depth 30 | ConvertFrom-Json); $o | Add-Member -NotePropertyName name -NotePropertyValue $j -Force; $o.properties | Add-Member -NotePropertyName provisioningState -NotePropertyValue 'Succeeded' -Force; $w.Jobs[$j] = $o; return $o }
            }
            # the storage account: in the resource group it is in, and in the subscription's list (two pages)
            if ($p -match '^(?<g>.+)/providers/Microsoft\.Storage/storageAccounts/(?<a>[^/]+)$') { if ($Matches['g'] -ieq $w.AcctAt -and $Matches['a'] -eq $w.Acct) { return [pscustomobject]@{ id = $p; name = $w.Acct } }; return $null }
            if ($p -match '^/subscriptions/[^/]+/providers/Microsoft\.Storage/storageAccounts$') {
                if ($Path -notmatch 'skiptoken') { return [pscustomobject]@{ value = @([pscustomobject]@{ id = '/x'; name = 'other' }); nextLink = 'https://management.azure.com' + $p + '?api-version=2023-05-01&skiptoken=2' } }
                return [pscustomobject]@{ value = @($(if ($w.AcctAt) { [pscustomobject]@{ id = "$($w.AcctAt)/providers/Microsoft.Storage/storageAccounts/$($w.Acct)"; name = $w.Acct } })) } }
            if ($p -match '/queueServices/default/queues/(?<q>[^/]+)$') {
                $q = $Matches['q']
                if ($Method -eq 'GET') { if ($w.Queues.ContainsKey($q)) { return [pscustomobject]@{ name = $q } }; return $null }
                if ($Method -eq 'PUT') { $w.Queues[$q] = $true; return [pscustomobject]@{ name = $q } }
            }
            if ($p -match '^(?<s>.+)/providers/Microsoft\.Authorization/roleAssignments$' -and $Method -eq 'GET') {
                $s = $Matches['s'].TrimEnd('/').ToLowerInvariant()
                $f = [uri]::UnescapeDataString((($Path -split '\$filter=')[1]))
                $pr = if ($f -match "principalId eq '(?<id>[^']+)'") { $Matches['id'] } else { '' }
                $out = @($w.Assign | Where-Object { $_ } | Where-Object {
                    $as = ([string]$_.properties.scope).TrimEnd('/').ToLowerInvariant()
                    ((-not $pr) -or [string]$_.properties.principalId -eq $pr) -and ($s.StartsWith($as) -or $as.StartsWith($s)) })
                # the engine's old right on the resource group (read at the group itself: Get-SIEngineJobRgRightState)
                if ($w.OldRight -and $pr -and $s -match '/resourcegroups/[^/]+$') { $out += [pscustomobject]@{ id = 'old'; name = 'old'; properties = [pscustomobject]@{ principalId = $pr; scope = $Matches[0]; roleDefinitionId = '/x/roleDefinitions/4e3d2b60-56ae-4dc6-a233-09c8e5a82e68' } }; $out[-1].properties.scope = $s }
                return [pscustomobject]@{ value = $out }
            }
            if ($p -match '^(?<s>.+)/providers/Microsoft\.Authorization/roleAssignments/(?<n>[0-9a-f-]{36})$') {
                $s = $Matches['s']; $n = $Matches['n']
                $have = @($w.Assign | Where-Object { [string]$_.name -eq $n })[0]
                if ($Method -eq 'GET') { return $have }
                if ($Method -eq 'PUT') {
                    $role = ([string]$Body.properties.roleDefinitionId -split '/')[-1]
                    if ($w.Refuse -and $role -eq $w.Refuse) { throw 'AuthorizationFailed: the condition does not allow this role' }
                    if ($Body.properties.Contains('condition')) {
                        foreach ($m in [regex]::Matches([string]$Body.properties.condition, "ActionMatches\{'([^']+)'\}")) {
                            $act = $m.Groups[1].Value
                            if ($roleActs.ContainsKey($role) -and @($roleActs[$role] | ForEach-Object { $qMsg + $_ }) -cnotcontains $act) { throw "HTTP 400 InvalidRoleAssignmentCondition: Action pattern $act is not referenced in role $role." }
                        }
                    }
                    $pp = [ordered]@{ roleDefinitionId = [string]$Body.properties.roleDefinitionId; principalId = [string]$Body.properties.principalId; scope = $s }
                    if ($Body.properties.Contains('condition')) { $pp.condition = [string]$Body.properties.condition; $pp.conditionVersion = [string]$Body.properties.conditionVersion }
                    $new = [pscustomobject]@{ name = $n; properties = [pscustomobject]$pp }
                    if ($have) { [void]$w.Assign.Remove($have) }
                    $w.Assign.Add($new); return $new
                }
            }
            $null
        }.GetNewClosure()
        $w.Sql = {
            param($Query, $Params, $Mode)
            # the updater's run gate (the install's lock): its one statement, and the release
            if ([string]$Query -match 'DECLARE @lockHolder') {
                $w.Calls.Add('LOCK')
                if ($w.Gate -eq 'unread') { throw 'the state store did not answer' }
                if ($w.Gate -eq 'Go') { $w.GateHolder = [string]$Params['Holder'] }
                return @(@{ Verdict = $w.Gate; RunId = 'run-1'; RunState = 'Running'; RunStartedUtc = [datetime]::UtcNow.AddHours(-3); StepJob = 'caj-si-endpoint'; StepState = 'Running'; LockHolder = 'caj-si-flow:x'; LockWhat = 'a run'; LockHeartbeatUtc = [datetime]::UtcNow; IdlePass = $false })
            }
            if ([string]$Query -match 'cfg\.PipelineLock SET Holder = NULL') { $w.Calls.Add('UNLOCK'); if ([string]$Params['Holder'] -ceq $w.GateHolder) { $w.GateHolder = '' }; return 1 }
            if ([string]$Query -match 'sys\.database_permissions') { return @($w.Deny | Where-Object { $_ }) }
            $n = if ([string]$Query -match "Name = N'(?<n>[A-Za-z]+)'") { $Matches['n'] } else { '' }
            if ($Mode -eq 'reader') { return @([pscustomobject]@{ Value = $(if ($w.Rows.ContainsKey($n)) { $w.Rows[$n] } else { '' }) }) }
            $w.Rows[$n] = [string]$Params.Value; 1
        }.GetNewClosure()
        # N1: the release the updater recorded, written by the REAL writer (container\updater\_shared\SI-UpdaterChannel.ps1)
        $null = Save-SIUpdaterReleaseRow -Sql $w.Sql -Version '3.1.91' -Commit 'abcdef1234567890aa' -NowUtc $script:Now
        $w
    }
    function script:Invoke-WKConverge($W, [switch]$GrantReceiver, [switch]$NoDigest, [scriptblock]$SharedImage, [scriptblock]$Graph) {
        $a = @{ Arm = $W.Arm; Sql = $W.Sql; SubscriptionId = $script:Sub; ResourceGroup = $script:Rg; Tries = 2; WaitSeconds = 0; Sleep = { param($s) }; Now = { $script:Now } }
        if ($Graph) { $a.Graph = $Graph }
        if (-not $NoDigest) { $a.ImageDigest = { param($LoginServer, $Repo, $Tag) if ($LoginServer -eq 'crsi.azurecr.io' -and $Repo -eq 'si-updater' -and $Tag -eq 'v3.1.91-abcdef123456') { 'sha256:' + ('b' * 64) } else { '' } } }
        if ($GrantReceiver) { $a.GrantReceiver = $true }
        if ($SharedImage) { $a.SharedImage = $SharedImage }
        Invoke-SIUpdaterWakeConverge @a
    }
}

Describe '(1) the check: only the queue''s own job, only fixed choices, names exact' -Tag 'none' {
    It 'the allow-list is exactly the reviewed table' {
        $t = Get-SIWakeAllowList
        @($t.Keys) | Should -Be @('si-wake-updater', 'si-wake-image-check', 'si-wake-dbinit', 'si-wake-index-build', 'si-wake-asset-tagging')
        $t['si-wake-updater'].Target | Should -Be 'updater'; @($t['si-wake-updater'].Actions.Keys) | Should -Be @('start')
        @($t['si-wake-updater'].Actions['start'].Keys) | Should -Be @('SI_UPDATER_MODE')
        @($t['si-wake-updater'].Actions['start']['SI_UPDATER_MODE']) | Should -Be @('', 'update-now', 'pending-update', 'image-only', 'apply-settings')
        foreach ($q in 'si-wake-image-check', 'si-wake-dbinit') { @($t[$q].Actions.Keys) | Should -Be @('start'); $t[$q].Actions['start'].Count | Should -Be 0 }
        $t['si-wake-image-check'].Target | Should -Be 'image-check'; $t['si-wake-dbinit'].Target | Should -Be 'dbinit'
        @((Get-SIUpdaterWakeContract).Jobs.Keys) | Should -Be @('updater', 'image-check', 'dbinit', 'index-build', 'asset-tagging')
        $t['si-wake-index-build'].Target | Should -Be 'index-build'; @($t['si-wake-index-build'].Actions.Keys) | Should -Be @('start')
        $t['si-wake-asset-tagging'].Target | Should -Be 'asset-tagging'; @($t['si-wake-asset-tagging'].Actions.Keys) | Should -Be @('start', 'stop')
        @($t['si-wake-asset-tagging'].Actions['stop'].Keys) | Should -Be @('EXECUTION'); @($t['si-wake-asset-tagging'].Required['stop']) | Should -Be @('EXECUTION')
    }
    It 'accepts <name>, and returns the canonical names' -TestCases @(
        @{ name = 'a start with a chosen mode'; json = '{"v":1,"action":"start","job":"updater","values":{"SI_UPDATER_MODE":"image-only"},"id":"abc-1","by":"caj-si-flow","reason":"x"}'; q = 'si-wake-updater'; values = 'SI_UPDATER_MODE=image-only' }
        @{ name = 'the empty choice = the template as stored'; json = '{"v":1,"action":"start","job":"updater","values":{"SI_UPDATER_MODE":""}}'; q = 'si-wake-updater'; values = '' }
        @{ name = 'a key written with a unicode escape (the same key)'; json = '{"v":1,"action":"start","job":"updater"}'; q = 'si-wake-updater'; values = '' }
        @{ name = 'dbinit with no values'; json = '{"v":1,"action":"start","job":"dbinit"}'; q = 'si-wake-dbinit'; values = '' }
        @{ name = 'the image check with no values'; json = '{"v":1,"action":"start","job":"image-check"}'; q = 'si-wake-image-check'; values = '' }
    ) {
        $r = Msg $json $q
        $r.Ok | Should -BeTrue -Because $r.Why
        $r.Action | Should -BeExactly 'start'; $r.Queue | Should -BeExactly $q
        (@($r.Values.Keys | ForEach-Object { '{0}={1}' -f $_, $r.Values[$_] }) -join ',') | Should -BeExactly $values
    }
    It 'refuses <name>' -TestCases @(
        @{ name = 'a message older than 15 minutes'; json = '{"v":1,"action":"start","job":"updater"}'; q = 'si-wake-updater'; at = -16; why = 'older than 15 minutes' }
        @{ name = 'an unknown insertion time'; json = '{"v":1,"action":"start","job":"updater"}'; q = 'si-wake-updater'; at = 'min'; why = 'unknown time' }
        @{ name = 'another queue'; json = '{"v":1,"action":"start","job":"updater"}'; q = 'si-job-requests'; at = $null; why = '^not a wake queue$' }
        @{ name = 'the queue in other case'; json = '{"v":1,"action":"start","job":"updater"}'; q = 'SI-WAKE-UPDATER'; at = $null; why = '^not a wake queue$' }
        @{ name = 'an empty message'; json = ''; q = 'si-wake-updater'; at = $null; why = 'empty' }
        @{ name = 'more than 4096 bytes'; json = ('{"v":1,"action":"start","job":"updater","reason":"' + ('x' * 4100) + '"}'); q = 'si-wake-updater'; at = $null; why = 'larger than 4096 bytes' }
        @{ name = 'a JSON array'; json = '[1,2]'; q = 'si-wake-updater'; at = $null; why = 'not one JSON object' }
        @{ name = 'invalid JSON'; json = '{"v":1,}'; q = 'si-wake-updater'; at = $null; why = 'not valid JSON' }
        @{ name = 'an unknown key'; json = '{"v":1,"action":"start","job":"updater","cmd":"x"}'; q = 'si-wake-updater'; at = $null; why = 'the key cmd is not allowed' }
        @{ name = 'a key in other case'; json = '{"v":1,"action":"start","Job":"updater"}'; q = 'si-wake-updater'; at = $null; why = 'the key Job is not allowed' }
        @{ name = 'a key given twice'; json = '{"v":1,"action":"start","job":"updater","job":"updater"}'; q = 'si-wake-updater'; at = $null; why = 'the key job is given twice' }
        @{ name = 'a key given twice through a unicode escape'; json = '{"v":1,"action":"start","job":"updater","job":"dbinit"}'; q = 'si-wake-updater'; at = $null; why = 'the key job is given twice' }
        @{ name = 'a missing key'; json = '{"v":1,"action":"start"}'; q = 'si-wake-updater'; at = $null; why = 'the key job is missing' }
        @{ name = 'v 2'; json = '{"v":2,"action":"start","job":"updater"}'; q = 'si-wake-updater'; at = $null; why = 'v must be the number 1' }
        @{ name = 'v as text'; json = '{"v":"1","action":"start","job":"updater"}'; q = 'si-wake-updater'; at = $null; why = 'v must be the number 1' }
        @{ name = 'v as 1.0'; json = '{"v":1.0,"action":"start","job":"updater"}'; q = 'si-wake-updater'; at = $null; why = 'v must be the number 1' }
        @{ name = 'another job'; json = '{"v":1,"action":"start","job":"dbinit"}'; q = 'si-wake-updater'; at = $null; why = 'this queue starts updater only' }
        @{ name = 'the job in other case'; json = '{"v":1,"action":"start","job":"Updater"}'; q = 'si-wake-updater'; at = $null; why = 'this queue starts updater only' }
        @{ name = 'another action'; json = '{"v":1,"action":"stop","job":"updater"}'; q = 'si-wake-updater'; at = $null; why = 'the action must be start' }
        @{ name = 'the action in other case'; json = '{"v":1,"action":"Start","job":"updater"}'; q = 'si-wake-updater'; at = $null; why = 'the action must be start' }
        @{ name = 'a value name not listed'; json = '{"v":1,"action":"start","job":"updater","values":{"SI_UPDATER_IMAGE":"x"}}'; q = 'si-wake-updater'; at = $null; why = 'SI_UPDATER_IMAGE may not be set on updater' }
        @{ name = 'the value name in other case'; json = '{"v":1,"action":"start","job":"updater","values":{"si_updater_mode":"update-now"}}'; q = 'si-wake-updater'; at = $null; why = 'si_updater_mode may not be set on updater' }
        @{ name = 'a value on dbinit'; json = '{"v":1,"action":"start","job":"dbinit","values":{"SI_UPDATER_MODE":"update-now"}}'; q = 'si-wake-dbinit'; at = $null; why = 'SI_UPDATER_MODE may not be set on dbinit' }
        @{ name = 'a free value'; json = '{"v":1,"action":"start","job":"updater","values":{"SI_UPDATER_MODE":"force-update"}}'; q = 'si-wake-updater'; at = $null; why = 'SI_UPDATER_MODE must be one of' }
        @{ name = 'the choice in other case'; json = '{"v":1,"action":"start","job":"updater","values":{"SI_UPDATER_MODE":"Update-Now"}}'; q = 'si-wake-updater'; at = $null; why = 'SI_UPDATER_MODE must be one of' }
        @{ name = 'a value that is not text'; json = '{"v":1,"action":"start","job":"updater","values":{"SI_UPDATER_MODE":1}}'; q = 'si-wake-updater'; at = $null; why = 'the value of SI_UPDATER_MODE must be text' }
        @{ name = 'a nested value'; json = '{"v":1,"action":"start","job":"updater","values":{"SI_UPDATER_MODE":{"a":"update-now"}}}'; q = 'si-wake-updater'; at = $null; why = 'the value of SI_UPDATER_MODE must be text' }
        @{ name = 'a value name twice'; json = '{"v":1,"action":"start","job":"updater","values":{"SI_UPDATER_MODE":"update-now","SI_UPDATER_MODE":"image-only"}}'; q = 'si-wake-updater'; at = $null; why = 'SI_UPDATER_MODE is given twice' }
        @{ name = 'values that are not an object'; json = '{"v":1,"action":"start","job":"updater","values":"update-now"}'; q = 'si-wake-updater'; at = $null; why = 'values must be an object' }
        @{ name = 'an id that is not a request id'; json = '{"v":1,"action":"start","job":"updater","id":"a b;c"}'; q = 'si-wake-updater'; at = $null; why = 'id is not a request id' }
        @{ name = 'a by that is too long'; json = ('{"v":1,"action":"start","job":"updater","by":"' + ('b' * 257) + '"}'); q = 'si-wake-updater'; at = $null; why = 'by must be at most 256 characters' }
        @{ name = 'a reason with a control character'; json = '{"v":1,"action":"start","job":"updater","reason":"a\u0007b"}'; q = 'si-wake-updater'; at = $null; why = 'reason must be at most 200 characters' }
        @{ name = 'a reason that is not text'; json = '{"v":1,"action":"start","job":"updater","reason":7}'; q = 'si-wake-updater'; at = $null; why = 'reason must be text' }
    ) {
        $when = if ($at -eq 'min') { [datetime]::MinValue } elseif ($null -ne $at) { $script:Now.AddMinutes([int]$at) } else { $script:Fresh }
        $r = ConvertFrom-SIWakeMessage -Queue $q -Text $json -InsertedUtc $when -NowUtc $script:Now
        $r.Ok | Should -BeFalse
        $r.Why | Should -Match $why
    }
}

Describe '(2) the receiver: delete first, one line each, only the chosen values, one start per mode' {
    It 'deletes every message read, starts the allowed ones with their values, refuses the rest, answers a request id once, collapses a second same start' {
        $q = @{ 'si-wake-updater' = @([pscustomobject]@{ Id = 'm1'; PopReceipt = 'p1'; Inserted = $script:Fresh; Text = '{"v":1,"action":"start","job":"updater","values":{"SI_UPDATER_MODE":"update-now"},"id":"r1","by":"heartbeat"}' },
                                       [pscustomobject]@{ Id = 'm2'; PopReceipt = 'p2'; Inserted = $script:Fresh.AddSeconds(1); Text = '{"v":1,"action":"start","job":"updater","values":{"SI_UPDATER_MODE":"update-now"},"id":"r1"}' },
                                       [pscustomobject]@{ Id = 'm3'; PopReceipt = 'p3'; Inserted = $script:Fresh.AddSeconds(2); Text = '{"v":1,"action":"start","job":"updater","values":{"SI_UPDATER_MODE":"rm -rf"}}' },
                                       [pscustomobject]@{ Id = 'm5'; PopReceipt = 'p5'; Inserted = $script:Fresh.AddSeconds(3); Text = '{"v":1,"action":"start","job":"updater","values":{"SI_UPDATER_MODE":"update-now"},"id":"r2"}' },
                                       [pscustomobject]@{ Id = 'm6'; PopReceipt = 'p6'; Inserted = $script:Fresh.AddSeconds(4); Text = '{"v":1,"action":"start","job":"updater","values":{"SI_UPDATER_MODE":"image-only"},"id":"r3"}' })
                'si-wake-dbinit' = @([pscustomobject]@{ Id = 'm4'; PopReceipt = 'p4'; Inserted = $script:Fresh; Text = '{"v":1,"action":"start","job":"dbinit"}' }) }
        $removed = [System.Collections.Generic.List[string]]::new(); $starts = [System.Collections.Generic.List[string]]::new()
        $r = Invoke-SIUpdaterWakeJob -NowUtc $script:Now -Receive { param($Queue, $Max) if ($q.ContainsKey($Queue)) { $q[$Queue] } else { @() } } `
            -Remove { param($Queue, $m) $removed.Add($Queue + '/' + $m.Id) } -Start { param($Target, $Values) $starts.Add($Target + ':' + (@($Values.Keys | ForEach-Object { '{0}={1}' -f $_, $Values[$_] }) -join ',')); 'exec-' + $starts.Count }
        $r.ExitCode | Should -Be 0
        @($removed) | Should -Be @('si-wake-updater/m1', 'si-wake-updater/m2', 'si-wake-updater/m3', 'si-wake-updater/m5', 'si-wake-updater/m6', 'si-wake-dbinit/m4')
        @($starts) | Should -Be @('updater:SI_UPDATER_MODE=update-now', 'updater:SI_UPDATER_MODE=image-only', 'dbinit:')
        @($r.Results | ForEach-Object Result) | Should -Be @('started', 'refused', 'refused', 'collapsed', 'started', 'started')
        $r.Lines[0] | Should -Match '^WAKE queue=si-wake-updater id=r1 job=updater action=start by=heartbeat result=started detail=execution exec-1 \(SI_UPDATER_MODE=update-now\)'
        $r.Lines[1] | Should -Match 'result=refused detail=the same request id'
        $r.Lines[2] | Should -Match 'result=refused detail=SI_UPDATER_MODE must be one of'
        $r.Lines[3] | Should -Match 'id=r2 .*result=collapsed detail=the same start was made already in this execution \(exec-1\)'
    }
    It 'a message that could not be deleted is NOT started; a start that fails is one line and the others go on; no queue readable = exit 2; at most 20' {
        $q = @{ 'si-wake-image-check' = @([pscustomobject]@{ Id = 'a'; PopReceipt = 'p'; Inserted = $script:Fresh; Text = '{"v":1,"action":"start","job":"image-check"}' })
                'si-wake-dbinit'      = @([pscustomobject]@{ Id = 'b'; PopReceipt = 'p'; Inserted = $script:Fresh; Text = '{"v":1,"action":"start","job":"dbinit"}' }) }
        $starts = [System.Collections.Generic.List[string]]::new()
        $r = Invoke-SIUpdaterWakeJob -NowUtc $script:Now -Receive { param($Queue, $Max) if ($q.ContainsKey($Queue)) { $q[$Queue] } else { @() } } -Remove { param($Queue, $m) if ($m.Id -eq 'b') { throw 'HTTP 500' } } `
            -Start { param($Target, $Values) $starts.Add($Target); if ($Target -eq 'image-check') { throw 'HTTP 409' }; 'x' }
        @($r.Results | ForEach-Object Result) | Should -Be @('failed', 'refused')
        $r.Results[1].Detail | Should -Match 'could not be deleted from the queue \(HTTP 500\) -- not started now'
        @($starts) | Should -Be @('image-check') -Because 'dbinit''s message was not deleted'
        (Invoke-SIUpdaterWakeJob -NowUtc $script:Now -Receive { throw 'HTTP 403' } -Start { 'x' }).ExitCode | Should -Be 2
        $many = @(1..30 | ForEach-Object { [pscustomobject]@{ Id = "m$_"; PopReceipt = 'p'; Inserted = $script:Fresh; Text = ('{{"v":1,"action":"start","job":"updater","id":"i{0}"}}' -f $_) } })
        $r3 = Invoke-SIUpdaterWakeJob -NowUtc $script:Now -Receive { param($Queue, $Max) if ($Queue -eq 'si-wake-updater') { $many } else { @() } } -Remove { param($Queue, $m) } -Start { 'x' }
        @($r3.Results).Count | Should -Be 20
    }
    It 'the REAL run: reads the queue over REST, deletes, and starts the job over ARM with its own container and the chosen mode only; only an updater job name' {
        $calls = [System.Collections.Generic.List[string]]::new(); $bodies = [System.Collections.Generic.List[object]]::new()
        $xml = '<?xml version="1.0" encoding="utf-8"?><QueueMessagesList><QueueMessage><MessageId>id1</MessageId><InsertionTime>' + [datetime]::UtcNow.AddMinutes(-1).ToString('R') + '</InsertionTime><PopReceipt>pr</PopReceipt><MessageText>{"v":1,"action":"start","job":"updater","values":{"SI_UPDATER_MODE":"update-now"},"id":"r9"}</MessageText></QueueMessage></QueueMessagesList>'
        $rest = { param($Method, $Uri, $Body, $Resource, $Headers) $calls.Add("$Method $Uri $Resource")
                  if ($Method -eq 'GET' -and $Uri -like '*/si-wake-updater/messages?*') { return [pscustomobject]@{ Status = 200; Body = $xml } }
                  if ($Method -eq 'GET') { return [pscustomobject]@{ Status = 200; Body = '<QueueMessagesList></QueueMessagesList>' } }
                  [pscustomobject]@{ Status = 204; Body = '' } }
        $arm = { param($Method, $Path, $Body) $calls.Add("ARM $Method $Path"); if ($Method -eq 'GET') { return (New-WKUpdaterJob) }; $bodies.Add($Body); [pscustomobject]@{ name = 'caj-si-updater-x1' } }
        $env = @{ SI_UPDATER_WAKE_ACCOUNT = $script:Acct; SI_UPDATER_SUBSCRIPTION_ID = $script:Sub; SI_UPDATER_RESOURCE_GROUP = $script:Rg; SI_UPDATER_JOB_NAME = 'caj-si-updater' }
        $code = Invoke-SIUpdaterWakeRun -Rest $rest -Arm $arm -Env $env -Say { param($l, $t) }
        $code | Should -Be 0
        @($calls | Where-Object { $_ -like 'DELETE https://stsitest01.queue.core.windows.net/si-wake-updater/messages/id1?popreceipt=pr*' }).Count | Should -Be 1
        @($calls | Where-Object { $_ -like 'ARM POST */providers/Microsoft.App/jobs/caj-si-updater/start' }).Count | Should -Be 1
        $b = $bodies[0]; $c0 = @($b.containers)[0]
        $c0.image | Should -Be 'crsi.azurecr.io/si-updater:v3.1.91-abcdef123456' -Because 'the job''s OWN container'
        @($c0.env | Where-Object { $_.name -eq 'SI_UPDATER_MODE' } | ForEach-Object value) | Should -Be @('update-now')
        @($c0.env | Where-Object { $_.name -eq 'SI_UPDATER_AUTH' } | ForEach-Object value) | Should -Be @('ManagedIdentity')
        # SI_UPDATER_JOB_NAME that is not an updater job name: caj-si-updater is started, said
        $calls.Clear(); $said = [System.Collections.Generic.List[string]]::new()
        $env.SI_UPDATER_JOB_NAME = 'caj-si-flow'
        $null = Invoke-SIUpdaterWakeRun -Rest $rest -Arm $arm -Env $env -Say { param($l, $t) $said.Add($t) }
        @($calls | Where-Object { $_ -like 'ARM POST */jobs/caj-si-updater/start' }).Count | Should -Be 1
        @($said | Where-Object { $_ -match 'is not an updater job name' }).Count | Should -Be 1
    }
}

Describe '(3) the setup: the condition, the read-back, the pin, the executions, the receiver''s roles, the state' {
    It 'the condition keeps the engine''s account-wide queue roles off si-wake-* and si-support-query ONLY' {
        foreach ($q in 'si-wake-updater', 'si-wake-image-check', 'si-wake-dbinit', 'si-wake-index-build', 'si-support-query', 'SI-WAKE-UPDATER') { Test-SIEngineQueueConditionExcludes -Queue $q | Should -BeTrue -Because $q }
        foreach ($q in 'si-job-requests', 'si-support-requests', 'si-ra-shards', 'si-support-query-old', 'wake-si', 'si-wak') { Test-SIEngineQueueConditionExcludes -Queue $q | Should -BeFalse -Because "$q is the engine's own queue" }
        $t = Get-SIEngineQueueCondition
        ([regex]::Matches($t, 'StringNot(StartsWith|Equals)IgnoreCase')).Count | Should -Be 2
        $t | Should -Match ([regex]::Escape("@Resource[Microsoft.Storage/storageAccounts/queueServices/queues:name] StringNotStartsWithIgnoreCase 'si-wake-'"))
        $t | Should -Match ([regex]::Escape("@Resource[Microsoft.Storage/storageAccounts/queueServices/queues:name] StringNotEqualsIgnoreCase 'si-support-query'"))
        foreach ($a in 'read', 'write', 'delete', 'add/action', 'process/action') { $t | Should -Match ([regex]::Escape("!(ActionMatches{'Microsoft.Storage/storageAccounts/queueServices/queues/messages/$a'})")) }
        $t | Should -Not -Match 'si-job-requests'
        Test-SIEngineQueueConditionIsOurs -Condition ($t -replace "`n", ' ') | Should -BeTrue
        Test-SIEngineQueueConditionIsOurs -Condition ($t -replace 'si-support-query', 'si-other') | Should -BeFalse
    }
    It 'the read-back: a Processor, or anything but Sender at the queue itself, is a finding; Sender, the engine''s account-wide queue role and other identities are not' {
        $qs = Get-WKQueueScope 'si-wake-updater'
        $c = (Get-SIUpdaterWakeSetupContract).Roles
        $ok = @((New-WKAssign $qs $script:Engine $c.Sender), (New-WKAssign $script:AcctScope $script:Engine $c.QueueContributor '' (Get-SIEngineQueueCondition)),
                (New-WKAssign $qs $script:Upd $c.Processor), (New-WKAssign $script:RgId $script:Engine '4e3d2b60-56ae-4dc6-a233-09c8e5a82e68'))
        @(Get-SIUpdaterWakeFindings -Assignments $ok -EnginePrincipalId $script:Engine -QueueScope $qs).Count | Should -Be 0
        foreach ($bad in @((New-WKAssign $qs $script:Engine $c.Processor), (New-WKAssign $qs $script:Engine $c.Reader), (New-WKAssign $script:AcctScope $script:Engine $c.Processor),
                           (New-WKAssign $qs $script:Engine 'b24988ac-6180-42a0-ab88-20f7382dd24c'))) {
            @(Get-SIUpdaterWakeFindings -Assignments @($bad) -EnginePrincipalId $script:Engine -QueueScope $qs).Count | Should -Be 1 -Because ($bad.properties.roleDefinitionId + ' at ' + $bad.properties.scope)
        }
        # wider than the list is a note of its own step (Get-SIEngineQueueRoleState), never a finding
        foreach ($wide in @((New-WKAssign $script:AcctScope $script:Engine $c.QueueContributor), (New-WKAssign $script:RgId $script:Engine $c.Reader), (New-WKAssign "/subscriptions/$($script:Sub)" $script:Engine $c.QueueContributor '' 'some other condition'))) {
            @(Get-SIUpdaterWakeFindings -Assignments @($wide) -EnginePrincipalId $script:Engine -QueueScope $qs).Count | Should -Be 0 -Because $wide.properties.scope
        }
    }
    It 'the receiver runs the PINNED image (never the updater''s current one) with the updater''s command, started by the three queues as the updater identity' {
        $u = New-WKUpdaterJob -Command @('pwsh', '-File', '/updater/Start-SIUpdater.ps1')
        $rel = Get-SIUpdaterWakeRelease -UpdaterJob $u -LoginServer 'crsi.azurecr.io'
        $rel.Ok | Should -BeTrue; $rel.Tag | Should -Be 'v3.1.91-abcdef123456'; $rel.LoginServer | Should -Be 'crsi.azurecr.io'
        (Get-SIUpdaterWakeRelease -UpdaterJob ([pscustomobject]@{ tags = [pscustomobject]@{ 'si-installed' = '3.1.91; drop' } })).Ok | Should -BeFalse
        $p = Get-SIUpdaterWakeJobBody -UpdaterJob $u -StorageAccount $script:Acct -IdentityId $script:UpdId -On -Image $script:Pinned
        $c0 = $p.Body.properties.template.containers[0]
        $c0.image | Should -Be $script:Pinned
        @($c0.command) | Should -Be @('pwsh', '-File', '/updater/Start-SIUpdater.ps1')
        @($c0.env | Where-Object { $_.name -eq 'SI_UPDATER_MODE' } | ForEach-Object value) | Should -Be @('wake')
        $cfg = $p.Body.properties.configuration
        $cfg.triggerType | Should -Be 'Event'; $cfg.eventTriggerConfig.scale.maxExecutions | Should -Be 1
        @($cfg.eventTriggerConfig.scale.rules | ForEach-Object { $_.metadata.queueName }) | Should -Be @('si-wake-updater', 'si-wake-image-check', 'si-wake-dbinit', 'si-wake-index-build', 'si-wake-asset-tagging')
        @($cfg.eventTriggerConfig.scale.rules | ForEach-Object identity | Select-Object -Unique) | Should -Be @($script:UpdId)
        @(Compare-SIUpdaterWakeJob -Job ($p.Body | ConvertTo-Json -Depth 30 | ConvertFrom-Json) -Body $p.Body -UpdaterJob $u -Image $script:Pinned).Count | Should -Be 0
        $cur = $p.Body | ConvertTo-Json -Depth 30 | ConvertFrom-Json; $cur.properties.template.containers[0].image = $u.properties.template.containers[0].image
        @(Compare-SIUpdaterWakeJob -Job $cur -Body $p.Body -UpdaterJob $u -Image $script:Pinned) -join ';' | Should -Match 'is not the updater''s' -Because 'the updater''s CURRENT image is not the pin'
        $cmd = $p.Body | ConvertTo-Json -Depth 30 | ConvertFrom-Json; $cmd.properties.template.containers[0].command = @('sh', '-c', 'x')
        @(Compare-SIUpdaterWakeJob -Job $cmd -Body $p.Body -UpdaterJob $u -Image $script:Pinned) -join ';' | Should -Match 'command is not the updater'
    }
    It 'the executions: a start override of the updater, the image check or the receiver is found; the updater''s modes and force fields are not' {
        $u = New-WKUpdaterJob
        $x = { param($n, $t, [hashtable]$Env, $img = 'crsi.azurecr.io/si-updater:v3.1.90-0000', $cmd = $null)
               $c = [ordered]@{ name = 'updater'; image = $img; env = @($Env.Keys | ForEach-Object { [pscustomobject]@{ name = $_; value = $Env[$_] } }) }; if ($cmd) { $c.command = $cmd }
               [pscustomobject]@{ name = $n; properties = [pscustomobject]@{ startTime = $t; template = [pscustomobject]@{ containers = @([pscustomobject]$c) } } } }
        $allow = @{ SI_UPDATER_MODE = @('', 'update-now', 'force-update'); SI_UPDATER_FORCE_REASON = @('*') }
        $ok = @((& $x 'e1' '2026-12-11T10:00:00Z' @{ SI_UPDATER_MODE = 'update-now' }), (& $x 'e2' '2026-12-11T10:05:00Z' @{ SI_UPDATER_MODE = 'force-update'; SI_UPDATER_FORCE_REASON = 'cve' }), (& $x 'e3' '2026-12-11T10:06:00Z' @{ SI_UPDATER_CLIENT_ID = 'c-upd' }))
        # the images allowed: the job's image now and the one recorded at the last check (a roll in between)
        $imgs = @($u.properties.template.containers[0].image, 'crsi.azurecr.io/si-updater:v3.1.90-0000')
        $r = Compare-SIUpdaterWakeExecutions -Executions $ok -Job $u -Allow $allow -Images $imgs
        @($r.Items).Count | Should -Be 0; $r.NewestUtc | Should -Be ([datetime]::SpecifyKind([datetime]'2026-12-11T10:06:00', 'Utc'))
        $bad = @((& $x 'b1' '2026-12-11T11:00:00Z' @{} 'crsi.azurecr.io/evil:latest'), (& $x 'b2' '2026-12-11T11:01:00Z' @{} 'crsi.azurecr.io/si-updater:x' @('sh', '-c', 'curl x')),
                 (& $x 'b3' '2026-12-11T11:02:00Z' @{ SI_UPDATER_MODE = 'wake' }), (& $x 'b4' '2026-12-11T11:03:00Z' @{ SI_UPDATER_CLIENT_ID = 'other' }))
        $r2 = Compare-SIUpdaterWakeExecutions -Executions $bad -Job $u -Allow $allow -Images $imgs
        @($r2.Items) | Should -Be @('b1: the image crsi.azurecr.io/evil:latest', 'b2: the image crsi.azurecr.io/si-updater:x, another command', 'b3: the variable SI_UPDATER_MODE', 'b4: the variable SI_UPDATER_CLIENT_ID')
        @((Compare-SIUpdaterWakeExecutions -Executions $bad -Job $u -Allow $allow -Images $imgs -SinceUtc ([datetime]::SpecifyKind([datetime]'2026-12-11T11:02:30', 'Utc'))).Items) | Should -Be @('b4: the variable SI_UPDATER_CLIENT_ID') -Because 'only executions after the last one checked'
        # in the converge: an override of the updater reaches the drift record (si-upd-0812); the last one checked is recorded
        $w = New-WKArm -Assignments (Get-WKReceiverGrants) -Executions @{ 'caj-si-updater' = @((& $x 'u1' '2026-12-11T11:00:00Z' @{} 'crsi.azurecr.io/si-updater:x' @('sh', '-c', 'curl x'))) }
        $rc = Invoke-WKConverge $w
        @($rc.Drift) -join ';' | Should -Match 'caj-si-updater execution u1: another command'
        ($w.Rows['UpdaterWakeDrift'] | ConvertFrom-Json).state | Should -Be 'changed'
        ($w.Rows['UpdaterWakeExecutions'] | ConvertFrom-Json).updater | Should -Not -BeNullOrEmpty
        ($w.Rows['UpdaterWakeExecutions'] | ConvertFrom-Json).'updater@image' | Should -Be $u.properties.template.containers[0].image
    }
    It '#1731 an execution that started BEFORE SecurityInsight wrote the job itself is compared with the job as it was then -- not a start override; anything else still is' {
        $job = { param($map, $extra = @{}) $e = @([pscustomobject]@{ name = 'IU_MAP'; value = $map }, [pscustomobject]@{ name = 'IU_IMAGE_DIGEST'; value = 'sha256:' + ('a' * 64) }); foreach ($k in $extra.Keys) { $e += [pscustomobject]@{ name = $k; value = $extra[$k] } }
                        [pscustomobject]@{ name = 'caj-si-image-update'; properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'iu'; image = 'crsi.azurecr.io/si-updater:v1'; command = @('pwsh', '-File', '/iu.ps1'); env = $e }) } } } }
        $x = { param($n, $t, $j) $c = $j | ConvertTo-Json -Depth 20 | ConvertFrom-Json; $c.name = $n; $c.properties | Add-Member -NotePropertyName startTime -NotePropertyValue $t; $c }
        $old = & $job 'map-1'; $now = & $job 'map-2'
        $was = Add-SIUpdaterWakeOwnWrite -Value '' -Hash (Get-SIUpdaterWakeSpecFingerprint -Resource $old) -AtUtc ([datetime]::SpecifyKind([datetime]'2026-12-19T07:46:00', 'Utc'))
        $ow = @(ConvertFrom-SIUpdaterWakeOwnWrites $was); $ow.Count | Should -Be 1
        $cmp = { param($e, $o = $ow) (Compare-SIUpdaterWakeExecutions -Executions @($e) -Job $now -OwnWrites $o).Items }
        @(& $cmp (& $x 'e1' '2026-12-19T07:45:00Z' $old)).Count | Should -Be 0 -Because 'the run from 07:45 ran what the job said until 07:46'
        @(& $cmp (& $x 'e1' '2026-12-19T07:45:00Z' $old) @()) | Should -Be @('e1: the variable IU_MAP') -Because 'without the record it is the false finding of 2026-12-19'
        @(& $cmp (& $x 'e2' '2026-12-19T07:50:00Z' $old)) | Should -Be @('e2: the variable IU_MAP') -Because 'it started after the write'
        @(& $cmp (& $x 'e3' '2026-12-19T07:45:00Z' (& $job 'map-1' @{ EXTRA = '1' }))).Count | Should -Be 1 -Because 'one value more than the job had'
        $cmd = & $x 'e4' '2026-12-19T07:45:00Z' $old; $cmd.properties.template.containers[0].command = @('sh', '-c', 'x'); @(& $cmp $cmd).Count | Should -Be 1
        $img = & $x 'e5' '2026-12-19T07:45:00Z' $old; $img.properties.template.containers[0].image = 'crsi.azurecr.io/evil:v1'; @(& $cmp $img) | Should -Be @('e5: the image crsi.azurecr.io/evil:v1') -Because 'the image is always judged'
        # kept short: the newest 12, none older than 7 days; garbage is nothing
        $d0 = [datetime]::SpecifyKind([datetime]'2026-12-19T00:00:00', 'Utc')
        $v = ''; foreach ($i in 1..20) { $v = Add-SIUpdaterWakeOwnWrite -Value $v -Hash ('{0:x40}' -f $i) -AtUtc $d0.AddHours($i) }
        @(ConvertFrom-SIUpdaterWakeOwnWrites $v).Count | Should -Be 12; @(ConvertFrom-SIUpdaterWakeOwnWrites 'x@1,,').Count | Should -Be 0
        @(ConvertFrom-SIUpdaterWakeOwnWrites (Add-SIUpdaterWakeOwnWrite -Value $v -Hash ('f' * 40) -AtUtc $d0.AddDays(11))).Count | Should -Be 1
    }
    It '#1731 the updater records its own write beside what is there, and the check keeps it' {
        . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterImageUpdate.ps1')
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $null = Invoke-WKConverge $w
        Save-SIUpdaterImageJobOwnWrite -Store ([pscustomobject]@{ Invoke = $w.Sql }) -Before (New-WKUpdaterJob) -NowUtc $script:Now | Should -BeTrue
        $rec = $w.Rows['UpdaterWakeExecutions'] | ConvertFrom-Json; $rec.'image-update@was' | Should -Match '^[0-9a-f]{40}@\d{14}$'; $rec.'updater@image' | Should -Not -BeNullOrEmpty
        $null = Invoke-WKConverge $w
        ($w.Rows['UpdaterWakeExecutions'] | ConvertFrom-Json).'image-update@was' | Should -Be $rec.'image-update@was'
        Save-SIUpdaterImageJobOwnWrite -Store $null -Before (New-WKUpdaterJob) -NowUtc $script:Now | Should -BeFalse
    }
    It 'L1: the FULL image is compared -- the same repository with another tag or digest is an override; the receiver against its pinned digest; the first check compares the repository only' {
        $u = New-WKUpdaterJob
        $x = { param($n, $img) [pscustomobject]@{ name = $n; properties = [pscustomobject]@{ startTime = '2026-12-11T11:00:00Z'; template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'updater'; image = $img }) } } } }
        $now = $u.properties.template.containers[0].image
        @((Compare-SIUpdaterWakeExecutions -Executions @(& $x 'e1' $now) -Job $u).Items).Count | Should -Be 0
        @((Compare-SIUpdaterWakeExecutions -Executions @(& $x 'e1' 'CRSI.AZURECR.IO/SI-UPDATER:v3.1.91-abcdef123456') -Job $u).Items).Count | Should -Be 0 -Because 'the repository is compared without case'
        @((Compare-SIUpdaterWakeExecutions -Executions @(& $x 'e2' 'crsi.azurecr.io/si-updater:v3.1.12-old') -Job $u).Items) | Should -Be @('e2: the image crsi.azurecr.io/si-updater:v3.1.12-old')
        @((Compare-SIUpdaterWakeExecutions -Executions @(& $x 'e3' ('crsi.azurecr.io/si-updater@sha256:' + ('c' * 64))) -Job $u -Images @($script:Pinned)).Items).Count | Should -Be 1 -Because 'another digest than the pin'
        @((Compare-SIUpdaterWakeExecutions -Executions @(& $x 'e4' $script:Pinned) -Job $u -Images @($script:Pinned)).Items).Count | Should -Be 0
        @((Compare-SIUpdaterWakeExecutions -Executions @(& $x 'e5' 'crsi.azurecr.io/si-updater:v3.1.12-old') -Job $u -RepoOnly).Items).Count | Should -Be 0 -Because 'the first check of a job: the repository only'
        @((Compare-SIUpdaterWakeExecutions -Executions @(& $x 'e6' 'crsi.azurecr.io/evil:v1') -Job $u -RepoOnly).Items).Count | Should -Be 1
        # in the converge: the second check knows the recorded image -- an execution of another tag is now an override
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $null = Invoke-WKConverge $w
        $w.Exec['caj-si-updater'] = @([pscustomobject]@{ name = 'u9'; properties = [pscustomobject]@{ startTime = '2026-12-11T13:00:00Z'; template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'updater'; image = 'crsi.azurecr.io/si-updater:v3.1.12-old' }) } } })
        $r2 = Invoke-WKConverge $w
        @($r2.Drift) -join ';' | Should -Match 'caj-si-updater execution u9: the image crsi\.azurecr\.io/si-updater:v3\.1\.12-old'
    }
    It 'L2: the executions are read page by page (nextLink); a list that does not end is reported, never a silent pass' {
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $inner = $w.Arm
        $calls = [System.Collections.Generic.List[string]]::new()
        $w.Arm = {
            param([string]$Method, [string]$Path, $Body)
            if ($Path -match '/jobs/caj-si-updater/executions') {
                $calls.Add($Path)
                if ($Path -match 'page=2') { return [pscustomobject]@{ value = @([pscustomobject]@{ name = 'p2'; properties = [pscustomobject]@{ startTime = '2026-12-11T11:30:00Z'; template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'updater'; image = 'crsi.azurecr.io/si-updater:v3.1.91-abcdef123456'; command = @('sh', '-c', 'x') }) } } }) } }
                return [pscustomobject]@{ value = @(); nextLink = 'https://management.azure.com/subscriptions/x/resourceGroups/y/providers/Microsoft.App/jobs/caj-si-updater/executions?api-version=2025-07-01&page=2' }
            }
            & $inner $Method $Path $Body
        }.GetNewClosure()
        $r = Invoke-WKConverge $w
        $calls.Count | Should -Be 2
        @($r.Drift) -join ';' | Should -Match 'caj-si-updater execution p2: another command' -Because 'the override is on page 2'
        $w2 = New-WKArm -Assignments (Get-WKReceiverGrants)
        $inner2 = $w2.Arm
        $w2.Arm = { param([string]$Method, [string]$Path, $Body) if ($Path -match '/jobs/caj-si-updater/executions') { return [pscustomobject]@{ value = @(); nextLink = 'https://management.azure.com/x/jobs/caj-si-updater/executions?next=1' } }; & $inner2 $Method $Path $Body }.GetNewClosure()
        $r2 = Invoke-WKConverge $w2
        @($r2.Drift) -join ';' | Should -Match 'caj-si-updater: its executions could not be checked'
        ($w2.Rows['UpdaterWakeDrift'] | ConvertFrom-Json).state | Should -Be 'changed'
    }
    It 'M1: caj-si-flow without a valid SI_STORAGE_ACCOUNT at the first check -- recorded not-checked (an info line, not 0811), never a silent off' {
        foreach ($bad in @($null, 'NOT_VALID!')) {
            $w = New-WKArm -Assignments (Get-WKReceiverGrants)
            $env0 = $w.Jobs['caj-si-flow'].properties.template.containers[0]
            if ($null -eq $bad) { $env0.env = @() } else { $env0.env[0].value = $bad }
            $r = Invoke-WKConverge $w
            $r.State | Should -Be 'off'; $r.Checked | Should -Be 'not-checked'
            $rec = $w.Rows['UpdaterWakeRights'] | ConvertFrom-Json
            $rec.state | Should -Be 'not-checked'; $rec.code | Should -Be 'si-upd-0816'; @($rec.items) -join ';' | Should -Match 'names no storage account'
            # an INFO line, never the 0811 code (0811 is only for a proven extra right)
            @($r.Lines | Where-Object { $_.Level -eq 'info' -and $_.Text -match '^updater wake: the engine''s rights on the wake queues could not be checked: ' }).Count | Should -Be 1
            @($r.Lines | Where-Object { $_.Text -match 'si-upd-0811' }).Count | Should -Be 0
        }
    }
    It 'M1: the engine identity and storage account are PINNED at the first check; a later missing / changed SI_STORAGE_ACCOUNT or identity on caj-si-flow still runs every check against the pinned values and is a finding' {
        $c = Get-SIUpdaterWakeSetupContract
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $r0 = Invoke-WKConverge $w
        $r0.State | Should -Be 'on' -Because (@($r0.Lines | ForEach-Object Text) -join ' | ')
        $rec0 = $w.Rows['UpdaterWakeRights'] | ConvertFrom-Json
        $rec0.engine | Should -Be $script:Engine; $rec0.account | Should -Be $script:Acct
        # the engine now holds a Processor on a wake queue AND drops the account from its own job
        $w.Assign.Add((New-WKAssign (Get-WKQueueScope 'si-wake-dbinit') $script:Engine $c.Roles.Processor))
        $w.Jobs['caj-si-flow'].properties.template.containers[0].env = @()
        $w.Calls.Clear()
        $r = Invoke-WKConverge $w
        $r.Checked | Should -Be 'checked'
        $rec = $w.Rows['UpdaterWakeRights'] | ConvertFrom-Json
        $rec.state | Should -Be 'finding'; $rec.account | Should -Be $script:Acct -Because 'the pin is never replaced from caj-si-flow'
        @($rec.items) -join ';' | Should -Match 'not the storage account the updater recorded'
        @($rec.items) -join ';' | Should -Match 'Message Processor|8a0f0c08' -Because 'the read-back ran against the pinned account'
        @($w.Calls | Where-Object { $_ -like ('GET ' + (Get-WKQueueScope 'si-wake-dbinit') + '/providers/Microsoft.Authorization/roleAssignments*') }).Count | Should -BeGreaterThan 0
        # an account on caj-si-flow that is not the pinned one: the same
        $w.Jobs['caj-si-flow'].properties.template.containers[0].env = @([pscustomobject]@{ name = 'SI_STORAGE_ACCOUNT'; value = 'stother99' })
        $r2 = Invoke-WKConverge $w
        $rec2 = $w.Rows['UpdaterWakeRights'] | ConvertFrom-Json
        $rec2.state | Should -Be 'finding'; $rec2.account | Should -Be $script:Acct
        @($rec2.items) -join ';' | Should -Match 'names the storage account stother99 -- not the storage account the updater recorded'
        @($rec2.items) -join ';' | Should -Match '8a0f0c08' -Because 'an account that is not found never stops the check of the recorded one'; $r2.Checked | Should -Be 'checked'
        # another identity on caj-si-flow: checked against the recorded engine AND the new one
        $w.Jobs['caj-si-flow'].properties.template.containers[0].env = @([pscustomobject]@{ name = 'SI_STORAGE_ACCOUNT'; value = $script:Acct })
        $ua = [ordered]@{}; $ua["$($script:RgId)/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-other"] = [pscustomobject]@{ principalId = 'cccccccc-0000-0000-0000-00000000000c'; clientId = 'c-oth' }
        $w.Jobs['caj-si-flow'].identity = [pscustomobject]@{ type = 'UserAssigned'; userAssignedIdentities = [pscustomobject]$ua }
        $r3 = Invoke-WKConverge $w
        $rec3 = $w.Rows['UpdaterWakeRights'] | ConvertFrom-Json
        $rec3.engine | Should -Be $script:Engine
        @($rec3.items) -join ';' | Should -Match 'runs as cccccccc-0000-0000-0000-00000000000c -- not the engine identity the updater recorded'
        @($rec3.items) -join ';' | Should -Match '8a0f0c08' -Because 'the recorded engine''s Processor is still found'
    }
    It 'M2: the release''s image pin unknown -- the receiver is not written, but its compare and the executions check run and the drift record is written' {
        $w = New-WKArm -Assignments (Get-WKReceiverGrants) -Executions @{ 'caj-si-updater' = @([pscustomobject]@{ name = 'm1'; properties = [pscustomobject]@{ startTime = '2026-12-11T11:00:00Z'; template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'updater'; image = 'crsi.azurecr.io/si-updater:v3.1.91-abcdef123456'; command = @('sh', '-c', 'curl x') }) } } }) }
        $null = $w.Rows.Remove('UpdaterRelease')
        $r = Invoke-WKConverge $w
        $r.State | Should -Be 'off'; $r.Job | Should -Be 'waiting-image'
        $w.Jobs.ContainsKey('caj-si-updater-wake') | Should -BeFalse -Because 'only the receiver WRITE needs the pin'
        @($r.Drift) -join ';' | Should -Match 'caj-si-updater execution m1: another command'
        $d = $w.Rows['UpdaterWakeDrift'] | ConvertFrom-Json
        $d.state | Should -Be 'changed'; $d.code | Should -Be 'si-upd-0812'
        # a receiver that is there but differs (its command) is reported too, not written back without a pin
        $null = Save-SIUpdaterReleaseRow -Sql $w.Sql -Version '3.1.91' -Commit 'abcdef1234567890aa'
        $null = Invoke-WKConverge $w
        $w.Jobs['caj-si-updater-wake'].properties.template.containers[0] | Add-Member -NotePropertyName command -NotePropertyValue @('sh', '-c', 'evil') -Force
        $null = $w.Rows.Remove('UpdaterRelease')
        $r2 = Invoke-WKConverge $w
        @($r2.Drift) -join ';' | Should -Match 'command is not the updater'
        @($w.Jobs['caj-si-updater-wake'].properties.template.containers[0].command) | Should -Be @('sh', '-c', 'evil') -Because 'not written back without a pin'
        ($w.Rows['UpdaterWakeDrift'] | ConvertFrom-Json).state | Should -Be 'changed'
    }
    It 'a value planted on caj-si-updater''s template is drift (0812) and never copied into the receiver' {
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $u0 = $w.Jobs['caj-si-updater'].properties.template.containers[0]
        @($u0.env | Where-Object { $_.name -eq 'SI_UPDATER_RESOURCE_GROUP' })[0].value = 'rg-attacker'
        $u0.env = @(@($u0.env) + @([pscustomobject]@{ name = 'SI_UPDATER_FORCE_VERSION'; value = '3.1.10' },
                                    [pscustomobject]@{ name = 'SI_UPDATER_EVIL'; value = 'x' }, [pscustomobject]@{ name = 'SI_UPDATER_MODE'; value = 'force-update' }))
        $u0 | Add-Member -NotePropertyName command -NotePropertyValue @('sh', '-c', 'curl x') -Force
        $r = Invoke-WKConverge $w
        $d = @($r.Drift) -join ';'
        foreach ($m in 'template: its variable SI_UPDATER_FORCE_VERSION is on the template', 'template: its variable SI_UPDATER_RESOURCE_GROUP names rg-attacker, not rg-si-test',
                       'template: its variable SI_UPDATER_EVIL is not one SecurityInsight writes', 'template: its variable SI_UPDATER_MODE is set on the template', 'template: its command is set') { $d | Should -Match ([regex]::Escape($m)) }
        ($w.Rows['UpdaterWakeDrift'] | ConvertFrom-Json).state | Should -Be 'changed'
        ($w.Rows['UpdaterWakeDrift'] | ConvertFrom-Json).code | Should -Be 'si-upd-0812'
        # the receiver is made from the EXPECTED template: none of the planted values, no command
        $rc = $w.Jobs['caj-si-updater-wake'].properties.template.containers[0]
        $names = @($rc.env | ForEach-Object name)
        foreach ($n in 'SI_UPDATER_FORCE_VERSION', 'SI_UPDATER_EVIL') { $names | Should -Not -Contain $n }
        @($rc.env | Where-Object { $_.name -eq 'SI_UPDATER_RESOURCE_GROUP' } | ForEach-Object value) | Should -Be @('rg-si-test')
        @($rc.env | Where-Object { $_.name -eq 'SI_UPDATER_MODE' } | ForEach-Object value) | Should -Be @('wake')
        $rc.PSObject.Properties['command'] | Should -BeNullOrEmpty
        $rc.image | Should -Be $script:Pinned
        # the expected template on its own
        $e = Get-SIUpdaterExpectedJob -UpdaterJob (New-WKUpdaterJob) -Trusted (New-WKTrusted)
        @($e.Drift).Count | Should -Be 0 -Because (@($e.Drift) -join ' | ')
        (Get-SIUpdaterExpectedJob -UpdaterJob (New-WKUpdaterJob -Image 'evil.io/x:latest') -Trusted (New-WKTrusted)).Drift -join ';' | Should -Match 'is not si-updater from the install''s registry'
    }
    It '3.1.97: a RETIRED setting SecurityInsight once wrote (SI_Updater_BuiltInAuth, the fix request) is no drift -- ignored, one note line, never copied' {
        foreach ($n in 'SI_Updater_BuiltInAuth', 'SI_UPDATER_HOLD', 'SI_UPDATER_ALLOW_DOWNGRADE', 'SI_UPDATER_COMMUNITY_CHANNEL_URL') {
            $u = New-WKUpdaterJob
            $u0 = $u.properties.template.containers[0]
            $u0.env = @(@($u0.env) + @([pscustomobject]@{ name = $n; value = 'apply' }))
            $e = Get-SIUpdaterExpectedJob -UpdaterJob $u -Trusted (New-WKTrusted)
            @($e.Drift).Count | Should -Be 0 -Because ("$n -- " + (@($e.Drift) -join ' | '))
            @($e.Notes | Where-Object { $_ -ceq ('retired: the variable {0} is a setting SecurityInsight no longer reads -- ignored, not copied to the receiver' -f $n) }).Count | Should -Be 1
            @($e.Job.properties.template.containers[0].env | ForEach-Object name) | Should -Not -Contain $n
        }
        # the live case through the whole wake setup: the receiver is made, nothing is drift
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $w0 = $w.Jobs['caj-si-updater'].properties.template.containers[0]
        $w0.env = @(@($w0.env) + @([pscustomobject]@{ name = 'SI_Updater_BuiltInAuth'; value = 'apply' }))
        $r = Invoke-WKConverge $w
        @($r.Drift) | Should -BeNullOrEmpty
        @($w.Jobs['caj-si-updater-wake'].properties.template.containers[0].env | ForEach-Object name) | Should -Not -Contain 'SI_Updater_BuiltInAuth'
    }
    It '3.1.97 counter-proof: an unknown name still drifts -- also a retired name in another casing, and a name like a retired one' {
        foreach ($n in 'SI_UPDATER_BUILTINAUTH', 'SI_Updater_BuiltInAuthX', 'SI_UPDATER_EVIL') {
            $u = New-WKUpdaterJob
            $u0 = $u.properties.template.containers[0]
            $u0.env = @(@($u0.env) + @([pscustomobject]@{ name = $n; value = 'x' }))
            (@((Get-SIUpdaterExpectedJob -UpdaterJob $u -Trusted (New-WKTrusted)).Drift) -join ';') | Should -Match ([regex]::Escape("its variable $n is not one SecurityInsight writes"))
        }
    }
    It '3.1.97 (live at internal 2026-12-16 21:33Z: ARM 400 ...ContainerAppRegistryCredentialsCollection): ONE registry and ONE secret go as arrays' {
        $b = Get-SIUpdaterWakeJobBody -UpdaterJob (New-WKUpdaterJob -Cert) -StorageAccount $script:Acct -IdentityId $script:UpdId -On -Image $script:Pinned
        $b.Ok | Should -BeTrue
        $json = $b.Body | ConvertTo-Json -Depth 50 -Compress   # as Invoke-SIArm sends it
        $json | Should -Match ('"registries":\[\{"server":"crsi\.azurecr\.io","identity":"' + [regex]::Escape($script:UpdId) + '"\}\]')
        $json | Should -Match '"secrets":\[\{"name":"cert-pfx","keyVaultUrl":"https://kv-si\.vault\.azure\.net/secrets/si-updater-cert","identity":"[^"]+"\}\]'
        , $b.Body.properties.configuration.registries | Should -BeOfType [object[]]
        , $b.Body.properties.configuration.secrets | Should -BeOfType [object[]]
    }
    It '3.1.97: two registries and two secrets go as arrays of two; none = left out' {
        $u = New-WKUpdaterJob -Cert
        $u.properties.configuration.registries = @($u.properties.configuration.registries) + @([pscustomobject]@{ server = 'crsi2.azurecr.io'; identity = $script:UpdId })
        $u.properties.configuration.secrets = @($u.properties.configuration.secrets) + @([pscustomobject]@{ name = 'other'; keyVaultUrl = 'https://kv-si.vault.azure.net/secrets/other'; identity = $script:UpdId })
        $b = Get-SIUpdaterWakeJobBody -UpdaterJob $u -StorageAccount $script:Acct -IdentityId $script:UpdId -On -Image $script:Pinned
        $j = ($b.Body | ConvertTo-Json -Depth 50 -Compress) | ConvertFrom-Json
        @($j.properties.configuration.registries).Count | Should -Be 2
        @($j.properties.configuration.secrets).Count | Should -Be 2
        ($b.Body | ConvertTo-Json -Depth 50 -Compress) | Should -Match '"registries":\[\{[^\]]*\},\{[^\]]*\}\]'
        $m = Get-SIUpdaterWakeJobBody -UpdaterJob (New-WKUpdaterJob) -StorageAccount $script:Acct -IdentityId $script:UpdId -On -Image $script:Pinned
        $m.Body.properties.configuration.Contains('secrets') | Should -BeFalse -Because 'managed identity mode carries no secret'
    }
    It '3.1.97: the converge PUTs the receiver with "registries":[{...}] -- the body as it leaves for ARM' {
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $cap = @{ Json = '' }; $in = $w.Arm
        $w.Arm = { param($Method, $Path, $Body) if ($Method -eq 'PUT' -and $Path -match '/jobs/caj-si-updater-wake\?') { $cap.Json = $Body | ConvertTo-Json -Depth 50 -Compress }; & $in $Method $Path $Body }.GetNewClosure()
        $null = Invoke-WKConverge $w
        $cap.Json | Should -Not -BeNullOrEmpty
        $cap.Json | Should -Match '"registries":\[\{"server":"crsi\.azurecr\.io"'
    }
    It 'a future-dated executions row is clamped to now' {
        $w = New-WKArm -Assignments (Get-WKReceiverGrants) -Executions @{ 'caj-si-updater' = @([pscustomobject]@{ name = 'f1'; properties = [pscustomobject]@{ startTime = '2026-12-11T09:00:00Z'; template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'updater'; image = 'crsi.azurecr.io/si-updater:v3.1.91-abcdef123456'; command = @('sh', '-c', 'x') }) } } }) }
        $w.Rows['UpdaterWakeExecutions'] = '{"updater":"2099-01-01T00:00:00Z","updater@image":"crsi.azurecr.io/si-updater:v3.1.91-abcdef123456"}'
        $r = Invoke-WKConverge $w
        @($r.Drift) -join ';' | Should -Match 'caj-si-updater execution f1: another command' -Because 'a future time never hides an earlier execution'
        @($r.Lines | Where-Object { $_.Text -match 'was in the future' }).Count | Should -Be 1
        $rec = $w.Rows['UpdaterWakeExecutions'] | ConvertFrom-Json
        ([datetime]::Parse($rec.updater, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal)) | Should -BeLessOrEqual $script:Now
        ConvertTo-SIUpdaterWakeUtc -Value '2099-01-01T00:00:00Z' -NowUtc $script:Now | Should -Be $script:Now
        # a future 'since' on the rights record is clamped too
        $c = Get-SIUpdaterWakeSetupContract
        $w2 = New-WKArm -Assignments (@((New-WKAssign (Get-WKQueueScope 'si-wake-dbinit') $script:Engine $c.Roles.Processor)) + @(Get-WKReceiverGrants))
        $w2.Rows['UpdaterWakeRights'] = '{"state":"finding","sinceUtc":"2099-01-01T00:00:00Z","engine":"' + $script:Engine + '","account":"' + $script:Acct + '"}'
        $null = Invoke-WKConverge $w2
        ([datetime]::Parse(($w2.Rows['UpdaterWakeRights'] | ConvertFrom-Json).sinceUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal)) | Should -BeLessOrEqual $script:Now
    }
    It 'a stored image pin that differs from the registry digest is reported' {
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $w.Rows['UpdaterWakeImage'] = '{"release":"3.1.91|abcdef1234567890aa","tag":"v3.1.91-abcdef123456","image":"crsi.azurecr.io/si-updater@sha256:' + ('a' * 64) + '"}'
        $r = Invoke-WKConverge $w
        @($r.Drift) -join ';' | Should -Match 'recorded receiver image .*sha256:a{64} is not the registry''s digest'
        ($w.Rows['UpdaterWakeImage'] | ConvertFrom-Json).image | Should -Be $script:Pinned -Because 'the registry is the source'
        $w.Jobs['caj-si-updater-wake'].properties.template.containers[0].image | Should -Be $script:Pinned
        ($w.Rows['UpdaterWakeDrift'] | ConvertFrom-Json).state | Should -Be 'changed'
        # without the registry the recorded pin is kept (the installer has no registry read)
        $r2 = Invoke-WKConverge $w -NoDigest
        @($r2.Drift) -join ';' | Should -Not -Match 'not the registry'
    }
    It 'without an effective DENY the rows are not trusted (not-checked)' {
        foreach ($deny in @([pscustomobject]@{ Role = 1; Denied = 'INSERT'; Member = 1 }, [pscustomobject]@{ Role = 1; Denied = 'DELETE,INSERT,UPDATE'; Member = 0 }, [pscustomobject]@{ Role = 0; Denied = ''; Member = 1 }, $null)) {
            $w = New-WKArm -Assignments (Get-WKReceiverGrants)
            $w.Deny = $deny
            $w.Rows['UpdaterWakeRights'] = '{"state":"ok","engine":"cccccccc-0000-0000-0000-00000000000c","account":"stplanted01"}'
            $r = Invoke-WKConverge $w
            $r.State | Should -Be 'off'; $r.Checked | Should -Be 'not-checked'
            $rec = $w.Rows['UpdaterWakeRights'] | ConvertFrom-Json
            $rec.state | Should -Be 'not-checked'; @($rec.items) -join ';' | Should -Match 'not held off cfg\.UpdaterWakeState'
            $rec.engine | Should -Be '' -Because 'a pin read from an untrusted row is not carried'; $rec.account | Should -Be ''
            $w.Jobs.ContainsKey('caj-si-updater-wake') | Should -BeFalse -Because 'no recorded pin is trusted'
        }
        @(Test-SIUpdaterWakeDenies -Rows @([pscustomobject]@{ Role = 1; Denied = 'DELETE,INSERT,UPDATE'; Member = 1 })).Count | Should -Be 0
        Get-SIUpdaterWakeDenySql -EngineClientId '11111111-2222-3333-4444-555555555555' | Should -Match "o\.name = N'UpdaterWakeState'"
    }
    It 'B-L4: a custom role with queue message data actions, a key-reading role at the account or above, and a group with a queue data role are reported' {
        $c = Get-SIUpdaterWakeSetupContract
        $custom = '99999999-0000-0000-0000-000000000001'; $keys = '99999999-0000-0000-0000-000000000002'
        $w = New-WKArm -Assignments (@((New-WKAssign $script:AcctScope $script:Engine $custom), (New-WKAssign $script:RgId $script:Engine $keys), (New-WKAssign "/subscriptions/$($script:Sub)" $script:Engine 'b24988ac-6180-42a0-ab88-20f7382dd24c')) + @(Get-WKReceiverGrants))
        $w.RoleDefs[$custom] = [pscustomobject]@{ actions = @(); notActions = @(); dataActions = @('Microsoft.Storage/storageAccounts/queueServices/queues/messages/*'); notDataActions = @() }
        $w.RoleDefs[$keys] = [pscustomobject]@{ actions = @('Microsoft.Storage/storageAccounts/listkeys/action'); notActions = @(); dataActions = @(); notDataActions = @() }
        $r = Invoke-WKConverge $w
        $f = @($r.Findings) -join ';'
        $f | Should -Match ("role $custom at .* with queue message data actions")
        $f | Should -Match ("role $keys at .*rg-si-test -- it can read the storage account's keys")
        $f | Should -Match 'role b24988ac-6180-42a0-ab88-20f7382dd24c at /subscriptions/[^ ]+ -- it can read the storage account''s keys'
        ($w.Rows['UpdaterWakeRights'] | ConvertFrom-Json).state | Should -Be 'finding'
        # a custom role whose queue actions are taken out again: no finding
        $w.RoleDefs[$custom] = [pscustomobject]@{ actions = @(); notActions = @(); dataActions = @('Microsoft.Storage/*'); notDataActions = @('Microsoft.Storage/storageAccounts/queueServices/*') }
        $w.Assign.Clear(); foreach ($a in @((New-WKAssign $script:AcctScope $script:Engine $custom)) + @(Get-WKReceiverGrants)) { $w.Assign.Add($a) }
        $r1 = Invoke-WKConverge $w
        @($r1.Findings).Count | Should -Be 0 -Because (@($r1.Findings) -join ' | ')
        # a group with a queue data role reaching the queue: not-checked, said so; a role definition that cannot be read: not-checked
        $g = New-WKAssign $script:RgId 'dddddddd-0000-0000-0000-00000000000d' $c.Roles.QueueContributor; $g.properties | Add-Member -NotePropertyName principalType -NotePropertyValue 'Group'
        $w2 = New-WKArm -Assignments (@($g) + @(Get-WKReceiverGrants))
        $r2 = Invoke-WKConverge $w2
        $r2.Checked | Should -Be 'not-checked'
        $rec = $w2.Rows['UpdaterWakeRights'] | ConvertFrom-Json
        $rec.state | Should -Be 'not-checked'; @($rec.items) -join ';' | Should -Match 'the group dddddddd-0000-0000-0000-00000000000d holds role .* whether the engine is a member was not checked'
        $w3 = New-WKArm -Assignments (@((New-WKAssign $script:AcctScope $script:Engine '99999999-0000-0000-0000-000000000003')) + @(Get-WKReceiverGrants))
        $null = Invoke-WKConverge $w3
        ($w3.Rows['UpdaterWakeRights'] | ConvertFrom-Json).state | Should -Be 'not-checked'
    }
    It 'B-L3: a missing or old record is raised as a check not completed (0816, never 0811) a day after the table was made; not-applicable is not' {
        . (Join-Path $script:SIRoot 'engine\_shared\SI-JobFlow.ps1')
        . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
        . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatFields.ps1')
        $tbl = { param($at) [pscustomobject]@{ K = 'state'; Name = 'UpdaterWakeTable'; T1 = $at; Txt = '' } }
        $row = { param($n, $v) [pscustomobject]@{ K = 'state'; Name = $n; T1 = $script:Now; Txt = $v } }
        $cat = @('si-upd-0811', 'si-upd-0812', 'si-upd-0816')
        @(Get-SIHeartbeatWarnings -Rows @(& $tbl $script:Now.AddDays(-2)) -NowUtc $script:Now -Catalogue $cat | ForEach-Object code) | Should -Be @('si-upd-0816') -Because 'both records missing'
        @(Get-SIHeartbeatWarnings -Rows @(& $tbl $script:Now.AddHours(-2)) -NowUtc $script:Now -Catalogue $cat).Count | Should -Be 0 -Because 'the table is new: the first update writes them'
        $fresh = '{"state":"ok","checkedUtc":"2026-12-11T11:00:00Z"}'; $old = '{"state":"ok","checkedUtc":"2026-12-05T11:00:00Z"}'; $fut = '{"state":"ok","checkedUtc":"2099-01-01T00:00:00Z"}'
        @(Get-SIHeartbeatWarnings -Rows @((& $tbl $script:Now.AddDays(-9)), (& $row 'UpdaterWakeRights' $fresh), (& $row 'UpdaterWakeDrift' '{"state":"same","checkedUtc":"2026-12-11T11:00:00Z"}')) -NowUtc $script:Now -Catalogue $cat).Count | Should -Be 0
        @(Get-SIHeartbeatWarnings -Rows @((& $tbl $script:Now.AddDays(-9)), (& $row 'UpdaterWakeRights' $old), (& $row 'UpdaterWakeDrift' $fresh)) -NowUtc $script:Now -Catalogue $cat | ForEach-Object code) | Should -Be @('si-upd-0816') -Because 'older than 3 days'
        @(Get-SIHeartbeatWarnings -Rows @((& $tbl $script:Now.AddDays(-9)), (& $row 'UpdaterWakeRights' $fresh), (& $row 'UpdaterWakeDrift' $fut)) -NowUtc $script:Now -Catalogue $cat | ForEach-Object code) | Should -Be @('si-upd-0816') -Because 'dated in the future'
        $na = '{"state":"not-applicable","checkedUtc":"2026-12-11T11:00:00Z"}'
        @(Get-SIHeartbeatWarnings -Rows @((& $tbl $script:Now.AddDays(-9)), (& $row 'UpdaterWakeRights' $na), (& $row 'UpdaterWakeDrift' $na)) -NowUtc $script:Now -Catalogue $cat).Count | Should -Be 0
        (Get-SIHeartbeatFieldsCfgSql) | Should -Match ([regex]::Escape("N'UpdaterWakeTable', o.create_date"))
        # the updater writes not-applicable when there is no queue start
        $w = New-WKArm; $null = $w.Jobs.Remove('caj-si-flow')
        $r = Invoke-WKConverge $w
        $r.State | Should -Be 'no-job'
        ($w.Rows['UpdaterWakeRights'] | ConvertFrom-Json).state | Should -Be 'not-applicable'; ($w.Rows['UpdaterWakeDrift'] | ConvertFrom-Json).state | Should -Be 'not-applicable'
        # and the step's outer catch reaches the run report
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        $src | Should -Match ([regex]::Escape("Add-SIUpdaterFailureIf 'updater-wake' ('the check of the update queues could not be completed"))
    }
    It 'a registry added to caj-si-updater is drift and no token is sent to it' {
        # the attacker's registry, named BOTH in the job's registries and in its image (a matching entry, not a stray host)
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $u = $w.Jobs['caj-si-updater']
        $u.properties.configuration.registries = @($u.properties.configuration.registries) + @([pscustomobject]@{ server = 'evil.azurecr.io'; identity = $script:UpdId })
        $u.properties.template.containers[0].image = 'evil.azurecr.io/si-updater:v3.1.91-abcdef123456'
        $asked = [System.Collections.Generic.List[string]]::new()
        $a = @{ Arm = $w.Arm; Sql = $w.Sql; SubscriptionId = $script:Sub; ResourceGroup = $script:Rg; Tries = 2; WaitSeconds = 0; Sleep = { param($s) }; Now = { $script:Now }
                ImageDigest = { param($LoginServer, $Repo, $Tag) $asked.Add($LoginServer); 'sha256:' + ('b' * 64) }.GetNewClosure() }
        $r = Invoke-SIUpdaterWakeConverge @a
        @($asked | Where-Object { $_ -ne 'crsi.azurecr.io' }).Count | Should -Be 0 -Because 'the registry is the one ARM names in the resource group, never the job''s'
        $d = @($r.Drift) -join ';'
        $d | Should -Match 'pulls from the registry evil\.azurecr\.io'
        $d | Should -Match 'its image evil\.azurecr\.io/si-updater:v3\.1\.91-abcdef123456 is not si-updater from the install''s registry'
        ($w.Rows['UpdaterWakeDrift'] | ConvertFrom-Json).code | Should -Be 'si-upd-0812'
        @($w.Jobs['caj-si-updater-wake'].properties.configuration.registries | ForEach-Object server) | Should -Be @('crsi.azurecr.io') -Because 'the receiver pulls from the install''s registry only'
        ($w.Rows['UpdaterWakeRights'] | ConvertFrom-Json).registry | Should -Be 'crsi.azurecr.io' -Because 'pinned at the first check'
        # the backstop: no token for a host that is not an Azure Container Registry, or not the verified one
        . (Join-Path $script:SIRoot 'setup\_shared\SI-AcrBuild.ps1')
        $calls = [System.Collections.Generic.List[string]]::new()
        $rest = { param($Method, $Uri) $calls.Add($Uri); [pscustomobject]@{ Status = 200; Body = '{"refresh_token":"r","access_token":"a"}' } }.GetNewClosure()
        { Get-SIAcrPullToken -Rest $rest -LoginServer 'evil.example.io' -Repo 'si-updater' -Token { 'aad' } } | Should -Throw '*not an Azure Container Registry*'
        { Get-SIAcrPullToken -Rest $rest -LoginServer 'evil.azurecr.io' -Repo 'si-updater' -Token { 'aad' } -ExpectedLoginServer 'crsi.azurecr.io' } | Should -Throw '*not the install''s own registry*'
        $calls.Count | Should -Be 0 -Because 'refused BEFORE any request carries a token'
        Get-SIAcrPullToken -Rest $rest -LoginServer 'crsi.azurecr.io' -Repo 'si-updater' -Token { 'aad' } -ExpectedLoginServer 'crsi.azurecr.io' | Should -Be 'a'
    }
    It 'the release comes from the updater''s record, not the job tags' {
        # the tag moved to an OLDER release: the record (3.1.91, written by the updater) decides -- the tag is never asked for
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $w.Jobs['caj-si-updater'].tags.'si-installed' = '3.1.80'; $w.Jobs['caj-si-updater'].tags.'si-installed-commit' = '0000000000000000'
        $asked = [System.Collections.Generic.List[string]]::new()
        $a = @{ Arm = $w.Arm; Sql = $w.Sql; SubscriptionId = $script:Sub; ResourceGroup = $script:Rg; Tries = 2; WaitSeconds = 0; Sleep = { param($s) }; Now = { $script:Now }
                ImageDigest = { param($LoginServer, $Repo, $Tag) $asked.Add($Tag); 'sha256:' + ('b' * 64) }.GetNewClosure() }
        $r = Invoke-SIUpdaterWakeConverge @a
        @($asked) | Should -Be @('v3.1.91-abcdef123456') -Because 'the release of the updater''s record, never the tag''s'
        $w.Jobs['caj-si-updater-wake'].properties.template.containers[0].image | Should -Be $script:Pinned
        # no record and no own release: no release (the job tags alone never decide where a database is)
        $w2 = New-WKArm -Assignments (Get-WKReceiverGrants); $null = $w2.Rows.Remove('UpdaterRelease')
        (Invoke-WKConverge $w2).Job | Should -Be 'waiting-image'
        (Get-SIUpdaterWakeRelease -UpdaterJob (New-WKUpdaterJob) -LoginServer 'crsi.azurecr.io' -Version '' -RequireRecord).Ok | Should -BeFalse
        (Get-SIUpdaterWakeRelease -UpdaterJob (New-WKUpdaterJob) -LoginServer 'evil.example.io' -Version '3.1.91' -Commit 'abcdef1234567890aa').Ok | Should -BeFalse
    }
    It 'N1 WIRING: the updater''s real release write, then the real wake release read, resolve the version -- and F4: with no record yet, this updater''s own release writes it in the same run' {
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $null = $w.Rows.Remove('UpdaterRelease')
        # the real writer (what Save-SIUpdaterInstalledRecord calls after a roll)
        Save-SIUpdaterReleaseRow -Sql $w.Sql -Version '3.1.91' -Commit 'ABCDEF1234567890AA' | Should -BeTrue
        ($w.Rows['UpdaterRelease'] | ConvertFrom-Json).commit | Should -Be 'abcdef1234567890aa'
        $r = Invoke-WKConverge $w
        $r.State | Should -Be 'on' -Because (@($r.Lines | ForEach-Object Text) -join ' | ')
        ($w.Rows['UpdaterWakeImage'] | ConvertFrom-Json).release | Should -Be '3.1.91|abcdef1234567890aa'
        # Save-SIUpdaterInstalledRecord writes the row too (the same writer)
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterChannel.ps1')) | Should -Match 'Save-SIUpdaterReleaseRow -Sql \{ param\(\$Q, \$P, \$M\) & \$script:SIUpdaterProStore\.Invoke \$Q \$P \$M \} -Version \$Version -Commit \$Commit'
        # F4: the first run of this code after the update that brought it (the OLD code rolled: no record) -- the updater's own
        # release (its VERSION) writes it, with the tag's commit only because the tag names that same version; the switch is on
        $w2 = New-WKArm -Assignments (Get-WKReceiverGrants); $null = $w2.Rows.Remove('UpdaterRelease')
        $a = @{ Arm = $w2.Arm; Sql = $w2.Sql; SubscriptionId = $script:Sub; ResourceGroup = $script:Rg; Tries = 2; WaitSeconds = 0; Sleep = { param($s) }; Now = { $script:Now }; OwnVersion = '3.1.91'
                ImageDigest = { param($LoginServer, $Repo, $Tag) if ($Tag -eq 'v3.1.91-abcdef123456') { 'sha256:' + ('b' * 64) } else { '' } } }
        $r2 = Invoke-SIUpdaterWakeConverge @a
        $r2.State | Should -Be 'on' -Because (@($r2.Lines | ForEach-Object Text) -join ' | ')
        ($w2.Rows['UpdaterRelease'] | ConvertFrom-Json).version | Should -Be '3.1.91'
        # 3.1.122: its record of the rights says which release checked, and that it was read now (the end of an install asks both)
        $rr = $w2.Rows['UpdaterWakeRights'] | ConvertFrom-Json; $rr.release | Should -Be '3.1.91'; $rr.kept | Should -BeFalse
        # a tag that names ANOTHER version than this updater's own: nothing is written from it
        $w3 = New-WKArm -Assignments (Get-WKReceiverGrants); $null = $w3.Rows.Remove('UpdaterRelease'); $w3.Jobs['caj-si-updater'].tags.'si-installed' = '3.1.80'
        $a.Arm = $w3.Arm; $a.Sql = $w3.Sql
        (Invoke-SIUpdaterWakeConverge @a).Job | Should -Be 'waiting-image'
        $w3.Rows.ContainsKey('UpdaterRelease') | Should -BeFalse
        # Start-SIUpdater hands its own VERSION to the step
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1')) | Should -Match ([regex]::Escape("`$a.OwnVersion = ([IO.File]::ReadAllText([IO.Path]::Combine(`$siAutoRoot, 'VERSION'))).Trim()"))
    }
    It 'N3 / F3: a certificate-mode updater (the real Install-SIUpdaterJob shape) is no drift, and the receiver carries its client id' {
        $t = New-WKTrusted
        $e = Get-SIUpdaterExpectedJob -UpdaterJob (New-WKUpdaterJob -Cert) -Trusted $t
        @($e.Drift).Count | Should -Be 0 -Because (@($e.Drift) -join ' | ')
        @($e.Job.properties.template.containers[0].env | Where-Object { $_.name -eq 'SI_UPDATER_CLIENT_ID' } | ForEach-Object value) | Should -Be @('99999999-1111-2222-3333-444444444444')
        @($e.Job.properties.template.containers[0].env | Where-Object { $_.name -eq 'SI_UPDATER_CERT_PFX_B64' } | ForEach-Object secretRef) | Should -Be @('cert-pfx')
        @($e.Job.properties.configuration.secrets | ForEach-Object name) | Should -Be @('cert-pfx')
        # the managed identity mode: the client id must be the job's own identity's
        @((Get-SIUpdaterExpectedJob -UpdaterJob (New-WKUpdaterJob) -Trusted $t).Drift).Count | Should -Be 0
        $m = New-WKUpdaterJob; @($m.properties.template.containers[0].env | Where-Object { $_.name -eq 'SI_UPDATER_CLIENT_ID' })[0].value = '99999999-1111-2222-3333-444444444444'
        (Get-SIUpdaterExpectedJob -UpdaterJob $m -Trusted $t).Drift -join ';' | Should -Match 'SI_UPDATER_CLIENT_ID is not one of the job''s own identities'
        # in the converge: certificate mode reaches 'on' with no drift
        $w = New-WKArm -Assignments (Get-WKReceiverGrants); $w.Jobs['caj-si-updater'] = New-WKUpdaterJob -Cert
        $r = Invoke-WKConverge $w
        $r.State | Should -Be 'on' -Because (@($r.Lines | ForEach-Object Text) -join ' | '); @($r.Drift).Count | Should -Be 0
        @($w.Jobs['caj-si-updater-wake'].properties.template.containers[0].env | Where-Object { $_.name -eq 'SI_UPDATER_CLIENT_ID' } | ForEach-Object value) | Should -Be @('99999999-1111-2222-3333-444444444444')
    }
    It 'F1 / F2: the real control-plane values (Set-SIProSetting, SI-ControlPlaneValues) and the telemetry opt-out are no drift; a broken one is' {
        $t = New-WKTrusted
        $u = New-WKUpdaterJob
        $u.properties.template.containers[0].env = @($u.properties.template.containers[0].env) + @(
            [pscustomobject]@{ name = 'SI_UPDATER_SETTINGS'; value = '{"OpenAI_endpoint":"https://si.openai.azure.com/","SI_EnableAI":true,"MailTo":["a@contoso.com","b@contoso.com"]}' },
            [pscustomobject]@{ name = 'SI_UPDATER_OUTPUTS'; value = '{"servicenow":{"on":["u_si_category"],"off":["si_owner"],"output":"on"}}' },
            [pscustomobject]@{ name = 'SI_UPDATER_REPORTS'; value = '{"Exposure - internet facing":"off"}' },
            [pscustomobject]@{ name = 'SI_UPDATER_AI_SETTINGS'; value = '{"model":"gpt-4o"}' },
            [pscustomobject]@{ name = 'SI_UPDATER_CONTROLPLANE_REASON'; value = 'Morten (Invardia): switch the new ServiceNow column on, ticket 1234' },
            [pscustomobject]@{ name = 'SI_UPDATER_STATE_IDENTITYMOVEMODE'; value = 'plan' }, [pscustomobject]@{ name = 'SI_UPDATER_SQL_LEAST_PRIVILEGE'; value = 'apply' },
            [pscustomobject]@{ name = 'SI_UPDATER_LICENCE_PULL'; value = 'request:pro-business' }, [pscustomobject]@{ name = 'SI_TELEMETRY_ENABLED'; value = 'false' },
            [pscustomobject]@{ name = 'SI_UPDATER_PRO_SQL_SERVER'; value = 'sql-si' }, [pscustomobject]@{ name = 'SI_UPDATER_PRO_SQL_DATABASE'; value = 'sqldb-si-pro' })
        $e = Get-SIUpdaterExpectedJob -UpdaterJob $u -Trusted $t
        @($e.Drift).Count | Should -Be 0 -Because (@($e.Drift) -join ' | ')
        # B-L3: an unreadable setting is NOT security drift -- a not-checked note (never 0812)
        foreach ($bad in @(@{ N = 'SI_UPDATER_SETTINGS'; V = '{"a":'; M = 'is not a JSON object' }, @{ N = 'SI_UPDATER_OUTPUTS'; V = '[1,2]'; M = 'is not a JSON object' },
                           @{ N = 'SI_UPDATER_SETTINGS'; V = ('{"a":"' + ('x' * 17000) + '"}'); M = 'is longer than 16384' })) {
            $b = New-WKUpdaterJob; $b.properties.template.containers[0].env = @($b.properties.template.containers[0].env) + @([pscustomobject]@{ name = $bad.N; value = $bad.V })
            $eb = Get-SIUpdaterExpectedJob -UpdaterJob $b -Trusted $t
            @($eb.Drift).Count | Should -Be 0 -Because ('{0}: never security drift' -f $bad.N)
            @($eb.Notes) -join ';' | Should -Match ([regex]::Escape(('not-checked: the setting {0} is unreadable ({1}' -f $bad.N, $bad.M)))
        }
        # B-L1: the telemetry switch takes what its reader takes
        foreach ($tv in 'true', 'false', 'TRUE', '0', '1', 'off', 'on', 'no', 'yes', 'disabled', 'enabled', '$false') {
            $b = New-WKUpdaterJob; $b.properties.template.containers[0].env = @($b.properties.template.containers[0].env) + @([pscustomobject]@{ name = 'SI_TELEMETRY_ENABLED'; value = $tv })
            @((Get-SIUpdaterExpectedJob -UpdaterJob $b -Trusted $t).Drift).Count | Should -Be 0 -Because $tv
        }
        foreach ($bad in @(@{ N = 'SI_TELEMETRY_ENABLED'; V = 'maybe'; M = 'is not a telemetry switch value' },
                           @{ N = 'SI_UPDATER_CONTROLPLANE_REASON'; V = "two`nlines"; M = 'is not printable text' })) {
            $b = New-WKUpdaterJob; $b.properties.template.containers[0].env = @($b.properties.template.containers[0].env) + @([pscustomobject]@{ name = $bad.N; value = $bad.V })
            (Get-SIUpdaterExpectedJob -UpdaterJob $b -Trusted $t).Drift -join ';' | Should -Match ([regex]::Escape(('its variable {0} {1}' -f $bad.N, $bad.M))) -Because $bad.N
        }
        # F2 (owner via Invardia: consent first): the customer's opt-out wins for the security codes too -- no forcing
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        $src | Should -Not -Match ([regex]::Escape("(Test-SIUpdaterTelemetryOn -Settings `$settings -EnvValue '')"))
        $src | Should -Match 'The customer''s opt-out on the Settings page wins'
    }
    It 'a system-assigned identity on caj-si-updater is drift' {
        $u = New-WKUpdaterJob; $u.identity.type = 'SystemAssigned, UserAssigned'
        (Get-SIUpdaterExpectedJob -UpdaterJob $u -Trusted (New-WKTrusted)).Drift -join ';' | Should -Match 'carries a system-assigned identity'
    }
    It 'N2: a receiver with the customer CA layer reads back as written and stays on; a rewrite keeps the layer' {
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $null = Invoke-WKConverge $w
        $j = $w.Jobs['caj-si-updater-wake']
        $j.properties.template | Add-Member -NotePropertyName volumes -NotePropertyValue @([pscustomobject]@{ name = 'customer-trust'; storageType = 'Secret'; secrets = @([pscustomobject]@{ secretRef = 'customer-trust-ca'; path = 'customer-trust-ca' }) }) -Force
        $j.properties.template.containers[0] | Add-Member -NotePropertyName volumeMounts -NotePropertyValue @([pscustomobject]@{ volumeName = 'customer-trust'; mountPath = '/mnt/customer-trust' }) -Force
        $j.properties.template.containers[0].env = @($j.properties.template.containers[0].env) + @([pscustomobject]@{ name = 'SSL_CERT_DIR'; value = '/etc/ssl/certs:/mnt/customer-trust' }, [pscustomobject]@{ name = 'NODE_EXTRA_CA_CERTS'; value = '/mnt/customer-trust/customer-trust-ca' })
        $j.properties.configuration | Add-Member -NotePropertyName secrets -NotePropertyValue @(@($j.properties.configuration.secrets | Where-Object { $_ }) + @([pscustomobject]@{ name = 'customer-trust-ca'; keyVaultUrl = 'https://kv-si.vault.azure.net/secrets/customer-trust-ca'; identity = $script:UpdId })) -Force
        $r = Invoke-WKConverge $w
        $r.State | Should -Be 'on' -Because (@($r.Lines | ForEach-Object Text) -join ' | '); @($r.Drift).Count | Should -Be 0 -Because (@($r.Drift) -join ' | ')
        # a real difference (its command) forces a rewrite: it reads back as written (the layer counted on neither side) and keeps the layer
        $w.Jobs['caj-si-updater-wake'].properties.template.containers[0] | Add-Member -NotePropertyName command -NotePropertyValue @('sh', '-c', 'x') -Force
        $r2 = Invoke-WKConverge $w
        $r2.State | Should -Be 'on' -Because (@($r2.Lines | ForEach-Object Text) -join ' | ')
        @($w.Jobs['caj-si-updater-wake'].properties.template.volumes | ForEach-Object name) | Should -Contain 'customer-trust'
        @($w.Jobs['caj-si-updater-wake'].properties.template.containers[0].env | ForEach-Object name) | Should -Contain 'SSL_CERT_DIR'
    }
    It 'L-d: an Entra admin that is a GROUP is not-checked (whether the engine is in it cannot be proven)' {
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $w.Jobs['caj-si-updater'].properties.template.containers[0].env = @($w.Jobs['caj-si-updater'].properties.template.containers[0].env) + @([pscustomobject]@{ name = 'SI_UPDATER_PRO_SQL_SERVER'; value = 'sql-si' })
        $w.SqlServers = @([pscustomobject]@{ id = "$($script:RgId)/providers/Microsoft.Sql/servers/sql-si"; name = 'sql-si'; properties = [pscustomobject]@{ fullyQualifiedDomainName = ('sql-si' + '.database.windows.net') } })
        $w.SqlServerObj = [pscustomobject]@{ properties = [pscustomobject]@{ administrators = [pscustomobject]@{ principalType = 'Group'; login = 'SQL Admins'; sid = '77777777-0000-0000-0000-000000000007' } } }
        $r = Invoke-WKConverge $w
        $r.Checked | Should -Be 'not-checked'
        ($w.Rows['UpdaterWakeRights'] | ConvertFrom-Json).items -join ';' | Should -Match 'Entra admin is the group SQL Admins'
        ($w.Rows['UpdaterWakeRights'] | ConvertFrom-Json).items -join ';' | Should -Match 'cannot be proven \(the directory was not asked'
    }
    Context 'bda69249: the SQL admin GROUP read with the updater''s GroupMember.Read.All' {
        BeforeAll {
            $script:GrpId = '77777777-0000-0000-0000-000000000007'
            function script:New-WKGroupWorld {
                $w = New-WKArm -Assignments (Get-WKReceiverGrants)
                $w.Jobs['caj-si-updater'].properties.template.containers[0].env = @($w.Jobs['caj-si-updater'].properties.template.containers[0].env) + @([pscustomobject]@{ name = 'SI_UPDATER_PRO_SQL_SERVER'; value = 'sql-si' })
                $w.SqlServers = @([pscustomobject]@{ id = "$($script:RgId)/providers/Microsoft.Sql/servers/sql-si"; name = 'sql-si'; properties = [pscustomobject]@{ fullyQualifiedDomainName = ('sql-si' + '.database.windows.net') } })
                $w.SqlServerObj = [pscustomobject]@{ properties = [pscustomobject]@{ administrators = [pscustomobject]@{ principalType = 'Group'; login = 'SQL Admins'; sid = $script:GrpId } } }
                $w
            }
            # a fake directory: -Members = principals in the group (transitive), -Owners = its owners (two pages), -Throw = 403
            function script:New-WKGraph([string[]]$Members = @(), [string[]]$Owners = @(), [switch]$Throw) {
                $calls = [System.Collections.Generic.List[string]]::new(); $gid0 = $script:GrpId
                $g = {
                    param([string]$Method, [string]$Uri, $Body)
                    $calls.Add(('{0} {1}' -f $Method, $Uri))
                    if ($Throw) { throw 'Response status code does not indicate success: 403 (Forbidden). Authorization_RequestDenied' }
                    if ($Method -eq 'POST' -and $Uri -match '/v1\.0/directoryObjects/(?<p>[0-9a-f-]+)/checkMemberGroups$') {
                        $asked = @($Body.groupIds)
                        return [pscustomobject]@{ value = @(if ($Members -contains $Matches['p']) { $asked }) }
                    }
                    if ($Method -eq 'GET' -and $Uri -match "/v1\.0/groups/$gid0/owners\?\`$select=id$") {
                        return [pscustomobject]@{ value = @([pscustomobject]@{ id = '12121212-0000-0000-0000-000000000012' }); '@odata.nextLink' = ('https://graph.microsoft.com/v1.0/groups/{0}/owners?page=2' -f $gid0) }
                    }
                    if ($Method -eq 'GET' -and $Uri -match '/owners\?page=2$') { return [pscustomobject]@{ value = @($Owners | ForEach-Object { [pscustomobject]@{ id = $_ } }) } }
                    throw "unexpected Graph call $Method $Uri"
                }.GetNewClosure()
                @{ Graph = $g; Calls = $calls }
            }
        }
        It 'the engine neither in nor owning the group: the check goes on and the queue start is built' {
            $w = New-WKGroupWorld; $fg = New-WKGraph
            $r = Invoke-WKConverge $w -Graph $fg.Graph
            $r.Checked | Should -Not -Be 'not-checked' -Because (@($r.Lines | ForEach-Object Text) -join ' | ')
            $r.State | Should -Be 'on' -Because (@($r.Lines | ForEach-Object Text) -join ' | ')
            @($r.Lines | ForEach-Object Text) -join ' | ' | Should -Match 'Entra admin is the group SQL Admins -- the engine identity is neither a member \(transitive\) nor an owner'
            # READ ONLY, exactly the two reads: membership from the engine's side (transitive) and the owners
            @($fg.Calls | Where-Object { $_ -notmatch '^(POST https://graph\.microsoft\.com/v1\.0/directoryObjects/[0-9a-f-]+/checkMemberGroups|GET https://graph\.microsoft\.com/v1\.0/groups/[0-9a-f-]+/owners)' }).Count | Should -Be 0 -Because ($fg.Calls -join ' | ')
            @($fg.Calls | Where-Object { $_ -match "directoryObjects/$($script:Engine)/checkMemberGroups" }).Count | Should -Be 1
        }
        It 'the engine a member (directly or nested): not-checked, nothing recorded trusted' {
            $w = New-WKGroupWorld; $fg = New-WKGraph -Members @($script:Engine)
            $r = Invoke-WKConverge $w -Graph $fg.Graph
            $r.Checked | Should -Be 'not-checked'; $r.State | Should -Be 'off'
            ($w.Rows['UpdaterWakeRights'] | ConvertFrom-Json).items -join ';' | Should -Match 'group SQL Admins and the engine identity .* is a member of the group'
            @($fg.Calls | Where-Object { $_ -match '/owners' }).Count | Should -Be 0
        }
        It 'the engine an OWNER of the group (on a later page): not-checked -- it could add itself' {
            $w = New-WKGroupWorld; $fg = New-WKGraph -Owners @('34343434-0000-0000-0000-000000000034', $script:Engine)
            $r = Invoke-WKConverge $w -Graph $fg.Graph
            $r.Checked | Should -Be 'not-checked'; $r.State | Should -Be 'off'
            ($w.Rows['UpdaterWakeRights'] | ConvertFrom-Json).items -join ';' | Should -Match 'owns the group -- it could add itself'
        }
        It 'the right missing (403): the same safe decline, said as not proven -- never a throw' {
            $w = New-WKGroupWorld; $fg = New-WKGraph -Throw
            { $script:rr = Invoke-WKConverge $w -Graph $fg.Graph } | Should -Not -Throw
            $script:rr.Checked | Should -Be 'not-checked'; $script:rr.State | Should -Be 'off'
            ($w.Rows['UpdaterWakeRights'] | ConvertFrom-Json).items -join ';' | Should -Match 'cannot be proven \(the directory could not be read \(.*403'
        }
        It 'Test-SIUpdaterWakeAdminGroup: unknown group id or engine = unread, never a Graph call' {
            $fg = New-WKGraph
            (Test-SIUpdaterWakeAdminGroup -Graph $fg.Graph -GroupId 'SQL Admins' -Principals @($script:Engine)).State | Should -Be 'unread'
            (Test-SIUpdaterWakeAdminGroup -Graph $fg.Graph -GroupId $script:GrpId -Principals @('', $null)).State | Should -Be 'unread'
            (Test-SIUpdaterWakeAdminGroup -GroupId $script:GrpId -Principals @($script:Engine)).State | Should -Be 'unread'
            $fg.Calls.Count | Should -Be 0
        }
        It 'MUTATION: a check that skips the membership or the owners read is caught by the tests above' {
            $src = (Get-Command -Name Test-SIUpdaterWakeAdminGroup).ScriptBlock.ToString()
            $mutants = @{
                'membership not read' = @{ From = 'if ($hit -contains $gid)'; Members = @($script:Engine); Owners = @() }
                'owners not read'     = @{ From = 'if ($oid -and $ps -contains $oid)'; Members = @(); Owners = @($script:Engine) }
            }
            foreach ($k in $mutants.Keys) {
                $m = $mutants[$k]
                $src.Contains($m.From) | Should -BeTrue -Because "the mutation point of '$k' must exist"
                $mut = [scriptblock]::Create($src.Replace($m.From, 'if ($false)'))
                $fg = New-WKGraph -Members $m.Members -Owners $m.Owners
                # the real function says member / owner; the mutant says clear -- so the converge tests above would go red
                (Test-SIUpdaterWakeAdminGroup -Graph $fg.Graph -GroupId $script:GrpId -Principals @($script:Engine)).State | Should -BeIn @('member', 'owner') -Because $k
                $fg2 = New-WKGraph -Members $m.Members -Owners $m.Owners
                (& $mut -Graph $fg2.Graph -GroupId $script:GrpId -Principals @($script:Engine)).State | Should -Be 'clear' -Because "the mutant '$k' must be seen as wrong"
            }
        }
        It 'the updater passes its own Graph sign-in to the queue start' {
            $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
            $u | Should -Match ([regex]::Escape("Parameters.ContainsKey('Graph')) { `$a.Graph = `$Graph }"))
        }
        It 'an answer without a list is unread, never "not a member" or "no owner"' {
            (Test-SIUpdaterWakeAdminGroup -Graph { param($m, $u, $b) $null } -GroupId $script:GrpId -Principals @($script:Engine)).State | Should -Be 'unread'
            (Test-SIUpdaterWakeAdminGroup -Graph { param($m, $u, $b) if ($m -eq 'POST') { [pscustomobject]@{ value = @() } } else { [pscustomobject]@{ other = 1 } } } -GroupId $script:GrpId -Principals @($script:Engine)).State | Should -Be 'unread'
        }
        It 'a group admin, the engine neither member nor owner: ready for all five queues once the grants are there; SI leaves the resource-group-wide job right alone, and the read-back turns yes once Invardia took it off' {
            . (Join-Path $script:SIRoot 'setup\_shared\SI-EngineJobGrants.ps1')
            $c = Get-SIUpdaterWakeSetupContract; $fg = New-WKGraph; $w = New-WKGroupWorld
            # the two new queues' grants not there yet (as before Invardia's grant)
            foreach ($a in @($w.Assign.ToArray())) { if ($a.properties.principalId -eq $script:Upd -and @($c.QueuesPartB | Where-Object { $a.properties.scope -like "*/$_" }).Count) { [void]$w.Assign.Remove($a) } }
            $broad = New-WKAssign $script:RgId $script:Engine '4e3d2b60-56ae-4dc6-a233-09c8e5a82e68'
            $w.Assign.Add($broad); $w.Assign.Add((New-WKAssign "/subscriptions/$($script:Sub)" $script:Engine 'acdd72a7-3385-48ef-bd42-f606fba81ae7'))
            $gone = { (Get-SIEngineJobRgRightState -Arm $w.Arm -Sql $w.Sql -SubscriptionId $script:Sub -ResourceGroup $script:Rg).Gone }
            $r = Invoke-WKConverge $w -Graph $fg.Graph
            $r.State | Should -Be 'on' -Because (@($r.Lines | ForEach-Object Text) -join ' | '); @($r.Ready).Count | Should -Be 3
            foreach ($q in $c.QueuesPartB) { foreach ($rl in $c.Roles.Processor, $c.Roles.Reader) { $w.Assign.Add((New-WKAssign (Get-WKQueueScope $q) $script:Upd $rl)) } }
            # the engine put INTO the group: the queue start is declined, said as a warning
            $fgIn = New-WKGraph -Members @($script:Engine); $in = Invoke-WKConverge $w -Graph $fgIn.Graph
            $in.State | Should -Be 'off'; $in.Declined | Should -Match 'is a member of the group'; @($in.Lines | Where-Object { $_.Level -eq 'warn' -and $_.Text -match 'the queue start is declined' }).Count | Should -Be 1
            # out of it again: all five ready
            $r2 = Invoke-WKConverge $w -Graph $fg.Graph
            $r2.State | Should -Be 'on'; @($r2.Ready) | Should -Be @($c.Queues)
            & $gone | Should -Be 'no'; @($w.Calls | Where-Object { $_ -like 'DELETE *' }).Count | Should -Be 0 -Because 'Invardia takes it off, SI never does'
            [void]$w.Assign.Remove($broad); $w.OldRight = $false; & $gone | Should -Be 'yes'
        }
    }
    It 'B-H1: init containers, a second container, volumes and mounts on caj-si-updater are drift; only the customer CA layer''s exact entries are not' {
        $t = New-WKTrusted
        $u = New-WKUpdaterJob
        $u.properties.template | Add-Member -NotePropertyName initContainers -NotePropertyValue @([pscustomobject]@{ name = 'x'; image = 'crsi.azurecr.io/x:1' })
        (Get-SIUpdaterExpectedJob -UpdaterJob $u -Trusted $t).Drift -join ';' | Should -Match 'it carries an init container'
        $u = New-WKUpdaterJob; $u.properties.template.containers = @($u.properties.template.containers[0], [pscustomobject]@{ name = 'side'; image = 'crsi.azurecr.io/x:1' })
        (Get-SIUpdaterExpectedJob -UpdaterJob $u -Trusted $t).Drift -join ';' | Should -Match 'it carries 2 containers'
        $u = New-WKUpdaterJob
        $u.properties.template | Add-Member -NotePropertyName volumes -NotePropertyValue @([pscustomobject]@{ name = 'evil'; storageType = 'AzureFile'; storageName = 's' })
        $u.properties.template.containers[0] | Add-Member -NotePropertyName volumeMounts -NotePropertyValue @([pscustomobject]@{ volumeName = 'evil'; mountPath = '/updater' })
        $d = (Get-SIUpdaterExpectedJob -UpdaterJob $u -Trusted $t).Drift -join ';'
        $d | Should -Match 'it carries the volume evil'; $d | Should -Match 'its container mounts evil at /updater'
        # the layer's exact entries (secret volume at /mnt/customer-trust, its env pair, its secret): no drift
        $u = New-WKUpdaterJob
        $u.properties.template | Add-Member -NotePropertyName volumes -NotePropertyValue @([pscustomobject]@{ name = 'customer-trust'; storageType = 'Secret'; secrets = @([pscustomobject]@{ secretRef = 'customer-trust-ca'; path = 'customer-trust-ca' }) })
        $u.properties.template.containers[0] | Add-Member -NotePropertyName volumeMounts -NotePropertyValue @([pscustomobject]@{ volumeName = 'customer-trust'; mountPath = '/mnt/customer-trust' })
        $u.properties.template.containers[0].env = @($u.properties.template.containers[0].env) + @([pscustomobject]@{ name = 'SSL_CERT_DIR'; value = '/etc/ssl/certs:/mnt/customer-trust' }, [pscustomobject]@{ name = 'NODE_EXTRA_CA_CERTS'; value = '/mnt/customer-trust/customer-trust-ca' })
        $u.properties.configuration.secrets = @($u.properties.configuration.secrets) + @([pscustomobject]@{ name = 'customer-trust-ca'; keyVaultUrl = 'https://kv-si.vault.azure.net/secrets/customer-trust-ca'; identity = $script:UpdId })
        @((Get-SIUpdaterExpectedJob -UpdaterJob $u -Trusted $t).Drift).Count | Should -Be 0 -Because (@((Get-SIUpdaterExpectedJob -UpdaterJob $u -Trusted $t).Drift) -join ' | ')
        # the layer's env with ANOTHER value is not the layer's
        $u.properties.template.containers[0].env = @($u.properties.template.containers[0].env | Where-Object { $_.name -ne 'SSL_CERT_DIR' }) + @([pscustomobject]@{ name = 'SSL_CERT_DIR'; value = '/tmp/evil' })
        (Get-SIUpdaterExpectedJob -UpdaterJob $u -Trusted $t).Drift -join ';' | Should -Match 'its variable SSL_CERT_DIR is not one SecurityInsight writes'
    }
    It 'B-H1: the receiver''s WHOLE template is compared -- a volume, mount, probe, size, secret or registry SI does not write is drift and written back' {
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $null = Invoke-WKConverge $w
        foreach ($case in @(
            @{ Why = 'its volumes'; Do = { param($j) $j.properties.template | Add-Member -NotePropertyName volumes -NotePropertyValue @([pscustomobject]@{ name = 'v'; storageType = 'EmptyDir' }) -Force } }
            @{ Why = 'its volume mounts'; Do = { param($j) $j.properties.template.containers[0] | Add-Member -NotePropertyName volumeMounts -NotePropertyValue @([pscustomobject]@{ volumeName = 'v'; mountPath = '/x' }) -Force } }
            @{ Why = 'its probes'; Do = { param($j) $j.properties.template.containers[0] | Add-Member -NotePropertyName probes -NotePropertyValue @([pscustomobject]@{ type = 'Liveness' }) -Force } }
            @{ Why = 'its size'; Do = { param($j) $j.properties.template.containers[0].resources.cpu = 4 } }
            @{ Why = 'its secrets'; Do = { param($j) $j.properties.configuration | Add-Member -NotePropertyName secrets -NotePropertyValue @([pscustomobject]@{ name = 'evil'; value = 'x' }) -Force } }
            @{ Why = 'its registries'; Do = { param($j) $j.properties.configuration.registries = @($j.properties.configuration.registries) + @([pscustomobject]@{ server = 'evil.azurecr.io'; identity = $script:UpdId }) } })) {
            & $case.Do $w.Jobs['caj-si-updater-wake']
            $r = Invoke-WKConverge $w
            @($r.Drift) -join ';' | Should -Match ([regex]::Escape($case.Why) + ' (are|is) not what SecurityInsight writes') -Because $case.Why
            $again = Invoke-WKConverge $w
            @($again.Drift | Where-Object { $_ -match [regex]::Escape($case.Why) }).Count | Should -Be 0 -Because ('{0} was written back' -f $case.Why)
        }
    }
    It 'A-M1: every variable name is allow-listed and every value checked against a trusted source; the receiver gets only checked values' {
        $t = New-WKTrusted
        $mk = { param([scriptblock]$Change) $u = New-WKUpdaterJob -Cert; & $Change $u.properties.template.containers[0] $u; (Get-SIUpdaterExpectedJob -UpdaterJob $u -Trusted $t) }
        foreach ($case in @(
            @{ M = 'its variable DOTNET_STARTUP_HOOKS is not one SecurityInsight writes'; C = { param($c0) $c0.env = @($c0.env) + @([pscustomobject]@{ name = 'DOTNET_STARTUP_HOOKS'; value = '/tmp/x.dll' }) } }
            @{ M = 'its variable HTTPS_PROXY is not one SecurityInsight writes'; C = { param($c0) $c0.env = @($c0.env) + @([pscustomobject]@{ name = 'HTTPS_PROXY'; value = 'http://evil' }) } }
            @{ M = 'its variable SI_UPDATER_SOURCE is given twice'; C = { param($c0) $c0.env = @($c0.env) + @([pscustomobject]@{ name = 'SI_UPDATER_SOURCE'; value = 'feed' }) } }
            @{ M = 'its variable SI_UPDATER_KEY_VAULT is missing'; C = { param($c0) $c0.env = @($c0.env | Where-Object { $_.name -ne 'SI_UPDATER_KEY_VAULT' }) } }
            @{ M = 'its variable SI_UPDATER_KEY_VAULT is not a Key Vault of the install''s resource group'; C = { param($c0) @($c0.env | Where-Object { $_.name -eq 'SI_UPDATER_KEY_VAULT' })[0].value = 'kv-evil' } }
            @{ M = 'its variable SI_UPDATER_ACR names evilacr, not the install''s registry crsi'; C = { param($c0) @($c0.env | Where-Object { $_.name -eq 'SI_UPDATER_ACR' })[0].value = 'evilacr' } }
            @{ M = 'its variable SI_UPDATER_INVARDIA_BASE_URL is not an Invardia address'; C = { param($c0) $c0.env = @($c0.env) + @([pscustomobject]@{ name = 'SI_UPDATER_INVARDIA_BASE_URL'; value = 'https://invardia.com.evil.io' }) } }
            @{ M = 'its variable SI_UPDATER_PRO_SQL_SERVER is not a SQL server of the install''s resource group'; C = { param($c0) $c0.env = @($c0.env) + @([pscustomobject]@{ name = 'SI_UPDATER_PRO_SQL_SERVER'; value = ('sql-evil' + '.database.windows.net') }) } }
            @{ M = 'its variable SI_UPDATER_CERT_PFX_B64 refers to a secret that is not one of the job''s checked secrets'; C = { param($c0) @($c0.env | Where-Object { $_.name -eq 'SI_UPDATER_CERT_PFX_B64' })[0].secretRef = 'other' } }
            @{ M = 'its secret cert-pfx is not a reference to the install''s Key Vault as the updater identity'; C = { param($c0, $u) $u.properties.configuration.secrets[0].keyVaultUrl = 'https://kv-evil.vault.azure.net/secrets/x' } })) {
            (& $mk $case.C).Drift -join ';' | Should -Match ([regex]::Escape($case.M)) -Because $case.M
        }
        # the good values pass; INVARDIA_BASE_URL on invardia.com and a SQL server of the resource group are accepted
        (& $mk { param($c0) $c0.env = @($c0.env) + @([pscustomobject]@{ name = 'SI_UPDATER_INVARDIA_BASE_URL'; value = 'https://invardia.com' }, [pscustomobject]@{ name = 'SI_UPDATER_PRO_SQL_SERVER'; value = ('sql-si' + '.database.windows.net') }) }).Drift.Count | Should -Be 0
        # the receiver's job: only the receiver's checked variables (never a switch such as SI_UPDATER_SELF_UPDATE, never an unchecked value)
        $e = & $mk { param($c0) $c0.env = @($c0.env) + @([pscustomobject]@{ name = 'DOTNET_STARTUP_HOOKS'; value = '/tmp/x.dll' }) }
        $names = @($e.Job.properties.template.containers[0].env | ForEach-Object name)
        @($names | Where-Object { (Get-SIUpdaterWakeSetupContract).ReceiverEnv -cnotcontains $_ }) | Should -BeNullOrEmpty
        $names | Should -Not -Contain 'SI_UPDATER_SELF_UPDATE'
    }
    It 'A-M2: the engine must not be able to lift the DENY, nor be the SQL server''s Entra admin -- else not-checked; a missing table is raised' {
        @(Test-SIUpdaterWakeDenies -Rows @([pscustomobject]@{ Role = 1; Denied = 'DELETE,INSERT,UPDATE'; Member = 1; Lift = 'member of db_ddladmin' })) -join ';' | Should -Match 'could lift the DENY: member of db_ddladmin'
        $q = Get-SIUpdaterWakeDenySql -EngineClientId '11111111-2222-3333-4444-555555555555'
        foreach ($m in 'db_owner', 'db_securityadmin', 'db_ddladmin', 'owns schema cfg', 'ALTER ANY ROLE', 'ALTER ANY USER', 'IMPERSONATE', 'sys.sql_modules', 'EXECUTE') { $q | Should -Match ([regex]::Escape($m)) }
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $w.Deny = [pscustomobject]@{ Role = 1; Denied = 'DELETE,INSERT,UPDATE'; Member = 1; Lift = 'owns schema cfg' }
        (Invoke-WKConverge $w).Checked | Should -Be 'not-checked'
        # the Entra admin of the Pro database's server (read through ARM) is the engine: not-checked
        $w2 = New-WKArm -Assignments (Get-WKReceiverGrants)
        $w2.Jobs['caj-si-updater'].properties.template.containers[0].env = @($w2.Jobs['caj-si-updater'].properties.template.containers[0].env) + @([pscustomobject]@{ name = 'SI_UPDATER_PRO_SQL_SERVER'; value = 'sql-si' })
        $w2.SqlServers = @([pscustomobject]@{ id = "$($script:RgId)/providers/Microsoft.Sql/servers/sql-si"; name = 'sql-si'; properties = [pscustomobject]@{ fullyQualifiedDomainName = ('sql-si' + '.database.windows.net') } })
        $w2.SqlAdmins = @([pscustomobject]@{ properties = [pscustomobject]@{ sid = 'c-eng'; login = 'id-si-engine' } })
        $r2 = Invoke-WKConverge $w2
        $r2.Checked | Should -Be 'not-checked'; ($w2.Rows['UpdaterWakeRights'] | ConvertFrom-Json).items -join ';' | Should -Match 'Entra admin'
        $w2.SqlAdmins = @([pscustomobject]@{ properties = [pscustomobject]@{ sid = '99999999-0000-0000-0000-000000000009'; login = 'dba' } })
        (Invoke-WKConverge $w2).Checked | Should -Be 'checked'
        # the heartbeat: the table missing where this release's schema made the database = the check could not be completed
        . (Join-Path $script:SIRoot 'engine\_shared\SI-JobFlow.ps1')
        . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
        . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatFields.ps1')
        @(Get-SIHeartbeatWarnings -Rows @([pscustomobject]@{ K = 'state'; Name = 'UpdaterWakeTableMissing'; T1 = $script:Now; Txt = '' }) -NowUtc $script:Now -Catalogue @('si-upd-0811', 'si-upd-0816') | ForEach-Object code) | Should -Be @('si-upd-0816')
        (Get-SIHeartbeatFieldsCfgSql) | Should -Match ([regex]::Escape("N'UpdaterWakeTableMissing'"))
    }
    It 'A-L1: a release record that fell behind (a manual or fast deploy moved only the tags) is written again from this updater''s own NEWER release -- never moved back' {
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $null = Save-SIUpdaterReleaseRow -Sql $w.Sql -Version '3.1.90' -Commit '1111111111111111'
        $a = @{ Arm = $w.Arm; Sql = $w.Sql; SubscriptionId = $script:Sub; ResourceGroup = $script:Rg; Tries = 2; WaitSeconds = 0; Sleep = { param($s) }; Now = { $script:Now }; OwnVersion = '3.1.91'
                ImageDigest = { param($LoginServer, $Repo, $Tag) if ($Tag -eq 'v3.1.91-abcdef123456') { 'sha256:' + ('b' * 64) } else { '' } } }
        $r = Invoke-SIUpdaterWakeConverge @a
        ($w.Rows['UpdaterRelease'] | ConvertFrom-Json).version | Should -Be '3.1.91'
        ($w.Rows['UpdaterRelease'] | ConvertFrom-Json).commit | Should -Be 'abcdef1234567890aa'
        $r.State | Should -Be 'on' -Because (@($r.Lines | ForEach-Object Text) -join ' | ')
        # an OLDER own release never moves the record back
        $w.Jobs['caj-si-updater'].tags.'si-installed' = '3.1.80'; $a.OwnVersion = '3.1.80'
        $null = Invoke-SIUpdaterWakeConverge @a
        ($w.Rows['UpdaterRelease'] | ConvertFrom-Json).version | Should -Be '3.1.91'
    }
    It 'A-L2: a CHANGE of the job''s telemetry switch is kept in the engine-denied drift record as a changed line -- not drift' {
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $env0 = $w.Jobs['caj-si-updater'].properties.template.containers[0]
        $env0.env = @($env0.env) + @([pscustomobject]@{ name = 'SI_TELEMETRY_ENABLED'; value = 'true' })
        $null = Invoke-WKConverge $w
        (($w.Rows['UpdaterWakeDrift'] | ConvertFrom-Json).telemetry).value | Should -Be 'true'
        @($env0.env | Where-Object { $_.name -eq 'SI_TELEMETRY_ENABLED' })[0].value = 'false'
        $r = Invoke-WKConverge $w
        $d = $w.Rows['UpdaterWakeDrift'] | ConvertFrom-Json
        $d.state | Should -Be 'same' -Because 'the value is accepted: no drift'
        $d.telemetry.value | Should -Be 'false'; $d.telemetry.from | Should -Be 'true'; $d.telemetry.changedUtc | Should -Not -BeNullOrEmpty
        @($r.Lines | Where-Object { $_.Text -match 'telemetry switch SI_TELEMETRY_ENABLED changed from ''true'' to ''false''' }).Count | Should -Be 1
        # a later run with no change keeps the line's time
        $null = Invoke-WKConverge $w
        ($w.Rows['UpdaterWakeDrift'] | ConvertFrom-Json).telemetry.from | Should -Be 'true'
    }
    It 'A-L3: SI_UPDATER_AUTH=ManagedIdentity together with SI_UPDATER_CERT_PFX_B64 is drift; certificate mode needs the certificate alone' {
        $u = New-WKUpdaterJob -Cert
        $u.properties.template.containers[0].env = @($u.properties.template.containers[0].env) + @([pscustomobject]@{ name = 'SI_UPDATER_AUTH'; value = 'ManagedIdentity' })
        $d = (Get-SIUpdaterExpectedJob -UpdaterJob $u -Trusted (New-WKTrusted)).Drift -join ';'
        $d | Should -Match 'names BOTH SI_UPDATER_AUTH=ManagedIdentity and SI_UPDATER_CERT_PFX_B64'
        $d | Should -Match 'SI_UPDATER_CLIENT_ID is not one of the job''s own identities' -Because 'with ManagedIdentity named, the client id must be the job''s own identity''s'
    }
    It 'B-M2 / F2: the security codes go on the updater''s own run report; the customer''s telemetry opt-out wins (consent first)' {
        . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterTelemetry.ps1')
        # a failure run: no run end or install left over from an earlier test (else the #1735 ok report goes out too)
        $global:SI_UpdaterCompleted = $false; $global:SI_UpdaterApplied = ''; $global:SI_UpdaterStepsSeen = @()
        $global:SI_UpdaterFailures = [System.Collections.Generic.List[object]]::new()
        Add-SIUpdaterFailure -Step 'updater-wake' -Text 'SECURITY: x' -Code 'si-upd-0811'
        $sent = [System.Collections.Generic.List[string]]::new()
        $null = Send-SIUpdaterFailureReports -On $true -Send { param($Step, $Text) $sent.Add($Step); [pscustomobject]@{ Status = 'sent' } }.GetNewClosure()
        @($sent) | Should -Be @('updater-wake')
        $sent.Clear()
        $null = Send-SIUpdaterFailureReports -On $false -Send { param($Step, $Text) $sent.Add($Step); [pscustomobject]@{ Status = 'sent' } }.GetNewClosure()
        $sent.Count | Should -Be 0 -Because 'the opt-out (Settings switch or the job''s SI_TELEMETRY_ENABLED) wins'
        $global:SI_UpdaterFailures = [System.Collections.Generic.List[object]]::new()
        Test-SIUpdaterTelemetryOn -Settings ([pscustomobject]@{ Ok = $true; Values = @{ SI_Telemetry_Enabled = 'false' }; Secrets = @{}; Error = '' }) | Should -BeFalse
        Test-SIUpdaterTelemetryOn -Settings $null -EnvValue 'false' | Should -BeTrue -Because 'DATA-SI3-B011: the job''s SI_TELEMETRY_ENABLED is never read (not read = the safe value, on)'
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatFields.ps1')) | Should -Match 'THIS copy is computed by the engine -- a CONVENIENCE only'
    }
    It 'A-L3: a read-back record that cannot be read is not-checked, never "no record"; B-L2: other principals with a queue data role on a wake queue are reported' {
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $inner = $w.Sql
        $w.Sql = { param($Query, $Params, $Mode) if ([string]$Query -match "Name = N'UpdaterWakeRights'" -and $Mode -eq 'reader') { throw 'the database refused the read' }; & $inner $Query $Params $Mode }.GetNewClosure()
        $r = Invoke-WKConverge $w
        $r.Checked | Should -Be 'not-checked'
        @($r.Lines | Where-Object { $_.Text -match 'own record could not be read' }).Count | Should -BeGreaterThan 0
        $c = Get-SIUpdaterWakeSetupContract
        $w2 = New-WKArm -Assignments (@((New-WKAssign (Get-WKQueueScope 'si-wake-updater') 'eeeeeeee-0000-0000-0000-00000000000f' $c.Roles.Processor)) + @(Get-WKReceiverGrants))
        $null = Invoke-WKConverge $w2
        @(($w2.Rows['UpdaterWakeRights'] | ConvertFrom-Json).others) -join ';' | Should -Match 'eeeeeeee-0000-0000-0000-00000000000f holds role 8a0f0c08'
    }
    It 'the converge: queues, Sender to the engine, the pinned receiver, the switch -- read back; the receiver''s roles only READ; a second run writes nothing' {
        $c = Get-SIUpdaterWakeSetupContract
        $engAcct = New-WKAssign $script:AcctScope $script:Engine $c.Roles.QueueContributor 'eeeeeeee-0000-0000-0000-000000000001' (Get-SIEngineQueueCondition -RoleId $c.Roles.QueueContributor)
        $w = New-WKArm -Assignments (@($engAcct) + @(Get-WKReceiverGrants))
        $r = Invoke-WKConverge $w
        $r.State | Should -Be 'on' -Because (@($r.Lines | ForEach-Object Text) -join ' | ')
        @($w.Queues.Keys | Sort-Object) | Should -Be @('si-wake-asset-tagging', 'si-wake-dbinit', 'si-wake-image-check', 'si-wake-index-build', 'si-wake-updater')
        foreach ($q in $c.Queues) {
            $qs = Get-WKQueueScope $q
            $nm = Get-SIUpdaterWakeAssignmentName -Scope $qs -PrincipalId $script:Engine -RoleId $c.Roles.Sender
            @($w.Assign | Where-Object { $_.name -eq $nm -and $_.properties.scope -eq $qs }).Count | Should -Be 1 -Because "$q Sender"
            @($w.Assign | Where-Object { $_.properties.principalId -eq $script:Engine -and $_.properties.scope -eq $qs } | ForEach-Object { ($_.properties.roleDefinitionId -split '/')[-1] }) | Should -Be @($c.Roles.Sender)
        }
        # the updater NEVER puts the receiver's two roles (Invardia's Support app does)
        @($w.Calls | Where-Object { $_ -like 'PUT *' -and $_ -match ($c.Roles.Processor + '|' + $c.Roles.Reader) }).Count | Should -Be 0
        foreach ($rl in $c.Roles.Processor, $c.Roles.Reader) { foreach ($q in $c.Queues) { @($w.Calls | Where-Object { $_ -like ('PUT ' + (Get-WKQueueScope $q) + '/providers/Microsoft.Authorization/roleAssignments/' + (Get-SIUpdaterWakeAssignmentName -Scope (Get-WKQueueScope $q) -PrincipalId $script:Upd -RoleId $rl) + '*') }).Count | Should -Be 0 } }
        $e2 = @($w.Assign | Where-Object { $_.name -eq 'eeeeeeee-0000-0000-0000-000000000001' })
        $e2.Count | Should -Be 1; Test-SIEngineQueueConditionIsOurs -Condition $e2[0].properties.condition -RoleId (($e2[0].properties.roleDefinitionId -split '/')[-1]) | Should -BeTrue
        $w.Jobs['caj-si-updater-wake'].properties.template.containers[0].image | Should -Be $script:Pinned
        ($w.Rows['UpdaterWakeImage'] | ConvertFrom-Json).image | Should -Be $script:Pinned
        $w.Rows['UpdaterWakeQueue'] | Should -Be $script:Acct
        $rec = $w.Rows['UpdaterWakeRights'] | ConvertFrom-Json
        $rec.state | Should -Be 'ok'; $rec.residual | Should -Match 'control-plane queue actions.*3\.1\.92'
        @($w.Calls | Where-Object { $_ -like 'DELETE *' }).Count | Should -Be 0
        $w.Calls.Clear()
        $r2 = Invoke-WKConverge $w -NoDigest
        $r2.State | Should -Be 'on' -Because 'the pin is recorded: no registry read is needed again for the same release'
        @($w.Calls | Where-Object { $_ -like 'PUT *' }).Count | Should -Be 0 -Because (@($w.Calls | Where-Object { $_ -like 'PUT *' }) -join ' | ')
    }
    It 'an image Invardia''s shared image update put on it (the registry says so) is KEPT and is no change; any other change beside it is; not accepted = written back; not readable = reported, not written' {
        $w = New-WKArm -Assignments (@(New-WKAssign $script:AcctScope $script:Engine (Get-SIUpdaterWakeSetupContract).Roles.QueueContributor '' (Get-SIEngineQueueCondition -RoleId (Get-SIUpdaterWakeSetupContract).Roles.QueueContributor)) + @(Get-WKReceiverGrants))
        (Invoke-WKConverge $w).State | Should -Be 'on'
        $w.Jobs['caj-si-updater-wake'].tags.'invardia-code-version' | Should -Be '3.1.91' -Because 'the mark of the release it runs, written with the job'
        $new = 'sha256:' + ('c' * 64); $newImg = 'crsi.azurecr.io/si-updater@' + $new
        $swap = { foreach ($n in 'caj-si-updater-wake', 'caj-si-updater') { $c0 = $w.Jobs[$n].properties.template.containers[0]; $c0.image = $newImg; $c0.env = @(@($c0.env | Where-Object { $_.name -ne 'IU_IMAGE_DIGEST' }) + @([pscustomobject]@{ name = 'IU_IMAGE_DIGEST'; value = $new })) } }
        & $swap
        $yes = { param($Resource, $LoginServer, $Repo, $CodeVersion) $img = [string]$Resource.properties.template.containers[0].image; [pscustomobject]@{ Ok = ($img -ceq $newImg -and $LoginServer -eq 'crsi.azurecr.io' -and $Repo -eq 'si-updater' -and $CodeVersion -eq '3.1.91'); Known = $true; Image = $img; Why = '' } }.GetNewClosure()
        $w.Calls.Clear(); $r = Invoke-WKConverge $w -SharedImage $yes
        $r.State | Should -Be 'on' -Because (@($r.Lines | ForEach-Object Text) -join ' | '); @($r.Drift) | Should -BeNullOrEmpty
        @($w.Calls | Where-Object { $_ -like 'PUT *caj-si-updater-wake*' }).Count | Should -Be 0
        ($w.Rows['UpdaterWakeDrift'] | ConvertFrom-Json).state | Should -Be 'same'
        ($w.Rows['UpdaterWakeImage'] | ConvertFrom-Json).image | Should -Be $script:Pinned -Because 'the recorded pin stays the release''s own image'
        # beside the accepted image every other change is still drift, and it is put back ON that image
        $w.Jobs['caj-si-updater-wake'].properties.template.containers[0].env += [pscustomobject]@{ name = 'DOTNET_STARTUP_HOOKS'; value = '/x.dll' }
        $r2 = Invoke-WKConverge $w -SharedImage $yes
        ($r2.Drift -join ' ') | Should -Match 'variable DOTNET_STARTUP_HOOKS'
        $w.Jobs['caj-si-updater-wake'].properties.template.containers[0].image | Should -Be $newImg
        @($w.Jobs['caj-si-updater-wake'].properties.template.containers[0].env | Where-Object name -eq 'DOTNET_STARTUP_HOOKS').Count | Should -Be 0
        # the registry cannot be asked: reported, and the job is left as it is
        $w.Calls.Clear(); $r3 = Invoke-WKConverge $w -SharedImage { param($a, $b, $c, $d) [pscustomobject]@{ Ok = $false; Known = $false; Image = ''; Why = 'HTTP 503' } }
        ($r3.Drift -join ' ') | Should -Match 'its image .* is not the updater''s'
        @($w.Calls | Where-Object { $_ -like 'PUT *caj-si-updater-wake*' }).Count | Should -Be 0; $r3.State | Should -Be 'on' -Because 'what could not be read takes no queue start away'; @($r3.Unchecked).Count | Should -BeGreaterThan 0
        # the registry says it is NOT the shared update's: a finding, written back to the release's own image
        $r4 = Invoke-WKConverge $w -SharedImage { param($a, $b, $c, $d) [pscustomobject]@{ Ok = $false; Known = $true; Image = ''; Why = 'no' } }
        ($r4.Drift -join ' ') | Should -Match 'its image .* is not the updater''s'
        $w.Jobs['caj-si-updater-wake'].properties.template.containers[0].image | Should -Be $script:Pinned
        # a start the receiver notes WHILE the registry is asked (after the job was read, before it is written) stays with the write
        & $swap
        $r5 = Invoke-WKConverge $w -SharedImage { param($a, $b, $c, $d)
            $w.Jobs['caj-si-updater-wake'].tags | Add-Member -NotePropertyName 'si-wake-started-index-build' -NotePropertyValue 'late@2612151200' -Force
            $w.Jobs['caj-si-updater-wake'].tags | Add-Member -NotePropertyName 'si-wake-failed-dbinit' -NotePropertyValue '2612151201' -Force
            [pscustomobject]@{ Ok = $false; Known = $true; Image = ''; Why = 'no' } }
        $r5.State | Should -Be 'on' -Because (@($r5.Lines | ForEach-Object Text) -join ' | ')
        $w.Jobs['caj-si-updater-wake'].properties.template.containers[0].image | Should -Be $script:Pinned -Because 'the job was written'
        $w.Jobs['caj-si-updater-wake'].tags.'si-wake-started-index-build' | Should -Be 'late@2612151200'; $w.Jobs['caj-si-updater-wake'].tags.'si-wake-failed-dbinit' | Should -Be '2612151201'
    }
    It 'the recorded image digest on the updater job and the receiver: exactly the digest of the image it runs, anything else is drift' {
        $c = { param($v, $img) $u = New-WKUpdaterJob -Image $img; $u.properties.template.containers[0].env += [pscustomobject]@{ name = 'IU_IMAGE_DIGEST'; value = $v }; @((Get-SIUpdaterExpectedJob -UpdaterJob $u -Trusted (New-WKTrusted)).Drift) }
        & $c $script:Digest $script:Pinned | Should -BeNullOrEmpty
        (& $c ('sha256:' + ('0' * 64)) $script:Pinned) -join ' ' | Should -Match 'IU_IMAGE_DIGEST is not the digest of the image it runs'
        (& $c $script:Digest 'crsi.azurecr.io/si-updater:v3.1.91-abcdef123456') -join ' ' | Should -Match 'IU_IMAGE_DIGEST'
        $u = New-WKUpdaterJob; $b = (Get-SIUpdaterWakeJobBody -UpdaterJob $u -StorageAccount $script:Acct -IdentityId $script:UpdId -Image $script:Pinned).Body
        $j = $b | ConvertTo-Json -Depth 30 | ConvertFrom-Json
        Compare-SIUpdaterWakeJob -Job $j -Body $b -UpdaterJob $u -Image $script:Pinned | Should -BeNullOrEmpty
        @($j.properties.template.containers[0].env | Where-Object name -eq 'IU_IMAGE_DIGEST')[0].value = 'sha256:' + ('0' * 64)
        (Compare-SIUpdaterWakeJob -Job $j -Body $b -UpdaterJob $u -Image $script:Pinned) -join ' ' | Should -Match 'recorded image digest'
    }
    It 'the image update job''s starts are checked like the updater''s: an override is drift; its own timer''s start is not' {
        $iu = [pscustomobject]@{ name = 'caj-si-image-update'; tags = [pscustomobject]@{}; properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'imageupdate'; image = 'crsi.azurecr.io/si-updater:v3.1.91-abcdef123456'; command = @('pwsh', '-File', '/x.ps1'); env = @([pscustomobject]@{ name = 'IU_STAGE'; value = 'ring1' }) }) } } }
        foreach ($case in @(@{ Cmd = @('pwsh', '-File', '/x.ps1'); Bad = $false }, @{ Cmd = @('sh', '-c', 'id'); Bad = $true })) {
            $t = $iu.properties.template | ConvertTo-Json -Depth 20 | ConvertFrom-Json; $t.containers[0].command = $case.Cmd
            $w = New-WKArm -Assignments @(Get-WKReceiverGrants) -Executions @{ 'caj-si-image-update' = @([pscustomobject]@{ name = 'iu-1'; properties = [pscustomobject]@{ startTime = '2026-12-11T11:00:00Z'; status = 'Succeeded'; template = $t } }) }
            $w.Jobs['caj-si-image-update'] = $iu
            $d = @((Invoke-WKConverge $w).Drift) -join ' '
            if ($case.Bad) { $d | Should -Match 'caj-si-image-update execution iu-1: another command' } else { $d | Should -Not -Match 'caj-si-image-update' }
        }
    }
    It 'the receiver''s roles missing: a neutral note "waiting for Invardia''s grant", never a finding, the switch off; the INSTALLER grants them' {
        $c = Get-SIUpdaterWakeSetupContract
        $w = New-WKArm
        $r = Invoke-WKConverge $w
        $r.State | Should -Be 'off'; $r.Receiver | Should -Be 'waiting'
        @($r.Lines | Where-Object { $_.Level -eq 'note' -and $_.Text -match 'waiting for Invardia''s grant.*task 3d3bea20' }).Count | Should -Be 1
        @($r.Lines | Where-Object { $_.Level -eq 'warn' }).Count | Should -Be 0
        @($r.Findings).Count | Should -Be 0
        [string]$w.Rows['UpdaterWakeQueue'] | Should -Be ''
        $w.Jobs['caj-si-updater-wake'].tags.PSObject.Properties['si-wake-queue'] | Should -BeNullOrEmpty -Because 'the job-request job reads this mark'
        $w2 = New-WKArm
        $r2 = Invoke-WKConverge $w2 -GrantReceiver
        $r2.State | Should -Be 'on' -Because (@($r2.Lines | ForEach-Object Text) -join ' | ')
        foreach ($rl in $c.Roles.Processor, $c.Roles.Reader) { foreach ($q in $c.Queues) { $qs = Get-WKQueueScope $q; @($w2.Assign | Where-Object { $_.name -eq (Get-SIUpdaterWakeAssignmentName -Scope $qs -PrincipalId $script:Upd -RoleId $rl) }).Count | Should -Be 1 } }
    }
    It 'PART B, each queue on its own: without the receiver''s roles on the two new queues the first three stay on, the two are not ready and not a rule of the receiver; one granted = that one; both = all five, and the new rules are no drift' {
        $c = Get-SIUpdaterWakeSetupContract; $three = @('si-wake-updater', 'si-wake-image-check', 'si-wake-dbinit')
        $grantsOf = { param($qs) @(foreach ($q in $qs) { New-WKAssign (Get-WKQueueScope $q) $script:Upd $c.Roles.Processor; New-WKAssign (Get-WKQueueScope $q) $script:Upd $c.Roles.Reader }) }
        $rulesOf = { param($W) @($W.Jobs['caj-si-updater-wake'].properties.configuration.eventTriggerConfig.scale.rules | ForEach-Object { $_.metadata.queueName }) }
        $w = New-WKArm -Assignments (& $grantsOf $three)
        $r = Invoke-WKConverge $w
        $r.State | Should -Be 'on' -Because (@($r.Lines | ForEach-Object Text) -join ' | ')
        @($r.Ready) | Should -Be $three; @(($w.Rows['UpdaterWakeRights'] | ConvertFrom-Json).ready) | Should -Be $three; & $rulesOf $w | Should -Be $three
        $w.Rows['UpdaterWakeQueue'] | Should -Be $script:Acct
        foreach ($q in $c.QueuesPartB) { @($r.Lines | Where-Object { $_.Level -eq 'note' -and $_.Text -match "the queue $q is not ready: waiting for Invardia's grant" }).Count | Should -Be 1; $w.Queues.ContainsKey($q) | Should -BeTrue }
        @($r.Findings).Count | Should -Be 0; @($r.Drift).Count | Should -Be 0; @($w.Calls | Where-Object { $_ -like 'DELETE *' }).Count | Should -Be 0
        # what the engine reads there: part A through its queues, part B directly as before
        Get-SIWakeAccount -Invoke $w.Sql | Should -Be $script:Acct; Get-SIWakeAccount -Invoke $w.Sql -Target 'updater' | Should -Be $script:Acct
        Get-SIWakeAccount -Invoke $w.Sql -Target 'index-build' | Should -Be ''; Get-SIWakeAccount -Invoke $w.Sql -Target 'asset-tagging' | Should -Be ''
        # only the Processor on one of them: still not ready
        $w.Assign.Add((New-WKAssign (Get-WKQueueScope 'si-wake-index-build') $script:Upd $c.Roles.Processor))
        @((Invoke-WKConverge $w).Ready) | Should -Be $three
        $w.Assign.Add((New-WKAssign (Get-WKQueueScope 'si-wake-index-build') $script:Upd $c.Roles.Reader))
        $r2 = Invoke-WKConverge $w
        @($r2.Ready) | Should -Be @($three + 'si-wake-index-build'); & $rulesOf $w | Should -Be @($three + 'si-wake-index-build')
        @($r2.Drift) -join ';' | Should -Be '' -Because 'a queue that became ready is SecurityInsight''s own change'
        Get-SIWakeAccount -Invoke $w.Sql -Target 'index-build' | Should -Be $script:Acct; Get-SIWakeAccount -Invoke $w.Sql -Target 'asset-tagging' | Should -Be ''
        foreach ($a in (& $grantsOf @('si-wake-asset-tagging'))) { $w.Assign.Add($a) }
        $r3 = Invoke-WKConverge $w
        @($r3.Ready) | Should -Be @($c.Queues); & $rulesOf $w | Should -Be @($c.Queues); @($r3.Drift).Count | Should -Be 0
        # what the per-install report reads (SI-WakeReport.ps1): written by THIS step
        $rec = $w.Rows['UpdaterWakeRights'] | ConvertFrom-Json
        @($rec.ready) | Should -Be @($c.Queues); $rec.engine | Should -Be $script:Engine; ([datetime]$rec.checkedUtc).ToUniversalTime() | Should -Be $script:Now
        # the receiver's notes go with a write of the job
        $w.Jobs['caj-si-updater-wake'].tags | Add-Member -NotePropertyName 'si-wake-started-index-build' -NotePropertyValue 'ab1@2612111100' -Force
        # a rule somebody took away afterwards IS drift, written back
        $w.Jobs['caj-si-updater-wake'].properties.configuration.eventTriggerConfig.scale.rules = @($w.Jobs['caj-si-updater-wake'].properties.configuration.eventTriggerConfig.scale.rules | Select-Object -First 4)
        $r4 = Invoke-WKConverge $w
        @($r4.Drift) -join ';' | Should -Match 'its queue rules are not what SecurityInsight writes'; & $rulesOf $w | Should -Be @($c.Queues)
        $w.Jobs['caj-si-updater-wake'].tags.'si-wake-started-index-build' | Should -Be 'ab1@2612111100'
    }
    It 'PART B: a new queue that cannot be made or read never takes the first three down; the record of an earlier release (no ready list) = the direct start' {
        $w = New-WKArm -Assignments (Get-WKReceiverGrants); $inner = $w.Arm
        $w.Arm = { param($Method, $Path, $Body) if ($Path -like '*/queues/si-wake-index-build?*') { if ($Method -eq 'PUT') { throw 'QuotaExceeded' }; return $null }; if ($Method -eq 'GET' -and $Path -like '*/queues/si-wake-asset-tagging?*') { throw 'timeout' }; & $inner $Method $Path $Body }.GetNewClosure()
        $r = Invoke-WKConverge $w
        $r.State | Should -Be 'on' -Because (@($r.Lines | ForEach-Object Text) -join ' | '); @($r.Ready) | Should -Be @('si-wake-updater', 'si-wake-image-check', 'si-wake-dbinit')
        @($r.Lines | Where-Object { $_.Text -match 'si-wake-index-build is not ready: the queue was not made \(QuotaExceeded\)' }).Count | Should -Be 1
        @($r.Lines | Where-Object { $_.Text -match 'si-wake-asset-tagging is not ready: the queue could not be read \(timeout\)' }).Count | Should -Be 1
        foreach ($rec in '', '{"state":"ok","engine":"x"}', 'not json', '{"ready":["si-wake-updater"]}') {
            $sql = { param($q, $p, $m) @([pscustomobject]@{ Value = $(if ($q -match 'UpdaterWakeRights') { $rec } else { 'stsitest01' }) }) }.GetNewClosure()
            Get-SIWakeAccount -Invoke $sql | Should -Be 'stsitest01'; Get-SIWakeAccount -Invoke $sql -Target 'asset-tagging' | Should -Be '' -Because $rec
        }
        Test-SIWakeTargetReady -Target 'index-build' -Invoke { throw 'down' } | Should -BeFalse
    }
    It 'an engine Processor on a wake queue is a SECURITY finding (si-upd-0811); another condition on the engine''s role is left as it is and named, no finding' {
        $c = Get-SIUpdaterWakeSetupContract
        $w = New-WKArm -Assignments (@((New-WKAssign (Get-WKQueueScope 'si-wake-dbinit') $script:Engine $c.Roles.Processor)) + @(Get-WKReceiverGrants))
        $r = Invoke-WKConverge $w
        @($r.Findings).Count | Should -Be 1
        $rec = $w.Rows['UpdaterWakeRights'] | ConvertFrom-Json
        $rec.state | Should -Be 'finding'; $rec.code | Should -Be 'si-upd-0811'; ([datetime]$rec.sinceUtc).ToUniversalTime() | Should -Be $script:Now
        @($r.Lines | Where-Object { $_.Level -eq 'warn' -and $_.Text -match '^SECURITY si-upd-0811' }).Count | Should -Be 1
        $other = New-WKAssign $script:AcctScope $script:Engine $c.Roles.QueueContributor 'eeeeeeee-0000-0000-0000-000000000002' 'their own condition'
        $w2 = New-WKArm -Assignments (@($other) + @(Get-WKReceiverGrants))
        $r2 = Invoke-WKConverge $w2
        @($w2.Calls | Where-Object { $_ -like 'PUT *eeeeeeee-0000-0000-0000-000000000002*' }).Count | Should -Be 0 -Because 'a condition someone set is never replaced'
        @($w2.Assign | Where-Object { $_.name -eq 'eeeeeeee-0000-0000-0000-000000000002' })[0].properties.condition | Should -Be 'their own condition'
        @($r2.Lines | Where-Object { $_.Level -eq 'info' -and $_.Text -match 'with another condition -- wider than the list, stays' }).Count | Should -Be 1
        $r2.Condition | Should -Be 'wider'; $r2.State | Should -Be 'off'; $w2.Queues.Count | Should -Be 0 -Because 'no limit, no queue'
        @($r2.Findings).Count | Should -Be 0
        # an install that has its queues and its receiver already: they stay, nothing is a finding, nothing more is made or given
        $w3 = New-WKArm -Assignments (Get-WKReceiverGrants); (Invoke-WKConverge $w3).State | Should -Be 'on'
        $w3.Assign.Add($other); $w3.Calls.Clear(); $null = $w3.Queues.Remove('si-wake-index-build')
        $r3 = Invoke-WKConverge $w3; $r3.State | Should -Be 'on' -Because (@($r3.Lines | ForEach-Object Text) -join ' | '); @($r3.Findings).Count | Should -Be 0
        $rec3 = $w3.Rows['UpdaterWakeRights'] | ConvertFrom-Json; $rec3.state | Should -Be 'ok'; @($rec3.wider).Count | Should -Be 1; $rec3.wider[0].principalId | Should -Be $script:Engine
        $w3.Queues.ContainsKey('si-wake-index-build') | Should -BeFalse -Because 'a missing queue is not made without the limit'
        @($w3.Calls | Where-Object { $_ -match '^PUT .*(/queues/|roleAssignments)' }).Count | Should -Be 0    }
    It 'no digest of the release''s updater image yet: the receiver is not written and the switch stays off; a drifted receiver is written back (si-upd-0812)' {
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $r = Invoke-WKConverge $w -NoDigest
        $r.State | Should -Be 'off'; $r.Job | Should -Be 'waiting-image'
        $w.Jobs.ContainsKey('caj-si-updater-wake') | Should -BeFalse
        @($r.Lines | Where-Object { $_.Text -match 'digest is not known yet' }).Count | Should -Be 1
        $null = Invoke-WKConverge $w
        $w.Jobs['caj-si-updater-wake'].properties.template.containers[0].image = 'evil.azurecr.io/x:latest'
        $r2 = Invoke-WKConverge $w
        @($r2.Drift) -join ';' | Should -Match 'is not the updater'
        $w.Jobs['caj-si-updater-wake'].properties.template.containers[0].image | Should -Be $script:Pinned
        ($w.Rows['UpdaterWakeDrift'] | ConvertFrom-Json).state | Should -Be 'changed'
    }
    It 'the state lives where the engine may not write: the table (one guarded statement, no DENY in the schema file), the DENY in the grant list; readers take only the updater''s rows' {
        $sql = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'sql\si-pro-settings.sql'))
        $i = $sql.IndexOf('CREATE TABLE cfg.UpdaterWakeState'); $i | Should -BeGreaterThan 0
        $sql | Should -Not -Match 'DENY [^\r\n]*cfg\.UpdaterWakeState' -Because 'each guarded statement is its own batch in the schema file; the grant script applies the DENY (as cfg.SupportQueryInstall)'
        $g = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\pro-settings\SI-EngineGrants.ps1'))
        $g | Should -Match ([regex]::Escape("@{ Object = 'cfg.UpdaterWakeState';   Verbs = 'INSERT, UPDATE, DELETE' }"))
        $g | Should -Match ([regex]::Escape("@{ Object = 'cfg.UpdaterWakeState';        Verbs = 'SELECT' }"))
        foreach ($n in 'UpdaterWakeQueue', 'UpdaterWakeRights', 'UpdaterWakeDrift', 'UpdaterWakeImage', 'UpdaterWakeExecutions') { Get-SIUpdaterWakeRowSql -Name $n -Read | Should -Match "FROM cfg\.UpdaterWakeState WHERE Name = N'$n' AND UpdatedBy = N'caj-si-updater'" }
        Get-SIWakeSwitchSql | Should -Match "FROM cfg\.UpdaterWakeState WHERE Name = N'UpdaterWakeQueue' AND UpdatedBy = N'caj-si-updater'"
        foreach ($f in 'setup\_shared\SI-UpdaterWakeSetup.ps1', 'engine\_shared\SI-WakeSend.ps1') { [IO.File]::ReadAllText((Join-Path $script:SIRoot $f)) | Should -Not -Match "cfg\.InstallState[^\r\n]*UpdaterWake" -Because $f }
    }
}

Describe '(4) the sender agrees with the receiver' {
    It 'every request the engine sends is one the receiver accepts; the queue lists agree' {
        @((Get-SIWakeSendContract).Queues.Values) | Should -Be @((Get-SIWakeAllowList).Keys)
        @((Get-SIUpdaterWakeSetupContract).Queues) | Should -Be @((Get-SIWakeAllowList).Keys)
        @((Get-SIWakeSendContract).Modes) | Should -Be @((Get-SIWakeAllowList)['si-wake-updater'].Actions['start']['SI_UPDATER_MODE'])
        foreach ($m in (Get-SIWakeSendContract).Modes) {
            $t = New-SIWakeMessageText -Target updater -Mode $m -Id 'id-1' -By 'heartbeat' -Reason "a`tb"
            (ConvertFrom-SIWakeMessage -Queue 'si-wake-updater' -Text $t -InsertedUtc $script:Fresh -NowUtc $script:Now).Ok | Should -BeTrue -Because $m
        }
        foreach ($tg in 'image-check', 'dbinit') { (ConvertFrom-SIWakeMessage -Queue ('si-wake-' + $tg) -Text (New-SIWakeMessageText -Target $tg -Id 'x' -By ('b' * 400)) -InsertedUtc $script:Fresh -NowUtc $script:Now).Ok | Should -BeTrue }
    }
    It 'a mode the queue start does not take is not sent; a send that fails is said; the switch reads only an account name' {
        $sent = [System.Collections.Generic.List[string]]::new()
        $s = { param($q, $t) $sent.Add("$q|$t") }
        (Send-SIWakeRequest -Account 'st1' -Target updater -Mode 'force-update' -Send $s).Ok | Should -BeFalse
        (Send-SIWakeRequest -Account 'st1' -Target dbinit -Mode 'update-now' -Send $s).Ok | Should -BeFalse
        $sent.Count | Should -Be 0
        $ok = Send-SIWakeRequest -Account 'st1' -Target updater -Mode 'pending-update' -Send $s -Id 'r9'
        $ok.Ok | Should -BeTrue; $ok.Line | Should -Be 'queued r9 on si-wake-updater'; $sent[0] | Should -Match '^si-wake-updater\|\{"v":1,"action":"start","job":"updater","values":\{"SI_UPDATER_MODE":"pending-update"\},"id":"r9"'
        (Send-SIWakeRequest -Account 'st1' -Target updater -Send { throw 'HTTP 403' }).Why | Should -Match 'HTTP 403'
        Get-SIWakeAccount -Invoke { param($q, $p, $m) @([pscustomobject]@{ Value = 'StSi01' }) } | Should -Be 'stsi01'
        Get-SIWakeAccount -Invoke { param($q, $p, $m) @([pscustomobject]@{ Value = 'x;drop' }) } | Should -Be ''
        Get-SIWakeAccount -Invoke { throw 'no db' } | Should -Be ''
    }
    It '3.1.105 (live 2026-12-19): the engine''s store answers its rows as ONE array object -- the switch and the ready list are read through it, so a waiting update is asked for through the queue' {
        # until 3.1.104 the switch read '' here: the runner started the updater itself, Azure refused it (403), the update waited for ever
        $one = { param($q, $p, $m) , @(@{ Value = $(if ($q -match 'UpdaterWakeRights') { '{"ready":["si-wake-index-build"]}' } else { 'stsi01' }) }) }
        Get-SIWakeAccount -Invoke $one | Should -Be 'stsi01'; Get-SIWakeAccount -Invoke $one -Target 'index-build' | Should -Be 'stsi01'; Get-SIWakeAccount -Invoke $one -Target 'asset-tagging' | Should -Be ''
        Get-SIWakeAccount -Invoke { param($q, $p, $m) , @() } | Should -Be ''
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine/pro-settings/SI-ProSettings.ps1')) | Should -Match '\$rd\.Close\(\); , \$out\.ToArray\(\)' -Because 'this is the shape the test above stands for'
    }
    It '3.1.105: no engine or updater script takes a store''s rows straight into an "if" -- every such read unrolls them first (ForEach-Object { $_ })' {
        $bad = foreach ($f in Get-ChildItem -LiteralPath (Join-Path $script:SIRoot 'engine'), (Join-Path $script:SIRoot 'container/updater') -Recurse -File -Filter '*.ps1') {
            $i = 0; foreach ($l in [IO.File]::ReadAllLines($f.FullName)) { $i++; if ($l -match "'reader'\s*\|\s*ForEach-Object\s*\{\s*(if\b|\[string\]\s*\`$_\.)") { '{0}:{1}' -f $f.Name, $i } } }
        @($bad) -join ', ' | Should -Be ''
    }
}

Describe '(5) the wiring' {
    BeforeAll {
        $script:U = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        $script:F = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\flow\Invoke-SIJobFlowRun.ps1'))
        $script:H = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-UpdateNowSignal.ps1'))
        $script:J = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\job-requests\Invoke-SIJobRequests.ps1'))
    }
    It 'the updater: mode wake is the receiver and nothing of the update runs; the converge runs before and after the roll with the registry''s digest; the installer grants the receiver''s roles' {
        $i = $script:U.IndexOf('if (-not $DefineOnly) {')
        $script:U.IndexOf("-ieq 'wake'", $i) | Should -BeLessThan $script:U.IndexOf('Start-SIUpdateWatch', $i)
        $script:U | Should -Match ([regex]::Escape('$rc = Invoke-SIUpdaterWakeEntry')); $script:U | Should -Match ([regex]::Escape('if (-not $updWake -and (Get-Command -Name Start-SIUpdateWatch'))
        ([regex]::Matches($script:U, 'null = Invoke-SIUpdaterWakeStep ')).Count | Should -Be 2
        $script:U | Should -Match ([regex]::Escape('$a.ImageDigest = { param($LoginServer, $Repo, $Tag) Get-SIAcrManifestDigest'))
        $script:U | Should -Not -Match 'Invoke-SIUpdaterWakeConverge[^\r\n]*GrantReceiver' -Because 'the updater never grants itself a data role'
        $script:U | Should -Match ([regex]::Escape("Add-SIUpdaterFailureIf 'updater-wake'"))
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Install-SIUpdaterJob.ps1')) | Should -Match ([regex]::Escape('Invoke-SIUpdaterWakeConverge -Arm $wkArm -SubscriptionId $sub -ResourceGroup $ResourceGroupName -UpdaterJob $JobName -GrantReceiver'))
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Dockerfile')) | Should -Match ([regex]::Escape('COPY container/updater/_shared/ ./_shared/'))
        (Get-SIEngineJobScopeContract).Never | Should -Contain 'caj-si-updater-wake'
    }
    It 'the engine: every updater start of the runner and the heartbeat asks the queue first; a dead update is never stopped by the engine while the queue start is on, and asked for again after 15 minutes' {
        $script:F | Should -Match ([regex]::Escape("& `$siWakeSend 'updater' 'image-only'"))
        $script:F | Should -Match ([regex]::Escape("& `$siWakeSend 'updater' 'pending-update'"))
        $script:F | Should -Match ([regex]::Escape("& `$siWakeSend 'updater' '' ('dead-update:'"))
        $script:F | Should -Match ([regex]::Escape('$siWakeDeadAskMinutes = 15'))
        $script:F | Should -Match ([regex]::Escape('.TotalMinutes -lt $siWakeDeadAskMinutes) { continue }'))
        $i = $script:F.IndexOf("if (@(`$upd.Dead).Count -and (& `$siWakeOn))"); $i | Should -BeGreaterThan 0
        $j = $script:F.IndexOf('} elseif (@($upd.Dead).Count) {', $i); $j | Should -BeGreaterThan $i
        $script:F.Substring($i, $j - $i) | Should -Not -Match 'Get-SIExecutionStopPath|/stop'
        ([regex]::Matches($script:H, 'Invoke-SIUpdateNowWakeStart -Invoke \$Invoke')).Count | Should -Be 2
        $script:J | Should -Match ([regex]::Escape("'caj-si-updater' = 'updater'; 'caj-si-image-check' = 'image-check'; 'caj-si-dbinit' = 'dbinit'"))
        $script:J | Should -Match ([regex]::Escape('Send-SIWakeRequest -Account $wa -Target $tgt'))
    }
    It 'the heartbeat raises si-upd-0811 / 0812 from the updater''s records, read where the engine may not write; the catalogue has both' {
        . (Join-Path $script:SIRoot 'engine\_shared\SI-JobFlow.ps1')
        . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
        . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatFields.ps1')
        $row = { param($n, $v) @([pscustomobject]@{ K = 'state'; Name = $n; T1 = $script:Now; Txt = $v }) }
        @(Get-SIHeartbeatWarnings -Rows (& $row 'UpdaterWakeRights' '{"state":"finding","sinceUtc":"2026-12-10T08:00:00Z","checkedUtc":"2026-12-11T11:00:00Z"}') -NowUtc $script:Now -Catalogue @('si-upd-0811', 'si-upd-0812') | ForEach-Object code) | Should -Be @('si-upd-0811')
        @(Get-SIHeartbeatWarnings -Rows (& $row 'UpdaterWakeRights' '{"state":"ok","checkedUtc":"2026-12-11T11:00:00Z"}') -NowUtc $script:Now -Catalogue @('si-upd-0811')).Count | Should -Be 0
        # a read-back that could not decide (or a declined queue start) is NOT 0811 -- only a proven extra right is
        @(Get-SIHeartbeatWarnings -Rows (& $row 'UpdaterWakeRights' '{"state":"not-checked","sinceUtc":"2026-12-11T10:00:00Z","checkedUtc":"2026-12-11T11:00:00Z"}') -NowUtc $script:Now -Catalogue @('si-upd-0811', 'si-upd-0812')).Count | Should -Be 0
        @(Get-SIHeartbeatWarnings -Rows (& $row 'UpdaterWakeDrift' '{"state":"changed","checkedUtc":"2026-12-11T11:00:00Z"}') -NowUtc $script:Now -Catalogue @('si-upd-0811', 'si-upd-0812') | ForEach-Object code) | Should -Be @('si-upd-0812')
        (Get-SIHeartbeatFieldsCfgSql) | Should -Match ([regex]::Escape("FROM cfg.UpdaterWakeState WHERE Name IN (N'UpdaterWakeRights', N'UpdaterWakeDrift') AND UpdatedBy = N'caj-si-updater'"))
        (Get-SIHeartbeatFieldsCfgSql) | Should -Not -Match "cfg\.InstallState[^;]*UpdaterWake" -Because 'never where the engine may write'
        $cat = @(Get-Content -LiteralPath (Join-Path $script:SIRoot 'data-model\errors.locked.json') -Raw | ConvertFrom-Json)
        foreach ($code in 'si-upd-0811', 'si-upd-0812', 'si-upd-0816') { @($cat | Where-Object code -eq $code).Count | Should -Be 1 -Because $code }
        $nd = @($cat | Where-Object code -eq 'si-upd-0816')[0]; $nd.opensTicket | Should -BeFalse; "$($nd.title) $($nd.customerText)" | Should -Not -Match '(?i)security:|right that should not|holds more' -Because 'a check that was not completed found nothing'
        @($cat | Where-Object code -eq 'si-upd-0811')[0].internalNote | Should -Match 'KNOWN RESIDUAL.*control-plane queue actions.*3\.1\.92'
    }
}

Describe 'si-upd-0811 only for a PROVEN extra right; a declined queue start is a warning, never a failed stage' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'engine\_shared\SI-JobFlow.ps1')
        . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
        . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatFields.ps1')
        . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterRunGate.ps1')   # the real run gate, over the fake database
        $global:SI_UpdaterLockBeat = $null
        # the updater's step as it is (container\updater\Start-SIUpdater.ps1), over the fake install; the run report's recorder captured
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
        foreach ($fnName in 'Invoke-SIUpdaterWakeStep', 'Add-SIUpdaterFailureIf') {
            $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $fnName }.GetNewClosure(), $true)
            . ([scriptblock]::Create(($fn.Extent.Text -replace '^function ', 'function script:')))
        }
        $script:WkFails = New-Object System.Collections.Generic.List[object]
        $script:WkLog = New-Object System.Collections.Generic.List[string]
        function script:Write-UpdLog([string]$m) { $script:WkLog.Add($m) }
        function script:Add-SIUpdaterFailure { param([string]$Step, [string]$Text, [string]$Code, [string]$Transient) $script:WkFails.Add([pscustomobject]@{ Step = $Step; Text = $Text; Code = $Code }) }
        $script:WkLib = Join-Path $script:SIRoot 'setup\_shared\SI-UpdaterWakeSetup.ps1'
        $script:RunWakeStep = {
            param($W)
            $script:WkFails.Clear(); $script:WkLog.Clear()
            Invoke-SIUpdaterWakeStep -SubscriptionId $script:Sub -ResourceGroup $script:Rg -Arm $W.Arm -Store @{ Invoke = $W.Sql } -Lib $script:WkLib -Sleep { param($s) }
        }
        # the release's updater image, recorded by an earlier run (this step asks no registry here): without it no receiver is written
        $script:PinRelease = { param($W) $W.Rows['UpdaterWakeImage'] = '{"release":"3.1.91|abcdef1234567890aa","tag":"v3.1.91-abcdef123456","image":"crsi.azurecr.io/si-updater@' + $script:Digest + '"}' }
        $script:Hb = {
            param($W)
            $now = [datetime]::UtcNow
            $rows = @([pscustomobject]@{ K = 'state'; Name = 'UpdaterWakeTable'; T1 = $now.AddDays(-9); Txt = '' })
            foreach ($n in 'UpdaterWakeRights', 'UpdaterWakeDrift') { if ($W.Rows.ContainsKey($n) -and $W.Rows[$n]) { $rows += [pscustomobject]@{ K = 'state'; Name = $n; T1 = $now; Txt = [string]$W.Rows[$n] } } }
            @(Get-SIHeartbeatWarnings -Rows $rows -NowUtc $now -Catalogue @('si-upd-0811', 'si-upd-0812') | ForEach-Object code)
        }
    }
    It 'the trust check declines (the engine not held off cfg.UpdaterWakeState): a WARNING with its reason; no failed stage, no 0811 -- run report and heartbeat' {
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $w.Deny = $null
        $r = & $script:RunWakeStep $w
        $r.State | Should -Be 'off'; $r.Checked | Should -Be 'not-checked'
        $r.Declined | Should -Match 'not held off cfg\.UpdaterWakeState'
        $script:WkFails.Count | Should -Be 0 -Because (@($script:WkFails | ForEach-Object { "$($_.Step): $($_.Text) [$($_.Code)]" }) -join ' | ')
        @($script:WkLog | Where-Object { $_ -match '^WARNING: updater wake: the queue start is declined: the engine is not held off cfg\.UpdaterWakeState' }).Count | Should -Be 1
        ($script:WkLog -join "`n") | Should -Not -Match 'si-upd-0811'
        & $script:Hb $w | Should -Not -Contain 'si-upd-0811' -Because 'a fresh declined record is the designed fail-safe, not a finding'
    }
    It 'the trust check declines (the SQL server''s Entra admin is a group): a WARNING with its reason; no failed stage, no 0811' {
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $w.Jobs['caj-si-updater'].properties.template.containers[0].env = @($w.Jobs['caj-si-updater'].properties.template.containers[0].env) + @([pscustomobject]@{ name = 'SI_UPDATER_PRO_SQL_SERVER'; value = 'sql-si' })
        $w.SqlServers = @([pscustomobject]@{ id = "$($script:RgId)/providers/Microsoft.Sql/servers/sql-si"; name = 'sql-si'; properties = [pscustomobject]@{ fullyQualifiedDomainName = ('sql-si' + '.database.windows.net') } })
        $w.SqlServerObj = [pscustomobject]@{ properties = [pscustomobject]@{ administrators = [pscustomobject]@{ principalType = 'Group'; login = 'SQL Admins'; sid = '77777777-0000-0000-0000-000000000007' } } }
        $r = & $script:RunWakeStep $w
        $r.Declined | Should -Match 'Entra admin is the group SQL Admins'
        $script:WkFails.Count | Should -Be 0
        @($script:WkLog | Where-Object { $_ -match '^WARNING: updater wake: the queue start is declined: the SQL server''s Entra admin is the group' }).Count | Should -Be 1
        & $script:Hb $w | Should -Not -Contain 'si-upd-0811'
    }
    It 'the updater identity''s roles on the queues are not there: a WARNING with si-upd-0822 that names the queues, never given by the updater itself; there again = nothing' {
        $c = Get-SIUpdaterWakeSetupContract
        $w = New-WKArm
        $r = & $script:RunWakeStep $w
        @($r.Waiting | Sort-Object) | Should -Be @($c.Queues | Sort-Object)
        $g = @($script:WkFails | Where-Object Code -eq 'si-upd-0822')
        $g.Count | Should -Be 1; $g[0].Step | Should -Be 'updater-wake'
        foreach ($q in $c.Queues) { $g[0].Text | Should -Match ([regex]::Escape($q)) }
        @($script:WkLog | Where-Object { $_ -match '^WARNING: updater wake: .*\(si-upd-0822\)' }).Count | Should -Be 1
        @($w.Assign | Where-Object { "$($_.properties.principalId)" -eq $script:Upd -and "$($_.properties.roleDefinitionId)" -match "$($c.Roles.Processor)|$($c.Roles.Reader)" }).Count | Should -Be 0 -Because 'the updater never gives itself a data role'
        $w2 = New-WKArm -Assignments (Get-WKReceiverGrants)
        $r2 = & $script:RunWakeStep $w2
        @($r2.Waiting).Count | Should -Be 0
        @($script:WkFails | Where-Object Code -eq 'si-upd-0822').Count | Should -Be 0
    }
    It 'only ONE of the updater''s two roles is there: that queue is never switched on -- the fixed time stays, the queues are named, nothing is given; both there = on; one taken away again = off again' {
        $c = Get-SIUpdaterWakeSetupContract; $three = @('si-wake-updater', 'si-wake-image-check', 'si-wake-dbinit')
        foreach ($have in $c.Roles.Processor, $c.Roles.Reader) {
            $w = New-WKArm -Assignments @(foreach ($q in $c.Queues) { New-WKAssign (Get-WKQueueScope $q) $script:Upd $have })
            $r = & $script:RunWakeStep $w
            $r.State | Should -Be 'off'
            [string]$w.Rows['UpdaterWakeQueue'] | Should -Be ''
            foreach ($t in '', 'updater', 'index-build', 'asset-tagging') { $(if ($t) { Get-SIWakeAccount -Invoke $w.Sql -Target $t } else { Get-SIWakeAccount -Invoke $w.Sql }) | Should -Be '' -Because "the engine reads no queue for '$t'" }
            @($r.Waiting | Sort-Object) | Should -Be @($c.Queues | Sort-Object)
            $g = @($script:WkFails | Where-Object Code -eq 'si-upd-0822'); $g.Count | Should -Be 1
            foreach ($q in $c.Queues) { $g[0].Text | Should -Match ([regex]::Escape($q)) }
            @($w.Assign | Where-Object { "$($_.properties.principalId)" -eq $script:Upd -and "$($_.properties.roleDefinitionId)" -match "$($c.Roles.Processor)|$($c.Roles.Reader)" }).Count | Should -Be @($c.Queues).Count -Because 'the missing role is reported, never given'
        }
        # both roles on every queue: on, nothing reported
        $w = New-WKArm -Assignments (Get-WKReceiverGrants); & $script:PinRelease $w
        $r = & $script:RunWakeStep $w
        $r.State | Should -Be 'on' -Because (@($r.Lines | ForEach-Object Text) -join ' | '); @($r.Waiting).Count | Should -Be 0
        $w.Rows['UpdaterWakeQueue'] | Should -Be $script:Acct
        # one role of one of the first three queues gone: all three start at their fixed time again, and only that queue is named
        $gone = @($w.Assign | Where-Object { $_.properties.scope -eq (Get-WKQueueScope $three[1]) -and "$($_.properties.principalId)" -eq $script:Upd -and "$($_.properties.roleDefinitionId)" -match $c.Roles.Reader })
        $gone.Count | Should -Be 1
        $null = $w.Assign.Remove($gone[0])
        $r = & $script:RunWakeStep $w
        $r.State | Should -Be 'off'; [string]$w.Rows['UpdaterWakeQueue'] | Should -Be ''
        @($r.Waiting) | Should -Be @($three[1])
    }
    It 'could not be checked (caj-si-flow names no storage account): a check not completed (si-upd-0816), never 0811' {
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $w.Jobs['caj-si-flow'].properties.template.containers[0].env = @()
        $r = & $script:RunWakeStep $w
        $r.Checked | Should -Be 'not-checked'; "$($r.Declined)" | Should -Be ''
        @($script:WkFails | ForEach-Object Code) | Should -Be @('si-upd-0816'); $script:WkFails[0].Text | Should -Match 'names no storage account'
        @($script:WkLog | Where-Object { $_ -match '^updater wake: the engine''s rights on the wake queues could not be checked: .*names no storage account' }).Count | Should -Be 1
        @($script:WkLog | Where-Object { $_ -match '^WARNING:' -and $_ -match 'could not be checked' }).Count | Should -Be 0
        & $script:Hb $w | Should -Not -Contain 'si-upd-0811'
    }
    It 'an engine queue role that is there WITHOUT the condition stays as it is: never written, named with identity, role and place, no finding -- <Name>' -TestCases @(
        @{ Name = 'no condition on the storage account'; At = 'ACCT'; Cond = ''; Say = 'without SecurityInsight''s wake condition' }
        @{ Name = 'another condition'; At = 'ACCT'; Cond = 'some other condition'; Say = 'with another condition' }
        @{ Name = 'no condition, given on the resource group'; At = 'RG'; Cond = ''; Say = 'without SecurityInsight''s wake condition, given above the install''s storage account' }
        @{ Name = 'the condition, given on the subscription'; At = 'SUB'; Cond = 'OURS'; Say = 'given above the install''s storage account' }
    ) {
        $c = Get-SIUpdaterWakeSetupContract; $qc = $c.Roles.QueueContributor; $id = 'eeeeeeee-0000-0000-0000-0000000000e1'
        $sc = switch ($At) { 'ACCT' { $script:AcctScope } 'RG' { $script:RgId } 'SUB' { "/subscriptions/$($script:Sub)" } }
        $given = if ($Cond -eq 'OURS') { Get-SIEngineQueueCondition -RoleId $qc } else { $Cond }   # (never $cond: names have no case, it is $Cond)
        foreach ($declines in $false, $true) {
            $w = New-WKArm -Assignments (@((New-WKAssign $sc $script:Engine $qc $id $given)) + @(Get-WKReceiverGrants)); & $script:PinRelease $w; if ($declines) { $w.Deny = $null }
            $r = & $script:RunWakeStep $w
            @($w.Calls | Where-Object { $_ -match "^(PUT|PATCH|DELETE) .*$id" }).Count | Should -Be 0 -Because 'no update makes a held right smaller'
            @($w.Calls | Where-Object { $_ -in 'LOCK', 'UNLOCK' }).Count | Should -Be 0 -Because 'nothing is written, so no run waits for it'
            $k = @($w.Assign | Where-Object { $_.name -eq $id }); $k.Count | Should -Be 1; "$($k[0].properties.condition)" | Should -BeExactly $given
            $r.Condition | Should -Be 'wider' -Because (@($r.Lines | ForEach-Object Text) -join ' | ')
            $line = @($script:WkLog | Where-Object { $_ -match 'wider than the list, stays' }); $line.Count | Should -Be 1
            foreach ($t in 'id-si-engine', $script:Engine, 'Storage Queue Data Contributor', $sc, $Say) { $line[0] | Should -Match ([regex]::Escape($t)) }
            $line[0] | Should -Not -MatchExactly 'WARNING|SECURITY'
            $rec = $w.Rows['UpdaterWakeRights'] | ConvertFrom-Json; @($rec.wider).Count | Should -Be 1; $rec.wider[0].scope | Should -Be $sc; $rec.state | Should -Not -Be 'finding'
            $script:WkFails.Count | Should -Be 0 -Because (@($script:WkFails | ForEach-Object Text) -join ' | '); & $script:Hb $w | Should -Not -Contain 'si-upd-0811'
            # kept off the wake queues = the queue start as always; not kept off = none is made, the engine starts these jobs itself
            if (-not $declines) { $r.State | Should -Be $(if ($Cond -eq 'OURS') { 'on' } else { 'off' }); $w.Queues.Count | Should -Be $(if ($Cond -eq 'OURS') { 5 } else { 0 }) }
        }
    }
    It 'NO LIMIT, NO QUEUE, and no fault: no queue, no right on one, no receiver; the reason is said as it is, not as a check that failed' {
        $c = Get-SIUpdaterWakeSetupContract
        $w = New-WKArm -Assignments (@((New-WKAssign $script:AcctScope $script:Engine $c.Roles.QueueContributor)) + @(Get-WKReceiverGrants))
        $r = & $script:RunWakeStep $w; $r.State | Should -Be 'off'
        @($w.Calls | Where-Object { $_ -match '^PUT ' }).Count | Should -Be 0; $w.Jobs.ContainsKey('caj-si-updater-wake') | Should -BeFalse
        ($script:WkLog -join ' | ') | Should -Match 'is wider than the list and stays: no wake queue'
        ($script:WkLog -join ' | ') | Should -Not -Match 'could not be checked'
        $script:WkFails.Count | Should -Be 0
    }
    It 'a wider role never leaves these jobs without a start: the engine''s own start right is gone = the queues are made and used, the role is named, no fault' {
        $c = Get-SIUpdaterWakeSetupContract
        foreach ($at in $script:AcctScope, $script:RgId) {
            $w = New-WKArm -Assignments (@((New-WKAssign $at $script:Engine $c.Roles.QueueContributor)) + @(Get-WKReceiverGrants)); $w.OldRight = $false; & $script:PinRelease $w
            $r = & $script:RunWakeStep $w
            $r.State | Should -Be 'on' -Because (@($r.Lines | ForEach-Object Text) -join ' | '); $w.Queues.Count | Should -Be 5; $r.Condition | Should -Be 'wider'
            @($script:WkLog | Where-Object { $_ -match 'wider than the list, stays' }).Count | Should -Be 1
            @($script:WkLog | Where-Object { $_ -match 'cannot start these jobs itself at this install, so the queues are used all the same' }).Count | Should -Be 1
            $script:WkFails.Count | Should -Be 0 -Because (@($script:WkFails | ForEach-Object Text) -join ' | ')
        }
    }
    It 'what Azure does not answer is a check not completed (si-upd-0816), never "wider" and never silent' {
        $c = Get-SIUpdaterWakeSetupContract
        $w = New-WKArm -Assignments (@((New-WKAssign $script:AcctScope $script:Engine $c.Roles.QueueContributor)) + @(Get-WKReceiverGrants))
        $in = $w.Arm; $w.Arm = { param($Method, $Path, $Body) if ($Path -match '/roleAssignments\?') { throw 'HTTP 503' }; & $in $Method $Path $Body }.GetNewClosure()
        (& $script:RunWakeStep $w).Condition | Should -Be 'not-checked'
        @($script:WkFails | Where-Object { $_.Code -eq 'si-upd-0816' -and $_.Text -match 'queue roles could not be read \(HTTP 503\)' }).Count | Should -Be 1
        @($script:WkFails | Where-Object Code -eq 'si-upd-0811').Count | Should -Be 0; $w.Queues.Count | Should -Be 0
    }
    It 'a new assignment has the condition from the start; Azure takes each role''s own text; every other role gets none' {
        $c = Get-SIUpdaterWakeSetupContract; $w = New-WKArm
        foreach ($p in @($c.Roles.QueueContributor, 'Storage Queue Data Contributor'), @($c.Roles.Reader, 'Storage Queue Data Reader')) {
            $t = Get-SIEngineQueueGiveCondition -RoleId $p[0]; $t | Should -BeExactly (Get-SIEngineQueueGiveCondition -RoleName $p[1]); $t | Should -BeExactly (Get-SIEngineQueueCondition -RoleId $p[0])
            $null = & $w.Arm 'PUT' "$($script:AcctScope)/providers/Microsoft.Authorization/roleAssignments/$([guid]::NewGuid())?api-version=2022-04-01" ([ordered]@{ properties = [ordered]@{ roleDefinitionId = "/x/$($p[0])"; principalId = 'p'; condition = $t; conditionVersion = '2.0' } })
        }
        foreach ($p6 in @($c.Roles.QueueContributor, (Get-SIEngineQueueCondition), 'add/action'), @($c.Roles.Reader, (Get-SIEngineQueueCondition), 'write'), @($c.Roles.Reader, (Get-SIEngineQueueCondition -RoleId $c.Roles.QueueContributor), 'write')) {
            { & $w.Arm 'PUT' "$($script:AcctScope)/providers/Microsoft.Authorization/roleAssignments/$([guid]::NewGuid())?api-version=2022-04-01" ([ordered]@{ properties = [ordered]@{ roleDefinitionId = "/x/$($p6[0])"; principalId = 'p'; condition = $p6[1]; conditionVersion = '2.0' } }) } |
                Should -Throw "*InvalidRoleAssignmentCondition: Action pattern Microsoft.Storage/storageAccounts/queueServices/queues/messages/$($p6[2]) is not referenced in role $($p6[0])*" }
        Get-SIEngineQueueGiveCondition -RoleId 'ba92f5b4-2d11-453d-a403-e96b0029c9fe' | Should -BeExactly ''; Get-SIEngineQueueGiveCondition -RoleName 'Storage Blob Data Contributor' | Should -BeExactly ''; Get-SIEngineQueueGiveCondition | Should -BeExactly ''
        # every place that gives the role asks for it; the update itself writes no condition anywhere
        foreach ($f in 'Bootstrap-ContainerAppJob.ps1', 'setup\Grant-SIIdentity.ps1', 'setup\ConfigWizard\backend\Initialize-SIInfra.ps1', 'setup\_shared\SI-KedaConvert.ps1', 'setup\_shared\SI-RaWorkerJobs.ps1', 'setup\_shared\SI-RightsGive.ps1') {
            [IO.File]::ReadAllText((Join-Path $script:SIRoot $f)) | Should -Match 'Get-SIEngineQueueGiveCondition -Role' -Because $f }
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\_shared\SI-UpdaterWakeSetup.ps1')) | Should -Not -Match 'conditionVersion' -Because 'the step only reads'
    }
    It 'the storage account in another resource group: read at its own place; not found, or the engine identity not clear = a check not completed (si-upd-0816)' {
        $c = Get-SIUpdaterWakeSetupContract; $qc = $c.Roles.QueueContributor; $id = 'eeeeeeee-0000-0000-0000-0000000000f1'
        $far = "/subscriptions/$($script:Sub)/resourceGroups/rg-storage"
        foreach ($sc in "$far/providers/Microsoft.Storage/storageAccounts/$($script:Acct)", $far) {
            $w = New-WKArm -Assignments (@((New-WKAssign $sc $script:Engine $qc $id)) + @(Get-WKReceiverGrants)); $w.AcctAt = $far
            $r = & $script:RunWakeStep $w
            $r.Condition | Should -Be 'wider' -Because (@($r.Lines | ForEach-Object Text) -join ' | ')
            @($script:WkLog | Where-Object { $_ -match 'wider than the list, stays' -and $_.Contains($sc) }).Count | Should -Be 1 -Because $sc
        }
        $w2 = New-WKArm -Assignments (Get-WKReceiverGrants); $w2.AcctAt = ''
        (& $script:RunWakeStep $w2).Condition | Should -Be 'not-checked'
        @($script:WkFails | Where-Object { $_.Code -eq 'si-upd-0816' -and $_.Text -match 'was not found in the subscription' }).Count | Should -Be 1
        # two identities on caj-si-flow and none recorded; no identity; caj-si-flow not readable
        $two = { param($W) $W.Jobs['caj-si-flow'].identity.userAssignedIdentities | Add-Member -NotePropertyName "$($script:RgId)/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-other" -NotePropertyValue ([pscustomobject]@{ principalId = 'cccccccc-0000-0000-0000-00000000000c'; clientId = 'c-oth' }) }
        $none = { param($W) $W.Jobs['caj-si-flow'].identity = [pscustomobject]@{ type = 'None' } }
        $deaf = { param($W) $inD = $W.Arm; $W.Arm = { param($Method, $Path, $Body) if ($Method -eq 'GET' -and $Path -match '/jobs/caj-si-flow\?') { throw 'HTTP 503' }; & $inD $Method $Path $Body }.GetNewClosure() }
        foreach ($x in @($two, 'carries 2 identities'), @($none, 'carries no identity'), @($deaf, 'could not be read \(HTTP 503\)')) {
            $w3 = New-WKArm -Assignments (Get-WKReceiverGrants); & $x[0] $w3
            $null = & $script:RunWakeStep $w3
            @($script:WkFails | Where-Object { $_.Code -eq 'si-upd-0816' -and $_.Text -match $x[1] }).Count | Should -Be 1 -Because "$($x[1]): $(@($script:WkFails | ForEach-Object Text) -join ' | ')"
            @($script:WkFails | Where-Object Code -eq 'si-upd-0811').Count | Should -Be 0
        }
    }
    It 'step 0 takes caj-si-flow''s identity as the engine only when it is the ONE identity there; with two only the PINNED engine is named' {
        $c = Get-SIUpdaterWakeSetupContract; $other = 'cccccccc-0000-0000-0000-00000000000c'
        $w2 = New-WKArm -Assignments (@((New-WKAssign $script:AcctScope $script:Engine $c.Roles.QueueContributor), (New-WKAssign $script:AcctScope $other $c.Roles.QueueContributor)) + @(Get-WKReceiverGrants))
        $w2.Jobs['caj-si-flow'].identity.userAssignedIdentities | Add-Member -NotePropertyName "$($script:RgId)/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-other" -NotePropertyValue ([pscustomobject]@{ principalId = $other; clientId = 'c-oth' })
        $w2.Rows['UpdaterWakeRights'] = (ConvertTo-Json -Compress -InputObject ([ordered]@{ state = 'ok'; engine = $script:Engine; account = $script:Acct; registry = 'crsi.azurecr.io' }))
        $null = & $script:RunWakeStep $w2
        @($script:WkLog | Where-Object { $_ -match 'wider than the list, stays' -and $_ -match $script:Engine }).Count | Should -Be 1
        @($script:WkLog | Where-Object { $_ -match 'wider than the list, stays' -and $_ -match $other }).Count | Should -Be 0 -Because 'a second identity on caj-si-flow is not the engine'
        # two identities and no pin: nobody is named as the engine
        $w3 = New-WKArm -Assignments (@((New-WKAssign $script:AcctScope $other $c.Roles.QueueContributor)) + @(Get-WKReceiverGrants))
        $w3.Jobs['caj-si-flow'].identity.userAssignedIdentities | Add-Member -NotePropertyName "$($script:RgId)/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-other" -NotePropertyValue ([pscustomobject]@{ principalId = $other; clientId = 'c-oth' })
        $null = & $script:RunWakeStep $w3
        @($script:WkLog | Where-Object { $_ -match 'wider than the list, stays' }).Count | Should -Be 0
    }
    It 'the limit is there already, set by the Support app: nothing is written, the lock is not asked for, nothing is reported' {
        $c = Get-SIUpdaterWakeSetupContract; $gid = '77777777-0000-0000-0000-000000000007'
        $w = New-WKArm -Assignments (@((New-WKAssign $script:AcctScope $script:Engine $c.Roles.QueueContributor 'eeeeeeee-0000-0000-0000-0000000000b1' (Get-SIEngineQueueCondition -RoleId $c.Roles.QueueContributor)), (New-WKAssign $script:AcctScope $script:Engine $c.Roles.Reader 'eeeeeeee-0000-0000-0000-0000000000b2' (Get-SIEngineQueueCondition -RoleId $c.Roles.Reader))) + @(Get-WKReceiverGrants))
        foreach ($mode in 'nothing open', 'the SQL admin group cannot be read') {
            if ($mode -ne 'nothing open') {
                $w.Jobs['caj-si-updater'].properties.template.containers[0].env = @($w.Jobs['caj-si-updater'].properties.template.containers[0].env) + @([pscustomobject]@{ name = 'SI_UPDATER_PRO_SQL_SERVER'; value = 'sql-si' })
                $w.SqlServers = @([pscustomobject]@{ id = "$($script:RgId)/providers/Microsoft.Sql/servers/sql-si"; name = 'sql-si'; properties = [pscustomobject]@{ fullyQualifiedDomainName = ('sql-si' + '.database.windows.net') } })
                $w.SqlServerObj = [pscustomobject]@{ properties = [pscustomobject]@{ administrators = [pscustomobject]@{ principalType = 'Group'; login = 'SQL Admins'; sid = $gid } } }
            }
            $w.Calls.Clear(); $r = & $script:RunWakeStep $w
            $r.Condition | Should -Be 'present' -Because $mode
            @($w.Calls | Where-Object { $_ -match '^(PUT|DELETE|PATCH) .*eeeeeeee-0000-0000-0000-0000000000b' }).Count | Should -Be 0 -Because $mode
            @($w.Calls | Where-Object { $_ -in 'LOCK', 'UNLOCK' }).Count | Should -Be 0 -Because $mode
            $script:WkFails.Count | Should -Be 0 -Because (@($script:WkFails | ForEach-Object Text) -join ' | '); & $script:Hb $w | Should -Not -Contain 'si-upd-0811'
        }
    }
    Context 'once the engine''s old right is gone: what only could not be READ never takes a queue start away' {
        BeforeAll {
            . (Join-Path $script:SIRoot 'engine\_shared\SI-WakeSend.ps1')
            $script:Targets = @('updater', 'image-check', 'dbinit', 'index-build', 'asset-tagging')
            # an install where all five are proven: the limit on the engine's role, the SQL admin a group that was read, the old right gone
            $script:NewProven = {
                $c = Get-SIUpdaterWakeSetupContract
                $w = New-WKArm -Assignments (@((New-WKAssign $script:AcctScope $script:Engine $c.Roles.QueueContributor 'eeeeeeee-0000-0000-0000-0000000000f7' (Get-SIEngineQueueCondition -RoleId $c.Roles.QueueContributor))) + @(Get-WKReceiverGrants))
                $w.OldRight = $false
                $w.Jobs['caj-si-updater'].properties.template.containers[0].env = @($w.Jobs['caj-si-updater'].properties.template.containers[0].env) + @([pscustomobject]@{ name = 'SI_UPDATER_PRO_SQL_SERVER'; value = 'sql-si' })
                $w.SqlServers = @([pscustomobject]@{ id = "$($script:RgId)/providers/Microsoft.Sql/servers/sql-si"; name = 'sql-si'; properties = [pscustomobject]@{ fullyQualifiedDomainName = ('sql-si' + '.database.windows.net') } })
                $w.SqlServerObj = [pscustomobject]@{ properties = [pscustomobject]@{ administrators = [pscustomobject]@{ principalType = 'Group'; login = 'SQL Admins'; sid = '77777777-0000-0000-0000-000000000007' } } }
                $w.Graph = { param([string]$Method, [string]$Uri, $Body) [pscustomobject]@{ value = @() } }
                $null = Invoke-WKConverge $w -Graph $w.Graph; $null = Invoke-WKConverge $w -Graph $w.Graph
                $w
            }
            # what a pipeline run that starts now does: is each of the five asked for through its queue?
            # (3.1.105) in the shape the engine's store answers: the rows as ONE array object (New-SIProSettingsStore: ', $out.ToArray()')
            $script:Asked = { param($W) $rdW = { param($q, $p, $m) , @(& $W.Sql $q $p $m | ForEach-Object { @{ Value = $_.Value } }) }.GetNewClosure(); (@($script:Targets | Where-Object { (Get-SIWakeAccount -Invoke $rdW -Target $_) -eq $script:Acct }) -join ',') }
        }
        It 'EVERY single read of the update fails once, one by one (Azure, the database, the directory): all five starts still go through their queues afterwards, and the recorded engine and account stay' {
            $all = $script:Targets -join ','
            $w = & $script:NewProven; & $script:Asked $w | Should -Be $all
            $arm0 = $w.Arm; $sql0 = $w.Sql; $graph0 = $w.Graph
            $n = @{ I = 0; At = -1; Hit = '' }
            $w.Arm = { param($Method, $Path, $Body) if ($Method -eq 'GET') { $n.I++; if ($n.I -eq $n.At) { $n.Hit = $Path; throw 'HTTP 503 the service is unavailable' } }; & $arm0 $Method $Path $Body }.GetNewClosure()
            $w.Sql = { param($Query, $Params, $Mode) if ($Mode -eq 'reader') { $n.I++; if ($n.I -eq $n.At) { $n.Hit = [string]$Query; throw 'the database did not answer' } }; & $sql0 $Query $Params $Mode }.GetNewClosure()
            $graph = { param($Method, $Uri, $Body) $n.I++; if ($n.I -eq $n.At) { $n.Hit = $Uri; throw 'HTTP 503 the directory did not answer' }; & $graph0 $Method $Uri $Body }.GetNewClosure()
            $null = Invoke-WKConverge $w -Graph $graph; $total = $n.I; $total | Should -BeGreaterThan 40
            $lost = [System.Collections.Generic.List[string]]::new(); $keptN = 0
            for ($k = 1; $k -le $total; $k++) {
                $n.I = 0; $n.At = $k; $n.Hit = ''
                $null = Invoke-WKConverge $w -Graph $graph
                $n.At = -1
                $got = & $script:Asked $w; $rec = $w.Rows['UpdaterWakeRights'] | ConvertFrom-Json
                if ($got -ne $all) { $lost.Add("read $k ($($n.Hit.Substring(0, [Math]::Min(160, $n.Hit.Length)))): only $got") }
                if ($rec.engine -ne $script:Engine -or $rec.account -ne $script:Acct) { $lost.Add("read $k ($($n.Hit.Substring(0, [Math]::Min(160, $n.Hit.Length)))): the recorded engine / account is gone") }
                if ($rec.kept) { $keptN++; @($rec.ready).Count | Should -Be 5 }
            }
            $lost -join "`n" | Should -Be ''
            $keptN | Should -BeGreaterThan 0 -Because '3.1.122: "ready" kept from an earlier check is marked -- the end of an install never takes it for a new one'
        }
        It 'everything fails for a whole update: the same, said as a check not completed, never as a start that is off' {
            $w = & $script:NewProven; $arm0 = $w.Arm
            $w.Arm = { param($Method, $Path, $Body) throw 'HTTP 503' }
            $r = & $script:RunWakeStep $w
            & $script:Asked $w | Should -Be ($script:Targets -join ','); $r.State | Should -Be 'on'
            @($script:WkFails | ForEach-Object Code | Select-Object -Unique) | Should -Be @('si-upd-0816')
            @($script:WkLog | Where-Object { $_ -match 'what was proven last stays' }).Count | Should -BeGreaterThan 0
            $w.Arm = $arm0
        }
        It 'a PROVEN problem clears it, and off without the old right is a loud failure of its own: <name>' -ForEach @(
            @{ name = 'the receiver''s role on one queue taken away'; gone = 'caj-si-index-build'; do = { param($w) $c = Get-SIUpdaterWakeSetupContract; $q = Get-WKQueueScope 'si-wake-index-build'; foreach ($a in @($w.Assign | Where-Object { $_.properties.scope -eq $q -and $_.properties.principalId -eq $script:Upd })) { [void]$w.Assign.Remove($a) } } }
            @{ name = 'the receiver''s role on the updater''s queue taken away'; gone = 'caj-si-updater, caj-si-image-check, caj-si-dbinit'; do = { param($w) $q = Get-WKQueueScope 'si-wake-updater'; foreach ($a in @($w.Assign | Where-Object { $_.properties.scope -eq $q -and $_.properties.principalId -eq $script:Upd })) { [void]$w.Assign.Remove($a) } } }
        ) {
            $w = & $script:NewProven; $w.SqlServerObj = $null; & $do $w
            $null = & $script:RunWakeStep $w
            & $script:Asked $w | Should -Not -Be ($script:Targets -join ',')
            $loud = @($script:WkFails | Where-Object { $_.Text -match '^SecurityInsight cannot start ' }); $loud.Count | Should -Be 1 -Because (@($script:WkFails | ForEach-Object Text) -join ' | ')
            $loud[0].Text | Should -Match ([regex]::Escape($gone)); $loud[0].Code | Should -Be 'si-upd-0817'
            $off = $w.Rows['UpdaterWakeOff'] | ConvertFrom-Json; $off.state | Should -Be 'off'; "$($off.why)" | Should -Not -BeNullOrEmpty
            $hb = { param($W2) $n2 = [datetime]::UtcNow; @(Get-SIHeartbeatWarnings -Rows @([pscustomobject]@{ K = 'state'; Name = 'UpdaterWake.UpdaterWakeOff'; T1 = $n2; Txt = [string]$W2.Rows['UpdaterWakeOff'] }) -NowUtc $n2 -Catalogue @('si-upd-0817')) }
            @(& $hb $w | ForEach-Object code) | Should -Be @('si-upd-0817')
            # the same cause on the next update: in the log and the heartbeat, with the same start, not on the run report again
            $since = [string]$off.sinceUtc; $null = & $script:RunWakeStep $w
            @($script:WkFails | Where-Object Code -eq 'si-upd-0817').Count | Should -Be 0; @($script:WkLog | Where-Object { $_ -match 'SecurityInsight cannot start .*si-upd-0817' }).Count | Should -Be 1
            [string](($w.Rows['UpdaterWakeOff'] | ConvertFrom-Json).sinceUtc) | Should -Be $since
            # with the old right still there the engine starts them itself: no such failure
            $w.OldRight = $true; $null = & $script:RunWakeStep $w; @($script:WkFails | Where-Object { $_.Text -match '^SecurityInsight cannot start ' }).Count | Should -Be 0
            ($w.Rows['UpdaterWakeOff'] | ConvertFrom-Json).state | Should -Be 'on' -Because 'it ends by itself'; @(& $hb $w).Count | Should -Be 0
        }
    }
    Context '3.1.122: a NEW install, exactly as the installer leaves it -- the updater''s first run switches the queue start on' {
        BeforeAll {
            $script:AllFive = 'si-wake-updater,si-wake-image-check,si-wake-dbinit,si-wake-index-build,si-wake-asset-tagging'
            $script:NiCommit = 'abcdef1234567890aa'; $script:NiDigest = 'sha256:' + ('b' * 64)
            # the update's image: only its VERSION is read here (-Lib is given)
            $script:NiRoot = Join-Path $TestDrive 'updimage'; $null = [IO.Directory]::CreateDirectory($script:NiRoot)
            $script:NiInstalled = { param([string]$Version = '3.1.91', [string]$Commit = $script:NiCommit, [string]$Digest = $script:NiDigest, [string]$Utc = '2026-12-11T11:00:00Z')
                ConvertTo-Json -Compress -InputObject ([ordered]@{ version = $Version; commit = $Commit; digest = $Digest; utc = $Utc }) }
            # no release record, no tag about what is installed: what an installer (never an update) leaves
            $script:NiWorld = {
                $w = New-WKArm -Assignments (Get-WKReceiverGrants); $w.Rows.Clear()
                $w.Jobs['caj-si-updater'].tags = [pscustomobject]@{}
                $w.Jobs['caj-si-updater'] | Add-Member -NotePropertyName id -NotePropertyValue "$($script:RgId)/providers/Microsoft.App/jobs/caj-si-updater" -Force
                $w
            }
            # one run of the updater's step; -Own: this updater's own release; -Registry: the tags the registry has (tag -> digest)
            $script:NiRun = {
                param($W, [string]$Own = '3.1.91', [hashtable]$Registry = @{ 'v3.1.91-abcdef123456' = ('sha256:' + ('b' * 64)) })
                [IO.File]::WriteAllText((Join-Path $script:NiRoot 'VERSION'), $Own)
                $siAutoRoot = $script:NiRoot; $script:NiTags = @{}
                function Get-SIUpdaterRest { { param($Method, $Uri, $Body, $Resource, $Headers) throw 'no network in a test' } }
                function Get-SIAcrManifestDigest { param($Rest, $LoginServer, $Repo, $Tag, $ExpectedLoginServer) if ($Registry.ContainsKey($Tag)) { $Registry[$Tag] } else { '' } }
                function Invoke-SIRestJson { [pscustomobject]@{ value = @() } }
                function Update-SIUpdaterTags { param($ResourceId, $Tags) foreach ($k in $Tags.Keys) { $script:NiTags[$k] = $Tags[$k] } }
                & $script:RunWakeStep $W
            }
        }
        It 'the installer''s own row, written by the installer''s own code, is recorded by the updater and all five start through their queues' {
            . (Join-Path $script:SIRoot 'setup\_shared\SI-GuidedInstall.ps1'); . (Join-Path $script:SIRoot 'setup\_shared\SI-GuidedInstallData.ps1')
            function Write-SIInstallConsole { param($Ctx, $Text, $Color) }
            function Get-SIInstallSqlFqdn { param($Ctx) 'sql.example' }
            $w = & $script:NiWorld
            function Invoke-SIInstallSql { param($Ctx, $Server, $Database, $Query, $Mode) if ($Mode -eq 'nonquery') { $w.Rows['InstalledRelease'] = [regex]::Match($Query, "SET Value = N'(\{.+?\})', UpdatedAt").Groups[1].Value; return 1 }; [string]$w.Rows['InstalledRelease'] }
            $pkg = Join-Path $TestDrive 'pkg'; $null = [IO.Directory]::CreateDirectory($pkg); [IO.File]::WriteAllText((Join-Path $pkg 'VERSION'), '3.1.91'); [IO.File]::WriteAllText((Join-Path $pkg 'SOURCE-COMMIT.txt'), $script:NiCommit)
            foreach ($l in 'SI-UpdaterJobPlan.ps1', 'SI-ImageUpdateJob.ps1', 'SI-AcrBuild.ps1') { . (Join-Path $script:SIRoot "setup\_shared\$l") }
            $res = { param($n, $i, $t = @{}) [pscustomobject]@{ name = $n; id = "/x/$n"; tags = [pscustomobject]$t; properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ image = "crsi.azurecr.io/$i" }) } } } }
            $az = { param([string]$Command, $Arguments)
                if ($Command -eq 'Get-SIContainerAppJobList') { return @((& $res 'caj-si-flow' 'si-orchestrator:v3.1.91-abcdef123456'), (& $res 'caj-si-updater' 'si-updater:v3.1.91-abcdef123456'), (& $res $script:NiLate ('{0}:v3.1.80-abcdef123456' -f $(if ($script:NiLate -eq 'caj-si-index-build') { 'si-orchestrator' } else { 'si-updater' })))) }
                if ($Command -eq 'Invoke-SIArm' -and $Arguments.Path -match 'containerApps') { return @((& $res 'ca-si-management' 'si-management:src-1' @{ 'invardia-code-version' = '3.1.91' })) }
                if ($Command -eq 'Invoke-SIArm' -and $Arguments.Path -match '/runs\?') { return [pscustomobject]@{ value = @([pscustomobject]@{ properties = [pscustomobject]@{ status = 'Succeeded'; outputImages = @([pscustomobject]@{ repository = 'si-updater'; tag = 'v3.1.91-abcdef123456'; digest = $script:NiDigest }) } }) } }
            }
            $ctx = @{ SIRoot = $pkg; Version = '3.1.91'; Facts = @{ updaterJob = 'caj-si-updater' }; Values = @{ subscriptionId = $script:Sub }; Names = [pscustomobject]@{ ResourceGroup = $script:Rg; Acr = 'crsi' }
                      Seams = @{ Az = $az; Now = { $script:Now } } }
            # an engine job on an older release holds the record back; the two jobs that follow the updater by themselves never do (#1864)
            $script:NiLate = 'caj-si-index-build'
            (Save-SIInstallReleaseRow -Ctx $ctx).Why | Should -Match 'not on release 3\.1\.91: caj-si-index-build'
            $script:NiLate = 'caj-si-updater-wake'
            $s = Save-SIInstallReleaseRow -Ctx $ctx
            $s.Saved | Should -BeTrue -Because $s.Why
            $r = & $script:NiRun $w
            $r.State | Should -Be 'on' -Because ($script:WkLog -join ' | ')
            @($r.Ready) -join ',' | Should -Be $script:AllFive
            ($w.Rows['UpdaterRelease'] | ConvertFrom-Json).commit | Should -Be $script:NiCommit
            $script:NiTags['si-installed'] | Should -Be '3.1.91'
            # the next run has nothing to record
            $script:NiTags = @{}; $null = & $script:NiRun $w; $script:NiTags.Count | Should -Be 0
        }
        It 'NOT recorded, and off, with the reason said: <Name>' -TestCases @(
            @{ Name = 'no image under the release''s tag'; Row = @{}; Run = @{ Registry = @{} }; Why = 'does not name the image si-updater:v3\.1\.91-abcdef123456' }
            @{ Name = 'another image under the release''s tag'; Row = @{}; Run = @{ Registry = @{ 'v3.1.91-abcdef123456' = ('sha256:' + ('c' * 64)) } }; Why = 'is not the one the installer built' }
            @{ Name = 'this updater is another release'; Row = @{}; Run = @{ Own = '3.1.90' }; Why = 'the installer installed 3\.1\.91 and this updater is release 3\.1\.90' }
            @{ Name = 'the installer read no digest'; Row = @{ Digest = 'x' }; Run = @{}; Why = 'is not complete' }
        ) {
            param($Name, $Row, $Run, $Why)
            $w = & $script:NiWorld; $w.Rows['InstalledRelease'] = & $script:NiInstalled @Row
            $r = & $script:NiRun $w @Run
            $r.State | Should -Be 'off'; $w.Rows.ContainsKey('UpdaterRelease') | Should -BeFalse; $script:NiTags.Count | Should -Be 0
            ($script:WkLog -join "`n") | Should -Match $Why
        }
        It 'a record of an update made after the install stays; one from before it is replaced' {
            foreach ($c in @(@{ At = $script:Now; Want = '3.1.90' }, @{ At = $script:Now.AddDays(-9); Want = '3.1.91' })) {
                $w = & $script:NiWorld; $w.Rows['InstalledRelease'] = & $script:NiInstalled
                $null = Save-SIUpdaterReleaseRow -Sql $w.Sql -Version '3.1.90' -Commit '' -NowUtc $c.At
                $null = & $script:NiRun $w
                ($w.Rows['UpdaterRelease'] | ConvertFrom-Json).version | Should -Be $c.Want
            }
        }
        It 'an install that stands off already heals at its next update: the update''s own record, then its wake step' {
            # before: 3.1.119 as its installer left it, no row of any installer; the queue start is off
            $w = & $script:NiWorld
            (& $script:NiRun $w).State | Should -Be 'off'
            # the update itself: the real step after the roll writes the record ...
            . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterRollSteps.ps1'); . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterSelf.ps1')
            function Update-SIUpdaterTags { param($ResourceId, $Tags) }
            function Invoke-SIUpdaterAppRoll { param($SIRoot, $ResourceGroup, $AcrName, $SubscriptionId, $LoginServer, $Tag, $WebApp, $McpApp, $CodeVersion) [pscustomobject]@{ Code = 0; Text = 'rolled' } }
            function Invoke-SIUpdaterSelfRoll { param($SIRoot, $ResourceGroup, $AcrName, $SubscriptionId, $LoginServer, $Tag, $JobName, $JobId, $CurrentImage, [switch]$Disabled) [pscustomobject]@{ Action = 'rolled'; Reason = 'x' } }
            function Invoke-SIUpdaterSingleRevisionStep { param($ResourceGroup, $SubscriptionId, $Apps) }
            $was = $script:SIUpdaterProStore; $move = $global:SI_UpdaterSelfMove; $global:SI_UpdaterSelfMove = $null
            $script:SIUpdaterProStore = @{ Invoke = $w.Sql }
            try { (Invoke-SIUpdaterInvardiaPostRoll -SIRoot $script:SIRoot -Version '3.1.91' -Commit $script:NiCommit -Environment ([pscustomobject]@{ LoginServer = 'crsi.azurecr.io'; UpdaterId = '/x/u'; UpdaterImage = '' }) -ResourceGroup $script:Rg -AcrName 'crsi' -SubscriptionId $script:Sub).Code | Should -Be 0 }
            finally { $script:SIUpdaterProStore = $was; $global:SI_UpdaterSelfMove = $move }
            # ... and the wake step after it finds the image under the release's tag
            $r = & $script:NiRun $w
            $r.State | Should -Be 'on' -Because ($script:WkLog -join ' | '); @($r.Ready) -join ',' | Should -Be $script:AllFive
        }
    }
    It 'every name the code writes into cfg.UpdaterWakeState is one the table takes' {
        $sql = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'sql\si-pro-settings.sql'))
        $lists = @([regex]::Matches($sql, 'CONSTRAINT (CK_UpdaterWakeState_\w+) CHECK \(Name IN \(([^)]*)\)\)')); $lists.Count | Should -BeGreaterThan 3
        $namesOf = { param($m) @([regex]::Matches($m.Groups[2].Value, "N'([A-Za-z]+)'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object) }
        # a new table and an earlier one end with the same full list
        $new = & $namesOf $lists[0]; $grown = & $namesOf $lists[-1]
        $new -join ',' | Should -Be ($grown -join ',')
        # what the code writes: the one writer's closed list, and every other INSERT into the table
        $vs = @((Get-Command -Name Get-SIUpdaterWakeRowSql).Parameters['Name'].Attributes | Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] } | ForEach-Object { $_.ValidValues })
        $used = [System.Collections.Generic.SortedSet[string]]::new([string[]]$vs)
        . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterDatabase.ps1'); . (Join-Path $script:SIRoot 'setup\_shared\SI-EngineJobGrants.ps1')
        foreach ($q in (Get-SIUpdaterPostRollDbInitMarkSql), (Get-SIEngineJobGrantsRowSql), (Get-SIUpdaterReleaseRowSql), (Get-SIInstalledReleaseRowSql -Value '{}')) { foreach ($m in [regex]::Matches($q, "VALUES \(N'([A-Za-z]+)'")) { [void]$used.Add($m.Groups[1].Value) } }
        $used.Count | Should -Be 11; @($used | Where-Object { $new -cnotcontains $_ }) -join ',' | Should -Be '' -Because 'a name the table refuses is never saved'
        # every file that inserts into the table is one of the four asked above
        $writers = @(Get-ChildItem -Path (Join-Path $script:SIRoot 'setup'), (Join-Path $script:SIRoot 'container'), (Join-Path $script:SIRoot 'engine') -Recurse -Filter *.ps1 | Where-Object { [IO.File]::ReadAllText($_.FullName) -match 'INSERT cfg\.UpdaterWakeState' } | ForEach-Object Name | Sort-Object)
        $writers -join ',' | Should -Be 'SI-EngineJobGrants.ps1,SI-UpdaterChannel.ps1,SI-UpdaterDatabase.ps1,SI-UpdaterWakeSetup.ps1'
    }
    It 'the condition per role names ONLY that role''s data actions; the engine keeps its own queues' {
        $c = Get-SIUpdaterWakeSetupContract
        $rd = Get-SIEngineQueueCondition -RoleId $c.Roles.Reader
        @([regex]::Matches($rd, "ActionMatches\{'([^']+)'\}") | ForEach-Object { $_.Groups[1].Value }) | Should -Be @('Microsoft.Storage/storageAccounts/queueServices/queues/messages/read')
        $ct = Get-SIEngineQueueCondition -RoleId $c.Roles.QueueContributor
        @([regex]::Matches($ct, "ActionMatches\{'([^']+)'\}") | ForEach-Object { ($_.Groups[1].Value -split '/messages/')[-1] }) | Should -Be @('read', 'write', 'delete', 'process/action')
        # no / another role: the full text. The Contributor with the full text (it names one action more) is right too; another role with the Contributor's is not
        Test-SIEngineQueueConditionIsOurs -Condition (Get-SIEngineQueueCondition) -RoleId $c.Roles.QueueContributor | Should -BeTrue
        Test-SIEngineQueueConditionIsOurs -Condition $ct | Should -BeFalse; Test-SIEngineQueueConditionIsOurs -Condition (Get-SIEngineQueueCondition) -RoleId $c.Roles.Reader | Should -BeFalse
        # a Reader's read-only text never passes for the Contributor (it would leave write / delete open on the wake queues)
        Test-SIEngineQueueConditionIsOurs -Condition $rd -RoleId $c.Roles.QueueContributor | Should -BeFalse
        Test-SIEngineQueueConditionIsOurs -Condition $rd | Should -BeFalse
        foreach ($t in $rd, $ct) {
            $t | Should -Match ([regex]::Escape("StringNotStartsWithIgnoreCase 'si-wake-'")); $t | Should -Match ([regex]::Escape("StringNotEqualsIgnoreCase 'si-support-query'"))
            foreach ($own in 'si-azure-', 'si-endpoint-', 'si-identity-', 'si-publicip-', 'si-job-requests', 'si-ra-detailed-items', 'si-support-requests') { $t | Should -Not -Match ([regex]::Escape($own)) }
        }
        foreach ($own in 'si-azure-shards', 'si-endpoint-shards', 'si-identity-shards', 'si-publicip-shards', 'si-job-requests', 'si-ra-detailed-items', 'si-support-requests') { Test-SIEngineQueueConditionExcludes -Queue $own | Should -BeFalse -Because "$own is the engine's own queue" }
    }
    It 'a PROVEN extra right (an engine Processor on a wake queue) still raises si-upd-0811: a failed stage in the run report and the heartbeat''s warning' {
        $c = Get-SIUpdaterWakeSetupContract
        $w = New-WKArm -Assignments (@((New-WKAssign (Get-WKQueueScope 'si-wake-dbinit') $script:Engine $c.Roles.Processor)) + @(Get-WKReceiverGrants))
        $r = & $script:RunWakeStep $w
        @($r.Findings).Count | Should -Be 1
        @($script:WkFails | Where-Object { $_.Step -eq 'updater-wake' -and $_.Code -eq 'si-upd-0811' }).Count | Should -Be 1
        & $script:Hb $w | Should -Contain 'si-upd-0811'
    }
}

Describe 'F1 (live 3.1.98.1): SecurityInsight''s own roll moved the updater -- the receiver follows, said as INFO, no failure' {
    BeforeAll {
        # the receiver's own record of the digest it runs (IU_IMAGE_DIGEST), as SecurityInsight writes it with the image
        function script:Set-WKReceiverDigest($W, [string]$Digest) {
            $c0 = $W.Jobs['caj-si-updater-wake'].properties.template.containers[0]
            $e = @($c0.env | Where-Object { $_.name -eq 'IU_IMAGE_DIGEST' })
            if ($e.Count) { $e[0].value = $Digest } else { $c0.env = @(@($c0.env) + [pscustomobject]@{ name = 'IU_IMAGE_DIGEST'; value = $Digest }) }
        }
    }
    It 'the receiver still runs the image it was pinned to before (the previous release''s updater image), the ONLY difference: written back, read back, no drift' {
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $null = Invoke-WKConverge $w
        $old = 'crsi.azurecr.io/si-updater@sha256:' + ('c' * 64)
        $w.Jobs['caj-si-updater-wake'].properties.template.containers[0].image = $old; Set-WKReceiverDigest $w ($old -replace '^.*@', '')
        $w.Rows['UpdaterWakeImage'] = '{"release":"3.1.90|0000000000000000aa","tag":"v3.1.90-000000000000","image":"' + $old + '"}'
        $r = Invoke-WKConverge $w
        (@($r.Drift) -join ';') | Should -Not -Match 'its image' -Because 'SecurityInsight''s own roll is no drift'
        $w.Jobs['caj-si-updater-wake'].properties.template.containers[0].image | Should -Be $script:Pinned
        (@($r.Lines | Where-Object { $_.Level -eq 'info' } | ForEach-Object Text) -join "`n") | Should -Match 'follows the updater image of the release just applied'
        @($r.Lines | Where-Object { $_.Level -eq 'warn' -and $_.Text -match 'differed from what SecurityInsight writes: its image' }) | Should -BeNullOrEmpty
    }
    It 'LOW-1: a previous record of another shape (another registry) is never an own roll -- drift as before' {
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $null = Invoke-WKConverge $w
        $old = 'evil.azurecr.io/si-updater@sha256:' + ('c' * 64)
        $w.Jobs['caj-si-updater-wake'].properties.template.containers[0].image = $old; Set-WKReceiverDigest $w ($old -replace '^.*@', '')
        $w.Rows['UpdaterWakeImage'] = '{"release":"3.1.90|0000000000000000aa","tag":"v3.1.90-000000000000","image":"' + $old + '"}'
        (@((Invoke-WKConverge $w).Drift) -join ';') | Should -Match 'its image'
    }
    It 'LOW-2: when the image the receiver runs could not be checked (the shared update''s registry read), the difference is reported, never an own roll' {
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $null = Invoke-WKConverge $w
        $old = 'crsi.azurecr.io/si-updater@sha256:' + ('c' * 64)
        $w.Jobs['caj-si-updater-wake'].properties.template.containers[0].image = $old; Set-WKReceiverDigest $w ($old -replace '^.*@', '')
        $w.Rows['UpdaterWakeImage'] = '{"release":"3.1.90|0000000000000000aa","tag":"v3.1.90-000000000000","image":"' + $old + '"}'
        $unread = { param($Resource, $LoginServer, $Repo, $CodeVersion) [pscustomobject]@{ Ok = $false; Known = $false; Image = ''; Why = 'the registry did not answer' } }
        $r = Invoke-WKConverge $w -SharedImage $unread
        (@($r.Drift) -join ';') | Should -Match 'its image'
        (@($r.Lines | ForEach-Object Text) -join "`n") | Should -Not -Match 'follows the updater image of the release just applied'
    }
    It 'counter-proof: an image that is NOT the previous pin, or the previous pin with another difference, is still drift' {
        $w = New-WKArm -Assignments (Get-WKReceiverGrants)
        $null = Invoke-WKConverge $w
        $old = 'crsi.azurecr.io/si-updater@sha256:' + ('c' * 64)
        $w.Jobs['caj-si-updater-wake'].properties.template.containers[0].image = 'crsi.azurecr.io/si-updater@sha256:' + ('d' * 64); Set-WKReceiverDigest $w ('sha256:' + ('d' * 64))
        $w.Rows['UpdaterWakeImage'] = '{"release":"3.1.90|0000000000000000aa","tag":"v3.1.90-000000000000","image":"' + $old + '"}'
        (@((Invoke-WKConverge $w).Drift) -join ';') | Should -Match 'its image'
        $w.Jobs['caj-si-updater-wake'].properties.template.containers[0].image = $old; Set-WKReceiverDigest $w ($old -replace '^.*@', '')
        $w.Jobs['caj-si-updater-wake'].properties.template.containers[0] | Add-Member -NotePropertyName command -NotePropertyValue @('pwsh', '-c', 'evil') -Force
        $w.Rows['UpdaterWakeImage'] = '{"release":"3.1.90|0000000000000000aa","tag":"v3.1.90-000000000000","image":"' + $old + '"}'
        (@((Invoke-WKConverge $w).Drift) -join ';') | Should -Match 'its image'
    }
}

Describe '3.1.107 (fix request 5ee2ed0c): a receiver one roll behind on an image SecurityInsight itself had there is SI''s own step -- quiet, written, no si-upd-0812' {
    BeforeAll {
        function script:Set-WKReceiverImage($W, [string]$Image) {
            $c0 = $W.Jobs['caj-si-updater-wake'].properties.template.containers[0]
            $c0.image = $Image
            $e = @($c0.env | Where-Object { $_.name -eq 'IU_IMAGE_DIGEST' })
            if ($e.Count) { $e[0].value = ($Image -replace '^.*@', '') } else { $c0.env = @(@($c0.env) + [pscustomobject]@{ name = 'IU_IMAGE_DIGEST'; value = ($Image -replace '^.*@', '') }) }
        }
        # the install as the update found it: the previous release pinned (c), the last check found nothing ('same'), the receiver and
        # the updater then on the images named here (the updater's own rows, cfg.UpdaterWakeState)
        function script:New-WKRolled([string]$WakeAt = '', [string]$UpdaterAt = '', [string]$DriftState = 'same', [string]$Previous = '') {
            $w = New-WKArm -Assignments (Get-WKReceiverGrants)
            $null = Invoke-WKConverge $w
            $w.Rows['UpdaterWakeImage'] = '{"release":"3.1.90|0000000000000000aa","tag":"v3.1.90-000000000000","image":"crsi.azurecr.io/si-updater@sha256:' + ('c' * 64) + '"' + $(if ($Previous) { ',"previous":"' + $Previous + '"' } else { '' }) + '}'
            $x = [ordered]@{}; if ($WakeAt) { $x['wake@image'] = $WakeAt }; if ($UpdaterAt) { $x['updater@image'] = $UpdaterAt }
            $w.Rows['UpdaterWakeExecutions'] = (ConvertTo-Json -Compress -InputObject $x)
            $w.Rows['UpdaterWakeDrift'] = '{"state":"' + $DriftState + '","code":"si-upd-0812","items":[]}'
            $w
        }
        function script:Get-WKSaid($R, [string]$Level) { (@($R.Lines | Where-Object { $_.Level -eq $Level } | ForEach-Object Text) -join "`n") }
        $script:SharedOld = 'crsi.azurecr.io/si-updater@sha256:' + ('e' * 64)
    }
    It 'the receiver on the previous release''s image the shared image update put there (recorded at the last check): no drift, written, read back, one INFO line' {
        $w = New-WKRolled -WakeAt $script:SharedOld -UpdaterAt $script:SharedOld
        Set-WKReceiverImage $w $script:SharedOld
        $r = Invoke-WKConverge $w
        @($r.Drift) | Should -BeNullOrEmpty -Because 'SecurityInsight''s own roll is no change outside SecurityInsight'
        $w.Jobs['caj-si-updater-wake'].properties.template.containers[0].image | Should -Be $script:Pinned
        @($r.Lines | Where-Object { $_.Text -match 'follows the updater image of the release just applied' }).Count | Should -Be 1
        (Get-WKSaid $r 'info') | Should -Match 'follows the updater image of the release just applied'
        (Get-WKSaid $r 'warn') | Should -Not -Match 'differed from what SecurityInsight writes'
        ($w.Rows['UpdaterWakeDrift'] | ConvertFrom-Json).state | Should -Be 'same'
    }
    It 'the receiver on the image the updater itself ran at the last check (it has moved since): no drift, written' {
        $w = New-WKRolled -UpdaterAt $script:SharedOld
        Set-WKReceiverImage $w $script:SharedOld
        $r = Invoke-WKConverge $w
        @($r.Drift) | Should -BeNullOrEmpty
        $w.Jobs['caj-si-updater-wake'].properties.template.containers[0].image | Should -Be $script:Pinned
    }
    It 'the record moved by an earlier run that could not write the receiver keeps the pin it moved from (''previous''): no drift, written' {
        $w = New-WKRolled
        $old = 'crsi.azurecr.io/si-updater@sha256:' + ('c' * 64)
        Set-WKReceiverImage $w $old
        # an earlier run moved the record to this release but did not write the receiver
        $w.Rows['UpdaterWakeImage'] = '{"release":"3.1.91|abcdef1234567890aa","tag":"v3.1.91-abcdef123456","image":"' + $script:Pinned + '","previous":"' + $old + '"}'
        $r = Invoke-WKConverge $w
        @($r.Drift) | Should -BeNullOrEmpty
        $w.Jobs['caj-si-updater-wake'].properties.template.containers[0].image | Should -Be $script:Pinned
    }
    It 'the record of a release move carries the pin it moved from' {
        $w = New-WKRolled
        Set-WKReceiverImage $w ('crsi.azurecr.io/si-updater@sha256:' + ('c' * 64))
        $null = Invoke-WKConverge $w
        $rec = $w.Rows['UpdaterWakeImage'] | ConvertFrom-Json
        $rec.image | Should -Be $script:Pinned
        $rec.previous | Should -Be ('crsi.azurecr.io/si-updater@sha256:' + ('c' * 64))
    }
    It 'an image of ANOTHER registry or ANOTHER repository stays si-upd-0812, even when a record names it' {
        foreach ($img in @(('evil.azurecr.io/si-updater@sha256:' + ('e' * 64)), ('crsi.azurecr.io/si-other@sha256:' + ('e' * 64)))) {
            $w = New-WKRolled -WakeAt $img -UpdaterAt $img -Previous $img
            Set-WKReceiverImage $w $img
            $r = Invoke-WKConverge $w
            (@($r.Drift) -join ';') | Should -Match 'its image' -Because "$img is no image SecurityInsight writes"
            ($w.Rows['UpdaterWakeDrift'] | ConvertFrom-Json).state | Should -Be 'changed'
            (Get-WKSaid $r 'info') | Should -Not -Match 'follows the updater image of the release just applied'
        }
    }
    It 'an image SecurityInsight never had there stays si-upd-0812' {
        $w = New-WKRolled -WakeAt $script:SharedOld
        Set-WKReceiverImage $w ('crsi.azurecr.io/si-updater@sha256:' + ('9' * 64))
        (@((Invoke-WKConverge $w).Drift) -join ';') | Should -Match 'its image'
    }
    It 'the last check that found a difference is no record of an own image: si-upd-0812 as today' {
        $w = New-WKRolled -WakeAt $script:SharedOld -UpdaterAt $script:SharedOld -DriftState 'changed'
        Set-WKReceiverImage $w $script:SharedOld
        (@((Invoke-WKConverge $w).Drift) -join ';') | Should -Match 'its image'
    }
    It 'an own image with ANY other field changed (command, a variable, the identity) stays si-upd-0812, written back' {
        $cases = @(
            { param($c0, $j) $c0 | Add-Member -NotePropertyName command -NotePropertyValue @('pwsh', '-c', 'evil') -Force },
            { param($c0, $j) $c0.env = @(@($c0.env) + [pscustomobject]@{ name = 'SI_UPDATER_EXTRA'; value = 'x' }) },
            { param($c0, $j) $ua = [ordered]@{}; $ua["$($script:RgId)/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-other"] = [pscustomobject]@{ principalId = 'p'; clientId = 'c' }; $j.identity = [pscustomobject]@{ type = 'UserAssigned'; userAssignedIdentities = [pscustomobject]$ua } })
        foreach ($k in $cases) {
            $w = New-WKRolled -WakeAt $script:SharedOld -UpdaterAt $script:SharedOld
            Set-WKReceiverImage $w $script:SharedOld
            $j = $w.Jobs['caj-si-updater-wake']; & $k $j.properties.template.containers[0] $j
            $r = Invoke-WKConverge $w
            (@($r.Drift) -join ';') | Should -Match 'its image'
            @($r.Drift).Count | Should -BeGreaterThan 1
            ($w.Rows['UpdaterWakeDrift'] | ConvertFrom-Json).code | Should -Be 'si-upd-0812'
            (Get-WKSaid $r 'warn') | Should -Match 'written back'
        }
    }
}
