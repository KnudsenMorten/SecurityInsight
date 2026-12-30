#Requires -Version 7.0
<#
    RIGHTS BEFORE CODE (#1862; the owner, 2026-12-27: no job may stop because a permission is missing). Before an update builds
    or rolls anything, the rights the NEW version needs are read, given where the update may give them, and read back
    (setup\_shared\SI-RightsGive.ps1, setup\Invoke-SIContainerUpdate.ps1 step 1e, the updater's live-rights step). Only a right
    without which a job that works today would stop holds the update. Offline: ARM and Graph are fakes.
#>
BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    foreach ($f in 'SI-LiveRights.ps1', 'SI-RightRemoval.ps1', 'SI-RightsGive.ps1') { . ([IO.Path]::Combine($script:SIRoot, 'setup', '_shared', $f)) }
    . ([IO.Path]::Combine($script:SIRoot, 'container', 'updater', '_shared', 'SI-UpdaterLiveRights.ps1'))
    . ([IO.Path]::Combine($script:SIRoot, 'container', 'updater', '_shared', 'SI-UpdaterTelemetry.ps1'))
    . ([IO.Path]::Combine($script:SIRoot, 'release', 'SI-HandoverParts.ps1'))
    $script:Sub = '11111111-2222-3333-4444-555555555555'; $script:Rg = 'rg-si'; $script:RgId = "/subscriptions/$($script:Sub)/resourceGroups/rg-si"
    $script:Acr = '7f951dda-4ed3-4680-a7ca-43fe172d538d'; $script:Blob = 'ba92f5b4-2d11-453d-a403-e96b0029c9fe'
    $script:List = @'
{ "resourceApps": { "Microsoft Graph": "00000003-0000-0000-c000-000000000000" },
  "identities": [
   { "role": "engine", "standardName": "id-si-engine", "oldNames": [], "rights": [
     { "id": "engine.acr.AcrPull", "kind": "acr", "value": "AcrPull", "roleDefinitionId": "7f951dda-4ed3-4680-a7ca-43fe172d538d", "scope": "install-registry", "status": "validated" },
     { "id": "engine.storage.Blob", "kind": "storage", "value": "Storage Blob Data Contributor", "roleDefinitionId": "ba92f5b4-2d11-453d-a403-e96b0029c9fe", "scope": "install-storage", "status": "validated" },
     { "id": "engine.storage.Queue", "kind": "storage", "value": "Storage Queue Data Contributor", "roleDefinitionId": "974c5e8b-45b9-4653-ba55-5f855dd0fb88", "scope": "install-storage", "scopeNote": "CONDITIONED: never a wake queue", "status": "validated" },
     { "id": "engine.graph.User", "kind": "graph-app-role", "resource": "Microsoft Graph", "value": "User.Read.All", "scope": "tenant", "status": "validated" } ] },
   { "role": "updater", "standardName": "id-si-updater", "oldNames": [], "rights": [
     { "id": "updater.acr.AcrPull", "kind": "acr", "value": "AcrPull", "roleDefinitionId": "7f951dda-4ed3-4680-a7ca-43fe172d538d", "scope": "install-registry", "status": "validated" },
     { "id": "updater.azure.RoleAssignmentWrite", "kind": "azure-rbac", "value": "Role Based Access Control Administrator", "roleDefinitionId": "f58310d9-a9f6-439a-9e8d-f62e7b41a168", "scope": "install-rg", "status": "support-step",
       "conditionAssignAdds": ["7f951dda-4ed3-4680-a7ca-43fe172d538d", "ba92f5b4-2d11-453d-a403-e96b0029c9fe", "974c5e8b-45b9-4653-ba55-5f855dd0fb88"] } ] } ] }
'@
    function script:New-Give {
        param([string]$Refuse = '', [switch]$Lies, [switch]$NoIdentities, [int]$Vaults = 1, [int]$Storages = 1, [switch]$There, [string]$ThereCondition = '', [string]$JobStorage = '')
        $w = @{ Puts = (New-Object System.Collections.Generic.List[object]); Slept = (New-Object System.Collections.Generic.List[int]) }
        $rgId = $script:RgId; $names = @{ $script:Acr = 'AcrPull'; $script:Blob = 'Storage Blob Data Contributor'; '974c5e8b-45b9-4653-ba55-5f855dd0fb88' = 'Storage Queue Data Contributor' }
        $w.Get = { param([string]$Path)
            if ($Path -like '*userAssignedIdentities*') { if ($NoIdentities) { throw 'HTTP 403 AuthorizationFailed' }; return @{ value = @(@{ name = 'id-si-engine'; properties = @{ principalId = 'p-eng' } }, @{ name = 'id-si-updater'; properties = @{ principalId = 'p-upd' } }) } }
            if ($Path -match 'registries\?') { return @{ value = @(@{ id = "$rgId/providers/Microsoft.ContainerRegistry/registries/acr1"; name = 'acr1' }) } }
            if ($Path -match 'vaults\?') { return @{ value = @(1..$Vaults | ForEach-Object { @{ id = "$rgId/providers/Microsoft.KeyVault/vaults/kv$_"; name = "kv$_" } }) } }
            if ($Path -match 'storageAccounts\?') { return @{ value = @(1..$Storages | ForEach-Object { @{ id = "$rgId/providers/Microsoft.Storage/storageAccounts/st$_"; name = "st$_" } }) } }
            if ($Path -match '/roleDefinitions/([^?]+)\?') { return @{ properties = @{ roleName = $names[$Matches[1]] } } }
            if ($Path -match '/roleAssignments/([^?]+)\?') { $p = $Path; $hit = @($w.Puts | Where-Object { $_.Path -eq $p })[0]; if ($hit -and -not $Lies) { return @{ properties = $hit.Body.properties } }; return $null }
            if ($Path -match "assignedTo\('([^']+)'\)") { $who = $Matches[1]; return @{ value = @($w.Puts | Where-Object { $_.Body.properties.principalId -eq $who } | ForEach-Object { @{ properties = @{ principalId = $who; roleDefinitionId = $_.Body.properties.roleDefinitionId; scope = ($_.Path -replace '/providers/Microsoft.Authorization/.*$', '') } } }) } }
            if ($There -and $Path -like '*filter=principalId*') { return @{ value = @($names.Keys | ForEach-Object { @{ properties = @{ principalId = 'p-eng'; roleDefinitionId = "/x/roleDefinitions/$_"; scope = $rgId; condition = $ThereCondition } } }) } }
            if ($Path -like '*roleAssignments*') { return @{ value = @() } }
            if ($JobStorage -and $Path -like '*Microsoft.App/jobs*') { return @{ value = @(@{ properties = @{ template = @{ containers = @(@{ env = @(@{ name = 'SI_STORAGE_ACCOUNT'; value = $JobStorage }) }) } } }) } }
            return $null }.GetNewClosure()
        $w.Put = { param([string]$Path, $Body) if ($Refuse) { throw $Refuse }; $w.Puts.Add([pscustomobject]@{ Path = $Path; Body = $Body }) }.GetNewClosure()
        $w.Graph = { param([string]$Uri) @{ value = @() } }
        $w.Sleep = { param($s) $w.Slept.Add([int]$s) }.GetNewClosure()
        $w
    }
    function script:Invoke-Give($W, [hashtable]$More = @{}, $List = ($script:List | ConvertFrom-Json)) {
        Invoke-SIRightsBeforeCode -List $List -Get $W.Get -Put $W.Put -Graph $W.Graph -Sleep $W.Sleep -SubscriptionId $script:Sub -ResourceGroup $script:Rg -RegistryName 'acr1' @More
    }
}

Describe 'what is missing is given and read back' -Tag 'none' {
    It 'the Azure roles the update may give are written once, at exactly their own resource, and read back' {
        $w = New-Give; $r = Invoke-Give $w
        @($r.Given | ForEach-Object Id | Sort-Object) | Should -Be @('engine.acr.AcrPull', 'engine.storage.Blob', 'engine.storage.Queue')
        $w.Puts.Count | Should -Be 3
        @($w.Puts | ForEach-Object { $_.Path -replace '/providers/Microsoft.Authorization/.*$', '' -replace '^.*/', '' } | Sort-Object) | Should -Be @('acr1', 'st1', 'st1')
        # the engine's queue role has SecurityInsight's condition from the start, the others none
        $qp = @($w.Puts | Where-Object { $_.Body.properties.roleDefinitionId -match '974c5e8b' })[0].Body.properties
        $qp.condition | Should -BeExactly (Get-SIEngineQueueCondition -RoleId '974c5e8b-45b9-4653-ba55-5f855dd0fb88'); $qp.conditionVersion | Should -Be '2.0'
        @($w.Puts | Where-Object { $_.Body.properties.Contains('condition') }).Count | Should -Be 1
        foreach ($p in $w.Puts) { $p.Body.properties.principalId | Should -Be 'p-eng'; $p.Body.properties.principalType | Should -Be 'ServicePrincipal' }
        $r.Hold | Should -BeNullOrEmpty
        ($r.Lines -join "`n") | Should -Match 'id-si-engine has AcrPull on acr1 now \(read back\)'
    }
    It 'a second run finds them and writes nothing' {
        $w = New-Give; $null = Invoke-Give $w; $n = $w.Puts.Count
        @((Invoke-Give $w).Given).Count | Should -Be 0; $w.Puts.Count | Should -Be $n
    }
    It 'never given: the updater''s own right, an application permission -- each named with who gives it' {
        $r = Invoke-Give (New-Give)
        $left = @{}; foreach ($l in $r.Left) { $left[$l.Id] = $l.Why }
        $left['updater.acr.AcrPull'] | Should -Match 'support gives it'
        $left['engine.graph.User'] | Should -Match 'application permission'
    }
    It 'two storage accounts: the place is not guessed' {
        $w = New-Give -Storages 2; $r = Invoke-Give $w
        @($r.Left | Where-Object Id -eq 'engine.storage.Blob')[0].Why | Should -Match 'was not found'
        @($w.Puts | Where-Object { $_.Path -match 'storageAccounts' }).Count | Should -Be 0
    }
    It 'a role the updater''s condition does not name is not tried' {
        $l = $script:List | ConvertFrom-Json; $l.identities[1].rights[1].conditionAssignAdds = @($script:Acr)
        $w = New-Give; $r = Invoke-Give $w -List $l
        @($r.Given.Id) | Should -Be @('engine.acr.AcrPull')
        @($r.Left | Where-Object Id -eq 'engine.storage.Blob')[0].Why | Should -Match 'may not give this role'
    }
    It 'a refusal and a right that does not read back are said, never called given' {
        $r = Invoke-Give (New-Give -Refuse 'HTTP 403: AuthorizationFailed'); @($r.Given).Count | Should -Be 0; ($r.Lines -join "`n") | Should -Match 'WARNING: id-si-engine misses AcrPull on acr1: HTTP 403'
        $w = New-Give -Lies; $r = Invoke-Give $w; @($r.Given).Count | Should -Be 0; ($r.Lines -join "`n") | Should -Match 'does not read back yet'; $w.Slept.Count | Should -BeGreaterThan 0
    }
    It 'there already under another name = given only when that one reads back: its role, without a condition; an unknown condition never counts' {
        @((Invoke-Give (New-Give -Refuse 'HTTP 409: RoleAssignmentExists' -There)).Given).Count | Should -Be 3 -Because 'the queue role that is there without its limit is held too'
        $r = Invoke-Give (New-Give -Refuse 'HTTP 409: RoleAssignmentExists'); @($r.Given).Count | Should -Be 0; ($r.Lines -join ' ') | Should -Match 'there already, but it does not read back'
        @((Invoke-Give (New-Give -Refuse 'HTTP 409: RoleAssignmentExists' -There -ThereCondition 'x')).Given).Count | Should -Be 0
    }
    It 'a storage account the install''s own jobs do not name is never written to' {
        @((Invoke-Give (New-Give -JobStorage 'st1')).Given).Count | Should -Be 3
        @((Invoke-Give (New-Give -JobStorage 'other')).Given | ForEach-Object Id) | Should -Be @('engine.acr.AcrPull')
    }
    It 'only looking gives nothing' { $w = New-Give; $r = Invoke-Give $w @{ PlanOnly = $true }; $w.Puts.Count | Should -Be 0; ($r.Lines -join "`n") | Should -Match 'the update gives it' }
}

Describe 'what holds an update' {
    BeforeAll { $script:Marked = { param($Id) $l = $script:List | ConvertFrom-Json; $row = @($l.identities[0].rights | Where-Object id -eq $Id)[0]; $row | Add-Member stopsJob ([pscustomobject]@{ since = '3.1.125'; job = 'collection' }); $l } }
    It 'a right a working job would stop without holds, by name; nothing else does' {
        $r = Invoke-Give (New-Give) @{ Installed = '3.1.124' } (& $script:Marked 'engine.graph.User')
        $r.Hold | Should -Match '^the update is held: 1 job\(s\) that work today would stop, because a right is missing \(User\.Read\.All for id-si-engine\); nothing was built or changed'
        (Invoke-Give (New-Give) @{ Installed = '3.1.124' }).Hold | Should -BeNullOrEmpty -Because 'no row says a job stops'
    }
    It 'the update gave it: no hold' { (Invoke-Give (New-Give) @{ Installed = '3.1.124' } (& $script:Marked 'engine.acr.AcrPull')).Hold | Should -BeNullOrEmpty }
    It 'installed <Installed>: holds = <Holds>' -TestCases @(@{ Installed = '3.1.124'; Holds = $true }, @{ Installed = '3.1.125'; Holds = $false }, @{ Installed = '3.1.126'; Holds = $false }, @{ Installed = ''; Holds = $false }) {
        Test-SIRightsHolds -Since '3.1.125' -Installed $Installed | Should -Be $Holds
    }
    It 'a read that did not come never holds and gives nothing' {
        $w = New-Give -NoIdentities; $r = Invoke-Give $w @{ Installed = '3.1.124' } (& $script:Marked 'engine.graph.User')
        $r.Checked | Should -BeFalse; $r.Hold | Should -BeNullOrEmpty; $w.Puts.Count | Should -Be 0; $r.Lines[0] | Should -Match 'the update goes on'
    }
    It 'the held update is said in short on the update state row' { Get-SIUpdaterHoldShort -Failures @([pscustomobject]@{ Code = 'si-upd-0835'; Text = 'x' }) | Should -BeExactly 'held si-upd-0835' }
    It 'both copies of the catalogue carry si-upd-0835' {
        foreach ($f in 'data-model/errors.locked.json', 'pro-management/src/SI.Management.Core/ProData/DataModel/errors.locked.json') { @(Get-Content -Raw (Join-Path $script:SIRoot $f) | ConvertFrom-Json | Where-Object code -eq 'si-upd-0835').Count | Should -Be 1 }
    }
}

Describe 'wiring' {
    It 'the update script asks before the build, after the plan, and holds only with work to roll' {
        $t = [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'setup', 'Invoke-SIContainerUpdate.ps1'))
        $at = $t.IndexOf('$null = Invoke-SIUpdateRightsFirst'); $at | Should -BeGreaterThan 0
        $at | Should -BeLessThan $t.IndexOf("Step '2. BUILD'"); $at | Should -BeGreaterThan $t.IndexOf('$toUpdate = @(')
        $t | Should -Match "if \(\`$script:SIUpdateRightsHold -and \`$toUpdate\.Count\) \{ Stop-SIUpdateDataMoveHold -Code 'si-upd-0835'"
    }
    It 'the updater''s step gives through its own write seam, and a caller with only a read gives nothing' {
        $root = $script:SIRoot; $w = New-Give; $log = New-Object System.Collections.Generic.List[string]
        $a = @{ SubscriptionId = $script:Sub; ResourceGroup = $script:Rg; Arm = $w.Get; Graph = $w.Graph; SIRoot = $root; Sleep = $w.Sleep; Log = { param($m) $log.Add($m) }.GetNewClosure() }
        $null = Invoke-SIUpdaterLiveRightsStep @a; $w.Puts.Count | Should -Be 0
        $null = Invoke-SIUpdaterLiveRightsStep @a -Put $w.Put; $w.Puts.Count | Should -BeGreaterThan 0
        ($log -join "`n") | Should -Match 'rights: id-si-engine has .+ now \(read back\)'
    }
    It 'every row that says a job stops names the release and the job' {
        foreach ($i in (Read-SIRightsList).identities) { foreach ($r in @($i.rights | Where-Object { $_.PSObject.Properties['stopsJob'] })) { $r.stopsJob.since | Should -Match '^\d+\.\d+\.\d+$'; $r.stopsJob.job | Should -Not -BeNullOrEmpty } }
    }
}

Describe 'the hand-over names every new right' {
    It 'a new right, one with another place, and none' {
        $o = $script:List | ConvertFrom-Json; $n = $script:List | ConvertFrom-Json
        (Format-SIRightsDelta -Version '3.1.125' -From 'x' -Delta (Compare-SIRightsLists -Old $o -New $n)) | Should -Match 'New rights: none'
        $n.identities[0].rights[0].scope = 'install-rg'; $n.identities[0].rights += [pscustomobject]@{ id = 'engine.new'; kind = 'graph-app-role'; value = 'New.Read.All'; scope = 'tenant'; feature = 'why it is needed'; resource = 'Microsoft Graph' }
        $d = Compare-SIRightsLists -Old $o -New $n
        @($d.Added.Id) | Should -Be @('engine.acr.AcrPull', 'engine.new'); @($d.Gone).Count | Should -Be 0 -Because 'a changed row is named once'
        (Format-SIRightsDelta -Version '3.1.125' -From 'x' -Delta $d) | Should -Match '\| id-si-engine \| New\.Read\.All \(Microsoft Graph\) \| tenant \| why it is needed \| no \|'
    }
}
