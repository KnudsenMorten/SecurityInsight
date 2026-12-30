#Requires -Version 5.1
<#
    RIGHTS BEFORE CODE (#1862; the owner, 2026-12-27: no job may stop because a permission is missing, and every install gets
    the needed permissions by itself).

    What the live read (setup\_shared\SI-LiveRights.ps1) finds missing against the approved list is GIVEN here where the update
    may give it, and read back. Two callers: the update script before it builds or rolls anything, with the NEW release's list,
    and the updater's live-rights step on every run, with the installed one.

    WHAT THE UPDATE GIVES: an Azure role of the engine, web, mcp or tagging identity, by its role id, when the updater's own
    condition allows that role, the row's place is exactly one of the install's own resources (its resource group, registry,
    Key Vault, storage account -- found in the install's resource group, exactly one of its kind), and the row carries no
    condition and no narrower place. The engine's queue role on the storage account is given with
    SecurityInsight's condition. Everything else keeps the step it has (the queues, one container, one key), or is named for Invardia support: an application permission, a right of the updater itself (an
    identity never widens itself), a scope outside the resource group. NOTHING IS EVER REMOVED OR NARROWED.

    WHAT HOLDS AN UPDATE: only a right without which a job that works today would stop, or data could be damaged. Such a row says
    so in the list: "stopsJob": { "since": "<the release that needs it first>", "job": "<what would stop>" }. It holds only while
    the install runs a release older than 'since': a job that already needs the right is not made worse by the update. Any other
    missing right: the release goes in, that part is skipped, and it is said once. A read that did not come never holds.

    Seams: -Get { param($Path) } (parsed), -Put { param($Path, $Body) } (throws with Azure's reason). PS 5.1 + pwsh 7, no module.
    Needs SI-LiveRights.ps1.
#>
if (-not (Get-Command -Name Get-SIEngineQueueGiveCondition -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-EngineQueueCondition.ps1')) }
$script:SIRightsGive = @{
    Roles      = @('engine', 'web', 'mcp', 'tagging')
    Places     = @('install-rg', 'install-registry', 'install-vault', 'install-storage')
    AuthApi    = '2022-04-01'
}

function Get-SIRightsGiveName {
    <# PURE. A STABLE assignment name (the same scope, identity and role = the same GUID), so a second run writes the same one. #>
    param([Parameter(Mandatory)][string]$Scope, [Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)][string]$RoleId)
    $md5 = [System.Security.Cryptography.MD5]::Create()
    try { ([guid]::new([byte[]]$md5.ComputeHash([Text.Encoding]::UTF8.GetBytes(('si-rights|{0}|{1}|{2}' -f $Scope.Trim().TrimEnd('/'), $PrincipalId, $RoleId).ToLowerInvariant())))).ToString() } finally { $md5.Dispose() }
}

function Get-SIRightsGivePlaces {
    <# The install's own resources by the list's scope word -> its id ('' = none, or more than one of its kind: never guessed). A kind
       that cannot be read is ''. -RegistryName: the install record's registry. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Get, [Parameter(Mandatory)][string]$RgId, [AllowEmptyString()][string]$RegistryName = '')
    $p = @{ 'install-rg' = $RgId.TrimEnd('/'); 'install-registry' = ''; 'install-vault' = ''; 'install-storage' = ''; unread = @() }   # unread: the places a read did not come for
    # the vault and the storage account the install's own jobs name: one with another name is somebody else's (nothing named = not compared)
    # EVERY page of the jobs; a list that did not come whole = the vault and the storage account are not known: nothing is given there
    $named = @{ 'install-vault' = @(); 'install-storage' = @() }; $jobsRead = $false
    try {
        $env = @(Read-SILiveRightsAll -Get $Get -Path ('{0}/providers/Microsoft.App/jobs?api-version=2024-03-01' -f $RgId.TrimEnd('/')) | ForEach-Object { Get-SILiveRightsProp (Get-SILiveRightsProp (Get-SILiveRightsProp $_ 'properties') 'template') 'containers' } | Where-Object { $_ } | ForEach-Object { Get-SILiveRightsProp $_ 'env' } | Where-Object { $_ })
        $of = { param($Names) @($env | Where-Object { $Names -ccontains "$(Get-SILiveRightsProp $_ 'name')" } | ForEach-Object { ("$(Get-SILiveRightsProp $_ 'value')".Trim() -replace '^https://', '' -split '[./]')[0] } | Where-Object { $_ } | Sort-Object -Unique) }
        $jobsRead = $true
        $named['install-vault'] = @(& $of @('SI_UPDATER_KEY_VAULT', 'SI_KEY_VAULT')); $named['install-storage'] = @(& $of @('SI_STORAGE_ACCOUNT'))
    } catch { }
    foreach ($k in @(@('install-registry', 'Microsoft.ContainerRegistry/registries', '2023-07-01'), @('install-vault', 'Microsoft.KeyVault/vaults', '2023-07-01'), @('install-storage', 'Microsoft.Storage/storageAccounts', '2023-05-01'))) {
        if (-not $jobsRead -and $named.ContainsKey($k[0])) { $p.unread += $k[0]; continue }
        try {
            $l = @(Read-SILiveRightsAll -Get $Get -Path ('{0}/providers/{1}?api-version={2}' -f $RgId.TrimEnd('/'), $k[1], $k[2]) | Where-Object { $_ -and "$(Get-SILiveRightsProp $_ 'id')" })
            if ($k[0] -eq 'install-registry' -and "$RegistryName".Trim()) { $l = @($l | Where-Object { "$(Get-SILiveRightsProp $_ 'name')" -ieq "$RegistryName".Trim() }) }
            if ($l.Count -eq 1 -and $named.ContainsKey($k[0]) -and @($named[$k[0]]).Count -and @($named[$k[0]]) -notcontains "$(Get-SILiveRightsProp $l[0] 'name')") { continue }
            if ($l.Count -eq 1) { $p[$k[0]] = "$(Get-SILiveRightsProp $l[0] 'id')" }
        } catch { $p.unread += $k[0] }
    }
    $p
}

function Get-SIRightsGivePlan {
    <# PURE. Each missing row (-Missing: SI-LiveRights.ps1 MissingRows) -> @{ Role; Identity; PrincipalId; Id; Right; RoleId; Scope;
       Give; Why; StopsSince; StopsJob }: Give = the update gives it at Scope, else Why it does not. #>
    param([AllowEmptyCollection()][object[]]$Missing = @(), [Parameter(Mandatory)][hashtable]$Places, [string[]]$AllowedRoleIds = @())
    foreach ($m in @($Missing | Where-Object { $_ })) {
        $r = $m.Row; $rid = "$(Get-SILiveRightsProp $r 'roleDefinitionId')".Trim().ToLowerInvariant(); $scope = "$(Get-SILiveRightsProp $r 'scope')".Trim()
        $azure = $script:SILiveRights.AzureKinds -contains "$(Get-SILiveRightsProp $r 'kind')"
        $at = if ($Places.ContainsKey($scope)) { "$($Places[$scope])" } else { '' }
        # the engine's account-wide queue role: a new assignment has its condition from the start
        $cond = if ("$($m.Role)" -eq 'engine' -and $scope -eq 'install-storage') { Get-SIEngineQueueGiveCondition -RoleId $rid } else { '' }
        $why = if (-not $azure) { 'an application permission: SecurityInsight support gives it' }
               elseif ($script:SIRightsGive.Roles -notcontains "$($m.Role)") { 'an identity''s own update never gives it this right: SecurityInsight support gives it' }
               elseif ("$(Get-SILiveRightsProp $r 'conditionText')" -or $null -ne (Get-SILiveRightsProp $r 'conditionAssignAdds') -or (-not $cond -and "$(Get-SILiveRightsProp $r 'scopeNote')" -match '(?i)condition') -or $script:SIRightsGive.Places -notcontains $scope) { 'its own step of the update gives it' }
               elseif (-not $rid -or @($AllowedRoleIds) -notcontains $rid) { 'the updater may not give this role: SecurityInsight support gives it' }
               elseif ([bool](Get-SILiveRightsProp $m 'NotSure')) { 'this install has two identities for this work and none of its jobs or apps names the one it signs in as: not given on a guess' }
               elseif (-not $at -and @($Places['unread']) -contains $scope) { 'the resource it belongs on could not be read now: the next update tries again' }
               elseif (-not $at) { 'the one resource it belongs on was not found in the install''s resource group' }
               else { '' }
        $st = Get-SILiveRightsProp $r 'stopsJob'
        [pscustomobject]@{ Role = "$($m.Role)"; Identity = "$($m.Identity)"; PrincipalId = "$($m.PrincipalId)"; Id = "$(Get-SILiveRightsProp $r 'id')"; Right = "$(Get-SILiveRightsProp $r 'value')"; RoleId = $rid
            Scope = $at; Condition = $cond; Give = (-not $why); Why = $why; NotKnown = [bool]((Get-SILiveRightsProp $m 'NotSure') -or (-not $at -and @($Places['unread']) -contains $scope)); StopsSince = "$(Get-SILiveRightsProp $st 'since')".Trim(); StopsJob = "$(Get-SILiveRightsProp $st 'job')".Trim() }
    }
}

function Test-SIRightsHolds {
    <# PURE. Does a missing right keep the old version? Only a row that says a job stops without it, needed first by a release newer
       than the one that runs (-Installed). An installed version that is not known never holds. #>
    param([AllowEmptyString()][string]$Since, [AllowEmptyString()][string]$Installed)
    $v = { param($t) if ("$t".Trim() -match '^v?(\d+)\.(\d+)\.(\d+)') { [version]('{0}.{1}.{2}' -f $Matches[1], $Matches[2], $Matches[3]) } else { $null } }
    $s = & $v $Since; $i = & $v $Installed
    [bool]($s -and $i -and $s -gt $i)
}

function Test-SIRightsGiveIs {
    <# PURE. Is an assignment Azure returned exactly this plan item: its identity, its role, its condition (none = without one), at its place or above it? #>
    param([AllowNull()]$Assignment, [Parameter(Mandatory)]$Item, [switch]$OrWider)   # -OrWider: one that was there before also counts without a condition; an unknown condition may narrow it and never counts
    $pr = Get-SILiveRightsProp $Assignment 'properties'; if (-not $pr) { return $false }
    $at = "$(Get-SILiveRightsProp $pr 'scope')".Trim().TrimEnd('/'); $cond = "$(Get-SILiveRightsProp $pr 'condition')".Trim()
    ("$(Get-SILiveRightsProp $pr 'principalId')" -ieq $Item.PrincipalId) -and ((("$(Get-SILiveRightsProp $pr 'roleDefinitionId')" -split '/')[-1]) -ieq $Item.RoleId) -and
        (($OrWider -and -not $cond) -or ($cond -replace '\s+', '') -ceq ("$(Get-SILiveRightsProp $Item 'Condition')" -replace '\s+', '')) -and (-not $at -or ($Item.Scope.TrimEnd('/') + '/').StartsWith($at + '/', [StringComparison]::OrdinalIgnoreCase))
}

function Invoke-SIRightsGive {
    <# Gives every plan item the update may give and READS IT BACK (Azure shows a new assignment within seconds; up to -Tries reads).
       A right Azure says is there already counts as given. Returns @{ Given; Left (plan items not given, each with Why); Lines }.
       Never throws. #>
    param([AllowEmptyCollection()][object[]]$Plan = @(), [Parameter(Mandatory)][scriptblock]$Get, [Parameter(Mandatory)][scriptblock]$Put,
          [Parameter(Mandatory)][string]$SubscriptionId, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [int]$Tries = 6)
    $given = New-Object System.Collections.Generic.List[object]; $left = New-Object System.Collections.Generic.List[object]; $lines = New-Object System.Collections.Generic.List[string]
    foreach ($p in @($Plan | Where-Object { $_ })) {
        $place = ($p.Scope.TrimEnd('/') -split '/')[-1]
        if (-not $p.Give) { $left.Add($p); $lines.Add(('{0} misses {1} -- {2}' -f $p.Identity, $p.Right, $p.Why)); continue }
        $path = '{0}/providers/Microsoft.Authorization/roleAssignments/{1}?api-version={2}' -f $p.Scope.TrimEnd('/'), (Get-SIRightsGiveName -Scope $p.Scope -PrincipalId $p.PrincipalId -RoleId $p.RoleId), $script:SIRightsGive.AuthApi
        $ok = $false; $why = ''
        try {
            $body = @{ properties = @{ roleDefinitionId = ('/subscriptions/{0}/providers/Microsoft.Authorization/roleDefinitions/{1}' -f $SubscriptionId, $p.RoleId); principalId = $p.PrincipalId; principalType = 'ServicePrincipal' } }
            if ("$(Get-SILiveRightsProp $p 'Condition')".Trim()) { $body.properties.condition = [string]$p.Condition; $body.properties.conditionVersion = '2.0' }
            $null = & $Put $path $body
            for ($i = 0; $i -lt $Tries -and -not $ok; $i++) {
                if ($i) { & $Sleep 5 }
                try { $ok = Test-SIRightsGiveIs -Assignment (& $Get $path) -Item $p } catch { }
            }
            if (-not $ok) { $why = 'given, but it does not read back yet' }
        } catch {
            $why = (("$($_.Exception.Message)") -split "`n")[0]
            # an error can come after Azure made it: read back all the same (a plain refusal is looked at once, anything else a few times)
            $looks = if ($why -match '(?i)AuthorizationFailed|Forbidden|\b403\b|RoleAssignmentExists') { 1 } else { [Math]::Min(3, $Tries) }
            for ($i = 0; $i -lt $looks -and -not $ok; $i++) {
                if ($i) { & $Sleep 5 }
                try { $ok = Test-SIRightsGiveIs -Assignment (& $Get $path) -Item $p } catch { }
            }
            if ($why -match 'RoleAssignmentExists') {   # there under another name: read, never assumed
                $why = 'Azure says it is there already, but it does not read back'
                try { $ok = $ok -or [bool]@(Read-SILiveRightsAll -Get $Get -Path ("{0}/providers/Microsoft.Authorization/roleAssignments?api-version={1}&`$filter=principalId eq '{2}'" -f $p.Scope.TrimEnd('/'), $script:SIRightsGive.AuthApi, $p.PrincipalId) | Where-Object { $_ -and (Test-SIRightsGiveIs -Assignment $_ -Item $p -OrWider) }).Count } catch { }
            }
        }
        if ($ok) { $given.Add($p); $lines.Add(('{0} has {1} on {2} now (read back)' -f $p.Identity, $p.Right, $place)) }
        else { $p.Why = $why; $left.Add($p); $lines.Add(('WARNING: {0} misses {1} on {2}: {3}' -f $p.Identity, $p.Right, $place, $why)) }
    }
    [pscustomobject]@{ Given = $given.ToArray(); Left = $left.ToArray(); Lines = $lines.ToArray() }
}

function Invoke-SIRightsBeforeCode {
    <#
        Rights before code: the live read against -List, what is missing given and read back. -Installed: the version the jobs run.
        -PlanOnly: nothing is given. Returns @{ Checked; Given; Left; Hold ('' or the one plain sentence); Lines }. NEVER throws.
    #>
    param([Parameter(Mandatory)]$List, [Parameter(Mandatory)][scriptblock]$Get, [Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][scriptblock]$Put,
          [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$TenantId = '', [hashtable]$FeatureState = @{},
          [AllowEmptyString()][string]$RegistryName = '', [AllowEmptyString()][string]$Installed = '', [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [switch]$PlanOnly)
    $none = { param($why) [pscustomobject]@{ Checked = $false; Given = @(); Left = @(); Hold = ''; Lines = @(('the rights were not checked ({0}); the update goes on' -f $why)) } }
    try {
        $read = Invoke-SILiveRightsRead -List $List -Arm $Get -Graph $Graph -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -TenantId $TenantId -FeatureState $FeatureState -RegistryName $RegistryName
        if (-not $read.Read) { return (& $none 'the install''s identities could not be read') }
        $missing = @($read.MissingRows)
        if (-not $missing.Count) { return [pscustomobject]@{ Checked = $true; Given = @(); Left = @(); Hold = ''; Lines = @('every right this version needs is there') } }
        $upd = @(Get-SILiveRightsProp $List 'identities' | Where-Object { "$(Get-SILiveRightsProp $_ 'role')" -eq 'updater' })[0]
        $row = @(Get-SILiveRightsProp $upd 'rights' | Where-Object { "$(Get-SILiveRightsProp $_ 'id')" -ceq 'updater.azure.RoleAssignmentWrite' })[0]
        $allowed = @(if ($row) { Get-SILiveRightsAllowedRbacRoleIds -Row $row })
        $rgId = '/subscriptions/{0}/resourceGroups/{1}' -f $SubscriptionId, $ResourceGroup
        $plan = @(Get-SIRightsGivePlan -Missing $missing -Places (Get-SIRightsGivePlaces -Get $Get -RgId $rgId -RegistryName $RegistryName) -AllowedRoleIds $allowed)
        if ($PlanOnly) { return [pscustomobject]@{ Checked = $true; Given = @(); Left = $plan; Hold = ''; Lines = @($plan | ForEach-Object { '{0} misses {1} -- {2}' -f $_.Identity, $_.Right, $(if ($_.Give) { 'the update gives it' } else { $_.Why }) }) } }
        $g = Invoke-SIRightsGive -Plan $plan -Get $Get -Put $Put -SubscriptionId $SubscriptionId -Sleep $Sleep
        $stop = @($g.Left | Where-Object { -not $_.NotKnown -and (Test-SIRightsHolds -Since $_.StopsSince -Installed $Installed) })
        $hold = if ($stop.Count) { 'the update is held: {0} job(s) that work today would stop, because a right is missing ({1}); nothing was built or changed -- the next update tries again' -f @($stop.StopsJob | Select-Object -Unique).Count, (@($stop | ForEach-Object { '{0} for {1}' -f $_.Right, $_.Identity } | Select-Object -First 5) -join ', ') } else { '' }
        [pscustomobject]@{ Checked = $true; Given = $g.Given; Left = $g.Left; Hold = $hold; Lines = $g.Lines }
    } catch { & $none ((("$($_.Exception.Message)") -split "`n")[0]) }
}
