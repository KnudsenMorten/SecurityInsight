#Requires -Version 5.1
<#
    THE RIGHTS LIST, CHECKED LIVE ON EVERY UPDATER RUN (framework RIGHTS-1.8 v1; RIGHTS-1 point 6).

    The updater reads each SecurityInsight identity's LIVE Azure and Microsoft Graph rights and compares them with the approved
    list setup\_shared\si-identity-rights.json. READ ONLY: nothing is granted or removed here -- the grants stay with the
    updater's converge steps, which run before this one; a right still missing is named with who grants it (the Invardia
    Support app). The result is the cfg.InstallState row 'LiveRights':
        { checkedUtc, roles: { <role>: { state ok | missing | unknown, identity, missing[], extra[], notChecked, why? } } }
    which the identified heartbeat turns into the setup steps live-rights-<role> (and live-rights, 'unknown' until the
    first read) -- engine\_shared\SI-SetupSteps.ps1.

    WHAT IS JUDGED, per row of the list (kinds azure-rbac / keyvault / storage / acr = Azure roles; graph-app-role /
    defender-app-role = application permissions; entra-directory-role = directory roles; the other kinds -- SQL, Exchange,
    groups, ownership, federated credentials -- are checked by their own steps and left out here):
      required     validated / pending-review / used-but-not-granted rows, and a feature row whose key is on
                   (when = feature) or off (when = feature-absent): not held = MISSING
      optional     granted-but-unused / approved-not-granted / support-step rows: never missing, never extra
      not needed   a feature row whose feature is off: held = "also holds (not needed now, kept)" -- never removed
      not judged   a feature row whose feature state could not be read: neither missing nor extra
      never        refused rows and the role's retired rows: held = "also holds" (a retired right kept because no unused
                   proof is recorded says so -- framework SEC-CHANGE-1 point 3, setup\_shared\SI-RightRemoval.ps1)
    A right held that no row of the role names at all = "also holds (reported only)". Nothing is ever removed for it.

    WHERE THE UPDATER CAN SEE (it holds Contributor on the install's resource group and Graph Application.Read.All /
    Directory.Read.All): the Azure role assignments of an identity AT, ABOVE and BELOW the install's resource group, every
    application permission, every directory role. An Azure row whose scope lies elsewhere (another resource group or
    subscription: the workspace, the collection scopes, the customer's own key or OpenAI resource) is NOT judged when it is
    not seen -- it is counted in notChecked, never MISSING.

    PURE apart from Invoke-SILiveRightsRead (the reads, through -Arm / -Graph seams). PS 5.1 + pwsh 7, no module.
#>

$script:SILiveRights = @{
    AzureKinds    = @('azure-rbac', 'keyvault', 'storage', 'acr')
    AppRoleKinds  = @('graph-app-role', 'defender-app-role')
    DirKinds      = @('entra-directory-role')
    # scope words of a row the updater always sees from the install's resource group (at, above or below it)
    VisibleScopes = @('install-rg', 'install-registry', 'install-vault', 'install-storage', 'support-query-queue', 'subscription', 'tenant-root')
    RoleApi       = '2022-04-01'
    IdentityApi   = '2023-01-31'
}

function Get-SILiveRightsProp {
    <# PURE. A property of an object or a dictionary ($null when absent). #>
    param($Object, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] } else { return $null } }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { $p.Value } else { $null }
}

function Get-SILiveRightsScopeWord {
    <# PURE. The first word of a row's scope ('install-rg (storage account, ...)' -> 'install-rg'). #>
    param([AllowEmptyString()][string]$Scope)
    $w = ("$Scope".Trim() -split '[\s;(,]', 2)[0]
    "$w".Trim().ToLowerInvariant()
}

function Get-SILiveRightsFeatureState {
    <#
        PURE. Each featureKey of the list -> $true (on) / $false (off) / $null (could not be read), from what the updater read:
          -Settings     cfg.Setting values by name ($null = the settings were not read)
          -WebEnv       the web container's env by name ($null = the web app was not read)
          -WebAuthOn    authConfigs/current platform.enabled ($null = not read)
          -WorkerJobs   the caj-si-*-worker jobs, each @{ AuthMethod } ($null = the jobs were not read)
          -SqlPublicNetworkAccess   the install SQL server's publicNetworkAccess ('' = no server, $null = not read)
          -StorageKeySource         the install storage account's encryption.keySource ($null = not read)
        The sources are the ones the list's featureKeys block names.
    #>
    param($Settings, $WebEnv, $WebAuthOn, $WorkerJobs, $SqlPublicNetworkAccess, $StorageKeySource)
    $truthy = { param($v) "$v".Trim().Trim('"').Trim() -match '^(?i:true|1|yes|on)$' }
    $set = { param($n) if ($null -eq $Settings) { return $null }; $v = Get-SILiveRightsProp $Settings $n; if ($null -eq $v) { '' } else { "$v".Trim().Trim('"').Trim() } }
    $wenv = { param($n) if ($null -eq $WebEnv) { return $null }; $v = Get-SILiveRightsProp $WebEnv $n; if ($null -eq $v) { '' } else { "$v".Trim() } }
    $s = @{}
    $ai = $null
    if ($null -ne $Settings) { $ai = [bool]((& $truthy (& $set 'SI_EnableAI')) -and (& $set 'OpenAI_endpoint') -and (& $set 'OpenAI_deployment')) }
    $s['ai'] = $ai
    $s['ai-web-chat'] = if ($ai -eq $false) { $false } elseif ($null -eq $ai -or $null -eq $WebEnv) { $null } else { [bool](& $wenv 'Chat__Endpoint') }
    $s['web-graph-lookup'] = if ($null -eq $WebEnv) { $null } else { [bool](& $truthy (& $wenv 'Access__GraphLookup')) }
    $s['magic-link-signin'] = if ($null -eq $Settings) { $null } else { [bool](& $truthy (& $set 'SIWeb_MagicLinksEnabled')) }
    $s['builtin-signin'] = if ($null -eq $WebEnv) { $null } elseif ((& $wenv 'SI_Web_BuiltInAuth') -ne '1') { $false } elseif ($null -eq $WebAuthOn) { $null } else { [bool]$WebAuthOn }
    $s['queue-scaling-certificate'] = if ($null -eq $WorkerJobs) { $null } else { [bool](@($WorkerJobs | Where-Object { $_ -and "$(Get-SILiveRightsProp $_ 'AuthMethod')".Trim() -ne 'ManagedIdentity' }).Count) }
    $s['shared-mailbox-mail'] = if ($null -eq $Settings) { $null } else { (& $set 'SI_Mail_Mode') -ieq 'sharedMailbox' }
    $s['vuln-close-loop'] = if ($null -eq $Settings) { $null } else { $db = & $set 'SI_VulnSync_SqlDatabase'; [bool]($db -and $db -ine 'sqldb-si-pro') }
    $s['asset-tagging-apply'] = if ($null -eq $Settings) { $null } else { [bool](& $truthy (& $set 'SI_Pro_AssetTagging_Apply')) }
    $s['private-network-support'] = if ($null -eq $SqlPublicNetworkAccess) { $null } else { "$SqlPublicNetworkAccess".Trim() -ieq 'Disabled' }
    $s['customer-managed-keys'] = if ($null -eq $StorageKeySource) { $null } else { "$StorageKeySource".Trim() -ieq 'Microsoft.Keyvault' }
    $s
}

function Get-SILiveRightsRowJudgement {
    <# PURE. How one row of the list is judged (see the file's help): required | optional | not-needed | not-judged | never. #>
    param([Parameter(Mandatory)]$Row, [hashtable]$FeatureState = @{}, [switch]$Retired)
    $status = "$(Get-SILiveRightsProp $Row 'status')".Trim()
    if ($Retired -or $status -in 'refused', 'retired') { return 'never' }
    if ($status -in 'granted-but-unused', 'approved-not-granted', 'support-step') { return 'optional' }
    $when = "$(Get-SILiveRightsProp $Row 'when')".Trim()
    if ($when -in 'feature', 'feature-absent') {
        $keys = @(Get-SILiveRightsProp $Row 'featureKey' | Where-Object { $_ } | ForEach-Object { "$_" })
        $states = @($keys | ForEach-Object { if ($FeatureState.ContainsKey($_)) { $FeatureState[$_] } else { $null } })
        if ($when -eq 'feature') {
            if (@($states | Where-Object { $_ -eq $true }).Count) { return 'required' }
            if (-not $keys.Count -or @($states | Where-Object { $null -eq $_ }).Count) { return 'not-judged' }
            return 'not-needed'
        }
        # feature-absent: needed only while the (one) feature is off
        if (@($states | Where-Object { $_ -eq $true }).Count) { return 'not-needed' }
        if (-not $keys.Count -or @($states | Where-Object { $null -eq $_ }).Count) { return 'not-judged' }
        return 'required'
    }
    'required'
}

function Test-SILiveRightsAzureScopeSeen {
    <# PURE. Whether a held assignment's -HeldScope satisfies a row whose scope word is -Word for the install's resource group
       (-RgId): install-rg = at or above the resource group; subscription = at or above the subscription; tenant-root = the
       tenant root group (or '/'); any other word = anywhere (checked by role, as the list's resource-scoped rows are). #>
    param([AllowEmptyString()][string]$HeldScope, [string]$Word, [Parameter(Mandatory)][string]$RgId, [string]$TenantId = '')
    $h = "$HeldScope".Trim().TrimEnd('/').ToLowerInvariant(); $rg = $RgId.Trim().TrimEnd('/').ToLowerInvariant()
    $sub = ($rg -split '/resourcegroups/', 2)[0]
    $isMg = ($h -eq '') -or $h.StartsWith('/providers/microsoft.management/managementgroups/')
    switch ($Word) {
        'install-rg'   { return ($h -eq $rg -or $h -eq $sub -or $isMg) }
        'subscription' { return ($h -eq $sub -or $isMg) }
        'tenant-root'  { return ($h -eq '' -or ($TenantId -and $h -eq ('/providers/microsoft.management/managementgroups/' + $TenantId.Trim().ToLowerInvariant()))) }
        default        { return $true }
    }
}

function Test-SILiveRightsRowMatch {
    <# PURE. Whether a held right (@{ Kind = azure | app-role | directory; Name; RoleId; Resource; Scope }) is this row. #>
    param([Parameter(Mandatory)]$Row, [Parameter(Mandatory)]$Held, [Parameter(Mandatory)][string]$RgId, [string]$TenantId = '')
    $kind = "$(Get-SILiveRightsProp $Row 'kind')"; $value = "$(Get-SILiveRightsProp $Row 'value')".Trim()
    switch ($Held.Kind) {
        'azure' {
            if ($script:SILiveRights.AzureKinds -notcontains $kind) { return $false }
            $rid = "$(Get-SILiveRightsProp $Row 'roleDefinitionId')".Trim().ToLowerInvariant()
            # by the role's id where the row names one, else (or as well) by its name
            $hit = ($rid -and $Held.RoleId -and $rid -eq "$($Held.RoleId)".ToLowerInvariant()) -or ($value -and $value -ieq "$($Held.Name)")
            return ($hit -and (Test-SILiveRightsAzureScopeSeen -HeldScope $Held.Scope -Word (Get-SILiveRightsScopeWord (Get-SILiveRightsProp $Row 'scope')) -RgId $RgId -TenantId $TenantId))
        }
        'app-role' {
            if ($script:SILiveRights.AppRoleKinds -notcontains $kind) { return $false }
            $res = "$(Get-SILiveRightsProp $Row 'resource')".Trim(); if (-not $res) { $res = 'Microsoft Graph' }
            return ($res -ieq "$($Held.Resource)" -and $value -ceq "$($Held.Name)")
        }
        'directory' { return ($script:SILiveRights.DirKinds -contains $kind -and $value -ieq "$($Held.Name)") }
    }
    $false
}

function Get-SILiveRightsHeldText {
    <# PURE. A held right in plain words. #>
    param([Parameter(Mandatory)]$Held)
    switch ($Held.Kind) {
        'azure'    { $at = "$($Held.Scope)".Trim(); '{0} at {1}' -f $Held.Name, $(if ($at) { ($at.TrimEnd('/') -split '/')[-1] } else { 'the tenant root' }) }
        'app-role' { '{0} ({1})' -f $Held.Name, $Held.Resource }
        default    { '{0} (directory role)' -f $Held.Name }
    }
}

function Compare-SILiveRightsRole {
    <#
        PURE. One identity's held rights (-Held: @{ Kind; Name; RoleId; Resource; Scope }) against its role's entry in the list
        (-Identity: the list's identity object, rights + retired + refused). -Read: which reads came (@{ Azure; AppRoles;
        Directory } booleans). -FeatureState: Get-SILiveRightsFeatureState. -RemovalProof { param($Row) } -> $true when an
        unused proof is recorded for a retired row (default: none recorded). Returns
        @{ State ok | missing | unknown; Missing[]; Extra[]; NotChecked; Why }.
    #>
    param([Parameter(Mandatory)]$Identity, [AllowEmptyCollection()][object[]]$Held = @(), [hashtable]$Read = @{ Azure = $true; AppRoles = $true; Directory = $true },
          [hashtable]$FeatureState = @{}, [Parameter(Mandatory)][string]$RgId, [string]$TenantId = '', [scriptblock]$RemovalProof)
    $judgeable = @($script:SILiveRights.AzureKinds + $script:SILiveRights.AppRoleKinds + $script:SILiveRights.DirKinds)
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($r in @(Get-SILiveRightsProp $Identity 'rights')) { if ($r -and $judgeable -contains "$(Get-SILiveRightsProp $r 'kind')") { $rows.Add([pscustomobject]@{ Row = $r; Retired = $false }) } }
    foreach ($r in @(Get-SILiveRightsProp $Identity 'retired') + @(Get-SILiveRightsProp $Identity 'refused')) { if ($r -and $judgeable -contains "$(Get-SILiveRightsProp $r 'kind')") { $rows.Add([pscustomobject]@{ Row = $r; Retired = $true }) } }
    $readOf = { param($kind) if ($script:SILiveRights.AzureKinds -contains $kind) { [bool]$Read['Azure'] } elseif ($script:SILiveRights.AppRoleKinds -contains $kind) { [bool]$Read['AppRoles'] } else { [bool]$Read['Directory'] } }
    $missing = New-Object System.Collections.Generic.List[string]; $extra = New-Object System.Collections.Generic.List[string]
    $notChecked = 0; $unread = $false
    $used = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($x in $rows) {
        $kind = "$(Get-SILiveRightsProp $x.Row 'kind')"
        $j = Get-SILiveRightsRowJudgement -Row $x.Row -FeatureState $FeatureState -Retired:$x.Retired
        $hits = @(for ($i = 0; $i -lt @($Held).Count; $i++) { if (Test-SILiveRightsRowMatch -Row $x.Row -Held $Held[$i] -RgId $RgId -TenantId $TenantId) { $i } })
        foreach ($i in $hits) { $null = $used.Add($i) }
        $name = "$(Get-SILiveRightsProp $x.Row 'value')"
        if ($hits.Count) {
            switch ($j) {
                'not-needed' { $extra.Add(('{0} (not needed now, kept)' -f $name)) }
                'never' {
                    $proof = if ($RemovalProof) { [bool](& $RemovalProof $x.Row) } else { $false }
                    $why = if ("$(Get-SILiveRightsProp $x.Row 'status')" -eq 'refused') { 'refused' } elseif ($proof) { 'retired' } else { 'retired, kept: no unused proof recorded' }
                    $extra.Add(('{0} ({1})' -f $name, $why))
                }
            }
            continue
        }
        if ($j -ne 'required') { continue }
        if (-not (& $readOf $kind)) { $unread = $true; continue }
        $word = Get-SILiveRightsScopeWord (Get-SILiveRightsProp $x.Row 'scope')
        if ($script:SILiveRights.AzureKinds -contains $kind -and $script:SILiveRights.VisibleScopes -notcontains $word) { $notChecked++; continue }
        $missing.Add($(if ($script:SILiveRights.AzureKinds -contains $kind) { '{0} at {1}' -f $name, $word } else { $name }))
    }
    for ($i = 0; $i -lt @($Held).Count; $i++) { if (-not $used.Contains($i)) { $extra.Add((Get-SILiveRightsHeldText $Held[$i])) } }
    $state = if ($missing.Count) { 'missing' } elseif ($unread) { 'unknown' } else { 'ok' }
    $why = if ($unread) { 'not every kind of right could be read' } else { '' }
    [pscustomobject]@{ State = $state; Missing = @($missing | Select-Object -Unique); Extra = @($extra | Select-Object -Unique); NotChecked = $notChecked; Why = $why }
}

function Find-SILiveRightsIdentity {
    <# PURE. The identity of a role among the resource group's user-assigned identities (-Identities: @{ name; principalId }):
       its standard name first, then a literal old name (a pattern -- '<', '^' -- is never matched). $null when none. #>
    param([Parameter(Mandatory)]$Role, [AllowEmptyCollection()][object[]]$Identities = @())
    $names = @("$(Get-SILiveRightsProp $Role 'standardName')") + @(Get-SILiveRightsProp $Role 'oldNames' | ForEach-Object { "$_" } | Where-Object { $_ -and $_ -notmatch '[<^(]' })
    foreach ($n in @($names | Where-Object { $_ })) {
        $hit = @($Identities | Where-Object { $_ -and "$(Get-SILiveRightsProp $_ 'name')" -ieq $n -and "$(Get-SILiveRightsProp $_ 'principalId')" }) | Select-Object -First 1
        if ($hit) { return $hit }
    }
    $null
}

function Invoke-SILiveRightsRead {
    <#
        The reads (seams: -Arm { param([string]$Path) } -> the parsed answer of a GET, list items under .value; -Graph
        { param([string]$Uri) } -> the parsed answer of a GET; both THROW on an error) and the comparison for every role of
        -List whose identity is in the install's resource group. -FeatureState: Get-SILiveRightsFeatureState. NEVER THROWS.
        Returns @{ CheckedUtc; Roles (ordered: role -> @{ state; identity; missing; extra; notChecked; why? }); Lines }.
    #>
    param([Parameter(Mandatory)]$List, [Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][scriptblock]$Graph,
          [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$TenantId = '',
          [hashtable]$FeatureState = @{}, [scriptblock]$RemovalProof, [datetime]$NowUtc = [datetime]::UtcNow)
    $lines = New-Object System.Collections.Generic.List[string]
    $roles = [ordered]@{}
    $rgId = '/subscriptions/{0}/resourceGroups/{1}' -f $SubscriptionId, $ResourceGroup
    $c = $script:SILiveRights
    $all = { param($first) $out = New-Object System.Collections.Generic.List[object]; $next = $first
        for ($i = 0; $next -and $i -lt 50; $i++) { $p = & $Graph $next; foreach ($v in @(Get-SILiveRightsProp $p 'value')) { if ($v) { $out.Add($v) } }; $next = "$(Get-SILiveRightsProp $p '@odata.nextLink')" }
        $out.ToArray() }   # enumerated: the callers wrap the call in @( )
    $ids = $null
    try { $ids = @(Get-SILiveRightsProp (& $Arm ('{0}/providers/Microsoft.ManagedIdentity/userAssignedIdentities?api-version={1}' -f $rgId, $c.IdentityApi)) 'value' | Where-Object { $_ } | ForEach-Object {
            [pscustomobject]@{ name = "$(Get-SILiveRightsProp $_ 'name')"; principalId = "$(Get-SILiveRightsProp (Get-SILiveRightsProp $_ 'properties') 'principalId')" } }) }
    catch { $lines.Add(('live rights: the identities of {0} could not be read ({1}) -- not checked; the next update tries again' -f $ResourceGroup, (("$($_.Exception.Message)") -split "`n")[0])); return [pscustomobject]@{ CheckedUtc = $NowUtc; Roles = $roles; Lines = $lines.ToArray(); Read = $false } }
    # the role names of every role definition an identity holds (one read per definition, cached)
    $defs = @{}
    $defName = { param($defId) $k = "$defId".ToLowerInvariant(); if (-not $defs.ContainsKey($k)) { $n = ''; try { $n = "$(Get-SILiveRightsProp (Get-SILiveRightsProp (& $Arm ('{0}?api-version={1}' -f $defId, $c.RoleApi)) 'properties') 'roleName')" } catch { $n = '' }; $defs[$k] = $n }; $defs[$k] }
    # the resource APIs' app roles, by service principal id (one read each, cached)
    $apis = @{}
    # the list names an API by its own name (resourceApps: name -> application id); another API keeps its display name
    $resourceNames = @{}
    $ra = Get-SILiveRightsProp $List 'resourceApps'
    if ($ra) { foreach ($p in @($ra.PSObject.Properties)) { if ("$($p.Value)" -match '^[0-9a-fA-F-]{36}$') { $resourceNames["$($p.Value)".ToLowerInvariant()] = $p.Name } } }
    $apiOf = { param($spId) if (-not $apis.ContainsKey($spId)) { $e = $null
            try { $sp = & $Graph ('https://graph.microsoft.com/v1.0/servicePrincipals/{0}?$select=id,appId,displayName,appRoles' -f $spId); $m = @{}
                foreach ($ar in @(Get-SILiveRightsProp $sp 'appRoles')) { if ($ar) { $m["$(Get-SILiveRightsProp $ar 'id')".ToLowerInvariant()] = "$(Get-SILiveRightsProp $ar 'value')" } }
                $appId = "$(Get-SILiveRightsProp $sp 'appId')".ToLowerInvariant()
                $e = @{ Name = $(if ($resourceNames.ContainsKey($appId)) { $resourceNames[$appId] } else { "$(Get-SILiveRightsProp $sp 'displayName')" }); Roles = $m } } catch { $e = $null }
            $apis[$spId] = $e }; $apis[$spId] }
    foreach ($role in @(Get-SILiveRightsProp $List 'identities')) {
        $rn = "$(Get-SILiveRightsProp $role 'role')"
        if (-not $rn -or (Get-SILiveRightsProp $role 'vendorBuild')) { continue }   # SecurityInsight's own build-side identities are not at an install
        $id = Find-SILiveRightsIdentity -Role $role -Identities $ids
        if (-not $id) { continue }   # not at this install: no step for it
        $pid0 = "$($id.principalId)"
        $held = New-Object System.Collections.Generic.List[object]; $read = @{ Azure = $true; AppRoles = $true; Directory = $true }; $readWhy = New-Object System.Collections.Generic.List[string]
        try {
            $as = @(Get-SILiveRightsProp (& $Arm ("{0}/providers/Microsoft.Authorization/roleAssignments?api-version={1}&`$filter=assignedTo('{2}')" -f $rgId, $c.RoleApi, $pid0)) 'value')
            foreach ($a in @($as | Where-Object { $_ })) {
                $pr = Get-SILiveRightsProp $a 'properties'
                if ("$(Get-SILiveRightsProp $pr 'principalId')" -and "$(Get-SILiveRightsProp $pr 'principalId')" -ne $pid0) { continue }   # a group's assignment is not this identity's own
                $defId = "$(Get-SILiveRightsProp $pr 'roleDefinitionId')"
                $held.Add([pscustomobject]@{ Kind = 'azure'; Name = (& $defName $defId); RoleId = (($defId.TrimEnd('/') -split '/')[-1]); Resource = ''; Scope = "$(Get-SILiveRightsProp $pr 'scope')" })
            }
        } catch { $read.Azure = $false; $readWhy.Add('Azure roles: ' + ((("$($_.Exception.Message)") -split "`n")[0])) }
        try {
            foreach ($a in @(& $all ('https://graph.microsoft.com/v1.0/servicePrincipals/{0}/appRoleAssignments' -f $pid0))) {
                $api = & $apiOf "$(Get-SILiveRightsProp $a 'resourceId')"
                if (-not $api) { throw 'a resource API could not be read' }
                $rid = "$(Get-SILiveRightsProp $a 'appRoleId')".ToLowerInvariant()
                $val = if ($api.Roles.ContainsKey($rid)) { $api.Roles[$rid] } else { $rid }
                $held.Add([pscustomobject]@{ Kind = 'app-role'; Name = $val; RoleId = $rid; Resource = $api.Name; Scope = 'tenant' })
            }
        } catch { $read.AppRoles = $false; $readWhy.Add('application permissions: ' + ((("$($_.Exception.Message)") -split "`n")[0])) }
        try {
            foreach ($a in @(& $all ("https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments?`$filter=principalId eq '{0}'&`$expand=roleDefinition" -f $pid0))) {
                $held.Add([pscustomobject]@{ Kind = 'directory'; Name = "$(Get-SILiveRightsProp (Get-SILiveRightsProp $a 'roleDefinition') 'displayName')"; RoleId = "$(Get-SILiveRightsProp $a 'roleDefinitionId')"; Resource = ''; Scope = 'tenant' })
            }
        } catch { $read.Directory = $false; $readWhy.Add('directory roles: ' + ((("$($_.Exception.Message)") -split "`n")[0])) }
        $cmp = Compare-SILiveRightsRole -Identity $role -Held $held.ToArray() -Read $read -FeatureState $FeatureState -RgId $rgId -TenantId $TenantId -RemovalProof $RemovalProof
        $entry = [ordered]@{ state = $cmp.State; identity = $id.name; missing = @($cmp.Missing); extra = @($cmp.Extra); notChecked = [int]$cmp.NotChecked }
        if ($cmp.Why) { $entry.why = $cmp.Why + $(if ($readWhy.Count) { ' (' + ($readWhy -join '; ') + ')' } else { '' }) }
        $roles[$rn] = $entry
        $lines.Add((Format-SILiveRightsLine -Role $rn -Entry $entry))
    }
    [pscustomobject]@{ CheckedUtc = $NowUtc; Roles = $roles; Lines = $lines.ToArray(); Read = $true }
}

function Format-SILiveRightsLine {
    <# PURE. One plain line per role for the updater's log. #>
    param([Parameter(Mandatory)][string]$Role, [Parameter(Mandatory)]$Entry)
    $t = 'live rights {0} ({1}): {2}' -f $Role, $Entry.identity, $Entry.state
    if (@($Entry.missing).Count) { $t += ' -- missing (Invardia support grants it): ' + (@($Entry.missing) -join ', ') }
    if (@($Entry.extra).Count) { $t += ' -- also holds (reported only): ' + (@($Entry.extra) -join ', ') }
    if ([int]$Entry.notChecked) { $t += (' -- {0} right(s) outside the install''s resource group not checked here' -f [int]$Entry.notChecked) }
    $t
}

function ConvertTo-SILiveRightsStateJson {
    <# PURE. The cfg.InstallState 'LiveRights' value. #>
    param([Parameter(Mandatory)]$Result)
    $o = [ordered]@{ checkedUtc = ([datetime]$Result.CheckedUtc).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); roles = $Result.Roles }
    if ($Result.PSObject.Properties['Read'] -and -not $Result.Read) { $o.why = 'the install''s identities could not be read' }
    ConvertTo-Json -InputObject $o -Depth 8 -Compress
}
