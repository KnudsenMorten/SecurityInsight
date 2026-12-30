#Requires -Version 5.1
<#
    THE RIGHTS LIST, CHECKED LIVE ON EVERY UPDATER RUN (framework RIGHTS-1.8 v1; RIGHTS-1 point 6).

    The updater reads each SecurityInsight identity's LIVE Azure and Microsoft Graph rights and compares them with the approved
    list setup\_shared\si-identity-rights.json. READ ONLY: nothing is granted or removed here -- the grants stay with the
    updater's converge steps, which run before this one; a right still missing is named with who grants it (the Invardia
    Support app). The result is the cfg.InstallState row 'LiveRights':
        { checkedUtc, roles: { <role>: { state ok | missing | unknown, identity, missing[], extra[], notChecked, why?,
                                         wider?[ { identity, role, roleId, heldScope, approvedScope, text } ],
                                         wrong?[ same + approvedCondition ], wideRead? } } }
    WRONG (review 3.1.113 S-5): the updater's Role Based Access Control Administrator at the resource group WITHOUT SecurityInsight's
    condition (assign only the roles of the list, delete nothing) -- Test-SILiveRightsRbacCondition.
    WIDER THAN DECLARED (framework UPDATER-LEAST-PRIV-1 point 4, RIGHTS-NO-GAPS-1): an install-rg row is held only AT the install's
    resource group; the same role held at its subscription, a management group or the tenant root is a finding of its own (wider[],
    also listed in extra[]) -- Invardia's Support app removes it. No assignment AT the resource group = that row is missing too.
    which the identified heartbeat turns into the setup steps live-rights-<role> (and live-rights, 'unknown' until the
    first read) -- engine\_shared\SI-SetupSteps.ps1.

    WHAT IS JUDGED, per row of the list (kinds azure-rbac / keyvault / storage / acr = Azure roles; graph-app-role /
    defender-app-role = application permissions; entra-directory-role = directory roles; the other kinds -- SQL, Exchange,
    groups, ownership, federated credentials -- are checked by their own steps and left out here):
      required     validated / pending-review / used-but-not-granted rows, and a feature row whose key is on
                   (when = feature) or off (when = feature-absent): not held = MISSING
      optional     granted-but-unused / approved-not-granted / support-step rows: never missing, never extra -- but a row
                   named in RequiredIds is required whatever its status (3.1.123: the support read identity's AcrPull --
                   without it its job cannot be written)
      not needed   a feature row whose feature is off: held = "also holds (not needed now, kept)" -- never removed
      not judged   a feature row whose feature state could not be read: neither missing nor extra
      never        refused rows and the role's retired rows: held = "also holds" (a retired right stays: no right is
                   taken away, setup\_shared\SI-RightRemoval.ps1)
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
    RequiredIds   = @('support-read.acr.AcrPull')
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

function Read-SILiveRightsAll {
    <# EVERY item of an Azure list, all pages (-Get { param($Path) } -> the parsed answer; nextLink is a whole address). A page that
       does not come, or a list without an end, THROWS: half a list is never taken for the whole one. #>
    param([Parameter(Mandatory)][scriptblock]$Get, [Parameter(Mandatory)][string]$Path)
    $out = New-Object System.Collections.Generic.List[object]; $next = $Path
    for ($page = 0; $next; $page++) {
        if ($page -ge 200) { throw 'the list has more than 200 pages' }
        $a = & $Get $next
        if ($page -and $null -eq $a) { throw 'a page of the list did not come' }
        foreach ($v in @(Get-SILiveRightsProp $a 'value')) { if ($v) { $out.Add($v) } }
        $next = "$(Get-SILiveRightsProp $a 'nextLink')".Trim() -replace '(?i)^https://([a-z0-9-]+\.)*management\.azure\.com(:\d+)?(?=/)', ''
        if ($next -and -not $next.StartsWith('/')) { throw 'the next page of the list is at another address' }
    }
    $out.ToArray()   # enumerated: the callers wrap the call in @( )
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
          -SqlMayChange             the updater may change the size of the install's own database, by any role ($null = not read)
        The sources are the ones the list's featureKeys block names.
    #>
    param($Settings, $WebEnv, $WebAuthOn, $WorkerJobs, $SqlPublicNetworkAccess, $StorageKeySource, $SqlMayChange)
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
    # #1833: a worker job whose sign-in is not known says nothing ($null), never "certificate"
    $s['queue-scaling-certificate'] = if ($null -eq $WorkerJobs) { $null } else {
        $am = @($WorkerJobs | Where-Object { $_ } | ForEach-Object { "$(Get-SILiveRightsProp $_ 'AuthMethod')".Trim() })
        if (@($am | Where-Object { $_ -ieq 'Certificate' }).Count) { $true } elseif (@($am | Where-Object { -not $_ }).Count) { $null } else { $false } }
    $s['shared-mailbox-mail'] = if ($null -eq $Settings) { $null } else { (& $set 'SI_Mail_Mode') -ieq 'sharedMailbox' }
    $s['vuln-close-loop'] = if ($null -eq $Settings) { $null } else { $db = & $set 'SI_VulnSync_SqlDatabase'; [bool]($db -and $db -ine 'sqldb-si-pro') }
    $s['asset-tagging-apply'] = if ($null -eq $Settings) { $null } else { [bool](& $truthy (& $set 'SI_Pro_AssetTagging_Apply')) }
    $s['private-network-support'] = if ($null -eq $SqlPublicNetworkAccess) { $null } else { "$SqlPublicNetworkAccess".Trim() -ieq 'Disabled' }
    # (a right of its own is needed only while no role it has covers it)
    $s['updater-sql-size'] = if ($null -eq $SqlMayChange) { $null } else { -not [bool]$SqlMayChange }
    $s['customer-managed-keys'] = if ($null -eq $StorageKeySource) { $null } else { "$StorageKeySource".Trim() -ieq 'Microsoft.Keyvault' }
    $s
}

function Get-SILiveRightsRowJudgement {
    <# PURE. How one row of the list is judged (see the file's help): required | optional | not-needed | not-judged | never. #>
    param([Parameter(Mandatory)]$Row, [hashtable]$FeatureState = @{}, [switch]$Retired)
    $status = "$(Get-SILiveRightsProp $Row 'status')".Trim()
    if ($Retired -or $status -in 'refused', 'retired') { return 'never' }
    if ($script:SILiveRights.RequiredIds -ccontains "$(Get-SILiveRightsProp $Row 'id')") { return 'required' }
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
       (-RgId): install-rg = EXACTLY the resource group (framework UPDATER-LEAST-PRIV-1 point 4: a wider one is a finding,
       Get-SILiveRightsWiderScope), or at or above it with -AtOrAbove (a retired / refused row: held anywhere there is held);
       subscription = at or above the subscription; tenant-root = the tenant root group (or '/'); any other word = anywhere
       (checked by role, as the list's resource-scoped rows are). #>
    param([AllowEmptyString()][string]$HeldScope, [string]$Word, [Parameter(Mandatory)][string]$RgId, [string]$TenantId = '', [switch]$AtOrAbove)
    $h = "$HeldScope".Trim().TrimEnd('/').ToLowerInvariant(); $rg = $RgId.Trim().TrimEnd('/').ToLowerInvariant()
    $sub = ($rg -split '/resourcegroups/', 2)[0]
    $isMg = ($h -eq '') -or $h.StartsWith('/providers/microsoft.management/managementgroups/')
    switch ($Word) {
        'install-rg'   { if ($AtOrAbove) { return ($h -eq $rg -or $h -eq $sub -or $isMg) }; return ($h -eq $rg) }
        'subscription' { return ($h -eq $sub -or $isMg) }
        'tenant-root'  { return ($h -eq '' -or ($TenantId -and $h -eq ('/providers/microsoft.management/managementgroups/' + $TenantId.Trim().ToLowerInvariant()))) }
        default        { return $true }
    }
}

function Get-SILiveRightsWiderScope {
    <# PURE. framework UPDATER-LEAST-PRIV-1 point 4: is -HeldScope WIDER than the install's resource group (-RgId) -- its
       subscription, a management group or the tenant root ('' or '/')? #>
    param([AllowEmptyString()][string]$HeldScope, [Parameter(Mandatory)][string]$RgId)
    $h = "$HeldScope".Trim().TrimEnd('/').ToLowerInvariant(); $rg = $RgId.Trim().TrimEnd('/').ToLowerInvariant()
    $sub = ($rg -split '/resourcegroups/', 2)[0]
    ($h -eq '') -or ($h -eq $sub) -or $h.StartsWith('/providers/microsoft.management/managementgroups/')
}

function Get-SILiveRightsOutside {
    <# PURE. Where -HeldScope lies against the install's resource group (-RgId): 'wider' (its subscription, a management group,
       the tenant root -- or ANOTHER subscription), 'lateral' (another resource group, or a resource in one), '' (at or inside the
       resource group, or the install's own registry -RegistryName wherever it lives: setup\Install-SIUpdaterJob.ps1 grants the
       updater Contributor on it). #>
    param([AllowEmptyString()][string]$HeldScope, [Parameter(Mandatory)][string]$RgId, [AllowEmptyString()][string]$RegistryName = '')
    $h = "$HeldScope".Trim().TrimEnd('/').ToLowerInvariant(); $rg = $RgId.Trim().TrimEnd('/').ToLowerInvariant()
    if ($h -eq $rg -or $h.StartsWith($rg + '/')) { return '' }
    $acr = "$RegistryName".Trim().ToLowerInvariant()
    if ($acr -and $h -match ('^/subscriptions/[^/]+/resourcegroups/[^/]+/providers/microsoft\.containerregistry/registries/' + [regex]::Escape($acr) + '(/|$)')) { return '' }
    if (Get-SILiveRightsWiderScope -HeldScope $h -RgId $rg) { return 'wider' }
    if ($h -match '^/subscriptions/[^/]+/resourcegroups/[^/]+') { return 'lateral' }
    'wider'   # another subscription, or a scope not known: never inside
}

function Get-SILiveRightsAllowedRbacRoleIds {
    <# PURE. The role definition ids SecurityInsight's condition on the updater's Role Based Access Control Administrator may name:
       the GUIDs the row (-Row: updater.azure.RoleAssignmentWrite) lists in its note / scopeNote, plus conditionAssignAdds. #>
    param($Row)
    # in a STABLE order (first named in the note / scopeNote, then conditionAssignAdds): the condition text is built from it
    $ids = New-Object System.Collections.Generic.List[string]
    $rd = "$(Get-SILiveRightsProp $Row 'roleDefinitionId')".Trim().ToLowerInvariant()
    $txt = "$(Get-SILiveRightsProp $Row 'note') $(Get-SILiveRightsProp $Row 'scopeNote')"
    $add = { param($g) $g = "$g".Trim().ToLowerInvariant(); if ($g -and $g -ne $rd -and -not $ids.Contains($g)) { $ids.Add($g) } }   # never itself
    foreach ($m in [regex]::Matches($txt, '(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b')) { & $add $m.Value }
    foreach ($g in @(Get-SILiveRightsProp $Row 'conditionAssignAdds')) { & $add $g }
    [string[]]$ids.ToArray()   # (unrolled: a caller's @( ) gets the ids, never one nested array)
}

function Get-SILiveRightsApprovedRbacCondition {
    <#
        PURE. framework RIGHTS-NO-GAPS-1 (Invardia 2026-12-23, the 'wrong' row's approvedCondition): the EXACT ABAC condition text
        (version 2.0) the rights list requires on the updater's Role Based Access Control Administrator at the install's resource
        group -- built from the row (-Row: updater.azure.RoleAssignmentWrite) in the shape the condition carries at the installs
        (read at internal 2026-12-23, pinned in SIv3-LiveRights as a fixture): ONE line; ASSIGN only the row's role ids -- the
        existing ones in ordinal order, then conditionAssignAdds in its own order -- and REMOVE nothing. '' when the row lists none.
        Invardia's fix tool grants exactly this text, reads it back, then takes the unconditioned assignment away.
    #>
    param($Row)
    $all = @(Get-SILiveRightsAllowedRbacRoleIds -Row $Row)
    if (-not $all.Count) { return '' }
    $adds = @(@(Get-SILiveRightsProp $Row 'conditionAssignAdds') | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    $base = [System.Collections.Generic.List[string]]::new([string[]]@($all | Where-Object { $adds -notcontains $_ }))
    $base.Sort([StringComparer]::Ordinal)
    $ids = @($base.ToArray()) + @($adds | Where-Object { $all -contains $_ })
    # (the removal clause is built in parts: SIv3-RightRemoval counts a line naming a role assignment and a removal as a removal
    # site; this one only names the action the condition forbids)
    $rmv = "(!(ActionMatches{'Microsoft.Authorization/role" + "Assignments/" + 'del' + "ete'}))"
    "((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})) OR (@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {" + ($ids -join ', ') + "})) AND " + $rmv
}

function Split-SILiveRightsAbacTop {
    <# PURE. -Text split at each top-level -Op (AND / OR, any case) -- outside parentheses, braces, brackets and quotes. #>
    param([AllowEmptyString()][string]$Text, [Parameter(Mandatory)][ValidateSet('AND', 'OR')][string]$Op)
    $parts = New-Object System.Collections.Generic.List[string]
    $depth = 0; $q = $false; $from = 0; $t = "$Text"
    for ($i = 0; $i -lt $t.Length; $i++) {
        $ch = $t[$i]
        if ($ch -eq "'") { $q = -not $q; continue }
        if ($q) { continue }
        if ($ch -in '(', '[', '{') { $depth++; continue }
        if ($ch -in ')', ']', '}') { $depth--; continue }
        if ($depth -eq 0 -and $i + $Op.Length -le $t.Length -and [string]::Compare($t, $i, $Op, 0, $Op.Length, [StringComparison]::OrdinalIgnoreCase) -eq 0) {
            $before = if ($i -eq 0) { ' ' } else { $t[$i - 1] }; $after = if ($i + $Op.Length -ge $t.Length) { ' ' } else { $t[$i + $Op.Length] }
            if ($before -match '[\s)]' -and $after -match '[\s(]') { $parts.Add($t.Substring($from, $i - $from)); $from = $i + $Op.Length; $i += $Op.Length - 1 }
        }
    }
    $parts.Add($t.Substring($from))
    @($parts | ForEach-Object { $_.Trim() })
}

function Remove-SILiveRightsAbacParens {
    <# PURE. -Text without the parentheses that wrap ALL of it (as often as they do). #>
    param([AllowEmptyString()][string]$Text)
    $t = "$Text".Trim()
    while ($t.StartsWith('(') -and $t.EndsWith(')')) {
        $depth = 0; $whole = $true
        for ($i = 0; $i -lt $t.Length; $i++) { if ($t[$i] -eq '(') { $depth++ } elseif ($t[$i] -eq ')') { $depth--; if ($depth -eq 0 -and $i -lt $t.Length - 1) { $whole = $false; break } } }
        if (-not $whole) { break }
        $t = $t.Substring(1, $t.Length - 2).Trim()
    }
    $t
}

function Get-SILiveRightsAbacNotAction {
    <# PURE. The action of a "not ActionMatches{'<action>'}" term (written ! or NOT, with or without parentheses), else ''. #>
    param([AllowEmptyString()][string]$Term)
    $t = Remove-SILiveRightsAbacParens $Term
    if ($t.StartsWith('!')) { $t = $t.Substring(1) } elseif ($t -match '^(?i)NOT\b') { $t = $t.Substring(3) } else { return '' }
    $t = Remove-SILiveRightsAbacParens $t
    if ($t -match "^(?i)ActionMatches\s*\{\s*'([^']+)'\s*\}$") { return $Matches[1] }
    ''
}

function Test-SILiveRightsRbacCondition {
    <#
        PURE. framework UPDATER-LEAST-PRIV-1 / RIGHTS-1 (reviews 3.1.113 S-5, N-2): does -Condition (an RBAC Administrator
        assignment's condition) MEAN SecurityInsight's limits -- whatever its clause order, ! or NOT, parentheses and white space?
          * a clause "not write, OR <branches>": every branch limits the role definition id to roles of -AllowedRoleIds
            (more AND terms in a branch only narrow it); a branch that does not -- e.g. one more OR that lets any role through --
            fails;
          * a clause "not remove" with NO other branch (a removal of nothing).
        Other AND clauses only narrow it further. Returns @{ Ok; Why } -- Why in plain words when not.
    #>
    param([AllowEmptyString()][string]$Condition, [AllowEmptyCollection()][string[]]$AllowedRoleIds = @())
    $t = [regex]::Replace("$Condition", '\s+', ' ').Trim()
    if (-not $t) { return [pscustomobject]@{ Ok = $false; Why = 'it has no condition: it may assign any role to anyone and delete any role assignment' } }
    $wAct = 'Microsoft.Authorization/role' + 'Assignments/write'; $dAct = 'Microsoft.Authorization/role' + 'Assignments/' + 'del' + 'ete'
    $allowed = @($AllowedRoleIds | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    $guid = '(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
    $writeOk = $null; $delOk = $null; $why = ''
    foreach ($clause in @(Split-SILiveRightsAbacTop -Text (Remove-SILiveRightsAbacParens $t) -Op AND)) {
        $branches = @(Split-SILiveRightsAbacTop -Text (Remove-SILiveRightsAbacParens $clause) -Op OR)
        $notActs = @($branches | ForEach-Object { Get-SILiveRightsAbacNotAction $_ })
        if ($notActs -icontains $wAct) {
            $ok = $true
            foreach ($b in @($branches | Where-Object { (Get-SILiveRightsAbacNotAction $_) -ine $wAct })) {
                # a branch that lets an assignment through: it must name the role definition ids, all of them allowed
                $limit = $null
                foreach ($term in @(Split-SILiveRightsAbacTop -Text (Remove-SILiveRightsAbacParens $b) -Op AND)) {
                    $tm = Remove-SILiveRightsAbacParens $term
                    if ($tm -match '(?i)^@Request\[Microsoft\.Authorization/roleAssignments:RoleDefinitionId\]\s+(ForAnyOfAnyValues:GuidEquals|GuidEquals|ForAnyOfAllValues:GuidEquals)\s*(\{[^}]*\}|\S+)$') {
                        $limit = @([regex]::Matches($Matches[2], $guid) | ForEach-Object { $_.Value.ToLowerInvariant() })
                        break
                    }
                }
                if ($null -eq $limit -or -not @($limit).Count) { $ok = $false; $why = 'its condition lets a role assignment through without naming its role'; break }
                $bad = @($limit | Where-Object { $allowed -notcontains $_ } | Select-Object -Unique)
                if ($bad.Count) { $ok = $false; $why = ('its condition lets it assign roles SecurityInsight does not grant ({0})' -f ($bad -join ', ')); break }
            }
            if ($branches.Count -lt 2 -and $ok) { $ok = $true }   # "not write" alone: no assignment at all -- stricter, fine
            $writeOk = $(if ($null -eq $writeOk) { $ok } else { $writeOk -and $ok })
            continue
        }
        if ($notActs -icontains $dAct) {
            $ok = ($branches.Count -eq 1)
            if (-not $ok) { $why = 'its condition allows deleting role assignments' }
            $delOk = $(if ($null -eq $delOk) { $ok } else { $delOk -and $ok })
            continue
        }
    }
    if ($null -eq $writeOk) { return [pscustomobject]@{ Ok = $false; Why = 'its condition does not limit which roles it may assign' } }
    if ($null -eq $delOk) { return [pscustomobject]@{ Ok = $false; Why = 'its condition does not forbid deleting role assignments' } }
    if (-not $writeOk -or -not $delOk) { return [pscustomobject]@{ Ok = $false; Why = $why } }
    [pscustomobject]@{ Ok = $true; Why = '' }
}

function Get-SILiveRightsScopeText {
    <# PURE. An Azure scope in plain words: the tenant root / the management group <name> / the subscription <id> / the last part. #>
    param([AllowEmptyString()][string]$Scope)
    $s = "$Scope".Trim().TrimEnd('/')
    if (-not $s) { return 'the tenant root' }
    if ($s -match '(?i)^/providers/Microsoft\.Management/managementGroups/([^/]+)$') { return ('the management group {0}' -f $Matches[1]) }
    if ($s -match '(?i)^/subscriptions/([^/]+)$') { return ('the subscription {0}' -f $Matches[1]) }
    if ($s -match '(?i)^/subscriptions/[^/]+/resourceGroups/([^/]+)$') { return ('the resource group {0}' -f $Matches[1]) }
    if ($s -match '(?i)^/subscriptions/[^/]+/resourceGroups/([^/]+)/providers/.+/([^/]+)$') { return ('{0} in the resource group {1}' -f $Matches[2], $Matches[1]) }
    ($s -split '/')[-1]
}

function Test-SILiveRightsRoleIs {
    <# PURE. Whether a held Azure right (@{ Name; RoleId }) is the role of -Row (by its role id where the row names one, else
       -- or as well -- by its name). #>
    param([Parameter(Mandatory)]$Row, [Parameter(Mandatory)]$Held)
    $value = "$(Get-SILiveRightsProp $Row 'value')".Trim()
    $rid = "$(Get-SILiveRightsProp $Row 'roleDefinitionId')".Trim().ToLowerInvariant()
    [bool](($rid -and $Held.RoleId -and $rid -eq "$($Held.RoleId)".ToLowerInvariant()) -or ($value -and $value -ieq "$($Held.Name)"))
}

function Test-SILiveRightsRowMatch {
    <# PURE. Whether a held right (@{ Kind = azure | app-role | directory; Name; RoleId; Resource; Scope }) is this row.
       -AtOrAbove: an install-rg row is also held at or above the resource group (retired / refused rows). #>
    param([Parameter(Mandatory)]$Row, [Parameter(Mandatory)]$Held, [Parameter(Mandatory)][string]$RgId, [string]$TenantId = '', [switch]$AtOrAbove)
    $kind = "$(Get-SILiveRightsProp $Row 'kind')"; $value = "$(Get-SILiveRightsProp $Row 'value')".Trim()
    switch ($Held.Kind) {
        'azure' {
            if ($script:SILiveRights.AzureKinds -notcontains $kind) { return $false }
            $hit = Test-SILiveRightsRoleIs -Row $Row -Held $Held
            return ($hit -and (Test-SILiveRightsAzureScopeSeen -HeldScope $Held.Scope -Word (Get-SILiveRightsScopeWord (Get-SILiveRightsProp $Row 'scope')) -RgId $RgId -TenantId $TenantId -AtOrAbove:$AtOrAbove))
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

function Test-SILiveRightsCovered {
    <# PURE. #1833: is a missing row covered by a role the identity holds that includes it? Only the engine's "Storage Queue Data
       Reader": "Storage Queue Data Contributor" may read every queue too. The held Contributor counts at the install's storage
       account or above it (never on one queue, never at another place), without a condition or with exactly SecurityInsight's
       own (SI-EngineQueueCondition.ps1 Test-SIEngineQueueConditionIsOurs); with any other one it does not, and the row is reported. #>
    param([Parameter(Mandatory)]$Row, [AllowEmptyCollection()][object[]]$Held = @(), [string]$RgId = '')
    if ("$(Get-SILiveRightsProp $Row 'id')" -cne 'engine.storage.QueueDataReader') { return $false }
    if (-not (Get-Command -Name Test-SIEngineQueueConditionIsOurs -ErrorAction SilentlyContinue)) { try { . ([IO.Path]::Combine($PSScriptRoot, 'SI-EngineQueueCondition.ps1')) } catch { } }
    $qc = '974c5e8b-45b9-4653-ba55-5f855dd0fb88'
    foreach ($h in @($Held | Where-Object { $_ -and $_.Kind -eq 'azure' })) {
        if ("$($h.RoleId)".Trim() -ine $qc -and "$($h.Name)" -ine 'Storage Queue Data Contributor') { continue }
        $at = "$($h.Scope)".Trim().TrimEnd('/')
        if ($at -match '(?i)/queueServices/') { continue }
        if ($RgId -and -not ($at + '/').StartsWith($RgId.TrimEnd('/') + '/', [StringComparison]::OrdinalIgnoreCase) -and -not (Test-SILiveRightsAzureScopeSeen -HeldScope $at -Word 'install-rg' -RgId $RgId -AtOrAbove)) { continue }
        $cd = "$(Get-SILiveRightsProp $h 'Condition')".Trim()
        if (-not $cd) { return $true }
        try { if (Test-SIEngineQueueConditionIsOurs -Condition $cd -RoleId $qc) { return $true } } catch { }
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
        Directory } booleans). -FeatureState: Get-SILiveRightsFeatureState.
        -AnyOutside (the updater, review 3.1.113 S-2/S-4):
        ANY Azure role it holds outside the install's resource group that no row takes is wider than declared, not only an
        install-rg row's role. -RegistryName: the install's registry (in scope wherever it lives). Returns
        @{ State ok | missing | unknown; Missing[]; MissingRows[] (the list's rows); Extra[]; NotChecked; Why; Wider[]; Wrong[];
        Unlisted[] (also in Extra: a right the list refuses or does not have for this identity) }. -GroupHeld: Azure rights it has only
        because it is in a group: named, never counted as held.
        -AbsentApis: the APIs (the list's names) that are not in this tenant at all; a permission on one is not missing.
    #>
    param([Parameter(Mandatory)]$Identity, [AllowEmptyCollection()][object[]]$Held = @(), [hashtable]$Read = @{ Azure = $true; AppRoles = $true; Directory = $true },
          [hashtable]$FeatureState = @{}, [Parameter(Mandatory)][string]$RgId, [string]$TenantId = '',
          [switch]$AnyOutside, [AllowEmptyString()][string]$RegistryName = '', [AllowEmptyCollection()][object[]]$GroupHeld = @(),
          [AllowEmptyCollection()][string[]]$AbsentApis = @())
    $judgeable = @($script:SILiveRights.AzureKinds + $script:SILiveRights.AppRoleKinds + $script:SILiveRights.DirKinds)
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($r in @(Get-SILiveRightsProp $Identity 'rights')) { if ($r -and $judgeable -contains "$(Get-SILiveRightsProp $r 'kind')") { $rows.Add([pscustomobject]@{ Row = $r; Retired = $false }) } }
    foreach ($r in @(Get-SILiveRightsProp $Identity 'retired') + @(Get-SILiveRightsProp $Identity 'refused')) { if ($r -and $judgeable -contains "$(Get-SILiveRightsProp $r 'kind')") { $rows.Add([pscustomobject]@{ Row = $r; Retired = $true }) } }
    $readOf = { param($kind) if ($script:SILiveRights.AzureKinds -contains $kind) { [bool]$Read['Azure'] } elseif ($script:SILiveRights.AppRoleKinds -contains $kind) { [bool]$Read['AppRoles'] } else { [bool]$Read['Directory'] } }
    $missingRows = New-Object System.Collections.Generic.List[object]
    $missing = New-Object System.Collections.Generic.List[string]; $extra = New-Object System.Collections.Generic.List[string]
    $notChecked = 0; $unread = $false
    $used = New-Object 'System.Collections.Generic.HashSet[int]'
    $wrong = New-Object System.Collections.Generic.List[object]; $unlisted = New-Object System.Collections.Generic.List[string]
    # UPDATER-LEAST-PRIV-1 point 4: an assignment held WIDER than the resource group (subscription, management group, root) whose
    # role is that of an install-rg row is RESERVED -- a row scoped to a resource inside the group (the registry, a queue: those
    # match by role, anywhere) never takes it, so it is reported as wider, not hidden (found 2026-12-23: the updater's
    # support-query RBAC Administrator rows hid a subscription-wide RBAC Administrator). Retired rows and rows at the
    # subscription / the tenant root still may take it.
    $irgRows = @($rows | Where-Object { -not $_.Retired -and $script:SILiveRights.AzureKinds -contains "$(Get-SILiveRightsProp $_.Row 'kind')" -and (Get-SILiveRightsScopeWord (Get-SILiveRightsProp $_.Row 'scope')) -eq 'install-rg' })
    $reserved = New-Object 'System.Collections.Generic.HashSet[int]'
    # (review 3.1.113: also another resource group; with -AnyOutside every role ABOVE the resource group -- the updater's
    # subscription Reader row, a 'subscription' row, still takes its own)
    for ($i = 0; $i -lt @($Held).Count; $i++) {
        $h0 = $Held[$i]
        if ($h0.Kind -ne 'azure') { continue }
        $out0 = Get-SILiveRightsOutside -HeldScope "$($h0.Scope)" -RgId $RgId -RegistryName $RegistryName
        if (-not $out0) { continue }
        if (($irgRows.Count -and @($irgRows | Where-Object { Test-SILiveRightsRoleIs -Row $_.Row -Held $h0 }).Count) -or $AnyOutside) { $null = $reserved.Add($i) }   # (re-review N-1: for the updater EVERY assignment outside the install's resource group -- a lateral one too: a vault / registry / queue row matches by role anywhere and would take it)
    }
    foreach ($x in $rows) {
        $kind = "$(Get-SILiveRightsProp $x.Row 'kind')"
        $j = Get-SILiveRightsRowJudgement -Row $x.Row -FeatureState $FeatureState -Retired:$x.Retired
        $mayTakeReserved = $x.Retired -or ((Get-SILiveRightsScopeWord (Get-SILiveRightsProp $x.Row 'scope')) -in 'subscription', 'tenant-root')
        $hits = @(for ($i = 0; $i -lt @($Held).Count; $i++) { if (($mayTakeReserved -or -not $reserved.Contains($i)) -and (Test-SILiveRightsRowMatch -Row $x.Row -Held $Held[$i] -RgId $RgId -TenantId $TenantId -AtOrAbove:$x.Retired)) { $i } })
        foreach ($i in $hits) { $null = $used.Add($i) }
        # review 3.1.113 S-5: a row that carries SecurityInsight's condition (conditionAssignAdds: the updater's RBAC
        # Administrator) is held only WITH that condition -- without it, a finding of its own (WRONG), the row still held
        if (-not $x.Retired -and $null -ne (Get-SILiveRightsProp $x.Row 'conditionAssignAdds')) {
            $allowedIds = @(Get-SILiveRightsAllowedRbacRoleIds -Row $x.Row)
            foreach ($i in $hits) {
                $hc = $Held[$i]
                $cv = Test-SILiveRightsRbacCondition -Condition "$(if ($hc.PSObject.Properties['Condition']) { $hc.Condition })" -AllowedRoleIds $allowedIds
                if ($cv.Ok) { continue }
                $cs = "$($hc.Scope)".Trim(); if (-not $cs.TrimEnd('/')) { $cs = '/' }
                $wrong.Add([pscustomobject]@{ Role = "$($hc.Name)"; RoleId = "$($hc.RoleId)".Trim().ToLowerInvariant(); HeldScope = $cs; ApprovedScope = $RgId.Trim().TrimEnd('/')
                    ApprovedCondition = (Get-SILiveRightsApprovedRbacCondition -Row $x.Row)
                    Text = ('{0} at {1} without SecurityInsight''s condition: {2}' -f $hc.Name, (Get-SILiveRightsScopeText $cs), $cv.Why) })
            }
        }
        # the engine's queue roles held without the condition their row describes: a note (extra, reported only) -- nothing is taken away
        if (-not $x.Retired -and "$(Get-SILiveRightsProp $x.Row 'id')" -cin 'engine.storage.QueueDataContributor', 'engine.storage.QueueDataReader') {
            if (-not (Get-Command -Name Test-SIEngineQueueConditionIsOurs -ErrorAction SilentlyContinue)) { try { . ([IO.Path]::Combine($PSScriptRoot, 'SI-EngineQueueCondition.ps1')) } catch { } }
            foreach ($i in $hits) {
                $hq = $Held[$i]
                if (-not $hq.PSObject.Properties['Condition'] -or "$($hq.Scope)" -match '(?i)/queueServices/') { continue }
                try { if (Test-SIEngineQueueConditionIsOurs -Condition "$($hq.Condition)" -RoleId "$($hq.RoleId)") { continue } } catch { continue }
                $extra.Add(('{0} without SecurityInsight''s condition (wider than the list, stays)' -f (Get-SILiveRightsHeldText $hq)))
            }
        }
        $name = "$(Get-SILiveRightsProp $x.Row 'value')"
        if ($hits.Count) {
            switch ($j) {
                'not-needed' { $extra.Add(('{0} (not needed now, kept)' -f $name)) }
                'never' {
                    $why = if ("$(Get-SILiveRightsProp $x.Row 'status')" -eq 'refused') { 'refused' } else { 'retired, kept' }
                    $extra.Add(('{0} ({1})' -f $name, $why)); if ($why -eq 'refused') { $unlisted.Add(('{0} ({1})' -f $name, $why)) }
                }
            }
            continue
        }
        if ($j -ne 'required') { continue }
        if (Test-SILiveRightsCovered -Row $x.Row -Held $Held -RgId $RgId) { continue }
        if (-not (& $readOf $kind)) { $unread = $true; continue }
        # an API whose product is not in this tenant (-AbsentApis: read, and not there): there is nothing to grant, so nothing is missing
        if ($script:SILiveRights.AppRoleKinds -contains $kind -and @($AbsentApis) -contains "$(Get-SILiveRightsProp $x.Row 'resource')".Trim()) { continue }
        $word = Get-SILiveRightsScopeWord (Get-SILiveRightsProp $x.Row 'scope')
        if ($script:SILiveRights.AzureKinds -contains $kind -and $script:SILiveRights.VisibleScopes -notcontains $word) { $notChecked++; continue }
        $missingRows.Add($x.Row)
        $missing.Add($(if ($script:SILiveRights.AzureKinds -contains $kind) { '{0} at {1}' -f $name, $word } else { $name }))
    }
    # framework UPDATER-LEAST-PRIV-1 point 4 / RIGHTS-NO-GAPS-1: a right of an install-rg row (not retired) held ABOVE the install's
    # resource group -- its subscription, a management group, the tenant root -- is a finding of its own: WIDER than declared.
    # Listed as extra too; the install-rg row itself is missing when no assignment sits AT the resource group (two findings).
    $wider = New-Object System.Collections.Generic.List[object]
    $rgRows = @($rows | Where-Object { -not $_.Retired -and $script:SILiveRights.AzureKinds -contains "$(Get-SILiveRightsProp $_.Row 'kind')" -and (Get-SILiveRightsScopeWord (Get-SILiveRightsProp $_.Row 'scope')) -eq 'install-rg' })
    for ($i = 0; $i -lt @($Held).Count; $i++) {
        if ($used.Contains($i)) { continue }
        $h = $Held[$i]
        $out1 = if ($h.Kind -eq 'azure') { Get-SILiveRightsOutside -HeldScope "$($h.Scope)" -RgId $RgId -RegistryName $RegistryName } else { '' }
        if ($out1 -and ($AnyOutside -or ($rgRows.Count -and @($rgRows | Where-Object { Test-SILiveRightsRoleIs -Row $_.Row -Held $h }).Count))) {
            # (not $held: PowerShell names ignore case, that would overwrite -Held)
            $hScope = "$($h.Scope)".Trim(); if (-not $hScope.TrimEnd('/')) { $hScope = '/' }
            $text = '{0} at {1} ({2} the install''s resource group)' -f $h.Name, (Get-SILiveRightsScopeText $hScope), $(if ($out1 -eq 'lateral') { 'outside' } else { 'wider than' })
            $wider.Add([pscustomobject]@{ Role = "$($h.Name)"; RoleId = "$($h.RoleId)".Trim().ToLowerInvariant(); HeldScope = $hScope; ApprovedScope = $RgId.Trim().TrimEnd('/'); Text = $text })
            $extra.Add($text)
            continue
        }
        $extra.Add((Get-SILiveRightsHeldText $h))
        if (-not @($rows | Where-Object { if ($h.Kind -eq 'azure') { $script:SILiveRights.AzureKinds -contains "$(Get-SILiveRightsProp $_.Row 'kind')" -and (Test-SILiveRightsRoleIs -Row $_.Row -Held $h) } else { Test-SILiveRightsRowMatch -Row $_.Row -Held $h -RgId $RgId -TenantId $TenantId } }).Count) { $unlisted.Add((Get-SILiveRightsHeldText $h)) }
    }
    foreach ($h in @($GroupHeld | Where-Object { $_ })) {
        $text = '{0}, through a group' -f (Get-SILiveRightsHeldText $h); $extra.Add($text)
        $same = @($rows | Where-Object { $script:SILiveRights.AzureKinds -contains "$(Get-SILiveRightsProp $_.Row 'kind')" -and (Test-SILiveRightsRoleIs -Row $_.Row -Held $h) })
        $wide = (Get-SILiveRightsOutside -HeldScope "$($h.Scope)" -RgId $RgId -RegistryName $RegistryName) -and @($rgRows | Where-Object { Test-SILiveRightsRoleIs -Row $_.Row -Held $h }).Count
        if (-not $same.Count -or $wide) { $unlisted.Add($text) }
    }
    $state = if ($missing.Count) { 'missing' } elseif ($unread) { 'unknown' } else { 'ok' }
    $why = if ($unread) { 'not every kind of right could be read' } else { '' }
    [pscustomobject]@{ State = $state; Missing = @($missing | Select-Object -Unique); MissingRows = $missingRows.ToArray(); Extra = @($extra | Select-Object -Unique); NotChecked = $notChecked; Why = $why; Wider = $wider.ToArray(); Wrong = $wrong.ToArray(); Unlisted = @($unlisted | Select-Object -Unique) }
}

function Select-SILiveRightsIdentities {
    <# PURE. EVERY identity of a role that is at work (3.1.124): one = that one, as before. While an identity move is not finished the
       install has both the standard one and the earlier one: the one(s) the jobs and apps sign in as (-UsedClientIds: the client ids
       their settings name; $null = could not be read). None of them named, or not read = all of them: neither is left unchecked.
       An old name of the form "... (pattern ^...$)" is a name rule: every identity it fits is one of the role's. #>
    param([Parameter(Mandatory)]$Role, [AllowEmptyCollection()][object[]]$Identities = @(), [AllowNull()][string[]]$UsedClientIds)
    $old = @(Get-SILiveRightsProp $Role 'oldNames' | ForEach-Object { "$_" } | Where-Object { $_ })
    $rules = @(@("$(Get-SILiveRightsProp $Role 'standardName')") + @($old | Where-Object { $_ -notmatch '[<^(]' }) | Where-Object { $_ } | ForEach-Object { '^' + [regex]::Escape($_) + '$' }) +
             @($old | ForEach-Object { if ($_ -match '\(pattern (\^.+\$)\)$') { $Matches[1] } })
    $seen = @{}
    $all = @(foreach ($n in $rules) { foreach ($i in $Identities) {
                $p = "$(Get-SILiveRightsProp $i 'principalId')"
                if ($p -and -not $seen.ContainsKey($p) -and "$(Get-SILiveRightsProp $i 'name')" -match $n) { $seen[$p] = $true; $i } } })
    if ($all.Count -lt 2) { return $all }
    $used = @($all | Where-Object { $cid = "$(Get-SILiveRightsProp $_ 'clientId')".Trim(); $cid -and @($UsedClientIds) -contains $cid })
    if ($used.Count) { $used } else { $all }
}

function Join-SILiveRightsEntry {
    <# PURE. One record for a role with two identities at work: the worse one (missing, then unknown, then ok; the first when equal),
       with what BOTH miss (each text ends with [identity]) and hold too wide or wrong (each row names its own identity). #>
    param([Parameter(Mandatory)]$First, [Parameter(Mandatory)]$Second)
    $rank = { param($e) switch ("$($e.state)") { 'missing' { 2 } 'ok' { 0 } default { 1 } } }
    $base, $other = if ((& $rank $Second) -gt (& $rank $First)) { $Second, $First } else { $First, $Second }
    $o = [ordered]@{}; foreach ($k in @($base.Keys)) { $o[$k] = $base[$k] }
    $o.missing = @(foreach ($e in $First, $Second) { foreach ($m in @($e.missing | Where-Object { $_ })) { if ("$m" -match ' \[[^\]]+\]$') { "$m" } else { '{0} [{1}]' -f $m, $e.identity } } })
    foreach ($k in 'wider', 'wrong', 'unlisted') { $v = @(@($First[$k]) + @($Second[$k]) | Where-Object { $_ }); if ($v.Count) { $o[$k] = $v } }
    if (-not $o.why -and $other.why) { $o.why = '{0}: {1}' -f $other.identity, $other.why }
    $o
}

function Invoke-SILiveRightsRead {
    <#
        The reads (seams: -Arm { param([string]$Path) } -> the parsed answer of a GET, list items under .value; -Graph
        { param([string]$Uri) } -> the parsed answer of a GET; both THROW on an error) and the comparison for every role of
        -List whose identity is in the install's resource group. -FeatureState: Get-SILiveRightsFeatureState. NEVER THROWS.
        Returns @{ CheckedUtc; Roles (ordered: role -> @{ state; identity; missing; extra; notChecked; why? }); Lines; MissingRows (each
        @{ Role; Identity; PrincipalId; Row } -- what SI-RightsGive.ps1 gives) }.
    #>
    param([Parameter(Mandatory)]$List, [Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][scriptblock]$Graph,
          [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$TenantId = '',
          [hashtable]$FeatureState = @{}, [datetime]$NowUtc = [datetime]::UtcNow, [AllowEmptyString()][string]$RegistryName = '')
    # -RegistryName: the install's registry (the install record's acr) -- in scope wherever it lives. THE UPDATER (review 3.1.113 S-2/S-4):
    # its assignments are read across its SUBSCRIPTION too (another resource group is outside the approved scope), and ANY role
    # it holds outside the install's resource group that no row takes is wider than declared.
    $lines = New-Object System.Collections.Generic.List[string]
    $roles = [ordered]@{}; $missingRows = New-Object System.Collections.Generic.List[object]
    $rgId = '/subscriptions/{0}/resourceGroups/{1}' -f $SubscriptionId, $ResourceGroup
    $c = $script:SILiveRights
    $all = { param($first) $out = New-Object System.Collections.Generic.List[object]; $next = $first
        for ($i = 0; $next -and $i -lt 50; $i++) { $p = & $Graph $next; foreach ($v in @(Get-SILiveRightsProp $p 'value')) { if ($v) { $out.Add($v) } }; $next = "$(Get-SILiveRightsProp $p '@odata.nextLink')" }
        $out.ToArray() }   # enumerated: the callers wrap the call in @( )
    $ids = $null
    try { $ids = @(Read-SILiveRightsAll -Get $Arm -Path ('{0}/providers/Microsoft.ManagedIdentity/userAssignedIdentities?api-version={1}' -f $rgId, $c.IdentityApi) | ForEach-Object {
            [pscustomobject]@{ name = "$(Get-SILiveRightsProp $_ 'name')"; principalId = "$(Get-SILiveRightsProp (Get-SILiveRightsProp $_ 'properties') 'principalId')"; clientId = "$(Get-SILiveRightsProp (Get-SILiveRightsProp $_ 'properties') 'clientId')" } }) }
    catch { $lines.Add(('live rights: the identities of {0} could not be read ({1}) -- not checked; the next update tries again' -f $ResourceGroup, (("$($_.Exception.Message)") -split "`n")[0])); return [pscustomobject]@{ CheckedUtc = $NowUtc; Roles = $roles; Lines = $lines.ToArray(); Read = $false } }
    # the client ids the install's jobs and apps name (read only when a role has two identities, once): $null = not read
    $usedIds = @{ Read = $false; Ids = $null }
    $usedOf = { if (-not $usedIds.Read) { $usedIds.Read = $true
            try { $usedIds.Ids = @(foreach ($k in 'jobs', 'containerApps') { foreach ($x in @(Read-SILiveRightsAll -Get $Arm -Path ('{0}/providers/Microsoft.App/{1}?api-version=2025-07-01' -f $rgId, $k))) {
                            foreach ($ct in @(Get-SILiveRightsProp (Get-SILiveRightsProp (Get-SILiveRightsProp $x 'properties') 'template') 'containers')) { foreach ($e in @(Get-SILiveRightsProp $ct 'env')) { $v = "$(Get-SILiveRightsProp $e 'value')".Trim(); if ($v -match '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$') { $v } } } } } ) | Select-Object -Unique } catch { $usedIds.Ids = $null } }
        $usedIds.Ids }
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
    # an API the list names that is not in this tenant (no Defender for Endpoint: no WindowsDefenderATP): asked once per API, and
    # only when one of its permissions is not held. Absent = the directory answered with an EMPTY list; an answer that did not
    # come, or that has no list in it, is no proof -- the permission is then still called missing.
    $apiAbsent = @{}
    $isAbsent = { param($name) if (-not $apiAbsent.ContainsKey($name)) { $gone = $false; $aid = "$(Get-SILiveRightsProp $ra $name)"
            if ($name -ne 'Microsoft Graph' -and $aid -match '^[0-9a-fA-F-]{36}$') {
                try { $p = & $Graph ("https://graph.microsoft.com/beta/servicePrincipals?`$filter=appId eq '{0}'&`$select=id" -f $aid)
                    $list = if ($p -is [System.Collections.IDictionary]) { if ($p.Contains('value')) { , $p['value'] } } elseif ($p -and $p.PSObject.Properties['value']) { , $p.value }
                    $gone = ($null -ne $list -and $list -is [array] -and @($list | Where-Object { $_ }).Count -eq 0 -and -not "$(Get-SILiveRightsProp $p '@odata.nextLink')") } catch { $gone = $false } }
            $apiAbsent[$name] = $gone }; $apiAbsent[$name] }
    foreach ($role in @(Get-SILiveRightsProp $List 'identities')) {
        $rn = "$(Get-SILiveRightsProp $role 'role')"
        if (-not $rn -or (Get-SILiveRightsProp $role 'vendorBuild')) { continue }   # SecurityInsight's own build-side identities are not at an install
        $two = @(Select-SILiveRightsIdentities -Role $role -Identities $ids -UsedClientIds $null)   # none = not at this install: no step for it
        # -NotSure: two identities, and which one is at work is not known (no job or app names one, or they could not be read):
        # both are checked and shown, neither is GIVEN a right on a guess (SI-RightsGive.ps1)
        $notSure = $false
        if ($two.Count -gt 1) {
            $both = $two; $used = @(& $usedOf)
            $two = @(Select-SILiveRightsIdentities -Role $role -Identities $ids -UsedClientIds $used)
            $notSure = -not @($both | Where-Object { "$($_.clientId)".Trim() -and $used -contains "$($_.clientId)".Trim() }).Count
            # an earlier identity nothing signs in as may hold rights an earlier version gave it: named, and left as they are
            foreach ($o in @($both | Where-Object { $two -notcontains $_ })) { $lines.Add(('live rights: {0} -- no job or app signs in as {1} any more; it is given nothing, and the rights it has stay as they are' -f $rn, $o.name)) }
        }
        foreach ($id in $two) {
        $pid0 = "$($id.principalId)"
        $held = New-Object System.Collections.Generic.List[object]; $byGroup = New-Object System.Collections.Generic.List[object]; $read = @{ Azure = $true; AppRoles = $true; Directory = $true }; $readWhy = New-Object System.Collections.Generic.List[string]
        try {
            $as = @(Read-SILiveRightsAll -Get $Arm -Path ("{0}/providers/Microsoft.Authorization/roleAssignments?api-version={1}&`$filter=assignedTo('{2}')" -f $rgId, $c.RoleApi, $pid0))
            foreach ($a in @($as | Where-Object { $_ })) {
                $pr = Get-SILiveRightsProp $a 'properties'
                $defId = "$(Get-SILiveRightsProp $pr 'roleDefinitionId')"
                # a group's assignment is not this identity's own: it covers no row of the list, and it is named
                if ("$(Get-SILiveRightsProp $pr 'principalId')" -and "$(Get-SILiveRightsProp $pr 'principalId')" -ne $pid0) { $byGroup.Add([pscustomobject]@{ Kind = 'azure'; Name = (& $defName $defId); RoleId = (($defId.TrimEnd('/') -split '/')[-1]); Resource = ''; Scope = "$(Get-SILiveRightsProp $pr 'scope')" }); continue }
                $held.Add([pscustomobject]@{ Kind = 'azure'; Name = (& $defName $defId); RoleId = (($defId.TrimEnd('/') -split '/')[-1]); Resource = ''; Scope = "$(Get-SILiveRightsProp $pr 'scope')"; Condition = "$(Get-SILiveRightsProp $pr 'condition')"; Id = "$(Get-SILiveRightsProp $a 'id')" })
            }
        } catch { $read.Azure = $false; $readWhy.Add('Azure roles: ' + ((("$($_.Exception.Message)") -split "`n")[0])) }
        $wideNote = ''
        if ($rn -eq 'updater' -and $read.Azure) {
            # the updater's own assignments ANYWHERE in its subscription (another resource group, a resource there); one read,
            # merged by assignment id. Not readable (403: the updater holds no read there) = said, never a guess.
            try {
                $f = [uri]::EscapeDataString("principalId eq '$pid0'")
                $known = @{}; foreach ($hx in $held) { if ($hx.Kind -eq 'azure' -and "$($hx.Id)") { $known["$($hx.Id)".ToLowerInvariant()] = $true } }
                foreach ($a in @(Read-SILiveRightsAll -Get $Arm -Path ("/subscriptions/{0}/providers/Microsoft.Authorization/roleAssignments?api-version={1}&`$filter={2}" -f $SubscriptionId, $c.RoleApi, $f))) {
                    $aid = "$(Get-SILiveRightsProp $a 'id')".ToLowerInvariant()
                    if ($aid -and $known.ContainsKey($aid)) { continue }
                    $pr = Get-SILiveRightsProp $a 'properties'
                    if ("$(Get-SILiveRightsProp $pr 'principalId')" -and "$(Get-SILiveRightsProp $pr 'principalId')" -ne $pid0) { continue }
                    $defId = "$(Get-SILiveRightsProp $pr 'roleDefinitionId')"
                    $held.Add([pscustomobject]@{ Kind = 'azure'; Name = (& $defName $defId); RoleId = (($defId.TrimEnd('/') -split '/')[-1]); Resource = ''; Scope = "$(Get-SILiveRightsProp $pr 'scope')"; Condition = "$(Get-SILiveRightsProp $pr 'condition')"; Id = $aid })
                    if ($aid) { $known[$aid] = $true }
                }
            } catch { $wideNote = 'its role assignments elsewhere in the subscription could not be read (' + ((("$($_.Exception.Message)") -split "`n")[0]) + ')' }
        }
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
        $absent = @(if ($read.AppRoles) { foreach ($n in @(@(Get-SILiveRightsProp $role 'rights') | Where-Object { $_ -and $c.AppRoleKinds -contains "$(Get-SILiveRightsProp $_ 'kind')" } | ForEach-Object { "$(Get-SILiveRightsProp $_ 'resource')".Trim() } | Where-Object { $_ } | Select-Object -Unique)) {
                    if (-not @($held | Where-Object { $_.Kind -eq 'app-role' -and "$($_.Resource)" -ieq $n }).Count -and (& $isAbsent $n)) { $n } } })
        if ($absent.Count) { $lines.Add(('live rights: {0} -- not in this tenant, so there is nothing to grant on it: {1}' -f $rn, ($absent -join ', '))) }
        $cmp = Compare-SILiveRightsRole -AbsentApis $absent -Identity $role -Held $held.ToArray() -Read $read -FeatureState $FeatureState -RgId $rgId -TenantId $TenantId -AnyOutside:($rn -eq 'updater') -RegistryName $RegistryName -GroupHeld $byGroup.ToArray()
        foreach ($mr in @($cmp.MissingRows)) { $missingRows.Add([pscustomobject]@{ Role = $rn; Identity = "$($id.name)"; PrincipalId = $pid0; Row = $mr; NotSure = $notSure }) }
        $entry = [ordered]@{ state = $cmp.State; identity = $id.name; missing = @($cmp.Missing); extra = @($cmp.Extra); notChecked = [int]$cmp.NotChecked }
        # a right held wider than declared (UPDATER-LEAST-PRIV-1 point 4): its own record, only when there is one
        # (Invardia's shape 2026-12-23: identity = the standard name id-si-<role> or the principal's object id; roleId = the role
        # definition GUID, never a name -- the role name stays for the plain text)
        # (Invardia 2026-12-23) the identity's actual NAME -- standard or a declared old one; its object id goes as principalId
        $wIdentity = "$($id.name)"
        if (@($cmp.Wider).Count) { $entry.wider = @(foreach ($wd in @($cmp.Wider)) { [ordered]@{ identity = $wIdentity; principalId = $pid0; role = [string]$wd.Role; roleId = [string]$wd.RoleId; heldScope = [string]$wd.HeldScope; approvedScope = [string]$wd.ApprovedScope; text = [string]$wd.Text } }) }
        # the updater's RBAC Administrator without SecurityInsight's condition (review 3.1.113 S-5): its own record
        if (@($cmp.Wrong).Count) { $entry.wrong = @(foreach ($wg in @($cmp.Wrong)) { [ordered]@{ identity = $wIdentity; principalId = $pid0; role = [string]$wg.Role; roleId = [string]$wg.RoleId; heldScope = [string]$wg.HeldScope; approvedScope = [string]$wg.ApprovedScope; approvedCondition = [string]$wg.ApprovedCondition; text = [string]$wg.Text } }) }
        # refused, or not on the approved list for this identity (also in extra): its own record, only when there is one
        if (@($cmp.Unlisted).Count) { $entry.unlisted = @($cmp.Unlisted) }
        if ($wideNote) { $entry.wideRead = $wideNote }
        if ($cmp.Why) { $entry.why = $cmp.Why + $(if ($readWhy.Count) { ' (' + ($readWhy -join '; ') + ')' } else { '' }) }
        # two identities at work (a move not finished): one record for the role, a line each
        $roles[$rn] = if ($roles.Contains($rn)) { Join-SILiveRightsEntry -First $roles[$rn] -Second $entry } else { $entry }
        $lines.Add((Format-SILiveRightsLine -Role $rn -Entry $entry))
        }
    }
    [pscustomobject]@{ CheckedUtc = $NowUtc; Roles = $roles; Lines = $lines.ToArray(); Read = $true; MissingRows = $missingRows.ToArray() }
}

function Get-SILiveRightsWiderTexts {
    <# PURE. The plain texts of a role entry's wider-than-declared rights (none = empty). Reads a live entry or one parsed back from
       cfg.InstallState 'LiveRights'. #>
    param($Entry)
    $w = Get-SILiveRightsProp $Entry 'wider'
    if ($null -eq $w) { return }
    foreach ($x in @($w)) { if ($x) { $t = "$(Get-SILiveRightsProp $x 'text')"; if ($t) { $t } } }
}

function Format-SILiveRightsLine {
    <# PURE. One plain line per role for the updater's log. #>
    param([Parameter(Mandatory)][string]$Role, [Parameter(Mandatory)]$Entry)
    $t = 'live rights {0} ({1}): {2}' -f $Role, $Entry.identity, $Entry.state
    if (@($Entry.missing).Count) { $t += ' -- missing (Invardia support grants it): ' + (@($Entry.missing) -join ', ') }
    $wt = @(Get-SILiveRightsWiderTexts -Entry $Entry)
    if ($wt.Count) { $t += ' -- wider than declared; it stays, please check it: ' + ($wt -join ', ') }
    $wr = @(@(Get-SILiveRightsProp $Entry 'wrong') | Where-Object { $_ } | ForEach-Object { "$(Get-SILiveRightsProp $_ 'text')" } | Where-Object { $_ })
    if ($wr.Count) { $t += ' -- wrong; Invardia support replaces it with SecurityInsight''s condition: ' + ($wr -join ', ') }
    $wn = "$(Get-SILiveRightsProp $Entry 'wideRead')"
    if ($wn) { $t += ' -- ' + $wn }
    $un = @(@(Get-SILiveRightsProp $Entry 'unlisted') | ForEach-Object { "$_" } | Where-Object { $_ })
    if ($un.Count) { $t += ' -- not on the approved list; it stays, please check it: ' + ($un -join ', ') }
    $ex = @(@($Entry.extra) | Where-Object { $wt -notcontains "$_" -and $un -notcontains "$_" })
    if ($ex.Count) { $t += ' -- also holds (reported only): ' + ($ex -join ', ') }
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
