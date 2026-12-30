#Requires -Version 5.1
<#
    Discovery source: Entra ID users (for the identity engine).

    Endpoint: GET https://graph.microsoft.com/v1.0/users
    Auth:     Microsoft Graph with User.Read.All

    Returns Entra user objects -- members + guests + service accounts that
    appear as users. Service principals (apps) are pulled separately by
    Get-DiscoveryFromEntraServicePrincipals.

    OS-hint inference doesn't apply to users; the Hint field reflects the
    user "shape" (member / guest / disabled / on-prem-sync) instead.
#>

# #412 one pull per source -- see shared\SI-FullAssetProperties.ps1. Nothing changes at the security level.
if (-not (Get-Command -Name Add-SIFullSourceObject -ErrorAction SilentlyContinue)) { . (Join-Path (Split-Path -Parent $PSScriptRoot) 'shared/SI-FullAssetProperties.ps1') }

function Get-DiscoveryFromEntraUsers {
    [CmdletBinding()]
    param([switch]$AllowEmptyOnStub)

    if ($AllowEmptyOnStub) {
        Write-Warning 'Entra-users discovery stubbed off via -AllowEmptyOnStub. Returning 0 assets.'
        return @()
    }

    . (Join-Path (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))) "auth/Get-SIGraphToken.ps1")
    . (Join-Path (Split-Path -Parent $PSScriptRoot) "shared/IdentityRoleFetcher.ps1")
    . (Join-Path (Split-Path -Parent $PSScriptRoot) "shared/SI-AuthMethodsRead.ps1")
    # the names of the people and groups for the web app's people picker (shared\SI-DirectoryNames.ps1): the user pages below
    # are recorded as they come (no extra read, the user objects are never changed), then ONE light read of the groups
    . (Join-Path (Split-Path -Parent $PSScriptRoot) "shared/SI-DirectoryNames.ps1")

    try {
        $token = Get-SIGraphToken -Resource Graph
    } catch {
        Write-Warning ('EntraUsers: token failed -- {0}' -f $_.Exception.Message)
        # not read is never "nothing there": the caller marks this source not complete
        if (Get-Command -Name Add-SIDiscoveryNotWhole -ErrorAction SilentlyContinue) { Add-SIDiscoveryNotWhole -Text ('the sign-in to Microsoft Graph failed -- {0}' -f $_.Exception.Message) }
        return @()
    }

    # bulk fetch tenant-wide role assignments (permanent + PIM
    # eligible) once, bucket by principalId for O(1) per-user lookup.
    # #1049 F0: each phase's time (a log line + a cfg.StepPhaseTime row); measurement only
    Reset-SIIdentityPhaseTotals
    $ph = Start-SIIdentityPhase -Phase 'users: Entra roles (definitions, permanent, eligible)'
    Write-SIInfo '[perms] fetching tenant-wide Entra role definitions...'
    $roleDefMap   = Get-SIEntraRoleDefinitionMap -Token $token
    Write-SIInfo '[perms] role assignments (permanent)...'
    $permRolesMap = Get-SIEntraRoleAssignmentsByPrincipal -Token $token -RoleDefinitionMap $roleDefMap
    Write-SIInfo '[perms] role assignments (PIM eligible)...'
    $eligRolesMap = Get-SIEntraPIMEligibleByPrincipal -Token $token -RoleDefinitionMap $roleDefMap
    $null = Stop-SIIdentityPhase $ph -Rows ([long](@($permRolesMap.Keys).Count + @($eligRolesMap.Keys).Count)) -Detail 'principals with a permanent or eligible role'

    # MFA registration bulk fetch -- ONE paged call returns the per-user
    # IsMfaRegistered/IsPasswordlessCapable/methodsRegistered map. Replaces v1's
    # per-user /authentication/methods loop. Permission: UserAuthenticationMethod.Read.All
    # OR AuditLog.Read.All (already required by Step1 onboarding).
    $ph = Start-SIIdentityPhase -Phase 'users: MFA registration'
    $mfaRegMap = Get-SIEntraMfaRegistrationByPrincipal -Token $token
    $null = Stop-SIIdentityPhase $ph -Rows ([long]$(if ($null -ne $mfaRegMap) { $mfaRegMap.Count } else { 0 }))

    # #549 passwordless-only accounts and every sign-in method in full (owner 2026-11-05): the per-user read (GET
    # /users/{id}/authentication/methods + each Windows Hello / Authenticator method's device) is NEVER made here -- it is
    # slow on a large tenant (8.5 hours at 150,000 users, measured) and the collection never waits for it. Its own job
    # (caj-si-signin-methods, every 15 minutes) reads users into the install's database in the background, privileged first; each page of users below records
    # its users (privileged, the registration report's change key) and takes their saved detail, dated with its read. A
    # user not read yet stays UNKNOWN -- never false (shared\SI-SignInMethodsChoice.ps1, setting SI_Identity_SignInMethodsPerUser).
    . (Join-Path (Split-Path -Parent $PSScriptRoot) "shared/SI-SignInMethodsChoice.ps1")
    Reset-SIEntraAuthMethodsState
    Reset-SISignInMethodsPlan
    $signInChoice = Get-SISignInMethodsChoice
    if ($signInChoice.Note) { Write-SIInfo ('[perms] sign-in methods: {0}' -f $signInChoice.Note) }
    $signInCache = $null
    if ($signInChoice.Mode -ne 'off') { $signInCache = New-SISignInMethodsCache }
    $authReadDisabled = $true
    if (-not (Get-Command -Name Test-SIDisabledIncluded -ErrorAction SilentlyContinue)) {
        $disFile = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) '_shared/SI-DisabledAssets.ps1'
        if (Test-Path -LiteralPath $disFile) { . $disFile }
    }
    if (Get-Command -Name Test-SIDisabledIncluded -ErrorAction SilentlyContinue) { try { $authReadDisabled = [bool](Test-SIDisabledIncluded -Stage Collect) } catch { } }
    $authMap = @{}
    $readAuthMethods = {
        param($PageUsers)
        $sel = @(Select-SIAuthMethodReadUsers -Users $PageUsers -IncludeDisabled $authReadDisabled)
        if ($sel.Count -eq 0) { return }
        # from the saved detail only (no Graph call); never throws -- a failure leaves the users unknown and is said once
        $got = $null
        try { $got = Invoke-SISignInMethodsPage -Users $sel -Choice $signInChoice -IsPrivileged $isSignInPrivileged -Registration $mfaRegMap -Cache $signInCache } catch { $got = $null }
        if ($got) { foreach ($k in @($got.Keys)) { $authMap[$k] = $got[$k] } }
    }

    # Azure RBAC delegations (scope-aware Max). Caller must have
    # called Connect-AzAccount; SI bootstrap already does this for the SPN.
    # Read BEFORE the group expansion (#1192): a group that holds only Azure roles is a privilege-holding group too.
    $ph = Start-SIIdentityPhase -Phase 'users: Azure RBAC'
    $azureLookup = Get-SIAzureDelegationsByPrincipal -ExcludeSubscriptionPatterns @($global:SI_AzureSubscriptionExcludePatterns)
    if ($null -eq $azureLookup) { $azureLookup = @{} }
    $null = Stop-SIIdentityPhase $ph -Rows ([long]$azureLookup.Count) -Detail 'principals with an Azure role'

    # transitive group -> role expansion. Discover which GROUPS hold
    # roles, then walk each role-assigned group's transitiveMembers + invert.
    $ph = Start-SIIdentityPhase -Phase 'users: role-holding groups (members, PIM for Groups)'
    Write-SIInfo '[perms] discovering role-assigned groups...'
    $groupRoles = Get-SIRoleAssignedGroups -Token $token -PermanentRolesByPrincipal $permRolesMap -EligibleRolesByPrincipal $eligRolesMap
    # #1192: the groups holding an Entra role AND the groups holding an Azure role are expanded (members, PIM for Groups)
    $privGroups = Get-SIPrivilegeHoldingGroupMap -RoleAssignedGroupMap $groupRoles -AzureLookup $azureLookup
    # #1383: a group an Azure role assignment still names but the directory no longer has is gone -- not an incomplete read
    $privGroups = Remove-SIGonePrivilegeGroups -Token $token -GroupMap $privGroups -RoleAssignedGroupMap $groupRoles
    Write-SIInfo ('[perms] {0} groups hold Entra roles, {1} hold Entra or Azure roles -- expanding transitive memberships...' -f $groupRoles.Count, $privGroups.Count)
    $memberToGroups = if ($privGroups.Count -gt 0) {
        Get-SIGroupTransitiveMembers -Token $token -RoleAssignedGroupMap $privGroups
    } else { @{} }
    # PIM-for-Groups: principals who can ELEVATE into a privilege-holding group (not currently a member), followed through
    # groups that hold nothing themselves (User -> PIM group P -> PIM group R -> role), open depth.
    $pimGroupsMap = if ($privGroups.Count -gt 0) {
        Get-SIPimForGroupsByPrincipal -Token $token -RoleAssignedGroupMap $privGroups
    } else { @{} }
    $grpLookups = Get-SIRoleGroupLookups
    $pimGroupMembers = $grpLookups.PimGroupMembers
    $activatedGroupMemberships = $grpLookups.ActivatedMembers
    $groupNames = Get-SIRolePrincipalNames
    Write-SIInfo ('[perms] {0} principals inherit at least one role via group membership' -f $memberToGroups.Count)
    $null = Stop-SIIdentityPhase $ph -Rows ([long]$privGroups.Count) -Detail 'privilege-holding groups'
    # shadow-admin guard: no group holds a role = nothing to expand -- the group reads are complete by definition
    if ($privGroups.Count -eq 0 -and (Get-Command -Name Set-SIEntraRoleReadPart -ErrorAction SilentlyContinue)) {
        Set-SIEntraRoleReadPart -Part 'GroupMembers' -Complete $true
        Set-SIEntraRoleReadPart -Part 'PimForGroups' -Complete $true
    }
    # did EVERY role read complete? Stamped on each user (ENTRA_RoleReadComplete -> the profile row's
    # Properties.collect.entra.RoleReadComplete): "this user holds no Entra role" is a FACT only then -- otherwise unknown
    $roleReadComplete = $false
    if (Get-Command -Name Test-SIEntraRoleReadComplete -ErrorAction SilentlyContinue) { $roleReadComplete = [bool](Test-SIEntraRoleReadComplete) }
    if (-not $roleReadComplete) { Write-SIInfo '[perms] the Entra role read did not complete -- "no role" is unknown this run (shadow admin stays unknown)' }
    # ... but who was one at the last whole read stays one: what can't be read takes nothing back
    $hiddenKept = @{}
    if (-not $roleReadComplete -and (Get-Command -Name Get-SIEntraStoredRoles -ErrorAction SilentlyContinue)) {
        $storedRoles = Get-SIEntraStoredRoles
        foreach ($k in @($storedRoles.ByPrincipal.Keys)) { if ($storedRoles.ByPrincipal[$k].Hidden) { $hiddenKept[[string]$k] = $true } }
    }
    # #899: why the role facts are partial this run ('' = they are not) -- stamped on every user, so a worker of a run
    # collected in parts knows it too (Properties.collect.entra.RoleReadPartial)
    $rolePartial = ''; if (Get-Command -Name Get-SIEntraRoleReadPartialText -ErrorAction SilentlyContinue) { $rolePartial = [string](Get-SIEntraRoleReadPartialText) }
    # is it a right that was never given? Then it is said once a week
    $roleRight = ''; if (-not $roleReadComplete -and (Get-Command -Name Get-SIEntraRoleRightNotice -ErrorAction SilentlyContinue)) { $roleRight = [string](Get-SIEntraRoleRightNotice) }
    $userDupWatch = New-SIIdDuplicateWatch -Label 'EntraUsers /users'

    # privileged for the sign-in methods' background read (read first; the only users read under 'privileged'): the role and
    # Azure look-ups above, and the registration report's isAdmin
    $signInPrivLookups = @{ PermRoles = $permRolesMap; EligRoles = $eligRolesMap; MemberToGroups = $memberToGroups; PimGroups = $pimGroupsMap; PimGroupMembers = $pimGroupMembers; Azure = $azureLookup; Registration = $mfaRegMap }
    $isSignInPrivileged = { param($u) Test-SISignInMethodsPrivileged -UserId ([string]$u.id) -Lookups $signInPrivLookups }

    # Defender XDR IdentityInfo (synced AD groups + MFA + risk signals).
    # prefer $global:SI_DefenderWorkspaceResourceId (separate Defender/
    # Sentinel workspace) over the SI output workspace -- legacy IAC has the same
    # split. Falls back to $global:SI_WorkspaceResourceId when not set.
    $defenderWs   = if ($global:SI_DefenderWorkspaceResourceId) { $global:SI_DefenderWorkspaceResourceId } else { $global:SI_WorkspaceResourceId }
    $defenderNote = if ($global:SI_DefenderWorkspaceResourceId) { 'separate Defender workspace' } else { 'same as output workspace' }
    Write-SIInfo ('[perms] fetching IdentityInfo from Log Analytics ({0})...' -f $defenderNote)
    $ph = Start-SIIdentityPhase -Phase 'users: IdentityInfo (Log Analytics)'
    $identityInfoMap = Get-SIIdentityInfoByObjectId -WorkspaceResourceId $defenderWs
    $null = Stop-SIIdentityPhase $ph -Rows ([long]$(if ($null -ne $identityInfoMap) { $identityInfoMap.Count } else { 0 }))
    # v3 data model: how the Defender for Identity pull went -- a failed read leaves the mdi records FROZEN (absence proves
    # nothing), never "not seen"
    if ($null -ne $global:SIRecordCaptureState -and (Get-Command -Name Set-SIRecordPull -ErrorAction SilentlyContinue)) {
        $iiState = $null; if ($script:_SICache) { $iiState = $script:_SICache['IdentityInfoState'] }
        $iiOk = $true; $iiErr = ''; $iiCode = ''
        if ($iiState) {
            $iiOk = [bool]$iiState.Complete; $iiErr = [string]$iiState.Error
            if ($iiState.PSObject.Properties['Code']) { $iiCode = [string]$iiState.Code }
        }
        elseif ($null -eq $identityInfoMap -or $identityInfoMap.Count -eq 0) { $iiOk = $false; $iiErr = 'IdentityInfo returned no rows' }
        # source-not-present: no table, so nothing to read -- not a failed read (its records stay as they were, never "not seen")
        try { Set-SIRecordPull -Provider 'mdi' -Complete $iiOk -ErrorText $iiErr -Code $iiCode } catch { }
    }

    # Exposure Graph identity enrichment -- one bulk hunting query,
    # results indexed by AAD ObjectId. Populates the EG-sourced fields declared in
    # identity.schema.json (AdminCount, UserAccountControl, SidHistory, criticalityLevel,
    # nestedAdGroupNames, hasLeakedCredentials, etc.). Schema-driven row builder
    # walks sourcePath against the cached RawData blob -- no per-field hard-coding.
    $ph = Start-SIIdentityPhase -Phase 'users: Exposure Graph identities'
    $egIdentitiesMap = Get-SIExposureGraphIdentities
    $null = Stop-SIIdentityPhase $ph -Rows ([long]$(if ($null -ne $egIdentitiesMap) { $egIdentitiesMap.Count } else { 0 }))

    $rows = New-Object System.Collections.ArrayList
    # include signInActivity + customSecurityAttributes
    # #497 the on-premises AD ids (SID, immutable id = the AD objectGUID, sAMAccountName, distinguished name, domain) at EVERY level:
    # they join the Entra user to its AD account in the model (ad_sid / ad_object_guid) -- same read, same permission (User.Read.All).
    # LIST KEPT: Microsoft Graph returns only a default set of a user without a property list (there is no "everything"), and signInActivity / customSecurityAttributes only when named. What Graph offers beyond the list shows as "offered, not read" in the weekly discovery.
    $url = 'https://graph.microsoft.com/v1.0/users?$select=id,displayName,userPrincipalName,accountEnabled,createdDateTime,jobTitle,department,onPremisesSyncEnabled,onPremisesSecurityIdentifier,onPremisesImmutableId,onPremisesSamAccountName,onPremisesDistinguishedName,onPremisesDomainName,mail,userType,assignedLicenses,signInActivity,customSecurityAttributes&$top=999'
    # BREAK-GLASS BY THE EXTENSION ATTRIBUTE THE CUSTOMER DEFINES (the data-model list break_glass_attribute, entries
    # "attribute=value"; nothing shipped). Only while the list names an attribute is it added to the property list above --
    # with no entry the read is exactly as before. The match is decided here, on the user as Graph returned it, and kept as
    # the 'breakGlass' part of the user's record (-> si_break_glass_attribute); the CI build classifies from it.
    $bgRules = @()
    try {
        $dmDir = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'data-model'
        if (-not (Get-Command -Name Get-SIDataModelTemplate -ErrorAction SilentlyContinue)) { . (Join-Path $dmDir 'SI-DataModelTemplates.ps1') }
        if (-not (Get-Command -Name Get-SIBreakGlassAttributeRules -ErrorAction SilentlyContinue)) { . (Join-Path $dmDir 'SI-BreakGlass.ps1') }
        $bgLists = @{}
        foreach ($bgL in @((Get-SIDataModelTemplate -Name 'lists' -OverlayRoot $global:SI_DataModelOverlayRoot).Document.lists)) { if ($bgL -and $bgL.id) { $bgLists[[string]$bgL.id] = $bgL } }
        $bgRules = @(Get-SIBreakGlassAttributeRules -Lists $bgLists)
        $bgSelect = @(Get-SIBreakGlassAttributeSelect -Rules $bgRules)
        # a directory extension the directory does not know would make Microsoft Graph refuse the WHOLE user read: each
        # such name is asked for once on a single user first (one request per name, never per identity); a name Graph
        # refuses is left out, said in plain words, and its rule classifies nobody this run
        $bgKeep = New-Object System.Collections.Generic.List[string]
        foreach ($bgName in $bgSelect) {
            if ($bgName -eq 'onPremisesExtensionAttributes') { $bgKeep.Add($bgName); continue }
            try {
                # LIST KEPT: a probe -- one user, its id and the one property, only to learn whether Graph knows the name; nothing is kept
                $null = Invoke-RestMethod -TimeoutSec 300 -Method Get -Uri ('https://graph.microsoft.com/v1.0/users?$select=id,{0}&$top=1' -f $bgName) -Headers @{ Authorization = ('Bearer ' + $token) } -ErrorAction Stop
                $bgKeep.Add($bgName)
            } catch {
                Write-Warning ('EntraUsers: the break-glass attribute {0} is not a property Microsoft Graph returns for users ({1}) -- no account is classified by it this run. Check the name in the break-glass attribute setting.' -f $bgName, $_.Exception.Message)
                $bgRules = @($bgRules | Where-Object { [string]$_.Attribute -ne $bgName })
            }
        }
        $bgSelect = $bgKeep.ToArray()
        if ($bgSelect.Count -gt 0) {
            $url = $url.Replace('customSecurityAttributes&$top=999', ('customSecurityAttributes,' + ($bgSelect -join ',') + '&$top=999'))
            Write-SIInfo ('[perms] break-glass attribute: {0} rule(s) defined -- reading {1} with each user' -f $bgRules.Count, ($bgSelect -join ', '))
        }
    } catch {
        $bgRules = @()
        Write-Warning ('EntraUsers: the break-glass extension attribute setting could not be read ({0}) -- no account is classified by it this run; the other break-glass rules are unaffected.' -f $_.Exception.Message)
    }

    # Audit #4: retry transient failures and KEEP the pages already collected.
    # Identity has only TWO sources, so discarding a throttled page-40-of-50 cost
    # far more here than on the five-source endpoint engine.
    . (Join-Path (Split-Path -Parent $PSScriptRoot) 'shared/Invoke-SIPagedRest.ps1')

    # the people picker's names: the install's database (none = nothing is saved, said once); the read's start dates every row
    $dirStore = $null; $dirStart = [datetime]::UtcNow
    try { $dirStore = New-SIDirectoryNameStore } catch { $dirStore = $null }

    # The record of ONE user -- shared by the whole-set loop below and the streaming pages (#475). Reads the tenant-wide
    # lookups built above (roles, PIM, MFA, Azure, IdentityInfo, Exposure Graph).
    $buildUser = {
        param($u)
        $name = $u.userPrincipalName
        if (-not $name) { $name = $u.displayName }
        if (-not $name) { $name = $u.id }

        $hint = if (-not $u.accountEnabled) { 'disabled' }
                elseif ($u.userType -eq 'Guest') { 'guest' }
                elseif ($u.onPremisesSyncEnabled) { 'on-prem-synced' }
                else { 'cloud-only' }

        # @( ) around the WHOLE if: assigning an if-statement unrolls a one-role list to a bare string, and the string +
        # the inherited list below then concatenated into ONE text ("Attribute Definition AdministratorGroups Administrator ...")
        $permRoles = @(if ($permRolesMap.ContainsKey([string]$u.id)) { $permRolesMap[[string]$u.id] })
        $eligRoles = @(if ($eligRolesMap.ContainsKey([string]$u.id)) { $eligRolesMap[[string]$u.id] })
        # append roles inherited via group membership
        # #1192: every group the user reaches -- plain membership, PIM for Groups (eligible / active, member / owner),
        # nesting, open depth -- and what those groups hold: Entra roles (tenant-wide or scoped) and Azure roles
        $reach = @(Get-SIPrivilegeGroupReach -PrincipalId ([string]$u.id) -MemberToGroups $memberToGroups -PimGroups $pimGroupsMap -PimGroupMembers $pimGroupMembers -ActivatedGroupMemberships $activatedGroupMemberships)
        $inh = Get-SIEntraRolesFromGroupReach -Reach $reach -GroupRoles $groupRoles
        $permRoles = @($permRoles + $inh.Permanent | Select-Object -Unique)
        $eligRoles = @($eligRoles + $inh.Eligible  | Select-Object -Unique)
        # Azure delegations -- direct + via every group reached (eligible through a PIM hop)
        $azDelegations = New-Object System.Collections.ArrayList
        if ($azureLookup.ContainsKey([string]$u.id)) { foreach ($e in $azureLookup[[string]$u.id]) { [void]$azDelegations.Add($e) } }
        foreach ($e in @(Get-SIAzureDelegationsFromGroupReach -Reach $reach -AzureLookup $azureLookup -Names $groupNames)) { [void]$azDelegations.Add($e) }

        # IdentityInfo enrichment (AD groups + MFA + risk + investigation priority)
        $ii = Get-SIIdentityInfoRow -Map $identityInfoMap -Id ([string]$u.id)   # #1398: the row from the on-disk lookup
        $adGroups = if ($ii) { ConvertTo-SIADGroupNames $ii.GroupMembership } else { @() }
        # v3 data model (unwritten-fields): the IdentityInfo row this read already holds IS the user's Defender for Identity
        # record (data-model/mappings/mdi.locked.json, part 'identity') -- service account, investigation priority
        # percentile, blast radius, risk, the on-premises object id. Captured only for a user the Entra collection holds,
        # so no CI is minted for an IdentityInfo row alone. No new read, no new permission.
        # (never for a user in Entra ID's deleted items: its IdentityInfo row lags, and an active Defender for Identity link
        # would keep the deleted user's CI active)
        if ($ii -and -not [bool]$u.ENTRA_IsDeleted -and (Get-Command -Name Add-SIRecordPart -ErrorAction SilentlyContinue)) {
            try { Add-SIRecordPart -Provider 'mdi' -RecordType 'user' -Key ([string]$u.id) -Part 'identity' -Object $ii } catch { }
        }

        # break-glass by the customer's extension attribute: which entry this user carries, if any (part 'breakGlass'), and
        # on the record (ENTRA_BreakGlassAttribute) so the profile's break-glass tier source reads the same match
        $bgMatch = ''
        if ($bgRules.Count -gt 0) {
            try {
                $bgHit = Get-SIBreakGlassAttributeMatch -User $u -Rules $bgRules
                if ($bgHit) {
                    $bgMatch = [string]$bgHit.match
                    if (Get-Command -Name Add-SIRecordPart -ErrorAction SilentlyContinue) { Add-SIRecordPart -Provider 'entra' -RecordType 'user' -Key ([string]$u.id) -Part 'breakGlass' -Object ([pscustomobject]$bgHit) }
                }
            } catch { }
        }
        # the names of the groups this run already knows the user reaches (no new read) -- the break-glass naming patterns
        # are checked on them too
        $reachNames = @($reach | ForEach-Object { $gid = [string]$_.GroupId; if ($gid -and $groupNames -and $groupNames.ContainsKey($gid)) { [string]$groupNames[$gid] } } | Where-Object { $_ } | Select-Object -Unique)

        # EG enrichment lookup (cached from Get-SIExposureGraphIdentities call above).
        # The full RawData blob lands on the record; the schema-driven row builder walks
        # arbitrary paths declared in identity.schema.json against it. New EG-sourced fields
        # become a JSON edit, no engine code change.
        $egEntry = $egIdentitiesMap[([string]$u.id).ToLowerInvariant()]
        $egRawData = if ($egEntry) { $egEntry.RawData } else { $null }

        # sign-in activity + CSA tags
        $lastInteractive    = if ($u.signInActivity) { $u.signInActivity.lastSignInDateTime } else { $null }
        $lastNonInteractive = if ($u.signInActivity) { $u.signInActivity.lastNonInteractiveSignInDateTime } else { $null }
        $lastSignIn = if ($lastInteractive -and $lastNonInteractive) {
            ([datetime]$lastInteractive, [datetime]$lastNonInteractive | Measure-Object -Maximum).Maximum
        } elseif ($lastInteractive) { [datetime]$lastInteractive }
        elseif ($lastNonInteractive) { [datetime]$lastNonInteractive }
        else { $null }
        $lastSignInDays = Get-SIDaysSince $lastSignIn
        $csa = ConvertTo-SICustomSecurityAttributes $u.customSecurityAttributes
        # #522 no registration row (the read failed, stopped part-way, or the user is not listed) = MFA UNKNOWN ($null),
        # never "no MFA"
        $mf = ConvertTo-SIUserMfaFields -Entry $mfaRegMap[[string]$u.id]
        # #549 no complete read of this user's sign-in methods = passwordless-only UNKNOWN ($null), never false
        $pw = $authMap[[string]$u.id]

        $userRec = @{
            AssetId         = 'entra-user:' + $u.id
            Source          = 'EntraUser'
            Hint            = $hint
            Name            = $name
            # dedup by ObjectId, NOT displayName. Two distinct users
            # can share a displayName -- name-based dedup collapsed them to one.
            NormalizedKey   = ([string]$u.id).ToLowerInvariant()
            ENTRA_UserId    = $u.id
            ENTRA_UPN       = $u.userPrincipalName
            ENTRA_DisplayName = $u.displayName
            ENTRA_Enabled   = $u.accountEnabled
            ENTRA_JobTitle  = $u.jobTitle
            ENTRA_Department = $u.department
            ENTRA_Created   = $u.createdDateTime
            # a user read from Entra ID's deleted items (the profile's DeletedDateTime; the CI takes it from the user's record)
            ENTRA_IsDeleted       = [bool]$u.ENTRA_IsDeleted
            ENTRA_DeletedDateTime = $u.deletedDateTime
            ENTRA_OnPrem    = if ($null -ne $u.onPremisesSyncEnabled) { [bool]$u.onPremisesSyncEnabled } else { $false }
            # the user's on-premises AD ids as Graph gives them (the profile's OnPremSid / OnPremSamAccountName / OnPremDomainName):
            # the SID is what tells a synced user from an AD-only account in the users count
            ENTRA_OnPremSID            = $u.onPremisesSecurityIdentifier
            ENTRA_OnPremSamAccountName = $u.onPremisesSamAccountName
            ENTRA_OnPremDomainName     = $u.onPremisesDomainName
            ENTRA_Mail      = $u.mail
            ENTRA_UserType  = $u.userType
            ENTRA_LicenseCount = ($u.assignedLicenses | Measure-Object).Count
            # catalog inputs for deterministic tier classification.
            ENTRA_DirectoryRolesPermanent = $permRoles   # Entra directory roles (permanent + inherited via groups)
            ENTRA_DirectoryRolesEligible = $eligRoles    # Entra directory roles (PIM eligible + inherited via groups)
            # shadow-admin guard: the two lists above are COMPLETE only when every role read completed this run
            ENTRA_RoleReadComplete       = [bool]$roleReadComplete
            # Azure RBAC delegations (scope-aware tier precomputed).
            ENTRA_AzureDelegations       = $azDelegations.ToArray()
            # MFA registration from Graph /reports/authenticationMethods/userRegistrationDetails
            # (bulk fetched in $mfaRegMap above). Authoritative for current MFA state;
            # IdentityInfo's IsMFARegistered below is stale by hours-to-days.
            ENTRA_MfaIsRegistered          = $mf.ENTRA_MfaIsRegistered
            ENTRA_MfaIsCapable             = $mf.ENTRA_MfaIsCapable
            ENTRA_IsPasswordlessCapable    = $mf.ENTRA_IsPasswordlessCapable
            ENTRA_IsSsprRegistered         = $mf.ENTRA_IsSsprRegistered
            ENTRA_IsSsprCapable            = $mf.ENTRA_IsSsprCapable
            ENTRA_IsSsprEnabled            = $mf.ENTRA_IsSsprEnabled
            ENTRA_MfaMethods               = $mf.ENTRA_MfaMethods
            ENTRA_MfaMethodCount           = $mf.ENTRA_MfaMethodCount
            ENTRA_MfaDefaultMethod         = $mf.ENTRA_MfaDefaultMethod
            ENTRA_MfaSystemPreferredMethods= $mf.ENTRA_MfaSystemPreferredMethods
            ENTRA_MfaPreferredSecondary    = $mf.ENTRA_MfaPreferredSecondary
            ENTRA_MfaLastUpdatedDateTime   = $mf.ENTRA_MfaLastUpdatedDateTime
            # #549 the user's authentication methods (GET /users/{id}/authentication/methods): was THIS user's list read
            # whole, and the verdict -- $null (unknown) unless it was
            ENTRA_AuthMethodsReadComplete  = if ($pw) { [bool]$pw.ReadComplete } else { $false }
            ENTRA_PasswordlessOnly         = if ($pw -and [bool]$pw.ReadComplete) { $pw.PasswordlessOnly } else { $null }
            # IdentityInfo (AD groups + Defender activity / risk signals)
            ENTRA_Groups                 = $adGroups
            # break-glass inputs of the profile's tier source: the extension attribute entry the user carries, the group names
            ENTRA_BreakGlassAttribute    = $bgMatch
            ENTRA_GroupNames             = $reachNames
            ENTRA_IsMFARegistered        = if ($ii) { [bool]$ii.IsMFARegistered } else { $null }
            ENTRA_IsServiceAccount       = if ($ii) { [bool]$ii.IsServiceAccount } else { $null }
            ENTRA_RiskLevel              = if ($ii) { [string]$ii.RiskLevel } else { $null }
            ENTRA_RiskState              = if ($ii) { [string]$ii.RiskState } else { $null }
            ENTRA_EntityRiskScore        = if ($ii) { $ii.EntityRiskScore } else { $null }
            ENTRA_BlastRadius            = if ($ii) { [string]$ii.BlastRadius } else { $null }
            ENTRA_InvestigationPriority  = if ($ii) { $ii.InvestigationPriority } else { $null }
            ENTRA_OnPremDN               = if ($ii) { [string]$ii.OnPremisesDistinguishedName } else { $null }
            ENTRA_LastSeenDate           = if ($ii) { $ii.LastSeenDate } else { $null }
            # sign-in activity + CSA tags
            ENTRA_LastSignInDateTime     = if ($lastSignIn) { $lastSignIn.ToString('o') } else { '' }
            ENTRA_LastSignInDays         = $lastSignInDays
            ENTRA_LastInteractiveSignIn  = if ($lastInteractive) { [string]$lastInteractive } else { '' }
            ENTRA_CustomSecurityAttributes = ($csa | ConvertTo-Json -Depth 6 -Compress)
            # Exposure Graph raw data blob (whole NodeProperties.rawData).
            # The schema-driven row builder walks paths declared in identity.schema.json
            # against this blob (source=exposureGraph + sourcePath=eg.node.NodeProperties.rawData.<path>).
            ENTRA_EgRawData              = $egRawData
        }
        # #899: the role lists above were kept from the stored record this run (only then is it said)
        if ($rolePartial) { $userRec['ENTRA_RoleReadPartial'] = $rolePartial }
        if ($roleRight) { $userRec['ENTRA_RoleRightMissing'] = $roleRight }
        if ($hiddenKept.ContainsKey([string]$u.id)) { $userRec['ENTRA_HiddenAdminKept'] = $true }
        $userRec
    }

    # #475 STREAMING (the discover phase of a run collected in parts): each page's users become records and go straight into
    # their parts -- the tenant's users are never all held. Invoke-SIDiscover decided the parts before this source ran.
    $stream = $global:SI_DiscoverStream
    if ($stream) {
        $onUsers = {
            param($PageRows)
            if (-not $streamState.Deleted) { Add-SIIdDuplicateWatch -Watch $userDupWatch -Rows @($PageRows) }
            # the people picker's names (active users only; reads the page, changes nothing)
            if (-not $streamState.Deleted -and $dirStore) { try { $null = Add-SIDirectoryNamePage -Store $dirStore -Objects @($PageRows) -Kind 'user' -Now $dirStart } catch { } }
            $batch = New-Object System.Collections.Generic.List[object]
            foreach ($su in $PageRows) {
                Add-SIFullSourceObject -SourceSystem 'entra-user' -Object $su -AnchorColumn 'EntraAccountObjectId' -AnchorValue ([string]$su.id)
                $su | Add-Member -NotePropertyName ENTRA_IsDeleted -NotePropertyValue ([bool]$streamState.Deleted) -Force
            }
            # #549 this page's kept users' sign-in methods (the detail read in the background), before their records are built
            $amW = [System.Diagnostics.Stopwatch]::StartNew()
            try { & $readAuthMethods @($PageRows) } catch { }
            Add-SIIdentityPhaseTotal -Phase 'users: sign-in methods (inside the user pages)' -Seconds $amW.Elapsed.TotalSeconds -Rows @($PageRows).Count -Calls 1
            $amW.Restart()
            foreach ($su in $PageRows) { $batch.Add((& $buildUser $su)) }
            Add-SIIdentityPhaseTotal -Phase 'users: records built (inside the user pages)' -Seconds $amW.Elapsed.TotalSeconds -Rows @($PageRows).Count
            $null = Add-SIDiscoverStreamAssets -Stream $stream -Assets $batch.ToArray()
        }
        $streamState = @{ Deleted = $false }
        $phPages = Start-SIIdentityPhase -Phase 'users: user pages (read + sign-in methods + records)'
        $page = Invoke-SIPagedRest -Url $url -Token $token -SourceLabel 'EntraUsers /users' -OnPage $onUsers
        $null = Write-SIIdDuplicateWarning $userDupWatch
        if (-not $page.Complete) {
            if (Get-Command -Name Add-SIDiscoveryNotWhole -ErrorAction SilentlyContinue) { Add-SIDiscoveryNotWhole -Text ('its answer stopped after {0} user(s): {1}' -f $page.Count, $page.Error) }
            Write-Warning ('EntraUsers: {0} -- continuing with {1} user(s) from {2} page(s); the run is NOT blocked.' -f $page.Error, $page.Count, $page.Pages)
        }
        $streamState.Deleted = $true
        Complete-SIDirectoryNamesOfCollection -Store $dirStore -Start $dirStart -UsersComplete ([bool]$page.Complete) -UsersCount ([int]$page.Count) -Token $token
        # LIST KEPT: the same properties as the active users (above), plus when the user was deleted
        $streamDeletedUrl = 'https://graph.microsoft.com/v1.0/directory/deletedItems/microsoft.graph.user?$select=id,displayName,userPrincipalName,accountEnabled,createdDateTime,deletedDateTime,jobTitle,department,onPremisesSyncEnabled,mail,userType&$top=999'
        $delPage = Invoke-SIPagedRest -Url $streamDeletedUrl -Token $token -SourceLabel 'EntraUsers /directory/deletedItems' -OnPage $onUsers
        if (-not $delPage.Complete) {
            Write-Warning ('EntraUsers: deletedItems incomplete -- {0} (likely permission gap; {1} soft-deleted user(s) loaded, active users unaffected).' -f $delPage.Error, $delPage.Count)
        }
        if ($global:SI_DiscoverStreamCounts) { $global:SI_DiscoverStreamCounts['EntraUsers'] = [int]$page.Count + [int]$delPage.Count }
        $null = Stop-SIIdentityPhase $phPages -Rows ([long]$page.Count + [long]$delPage.Count) -Detail ('{0} page(s)' -f ([int]$page.Pages + [int]$delPage.Pages))
        Write-SIIdentityPhaseTotals -Prefix 'users:'
        $null = Write-SIGraphRetrySummary
        # the one line: which mode ran, how many users came from the detail read in the background, how many are not read yet
        Write-SISignInMethodsSummary -Cache $signInCache
        Write-SIInfo ('[perms] EntraUsers: {0} user(s) + {1} soft-deleted streamed into {2} part(s), page by page' -f $page.Count, $delPage.Count, $stream.Parts)
        return
    }
    if (Test-SIFullAssetPropertiesOn) {
        # #412 full asset metadata: ONE wide pull -- the $select above UNION the user's other properties. The record below
        # reads the same fields from it, so the security record is unchanged.
        $page = Invoke-SIFullAwareGraphPull -SourceSystem 'entra-user' -SecurityUrl $url -Label 'EntraUsers /users' -Fetch { param($u, $l) Invoke-SIPagedRest -Url $u -Token $token -SourceLabel $l }
    } else {
        $page = Invoke-SIPagedRest -Url $url -Token $token -SourceLabel 'EntraUsers /users'
    }
    Add-SIIdDuplicateWatch -Watch $userDupWatch -Rows @($page.Rows); $null = Write-SIIdDuplicateWarning $userDupWatch
    # the people picker's names (the active users as Graph returned them; reads them, changes nothing), then the groups
    if ($dirStore) {
        try { $null = Add-SIDirectoryNamePage -Store $dirStore -Objects @($page.Rows) -Kind 'user' -Now $dirStart } catch { }
        Complete-SIDirectoryNamesOfCollection -Store $dirStore -Start $dirStart -UsersComplete ([bool]$page.Complete) -UsersCount (@($page.Rows).Count) -Token $token
    }
    foreach ($u in $page.Rows) {
        # the source's object, BEFORE SecurityInsight stamps its own ENTRA_IsDeleted on it (a no-op at the security level)
        Add-SIFullSourceObject -SourceSystem 'entra-user' -Object $u -AnchorColumn 'EntraAccountObjectId' -AnchorValue ([string]$u.id)
        # Stamp IsDeleted=$false on every active-user row so the column exists for
        # the deleted-user merge below (avoids null-vs-missing ambiguity downstream).
        $u | Add-Member -NotePropertyName ENTRA_IsDeleted -NotePropertyValue $false -Force
        [void]$rows.Add($u)
    }
    if (-not $page.Complete) {
        if (Get-Command -Name Add-SIDiscoveryNotWhole -ErrorAction SilentlyContinue) { Add-SIDiscoveryNotWhole -Text ('its answer stopped after {0} user(s): {1}' -f $page.Count, $page.Error) }
        Write-Warning ('EntraUsers: {0} -- continuing with {1} user(s) from {2} page(s); the run is NOT blocked.' -f `
            $page.Error, $rows.Count, $page.Pages)
    }

    # Deleted users -- /directory/deletedItems/microsoft.graph.user lists users
    # that have been soft-deleted in the last 30 days (Entra retention window).
    # EG retains identity nodes longer than Entra's active list, so without this
    # query we silently miss recently-deleted accounts that EG still tracks.
    # Permission required: User.Read.All AND Directory.AccessAsUser.All (or
    # Directory.ReadWrite.All for the tenant). Failure here is non-fatal --
    # active-user discovery already succeeded.
    # LIST KEPT: the same properties as the active users (above), plus when the user was deleted
    $deletedUrl = 'https://graph.microsoft.com/v1.0/directory/deletedItems/microsoft.graph.user?$select=id,displayName,userPrincipalName,accountEnabled,createdDateTime,deletedDateTime,jobTitle,department,onPremisesSyncEnabled,mail,userType&$top=999'
    $deletedCount = 0
    # Audit #4: same retry treatment. This block was already non-blocking (it warns
    # and keeps the active users), but a transient 429 still lost every soft-deleted
    # user; now it retries first and keeps whatever pages it did get.
    $delPage = Invoke-SIPagedRest -Url $deletedUrl -Token $token -SourceLabel 'EntraUsers /directory/deletedItems'
    foreach ($u in $delPage.Rows) {
        # a soft-deleted user is kept as the deletedItems call returned it (that call is unchanged at both levels)
        Add-SIFullSourceObject -SourceSystem 'entra-user' -Object $u -AnchorColumn 'EntraAccountObjectId' -AnchorValue ([string]$u.id)
        $u | Add-Member -NotePropertyName ENTRA_IsDeleted -NotePropertyValue $true -Force
        [void]$rows.Add($u)
        $deletedCount++
    }
    if (-not $delPage.Complete) {
        Write-Warning ('EntraUsers: deletedItems incomplete -- {0} (likely permission gap; {1} soft-deleted user(s) loaded, active users unaffected).' -f `
            $delPage.Error, $deletedCount)
    }
    if ($deletedCount -gt 0) {
        Write-SIInfo ('[perms] EntraUsers: included {0} soft-deleted user(s) from /directory/deletedItems' -f $deletedCount)
    }

    # #549 the kept users' sign-in methods (the detail read in the background), before their records are built (soft-deleted users are left out by the selection)
    $ph = Start-SIIdentityPhase -Phase 'users: sign-in methods'
    try { & $readAuthMethods $rows.ToArray() } catch { }
    $null = Stop-SIIdentityPhase $ph -Rows ([long]$rows.Count)
    $null = Write-SIGraphRetrySummary
    # the one line: which mode ran, how many users came from the detail read in the background, how many are not read yet
    Write-SISignInMethodsSummary -Cache $signInCache

    $_total = $rows.Count; $_i = 0
    Reset-SIProgress -Label 'EntraUsers' -ErrorAction SilentlyContinue
    foreach ($u in $rows) {
        $_i++
        try { Write-SIProgress -Label 'EntraUsers' -Index $_i -Total $_total } catch { }
        & $buildUser $u
    }
}
