#Requires -Version 5.1
<#
    THE CI IN RISK ANALYSIS'S KUSTO (REQUIREMENTS #505, V3-DATA-MODEL 2.10 / 2.19 / 2.21) -- the ONE definition of how a
    report reads its assets from SI_CI_CL. Every report carries one or both blocks below, verbatim, between its markers;
    the engine regenerates them at run time with the install's SI_ActiveStaleDays (the copy in the YAML is the 30-day
    default, so the query also runs pasted into the portal). tests/pester/SIv3-RaReadsCi.Tests.ps1 fails when a report's
    copy differs from what this file generates.

      _ciLink   one row per LINK KEY -- every id of every object linked to a CI (si_linked_objects + the si_link_* primary
                columns), lower-case, no SI prefix -- with the CI's context. A provider finding is tied to its CI with
                `join kind=leftouter (_ciLink) on $left.<provider id> == $right._ciKey`, never on AadDeviceId, SI_AssetId
                or a name. One key = one CI (the newest build wins a key two CIs claim), so the join cannot fan out.
                Columns: _ciKey, si_ci_id, si_class, si_asset_name, si_tier, si_tier_set_by, si_cmdb_id, si_cmdb_name,
                si_cmdb_criticality, si_cmdb_data_sensitivity, si_criticality_factor, si_rf_p, si_rf_c, si_stale_,
                si_in_scope_ (the report's scope AND not a stale record's key -- a not_seen / gone link of a provider
                the CI has a current link of, so a rebuilt server's old Defender record keeps nothing open on the CI).
                An optional class filter keeps the inlined copy small (the hybrid path inlines it into advanced hunting,
                bucketed on _ciKey -- the report's DeviceKey must be the same provider id for the buckets to align).
      _ciAsset  one row per CI with every SI field Risk Analysis reads ($script:RACiAssetFields) -- for the reports
                whose finding IS a property of the asset (an identity without MFA, a stale account ...). Log Analytics
                only (those reports read no advanced hunting table).

    Both: the CI SET = the CIs with a row in the newest build; a CI's properties = its latest FULL row within the stale
    days (a 'seen' row only says the CI still exists); si_stale_ = no source saw it within the stale days (the newest
    si_last_seen). A table without si_row_kind = every row full.
    si_rf_p / si_rf_c = the ids of the CI's production asset risk factors with impact > 0, by axis
    (data-model/risk-factors.locked.json) -- a report's RF_P_* / RF_C_* for an asset factor is
    `iff(set_has_element(si_rf_p, "<factor id>"), 1, 0)`, never its own provider-column expression.

    KQL rules: no // comment inside an argument list, no colon in a // comment, one `let` per block, no `;` inside it (the
    hybrid pre-fetcher cuts a binding at its first `;`). PowerShell 5.1.
#>

$script:RACiLinkBegin  = '//__SI_CI_LINK_BEGIN__'
$script:RACiLinkEnd    = '//__SI_CI_LINK_END__'
$script:RACiAssetBegin = '//__SI_CI_ASSET_BEGIN__'
$script:RACiAssetEnd   = '//__SI_CI_ASSET_END__'
# #675 _subTierG -- one row per SUBSCRIPTION with the tier of its most critical CI (a CI with any link key under
# /subscriptions/<id>/...), read from SI_CI_CL on its own. It used to be computed from _ciLink, which the hybrid path cuts
# per query slice on _ciKey: a slice then saw only its own share of a subscription's CIs, and a subscription-level row got
# the minimum over that share -- a less critical tier than the subscription has. As its own lookup it is read once per run
# and, keyed on nothing the slices are cut on, copied whole into every slice (a handful of rows: one per subscription).
$script:RACiSubTierBegin = '//__SI_CI_SUBTIER_BEGIN__'
$script:RACiSubTierEnd   = '//__SI_CI_SUBTIER_END__'
# #677 _ciPeer -- the CI of the OTHER asset of a row (the device a user signs in to, the Azure target of a device's path):
# the same CIs and the same "one CI per link key" rule as _ciLink, with its own column names (_peerKey, peer_*). _ciLink is
# cut per query slice on _ciKey, and the slices of these reports are cut on the row's OWN asset -- so the other asset's CI
# row sat in the slice its own key hashes to, and in every other slice the row lost its tier, CMDB values and factors.
# _peerKey is not a key the engine cuts on (Get-SICLBucketKey), so the lookup travels whole while it fits; the reports
# declare it under LookupNeededKeys, so when it does not fit each slice gets only the rows its own rows can match.
$script:RACiPeerBegin = '//__SI_CI_PEER_BEGIN__'
$script:RACiPeerEnd   = '//__SI_CI_PEER_END__'

# The SI fields the asset block carries (name -> catalog type). Every one is in data-model/field-catalog.locked.json and
# in the SI_CI_CL full row (engine/data-model/SI-CiBuildSql.ps1, $script:SICiPostFields) -- the guard test checks both.
$script:RACiAssetFields = [ordered]@{
    si_class = 'string'
    si_asset_name = 'string'
    si_asset_type = 'string'
    si_display_name = 'string'
    si_tier = 'int'
    si_tier_set_by = 'string'
    si_tier_reason = 'string'
    si_cmdb_id = 'string'
    si_cmdb_name = 'string'
    si_cmdb_criticality = 'string'
    si_cmdb_data_sensitivity = 'string'
    si_criticality_factor = 'real'
    si_link_mde = 'string'
    si_link_entra = 'string'
    si_link_azure = 'string'
    si_link_eg = 'string'
    si_link_ad = 'string'
    si_link_intune = 'string'
    si_link_shodan = 'string'
    si_tags = 'dynamic'
    si_hostname = 'string'
    si_hostnames = 'dynamic'
    si_ip_address = 'string'
    si_identity_type = 'string'
    si_upn = 'string'
    si_account_enabled = 'bool'
    si_is_external = 'bool'
    si_external_user_state = 'string'
    si_mfa_registered = 'bool'
    si_created = 'datetime'
    si_last_sign_in = 'datetime'
    si_password_last_changed = 'datetime'
    si_leave_date = 'datetime'
    si_onprem_synced = 'bool'
    # #546 field authority by identity origin: the origin, and the fields the CI build could not decide (a report reads an
    # undecided value as unknown -- null -- never as a finding)
    si_identity_origin = 'string'
    si_unknown_fields = 'dynamic'
    si_org_department = 'string'
    si_country = 'string'
    si_employee_type = 'string'
    si_entra_roles_permanent = 'dynamic'
    si_entra_roles_eligible = 'dynamic'
    si_privilege_tier_permanent = 'int'
    si_privilege_tier_eligible = 'int'
    si_azure_role_assignments = 'dynamic'
    si_app_permissions = 'dynamic'
    si_group_memberships = 'dynamic'
    si_ad_critical_groups = 'dynamic'
    si_custom_security_attributes = 'dynamic'
    si_is_break_glass = 'bool'
    si_sp_type = 'string'
    si_app_id = 'string'
    si_publisher_name = 'string'
    si_publisher_verified = 'bool'
    si_app_owner_org_id = 'string'
    si_is_multitenant_app = 'bool'
    si_is_third_party_multitenant = 'bool'
    si_is_orphan_sp = 'bool'
    si_credential_expiry_days = 'int'
    si_high_risk_permission_grant = 'bool'
    si_owner = 'string'
    si_mdi_risk_state = 'string'
    si_mdi_blast_radius = 'string'
    si_is_sensitive_account = 'bool'
    si_has_leaked_credentials = 'bool'
    si_is_compromised_recently = 'bool'
    si_machine_risk = 'string'
    si_ms_criticality = 'string'
    si_internet_exposed = 'bool'
    si_open_ports = 'dynamic'
    si_open_port_count = 'int'
    si_vulns = 'dynamic'
    si_max_cvss = 'real'
    si_isp = 'string'
    si_org_name = 'string'
    si_os_platform = 'string'
    si_os_version = 'string'
    si_exposure_level = 'string'
    si_is_excluded = 'bool'
    si_excluded_reason = 'string'
    si_is_shadow_admin = 'bool'
    si_is_service_account = 'bool'
    si_password_never_expires = 'bool'
    si_passwordless_only = 'bool'
    si_mdi_investigation_priority_pct = 'int'
    # rich context, identity (one block): the owners with their sign-in names, the credential list and what to do about
    # it (the finding's how-to-fix names the secret, its expiry and its last use), a managed identity's resource, how a
    # role is held, MFA strength, Conditional Access and Identity Protection
    si_owner_upns = 'dynamic'
    # each owner with where they own (service principal / application / both) -- the owner-mismatch report compares the sides
    si_owners = 'dynamic'
    si_credentials = 'dynamic'
    si_credential_fix = 'string'
    si_attached_resource = 'string'
    si_role_paths = 'dynamic'
    si_mfa_strength = 'string'
    si_ca_mfa_enforced = 'bool'
    si_entra_risk_level = 'string'
    # the level inside Tier 0 (1 tenant-wide, 2 on an administrative unit or one object only) in words, and why an
    # account is break-glass
    si_privilege_tier_level = 'int'
    si_privilege_tier_level_text = 'string'
    si_break_glass_reason = 'string'
    # the last on-premises logon Defender for Identity saw (30 days): evidence of activity the inactivity reports take with
    # si_last_sign_in -- a sign-in any source saw proves the account active, even where the CI could not decide the last
    # sign-in (si_unknown_fields)
    si_onprem_last_logon = 'datetime'
}

function Get-RACiKqlCast {
    <# PURE. The typed read of one SI_CI_CL column (column_ifexists keeps a report valid before the column's first row). #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Type)
    switch ($Type) {
        'bool'     { return ('tobool(column_ifexists("{0}", bool(null)))' -f $Name) }
        'int'      { return ('toint(column_ifexists("{0}", int(null)))' -f $Name) }
        'real'     { return ('todouble(column_ifexists("{0}", real(null)))' -f $Name) }
        'datetime' { return ('todatetime(column_ifexists("{0}", datetime(null)))' -f $Name) }
        'dynamic'  { return ('todynamic(column_ifexists("{0}", dynamic(null)))' -f $Name) }
        default    { return ('tostring(column_ifexists("{0}", ""))' -f $Name) }
    }
}

function Get-RACiRoleFilterLine {
    <#
        PURE. The line that lets a report about ONE Entra role build its asset list only for the ids that can be in it: the ids
        that hold the role (permanent or eligible) in ANY row of the window. '' without a role. It never decides who is listed
        -- the newest row, the newest build, the class, the scope and the report's own role test do that after it, on ALL rows
        of those ids. An id with the role in its newest row has it in a row of the window, so none is lost; an id that lost
        the role since goes on to the newest-row test and falls there, as without the line.
    #>
    param([AllowEmptyString()][string]$RoleInAnyRow = '', [int]$StaleDays = 30)
    if (-not $RoleInAnyRow) { return '' }
    if ($RoleInAnyRow -notmatch '^[A-Za-z][A-Za-z0-9 ._-]{0,79}$') { throw 'a role name may hold letters, digits, spaces, dots, dashes and underscores only' }
    return ("`n        | where _ciId in (SI_CI_CL | where TimeGenerated > ago({0}d) | where tostring(column_ifexists(""si_entra_roles_permanent"", dynamic(null))) has ""{1}"" or tostring(column_ifexists(""si_entra_roles_eligible"", dynamic(null))) has ""{1}"" | summarize by _ciWithRole = tostring(si_ci_id))" -f $StaleDays, $RoleInAnyRow)
}

function Get-RACiBlockRole {
    <# PURE. The role a block's id filter was written with (Get-RACiRoleFilterLine), '' without one -- kept when the block is regenerated. #>
    param([string]$Block)
    $m = [regex]::Match([string]$Block, '(?m)^[ \t]*\| where _ciId in \(SI_CI_CL [^\r\n]*"si_entra_roles_permanent"[^\r\n]*? has "(?<r>[^"\r\n]+)"[^\r\n]*_ciWithRole = ')
    if ($m.Success) { return $m.Groups['r'].Value }
    return ''
}

function Get-RACiBlockPeerFactor {
    <# PURE. The factor id a peer block is limited to (-PeerFactor), '' without one -- kept when the block is regenerated. #>
    param([string]$Block)
    $m = [regex]::Match([string]$Block, '(?m)^[ \t]*\| where set_has_element\(si_rf_p, "(?<f>[a-z][a-z0-9_]*)"\)(?: or _ciNotRead)?[ \t]*\r?\n[ \t]*\| project _peerKey = _ciKey')
    if ($m.Success) { return $m.Groups['f'].Value }
    return ''
}

function Get-RACiOpenRightLines {
    <#
        PURE. What is NOT KNOWN about the power of an account, as columns of a CI block -- for a report about privileged
        accounts, which leaves an account out only when it is proven harmless. '' without -OpenRight. Each column is a text
        for the reader (the report's Impact), empty when nothing is open. A tier that a person set by hand is known.
        -OpenRight tier: from the claims on the CI's tier (si_tier_claims, engine/data-model/SI-CiRules.ps1)
          si_role_open_         an Entra role that the tier lists do not name
          si_role_always_open_  the same, for a role that is always on
          si_role_request_open_ the same, for a role that can be asked for
          si_permission_open_   an application permission that the tier lists do not name
          si_permission_not_read_  an application whose permissions could not be read: only by the mark that a failed read leaves
                                (si_permissions_not_read). An empty list or an empty high-risk answer is not that
          si_tier_open_         any of these, an Azure role on a subscription or higher that the tier lists do not name or
                                that has no readable name, permissions that were not read, or no tier at all
        -OpenRight role: also from the roles themselves, for a report that asks about the ROLE: the three role columns also
          speak when an account holds a role without a tier, or when it has no tier and no role list was read. An empty list
          was read, so an account without any role stays out. (Such a report counts as one that reads roles: Get-RARoleReadReports.)
    #>
    param([ValidateSet('', 'tier', 'role')][string]$OpenRight = '')
    if (-not $OpenRight) { return '' }
    $more = 'so it may have more power than its tier says'
    $role = "Level of its role not known -- the account holds an Entra role that the tier lists do not name, $more"
    $azure = "Level of its role not known -- the account holds an Azure role on a subscription or higher that the tier lists do not name or whose name could not be read, $more"
    $permission = "Level of its permission not known -- the application holds a permission that the tier lists do not name, $more"
    $noTier = "Level of its role not known -- the account holds an Entra role without a tier, $more"
    $unread = 'Privilege not readable -- SI could not read this account, so it may be a normal user'
    $notRead = "Privilege not readable -- SI could not read this application's permissions"
    $lines = @"

        | extend _ciByHand = tostring(column_ifexists("si_tier_set_by", "")) == "override", _ciUntiered = isnull(toint(column_ifexists("si_tier", int(null)))), _ciClaimText = tostring(column_ifexists("si_tier_claims", dynamic(null)))
        | extend _ciClaims = todynamic(iff(not(_ciByHand) and _ciClaimText contains "-unknown", _ciClaimText, "[]"))
        | extend _ciClaims = iff(gettype(_ciClaims) == "array", _ciClaims, pack_array(_ciClaims))
        | mv-apply _ciClaim = _ciClaims to typeof(dynamic) on (
            summarize _ciOpen = make_set_if(tostring(_ciClaim.rule), tobool(_ciClaim.admissible) == true),
                      _ciOpenRoles = make_list_if(tostring(_ciClaim.matched), tostring(_ciClaim.rule) == "identity-privilege/entra-role-unknown")
          )
        | extend si_role_open_ = iff(set_has_element(_ciOpen, "identity-privilege/entra-role-unknown"), "$role", ""),
                 si_permission_open_ = iff(set_has_element(_ciOpen, "identity-privilege/app-permission-unknown"), "$permission", ""),
                 si_permission_not_read_ = iff(tobool(column_ifexists("si_permissions_not_read", bool(null))) == true, "$notRead", "")
        | extend si_role_request_open_ = iff(tostring(_ciOpenRoles) contains "entra roles permanent " and tostring(_ciOpenRoles) !contains "entra roles eligible ", "", si_role_open_)
        | extend si_role_always_open_ = iff(tostring(_ciOpenRoles) contains "entra roles eligible " and tostring(_ciOpenRoles) !contains "entra roles permanent ", "", si_role_open_)
        | extend si_tier_open_ = case(_ciByHand, "", _ciUntiered, "$unread", isnotempty(si_role_open_), si_role_open_,
                 set_has_element(_ciOpen, "identity-privilege/azure-role-unknown"), "$azure", isnotempty(si_permission_open_), si_permission_open_, si_permission_not_read_)
"@
    if ($OpenRight -eq 'role') {
        # a list as text without its brackets, quotes and spaces: '' = an empty list or no value at all
        $lines += @'

        | extend _ciAlways = tostring(column_ifexists("si_entra_roles_permanent", dynamic(null))), _ciOnRequest = tostring(column_ifexists("si_entra_roles_eligible", dynamic(null)))
        | extend _ciAlwaysNoTier = trim(@'[\s\[\]"]+', _ciAlways) !in ("", "null") and isnull(toint(column_ifexists("si_privilege_tier_permanent", int(null)))),
                 _ciOnRequestNoTier = trim(@'[\s\[\]"]+', _ciOnRequest) !in ("", "null") and isnull(toint(column_ifexists("si_privilege_tier_eligible", int(null))))

'@.TrimEnd() + @"

        | extend si_role_always_open_ = case(_ciByHand, "", isnotempty(si_role_always_open_), si_role_always_open_, _ciAlwaysNoTier, "$noTier",
                 _ciUntiered and _ciAlways in ("", "null"), "$unread", ""),
                 si_role_request_open_ = case(_ciByHand, "", isnotempty(si_role_request_open_), si_role_request_open_, _ciOnRequestNoTier, "$noTier",
                 _ciUntiered and _ciOnRequest in ("", "null"), "$unread", ""),
                 si_role_open_ = case(_ciByHand, "", isnotempty(si_role_open_), si_role_open_, _ciAlwaysNoTier or _ciOnRequestNoTier, "$noTier",
                 _ciUntiered and _ciAlways in ("", "null") and _ciOnRequest in ("", "null"), "$unread", "")
"@
    }
    return ($lines -replace "`r", '')
}

function Get-RACiBlockOpenRight {
    <# PURE. What a block says about unknown rights (-OpenRight), '' when it says nothing -- kept when the block is regenerated. #>
    param([string]$Block)
    if (-not [regex]::IsMatch([string]$Block, '\bsi_tier_open_ = ')) { return '' }
    if ([regex]::IsMatch([string]$Block, '\b_ciAlwaysNoTier = ')) { return 'role' }
    return 'tier'
}

function Get-RACiKqlCore {
    <#
        PURE. The shared head of both blocks: the current CIs, each with its latest full row, its liveness and its factor
        ids. -FactorSet (#541): the report's factor set (RA-ScopePreamble.ps1, Get-RAReportFactorSet) -- si_rf_p / si_rf_c
        keep only those factors, so a report is fed exactly the factors that fit its subject. Empty = every factor.
        -FactorNames (owner 2026-10-10, "catalog display names"): factor id -> the catalog's name; si_rf_names_ = the
        names of si_rf_p's factors (the id where the catalog has no name) -- what a report SHOWS; the ids stay for machines.
    #>
    param([int]$StaleDays = 30, [string[]]$Classes = @(), [AllowEmptyCollection()][string[]]$FactorSet = @(), [hashtable]$FactorNames = @{},
          [AllowEmptyString()][string]$RoleInAnyRow = '')
    $d = '{0}d' -f $StaleDays
    $roleOnly = Get-RACiRoleFilterLine -RoleInAnyRow $RoleInAnyRow -StaleDays $StaleDays
    $cls = ''
    if (@($Classes | Where-Object { $_ }).Count -gt 0) { $cls = "`n        | where tostring(si_class) in (" + ((@($Classes | Where-Object { $_ }) | ForEach-Object { '"' + $_ + '"' }) -join ', ') + ')' }
    $fs = ''
    $set = @($FactorSet | Where-Object { $_ -and [string]$_ -match '^[a-z][a-z0-9_]{0,60}$' } | Sort-Object -Unique)
    if ($set.Count -gt 0) {
        $dyn = 'dynamic([' + (($set | ForEach-Object { '"' + $_ + '"' }) -join ', ') + '])'
        $fs = "`n        | extend si_rf_p = set_intersect(si_rf_p, $dyn), si_rf_c = set_intersect(si_rf_c, $dyn)"
    }
    $names = ConvertTo-RACiNameBag -FactorNames $FactorNames -FactorSet $set
    $fs += "`n        | extend _ciRfNames = $names" +
           "`n        | mv-apply _ciRfN = si_rf_p to typeof(string) on (summarize si_rf_names_ = make_list(iff(isempty(tostring(_ciRfNames[_ciRfN])), _ciRfN, tostring(_ciRfNames[_ciRfN]))))"
    return @"
        SI_CI_CL
        | where TimeGenerated > ago($d)
        | extend _ciId = tostring(si_ci_id), _ciT = todatetime(si_collection_time), _ciKind = tostring(column_ifexists("si_row_kind", ""))
        | where isnotempty(_ciId)$roleOnly
        | summarize _ciBuild = max(_ciT), _ciSeen = max(todatetime(column_ifexists("si_last_seen", datetime(null)))), arg_max(iff(_ciKind == "seen", datetime(1900-01-01), _ciT), *) by _ciId
        | where _ciKind != "seen"
        | where _ciBuild == toscalar(SI_CI_CL | where TimeGenerated > ago($d) | summarize max(todatetime(si_collection_time)))$cls
        | mv-apply _ciRf = todynamic(column_ifexists("si_risk_factors", dynamic([]))) to typeof(dynamic) on (
            summarize si_rf_p = make_set_if(tostring(_ciRf.id), tostring(_ciRf.axis) == "probability" and tostring(_ciRf.stage) in ("production", "") and todouble(_ciRf.impact) > 0),
                      si_rf_c = make_set_if(tostring(_ciRf.id), tostring(_ciRf.axis) == "consequence" and tostring(_ciRf.stage) in ("production", "") and todouble(_ciRf.impact) > 0)
          )$fs
        | extend si_stale_ = isnotnull(_ciSeen) and _ciSeen < ago($d), si_last_seen_ = _ciSeen, si_tags_ = tolower(tostring(column_ifexists("si_tags", dynamic(null))))
"@
}

function Get-RACiKqlBlock {
    <#
    .SYNOPSIS  PURE. One canonical CI block, markers included: -Kind link (_ciLink), asset (_ciAsset), subtier (_subTierG,
               #675) or peer (_ciPeer, #677 -- the other asset's CI of a row sliced on its own asset).
    .PARAMETER Classes         optional si_class filter (device / identity / cloud_resource / public_ip)
    .PARAMETER FactorSet       the report's factor set (#541) -- si_rf_p / si_rf_c restricted to it
    .PARAMETER ScopePredicate  the report's in-scope test of a CI (#541, RA-ScopePreamble.ps1 Get-RAScopeCiPredicate):
                               _ciAsset keeps the CIs it accepts; _ciLink carries it as si_in_scope_ (the report keeps
                               coalesce(si_in_scope_, true) after its join). Empty / 'true' = no scope line. _ciLink /
                               _ciPeer always carry si_in_scope_ / peer_in_scope: the scope AND not a stale record's key.
    .PARAMETER RoleInAnyRow    asset only: the list is built only for the ids that hold this Entra role in any row of the
                               window (Get-RACiRoleFilterLine) -- for a report that lists the holders of that one role
    .PARAMETER OpenRight       asset and link: the columns that say what is not known about an account's power
                               (Get-RACiOpenRightLines) -- for a report about privileged accounts
    .PARAMETER PeerFactor      peer only: the lookup holds only the CIs with this factor id (after one CI per key is chosen,
                               so a key keeps the CI it had) -- for a report that keeps a row only when its peer has the factor.
                               internet_exposed: also the CIs of which it could not be read (peer_exposure_not_read)
    #>
    param([Parameter(Mandatory)][ValidateSet('link', 'asset', 'subtier', 'peer')][string]$Kind, [int]$StaleDays = 30, [string[]]$Classes = @(),
          [AllowEmptyCollection()][string[]]$FactorSet = @(), [AllowEmptyString()][string]$ScopePredicate = '', [hashtable]$FactorNames = @{},
          [AllowEmptyString()][string]$RoleInAnyRow = '', [AllowEmptyString()][string]$PeerFactor = '', [ValidateSet('', 'tier', 'role')][string]$OpenRight = '')
    if ($StaleDays -le 0) { $StaleDays = 30 }
    if ($PeerFactor -and $Kind -ne 'peer') { throw 'the factor filter is for the peer lookup only' }
    if ($PeerFactor -and $PeerFactor -notmatch '^[a-z][a-z0-9_]{0,60}$') { throw 'a factor id holds lower-case letters, digits and underscores only' }
    if ($RoleInAnyRow -and $Kind -ne 'asset') { throw 'the role filter is for the asset list only (a lookup must hold every CI a finding can match)' }
    if ($OpenRight -and $Kind -notin 'asset', 'link') { throw 'what is not known about an account is for the asset list and the link lookup only' }
    if ($ScopePredicate -match '[;\r\n]') { throw 'a scope predicate may not contain a semicolon or a line break (the hybrid path cuts a CI block at its first semicolon)' }
    if ($Kind -eq 'subtier') {
        # #675: the same CI set and the same "one CI per link key" rule as _ciLink (so the tier is the one an unsliced
        # query gave), restricted to the keys under a subscription, then the most critical tier per subscription. No
        # factor set and no scope line: neither changes a tier.
        $d = '{0}d' -f $StaleDays
        $cls = ''
        if (@($Classes | Where-Object { $_ }).Count -gt 0) { $cls = "`n        | where tostring(si_class) in (" + ((@($Classes | Where-Object { $_ }) | ForEach-Object { '"' + $_ + '"' }) -join ', ') + ')' }
        $keysS = @('si_link_mde', 'si_link_entra', 'si_link_azure', 'si_link_eg', 'si_link_ad', 'si_link_intune') | ForEach-Object { 'tolower(tostring(column_ifexists("{0}", "")))' -f $_ }
        return @"
$($script:RACiSubTierBegin)
    let _subTierG =
        SI_CI_CL
        | where TimeGenerated > ago($d)
        | extend _ciId = tostring(si_ci_id), _ciT = todatetime(si_collection_time), _ciKind = tostring(column_ifexists("si_row_kind", ""))
        | where isnotempty(_ciId)
        | summarize _ciBuild = max(_ciT), arg_max(iff(_ciKind == "seen", datetime(1900-01-01), _ciT), *) by _ciId
        | where _ciKind != "seen"
        | where _ciBuild == toscalar(SI_CI_CL | where TimeGenerated > ago($d) | summarize max(todatetime(si_collection_time)))$cls
        | extend _ciKeys = set_union(extract_all(@'"id"\s*:\s*"([^"]+)"', tolower(tostring(column_ifexists("si_linked_objects", dynamic([]))))), pack_array($($keysS -join ', ')))
        | mv-expand _ciKey = _ciKeys to typeof(string)
        | where _ciKey startswith "/subscriptions/"
        | summarize arg_max(_ciBuild, *) by _ciKey
        | extend _sub = tostring(split(_ciKey, "/")[2])
        | where isnotempty(_sub)
        | summarize Tier_BySub = min(toint(column_ifexists("si_tier", int(null)))) by _sub;
$($script:RACiSubTierEnd)
"@
    }
    $core = Get-RACiKqlCore -StaleDays $StaleDays -Classes $Classes -FactorSet $FactorSet -FactorNames $FactorNames -RoleInAnyRow $RoleInAnyRow
    $open = Get-RACiOpenRightLines -OpenRight $OpenRight
    $openCols = ''; if ($open) { $openCols = ', si_tier_open_, si_role_open_, si_role_always_open_, si_role_request_open_, si_permission_open_, si_permission_not_read_' }
    $hasScope = ($ScopePredicate -and $ScopePredicate.Trim() -ne 'true')
    # A STALE RECORD'S KEY IS OUT OF SCOPE (a CI with two Defender device records -- a rebuilt server: its old record, not
    # seen for longer than the not-seen window, kept the vulnerabilities the current record no longer has open on the CI).
    # Per CI, from si_linked_objects' state (SI-CiBuildSql.ps1 posts it): _ciLive = the providers with a CURRENT link
    # (active or frozen -- the CI build's primary rank), _ciOld = each not_seen / gone link's id -> its provider. A key is
    # OFF when its link is stale AND its provider has a current link: the finding is then not the CI's (the key stays, so
    # a finding on it never falls back to an orphan row of its own -- the report's coalesce(si_in_scope_, true) drops it).
    # A provider with no current link keeps every key (a device off for a while keeps its findings), and a link without a
    # state (a row posted before) is never off -- as before.
    $staleApply = "`n        | mv-apply _ciLo = todynamic(column_ifexists(""si_linked_objects"", dynamic([]))) to typeof(dynamic) on (" +
                  "`n            summarize _ciLive = make_set_if(tostring(_ciLo.provider), tostring(_ciLo.state) in (""active"", ""frozen""))," +
                  "`n                      _ciOld = make_bag_if(bag_pack(tolower(tostring(_ciLo.id)), tostring(_ciLo.provider)), tostring(_ciLo.state) in (""not_seen"", ""gone""))" +
                  "`n          )"
    $staleOff = "`n        | extend _ciOff = set_has_element(_ciLive, tostring(_ciOld[_ciKey]))"
    $inScope = 'not(_ciOff)'; if ($hasScope) { $inScope = 'si_in_scope_ and not(_ciOff)' }
    if ($Kind -eq 'link') {
        $keys = @('si_link_mde', 'si_link_entra', 'si_link_azure', 'si_link_eg', 'si_link_ad', 'si_link_intune') | ForEach-Object { 'tolower(tostring(column_ifexists("{0}", "")))' -f $_ }
        $scopeLine = ''
        if ($hasScope) { $scopeLine = "`n        | extend si_in_scope_ = $ScopePredicate" }
        $scopeCol = ', si_in_scope_ = ' + $inScope
        return @"
$($script:RACiLinkBegin)
    let _ciLink =
$core$open$scopeLine$staleApply
        | extend _ciKeys = set_union(extract_all(@'"id"\s*:\s*"([^"]+)"', tolower(tostring(column_ifexists("si_linked_objects", dynamic([]))))), pack_array($($keys -join ', ')))
        | mv-expand _ciKey = _ciKeys to typeof(string)
        | where isnotempty(_ciKey)$staleOff
        | summarize arg_max(_ciBuild, *) by _ciKey
        | project _ciKey, si_ci_id = _ciId, si_class = tostring(si_class), si_asset_name = tostring(si_asset_name),
                  si_tier = toint(column_ifexists("si_tier", int(null))), si_tier_set_by = tostring(column_ifexists("si_tier_set_by", "")),
                  si_cmdb_id = tostring(column_ifexists("si_cmdb_id", "")), si_cmdb_name = tostring(column_ifexists("si_cmdb_name", "")),
                  si_cmdb_criticality = tostring(column_ifexists("si_cmdb_criticality", "")), si_cmdb_data_sensitivity = tostring(column_ifexists("si_cmdb_data_sensitivity", "")),
                  si_criticality_factor = todouble(column_ifexists("si_criticality_factor", real(null))), si_rf_p, si_rf_c, si_rf_names_, si_stale_, si_tags_$openCols$scopeCol;
$($script:RACiLinkEnd)
"@
    }
    if ($Kind -eq 'peer') {
        # #677: the link block's CIs and keys, a lean projection under names the slice cut does not key on
        $keys = @('si_link_mde', 'si_link_entra', 'si_link_azure', 'si_link_eg', 'si_link_ad', 'si_link_intune') | ForEach-Object { 'tolower(tostring(column_ifexists("{0}", "")))' -f $_ }
        # the same stale-record rule as the link block: a report that keeps coalesce(peer_in_scope ...) drops the other
        # asset's stale key (an attack path to a rebuilt server's old record)
        $scopeLine = ''
        if ($hasScope) { $scopeLine = "`n        | extend si_in_scope_ = $ScopePredicate" }
        $scopeCol = ', peer_in_scope = ' + $inScope
        $factorOnly = ''; if ($PeerFactor) { $factorOnly = "`n        | where set_has_element(si_rf_p, ""$PeerFactor"")" }
        # a machine of which it could not be read whether it is open to the internet stays in the lookup, and says so. Only the mark counts: an
        # empty answer is not the same. One that Defender no longer lists is left out, as when findings are closed (SI-LeftOut.ps1)
        if ($PeerFactor -eq 'internet_exposed') {
            $factorOnly = "`n        | extend _ciNotRead = coalesce(tobool(todynamic(tostring(column_ifexists(""si_internet_exposed_detail"", """"))).NotRead), false) and not(set_has_element(si_rf_p, ""internet_exposed"")) and (set_has_element(_ciLive, ""mde"") or not(tostring(_ciOld) contains ""\""mde\""""))$factorOnly or _ciNotRead"
            $scopeCol += ', peer_exposure_not_read = _ciNotRead'
        }
        return @"
$($script:RACiPeerBegin)
    let _ciPeer =
$core$scopeLine$staleApply
        | extend _ciKeys = set_union(extract_all(@'"id"\s*:\s*"([^"]+)"', tolower(tostring(column_ifexists("si_linked_objects", dynamic([]))))), pack_array($($keys -join ', ')))
        | mv-expand _ciKey = _ciKeys to typeof(string)
        | where isnotempty(_ciKey)$staleOff
        | summarize arg_max(_ciBuild, *) by _ciKey$factorOnly
        | project _peerKey = _ciKey, peer_ci_id = _ciId, peer_tier = toint(column_ifexists("si_tier", int(null))),
                  peer_cmdb_id = tostring(column_ifexists("si_cmdb_id", "")), peer_cmdb_name = tostring(column_ifexists("si_cmdb_name", "")),
                  peer_cmdb_criticality = tostring(column_ifexists("si_cmdb_criticality", "")), peer_cmdb_data_sensitivity = tostring(column_ifexists("si_cmdb_data_sensitivity", "")),
                  peer_rf_p = si_rf_p, peer_rf_names = si_rf_names_$scopeCol;
$($script:RACiPeerEnd)
"@
    }
    $cols = New-Object System.Collections.Generic.List[string]
    foreach ($k in $script:RACiAssetFields.Keys) {
        if ($k -eq 'si_class' -or $k -eq 'si_asset_name') { $cols.Add(('{0} = tostring({0})' -f $k)); continue }
        $cols.Add(('{0} = {1}' -f $k, (Get-RACiKqlCast -Name $k -Type ([string]$script:RACiAssetFields[$k]))))
    }
    $proj = New-Object System.Text.StringBuilder
    if ($hasScope) { [void]$proj.AppendLine('        | where ' + $ScopePredicate) }
    $line = '        | project si_ci_id = _ciId'
    foreach ($c in $cols) {
        if (($line.Length + $c.Length + 2) -gt 150) { [void]$proj.AppendLine($line + ','); $line = '                  ' + $c }
        else { $line = $line + ', ' + $c }
    }
    [void]$proj.Append($line + ',' + "`n" + '                  si_rf_p, si_rf_c, si_rf_names_, si_stale_, si_last_seen_, si_tags_' + $openCols + ';')
    return @"
$($script:RACiAssetBegin)
    let _ciAsset =
$core$open
$($proj.ToString())
$($script:RACiAssetEnd)
"@
}

function ConvertTo-RACiNameBag {
    <#
        PURE. The factor-name map as a KQL dynamic bag: dynamic({"<id>": "<catalog name>", ...}) -- ids checked, names through
        the escaping string builder rules (no control character; a ';' becomes ',' -- the hybrid path cuts a block at its first
        ';'). Only the report's factors (-FactorSet) when given. Empty = dynamic({}) (the ids show).
    #>
    param([hashtable]$FactorNames = @{}, [AllowEmptyCollection()][string[]]$FactorSet = @())
    $keys = @($FactorNames.Keys | Where-Object { [string]$_ -match '^[a-z][a-z0-9_]{0,60}$' } | Sort-Object)
    if (@($FactorSet).Count -gt 0) { $keys = @($keys | Where-Object { $FactorSet -contains $_ }) }
    $pairs = foreach ($k in $keys) {
        $v = ([string]$FactorNames[$k]) -replace '[\x00-\x1F]', ' ' -replace ';', ','
        if (-not $v.Trim()) { continue }
        '"' + $k + '": "' + $v.Replace('\', '\\').Replace('"', '\"') + '"'
    }
    return ('dynamic({' + (@($pairs) -join ', ') + '})')
}

function Get-RACiBlockClasses {
    <# PURE. The class filter a report's block was written with (so the engine regenerates the same block). #>
    param([string]$Block)
    $m = [regex]::Match([string]$Block, 'where tostring\(si_class\) in \(([^)]*)\)')
    if (-not $m.Success) { return @() }
    return @([regex]::Matches($m.Groups[1].Value, '"([^"]+)"') | ForEach-Object { $_.Groups[1].Value })
}

function Get-RACiBlockScope {
    <# PURE. The factor set and the scope predicate a block was written with: @{ FactorSet; Predicate } (kept when the block is regenerated without a new scope). #>
    param([string]$Block)
    $fs = @()
    $m = [regex]::Match([string]$Block, 'extend si_rf_p = set_intersect\(si_rf_p, dynamic\(\[([^\]]*)\]\)\)')
    if ($m.Success) { $fs = @([regex]::Matches($m.Groups[1].Value, '"([^"]+)"') | ForEach-Object { $_.Groups[1].Value }) }
    $pred = ''
    $p1 = [regex]::Match([string]$Block, '(?m)^[ \t]*\| extend si_in_scope_ = (?<p>[^\r\n]+?)[ \t]*\r?$')
    $p2 = [regex]::Match([string]$Block, '(?m)^[ \t]*\| where (?<p>[^\r\n]+?)[ \t]*\r?\n[ \t]*\| project si_ci_id = _ciId')
    if ($p1.Success) { $pred = $p1.Groups['p'].Value } elseif ($p2.Success) { $pred = $p2.Groups['p'].Value }
    $names = @{}
    $nm = [regex]::Match([string]$Block, '(?m)\| extend _ciRfNames = dynamic\((?<j>\{[^\r\n]*\})\)[ \t]*\r?$')
    if ($nm.Success) { try { $o = $nm.Groups['j'].Value | ConvertFrom-Json; foreach ($p in $o.PSObject.Properties) { $names[$p.Name] = [string]$p.Value } } catch { $names = @{} } }
    return @{ FactorSet = $fs; Predicate = $pred; FactorNames = $names }
}

function Resolve-RACiBlocks {
    <#
    .SYNOPSIS  Regenerates every CI block in -Query with the install's stale days (SI_ActiveStaleDays, default 30). The
               block's indentation in the report is kept (the YAML copy is indented under its report); a query without
               a block is returned unchanged.
    .PARAMETER Scope  the report's active scope (#541, RA-ScopePreamble.ps1 Get-RAScopeActive): the blocks get its factor
                      set and its in-scope predicate. Without it a block keeps the factor set and predicate it carries.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Query, [int]$StaleDays = 0, [hashtable]$Scope)
    if ([string]::IsNullOrEmpty($Query)) { return $Query }
    if ($StaleDays -le 0) {
        $StaleDays = 30
        $d = 0
        if ($global:SI_ActiveStaleDays -and [int]::TryParse(([string]$global:SI_ActiveStaleDays).Trim(), [ref]$d) -and $d -gt 0) { $StaleDays = $d }
    }
    $newFs = $null; $newPred = $null; $newNames = $null
    if ($Scope) {
        $newFs = @($Scope.FactorSet)
        $newNames = @{}; if ($Scope.FactorNames) { $newNames = $Scope.FactorNames }
        if (Get-Command -Name Get-RAScopeCiPredicate -ErrorAction SilentlyContinue) { $newPred = Get-RAScopeCiPredicate -Active $Scope }
    }
    foreach ($kind in 'link', 'asset', 'subtier', 'peer') {
        $b = $script:RACiLinkBegin; $e = $script:RACiLinkEnd
        if ($kind -eq 'asset') { $b = $script:RACiAssetBegin; $e = $script:RACiAssetEnd }
        if ($kind -eq 'subtier') { $b = $script:RACiSubTierBegin; $e = $script:RACiSubTierEnd }
        if ($kind -eq 'peer') { $b = $script:RACiPeerBegin; $e = $script:RACiPeerEnd }
        $rx = '(?ms)^(?<ind>[ \t]*)' + [regex]::Escape($b) + '.*?' + [regex]::Escape($e)
        $Query = [regex]::Replace($Query, $rx, {
                param($m)
                $ind = $m.Groups['ind'].Value
                $old = Get-RACiBlockScope -Block $m.Value
                $fs = $old.FactorSet; $pr = $old.Predicate; $fn = $old.FactorNames
                if ($null -ne $newNames) { $fn = $newNames }
                if ($null -ne $newFs) { $fs = $newFs }
                if ($null -ne $newPred) { $pr = $newPred }
                $role = ''; if ($kind -eq 'asset') { $role = Get-RACiBlockRole -Block $m.Value }
                $peerFactor = ''; if ($kind -eq 'peer') { $peerFactor = Get-RACiBlockPeerFactor -Block $m.Value }
                $openRight = ''; if ($kind -eq 'asset' -or $kind -eq 'link') { $openRight = Get-RACiBlockOpenRight -Block $m.Value }
                $fresh = Get-RACiKqlBlock -Kind $kind -StaleDays $StaleDays -Classes (Get-RACiBlockClasses -Block $m.Value) -FactorSet $fs -ScopePredicate $pr -FactorNames $fn -RoleInAnyRow $role -PeerFactor $peerFactor -OpenRight $openRight
                ConvertTo-RACiIndentedBlock -Block $fresh -Indent $ind
            })
    }
    return $Query
}

function ConvertTo-RACiIndentedBlock {
    <# PURE. A generated block with every line prefixed by -Indent (how it sits inside a YAML |- block). #>
    param([Parameter(Mandatory)][string]$Block, [string]$Indent = '')
    $lines = ($Block -replace "`r", '') -split "`n"
    return (($lines | ForEach-Object { if ($_.Length) { $Indent + $_ } else { $_ } }) -join "`n")
}
