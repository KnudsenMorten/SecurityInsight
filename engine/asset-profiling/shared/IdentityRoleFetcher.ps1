#Requires -Version 5.1
<#
    SecurityInsight v2.2 -- identity role + permission fetcher.

    Bulk-fetches Entra role assignments, PIM eligible schedules, SP application
    permissions, and SP delegated permissions via Microsoft Graph REST.
    Per-asset Graph calls are too slow at scale (5-10 calls x 800 assets =
    minutes); this module pulls tenant-wide once and buckets by principalId.

    Used by Get-DiscoveryFromEntraServicePrincipals.ps1 +
    Get-DiscoveryFromEntraUsers.ps1 and
    Invoke-IdentityCatalogClassify.
#>

# Azure access: plain REST, no PowerShell modules (engine/_shared/SI-AzRest.ps1).
if (-not (Get-Command -Name Invoke-SIArm -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot '../../_shared/SI-AzRest.ps1') }
if (-not (Get-Command -Name Read-SILaParts -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot '../../_shared/SI-LaParts.ps1') }

. (Join-Path (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))) 'auth\Get-SIGraphToken.ps1')
# the run's outcome notes (a role read that was not complete makes the run partial for the role facts -- #899)
if (-not (Get-Command -Name Add-SIEntraRolesPartialNote -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot '../../_shared/SI-RunOutcome.ps1') }
# #1049 F0: each phase's time as a log line and a cfg.StepPhaseTime row (measurement only)
if (-not (Get-Command -Name Start-SIIdentityPhase -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-IdentityPhaseTime.ps1') }
# #1383: the per-object reads (group members, PIM for Groups, application permissions) go through Graph $batch at the
# sign-in methods read's pace (Invoke-SIGraphBatchGet) -- loaded here at file level, never inside a function
. ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'SI-OutboundTrust.ps1'))   # where a sign-in may go (Test-SITokenHost)
if (-not (Get-Command -Name Invoke-SIGraphBatchGet -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-AuthMethodsRead.ps1') }

# per-process bulk-fetch cache. The Entra User + Entra SP
# discoveries each ran the same 6 bulk fetches (~8 Graph + 1 LA + N Az
# subscription calls), wasting minutes. Cache-once-per-process here so the
# second discovery reuses the first's results.
# guard with Get-Variable so dot-sourcing this file a second time
# doesn't WIPE the cache populated by the first discovery's run.
if (-not (Get-Variable -Name _SICache -Scope Script -ErrorAction SilentlyContinue)) {
    $script:_SICache = @{}
}

function Reset-SIIdentityFetcherCache {
    # Clear all bulk-fetch caches. Use between Run-AssetProfiling.ps1 invocations
    # in the same PowerShell session if you want fresh data.
    $script:_SICache = @{}
    $global:SI_EntraRoleReadState = $null
    Write-SIInfo '[perms] cache cleared.'
}

# ---------------------------------------------------------------------------------------------------------------------
# THE ENTRA ROLE READ'S COMPLETENESS (shadow-admin guard). Every read that decides "this principal holds NO Entra role"
# records whether it completed: the role definitions, the permanent assignments, the PIM-eligible schedules, the
# role-assigned groups' types, their transitive members and PIM for Groups. Run-level ($global:SI_EntraRoleReadState,
# the same lifetime as the cached maps); the identity discovery also stamps the verdict on every user it builds
# (ENTRA_RoleReadComplete -> the profile row's Properties.collect.entra.RoleReadComplete) so a process that only builds
# record parts (a run collected in parts) can still tell. A read that failed, stopped part-way or never ran = NOT
# complete: "no role" is then unknown, never a fact (si_is_shadow_admin stays null).
# ---------------------------------------------------------------------------------------------------------------------


function Set-SIEntraRoleReadPart {
    <# How one of the role reads went this run. A part read twice is complete only when every read was. -Right: the right that is
       missing, when Microsoft refused the read for it; it stays only as long as that is the one reason the part is not complete. #>
    param([Parameter(Mandatory)][string]$Part, [bool]$Complete = $true, [string]$ErrorText = '', [string]$Right = '')
    if ($null -eq $global:SI_EntraRoleReadState) { $global:SI_EntraRoleReadState = @{} }
    $prev = $global:SI_EntraRoleReadState[$Part]
    if ($prev -and -not $prev.Complete) { if ($Complete) { $Right = [string]$prev.Right } elseif ([string]$prev.Right -ne $Right) { $Right = '' } }
    if ($prev) { $Complete = [bool]$prev.Complete -and $Complete; if (-not $ErrorText) { $ErrorText = [string]$prev.Error } }
    $global:SI_EntraRoleReadState[$Part] = [pscustomobject]@{ Complete = [bool]$Complete; Error = [string]$ErrorText; Right = $(if ($Complete) { '' } else { $Right }) }
}

function Get-SIEntraRoleRightMissing {
    <# PURE. The right(s) SecurityInsight was never given, when that is the ONLY reason the roles were not read whole; '' = the roles
       are whole, or something else went wrong too (that is said every time). #>
    param($State = $global:SI_EntraRoleReadState)
    if ($null -eq $State) { return '' }
    $rights = @(foreach ($p in 'Definitions', 'Permanent', 'Eligible', 'GroupTypes', 'GroupMembers', 'PimForGroups') {
            $s = $State[$p]
            if ($s -and $s.Complete) { continue }
            if (-not $s -or -not [string]$s.Right) { return '' }
            [string]$s.Right })
    (@($rights | Sort-Object -Unique) -join ' and ')
}

function Get-SIEntraRoleRightNotice {
    <#
        A right that is missing for good is said ONCE A WEEK, not every night: 'say|<right>' tonight, 'quiet|<right>' when it was
        already said in the last week, '' when no right is missing. Decided once per run; the identities carry it, so that every
        worker of a run collected in parts says the same. What was said, and that it was still so last night, stands in the
        database (sidata.CiBuildState). Not known there, or in a trial run: said. It decides about the WORDS only: the reports on
        roles close nothing in either case.
    #>
    param([scriptblock]$Invoke)
    if ($script:_SICache.ContainsKey('RoleRightNotice')) { return [string]$script:_SICache['RoleRightNotice'] }
    $right = Get-SIEntraRoleRightMissing
    $out = ''
    if ($right) {
        $out = 'say|' + $right
        try {
            if (-not $Invoke) {
                if (-not (Get-Command -Name New-SIRecordSqlInvoke -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot '../../data-model/SI-RecordSql.ps1') }
                $Invoke = New-SIRecordSqlInvoke
            }
            if ($Invoke -and -not $global:WhatIfMode) {
                if (-not (Get-Command -Name Get-SICiStateSql -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot '../../data-model/SI-CiBuildSql.ps1') }
                $inv = [cultureinfo]::InvariantCulture; $now = [datetime]::UtcNow; $said = $now
                $row = @(& $Invoke (Get-SICiStateSql) @{ name = 'RoleRightSaid'; set = '' } 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
                $was = @(if ($row) { ([string]$row.Value) -split '\|' })
                if ($was.Count -eq 3 -and $was[0] -eq $right) {
                    $utc = [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
                    $first = [datetime]::Parse($was[1], $inv, $utc); $last = [datetime]::Parse($was[2], $inv, $utc)
                    # a week, less half a day because a run doesn't start at the same minute; not seen for three days = it was there in between
                    if (($now - $first).TotalDays -lt 6.5 -and ($now - $last).TotalDays -lt 3) { $said = $first; $out = 'quiet|' + $right }
                }
                $null = & $Invoke (Get-SICiStateSql) @{ name = 'RoleRightSaid'; set = ('{0}|{1}|{2}' -f $right, $said.ToString('yyyy-MM-ddTHH:mm:ssZ', $inv), $now.ToString('yyyy-MM-ddTHH:mm:ssZ', $inv)) } 'rows'
            }
        } catch { $out = 'say|' + $right; Write-Verbose ('when the missing right was last said is not known: {0}' -f $_.Exception.Message) }
    }
    $script:_SICache['RoleRightNotice'] = $out
    $out
}

function Test-SIEntraRoleReadComplete {
    <# PURE. $true only when EVERY role read recorded that it completed; a part not recorded (never ran, state lost) = not complete. #>
    param($State = $global:SI_EntraRoleReadState, [string[]]$Parts)
    # the list is spelled out here (a script variable read from another scope would be empty -- and "no part" = "all done")
    # an unbound [string[]] is $null, and @($null).Count is 1 -- so test for $null itself, or no part would be checked at all
    if ($null -eq $Parts -or $Parts.Count -eq 0) { $Parts = @('Definitions', 'Permanent', 'Eligible', 'GroupTypes', 'GroupMembers', 'PimForGroups') }
    if ($null -eq $State) { return $false }
    foreach ($p in $Parts) {
        $s = $null
        if ($State -is [System.Collections.IDictionary]) { $s = $State[$p] } else { $pp = $State.PSObject.Properties[$p]; if ($pp) { $s = $pp.Value } }
        if ($null -eq $s -or -not [bool]$s.Complete) { return $false }
    }
    return $true
}

# ---------------------------------------------------------------------------------------------------------------------
# #899 THE ROLE READ IS CHECKED, AND "NOT READ" IS NEVER "NO ROLE". Measured on the internal install (2026-10-23/25):
# GET /roleManagement/directory/roleAssignments answered HTTP 200 and still came back SHORT in 4 of 9 full reads -- pages
# 100,100,100,56 (356 rows, 79 principals) instead of 100,100,100,63 (363 rows, 105 principals), with some rows TWICE and
# others missing. The read was marked complete, six service principals lost their permanent roles in the CI, and a report
# lost 6 of its 15 rows. So:
#   1. every role list (permanent, eligible) is read TWICE, $top=999, keyed by assignment id: accepted only when two reads
#      have no duplicate id and the same ids. Otherwise up to three more reads with a pause; then one filtered read per role
#      definition (roleDefinitionId eq X -- small answers, one page each), unioned by id. Still not shown: NOT complete.
#   2. a read that is not complete never empties a role list: every principal keeps the roles of its STORED record
#      (sidata.CiRecord -- roles, eligible roles, scopes), joined with what this run did see. The tier, the risk factors and
#      the CI follow from the same lists. The run is partial for the role facts (Add-SIEntraRolesPartialNote), and Risk
#      Analysis then gives the reports that read role lists or shadow admin the verdict NotComplete -- nothing of them closes.
#      When the stored roles cannot be read either, the discovery fails as before (the source stays on its last good collection).
# ---------------------------------------------------------------------------------------------------------------------
if (-not (Get-Variable -Name SIRoleReadPauseSeconds -Scope Script -ErrorAction SilentlyContinue)) { $script:SIRoleReadPauseSeconds = @(5, 15, 30) }

function Get-SIGraphRowKey {
    <# PURE. The key one Graph list row is found by: its id; a row without one by principal|role|scope (lower case). #>
    param($Row)
    if ($null -eq $Row) { return '' }
    $p = $Row.PSObject.Properties['id']
    if ($p -and $p.Value) { return ([string]$p.Value).Trim().ToLowerInvariant() }
    $g = { param($n) $x = $Row.PSObject.Properties[$n]; if ($x -and $null -ne $x.Value) { ([string]$x.Value).Trim().ToLowerInvariant() } else { '' } }
    'nokey:{0}|{1}|{2}' -f (& $g 'principalId'), (& $g 'roleDefinitionId'), (& $g 'directoryScopeId')
}

function Read-SIGraphIdSet {
    <#
        ONE full paged read of a Graph list, every row keyed by its id (Get-SIGraphRowKey). Returns @{ Url; Pages; Rows (rows
        answered); Ids (the distinct ids, a set); Duplicates (rows whose id was already in the read); DuplicateIds; ByKey (the
        first row of each id) }. A query that Graph refuses because of $top (HTTP 400) is asked once more without it. Any other
        failure throws, as the pager does.
    #>
    param([Parameter(Mandatory)][string]$RelativeUrl, [Parameter(Mandatory)][string]$Token)
    $st = @{ Pages = 0; Rows = 0; Duplicates = 0 }
    $ids = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $dupIds = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $byKey = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    $onPage = {
        param($PageRows)
        $st.Pages++
        foreach ($r in @($PageRows)) {
            if ($null -eq $r) { continue }
            $st.Rows++
            $k = Get-SIGraphRowKey $r
            if ($ids.Add($k)) { $byKey[$k] = $r } else { $st.Duplicates++; [void]$dupIds.Add($k) }
        }
    }
    $url = $RelativeUrl
    try { $ret = Invoke-SIGraphPaged -RelativeUrl $url -Token $Token -OnPage $onPage }
    catch {
        $status = 0; try { $status = Get-SIGraphHttpStatus -ErrorRecord $_ } catch { }
        if ($status -ne 400 -or $url -notmatch '[?&]\$top=') { throw }
        $url = ($url -replace '([?&])\$top=\d+&?', '$1') -replace '[?&]$', ''
        $st.Pages = 0; $st.Rows = 0; $st.Duplicates = 0; $ids.Clear(); $dupIds.Clear(); $byKey.Clear()
        Write-SIInfo ('[perms] {0}: Graph refused $top -- read without it' -f $RelativeUrl)
        $ret = Invoke-SIGraphPaged -RelativeUrl $url -Token $Token -OnPage $onPage
    }
    # a pager (or a test seam) that hands the rows back instead of page by page is read the same
    if ($null -ne $ret -and @($ret).Count -gt 0) { & $onPage @($ret) }
    [pscustomobject]@{ Url = $url; Pages = [int]$st.Pages; Rows = [int]$st.Rows; Ids = $ids; Duplicates = [int]$st.Duplicates; DuplicateIds = @($dupIds); ByKey = $byKey }
}

function Test-SIIdSetEqual {
    <# PURE. Do two id sets hold the same ids? #>
    param($A, $B)
    if ($null -eq $A -or $null -eq $B -or $A.Count -ne $B.Count) { return $false }
    foreach ($k in $A) { if (-not $B.Contains($k)) { return $false } }
    $true
}

function Format-SIIdSetRead {
    <# PURE. One read for the step log: "4 page(s), 363 row(s), 363 id(s), 0 duplicate(s)" (+ the duplicate ids). #>
    param($Read)
    $t = '{0} page(s), {1} row(s), {2} id(s), {3} duplicate(s)' -f $Read.Pages, $Read.Rows, $Read.Ids.Count, $Read.Duplicates
    if ($Read.Duplicates -gt 0) { $t += (' [{0}]' -f ((@($Read.DuplicateIds) | Sort-Object) -join ', ')) }
    $t
}

function Read-SIEntraRoleSetChecked {
    <#
        #899: a role list read until two reads AGREE. -RelativeUrl is the list without a query ('/roleManagement/directory/
        roleAssignments' or '/roleManagement/directory/roleEligibilitySchedules'); it is asked with $top=999 and -Select.
          accepted   two full reads, each without a duplicate id, holding the same ids (the second read is the check)
          re-read    up to three more full reads, pausing $script:SIRoleReadPauseSeconds; any two clean equal reads win
          per role   one read per role definition (-RoleDefinitionIds and every role id the full reads saw), filtered
                     roleDefinitionId eq X, unioned by id: accepted when no answer has a duplicate id and the union holds
                     every id a full read saw
          otherwise  NOT complete -- Rows are then every row any read saw (each one is a real assignment; what is missing is
                     unknown)
        Returns @{ Complete; How (full | re-read | per-role | not-complete); Rows; Count; Reads (the full reads); Line (the
        step-log line) }. A read that throws is not caught here: the caller fails as before.
    #>
    param([Parameter(Mandatory)][string]$RelativeUrl, [Parameter(Mandatory)][string]$Token, [Parameter(Mandatory)][string]$Label,
          [AllowEmptyCollection()][string[]]$RoleDefinitionIds = @(), [string]$Select = 'id,principalId,roleDefinitionId,directoryScopeId')
    # LIST KEPT: the assignment's id, holder, role and scope -- what the role maps are built from
    $fullUrl = '{0}?$top=999&$select={1}' -f $RelativeUrl, $Select
    $reads = New-Object System.Collections.Generic.List[object]
    $union = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    $pauses = @($script:SIRoleReadPauseSeconds)
    $accepted = $null
    $maxReads = 2 + $pauses.Count
    for ($i = 0; $i -lt $maxReads -and $null -eq $accepted; $i++) {
        if ($i -ge 2) { $s = [int]$pauses[$i - 2]; if ($s -gt 0) { Start-Sleep -Seconds $s } }
        $r = Read-SIGraphIdSet -RelativeUrl $fullUrl -Token $Token
        foreach ($k in $r.ByKey.Keys) { if (-not $union.ContainsKey($k)) { $union[$k] = $r.ByKey[$k] } }
        if ($r.Duplicates -eq 0) {
            foreach ($p in $reads) { if ($p.Duplicates -eq 0 -and (Test-SIIdSetEqual $p.Ids $r.Ids)) { $accepted = $r; break } }
        }
        $reads.Add($r)
    }
    $readText = (@(for ($i = 0; $i -lt $reads.Count; $i++) { 'read {0}: {1}' -f ($i + 1), (Format-SIIdSetRead $reads[$i]) }) -join '; ')
    if ($null -ne $accepted) {
        $how = $(if ($reads.Count -le 2) { 'full' } else { 're-read' })
        $rows = @($accepted.ByKey.Values)
        $line = '[perms] {0}: {1} -- accepted ({2} reads agree): {3} assignment(s)' -f $Label, $readText, $(if ($how -eq 'full') { 'two' } else { 'two of ' + $reads.Count }), $rows.Count
        return [pscustomobject]@{ Complete = $true; How = $how; Rows = $rows; Count = $rows.Count; Reads = $reads.ToArray(); Line = $line }
    }
    # the cross-check: one small read per role definition, unioned by id
    $roleIds = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($x in @($RoleDefinitionIds)) { if ($x) { [void]$roleIds.Add([string]$x) } }
    foreach ($v in $union.Values) { $rp = $v.PSObject.Properties['roleDefinitionId']; if ($rp -and $rp.Value) { [void]$roleIds.Add([string]$rp.Value) } }
    $perRole = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    $prDup = 0; $prReads = 0
    foreach ($rid in @($roleIds | Sort-Object)) {
        $f = [uri]::EscapeDataString(("roleDefinitionId eq '{0}'" -f $rid))
        # LIST KEPT: the same fields as the full read
        $pr = Read-SIGraphIdSet -RelativeUrl ('{0}?$filter={1}&$top=999&$select={2}' -f $RelativeUrl, $f, $Select) -Token $Token
        $prReads++
        $prDup += $pr.Duplicates
        foreach ($k in $pr.ByKey.Keys) { if (-not $perRole.ContainsKey($k)) { $perRole[$k] = $pr.ByKey[$k] } }
    }
    $missing = 0
    foreach ($k in $union.Keys) { if (-not $perRole.ContainsKey($k)) { $missing++ } }
    $prText = '{0} per-role read(s): {1} id(s), {2} duplicate(s), {3} id(s) a full read saw are not in them' -f $prReads, $perRole.Count, $prDup, $missing
    if ($prReads -gt 0 -and $prDup -eq 0 -and $missing -eq 0) {
        $rows = @($perRole.Values)
        $line = '[perms] {0}: {1} -- the full reads did not agree; {2} -- accepted from the per-role reads: {3} assignment(s)' -f $Label, $readText, $prText, $rows.Count
        return [pscustomobject]@{ Complete = $true; How = 'per-role'; Rows = $rows; Count = $rows.Count; Reads = $reads.ToArray(); Line = $line }
    }
    foreach ($k in $perRole.Keys) { if (-not $union.ContainsKey($k)) { $union[$k] = $perRole[$k] } }
    $rows = @($union.Values)
    $line = '[perms] {0}: {1} -- the full reads did not agree; {2} -- NOT COMPLETE: {3} assignment(s) seen; every identity keeps its stored roles this run' -f $Label, $readText, $prText, $rows.Count
    [pscustomobject]@{ Complete = $false; How = 'not-complete'; Rows = $rows; Count = $rows.Count; Reads = $reads.ToArray(); Line = $line }
}

function Get-SIStoredEntraRolesSql {
    <# One page of the stored role and permission lists of the Entra identities (sidata.CiRecord), by record key. Read-only. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.CiRecord') IS NULL BEGIN SELECT CAST(NULL AS NVARCHAR(450)) AS RecordKey WHERE 1 = 0; RETURN; END
SELECT TOP (CONVERT(INT, @take)) r.RecordKey, r.CollectionTime,
       JSON_QUERY(d.D, '$.si_entra_roles_permanent') AS PermJ, JSON_VALUE(d.D, '$.si_entra_roles_permanent') AS PermV,
       JSON_QUERY(d.D, '$.si_entra_roles_eligible') AS EligJ, JSON_VALUE(d.D, '$.si_entra_roles_eligible') AS EligV,
       JSON_QUERY(d.D, '$.si_entra_role_scopes') AS ScopesJ,
       JSON_QUERY(d.D, '$.si_role_paths') AS PathsJ, JSON_VALUE(d.D, '$.si_role_paths') AS PathsV,
       JSON_QUERY(d.D, '$.si_azure_role_assignments') AS AzureJ,
       JSON_VALUE(d.D, '$.si_is_shadow_admin') AS HiddenV,
       JSON_QUERY(d.D, '$.si_app_permissions') AS AppJ, JSON_VALUE(d.D, '$.si_app_permissions') AS AppV,
       JSON_QUERY(d.D, '$.si_delegated_permissions') AS DelegJ, JSON_VALUE(d.D, '$.si_delegated_permissions') AS DelegV,
       JSON_QUERY(d.D, '$.si_owners') AS OwnersJ
FROM sidata.CiRecord r
CROSS APPLY (SELECT CASE WHEN ISJSON(r.DocJson) = 1 THEN r.DocJson END AS D) d
WHERE r.Provider = N'entra' AND r.RecordType IN (N'user', N'service_principal') AND r.RecordKey > @after
  AND (JSON_QUERY(d.D, '$.si_entra_roles_permanent') IS NOT NULL OR JSON_VALUE(d.D, '$.si_entra_roles_permanent') IS NOT NULL
       OR JSON_QUERY(d.D, '$.si_entra_roles_eligible') IS NOT NULL OR JSON_VALUE(d.D, '$.si_entra_roles_eligible') IS NOT NULL
       OR JSON_QUERY(d.D, '$.si_entra_role_scopes') IS NOT NULL
       OR JSON_QUERY(d.D, '$.si_azure_role_assignments') IS NOT NULL
       OR JSON_VALUE(d.D, '$.si_is_shadow_admin') = N'true'
       OR JSON_QUERY(d.D, '$.si_app_permissions') IS NOT NULL OR JSON_VALUE(d.D, '$.si_app_permissions') IS NOT NULL
       OR JSON_QUERY(d.D, '$.si_delegated_permissions') IS NOT NULL OR JSON_VALUE(d.D, '$.si_delegated_permissions') IS NOT NULL
       OR (r.RecordType = N'service_principal' AND JSON_QUERY(d.D, '$.si_owners') IS NOT NULL))
ORDER BY r.RecordKey;
'@
}

function ConvertFrom-SIStoredRoleRows {
    <#
        PURE. Rows of Get-SIStoredEntraRolesSql -> -Into (@{ <object id> = @{ Permanent; Eligible; Scopes; Paths; Azure; Hidden; App; Deleg; Owners } }). A list stored as
        a one-item text is read as that item. A scope item goes back to the form the run keeps (roleId, role, scopeId as a
        directory scope id, assignment active | eligible -- an activated one is an active assignment). Returns the last key.
    #>
    param([AllowEmptyCollection()][object[]]$Rows = @(), [Parameter(Mandatory)][hashtable]$Into)
    $val = { param($r, $n) if ($r -is [System.Collections.IDictionary]) { $v = $r[$n] } else { $p = $r.PSObject.Properties[$n]; $v = $(if ($p) { $p.Value } else { $null }) }; if ($v -is [System.DBNull]) { $null } else { $v } }
    $list = {
        param($j, $v)
        if ($j) { try { return @(@(ConvertFrom-Json -InputObject ([string]$j)) | Where-Object { $null -ne $_ -and "$_".Trim() } | ForEach-Object { [string]$_ }) } catch { return @() } }
        if ($v -and "$v".Trim()) { return @([string]$v) }
        @()
    }
    $last = ''
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $key = [string](& $val $r 'RecordKey')
        if (-not $key) { continue }
        $last = $key
        $oid = ($key -replace '^entra:', '').ToLowerInvariant()
        $scopes = New-Object System.Collections.Generic.List[object]
        $sj = & $val $r 'ScopesJ'
        if ($sj) {
            try {
                foreach ($s in @(ConvertFrom-Json -InputObject ([string]$sj))) {
                    if ($null -eq $s -or -not $s.roleId) { continue }
                    $type = [string]$s.scopeType; $id = [string]$s.scopeId
                    $dir = switch ($type) { 'tenant' { '/' } 'administrative unit' { '/administrativeUnits/' + $id } 'object' { '/' + $id } default { $(if ($id) { $id } else { '/' }) } }
                    $asg = $(if ([string]$s.assignment -eq 'eligible') { 'eligible' } else { 'active' })
                    $scopes.Add([pscustomobject]@{ roleId = [string]$s.roleId; role = [string]$s.role; scopeId = $dir; assignment = $asg })
                }
            } catch { }
        }
        $azure = @(); $aj = & $val $r 'AzureJ'
        if ($aj) { try { $azure = @(@(ConvertFrom-Json -InputObject ([string]$aj)) | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) } catch { $azure = @() } }
        $owners = @(); $oj = & $val $r 'OwnersJ'
        if ($oj) { try { $owners = @(@(ConvertFrom-Json -InputObject ([string]$oj)) | ForEach-Object { $_ } | Where-Object { $null -ne $_ -and $_.id }) } catch { $owners = @() } }
        $Into[$oid] = @{ Permanent = @(& $list (& $val $r 'PermJ') (& $val $r 'PermV')); Eligible = @(& $list (& $val $r 'EligJ') (& $val $r 'EligV')); Scopes = $scopes.ToArray()
                         Paths = @(& $list (& $val $r 'PathsJ') (& $val $r 'PathsV')); Azure = $azure; Hidden = ([string](& $val $r 'HiddenV') -eq 'true'); At = (& $val $r 'CollectionTime')
                         App = @(& $list (& $val $r 'AppJ') (& $val $r 'AppV')); Deleg = @(& $list (& $val $r 'DelegJ') (& $val $r 'DelegV')); Owners = $owners }
    }
    $last
}

function Get-SIEntraStoredRoles {
    <#
        The role lists every Entra identity's STORED record holds (sidata.CiRecord), read once per run, a page at a time by
        record key -- only the records that hold a role or a permission. Returns @{ Known; ByPrincipal; Error }. Known = $false when no
        database is configured or it cannot be read: then nothing can be kept, and the caller fails as before. -Invoke: the SQL
        seam ({ param($Sql, $Params, $Mode) }, Mode 'rows'); default the install's database (New-SIRecordSqlInvoke).
    #>
    param([scriptblock]$Invoke, [int]$PageSize = 5000)
    if ($script:_SICache -and $script:_SICache.ContainsKey('StoredRoles')) { return $script:_SICache['StoredRoles'] }
    $out = @{ Known = $false; ByPrincipal = @{}; Error = '' }
    try {
        if (-not $Invoke) {
            if (-not (Get-Command -Name New-SIRecordSqlInvoke -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot '../../data-model/SI-RecordSql.ps1') }
            $Invoke = New-SIRecordSqlInvoke
        }
        if (-not $Invoke) { $out.Error = 'no database is configured'; return [pscustomobject]$out }
        $after = ''
        while ($true) {
            $rows = @(& $Invoke (Get-SIStoredEntraRolesSql) @{ take = [string]$PageSize; after = $after } 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
            if ($rows.Count -eq 0) { break }
            $last = ConvertFrom-SIStoredRoleRows -Rows $rows -Into $out.ByPrincipal
            if (-not $last -or $rows.Count -lt $PageSize) { break }
            $after = $last
        }
        $out.Known = $true
    } catch { $out.Known = $false; $out.Error = [string]$_.Exception.Message; $out.ByPrincipal = @{} }
    $o = [pscustomobject]$out
    if ($o.Known -and $script:_SICache) { $script:_SICache['StoredRoles'] = $o }
    $o
}

function Merge-SIEntraStoredRoles {
    <#
        PURE. A role list that was NOT read completely keeps what the stored records hold: every principal's roles of -Kind
        (Permanent | Eligible) = what this run saw + its stored roles, and its stored assignments of that kind join -Scopes
        (once each: role, scope, assignment). A role the run did see stays; nothing is removed. Returns how many principals
        got a stored role back.
    #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Map, [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Scopes,
          [Parameter(Mandatory)]$Stored, [Parameter(Mandatory)][ValidateSet('Permanent', 'Eligible')][string]$Kind,
          # roles this run saw as something else (an activated role is an eligible role) -- never added back: principal -> names
          [hashtable]$Except = @{})
    $n = 0
    $want = $(if ($Kind -eq 'Eligible') { 'eligible' } else { 'active' })
    # the run's own spelling of a principal id (Graph's), found once per id -- never a scan per principal
    $spell = @{}
    foreach ($k in @($Map.Keys) + @($Scopes.Keys)) { $lk = ([string]$k).ToLowerInvariant(); if (-not $spell.ContainsKey($lk)) { $spell[$lk] = [string]$k } }
    foreach ($oid in @($Stored.ByPrincipal.Keys)) {
        $s = $Stored.ByPrincipal[$oid]
        $key = $oid
        if ($spell.ContainsKey($oid.ToLowerInvariant())) { $key = $spell[$oid.ToLowerInvariant()] }
        $added = $false
        $not = @(); if ($Except.ContainsKey($key)) { $not = @($Except[$key]) }
        foreach ($name in @($s[$Kind])) {
            if (-not $name -or $not -contains $name) { continue }
            if (-not $Map.ContainsKey($key)) { $Map[$key] = New-Object System.Collections.ArrayList }
            if (-not ($Map[$key] -contains $name)) { [void]$Map[$key].Add([string]$name); $added = $true }
        }
        foreach ($e in @($s.Scopes)) {
            if ($null -eq $e -or [string]$e.assignment -ne $want) { continue }
            if (-not $Scopes.ContainsKey($key)) { $Scopes[$key] = New-Object System.Collections.ArrayList }
            $dup = $false
            foreach ($c in @($Scopes[$key])) { if ([string]$c.roleId -eq [string]$e.roleId -and [string]$c.scopeId -eq [string]$e.scopeId -and [string]$c.assignment -eq $want) { $dup = $true; break } }
            if (-not $dup) { [void]$Scopes[$key].Add($e) }
        }
        if ($added) { $n++ }
    }
    $n
}

function Resolve-SIEntraRoleReadIncomplete {
    <#
        #899: a role list (-Kind) that was not read completely. The part is recorded NOT complete; the stored roles are kept
        (Merge-SIEntraStoredRoles) and the run is partial for the role facts (Add-SIEntraRolesPartialNote). When the stored
        roles cannot be read, it THROWS -- the discovery then fails as before and the source stays on its last good
        collection: a role list is never written short as if it were whole.
    #>
    param([Parameter(Mandatory)][ValidateSet('Permanent', 'Eligible')][string]$Kind, [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Map,
          [Parameter(Mandatory)][string]$Why, [hashtable]$Except = @{})
    $what = $(if ($Kind -eq 'Eligible') { 'eligible' } else { 'permanent' })
    # the right that is missing stays named: of this list, or of the role definitions without which no list can be read
    $right = ''; if ($global:SI_EntraRoleReadState) { foreach ($p in $Kind, 'Definitions') { $st = $global:SI_EntraRoleReadState[$p]; if ($st -and -not $st.Complete) { $right = [string]$st.Right; break } } }
    Set-SIEntraRoleReadPart -Part $Kind -Complete $false -ErrorText $Why -Right $right
    $stored = Get-SIEntraStoredRoles
    if (-not $stored.Known) {
        throw ('The Entra {0} role assignments could not be read completely ({1}) and the stored roles could not be read ({2}) -- no role list is written short; the identity collection stays on its last good collection.' -f $what, $Why, $stored.Error)
    }
    if (-not $script:_SICache.ContainsKey('RoleScopes')) { $script:_SICache['RoleScopes'] = @{} }
    $n = Merge-SIEntraStoredRoles -Map $Map -Scopes $script:_SICache['RoleScopes'] -Stored $stored -Kind $Kind -Except $Except
    $msg = 'the Entra {0} role assignments could not be read completely this run ({1}); every identity keeps its stored {0} roles and tier ({2} identities got a stored role back) -- the reports on role lists are not complete this run and nothing of them is closed' -f $what, $Why, $n
    if (Get-Command -Name Write-SIWarn -ErrorAction SilentlyContinue) { Write-SIWarn ('[perms] ' + $msg) } else { Write-Warning $msg }
    Add-SIEntraRolesPartialNote -Message $msg
    $script:_SICache['RoleReadPartial'] = (@([string]$script:_SICache['RoleReadPartial'], $msg) | Where-Object { $_ }) -join ' | '
}

function Add-SIEntraRolesKeptNote {
    <# What was kept because it could not be read: one line in the run's log, and the run is partial for the role facts (#899), so
       the reports that read them are not complete this run and close nothing. #>
    param([Parameter(Mandatory)][string]$Message)
    if (Get-Command -Name Write-SIWarn -ErrorAction SilentlyContinue) { Write-SIWarn ('[perms] ' + $Message) } else { Write-Warning $Message }
    Add-SIEntraRolesPartialNote -Message $Message
    $script:_SICache['RoleReadPartial'] = (@([string]$script:_SICache['RoleReadPartial'], $Message) | Where-Object { $_ }) -join ' | '
}

function Test-SINoPimLicence {
    <# PURE. Does Graph say that the tenant has no licence for Privileged Identity Management? Then nobody can switch on anything:
       that is an answer, not a read that failed. A refusal without that word stays a read that failed. #>
    param([AllowNull()][AllowEmptyString()][string]$ErrorText)
    [string]$ErrorText -match '(?i)AadPremiumLicenseRequired|needs? to have .*licen[sc]e|requires? .*licen[sc]e'
}

$script:SIPimLicenceDoubt = 'Microsoft says that there is no licence for roles to switch on, but at the last read there were such roles. Check the licence (Microsoft Entra ID P2 or Microsoft Entra ID Governance); these roles stay until the licence is back and they can be read again'
function Test-SINoPimLicenceBelieved {
    <#
        "No licence" means that nobody can switch on a role. Is that so? NOT when somebody could at the last read: a wrong answer of
        this kind would take the roles and the tier from all of them. Then it counts as not read, as for every source that suddenly
        gives nothing. Nobody ever could, or no database is kept = the answer stands. What was stored can't be read = not known = not
        believed. The record of somebody who is long gone (not seen for 8 days before the newest one) does not count.
    #>
    $stored = Get-SIEntraStoredRoles
    if (-not $stored.Known) { return ([string]$stored.Error -eq 'no database is configured') }
    $newest = @($stored.ByPrincipal.Values | ForEach-Object { $_.At } | Where-Object { $_ -is [datetime] } | Sort-Object -Descending) | Select-Object -First 1
    foreach ($s in $stored.ByPrincipal.Values) {
        if ($s.At -is [datetime] -and ($newest - $s.At).TotalDays -gt 8) { continue }
        if (@($s.Eligible | Where-Object { $_ }).Count -or @(Get-SIStoredGroupWays -Stored $s | Where-Object { -not $_.Member }).Count) { return $false }
    }
    $true
}

function Get-SIStoredGroupWays {
    <#
        PURE. The ways through groups that one stored record names (Get-SIEntraStoredRoles: Paths, Azure):
        @( @{ Groups = string[] (names, the first one reached first); Member } ). Member = a plain member of the one group; else a
        group on the way has to be switched on.
    #>
    param($Stored)
    foreach ($p in @($Stored.Paths)) {
        $t = [string]$p
        if ($t -match '^Group (.+) \(can activate via (.+)\) -> ') { [pscustomobject]@{ Groups = [string[]]@(@($Matches[2] -split ' -> ') + $Matches[1]); Member = $false } }
        elseif ($t -match '^Group (.+) \(can activate\) -> ') { [pscustomobject]@{ Groups = [string[]]@($Matches[1]); Member = $false } }
        elseif ($t -match '^Group (.+) -> ') { [pscustomobject]@{ Groups = [string[]]@($Matches[1]); Member = $true } }
        elseif ($t -match '^.+ via (.+) \(eligible, activated') { [pscustomobject]@{ Groups = [string[]]@($Matches[1]); Member = $false } }
    }
    foreach ($a in @($Stored.Azure)) {
        if ($null -eq $a) { continue }
        $via = ''; $kind = ''; $name = ''
        foreach ($n in $a.PSObject.Properties) { if ($n.Name -eq 'Via') { $via = [string]$n.Value } elseif ($n.Name -eq 'PrincipalType') { $kind = [string]$n.Value } elseif ($n.Name -eq 'PrincipalName') { $name = [string]$n.Value } }
        if ($via) { [pscustomobject]@{ Groups = [string[]]@($via -split ' -> '); Member = $false } }
        elseif ($kind -eq 'Group' -and $name) { [pscustomobject]@{ Groups = [string[]]@($name); Member = $true } }
    }
}

function Restore-SIStoredGroupWays {
    <#
        WHAT COULD NOT BE READ KEEPS WHAT THE LAST WHOLE READ SAID, ALSO THROUGH A GROUP. A group whose members or whose
        schedules were not read takes the roles and the tier away from everybody behind it -- a risk that gets lower only because
        something was not read. So every way through groups that a STORED record names is looked at again: a step of it that this
        run did not see is put back (into -MemberToGroups / -PimGroups) only when the group it leads into was NOT read whole. A
        step that is missing although its group was read whole is really gone, and then the whole way is gone.
        The last group of the way must still hold a right this run (-GroupMap). A group on the way whose id this run does not know
        gets a made-up key with its name (-Names), so the way reads the same as before.
        Returns the object ids that got a way back.
    #>
    param([Parameter(Mandatory)]$Stored, [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$MemberToGroups, [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$PimGroups,
          [hashtable]$PimGroupMembers = @{}, [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$GroupMap, [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Names,
          [hashtable]$Types = @{}, $WholeMembers, $WholeSchedules, [bool]$KindsUnread = $false)
    $has = { param($map, $from, $to) $map.ContainsKey($from) -and $map[$from].Contains($to) }
    # the groups by name: the ones that hold a right, and the ones this run saw
    $byName = @{}
    foreach ($id in @(@($GroupMap.Keys) + @($Types.Keys | Where-Object { [string]$Types[$_] -eq '#microsoft.graph.group' }) | Select-Object -Unique)) {
        foreach ($n in @([string]$Names[[string]$id], [string]$id | Where-Object { $_ } | Select-Object -Unique)) {
            if (-not $byName.ContainsKey($n)) { $byName[$n] = New-Object System.Collections.Generic.List[string] }
            if (-not $byName[$n].Contains([string]$id)) { $byName[$n].Add([string]$id) }
        }
    }
    $back = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($oid in @($Stored.ByPrincipal.Keys)) {
        foreach ($way in @(Get-SIStoredGroupWays -Stored $Stored.ByPrincipal[$oid])) {
            $steps = New-Object System.Collections.Generic.List[object]
            $prev = [string]$oid; $gone = $false
            for ($i = 0; $i -lt $way.Groups.Count; $i++) {
                $name = [string]$way.Groups[$i]
                $cand = @(if ($byName.ContainsKey($name)) { $byName[$name].ToArray() })
                if ($i -eq $way.Groups.Count - 1) { $cand = @($cand | Where-Object { $GroupMap.ContainsKey($_) }); if ($cand.Count -eq 0) { $gone = $true; break } }
                $seen = @($cand | Where-Object { (& $has $PimGroups $prev $_) -or (& $has $MemberToGroups $prev $_) -or (& $has $PimGroupMembers $prev $_) }) | Select-Object -First 1
                if ($seen) { $prev = [string]$seen; continue }
                $open = $null
                if ($cand.Count -eq 0) { $open = 'stored:' + $name }
                elseif ($KindsUnread -and $prev.StartsWith('stored:')) { $open = $cand[0] }      # who it is was not read, so the step may stand under an id without a name
                else { $open = @($cand | Where-Object { (($way.Member -or $way.Groups.Count -gt 1) -and -not $WholeMembers.Contains($_)) -or (-not $way.Member -and -not $WholeSchedules.Contains($_)) }) | Select-Object -First 1 }
                if (-not $open) { $gone = $true; break }
                $steps.Add(@($prev, [string]$open)); $prev = [string]$open
                if ($open.StartsWith('stored:')) { $Names[$open] = $name }
            }
            if ($gone -or $steps.Count -eq 0) { continue }
            $into = $(if ($way.Member) { $MemberToGroups } else { $PimGroups })
            foreach ($s in $steps) {
                if (-not $into.ContainsKey($s[0])) { $into[$s[0]] = New-Object System.Collections.Generic.HashSet[string] }
                [void]$into[$s[0]].Add($s[1])
            }
            [void]$back.Add([string]$oid)
        }
    }
    , $back
}

function Get-SIEntraRoleReadPartialText {
    <# Why the role facts of this run are partial (#899), '' when they are not: stamped on every identity (ENTRA_RoleReadPartial). #>
    if ($script:_SICache -and $script:_SICache.ContainsKey('RoleReadPartial')) { return [string]$script:_SICache['RoleReadPartial'] }
    ''
}

function New-SIIdDuplicateWatch {
    <#
        #899 (users, service principals, role-holding groups): the ids a list read answered, to see whether any came twice.
        Ids are kept as GUIDs where they are one (16 bytes each). A WARNING in the step log only (Write-SIIdDuplicateWarning):
        no state changes, nothing is marked not complete.
    #>
    param([Parameter(Mandatory)][string]$Label)
    [pscustomobject]@{ Label = $Label; Guids = (New-Object 'System.Collections.Generic.HashSet[guid]'); Other = (New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase))
                       Duplicates = (New-Object System.Collections.Generic.List[string]); Count = 0 }
}

function Add-SIIdDuplicateWatch {
    <# Adds the ids of one page of rows to the watch (-Watch from New-SIIdDuplicateWatch). Never throws. #>
    param($Watch, [AllowEmptyCollection()][object[]]$Rows = @())
    if ($null -eq $Watch) { return }
    try {
        foreach ($r in @($Rows)) {
            if ($null -eq $r) { continue }
            $p = $r.PSObject.Properties['id']; if (-not $p -or -not $p.Value) { continue }
            $s = ([string]$p.Value).Trim(); $Watch.Count++
            $g = [guid]::Empty
            $new = $(if ([guid]::TryParse($s, [ref]$g)) { $Watch.Guids.Add($g) } else { $Watch.Other.Add($s) })
            if (-not $new) { $Watch.Duplicates.Add($s.ToLowerInvariant()) }
        }
    } catch { }
}

function Write-SIIdDuplicateWarning {
    <# The one WARNING line of a watch that saw an id twice (count + ids); nothing when none did. Returns the line or ''. #>
    param($Watch)
    if ($null -eq $Watch -or $Watch.Duplicates.Count -eq 0) { return '' }
    $ids = @($Watch.Duplicates | Sort-Object -Unique)
    $line = '[perms] {0}: Graph answered {1} row(s) whose id it had already answered ({2} id(s): {3}) -- the read may be inconsistent; it is used as read' -f $Watch.Label, $Watch.Duplicates.Count, $ids.Count, ($ids -join ', ')
    if (Get-Command -Name Write-SIWarn -ErrorAction SilentlyContinue) { Write-SIWarn $line } else { Write-Warning $line }
    $line
}

function Resolve-SIWorkspaceFromResourceId {
    # Get-AzOperationalInsightsWorkspace -ResourceId is NOT a valid parameter
    # set in PS 5.1's Az.OperationalInsights. Parse the resource ID into
    # subscriptionId / RG / name, set context, then call by RG+Name.
    param([Parameter(Mandatory)][string]$ResourceId)
    if ($ResourceId -notmatch '^/subscriptions/(?<sub>[^/]+)/resourceGroups/(?<rg>[^/]+)/providers/Microsoft\.OperationalInsights/workspaces/(?<name>[^/]+)$') {
        throw "Workspace ResourceId not in expected format: $ResourceId"
    }
    $sub = $matches.sub; $rg = $matches.rg; $name = $matches.name
    $prevCtx = Get-SIAzContext
    if (-not $prevCtx -or $prevCtx.Subscription.Id -ne $sub) {
        Set-SIAzContext -SubscriptionId $sub -WarningAction SilentlyContinue | Out-Null
    }
    return Get-SIAzOperationalInsightsWorkspace -ResourceGroupName $rg -Name $name -ErrorAction Stop
}

function Get-SIGraphHttpStatus {
    # Extract numeric HTTP status from a Graph exception. Returns 0 if the
    # error wasn't an HTTP response (DNS, network reset, etc.).
    param([Parameter(Mandatory)][System.Management.Automation.ErrorRecord]$ErrorRecord)
    $resp = $ErrorRecord.Exception.Response
    if ($resp -and $resp.StatusCode) { return [int]$resp.StatusCode }
    # PS5.1 sometimes wraps WebException differently; fall back to message scrape
    if ($ErrorRecord.Exception.Message -match '\((\d{3})\)') { return [int]$Matches[1] }
    return 0
}

function Invoke-SIGraphPaged {
    # Internal: GET a Graph endpoint with @odata.nextLink paging. Returns
    # combined .value array. Caller passes the full URL minus host (we add it).
    #
    # Retries transient errors (429 throttle, 502/503/504 gateway, network reset)
    # up to 3 attempts with exponential backoff (1s, 2s, 4s). Permanent errors
    # (401/403/404, malformed query) propagate immediately so the caller can
    # decide what to do (e.g. emit a domain-specific warning for "no P2 license").
    param(
        [Parameter(Mandatory)][string]$RelativeUrl,
        [Parameter(Mandatory)][string]$Token,
        # page by page (#702 / customer B 2026-10-15): each page's rows are handed to this block ({ param($PageRows) }) and NOT
        # kept -- the result is then empty. Memory follows a page, not the tenant.
        [scriptblock]$OnPage
    )
    $url = if ($RelativeUrl -match '^https?://') { $RelativeUrl } else { 'https://graph.microsoft.com/v1.0' + $RelativeUrl }
    $all = New-Object System.Collections.ArrayList
    $headers = @{ Authorization = ('Bearer ' + $Token); 'ConsistencyLevel' = 'eventual' }
    # The server's Retry-After, read correctly on BOTH editions (pwsh 7's HttpResponseMessage has no
    # header indexer). Loaded on demand from the shared pager.
    if (-not (Get-Command -Name 'Get-SIRetryAfterSeconds' -ErrorAction SilentlyContinue)) {
        $pagerFile = Join-Path $PSScriptRoot 'Invoke-SIPagedRest.ps1'
        if (Test-Path -LiteralPath $pagerFile) { . $pagerFile }
    }
    $asked = New-Object 'System.Collections.Generic.HashSet[string]'
    while ($url) {
        if (-not $asked.Add([string]$url)) { throw ('Microsoft Graph {0}: the same next page was given twice -- the list could not be read whole' -f ([uri]$url).AbsolutePath) }
        $hostWhy = Test-SITokenHost -Resource 'https://graph.microsoft.com/' -Uri ([string]$url); if ($hostWhy) { throw ('Microsoft Graph {0}' -f $hostWhy) }   # a next page's address comes out of an answer
        $attempt = 0
        # 5 attempts, honouring Retry-After (#125). This runs once PER service principal across
        # potentially thousands of them, so Graph throttling is the NORMAL case -- and 3 attempts at
        # 1s/2s ignored the server's backoff, gave up, and the caller published the principal with NO
        # permissions: a silent under-tiering.
        $maxAttempts = 5
        $resp = $null
        $renewed = $false
        while ($true) {
            $attempt++
            # #882 (A1): a read of many pages outlives one token -- the cached token before every page (Get-SIGraphToken hands
            # it back until it nears its expiry), and after a 401 ONE forced new token and the SAME page again
            if (Get-Command -Name Get-SIGraphToken -ErrorAction SilentlyContinue) { try { $tk = [string](Get-SIGraphToken -Resource Graph); if ($tk) { $headers['Authorization'] = 'Bearer ' + $tk } } catch { } }
            try {
                $resp = Invoke-RestMethod -TimeoutSec 300 -Method Get -Uri $url -Headers $headers -ErrorAction Stop
                break
            } catch {
                $status = Get-SIGraphHttpStatus -ErrorRecord $_
                if ($status -eq 401 -and -not $renewed -and (Get-Command -Name Get-SIGraphToken -ErrorAction SilentlyContinue)) {
                    $renewed = $true; $attempt--
                    $tk = $null; try { $tk = [string](Get-SIGraphToken -Resource Graph -ForceRefresh) } catch { $tk = $null }
                    if ($tk) { $headers['Authorization'] = 'Bearer ' + $tk; continue }
                }
                $isTransient = ($status -in 429,502,503,504) -or ($status -eq 0)
                if (-not $isTransient -or $attempt -ge $maxAttempts) { throw }
                $delay = $null
                if (Get-Command -Name 'Get-SIRetryAfterSeconds' -ErrorAction SilentlyContinue) { $delay = Get-SIRetryAfterSeconds -ErrorRecord $_ }
                if ($null -eq $delay) { $delay = [Math]::Pow(2, $attempt) }   # 2, 4, 8, 16s
                if ($delay -gt 60) { $delay = 60 }
                # Per-retry warnings on busy tenants (PIM scans across 80+
                # role-bearing groups can fire 50+ retries that all auto-
                # recover) drown the launcher trace. Bump a counter for an
                # end-of-phase summary line; keep the per-call detail
                # available via -Verbose for debugging.
                if (-not $script:_SIGraphRetryCount) { $script:_SIGraphRetryCount = @{} }
                $key = "HTTP$status"
                if (-not $script:_SIGraphRetryCount.ContainsKey($key)) { $script:_SIGraphRetryCount[$key] = 0 }
                $script:_SIGraphRetryCount[$key]++
                # #1049 F0: the same counts and the time waited, process-wide -- said once per source (Write-SIGraphRetrySummary)
                if ($null -eq $global:SI_GraphRetryCount) { $global:SI_GraphRetryCount = @{} }
                $global:SI_GraphRetryCount[$key] = 1 + [int]$global:SI_GraphRetryCount[$key]
                $global:SI_GraphRetrySleptSeconds = [double]$global:SI_GraphRetrySleptSeconds + [double]$delay
                Write-Verbose ('Graph transient error (HTTP {0}) on {1} -- retry {2}/{3} in {4}s' -f $status, $url, $attempt, $maxAttempts, $delay)
                Start-Sleep -Seconds $delay
            }
        }
        if ($resp.value) {
            if ($OnPage) { $null = & $OnPage @($resp.value) }
            else { foreach ($v in $resp.value) { [void]$all.Add($v) } }
        } elseif ($resp -and -not $resp.value -and $resp.PSObject.Properties['id']) {
            [void]$all.Add($resp)
        } elseif ($null -eq $resp -or ($null -eq $resp.value -and -not $resp.PSObject.Properties['value'])) {
            throw ('Microsoft Graph {0}: the answer has no list in it -- not read' -f ([uri]$url).AbsolutePath)
        }
        $url = $resp.'@odata.nextLink'
    }
    return $all.ToArray()
}

function Test-SIEntraRolesCanBeKept {
    <# May this run go on with the STORED roles when a role list could not be read at all (#1862: a permission refused, or the
       service down)? Only when the stored records were read and at least one identity in them holds a role: an install that
       never read the roles has nothing to keep, and "nobody holds a role" would be false -- then the discovery fails, as before. #>
    $st = Get-SIEntraStoredRoles
    [bool]($st -and $st.Known -and $st.ByPrincipal -and $st.ByPrincipal.Count -gt 0)
}

function Get-SIEntraRoleDefinitionMap {
    # Returns @{ <roleDefinitionId GUID> = <displayName> } -- needed because
    # roleAssignments come back keyed by roleDefinitionId, but the catalog
    # matches by DisplayName ("Global Administrator", etc.).
    param([Parameter(Mandatory)][string]$Token)
    if ($script:_SICache.ContainsKey('RoleDefMap')) { Write-SIInfo '[perms] role definitions (cache hit)'; return $script:_SICache['RoleDefMap'] }
    # LIST KEPT: a name look-up -- role id + name
    try { $rows = Invoke-SIGraphPaged -RelativeUrl '/roleManagement/directory/roleDefinitions?$select=id,displayName' -Token $Token }
    catch {
        Set-SIEntraRoleReadPart -Part 'Definitions' -Complete $false -ErrorText $_.Exception.Message -Right $(if ((Get-SIGraphHttpStatus -ErrorRecord $_) -eq 403) { 'RoleManagement.Read.Directory' } else { '' })
        if (-not (Test-SIEntraRolesCanBeKept)) { throw }
        # the identities are still collected: both role lists then keep every identity's stored roles, and the run is partial for them
        $script:_SICache['RoleDefUnread'] = 'the role definitions could not be read: ' + $_.Exception.Message
        $script:_SICache['RoleDefMap'] = @{}
        return $script:_SICache['RoleDefMap']
    }
    $map = @{}
    foreach ($r in $rows) {
        if ($r.id -and $r.displayName) { $map[[string]$r.id] = [string]$r.displayName }
    }
    Set-SIEntraRoleReadPart -Part 'Definitions' -Complete ($map.Count -gt 0) -ErrorText $(if ($map.Count -gt 0) { '' } else { 'no role definition was read' })
    $script:_SICache['RoleDefMap'] = $map
    return $map
}

function Get-SIEntraRoleAssignmentKey {
    <# PURE. The key one role assignment is found by: '<principal id>|<role definition id>|<directory scope id>' (the ids
       lower case; no scope = '/', the tenant). #>
    param([AllowNull()][AllowEmptyString()][string]$PrincipalId, [AllowNull()][AllowEmptyString()][string]$RoleDefinitionId, [AllowNull()][AllowEmptyString()][string]$DirectoryScopeId)
    $s = ([string]$DirectoryScopeId).Trim(); if (-not $s) { $s = '/' }
    '{0}|{1}|{2}' -f ([string]$PrincipalId).Trim().ToLowerInvariant(), ([string]$RoleDefinitionId).Trim().ToLowerInvariant(), $s
}

function Get-SIEntraActivatedRoleAssignments {
    <#
        The role assignments that exist ONLY because an eligible role is activated right now (Privileged Identity
        Management): ONE paged tenant-wide read of the assignment schedule instances (assignmentType 'Activated'), cached
        for the run -- the role maps and the identity context both use it, so it is asked for once, never per identity.
        Returns @{ Complete; Error; ByKey = @{ <Get-SIEntraRoleAssignmentKey> = <end of the activation, ISO text or ''> } }.
        -CacheOnly: what this run already read, or $null (no read is made).
        NEVER THROWS: in a tenant without Privileged Identity Management, or when the read is refused, no activation can
        be told apart by this read. Set-SIEntraActivatedByEligible then decides by what else is known: an active role the same
        principal can also switch on counts as switched on, every other one as permanent. The run says so.
    #>
    param([string]$Token = '', [switch]$CacheOnly)
    if ($script:_SICache -and $script:_SICache.ContainsKey('ActivatedAssignments')) { return $script:_SICache['ActivatedAssignments'] }
    if ($CacheOnly) { return $null }
    $state = @{ Complete = $false; Error = ''; ByKey = @{} }
    try {
        # LIST KEPT: a join read -- which (principal, role, scope) is an activation and until when; the assignment itself is read once, elsewhere
        $rows = Invoke-SIGraphPaged -RelativeUrl ('/roleManagement/directory/roleAssignmentScheduleInstances?$filter=' + [uri]::EscapeDataString("assignmentType eq 'Activated'")) -Token $Token
        # #899: the same answer shape as the role lists -- an id answered twice is said (a WARNING only)
        $aw = New-SIIdDuplicateWatch -Label 'activated role assignments'; Add-SIIdDuplicateWatch -Watch $aw -Rows @($rows); $null = Write-SIIdDuplicateWarning $aw
        foreach ($r in @($rows)) {
            if ($null -eq $r) { continue }
            $tp = $r.PSObject.Properties['assignmentType']
            if (-not $tp -or [string]$tp.Value -ne 'Activated') { continue }
            $pp = $r.PSObject.Properties['principalId']; $rp = $r.PSObject.Properties['roleDefinitionId']
            if (-not $pp -or -not $rp -or -not $pp.Value -or -not $rp.Value) { continue }
            $sp = $r.PSObject.Properties['directoryScopeId']; $scope = ''; if ($sp) { $scope = [string]$sp.Value }
            $ep = $r.PSObject.Properties['endDateTime']; $end = ''
            if ($ep -and $null -ne $ep.Value) { if ($ep.Value -is [datetime]) { $end = $ep.Value.ToUniversalTime().ToString('o') } else { $end = [string]$ep.Value } }
            $state.ByKey[(Get-SIEntraRoleAssignmentKey -PrincipalId ([string]$pp.Value) -RoleDefinitionId ([string]$rp.Value) -DirectoryScopeId $scope)] = $end
        }
        $state.Complete = $true
    } catch {
        $state.Error = [string]$_.Exception.Message
        $state.ByKey = @{}
        # said to the customer: a role somebody switched on for a few hours reads as a lasting one in this run. A tenant without the
        # licence has no such roles to tell apart: a plain line, no warning
        $line = '[perms] it could not be read which roles are only activated for a while ({0}) -- it is not known who switched one on: an active role that the account can also switch on itself counts as switched on in this run, unless it was a lasting one the last time, and every other active role counts as a lasting one' -f ((([string]$state.Error) -split "`r?`n")[0])
        if ($state.Error -match '(?i)licen[sc]e|premium' -and (Get-Command -Name Write-SIInfo -ErrorAction SilentlyContinue)) { Write-SIInfo $line }
        elseif (Get-Command -Name Write-SIWarn -ErrorAction SilentlyContinue) { Write-SIWarn $line } else { Write-Warning $line }
    }
    $script:_SICache['ActivatedAssignments'] = $state
    return $state
}

function Set-SIEntraActivatedByEligible {
    <#
        Which roles are switched on right now could NOT be read (Get-SIEntraActivatedRoleAssignments not complete): an active
        role is then no proof of a lasting one. An active role of a principal that is eligible for the same role, at the same
        place or for the whole tenant, moves out of the permanent map (-Permanent, changed in place) to the activated roles,
        and its assignments read 'activated' in the scopes. It stays permanent when one of its assignments has no such
        eligibility, or when the stored record says it was permanent at the last read: what can't be read takes nothing back.
        Runs after the eligible roles are in the run's scopes, before Add-SIEntraActivatedRolesToEligible.
    #>
    param([AllowNull()][hashtable]$Permanent)
    $read = Get-SIEntraActivatedRoleAssignments -CacheOnly
    if ($null -eq $read -or $read.Complete -or $null -eq $Permanent -or -not $script:_SICache.ContainsKey('RoleScopes')) { return }
    $scopes = $script:_SICache['RoleScopes']
    $found = New-Object System.Collections.Generic.List[object]
    foreach ($id in @($scopes.Keys)) {
        if (-not $Permanent.ContainsKey($id)) { continue }
        $entries = @($scopes[$id])
        $can = @($entries | Where-Object { [string]$_.assignment -eq 'eligible' })
        if ($can.Count -eq 0) { continue }
        foreach ($name in @($Permanent[$id])) {
            $on = @($entries | Where-Object { [string]$_.assignment -eq 'active' -and [string]$_.role -eq [string]$name })
            if ($on.Count -eq 0) { continue }
            $other = @($on | Where-Object { $a = $_; -not @($can | Where-Object { [string]$_.roleId -eq [string]$a.roleId -and ([string]$_.scopeId -eq '/' -or [string]$_.scopeId -eq [string]$a.scopeId) }).Count })
            if ($other.Count -eq 0) { $found.Add([pscustomobject]@{ Id = [string]$id; Role = [string]$name; On = $on }) }
        }
    }
    if ($found.Count -eq 0) { return }
    $stored = Get-SIEntraStoredRoles
    if (-not $script:_SICache.ContainsKey('ActivatedRolesMap')) { $script:_SICache['ActivatedRolesMap'] = @{} }
    $act = $script:_SICache['ActivatedRolesMap']
    $n = 0
    foreach ($x in $found) {
        $was = $null; if ($stored.Known) { $was = $stored.ByPrincipal[$x.Id.ToLowerInvariant()] }
        if ($was -and @($was.Permanent) -contains $x.Role) { continue }
        if (-not $act.ContainsKey($x.Id)) { $act[$x.Id] = New-Object System.Collections.ArrayList }
        if (-not ($act[$x.Id] -contains $x.Role)) { [void]$act[$x.Id].Add($x.Role) }
        $left = New-Object System.Collections.ArrayList
        foreach ($r in @($Permanent[$x.Id])) { if ([string]$r -ne $x.Role) { [void]$left.Add($r) } }
        if ($left.Count -gt 0) { $Permanent[$x.Id] = $left } else { $Permanent.Remove($x.Id) }
        foreach ($e in $x.On) { $e.assignment = 'activated' }
        $n++
    }
    if ($n -eq 0) { return }
    $msg = 'it could not be read which roles are only switched on for a while; {0} active role(s) that the account can also switch on itself count as switched on this run' -f $n
    # the roles of the last time are not there to compare with: nothing is closed on it
    if (-not $stored.Known -and $stored.Error -and $stored.Error -ne 'no database is configured') { Add-SIEntraRolesKeptNote -Message ($msg + ' -- the roles of the last time could not be read either (' + $stored.Error + '), and the reports on role lists close nothing this run'); return }
    Write-SIInfo ('[perms] ' + $msg)
}

function Add-SIEntraActivatedRolesToEligible {
    <# The roles a principal holds only because they are activated right now (kept by
       Get-SIEntraRoleAssignmentsByPrincipal) are ELIGIBLE roles: added to the eligible map, each role once. #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Map)
    if (-not $script:_SICache -or -not $script:_SICache.ContainsKey('ActivatedRolesMap')) { return }
    $act = $script:_SICache['ActivatedRolesMap']
    foreach ($id in @($act.Keys)) {
        if (-not $Map.ContainsKey($id)) { $Map[$id] = New-Object System.Collections.ArrayList }
        foreach ($name in @($act[$id])) { if ($name -and -not ($Map[$id] -contains $name)) { [void]$Map[$id].Add($name) } }
    }
}

function Get-SIEntraRoleAssignmentsByPrincipal {
    # Bulk fetch ALL Entra directory roleAssignments tenant-wide, bucket by
    # principalId. One Graph call (paged), then O(1) lookups per asset.
    # Returns @{ <principalId> = @(<roleDisplayName1>, <roleDisplayName2>, ...) }
    param(
        [Parameter(Mandatory)][string]$Token,
        [Parameter(Mandatory)][hashtable]$RoleDefinitionMap
    )
    if ($script:_SICache.ContainsKey('PermRolesMap')) { Write-SIInfo '[perms] role assignments permanent (cache hit)'; return $script:_SICache['PermRolesMap'] }
    # #899: read until two reads agree (Read-SIEntraRoleSetChecked). #1862: a read that is refused or fails keeps every identity's
    # stored roles (the run is partial for them); nothing stored to keep = the discovery fails, as before
    $unread = [string]$script:_SICache['RoleDefUnread']
    if (-not $unread) {
    try { $read = Read-SIEntraRoleSetChecked -RelativeUrl '/roleManagement/directory/roleAssignments' -Token $Token -Label 'role assignments (permanent)' -RoleDefinitionIds @($RoleDefinitionMap.Keys) }
    catch {
        Set-SIEntraRoleReadPart -Part 'Permanent' -Complete $false -ErrorText $_.Exception.Message -Right $(if ((Get-SIGraphHttpStatus -ErrorRecord $_) -eq 403) { 'RoleManagement.Read.Directory' } else { '' })
        if (-not (Test-SIEntraRolesCanBeKept)) { throw }
        $unread = [string]$_.Exception.Message
    }
    }
    if ($unread) {
        $kept = @{}
        Resolve-SIEntraRoleReadIncomplete -Kind 'Permanent' -Map $kept -Why $unread
        $script:_SICache['ActivatedRolesMap'] = @{}
        $script:_SICache['PermRolesMap'] = $kept
        return $kept
    }
    if ($read.Complete) { Write-SIInfo $read.Line } elseif (Get-Command -Name Write-SIWarn -ErrorAction SilentlyContinue) { Write-SIWarn $read.Line } else { Write-Warning $read.Line }
    $rows = @($read.Rows)
    $byPrincipal = @{}
    # every assignment WITH ITS SCOPE (Get-SIEntraRoleScopesByPrincipal -> si_entra_role_scopes). OWNER 2026-10-11: a role
    # assigned on an administrative unit or on one object (directoryScopeId other than '/') KEEPS THE ROLE'S TIER -- it is
    # in the map below, which feeds the privilege tier, exactly as the same role tenant-wide, in every tier. For TIER 0
    # only, that it is scoped is said beside the tier as a LEVEL (level 1 = tenant-wide, level 2 = scoped only:
    # si_privilege_tier_level, built from the scopes kept here by discovery/Get-SIEntraContext.ps1); a scoped Tier 1 /
    # Tier 2 role has no level, its scope is listed in si_entra_role_scopes. No scope on the row = tenant-wide.
    # AN ACTIVATED ROLE IS AN ELIGIBLE ROLE: an assignment that exists only because an eligible role is activated right now
    # (Privileged Identity Management) is NOT permanent -- it stays out of the map below and is counted with the eligible
    # roles (Get-SIEntraPIMEligibleByPrincipal adds it), carrying "activated until" in si_entra_role_scopes.
    $activated = Get-SIEntraActivatedRoleAssignments -Token $Token
    $activatedRoles = @{}
    if (-not $script:_SICache.ContainsKey('RoleScopes')) { $script:_SICache['RoleScopes'] = @{} }
    $scopes = $script:_SICache['RoleScopes']
    foreach ($r in $rows) {
        $objId = [string]$r.principalId
        $rid = [string]$r.roleDefinitionId
        if (-not $objId -or -not $rid) { continue }
        $name = $RoleDefinitionMap[$rid]
        if (-not $name) { continue }
        $scopeId = '/'
        $scopeProp = $r.PSObject.Properties['directoryScopeId']
        if ($scopeProp -and -not [string]::IsNullOrWhiteSpace([string]$scopeProp.Value)) { $scopeId = ([string]$scopeProp.Value).Trim() }
        if (-not $scopes.ContainsKey($objId)) { $scopes[$objId] = New-Object System.Collections.ArrayList }
        [void]$scopes[$objId].Add([pscustomobject]@{ roleId = $rid; role = [string]$name; scopeId = $scopeId; assignment = 'active' })
        if ($activated -and $activated.ByKey.ContainsKey((Get-SIEntraRoleAssignmentKey -PrincipalId $objId -RoleDefinitionId $rid -DirectoryScopeId $scopeId))) {
            if (-not $activatedRoles.ContainsKey($objId)) { $activatedRoles[$objId] = New-Object System.Collections.ArrayList }
            if (-not ($activatedRoles[$objId] -contains $name)) { [void]$activatedRoles[$objId].Add($name) }
            continue
        }
        if (-not $byPrincipal.ContainsKey($objId)) { $byPrincipal[$objId] = New-Object System.Collections.ArrayList }
        if (-not ($byPrincipal[$objId] -contains $name)) { [void]$byPrincipal[$objId].Add($name) }
    }
    $script:_SICache['ActivatedRolesMap'] = $activatedRoles
    if ($read.Complete) { Set-SIEntraRoleReadPart -Part 'Permanent' -Complete $true }
    else {
        # NOT complete: what this run saw + every principal's stored permanent roles (or the discovery fails, as before)
        Resolve-SIEntraRoleReadIncomplete -Kind 'Permanent' -Map $byPrincipal -Except $activatedRoles -Why ('the reads did not agree: {0} assignment(s) seen' -f $read.Count)
    }
    $script:_SICache['PermRolesMap'] = $byPrincipal
    return $byPrincipal
}

function Get-SIEntraMfaRegistrationByPrincipal {
    # ONE bulk paged call against /reports/authenticationMethods/userRegistrationDetails
    # returns MFA + SSPR + passwordless registration for every user. Replaces
    # legacy v1's per-user /authentication/methods loop (which was N+1 + 429-prone).
    #
    # Returns @{ <userObjectId> = pscustomobject@{
    #     IsMfaRegistered, IsMfaCapable, IsPasswordlessCapable,
    #     IsSsprRegistered, IsSsprCapable, IsSsprEnabled,
    #     MfaMethods=@(string), MfaMethodCount,
    #     DefaultMfaMethod, SystemPreferredAuthMethods=@(string),
    #     PreferredSecondaryAuthMethod, MfaLastUpdatedDateTime
    # } }
    #
    # Permission: UserAuthenticationMethod.Read.All (already required for
    # the legacy fallback path) OR AuditLog.Read.All for the bulk endpoint.
    #
    # #522 UNKNOWN IS NEVER "NO MFA". Before this, a failed fetch (licence / permission / throttling on a large tenant)
    # returned an EMPTY map and the discovery then defaulted every user to "MFA not registered" -- customer H flagged 8,836
    # of ~8,994. Now the pages already read are kept (Invoke-SIPagedRest never throws), the outcome is recorded
    # (Get-SIEntraMfaRegistrationState), the run says in ONE plain line that MFA data is missing, and a user without a
    # registration row gets MFA UNKNOWN ($null) from the discovery -- the reports read MfaIsRegistered == false, which a
    # null never matches.
    param(
        [Parameter(Mandatory)][string]$Token,
        # test seam: { param($Url, $Token) } returning Invoke-SIPagedRest's shape (Rows / Complete / Error / Count / Pages)
        [scriptblock]$Fetch
    )
    if ($script:_SICache.ContainsKey('MfaRegMap')) {
        Write-SIInfo '[perms] MFA registration details (cache hit)'
        return $script:_SICache['MfaRegMap']
    }
    Write-SIInfo '[perms] fetching MFA registration details (one bulk call to userRegistrationDetails)...'
    # #726: the map lives ON DISK (one entry per user, type-faithful, only the ids in memory) -- every tenant; $map[<id>] reads as before
    if (-not (Get-Command -Name New-SIDiskLookup -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'SI-DiskLookup.ps1')) }
    $byPrincipal = New-SIDiskLookup -Name 'mfa-registration'
    $regUrl = 'https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails?$top=999'
    # PAGE BY PAGE (#702, customer B 2026-10-15): each page of registration rows becomes its small map entries and is let go -- the
    # tenant's rows are never all held (22,955 at customer B). A pager (or a test seam) that hands back Rows instead is read the same.
    $onRegPage = { param($PageRows) foreach ($r in @($PageRows)) { & $addReg $r } }
    $addReg = { param($r)
        $oid = [string]$r.id
        if (-not $oid) { return }
        # v3 data model: the registration row is the 'registration' part of the user's Entra record
        if (Get-Command -Name Add-SIRecordPart -ErrorAction SilentlyContinue) { Add-SIRecordPart -Provider 'entra' -RecordType 'user' -Key $oid -Part 'registration' -Object $r }
        # Drop 'password' from method list -- holding a password isn't MFA on its own.
        $methodsRaw = if ($r.PSObject.Properties['methodsRegistered'] -and $r.methodsRegistered) { @($r.methodsRegistered) } else { @() }
        $mfaMethods = @($methodsRaw | Where-Object { $_ -and $_ -ne 'password' })
        $null = $byPrincipal.Put($oid, (ConvertTo-SIDiskLookupText -InputObject ([pscustomobject]@{
            IsMfaRegistered             = if ($r.PSObject.Properties['isMfaRegistered'])             { [bool]$r.isMfaRegistered }             else { $null }   # #522 absent = unknown, never "no MFA"
            IsMfaCapable                = if ($r.PSObject.Properties['isMfaCapable'])                { [bool]$r.isMfaCapable }                else { $false }
            IsPasswordlessCapable       = if ($r.PSObject.Properties['isPasswordlessCapable'])       { [bool]$r.isPasswordlessCapable }       else { $false }
            IsSsprRegistered            = if ($r.PSObject.Properties['isSsprRegistered'])            { [bool]$r.isSsprRegistered }            else { $false }
            IsSsprCapable               = if ($r.PSObject.Properties['isSsprCapable'])               { [bool]$r.isSsprCapable }               else { $false }
            IsSsprEnabled               = if ($r.PSObject.Properties['isSsprEnabled'])               { [bool]$r.isSsprEnabled }               else { $false }
            IsAdmin                     = if ($r.PSObject.Properties['isAdmin'])                     { [bool]$r.isAdmin }                     else { $false }
            MfaMethods                  = $mfaMethods
            MfaMethodCount              = $mfaMethods.Count
            # the report's whole list as it came (password included): the change key of the saved per-user sign-in methods
            # (SI-SignInMethodsChoice.ps1) -- a user whose list and lastUpdatedDateTime did not change is not read again
            MethodsRegistered           = @($methodsRaw | Where-Object { $_ } | ForEach-Object { [string]$_ })
            DefaultMfaMethod            = if ($r.PSObject.Properties['defaultMfaMethod'])            { [string]$r.defaultMfaMethod }          else { '' }
            # @( ) around the whole if (#726): an empty list must stay a list through the on-disk map (an if-statement's empty
            # result is "nothing", which the on-disk entry can only keep as null -- and @($null) is one null, not none)
            SystemPreferredAuthMethods  = @(if ($r.PSObject.Properties['systemPreferredAuthenticationMethods']) { $r.systemPreferredAuthenticationMethods })
            PreferredSecondaryAuthMethod= if ($r.PSObject.Properties['userPreferredMethodForSecondaryAuthentication']) { [string]$r.userPreferredMethodForSecondaryAuthentication } else { '' }
            MfaLastUpdatedDateTime      = if ($r.PSObject.Properties['lastUpdatedDateTime'])         { [string]$r.lastUpdatedDateTime }       else { '' }
        })))
    }
    $page = $null
    try {
        if ($Fetch) { $page = & $Fetch $regUrl $Token }
        else {
            if (-not (Get-Command -Name Invoke-SIPagedRest -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'Invoke-SIPagedRest.ps1') }
            # the reports endpoint throttles hard on large tenants -- a longer retry budget than the default
            $page = Invoke-SIPagedRest -Url $regUrl -Token $Token -SourceLabel 'MFA registration' -MaxAttempts 6 -OnPage $onRegPage
        }
    } catch {
        $page = [pscustomobject]@{ Rows = @(); Complete = $false; Error = $_.Exception.Message; Count = 0; Pages = 0 }
    }
    if ($page -and $page.Rows) { & $onRegPage @($page.Rows) }
    $complete = [bool]($page -and $page.Complete)
    $script:_SICache['MfaRegState'] = [pscustomobject]@{ Complete = $complete; Users = $byPrincipal.Count; Error = $(if ($page) { [string]$page.Error } else { 'no answer' }) }
    if ($complete) {
        Write-SIInfo ('[perms] MFA registration details: {0} users with registration data' -f $byPrincipal.Count)
    } else {
        $line = Get-SIMfaMissingLine -State $script:_SICache['MfaRegState']
        if (Get-Command -Name Write-SIWarn -ErrorAction SilentlyContinue) { Write-SIWarn $line } else { Write-Warning $line }
    }
    $script:_SICache['MfaRegMap'] = $byPrincipal
    return $byPrincipal
}

function ConvertTo-SIUserMfaFields {
    <#
        PURE. One user's MFA registration entry (from Get-SIEntraMfaRegistrationByPrincipal) -> the ENTRA_Mfa* values of
        its discovery record. No entry = MFA UNKNOWN: every value $null (#522 -- never $false, which the reports read as
        "no MFA").
    #>
    param($Entry)
    if ($null -eq $Entry) {
        return @{
            ENTRA_MfaIsRegistered = $null; ENTRA_MfaIsCapable = $null; ENTRA_IsPasswordlessCapable = $null
            ENTRA_IsSsprRegistered = $null; ENTRA_IsSsprCapable = $null; ENTRA_IsSsprEnabled = $null
            ENTRA_MfaMethods = $null; ENTRA_MfaMethodCount = $null; ENTRA_MfaDefaultMethod = $null
            ENTRA_MfaSystemPreferredMethods = $null; ENTRA_MfaPreferredSecondary = $null; ENTRA_MfaLastUpdatedDateTime = $null
        }
    }
    @{
        ENTRA_MfaIsRegistered           = $Entry.IsMfaRegistered
        ENTRA_MfaIsCapable              = $Entry.IsMfaCapable
        ENTRA_IsPasswordlessCapable     = $Entry.IsPasswordlessCapable
        ENTRA_IsSsprRegistered          = $Entry.IsSsprRegistered
        ENTRA_IsSsprCapable             = $Entry.IsSsprCapable
        ENTRA_IsSsprEnabled             = $Entry.IsSsprEnabled
        ENTRA_MfaMethods                = @($Entry.MfaMethods)
        ENTRA_MfaMethodCount            = [int]$Entry.MfaMethodCount
        ENTRA_MfaDefaultMethod          = [string]$Entry.DefaultMfaMethod
        ENTRA_MfaSystemPreferredMethods = @($Entry.SystemPreferredAuthMethods)
        ENTRA_MfaPreferredSecondary     = [string]$Entry.PreferredSecondaryAuthMethod
        ENTRA_MfaLastUpdatedDateTime    = [string]$Entry.MfaLastUpdatedDateTime
    }
}

function Get-SIEntraMfaRegistrationState {
    <# The outcome of this process's MFA registration read: Complete / Users / Error ($null when it has not run). #>
    if ($script:_SICache.ContainsKey('MfaRegState')) { return $script:_SICache['MfaRegState'] }
    $null
}

function Get-SIMfaMissingLine {
    <# PURE. The one plain line a run prints when MFA registration could not be read (fully). #>
    param([Parameter(Mandatory)]$State)
    $why = [string]$State.Error
    $reason = if ($why -match 'HTTP 403|\(403\)|Forbidden') { 'access was refused -- the tenant needs an Entra ID P1 or P2 licence and the SecurityInsight identity needs AuditLog.Read.All' }
              elseif ($why -match 'HTTP 429|\(429\)|TooManyRequests') { 'Microsoft kept asking SecurityInsight to slow down' }
              elseif ($why) { $why } else { 'no reason given' }
    if ([int]$State.Users -gt 0) {
        return ('MFA registration data is incomplete for this run: it was read for {0:N0} users, then stopped ({1}). Users without data show MFA as unknown and are not reported as having no MFA.' -f [int]$State.Users, $reason)
    }
    ('MFA registration data is missing for this run: it could not be read ({0}). No user is reported as having no MFA; MFA shows as unknown.' -f $reason)
}

function Get-SIEntraPIMEligibleByPrincipal {
    # Same shape as Get-SIEntraRoleAssignmentsByPrincipal, but for PIM eligible
    # role assignments (roleEligibilitySchedules). User holds these but must
    # activate before use; still highly relevant for tier classification.
    param(
        [Parameter(Mandatory)][string]$Token,
        [Parameter(Mandatory)][hashtable]$RoleDefinitionMap
    )
    if ($script:_SICache.ContainsKey('EligRolesMap')) { Write-SIInfo '[perms] role assignments PIM eligible (cache hit)'; return $script:_SICache['EligRolesMap'] }
    $byPrincipal = @{}
    if ([string]$script:_SICache['RoleDefUnread']) {
        # without the role definitions no assignment can be named: the stored eligible roles are kept (never "none")
        Resolve-SIEntraRoleReadIncomplete -Kind 'Eligible' -Map $byPrincipal -Why ([string]$script:_SICache['RoleDefUnread'])
        $script:_SICache['EligRolesMap'] = $byPrincipal
        return $byPrincipal
    }
    try {
        # #899: read until two reads agree, as the permanent assignments
        $read = Read-SIEntraRoleSetChecked -RelativeUrl '/roleManagement/directory/roleEligibilitySchedules' -Token $Token -Label 'role assignments (PIM eligible)' -RoleDefinitionIds @($RoleDefinitionMap.Keys)
        if ($read.Complete) { Write-SIInfo $read.Line } elseif (Get-Command -Name Write-SIWarn -ErrorAction SilentlyContinue) { Write-SIWarn $read.Line } else { Write-Warning $read.Line }
        $rows = @($read.Rows)
    } catch {
        # Classify the failure so the warning matches reality:
        #   403  -> truly insufficient (no Entra ID P2, or Token lacks RoleManagement.Read.Directory)
        #   5xx  -> Graph backend transient (we already retried 3x in Invoke-SIGraphPaged)
        #   429  -> throttled past retry budget
        #   else -> unknown; surface the raw message
        $status = Get-SIGraphHttpStatus -ErrorRecord $_
        $reason = switch ($status) {
            403     { 'no Entra ID P2 license, or token missing RoleManagement.Read.Directory' }
            429     { 'throttled by Graph after 3 retry attempts' }
            502     { 'Graph gateway error (502) after 3 retry attempts -- transient' }
            503     { 'Graph service unavailable (503) after 3 retry attempts -- transient' }
            504     { 'Graph gateway timeout (504) after 3 retry attempts -- transient' }
            default { ('HTTP {0}' -f $status) }
        }
        Write-Warning ('PIM eligible fetch skipped ({0}): {1}' -f $reason, $_.Exception.Message)
        # NOT complete: "no eligible role" is unknown for every principal (a tenant without Entra ID P2 cannot be told
        # apart from a missing permission here)
        # -- unless Graph SAYS that the licence is missing: then nobody has an eligible role, and that is an answer
        $noLicence = Test-SINoPimLicence -ErrorText ('{0} {1}' -f $_.Exception.Message, $(if ($_.ErrorDetails) { [string]$_.ErrorDetails.Message } else { '' }))
        # ... unless somebody had one at the last read: then it is not believed, and everybody keeps what is stored
        $doubt = $noLicence -and -not (Test-SINoPimLicenceBelieved)
        if ($doubt) { $noLicence = $false; $reason = $script:SIPimLicenceDoubt }
        Set-SIEntraRoleReadPart -Part 'Eligible' -Complete $noLicence -ErrorText $(if ($noLicence) { '' } else { $reason + ': ' + $_.Exception.Message }) -Right $(if ($status -eq 403 -and -not $doubt) { 'RoleManagement.Read.Directory' } else { '' })
        # #899: a read that failed on a busy or broken service (not a refusal -- a tenant without Entra ID P2 is refused every
        # run, and has no eligible role to keep) keeps every principal's stored eligible roles when they can be read
        if ($doubt -or $status -in 0, 429, 500, 502, 503, 504) {
            try { Resolve-SIEntraRoleReadIncomplete -Kind 'Eligible' -Map $byPrincipal -Why $reason }
            catch { Write-Warning ('the stored eligible roles could not be kept either -- {0}' -f $_.Exception.Message) }
        }
        Set-SIEntraActivatedByEligible -Permanent $script:_SICache['PermRolesMap']
        Add-SIEntraActivatedRolesToEligible -Map $byPrincipal
        return $byPrincipal
    }
    # every eligible assignment with its scope; one scoped to an administrative unit or an object counts toward the tier
    # like the same role tenant-wide (see Get-SIEntraRoleAssignmentsByPrincipal)
    if (-not $script:_SICache.ContainsKey('RoleScopes')) { $script:_SICache['RoleScopes'] = @{} }
    $scopes = $script:_SICache['RoleScopes']
    foreach ($r in $rows) {
        $objId = [string]$r.principalId
        $rid = [string]$r.roleDefinitionId
        if (-not $objId -or -not $rid) { continue }
        $name = $RoleDefinitionMap[$rid]
        if (-not $name) { continue }
        $scopeId = '/'
        $scopeProp = $r.PSObject.Properties['directoryScopeId']
        if ($scopeProp -and -not [string]::IsNullOrWhiteSpace([string]$scopeProp.Value)) { $scopeId = ([string]$scopeProp.Value).Trim() }
        if (-not $scopes.ContainsKey($objId)) { $scopes[$objId] = New-Object System.Collections.ArrayList }
        [void]$scopes[$objId].Add([pscustomobject]@{ roleId = $rid; role = [string]$name; scopeId = $scopeId; assignment = 'eligible' })
        if (-not $byPrincipal.ContainsKey($objId)) { $byPrincipal[$objId] = New-Object System.Collections.ArrayList }
        if (-not ($byPrincipal[$objId] -contains $name)) { [void]$byPrincipal[$objId].Add($name) }
    }
    # the roles that are active only because they are activated right now: eligible roles
    Set-SIEntraActivatedByEligible -Permanent $script:_SICache['PermRolesMap']
    Add-SIEntraActivatedRolesToEligible -Map $byPrincipal
    if ($read.Complete) { Set-SIEntraRoleReadPart -Part 'Eligible' -Complete $true }
    else {
        # NOT complete: what this run saw + every principal's stored eligible roles (or the discovery fails)
        Resolve-SIEntraRoleReadIncomplete -Kind 'Eligible' -Map $byPrincipal -Why ('the reads did not agree: {0} assignment(s) seen' -f $read.Count)
    }
    $script:_SICache['EligRolesMap'] = $byPrincipal
    return $byPrincipal
}

function Get-SIAppRolePermissionResolver {
    # Builds @{ <resourceSPid>|<appRoleId GUID> = <permission Value> } so we can
    # turn a SP's appRoleAssignments (which carry appRoleId GUIDs) into the
    # human-readable permission strings the catalog uses ("Directory.Read.All").
    # We pull all SPs once (already needed for discovery anyway) and harvest
    # their .appRoles[] -> {id, value}.
    param(
        [Parameter(Mandatory)][string]$Token
    )
    if ($script:_SICache.ContainsKey('AppRoleResolver')) { Write-SIInfo '[perms] appRole resolver (cache hit)'; return $script:_SICache['AppRoleResolver'] }
    $resolver = @{}
    # ONE read of every service principal, also the INDEX the Entra context reads use (Get-SIServicePrincipalIndex): object id
    # <-> application id + name, each API's permission names by id, a managed identity's resource. No second pass.
    $index = @{ ById = @{}; ByAppId = @{}; PermissionNames = @{}; AlternativeNames = @{} }
    # LIST KEPT: an index for look-ups (ids, names, each permission by id) over EVERY service principal, Microsoft ones included -- the whole objects are very large; the service principals SecurityInsight records are read once, elsewhere
    # PAGE BY PAGE (#702, customer B 2026-10-15): each page is indexed and let go -- the service principals (each with its appRoles and
    # scopes) are never all held; only the small index entries stay
    $indexPage = { param($PageRows)
    foreach ($sp in $PageRows) {
        $spId = [string]$sp.id
        if ($spId) {
            $spAppId = ([string]$sp.appId).ToLowerInvariant()
            $index.ById[$spId.ToLowerInvariant()] = [pscustomobject]@{ appId = $spAppId; displayName = [string]$sp.displayName }
            if ($spAppId) {
                $index.ByAppId[$spAppId] = $spId.ToLowerInvariant()
                foreach ($ar in @($sp.appRoles)) { if ($ar -and $ar.id -and $ar.value) { $index.PermissionNames[('{0}|{1}' -f $spAppId, ([string]$ar.id).ToLowerInvariant())] = [string]$ar.value } }
                foreach ($sc in @($sp.oauth2PermissionScopes)) { if ($sc -and $sc.id -and $sc.value) { $index.PermissionNames[('{0}|{1}' -f $spAppId, ([string]$sc.id).ToLowerInvariant())] = [string]$sc.value } }
            }
            if ([string]$sp.servicePrincipalType -eq 'ManagedIdentity' -and @($sp.alternativeNames | Where-Object { $_ }).Count -gt 0) { $index.AlternativeNames[$spId.ToLowerInvariant()] = @($sp.alternativeNames | ForEach-Object { [string]$_ }) }
        }
        if (-not $spId -or -not $sp.appRoles) { continue }
        foreach ($ar in $sp.appRoles) {
            $arId = [string]$ar.id
            $val  = [string]$ar.value
            if ($arId -and $val) { $resolver[("{0}|{1}" -f $spId, $arId)] = $val }
        }
    }
    }
    # LIST KEPT: an index read (#702) -- the ids, names and the app roles / scopes the resolver names; the service principals themselves are read whole elsewhere
    $null = Invoke-SIGraphPaged -RelativeUrl '/servicePrincipals?$select=id,appId,displayName,servicePrincipalType,alternativeNames,appRoles,oauth2PermissionScopes' -Token $Token -OnPage $indexPage
    $script:_SICache['AppRoleResolver'] = $resolver
    $script:_SICache['SpIndex'] = $index
    return $resolver
}

function Get-SIServicePrincipalIndex {
    <# The service-principal index of this run (built by Get-SIAppRolePermissionResolver's one read), or $null when that
       read has not run: ById (object id -> appId, displayName), ByAppId (appId -> object id), PermissionNames
       ('<resource appId>|<permission id>' -> name), AlternativeNames (a managed identity's object id -> its names). #>
    if ($script:_SICache -and $script:_SICache.ContainsKey('SpIndex')) { return $script:_SICache['SpIndex'] }
    $null
}

function Get-SIEntraRoleScopesByPrincipal {
    <# Every Entra role assignment of this run with its scope: @{ <principal id> = [{ roleId, role, scopeId, assignment }] }
       (assignment: active | eligible; scopeId '/' = the tenant). Empty when the role reads have not run. #>
    if ($script:_SICache -and $script:_SICache.ContainsKey('RoleScopes')) { return $script:_SICache['RoleScopes'] }
    @{}
}

function Get-SIRolePrincipalNames {
    <# The display name of every principal that holds an Entra role (users, groups, service principals): @{ <id> = name }. #>
    if ($script:_SICache -and $script:_SICache.ContainsKey('RolePrincipalNames')) { return $script:_SICache['RolePrincipalNames'] }
    @{}
}

function Get-SIRoleGroupLookups {
    <# The run's role-through-group look-ups, as the discoveries built them (empty tables when they have not run):
       GroupRoles (group id -> { Permanent; Eligible }), MemberToGroups (member id -> group ids), PimGroups (principal id ->
       the groups it can activate into -- role-holding ones, and groups that hold no role but lead into one), ActivatedMembers
       ('<principal id>|<group id>' -> until when, for a membership that exists only because it is activated right now),
       PimGroupMembers (member id -> the groups it is a member of that hold no role but lead into a role-holding group
       through PIM for Groups). #>
    $o = @{ GroupRoles = @{}; MemberToGroups = @{}; PimGroups = @{}; RoleDefinitions = @{}; ActivatedMembers = @{}; PimGroupMembers = @{} }
    if ($script:_SICache) {
        # a member of a role-holding group ONLY because an eligible membership is activated right now
        # (Get-SIPimGroupActivatedMemberships); empty when that read did not run or was refused
        if ($script:_SICache.ContainsKey('PimGroupActivations') -and $script:_SICache['PimGroupActivations'].ByKey) { $o.ActivatedMembers = $script:_SICache['PimGroupActivations'].ByKey }
        if ($script:_SICache.ContainsKey('RoleDefMap')) { $o.RoleDefinitions = $script:_SICache['RoleDefMap'] }
        if ($script:_SICache.ContainsKey('GroupRoles')) { $o.GroupRoles = $script:_SICache['GroupRoles'] }
        if ($script:_SICache.ContainsKey('MemberToGroups')) { $o.MemberToGroups = $script:_SICache['MemberToGroups'] }
        if ($script:_SICache.ContainsKey('PimForGroupsMap')) { $o.PimGroups = $script:_SICache['PimForGroupsMap'] }
        if ($script:_SICache.ContainsKey('PimGroupMembers')) { $o.PimGroupMembers = $script:_SICache['PimGroupMembers'] }
    }
    $o
}

function Add-SIOauth2GrantRows {
    <#
        PURE. Folds a page of /oauth2PermissionGrants rows into -State.ByClient -- summarised while it is read, never one
        entry per consenting user: per client (service principal object id) the permission names in the order met, and per
        (API, admin / user consent) the permission names and HOW MANY users consented.
    #>
    param([Parameter(Mandatory)]$State, [AllowEmptyCollection()][object[]]$Rows = @())
    foreach ($g in $Rows) {
        if ($null -eq $g) { continue }
        $client = ([string]$g.clientId).ToLowerInvariant()
        if (-not $client) { continue }
        $c = $State.ByClient[$client]
        if ($null -eq $c) { $c = @{ Scopes = (New-Object System.Collections.ArrayList); Grants = [ordered]@{}; Users = (New-Object 'System.Collections.Generic.HashSet[string]') }; $State.ByClient[$client] = $c }
        $resource = ([string]$g.resourceId).ToLowerInvariant()
        $type = [string]$g.consentType; if (-not $type) { $type = 'AllPrincipals' }
        $key = $resource + '|' + $type
        if (-not $c.Grants.Contains($key)) { $c.Grants[$key] = @{ ResourceId = $resource; ConsentType = $type; Scopes = (New-Object System.Collections.ArrayList); Users = 0 } }
        $gr = $c.Grants[$key]
        $who = ([string]$g.principalId).ToLowerInvariant()
        if ($type -ne 'AllPrincipals' -and $who) { $gr.Users++; [void]$c.Users.Add($who) }
        foreach ($s in ([string]$g.scope -split '\s+')) {
            if (-not $s) { continue }
            if (-not ($c.Scopes -contains $s)) { [void]$c.Scopes.Add($s) }
            if (-not ($gr.Scopes -contains $s)) { [void]$gr.Scopes.Add($s) }
        }
    }
}

function Get-SIOauth2GrantsByClient {
    <#
        The delegated permission grants of the WHOLE tenant in ONE paged read (GET /oauth2PermissionGrants), summarised per
        client as the pages come -- instead of one request per service principal. Returns
        @{ Complete; Error; ByClient = @{ <service principal id> = { Scopes; Grants; Users } } }; cached for the run.
        NOT complete (refused, throttled past the retries, stopped part-way): the caller reads the principals one by one
        as before, so a failed read never turns into "no delegated permission". -Fetch (tests): { param($Url) } -> rows.
    #>
    param([Parameter(Mandatory)][string]$Token, [scriptblock]$Fetch)
    if ($script:_SICache.ContainsKey('Oauth2Grants')) { return $script:_SICache['Oauth2Grants'] }
    $state = @{ Complete = $false; Error = ''; ByClient = @{} }
    $url = 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants?$top=999'
    try {
        if ($Fetch) { Add-SIOauth2GrantRows -State $state -Rows @(& $Fetch $url); $state.Complete = $true }
        else {
            if (-not (Get-Command -Name Invoke-SIPagedRest -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'Invoke-SIPagedRest.ps1') }
            $page = Invoke-SIPagedRest -Url $url -Token $Token -SourceLabel 'Delegated permission grants' -OnPage { param($PageRows) Add-SIOauth2GrantRows -State $state -Rows @($PageRows) }
            $state.Complete = [bool]$page.Complete; $state.Error = [string]$page.Error
        }
    } catch { $state.Complete = $false; $state.Error = [string]$_.Exception.Message }
    if ($state.Complete) { Write-SIInfo ('[perms] delegated permission grants: {0} service principal(s) hold at least one (one read for the tenant)' -f $state.ByClient.Count) }
    else { Write-SIInfo '[perms] delegated permission grants: the one read for the tenant did not complete -- reading them per service principal instead' }
    $script:_SICache['Oauth2Grants'] = $state
    return $state
}

function Get-SIOauth2ClientScopes {
    <# PURE. The delegated permission names of one service principal from a Get-SIOauth2GrantsByClient state (none = @()). #>
    param($State, [string]$ClientId)
    if ($null -eq $State -or -not $ClientId) { return @() }
    $c = $State.ByClient[$ClientId.ToLowerInvariant()]
    if ($null -eq $c) { return @() }
    return @($c.Scopes.ToArray())
}

function Reset-SIPermissionFetchFailures {
    $global:SI_PermissionFetchFailures = New-Object System.Collections.ArrayList
    # the principals whose permissions are not known now: 'kind|object id'
    $global:SI_PermissionsNotKnown = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
}

function Resolve-SIPermissionNotRead {
    <#
        NOT READ IS NOT NONE. The permissions (-Kind application | delegated) of one principal could not be read: what its stored
        record says stays. A stored EMPTY list proves nothing (an earlier version stored exactly that after a read that failed):
        then, and when nothing is stored, they are not known -- $null, and Test-SIPermissionNotKnown says so. Only a read that
        answered gives "none". The failure is counted either way (Write-SIPermissionFetchSummary).
    #>
    param([Parameter(Mandatory)][ValidateSet('application', 'delegated')][string]$Kind, [Parameter(Mandatory)][string]$ObjectId, [string]$Message)
    Add-SIPermissionFetchFailure -Kind $Kind -ObjectId $ObjectId -Message $Message
    # asked once per run, also when the database does not answer
    $stored = $null
    if ($script:_SICache) { if (-not $script:_SICache.ContainsKey('StoredPermissions')) { $script:_SICache['StoredPermissions'] = Get-SIEntraStoredRoles }; $stored = $script:_SICache['StoredPermissions'] }
    if ($stored -and $stored.Known) {
        $s = $stored.ByPrincipal[$ObjectId.ToLowerInvariant()]
        $had = @(if ($s) { @($s[$(if ($Kind -eq 'application') { 'App' } else { 'Deleg' })]) | Where-Object { $_ } })
        if ($had.Count -gt 0) { return , ([string[]]$had) }
    }
    [void]$global:SI_PermissionsNotKnown.Add("$Kind|$ObjectId")
    $null
}

function Test-SIPermissionNotKnown {
    <# Are the permissions of this kind of this principal not known this run (not read, and nothing stored)? #>
    param([string]$Kind, [string]$ObjectId)
    $null -ne $global:SI_PermissionsNotKnown -and $global:SI_PermissionsNotKnown.Contains("$Kind|$ObjectId")
}

function Add-SIPermissionFetchFailure {
    # One record per principal whose permission lookup failed after every retry. Global because the
    # fetchers and their caller are dot-sourced into different scopes; reset by the caller per run.
    param([string]$Kind, [string]$ObjectId, [string]$Message)
    if ($null -eq $global:SI_PermissionFetchFailures -or $null -eq $global:SI_PermissionsNotKnown) { Reset-SIPermissionFetchFailures }
    [void]$global:SI_PermissionFetchFailures.Add([pscustomobject]@{ Kind = $Kind; ObjectId = $ObjectId; Message = $Message })
}

function Write-SIPermissionFetchSummary {
    # Once per run, after the per-principal loop. Silence when nothing failed.
    param([string]$Label = 'service principal')
    $f = @($global:SI_PermissionFetchFailures)
    if ($f.Count -eq 0) { return }
    $principals = @($f | ForEach-Object { $_.ObjectId } | Sort-Object -Unique).Count
    $first = $f[0].Message
    $open = @($global:SI_PermissionsNotKnown | ForEach-Object { ([string]$_ -split '\|', 2)[1] } | Sort-Object -Unique).Count
    $msg = ('[perms] {0} {1}(s): the permission lookup failed after every retry ({2} failed call(s)).{5} {4} of them keep the permissions that were read before. First error: {3}' -f $principals, $Label, $f.Count, $first, ($principals - $open), $(if ($open) { ' The permissions of ' + $open + ' are UNKNOWN: they are not called "none", their tier may be too LOW, and none of their findings is closed until they are read.' }))
    if (Get-Command -Name 'Write-SIWarn' -ErrorAction SilentlyContinue) { Write-SIWarn $msg } else { Write-Warning $msg }
}

function Get-SISPAppRoleAssignments {
    # Per-SP: Application-permission grants (admin-consented). Returns the
    # human-readable permission Values resolved via the AppRole resolver.
    param(
        [Parameter(Mandatory)][string]$Token,
        [Parameter(Mandatory)][string]$ObjectId,
        [Parameter(Mandatory)][hashtable]$AppRoleResolver
    )
    try {
        $rows = Invoke-SIGraphPaged -RelativeUrl ('/servicePrincipals/{0}/appRoleAssignments' -f $ObjectId) -Token $Token
    } catch {
        # the row ships with what is stored, or as not known -- never as "none" (#125: an SP holding
        # RoleManagement.ReadWrite.Directory was published as having none)
        return (Resolve-SIPermissionNotRead -Kind 'application' -ObjectId $ObjectId -Message $_.Exception.Message)
    }
    return (ConvertTo-SISPAppRolePermissions -Rows $rows -AppRoleResolver $AppRoleResolver)
}

function ConvertTo-SISPAppRolePermissions {
    <#
        PURE. One service principal's appRoleAssignments rows -> the permission values the resolver names (unique, in order). One
        without a name stays in with its id: what it allows is not known. The id of zeros is Microsoft's "default access": no permission.
    #>
    param([AllowNull()][object[]]$Rows, [hashtable]$AppRoleResolver = @{})
    $perms = New-Object System.Collections.ArrayList
    foreach ($a in @($Rows)) {
        if ($null -eq $a) { continue }
        $resourceId = [string]$a.resourceId
        $appRoleId  = [string]$a.appRoleId
        if (-not $resourceId -or -not $appRoleId) { continue }
        if ($appRoleId -eq '00000000-0000-0000-0000-000000000000') { continue }
        $val = $AppRoleResolver[("{0}|{1}" -f $resourceId, $appRoleId)]
        if (-not $val) { $val = 'permission {0} (name not known)' -f $appRoleId }
        if (-not ($perms -contains $val)) { [void]$perms.Add($val) }
    }
    return $perms.ToArray()
}

function Get-SISPAppRoleAssignmentsMany {
    <#
        #1383: the application permissions of MANY service principals in one go -- GET /servicePrincipals/{id}/appRoleAssignments
        through Graph $batch (Invoke-SIGraphBatchGet: 20 per request, several at once, Retry-After honoured). Returns
        @{ <object id> = @(<permission values>) } for EVERY id asked. A principal whose read failed (after every retry) is
        counted exactly as the single read counted it and keeps what is stored, else $null = not known
        (Resolve-SIPermissionNotRead; said once by Write-SIPermissionFetchSummary). The others are not touched by it. Throws when the batched read itself throws (the source then
        ends incomplete); a single item's failure is recorded, not thrown. -PostMany / -Sleep: Invoke-SIGraphBatchGet's seams.
    #>
    param([string]$Token, [AllowNull()][string[]]$ObjectIds = @(), [hashtable]$AppRoleResolver = @{}, [scriptblock]$PostMany, [scriptblock]$Sleep)
    $out = @{}
    $ids = @(@($ObjectIds) | Where-Object { $_ } | ForEach-Object { [string]$_ } | Select-Object -Unique)
    if ($ids.Count -eq 0) { return $out }
    $reqs = @(foreach ($id in $ids) { @{ Key = $id; Url = ('/servicePrincipals/{0}/appRoleAssignments' -f $id) } })
    # 3.1.82 release review: a batched read that THROWS is deliberately not caught here. Caught, its principals would be
    # published with EMPTY permissions (read downstream as removed); thrown, the service-principal source ends NOT
    # complete (Invoke-Discover), the last good collection stays and the run ends success-partial -- the safe path.
    $read = Invoke-SIGraphBatchGet -Token $Token -Requests $reqs -PostMany $PostMany -Sleep $Sleep -Label 'service principals: application permissions'
    foreach ($id in $ids) {
        $o = $read.Items[$id]
        if ($null -eq $o -or [int]$o.Status -ne 200) {
            $why = if ($o) { [string]$o.Error } else { 'not answered' }
            $out[$id] = Resolve-SIPermissionNotRead -Kind 'application' -ObjectId $id -Message $why
            continue
        }
        $out[$id] = @(ConvertTo-SISPAppRolePermissions -Rows @($o.Rows) -AppRoleResolver $AppRoleResolver)
    }
    $script:_SICache['SPAppRoleBatchCalls'] = [int]$read.Requests + [int]$script:_SICache['SPAppRoleBatchCalls']
    return $out
}

# ---------------------------------------------------------------------------------------------------------------------
# #1383 DELETED GROUPS ARE GONE, NOT AN INCOMPLETE READ (owner 2026-11-25 "Deleted groups = not incomplete"). Measured on
# the internal install: 32 of 194 privilege-holding groups answered 404 -- Azure role assignments still naming groups that
# were deleted -- and every 404 marked the Entra role read incomplete, so shadow admin stayed unknown on every run. A group
# the directory confirms does not exist (getByIds does not return it, or a read of the group answers 404) is now counted as
# gone: logged once with its id, its members and schedules are not read, and the role read stays complete. A real read
# failure (5xx / timeout / 403 / a kind read that failed) still marks the read incomplete, exactly as before.
# ---------------------------------------------------------------------------------------------------------------------
function Get-SIGoneGroupSet {
    <# The groups this run found to be gone (a case-insensitive set, kept for the run). #>
    if (-not $script:_SICache.ContainsKey('GoneGroups') -or $null -eq $script:_SICache['GoneGroups']) {
        $script:_SICache['GoneGroups'] = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    }
    , $script:_SICache['GoneGroups']
}

function Add-SIGoneGroups {
    <# Records groups as gone; the ones new to this run are said ONCE (information, with their ids). Returns how many were new. #>
    param([AllowNull()][string[]]$Ids, [string]$How = 'the directory no longer has them')
    $set = Get-SIGoneGroupSet
    $new = @(@(foreach ($id in @($Ids)) { if ($id -and $set.Add([string]$id)) { [string]$id } }) | Sort-Object)
    if ($new.Count -gt 0) {
        $m = ('[perms] {0} privilege-holding group(s) no longer exist ({1}) -- counted as gone, not as a read that did not complete: {2}' -f $new.Count, $How, ($new -join ', '))
        if (Get-Command -Name Write-SIInfo -ErrorAction SilentlyContinue) { Write-SIInfo $m } else { Write-Host $m }
    }
    $new.Count
}

function Add-SIGroupAssignedOn {
    <#
        #1403 when the role assignment naming a group was made (Azure RBAC createdOn): the NEWEST per group, kept for the run.
        A group named only by assignments made in the last 24 hours may still be replicating -- never called gone for that.
        An assignment WITHOUT a time (-At empty / not a date) is remembered too: a group one of whose assignments has no known
        time is never "settled" (every assignment must be known).
    #>
    param([string]$GroupId, $At)
    if (-not $GroupId) { return }
    $t = $null
    if ($null -ne $At -and -not ($At -is [DBNull])) {
        if ($At -is [datetime]) { $t = ([datetime]$At).ToUniversalTime() }
        else { $d = [datetime]::MinValue; if ([datetime]::TryParse([string]$At, [Globalization.CultureInfo]::InvariantCulture, ([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal), [ref]$d)) { $t = $d } }
    }
    if ($null -eq $t) {
        if (-not $script:_SICache.ContainsKey('GroupAssignedUnknown') -or $null -eq $script:_SICache['GroupAssignedUnknown']) { $script:_SICache['GroupAssignedUnknown'] = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase) }
        [void]$script:_SICache['GroupAssignedUnknown'].Add($GroupId)
        return
    }
    if (-not $script:_SICache.ContainsKey('GroupAssignedOn') -or $null -eq $script:_SICache['GroupAssignedOn']) { $script:_SICache['GroupAssignedOn'] = @{} }
    $m = $script:_SICache['GroupAssignedOn']
    if (-not $m.ContainsKey($GroupId) -or $t -gt $m[$GroupId]) { $m[$GroupId] = $t }
}

function Test-SIGroupAssignmentSettled {
    <# PURE (over the run's cache). #1403 EVERY role assignment naming the group is known and older than 24 hours. Unknown (no time, or one without a time) = not settled. #>
    param([string]$GroupId, [datetime]$Now = [datetime]::UtcNow)
    if ($script:_SICache.ContainsKey('GroupAssignedUnknown') -and $null -ne $script:_SICache['GroupAssignedUnknown'] -and $script:_SICache['GroupAssignedUnknown'].Contains($GroupId)) { return $false }
    if (-not $script:_SICache.ContainsKey('GroupAssignedOn') -or $null -eq $script:_SICache['GroupAssignedOn']) { return $false }
    $m = $script:_SICache['GroupAssignedOn']
    if (-not $m.ContainsKey($GroupId)) { return $false }
    return ([datetime]$m[$GroupId] -lt $Now.ToUniversalTime().AddHours(-24))
}

# #1403 THE BOUNDED FALLBACK: a group the directory never confirms and that never settles (no createdOn, an eligibility
# only, out of the deleted items after 30 days) would keep the role read incomplete for ever. Its misses are STORED
# (sidata.GroupGoneWatch, the install's database): not confirmed by getByIds in 3 runs in a row (one run a day: a miss more
# than 48 hours after the last starts again at 1) = gone, said with its id. A group the directory returns again is cleared.
$script:SIGroupGoneMisses = 3

function Get-SIGroupGoneWatchSql {
    <# One statement: the groups in @miss (JSON array) missed once more this run (once per 12 hours, consecutive within 48 hours),
       the groups in @seen (JSON array) cleared; answers GroupId, Misses of the missed ones. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.GroupGoneWatch') IS NULL BEGIN SELECT CAST(NULL AS NVARCHAR(64)) AS GroupId, CAST(0 AS INT) AS Misses WHERE 1 = 0; RETURN; END
DECLARE @now DATETIME2(3) = SYSUTCDATETIME();
DELETE w FROM sidata.GroupGoneWatch AS w WHERE w.GroupId IN (SELECT LOWER(LEFT([value], 64)) FROM OPENJSON(ISNULL(NULLIF(@seen, N''), N'[]')));
MERGE sidata.GroupGoneWatch AS t
USING (SELECT DISTINCT LOWER(LEFT([value], 64)) AS GroupId FROM OPENJSON(ISNULL(NULLIF(@miss, N''), N'[]')) WHERE [value] IS NOT NULL) AS s ON t.GroupId = s.GroupId
WHEN MATCHED AND t.LastMissedAt < DATEADD(hour, -12, @now) THEN
    UPDATE SET Misses = CASE WHEN t.LastMissedAt >= DATEADD(hour, -48, @now) THEN t.Misses + 1 ELSE 1 END, LastMissedAt = @now
WHEN NOT MATCHED THEN INSERT (GroupId, Misses, FirstMissedAt, LastMissedAt) VALUES (s.GroupId, 1, @now, @now);
SELECT w.GroupId, w.Misses FROM sidata.GroupGoneWatch AS w WHERE w.GroupId IN (SELECT LOWER(LEFT([value], 64)) FROM OPENJSON(ISNULL(NULLIF(@miss, N''), N'[]')));
'@
}

function Update-SIGroupGoneWatch {
    <# The stored misses of -Missed (and -Seen cleared): group id -> misses. The seam: $script:_SICache['GroupWatchInvoke'] (tests),
       else the install's database (New-SIRecordSqlInvoke); no database = @{} (no fallback, as before). Never throws. #>
    param([AllowEmptyCollection()][string[]]$Missed = @(), [AllowEmptyCollection()][string[]]$Seen = @())
    $out = @{}
    if (@($Missed).Count -eq 0 -and @($Seen).Count -eq 0) { return $out }
    $inv = $null
    if ($script:_SICache.ContainsKey('GroupWatchInvoke')) { $inv = $script:_SICache['GroupWatchInvoke'] }
    elseif (Get-Command -Name New-SIRecordSqlInvoke -ErrorAction SilentlyContinue) { try { $inv = New-SIRecordSqlInvoke } catch { $inv = $null }; $script:_SICache['GroupWatchInvoke'] = $inv }
    if (-not ($inv -is [scriptblock])) { return $out }
    try {
        $m = ConvertTo-Json -InputObject @([string[]]@($Missed)) -Compress; if (-not $m.TrimStart().StartsWith('[')) { $m = '[' + $m + ']' }
        $s = ConvertTo-Json -InputObject @([string[]]@($Seen)) -Compress; if (-not $s.TrimStart().StartsWith('[')) { $s = '[' + $s + ']' }
        foreach ($r in @(& $inv (Get-SIGroupGoneWatchSql) @{ miss = $m; seen = $s } 'rows')) {
            if ($null -eq $r) { continue }
            $gid = if ($r -is [System.Collections.IDictionary]) { [string]$r['GroupId'] } else { [string]$r.GroupId }
            $n = if ($r -is [System.Collections.IDictionary]) { $r['Misses'] } else { $r.Misses }
            if ($gid) { $out[$gid.ToLowerInvariant()] = [int]$n }
        }
    } catch { $out = @{} }
    $out
}

function Resolve-SIGoneGroups {
    <#
        #1403 (review of 3.1.51: "404 = group gone during replication lag"). Which of -Ids (groups the directory did not
        return, or whose read answered 404) are really GONE -- a group is gone only when
          * it is in the Entra ID deleted items (/directory/deletedItems/<id>, one batched read), OR
          * this run never confirmed it (getByIds did not return it, or it was never asked) AND every role assignment naming
            it is known and older than 24 hours (Test-SIGroupAssignmentSettled), OR
          * this run never confirmed it and it was not confirmed in $script:SIGroupGoneMisses runs in a row (stored,
            Update-SIGroupGoneWatch) -- the bounded fallback for a group that never settles.
        A group getByIds CONFIRMED this run that then answers 404, or a group named by a fresh assignment, is NOT gone: the
        caller marks its read INCOMPLETE (never "complete and wrong"). Returns @{ Gone; NotGone } (string arrays). Never throws.
    #>
    param([string]$Token, [AllowEmptyCollection()][string[]]$Ids = @(), [scriptblock]$PostMany, [scriptblock]$Sleep, [datetime]$Now = [datetime]::UtcNow)
    $gone = New-Object System.Collections.Generic.List[string]; $not = New-Object System.Collections.Generic.List[string]
    $ids = @(@($Ids) | Where-Object { $_ } | ForEach-Object { [string]$_ } | Select-Object -Unique)
    if ($ids.Count -eq 0) { return [pscustomobject]@{ Gone = @(); NotGone = @() } }
    $deleted = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    try {
        # LIST KEPT: only whether the id is in the deleted items is asked ($select=id) -- nothing else of a deleted object is used
        $read = Invoke-SIGraphBatchGet -Token $Token -PostMany $PostMany -Sleep $Sleep -Label 'groups: the Entra ID deleted items' `
            -Requests @(foreach ($id in $ids) { @{ Key = $id; Url = ('/directory/deletedItems/{0}?$select=id' -f $id) } })
        foreach ($id in $ids) {
            $o = $read.Items[$id]
            if ($null -ne $o -and [int]$o.Status -eq 200 -and @($o.Rows).Count -gt 0) { [void]$deleted.Add($id) }
        }
    } catch { }
    $known = $null; if ($script:_SICache.ContainsKey('PrincipalTypes')) { $known = $script:_SICache['PrincipalTypes'] }
    $unconfirmed = New-Object System.Collections.Generic.List[string]
    $seen = New-Object System.Collections.Generic.List[string]
    foreach ($id in $ids) {
        if ($deleted.Contains($id)) { $gone.Add($id); continue }
        $confirmed = ($null -ne $known -and $known.ContainsKey($id) -and [string]$known[$id] -ne '')
        if ($confirmed) { $not.Add($id); $seen.Add($id); continue }
        if (Test-SIGroupAssignmentSettled -GroupId $id -Now $Now) { $gone.Add($id); continue }
        $unconfirmed.Add($id)
    }
    # a group the directory returns again is cleared from the stored misses
    if ($unconfirmed.Count -eq 0 -and $seen.Count -gt 0) { $null = Update-SIGroupGoneWatch -Seen $seen.ToArray() }
    if ($unconfirmed.Count -gt 0) {
        $misses = Update-SIGroupGoneWatch -Missed $unconfirmed.ToArray() -Seen $seen.ToArray()
        $long = New-Object System.Collections.Generic.List[string]
        foreach ($id in $unconfirmed) {
            $k = $id.ToLowerInvariant()
            if ($misses.ContainsKey($k) -and [int]$misses[$k] -ge $script:SIGroupGoneMisses) { $gone.Add($id); $long.Add($id) } else { $not.Add($id) }
        }
        if ($long.Count -gt 0) {
            $msg = ('[perms] {0} privilege-holding group(s) the directory has not returned in {1} runs in a row (no deleted item, no known assignment time) -- counted as gone: {2}' -f $long.Count, $script:SIGroupGoneMisses, (($long | Sort-Object) -join ', '))
            if (Get-Command -Name Write-SIInfo -ErrorAction SilentlyContinue) { Write-SIInfo $msg } else { Write-Host $msg }
        }
    }
    [pscustomobject]@{ Gone = $gone.ToArray(); NotGone = $not.ToArray() }
}

function Remove-SIGonePrivilegeGroups {
    <#
        The privilege-holding group map without the groups that no longer exist. Only the groups this run has NOT confirmed are
        asked -- the Azure-only ones (an Azure role assignment names them; the Entra role groups were just confirmed by
        Get-SIRoleAssignedGroups' getByIds) -- through Get-SIDirectoryObjectTypes (ONE getByIds per 1000). An id the service
        did not return is gone only by Resolve-SIGoneGroups (#1403: in the deleted items, or every assignment naming it older
        than 24 hours) -- else it is kept and read as before (its read then decides); an id whose kind read FAILED is kept and
        read as before (unknown is never gone).
    #>
    param([string]$Token, [hashtable]$GroupMap = @{}, [hashtable]$RoleAssignedGroupMap = @{}, [scriptblock]$PostMany, [scriptblock]$Sleep)
    if ($null -eq $GroupMap -or $GroupMap.Count -eq 0) { return $GroupMap }
    $gone = Get-SIGoneGroupSet
    $ask = @(@($GroupMap.Keys) | ForEach-Object { [string]$_ } | Where-Object { $_ -and -not $RoleAssignedGroupMap.ContainsKey($_) -and -not $gone.Contains($_) })
    if ($ask.Count -gt 0) {
        $null = Get-SIDirectoryObjectTypes -Token $Token -Ids $ask
        $known = $script:_SICache['PrincipalTypes']
        $missing = @(foreach ($id in $ask) { if ($known -and $known.ContainsKey($id) -and [string]$known[$id] -eq '') { $id } })
        # #1403 the asked groups the directory returned (again): their stored misses are cleared
        $back = @(foreach ($id in $ask) { if ($known -and $known.ContainsKey($id) -and [string]$known[$id] -ne '') { $id } })
        if ($back.Count -gt 0) { $null = Update-SIGroupGoneWatch -Seen $back }
        if ($missing.Count -gt 0) {
            # settled ones first (no call); the rest asked in the deleted items
            $settled = @($missing | Where-Object { Test-SIGroupAssignmentSettled -GroupId $_ })
            $fresh = @($missing | Where-Object { $settled -notcontains $_ })
            $g = @($settled)
            if ($fresh.Count -gt 0) { $g += @((Resolve-SIGoneGroups -Token $Token -Ids $fresh -PostMany $PostMany -Sleep $Sleep).Gone) }
            if ($g.Count -gt 0) { $null = Add-SIGoneGroups -Ids $g -How 'an Azure role assignment still names them' }
        }
    }
    $out = @{}
    foreach ($k in @($GroupMap.Keys)) { if (-not $gone.Contains([string]$k)) { $out[[string]$k] = $GroupMap[$k] } }
    return $out
}

function Get-SIGraphBatchCallCounts {
    <# The $batch requests this run's batched identity reads sent so far (measurement: the phase lines and the tests). #>
    $c = $script:_SICache
    [pscustomobject]@{ GroupMembers = [int]$c['GroupMemberBatchCalls']; PimSchedules = [int]$c['PimScheduleBatchCalls']
        PimInstances = [int]$c['PimInstanceBatchCalls']; AppRoles = [int]$c['SPAppRoleBatchCalls'] }
}

function Test-SIGraphGroupGone {
    <# PURE. A batched read of ONE group answered that the group does not exist (HTTP 404). #>
    param([AllowNull()]$Item)
    return ($null -ne $Item -and [int]$Item.Status -eq 404)
}

function Get-SIRoleAssignedGroups {
    # identifies which GROUPS hold Entra directory roles (permanent
    # or PIM eligible). Output: @{<groupId> = @{Permanent=@(role); Eligible=@(role)}}.
    # We fetch group object types for all principalIds that appear in role
    # assignments (one /directoryObjects/getByIds batch) so we can filter to
    # actual groups (vs users + SPs in the same buckets).
    param(
        [Parameter(Mandatory)][string]$Token,
        [Parameter(Mandatory)][hashtable]$PermanentRolesByPrincipal,    # from Get-SIEntraRoleAssignmentsByPrincipal
        [Parameter(Mandatory)][hashtable]$EligibleRolesByPrincipal      # from Get-SIEntraPIMEligibleByPrincipal
    )
    if ($script:_SICache.ContainsKey('GroupRoles')) { Write-SIInfo '[perms] role-assigned groups (cache hit)'; return $script:_SICache['GroupRoles'] }

    # Union of all principal IDs that appear in either map
    $allIds = New-Object System.Collections.Generic.HashSet[string]
    foreach ($id in $PermanentRolesByPrincipal.Keys) { [void]$allIds.Add($id) }
    foreach ($id in $EligibleRolesByPrincipal.Keys)  { [void]$allIds.Add($id) }
    if ($allIds.Count -eq 0) { Set-SIEntraRoleReadPart -Part 'GroupTypes' -Complete $true; return @{} }

    # /directoryObjects/getByIds (1000 per call) -- the kinds and the display names of every principal that holds a role
    # (role paths name the group: "Group X -> role"); kept for the run, so the PIM for Groups scan asks only for the new ones
    $kinds = Get-SIDirectoryObjectTypes -Token $Token -Ids @($allIds)
    if ($kinds.Failed) {
        Write-Warning ('directoryObjects/getByIds failed -- {0}' -f $kinds.Error)
        Set-SIEntraRoleReadPart -Part 'GroupTypes' -Complete $false -ErrorText $kinds.Error
    }
    $byType = $kinds.Types   # principalId -> @odata.type ('#microsoft.graph.group' | '...user' | '...servicePrincipal')

    # Filter to GROUPS only and emit @{groupId = @{Permanent=...; Eligible=...}}
    $result = @{}
    foreach ($id in $allIds) {
        if ($byType[$id] -ne '#microsoft.graph.group') { continue }
        $perm = if ($PermanentRolesByPrincipal.ContainsKey($id)) { @($PermanentRolesByPrincipal[$id]) } else { @() }
        $elig = if ($EligibleRolesByPrincipal.ContainsKey($id))  { @($EligibleRolesByPrincipal[$id])  } else { @() }
        $result[$id] = @{ Permanent = $perm; Eligible = $elig }
    }
    if ($kinds.Failed) {
        # which of the role holders is a group is not known, so a role held through one can't be seen: everybody keeps the stored
        # roles that a direct assignment does not explain
        $stored = Get-SIEntraStoredRoles
        $kept = 0
        foreach ($oid in @($stored.ByPrincipal.Keys)) {
            $s = $stored.ByPrincipal[$oid]; $added = $false
            foreach ($part in @(@('Permanent', $PermanentRolesByPrincipal), @('Eligible', $EligibleRolesByPrincipal))) {
                foreach ($name in @($s[$part[0]])) {
                    if (-not $name) { continue }
                    $byGroup = @(@($s.Paths) | Where-Object { ([string]$_).Contains('-> ' + $name) -or ([string]$_).StartsWith($name + ' via ') }).Count -gt 0
                    $direct = @(@($s.Paths) | Where-Object { ([string]$_).StartsWith($name + ' (') }).Count -gt 0
                    if ($direct -and -not $byGroup) { continue }
                    if (-not $part[1].ContainsKey($oid)) { $part[1][$oid] = New-Object System.Collections.ArrayList }
                    if (-not ($part[1][$oid] -contains $name)) { [void]$part[1][$oid].Add([string]$name); $added = $true }
                }
            }
            if ($added) { $kept++ }
        }
        if ($kept -gt 0) { Add-SIEntraRolesKeptNote -Message ('which of the role holders are groups could not be read this run ({0}); {1} identities keep the roles and the tier they had through a group -- the reports on role lists are not complete this run and nothing of them is closed' -f $kinds.Error, $kept) }
    }
    Set-SIEntraRoleReadPart -Part 'GroupTypes' -Complete $true      # AND-ed with a chunk that failed above
    $script:_SICache['GroupRoles'] = $result
    return $result
}

function Get-SIGroupTransitiveMembers {
    # for each role-assigned group, fetch transitiveMembers and
    # invert to @{<userOrSpId> = HashSet[<groupId>]} so per-asset lookup is O(1).
    # Only role-assigned groups are queried (typical tenant: 10-50 groups, not 1000s).
    param(
        [Parameter(Mandatory)][string]$Token,
        [Parameter(Mandatory)][hashtable]$RoleAssignedGroupMap,  # from Get-SIRoleAssignedGroups
        # #1383 seams of the batched read (Invoke-SIGraphBatchGet)
        [scriptblock]$PostMany, [scriptblock]$Sleep
    )
    if ($script:_SICache.ContainsKey('MemberToGroups')) { Write-SIInfo '[perms] group transitive members (cache hit)'; return $script:_SICache['MemberToGroups'] }
    $byMember = @{}     # userOrSpId -> HashSet[groupId]
    $nestedGroups = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $whole = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)      # the groups whose members were read
    # #1383: every group's members in ONE batched read (20 groups per request, several requests at once); a group that no
    # longer exists (404) is gone, not a read that did not complete
    $goneSet = Get-SIGoneGroupSet
    $gids = @(@($RoleAssignedGroupMap.Keys) | ForEach-Object { [string]$_ } | Where-Object { $_ -and -not $goneSet.Contains($_) })
    # LIST KEPT: membership only -- the member ids of one group
    $read = Invoke-SIGraphBatchGet -Token $Token -PostMany $PostMany -Sleep $Sleep -Label 'role-holding groups: transitive members' `
        -Requests @(foreach ($gid in $gids) { @{ Key = $gid; Url = ('/groups/{0}/transitiveMembers?$select=id&$top=999' -f $gid) } })
    $script:_SICache['GroupMemberBatchCalls'] = [int]$read.Requests + [int]$script:_SICache['GroupMemberBatchCalls']
    $goneNow = New-Object System.Collections.Generic.List[string]
    foreach ($gid in $gids) {
        $o = $read.Items[$gid]
        if (Test-SIGraphGroupGone $o) { $goneNow.Add($gid); continue }
        if ($null -eq $o -or [int]$o.Status -ne 200) {
            $why = if ($o) { [string]$o.Error } else { 'not answered' }
            Write-Warning ('transitiveMembers failed for group {0}: {1}' -f $gid, $why)
            Set-SIEntraRoleReadPart -Part 'GroupMembers' -Complete $false -ErrorText $why
            continue
        }
        $rows = @($o.Rows)
        [void]$whole.Add($gid)
        # #899: a member answered twice is said (a WARNING only; the read is used as read)
        $gw = New-SIIdDuplicateWatch -Label ('transitive members of role-holding group {0}' -f $gid); Add-SIIdDuplicateWatch -Watch $gw -Rows @($rows); $null = Write-SIIdDuplicateWarning $gw
        foreach ($m in $rows) {
            $mid = [string]$m.id
            if (-not $mid) { continue }
            if (-not $byMember.ContainsKey($mid)) { $byMember[$mid] = New-Object System.Collections.Generic.HashSet[string] }
            [void]$byMember[$mid].Add($gid)
            # #1192: a GROUP nested in a privilege-holding group -- whoever can activate into it reaches the outer group, so
            # the PIM for Groups scan reads its schedules too (the kind comes with the row; no extra read)
            $tp = $m.PSObject.Properties['@odata.type']
            if ($tp -and [string]$tp.Value -eq '#microsoft.graph.group') { [void]$nestedGroups.Add($mid) }
        }
    }
    if ($goneNow.Count -gt 0) {
        # #1403 a 404 is gone only by Resolve-SIGoneGroups (deleted items, or never confirmed + a settled assignment); a group
        # getByIds confirmed this run, or one a fresh assignment names, leaves the read INCOMPLETE (replication lag)
        $dec = Resolve-SIGoneGroups -Token $Token -Ids $goneNow.ToArray() -PostMany $PostMany -Sleep $Sleep
        if (@($dec.Gone).Count -gt 0) { $null = Add-SIGoneGroups -Ids @($dec.Gone) -How 'reading their members answered 404' }
        foreach ($gid in @($dec.NotGone)) {
            Write-Warning ('transitiveMembers answered 404 for group {0}, which this run saw or a recent assignment names (not in the deleted items): the read is not complete' -f $gid)
            Set-SIEntraRoleReadPart -Part 'GroupMembers' -Complete $false -ErrorText ('group {0}: 404 on a group not proven gone' -f $gid)
        }
    }
    $script:_SICache['NestedMemberGroups'] = $nestedGroups
    $script:_SICache['GroupMembersWhole'] = $whole
    Set-SIEntraRoleReadPart -Part 'GroupMembers' -Complete $true      # AND-ed with a group that failed above
    $script:_SICache['MemberToGroups'] = $byMember
    return $byMember
}

function Get-SIDirectoryObjectTypes {
    <#
        The kind of each directory object id ('#microsoft.graph.group' | '...user' | '...servicePrincipal'): what this run
        already knows (Get-SIRoleAssignedGroups keeps the kinds it read), then ONE /directoryObjects/getByIds call per 1000
        ids not known yet. Kinds and display names read are kept for the run. An id the service does not return (deleted)
        has no kind and is not asked again. Returns @{ Types = @{ <id> = <kind> }; Failed; Error } -- Failed when a call
        failed: the ids it carried are then of unknown kind. Never throws.
    #>
    param([string]$Token, [AllowEmptyCollection()][string[]]$Ids = @())
    if (-not $script:_SICache.ContainsKey('PrincipalTypes')) { $script:_SICache['PrincipalTypes'] = @{} }
    $known = $script:_SICache['PrincipalTypes']
    $res = @{ Types = @{}; Failed = $false; Error = '' }
    $todo = New-Object System.Collections.Generic.List[string]
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($id in @($Ids)) {
        if (-not $id -or -not $seen.Add([string]$id)) { continue }
        if ($known.ContainsKey([string]$id)) { $res.Types[[string]$id] = [string]$known[[string]$id] } else { $todo.Add([string]$id) }
    }
    for ($i = 0; $i -lt $todo.Count; $i += 1000) {
        $chunk = @($todo.GetRange($i, [Math]::Min(1000, $todo.Count - $i)))
        $body = @{ ids = $chunk; types = @('group', 'user', 'servicePrincipal') } | ConvertTo-Json -Compress
        try {
            $resp = Invoke-RestMethod -TimeoutSec 300 -Method Post -Uri 'https://graph.microsoft.com/v1.0/directoryObjects/getByIds' `
                -Headers @{ Authorization = ('Bearer ' + $Token); 'Content-Type' = 'application/json' } -Body $body -ErrorAction Stop
        } catch {
            $res.Failed = $true
            if (-not $res.Error) { $res.Error = [string]$_.Exception.Message }
            continue
        }
        foreach ($obj in @($resp.value)) {
            if ($null -eq $obj -or -not $obj.id) { continue }
            $t = ''; if ($obj.PSObject.Properties['@odata.type']) { $t = [string]$obj.'@odata.type' }
            $known[[string]$obj.id] = $t; $res.Types[[string]$obj.id] = $t
            if ($obj.PSObject.Properties['displayName'] -and $obj.displayName) {
                if (-not $script:_SICache.ContainsKey('RolePrincipalNames')) { $script:_SICache['RolePrincipalNames'] = @{} }
                $script:_SICache['RolePrincipalNames'][[string]$obj.id] = [string]$obj.displayName
            }
        }
        # asked and not answered: no such object (deleted) -- no kind, not asked again this run
        foreach ($id in $chunk) { if (-not $known.ContainsKey($id)) { $known[$id] = '' } }
    }
    return $res
}

function Get-SIPimForGroupsByPrincipal {
    # PIM-for-Groups: principals who are PIM-eligible OR have PIM-active membership
    # in a role-bearing group, but are NOT current static members. Without this,
    # users who can elevate INTO a role-bearing group (without being in it) are
    # missing from EntraRoles_Eligible.
    #
    # Two endpoints, both per-group (with $filter=groupId):
    #   /identityGovernance/privilegedAccess/group/eligibilitySchedules  -- not yet activated
    #   /identityGovernance/privilegedAccess/group/assignmentSchedules   -- already activated
    #
    # Both treated as "Eligible" downstream because the principal still requires
    # activation/membership-grant to actually USE the role.
    #
    # Returns @{<principalId> = HashSet[<groupId>]}
    param(
        [Parameter(Mandatory)][string]$Token,
        [Parameter(Mandatory)][hashtable]$RoleAssignedGroupMap,  # from Get-SIRoleAssignedGroups
        # #1383 seams of the batched reads (Invoke-SIGraphBatchGet)
        [scriptblock]$PostMany, [scriptblock]$Sleep
    )
    if ($script:_SICache.ContainsKey('PimForGroupsMap')) { Write-SIInfo '[perms] PIM for Groups (cache hit)'; return $script:_SICache['PimForGroupsMap'] }
    Write-SIInfo ('[perms] PIM for Groups: scanning {0} role-bearing group(s)...' -f $RoleAssignedGroupMap.Count)
    $byPrincipal = @{}
    $totalRows = 0
    # GROUPS THAT HOLD NO ROLE THEMSELVES ARE FOLLOWED TOO (#1192). A tenant may delegate through groups that hold no role:
    # user --(eligible)--> group P (no role) --(eligible)--> group R (holds the role). Scanning only R records "P -> R" and
    # never who can reach P, so the user's eligible roles came out empty. So every principal of a scanned group that is
    # itself a GROUP is scanned as well, round after round, until no new group appears -- a visited set ends a cycle, and
    # the closure ends by itself (no depth cap). Only groups that lead into a role-holding group are ever scanned.
    $scanned = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $queue = @($RoleAssignedGroupMap.Keys | ForEach-Object { [string]$_ })
    # groups nested (plain membership) in a privilege-holding group: who can activate into them reaches the outer group
    $nested = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    if ($script:_SICache.ContainsKey('NestedMemberGroups') -and $script:_SICache['NestedMemberGroups']) { foreach ($n in $script:_SICache['NestedMemberGroups']) { [void]$nested.Add([string]$n) } }
    $queue = @(@($queue) + @($nested | Where-Object { -not $RoleAssignedGroupMap.ContainsKey($_) }))
    $_pimIdx = 0
    Reset-SIProgress -Label 'PimForGroups' -ErrorAction SilentlyContinue
    $goneSet = Get-SIGoneGroupSet
    $endpoints = @('eligibilitySchedules', 'assignmentSchedules')
    # which groups were read whole (their members, their schedules), and whether the kind of somebody stayed unread
    $wholeSchedules = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $wholeMembers = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($n in @($nested) + @($script:_SICache['GroupMembersWhole'] | Where-Object { $_ })) { [void]$wholeMembers.Add([string]$n) }
    $kindsUnread = $false
    while ($queue.Count -gt 0) {
        $_pimTotal = $scanned.Count + $queue.Count
        $roundPrincipals = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        # #1383: the round's groups x both schedules in ONE batched read (20 per request, several requests at once); a group
        # that no longer exists has no schedules to read
        $roundGroups = New-Object System.Collections.Generic.List[string]
        foreach ($gid in $queue) { if ($gid -and -not $goneSet.Contains($gid) -and $scanned.Add($gid)) { $roundGroups.Add($gid) } }
        # LIST KEPT: membership only -- who is eligible for or assigned to the group
        $read = Invoke-SIGraphBatchGet -Token $Token -PostMany $PostMany -Sleep $Sleep -Label 'PIM for Groups: schedules' -Requests @(
            foreach ($gid in $roundGroups) { foreach ($endpoint in $endpoints) {
                @{ Key = ('{0}|{1}' -f $endpoint, $gid); Url = ("/identityGovernance/privilegedAccess/group/{0}?`$filter=groupId eq '{1}'&`$select=principalId,groupId" -f $endpoint, $gid) } } })
        $script:_SICache['PimScheduleBatchCalls'] = [int]$read.Requests + [int]$script:_SICache['PimScheduleBatchCalls']
        foreach ($gid in $roundGroups) {
            $_pimIdx++
            try { Write-SIProgress -Label 'PimForGroups' -Index $_pimIdx -Total $_pimTotal } catch { }
            [void]$wholeSchedules.Add($gid)
            foreach ($endpoint in $endpoints) {
                $o = $read.Items[('{0}|{1}' -f $endpoint, $gid)]
                $noLicence = $null -ne $o -and [int]$o.Status -ne 200 -and (Test-SINoPimLicence -ErrorText ('{0} {1}' -f $o.Code, $o.Error))
                if ($noLicence -and (Test-SINoPimLicenceBelieved)) { continue }      # no licence: nobody can switch on a membership
                if ($null -eq $o -or [int]$o.Status -ne 200) {
                    [void]$wholeSchedules.Remove($gid)
                    # Tenant may lack Entra ID P2; skip silently per group/endpoint -- but the read is then NOT complete: who
                    # can elevate into a role-bearing group is unknown (shadow-admin guard)
                    Set-SIEntraRoleReadPart -Part 'PimForGroups' -Complete $false -ErrorText $(if ($noLicence) { $script:SIPimLicenceDoubt } elseif ($o) { [string]$o.Error } else { 'not answered' }) -Right $(if ($o -and [int]$o.Status -eq 403 -and -not $noLicence) { 'PrivilegedAccess.Read.AzureADGroup' } else { '' })
                    continue
                }
                $rows = @($o.Rows)
                foreach ($r in $rows) {
                    $principalId = [string]$r.principalId
                    if (-not $principalId) { continue }
                    if (-not $byPrincipal.ContainsKey($principalId)) {
                        $byPrincipal[$principalId] = New-Object System.Collections.Generic.HashSet[string]
                    }
                    if ($byPrincipal[$principalId].Add($gid)) { $totalRows++ }
                    [void]$roundPrincipals.Add($principalId)
                }
            }
        }
        # which of this round's principals are groups not scanned yet (the run's known kinds first, then one look-up per
        # 1000 unknown ids). A kind that could not be read leaves the chain unknown -- never "no roles".
        $ask = @($roundPrincipals | Where-Object { -not $scanned.Contains($_) })
        $next = New-Object System.Collections.Generic.List[string]
        if ($ask.Count -gt 0) {
            $kinds = Get-SIDirectoryObjectTypes -Token $Token -Ids $ask
            if ($kinds.Failed) {
                $kindsUnread = $true
                Set-SIEntraRoleReadPart -Part 'PimForGroups' -Complete $false -ErrorText ('the kind of a principal in a group''s PIM schedules could not be read: ' + [string]$kinds.Error)
            }
            foreach ($id in $ask) { if ([string]$kinds.Types[$id] -eq '#microsoft.graph.group') { $next.Add($id) } }
        }
        $queue = @($next.ToArray())
    }
    # the members of the groups followed above (they hold no role themselves): a plain member of such a group can
    # activate whatever the group is eligible for, so they reach the chain too. ONE paged read per such group; the
    # role-holding groups' members are already read (Get-SIGroupTransitiveMembers).
    $pimGroupMembers = @{}
    # (a group nested in a privilege-holding group needs no read: its members are that group's transitive members already)
    $followed = @($scanned | Where-Object { -not $RoleAssignedGroupMap.ContainsKey($_) -and -not $nested.Contains($_) })
    # #1383: the followed groups' members in ONE batched read; a group that no longer exists (404) is gone
    # LIST KEPT: membership only -- the member ids of one group
    $readF = Invoke-SIGraphBatchGet -Token $Token -PostMany $PostMany -Sleep $Sleep -Label 'PIM for Groups: members of the groups followed' `
        -Requests @(foreach ($pg in $followed) { @{ Key = [string]$pg; Url = ('/groups/{0}/transitiveMembers?$select=id&$top=999' -f $pg) } })
    $script:_SICache['GroupMemberBatchCalls'] = [int]$readF.Requests + [int]$script:_SICache['GroupMemberBatchCalls']
    $goneF = New-Object System.Collections.Generic.List[string]
    foreach ($pg in $followed) {
        $o = $readF.Items[[string]$pg]
        if (Test-SIGraphGroupGone $o) { $goneF.Add([string]$pg); continue }
        if ($null -eq $o -or [int]$o.Status -ne 200) {
            $why = if ($o) { [string]$o.Error } else { 'not answered' }
            Write-Warning ('transitiveMembers failed for group {0}: {1}' -f $pg, $why)
            Set-SIEntraRoleReadPart -Part 'PimForGroups' -Complete $false -ErrorText $why
            continue
        }
        [void]$wholeMembers.Add([string]$pg)
        $rows = @($o.Rows)
        $gw = New-SIIdDuplicateWatch -Label ('transitive members of group {0}' -f $pg); Add-SIIdDuplicateWatch -Watch $gw -Rows @($rows); $null = Write-SIIdDuplicateWarning $gw
        foreach ($m in $rows) {
            $mid = [string]$m.id
            if (-not $mid) { continue }
            if (-not $pimGroupMembers.ContainsKey($mid)) { $pimGroupMembers[$mid] = New-Object System.Collections.Generic.HashSet[string] }
            [void]$pimGroupMembers[$mid].Add($pg)
        }
    }
    if ($goneF.Count -gt 0) {
        # #1403 as Get-SIGroupTransitiveMembers: a 404 on a group not proven gone leaves the read INCOMPLETE
        $decF = Resolve-SIGoneGroups -Token $Token -Ids $goneF.ToArray() -PostMany $PostMany -Sleep $Sleep
        if (@($decF.Gone).Count -gt 0) { $null = Add-SIGoneGroups -Ids @($decF.Gone) -How 'reading their members answered 404' }
        foreach ($pg in @($decF.NotGone)) {
            Write-Warning ('transitiveMembers answered 404 for group {0}, which this run saw (not in the deleted items): the read is not complete' -f $pg)
            Set-SIEntraRoleReadPart -Part 'PimForGroups' -Complete $false -ErrorText ('group {0}: 404 on a group not proven gone' -f $pg)
        }
    }
    $script:_SICache['PimGroupMembers'] = $pimGroupMembers
    Write-SIInfo ('[perms] PIM for Groups loaded: {0} principal->group entries across {1} principals' -f $totalRows, $byPrincipal.Count)
    if ($followed.Count -gt 0) {
        Write-SIInfo ('[perms] PIM for Groups: {0} group(s) that hold no role themselves lead into a role-holding group -- followed, {1} member(s)' -f $followed.Count, $pimGroupMembers.Count)
    }
    Set-SIEntraRoleReadPart -Part 'PimForGroups' -Complete $true      # AND-ed with a group / endpoint that failed above
    # a group that was not read takes no role and no tier from the people behind it: they keep the way the last whole read saw
    $unread = @(foreach ($p in 'GroupMembers', 'PimForGroups') { $st = $global:SI_EntraRoleReadState[$p]; if ($st -and -not $st.Complete) { [string]$st.Error } })
    if ($unread.Count -gt 0) {
        $memberMap = @{}; if ($script:_SICache.ContainsKey('MemberToGroups')) { $memberMap = $script:_SICache['MemberToGroups'] }
        if (-not $script:_SICache.ContainsKey('RolePrincipalNames')) { $script:_SICache['RolePrincipalNames'] = @{} }
        $types = @{}; if ($script:_SICache.ContainsKey('PrincipalTypes')) { $types = $script:_SICache['PrincipalTypes'] }
        $stored = Get-SIEntraStoredRoles
        $n = 0
        if ($stored.Known) {
            $n = (Restore-SIStoredGroupWays -Stored $stored -MemberToGroups $memberMap -PimGroups $byPrincipal -PimGroupMembers $pimGroupMembers -GroupMap $RoleAssignedGroupMap -Names $script:_SICache['RolePrincipalNames'] `
                -Types $types -WholeMembers $wholeMembers -WholeSchedules $wholeSchedules -KindsUnread $kindsUnread).Count
        }
        $why = @($unread | Where-Object { $_ } | Select-Object -Unique) -join '; '
        if ($n -gt 0) { Add-SIEntraRolesKeptNote -Message ('a group that leads to a role could not be read this run ({0}); {1} identities keep the roles and the tier they had through it -- the reports on role lists are not complete this run and nothing of them is closed' -f $why, $n) }
        elseif (-not $stored.Known -and $stored.Error -and $stored.Error -ne 'no database is configured') { Add-SIEntraRolesKeptNote -Message ('a group that leads to a role could not be read this run ({0}), and the roles of the last time could not be read either ({1}) -- who has a role through it is not known, and the reports on role lists close nothing this run' -f $why, $stored.Error) }
    }
    # who is a member of a role-holding group only while a membership is activated: one more read per group, kept for the
    # run (Get-SIInheritedRolesForPrincipal and the identity context read it from there). It never fails this scan.
    try { $null = Get-SIPimGroupActivatedMemberships -Token $Token -RoleAssignedGroupMap $RoleAssignedGroupMap -PostMany $PostMany -Sleep $Sleep } catch { Write-Verbose ('activated group memberships not read: {0}' -f $_.Exception.Message) }
    $script:_SICache['PimForGroupsMap'] = $byPrincipal
    return $byPrincipal
}

function Get-SIPimGroupActivationKey {
    <# PURE. The key one membership of a group is found by: '<principal id>|<group id>' (lower case). #>
    param([AllowNull()][AllowEmptyString()][string]$PrincipalId, [AllowNull()][AllowEmptyString()][string]$GroupId)
    '{0}|{1}' -f ([string]$PrincipalId).Trim().ToLowerInvariant(), ([string]$GroupId).Trim().ToLowerInvariant()
}

function Get-SIPimGroupActivatedMemberships {
    <#
        WHO IS A MEMBER OF A ROLE-HOLDING GROUP ONLY BECAUSE AN ELIGIBLE MEMBERSHIP IS ACTIVATED RIGHT NOW (Privileged
        Identity Management for Groups). The roles such a member holds through that group are ELIGIBLE roles, with until
        when the activation lasts -- the same rule as an activated directory role (Get-SIEntraActivatedRoleAssignments).
        ONE paged read per role-holding group (the group's assignment schedule instances; never one per user), cached for
        the run. The permission the PIM for Groups scan already uses reads it (PrivilegedAccess.Read.AzureADGroup).
        A member counts as activated only when the group's instances hold an activated membership for it and NO assigned
        one (a member that is also assigned stays permanent). An activated OWNER is not a member: nothing changes for it
        (it is already counted as able to activate into the group).
        Returns @{ Complete; Error; Groups; ByKey = @{ <Get-SIPimGroupActivationKey> = <end of the activation, ISO text or ''> } }.
        -CacheOnly: what this run already read, or $null (no read is made).
        NEVER THROWS, and never marks the role read incomplete: in a tenant without Privileged Identity Management for
        Groups, or when the read is refused, no activation can be told apart -- every member then counts through the group
        exactly as before this read existed (active = permanent), said once.
    #>
    param([string]$Token = '', [hashtable]$RoleAssignedGroupMap = @{}, [switch]$CacheOnly,
          # #1383 seams of the batched read (Invoke-SIGraphBatchGet)
          [scriptblock]$PostMany, [scriptblock]$Sleep)
    if ($script:_SICache -and $script:_SICache.ContainsKey('PimGroupActivations')) { return $script:_SICache['PimGroupActivations'] }
    if ($CacheOnly) { return $null }
    $state = @{ Complete = $true; Error = ''; Groups = 0; ByKey = @{} }
    $goneSet = Get-SIGoneGroupSet
    $gids = @(@($RoleAssignedGroupMap.Keys) | ForEach-Object { [string]$_ } | Where-Object { $_ -and -not $goneSet.Contains($_) })
    # #1383: every group's instances in ONE batched read (20 per request, several at once). Refused for the tenant (no
    # licence, no permission: 401 / 403): every group answers the same -- nothing more is asked after it (-StopOnStatus)
    # the group's instances as the service returns them (no property list): which membership is an activation and until
    # when; only the principal, the kind of access, the kind of assignment and the end are used
    $read = Invoke-SIGraphBatchGet -Token $Token -PostMany $PostMany -Sleep $Sleep -StopOnStatus @(401, 403) -Label 'PIM for Groups: activated memberships' `
        -Requests @(foreach ($gid in $gids) { @{ Key = $gid; Url = ("/identityGovernance/privilegedAccess/group/assignmentScheduleInstances?`$filter=groupId eq '{0}'" -f $gid) } })
    $script:_SICache['PimInstanceBatchCalls'] = [int]$read.Requests + [int]$script:_SICache['PimInstanceBatchCalls']
    foreach ($gid in $gids) {
        $o = $read.Items[$gid]
        if ($null -eq $o -or [int]$o.Status -ne 200) {
            $state.Complete = $false
            # the first error said is the first real answer (a group not asked after a refusal says nothing new)
            if ($o -and [int]$o.Status -ne -1 -and -not $state.Error) { $state.Error = [string]$o.Error }
            continue
        }
        $rows = @($o.Rows)
        $state.Groups++
        $assigned = New-Object 'System.Collections.Generic.HashSet[string]'
        $activated = @{}
        foreach ($r in @($rows)) {
            if ($null -eq $r) { continue }
            $pp = $r.PSObject.Properties['principalId']
            if (-not $pp -or -not $pp.Value) { continue }
            # an owner is not a member: the group's roles are not held through an ownership
            $ap = $r.PSObject.Properties['accessId']
            if ($ap -and $ap.Value -and ([string]$ap.Value) -ne 'member') { continue }
            $key = Get-SIPimGroupActivationKey -PrincipalId ([string]$pp.Value) -GroupId ([string]$gid)
            $tp = $r.PSObject.Properties['assignmentType']; $type = ''; if ($tp -and $tp.Value) { $type = ([string]$tp.Value).ToLowerInvariant() }
            if ($type -ne 'activated') { [void]$assigned.Add($key); continue }
            $ep = $r.PSObject.Properties['endDateTime']; $end = ''
            if ($ep -and $null -ne $ep.Value) { if ($ep.Value -is [datetime]) { $end = $ep.Value.ToUniversalTime().ToString('o') } else { $end = [string]$ep.Value } }
            $activated[$key] = $end
        }
        foreach ($k in @($activated.Keys)) { if (-not $assigned.Contains($k)) { $state.ByKey[$k] = $activated[$k] } }
    }
    if (-not $state.Complete) {
        Write-SIInfo ('[perms] activated group memberships: not read for every role-holding group ({0}) -- a member of a group that could not be read counts through it as before (active = permanent)' -f $state.Error)
    } elseif ($state.Groups -gt 0) {
        Write-SIInfo ('[perms] activated group memberships: {0} membership(s) of {1} role-holding group(s) exist only while activated -- their roles through the group count as eligible' -f $state.ByKey.Count, $state.Groups)
    }
    $script:_SICache['PimGroupActivations'] = $state
    return $state
}

function Get-SIRolesViaPimGroupChain {
    # Recursive expansion of nested PIM-for-Groups chains. Mirrors the v1
    # Get-AllGroupRoles helper. Loop-safe via $Visited.
    #   User -> PIM Group A (eligible) -> PIM Group B (eligible) -> Role
    # All roles surfaced via this chain are Eligible (the principal still
    # has to activate to become a member).
    # AllowEmptyCollection() on the HashSet params -- PS Mandatory binding
    # otherwise rejects an empty HashSet from the first call (no eligible
    # roles found yet, no groups visited yet).
    param(
        [Parameter(Mandatory)][string[]]$GroupIds,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.HashSet[string]]$Eligible,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.HashSet[string]]$Visited,
        [Parameter(Mandatory)][hashtable]$RoleAssignedGroupMap,
        [Parameter(Mandatory)][hashtable]$PimGroupsByPrincipal
    )
    foreach ($gid in $GroupIds) {
        if (-not $Visited.Add($gid)) { continue }
        # Roles attached directly to this group -- both Permanent + Eligible go to Eligible
        # (because the principal isn't a current member; activation is required either way).
        if ($RoleAssignedGroupMap.ContainsKey($gid)) {
            $g = $RoleAssignedGroupMap[$gid]
            foreach ($r in $g.Permanent) { [void]$Eligible.Add([string]$r) }
            foreach ($r in $g.Eligible)  { [void]$Eligible.Add([string]$r) }
        }
        # Recurse: this group itself may be PIM-eligible to BECOME a member of another group.
        if ($PimGroupsByPrincipal.ContainsKey($gid)) {
            $nested = @($PimGroupsByPrincipal[$gid] | Where-Object { -not $Visited.Contains($_) })
            if ($nested.Count -gt 0) {
                Get-SIRolesViaPimGroupChain -GroupIds $nested -Eligible $Eligible `
                                             -Visited $Visited `
                                             -RoleAssignedGroupMap $RoleAssignedGroupMap `
                                             -PimGroupsByPrincipal $PimGroupsByPrincipal
            }
        }
    }
}

function Get-SIPrivilegeGroupReach {
    <#
        PURE. THE HOP RULES (#1192; framework contract PIM-DELEGATION-1): every group a principal reaches, and how. One place,
        so a difference with the contract is a change here only. The hops:
          member   plain (transitive) membership -- MemberToGroups (the privilege-holding groups' transitive members, which
                   already flattens group-in-group nesting) and PimGroupMembers (the members of groups that hold nothing but
                   lead into a privilege-holding group through PIM for Groups). Held as the group holds it -- except a
                   membership that exists only while an eligible membership is activated right now: eligible.
          pim      PIM for Groups, eligible or active (assignment schedules) -- PimGroups (principal -> groups). Everything
                   reached through a PIM hop is ELIGIBLE: the principal must activate to use it.
          nested   a group reached through a PIM hop is itself a plain member of other groups (MemberToGroups keyed by the
                   group): the principal reaches those too, still eligible.
        A group's own PIM eligibilities pass to its members (a member of P reaches what P can activate into). Open depth,
        cycle-safe (a visited set), shortest way first; a group reached by plain membership is never downgraded.
        Returns @( [pscustomobject]@{ GroupId; Via = string[] (the groups passed before it, in order); Hop; Eligible; } ).
    #>
    param([string]$PrincipalId, [hashtable]$MemberToGroups = @{}, [hashtable]$PimGroups = @{}, [hashtable]$PimGroupMembers = @{},
          [hashtable]$ActivatedGroupMemberships = @{})
    $out = New-Object System.Collections.Generic.List[object]
    if (-not $PrincipalId) { return @() }
    if ($null -eq $MemberToGroups) { $MemberToGroups = @{} }; if ($null -eq $PimGroups) { $PimGroups = @{} }
    if ($null -eq $PimGroupMembers) { $PimGroupMembers = @{} }; if ($null -eq $ActivatedGroupMemberships) { $ActivatedGroupMemberships = @{} }
    $visited = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $queue = New-Object 'System.Collections.Generic.Queue[object]'
    # hop 'member' first: what the principal holds through plain membership is never re-counted as eligible
    $memberOf = New-Object System.Collections.Generic.List[string]
    foreach ($src in @($MemberToGroups, $PimGroupMembers)) {
        if ($src.ContainsKey($PrincipalId)) { foreach ($g in $src[$PrincipalId]) { if ($g -and $visited.Add([string]$g)) { $memberOf.Add([string]$g) } } }
    }
    foreach ($g in $memberOf) {
        $act = ($ActivatedGroupMemberships.Count -gt 0 -and $ActivatedGroupMemberships.ContainsKey((Get-SIPimGroupActivationKey -PrincipalId $PrincipalId -GroupId $g)))
        $out.Add([pscustomobject]@{ GroupId = $g; Via = [string[]]@(); Hop = 'member'; Eligible = [bool]$act })
    }
    # hop 'pim': what the principal itself can activate into, then what each group it is a member of can
    if ($PimGroups.ContainsKey($PrincipalId)) { foreach ($g in $PimGroups[$PrincipalId]) { $queue.Enqueue(@([string]$g, [string[]]@(), 'pim')) } }
    foreach ($mg in $memberOf) { if ($PimGroups.ContainsKey($mg)) { foreach ($g in $PimGroups[$mg]) { $queue.Enqueue(@([string]$g, [string[]]@($mg), 'pim')) } } }
    while ($queue.Count -gt 0) {
        $item = $queue.Dequeue()
        $gid = [string]$item[0]; $via = [string[]]@($item[1]); $hop = [string]$item[2]
        if (-not $gid -or -not $visited.Add($gid)) { continue }
        $out.Add([pscustomobject]@{ GroupId = $gid; Via = $via; Hop = $hop; Eligible = $true })
        $next = [string[]]@($via + $gid)
        if ($PimGroups.ContainsKey($gid)) { foreach ($n in $PimGroups[$gid]) { if (-not $visited.Contains([string]$n)) { $queue.Enqueue(@([string]$n, $next, 'pim')) } } }
        if ($MemberToGroups.ContainsKey($gid)) { foreach ($n in $MemberToGroups[$gid]) { if (-not $visited.Contains([string]$n)) { $queue.Enqueue(@([string]$n, $next, 'nested')) } } }
        if ($PimGroupMembers.ContainsKey($gid)) { foreach ($n in $PimGroupMembers[$gid]) { if (-not $visited.Contains([string]$n)) { $queue.Enqueue(@([string]$n, $next, 'nested')) } } }
    }
    return $out.ToArray()
}

function Get-SIEntraRolesFromGroupReach {
    <#
        PURE. ATTACH POINT: an Entra role (tenant-wide or scoped to an administrative unit / one object -- a scoped role is
        still the role, owner 2026-10-11) assigned to or eligible for a GROUP. A reach that is eligible makes every role of
        the group eligible; a plain membership keeps the group's own split. Returns @{ Permanent = string[]; Eligible = string[] }.
    #>
    param([AllowEmptyCollection()][object[]]$Reach = @(), [hashtable]$GroupRoles = @{})
    $perm = New-Object System.Collections.Generic.HashSet[string]
    $elig = New-Object System.Collections.Generic.HashSet[string]
    foreach ($r in @($Reach)) {
        if ($null -eq $r -or -not $GroupRoles.ContainsKey([string]$r.GroupId)) { continue }
        $g = $GroupRoles[[string]$r.GroupId]
        if ($r.Eligible) { foreach ($x in (@($g.Permanent) + @($g.Eligible))) { if ($x) { [void]$elig.Add([string]$x) } }; continue }
        foreach ($x in @($g.Permanent)) { if ($x) { [void]$perm.Add([string]$x) } }
        foreach ($x in @($g.Eligible))  { if ($x) { [void]$elig.Add([string]$x) } }
    }
    return @{ Permanent = @($perm); Eligible = @($elig) }
}

function Get-SIAzureDelegationsFromGroupReach {
    <#
        PURE. ATTACH POINT: an Azure RBAC role assignment held by a GROUP, at any scope (tenant root, management group,
        subscription, resource group, resource) -- the tier is the one the Azure read worked out (Max(RoleTier, ScopeLevel)
        = EffectiveTier). A plain membership adds the group's assignments exactly as before; a reach that is eligible (a PIM
        hop, or a membership that exists only while activated) adds a COPY marked Assignment = 'eligible', InheritedFromGroup
        and Via ("<P> -> <R>"), so the evidence says how. -Names: group id -> display name.
    #>
    param([AllowEmptyCollection()][object[]]$Reach = @(), [hashtable]$AzureLookup = @{}, [hashtable]$Names = @{})
    $out = New-Object System.Collections.Generic.List[object]
    if ($null -eq $AzureLookup) { return @() }
    if ($null -eq $Names) { $Names = @{} }
    $nm = { param($g) $n = ''; if ($Names.ContainsKey([string]$g)) { $n = [string]$Names[[string]$g] }; if (-not $n) { $n = [string]$g }; $n }
    foreach ($r in @($Reach)) {
        if ($null -eq $r -or -not $AzureLookup.ContainsKey([string]$r.GroupId)) { continue }
        foreach ($e in @($AzureLookup[[string]$r.GroupId])) {
            if ($null -eq $e) { continue }
            if (-not $r.Eligible) { $out.Add($e); continue }
            $c = [ordered]@{}
            if ($e -is [System.Collections.IDictionary]) { foreach ($k in @($e.Keys)) { $c[[string]$k] = $e[$k] } } else { foreach ($p in $e.PSObject.Properties) { $c[$p.Name] = $p.Value } }
            $c['Assignment'] = 'eligible'
            $c['InheritedFromGroup'] = $true
            $c['Via'] = ((@($r.Via) + @([string]$r.GroupId)) | ForEach-Object { & $nm $_ }) -join ' -> '
            $out.Add($c)
        }
    }
    return $out.ToArray()
}

function Get-SIInheritedRolesForPrincipal {
    # Per-principal: the Entra roles held through groups -- every hop (plain membership, PIM for Groups eligible or active,
    # nesting; Get-SIPrivilegeGroupReach) and the Entra role attach point (Get-SIEntraRolesFromGroupReach). Anything
    # reached through a PIM hop is Eligible. Returns @{Permanent=string[]; Eligible=string[]}.
    param(
        [Parameter(Mandatory)][string]$ObjectId,
        [Parameter(Mandatory)][hashtable]$MemberToGroupsMap,        # from Get-SIGroupTransitiveMembers
        [Parameter(Mandatory)][hashtable]$RoleAssignedGroupMap,     # from Get-SIRoleAssignedGroups
        [hashtable]$PimGroupsByPrincipal = @{},                     # from Get-SIPimForGroupsByPrincipal (optional for back-compat)
        # '<principal id>|<group id>' -> until when (Get-SIPimGroupActivatedMemberships); not given = what this run read
        [hashtable]$ActivatedGroupMemberships = $null,
        # member id -> the groups it is a member of that hold nothing but lead into a privilege-holding group through PIM
        # for Groups (Get-SIPimForGroupsByPrincipal); not given = what this run read
        [hashtable]$PimGroupMembers = $null
    )
    if ($null -eq $ActivatedGroupMemberships) {
        $ActivatedGroupMemberships = @{}
        $actRead = Get-SIPimGroupActivatedMemberships -CacheOnly
        if ($actRead -and $actRead.ByKey) { $ActivatedGroupMemberships = $actRead.ByKey }
    }
    if ($null -eq $PimGroupMembers) {
        $PimGroupMembers = @{}
        if ($script:_SICache -and $script:_SICache.ContainsKey('PimGroupMembers')) { $PimGroupMembers = $script:_SICache['PimGroupMembers'] }
    }
    $reach = @(Get-SIPrivilegeGroupReach -PrincipalId $ObjectId -MemberToGroups $MemberToGroupsMap -PimGroups $PimGroupsByPrincipal -PimGroupMembers $PimGroupMembers -ActivatedGroupMemberships $ActivatedGroupMemberships)
    return (Get-SIEntraRolesFromGroupReach -Reach $reach -GroupRoles $RoleAssignedGroupMap)
}

function Get-SIPimGroupChainReach {
    <#
        PURE. The role-holding groups a principal reaches BY WAY OF ANOTHER GROUP (#1192) -- what the role path shows:
        "Group <R> (can activate via <P>) -> <role>". A role-holding group it is a member of, or can activate into
        directly, is not listed (the existing paths say those). Built on Get-SIPrivilegeGroupReach.
        Returns @( [pscustomobject]@{ GroupId; Via = string[] } ).
    #>
    param([string]$PrincipalId, [hashtable]$GroupRoles = @{}, [hashtable]$MemberToGroups = @{}, [hashtable]$PimGroups = @{}, [hashtable]$PimGroupMembers = @{})
    if ($null -eq $GroupRoles) { $GroupRoles = @{} }
    @(Get-SIPrivilegeGroupReach -PrincipalId $PrincipalId -MemberToGroups $MemberToGroups -PimGroups $PimGroups -PimGroupMembers $PimGroupMembers |
        Where-Object { $_.Hop -ne 'member' -and @($_.Via).Count -gt 0 -and $GroupRoles.ContainsKey([string]$_.GroupId) } |
        ForEach-Object { [pscustomobject]@{ GroupId = $_.GroupId; Via = $_.Via } })
}

function Get-SIPrivilegeHoldingGroupMap {
    <#
        PURE. THE GROUPS WHOSE MEMBERS AND PIM SCHEDULES ARE READ (#1192): every group that holds an Entra role (the map
        Get-SIRoleAssignedGroups built) AND every group that holds an Azure RBAC role at any scope (-AzureLookup entries with
        PrincipalType Group). Before #1192 only the Entra role groups were read, so a group holding only Azure roles (e.g.
        Owner at the tenant root) never reached its members or the principals who can activate into it. Shape as
        Get-SIRoleAssignedGroups: @{ <group id> = @{ Permanent; Eligible } } -- empty role lists for an Azure-only group.
    #>
    param([hashtable]$RoleAssignedGroupMap = @{}, [hashtable]$AzureLookup = @{})
    $out = @{}
    if ($RoleAssignedGroupMap) { foreach ($k in @($RoleAssignedGroupMap.Keys)) { $out[[string]$k] = $RoleAssignedGroupMap[$k] } }
    if ($AzureLookup) {
        foreach ($k in @($AzureLookup.Keys)) {
            if ($out.ContainsKey([string]$k)) { continue }
            $isGroup = $false
            foreach ($e in @($AzureLookup[$k])) {
                if ($null -eq $e) { continue }
                # a role kept from the last read stands on the person who had it through a group, not on the group
                if ($e -is [System.Collections.IDictionary] -and $e['KeptFromLastRead']) { continue }
                $pt = ''; if ($e -is [System.Collections.IDictionary]) { $pt = [string]$e['PrincipalType'] } elseif ($e.PSObject.Properties['PrincipalType']) { $pt = [string]$e.PrincipalType }
                if ($pt -eq 'Group') { $isGroup = $true; break }
            }
            if ($isGroup) { $out[[string]$k] = @{ Permanent = @(); Eligible = @() } }
        }
    }
    return $out
}

function Get-SIAzureEligibleRoleEntries {
    <#
        ATTACH POINT (#1192, PIM-DELEGATION-1): Azure RBAC role ELIGIBILITY (Privileged Identity Management for Azure
        resources) as one subscription sees it -- every eligibility at, above (management groups, the tenant root) and below
        the subscription. ONE list read per subscription (roleEligibilityScheduleInstances, no principal filter: a filtered
        read is known to drop schedules). The engine identity's Reader reads it (*/read covers Microsoft.Authorization reads)
        -- no new right. Each entry has the shape of an Azure delegation (RoleName, Scope, ScopeLabel, ..., EffectiveTier =
        Max(RoleTier, ScopeLevel)) plus Assignment = 'eligible'.
        A role whose name can't be read is kept without a name (RoleTier 2: not known is never low); RoleId tells such roles apart.
        Returns @{ Entries = @( @{ ObjectId; RoleId; Entry } ); Failed; Error }. Never throws: a failed read is Failed (= unknown).
    #>
    param([string]$SubscriptionId, [string]$SubscriptionName = '')
    $res = @{ Entries = @(); Failed = $false; Error = '' }
    $items = @()
    try {
        $items = @(Invoke-SIArm -Path ('/subscriptions/{0}/providers/Microsoft.Authorization/roleEligibilityScheduleInstances' -f $SubscriptionId) -ApiVersion '2020-10-01' -List)
    } catch {
        $res.Failed = $true; $res.Error = [string]$_.Exception.Message
        return $res
    }
    $defs = $null
    try { $defs = Get-SIAzRestRoleDefinitionNames -Scope ('/subscriptions/{0}' -f $SubscriptionId) } catch { $defs = $null }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($i in $items) {
        if ($null -eq $i -or $null -eq $i.properties) { continue }
        $p = $i.properties
        $oid = [string]$p.principalId
        if (-not $oid) { continue }
        $rdKey = (([string]$p.roleDefinitionId -split '/')[-1]).ToLowerInvariant()
        $roleName = ''
        if ($defs) { if ($defs.BuiltIn -and $defs.BuiltIn.ContainsKey($rdKey)) { $roleName = [string]$defs.BuiltIn[$rdKey] } elseif ($defs.Custom -and $defs.Custom.ContainsKey($rdKey)) { $roleName = [string]$defs.Custom[$rdKey] } }
        $xp = $null; if ($p.PSObject.Properties['expandedProperties']) { $xp = $p.expandedProperties }
        if (-not $roleName -and $xp -and $xp.roleDefinition -and $xp.roleDefinition.displayName) { $roleName = [string]$xp.roleDefinition.displayName }
        $scope = [string]$p.scope
        $roleTier = Get-SITierFromAzureRoles -Roles @($roleName)
        if ($null -eq $roleTier) { $roleTier = 2 }
        $scopeLvl = Get-SIAzureScopeLevel -Scope $scope
        $ptype = [string]$p.principalType
        $pname = ''; if ($xp -and $xp.principal -and $xp.principal.displayName) { $pname = [string]$xp.principal.displayName }
        $entry = [ordered]@{
            RoleName         = $roleName
            Scope            = $scope
            ScopeLabel       = Get-SIAzureScopeLabel -Scope $scope
            SubscriptionId   = [string]$SubscriptionId
            SubscriptionName = [string]$SubscriptionName
            PrincipalType    = $ptype
            PrincipalName    = $pname
            RoleTier         = $roleTier
            ScopeLevel       = $scopeLvl
            EffectiveTier    = [Math]::Max($roleTier, $scopeLvl)
            Assignment       = 'eligible'
        }
        if ($ptype -eq 'Group') { $ca = $null; if ($p.PSObject.Properties['createdOn']) { $ca = $p.createdOn } elseif ($p.PSObject.Properties['startDateTime']) { $ca = $p.startDateTime }; Add-SIGroupAssignedOn -GroupId $oid -At $ca }
        $out.Add(@{ ObjectId = $oid; RoleId = $rdKey; Entry = $entry })
    }
    $res.Entries = $out.ToArray()
    return $res
}

function Get-SIAzureAssignmentKey {
    <# PURE. #1398 One Azure role assignment's identity: its id + its scope (lower case); '' when the read carried no id. #>
    param($Assignment)
    if ($null -eq $Assignment) { return '' }
    $id = ''
    $p = $Assignment.PSObject.Properties['RoleAssignmentId']; if ($p) { $id = [string]$p.Value }
    if (-not $id) { return '' }
    ('{0}|{1}' -f $id.Trim().ToLowerInvariant(), ([string]$Assignment.Scope).Trim().ToLowerInvariant())
}

function Restore-SIStoredAzureRoles {
    <#
        WHAT COULD NOT BE READ KEEPS WHAT THE LAST READ SAID. The Azure roles of a subscription that was not read this run are put
        back into -Lookup from the stored record of each person / application (direct, or through a group: then marked
        PrincipalType Group / Via as it was), each with KeptFromLastRead = true. A role above the subscriptions (management group,
        tenant root) is put back only when no subscription that WAS read shows it. -Active / -Eligible: the ids of the
        subscriptions not read for each list; -All: not even the list of subscriptions was read. Returns how many accounts.
    #>
    param([Parameter(Mandatory)]$Stored, [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Lookup, $Active, $Eligible, [bool]$All = $false, [string[]]$ExcludeSubscriptionPatterns = @())
    $val = { param($e, $n) if ($e -is [System.Collections.IDictionary]) { $e[$n] } else { $p = $e.PSObject.Properties[$n]; if ($p) { $p.Value } } }
    # one role at one scope of one holder; a group by its name (the person's record holds no id of it)
    $key = { param($oid, $e, $how) $who = if ([string](& $val $e 'PrincipalType') -eq 'Group') { 'group ' + [string](& $val $e 'PrincipalName') } else { [string]$oid }; '{0}|{1}|{2}|{3}' -f $who, [string](& $val $e 'RoleName'), [string](& $val $e 'Scope'), $how }
    $here = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($oid in @($Lookup.Keys)) { foreach ($e in @($Lookup[$oid])) { if ($null -ne $e) { [void]$here.Add((& $key $oid $e $(if ([string](& $val $e 'Assignment') -eq 'eligible') { 'eligible' } else { 'active' }))) } } }
    $n = 0
    foreach ($oid in @($Stored.ByPrincipal.Keys)) {
        $did = $false
        foreach ($e in @($Stored.ByPrincipal[$oid].Azure)) {
            if ($null -eq $e -or -not [string](& $val $e 'Scope')) { continue }      # a role without a name is a role too
            # an active role of a group that a person can only switch on is stored as 'eligible' with its way (Via): the list it came from is not known, so either one will do
            $elig = [string](& $val $e 'Assignment') -eq 'eligible'; $via = [bool][string](& $val $e 'Via')
            if ([string](& $val $e 'Scope') -match '^/subscriptions/([^/]+)') {
                $sub = [string]$Matches[1]
                $unread = $All -or (($via -or -not $elig) -and $Active.Contains($sub)) -or (($via -or $elig) -and $Eligible.Contains($sub))
            } else { $unread = $All -or (($via -or -not $elig) -and $Active.Count -gt 0) -or (($via -or $elig) -and $Eligible.Count -gt 0) }
            if (-not $unread) { continue }
            $name = [string](& $val $e 'SubscriptionName')
            if ($name -and @($ExcludeSubscriptionPatterns | Where-Object { $_ -and $name -like $_ }).Count) { continue }
            if ($here.Contains((& $key $oid $e $(if ($elig) { 'eligible' } else { 'active' }))) -or ($via -and $here.Contains((& $key $oid $e 'active')))) { continue }
            $c = [ordered]@{}
            if ($e -is [System.Collections.IDictionary]) { foreach ($k in @($e.Keys)) { $c[[string]$k] = $e[$k] } } else { foreach ($p in $e.PSObject.Properties) { $c[$p.Name] = $p.Value } }
            $c['KeptFromLastRead'] = $true
            if (-not $Lookup.ContainsKey([string]$oid)) { $Lookup[[string]$oid] = New-Object System.Collections.ArrayList }
            [void]$Lookup[[string]$oid].Add($c); $did = $true
        }
        if ($did) { $n++ }
    }
    $n
}

function Get-SIAzureDelegationsByPrincipal {
    # Azure RBAC role assignments by ObjectId, scope-aware
    # tier (Max(RoleTier, ScopeLevel)) precomputed per assignment. Mirrors
    # legacy IAC's $azureDelegationLookup. Uses Az.Resources cmdlets --
    # caller must have run Connect-AzAccount.
    # Returns @{<objectId> = @(@{RoleName, Scope, ScopeLabel, SubscriptionId,
    #                            SubscriptionName, PrincipalType, PrincipalName,
    #                            RoleTier, ScopeLevel, EffectiveTier})}
    [CmdletBinding()]
    param(
        [string[]]$ExcludeSubscriptionPatterns = @()
    )
    if ($script:_SICache.ContainsKey('AzureLookup')) { Write-SIInfo '[perms] Azure RBAC delegations (cache hit)'; return $script:_SICache['AzureLookup'] }
    $lookup = @{}
    $count  = 0

    # Tier helpers need to be loaded (catalog computer dot-sources at module init)
    if (-not (Get-Command Get-SITierFromAzureRoles -ErrorAction SilentlyContinue)) {
        $catModule = Join-Path $PSScriptRoot 'IdentityCatalogTierComputer.ps1'
        if (Test-Path $catModule) {
            . $catModule
            Initialize-SIIdentityCatalog | Out-Null
        } else {
            Write-Warning 'Get-SIAzureDelegationsByPrincipal: catalog tier computer not loaded; skipping.'
            return $lookup
        }
    }

    try {
        $subs = @(Get-SIAzSubscription -ErrorAction Stop | Where-Object { $_.State -eq 'Enabled' })
    } catch {
        # nothing of Azure was read: every account keeps the Azure roles it had
        $script:_SICache['AzureEligibleReadComplete'] = $false; $script:_SICache['AzureActiveReadComplete'] = $false
        $stored = Get-SIEntraStoredRoles
        $back = $(if ($stored.Known) { Restore-SIStoredAzureRoles -Stored $stored -Lookup $lookup -All $true -ExcludeSubscriptionPatterns $ExcludeSubscriptionPatterns } else { 0 })
        Write-Warning ('  Azure RBAC: the list of subscriptions could not be read ({0}) -- the Azure roles are UNKNOWN this run, not absent. {1} account(s) keep the Azure roles they had.' -f $_.Exception.Message, $back)
        $script:_SICache['AzureLookup'] = $lookup
        return $lookup
    }

    if ($ExcludeSubscriptionPatterns.Count -gt 0) {
        $subs = @($subs | Where-Object {
            $sn = $_.Name
            -not ($ExcludeSubscriptionPatterns | Where-Object { $sn -like $_ })
        })
    }
    Write-SIInfo ('[perms] Azure RBAC: scanning {0} subscription(s) for role assignments' -f $subs.Count)

    $prevProgress = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'
    $failedSubs = 0; $firstFail = ''
    $failedEligSubs = 0; $firstEligFail = ''
    $unreadActive = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)      # the subscriptions whose roles were not read
    $unreadElig   = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    # #1398: ONE ENTRY PER ASSIGNMENT. A subscription's role-assignment list also holds every assignment made ABOVE it
    # (management group, tenant root) -- so one root assignment came back once per subscription and was kept once per
    # subscription (773 subscriptions = 773 copies per principal; the out-of-memory of #702 grew with exactly that). An
    # assignment is kept once, the first time it is read (its id + scope), as the eligible ones already were.
    $seenActive = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $seenElig   = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $dupActive = 0L
    # an eligible role read without a name waits here (holder|role id|scope): another subscription may give the same one with its name
    $noName = [ordered]@{}
    $named  = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    try {
        foreach ($sub in $subs) {
            $assignments = $null   # one subscription's answer at a time (#702: memory follows a subscription, not the tenant)
            try {
                Set-SIAzContext -SubscriptionId $sub.Id -ErrorAction Stop -WarningAction SilentlyContinue | Out-Null
                $assignments = @(Get-SIAzRoleAssignment -ErrorAction Stop -WarningAction SilentlyContinue)
            } catch {
                # #702: OUT OF MEMORY is not one subscription's problem -- the process can no longer read anything correctly
                # (customer B 2026-10-15: 773 "role-assignment read failed" lines over 76 minutes, then every later read failed the
                # same way). It stops the source here, and the source's failure stops the collection (Invoke-Discover).
                if ((Get-Command -Name Test-SIOutOfMemoryText -ErrorAction SilentlyContinue) -and (Test-SIOutOfMemoryText $_)) {
                    throw ('Azure RBAC: the process ran out of memory reading the role assignments of subscription {0} ({1} of {2}) -- {3}' -f $sub.Name, ([array]::IndexOf($subs, $sub) + 1), $subs.Count, $_.Exception.Message)
                }
                $failedSubs++; if (-not $firstFail) { $firstFail = [string]$_.Exception.Message }
                [void]$unreadActive.Add([string]$sub.Id); [void]$unreadElig.Add([string]$sub.Id)      # the eligible ones there are not asked for either
                Write-Warning ('  sub {0}: role-assignment read failed -- {1}' -f $sub.Name, $_.Exception.Message)
                continue
            }
            foreach ($a in $assignments) {
                $oid = [string]$a.ObjectId
                if ([string]::IsNullOrWhiteSpace($oid)) { continue }
                $roleName = [string]$a.RoleDefinitionName
                $scope    = [string]$a.Scope
                $asgKey = Get-SIAzureAssignmentKey -Assignment $a
                if ($asgKey -and -not $seenActive.Add($asgKey)) { $dupActive++; continue }
                $roleTier = Get-SITierFromAzureRoles -Roles @($roleName)
                if ($null -eq $roleTier) { $roleTier = 2 }
                $scopeLvl = Get-SIAzureScopeLevel  -Scope $scope
                $effTier  = [Math]::Max($roleTier, $scopeLvl)
                $entry = [ordered]@{
                    RoleName         = $roleName
                    Scope            = $scope
                    ScopeLabel       = Get-SIAzureScopeLabel -Scope $scope
                    SubscriptionId   = [string]$sub.Id
                    SubscriptionName = [string]$sub.Name
                    PrincipalType    = [string]$a.ObjectType
                    PrincipalName    = [string]$a.DisplayName
                    RoleTier         = $roleTier
                    ScopeLevel       = $scopeLvl
                    EffectiveTier    = $effTier
                }
                if (-not $lookup.ContainsKey($oid)) { $lookup[$oid] = New-Object System.Collections.ArrayList }
                [void]$lookup[$oid].Add($entry)
                # #1403 when the assignment naming a group was made (a group named only by a fresh one is never called gone)
                if ([string]$a.ObjectType -eq 'Group') { $ca = $null; if ($a.PSObject.Properties['CreatedOn']) { $ca = $a.CreatedOn }; Add-SIGroupAssignedOn -GroupId $oid -At $ca }
                $count++
            }
            $assignments = $null
            # #1192 (PIM-DELEGATION-1): Azure RBAC ELIGIBILITY -- an eligible role at any scope (tenant root, management
            # group, subscription, resource group, resource) is an attach point too; the role-assignment list holds only
            # what is active. A failed read = the eligible Azure roles there are UNKNOWN (said), never "none".
            $eligRead = Get-SIAzureEligibleRoleEntries -SubscriptionId ([string]$sub.Id) -SubscriptionName ([string]$sub.Name)
            if ($eligRead.Failed) {
                $failedEligSubs++; if (-not $firstEligFail) { $firstEligFail = [string]$eligRead.Error }
                [void]$unreadElig.Add([string]$sub.Id)
                continue
            }
            foreach ($pe in @($eligRead.Entries)) {
                $oid = [string]$pe.ObjectId
                $idKey = '{0}|{1}|{2}' -f $oid, [string]$pe.RoleId, [string]$pe.Entry['Scope']
                if (-not $pe.Entry['RoleName']) { if (-not $noName.Contains($idKey)) { $noName[$idKey] = $pe }; continue }
                [void]$named.Add($idKey)
                if (-not $lookup.ContainsKey($oid)) { $lookup[$oid] = New-Object System.Collections.ArrayList }
                # an eligibility seen from several subscriptions (inherited from a management group / the root) once only
                # (#1398: a set of what was kept, not a walk over the principal's whole list for every entry)
                if (-not $seenElig.Add(('{0}|{1}|{2}' -f $oid, [string]$pe.Entry['RoleName'], [string]$pe.Entry['Scope']))) { continue }
                [void]$lookup[$oid].Add($pe.Entry)
                $count++
            }
        }
    } finally {
        $ProgressPreference = $prevProgress
    }
    $keptNoName = 0
    foreach ($k in $noName.Keys) {
        if ($named.Contains($k)) { continue }
        $oid = [string]$noName[$k].ObjectId
        if (-not $lookup.ContainsKey($oid)) { $lookup[$oid] = New-Object System.Collections.ArrayList }
        [void]$lookup[$oid].Add($noName[$k].Entry)
        $count++; $keptNoName++
    }
    if ($keptNoName -gt 0) {
        Write-Warning ('  Azure RBAC: the name of the role could not be read for {0} eligible role assignment(s) -- each is kept without a name and counts as a role of tier 2: what it may do is not known.' -f $keptNoName)
    }
    if ($failedEligSubs -gt 0) {
        Write-Warning ('  Azure RBAC: the eligible role assignments of {0} of {1} subscription(s) could not be read (first: {2}) -- the eligible Azure roles held there are UNKNOWN this run, not absent.' -f $failedEligSubs, $subs.Count, $firstEligFail)
    }
    $script:_SICache['AzureEligibleReadComplete'] = ($failedEligSubs -eq 0)
    # whether the roles of every subscription were read: with $false an account without a role here is NOT KNOWN, not "none"
    $script:_SICache['AzureActiveReadComplete'] = ($failedSubs -eq 0)
    if ($unreadElig.Count -gt 0) {
        # an account never gets a lower tier because its Azure roles were not read: it keeps the ones it had there
        $stored = Get-SIEntraStoredRoles
        if ($stored.Known) {
            $back = Restore-SIStoredAzureRoles -Stored $stored -Lookup $lookup -Active $unreadActive -Eligible $unreadElig -ExcludeSubscriptionPatterns $ExcludeSubscriptionPatterns
            if ($back -gt 0) { Write-Warning ('  Azure RBAC: {0} account(s) keep the Azure roles they had in the subscription(s) that could not be read.' -f $back) }
        } elseif ($stored.Error -and $stored.Error -ne 'no database is configured') {
            Write-Warning ('  Azure RBAC: the Azure roles of the last time could not be read either ({0}) -- the tier of an account with a role in those subscription(s) is not known this run.' -f $stored.Error)
        }
    }
    if ($failedSubs -gt 0) {
        # never fewer silently: the Azure roles held in those subscriptions are UNKNOWN this run, not absent
        Write-Warning ('  Azure RBAC: the role assignments of {0} of {1} subscription(s) could not be read (first: {2}) -- the Azure roles held there are UNKNOWN this run, not absent.' -f $failedSubs, $subs.Count, $firstFail)
    }
    Write-SIInfo ('[perms] Azure RBAC delegations: {0} assignments across {1} principals' -f $count, $lookup.Count)
    if ($dupActive -gt 0) { Write-SIInfo ('[perms] Azure RBAC: {0:N0} assignment(s) made above a subscription were read again from the next subscription -- each is kept once' -f $dupActive) }
    $script:_SICache['AzureLookup'] = $lookup
    return $lookup
}

function Test-SIIdentityInfoTableAbsent {
    <# PURE. Is this Log Analytics error the workspace saying it has NO IdentityInfo table (SEM0100 "Failed to resolve
       table or column expression named 'IdentityInfo'")? Any other failure of the IdentityInfo read is $false. #>
    param([AllowNull()][AllowEmptyString()][string]$Message)
    [string]$Message -match "(?i)Failed to resolve table or column expression named 'IdentityInfo'"
}

function Get-SIIdentityInfoByObjectId {
    # bulk pull Defender XDR IdentityInfo (synced from on-prem AD +
    # Entra) and bucket by AccountObjectId for O(1) per-user lookup. Returns
    # @{<userObjectId> = <IdentityInfo row>} where each row carries:
    #   GroupMembership   (string, comma-separated on-prem AD groups)
    #   IsMFARegistered, IsAccountEnabled, IsServiceAccount
    #   RiskLevel, RiskState, EntityRiskScore, BlastRadius
    #   InvestigationPriority, AssignedRoles
    #   AccountUPN, AccountDisplayName, OnPremisesDistinguishedName
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$WorkspaceResourceId,
        [int]$LookbackDays = 14
    )
    if ($script:_SICache.ContainsKey('IdentityInfo')) { Write-SIInfo '[perms] IdentityInfo (cache hit)'; return $script:_SICache['IdentityInfo'] }
    $byOid = @{}
    if ([string]::IsNullOrWhiteSpace($WorkspaceResourceId)) {
        Write-Warning '$global:SI_WorkspaceResourceId not set -- IdentityInfo fetch skipped.'
        $script:_SICache['IdentityInfoState'] = [pscustomobject]@{ Complete = $false; Error = 'no Log Analytics workspace is set, so the account facts were not read' }
        return $byOid
    }
    try {
        $ws = Resolve-SIWorkspaceFromResourceId -ResourceId $WorkspaceResourceId
        $wsGuid = $ws.CustomerId.Guid
    } catch {
        Write-Warning ('Workspace resolve failed -- IdentityInfo skipped: {0}' -f $_.Exception.Message)
        $script:_SICache['IdentityInfoState'] = [pscustomobject]@{ Complete = $false; Error = ('the Log Analytics workspace could not be opened, so the account facts were not read: {0}' -f $_.Exception.Message) }
        return $byOid
    }

    $kql = @"
IdentityInfo
| where TimeGenerated > ago($($LookbackDays)d)
| summarize arg_max(TimeGenerated, *) by AccountObjectId
| project AccountObjectId, AccountUPN, AccountDisplayName, AccountSID, AccountCloudSID,
          OnPremisesAccountObjectId, OnPremisesDistinguishedName, AccountDomain,
          IsAccountEnabled, IsMFARegistered, IsServiceAccount,
          AssignedRoles, GroupMembership,
          BlastRadius, Tags, Manager = tostring(column_ifexists("Manager", "")),
          InvestigationPriority, InvestigationPriorityPercentile,
          RiskLevel, RiskState, EntityRiskScore,
          AccountCreationTime, DeletedDateTime, LastSeenDate
"@

    # #1398 (owner 2026-10-21: "memory issues must not be a problem in any step"): the rows go to an ON-DISK text lookup as
    # each part of the read arrives (SI-DiskLookup.ps1, #727: each row on disk as compact JSON, only the object ids in
    # memory) -- never every user's row in memory. A caller reads a row with Get-SIIdentityInfoRow (the row as the read
    # gave it: Log Analytics cells are text, and stay text) and $map.Count as before. Which users' LATEST row carries a
    # percentile is kept as it is read.
    if (-not (Get-Command -Name New-SIDiskTextLookup -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'SI-DiskLookup.ps1')) }
    $iiDisk = New-SIDiskTextLookup -Name 'identity-info'
    $iiPct = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    try {
        # #639 lane 4: one row per user (millions at a large tenant) -- read in parts when one answer cannot carry it; a cut
        # answer is refused (the read is then not complete, below), never taken as every user
        $null = Read-SILaParts -WorkspaceId $wsGuid -Query $kql -Key 'AccountObjectId' -What 'IdentityInfo' -Log { param($l, $m) Write-SIInfo ('[perms] ' + $m) } -OnRows {
            param($iiPart)
            foreach ($iiRow in @($iiPart)) {
                if ($null -eq $iiRow) { continue }
                $iiOid = [string]$iiRow.AccountObjectId
                if ([string]::IsNullOrWhiteSpace($iiOid)) { continue }
                $null = $iiDisk.Put($iiOid, (ConvertTo-Json -InputObject $iiRow -Depth 6 -Compress))
                if ($iiRow.PSObject.Properties['InvestigationPriorityPercentile'] -and -not [string]::IsNullOrWhiteSpace([string]$iiRow.InvestigationPriorityPercentile)) { [void]$iiPct.Add($iiOid) } else { [void]$iiPct.Remove($iiOid) }
            }
        }
    } catch {
        # nothing of a read that did not complete is used (as before: the parts read so far are let go with the file)
        Remove-SIDiskLookup $iiDisk
        $iiMsg = [string]$_.Exception.Message
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $iiMsg = $iiMsg + ' ' + [string]$_.ErrorDetails.Message }
        if (Test-SIIdentityInfoTableAbsent -Message $iiMsg) {
            # The workspace has no IdentityInfo table: the source that fills it (Microsoft Defender for Identity / the
            # Defender XDR connector) is not connected there. That is a fact about the tenant, not a failed read -- said
            # once per run, plainly, and recorded with its own code; a table that exists and fails stays a failure below.
            Write-SIInfo '[perms] Defender for Identity: this workspace has no IdentityInfo table (the source that fills it is not connected), so on-premises groups and identity risk signals are not read. This is not an error.'
            $script:_SICache['IdentityInfo'] = $byOid
            $script:_SICache['IdentityInfoState'] = [pscustomobject]@{ Complete = $false; Error = ''; Code = 'source-not-present'; Text = 'the IdentityInfo table is not in the workspace (source not present)' }
            return $byOid
        }
        Write-Warning ('IdentityInfo query failed -- AD groups + activity signals will be empty: {0}' -f $_.Exception.Message)
        $script:_SICache['IdentityInfoState'] = [pscustomobject]@{ Complete = $false; Error = [string]$_.Exception.Message }
        return $byOid
    }

    $byOid = $iiDisk
    Write-SIInfo ('[perms] IdentityInfo: {0} users with on-prem / Defender enrichment' -f $byOid.Count)
    # the investigation priority is UEBA's (BehaviorAnalytics.InvestigationPriority, per activity); IdentityInfo leaves its
    # percentile empty -- internal 2026-10-15: si_mdi_investigation_priority_pct on 0 of 6,943 identities, BehaviorAnalytics
    # scores 21 users (the 3 at or above the 90th percentile were missing from Identity_HighMDIInvestigationPriority)
    $hasPct = ($iiPct.Count -gt 0)
    $iiPct = $null
    if (-not $hasPct -and $byOid.Count -gt 0) { Add-SIIdentityInvestigationPriority -ByOid $byOid -WorkspaceId $wsGuid -LookbackDays 30 }
    $script:_SICache['IdentityInfo'] = $byOid
    # the v3 Defender for Identity record pull (Get-DiscoveryFromEntraUsers: Set-SIRecordPull -Provider mdi)
    $script:_SICache['IdentityInfoState'] = [pscustomobject]@{ Complete = $true; Error = '' }
    return $byOid
}

function Get-SIIdentityInfoRow {
    <#
        PURE but for the lookup. One user's IdentityInfo row from the map Get-SIIdentityInfoByObjectId returns: the on-disk
        text lookup (#1398: the JSON parsed back, text kept as text) or a plain hashtable (a test, an older caller). $null
        when the user has none.
    #>
    param([AllowNull()]$Map, [AllowNull()][string]$Id)
    if ($null -eq $Map -or [string]::IsNullOrEmpty($Id)) { return $null }
    $v = $Map[$Id]
    if ($v -is [string]) {
        if ($null -eq $script:SIJsonDateKind) { $script:SIJsonDateKind = [bool](Get-Command -Name ConvertFrom-Json).Parameters.ContainsKey('DateKind') }; if ($script:SIJsonDateKind) { return (ConvertFrom-Json -InputObject $v -DateKind String) }
        return (ConvertFrom-Json -InputObject $v)
    }
    $v
}

function ConvertTo-SIInvestigationPriorityPercentile {
    <#
        PURE. @{ <objectId> = <the user's highest investigation priority> } -> @{ <objectId> = <percentile 0..100> }: the
        share of the scored users whose priority is at or below this user's (rounded down), 0 for a priority of 0. A
        percentile of 90 or more then holds exactly for a priority at or above the 90th percentile (nearest rank) of the
        users UEBA scored -- what the investigation-priority report asks.
    #>
    param([hashtable]$MaxByOid)
    $out = @{}
    if ($null -eq $MaxByOid -or $MaxByOid.Count -eq 0) { return $out }
    $n = $MaxByOid.Count
    $countByValue = @{}
    foreach ($v in $MaxByOid.Values) { $d = [double]$v; if ($countByValue.ContainsKey($d)) { $countByValue[$d]++ } else { $countByValue[$d] = 1 } }
    $atOrBelow = @{}; $run = 0
    foreach ($d in @($countByValue.Keys | Sort-Object)) { $run += $countByValue[$d]; $atOrBelow[$d] = $run }
    foreach ($k in @($MaxByOid.Keys)) {
        $d = [double]$MaxByOid[$k]
        if ($d -le 0) { $out[$k] = 0; continue }
        $out[$k] = [int][Math]::Floor(100.0 * $atOrBelow[$d] / $n)
    }
    return $out
}

function Add-SIIdentityInvestigationPriority {
    <#
        UEBA's investigation priority onto the IdentityInfo rows (-ByOid, from Get-SIIdentityInfoByObjectId): each user's
        highest BehaviorAnalytics.InvestigationPriority over -LookbackDays and its percentile among the scored users, as the
        row's InvestigationPriority / InvestigationPriorityPercentile when the row has none -- the Defender for Identity
        record part the mdi mapping reads (si_mdi_investigation_priority_pct). The same workspace and the same read as
        IdentityInfo; a workspace without UEBA leaves the rows as they are (said once).
    #>
    # -ByOid: a hashtable, or the on-disk lookup Get-SIIdentityInfoByObjectId builds (#1398) -- a changed row is put back
    param([Parameter(Mandatory)]$ByOid, [Parameter(Mandatory)][string]$WorkspaceId, [int]$LookbackDays = 30)
    $kql = @"
BehaviorAnalytics
| where TimeGenerated > ago($($LookbackDays)d)
| extend _oid = tolower(tostring(UsersInsights.AccountObjectID))
| where isnotempty(_oid) and isnotempty(UserPrincipalName)
| summarize MaxPriority = max(InvestigationPriority) by _oid
"@
    # #639 lane 4: one row per scored user -- read in parts when one answer cannot carry it (a cut answer is refused)
    try { $resp = Read-SILaParts -WorkspaceId $WorkspaceId -Query $kql -Key '_oid' -What 'BehaviorAnalytics' -Log { param($l, $m) Write-SIInfo ('[perms] ' + $m) } }
    catch { Write-Warning ('BehaviorAnalytics could not be read -- the investigation priority stays empty: {0}' -f $_.Exception.Message); return }
    $max = @{}
    foreach ($r in @($resp.Rows)) {
        $o = ([string]$r._oid).Trim().ToLowerInvariant()
        $p = ConvertTo-SINumberOrNullLocal ([string]$r.MaxPriority)
        if ($o -and $null -ne $p) { $max[$o] = $p }
    }
    if ($max.Count -eq 0) { Write-SIInfo '[perms] BehaviorAnalytics: no scored users -- the investigation priority stays empty'; return }
    $pct = ConvertTo-SIInvestigationPriorityPercentile -MaxByOid $max
    $set = 0
    foreach ($k in @($ByOid.Keys)) {
        $o = ([string]$k).Trim().ToLowerInvariant()
        if (-not $max.ContainsKey($o)) { continue }
        $row = Get-SIIdentityInfoRow -Map $ByOid -Id ([string]$k)
        foreach ($pair in @(@('InvestigationPriority', $max[$o]), @('InvestigationPriorityPercentile', $pct[$o]))) {
            $prop = $row.PSObject.Properties[$pair[0]]
            if ($null -eq $prop) { $row | Add-Member -NotePropertyName $pair[0] -NotePropertyValue $pair[1] -Force }
            elseif ([string]::IsNullOrWhiteSpace([string]$prop.Value)) { $prop.Value = $pair[1] }
        }
        # an on-disk lookup hands out a COPY of its row: the changed row is put back under the same key
        if ($ByOid.PSObject.Methods['Put']) { $null = $ByOid.Put([string]$k, (ConvertTo-Json -InputObject $row -Depth 6 -Compress)) }
        $set++
    }
    Write-SIInfo ('[perms] BehaviorAnalytics: investigation priority for {0} of {1} scored users' -f $set, $max.Count)
}

function ConvertTo-SINumberOrNullLocal {
    <# PURE. Text -> double, or $null when it is not a number (invariant culture). #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $d = 0.0
    if ([double]::TryParse($Text, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return $d }
    return $null
}

function ConvertTo-SIADGroupNames {
    # IdentityInfo.GroupMembership is a JSON array string of {GroupName, GroupSID, GroupType}.
    # Some tenants ship it as a plain string, other as the JSON. Normalise to string[].
    param($Raw)
    if ($null -eq $Raw)                           { return @() }
    if ($Raw -is [System.Array]) {
        return @($Raw | ForEach-Object {
            if ($_ -is [System.Collections.IDictionary] -and $_.Contains('GroupName')) { [string]$_['GroupName'] }
            elseif ($_.PSObject -and $_.PSObject.Properties['GroupName']) { [string]$_.GroupName }
            else { [string]$_ }
        } | Where-Object { $_ })
    }
    $s = [string]$Raw
    if ([string]::IsNullOrWhiteSpace($s)) { return @() }
    # Try JSON parse
    try {
        $obj = $s | ConvertFrom-Json -ErrorAction Stop
        if ($obj -is [System.Array]) {
            return @($obj | ForEach-Object {
                if ($_.PSObject.Properties['GroupName']) { [string]$_.GroupName } else { [string]$_ }
            } | Where-Object { $_ })
        }
    } catch { }
    # Fallback: comma-separated
    return @($s -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

function Get-SISpnSignInLastActivity {
    <#
        Bulk-fetch SP last sign-in. Returns @{<spObjectId> = <DateTime>}.

        cascade three sources -- try Defender XDR's modern GA
        EntraIdSpnSignInEvents first; fall back to AADSpnSignInEventsBeta;
        lastly fall back to LA AADServicePrincipalSignInLogs +
        AADManagedIdentitySignInLogs (the original v2.1 path). Errors only
        surface if all three fail. WorkspaceResourceId param kept for API
        compatibility but unused now -- routing handled by Invoke-SIHuntingQuery.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$WorkspaceResourceId,
        [int]$LookbackDays = 90
    )
    if ($script:_SICache.ContainsKey('SpnSignIn')) { Write-SIInfo '[perms] SP sign-in (cache hit)'; return $script:_SICache['SpnSignIn'] }
    $byOid = @{}
    $null = $WorkspaceResourceId   # explicit unused-but-required param

    # lazy-load HuntingQuery.ps1 -- IdentityRoleFetcher.ps1 may be
    # imported before HuntingQuery.ps1 in some launcher dot-source orders, so
    # Invoke-SIHuntingQuery isn't in scope yet. Mirrors the lazy-load pattern
    # in Build-EndpointProfileRow.ps1 for Get-SIRiskFactors / Convert-EgBlob.
    if (-not (Get-Command -Name Invoke-SIHuntingQuery -ErrorAction SilentlyContinue)) {
        . (Join-Path $PSScriptRoot 'HuntingQuery.ps1')
    }

    # The service principal sign-in tables (EntraIdSpnSignInEvents, AADSpnSignInEventsBeta) name the principal
    # ServicePrincipalId -- they have NO AccountObjectId (that is the USER sign-in tables' column). Live 2026-10-23: both
    # Defender sources were refused on every run ("Failed to resolve scalar expression named 'AccountObjectId'") and the
    # sign-in dates came from the last fallback only.
    $xdrTail = @"
| where Timestamp > ago($($LookbackDays)d)
| where isnotempty(ServicePrincipalId)
| project ServicePrincipalId, Timestamp
| summarize LastSignIn = max(Timestamp) by ServicePrincipalId
"@
    $laQuery = @"
union isfuzzy=true
    (AADServicePrincipalSignInLogs
        | where TimeGenerated > ago($($LookbackDays)d)
        | project ServicePrincipalId, TimeGenerated
        | summarize LastSignIn = max(TimeGenerated) by ServicePrincipalId),
    (AADManagedIdentitySignInLogs
        | where TimeGenerated > ago($($LookbackDays)d)
        | project ServicePrincipalId, TimeGenerated
        | summarize LastSignIn = max(TimeGenerated) by ServicePrincipalId)
| summarize LastSignIn = max(LastSignIn) by ServicePrincipalId
"@

    $attempts = @(
        @{ Label = 'EntraIdSpnSignInEvents (XDR GA)';     Engine = 'DefenderGraph'; Query = "EntraIdSpnSignInEvents`n$xdrTail" },
        @{ Label = 'AADSpnSignInEventsBeta (XDR legacy)'; Engine = 'DefenderGraph'; Query = "AADSpnSignInEventsBeta`n$xdrTail" },
        @{ Label = 'AADServicePrincipalSignInLogs + AADManagedIdentitySignInLogs (LA)'; Engine = 'LogAnalytics'; Query = $laQuery }
    )

    # For LA route, target the Defender workspace (where AAD*SignInLogs live)
    # if customer has set SI_DefenderWorkspaceResourceId; else fall back to
    # SI_WorkspaceResourceId. Defender XDR routes (DefenderGraph) ignore this --
    # they use the SPN's Graph token directly.
    $laTargetWs = if (-not [string]::IsNullOrWhiteSpace([string]$global:SI_DefenderWorkspaceResourceId)) {
        [string]$global:SI_DefenderWorkspaceResourceId
    } else {
        [string]$global:SI_WorkspaceResourceId
    }

    $rows   = $null
    $errors = New-Object System.Collections.Generic.List[string]
    foreach ($a in $attempts) {
        $where = if ($a.Engine -eq 'LogAnalytics') { " (workspace=$laTargetWs)" } else { '' }
        Write-SIInfo ("[perms] SP sign-in source: trying {0}{1}..." -f $a.Label, $where)
        $w = $null
        $r = $null
        try {
            if ($a.Engine -eq 'LogAnalytics') {
                $r = @(Invoke-SIHuntingQuery -Query $a.Query -QueryEngine $a.Engine -WorkspaceResourceId $laTargetWs -WarningVariable w -WarningAction SilentlyContinue)
            } else {
                $r = @(Invoke-SIHuntingQuery -Query $a.Query -QueryEngine $a.Engine -WarningVariable w -WarningAction SilentlyContinue)
            }
        } catch {
            $errors.Add(("{0}: {1}" -f $a.Label, $_.Exception.Message))
            continue
        }
        if ($w -and $w.Count -gt 0) {
            $errors.Add(("{0}: {1}" -f $a.Label, ($w -join ' | ')))
            continue
        }
        # 0 ROWS FOR THE WHOLE TENANT IS NOT A COMPLETE READ (live 2026-10-23: the Log Analytics fallback answered 0 rows --
        # its tables empty / not ingested -- and every service principal was read as "no sign-in in 90 days"). A tenant's
        # service principals sign in all the time (managed identities, Microsoft's own); a source that holds none of it
        # does not know, so the next source is asked, and none answering is UNKNOWN.
        if ($r.Count -eq 0) {
            $errors.Add(("{0}: answered 0 rows for the whole tenant -- not a complete read" -f $a.Label))
            continue
        }
        $rows = $r
        Write-SIInfo ("[perms] SP sign-in source: OK -- {0} rows from {1}" -f $rows.Count, $a.Label)
        break
    }

    if ($null -eq $rows) {
        Write-SIWarn ('[perms] SP sign-in UNKNOWN this run: no source answered a sign-in for the tenant -- no service principal gets a sign-in verdict (never "no sign-in in {0} days")' -f $LookbackDays)
        foreach ($e in $errors) { Write-SIWarn ("  - {0}" -f $e) }
        $script:_SICache['SpnSignInKnown'] = $false
        $script:_SICache['SpnSignIn'] = $byOid
        return $byOid
    }
    $script:_SICache['SpnSignInKnown'] = $true

    foreach ($row in $rows) {
        $oid = [string]$row.ServicePrincipalId
        if (-not $oid) { continue }
        try { $byOid[$oid] = [datetime]$row.LastSignIn } catch { }
    }
    Write-SIInfo ('[perms] SP sign-in: {0} principals with sign-in activity in last {1}d' -f $byOid.Count, $LookbackDays)
    $script:_SICache['SpnSignIn'] = $byOid
    return $byOid
}

function Test-SISpnSignInKnown {
    <# Did this run's service principal sign-in lookup (Get-SISpnSignInLastActivity) read a source that answered? $false =
       UNKNOWN: a principal missing from the map has no sign-in verdict -- never "no sign-in". Before the lookup ran: $true. #>
    return ($script:_SICache['SpnSignInKnown'] -ne $false)
}

function ConvertTo-SICustomSecurityAttributes {
    # Normalises the customSecurityAttributes block (PSCustomObject of attribute
    # sets, each containing key/value pairs) into a clean dictionary, stripping
    # OData annotation keys. Returns @{} when none present.
    param($Raw)
    if ($null -eq $Raw) { return @{} }
    $result = [ordered]@{}
    $keys = if ($Raw -is [System.Collections.IDictionary]) { @($Raw.Keys) }
            else { @($Raw.PSObject.Properties | ForEach-Object { $_.Name }) }
    foreach ($setName in $keys) {
        if ($setName -like '*@odata*') { continue }
        $setBlock = if ($Raw -is [System.Collections.IDictionary]) { $Raw[$setName] } else { $Raw.$setName }
        if (-not $setBlock) { continue }
        $setResult = [ordered]@{}
        $setKeys = if ($setBlock -is [System.Collections.IDictionary]) { @($setBlock.Keys) }
                   else { @($setBlock.PSObject.Properties | ForEach-Object { $_.Name }) }
        foreach ($k in $setKeys) {
            if ($k -like '*@odata*') { continue }
            $v = if ($setBlock -is [System.Collections.IDictionary]) { $setBlock[$k] } else { $setBlock.$k }
            if ($v -is [System.Collections.IEnumerable] -and -not ($v -is [string])) {
                $setResult[$k] = @($v | ForEach-Object { [string]$_ } | Where-Object { $_ })
            } else {
                $setResult[$k] = [string]$v
            }
        }
        if ($setResult.Count -gt 0) { $result[$setName] = $setResult }
    }
    return $result
}

function Get-SIDaysSince {
    param($DateValue)
    if (-not $DateValue) { return -1 }
    try {
        $d = if ($DateValue -is [datetime]) { $DateValue } else { [datetime]$DateValue }
        return [int]([datetime]::UtcNow - $d).TotalDays
    } catch { return -1 }
}

function Get-SIPrincipalAzureTier {
    # Per-principal: Min EffectiveTier across ObjectId + inherited group IDs.
    param(
        [Parameter(Mandatory)][string]$ObjectId,
        [Parameter(Mandatory)][hashtable]$AzureLookup,
        [string[]]$InheritedGroupIds = @()
    )
    $allIds = @($ObjectId) + @($InheritedGroupIds)
    $minTier = $null
    foreach ($id in $allIds) {
        if (-not $AzureLookup.ContainsKey($id)) { continue }
        foreach ($e in $AzureLookup[$id]) {
            $t = [int]$e.EffectiveTier
            if ($null -eq $minTier -or $t -lt $minTier) { $minTier = $t }
        }
    }
    return $minTier   # null when no Az delegations
}

function Get-SISPOauth2Grants {
    # Per-SP: Delegated-permission grants (oauth2). Permission strings are
    # already human-readable in the .scope field (space-separated).
    param(
        [Parameter(Mandatory)][string]$Token,
        [Parameter(Mandatory)][string]$ObjectId
    )
    $perms = New-Object System.Collections.ArrayList
    try {
        $rows = Invoke-SIGraphPaged -RelativeUrl ('/servicePrincipals/{0}/oauth2PermissionGrants' -f $ObjectId) -Token $Token
    } catch {
        return (Resolve-SIPermissionNotRead -Kind 'delegated' -ObjectId $ObjectId -Message $_.Exception.Message)   # counted, see above (#125)
    }
    foreach ($g in $rows) {
        if ($g.scope) {
            foreach ($s in ([string]$g.scope -split '\s+')) {
                if ($s -and -not ($perms -contains $s)) { [void]$perms.Add($s) }
            }
        }
    }
    return $perms.ToArray()
}

# Exposure Graph identity enrichment.
# Bulk-fetches EG nodes for identity NodeLabels (user, group, serviceprincipal,
# managedidentity) once per snapshot, indexes by AAD ObjectId so per-asset
# lookup is O(1). Mirrors the bulk-fetch + cache pattern of the other
# Get-SI* fetchers in this module.
#
# Returns @{ <aadObjectId> = pscustomobject{NodeId, NodeLabel, NodeName,
# Categories, EntityIds, RawData} }. The RawData field is the entire
# NodeProperties.rawData blob -- the schema-driven row builder
# (Build-IdentityProfileRow) walks arbitrary paths declared in
# identity.schema.json (source=exposureGraph, sourcePath=eg.node.NodeProperties.rawData.<path>).
# Adding a new EG-sourced flat column becomes a JSON edit, no engine code.
function Invoke-SIEgIdentityQuery {
    <#
        One Exposure Graph hunting query with retry, returning @{ Ok; Rows; Error }.
        The DefenderGraph route of Invoke-SIHuntingQuery signals failure with a WARNING and an empty
        result rather than an exception, so a failure has to be read from -WarningVariable (the same
        convention the SP sign-in lookup in this file uses). Retries throttles and transient failures
        with 5/15/45s backoff; never throws.
    #>
    param([Parameter(Mandatory)][string]$Query, [int]$MaxAttempts = 3, [int]$BackoffBaseSeconds = 5)
    $lastErr = $null
    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        $w = $null; $r = $null
        try {
            $r = @(Invoke-SIHuntingQuery -Query $Query -QueryEngine DefenderGraph -WarningVariable w -WarningAction SilentlyContinue)
            if (-not $w -or @($w).Count -eq 0) { return @{ Ok = $true; Rows = $r; Error = $null } }
            $lastErr = (@($w) | ForEach-Object { [string]$_ }) -join ' | '
        } catch {
            $lastErr = [string]$_.Exception.Message
        }
        if ($attempt -lt $MaxAttempts) {
            $delay = [int]($BackoffBaseSeconds * [Math]::Pow(3, $attempt - 1))
            if ($delay -gt 0) { Start-Sleep -Seconds $delay }
        }
    }
    return @{ Ok = $false; Rows = @(); Error = $lastErr }
}

function Invoke-SIEgHuntingRequests {
    <#
        #882: the hunting queries sent to Microsoft Graph AT ONCE (one runHuntingQuery request each, all in flight together)
        -- one outcome per query, in order: @{ Ok; Rows; Status (0 = no answer); RetryAfter (seconds or $null); Error; Bytes
        (the answer's size) }. No client time limit of SI's own (the service ends a query at its own limit). Never throws.
        REST / .NET only.
    #>
    param([Parameter(Mandatory)][string]$Token, [string[]]$Queries = @())
    $out = New-Object System.Collections.Generic.List[object]
    if (@($Queries).Count -eq 0) { return , $out.ToArray() }
    try { Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue } catch { }
    $client = New-Object System.Net.Http.HttpClient
    $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
    try {
        $tasks = New-Object System.Collections.Generic.List[object]
        foreach ($q in @($Queries)) {
            try {
                $req = New-Object System.Net.Http.HttpRequestMessage ([System.Net.Http.HttpMethod]::Post), 'https://graph.microsoft.com/v1.0/security/runHuntingQuery'
                $req.Headers.Authorization = New-Object System.Net.Http.Headers.AuthenticationHeaderValue 'Bearer', $Token
                # UTF-8 bytes with the charset declared (#114)
                $req.Content = New-Object System.Net.Http.StringContent ((ConvertTo-Json -InputObject @{ Query = [string]$q } -Compress)), ([System.Text.Encoding]::UTF8), 'application/json'
                $tasks.Add($client.SendAsync($req))
            } catch { $tasks.Add($_.Exception) }
        }
        foreach ($t in $tasks) {
            if ($t -is [System.Exception]) { $out.Add([pscustomobject]@{ Ok = $false; Rows = @(); Status = 0; RetryAfter = $null; Error = $t.Message; Bytes = 0L }); continue }
            try {
                $resp = $t.GetAwaiter().GetResult()
                $status = [int]$resp.StatusCode
                $ra = $null
                try { $rah = $resp.Headers.RetryAfter; if ($rah) { if ($null -ne $rah.Delta) { $ra = [int][Math]::Ceiling(([TimeSpan]$rah.Delta).TotalSeconds) } elseif ($null -ne $rah.Date) { $ra = [int][Math]::Max(0, [Math]::Ceiling((([DateTimeOffset]$rah.Date).UtcDateTime - [datetime]::UtcNow).TotalSeconds)) } } } catch { }
                $text = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                $rows = @(); $ok = $false; $err = ''
                if ($status -eq 200) {
                    try {
                        $p = $text | ConvertFrom-Json
                        if ($null -eq $p -or -not $p.PSObject.Properties['results']) { throw 'Defender answered without the part that holds the rows' }
                        $rows = @($p.results | Where-Object { $null -ne $_ }); $ok = $true
                    } catch { $err = 'the answer could not be read: ' + $_.Exception.Message }
                } else { $err = ('{0} {1} {2}' -f $status, [string]$resp.ReasonPhrase, $(if ($text -and $text.Length -gt 400) { $text.Substring(0, 400) } else { $text })).Trim() }
                $out.Add([pscustomobject]@{ Ok = $ok; Rows = $rows; Status = $status; RetryAfter = $ra; Error = $err; Bytes = [long]([string]$text).Length })
                $resp.Dispose()
            } catch {
                $m = $_.Exception.Message; if ($_.Exception.InnerException) { $m = $_.Exception.InnerException.Message }
                $out.Add([pscustomobject]@{ Ok = $false; Rows = @(); Status = 0; RetryAfter = $null; Error = $m; Bytes = 0L })
            }
        }
    } finally { $client.Dispose() }
    , $out.ToArray()
}

function Update-SIEgIdentityConcurrency {
    <#
        PURE (changes -State). #882: how many hunting queries the next wave sends -- one more after a wave Microsoft answered
        without a 429, half (never below one) after a throttled one; never more than the measured memory allows (-State.Cap,
        0 = not measured). Returns the new number.
    #>
    param([Parameter(Mandatory)]$State, [bool]$Throttled)
    $c = [Math]::Max(1, [int]$State.Concurrency)
    if ($Throttled) { $c = [Math]::Max(1, [int][Math]::Floor($c / 2)); $State.ThrottledWaves = [int]$State.ThrottledWaves + 1 } else { $c = $c + 1 }
    if ([int]$State.Cap -gt 0 -and $c -gt [int]$State.Cap) { $c = [int]$State.Cap }
    $State.Concurrency = [Math]::Max(1, $c)
    [int]$State.Concurrency
}

function Get-SIEgIdentityMemoryCap {
    <# PURE. #882: how many answers fit at once in HALF of the free memory (-FreeBytes, -1 = not known -> 0 = no cap), each
       answer as large as the largest one measured in memory (-PerAnswerBytes). At least 1. #>
    param([long]$FreeBytes = -1, [long]$PerAnswerBytes = 0)
    if ($FreeBytes -lt 0 -or $PerAnswerBytes -le 0) { return 0 }
    # a very small measured answer and much free memory can say more than a whole number holds: never past it
    [int][Math]::Min([double][int]::MaxValue, [Math]::Max(1.0, [Math]::Floor(($FreeBytes / 2.0) / $PerAnswerBytes)))
}

function Invoke-SIEgIdentityQueriesParallel {
    <#
        #882 -- THE EXPOSURE GRAPH IDENTITY READ IN PARALLEL (largest install, 2026-10-21: 1.92 million identity nodes, 385
        hunting queries one after another, 2 h 25 min - 4 h 55 min). The queries (one hash bucket each) go out in WAVES:
        a wave Microsoft answered without a 429 lets the next send one more, a throttled one halves it (never below one) and
        its Retry-After is waited ONCE for the wave; the answers held at once never exceed what half the free memory holds
        (measured from the answers themselves).
        THE SAME ORDER AS ONE AFTER ANOTHER: each answer goes down the pipeline as @{ Kind = 'answer'; Index; Rows } strictly
        in QUERY ORDER -- an answer that arrives before an earlier query's (one asked again) waits until that one is in -- so
        the caller indexes exactly what, and in exactly the order, the serial read did (a name several nodes share keeps the
        node it had). A query that fails for another reason is asked again first in the next wave (5 s / 15 s / 45 s backoff,
        as before) up to -MaxAttempts times; a throttled one does not use an attempt while the waves can still shrink.
        #882 (A3): an answer with Microsoft's maximum of rows was CUT -- -Split { param($Index) } -> the queries that read that
        part in smaller parts (they add up to it; they are answered after the queries given); the cut answer itself is never
        handed on. Without -Split a cut answer is a failed query.
        Last: @{ Kind = 'result'; Failed (@{ Index; Error }); Requests; MaxConcurrency; ThrottledWaves; Cuts }.
        Seams: -SendMany { param([string[]]$Queries) } -> outcomes (Invoke-SIEgHuntingRequests), -Sleep, -FreeBytes { }.
    #>
    param([string[]]$Queries = @(), [scriptblock]$SendMany, [scriptblock]$Sleep, [scriptblock]$FreeBytes,
          [int]$MaxAttempts = 3, [int]$BackoffBaseSeconds = 5, [scriptblock]$Split, [int]$CutRows = 100000)
    if (-not $Sleep) { $Sleep = { param($s) Start-Sleep -Seconds $s } }
    if (-not $FreeBytes) { $FreeBytes = { try { [System.GC]::Collect(); $l = [long][System.GC]::GetGCMemoryInfo().TotalAvailableMemoryBytes; if ($l -le 0) { -1 } else { [long][Math]::Max(0, $l - [System.Diagnostics.Process]::GetCurrentProcess().WorkingSet64) } } catch { -1L } } }
    if (-not $SendMany) {
        $SendMany = {
            param([string[]]$Qs)
            if (-not (Get-Command -Name Get-SIGraphToken -ErrorAction SilentlyContinue)) { . (Join-Path (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))) 'auth/Get-SIGraphToken.ps1') }
            $tk = Get-SIGraphToken -Resource Graph   # asked per wave: a read of hours outlives one token
            # the function hands its outcomes back as ONE array already: never wrapped again (the sign-in-method read broke the
            # same way -- a wave of 2+ queries came back as one item and every query but the first was asked again)
            Invoke-SIEgHuntingRequests -Token $tk -Queries $Qs
        }
    }
    $qs = New-Object System.Collections.Generic.List[string]; foreach ($q in @($Queries)) { $qs.Add([string]$q) }
    $cuts = 0
    $st = [pscustomobject]@{ Concurrency = 1; MaxConcurrency = 1; ThrottledWaves = 0; Requests = 0; Cap = 0; PerAnswer = 0L; Slept = 0.0 }
    $attempts = @{}
    $pending = New-Object System.Collections.Generic.List[int]
    for ($i = 0; $i -lt $qs.Count; $i++) { $pending.Add($i) }
    $failed = New-Object System.Collections.Generic.List[object]
    $held = @{}            # index -> rows: answered, waiting for an earlier query
    $skip = @{}            # index -> $true: failed, or cut and read again in parts
    $next = 0              # the next index to hand on
    while ($pending.Count -gt 0) {
        $width = [Math]::Max(1, [Math]::Min([int]$st.Concurrency, $pending.Count))
        $wave = $pending.GetRange(0, $width).ToArray(); $pending.RemoveRange(0, $width)
        if ($width -gt [int]$st.MaxConcurrency) { $st.MaxConcurrency = $width }
        $m0 = [System.GC]::GetTotalMemory($false)
        # the seam hands its outcomes back as ONE array (`, @(...)`): taken as it is -- @(& ...) would make it ONE item, the array
        $outs = & $SendMany @($wave | ForEach-Object { $qs[$_] }); $outs = @($outs)
        $m1 = [System.GC]::GetTotalMemory($false)
        $st.Requests = [int]$st.Requests + $wave.Count
        $throttled = $false; $wait = 0; $backoff = 0
        $retry = New-Object System.Collections.Generic.List[int]
        for ($w = 0; $w -lt $wave.Count; $w++) {
            $idx = $wave[$w]; $o = $null; if ($w -lt $outs.Count) { $o = $outs[$w] }
            if ($o -and [bool]$o.Ok -and @($o.Rows).Count -ge $CutRows) {
                $outs[$w] = $null; $cuts++
                if ($Split) { foreach ($sq in @(& $Split $idx)) { $qs.Add([string]$sq); $pending.Add($qs.Count - 1) }; $skip[$idx] = $true; continue }
                $failed.Add([pscustomobject]@{ Index = $idx; Error = ('the answer was cut at {0:N0} rows' -f $CutRows) }); $skip[$idx] = $true; continue
            }
            if ($o -and [bool]$o.Ok) { $held[$idx] = @($o.Rows); $outs[$w] = $null; continue }
            $status = if ($o) { [int]$o.Status } else { 0 }
            $isThrottle = $status -eq 429
            if ($isThrottle) { $throttled = $true; if ($o.RetryAfter -and [int]$o.RetryAfter -gt $wait) { $wait = [int]$o.RetryAfter } }
            if (-not ($isThrottle -and [int]$st.Concurrency -gt 1)) { $attempts[$idx] = 1 + [int]$attempts[$idx] }
            if ([int]$attempts[$idx] -ge $MaxAttempts) { $failed.Add([pscustomobject]@{ Index = $idx; Error = $(if ($o) { [string]$o.Error } else { 'no answer' }) }); $skip[$idx] = $true; continue }
            if (-not $isThrottle -and [int]$attempts[$idx] -gt 0) { $d = [int]($BackoffBaseSeconds * [Math]::Pow(3, [int]$attempts[$idx] - 1)); if ($d -gt $backoff) { $backoff = $d } }
            $retry.Add($idx)
        }
        $outs = $null
        # hand on, in query order, everything whose turn has come
        while ($next -lt $qs.Count) {
            if ($held.ContainsKey($next)) { [pscustomobject]@{ Kind = 'answer'; Index = $next; Rows = $held[$next] }; $held.Remove($next); $next++ }
            elseif ($skip.ContainsKey($next)) { $next++ }
            else { break }
        }
        # measure -> adapt: the memory one answer takes (the largest wave measured), the free memory now
        if ($wave.Count -gt 0 -and $m1 -gt $m0) { $per = [long](($m1 - $m0) / $wave.Count); if ($per -gt [long]$st.PerAnswer) { $st.PerAnswer = $per } }
        $fb = -1L; try { $fb = [long](& $FreeBytes) } catch { $fb = -1L }
        $st.Cap = Get-SIEgIdentityMemoryCap -FreeBytes $fb -PerAnswerBytes ([long]$st.PerAnswer)
        $null = Update-SIEgIdentityConcurrency -State $st -Throttled $throttled
        if ($retry.Count) {
            $pending.InsertRange(0, $retry)
            $d = [Math]::Max($backoff, $(if ($throttled) { [Math]::Max(1, $wait) } else { 0 }))
            if ($d -gt 0) { & $Sleep $d; $st.Slept = [double]$st.Slept + [double]$d }   # #1049 F0: the time waited
        }
    }
    [pscustomobject]@{ Kind = 'result'; Failed = $failed.ToArray(); Requests = [int]$st.Requests; MaxConcurrency = [int]$st.MaxConcurrency; ThrottledWaves = [int]$st.ThrottledWaves; Cuts = $cuts; SleptSeconds = [double]$st.Slept }
}

function Get-SIEgAdIdentity {
    <#
        PURE. Is an Exposure Graph identity node (with no Entra object id) an on-prem AD identity? Yes when it carries
        any of: a domain SID (S-1-5-21-...), an AD account name AND domain (rawData.accountName + accountDomain), AD
        critical groups (rawData.nestedCriticalAdGroups) or an admin count above 0 (rawData.adminCount). Operator
        2026-10-09: such nodes are kept as AD identity records; a node that is neither Entra nor AD is dropped.
    #>
    param([AllowNull()]$RawData, [AllowNull()][AllowEmptyString()][string]$Sid)
    $why = New-Object System.Collections.Generic.List[string]
    if ($Sid -and $Sid -match '^s-1-5-21-') { $why.Add('domain SID') }
    if ($null -ne $RawData) {
        $g = { param($n) $p = $RawData.PSObject.Properties[$n]; if ($p) { $p.Value } else { $null } }
        if ([string](& $g 'accountName') -and [string](& $g 'accountDomain')) { $why.Add('AD account name + domain') }
        $crit = @(& $g 'nestedCriticalAdGroups' | Where-Object { $_ })
        if ($crit.Count -gt 0) { $why.Add('AD critical groups') }
        $ac = 0; if ([int]::TryParse([string](& $g 'adminCount'), [ref]$ac) -and $ac -gt 0) { $why.Add('admin count') }
    }
    [pscustomobject]@{ IsAd = ($why.Count -gt 0); Why = $why.ToArray() }
}

function ConvertTo-SIEgResolvedIds {
    <#
        PURE. The ids of one Exposure Graph identity node as plain {type,id} objects -- what eg.locked.json reads first
        (node.SIEntityIds) for entra_object_id, ad_sid and ad_object_guid. EG's own EntityIds are an array of JSON
        STRINGS, the Entra id often as 'tenantid=..;objectid=..'; the mapping's select cannot read those. The Entra
        object id and the SID are the ones Get-SIExposureGraphIdentities resolved (EntityIds, then rawData).
    #>
    param([AllowNull()]$EntityIds, [AllowNull()][AllowEmptyString()][string]$AadObjectId, [AllowNull()][AllowEmptyString()][string]$Sid)
    $out = New-Object System.Collections.Generic.List[object]
    if ($AadObjectId) { $out.Add([pscustomobject]@{ type = 'AadObjectId'; id = $AadObjectId.ToLowerInvariant() }) }
    if ($Sid) { $out.Add([pscustomobject]@{ type = 'SecurityIdentifier'; id = $Sid.ToUpperInvariant() }) }
    foreach ($eid in @($EntityIds)) {
        if ($null -eq $eid) { continue }
        if ($eid -is [string]) { try { $eid = $eid | ConvertFrom-Json } catch { continue } }
        $t = [string]$eid.type; $i = [string]$eid.id
        if (-not $t -or -not $i) { continue }
        if ($t -in 'AadObjectId', 'SecurityIdentifier') { continue }     # the resolved ones above
        $out.Add([pscustomobject]@{ type = $t; id = $i })
    }
    $out.ToArray()
}

function Get-SIEgIdentityQueryText {
    <#
        PURE. The hunting queries of the Exposure Graph identity read, one place for all of them:
          -Kind count   the count probe ("| count"; with -Filter: "| summarize Count = countif(not(_siSkip)), NotFetched =
                        countif(_siSkip)" -- the nodes it will ask for, and the ones it leaves out)
          -Kind page    the nodes of one label (-Buckets 0) or of one hash bucket (-Buckets N -Bucket b)
        -Filter: the KQL steps that set _siSkip (Get-SIEgNeverSyncedSkipKql), '' = none -- then the text is exactly the one
        the read always sent. The count and every page use the SAME filter, so the buckets follow the smaller count.
    #>
    param([Parameter(Mandatory)][string]$Label, [Parameter(Mandatory)][ValidateSet('count', 'page')][string]$Kind,
          [AllowEmptyString()][string]$Filter = '', [int]$Buckets = 0, [int]$Bucket = 0)
    $proj = 'project NodeId, NodeLabel, NodeName, Categories, EntityIds, NodeProperties'
    $q = "ExposureGraphNodes | where NodeLabel == '$Label'"
    if ($Kind -eq 'count') {
        if (-not $Filter) { return "$q | count" }
        return ('{0} {1} | summarize Count = countif(not(_siSkip)), NotFetched = countif(_siSkip)' -f $q, $Filter)
    }
    if ($Buckets -gt 0) { $q = '{0} | extend _bucket = hash(NodeId, {1}) | where _bucket == {2}' -f $q, $Buckets, $Bucket }
    if ($Filter) { $q = '{0} {1} | where not(_siSkip)' -f $q, $Filter }
    '{0} | {1}' -f $q, $proj
}

function Get-SIExposureGraphIdentities {
    [CmdletBinding()]
    param()

    if ($script:_SICache.ContainsKey('EgIdentitiesMap')) {
        Write-SIInfo '[perms] EG identity nodes (cache hit)'
        return $script:_SICache['EgIdentitiesMap']
    }
    # #726: the index lives ON DISK (one entry each, type-faithful, only the keys in memory) -- every tenant, whatever its size;
    # $egMap[<key>] / ContainsKey / Count read as the hashtable did
    if (-not (Get-Command -Name New-SIDiskLookup -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'SI-DiskLookup.ps1')) }
    $egMap = New-SIDiskLookup -Name 'eg-identity'

    # file moved from identity-catalog/ to engine/shared/.
    # $PSScriptRoot now = v2.2/engine/asset-profiling/shared/; three parents -> v2.2/
    $siRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
    $hqPath  = Join-Path $siRoot 'engine\asset-profiling\shared\HuntingQuery.ps1'
    if (-not (Test-Path $hqPath)) {
        Write-Warning ('Get-SIExposureGraphIdentities: HuntingQuery.ps1 not found at {0} -- skipping' -f $hqPath)
        return $egMap
    }
    . $hqPath

    Write-SIInfo '[perms] fetching identity nodes from Exposure Graph (per-label, bucket if > threshold)...'

    # Two-pass per label:
    #   1. count probe -- cheap, tells us how many rows we'll need
    #   2. fetch -- single query when count <= threshold; hash-bucketed
    #      otherwise. Bucketing splits a huge result set across multiple
    #      runHuntingQuery calls so each response stays under the API
    #      payload cap (NodeProperties rawData can be multi-KB per row).
    # Default threshold 30000 -- the Defender Advanced Hunting UI's default
    # row cap. Customer-tunable via $global:SI_EgIdentityBucketThreshold.
    $bucketThreshold = if ($global:SI_EgIdentityBucketThreshold) { [int]$global:SI_EgIdentityBucketThreshold } else { 30000 }
    # PAGE BY PAGE (#702, customer B 2026-10-15): every answer is indexed AS IT ARRIVES and let go -- the raw rows (each with its whole
    # NodeProperties text) were all held until every label was read, and customer B's 26,748 users + 19,862 groups did not fit. The
    # rows held at once are one answer: at most SI_EgIdentityPageRows (5,000) per query, so a large label is read in more,
    # smaller hash buckets. Only the trimmed index entries stay.
    $pageRows = if ($global:SI_EgIdentityPageRows -and [int]$global:SI_EgIdentityPageRows -gt 0) { [int]$global:SI_EgIdentityPageRows } else { 5000 }
    $chunkRows = [Math]::Min($bucketThreshold, $pageRows)
    $labels = @('user','serviceprincipal','managedidentity','group')

    # v3 data model -- THE v2.2 RULE (operator 2026-10-09: "use the same ruleset"): an Exposure Graph identity node is
    # never an asset of its own; it only enriches the Entra object it maps to. So a node becomes a record ONLY when the
    # index below keeps it (an Entra object id was found), and the record carries that id (+ the SID) so correlation
    # links it to the Entra record. Captured in the loop below, AFTER the skip-no-aadOid check. (Was: every row a
    # record, before the filter -- customer H 96,551 records instead of ~51,400, and no Entra id on any of them.)
    $egCaptureRecords = [bool](Get-Command -Name Add-SIRecordPartFromSource -ErrorAction SilentlyContinue)
    if ($egCaptureRecords) { Set-SIRecordPull -Provider 'eg' -Complete $true }

    # #412 full asset metadata (identity profiler only): the kept nodes, whole. A no-op at the security level, and when
    # another engine reads the same map.
    $egCaptureFull = [bool]((Get-Command -Name Test-SIFullAssetPropertiesOn -ErrorAction SilentlyContinue) -and (Test-SIFullAssetPropertiesOn -Engine 'identity'))
    if ($egCaptureFull) { Set-SIFullSourcePull -SourceSystem 'exposure-graph' -Complete $true }

    # #475: the index keeps only the rawData fields the profile, the rules and the mapping read (SI-EgRawTrim.ps1) --
    # the whole rawData of every node ran customer H's identity job out of memory. Full asset metadata keeps it whole.
    # The trim file is loaded for EVERY run: the index below calls Select-SIEgRawFields for each node it keeps, also when
    # the rawData is kept whole. It was loaded only when the fields are trimmed, so an identity run with full asset
    # metadata stopped at the first node ("Select-SIEgRawFields is not recognized") and collected no identity at all.
    if (-not (Get-Command -Name Select-SIEgRawFields -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-EgRawTrim.ps1') }
    $egKeep = $null
    if (-not $egCaptureFull) {
        $egKeep = Get-SIEgIdentityKeepKeys -SIRoot $siRoot
        if ($null -ne $egKeep) { Write-SIInfo ('[perms] EG identity nodes: keeping {0} rawData field(s) the profile, rules and mapping read' -f $egKeep.Count) }
    }
    # #1056 A CUSTOMER'S CHOICE (SI-IdentityScopeChoice.ps1): three per-install switches (unset = the shipped default: the wider never-synced switch off, the others on) -- off, nothing below
    # changes. On, a never-synced non-privileged AD account (SI_Identity_SkipNeverSyncedAd: whatever its enabled state; while it
    # is off, SI_Identity_SkipNeverSyncedDisabledAd: only a disabled one) and a group Entra ID no longer has
    # (SI_Identity_SkipDeletedGroups) are not RECORDED (no asset); they are counted. The index is unchanged.
    if (-not (Get-Command -Name Get-SIIdentityScopeChoice -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-IdentityScopeChoice.ps1') }
    $scopeChoice = Get-SIIdentityScopeChoice
    $scopeOn = [bool]($scopeChoice.Any -and ($egCaptureRecords -or $egCaptureFull))
    # the ONE switch that decides the never-synced AD accounts ('' = none): the wider one while it is on
    $scopeNeverSynced = Get-SIIdentityNeverSyncedSetting -Choice $scopeChoice
    $scopeCounter = $null; $scopeCritical = $null; $scopeGroups = $null; $scopeGroupsUnknown = $false
    if ($scopeOn) {
        $scopeCounter = New-SIIdentityScopeCounter -Choice $scopeChoice
        if ($scopeNeverSynced) { $scopeCritical = Get-SIIdentityCriticalAdGroupNames -SIRoot $siRoot }
        if ($scopeChoice.SkipDeletedGroups) {
            $scEg = Read-SIEntraGroupIds
            if ($scEg.Ok) {
                $scopeGroups = $scEg.Ids
                Write-SIInfo ('[perms] Entra ID groups for SI_Identity_SkipDeletedGroups: {0:N0} active, {1:N0} in the deleted items' -f $scEg.Active, $scEg.Deleted)
            } else {
                # absence proves nothing: no group with an Entra id is recorded this run and the Exposure Graph pull is not
                # complete, so no group CI retires and none comes back on a read that failed
                $scopeGroupsUnknown = $true
                $scC = $scopeCounter['SI_Identity_SkipDeletedGroups']; if ($scC) { $scC.Applied = $false; $scC.Detail = [string]$scEg.Error }
                Write-Warning ('Entra ID groups could not be read completely ({0}) -- SI_Identity_SkipDeletedGroups decides nothing this run; groups keep their last state.' -f $scEg.Error)
                if ($egCaptureRecords) { Set-SIRecordPull -Provider 'eg' -Complete $false -ErrorText ('the Entra ID group list for SI_Identity_SkipDeletedGroups could not be read: ' + [string]$scEg.Error) }
            }
        }
    }
    # the never-synced switch in the query itself: the user nodes the decision below could only leave out are not fetched at
    # all, and not counted toward the buckets (Get-SIEgNeverSyncedSkipKql leans the safe way on every test, so nothing it
    # leaves out is a node the decision keeps; -AnyEnabledState for the wider switch). The decision still runs on every node
    # that is fetched.
    $userSkipKql = ''
    if ($scopeOn -and $scopeNeverSynced -eq 'SI_Identity_SkipNeverSyncedAd') { $userSkipKql = Get-SIEgNeverSyncedSkipKql -CriticalGroups $scopeCritical -AnyEnabledState }
    elseif ($scopeOn -and $scopeNeverSynced -eq 'SI_Identity_SkipNeverSyncedDisabledAd') { $userSkipKql = Get-SIEgNeverSyncedSkipKql -CriticalGroups $scopeCritical }
    # THE AD-ONLY USERS BY SID (owner 2026-12-07): SID -> NodeId of each kept user node with no Entra object id, so the
    # AD-only Defender for Identity logon read (Get-SIEntraContext.ps1, its own call) can carry their last AD logon to their
    # record. Built ONLY while SI_Identity_SkipNeverSyncedAd is off: on, nothing here is built and that read is not made.
    $global:SIEgAdOnlyUserBySid = $null
    if ($egCaptureRecords -and $scopeNeverSynced -ne 'SI_Identity_SkipNeverSyncedAd') { $global:SIEgAdOnlyUserBySid = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::OrdinalIgnoreCase) }
    $notFetchedTotal = 0L
    $skipNoProps = 0; $skipNoOid = 0; $kept = 0; $adKept = 0; $dropped = 0; $rowsTotal = 0; $sampleRowKeys = ''
    $peopleWhole = $true
    $perLabelTotal = @{}; $perLabelKept = @{}; $perLabelSkipNoOid = @{}; $perLabelAdKept = @{}
    $diagSamplesPerLabel = @{}   # per-label: capture first 1 raw EntityIds payload that fails to extract -- helps diagnose schema drift
    # one answer's rows -> the index (and the records); the caller lets the answer go right after
    $indexChunk = { param($chunk)
    foreach ($row in @($chunk)) {
        $rowsTotal++
        if (-not $sampleRowKeys -and $row) { $sampleRowKeys = (@($row.PSObject.Properties.Name) -join ',') }
        $nodeLabel = [string]$row.NodeLabel
        if (-not $perLabelTotal.ContainsKey($nodeLabel)) { $perLabelTotal[$nodeLabel] = 0; $perLabelKept[$nodeLabel] = 0; $perLabelSkipNoOid[$nodeLabel] = 0 }
        $perLabelTotal[$nodeLabel]++

        $entityIdsRaw = $row.EntityIds
        $entityIds = if ($entityIdsRaw -is [string]) { try { $entityIdsRaw | ConvertFrom-Json } catch { @() } } else { $entityIdsRaw }
        $nodeProps = if ($row.NodeProperties -is [string]) { try { $row.NodeProperties | ConvertFrom-Json } catch { $null } } else { $row.NodeProperties }
        if (-not $nodeProps) { $skipNoProps++; continue }
        # rawData may be nested under .rawData OR may BE the top-level NodeProperties blob (varies by EG version).
        $rawData = if ($nodeProps.PSObject.Properties['rawData'] -and $nodeProps.rawData) { $nodeProps.rawData } else { $nodeProps }

        # AadObjectId discovery -- iterate ALL EntityIds entries (groups have
        # SecurityIdentifier at [0] and AadObjectId at [1]), case-insensitive type
        # match. The id format is either a bare GUID or the legacy
        # 'tenantid=<guid>;objectid=<guid>' form -- the regex pulls any GUID
        # following 'objectid=' (length-agnostic). Fallback: any 36-char GUID
        # anywhere in the id string. rawData.<various oid keys> as last resort.
        $aadOid = $null
        $sid    = $null
        foreach ($eid in @($entityIds)) {
            # EG returns EntityIds as an array of JSON-encoded
            # STRINGS (not objects). ConvertFrom-Json on the outer array gives
            # an array of strings -- each entry still needs a second parse to
            # become an object with .type / .id properties. Without this
            # second-pass parse, $eid.type was always $null and EVERY service-
            # principal + many users got skip-no-aadOid'd silently.
            if ($eid -is [string]) {
                try { $eid = $eid | ConvertFrom-Json } catch { continue }
            }
            $etype = ([string]$eid.type).ToLowerInvariant()
            $raw   = [string]$eid.id
            if (-not $etype -or -not $raw) { continue }
            if ($etype -eq 'aadobjectid' -and -not $aadOid) {
                if ($raw -match 'objectid=([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') { $aadOid = $matches[1].ToLower() }
                elseif ($raw -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})')      { $aadOid = $matches[1].ToLower() }
            } elseif ($etype -eq 'securityidentifier' -and -not $sid) {
                $sid = $raw.ToLower()
            }
        }
        # rawData fallbacks -- different EG node types expose the AAD id under
        # different property names.
        if (-not $aadOid -and $rawData) {
            # added 'aadId' (used by EG group nodes per actual
            # rawData schema -- previously missing from the fallback list, so
            # groups whose only AAD identifier was rawData.aadId got skipped).
            foreach ($key in @('aadId','accountObjectId','objectId','aadObjectId','groupId','principalId','userId','id')) {
                if ($rawData.PSObject.Properties[$key] -and $rawData.$key) {
                    $cand = [string]$rawData.$key
                    if ($cand -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') { $aadOid = $matches[1].ToLower(); break }
                }
            }
        }
        # the SID may also sit only in rawData (an on-prem AD account EG learnt from Defender for Identity)
        if (-not $sid -and $rawData) {
            foreach ($key in @('adSid', 'accountSid', 'onPremSid', 'onPremisesSecurityIdentifier', 'securityIdentifier', 'sid')) {
                if ($rawData.PSObject.Properties[$key] -and $rawData.$key -and ([string]$rawData.$key) -match '^S-1-\d') { $sid = ([string]$rawData.$key).ToLower(); break }
            }
        }
        if (-not $aadOid) {
            $skipNoOid++; $perLabelSkipNoOid[$nodeLabel]++
            # operator 2026-10-09 ("that would make good sense to include"): a node with NO Entra id but an on-prem AD
            # identity is KEPT as an AD identity record (v2.2 lost these -- customer H: tier-0 Domain Admins accounts). It
            # is not put in the index (the index enriches Entra objects); correlation links it by SID to the Entra user
            # whose onPremisesSecurityIdentifier it is. Anything that is neither Entra nor AD is dropped.
            if ($egCaptureRecords -or $egCaptureFull) {
                $adId = Get-SIEgAdIdentity -RawData $rawData -Sid $sid
                if ($adId.IsAd) {
                    if ($scopeOn) {
                        # #1056: a never-synced, non-privileged AD account (the wider switch), or a disabled one (1C), gets no
                        # record (counted on the counter of the switch that decided)
                        $sd = Get-SIEgIdentityScopeDecision -NodeLabel $nodeLabel -AadObjectId '' -RawData $rawData -Choice $scopeChoice -CriticalGroups $scopeCritical -Sid $sid
                        $keptBy = ''; if ($nodeLabel -eq 'user' -and $scopeNeverSynced) { $keptBy = $scopeNeverSynced }
                        Add-SIIdentityScopeCount -Counter $scopeCounter -Decision $sd -KeptBy $keptBy
                        if (-not $sd.Keep) { continue }
                    }
                    $adKept++; if (-not $perLabelAdKept.ContainsKey($nodeLabel)) { $perLabelAdKept[$nodeLabel] = 0 }; $perLabelAdKept[$nodeLabel]++
                    $egNode = ConvertTo-SIFullExposureGraphNode -Row $row
                    if ($egCaptureFull) { Add-SIFullSourceObject -SourceSystem 'exposure-graph' -Object $egNode -AnchorColumn 'ExposureGraphNodeId' -AnchorValue ([string]$row.NodeId) }
                    if ($egCaptureRecords) {
                        $egNode | Add-Member -NotePropertyName 'SIEntityIds' -NotePropertyValue (ConvertTo-SIEgResolvedIds -EntityIds $entityIds -AadObjectId $null -Sid $sid) -Force
                        $egNode | Add-Member -NotePropertyName 'SIIdentitySource' -NotePropertyValue 'ad' -Force
                        Add-SIRecordPartFromSource -SourceSystem 'exposure-graph' -Object $egNode
                        if ($null -ne $global:SIEgAdOnlyUserBySid -and $nodeLabel -eq 'user' -and $sid -and $row.NodeId) { $global:SIEgAdOnlyUserBySid[[string]$sid] = [string]$row.NodeId }
                    }
                    continue
                }
            }
            $dropped++
            # Capture one diagnostic sample per label so the next run prints
            # the actual EntityIds + rawData key list -- no guessing about what
            # shape the API returned.
            if (-not $diagSamplesPerLabel.ContainsKey($nodeLabel)) {
                $entitySample = if ($entityIdsRaw -is [string]) { $entityIdsRaw } else { ($entityIdsRaw | ConvertTo-Json -Compress -Depth 5) }
                $rawKeys      = if ($rawData) { (@($rawData.PSObject.Properties.Name) -join ',') } else { '<no rawData>' }
                $diagSamplesPerLabel[$nodeLabel] = @{
                    EntitySample = if ($entitySample.Length -gt 200) { $entitySample.Substring(0,200) + '...' } else { $entitySample }
                    RawKeys      = if ($rawKeys.Length -gt 200) { $rawKeys.Substring(0,200) + '...' } else { $rawKeys }
                }
            }
            continue
        }

        $entry = [pscustomobject]@{
            NodeId     = [string]$row.NodeId
            NodeLabel  = $nodeLabel
            NodeName   = [string]$row.NodeName
            Categories = $row.Categories
            EntityIds  = $entityIds
            RawData    = (Select-SIEgRawFields -Raw $rawData -Keep $egKeep)
        }
        # Multi-key indexing: AAD object id (primary), SID (groups via on-prem SID),
        # NodeName lowercased (display-name lookup), NodeId (EG-native lookup).
        # #726: the entry is written once to the on-disk index and let go; every key points at it
        $entryAt = $egMap.Append((ConvertTo-SIDiskLookupText $entry))
        $entry = $null
        $egMap.SetKey($aadOid, $entryAt)
        if ($sid) { $egMap.SetKey($sid, $entryAt) }
        if ($row.NodeName) {
            $nameKey = ([string]$row.NodeName).ToLowerInvariant()
            $null = $egMap.TryAddKey($nameKey, $entryAt)
        }
        if ($row.NodeId) {
            $idKey = ([string]$row.NodeId).ToLowerInvariant()
            $null = $egMap.TryAddKey($idKey, $entryAt)
        }
        $kept++; $perLabelKept[$nodeLabel]++

        # #1056 2B: a group Entra ID no longer has (active or deleted) is not recorded -- it stays in the index above (it
        # enriches nothing that exists), and is counted
        $scopeKeep = $true
        if ($scopeOn -and $nodeLabel -eq 'group') {
            $sd = Get-SIEgIdentityScopeDecision -NodeLabel $nodeLabel -AadObjectId $aadOid -RawData $rawData -Choice $scopeChoice -EntraGroups $scopeGroups -GroupsUnknown:$scopeGroupsUnknown
            $keptBy = ''; if ($scopeChoice.SkipDeletedGroups) { $keptBy = 'SI_Identity_SkipDeletedGroups' }
            Add-SIIdentityScopeCount -Counter $scopeCounter -Decision $sd -KeptBy $keptBy
            $scopeKeep = [bool]$sd.Keep
        }
        # the v2.2 rule (above): only a kept node is a record, and it carries the Entra object id it was kept for
        if ($scopeKeep -and ($egCaptureRecords -or $egCaptureFull)) {
            $egNode = ConvertTo-SIFullExposureGraphNode -Row $row
            # full asset metadata keeps (a copy of) the source's node as it is -- its hook also captures the record part,
            # which the call below replaces with the one that carries the Entra object id
            if ($egCaptureFull) { Add-SIFullSourceObject -SourceSystem 'exposure-graph' -Object $egNode -AnchorColumn 'ExposureGraphNodeId' -AnchorValue ([string]$row.NodeId) }
            if ($egCaptureRecords) {
                # SIEntityIds: the ids THIS fetch resolved, as plain {type,id} objects (EG's own EntityIds are JSON strings,
                # often 'tenantid=..;objectid=..'); eg.locked.json reads it first for entra_object_id and ad_sid
                $egNode | Add-Member -NotePropertyName 'SIEntityIds' -NotePropertyValue (ConvertTo-SIEgResolvedIds -EntityIds $entityIds -AadObjectId $aadOid -Sid $sid) -Force
                $egNode | Add-Member -NotePropertyName 'SIIdentitySource' -NotePropertyValue 'entra' -Force
                Add-SIRecordPartFromSource -SourceSystem 'exposure-graph' -Object $egNode
            }
        }
    }
    }

    foreach ($label in $labels) {
        $rowCount = 0
        $labelFilter = ''; if ($label -eq 'user') { $labelFilter = $userSkipKql }
        $notFetched = 0L
        # The DefenderGraph route WARNS and returns @() on failure -- it does not throw -- so the old
        # catch that forced the bucketed path was unreachable: a failed probe read as count 0 and the
        # label was fetched in ONE query, however large (#125). Invoke-SIEgIdentityQuery retries and
        # reports the failure explicitly.
        $countQ = Get-SIEgIdentityQueryText -Label $label -Kind count -Filter $labelFilter
        $probe  = Invoke-SIEgIdentityQuery -Query $countQ
        if ($probe.Ok) {
            $countRes = @($probe.Rows)
            if ($countRes.Count -gt 0) {
                $first = $countRes[0]
                if ($first.PSObject.Properties['Count']) { $rowCount = [int]$first.Count }
                elseif ($first.PSObject.Properties['count_']) { $rowCount = [int]$first.count_ }
                if ($labelFilter -and $first.PSObject.Properties['NotFetched'] -and $null -ne $first.NotFetched) { $notFetched = [long]$first.NotFetched }
            }
        } else {
            Write-Warning ('  EG count probe failed for label={0} -- {1}; using the bucketed fetch (safe for any size)' -f $label, $probe.Error)
            $rowCount = $bucketThreshold + 1   # force bucketed path on probe failure (ceil(threshold / page) buckets)
            # without the count, the nodes the query would leave out cannot be counted: this label is read whole, as before
            # the filter existed, and the decision after the read leaves out (and counts) every one of them
            if ($labelFilter) {
                $labelFilter = ''
                Write-SIInfo ('     [{0,-18}] read without the in-query filter this run (the count could not be read); every node is decided after the read' -f $label)
            }
        }
        $notFetchedTotal += $notFetched
        $nfNote = ''
        if ($labelFilter) {
            if ($scopeNeverSynced -eq 'SI_Identity_SkipNeverSyncedAd') { $nfNote = ('  ({0:N0} not fetched: never synced to Entra ID and not privileged -- SI_Identity_SkipNeverSyncedAd is on)' -f $notFetched) }
            else { $nfNote = ('  ({0:N0} not fetched: never synced to Entra ID, disabled and not privileged -- SI_Identity_SkipNeverSyncedDisabledAd is on)' -f $notFetched) }
        }

        $fetched = 0
        $useBuckets = ($rowCount -gt $chunkRows)
        $bucketCount = [int][Math]::Ceiling($rowCount / [double]$chunkRows)
        if (-not $useBuckets) {
            # Single query
            $kql    = Get-SIEgIdentityQueryText -Label $label -Kind page -Filter $labelFilter
            $single = Invoke-SIEgIdentityQuery -Query $kql
            if ($single.Ok) {
                $chunk = @($single.Rows)
                . $indexChunk $chunk
                $fetched = $chunk.Count
                $chunk = $null; $single = $null
                Write-SIInfo (('     [{0,-18}] count={1,5}  fetched={2,5}  (single)' -f $label, $rowCount, $fetched) + $nfNote)
            } else {
                # A failed single fetch is retried SMALLER, not given up: the usual cause is a response
                # too large for the API, which is exactly what buckets fix.
                Write-Warning ('  EG fetch failed for label={0} -- {1}; retrying as a bucketed fetch' -f $label, $single.Error)
                $useBuckets = $true
                $bucketCount = [Math]::Max(4, [int][Math]::Ceiling($rowCount / [double]$chunkRows))
            }
        }
        if ($useBuckets) {
            # Bucketed: ceil(rowCount / page rows) buckets, hash-distributed -- each answer indexed and let go.
            if ($bucketCount -lt 2) { $bucketCount = 2 }
            $failedBuckets = 0
            # KQL hash(NodeId, N) returns a stable value in [0, N-1] (it does the modulo itself) -- partitions every node into
            # exactly one bucket so the N bucket queries union to the full set. (Was hash_djb2(...) % N, which is NOT a KQL
            # function -> "Unknown function: 'hash_djb2'" BadRequest on every bucket, 2026-06-18.)
            # #882 (C6): the buckets go out IN PARALLEL WAVES (Invoke-SIEgIdentityQueriesParallel: as many at once as Microsoft
            # takes and the free memory holds, measured); each answer is indexed here, in bucket order within its wave, and
            # let go. A bucket answered with Microsoft's maximum of rows was CUT (A3): it is read again as two buckets of the
            # doubled count (its nodes are in bucket b or b + N of 2N), until none is cut -- never a cut bucket read as whole.
            $egSpec = New-Object System.Collections.Generic.List[object]
            $egQuery = { param($n, $bk) Get-SIEgIdentityQueryText -Label $label -Kind page -Filter $labelFilter -Buckets $n -Bucket $bk }
            for ($b = 0; $b -lt $bucketCount; $b++) { $egSpec.Add(@($bucketCount, $b)) }
            $egRun = @{ Queries = @(foreach ($x in $egSpec) { & $egQuery $x[0] $x[1] })
                        Split = { param($i) $x = $egSpec[$i]; $n2 = 2 * [int]$x[0]; foreach ($nb in @([int]$x[1], ([int]$x[1] + [int]$x[0]))) { $egSpec.Add(@($n2, $nb)); & $egQuery $n2 $nb } } }
            if ($script:SIEgIdentitySendMany) { $egRun.SendMany = $script:SIEgIdentitySendMany }
            if ($script:SIEgIdentitySleep) { $egRun.Sleep = $script:SIEgIdentitySleep }
            if ($script:SIEgIdentityFreeBytes) { $egRun.FreeBytes = $script:SIEgIdentityFreeBytes }
            $egRes = $null
            Invoke-SIEgIdentityQueriesParallel @egRun | ForEach-Object {
                if ($_.Kind -eq 'answer') { $chunk = @($_.Rows); . $indexChunk $chunk; $fetched += $chunk.Count; $chunk = $null }
                else { $egRes = $_ }
            }
            foreach ($f in @($egRes.Failed)) {
                $failedBuckets++; if ($label -eq 'user') { $peopleWhole = $false }
                $fx = $egSpec[[int]$f.Index]
                Write-Warning ('  EG fetch failed for label={0} bucket={1}/{2} -- {3}' -f $label, $fx[1], $fx[0], $f.Error)
            }
            Write-SIInfo (('     [{0,-18}] count={1,5}  fetched={2,5}  ({3} buckets; {4} request(s), up to {5} at once, Microsoft asked to slow down {6} time(s){7})' -f $label, $rowCount, $fetched, $bucketCount, $egRes.Requests, $egRes.MaxConcurrency, $egRes.ThrottledWaves, ($(if ($egRes.Cuts) { ('; {0} cut bucket(s) read again in halves' -f $egRes.Cuts) } else { '' }) + $(if ($egRes -and $egRes.PSObject.Properties['SleptSeconds'] -and [double]$egRes.SleptSeconds -gt 0) { ('; {0} s waited before asking again' -f ([Math]::Round([double]$egRes.SleptSeconds, 1)).ToString('0.0', [Globalization.CultureInfo]::InvariantCulture)) } else { '' }))) + $nfNote)
            if ($failedBuckets -gt 0) {
                Write-Warning ('  EG identity nodes for label={0} are INCOMPLETE: {1} of {2} bucket(s) failed after retries. Identities in those buckets carry no EG enrichment this run (UNKNOWN, not absent).' -f $label, $failedBuckets, $bucketCount)
                # the pull was called whole before the read: a node that is not in this list is not known, never gone
                $egWhy = 'the Exposure Graph identity nodes ({0}): {1} of {2} part(s) could not be read ({3})' -f $label, $failedBuckets, $bucketCount, [string]@($egRes.Failed)[0].Error
                if ($egCaptureRecords) { Set-SIRecordPull -Provider 'eg' -Complete $false -ErrorText $egWhy }
                if ($egCaptureFull) { Set-SIFullSourcePull -SourceSystem 'exposure-graph' -Complete $false -ErrorText $egWhy }
            }
        }
    }

    # the nodes the query left out are the decision's left-out count too (the same count, now made before the read)
    if ($notFetchedTotal -gt 0 -and $null -ne $scopeCounter) {
        $nfC = $null; if ($scopeNeverSynced) { $nfC = $scopeCounter[$scopeNeverSynced] }
        if ($nfC) { $nfC.LeftOut = [long]$nfC.LeftOut + $notFetchedTotal; $nfC.NotFetched = [long]$notFetchedTotal }
    }
    # how many people the map gave: none where the last run had them is judged as for any source (Invoke-Discover.ps1). Not all read = said above
    if ($peopleWhole) { $global:SI_EgPeople = [long][int]$perLabelTotal['user'] + [long]$notFetchedTotal }
    if ($rowsTotal -eq 0 -and $notFetchedTotal -eq 0) {
        Write-Warning '  EG returned 0 identity nodes (license or permission issue?)'
        $script:_SICache['EgIdentitiesMap'] = $egMap
        return $egMap
    }

    Write-SIInfo ('[perms] EG identity nodes: {0} entries indexed (rows={1}, skip-no-props={2}, skip-no-aadOid={3})' -f $egMap.Count, $rowsTotal, $skipNoProps, $skipNoOid)
    Write-SIInfo ('[perms] EG identity nodes: {0} of {1} have an Entra object id (recorded, enriching their Entra object); {2} have no Entra id but an on-prem AD identity (recorded as AD identities, linked by SID); {3} are neither Entra nor AD and {4} have no properties -- those {5} are dropped (the v2.2 rule, extended for on-prem AD).' -f $kept, $rowsTotal, $adKept, $dropped, $skipNoProps, ($dropped + $skipNoProps))
    foreach ($k in ($perLabelTotal.Keys | Sort-Object)) {
        Write-SIInfo ('     [{0,-18}] total={1,5}  kept={2,5}  skip-no-aadOid={3}  (of those kept as AD identities={4})' -f $k, $perLabelTotal[$k], $perLabelKept[$k], $perLabelSkipNoOid[$k], [int]$perLabelAdKept[$k])
    }
    # #1056 the run report of the customer's choice: one line per switch, and one row per switch in sidata.CollectionLeftOut
    # (the Data health page; the asset-drop check adds them back before it judges the Exposure Graph feed)
    if ($scopeOn -and $null -ne $scopeCounter) {
        $scopeCounts = @($scopeCounter.Values)
        foreach ($sc in $scopeCounts) { Write-SIInfo ('[perms] ' + (Format-SIIdentityScopeLine -Count $sc)) }
        $script:_SICache['EgIdentityScopeCounts'] = $scopeCounts
        $null = Write-SIIdentityScopeCounts -Counts $scopeCounts
    }
    if ($global:SI_Verbose) {
        foreach ($k in ($diagSamplesPerLabel.Keys | Sort-Object)) {
            Write-SIInfo ('     [{0,-18}] sample EntityIds: {1}' -f $k, $diagSamplesPerLabel[$k].EntitySample)
            Write-SIInfo ('     [{0,-18}] sample rawData keys: {1}' -f $k, $diagSamplesPerLabel[$k].RawKeys)
        }
    }
    if ($egMap.Count -eq 0 -and ($skipNoProps + $skipNoOid) -gt 0) {
        Write-Warning ('  EG: parsed 0 of {0} nodes. Sample row keys: {1}' -f `
            $rowsTotal, $sampleRowKeys)
    }
    $script:_SICache['EgIdentitiesMap'] = $egMap
    return $egMap
}
