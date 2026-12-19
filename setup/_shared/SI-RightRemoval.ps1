#Requires -Version 5.1
<#
    A RIGHT OF THE LIST IS REMOVED ONLY WITH ITS UNUSED PROOF RECORDED (framework SEC-CHANGE-1 point 3; scope as agreed with the
    SI coordinator 2026-12-12).

    Before SecurityInsight takes a right away from one of ITS OWN identities, where that right is a row of the approved list
    setup\_shared\si-identity-rights.json (the list's own rows being retired), the row must carry its removal record:
        "removal": { "unusedProof": { "codeSearch": "<commit / date + what was searched, no use found>",
                                      "activity30d": "<the 30 days of sign-in / Graph activity read, from - to, by whom>" },
                     "flows": [ "<each customer flow that could use it, run again after the removal>" ] }
    With the record: the removal goes ahead and its line names the EXACT right, the identity, the proof and the flows.
    Without it: the right is KEPT -- one line in the run ("kept: ... no unused proof is recorded") -- and the live-rights read
    (setup\_shared\SI-LiveRights.ps1) reports it under "also holds" as "retired, kept: no unused proof recorded". Never silent.

    GATED (these remove a list right of SecurityInsight's own identity): setup\_shared\SI-DbInitJob.ps1
    Remove-SIDbInitRetiredGraphRoles (the updater's retired Graph permissions), container\updater\_shared\
    SI-UpdaterWebGraphRoles.ps1 (the web identity's Graph permissions that are rows of the list) and setup\_shared\
    SI-BuiltInAuth.ps1 Invoke-SIBuiltInAuthKeyRingMove (the web identity's Key Vault key rights).
    NEVER GATED (decided 2026-12-12): removing the Invardia Support app's standing access (SUPPORT-SQL-JIT-1,
    Remove-SISupportStandingAccess, Grant-SISupportAccess); removing a right held OUTSIDE the list (a foreign or excess right:
    the web app's old Key Vault Secrets Officer, a tenant-wide Mail.Send, a Graph permission of the web identity the list does not
    name, an installer's own temporary vault role, an app-registration owner that is not the updater); the identity move's
    clean-up of OLD identities (SI-IdentityMove proves them unused by its own checklist); a setup script undoing its own change
    in the same run; the engine's resource-group "Container Apps Jobs Contributor" once the same right reads back on every
    engine-own job (setup\_shared\SI-EngineJobGrants.ps1 Invoke-SIEngineJobRgRightRemove, framework RIGHTS-1 7b: a narrowing of
    the row engine.azure.ContainerAppsJobsContributor, not its removal). tests\pester\SIv3-RightRemoval.Tests.ps1 holds the list of removal sites and fails on a new one.

    PURE apart from Read-SIRightsList (one file read, cached). PS 5.1 + pwsh 7, no module.
#>

$script:SIRightRemovalList = $null

function Get-SIRightsListFileName {
    <# The approved list's file name, beside this file -- named through the one seam for Pro parts (engine\_shared\
       SI-ProParts.ps1, key 'rights.list'; framework PUB-6 v2 point 3). The list ships in the Pro package only: a Community copy
       reads none (every list right is then kept, said). '' when the seam is not there (the list is then not there either). #>
    if (-not (Get-Command -Name Get-SIProPartLeaf -ErrorAction SilentlyContinue)) {
        $seam = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'engine', '_shared', 'SI-ProParts.ps1')
        if (-not (Test-Path -LiteralPath $seam)) { return '' }
        . $seam
    }
    Get-SIProPartLeaf -Name 'rights.list'
}

function Read-SIRightsList {
    <# The approved list (parsed, cached per path), or $null when it is not there or does not parse. Never throws. #>
    param([string]$Path = '')
    # (test seam: $global:SIRightsListPathOverride names another list for the whole run -- tests set it and take it away again)
    if (-not $Path -and "$($global:SIRightsListPathOverride)".Trim()) { $Path = "$($global:SIRightsListPathOverride)".Trim() }
    if (-not $Path) { $Path = [IO.Path]::Combine($PSScriptRoot, (Get-SIRightsListFileName)) }
    # cached per path and file time (a changed or removed file is read again)
    $stamp = 0
    try { if ([IO.File]::Exists($Path)) { $stamp = [IO.File]::GetLastWriteTimeUtc($Path).Ticks } } catch { $stamp = 0 }
    if ($script:SIRightRemovalList -and $script:SIRightRemovalList.Path -eq $Path -and $script:SIRightRemovalList.Stamp -eq $stamp) { return $script:SIRightRemovalList.List }
    $l = $null
    try { if ($stamp) { $l = [IO.File]::ReadAllText($Path) | ConvertFrom-Json -ErrorAction Stop } } catch { $l = $null }
    $script:SIRightRemovalList = @{ Path = $Path; Stamp = $stamp; List = $l }
    $l
}

function Test-SIRightRemovalProof {
    <# PURE. Whether a row carries a complete removal record: removal.unusedProof.codeSearch and .activity30d, and at least one
       flow in removal.flows. #>
    param($Row)
    if ($null -eq $Row -or -not $Row.PSObject.Properties['removal'] -or -not $Row.removal) { return $false }
    $r = $Row.removal
    $up = if ($r.PSObject.Properties['unusedProof']) { $r.unusedProof } else { $null }
    if (-not $up) { return $false }
    $cs = if ($up.PSObject.Properties['codeSearch']) { "$($up.codeSearch)".Trim() } else { '' }
    $ac = if ($up.PSObject.Properties['activity30d']) { "$($up.activity30d)".Trim() } else { '' }
    $fl = if ($r.PSObject.Properties['flows']) { @($r.flows | Where-Object { "$_".Trim() }) } else { @() }
    [bool]($cs -and $ac -and $fl.Count)
}

function Find-SIRightsListRow {
    <# PURE. The row of -Role's identity (its rights or retired list -- a refused right is never held, so removing one is not a
       removal of a list right) whose value is -Value (and, for an application permission, whose resource is -Resource). $null
       when the list names no such right for the role. #>
    param($List, [Parameter(Mandatory)][string]$Role, [Parameter(Mandatory)][string]$Value, [string]$Resource = '')
    if (-not $List) { return $null }
    $id = @($List.identities | Where-Object { $_ -and "$($_.role)" -eq $Role }) | Select-Object -First 1
    if (-not $id) { return $null }
    foreach ($r in @($id.rights) + @($(if ($id.PSObject.Properties['retired']) { $id.retired }))) {
        if (-not $r -or "$($r.value)".Trim() -ne $Value.Trim()) { continue }
        if ($Resource) {
            $res = if ($r.PSObject.Properties['resource'] -and "$($r.resource)") { "$($r.resource)" } else { '' }
            if ($res -and $res -ine $Resource) { continue }
        }
        return $r
    }
    $null
}

function Get-SIRightRemovalDecision {
    <#
        PURE. Whether SecurityInsight may remove -Value (an Azure role name or an application permission of -Resource) from the
        identity of -Role (-Identity: its name, for the line). Returns @{ Allowed; InList; RowId; Line }:
          not a row of the list       Allowed, InList $false, Line '' (not gated: a right outside the list)
          a row with its record       Allowed, Line = the removal record (exact right, identity, proof, flows)
          a row without it            NOT allowed, Line = "kept: ..."
          the list could not be read  NOT allowed (nothing is known about the right), Line = "kept: ..."
    #>
    param($List, [Parameter(Mandatory)][string]$Role, [Parameter(Mandatory)][string]$Value, [string]$Resource = '', [string]$Identity = '')
    $who = if ($Identity) { $Identity } else { 'id-si-' + $Role }
    $what = if ($Resource) { '{0} ({1})' -f $Value, $Resource } else { $Value }
    if (-not $List) {
        return [pscustomobject]@{ Allowed = $false; InList = $true; RowId = ''; Line = ('kept: {0} still holds {1} -- the approved rights list could not be read, so no unused proof can be checked; it is not removed (framework SEC-CHANGE-1)' -f $who, $what) }
    }
    $row = Find-SIRightsListRow -List $List -Role $Role -Value $Value -Resource $Resource
    if (-not $row) { return [pscustomobject]@{ Allowed = $true; InList = $false; RowId = ''; Line = '' } }
    $rid = "$($row.id)"
    if (-not (Test-SIRightRemovalProof -Row $row)) {
        return [pscustomobject]@{ Allowed = $false; InList = $true; RowId = $rid
            Line = ('kept: {0} still holds {1} (list row {2}) -- no unused proof is recorded (code search + 30 days of sign-in activity), so it is not removed; it is reported as also holds (framework SEC-CHANGE-1)' -f $who, $what, $rid) }
    }
    $up = $row.removal.unusedProof
    [pscustomobject]@{ Allowed = $true; InList = $true; RowId = $rid
        Line = ('removing {1} from {0} (list row {2}) -- unused proof: code search {3}; 30 days of activity {4}; flows to run after: {5}' -f $who, $what, $rid, "$($up.codeSearch)".Trim(), "$($up.activity30d)".Trim(), (@($row.removal.flows | Where-Object { "$_".Trim() }) -join '; ')) }
}

function Get-SIRightRemovalSafeDecision {
    <# The decision a removal site asks for (-List: the list it was given; '__shipped__' = the shipped list). When this file's
       functions are not loaded where the site runs, the answer is "kept" -- a removal never goes ahead unchecked. Never throws. #>
    param($List = '__shipped__', [Parameter(Mandatory)][string]$Role, [Parameter(Mandatory)][string]$Value, [string]$Resource = '', [string]$Identity = '')
    try {
        if ($List -is [string] -and $List -eq '__shipped__') { $List = Read-SIRightsList }
        Get-SIRightRemovalDecision -List $List -Role $Role -Value $Value -Resource $Resource -Identity $Identity
    } catch {
        [pscustomobject]@{ Allowed = $false; InList = $true; RowId = ''; Line = ('kept: {0} still holds {1} -- whether it may be removed could not be checked ({2}); it is not removed (framework SEC-CHANGE-1)' -f $(if ($Identity) { $Identity } else { 'id-si-' + $Role }), $Value, $_.Exception.Message) }
    }
}
