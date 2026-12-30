#Requires -Version 5.1
<#
    SECURITYINSIGHT TAKES NO RIGHT AWAY FROM ITS OWN IDENTITIES (the owner, 2026-12-27: "stop removing permissions ... better
    give enough permissions across all and make sure that all fleet have automatic the needed permissions").

    An update or a setup run READS what its own identities hold and SAYS it; a right that is no longer needed is one information
    line ("kept: ...", Get-SIRightKeptLine) and stays. This replaces the earlier rule (removed once an unused proof was recorded).
    Still allowed, because it is not a right of SecurityInsight's own identities, or the run gave it itself:
      * the Invardia Support app's access, taken off when support ends or on the customer's wish (SUPPORT-SQL-JIT-1,
        Remove-SISupportStandingAccess, Grant-SISupportAccess -Remove, the support group's standing, the query set-up);
      * the clean-up of OLD identities after an identity move (SI-IdentityMove proves them unused by its own checklist);
      * a temporary right a setup run gave itself, and a setup script undoing its own change in the same run.
    tests\pester\SIv3-RightRemoval.Tests.ps1 holds the list of removal sites and fails on a new one.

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

function Get-SIRightKeptLine {
    <# The one line for a right an own identity holds and no longer needs: 'kept: <who> still holds <right> (list row <id>) -- ...'.
       -List: '__shipped__' = the shipped list; the row id is left out when the list does not name the right or cannot be read.
       Never throws. #>
    param($List = '__shipped__', [Parameter(Mandatory)][string]$Role, [Parameter(Mandatory)][string]$Value, [string]$Resource = '', [string]$Identity = '')
    $who = if ($Identity) { $Identity } else { 'id-si-' + $Role }
    $what = if ($Resource) { '{0} ({1})' -f $Value, $Resource } else { $Value }
    $rid = ''
    try {
        if ($List -is [string] -and $List -eq '__shipped__') { $List = Read-SIRightsList }
        $row = Find-SIRightsListRow -List $List -Role $Role -Value $Value -Resource $Resource
        if ($row) { $rid = "$($row.id)" }
    } catch { $rid = '' }
    'kept: {0} still holds {1}{2} -- it is not needed any more and it stays: SecurityInsight takes no right away' -f $who, $what, $(if ($rid) { " (list row $rid)" } else { '' })
}

