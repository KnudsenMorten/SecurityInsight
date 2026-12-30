#Requires -Version 5.1
<#
    THE WEB IDENTITY'S MICROSOFT GRAPH PERMISSIONS ARE READ (framework PEOPLE-SEARCH-1 point 1 + SECURE-WEB-1 point 4). Until
    3.1.82 setup could grant the web app's identity (id-si-web) Graph User.ReadBasic.All, GroupMember.Read.All and
    Application.Read.All for its own directory lookup (Access:GraphLookup); no setup and no update grants it one since. On every
    update the updater reads the web identity's application permissions (GET /servicePrincipals/{web}/appRoleAssignments --
    Application.Read.All, a right the updater holds) and says in one line what it still holds on Microsoft Graph.
    NOTHING is removed: no right and no setting (the owner, 2026-12-27: no right is taken away; the web app keeps its lookup as
    a fallback where it is on, pro-management Auth/Directory.cs ScopedFirstDirectory). Never throws; never fails the update.
    Also here: the web app's own sign-in client id, recorded for the engine's scoped read (Save-SIUpdaterWebSignInClientId).
    Seam: -Graph { param([string]$Method, [string]$Uri, $Body) } -> the parsed answer (throws on an HTTP error).
    Tests: tests\pester\SIv3-WebGraphRoles.Tests.ps1.
#>

$script:SIUpdaterWebGraph = @{ GraphAppId = '00000003-0000-0000-c000-000000000000' }

function Get-SIUpdaterWebGraphProp {
    <# PURE. A property of an object or dictionary; $null when absent. #>
    param([AllowNull()]$Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] }; return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    $null
}

function Get-SIUpdaterWebGraphAssignments {
    <# The web identity's app-role assignments ON Microsoft Graph (every page): @{ Id; AppRoleId; Role }. Throws when they
       cannot be read. -GraphSp: Graph's service principal (id, appRoles). #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)]$GraphSp)
    $spId = [string](Get-SIUpdaterWebGraphProp $GraphSp 'id')
    $names = @{}
    foreach ($r in @(Get-SIUpdaterWebGraphProp $GraphSp 'appRoles')) { $k = ([string](Get-SIUpdaterWebGraphProp $r 'id')).ToLowerInvariant(); if ($k) { $names[$k] = [string](Get-SIUpdaterWebGraphProp $r 'value') } }
    $out = [System.Collections.Generic.List[object]]::new()
    $next = 'https://graph.microsoft.com/beta/servicePrincipals/{0}/appRoleAssignments?$top=999' -f $PrincipalId
    while ($next) {
        $page = & $Graph 'GET' $next $null
        foreach ($a in @(Get-SIUpdaterWebGraphProp $page 'value')) {
            if (([string](Get-SIUpdaterWebGraphProp $a 'resourceId')).ToLowerInvariant() -ne $spId.ToLowerInvariant()) { continue }
            $rid = ([string](Get-SIUpdaterWebGraphProp $a 'appRoleId')).ToLowerInvariant()
            $role = if ($names.ContainsKey($rid)) { $names[$rid] } else { $rid }
            $out.Add([pscustomobject]@{ Id = [string](Get-SIUpdaterWebGraphProp $a 'id'); AppRoleId = $rid; Role = $role })
        }
        $next = [string](Get-SIUpdaterWebGraphProp $page '@odata.nextLink')
    }
    $out.ToArray()   # enumerated (PS-LIST-1): callers wrap the call in @( )
}

function Read-SIUpdaterWebGraphRoles {
    <# READS ONLY. What the web identity (-PrincipalId, its service principal's object id) holds on Microsoft Graph. Returns
       @{ Ok; State (clean | held | not-checked); Held (names); Lines }. Never throws; a read that fails is "not checked". #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$PrincipalId, [string]$IdentityName = 'id-si-web')
    $out = { param($st, $held, $line) [pscustomobject]@{ Ok = ($st -ne 'not-checked'); State = $st; Held = @($held); Lines = @($line) } }
    if ($PrincipalId -notmatch '^[0-9a-fA-F-]{36}$') { return (& $out 'not-checked' @() ('the web identity {0}: its Microsoft Graph permissions were NOT CHECKED (its service principal is not known) -- the next update tries again' -f $IdentityName)) }
    try {
        $gsp = @(Get-SIUpdaterWebGraphProp (& $Graph 'GET' ("https://graph.microsoft.com/beta/servicePrincipals?`$filter=appId eq '{0}'&`$select=id,appRoles" -f $script:SIUpdaterWebGraph.GraphAppId) $null) 'value' | Where-Object { $_ })[0]
        if (-not $gsp) { throw 'Microsoft Graph''s service principal was not found' }
        $held = @(Get-SIUpdaterWebGraphAssignments -Graph $Graph -PrincipalId $PrincipalId -GraphSp $gsp | ForEach-Object { [string]$_.Role } | Sort-Object -Unique)
    } catch { return (& $out 'not-checked' @() ('the web identity {0}: its Microsoft Graph permissions were NOT CHECKED ({1}) -- the next update tries again' -f $IdentityName, (([string]$_.Exception.Message) -replace '\s+', ' '))) }
    if (-not $held.Count) { return (& $out 'clean' @() ('the web identity {0} holds no Microsoft Graph permission' -f $IdentityName)) }
    & $out 'held' $held ('the web identity {0} still holds the Microsoft Graph permission(s) {1} -- kept: SecurityInsight takes no right away' -f $IdentityName, ($held -join ', '))
}

function Get-SIUpdaterWebSignInClientId {
    <# PURE. The web app's OWN sign-in client id: its container's AzureAd__ClientId (a GUID, lower case), '' when not set. #>
    param($App)
    $v = ''
    foreach ($c in @(Get-SIUpdaterWebGraphProp (Get-SIUpdaterWebGraphProp (Get-SIUpdaterWebGraphProp $App 'properties') 'template') 'containers')) {
        foreach ($e in @(Get-SIUpdaterWebGraphProp $c 'env')) { if ([string](Get-SIUpdaterWebGraphProp $e 'name') -eq 'AzureAd__ClientId') { $v = [string](Get-SIUpdaterWebGraphProp $e 'value') } }
    }
    $g = [guid]::Empty
    if ([guid]::TryParse("$v".Trim(), [ref]$g)) { return $g.ToString('D') }
    ''
}

function Test-SIUpdaterWebGraphLookupOn {
    <# PURE. The web app still has its own Graph lookup on (its container's Access__GraphLookup = true). #>
    param($App)
    foreach ($c in @(Get-SIUpdaterWebGraphProp (Get-SIUpdaterWebGraphProp (Get-SIUpdaterWebGraphProp $App 'properties') 'template') 'containers')) {
        foreach ($e in @(Get-SIUpdaterWebGraphProp $c 'env')) { if ([string](Get-SIUpdaterWebGraphProp $e 'name') -eq 'Access__GraphLookup' -and "$(Get-SIUpdaterWebGraphProp $e 'value')".Trim() -match '^(?i)(true|1)$') { return $true } }
    }
    $false
}

function Save-SIUpdaterWebSignInClientId {
    <#
        PEOPLE-SEARCH-1 2(a), review B3 (3.1.82): the web app's OWN sign-in client id, read from its config (-Arm GET of the web
        app: its container's AzureAd__ClientId), handed to -Save (cfg.InstallState 'WebSignInClientId') -- the ONE sign-in
        application the engine's scoped read accepts (engine\asset-profiling\shared\SI-DirectoryScoped.ps1); a row the web app
        wrote for any other id is never read. Returns @{ State (saved | not-set | failed); ClientId; Line }. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$WebAppId, [Parameter(Mandatory)][scriptblock]$Save, $App,
          # the heartbeat's scoped-read field names installs whose web app still has its Graph lookup (the fallback, until 3.1.83):
          # -SaveLookup { param('on' | 'off') } records it (cfg.InstallState 'WebGraphLookup')
          [scriptblock]$SaveLookup)
    try {
        if (-not $App) { $App = & $Arm 'GET' ('{0}?api-version=2025-07-01' -f $WebAppId.TrimEnd('/')) $null }
        if ($SaveLookup -and $App) { try { $null = & $SaveLookup $(if (Test-SIUpdaterWebGraphLookupOn -App $App) { 'on' } else { 'off' }) } catch { } }
        $c = Get-SIUpdaterWebSignInClientId -App $App
        if (-not $c) { return [pscustomobject]@{ State = 'not-set'; ClientId = ''; Line = 'the web app''s sign-in client id: not found in its settings -- SecurityInsight''s engine does not read a sign-in application until it is' } }
        $ok = & $Save $c
        if ($ok -eq $false) { return [pscustomobject]@{ State = 'failed'; ClientId = $c; Line = 'the web app''s sign-in client id could not be recorded for the engine -- the next update tries again' } }
        [pscustomobject]@{ State = 'saved'; ClientId = $c; Line = '' }
    } catch { [pscustomobject]@{ State = 'failed'; ClientId = ''; Line = ('the web app''s sign-in client id could not be read ({0}) -- the next update tries again' -f ($_.Exception.Message -replace '\s+', ' ')) } }
}
function Invoke-SIUpdaterWebGraphRolesStep {
    <# The updater's step (after the web app's own steps): finds the web identity on the web app (-Arm GET, the same rule as the
       built-in sign-in), then Read-SIUpdaterWebGraphRoles; its line to the log. Never throws; never fails the update. Returns
       the read's result, or $null. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$WebAppId, [scriptblock]$Log)
    if (-not $Log) { $Log = { param($m) if (Get-Command -Name Write-UpdLog -ErrorAction SilentlyContinue) { Write-UpdLog $m } else { Write-Host $m } } }
    try {
        $app = & $Arm 'GET' ('{0}?api-version=2025-07-01' -f $WebAppId.TrimEnd('/')) $null
        if (-not $app) { & $Log 'the web identity''s Microsoft Graph permissions: not checked (the web app was not found)'; return $null }
        $id = if (Get-Command -Name Get-SIBuiltInAuthWebIdentity -ErrorAction SilentlyContinue) { Get-SIBuiltInAuthWebIdentity -App $app } else { $null }
        if (-not $id) { & $Log 'the web identity''s Microsoft Graph permissions: not checked (the web app''s identity could not be told)'; return $null }
        $r = Read-SIUpdaterWebGraphRoles -Graph $Graph -PrincipalId ([string]$id.PrincipalId) -IdentityName ([string]$id.Name)
        foreach ($l in @($r.Lines)) { if ("$l".Trim()) { & $Log "$l" } }
        $r
    } catch { try { & $Log ('WARNING: the web identity''s Microsoft Graph permissions could not be checked ({0}) -- the update goes on' -f $_.Exception.Message) } catch { }; $null }
}
