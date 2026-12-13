#Requires -Version 5.1
<#
    THE WEB IDENTITY'S MICROSOFT GRAPH PERMISSIONS ARE TAKEN OFF -- FROM 3.1.83 (framework PEOPLE-SEARCH-1 point 1 + SECURE-WEB-1
    point 4; owner + Invardia 2026-12-04/05, expand-then-contract). Until 3.1.82 setup could grant the web app's identity (id-si-web)
    Graph User.ReadBasic.All, GroupMember.Read.All and Application.Read.All for its own directory lookup (Access:GraphLookup);
    3.1.82 grants none and keeps that lookup only as a fallback where it is on. When the removal runs (3.1.83), on every update
    the updater:
      1. READS the web identity's application permissions (GET /servicePrincipals/{web}/appRoleAssignments -- Application.Read.All,
         a right the updater holds) and keeps those on Microsoft Graph -- EVERY Graph role is one too many for the web identity;
      2. tries to DELETE each one from the resource side (DELETE /servicePrincipals/{graph}/appRoleAssignedTo/{id} -- PIM's
         pattern) and READS BACK;
      3. what it may not delete (the updater holds no AppRoleAssignment.ReadWrite.All -- SECURE-WEB-1 point 4: an updater never
         gets role-assignment write) is a Support-app step that NAMES each role and the install plainly -- Invardia's removal
         list; every update reads it again until it is gone.
    Nothing else is ever removed: only Graph app roles, only on the web identity. Never throws; never fails the update.
    EXPAND-THEN-CONTRACT (Invardia 2026-12-05): this removal is BUILT and does NOT run in 3.1.82 -- the web app keeps its Graph
    lookup as a fallback where it is on today (pro-management Auth/Directory.cs ScopedFirstDirectory) until the heartbeat's
    scoped-read field shows complete reads fleet-wide; 3.1.83 turns it on (Get-SIUpdaterWebGraphRemovalDue).
    A web identity that a JOB also uses (a shared identity) is a FINDING, never stripped: its Graph roles may be the job's.
    Seam: -Graph { param([string]$Method, [string]$Uri, $Body) } -> the parsed answer (throws on an HTTP error).
    Tests: tests\pester\SIv3-WebGraphRoles.Tests.ps1. PIM: engine\_shared\PIM-WebIdentityTrim.ps1 (removes when its token
    may, reports otherwise). EPS: reports only.
#>

$script:SIUpdaterWebGraph = @{ GraphAppId = '00000003-0000-0000-c000-000000000000'; ReadBackTries = 4 }

# framework SEC-CHANGE-1 point 3: the removal check (setup\_shared\SI-RightRemoval.ps1) -- the image carries it under /si, a
# checkout three folders up; not found = every list permission is kept (said per permission), never removed unchecked
if (-not (Get-Command -Name Get-SIRightRemovalSafeDecision -ErrorAction SilentlyContinue)) {
    foreach ($siRrPath in @([IO.Path]::Combine($PSScriptRoot, '..', '..', '..', 'setup', '_shared', 'SI-RightRemoval.ps1'), '/si/setup/_shared/SI-RightRemoval.ps1')) {
        if (Test-Path -LiteralPath $siRrPath) { . $siRrPath; break }
    }
}

function Get-SIUpdaterWebGraphRemovalDue {
    <# PURE. Whether the web identity's Graph roles and the Access__GraphLookup setting are taken off on this release:
       NOT in 3.1.82 (expand-then-contract, Invardia 2026-12-05) -- 3.1.83 decides it from the heartbeat's scoped-read field. #>
    $false
}

function Find-SIUpdaterWebIdentitySharing {
    <# The install's OTHER container apps and its jobs (the updater's own job among them) that ALSO use the web identity --
       by its user-assigned resource id (-ResourceId) OR its principal (-PrincipalId) -- read from the web app's resource group
       (-Arm GET .../providers/Microsoft.App/containerApps and .../jobs, every page). PIM's form (PIM-WebIdentityTrim.ps1
       Resolve-PimWebTrimIdentity): -UpdaterJob names the updater's own job, whose identities are the updater's own
       principals -- the web identity being one of them is a finding too. Returns @{ Read; Users (names); Updater (bool) }:
       Read $false = a list could not be read (then nothing is stripped either). #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$WebAppId, [Parameter(Mandatory)][string]$ResourceId,
          [string]$PrincipalId = '', [string]$UpdaterJob = 'caj-si-updater',
          # the updater's OWN principal (its object id, PIM's -UpdaterObjectId): the web identity being it is a finding
          [string]$UpdaterObjectId = '')
    $rg = ($WebAppId -split '/providers/', 2)[0].TrimEnd('/')
    $webName = ($WebAppId.TrimEnd('/') -split '/')[-1]
    $pid0 = "$PrincipalId".Trim().ToLowerInvariant()
    $users = [System.Collections.Generic.List[string]]::new(); $updater = $false
    if ($pid0 -and "$UpdaterObjectId".Trim() -and "$UpdaterObjectId".Trim().ToLowerInvariant() -eq $pid0) { $users.Add('the updater (its own principal)'); $updater = $true }
    try {
        foreach ($kind in 'containerApps', 'jobs') {
            $next = '{0}/providers/Microsoft.App/{1}?api-version=2025-07-01' -f $rg, $kind
            while ($next) {
                $page = & $Arm 'GET' $next $null
                # the scoped review: a page that did not come (404 / nothing) is NOT a read -- nothing is stripped
                $hasValue = if ($page -is [System.Collections.IDictionary]) { $page.Contains('value') } elseif ($null -ne $page) { [bool]$page.PSObject.Properties['value'] } else { $false }
                if (-not $hasValue) { throw ('the {0} list of the resource group did not come' -f $kind) }
                foreach ($r in @(Get-SIUpdaterWebGraphProp $page 'value')) {
                    if ($null -eq $r) { continue }
                    $name = [string](Get-SIUpdaterWebGraphProp $r 'name')
                    if ($kind -eq 'containerApps' -and $name -ieq $webName) { continue }
                    $idn = Get-SIUpdaterWebGraphProp $r 'identity'
                    $ua = Get-SIUpdaterWebGraphProp $idn 'userAssignedIdentities'
                    $keys = if ($null -eq $ua) { @() } elseif ($ua -is [System.Collections.IDictionary]) { @($ua.Keys) } else { @($ua.PSObject.Properties | ForEach-Object { $_.Name }) }
                    $pids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                    foreach ($k in $keys) { $v = if ($ua -is [System.Collections.IDictionary]) { $ua[$k] } else { $ua.$k }; $p = [string](Get-SIUpdaterWebGraphProp $v 'principalId'); if ($p) { $null = $pids.Add($p) } }
                    $sys = [string](Get-SIUpdaterWebGraphProp $idn 'principalId'); if ($sys) { $null = $pids.Add($sys) }
                    $hit = @($keys | Where-Object { [string]$_ -ieq $ResourceId }).Count -or ($pid0 -and $pids.Contains($pid0))
                    if (-not $hit) { continue }
                    $users.Add($name)
                    if ($kind -eq 'jobs' -and $name -ieq $UpdaterJob) { $updater = $true }
                }
                $next = [string](Get-SIUpdaterWebGraphProp $page 'nextLink')
            }
        }
        [pscustomobject]@{ Read = $true; Users = $users.ToArray(); Updater = $updater; Jobs = $users.ToArray() }
    } catch { [pscustomobject]@{ Read = $false; Users = @(); Updater = $false; Jobs = @() } }
}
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
    $next = 'https://graph.microsoft.com/v1.0/servicePrincipals/{0}/appRoleAssignments?$top=999' -f $PrincipalId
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

function Remove-SIUpdaterWebGraphRoles {
    <#
        The web identity (-PrincipalId, its service principal's object id) keeps NO Microsoft Graph application permission:
        each one is deleted and read back; a refusal is a Support-app step naming the role and the install (-InstallName,
        -IdentityName). Returns @{ Ok; State (clean | removed | partial | not-checked); Removed; Left; Lines; Support }.
        Never throws; a read that fails is "not checked", never "clean".
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$PrincipalId, [string]$IdentityName = 'id-si-web',
          [string]$InstallName = '', [scriptblock]$Sleep, [int]$ReadBackTries = $script:SIUpdaterWebGraph.ReadBackTries,
          # the approved list to decide a removal by (SEC-CHANGE-1 point 3; default the shipped one; a test seam)
          $RightsList = '__shipped__')
    $lines = [System.Collections.Generic.List[string]]::new(); $support = [System.Collections.Generic.List[string]]::new()
    $removed = [System.Collections.Generic.List[string]]::new(); $left = [System.Collections.Generic.List[string]]::new()
    $where = if ("$InstallName".Trim()) { (' of the install {0}' -f "$InstallName".Trim()) } else { '' }
    $out = { param($ok, $st) [pscustomobject]@{ Ok = [bool]$ok; State = $st; Removed = $removed.ToArray(); Left = $left.ToArray(); Lines = $lines.ToArray(); Support = $support.ToArray() } }
    if ($PrincipalId -notmatch '^[0-9a-fA-F-]{36}$') { $lines.Add(('the web identity {0}{1}: its Microsoft Graph permissions were NOT CHECKED (its service principal is not known) -- the next update tries again' -f $IdentityName, $where)); return (& $out $false 'not-checked') }
    try {
        $gsp = @(Get-SIUpdaterWebGraphProp (& $Graph 'GET' ("https://graph.microsoft.com/v1.0/servicePrincipals?`$filter=appId eq '{0}'&`$select=id,appRoles" -f $script:SIUpdaterWebGraph.GraphAppId) $null) 'value' | Where-Object { $_ })[0]
        if (-not $gsp) { throw 'Microsoft Graph''s service principal was not found' }
        $held = @(Get-SIUpdaterWebGraphAssignments -Graph $Graph -PrincipalId $PrincipalId -GraphSp $gsp)
    } catch {
        $lines.Add(('the web identity {0}{1}: its Microsoft Graph permissions were NOT CHECKED ({2}) -- the next update tries again' -f $IdentityName, $where, (([string]$_.Exception.Message) -replace '\s+', ' ')))
        return (& $out $false 'not-checked')
    }
    if (-not $held.Count) { $lines.Add(('the web identity {0} holds no Microsoft Graph permission (read back) -- the web app makes no Graph call' -f $IdentityName)); return (& $out $true 'clean') }
    $gspId = [string](Get-SIUpdaterWebGraphProp $gsp 'id')
    $kept = [System.Collections.Generic.List[string]]::new()
    foreach ($h in $held) {
        $gone = $false; $why = ''
        # framework SEC-CHANGE-1 point 3: a permission that is a row of the approved list (web.graph.*) goes only with its unused
        # proof recorded (setup\_shared\SI-RightRemoval.ps1) -- else KEPT, one line, and the live-rights read reports it; a
        # permission the list does not name for the web identity is not gated
        $dec = if (Get-Command -Name Get-SIRightRemovalSafeDecision -ErrorAction SilentlyContinue) { Get-SIRightRemovalSafeDecision -List $RightsList -Role 'web' -Value ([string]$h.Role) -Resource 'Microsoft Graph' -Identity $IdentityName }
               else { [pscustomobject]@{ Allowed = $false; Line = ('kept: {0} still holds {1} (Microsoft Graph) -- the removal check (SI-RightRemoval.ps1) is not loaded, so it is not removed (framework SEC-CHANGE-1)' -f $IdentityName, $h.Role) } }
        if (-not $dec.Allowed) { $kept.Add([string]$h.Role); $lines.Add([string]$dec.Line); continue }
        if ("$($dec.Line)".Trim()) { $lines.Add([string]$dec.Line) }
        try {
            if (-not $h.Id) { throw 'the assignment has no id' }
            $null = & $Graph 'DELETE' ('https://graph.microsoft.com/v1.0/servicePrincipals/{0}/appRoleAssignedTo/{1}' -f $gspId, $h.Id) $null
            for ($i = 0; $i -lt [Math]::Max(1, $ReadBackTries); $i++) {
                $now = @(Get-SIUpdaterWebGraphAssignments -Graph $Graph -PrincipalId $PrincipalId -GraphSp $gsp | Where-Object { $_.Id -eq $h.Id -or $_.AppRoleId -eq $h.AppRoleId })
                if (-not $now.Count) { $gone = $true; break }
                if ($Sleep) { & $Sleep 5 }
            }
            if (-not $gone) { $why = 'still there after the removal' }
        } catch { $why = (([string]$_.Exception.Message) -replace '\s+', ' ') }
        if ($gone) { $removed.Add($h.Role); $lines.Add(('the web identity {0}: its Microsoft Graph permission {1} is removed (read back) -- the web app makes no Graph call' -f $IdentityName, $h.Role)) }
        else {
            $left.Add($h.Role)
            $refused = $why -match '(?i)\b403\b|Authorization_RequestDenied|Insufficient privileges|Forbidden'
            $lines.Add(('the web identity {0}{1} still holds the Microsoft Graph permission {2}{3}' -f $IdentityName, $where, $h.Role, $(if ($refused) { ' -- the updater may not remove it itself' } else { (' (not removed: {0}) -- the next update tries again' -f $why) })))
            # Invardia's removal list: one plain step per role, naming the role, the identity and the install
            $support.Add(('remove the Microsoft Graph application permission {0} from the web identity {1} (service principal {2}){3} -- the web app no longer uses it (PEOPLE-SEARCH-1)' -f $h.Role, $IdentityName, $PrincipalId.ToLowerInvariant(), $where))
        }
    }
    $r = & $out ($left.Count -eq 0) $(if ($left.Count) { 'partial' } elseif (-not $removed.Count -and $kept.Count) { 'kept' } else { 'removed' })
    $r | Add-Member -NotePropertyName Kept -NotePropertyValue $kept.ToArray() -Force
    $r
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
function Remove-SIUpdaterWebLookupSetting {
    <#
        PEOPLE-SEARCH-1 (3.1.82): the web app's leftover container setting Access__GraphLookup (nothing reads it since the Graph
        lookup is removed) is taken out of its env -- ONE read-modify-write PATCH of the template as read (only that variable
        gone, the image unchanged), then READ BACK. Called only after a completed update (the new web app runs). Not there =
        nothing sent. Returns @{ State (absent | removed | failed); Line }. Never throws. -Arm: the seam; -App: the web app as
        read (else read here).
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$WebAppId, $App)
    $name = 'Access__GraphLookup'
    $path = '{0}?api-version=2025-07-01' -f $WebAppId.TrimEnd('/')
    $has = { param($a) [bool]@(@($a.properties.template.containers) | ForEach-Object { @($_.env) } | Where-Object { $_ -and [string]$_.name -eq $name }).Count }
    try {
        if (-not $App) { $App = & $Arm 'GET' $path $null }
        if (-not $App) { return [pscustomobject]@{ State = 'failed'; Line = 'the web app''s leftover setting Access__GraphLookup: not checked (the web app was not found)' } }
        if (-not (& $has $App)) { return [pscustomobject]@{ State = 'absent'; Line = '' } }
        $img = [string]@($App.properties.template.containers)[0].image
        $body = New-SITemplateImagePatchBody -Resource $App -Image $img | ConvertFrom-Json
        foreach ($c in @($body.properties.template.containers)) {
            if ($c -and $c.PSObject.Properties['env']) { $c.env = @(@($c.env) | Where-Object { $_ -and [string]$_.name -ne $name }) }
        }
        $null = & $Arm 'PATCH' $path (ConvertTo-Json -InputObject $body -Depth 60 -Compress)
        $back = & $Arm 'GET' $path $null
        if ($back -and -not (& $has $back)) { return [pscustomobject]@{ State = 'removed'; Line = 'the web app''s leftover setting Access__GraphLookup is removed (read back) -- the web app has no Graph lookup any more' } }
        [pscustomobject]@{ State = 'failed'; Line = 'the web app''s leftover setting Access__GraphLookup does not read back removed yet -- the next update tries again (nothing reads it)' }
    } catch { [pscustomobject]@{ State = 'failed'; Line = ('the web app''s leftover setting Access__GraphLookup was not removed ({0}) -- the next update tries again (nothing reads it)' -f ($_.Exception.Message -replace '\s+', ' ')) } }
}

function Invoke-SIUpdaterWebGraphRolesStep {
    <#
        The updater's step (after the web app's own steps): finds the web identity on the web app (-Arm GET, the same rule as
        the built-in sign-in: id-si-web by name, else the one the web container names, else the only one), then
        Remove-SIUpdaterWebGraphRoles. Every line to the log; every role left = one Support-app customer action (the uplink's
        known step 'post-roll'). Never throws; never fails the update. Returns the removal's result, or $null.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$WebAppId,
          [string]$InstallName = '', [scriptblock]$Sleep, [scriptblock]$Log, [switch]$RemovalDue, [string]$UpdaterJob = 'caj-si-updater', [string]$UpdaterObjectId = '')
    if (-not $Log) { $Log = { param($m) if (Get-Command -Name Write-UpdLog -ErrorAction SilentlyContinue) { Write-UpdLog $m } else { Write-Host $m } } }
    if (-not ($RemovalDue -or (Get-SIUpdaterWebGraphRemovalDue))) {
        & $Log 'the web identity''s Microsoft Graph permissions and Access__GraphLookup are kept on this release (the web app''s fallback where its lookup is on; removed in a later release)'
        return $null
    }
    try {
        $app = & $Arm 'GET' ('{0}?api-version=2025-07-01' -f $WebAppId.TrimEnd('/')) $null
        if (-not $app) { & $Log 'the web identity''s Microsoft Graph permissions: not checked (the web app was not found)'; return $null }
        $id = if (Get-Command -Name Get-SIBuiltInAuthWebIdentity -ErrorAction SilentlyContinue) { Get-SIBuiltInAuthWebIdentity -App $app } else { $null }
        if (-not $id) { & $Log 'the web identity''s Microsoft Graph permissions: not checked (the web app''s identity could not be told)'; return $null }
        # 3.1.82 review: a web identity a JOB also uses is a FINDING -- its Graph roles may be the job's; never stripped
        $share = Find-SIUpdaterWebIdentitySharing -Arm $Arm -WebAppId $WebAppId -ResourceId ([string]$id.ResourceId) -PrincipalId ([string]$id.PrincipalId) -UpdaterJob $UpdaterJob -UpdaterObjectId $UpdaterObjectId
        if (-not $share.Read) { & $Log 'the web identity''s Microsoft Graph permissions: not checked (the install''s apps and jobs could not be read, so a shared identity cannot be ruled out) -- the next update tries again'; return $null }
        if (@($share.Users).Count) {
            $line = ('the web identity {0} is ALSO used by {1}{2}{3} -- its Microsoft Graph permissions are NOT removed (they may serve that resource); give the web app its own identity' -f [string]$id.Name, (@($share.Users) -join ', '), $(if ($share.Updater) { ' (the updater itself signs in as it)' } else { '' }), $(if ("$InstallName".Trim()) { ' of the install ' + "$InstallName".Trim() } else { '' }))
            & $Log ('WARNING: ' + $line)
            if (Get-Command -Name Add-SIUpdaterCustomerAction -ErrorAction SilentlyContinue) { Add-SIUpdaterCustomerAction -Step 'post-roll' -Text ('Support-app step: ' + $line) -Class 'arm-403' }
            return [pscustomobject]@{ Ok = $false; State = 'shared'; Removed = @(); Left = @(); Lines = @($line); Support = @($line) }
        }
        # the leftover container setting of the removed Graph lookup, out of the web app's env (read back)
        $ls = Remove-SIUpdaterWebLookupSetting -Arm $Arm -WebAppId $WebAppId -App $app
        if ("$($ls.Line)".Trim()) { & $Log "$($ls.Line)" }
        $r = Remove-SIUpdaterWebGraphRoles -Graph $Graph -PrincipalId ([string]$id.PrincipalId) -IdentityName ([string]$id.Name) -InstallName $InstallName -Sleep $Sleep
        foreach ($l in @($r.Lines)) { if ("$l".Trim()) { & $Log $(if ($r.Ok -or $r.State -eq 'not-checked') { "$l" } else { 'WARNING: ' + "$l" }) } }
        foreach ($s in @($r.Support)) {
            if ("$s".Trim() -and (Get-Command -Name Add-SIUpdaterCustomerAction -ErrorAction SilentlyContinue)) { Add-SIUpdaterCustomerAction -Step 'post-roll' -Text ('Support-app step: ' + "$s") -Class 'arm-403' }
        }
        $r
    } catch { try { & $Log ('WARNING: the web identity''s Microsoft Graph permissions could not be checked ({0}) -- the update goes on' -f $_.Exception.Message) } catch { }; $null }
}
