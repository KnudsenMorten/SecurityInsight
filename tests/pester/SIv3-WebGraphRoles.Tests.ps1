#Requires -Version 5.1
<#
    PEOPLE-SEARCH-1 point 1 + SECURE-WEB-1 point 4 (built in SI 3.1.82, RUN from 3.1.83 -- expand-then-contract): THE WEB IDENTITY HOLDS NO MICROSOFT GRAPH PERMISSION --
    container\updater\_shared\SI-UpdaterWebGraphRoles.ps1, run by the updater after every completed update
    (Start-SIUpdater.ps1 Invoke-SIUpdaterWebGraphRolesAfter). Against a FAKE Graph (script scope):
      * every Graph app role the web identity holds is deleted FROM THE RESOURCE SIDE (appRoleAssignedTo, PIM's pattern) and
        read back -- and nothing else (another resource's role is never touched);
      * the updater may not delete (403 -- it holds no AppRoleAssignment.ReadWrite.All): one Support-app step PER ROLE naming
        the role, the identity and the install plainly (Invardia's removal list), never a failure;
      * none held = said once; a read that fails = "not checked", never "clean";
      * the web identity is found on the web app as the built-in sign-in finds it; the wiring runs only after a completed
        update.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1') -DefineOnly
    . (Join-Path $script:SIRoot 'setup\_shared\SI-BuiltInAuth.ps1')
    . (Join-Path $script:SIRoot 'setup\_shared\SI-UpdateRest.ps1')
    . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterWebGraphRoles.ps1')
    # framework SEC-CHANGE-1 point 3: the removals below run against a list whose web Graph rows carry their unused proof (the
    # shipped list records none yet -- there each list permission is KEPT: tests\pester\SIv3-RightRemoval.Tests.ps1)
    $proof = [pscustomobject]@{ unusedProof = [pscustomobject]@{ codeSearch = 'test'; activity30d = 'test' }; flows = @('test') }
    $proofList = [pscustomobject]@{ identities = @([pscustomobject]@{ role = 'web'; rights = @(foreach ($v in 'User.ReadBasic.All', 'GroupMember.Read.All', 'Application.Read.All') {
        [pscustomobject]@{ id = "web.graph.$v"; kind = 'graph-app-role'; resource = 'Microsoft Graph'; value = $v; status = 'conditional'; removal = $proof } }) }) }
    $script:ProofListPath = Join-Path ([IO.Path]::GetTempPath()) ('si-rights-proof-' + [guid]::NewGuid().ToString('n') + '.json')
    [IO.File]::WriteAllText($script:ProofListPath, ($proofList | ConvertTo-Json -Depth 20))
    $global:SIRightsListPathOverride = $script:ProofListPath
    $script:Web = 'aaaaaaaa-0000-0000-0000-00000000000b'; $script:GraphSp = 'bbbbbbbb-0000-0000-0000-000000000001'; $script:OtherSp = 'bbbbbbbb-0000-0000-0000-000000000002'
    $script:Roles = @{ 'r-users' = 'User.ReadBasic.All'; 'r-members' = 'GroupMember.Read.All'; 'r-apps' = 'Application.Read.All' }
    # the fake Graph: -Held (assignment id -> @{ resourceId; appRoleId }), -Delete 'ok' | '403' | 'stays'
    function script:New-Graph {
        param([hashtable]$Held, [string]$Delete = 'ok', [switch]$ReadFails)
        $g = [pscustomobject]@{ Held = $Held; Calls = ([System.Collections.Generic.List[string]]::new()) }
        $h = $g; $d = $Delete; $rf = [bool]$ReadFails; $roles = $script:Roles; $gsp = $script:GraphSp; $web = $script:Web
        $g | Add-Member -NotePropertyName Invoke -NotePropertyValue ({ param([string]$Method, [string]$Uri, $Body)
            $h.Calls.Add("$Method $Uri")
            if ($Method -eq 'GET' -and $Uri -match "servicePrincipals\?\`$filter=appId eq '00000003-0000-0000-c000-000000000000'") {
                return @{ value = @(@{ id = $gsp; appRoles = @($roles.Keys | ForEach-Object { @{ id = $_; value = $roles[$_] } }) }) }
            }
            if ($Method -eq 'GET' -and $Uri -match "servicePrincipals/$web/appRoleAssignments") {
                if ($rf) { throw '503 Service Unavailable' }
                return @{ value = @($h.Held.Keys | ForEach-Object { @{ id = $_; resourceId = $h.Held[$_].resourceId; appRoleId = $h.Held[$_].appRoleId } }) }
            }
            if ($Method -eq 'DELETE' -and $Uri -match 'appRoleAssignedTo/(.+)$') {
                $id = $Matches[1]
                if ($d -eq '403') { throw 'Response status code does not indicate success: 403 (Forbidden). Authorization_RequestDenied' }
                if ($d -eq 'ok') { $h.Held.Remove($id) }
                return $null
            }
            throw "unexpected $Method $Uri" }.GetNewClosure())
        $g
    }
}

AfterAll {
    Remove-Variable -Name SIRightsListPathOverride -Scope Global -ErrorAction SilentlyContinue
    if ($script:ProofListPath) { Remove-Item -LiteralPath $script:ProofListPath -Force -ErrorAction SilentlyContinue }
}

Describe 'PEOPLE-SEARCH-1: the updater takes every Microsoft Graph permission off the web identity (red on 3.1.81: none of this existed)' {
    It 'each Graph role is deleted from the resource side and read back; another resource''s role is never touched' {
        $g = New-Graph -Held @{ a1 = @{ resourceId = $script:GraphSp; appRoleId = 'r-users' }; a2 = @{ resourceId = $script:GraphSp; appRoleId = 'r-members' }; a3 = @{ resourceId = $script:OtherSp; appRoleId = 'x' } }
        $r = Remove-SIUpdaterWebGraphRoles -Graph $g.Invoke -PrincipalId $script:Web -InstallName 'rg-si (subscription s1)'
        $r.State | Should -Be 'removed'
        $r.Ok | Should -BeTrue
        @($r.Removed | Sort-Object) | Should -Be @('GroupMember.Read.All', 'User.ReadBasic.All')
        @($g.Calls | Where-Object { $_ -like 'DELETE *' } | Sort-Object) | Should -Be @("DELETE https://graph.microsoft.com/v1.0/servicePrincipals/$($script:GraphSp)/appRoleAssignedTo/a1", "DELETE https://graph.microsoft.com/v1.0/servicePrincipals/$($script:GraphSp)/appRoleAssignedTo/a2") -Because 'PIM''s pattern: from the resource side'
        $g.Held.ContainsKey('a3') | Should -BeTrue
        $r.Support.Count | Should -Be 0
    }
    It 'the updater may not delete (403): ONE Support-app step per role naming the role, the identity and the install -- never a failure' {
        $g = New-Graph -Held @{ a1 = @{ resourceId = $script:GraphSp; appRoleId = 'r-users' }; a2 = @{ resourceId = $script:GraphSp; appRoleId = 'r-apps' } } -Delete '403'
        $r = Remove-SIUpdaterWebGraphRoles -Graph $g.Invoke -PrincipalId $script:Web -IdentityName 'id-si-web' -InstallName 'rg-si-prod (subscription 1234)'
        $r.State | Should -Be 'partial'
        @($r.Left | Sort-Object) | Should -Be @('Application.Read.All', 'User.ReadBasic.All')
        $r.Support.Count | Should -Be 2
        foreach ($s in $r.Support) { $s | Should -Match "^remove the Microsoft Graph application permission (User\.ReadBasic\.All|Application\.Read\.All) from the web identity id-si-web \(service principal $($script:Web)\) of the install rg-si-prod \(subscription 1234\)" }
        ($r.Lines -join "`n") | Should -Match 'the updater may not remove it itself'
    }
    It 'none held = said, clean; a read that fails = NOT CHECKED (never clean); a delete that does not read back = left' {
        $r = Remove-SIUpdaterWebGraphRoles -Graph (New-Graph -Held @{ a3 = @{ resourceId = $script:OtherSp; appRoleId = 'x' } }).Invoke -PrincipalId $script:Web
        $r.State | Should -Be 'clean'
        ($r.Lines -join ' ') | Should -Match 'holds no Microsoft Graph permission \(read back\)'
        $r = Remove-SIUpdaterWebGraphRoles -Graph (New-Graph -Held @{} -ReadFails).Invoke -PrincipalId $script:Web
        $r.State | Should -Be 'not-checked'
        $r.Ok | Should -BeFalse
        $r = Remove-SIUpdaterWebGraphRoles -Graph (New-Graph -Held @{ a1 = @{ resourceId = $script:GraphSp; appRoleId = 'r-users' } } -Delete 'stays').Invoke -PrincipalId $script:Web -ReadBackTries 2
        $r.State | Should -Be 'partial'
        ($r.Lines -join ' ') | Should -Match 'still there after the removal'
        (Remove-SIUpdaterWebGraphRoles -Graph { throw 'never called' } -PrincipalId 'not-a-guid').State | Should -Be 'not-checked'
    }
    It 'the step finds the web identity on the web app and records each role left as a Support-app customer action under post-roll' {
        $app = @{ identity = @{ userAssignedIdentities = @{ '/subscriptions/s/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-si-web' = @{ clientId = 'cccccccc-0000-0000-0000-000000000001'; principalId = $script:Web } } } }
        $g = New-Graph -Held @{ a1 = @{ resourceId = $script:GraphSp; appRoleId = 'r-members' } } -Delete '403'
        $global:SI_UpdaterFailures = [System.Collections.Generic.List[object]]::new()
        $script:Logged = [System.Collections.Generic.List[string]]::new()
        $arm = { param($m, $p, $b) if ($p -match '/providers/Microsoft\.App/jobs\?') { return @{ value = @(@{ name = 'caj-si-engine'; identity = @{ userAssignedIdentities = @{ '/x/id-si-engine' = @{} } } }) } }; if ($p -match '/providers/Microsoft\.App/containerApps\?') { return @{ value = @() } }; $app }.GetNewClosure()
        $r = Invoke-SIUpdaterWebGraphRolesStep -Arm $arm -Graph $g.Invoke -WebAppId '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/containerApps/ca-si-management' -InstallName 'rg (subscription s)' -Log { param($m) $script:Logged.Add($m) } -RemovalDue
        $r.State | Should -Be 'partial'
        $acts = @($global:SI_UpdaterFailures | Where-Object { $_.Kind -eq 'customer-action' })
        $acts.Count | Should -Be 1
        $acts[0].Text | Should -Match '^Support-app step: remove the Microsoft Graph application permission GroupMember\.Read\.All from the web identity id-si-web'
        @($global:SI_UpdaterFailures | Where-Object { $_.Kind -ne 'customer-action' }).Count | Should -Be 0 -Because 'never a failure of the update'
        ($script:Logged -join "`n") | Should -Match 'WARNING: the web identity id-si-web of the install rg \(subscription s\) still holds the Microsoft Graph permission GroupMember\.Read\.All'
    }
    It 'EXPAND-THEN-CONTRACT (3.1.82): the removal is built and does NOT run on this release -- nothing read, nothing removed, one line' {
        Get-SIUpdaterWebGraphRemovalDue | Should -BeFalse -Because 'the Graph lookup + grants are removed in 3.1.83, decided from the heartbeat''s scoped-read field'
        $script:Logged = [System.Collections.Generic.List[string]]::new()
        $r = Invoke-SIUpdaterWebGraphRolesStep -Arm { throw 'never called' } -Graph { throw 'never called' } -WebAppId '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/containerApps/ca-si-management' -Log { param($m) $script:Logged.Add($m) }
        $r | Should -BeNullOrEmpty
        ($script:Logged -join "`n") | Should -Match 'kept on this release'
    }
    It 'a web identity a JOB also uses is a FINDING, never stripped; jobs that cannot be read = not checked' {
        $uai = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-si-web'
        $app = @{ identity = @{ userAssignedIdentities = @{ $uai = @{ clientId = 'cccccccc-0000-0000-0000-000000000001'; principalId = $script:Web } } } }
        $g = New-Graph -Held @{ a1 = @{ resourceId = $script:GraphSp; appRoleId = 'r-members' } }
        $global:SI_UpdaterFailures = [System.Collections.Generic.List[object]]::new()
        $script:Logged = [System.Collections.Generic.List[string]]::new()
        $arm = { param($m, $p, $b) if ($p -match '/providers/Microsoft\.App/jobs\?') { return @{ value = @(@{ name = 'caj-si-signin-methods'; identity = @{ userAssignedIdentities = @{ ($uai.ToUpperInvariant()) = @{} } } }) } }; if ($p -match '/providers/Microsoft\.App/containerApps\?') { return @{ value = @() } }; $app }.GetNewClosure()
        $r = Invoke-SIUpdaterWebGraphRolesStep -Arm $arm -Graph $g.Invoke -WebAppId '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/containerApps/ca-si-management' -InstallName 'rg (subscription s)' -Log { param($m) $script:Logged.Add($m) } -RemovalDue
        $r.State | Should -Be 'shared'
        @($g.Calls | Where-Object { $_ -like 'DELETE *' }).Count | Should -Be 0 -Because 'a shared identity is never stripped'
        $g.Held.ContainsKey('a1') | Should -BeTrue
        ($script:Logged -join "`n") | Should -Match 'WARNING: the web identity id-si-web is ALSO used by caj-si-signin-methods'
        # review round 2 (PIM's form): another CONTAINER APP holding the same principal (ca-si-mcp), and the UPDATER's own job
        $webPid = $script:Web   # closures see locals
        $arm3 = { param($m, $p, $b)
            if ($p -match '/providers/Microsoft\.App/containerApps\?') { return @{ value = @(@{ name = 'ca-si-management'; identity = @{} }, @{ name = 'ca-si-mcp'; identity = @{ principalId = $webPid } }) } }
            if ($p -match '/providers/Microsoft\.App/jobs\?') { return @{ value = @() } }
            $app }.GetNewClosure()
        $script:Logged.Clear()
        (Invoke-SIUpdaterWebGraphRolesStep -Arm $arm3 -Graph $g.Invoke -WebAppId '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/containerApps/ca-si-management' -Log { param($m) $script:Logged.Add($m) } -RemovalDue).State | Should -Be 'shared'
        ($script:Logged -join "`n") | Should -Match 'ALSO used by ca-si-mcp'
        $arm4 = { param($m, $p, $b)
            if ($p -match '/providers/Microsoft\.App/containerApps\?') { return @{ value = @() } }
            if ($p -match '/providers/Microsoft\.App/jobs\?') { return @{ value = @(@{ name = 'caj-si-updater'; identity = @{ userAssignedIdentities = @{ $uai = @{ principalId = $webPid } } } }) } }
            $app }.GetNewClosure()
        $script:Logged.Clear()
        (Invoke-SIUpdaterWebGraphRolesStep -Arm $arm4 -Graph $g.Invoke -WebAppId '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/containerApps/ca-si-management' -Log { param($m) $script:Logged.Add($m) } -RemovalDue).State | Should -Be 'shared'
        ($script:Logged -join "`n") | Should -Match 'ALSO used by caj-si-updater \(the updater itself signs in as it\)'
        @($g.Calls | Where-Object { $_ -like 'DELETE *' }).Count | Should -Be 0
        @($global:SI_UpdaterFailures | Where-Object { $_.Kind -eq 'customer-action' }).Count | Should -Be 3 -Because 'one Support-app step per finding (the job, the app, the updater)'
        # the scoped review (PIM's -UpdaterObjectId): the updater spotted by its own PRINCIPAL, not only by a job's identity
        $arm5 = { param($m, $p, $b) if ($p -match '/providers/Microsoft\.App/(jobs|containerApps)\?') { return @{ value = @() } }; $app }.GetNewClosure()
        $script:Logged.Clear()
        (Invoke-SIUpdaterWebGraphRolesStep -Arm $arm5 -Graph $g.Invoke -WebAppId '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/containerApps/ca-si-management' -Log { param($m) $script:Logged.Add($m) } -RemovalDue -UpdaterObjectId $webPid.ToUpperInvariant()).State | Should -Be 'shared'
        ($script:Logged -join "`n") | Should -Match 'ALSO used by the updater \(its own principal\)'
        # a list page that did not come (404 / nothing): NOT read -- nothing is stripped
        $arm6 = { param($m, $p, $b) if ($p -match '/providers/Microsoft\.App/containerApps\?') { return $null }; if ($p -match '/providers/Microsoft\.App/jobs\?') { return @{ value = @() } }; $app }.GetNewClosure()
        $script:Logged.Clear()
        Invoke-SIUpdaterWebGraphRolesStep -Arm $arm6 -Graph $g.Invoke -WebAppId '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/containerApps/ca-si-management' -Log { param($m) $script:Logged.Add($m) } -RemovalDue | Should -BeNullOrEmpty
        ($script:Logged -join "`n") | Should -Match 'not checked'
        # the jobs cannot be read: not checked, nothing removed
        $script:Logged.Clear()
        $arm2 = { param($m, $p, $b) if ($p -match '/providers/Microsoft\.App/(jobs|containerApps)\?') { throw '403' }; $app }.GetNewClosure()
        Invoke-SIUpdaterWebGraphRolesStep -Arm $arm2 -Graph $g.Invoke -WebAppId '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/containerApps/ca-si-management' -Log { param($m) $script:Logged.Add($m) } -RemovalDue | Should -BeNullOrEmpty
        ($script:Logged -join "`n") | Should -Match 'not checked \(the install''s apps and jobs could not be read'
        @($g.Calls | Where-Object { $_ -like 'DELETE *' }).Count | Should -Be 0
    }
    It 'WIRING: loaded by the updater and run after the built-in sign-in, only after a completed update' {
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        $u | Should -Match "_shared/SI-UpdaterWebGraphRoles\.ps1"
        $body = (Get-Command Invoke-SIUpdaterWebAppStepsAfter).ScriptBlock.ToString()
        $body.IndexOf('Invoke-SIUpdaterBuiltInAuthStep') | Should -BeLessThan $body.IndexOf('Invoke-SIUpdaterWebGraphRolesAfter')
        $script:ran = 0
        $null = Invoke-SIUpdaterWebGraphRolesAfter -Rc 1 -Env @{} -SubscriptionId 's' -ResourceGroup 'rg' -Step { param($a) $script:ran++ }
        $script:ran | Should -Be 0
        $null = Invoke-SIUpdaterWebGraphRolesAfter -Rc 0 -Env @{ SI_UPDATER_WEB_APP = 'ca-si-management' } -SubscriptionId 's' -ResourceGroup 'rg' -Step { param($a) $script:ran++; $script:got = $a } -Arm { } -Graph { }
        $script:ran | Should -Be 1
        $script:got.WebAppId | Should -BeLike '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/containerApps/*'
        $script:got.InstallName | Should -Be 'rg (subscription s)'
    }
}

Describe 'review B3: the web app''s OWN sign-in client id is recorded for the engine on every update (read from its config)' {
    It 'its container''s AzureAd__ClientId is saved; not set = nothing saved, one line; a failed save = said' {
        $app = [pscustomobject]@{ properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'web'; env = @([pscustomobject]@{ name = 'AzureAd__ClientId'; value = 'AAAAAAAA-1111-2222-3333-444444444444' }) }) } } }
        $script:saved = $null
        $r = Save-SIUpdaterWebSignInClientId -Arm { param($m, $p, $b) $app }.GetNewClosure() -WebAppId '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/containerApps/ca-si-management' -Save { param($v) $script:saved = $v; $true }
        $r.State | Should -Be 'saved'
        $script:saved | Should -Be 'aaaaaaaa-1111-2222-3333-444444444444'
        $none = [pscustomobject]@{ properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'web'; env = @() }) } } }
        $script:saved = $null
        (Save-SIUpdaterWebSignInClientId -Arm { param($m, $p, $b) $none }.GetNewClosure() -WebAppId '/x' -Save { param($v) $script:saved = $v; $true }).State | Should -Be 'not-set'
        $script:saved | Should -BeNullOrEmpty
        (Save-SIUpdaterWebSignInClientId -Arm { param($m, $p, $b) $app }.GetNewClosure() -WebAppId '/x' -Save { param($v) $false }).State | Should -Be 'failed'
        (Save-SIUpdaterWebSignInClientId -Arm { throw 'arm down' } -WebAppId '/x' -Save { param($v) $true }).State | Should -Be 'failed'
    }
    It 'WIRING: the post-update step records it through cfg.InstallState WebSignInClientId (the updater''s one writer)' {
        $script:rec = 0
        $null = Invoke-SIUpdaterWebGraphRolesAfter -Rc 0 -Env @{ SI_UPDATER_WEB_APP = 'ca-si-management' } -SubscriptionId 's' -ResourceGroup 'rg' -Step { param($a) } -Arm { } -Graph { } -Record { param($a) $script:rec++; $script:recArgs = $a; [pscustomobject]@{ Line = '' } }
        $script:rec | Should -Be 1
        $script:recArgs.WebAppId | Should -BeLike '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/containerApps/*'
        (Get-Command Save-SIUpdaterInstallStateValue).Parameters['Name'].Attributes.ValidValues | Should -Contain 'WebSignInClientId'
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        # (the writer is captured first and called through the variable: the record's block is a closure, which cannot see a
        # dot-sourced function by its name -- SIv3-RaSnapshotReaderScope)
        $u | Should -Match '\$saveVal = \$\{function:Save-SIUpdaterInstallStateValue\}'
        $u | Should -Match "& \`$saveVal -Store \`$st -Name 'WebSignInClientId'"
        $u | Should -Not -Match 'SI-UpdaterScopedPreRoll' -Because 'expand-then-contract: no pre-roll hold (Invardia 2026-12-05)'
    }
}

Describe 'the leftover setting Access__GraphLookup goes from the web app''s env (read back) -- built for 3.1.83' {
    It 'only that variable is taken out, the image and every other variable kept; then read back; absent = nothing sent' {
        $script:app = [pscustomobject]@{ properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'web'; image = 'acr/si-management:old'
            env = @([pscustomobject]@{ name = 'AzureAd__ClientId'; value = 'c' }, [pscustomobject]@{ name = 'Access__GraphLookup'; value = 'true' }) }) } } }
        $script:sent = $null
        $arm = { param($m, $p, $b)
            if ($m -eq 'PATCH') { $script:sent = $b | ConvertFrom-Json; $script:app = [pscustomobject]@{ properties = $script:sent.properties }; return $null }
            $script:app }
        $r = Remove-SIUpdaterWebLookupSetting -Arm $arm -WebAppId '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/containerApps/ca-si-management'
        $r.State | Should -Be 'removed'
        @($script:sent.properties.template.containers[0].env | ForEach-Object { $_.name }) | Should -Be @('AzureAd__ClientId')
        $script:sent.properties.template.containers[0].image | Should -Be 'acr/si-management:old'
        $script:sent = $null
        (Remove-SIUpdaterWebLookupSetting -Arm $arm -WebAppId '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/containerApps/ca-si-management').State | Should -Be 'absent'
        $script:sent | Should -BeNullOrEmpty
    }
}