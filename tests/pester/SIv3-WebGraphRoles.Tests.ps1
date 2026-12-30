#Requires -Version 5.1
<#
    PEOPLE-SEARCH-1 point 1 + SECURE-WEB-1 point 4: WHAT THE WEB IDENTITY HOLDS ON MICROSOFT GRAPH IS READ AND SAID --
    container\updater\_shared\SI-UpdaterWebGraphRoles.ps1, run by the updater after every completed update
    (Start-SIUpdater.ps1 Invoke-SIUpdaterWebGraphRolesAfter). Against a FAKE Graph (script scope):
      * each Graph permission it still holds is named in ONE line and stays: no request but GET (the owner, 2026-12-27);
      * none held = said once; a read that fails = "not checked", never "clean";
      * the web identity is found on the web app as the built-in sign-in finds it; the wiring runs only after a completed
        update; the web app's own sign-in client id is recorded.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1') -DefineOnly
    . (Join-Path $script:SIRoot 'setup\_shared\SI-BuiltInAuth.ps1')
    . (Join-Path $script:SIRoot 'setup\_shared\SI-UpdateRest.ps1')
    . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterWebGraphRoles.ps1')
    $script:Web = 'aaaaaaaa-0000-0000-0000-00000000000b'; $script:GraphSp = 'bbbbbbbb-0000-0000-0000-000000000001'; $script:OtherSp = 'bbbbbbbb-0000-0000-0000-000000000002'
    $script:Roles = @{ 'r-users' = 'User.ReadBasic.All'; 'r-members' = 'GroupMember.Read.All'; 'r-apps' = 'Application.Read.All' }
    # the fake Graph: -Held (assignment id -> @{ resourceId; appRoleId }), any request but GET fails the test
    function script:New-Graph {
        param([hashtable]$Held, [switch]$ReadFails)
        $g = [pscustomobject]@{ Held = $Held; Calls = ([System.Collections.Generic.List[string]]::new()) }
        $h = $g; $rf = [bool]$ReadFails; $roles = $script:Roles; $gsp = $script:GraphSp; $web = $script:Web
        $g | Add-Member -NotePropertyName Invoke -NotePropertyValue ({ param([string]$Method, [string]$Uri, $Body)
            $h.Calls.Add("$Method $Uri")
            if ($Method -eq 'GET' -and $Uri -match "servicePrincipals\?\`$filter=appId eq '00000003-0000-0000-c000-000000000000'") {
                return @{ value = @(@{ id = $gsp; appRoles = @($roles.Keys | ForEach-Object { @{ id = $_; value = $roles[$_] } }) }) }
            }
            if ($Method -eq 'GET' -and $Uri -match "servicePrincipals/$web/appRoleAssignments") {
                if ($rf) { throw '503 Service Unavailable' }
                return @{ value = @($h.Held.Keys | ForEach-Object { @{ id = $_; resourceId = $h.Held[$_].resourceId; appRoleId = $h.Held[$_].appRoleId } }) }
            }
            throw "unexpected $Method $Uri" }.GetNewClosure())
        $g
    }
}

Describe 'the web identity''s Microsoft Graph permissions are read, said and kept (the owner, 2026-12-27)' -Tag 'none' {
    It 'each Graph permission it holds is named in one line; another resource''s role is not; nothing but GET is sent' {
        $g = New-Graph -Held @{ a1 = @{ resourceId = $script:GraphSp; appRoleId = 'r-users' }; a2 = @{ resourceId = $script:GraphSp; appRoleId = 'r-members' }; a3 = @{ resourceId = $script:OtherSp; appRoleId = 'x' } }
        $r = Read-SIUpdaterWebGraphRoles -Graph $g.Invoke -PrincipalId $script:Web
        $r.State | Should -Be 'held'; $r.Ok | Should -BeTrue
        @($r.Held) | Should -Be @('GroupMember.Read.All', 'User.ReadBasic.All')
        @($r.Lines).Count | Should -Be 1
        @($r.Lines)[0] | Should -Match 'still holds the Microsoft Graph permission\(s\) GroupMember\.Read\.All, User\.ReadBasic\.All -- kept: SecurityInsight takes no right away'
        @($g.Calls | Where-Object { $_ -notlike 'GET *' }).Count | Should -Be 0
        @($g.Calls | Where-Object { $_ -notlike 'GET https://graph.microsoft.com/beta/*' }).Count | Should -Be 0 -Because 'every Graph call uses beta'
        $g.Held.Count | Should -Be 3
    }
    It 'none held = said, clean; a read that fails = NOT CHECKED (never clean); no principal = not checked' {
        $r = Read-SIUpdaterWebGraphRoles -Graph (New-Graph -Held @{ a3 = @{ resourceId = $script:OtherSp; appRoleId = 'x' } }).Invoke -PrincipalId $script:Web
        $r.State | Should -Be 'clean'; ($r.Lines -join ' ') | Should -Match 'holds no Microsoft Graph permission'
        $r = Read-SIUpdaterWebGraphRoles -Graph (New-Graph -Held @{} -ReadFails).Invoke -PrincipalId $script:Web
        $r.State | Should -Be 'not-checked'; $r.Ok | Should -BeFalse
        (Read-SIUpdaterWebGraphRoles -Graph { throw 'never called' } -PrincipalId 'not-a-guid').State | Should -Be 'not-checked'
    }
    It 'the step finds the web identity on the web app and says what it holds: no failure, no customer action, no write to the web app' {
        $app = @{ identity = @{ userAssignedIdentities = @{ '/subscriptions/s/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-si-web' = @{ clientId = 'cccccccc-0000-0000-0000-000000000001'; principalId = $script:Web } } } }
        $g = New-Graph -Held @{ a1 = @{ resourceId = $script:GraphSp; appRoleId = 'r-members' } }
        $global:SI_UpdaterFailures = [System.Collections.Generic.List[object]]::new()
        $script:Logged = [System.Collections.Generic.List[string]]::new()
        $r = Invoke-SIUpdaterWebGraphRolesStep -Arm { param($m, $p, $b) if ($m -ne 'GET') { throw "unexpected $m" }; $app }.GetNewClosure() -Graph $g.Invoke -WebAppId '/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/containerApps/ca-si-management' -Log { param($m) $script:Logged.Add($m) }
        $r.State | Should -Be 'held'
        @($global:SI_UpdaterFailures).Count | Should -Be 0
        ($script:Logged -join "`n") | Should -Match 'the web identity id-si-web still holds the Microsoft Graph permission\(s\) GroupMember\.Read\.All'
        ($script:Logged -join "`n") | Should -Not -Match 'WARNING'
        $script:Logged.Clear()
        Invoke-SIUpdaterWebGraphRolesStep -Arm { throw '403' } -Graph $g.Invoke -WebAppId '/x' -Log { param($m) $script:Logged.Add($m) } | Should -BeNullOrEmpty
        ($script:Logged -join "`n") | Should -Match 'could not be checked .* the update goes on'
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

