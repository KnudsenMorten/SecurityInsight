#Requires -Version 7.0
<#
    THE INVARDIA SUPPORT APP NEVER ADMINISTERS THE DATABASE (framework SQLADMIN-SUPPORT-NEVER-1, 3.1.99).

    An install -- new, or run again -- makes whoever runs it a member of the SQL admin group and, while its database steps
    run, the server's administrator. So it is refused as the Support app BEFORE anything is created, at all three doors
    (the launcher, the installer, the guided install's sign-in step), and the admin group script never adds the app.
    The updater's read says it when the app holds the database anyway: the server's own administrator, or PIM for Groups.
    Offline. (The other suites open the closed path with the seam SupportAppInstall; here it is closed, as in the product.)
#>
BeforeAll {
    $env:SI_Setup_NewInstallNames = 'false'
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    foreach ($f in 'SI-GuidedInstall.ps1', 'SI-GuidedInstallData.ps1', 'SI-GroupMemberAdd.ps1', 'SI-SupportGroupStanding.ps1', 'SI-SupportStandingUpdate.ps1') {
        . ([IO.Path]::Combine($script:SIRoot, 'setup', '_shared', $f))
    }
    # the Pro install steps are a Pro part (PUB-6): loaded through the ONE seam, only where they are
    . ([IO.Path]::Combine($script:SIRoot, 'engine', '_shared', 'SI-ProParts.ps1'))
    $proLib = Get-SIProPartPath -Root $script:SIRoot -Name 'install.pro'; if ($proLib) { . $proLib }
    $script:Tid = '11111111-1111-1111-1111-111111111111'; $script:Sub = '22222222-2222-2222-2222-222222222222'
    $script:App = '11111111-2222-3333-4444-555555555555'; $script:Gid = '99999999-8888-7777-6666-555555555555'
    function script:New-RefuseCtx([string]$Type = 'ServicePrincipal', [string]$Method = '', [string]$SupportAppId = '', [hashtable]$Seams = @{}) {
        @{ Facts = @{ accountType = $Type; account = $script:App; signInMethod = $Method }; Values = @{ supportAppId = $SupportAppId; subscriptionId = $script:Sub }
           Names = [pscustomobject]@{ SqlServer = 'sql-x'; ResourceGroup = 'rg-x' }; Seams = $Seams; ResumeCommand = './setup/Install-SecurityInsight.ps1 -Resume' }
    }
}

Describe 'an install as the Invardia Support app is refused' -Tag 'none' {
    It 'the Support session''s sign-in and the recorded Support app are refused; a person and another application are not' {
        Get-SIInstallSupportAppRefusal -Ctx (New-RefuseCtx -Method 'Support') | Should -Match '^SecurityInsight cannot be installed as the Invardia Support app'
        Get-SIInstallSupportAppRefusal -Ctx (New-RefuseCtx -Method 'Handoff' -SupportAppId $script:App) | Should -Match 'Nothing was created or changed'
        Get-SIInstallSupportAppRefusal -Ctx (New-RefuseCtx -Type 'User' -SupportAppId $script:App) | Should -Be ''
        Get-SIInstallSupportAppRefusal -Ctx (New-RefuseCtx -Method 'Handoff') | Should -Be ''
    }
    It 'the step that makes the installing application the server''s administrator refuses too: not one Azure call' {
        $calls = New-Object System.Collections.Generic.List[string]
        $ctx = New-RefuseCtx -Method 'Support' -Seams @{ Az = { param($c, $a) $calls.Add($c) }.GetNewClosure(); Sleep = { param($s) }; Print = { param($t, $c) } }
        { Set-SIInstallSqlAppAdmin -Ctx $ctx } | Should -Throw -ExpectedMessage '*cannot be installed as the Invardia Support app*'
        $calls.Count | Should -Be 0
    }
    It 'the guided install stops at the sign-in step, right after it knows who signed in, before the next fact is read' {
        $t = [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'setup', '_shared', 'SI-GuidedInstall.ps1'))
        $t | Should -Match "(?s)Facts\['signInMethod'\] = [^\n]*\n[^\n]*\n[^\n]*Get-SIInstallSupportAppRefusal -Ctx \`$ctx[^\n]*\n\s+if \(\`$supNo\) \{ throw"
    }
    It 'the installer refuses -ViaSupportApp with exit 3 and one plain line, before it asks for a support session' {
        $f = [IO.Path]::Combine($script:SIRoot, 'setup', 'Install-SecurityInsight.ps1')
        $global:LASTEXITCODE = 0
        $out = @(& $f -TenantId $script:Tid -SubscriptionId $script:Sub -ViaSupportApp 6>&1 | ForEach-Object { "$_" }) -join "`n"
        $LASTEXITCODE | Should -Be 3
        $out | Should -Match 'cannot be installed as the Invardia Support app.*Run it signed in as a person.*Nothing was created or changed'
    }
    It 'the launcher refuses -ViaSupportApp, and a sign-in that turns out to be the Support app''s, before any package is asked for' {
        $f = [IO.Path]::Combine($script:SIRoot, 'setup', 'Install-SecurityInsight.Launcher.ps1')
        $rec = New-Object System.Collections.Generic.List[string]
        $seams = @{ CodeRoot = $script:SIRoot; TempRoot = "$TestDrive"; NoteDir = "$TestDrive"
                    SignIn = { param($t, $s) $rec.Add('signin'); [pscustomobject]@{ TenantId = '11111111-1111-1111-1111-111111111111'; Account = '11111111-2222-3333-4444-555555555555'; Token = 'tok'; SignInMethod = 'Support' } }.GetNewClosure()
                    GetPackage = { param($u, $t) $rec.Add('ask'); throw 'never asked' }.GetNewClosure(); Download = { $rec.Add('download') }.GetNewClosure(); RunInstaller = { $rec.Add('run'); 0 }.GetNewClosure() }
        $global:LASTEXITCODE = 0
        $out = @(& $f -TenantId $script:Tid -SubscriptionId $script:Sub -ViaSupportApp -LauncherSeams $seams 6>&1 | ForEach-Object { "$_" }) -join "`n"
        $LASTEXITCODE | Should -Be 3; $out | Should -Match 'cannot be installed as the Invardia Support app'; $rec.Count | Should -Be 0
        $global:LASTEXITCODE = 0
        $out = @(& $f -TenantId $script:Tid -SubscriptionId $script:Sub -LauncherSeams $seams 6>&1 | ForEach-Object { "$_" }) -join "`n"
        $LASTEXITCODE | Should -Be 3; $out | Should -Match 'cannot be installed as the Invardia Support app'; @($rec) | Should -Be @('signin')
    }
    It 'the way past the refusal works in a test session only' {
        foreach ($rel in 'setup/_shared/SI-GuidedInstallData.ps1', 'setup/Install-SecurityInsight.ps1', 'setup/Install-SecurityInsight.Launcher.ps1') {
            foreach ($l in @([IO.File]::ReadAllLines([IO.Path]::Combine($script:SIRoot, $rel)) | Where-Object { $_ -match "\[?'SupportAppInstall'" })) { $l | Should -Match 'Get-Module -Name Pester' -Because $rel }
        }
    }
}

Describe 'the SQL admin group never gets the Support app' {
    It 'L4: let in by its APPLICATION ID only (the session''s and the install''s recorded one), over Graph /beta; Invardia''s name only ever REFUSES; unreadable = $null' {
        $script:Seen = [System.Collections.Generic.List[string]]::new()
        $g = { param($m, $u, $b)
            $script:Seen.Add($u)
            if ($u -match '/sp-id\?') { return [pscustomobject]@{ id = 'sp-id'; appId = '11111111-2222-3333-4444-555555555555'; displayName = 'some-app' } }
            if ($u -match '/sp-name\?') { return [pscustomobject]@{ id = 'sp-name'; appId = 'x'; displayName = 'invardia-support-app' } }
            if ($u -match '/sp-other\?') { return [pscustomobject]@{ id = 'sp-other'; appId = 'y'; displayName = 'id-si-dbinit' } }
            if ($u -match '/person\?') { throw "Request_ResourceNotFound: Resource 'person' does not exist (404)" }
            throw 'Authorization_RequestDenied (403)' }
        Test-SISupportAppPrincipal -Graph $g -ObjectId 'sp-id' -SupportAppId $script:App | Should -BeTrue
        Test-SISupportAppPrincipal -Graph $g -ObjectId 'sp-id' | Should -BeFalse
        Test-SISupportAppPrincipal -Graph $g -ObjectId 'sp-name' | Should -BeTrue -Because 'Invardia''s display name is an extra refuse-only signal (fails closed)'
        # re-review M2: the four states the carry-over decides on
        Get-SISupportAppPrincipalState -Graph $g -ObjectId 'sp-id' | Should -Be 'unknown-sp' -Because 'no Support app id known: an application is never taken as not-the-Support-app'
        Get-SISupportAppPrincipalState -Graph $g -ObjectId 'sp-other' -SupportAppId $script:App | Should -Be 'not-support'
        Get-SISupportAppPrincipalState -Graph $g -ObjectId 'sp-id' -SupportAppId $script:App | Should -Be 'support'
        Get-SISupportAppPrincipalState -Graph $g -ObjectId 'sp-name' -SupportAppId $script:App | Should -Be 'support'
        Get-SISupportAppPrincipalState -Graph $g -ObjectId 'person' | Should -Be 'not-sp'
        Get-SISupportAppPrincipalState -Graph $g -ObjectId 'denied' | Should -Be 'unreadable'
        Test-SISupportAppPrincipal -Graph $g -ObjectId 'sp-id' -SupportAppId @('aaaaaaaa-0000-0000-0000-000000000000', $script:App.ToUpperInvariant()) | Should -BeTrue -Because 'the recorded id, any case'
        Test-SISupportAppPrincipal -Graph $g -ObjectId 'sp-other' -SupportAppId $script:App | Should -BeFalse
        Test-SISupportAppPrincipal -Graph $g -ObjectId 'person' | Should -BeFalse
        Test-SISupportAppPrincipal -Graph $g -ObjectId 'denied' | Should -BeNullOrEmpty
        @($script:Seen | Where-Object { $_ -notmatch '^https://graph\.microsoft\.com/beta/servicePrincipals/' }) | Should -BeNullOrEmpty -Because 'GRAPH-BETA-1'
    }
    It 'L4 WIRING: an unreadable answer REFUSES (no member added, the current admin not carried); the install''s recorded id is taken with the session''s' {
        $t = [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'setup', 'Set-SISqlAdminGroup.ps1'))
        $t | Should -Match '\[string\[\]\]\$SupportAppId = @\(\)'
        $t | Should -Match '\$siSupIds = @\(@\(\$siSupApp\) \+ @\(\$SupportAppId\)'
        $t | Should -Match 'if \(\$null -eq \$isSup\) \{ throw '
        $t | Should -Match 'if \(\$siCurSt -eq ''unreadable''\) \{ throw '
        $t | Should -Not -Match '-SupportAppId \$siSupApp\b'
        # re-review M2: the current admin is carried over only when it is KNOWN not to be the Support app (a person, a group, an application
        # whose id is known and not the Support app's) -- an application with no Support app id known is refused unless confirmed by name
        $t | Should -Match '\[string\]\$ConfirmCurrentAdmin = '''''
        $t | Should -Match '-notin ''not-sp'', ''not-support''\)'
        $t | Should -Match 'if \(\$siCurSt -eq ''unknown-sp''\) \{'
        $t | Should -Match 'ConfirmCurrentAdmin"\.Trim\(\) -ieq'
        $t.IndexOf('if ($siCurSt -eq ''unknown-sp'')') | Should -BeLessThan $t.IndexOf('elseif ($curObj) { $want.Add([string]$curObj) }')
        # the published example names -SupportAppId
        [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'release', 'Build-SISupportScripts.ps1')) | Should -Match "Name = 'Set-SISqlAdminGroup'.*\r?\n.*\r?\n\s*Example = '[^']*-SupportAppId <"
    }
    It 'WIRING: the script asks before the first member is added, and never carries a Support app over from the server' {
        $t = [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'setup', 'Set-SISqlAdminGroup.ps1'))
        $ask = $t.IndexOf('it is never a member of the SQL admin group'); $add = $t.IndexOf('foreach ($m in $want) {')
        $ask | Should -BeGreaterThan 0; $add | Should -BeGreaterThan $ask
        $t.IndexOf('so it is not carried over') | Should -BeLessThan $t.IndexOf('elseif ($curObj) { $want.Add([string]$curObj) }')
    }
}

Describe 'the updater says it when the Support app holds the database' {
    BeforeAll {
        $script:Off = [pscustomobject]@{ State = 'off'; Run = 'r'; Why = '' }
        function script:Invoke-HoldCheck([string]$AdminSid = '', $Pim = @(), [switch]$PimDenied) {
            $denied = [bool]$PimDenied
            $writes = New-Object System.Collections.Generic.List[object]
            $store = [pscustomobject]@{ Invoke = { param($Sql, $P, $Mode) if ($Mode -eq 'nonquery') { $writes.Add($P); return }; , @([pscustomobject]@{ SupportApp = '11111111-2222-3333-4444-555555555555'; Cutover = ''; JobRow = '' }) }.GetNewClosure() }
            $graph = { param($m, $u, $b)
                if ($u -match 'servicePrincipals\?') { return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'sp-support' }) } }
                if ($u -match 'checkMemberGroups|/owners\?|ownedObjects') { return [pscustomobject]@{ value = @() } }
                if ($u -match 'privilegedAccess/group/') { if ($denied) { throw 'Forbidden (403)' }; return [pscustomobject]@{ value = @($(if ($u -match '/eligibilitySchedules\?') { $Pim })) } }
                throw "unexpected $u" }.GetNewClosure()
            Invoke-SISupportStandingCheck -Store $store -Graph $graph -ClientId $script:App -GroupId $script:Gid -GroupName 'grp-si-sql-admins' -ServerAdminSid $AdminSid
        }
    }
    It 'the Support app itself the server''s administrator (its client id or its object id) = missing, and the line names the way out' {
        foreach ($sid in $script:App.ToUpperInvariant(), 'sp-support') {
            $v = Invoke-HoldCheck -AdminSid $sid -PimDenied
            $v.State | Should -Be 'missing'
            ($v.Lines -join "`n") | Should -Match 'ITSELF is the database server''s Entra administrator.*Set-SISqlAdminGroup\.ps1 signed in as a person'
            ($v.Lines -join "`n") | Should -Not -Match 'still a STANDING member'
        }
        (Invoke-HoldCheck -AdminSid $script:Gid -PimDenied).State | Should -Not -Be 'missing'
    }
    It 'an eligibility through PIM for Groups = missing; refused by Graph = said as not read, never as nothing held' {
        $v = Invoke-HoldCheck -Pim ([pscustomobject]@{ id = 'e1'; principalId = 'sp-support'; accessId = 'member' })
        $v.State | Should -Be 'missing'; ($v.Lines -join "`n") | Should -Match 'PIM-for-Groups eligibility as member of grp-si-sql-admins'
        $r = Resolve-SISupportStandingState -Job $script:Off -Member $false -Owner $false -PimRead $false -Prior ''
        $r.State | Should -Be 'unknown'; $r.Hold | Should -Be 'owners-ok, pim-unread'
        (Resolve-SISupportStandingState -Job $script:Off -Member $false -Owner $false -PimRead $true -Prior '').State | Should -Be 'ok'
    }
}
