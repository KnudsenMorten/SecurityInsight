#Requires -Version 7.0
<#
    WHO ADMINISTERS THE DATABASE SERVER IS READ, AND SAID BEFORE THE WORK STARTS.

    Why: 2026-12-27, an install run again by a person who was neither the server's administrator nor in its admin group said
    "Until the admin group is set, you are the database's administrator" -- not true -- and stopped 12 minutes on, at the
    tables, with SQL's own "Login failed for user '<token-identified principal>'". The check before the install now reads the
    administrator, names it and gives the one command. Offline: the Azure and Graph calls are fake seams.
#>
BeforeAll {
    $env:SI_Setup_NewInstallNames = 'false'
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . ([IO.Path]::Combine($script:SIRoot, 'setup', '_shared', 'SI-GuidedInstall.ps1'))
    . ([IO.Path]::Combine($script:SIRoot, 'setup', '_shared', 'SI-GuidedInstallData.ps1'))
    $script:Me = 'aaaaaaaa-0000-0000-0000-000000000001'; $script:Grp = '99999999-8888-7777-6666-555555555555'
    function script:New-CheckCtx {
        param($Admin = @{ Sid = '11111111-2222-3333-4444-555555555555'; Login = 'id-si-dbinit'; PrincipalType = 'Application' }, [string]$Named = '',
              [string[]]$MyGroups = @(), [string[]]$Owners = @(), [hashtable]$Facts = @{}, [string[]]$Completed = @(), [switch]$Unreadable,
              [string[]]$DirRoles = @(), [string[]]$AppOwnerOf = @(), [switch]$AppUnreadable)
        $me = $script:Me
        $az = {
            param([string]$Command, [System.Collections.IDictionary]$Arguments)
            if ($Command -ne 'Get-SISqlServerEntraAdmin') { throw "unexpected call $Command" }
            if ($Unreadable) { throw 'HTTP Status: 503 (ServiceUnavailable)' }
            if ($Admin) { [pscustomobject]$Admin }
        }.GetNewClosure()
        $graph = {
            param($Method, $Uri, $Body, $Token)
            if ($Method -ne 'GET') { throw "the check may only read: $Method" }
            if ($Uri -match '/me/transitiveMemberOf/microsoft\.graph\.directoryRole') { return [pscustomobject]@{ value = @($DirRoles | ForEach-Object { [pscustomobject]@{ roleTemplateId = $_ } }) } }
            if ($Uri -match '/beta/(applications|servicePrincipals)\(appId=') { $k = $Matches[1]; if ($AppUnreadable) { throw 'HTTP 403' }; return [pscustomobject]@{ id = 'o-1'; displayName = 'SecurityInsight'; owners = @(if ($AppOwnerOf -contains $k) { [pscustomobject]@{ id = $me } }) } }
            if ($Uri -match '/me/transitiveMemberOf') { return [pscustomobject]@{ value = @($MyGroups | ForEach-Object { [pscustomobject]@{ id = $_ } }) } }
            if ($Uri -match '/owners') { return [pscustomobject]@{ value = @($Owners | ForEach-Object { [pscustomobject]@{ id = $_ } }) } }
            if ($Uri -match '/groups\?') { return [pscustomobject]@{ value = @(if ($Named) { [pscustomobject]@{ id = $Named; displayName = 'grp-si-sql-admins'; isAssignableToRole = $true } }) } }
            throw "unexpected $Uri"
        }.GetNewClosure()
        $f = @{ accountType = 'User'; account = 'person@example.com'; userObjectId = $script:Me; sqlServerExisted = $true }
        foreach ($k in $Facts.Keys) { $f[$k] = $Facts[$k] }
        @{
            Facts = $f; State = @{ completed = $Completed }
            Names = [pscustomobject]@{ SqlServer = 'sql-x'; ResourceGroup = 'rg-x' }
            Values = @{ subscriptionId = '00000000-0000-0000-0000-000000000009'; sqlAdminGroupId = ''; sqlLocation = 'northeurope'; webApp = $true }
            Seams = @{ Az = $az; Graph = $graph; Token = { param($r) 't' }; Sleep = { param($s) }; Print = { param($Text, $Color) } }
            ScriptLog = (New-Object System.Collections.Generic.List[object]); ResumeCommand = './setup/Install-SecurityInsight.ps1 -Resume'
        }
    }
    $script:Step = (Get-SIInstallDataStepTable)['preflight-sql-region']
}

Describe 'the check before the install: can this person open the databases of a server that is there' -Tag 'none' {
    It 'an administrator that is somebody else stops the install before anything is changed: named, with the one command' {
        $err = $null; try { & $script:Step (New-CheckCtx) } catch { $err = $_ }
        $err | Should -Not -BeNullOrEmpty
        $err.Exception.Message | Should -Match 'its administrator is id-si-dbinit, and you are not in the group'
        $err.Exception.Message | Should -Match 'Nothing was changed'
        $a = $err.Exception.Data['SIInstallAction']
        $a.command | Should -Match '^\./setup/Set-SISqlAdminGroup\.ps1 -SqlServerName sql-x -ResourceGroupName rg-x '
        $a.command | Should -Match ('-MemberObjectIds ' + $script:Me)
    }
    It 'the tables are done already: said, never a stop' {
        $r = & $script:Step (New-CheckCtx -Completed 'pro-sql', 'pro-schema')
        $r.State | Should -Be 'warning'; $r.Message | Should -Match 'id-si-dbinit'
    }
    It 'let in: <Name>' -TestCases @(
        @{ Name = 'the person is the administrator'; A = @{ Admin = @{ Sid = 'aaaaaaaa-0000-0000-0000-000000000001'; Login = 'me'; PrincipalType = 'User' } } }
        @{ Name = 'a member of the administrating group'; A = @{ Admin = @{ Sid = '99999999-8888-7777-6666-555555555555'; Login = 'g'; PrincipalType = 'Group' }; MyGroups = '99999999-8888-7777-6666-555555555555' } }
        @{ Name = 'a group whose kind the server does not say'; A = @{ Admin = @{ Sid = '99999999-8888-7777-6666-555555555555'; Login = 'g'; PrincipalType = '' }; MyGroups = '99999999-8888-7777-6666-555555555555' } }
        @{ Name = 'a member of the install''s own group, which the database step makes the administrator'; A = @{ Named = '99999999-8888-7777-6666-555555555555'; MyGroups = '99999999-8888-7777-6666-555555555555' } }
        @{ Name = 'an owner of the group'; A = @{ Named = '99999999-8888-7777-6666-555555555555'; Owners = 'aaaaaaaa-0000-0000-0000-000000000001' } }
        @{ Name = 'a directory administrator, who makes the group'; A = @{ Facts = @{ isDirectoryAdmin = $true } } }
        @{ Name = 'an install that runs as an application'; A = @{ Facts = @{ accountType = 'ServicePrincipal' } } }
        @{ Name = 'a server that could not be read: the database step says it'; A = @{ Unreadable = $true } }
    ) {
        $r = & $script:Step (New-CheckCtx @A)
        $r.State | Should -Be 'ok'; $r.Message | Should -Be 'The database server sql-x already exists.'
    }
}

Describe 'an install begun by somebody else: the sign-in registration is checked at the start too (#1863)' {
    BeforeAll {
        $script:Mine = @{ Admin = @{ Sid = $script:Me; Login = 'me'; PrincipalType = 'User' } }
        $script:App = @{ webAppId = '7d167094-93b1-4646-979f-b2e70a73a42d'; userPrincipalName = 'person@example.com' }
        function script:Get-StepError($Ctx) { try { $null = & $script:Step $Ctx; $null } catch { $_ } }
    }
    It 'not an owner: stops before anything is changed, with the one step in both places' {
        $m = $script:Mine; $e = Get-StepError (New-CheckCtx @m -Facts $script:App)
        $e.Exception.Message | Should -Match 'not an owner of the web app''s sign-in registration "SecurityInsight".*Nothing was changed'
        $e.Exception.Data['SIInstallAction'].text | Should -Match 'adds you \(person@example\.com\) as an owner.*App registrations > SecurityInsight > Owners, and Enterprise applications > SecurityInsight > Owners'
    }
    It 'an owner of the registration only is not enough: setup changes the enterprise application too' {
        $m = $script:Mine; Get-StepError (New-CheckCtx @m -Facts $script:App -AppOwnerOf 'applications') | Should -Not -BeNullOrEmpty
    }
    It 'the database AND the registration: both said at once, with both steps' {
        $e = Get-StepError (New-CheckCtx -Facts $script:App -Completed 'pro-schema')
        $e.Exception.Message | Should -Match 'id-si-dbinit.*and you are not an owner of the web app'
        $a = $e.Exception.Data['SIInstallAction']; $a.text | Should -Match '^1\. .*Owners.* 2\. '; $a.command | Should -Match 'Set-SISqlAdminGroup'
    }
    It 'goes on: <Name>' -TestCases @(
        @{ Name = 'an owner of both'; A = @{ AppOwnerOf = 'applications', 'servicePrincipals' } }
        @{ Name = 'an Application Administrator'; A = @{ DirRoles = '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3' } }
        @{ Name = 'the web app step is done and no new version waits for it'; A = @{ Completed = 'web-app' } }
        @{ Name = 'it could not be read: the step itself says it'; A = @{ AppUnreadable = $true } }
    ) { $m = $script:Mine; Get-StepError (New-CheckCtx @m @A -Facts $script:App) | Should -BeNullOrEmpty }
}

Describe 'the person who goes on with an install gets the temporary vault access too' {
    It 'what is missing is given with its mark; what is there is left' {
        $made = New-Object System.Collections.Generic.List[string]
        $c = New-CheckCtx -Facts @{ keyVaultId = '/x/vaults/kv' }
        $c.Seams.Now = { [datetime]'2026-12-27' }
        $c.Seams.Az = { param([string]$Command, $Arguments) if ($Command -like 'Get-*') { if ($Arguments.RoleDefinitionName -eq 'Key Vault Crypto Officer') { [pscustomobject]@{ Scope = '/x/vaults/kv' } } } else { $made.Add(('{0}|{1}' -f $Arguments.RoleDefinitionName, $Arguments.ObjectId)) } }.GetNewClosure()
        Set-SIInstallKvAccess -Ctx $c
        @($made) | Should -Be @('Key Vault Secrets Officer|' + $script:Me)
        $c.Facts['kvOfficerGrantedAt'] | Should -Not -BeNullOrEmpty; $c.Facts['kvCryptoOfficerGrantedAt'] | Should -BeNullOrEmpty
    }
    It 'the end takes back only what setup gave the person who finishes; anybody else''s is named and stays, and so does a right a person already had' {
        $w = @{ Rows = @([pscustomobject]@{ Scope = '/x/vaults/kv'; ObjectId = 'first'; ObjectType = 'User'; RoleAssignmentId = 'ra-first'; Description = $script:SIInstallKvOfficerMark },
                         [pscustomobject]@{ Scope = '/x/vaults/kv'; ObjectId = $script:Me; ObjectType = 'User'; RoleAssignmentId = 'ra-own'; Description = 'my own' },
                         [pscustomobject]@{ Scope = '/x/vaults/kv'; ObjectId = $script:Me; ObjectType = 'User'; RoleAssignmentId = 'ra-mine'; Description = $script:SIInstallKvOfficerMark },
                         [pscustomobject]@{ Scope = '/x/vaults/kv'; ObjectId = 'app'; ObjectType = 'ServicePrincipal'; RoleAssignmentId = 'ra-app'; Description = $script:SIInstallKvOfficerMark },
                         [pscustomobject]@{ Scope = '/x'; ObjectId = 'other'; ObjectType = 'User'; RoleAssignmentId = 'ra-wide'; Description = $script:SIInstallKvOfficerMark }); Gone = @() }
        $c = New-CheckCtx -Facts @{ keyVaultId = '/x/vaults/kv'; kvOfficerGrantedAt = '2026-12-27T10:00:00Z' }
        $c.Seams.Az = { param([string]$Command, $Arguments)
            if ($Command -like 'Get-*') { if ($Arguments.RoleDefinitionName -eq 'Key Vault Secrets Officer') { $w.Rows | Where-Object RoleAssignmentId -notin $w.Gone } } else { $w.Gone += $Arguments.RoleAssignmentId } }.GetNewClosure()
        $said = New-Object System.Collections.Generic.List[string]; $c.Seams.Print = { param($Text, $Color) $said.Add($Text) }.GetNewClosure()
        Complete-SIInstallKvOfficer -Ctx $c | Should -BeNullOrEmpty
        ($said -join ' ') | Should -Match 'given by setup to somebody else too \(User first, ServicePrincipal app\)\. It stays'
        @($w.Gone) | Should -Be @('ra-mine'); $c.Facts['kvOfficerGrantedAt'] | Should -BeNullOrEmpty
    }
    It 'a read that fails is said, nothing is removed, and the record stays for the next run' {
        $c = New-CheckCtx -Facts @{ keyVaultId = '/x/vaults/kv'; kvOfficerGrantedAt = '2026-12-27T10:00:00Z' }
        $c.Seams.Az = { param([string]$Command, $Arguments) if ($Command -notlike 'Get-*') { throw 'nothing may be removed' }; if ([string]$Arguments.ErrorAction -ne 'Stop') { return }; throw 'HTTP 403 AuthorizationFailed' }
        Complete-SIInstallKvOfficer -Ctx $c | Should -Match 'could not be read \(HTTP 403 AuthorizationFailed\)'
        $c.Facts['kvOfficerGrantedAt'] | Should -Not -BeNullOrEmpty
    }
    It 'a resume gives it before the steps that use the vault, and never stops on it' {
        $t = [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'setup', '_shared', 'SI-GuidedInstall.ps1'))
        $t | Should -Match '(?s)if \(\$Resume\) \{.*?Invoke-SIInstallVaultShape.*?try \{ Set-SIInstallKvAccess -Ctx \$ctx \} catch'
    }
}

Describe 'the administrator is read, never assumed' {
    It '<Want>' -TestCases @(
        @{ A = @{}; Want = 'the database''s administrator is id-si-dbinit, not you' }
        @{ A = @{ Admin = @{ Sid = 'aaaaaaaa-0000-0000-0000-000000000001'; Login = 'me'; PrincipalType = 'User' } }; Want = 'you are the database''s administrator' }
        @{ A = @{ Admin = $null }; Want = 'the server has no administrator' }
        @{ A = @{ Unreadable = $true }; Want = 'the server keeps the administrator it has (it could not be read)' }
    ) {
        Get-SIInstallSqlAdminNowText -Ctx (New-CheckCtx @A) | Should -BeExactly $Want
    }
}
