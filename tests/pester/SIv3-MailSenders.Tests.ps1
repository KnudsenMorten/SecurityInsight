#Requires -Version 5.1
<#
    WHO MAY SEND MAIL AS THE SHARED MAILBOX is decided by the JOB, never by the identity's name.

    setup\Set-SIMail.ps1 gives Exchange's scoped Application Mail.Send only to the identities the jobs that send mail sign in
    as. Everything else in the resource group is named and gets nothing; a list that cannot be read stops the run. The script is
    published as one file, so it carries the rule itself: these tests hold it equal to the identity move's role table
    (SI-IdentityMove.ps1, MailSender) and to the approved rights list, and fail when an identity or a job has no answer.
    Offline: no Azure, no Graph, no Exchange.
#>
BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    if ($env:SI_TEST_ROOT) { $script:Root = $env:SI_TEST_ROOT }
    . (Join-Path $script:Root 'setup\Set-SIMail.ps1') -LoadFunctionsOnly
    . (Join-Path $script:Root 'engine\_shared\SI-ProParts.ps1')
    # the approved rights list ships in the Pro package only; Set-SIMail.ps1 itself never reads it
    $rl = Get-SIProPartPath -Root $script:Root -Name 'rights.list'
    $script:Rights = if ($rl) { [IO.File]::ReadAllText($rl) | ConvertFrom-Json } else { $null }
    function script:New-Id { param([string]$Name) [pscustomobject]@{ name = $Name; properties = [pscustomobject]@{ principalId = "p-$Name"; clientId = "c-$Name" } } }
    function script:New-Job {
        param([string]$Name, [string[]]$Ids, [string]$Var, [string]$Client, [hashtable]$Tags = @{})
        $ua = [ordered]@{}; foreach ($i in $Ids) { $ua["/subscriptions/s/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$i"] = [pscustomobject]@{ principalId = "p-$i"; clientId = "c-$i" } }
        $env = @([pscustomobject]@{ name = 'X'; value = '1' }); if ($Var) { $env += [pscustomobject]@{ name = $Var; value = $Client } }
        [pscustomobject]@{ name = $Name; tags = [pscustomobject]$Tags; identity = [pscustomobject]@{ type = 'UserAssigned'; userAssignedIdentities = [pscustomobject]$ua }
                           properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ env = $env }) } } }
    }
}

Describe 'only the identities of the jobs that send mail get the right' -Tag 'none' {
    It 'an install as shipped: the engine''s and the updater''s identity, and nobody else -- the support read identity gets nothing' {
        $ids = 'id-si-engine', 'id-si-updater', 'id-si-web', 'id-si-mcp', 'id-si-tagging', 'id-si-dbinit', 'id-si-sql', 'id-si-keys', 'id-si-support-read'
        $jobs = @(
            (New-Job 'caj-si-close-loop-mail' @('id-si-engine') 'SI_UAMI_CLIENTID' 'c-id-si-engine')
            (New-Job 'caj-si-risk-analysis-detailed' @('id-si-engine') 'SI_UAMI_CLIENTID' 'c-id-si-engine')
            (New-Job 'caj-si-updater' @('id-si-updater') 'SI_UPDATER_CLIENT_ID' 'c-id-si-updater')
            (New-Job 'caj-si-asset-tagging' @('id-si-tagging') 'SI_UAMI_CLIENTID' 'c-id-si-tagging')
            (New-Job 'caj-si-dbinit' @('id-si-dbinit', 'id-si-engine'))
            (New-Job 'caj-si-support-query' @('id-si-support-read') 'SI_SQ_CLIENT_ID' 'c-id-si-support-read'))
        $r = Resolve-SIMailSenders -Jobs $jobs -Identities @($ids | ForEach-Object { New-Id $_ })
        @($r.Senders.Name | Sort-Object) | Should -Be @('id-si-engine', 'id-si-updater')
        @($r.Skipped.Name) | Should -Contain 'id-si-support-read'
        @($r.Skipped).Count | Should -Be 7 -Because 'every identity that gets nothing is named'
        @($r.Skipped | Where-Object Name -eq 'id-si-support-read')[0].Why | Should -BeLike '*caj-si-support-query*'
        @($r.Unresolved).Count | Should -Be 0
    }
    It 'decided by the job: any identity name works, and a new identity without a job that sends mail gets nothing' {
        $jobs = @((New-Job 'caj-si-asset-datasync' @('uami-of-their-own') 'SI_UAMI_CLIENTID' 'c-uami-of-their-own'), (New-Job 'caj-si-something-new' @('id-si-engine-two') 'SI_UAMI_CLIENTID' 'c-id-si-engine-two'))
        $r = Resolve-SIMailSenders -Jobs $jobs -Identities @((New-Id 'uami-of-their-own'), (New-Id 'id-si-engine-two'), (New-Id 'id-si-engine'))
        @($r.Senders.Name) | Should -Be @('uami-of-their-own')
        @($r.Skipped.Name | Sort-Object) | Should -Be @('id-si-engine', 'id-si-engine-two')
    }
    It 'during an identity move the identity the job signs in as decides, not the first one attached' {
        $r = Resolve-SIMailSenders -Jobs @(New-Job 'caj-si-flow' @('old-one', 'id-si-engine') 'SI_UAMI_ClientId' 'c-id-si-engine') -Identities @((New-Id 'old-one'), (New-Id 'id-si-engine'))
        @($r.Senders.Name) | Should -Be @('id-si-engine')
    }
    It 'a one-time support job copied from an engine job is no sender' {
        $r = Resolve-SIMailSenders -Jobs @(New-Job 'caj-si-asset-datasync' @('id-si-sql') 'SI_UAMI_CLIENTID' 'c-id-si-sql' @{ 'si-one-time-job' = 'supportsql' }) -Identities @(New-Id 'id-si-sql')
        @($r.Senders).Count | Should -Be 0
    }
    It 'a job that sends mail whose identity cannot be told is named, never guessed' {
        $r = Resolve-SIMailSenders -Jobs @((New-Job 'caj-si-flow' @('a', 'b')), (New-Job 'caj-si-updater' @('u') 'SI_UPDATER_CLIENT_ID' 'c-somebody-else'))
        @($r.Senders).Count | Should -Be 0
        @($r.Unresolved).Count | Should -Be 2
        $r.Unresolved[1] | Should -BeLike 'caj-si-updater*-IdentityObjectId*'
        $r.Roles.updater | Should -BeFalse
    }
    It 'every job that sends mail still can: Risk Analysis with its workers, the collectors'' parts, both ServiceNow jobs' {
        foreach ($n in 'risk-analysis', 'risk-analysis-detailed', 'ra-mine', 'raworker-detailed', 'close-loop-mail', 'asset-datasync', 'asset-cmdb', 'asset-cmdb-sql', 'asset-vulnerabilities', 'asset-vulns-servicenow', 'data-out', 'flow', 'identity-worker', 'endpoint-producer', 'updater') {
            Get-SIMailJobDecision -Job (New-Job "caj-si-$n") | Should -Be 'sends' -Because $n
        }
        foreach ($n in 'support-query', 'support-query-abc12', 'supportsql', 'dbinit', 'asset-tagging', 'updater-wake') { Get-SIMailJobDecision -Job (New-Job "caj-si-$n") | Should -Not -Be 'sends' -Because $n }
        Get-SIMailJobDecision -Job (New-Job 'their-own-job') | Should -Be 'unknown'
    }
}

Describe 'nothing is added without a decision' {
    It 'every identity of the approved rights list has an answer, and the same one' {
        if (-not $script:Rights) { Set-ItResult -Skipped -Because 'this copy (Community) does not carry the rights list'; return }
        $d = Get-SIMailIdentityDecisions
        foreach ($i in $script:Rights.identities) {
            $d.Contains([string]$i.role) | Should -BeTrue -Because "the identity '$($i.role)' needs a yes or no in Get-SIMailIdentityDecisions (setup\Set-SIMail.ps1)"
            $listed = [bool]@($i.rights | Where-Object { [string]$_.kind -eq 'exchange-rbac' -and [string]$_.value -like 'Application Mail.Send*' }).Count
            $d[[string]$i.role] | Should -Be $listed -Because "the rights list decides for '$($i.role)'"
        }
        # .Count, not .Keys: one of the roles is called 'keys', and $d.Keys then answers that role's value
        $d.Count | Should -Be @($script:Rights.identities).Count
    }
    It 'the identity move''s role table says the same' {
        $src = [IO.File]::ReadAllText((Join-Path $script:Root 'setup\_shared\SI-IdentityMove.ps1'))
        $rows = [regex]::Matches($src, '(?m)^\s+(engine|web|mcp|updater|tagging)\s+= @\{ Standard = .*MailSender = \$(true|false) \}')
        $rows.Count | Should -Be 5
        $d = Get-SIMailIdentityDecisions
        foreach ($m in $rows) { $d[$m.Groups[1].Value] | Should -Be ($m.Groups[2].Value -eq 'true') -Because $m.Groups[1].Value }
    }
    It 'every job of the shipped job map has an answer' {
        $d = Get-SIMailJobDecisions
        foreach ($j in ([IO.File]::ReadAllText((Join-Path $script:Root 'config\job-flow.locked.json')) | ConvertFrom-Json).jobs) {
            $d.Contains([string]$j.key) | Should -BeTrue -Because "the job '$($j.key)' needs a yes or no in Get-SIMailJobDecisions (setup\Set-SIMail.ps1)"
        }
    }
}

Describe 'grants that are too many are named, never removed here' {
    It 'names the identity, the right, the scope and why it is unused; a sender and another mailbox''s scope are left out' {
        $sps = @([pscustomobject]@{ AppId = 'app-e'; ObjectId = 'p-id-si-engine'; DisplayName = 'SecurityInsight - id-si-engine' }, [pscustomobject]@{ AppId = 'app-s'; ObjectId = 'p-id-si-support-read'; DisplayName = 'SecurityInsight - id-si-support-read' })
        $scopes = @([pscustomobject]@{ Name = 'S1'; RecipientFilter = "PrimarySmtpAddress -eq 'si@contoso.example'" }, [pscustomobject]@{ Name = 'S2'; RecipientFilter = "PrimarySmtpAddress -eq 'other@contoso.example'" })
        $as = @(
            [pscustomobject]@{ Name = 'a1'; Role = 'Application Mail.Send'; App = 'app-e'; CustomResourceScope = 'S1' }
            [pscustomobject]@{ Name = 'a2'; Role = 'Application Mail.Send'; App = 'app-s'; CustomResourceScope = 'S1' }
            [pscustomobject]@{ Name = 'a3'; Role = 'Application Mail.Send'; App = 'app-s'; CustomResourceScope = 'S2' }
            [pscustomobject]@{ Name = 'a4'; Role = 'Application Mail.Read'; App = 'app-s'; CustomResourceScope = 'S1' }
            [pscustomobject]@{ Name = 'a5'; Role = 'Application Mail.Send'; RoleAssignee = 'app-s'; CustomResourceScope = '' })
        $x = @(Get-SIMailExcessGrants -Assignments $as -Scopes $scopes -ExoServicePrincipals $sps -Address 'si@contoso.example' -ScopeName 'S1' -Senders @([pscustomobject]@{ AppId = ''; ObjectId = 'p-id-si-engine' }) `
                -Skipped @([pscustomobject]@{ PrincipalId = 'p-id-si-support-read'; Name = 'id-si-support-read'; Why = 'no job that sends mail signs in as it (attached to caj-si-support-query)' }))
        @($x.Assignment) | Should -Be @('a2', 'a5')
        $x[0].Identity | Should -Be 'id-si-support-read'; $x[0].Right | Should -Be 'Application Mail.Send'; $x[0].Scope | Should -Be 'S1'; $x[0].Why | Should -BeLike '*caj-si-support-query*'
        $x[1].Scope | Should -Be 'every mailbox (no scope)'
        [IO.File]::ReadAllText((Join-Path $script:Root 'setup\Set-SIMail.ps1')) | Should -Not -Match 'Remove-ManagementRoleAssignment'
    }
}

Describe 'the script itself: who is asked for in Microsoft Entra ID is who may get the right' {
    BeforeAll {
        function script:Invoke-MailRun {
            param($JobsAnswer, [string]$Out, [hashtable]$More = @{})
            $env:SI_Setup_NewInstallNames = 'false'
            try {
                . (Join-Path $script:Root 'setup\_shared\SI-SetupNaming.ps1')
                . (Join-Path $script:Root 'setup\_shared\SI-GuidedInstall.ps1')
                $b = { param($o) [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $o -Compress))).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
                $jwt = 'h.{0}.s' -f (& $b @{ tid = '11111111-1111-1111-1111-111111111111'; upn = 'admin@contoso.example' })
                $idsAnswer = [pscustomobject]@{ value = @((New-Id 'id-si-engine'), (New-Id 'id-si-support-read')) }
                function Connect-SISetupAzure { param($TenantId, $SubscriptionId) }
                function Get-SISetupAccessToken { param([string]$Resource, [switch]$ForceRefresh) if ($Resource -like '*office365*') { throw 'the test ends here' }; $jwt }
                function Start-Sleep { param($Seconds) }
                function Invoke-SIRestMethod {
                    param($Method, $Uri, $Headers, $TimeoutSec, $Body, $ContentType)
                    if ($Uri -like '*Microsoft.App/jobs*') { if ($JobsAnswer -is [string]) { throw $JobsAnswer }; return $JobsAnswer }
                    if ($Uri -like '*userAssignedIdentities*') { return $idsAnswer }
                    if ($Uri -like '*Microsoft.App/containerApps*' -or $Uri -like '*Microsoft.Web/sites*') { return [pscustomobject]@{ value = @() } }
                    if ($Uri -match '/servicePrincipals/(p-[^/?]+)[?]') { $n = $Matches[1]; return [pscustomobject]@{ id = $n; appId = "a-$n"; displayName = $n.Substring(2); servicePrincipalType = 'ManagedIdentity' } }
                    if ($Uri -like '*/subscribedSkus') { throw 'not readable here' }
                    if ($Uri -like '*/organization') { return [pscustomobject]@{ value = @([pscustomobject]@{ verifiedDomains = @([pscustomobject]@{ name = 'contoso.example'; isInitial = $true }) }) } }
                    if ($Method -eq 'DELETE') { throw 'nothing may be removed' }
                    if ($Uri -like '*/servicePrincipals/p-id-si-support-read/appRoleAssignments*') { return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'asg-1'; resourceId = 'graph'; appRoleId = 'r-1' }) } }
                    if ($Uri -like '*/appRoleAssignments*') { return [pscustomobject]@{ value = @() } }
                    [pscustomobject]@{ value = @([pscustomobject]@{ id = 'graph'; appRoles = @([pscustomobject]@{ id = 'r-1'; value = 'Mail.Send'; allowedMemberTypes = @('Application') }) }) }
                }
                & (Join-Path $script:Root 'setup\Set-SIMail.ps1') -Mode sharedMailbox -SharedMailbox 'si@contoso.example' -SubscriptionId '22222222-2222-2222-2222-222222222222' -ResourceGroup 'rg' -UseSignedInAccount -OutFile $Out @More *>$null
                [IO.File]::ReadAllText($Out) | ConvertFrom-Json
            } finally { Remove-Item Env:SI_Setup_NewInstallNames -ErrorAction SilentlyContinue }
        }
    }
    It 'the support read identity gets nothing (it got the right before)' {
        $r = Invoke-MailRun -JobsAnswer ([pscustomobject]@{ value = @((New-Job 'caj-si-close-loop-mail' @('id-si-engine') 'SI_UAMI_CLIENTID' 'c-id-si-engine'), (New-Job 'caj-si-support-query' @('id-si-support-read') 'SI_SQ_CLIENT_ID' 'c-id-si-support-read')) }) -Out (Join-Path $TestDrive 'a.json')
        $r.reason | Should -BeLike '*the test ends here*' -Because 'every step before the Exchange sign-in ran'
        @($r.identities.name) | Should -Be @('id-si-engine')
        @($r.excessGrants).Count | Should -Be 1 -Because 'its tenant-wide right is named, and kept'
        $r.excessGrants[0].Identity | Should -Be 'id-si-support-read'; $r.excessGrants[0].Scope | Should -Be 'every mailbox of the tenant'
    }
    It 'a saved command with the old -ExcludeIdentityPattern still runs, and the pattern changes nothing' {
        $jobs = [pscustomobject]@{ value = @((New-Job 'caj-si-close-loop-mail' @('id-si-engine') 'SI_UAMI_CLIENTID' 'c-id-si-engine'), (New-Job 'caj-si-support-query' @('id-si-support-read') 'SI_SQ_CLIENT_ID' 'c-id-si-support-read')) }
        $r = Invoke-MailRun -JobsAnswer $jobs -Out (Join-Path $TestDrive 'c.json') -More @{ ExcludeIdentityPattern = 'engine' }
        @($r.identities.name) | Should -Be @('id-si-engine')
    }
    It 'an identity given by hand is handled by the run, not named as one that is left' {
        $jobs = [pscustomobject]@{ value = @((New-Job 'caj-si-support-query' @('id-si-support-read') 'SI_SQ_CLIENT_ID' 'c-id-si-support-read')) }
        $r = Invoke-MailRun -JobsAnswer $jobs -Out (Join-Path $TestDrive 'd.json') -More @{ IdentityObjectId = @('p-id-si-support-read') }
        @($r.identities.name) | Should -Be @('id-si-support-read')
        @($r.excessGrants).Count | Should -Be 0
    }
    It 'a job list that cannot be read stops the run and says so -- never "nobody sends"' {
        $r = Invoke-MailRun -JobsAnswer 'Response status code does not indicate success: 403 (Forbidden).' -Out (Join-Path $TestDrive 'b.json')
        $r.ok | Should -BeFalse
        $r.reason | Should -BeLike 'the jobs in rg could not be read*403*'
        @($r.identities).Count | Should -Be 0
    }
}
