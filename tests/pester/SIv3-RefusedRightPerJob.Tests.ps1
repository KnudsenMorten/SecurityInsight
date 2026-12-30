#Requires -Version 7.0
<#
    ONE MISSING PERMISSION COSTS A JOB ITS OWN PART, NEVER THE REST (#1862; the owner, 2026-12-27: jobs may not stop because a
    permission is missing). One Describe per job that stopped, or lost more than its part, until 3.1.123. Asset tagging has its
    own file (SIv3-AssetTaggingRefusedRight). Offline.
#>
BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    function script:Get-Fn([string]$File, [string[]]$Names) {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile([IO.Path]::Combine($script:SIRoot, $File), [ref]$null, [ref]$null)
        foreach ($n in $Names) { $ast.Find({ param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq $n }, $true).Extent.Text }
    }
}

Describe 'identity: the role lists cannot be read' -Tag 'none' {
    BeforeAll {
        function script:Write-SIInfo { param($m) } ; function script:Write-SIWarn { param($m) }
        . ([IO.Path]::Combine($script:SIRoot, 'engine', 'asset-profiling', 'shared', 'IdentityRoleFetcher.ps1'))
        $script:SIRoleReadPauseSeconds = @(0, 0, 0)
        $script:StoredOf = { param($known, $by) [pscustomobject]@{ Known = $known; ByPrincipal = $by; Error = 'x' } }
        $script:One = @{ u1 = @{ Permanent = @('Global Administrator'); Eligible = @('Security Reader'); Scopes = @() } }
        Mock Invoke-SIGraphPaged {
            if ([string]$RelativeUrl -match $script:Refuse) { throw 'HTTP 403 Forbidden' }
            if ([string]$RelativeUrl -match 'roleDefinitions') { return @([pscustomobject]@{ id = 'r1'; displayName = 'Global Administrator' }) }
            @()
        }
    }
    BeforeEach { $script:_SICache = @{}; $global:SI_EntraRoleReadState = $null; $global:SI_LogIngestNotes = $null; $script:Refuse = 'roleDefinitions' }
    It 'refused: <What> -- the identities are collected, each keeps its stored roles, and the run says it is partial' -TestCases @(
        @{ What = 'roleDefinitions' }, @{ What = 'roleAssignments\?' }
    ) {
        $script:Refuse = $What; Mock Get-SIEntraStoredRoles { & $script:StoredOf $true $script:One }
        $d = Get-SIEntraRoleDefinitionMap -Token 't'
        $p = Get-SIEntraRoleAssignmentsByPrincipal -Token 't' -RoleDefinitionMap $d
        @($p['u1']) | Should -Be @('Global Administrator')
        Test-SIEntraRoleReadComplete -Parts @('Permanent') | Should -BeFalse
        Get-SIEntraRoleReadPartialText | Should -Match '403'
        if ($What -eq 'roleDefinitions') { @((Get-SIEntraPIMEligibleByPrincipal -Token 't' -RoleDefinitionMap $d)['u1']) | Should -Be @('Security Reader') }
    }
    It 'nothing stored to keep (<Case>): it fails as before -- "nobody holds a role" is never written' -TestCases @(
        @{ Case = 'the records cannot be read'; Known = $false }, @{ Case = 'no stored identity holds a role'; Known = $true }
    ) {
        $script:KnownNow = $Known; Mock Get-SIEntraStoredRoles { & $script:StoredOf $script:KnownNow @{} }
        { Get-SIEntraRoleDefinitionMap -Token 't' } | Should -Throw '*403*'
        $script:Refuse = 'roleAssignments\?'
        { Get-SIEntraRoleAssignmentsByPrincipal -Token 't' -RoleDefinitionMap @{ r1 = 'x' } } | Should -Throw '*403*'
    }
}

Describe 'the privilege catalogue: a part that could not be read keeps the previous one' {
    BeforeAll {
        function script:Write-Log { param($Message, $Level) }
        . ([scriptblock]::Create((Get-Fn 'engine/privilege-tier-classifier/Invoke-PrivilegeTierClassifier.ps1' 'Add-PTCPriorUnread')))
        $script:Prior = Join-Path $TestDrive 'prior.json'
        [ordered]@{
            EntraID_BuiltInRoles_Tier0 = @(@{ DisplayName = 'Global Administrator'; IsBuiltIn = $true; Reason = 'all' })
            EntraID_CustomRoles_Tier1  = @(@{ DisplayName = 'Own role'; IsBuiltIn = $false; Reason = 'x (kept from the previous catalog -- could not be read this run)' })
            Azure_BuiltInRoles_Tier0   = @(@{ Name = 'Owner'; IsCustom = $false; Reason = 'o' })
            EntraID_APIPermissions_Tier0 = @(@{ AppId = 'a'; PermissionType = 'Application'; Value = 'V'; Reason = 'r' }, @{ AppId = 'b'; PermissionType = 'Application'; Value = 'V'; Reason = 'r' })
        } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $script:Prior -Encoding utf8
        $script:New = { @{ EntraRoles = @([pscustomobject]@{ DisplayName = 'Global Administrator'; IsBuiltIn = $true; Tier = 1; Reason = 'new' }); AzureRoles = @(); APIPerms = @() } }
    }
    It 'custom roles refused: they come back with their tier, once; what was read is not replaced' {
        $t = & $script:New; Add-PTCPriorUnread -Tiered $t -PriorPath $script:Prior -Unread 'EntraRoles:custom' | Should -Be 1
        $t.EntraRoles.Count | Should -Be 2; $t.EntraRoles[0].Tier | Should -Be 1; $t.EntraRoles[1].Tier | Should -Be 1; $t.EntraRoles[1].IsBuiltIn | Should -BeFalse
        $t.EntraRoles[1].Reason | Should -Be 'x (kept from the previous catalog -- could not be read this run)'
        $t.AzureRoles.Count | Should -Be 0
    }
    It 'one application refused: only its permissions; the Azure roles refused: the Azure roles' {
        $t = & $script:New; Add-PTCPriorUnread -Tiered $t -PriorPath $script:Prior -Unread 'APIPerms:b', 'AzureRoles', 'AzureRoles' | Should -Be 2
        @($t.APIPerms.AppId) | Should -Be @('b'); @($t.AzureRoles.Name) | Should -Be @('Owner')
    }
    It 'everything read, or no previous catalog: nothing is added' {
        Add-PTCPriorUnread -Tiered (& $script:New) -PriorPath $script:Prior | Should -Be 0
        Add-PTCPriorUnread -Tiered (& $script:New) -PriorPath (Join-Path $TestDrive 'none.json') -Unread 'AzureRoles' | Should -Be 0
    }
    It 'every refused read is named' {
        $src = [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'engine', 'privilege-tier-classifier', 'Invoke-PrivilegeTierClassifier.ps1'))
        [regex]::Matches($src, '\$script:PtcUnread \+= ').Count | Should -Be 5
        $src | Should -Match ([regex]::Escape('| not-read: {1}'' -f $_phRH_Err')) -Because 'said on the END record'
    }
}

Describe 'a job that has to stop says which permission is missing, and that what is stored stands' {
    BeforeAll { . ([IO.Path]::Combine($script:SIRoot, 'engine', '_shared', 'SI-KqlError.ps1')) }
    It '<Text> = <Is>' -TestCases @(
        @{ Text = 'HTTP 403 Forbidden'; Is = $true }, @{ Text = '{"error":{"code":"InsufficientAccessError"}}'; Is = $true }
        @{ Text = 'SEM0100 Fix semantic errors'; Is = $false }, @{ Text = 'HTTP 503'; Is = $false }
    ) { $e = $null; try { throw $Text } catch { $e = $_ }; Test-SIKqlAccessRefused -ErrorRecord $e | Should -Be $Is }
    It 'the data sync, the index build and the image check carry the line' {
        $rd = { param($p) [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, $p)) }
        & $rd 'engine/pro-data/_shared/SI-DataSync.ps1' | Should -Match 'the permission is missing \(the role Log Analytics Reader.*the data already stored stands'
        $x = & $rd 'engine/index-build/SI-IndexBuildJob.ps1'
        $x | Should -Match 'needs Contributor on the resource group for it, and what is stored stays'
        [regex]::Matches($x, '\$u = \(\$script:SIIndexBuildUnreadText -f').Count | Should -Be 2
        & $rd 'container/updater/_shared/SI-UpdaterImageCheck.ps1' | Should -Match 'a permission is missing .* the installed version stays as it is'
    }
}

Describe 'profiling: a refused read is unknown, never "nothing found"' {
    BeforeAll {
        . ([IO.Path]::Combine($script:SIRoot, 'engine', 'asset-profiling', 'shared', 'HuntingQuery.ps1'))
        . ([scriptblock]::Create((Get-Fn 'engine/asset-profiling/stages/Invoke-Enrich.ps1' @('Reset-SIEnrichIssues', 'Add-SIEnrichIssue', 'Add-SIEnrichNotRead', 'Read-SIEnrichHunting', 'Invoke-SIEnrichKeyedLookup')) -join "`n"))
        function script:Write-SIInfo { param($m) }
        $script:SIRuleIndexes = @{ tvmSoftware = @{}; BuildStats = @{} }
        . ([scriptblock]::Create(((Get-Fn 'engine/asset-profiling/shared/RuleIndexes.ps1' @('Build-SITvmSoftwareIndex')) -replace '(?m)^.*HuntingQuery\.ps1.*$', '' -replace '(?m)^\s*\$siRoot = .*$', '')))
    }
    It '<Text>: unknown = <Is>' -TestCases @(
        @{ Text = 'HTTP 403 Forbidden'; Is = $true }, @{ Text = 'HTTP 503 busy'; Is = $true }, @{ Text = ''; Is = $false }
        @{ Text = "HTTP 400 Failed to resolve table expression named 'X'"; Is = $false }, @{ Text = 'HTTP 403 Account is not provisioned.'; Is = $false }
    ) { Test-SIHuntingUnread -Message $Text | Should -Be $Is }
    It 'the hunting read says why it is empty, and Enrich throws on it' {
        Mock Invoke-SIHuntingGraphRequest { [pscustomobject]@{ Ok = $false; Rows = @(); Error = 'HTTP 403 Forbidden' } }
        $o = @{}; @(Invoke-SIHuntingQuery -Query 'T' -Outcome $o -WarningAction SilentlyContinue).Count | Should -Be 0
        $o.Error | Should -Be 'HTTP 403 Forbidden'
        { Read-SIEnrichHunting -Query 'T' 3> $null } | Should -Throw '*403*'
        Mock Invoke-SIHuntingGraphRequest { [pscustomobject]@{ Ok = $true; Rows = @(); Error = '' } }
        @(Read-SIEnrichHunting -Query 'T').Count | Should -Be 0
    }
    It 'the software index is NOT built when the read is refused, and named as unread' {
        Mock Invoke-SIHuntingGraphRequest { [pscustomobject]@{ Ok = $false; Rows = @(); Error = 'HTTP 403 Forbidden' } }
        Build-SITvmSoftwareIndex 3> $null
        $script:SIRuleIndexes.BuildStats['tvmSoftware'].UnreadWhole | Should -BeTrue
        $script:SIRuleIndexes.BuildStats['tvmSoftware'].Built | Should -BeFalse; $script:SIRuleIndexes.BuildStats['tvmSoftware'].Unread | Should -Match 'software'
    }
    It 'a refused look-up is an issue; only a table that is not there is "not yet present"' {
        # of this block, so it is the nearest one: another Describe loads the real one
        function Invoke-SIAzOperationalInsightsQuery { [CmdletBinding()] param($WorkspaceId, $Query) throw $script:LaSays }
        $a = @{ WorkspaceGuid = 'w'; Table = 'SI_X_CL'; What = 'x'; Keys = @('k'); KqlOf = { param($l) 'q' }; OnRow = { param($r) } }
        Reset-SIEnrichIssues; $script:LaSays = 'HTTP 403 Forbidden'
        (Invoke-SIEnrichKeyedLookup @a 3> $null).Complete | Should -BeFalse; $global:SI_EnrichIssues.Count | Should -Be 1
        Reset-SIEnrichIssues; $script:LaSays = "Failed to resolve table expression named 'SI_X_CL'"
        (Invoke-SIEnrichKeyedLookup @a).Missing | Should -BeTrue; $global:SI_EnrichIssues.Count | Should -Be 0
    }
    It 'a whole index unread = INCOMPLETE; part of one = a note; nothing unread = neither' {
        . ([scriptblock]::Create((Get-Fn 'engine/asset-profiling/stages/Invoke-Profile.ps1' @('Get-SIProfileUnread')) -join "`n"))
        $u = Get-SIProfileUnread -IndexStats @{ a = @{ Built = $false; Unread = 'the Azure tags'; UnreadWhole = $true } }
        $u.Prefix | Should -MatchExactly '^INCOMPLETE: the Azure tags'; @($u.NotRead).Count | Should -Be 0
        $u = Get-SIProfileUnread -IndexStats @{ a = @{ Built = $true; Unread = '1 rule'; UnreadWhole = $false }; b = @{ Built = $true } }
        $u.Prefix | Should -MatchExactly '^NOT READ: 1 rule'; @($u.NotRead).Count | Should -Be 1
        $u = Get-SIProfileUnread -IndexStats $null; $u.Prefix | Should -Be ''; @($u.NotRead).Count | Should -Be 0
    }
    It 'Exposure Graph rules, <Refused> of <Of> refused: the whole index unread = <Whole>' -TestCases @(@{ Refused = 1; Of = 1; Whole = $false }, @{ Refused = 1; Of = 2; Whole = $false }, @{ Refused = 2; Of = 2; Whole = $true }) {
        param($Refused, $Of, $Whole)
        . ([scriptblock]::Create(((Get-Fn 'engine/asset-profiling/shared/RuleIndexes.ps1' @('Build-SIEgKustoQuerySets')) -replace '(?m)^.*HuntingQuery\.ps1.*$', '' -replace '(?m)^\s*\$siRoot = .*$', '')))
        $script:Ask = 0; $script:Refuse = $Refused
        Mock Invoke-SIHuntingGraphRequest { $script:Ask++; if ($script:Ask -le $script:Refuse) { [pscustomobject]@{ Ok = $false; Rows = @(); Error = 'HTTP 403 Forbidden' } } else { [pscustomobject]@{ Ok = $true; Rows = @([pscustomobject]@{ NodeId = 'n' }); Error = '' } } }
        $rules = @('a', 'b' | Select-Object -First $Of | ForEach-Object { [pscustomobject]@{ Id = $_; osPlatformScope = @(); Detections = @([pscustomobject]@{ Detect = [pscustomobject]@{ any = @([pscustomobject]@{ kind = 'egKustoQuery'; query = "T | where x == '$_'" }); all = $null } }) } })
        Build-SIEgKustoQuerySets -Rules $rules 3> $null
        $b = $script:SIRuleIndexes.BuildStats['kustoSets']
        $b.Unread | Should -Be ('{0} Exposure Graph rule(s)' -f $Refused); [bool]$b.UnreadWhole | Should -Be $Whole
    }
    It 'the stages use it: posture rules, logons, access edges, tagging, the Profile summary' {
        $rd = { param($p) [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'engine', 'asset-profiling', $p)) }
        $e = & $rd 'stages/Invoke-Enrich.ps1'
        $e | Should -Match 'posture rule\(s\) could not be read'; $e | Should -Match 'The logons on the devices were not read'; $e | Should -Match 'The devices the users sign into were not read'
        $e | Should -Match ([regex]::Escape('-Outcome ($edgeOut = @{})'))
        # a whole source makes the run partial; only a rule beside others that were read is a note
        foreach ($t in 'The logons on the devices were', 'The installed software of the devices was', 'The most frequent users of the devices were not read \(\{0\}', 'The devices the users sign into were', 'Which identities can reach this part') { $e | Should -Match "Add-SIEnrichIssue \('$t"; $e | Should -Not -Match "Add-SIEnrichNotRead \('$t" }
        $e | Should -Match ([regex]::Escape('if ($rulesUnread.Count -gt 1 -and $rulesUnread.Count -ge $_kqlTotal) { ''Add-SIEnrichIssue'' } else { ''Add-SIEnrichNotRead'' }'))
        $p = & $rd 'stages/Invoke-Profile.ps1'
        [regex]::Matches($p, 'NotRead       = \$unread\.NotRead').Count | Should -Be 2 -Because 'with rules, and without a single rule'
        [regex]::Matches($p, 'Summary       = \$unread\.Prefix \+ ').Count | Should -Be 2
        & $rd 'stages/Invoke-Tagging.ps1' | Should -Match '\$stats\.QueryFailed\+\+'
    }
    It 'one rule that cannot be read never holds the collection: said on the END record, the run whole, its data trusted' {
        . ([IO.Path]::Combine($script:SIRoot, 'engine', '_shared', 'SI-RunOutcome.ps1'))
        . ([scriptblock]::Create((Get-Fn 'engine/risk-analysis/_shared/RA-SqlStream.ps1' 'Get-RACollectionTrustVerdict')))
        Reset-SIEnrichIssues; Add-SIEnrichNotRead 'rule x | could not be read' 3> $null
        $st = @{ Enrich = [pscustomobject]@{ Summary = '5 enriched'; NotRead = [string[]]@($global:SI_EnrichNotRead) } }
        $o = Get-SIRunOutcome -StageResults $st
        $o.ExitReason | Should -Be 'success'; $o.Message | Should -Be 'not-read: rule x / could not be read'
        $up = Get-SIUpstreamOutcome -Rows @([pscustomobject]@{ Engine = 'endpoint'; ExitReason = $o.ExitReason; ErrorMessage = $o.Message })
        (Get-RACollectionTrustVerdict -Outcome $up -RowsRead 1).Trusted | Should -BeTrue
        Test-SIRolesOnlyPartialMessage -Message ('entra-roles-partial: y | ' + $o.Message) | Should -BeTrue
        Test-SIRolesOnlyPartialMessage -Message $o.Message | Should -BeFalse
        # what a whole look-up lost still holds the run
        (Get-SIRunOutcome -StageResults @{ Enrich = [pscustomobject]@{ Summary = 'INCOMPLETE -- z' } }).ExitReason | Should -Be 'success-partial'
    }
    It 'a collection starts without the queues nobody reads, without a cache that is off, and reports a refused hand-over container' {
        $r = [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'engine', 'asset-profiling', 'Invoke-SIEngineRun.ps1'))
        $r | Should -Not -Match 'Initialize-SIQueue'
        $r | Should -Match '(?s)if \(\$global:SI_FingerprintCache_Enabled -eq \$true\) \{\s+try \{ \$tableName = Initialize-SIFingerprintTable'
        $r.IndexOf('Initialize-SIStagingContainer -Context') | Should -BeGreaterThan $r.IndexOf("-Phase 'Start'")
    }
}

Describe 'verification: no Azure subscription can be read' {
    It 'the Azure checks are not checked, so no open finding is closed' {
        . ([IO.Path]::Combine($script:SIRoot, 'engine', 'verification', '_shared', 'SI-Verification.ps1'))
        . ([IO.Path]::Combine($script:SIRoot, 'engine', 'verification', '_shared', 'SI-VerificationRun.ps1'))
        function script:Search-SIResourceGraph { param([string]$Query) }
        $t = [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'engine', 'verification', 'Invoke-SIVerification.ps1')) -replace "`r", ''
        $a = $t.IndexOf('$script:SIVerifySubs = $null'); $b = $t.IndexOf('    Machines      = {')
        . ([scriptblock]::Create($t.Substring($a, $b - $a) + '}'))
        $cat = Get-Content -Raw ([IO.Path]::Combine($script:SIRoot, 'config', 'verification-checks.locked.json')) | ConvertFrom-Json
        $r = Invoke-SIVerificationChecks -Catalog $cat -Sources $sources
        foreach ($id in 'defender-plan-off', 'vm-not-onboarded', 'multicloud-connector-absent') { $r[$id].Ran | Should -BeFalse -Because $id; $r[$id].Reason | Should -Match 'Reader role' }
    }
}

Describe 'the configuration backup: an old backup that cannot be removed never fails the new one' {
    It 'the backup counts, the clean-up is said and audited as an error' {
        . ([IO.Path]::Combine($script:SIRoot, 'engine', 'pro-settings', 'SI-Audit.ps1'))
        . ([IO.Path]::Combine($script:SIRoot, 'engine', 'pro-settings', 'SI-ConfigJournal.ps1'))
        $aud = New-Object System.Collections.Generic.List[string]; $said = New-Object System.Collections.Generic.List[string]
        $inv = { param([string]$sql, $p, [string]$mode)
            if ($sql -match 'ConfigBackupTake') { return , @(@{ BackupId = 7; NoChange = 0; EntityCountsJson = '[]' }) }
            if ($sql -match 'ConfigBackupPrune') { throw 'The EXECUTE permission was denied' }
            if ($sql -match 'INSERT cfg\.AuditEvent') { $aud.Add(('{0}={1}' -f $p['Action'], $p['Outcome'])); return 'Saved' } }.GetNewClosure()
        $r = Invoke-SIConfigBackup -Invoke $inv -Actor 't' -Log { param($l, $m) $said.Add("$l $m") }.GetNewClosure()
        $r.BackupId | Should -Be 7
        @($aud) | Should -Be @('config.backup.take=ok', 'config.backup.prune=error')
        @($said | Where-Object { $_ -match '^WARN .*the backup is taken; older .*denied' }).Count | Should -Be 1
    }
}
