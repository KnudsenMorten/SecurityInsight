#Requires -Version 5.1
<#
    #1559 SQL AUDIT SCOPE (owner 2026-12-04: "most important is that we can troubleshoot in full and can show who made what
    change"; framework SECURITY-BASELINE-1, the one form): setup\_shared\SI-SecurityBaseline.ps1 and the updater step
    Invoke-SIUpdaterSqlAuditStep (container\updater\Start-SIUpdater.ps1).
      * the EXTENDED auditing setting: Azure's 3 default groups + the 6 change groups + AUDIT_CHANGE_GROUP (a customer's own
        group kept), and ONE filter: server_principal_name <> '<clientId>@<tenantId>' joined with AND, for the install's OWN
        engine / web / MCP identities only -- never the updater, dbinit, tagging or the Support app;
      * the decision: a new action 'scope' when the groups or the filter differ (existing installs reach the new state),
        'skip' (nothing written, the reason named) when the server already audits to a target that is not SI's;
      * read back: the groups AND the filter; the rollback puts both back;
      * the identities resolved on every call (an identity move changes the client id); a failed read never changes a filter
        that is set; an unresolved identity stays audited;
      * the updater converges it on every update run, never throws.
    OFFLINE (a fake ARM). PS 5.1 + pwsh 7.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'setup\_shared\SI-SecurityBaseline.ps1')
    $script:Lib = Join-Path $script:SIRoot 'setup\_shared\SI-SecurityBaseline.ps1'
    $script:Sub = '11111111-1111-1111-1111-111111111111'
    $script:Tid = 'f0000000-0000-0000-0000-00000000000f'
    $script:RgName = 'rg-si-x'
    $script:Rg = '/subscriptions/{0}/resourceGroups/{1}' -f $script:Sub, $script:RgName
    $script:Srv = '{0}/providers/Microsoft.Sql/servers/sql-si-x' -f $script:Rg
    $script:Ws = '{0}/providers/Microsoft.OperationalInsights/workspaces/log-si-x' -f $script:Rg
    $script:Cid = @{ 'id-si-engine' = 'a0000000-0000-0000-0000-00000000000a'; 'id-si-web' = 'b0000000-0000-0000-0000-00000000000b'
                     'id-si-mcp' = 'c0000000-0000-0000-0000-00000000000c'; 'id-si-updater' = 'd0000000-0000-0000-0000-00000000000d'
                     'id-si-dbinit' = 'e0000000-0000-0000-0000-00000000000e'; 'id-si-tagging' = '90000000-0000-0000-0000-000000000009' }
    $script:Defaults = @('SUCCESSFUL_DATABASE_AUTHENTICATION_GROUP', 'FAILED_DATABASE_AUTHENTICATION_GROUP', 'BATCH_COMPLETED_GROUP')
    $script:NoSleep = { param($s) }
    function script:P([string]$Name) { '{0}@{1}' -f $script:Cid[$Name], $script:Tid }
    function script:Record {
        param([string[]]$Roles = @('engine', 'web', 'mcp', 'updater', 'dbinit', 'tagging'), [hashtable]$Names = @{})
        $r = [ordered]@{}
        foreach ($x in $Roles) { $r[$x] = [ordered]@{ state = 'ok'; name = $(if ($Names.ContainsKey($x)) { $Names[$x] } else { 'id-si-' + $x }) } }
        ([ordered]@{ checkedUtc = '2026-12-04T00:00:00Z'; roles = $r } | ConvertTo-Json -Depth 5)
    }
    # ONE fake server: auditing (= the extended setting: one server audit), the master diagnostic settings, the table, the
    # user-assigned identities; every write is listed
    function script:New-Fake {
        param([string]$State = 'Enabled', [string[]]$Groups = $script:Defaults, [string]$Predicate = '', [bool]$Diag = $true,
              [object[]]$MoreDiags = @(), [string]$StorageEndpoint = '', [int]$Retention = 90)
        $global:SAFake = @{
            Auditing = [pscustomobject]@{ properties = [pscustomobject]@{ state = $State; isAzureMonitorTargetEnabled = ($State -eq 'Enabled'); auditActionsAndGroups = @($Groups); predicateExpression = $Predicate; storageEndpoint = $StorageEndpoint } }
            Diags = @(@($(if ($Diag) { [pscustomobject]@{ name = 'si-sql-audit'; properties = [pscustomobject]@{ workspaceId = $script:Ws; logs = @([pscustomobject]@{ category = 'SQLSecurityAuditEvents'; enabled = $true }) } } })) + @($MoreDiags) | Where-Object { $null -ne $_ })
            Table = [pscustomobject]@{ properties = [pscustomobject]@{ retentionInDays = $Retention } }
            Mis = @{}; MiThrows = @{}; DropPredicate = $false; ServerThere = $true; Provider = 'Registered'
            Writes = New-Object System.Collections.Generic.List[string]; Bodies = @{}
        }
        foreach ($k in $script:Cid.Keys) { $global:SAFake.Mis[$k] = [pscustomobject]@{ name = $k; properties = [pscustomobject]@{ clientId = $script:Cid[$k]; tenantId = $script:Tid } } }
    }
    $script:Arm = {
        param([string]$Method, [string]$Path, $Body)
        $F = $global:SAFake; $p = ($Path -split '\?')[0]
        if ($Method -ne 'GET') {
            $F.Writes.Add(('{0} {1}' -f $Method, $p)); $F.Bodies[$p] = $Body
            if ($p -match '/(extendedA|a)uditingSettings/default$') {
                # 3.1.82 (found live by PIM): Azure REFUSES predicateExpression = '' -- the whole PUT fails
                if ($Body.properties.Contains('predicateExpression') -and -not ([string]$Body.properties['predicateExpression']).Trim()) { throw 'HTTP 400 BlobAuditingPredicateExpressionEmpty' }
                # the PUT body is stored AS SENT (a field it omits is gone -- what Azure does)
                $pr = [ordered]@{}; foreach ($k in @($Body.properties.Keys)) { $pr[[string]$k] = $Body.properties[$k] }
                if ($F.DropPredicate) { $pr['predicateExpression'] = '' }
                $F.Auditing = [pscustomobject]@{ properties = [pscustomobject]$pr }
            }
            elseif ($p -like '*/diagnosticSettings/si-sql-audit' -and $Method -eq 'PUT') { $F.Diags = @([pscustomobject]@{ name = 'si-sql-audit'; properties = $Body.properties }) }
            elseif ($p -like '*/diagnosticSettings/si-sql-audit' -and $Method -eq 'DELETE') { $F.Diags = @($F.Diags | Where-Object { $_.name -ne 'si-sql-audit' }) }
            elseif ($p -like '*/providers/Microsoft.Insights/register') { $F.Provider = 'Registered' }
            elseif ($p -like '*/tables/SQLSecurityAuditEvents' -and $F.TableIgnoresPatch) { }
            elseif ($p -like '*/tables/SQLSecurityAuditEvents') { $F.Table = [pscustomobject]@{ properties = [pscustomobject]@{ retentionInDays = [int]$Body.properties.retentionInDays } } }
            return $null
        }
        if ($p -match '/userAssignedIdentities/([^/]+)$') {
            $n = $Matches[1]
            if ($F.MiThrows.ContainsKey($n)) { throw ('Azure answered 503 to GET {0}' -f $p) }
            return $F.Mis[$n]
        }
        switch -Regex ($p) {
            '/servers/sql-si-x$' { if ($F.ServerThere) { return [pscustomobject]@{ name = 'sql-si-x' } }; return $null }
            '/(extendedA|a)uditingSettings/default$' { return $F.Auditing }
            '/diagnosticSettings$' { return [pscustomobject]@{ value = @($F.Diags) } }
            '/diagnosticSettings/si-sql-audit$' { return @($F.Diags | Where-Object { $_.name -eq 'si-sql-audit' })[0] }
            '/tables/SQLSecurityAuditEvents$' { return $F.Table }
            '/providers/Microsoft\.Insights$' { return [pscustomobject]@{ registrationState = $F.Provider } }
            default { return $null }
        }
    }
}

Describe 'the filter and the setting body' -Tag 'none' {
    It 'a managed identity is "<clientId>@<tenantId>"; terms are <> joined with AND (no IN); anything that is not two GUIDs never enters the filter' {
        Get-SISqlAuditPrincipal -ClientId $script:Cid['id-si-engine'] -TenantId $script:Tid | Should -Be (P 'id-si-engine')
        Get-SISqlAuditPrincipal -ClientId "x' OR 1=1 --" -TenantId $script:Tid | Should -Be ''
        Get-SISqlAuditPredicate -Principals @((P 'id-si-engine'), (P 'id-si-web')) | Should -Be ("(server_principal_name <> '{0}' AND server_principal_name <> '{1}') OR (action_id <> 541934402 AND action_id <> 541934418)" -f (P 'id-si-engine'), (P 'id-si-web'))
        Get-SISqlAuditPredicate -Principals @("a@b' OR '1'='1", 'id-si-engine', '') | Should -Be ''
        Get-SISqlAuditPredicate -Principals @() | Should -Be ''
        Get-SISqlAuditPredicate -Principals @((P 'id-si-web'), (P 'id-si-web').ToUpperInvariant()) | Should -Be ("(server_principal_name <> '{0}') OR (action_id <> 541934402 AND action_id <> 541934418)" -f (P 'id-si-web'))
    }
    It 'the body: the 3 default groups KEPT, the 6 change groups and AUDIT_CHANGE_GROUP ADDED, a customer''s own group never dropped, the filter set' {
        $want = @($script:Defaults) + @('DATABASE_ROLE_MEMBER_CHANGE_GROUP', 'DATABASE_PERMISSION_CHANGE_GROUP', 'DATABASE_PRINCIPAL_CHANGE_GROUP', 'SCHEMA_OBJECT_PERMISSION_CHANGE_GROUP', 'DATABASE_OBJECT_CHANGE_GROUP', 'SCHEMA_OBJECT_CHANGE_GROUP', 'AUDIT_CHANGE_GROUP')
        $b = Get-SISqlAuditSettingBody -ExcludePrincipals @((P 'id-si-engine'))
        @($b.properties.auditActionsAndGroups) | Should -Be $want
        $b.properties.state | Should -Be 'Enabled'; $b.properties.isAzureMonitorTargetEnabled | Should -BeTrue
        $b.properties.predicateExpression | Should -Be ("(server_principal_name <> '{0}') OR (action_id <> 541934402 AND action_id <> 541934418)" -f (P 'id-si-engine'))
        $cur = [pscustomobject]@{ properties = [pscustomobject]@{ auditActionsAndGroups = @('BATCH_STARTED_GROUP') } }
        @((Get-SISqlAuditSettingBody -Current $cur).properties.auditActionsAndGroups) | Should -Be (@($want) + @('BATCH_STARTED_GROUP'))
        (Get-SISqlAuditSettingBody).properties.Contains('predicateExpression') | Should -BeFalse -Because 'no identity known = audit everything: the filter is LEFT OUT (Azure refuses an empty one)'
        # the same with -KeepPredicate on a server without a filter, and in the rollback's properties
        $noF = [pscustomobject]@{ properties = [pscustomobject]@{ state = 'Enabled'; predicateExpression = '' } }
        (Get-SISqlAuditSettingBody -Current $noF -KeepPredicate).properties.Contains('predicateExpression') | Should -BeFalse
        (Get-SISqlAuditSettingBody -Current $noF).properties.Contains('predicateExpression') | Should -BeFalse
        (ConvertTo-SISqlAuditRestoreProps -Before $null).Contains('predicateExpression') | Should -BeFalse
        (ConvertTo-SISqlAuditRestoreProps -Before ([pscustomobject]@{ state = 'Enabled'; predicateExpression = '' })).Contains('predicateExpression') | Should -BeFalse
    }
    It 'reads SI''s form as Azure returns it (spacing, case, N''..''); anything else -- a principal-only filter included -- is not SI''s form' {
        $s = Get-SISqlAuditPredicateShape -Predicate ("(server_principal_name <> N'{0}'  AND  server_principal_name<>'{1}') or (action_id<>541934418 AND action_id <> 541934402)" -f (P 'id-si-web').ToUpperInvariant(), (P 'id-si-engine'))
        $s.Form | Should -Be 'si'; @($s.Principals) | Should -Be @((P 'id-si-engine'), (P 'id-si-web'))
        (Get-SISqlAuditPredicateShape -Predicate ("server_principal_name <> '{0}'" -f (P 'id-si-engine'))).Form | Should -Be 'other' -Because 'a principal-only filter hides the support grants'' rights changes'
        (Get-SISqlAuditPredicateShape -Predicate ("(server_principal_name <> '{0}') OR (action_id <> 'BCM ' AND action_id <> 'RCM ')" -f (P 'id-si-engine'))).Form | Should -Be 'other' -Because 'the 4-character code is not what the audit compares'
        (Get-SISqlAuditPredicateShape -Predicate "statement not like '%x%'").Form | Should -Be 'other'
        (Get-SISqlAuditPredicateShape -Predicate '').Form | Should -Be 'none'
    }
}

Describe 'the decision: existing installs reach the new state; a foreign target is left as it is' {
    It 'auditing on to SI''s workspace with only Azure''s 3 groups and no filter: scope (the old code answered none -- existing installs never changed)' {
        New-Fake
        $d = Get-SISqlAuditDecision -Auditing $global:SAFake.Auditing -Extended $global:SAFake.Auditing -DiagnosticSettings $global:SAFake.Diags -Table $global:SAFake.Table -WorkspaceResourceId $script:Ws -ExcludePrincipals @((P 'id-si-engine'), (P 'id-si-web'))
        $d.Action | Should -Be 'scope'
        $d.NeedsDiagnostic | Should -BeFalse
        $d.Reason | Should -Match 'audit group\(s\) missing'
        $d.Reason | Should -Match 'SecurityInsight''s own service traffic'
    }
    It 'the groups and the filter as wanted: none; a different identity set or an extra condition: scope' {
        $want = @((P 'id-si-engine'), (P 'id-si-web'), (P 'id-si-mcp'))
        New-Fake -Groups (Get-SISqlAuditSettingBody).properties.auditActionsAndGroups -Predicate (Get-SISqlAuditPredicate -Principals $want)
        (Get-SISqlAuditDecision -Auditing $global:SAFake.Auditing -Extended $global:SAFake.Auditing -DiagnosticSettings $global:SAFake.Diags -Table $global:SAFake.Table -WorkspaceResourceId $script:Ws -ExcludePrincipals $want).Action | Should -Be 'none'
        # an identity moved (its client id changed): scope
        (Get-SISqlAuditDecision -Auditing $global:SAFake.Auditing -Extended $global:SAFake.Auditing -DiagnosticSettings $global:SAFake.Diags -Table $global:SAFake.Table -WorkspaceResourceId $script:Ws -ExcludePrincipals @($want[0], $want[1])).Action | Should -Be 'scope'
        New-Fake -Groups (Get-SISqlAuditSettingBody).properties.auditActionsAndGroups -Predicate ((Get-SISqlAuditPredicate -Principals $want) + " AND statement <> 'x'")
        (Get-SISqlAuditDecision -Auditing $global:SAFake.Auditing -Extended $global:SAFake.Auditing -DiagnosticSettings $global:SAFake.Diags -Table $global:SAFake.Table -WorkspaceResourceId $script:Ws -ExcludePrincipals $want).Action | Should -Be 'scope'
    }
    It 'off: on (with the groups and the filter)' {
        New-Fake -State 'Disabled' -Diag $false
        $d = Get-SISqlAuditDecision -Auditing $global:SAFake.Auditing -Extended $global:SAFake.Auditing -DiagnosticSettings $global:SAFake.Diags -Table $null -WorkspaceResourceId $script:Ws -ExcludePrincipals @((P 'id-si-engine'))
        $d.Action | Should -Be 'on'; $d.NeedsDiagnostic | Should -BeTrue; $d.NeedsScope | Should -BeTrue
    }
    It 'SKIP, the target named, when the audit already goes to another workspace / an event hub / a storage account (owner 2026-12-04)' {
        $other = [pscustomobject]@{ name = 'platform-diag'; properties = [pscustomobject]@{ workspaceId = '/subscriptions/x/resourceGroups/rg-platform/providers/Microsoft.OperationalInsights/workspaces/log-platform-management'; logs = @([pscustomobject]@{ category = 'SQLSecurityAuditEvents'; enabled = $true }) } }
        New-Fake -Diag $false -MoreDiags @($other)
        $d = Get-SISqlAuditDecision -Auditing $global:SAFake.Auditing -Extended $global:SAFake.Auditing -DiagnosticSettings $global:SAFake.Diags -Table $null -WorkspaceResourceId $script:Ws -ExcludePrincipals @((P 'id-si-engine'))
        $d.Action | Should -Be 'skip'
        $d.Reason | Should -Match 'platform-diag .*log-platform-management'
        $d.Reason | Should -Match 'no second audit target'
        # also when SI's own setting is there next to it
        New-Fake -MoreDiags @($other)
        (Get-SISqlAuditDecision -Auditing $global:SAFake.Auditing -Extended $global:SAFake.Auditing -DiagnosticSettings $global:SAFake.Diags -Table $null -WorkspaceResourceId $script:Ws).Action | Should -Be 'skip'
        $eh = [pscustomobject]@{ name = 'siem'; properties = [pscustomobject]@{ eventHubAuthorizationRuleId = '/x/authorizationRules/r'; logs = @([pscustomobject]@{ categoryGroup = 'audit'; enabled = $true }) } }
        New-Fake -Diag $false -MoreDiags @($eh)
        (Get-SISqlAuditDecision -Auditing $global:SAFake.Auditing -DiagnosticSettings $global:SAFake.Diags -WorkspaceResourceId $script:Ws).Reason | Should -Match 'siem .*event hub'
        New-Fake -StorageEndpoint 'https://stcust.blob.core.windows.net/'
        (Get-SISqlAuditDecision -Auditing $global:SAFake.Auditing -Extended $global:SAFake.Auditing -DiagnosticSettings $global:SAFake.Diags -WorkspaceResourceId $script:Ws).Reason | Should -Match 'storage account https://stcust'
        # a diagnostic setting that carries something else (metrics only) is not an audit target
        $metrics = [pscustomobject]@{ name = 'metrics'; properties = [pscustomobject]@{ workspaceId = '/x/workspaces/other'; logs = @([pscustomobject]@{ category = 'Errors'; enabled = $true }) } }
        New-Fake -MoreDiags @($metrics)
        (Get-SISqlAuditDecision -Auditing $global:SAFake.Auditing -Extended $global:SAFake.Auditing -DiagnosticSettings $global:SAFake.Diags -Table $global:SAFake.Table -WorkspaceResourceId $script:Ws).Action | Should -Be 'scope'
    }
}

Describe 'the identities left out: engine, web and MCP of THIS install only' {
    It 'resolves the record''s names to client ids through ARM; the updater, dbinit and tagging are NEVER left out' {
        New-Fake
        $r = Get-SISqlAuditExcludedPrincipals -Arm $script:Arm -SubscriptionId $script:Sub -ResourceGroup $script:RgName -IdentityNames (Record)
        @($r.Principals) | Should -Be @((P 'id-si-engine'), (P 'id-si-web'), (P 'id-si-mcp'))
        $r.Complete | Should -BeTrue
        foreach ($k in 'id-si-updater', 'id-si-dbinit', 'id-si-tagging') { @($r.Principals) | Should -Not -Contain (P $k) }
        $script:SIBaselineAuditExcludedRoles | Should -Be @('engine', 'web', 'mcp')
        foreach ($k in 'updater', 'dbinit', 'tagging') { $script:SIBaselineAuditExcludedRoles | Should -Not -Contain $k; $script:SIBaselineAuditKeptRoles | Should -Contain $k }
    }
    It 'NEGATIVE: an engine / web identity that IS the updater or tagging identity (same name or same client id) stays audited' {
        New-Fake
        $r = Get-SISqlAuditExcludedPrincipals -Arm $script:Arm -SubscriptionId $script:Sub -ResourceGroup $script:RgName -IdentityNames (Record -Names @{ engine = 'id-si-updater' })
        @($r.Principals) | Should -Not -Contain (P 'id-si-updater')
        ($r.Lines -join "`n") | Should -Match 'engine: id-si-updater is also the updater identity -- it stays audited'
        $global:SAFake.Mis['id-si-web'] = [pscustomobject]@{ properties = [pscustomobject]@{ clientId = $script:Cid['id-si-tagging']; tenantId = $script:Tid } }
        $r2 = Get-SISqlAuditExcludedPrincipals -Arm $script:Arm -SubscriptionId $script:Sub -ResourceGroup $script:RgName -IdentityNames (Record)
        @($r2.Principals) | Should -Not -Contain (P 'id-si-tagging')
        ($r2.Lines -join "`n") | Should -Match 'web: id-si-web is also the tagging identity'
    }
    It 'an identity not there stays audited (complete); a FAILED read makes the result incomplete; an old name in the record is used' {
        New-Fake; $global:SAFake.Mis.Remove('id-si-mcp')
        $r = Get-SISqlAuditExcludedPrincipals -Arm $script:Arm -SubscriptionId $script:Sub -ResourceGroup $script:RgName -IdentityNames (Record)
        @($r.Principals).Count | Should -Be 2; $r.Complete | Should -BeTrue
        ($r.Lines -join "`n") | Should -Match 'mcp: id-si-mcp was not resolved \(not found.*it stays audited'
        New-Fake; $global:SAFake.MiThrows['id-si-web'] = $true
        (Get-SISqlAuditExcludedPrincipals -Arm $script:Arm -SubscriptionId $script:Sub -ResourceGroup $script:RgName -IdentityNames (Record)).Complete | Should -BeFalse
        New-Fake; $global:SAFake.Mis['uami-si-old-engine'] = [pscustomobject]@{ properties = [pscustomobject]@{ clientId = 'f1000000-0000-0000-0000-00000000001f'; tenantId = $script:Tid } }
        @((Get-SISqlAuditExcludedPrincipals -Arm $script:Arm -SubscriptionId $script:Sub -ResourceGroup $script:RgName -IdentityNames (Record -Roles @('engine') -Names @{ engine = 'uami-si-old-engine' })).Principals) | Should -Be @("f1000000-0000-0000-0000-00000000001f@$($script:Tid)")
    }
    It 'MEDIUM 6: a FAILED read of the identity-names record (or JSON that does not parse) is INCOMPLETE -- never the standard names; the filter that is set is kept, said' {
        New-Fake
        $r = Get-SISqlAuditExcludedPrincipals -Arm $script:Arm -SubscriptionId $script:Sub -ResourceGroup $script:RgName -IdentityNames $null -IdentityNamesUnreadable
        $r.Complete | Should -BeFalse; @($r.Principals).Count | Should -Be 0
        ($r.Lines -join "`n") | Should -Match 'identity names of this install could not be read -- the audit filter that is set is kept'
        $r2 = Get-SISqlAuditExcludedPrincipals -Arm $script:Arm -SubscriptionId $script:Sub -ResourceGroup $script:RgName -IdentityNames '{ not json'
        $r2.Complete | Should -BeFalse; @($r2.Principals).Count | Should -Be 0
        # the converge on a server with SI's filter: held, nothing written
        $want = @((P 'id-si-engine'), (P 'id-si-web'), (P 'id-si-mcp'))
        New-Fake -Groups (Get-SISqlAuditSettingBody).properties.auditActionsAndGroups -Predicate (Get-SISqlAuditPredicate -Principals $want)
        $c = Invoke-SISqlAuditConverge -Arm $script:Arm -ServerId $script:Srv -WorkspaceResourceId $script:Ws -ResourceGroup $script:RgName -IdentityNames $null -IdentityNamesUnreadable -Sleep $script:NoSleep
        $c.Action | Should -Be 'held'; $global:SAFake.Writes.Count | Should -Be 0
        $global:SAFake.Auditing.properties.predicateExpression | Should -Be (Get-SISqlAuditPredicate -Principals $want)
        ($c.Lines -join "`n") | Should -Match 'not changed this time'
    }
    It 'no record (a new install): the standard names; a role absent from a record is not guessed' {
        New-Fake
        @((Get-SISqlAuditExcludedPrincipals -Arm $script:Arm -SubscriptionId $script:Sub -ResourceGroup $script:RgName -IdentityNames $null).Principals).Count | Should -Be 3
        @((Get-SISqlAuditExcludedPrincipals -Arm $script:Arm -SubscriptionId $script:Sub -ResourceGroup $script:RgName -IdentityNames (Record -Roles @('engine', 'updater'))).Principals) | Should -Be @((P 'id-si-engine'))
    }
}

Describe 'the change, read back, and the rollback' {
    It 'writes the EXTENDED setting (never only auditingSettings) with the groups and the filter, and reads both back' {
        New-Fake
        $r = Set-SISqlServerAudit -Arm $script:Arm -ServerId $script:Srv -WorkspaceResourceId $script:Ws -Sleep $script:NoSleep -SkipDiagnostic -ExcludePrincipals @((P 'id-si-engine'), (P 'id-si-web'))
        $r.Ok | Should -BeTrue -Because ($r.Lines -join '; ')
        $global:SAFake.Writes | Should -Contain ('PUT {0}/extendedAuditingSettings/default' -f $script:Srv)
        $global:SAFake.Writes | Should -Not -Contain ('PUT {0}/auditingSettings/default' -f $script:Srv)
        ($r.Lines -join "`n") | Should -Match '10 audit groups; 2 SecurityInsight service identities left out'
        $global:SAFake.Auditing.properties.predicateExpression | Should -Be (Get-SISqlAuditPredicate -Principals @((P 'id-si-engine'), (P 'id-si-web')))
    }
    It 'MEDIUM 7: the Microsoft.Insights provider is registered ONLY on the diagnostic-setting path (never with -SkipDiagnostic)' {
        New-Fake; $global:SAFake.Provider = 'NotRegistered'
        $r = Set-SISqlServerAudit -Arm $script:Arm -ServerId $script:Srv -WorkspaceResourceId $script:Ws -Sleep $script:NoSleep -SkipDiagnostic -ExcludePrincipals @((P 'id-si-engine'))
        $r.Ok | Should -BeTrue -Because ($r.Lines -join '; ')
        @($global:SAFake.Writes | Where-Object { $_ -like '*Microsoft.Insights/register' }).Count | Should -Be 0
        ($r.Lines -join "`n") | Should -Not -Match 'Microsoft\.Insights provider'
        New-Fake -State 'Disabled' -Diag $false; $global:SAFake.Provider = 'NotRegistered'
        $r2 = Set-SISqlServerAudit -Arm $script:Arm -ServerId $script:Srv -WorkspaceResourceId $script:Ws -Sleep $script:NoSleep -ExcludePrincipals @((P 'id-si-engine'))
        $r2.Ok | Should -BeTrue -Because ($r2.Lines -join '; ')
        @($global:SAFake.Writes | Where-Object { $_ -like '*Microsoft.Insights/register' }).Count | Should -Be 1
        $i = [array]::IndexOf([string[]]@($global:SAFake.Writes), @($global:SAFake.Writes | Where-Object { $_ -like '*Microsoft.Insights/register' })[0])
        $i | Should -BeLessThan ([array]::IndexOf([string[]]@($global:SAFake.Writes), ('PUT {0}/databases/master/providers/Microsoft.Insights/diagnosticSettings/si-sql-audit' -f $script:Srv))) -Because 'registered before the diagnostic setting'
    }
    It 'a filter that does not read back is NOT ok, and said' {
        New-Fake; $global:SAFake.DropPredicate = $true
        $r = Set-SISqlServerAudit -Arm $script:Arm -ServerId $script:Srv -WorkspaceResourceId $script:Ws -Sleep $script:NoSleep -SkipDiagnostic -ExcludePrincipals @((P 'id-si-engine'))
        $r.Ok | Should -BeFalse
        ($r.Lines -join "`n") | Should -Match 'does NOT read back as set: the filter'
    }
    It 'the rollback puts the groups and the filter back (an older record without a filter = no filter)' {
        New-Fake
        $before = $global:SAFake.Auditing.properties
        $null = Set-SISqlServerAudit -Arm $script:Arm -ServerId $script:Srv -WorkspaceResourceId $script:Ws -Sleep $script:NoSleep -SkipDiagnostic -ExcludePrincipals @((P 'id-si-engine'))
        $rb = Restore-SISqlServerAudit -Arm $script:Arm -ServerId $script:Srv -Before $before -DiagnosticExisted $true
        $rb.Ok | Should -BeTrue -Because $rb.Line
        $global:SAFake.Writes | Should -Contain ('PUT {0}/extendedAuditingSettings/default' -f $script:Srv)
        $global:SAFake.Auditing.properties.predicateExpression | Should -BeNullOrEmpty -Because 'no filter recorded = the field left out of the PUT (never '''')'
        @($global:SAFake.Auditing.properties.auditActionsAndGroups) | Should -Be $script:Defaults
        @($global:SAFake.Diags).Count | Should -Be 1 -Because 'a diagnostic setting that existed is kept'
        # a recorded filter comes back; the GET's empty storage fields are never sent
        $p = ConvertTo-SISqlAuditRestoreProps -Before ([pscustomobject]@{ state = 'Enabled'; isAzureMonitorTargetEnabled = $true; predicateExpression = "server_principal_name <> 'x@y'"; storageEndpoint = ''; storageAccountSubscriptionId = '00000000-0000-0000-0000-000000000000' })
        $p.predicateExpression | Should -Be "server_principal_name <> 'x@y'"
        $p.Contains('storageAccountSubscriptionId') | Should -BeTrue -Because 'every recorded field goes back: a PUT resets what it omits'
        (ConvertTo-SISqlAuditRestoreProps -Before $null).state | Should -Be 'Disabled'
    }
}

Describe 'the converge (the updater''s call)' {
    It 'an existing install with the old scope: ONLY the extended setting is rewritten (no second diagnostic setting), read back' {
        New-Fake
        $r = Invoke-SISqlAuditConverge -Arm $script:Arm -ServerId $script:Srv -WorkspaceResourceId $script:Ws -ResourceGroup $script:RgName -IdentityNames (Record) -Sleep $script:NoSleep
        $r.Action | Should -Be 'scope'; $r.Ok | Should -BeTrue -Because ($r.Lines -join '; ')
        @($global:SAFake.Writes) | Should -Be @(('PUT {0}/extendedAuditingSettings/default' -f $script:Srv))
        # the next update: nothing to do, nothing written
        $global:SAFake.Writes.Clear()
        (Invoke-SISqlAuditConverge -Arm $script:Arm -ServerId $script:Srv -WorkspaceResourceId $script:Ws -ResourceGroup $script:RgName -IdentityNames (Record) -Sleep $script:NoSleep).Action | Should -Be 'none'
        $global:SAFake.Writes.Count | Should -Be 0
    }
    It 'auditing OFF: turned on (diagnostic setting, extended setting, retention), read back' {
        New-Fake -State 'Disabled' -Diag $false -Retention 30
        $r = Invoke-SISqlAuditConverge -Arm $script:Arm -ServerId $script:Srv -WorkspaceResourceId $script:Ws -ResourceGroup $script:RgName -IdentityNames (Record) -Sleep $script:NoSleep
        $r.Action | Should -Be 'on'; $r.Ok | Should -BeTrue -Because ($r.Lines -join '; ')
        $global:SAFake.Writes | Should -Contain ('PUT {0}/databases/master/providers/Microsoft.Insights/diagnosticSettings/si-sql-audit' -f $script:Srv)
        $global:SAFake.Table.properties.retentionInDays | Should -Be 90
    }
    It 'a foreign target: NOTHING written, the reason said; a failed identity read: the filter that is set is NOT changed' {
        New-Fake -Diag $false -MoreDiags @([pscustomobject]@{ name = 'platform-diag'; properties = [pscustomobject]@{ workspaceId = '/x/workspaces/log-platform'; logs = @([pscustomobject]@{ category = 'SQLSecurityAuditEvents'; enabled = $true }) } })
        $r = Invoke-SISqlAuditConverge -Arm $script:Arm -ServerId $script:Srv -WorkspaceResourceId $script:Ws -ResourceGroup $script:RgName -IdentityNames (Record) -Sleep $script:NoSleep
        $r.Action | Should -Be 'skip'; $global:SAFake.Writes.Count | Should -Be 0
        ($r.Lines -join "`n") | Should -Match 'platform-diag'
        # a failed identity read with SI's groups all there: nothing written, the filter kept
        $want = @((P 'id-si-engine'), (P 'id-si-web'), (P 'id-si-mcp'))
        New-Fake -Groups (Get-SISqlAuditSettingBody).properties.auditActionsAndGroups -Predicate (Get-SISqlAuditPredicate -Principals @($want[1])); $global:SAFake.MiThrows['id-si-engine'] = $true
        $r2 = Invoke-SISqlAuditConverge -Arm $script:Arm -ServerId $script:Srv -WorkspaceResourceId $script:Ws -ResourceGroup $script:RgName -IdentityNames (Record) -Sleep $script:NoSleep
        $r2.Action | Should -Be 'held'
        $global:SAFake.Writes.Count | Should -Be 0
        ($r2.Lines -join "`n") | Should -Match 'not changed this time'
    }
    It 'review round 2 (MEDIUM 3): a failed identity read with groups MISSING still ADDS the groups -- the filter is sent back exactly as it is, both read back' {
        $kept = Get-SISqlAuditPredicate -Principals @((P 'id-si-web'))
        New-Fake -Predicate $kept; $global:SAFake.MiThrows['id-si-engine'] = $true
        $r = Invoke-SISqlAuditConverge -Arm $script:Arm -ServerId $script:Srv -WorkspaceResourceId $script:Ws -ResourceGroup $script:RgName -IdentityNames (Record) -Sleep $script:NoSleep
        $r.Action | Should -Be 'held'; $r.GroupsAdded | Should -BeTrue -Because ($r.Lines -join '; ')
        @($global:SAFake.Writes) | Should -Be @(('PUT {0}/extendedAuditingSettings/default' -f $script:Srv))
        @($global:SAFake.Auditing.properties.auditActionsAndGroups).Count | Should -Be 10
        $global:SAFake.Auditing.properties.predicateExpression | Should -BeExactly $kept -Because 'the filter is never changed on a partial read'
        ($r.Lines -join "`n") | Should -Match 'the missing audit groups were added \(read back: 10 groups\); the filter is kept as it is'
        # no filter at all on the server: the groups go in, the filter stays empty
        New-Fake; $global:SAFake.MiThrows['id-si-web'] = $true
        $null = Invoke-SISqlAuditConverge -Arm $script:Arm -ServerId $script:Srv -WorkspaceResourceId $script:Ws -ResourceGroup $script:RgName -IdentityNames (Record) -Sleep $script:NoSleep
        $global:SAFake.Auditing.properties.predicateExpression | Should -BeNullOrEmpty
        @($global:SAFake.Auditing.properties.auditActionsAndGroups).Count | Should -Be 10
    }
}

Describe 'SECURITY-BASELINE-1, proven live at internal 2026-12-04 (Task 4): principal AND action, every field kept, foreign filter replaced, the one foreign list, 90 days' {
    It 'action_id is an INTEGER: ''BCM '' = 541934402, ''RCM '' = 541934418 (the code''s ASCII bytes, little-endian); never the 4-character code in the filter' {
        Get-SISqlAuditActionId 'BCM ' | Should -Be 541934402
        Get-SISqlAuditActionId 'RCM ' | Should -Be 541934418
        Get-SISqlAuditActionId 'SL  ' | Should -Be 538987603 -Because 'the documented example: SELECT ''SL  '''
        $f = Get-SISqlAuditPredicate -Principals @((P 'id-si-engine'), (P 'id-si-web'), (P 'id-si-mcp'))
        $f | Should -Be ("(server_principal_name <> '{0}' AND server_principal_name <> '{1}' AND server_principal_name <> '{2}') OR (action_id <> 541934402 AND action_id <> 541934418)" -f (P 'id-si-engine'), (P 'id-si-web'), (P 'id-si-mcp'))
        $f | Should -Not -Match "'BCM|'RCM"
        @($script:SIBaselineAuditGroups).Count | Should -Be 10
        $script:SIBaselineAuditGroups | Should -Contain 'AUDIT_CHANGE_GROUP'
    }
    It 'the PUT sends back EVERY field it read and does not set (a PUT resets what it omits)' {
        $cur = [pscustomobject]@{ properties = [pscustomobject]@{ state = 'Enabled'; isAzureMonitorTargetEnabled = $true; auditActionsAndGroups = $script:Defaults; predicateExpression = ''
            isDevopsAuditEnabled = $true; queueDelayMs = 1500; retentionDays = 7; isManagedIdentityInUse = $true; isStorageSecondaryKeyInUse = $false
            storageAccountSubscriptionId = '00000000-0000-0000-0000-000000000000'; storageEndpoint = '' } }
        $b = (Get-SISqlAuditSettingBody -ExcludePrincipals @((P 'id-si-engine')) -Current $cur).properties
        $b.isDevopsAuditEnabled | Should -BeTrue; $b.queueDelayMs | Should -Be 1500; $b.retentionDays | Should -Be 7
        $b.isManagedIdentityInUse | Should -BeTrue; $b.isStorageSecondaryKeyInUse | Should -BeFalse
        $b.storageAccountSubscriptionId | Should -Be '00000000-0000-0000-0000-000000000000'; $b.Contains('storageEndpoint') | Should -BeTrue
        $b.state | Should -Be 'Enabled'; $b.predicateExpression | Should -Match '^\(server_principal_name'
        # and through the converge: the field is still there after SI's PUT
        New-Fake
        $global:SAFake.Auditing.properties | Add-Member -NotePropertyName isDevopsAuditEnabled -NotePropertyValue $true
        $global:SAFake.Auditing.properties | Add-Member -NotePropertyName queueDelayMs -NotePropertyValue 1500
        $null = Invoke-SISqlAuditConverge -Arm $script:Arm -ServerId $script:Srv -WorkspaceResourceId $script:Ws -ResourceGroup $script:RgName -IdentityNames (Record) -Sleep $script:NoSleep
        $global:SAFake.Auditing.properties.isDevopsAuditEnabled | Should -BeTrue
        $global:SAFake.Auditing.properties.queueDelayMs | Should -Be 1500
    }
    It 'a filter on SI''s server that is NOT SI''s form (the principal-only one, a customer''s) is REPLACED by SI''s form, and the line quotes it' {
        $old = "server_principal_name <> '{0}'" -f (P 'id-si-engine')
        New-Fake -Groups (Get-SISqlAuditSettingBody).properties.auditActionsAndGroups -Predicate $old
        $r = Invoke-SISqlAuditConverge -Arm $script:Arm -ServerId $script:Srv -WorkspaceResourceId $script:Ws -ResourceGroup $script:RgName -IdentityNames (Record) -Sleep $script:NoSleep
        $r.Action | Should -Be 'scope'; $r.Ok | Should -BeTrue -Because ($r.Lines -join '; ')
        ($r.Lines -join "`n") | Should -Match ("the filter on the server is not SecurityInsight's form and is replaced: " + [regex]::Escape($old))
        (Get-SISqlAuditPredicateShape -Predicate $global:SAFake.Auditing.properties.predicateExpression).Form | Should -Be 'si'
    }
    It 'THE ONE FOREIGN LIST: another workspace, a storage account, an event hub rule OR an event hub name alone, a partner, the audit''s own storage endpoint -- each SKIPPED, nothing written' {
        $d = { param($p) [pscustomobject]@{ name = 'cust'; properties = [pscustomobject]($p + @{ logs = @([pscustomobject]@{ category = 'SQLSecurityAuditEvents'; enabled = $true }) }) } }
        $cases = [ordered]@{
            workspace   = @{ workspaceId = '/x/workspaces/log-customer' }
            storage     = @{ storageAccountId = '/x/storageAccounts/stcust' }
            ehRule      = @{ eventHubAuthorizationRuleId = '/x/authorizationRules/r' }
            ehNameOnly  = @{ eventHubName = 'audit-hub' }
            partner     = @{ marketplacePartnerId = '/x/partner/p' }
        }
        foreach ($k in $cases.Keys) {
            New-Fake -MoreDiags @((& $d $cases[$k]))
            $r = Invoke-SISqlAuditConverge -Arm $script:Arm -ServerId $script:Srv -WorkspaceResourceId $script:Ws -ResourceGroup $script:RgName -IdentityNames (Record) -Sleep $script:NoSleep
            $r.Action | Should -Be 'skip' -Because $k
            $global:SAFake.Writes.Count | Should -Be 0 -Because $k
        }
        New-Fake -State 'Disabled' -StorageEndpoint 'https://stcust.blob.core.windows.net/'
        (Invoke-SISqlAuditConverge -Arm $script:Arm -ServerId $script:Srv -WorkspaceResourceId $script:Ws -ResourceGroup $script:RgName -IdentityNames (Record) -Sleep $script:NoSleep).Action | Should -Be 'skip' -Because 'the audit''s own storage endpoint, on or off'
        # SI's own workspace in a customer's setting is not foreign
        New-Fake -MoreDiags @((& $d @{ workspaceId = $script:Ws }))
        (Invoke-SISqlAuditConverge -Arm $script:Arm -ServerId $script:Srv -WorkspaceResourceId $script:Ws -ResourceGroup $script:RgName -IdentityNames (Record) -Sleep $script:NoSleep).Action | Should -Be 'scope'
    }
    It 'RETENTION 90 days (owner, every product): raised and READ BACK; a raise that does not read back is said, never claimed' {
        New-Fake -Retention 30
        $x = Set-SILaTableRetention -Arm $script:Arm -WorkspaceResourceId $script:Ws
        $x.Ok | Should -BeTrue; $x.Line | Should -Match 'kept 90 days \(read back\)'
        New-Fake -Retention 30; $global:SAFake.TableIgnoresPatch = $true
        $y = Set-SILaTableRetention -Arm $script:Arm -WorkspaceResourceId $script:Ws
        $y.Ok | Should -BeFalse; $y.Line | Should -Match 'reads 30 after the change'
        New-Fake -Retention 365
        (Set-SILaTableRetention -Arm $script:Arm -WorkspaceResourceId $script:Ws).Line | Should -Match 'kept 365 days' -Because 'never lowered'
        $script:SIBaselineAuditDays | Should -Be 90
    }
}
Describe 'the updater step and the wiring' {
    BeforeAll {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
        $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-SIUpdaterSqlAuditStep' }, $true)
        . ([scriptblock]::Create($fn.Extent.Text))
        $script:UpdLog = New-Object System.Collections.Generic.List[string]
        function script:Write-UpdLog([string]$m) { $script:UpdLog.Add($m) }
        $script:Env = @{ SI_UPDATER_PRO_SQL_SERVER = 'sql-si-x.example.test' }
    }
    It 'converges the install''s server from the record in the store; never throws; a server outside the resource group is not touched' {
        New-Fake; $script:UpdLog.Clear()
        $store = @{ Invoke = { param($q, $p, $who) if ($q -match "Name = N'IdentityNames'") { , @([pscustomobject]@{ Value = (Record) }) } } }
        $r = Invoke-SIUpdaterSqlAuditStep -Env $script:Env -SubscriptionId $script:Sub -ResourceGroup $script:RgName -TenantId $script:Tid -Store $store -Arm $script:Arm -Lib $script:Lib -Sleep $script:NoSleep -WorkspaceResourceId $script:Ws
        $r.Action | Should -Be 'scope'; $r.Ok | Should -BeTrue -Because ($script:UpdLog -join '; ')
        $global:SAFake.Auditing.properties.predicateExpression | Should -Be (Get-SISqlAuditPredicate -Principals @((P 'id-si-engine'), (P 'id-si-web'), (P 'id-si-mcp')))
        New-Fake; $global:SAFake.ServerThere = $false; $script:UpdLog.Clear()
        Invoke-SIUpdaterSqlAuditStep -Env $script:Env -SubscriptionId $script:Sub -ResourceGroup $script:RgName -Arm $script:Arm -Lib $script:Lib -IdentityNames (Record) -WorkspaceResourceId $script:Ws | Should -BeNullOrEmpty
        $global:SAFake.Writes.Count | Should -Be 0
        ($script:UpdLog -join "`n") | Should -Match 'not in the install''s resource group'
        $script:UpdLog.Clear()
        { $null = Invoke-SIUpdaterSqlAuditStep -Env $script:Env -SubscriptionId $script:Sub -ResourceGroup $script:RgName -Arm { throw 'Azure answered 500' } -Lib $script:Lib -WorkspaceResourceId $script:Ws } | Should -Not -Throw
        ($script:UpdLog -join "`n") | Should -Match '^WARNING: SQL auditing: not checked'
        Invoke-SIUpdaterSqlAuditStep -Env @{ SI_UPDATER_PRO_SQL_SERVER = '' } -SubscriptionId $script:Sub -ResourceGroup $script:RgName -Arm $script:Arm -Lib $script:Lib | Should -BeNullOrEmpty
    }
    It 'MEDIUM 8 + 6: a skip is ONE line (no server named, the library missing); a failed or impossible read of the identity names keeps the filter and says so' {
        $script:UpdLog.Clear()
        Invoke-SIUpdaterSqlAuditStep -Env @{ SI_UPDATER_PRO_SQL_SERVER = '' } -SubscriptionId $script:Sub -ResourceGroup $script:RgName -Arm $script:Arm -Lib $script:Lib | Should -BeNullOrEmpty
        @($script:UpdLog) | Should -Be @('SQL auditing: no database server is named for this install -- not checked here')
        $script:UpdLog.Clear()
        Invoke-SIUpdaterSqlAuditStep -Env $script:Env -SubscriptionId $script:Sub -ResourceGroup $script:RgName -Arm $script:Arm -Lib (Join-Path $TestDrive 'missing.ps1') | Should -BeNullOrEmpty
        @($script:UpdLog) | Should -Be @('SQL auditing: the release''s security-baseline file is missing -- not checked; the next update tries again')
        # the store's read FAILS on a server that carries SI's filter: held, nothing written, said
        $want = @((P 'id-si-engine'), (P 'id-si-web'), (P 'id-si-mcp'))
        New-Fake -Groups (Get-SISqlAuditSettingBody).properties.auditActionsAndGroups -Predicate (Get-SISqlAuditPredicate -Principals $want); $script:UpdLog.Clear()
        $bad = @{ Invoke = { param($q, $p, $who) throw 'Login failed for user' } }
        $r = Invoke-SIUpdaterSqlAuditStep -Env $script:Env -SubscriptionId $script:Sub -ResourceGroup $script:RgName -TenantId $script:Tid -Store $bad -Arm $script:Arm -Lib $script:Lib -Sleep $script:NoSleep -WorkspaceResourceId $script:Ws
        $r.Action | Should -Be 'held'; $global:SAFake.Writes.Count | Should -Be 0
        ($script:UpdLog -join "`n") | Should -Match 'WARNING: SQL auditing: the identity names could not be read \(Login failed'
        # no store at all: the same (never the standard names)
        $script:UpdLog.Clear()
        $r2 = Invoke-SIUpdaterSqlAuditStep -Env $script:Env -SubscriptionId $script:Sub -ResourceGroup $script:RgName -TenantId $script:Tid -Arm $script:Arm -Lib $script:Lib -Sleep $script:NoSleep -WorkspaceResourceId $script:Ws
        $r2.Action | Should -Be 'held'; $global:SAFake.Writes.Count | Should -Be 0
        ($script:UpdLog -join "`n") | Should -Match 'not reachable for the identity names -- the audit filter that is set is kept'
    }
    It 'WIRING: every update run (not apply-settings) runs the step, right after Key Vault purge protection; setup passes the identities' {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        $iApply = $src.IndexOf("Write-UpdLog 'apply-settings run: the settings handed over in the web app were applied -- nothing else runs'")
        $iKv = $src.IndexOf('$null = Invoke-SIUpdaterKeyVaultPurgeStep -Env $Env -SubscriptionId $sub -ResourceGroup $rg')
        $iStep = $src.IndexOf('$null = Invoke-SIUpdaterSqlAuditStep -Env $Env -SubscriptionId $sub -ResourceGroup $rg -TenantId $tenant -Store $proStore')
        $iStep | Should -BeGreaterThan $iKv; $iKv | Should -BeGreaterThan $iApply
        $g = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\_shared\SI-GuidedInstallData.ps1'))
        $g | Should -Match "'Set-SISqlServerAuditSetup' -Arguments \(\[ordered\]@\{ ServerId = [^\r\n]*IdentityResourceGroup = \[string\]\`$n\.ResourceGroup; TenantId = \[string\]\`$ctx\.Values\['tenantId'\]"
        $b = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Set-SISecurityBaseline.ps1'))
        $b | Should -Match 'Get-SISqlAuditDecision -Auditing \$aud -Extended \$ext [^\r\n]*-ExcludePrincipals @\(\$exr\.Principals\)'
        $b | Should -Match '-ExcludePrincipals @\(\$s\.Exclude\)'
    }
}
