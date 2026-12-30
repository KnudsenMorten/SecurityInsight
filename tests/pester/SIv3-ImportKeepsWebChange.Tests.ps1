#Requires -Version 7.0
<#
    DATA-SI3-019 -- THE IMPORT NEVER OVERWRITES A NEWER DATABASE VALUE (settings, documents, configuration items, connectors).

    setup\Import-SIProSettings.ps1 used to write every planned row into the database, so a value changed in the web app since
    the last import was overwritten by the older value from the custom files on the next install re-run. Now the import
    compares with the table first (Get-SIProImportGuard): the last WRITER decides (UpdatedBy), not the time -- the guided
    install rewrites the file's configuration block right before every import, so the file always looks newer.
      no row -> write | the same -> nothing (no change-log row) | last written by an import -> write |
      anyone else (the web app, the updater, setup) -> KEPT, listed with both values (informational, exit code unchanged)
    The four tables: cfg.Setting (Name + Scope), cfg.Document (Kind + Key), cfg.ItemOverride (Kind + ItemKey), cfg.Connector
    (Name). Always written: the tagging write switches the v2.2 import check forces off, and the ServiceNow connectors it
    imports disarmed (V1-PARITY-1). A control switch is imported like any other setting (DATA-SI3-B004: no second approval,
    owner 2026-12-22); a failed write throws.
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:HasSql = [bool]($env:SI_TEST_LOCALSQL)
}

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\pro-settings\SI-ProSettings.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-ProParts.ps1')
    $script:ConnPart = Join-SIProPartPath -Root $script:SIRoot -Name 'cmdb.connector'
    if (Test-Path -LiteralPath $script:ConnPart) { . $script:ConnPart }
    $script:Imp = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Import-SIProSettings.ps1'))
    $script:Cat = @(
        [pscustomobject]@{ name = 'SI_EnableAI';            type = 'bool'; engines = @();           edition = 'community'; secret = $false }
        [pscustomobject]@{ name = 'SI_AssetLimit_Endpoint'; type = 'int';  engines = @('endpoint'); edition = 'community'; secret = $false; min = 0 }
        [pscustomobject]@{ name = 'SI_Sinks_Endpoint';      type = 'list'; engines = @('endpoint'); edition = 'community'; secret = $false }
        [pscustomobject]@{ name = 'SI_StorageAccount';      type = 'text'; engines = @();           edition = 'community'; secret = $false }
    )
    function script:PlanRow($n, $s, $v, $line = 7, $kv = $null) {
        if ($kv) { [pscustomobject]@{ Name = $n; Scope = $s; Value = $null; KeyVaultSecretName = $kv; Line = $line; Source = 'config\SecurityInsight.custom.ps1' } }
        else { [pscustomobject]@{ Name = $n; Scope = $s; Value = $v; Line = $line; Source = 'config\SecurityInsight.custom.ps1' } }
    }
    function script:DbRow($n, $s, $json, $by, $kv = $null) {
        [pscustomobject]@{ Name = $n; Scope = $s; ValueJson = $json; KeyVaultSecretName = $kv; UpdatedAt = [datetime]'2026-12-20T14:02:00'; UpdatedBy = $by }
    }
    function script:DocRow($kind, $key, $body) { [pscustomobject]@{ Kind = $kind; Key = $key; Body = $body; Source = 'risk-analysis-detection\RiskAnalysisGlobalExclusions.custom.json' } }
    function script:DbDoc($kind, $key, $body, $by) { [pscustomobject]@{ Kind = $kind; Key = $key; Body = $body; UpdatedAt = [datetime]'2026-12-20T14:02:00'; UpdatedBy = $by } }
    function script:ItemRow($kind, $key, $state, $body, $format = 'json') { [pscustomobject]@{ Kind = $kind; Key = $key; State = $state; Body = $body; Format = $format; BaseVersion = $null; BaseHash = $null; Source = 'risk-analysis-detection\x.custom.json' } }
    function script:DbItem($kind, $key, $state, $body, $by, $format = 'json') { [pscustomobject]@{ Kind = $kind; ItemKey = $key; State = $state; BodyJson = $body; Format = $format; UpdatedAt = [datetime]'2026-12-20T14:02:00'; UpdatedBy = $by } }
    function script:ConnRow($name, $action, $server = 's2') { [pscustomobject]@{ Action = $action; Definition = [ordered]@{ Name = $name; Kind = 'sql'; Enabled = $true; Mode = 'whatif'; SettingsJson = ('{{"server":"{0}","database":"d"}}' -f $server) } } }
    function script:DbConn($name, $by) { [pscustomobject]@{ Name = $name; Kind = 'sql'; Enabled = 1; Mode = 'apply'; AllowCreate = 0; AllowClose = 0; UpdatedAt = [datetime]'2026-12-20T14:02:00'; UpdatedBy = $by } }
    # a database seam that answers the import guard's one read per table
    function script:New-FakeStore([hashtable]$Rows) {
        $rows = $Rows
        [pscustomobject]@{ Name = 'fake'; Invoke = {
            param($sql, $p, $mode)
            foreach ($t in 'Setting', 'Document', 'ItemOverride', 'Connector') { if ($sql -match "FROM cfg\.$t\b") { return @($rows[$t]) } }
            @()
        }.GetNewClosure() }
    }
}

Describe 'DATA-SI3-019: the guard (Get-SIProImportSettingGuard, pure)' -Tag 'database' {
    It 'no row in the database -> written' {
        $g = Get-SIProImportSettingGuard -Rows @((PlanRow 'SI_StorageAccount' 'solution' 'sta')) -Existing @()
        @($g.Write).Count | Should -Be 1; @($g.Kept).Count | Should -Be 0; @($g.Same).Count | Should -Be 0
    }
    It 'the database already holds the same value (spacing, a list, a Key Vault name in another case) -> nothing written' {
        $g = Get-SIProImportSettingGuard -Rows @(
                (PlanRow 'SI_StorageAccount' 'solution' 'sta'),
                (PlanRow 'SI_Sinks_Endpoint' 'engine:endpoint' @('a', 'b')),
                (PlanRow 'SI_AssetLimit_Endpoint' 'engine:endpoint' 25),
                (PlanRow 'OpenAI_apiKey' 'solution' $null 9 'SI-OpenAI-Key')) -Existing @(
                (DbRow 'SI_StorageAccount' 'solution' '"sta"' 'anna@contoso.com'),
                (DbRow 'SI_Sinks_Endpoint' 'engine:endpoint' "[`n  `"a`",`n  `"b`"`n]" 'anna@contoso.com'),
                (DbRow 'si_assetlimit_endpoint' 'ENGINE:endpoint' ' 25 ' 'anna@contoso.com'),
                (DbRow 'OpenAI_apiKey' 'solution' $null 'anna@contoso.com' 'si-openai-key'))
        @($g.Same).Count | Should -Be 4; @($g.Write).Count | Should -Be 0; @($g.Kept).Count | Should -Be 0
    }
    It 'a different value last written by an import -> written (the file is still its source)' {
        $g = Get-SIProImportSettingGuard -Rows @((PlanRow 'SI_StorageAccount' 'solution' 'new')) -Existing @((DbRow 'SI_StorageAccount' 'solution' '"old"' 'installer@contoso.com (import)'))
        @($g.Write).Count | Should -Be 1; @($g.Kept).Count | Should -Be 0
    }
    It 'a different value last written by <By> -> KEPT, with both values, the file and line, the writer and time' -ForEach @(
        @{ By = 'anna@contoso.com' }, @{ By = 'guided install' }, @{ By = 'caj-si-updater' }, @{ By = 'SecurityInsight update' }
    ) {
        $g = Get-SIProImportSettingGuard -Rows @((PlanRow 'SI_StorageAccount' 'solution' 'old' 41)) -Existing @((DbRow 'SI_StorageAccount' 'solution' '"web"' $By))
        @($g.Write).Count | Should -Be 0
        @($g.Kept).Count | Should -Be 1
        $k = $g.Kept[0]
        $k.SqlValue | Should -Be '"web"'; $k.FileValue | Should -Be '"old"'; $k.UpdatedBy | Should -Be $By
        $k.FileSource | Should -Be 'config\SecurityInsight.custom.ps1, line 41'
        $k.UpdatedAt | Should -Be '2026-12-20 14:02 UTC'
        $k.Text | Should -Match 'the database value stays'
    }
    It 'scopes are separate: a person''s engine:<x> row does not keep the solution row' {
        $g = Get-SIProImportSettingGuard -Rows @((PlanRow 'SI_AssetLimit_Endpoint' 'solution' 10), (PlanRow 'SI_AssetLimit_Endpoint' 'engine:endpoint' 10)) `
            -Existing @((DbRow 'SI_AssetLimit_Endpoint' 'engine:endpoint' '50' 'anna@contoso.com'))
        @($g.Write | ForEach-Object Scope) | Should -Be @('solution')
        @($g.Kept | ForEach-Object Scope) | Should -Be @('engine:endpoint')
    }
    It 'a forced V1-parity row (the tagging write switch forced off) is written even over a person''s ON' {
        $g = Get-SIProImportSettingGuard -Rows @((PlanRow 'SI_Pro_AssetTagging_Apply' 'solution' $false $null)) `
            -Existing @((DbRow 'SI_Pro_AssetTagging_Apply' 'solution' 'true' 'anna@contoso.com')) -Forced @([pscustomobject]@{ Name = 'SI_Pro_AssetTagging_Apply'; Scope = 'solution' })
        @($g.Write).Count | Should -Be 1; @($g.Kept).Count | Should -Be 0
    }
    It 'a kept row becomes a note (informational, exit code 0) and leaves the imported rows' {
        $plan = [pscustomobject]@{ Rows = @((PlanRow 'SI_StorageAccount' 'solution' 'old'), (PlanRow 'SI_EnableAI' 'solution' $true)); Skipped = @(); Overrides = @() }
        $g = Get-SIProImportSettingGuard -Rows @($plan.Rows) -Existing @((DbRow 'SI_StorageAccount' 'solution' '"web"' 'anna@contoso.com'))
        $null = Add-SIProImportKeptInfo -Plan $plan -Kept @($g.Kept)
        @($plan.Rows | ForEach-Object Name) | Should -Be @('SI_EnableAI')
        $rv = Get-SIProImportReview -Settings $plan
        $rv.ExitCode | Should -Be 0
        @($rv.Informational).Count | Should -Be 1
        $rv.Informational[0].Text | Should -Match 'SI_StorageAccount.*anna@contoso\.com.*the database value stays'
    }
}

Describe 'DATA-SI3-019: the same guard for documents, configuration items and connectors (Get-SIProImportGuard, pure)' {
    It 'documents: no row -> written; the same JSON in other spacing -> nothing; import-owned -> written; a person''s -> KEPT' {
        $g = Get-SIProImportGuard -Entity document -Rows @(
                (DocRow 'exclusions' 'global' '{ "ExcludedAssetTags": ["a"] }'),
                (DocRow 'exclusions' 'ReportA' '{"ExcludedCves":["CVE-1"]}'),
                (DocRow 'exclusions' 'ReportB' '{"ExcludedCves":["CVE-2"]}'),
                (DocRow 'weights' 'solution' '{"x":1}')) -Existing @(
                (DbDoc 'exclusions' 'ReportA' "{`n  `"ExcludedCves`": [ `"CVE-1`" ]`n}" 'anna@contoso.com'),
                (DbDoc 'EXCLUSIONS' 'reportb' '{"ExcludedCves":["CVE-9"]}' 'installer@contoso.com (import)'),
                (DbDoc 'weights' 'solution' '{"x":5}' 'anna@contoso.com'))
        @($g.Write | ForEach-Object Key) | Should -Be @('global', 'ReportB')
        @($g.Same | ForEach-Object Key) | Should -Be @('ReportA')
        @($g.Kept).Count | Should -Be 1
        $k = $g.Kept[0]
        $k.Entity | Should -Be 'document'; $k.Name | Should -Be 'weights/solution'; $k.UpdatedBy | Should -Be 'anna@contoso.com'
        $k.FileSource | Should -Be 'risk-analysis-detection\RiskAnalysisGlobalExclusions.custom.json'
        $k.Text | Should -Match 'weights/solution \(document\).*anna@contoso\.com.*the database value stays'
        $k.Text | Should -Not -Match '"x"' -Because 'a body is summarised (length + hash), never printed'
    }
    It 'a tier rule (YAML) compares as text: line endings and a BOM do not count, a changed comment does' {
        $yaml = "# my rule`nTier: 3`nMatch: x`n"
        $g = Get-SIProImportGuard -Entity document -Rows @((DocRow 'rule' 'endpoint/A' ([char]0xFEFF + $yaml.Replace("`n", "`r`n"))), (DocRow 'rule' 'endpoint/B' $yaml)) `
            -Existing @((DbDoc 'rule' 'endpoint/A' $yaml 'anna@contoso.com'), (DbDoc 'rule' 'endpoint/B' ($yaml -replace 'my rule', 'her rule') 'anna@contoso.com'))
        @($g.Same | ForEach-Object Key) | Should -Be @('endpoint/A')
        @($g.Kept | ForEach-Object Name) | Should -Be @('rule/endpoint/B')
    }
    It 'configuration items: State + Format + body decide; the base version / hash do not; inherit with no row = nothing' {
        $g = Get-SIProImportGuard -Entity override -Rows @(
                (ItemRow 'riskindex' 'row/a' 'override' '{"w":1}'),
                (ItemRow 'riskindex' 'row/b' 'disable' $null),
                (ItemRow 'rule' 'endpoint/c' 'override' "x: 1`n" 'yaml'),
                (ItemRow 'riskindex' 'row/d' 'inherit' $null),
                (ItemRow 'riskindex' 'row/e' 'override' '{"w":2}'),
                (ItemRow 'riskindex' 'row/f' 'override' '{"w":3}')) -Existing @(
                (DbItem 'riskindex' 'row/a' 'override' '{ "w": 1 }' 'anna@contoso.com'),
                (DbItem 'riskindex' 'row/b' 'disable' $null 'anna@contoso.com'),
                (DbItem 'rule' 'endpoint/c' 'override' "x: 1`r`n" 'anna@contoso.com' 'yaml'),
                (DbItem 'riskindex' 'row/e' 'disable' $null 'anna@contoso.com'),
                (DbItem 'riskindex' 'row/f' 'override' '{"w":9}' 'setup (import)'))
        @($g.Same | ForEach-Object Key) | Should -Be @('row/a', 'row/b', 'endpoint/c', 'row/d')
        @($g.Write | ForEach-Object Key) | Should -Be @('row/f')
        @($g.Kept).Count | Should -Be 1
        $g.Kept[0].Name | Should -Be 'riskindex/row/e'; $g.Kept[0].Scope | Should -Be 'item'
        $g.Kept[0].SqlValue | Should -Match '^disable, empty$'
        $g.Kept[0].FileValue | Should -Match '^override, \d+ characters, SHA-256 [0-9a-f]{12}'
    }
    It 'connectors: the plan''s ''same'' writes nothing; no row -> written; import-owned -> written; a person''s -> KEPT' {
        $g = Get-SIProImportGuard -Entity connector -Rows @((ConnRow 'c-same' 'same'), (ConnRow 'c-new' 'create'), (ConnRow 'c-imp' 'update'), (ConnRow 'c-web' 'update')) `
            -Existing @((DbConn 'c-same' 'anna@contoso.com'), (DbConn 'c-imp' 'x (import)'), (DbConn 'C-WEB' 'anna@contoso.com'))
        @($g.Same | ForEach-Object { $_.Definition.Name }) | Should -Be @('c-same')
        @($g.Write | ForEach-Object { $_.Definition.Name }) | Should -Be @('c-new', 'c-imp')
        @($g.Kept).Count | Should -Be 1
        $k = $g.Kept[0]
        $k.Name | Should -Be 'connector/c-web'; $k.Scope | Should -Be 'connector'
        $k.SqlValue | Should -Be 'enabled True, mode apply, create False, close False'
        $k.FileValue | Should -Be 'enabled True, mode whatif, create False, close False'
        $k.FileSource | Should -Be 'the close-loop settings (SI_VulnSync_*)'
    }
    It 'a ServiceNow connector the v2.2 import check imports DISARMED is written even over a person''s armed one (forced, by name)' {
        $g = Get-SIProImportGuard -Entity connector -Rows @((ConnRow 'snow' 'update')) -Existing @((DbConn 'snow' 'anna@contoso.com')) -Forced @('SNOW')
        @($g.Write).Count | Should -Be 1; @($g.Kept).Count | Should -Be 0
    }
    It 'kept documents / items / connectors become notes and leave their plan''s rows' {
        $dp = [pscustomobject]@{ Rows = @((DocRow 'weights' 'solution' '{"x":1}'), (DocRow 'exclusions' 'global' '{}')); Skipped = @() }
        $g = Get-SIProImportGuard -Entity document -Rows @($dp.Rows) -Existing @((DbDoc 'weights' 'solution' '{"x":5}' 'anna@contoso.com'))
        $null = Add-SIProImportKeptInfo -Plan $dp -Kept @($g.Kept) -Entity document
        @($dp.Rows | ForEach-Object Key) | Should -Be @('global')
        $cp = [pscustomobject]@{ Rows = @((ConnRow 'c-web' 'update'), (ConnRow 'c-new' 'create')); Skipped = @() }
        $gc = Get-SIProImportGuard -Entity connector -Rows @($cp.Rows) -Existing @((DbConn 'c-web' 'anna@contoso.com'))
        $null = Add-SIProImportKeptInfo -Plan $cp -Kept @($gc.Kept) -Entity connector
        @($cp.Rows | ForEach-Object { $_.Definition.Name }) | Should -Be @('c-new')
        $rv = Get-SIProImportReview -Documents $dp -Connectors $cp
        $rv.ExitCode | Should -Be 0
        @($rv.Informational | ForEach-Object Name) | Should -Be @('weights/solution', 'connector/c-web')
    }
}

Describe 'DATA-SI3-019: the guarded writers (Invoke-SIProImportWrites, fake database)' {
    It 'writes ONLY the rows the guard allows, each through its own writer with the import''s reason' {
        Mock Set-SIProDocument { }
        Mock Set-SIProItem { }
        $st = New-FakeStore @{ Document = @((DbDoc 'weights' 'solution' '{"x":5}' 'anna@contoso.com')); ItemOverride = @((DbItem 'riskindex' 'row/a' 'override' '{"w":9}' 'x (import)')) }
        $gd = Invoke-SIProImportWrites -Store $st -Entity document -Rows @((DocRow 'weights' 'solution' '{"x":1}'), (DocRow 'exclusions' 'global' '{}')) -By 'me (import)'
        Should -Invoke Set-SIProDocument -Times 1 -Exactly -ParameterFilter { $Kind -eq 'exclusions' -and $Key -eq 'global' -and $ChangedBy -eq 'me (import)' -and $Reason -like 'imported from *' }
        @($gd.Kept).Count | Should -Be 1; @($gd.Write).Count | Should -Be 1
        $gi = Invoke-SIProImportWrites -Store $st -Entity override -Rows @((ItemRow 'riskindex' 'row/a' 'override' '{"w":1}')) -By 'me (import)' -Context ([pscustomobject]@{ Reports = @() })
        Should -Invoke Set-SIProItem -Times 1 -Exactly -ParameterFilter { $Kind -eq 'riskindex' -and $Key -eq 'row/a' -and $State -eq 'override' -and $null -ne $Context }
        @($gi.Write).Count | Should -Be 1
    }
    It 'connectors: written through Set-SIConnector; a person''s kept; the plan''s same untouched' {
        if (-not (Get-Command Set-SIConnector -ErrorAction SilentlyContinue)) { Set-ItResult -Skipped -Because 'the connector part is not in this tree'; return }
        Mock Set-SIConnector { }
        $st = New-FakeStore @{ Connector = @((DbConn 'c-web' 'anna@contoso.com'), (DbConn 'c-same' 'anna@contoso.com')) }
        $g = Invoke-SIProImportWrites -Store $st -Entity connector -Rows @((ConnRow 'c-web' 'update'), (ConnRow 'c-same' 'same'), (ConnRow 'c-new' 'create')) -By 'me (import)'
        Should -Invoke Set-SIConnector -Times 1 -Exactly -ParameterFilter { $Definition['Name'] -eq 'c-new' -and $Reason -eq 'imported from the close-loop settings (SI_VulnSync_*)' }
        @($g.Write).Count | Should -Be 1; @($g.Kept).Count | Should -Be 1; @($g.Same).Count | Should -Be 1
    }
    It 'a database that cannot be read writes nothing and throws' {
        Mock Set-SIProDocument { }
        $st = [pscustomobject]@{ Name = 'down'; Invoke = { param($sql, $p, $mode) throw 'login failed' } }
        { Invoke-SIProImportWrites -Store $st -Entity document -Rows @((DocRow 'exclusions' 'global' '{}')) -By 'me (import)' } | Should -Throw '*login failed*'
        Should -Invoke Set-SIProDocument -Times 0 -Exactly
    }
    It 'a control switch is imported like any other setting by one person (no second approval); a failed write throws' {
        Mock Set-SIProSetting { }
        $st = New-FakeStore @{ Setting = @() }
        $g = Invoke-SIProImportSettingWrites -Store $st -Catalog $script:Cat -Rows @((PlanRow 'SI_GuardMail_Enabled' 'solution' $false 12), (PlanRow 'SI_StorageAccount' 'solution' 'sta')) -By 'me (import)'
        @($g.Write | ForEach-Object Name) | Should -Be @('SI_GuardMail_Enabled', 'SI_StorageAccount')
        $g.PSObject.Properties.Name | Should -Not -Contain 'Refused'
        Should -Invoke Set-SIProSetting -Times 1 -Exactly -ParameterFilter { $Name -eq 'SI_GuardMail_Enabled' -and -not $ApprovedBy }
        Get-Command Add-SIProImportRefusedInfo -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        Mock Set-SIProSetting { throw 'the database is down' }
        { Invoke-SIProImportSettingWrites -Store $st -Catalog $script:Cat -Rows @((PlanRow 'SI_StorageAccount' 'solution' 'x')) -By 'me (import)' } | Should -Throw '*database is down*'
    }
}

Describe 'DATA-SI3-019: the importer writes every table only through the guard' {
    It 'no bare Set-SIProSetting loop over the plan; the guard''s writer with the forced rows; kept rows to the report' {
        # the importer itself never calls the setting writer: every setting write goes through the guard's writer
        $script:Imp | Should -Not -Match 'Set-SIProSetting\s+-Store'
        $script:Imp | Should -Match ([regex]::Escape('Invoke-SIProImportSettingWrites -Store $store -Catalog $catalog -Rows @($plan.Rows) -Forced @($v1Parity.Forced) -By $by'))
        $script:Imp | Should -Match ([regex]::Escape('Add-SIProImportKeptInfo -Plan $plan -Kept @($settingGuard.Kept)'))
        $script:Imp | Should -Not -Match 'Add-SIProImportRefusedInfo|second person'
        # the plan (no -Apply) says what -Apply will keep
        $script:Imp | Should -Match ([regex]::Escape('Get-SIProImportSettingGuard -Rows @($plan.Rows) -Existing @(Read-SIProImportSettingRows -Store $store) -Forced @($v1Parity.Forced) -Resets @(Read-SIProImportSettingResets -Store $store)'))
    }
}

Describe 'DATA-SI3-019 (review): a web-app "Reset to default" is a change too -- no row is not "never set"' {
    BeforeAll { function script:ResetRow($n, $s, $by) { [pscustomobject]@{ Name = $n; Scope = $s; Action = 'Reset'; ChangedBy = $by; ChangedAt = [datetime]'2026-12-21T09:30:00' } } }
    It 'reset by a person in the web app: KEPT (the default stays), reported with the file value and who reset it' {
        $g = Get-SIProImportSettingGuard -Rows @((PlanRow 'SI_StorageAccount' 'solution' 'old' 12)) -Existing @() -Resets @((ResetRow 'SI_StorageAccount' 'solution' 'anna@contoso.com'))
        @($g.Write).Count | Should -Be 0
        @($g.Kept).Count | Should -Be 1
        $g.Kept[0].SqlValue | Should -Be 'the default (reset)'
        $g.Kept[0].UpdatedBy | Should -Be 'anna@contoso.com'
        $g.Kept[0].Text | Should -Match 'reset to the default by anna@contoso\.com at 2026-12-21 09:30 UTC.*line 12.*"old" -- the default stays'
    }
    It 'reset by an import, no reset at all, another scope reset, or a forced V1-parity row: written' {
        (Get-SIProImportSettingGuard -Rows @((PlanRow 'SI_StorageAccount' 'solution' 'old')) -Resets @((ResetRow 'SI_StorageAccount' 'solution' 'x@contoso.com (import)'))).Write.Count | Should -Be 1
        (Get-SIProImportSettingGuard -Rows @((PlanRow 'SI_StorageAccount' 'solution' 'old')) -Resets @()).Write.Count | Should -Be 1
        (Get-SIProImportSettingGuard -Rows @((PlanRow 'SI_AssetLimit_Endpoint' 'solution' 5)) -Resets @((ResetRow 'SI_AssetLimit_Endpoint' 'engine:endpoint' 'anna@contoso.com'))).Write.Count | Should -Be 1
        (Get-SIProImportSettingGuard -Rows @((PlanRow 'SI_Pro_AssetTagging_Apply' 'solution' $false)) -Resets @((ResetRow 'SI_Pro_AssetTagging_Apply' 'solution' 'anna@contoso.com')) `
            -Forced @([pscustomobject]@{ Name = 'SI_Pro_AssetTagging_Apply'; Scope = 'solution' })).Write.Count | Should -Be 1
    }
    It 'documents, items and connectors: the raw write loops are gone; one guarded writer per table, with the disarmed connectors forced' {
        foreach ($raw in 'Set-SIProDocument -Store', 'Set-SIProItem -Store', 'Set-SIConnector -Store') {
            $script:Imp.Contains($raw) | Should -BeFalse -Because "the importer must not write '$raw' around the guard"
        }
        foreach ($e in 'document', 'override', 'connector') { $script:Imp | Should -Match ("Entity = '{0}'" -f $e) }
        $script:Imp | Should -Match ([regex]::Escape('Invoke-SIProImportWrites -Store $store -Entity $ge.Entity -Rows @($ge.Plan.Rows) -Forced @($ge.Forced) -By $by -Context $ctx'))
        $script:Imp | Should -Match ([regex]::Escape('Add-SIProImportKeptInfo -Plan $ge.Plan -Kept @($gw.Kept) -Entity $ge.Entity'))
        $script:Imp | Should -Match ([regex]::Escape("Forced = @(`$v1ConnsSeen | Where-Object { `$_.Disarmed } | ForEach-Object { [string]`$_.Definition.Name })"))
        # the plan prints the same for the three tables before the one 'nothing written' line
        $script:Imp.IndexOf('Read-SIProImportRows -Store $store -Entity $ge.Entity') | Should -BeLessThan $script:Imp.IndexOf("if (-not `$Apply) { Write-Host '[INFO] nothing written")
        $script:Imp.IndexOf('Read-SIProImportRows -Store $store -Entity $ge.Entity') | Should -BeGreaterThan 0
    }
}

Describe 'DATA-SI3-019 real SQL: a web-app change survives the import in all four tables; a re-run writes nothing' -Skip:(-not $script:HasSql) {
    BeforeAll {
        $script:Db = 'si_t_import019_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $master = "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
        $c = New-Object System.Data.SqlClient.SqlConnection $master; $c.Open()
        try { $cmd = $c.CreateCommand(); $cmd.CommandText = "CREATE DATABASE [$($script:Db)]"; [void]$cmd.ExecuteNonQuery() } finally { $c.Dispose() }
        $dbCs = "Server=$($env:SI_TEST_LOCALSQL);Database=$($script:Db);$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
        $connect = { New-Object System.Data.SqlClient.SqlConnection $dbCs }.GetNewClosure()
        $script:Store = New-SIProSettingsStore -Server 'local' -Database $script:Db -Connect $connect
        # the whole settings schema, through the ONE apply every path uses (the writers' procedures and triggers included)
        . (Join-Path $script:SIRoot 'engine\pro-settings\SI-ProSchema.ps1')
        $applied = Invoke-SIProSchemaApply -SIRoot $script:SIRoot -Invoke $script:Store.Invoke -Names settings -Log { }
        if ($applied.Action -ne 'applied') { throw ("the settings schema was not applied: {0}" -f $applied.Reason) }
        $script:DocCtx = Get-SIProDocumentContext -SIRoot $script:SIRoot
        $script:Report = @($script:DocCtx.Reports)[0]
        function script:Count-Log { [int](@(& $script:Store.Invoke 'SELECT COUNT(*) AS N FROM cfg.ChangeLog' @{} 'reader' | ForEach-Object { $_ })[0].N) }
        function script:Get-Row($n, $s) { @(& $script:Store.Invoke 'SELECT ValueJson, UpdatedBy FROM cfg.Setting WHERE Name = @N AND Scope = @S' ([ordered]@{ N = $n; S = $s }) 'reader' | ForEach-Object { $_ }) | Select-Object -First 1 }
        function script:Get-One($sql, $p) { @(& $script:Store.Invoke $sql $p 'reader' | ForEach-Object { $_ }) | Select-Object -First 1 }
    }
    AfterAll {
        $master = "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
        $c = New-Object System.Data.SqlClient.SqlConnection $master; $c.Open()
        try { $cmd = $c.CreateCommand(); $cmd.CommandText = "ALTER DATABASE [$($script:Db)] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$($script:Db)];"; [void]$cmd.ExecuteNonQuery() } catch { } finally { $c.Dispose() }
    }
    It 'a value set in the web app stays; an imported one is updated from the file; a new one is inserted' {
        Set-SIProSetting -Store $script:Store -Catalog $script:Cat -Name 'SI_StorageAccount' -Scope 'solution' -Action Set -Value 'web-value' -ChangedBy 'anna@contoso.com' -Reason 'Settings page'
        Set-SIProSetting -Store $script:Store -Catalog $script:Cat -Name 'SI_AssetLimit_Endpoint' -Scope 'engine:endpoint' -Action Set -Value 10 -ChangedBy 'installer@contoso.com (import)' -Reason 'imported'
        $before = Count-Log
        $rows = @((PlanRow 'SI_StorageAccount' 'solution' 'old-file-value'), (PlanRow 'SI_AssetLimit_Endpoint' 'engine:endpoint' 20), (PlanRow 'SI_EnableAI' 'solution' $false))
        $g = Invoke-SIProImportSettingWrites -Store $script:Store -Catalog $script:Cat -Rows $rows -By 'installer@contoso.com (import)'
        (Get-Row 'SI_StorageAccount' 'solution').ValueJson | Should -Be '"web-value"'
        (Get-Row 'SI_StorageAccount' 'solution').UpdatedBy | Should -Be 'anna@contoso.com'
        (Get-Row 'SI_AssetLimit_Endpoint' 'engine:endpoint').ValueJson | Should -Be '20'
        (Get-Row 'SI_EnableAI' 'solution').ValueJson | Should -Be 'false'
        @($g.Kept | ForEach-Object Name) | Should -Be @('SI_StorageAccount')
        $g.Kept[0].SqlValue | Should -Be '"web-value"'
        (Count-Log) - $before | Should -Be 2 -Because 'only the two written rows get a change-log row'
    }
    It 'the same import again writes nothing and adds no change-log row' {
        $before = Count-Log
        $rows = @((PlanRow 'SI_StorageAccount' 'solution' 'old-file-value'), (PlanRow 'SI_AssetLimit_Endpoint' 'engine:endpoint' 20), (PlanRow 'SI_EnableAI' 'solution' $false))
        $g = Invoke-SIProImportSettingWrites -Store $script:Store -Catalog $script:Cat -Rows $rows -By 'installer@contoso.com (import)'
        @($g.Write).Count | Should -Be 0; @($g.Same).Count | Should -Be 2; @($g.Kept).Count | Should -Be 1
        (Count-Log) | Should -Be $before
        (Get-Row 'SI_StorageAccount' 'solution').ValueJson | Should -Be '"web-value"'
    }
    It 'REVIEW: an import-written row, then a web "Reset to default" (the row is deleted), then a re-import keeps the default' {
        (Get-Row 'SI_EnableAI' 'solution').UpdatedBy | Should -Be 'installer@contoso.com (import)' -Because 'the first case imported it'
        # the web app's reset: the row deleted, a 'Reset' change-log row by the person (SettingsStore.cs, the same as this writer)
        Set-SIProSetting -Store $script:Store -Catalog $script:Cat -Name 'SI_EnableAI' -Scope 'solution' -Action Reset -ChangedBy 'anna@contoso.com' -Reason 'Settings page: reset to default'
        Get-Row 'SI_EnableAI' 'solution' | Should -BeNullOrEmpty
        $before = Count-Log
        $rows = @((PlanRow 'SI_StorageAccount' 'solution' 'old-file-value'), (PlanRow 'SI_AssetLimit_Endpoint' 'engine:endpoint' 20), (PlanRow 'SI_EnableAI' 'solution' $false))
        $g = Invoke-SIProImportSettingWrites -Store $script:Store -Catalog $script:Cat -Rows $rows -By 'installer@contoso.com (import)'
        Get-Row 'SI_EnableAI' 'solution' | Should -BeNullOrEmpty -Because 'the default stays: the reset is the newer change'
        @($g.Kept | ForEach-Object Name | Sort-Object) | Should -Be @('SI_EnableAI', 'SI_StorageAccount')
        ($g.Kept | Where-Object Name -eq 'SI_EnableAI').SqlValue | Should -Be 'the default (reset)'
        (Count-Log) | Should -Be $before -Because 'nothing was written'
        # and again: still nothing
        $null = Invoke-SIProImportSettingWrites -Store $script:Store -Catalog $script:Cat -Rows $rows -By 'installer@contoso.com (import)'
        Get-Row 'SI_EnableAI' 'solution' | Should -BeNullOrEmpty
        (Count-Log) | Should -Be $before
    }
    It 'documents: the web app''s exclusions stay; the import''s own are rewritten; a re-run writes nothing' {
        Set-SIProDocument -Store $script:Store -Kind exclusions -Key global -Body '{ "_comment": "web", "ExcludedAssetTags": ["--Web--SI"] }' -ChangedBy 'anna@contoso.com' -Reason 'Exclusions page' -Context $script:DocCtx
        Set-SIProDocument -Store $script:Store -Kind exclusions -Key $script:Report -Body '{ "Comment": "x", "ExcludedCves": ["CVE-2025-54895"], "ExcludedConfigurationIds": [], "CveMinAgeDays": 30 }' -ChangedBy 'installer@contoso.com (import)' -Reason 'imported' -Context $script:DocCtx
        $rows = @((DocRow 'exclusions' 'global' '{ "_comment": "file", "ExcludedAssetTags": ["--File--SI"] }'), (DocRow 'exclusions' $script:Report '{ "Comment": "x", "ExcludedCves": ["CVE-2025-54896"], "ExcludedConfigurationIds": [], "CveMinAgeDays": 30 }'))
        $g = Invoke-SIProImportWrites -Store $script:Store -Entity document -Rows $rows -By 'installer@contoso.com (import)'
        (Get-One 'SELECT Body, UpdatedBy FROM cfg.Document WHERE Kind = N''exclusions'' AND [Key] = N''global''' @{}).Body | Should -Match '--Web--SI'
        (Get-One 'SELECT Body FROM cfg.Document WHERE Kind = N''exclusions'' AND [Key] = @K' ([ordered]@{ K = $script:Report })).Body | Should -Match 'CVE-2025-54896'
        @($g.Kept | ForEach-Object Name) | Should -Be @('exclusions/global')
        $before = Count-Log
        $again = Invoke-SIProImportWrites -Store $script:Store -Entity document -Rows $rows -By 'installer@contoso.com (import)'
        @($again.Write).Count | Should -Be 0; @($again.Same).Count | Should -Be 1; @($again.Kept).Count | Should -Be 1
        (Count-Log) | Should -Be $before
    }
    It 'configuration items: the web app''s state stays; the import''s own goes back to the template as the file says' {
        Set-SIProItem -Store $script:Store -Kind rule -Key 'endpoint/ImportGuardWeb' -State disable -ChangedBy 'anna@contoso.com' -Reason 'Rules page'
        Set-SIProItem -Store $script:Store -Kind rule -Key 'endpoint/ImportGuardImp' -State disable -ChangedBy 'installer@contoso.com (import)' -Reason 'imported'
        $rows = @((ItemRow 'rule' 'endpoint/ImportGuardWeb' 'inherit' $null 'yaml'), (ItemRow 'rule' 'endpoint/ImportGuardImp' 'inherit' $null 'yaml'))
        $g = Invoke-SIProImportWrites -Store $script:Store -Entity override -Rows $rows -By 'installer@contoso.com (import)' -Context (Get-SIProConfigContext -SIRoot $script:SIRoot)
        (Get-One 'SELECT State, UpdatedBy FROM cfg.ItemOverride WHERE Kind = N''rule'' AND ItemKey = N''endpoint/ImportGuardWeb''' @{}).State | Should -Be 'disable'
        Get-One 'SELECT State FROM cfg.ItemOverride WHERE Kind = N''rule'' AND ItemKey = N''endpoint/ImportGuardImp''' @{} | Should -BeNullOrEmpty
        @($g.Kept | ForEach-Object Name) | Should -Be @('rule/endpoint/ImportGuardWeb')
    }
    It 'connectors: the web app''s connector stays; the import''s own is updated from the close-loop settings' {
        if (-not (Get-Command Set-SIConnector -ErrorAction SilentlyContinue)) { Set-ItResult -Skipped -Because 'the connector part is not in this tree'; return }
        Set-SIConnector -Store $script:Store -Definition ([ordered]@{ Name = 'vuln-web'; Kind = 'sql'; Enabled = $true; Mode = 'whatif'; SettingsJson = '{"server":"s1","database":"d"}' }) -ChangedBy 'anna@contoso.com' -Reason 'Connectors page'
        Set-SIConnector -Store $script:Store -Definition ([ordered]@{ Name = 'vuln-imp'; Kind = 'sql'; Enabled = $true; Mode = 'whatif'; SettingsJson = '{"server":"s1","database":"d"}' }) -ChangedBy 'installer@contoso.com (import)' -Reason 'imported'
        $g = Invoke-SIProImportWrites -Store $script:Store -Entity connector -Rows @((ConnRow 'vuln-web' 'update' 's2'), (ConnRow 'vuln-imp' 'update' 's2')) -By 'installer@contoso.com (import)'
        (Get-One 'SELECT SettingsJson FROM cfg.Connector WHERE Name = N''vuln-web''' @{}).SettingsJson | Should -Match '"s1"'
        (Get-One 'SELECT SettingsJson FROM cfg.Connector WHERE Name = N''vuln-imp''' @{}).SettingsJson | Should -Match '"s2"'
        @($g.Kept | ForEach-Object Name) | Should -Be @('connector/vuln-web')
    }
}
