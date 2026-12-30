#Requires -Version 7.0
<#
    EVERY KIND WRITTEN TO cfg.ChangeLog FITS IN ITS COLUMN. SQL Server refuses a longer one, and the change it belongs to is then
    not saved. Found 2026-12-15: the kind of a software exception had 19 characters, the column holds 16, so marking a false
    positive on one server was refused on every real database -- no test ran the statement on one.

    Every INSERT into cfg.ChangeLog in the shipped code is read (web app, engine, updater, setup, SQL). A literal kind is measured.
    A kind that comes from a variable must be a writer this file knows, with the closed list its values come from; a new one is
    red until its list is named here. The width is the shipped column's, and on a real SQL Server the database's own: every kind
    is written there and read back.
    Opt-in real SQL: SI_TEST_LOCALSQL (the test runner sets it). Marking and undoing an exception on real SQL, with the web app's
    own statements: SoftwareExceptionLocalSqlTests (xunit).
#>
if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:HasSql = $false
    try { $script:HasSql = [bool]"$env:SI_TEST_LOCALSQL".Trim() -and $null -ne ('System.Data.SqlClient.SqlConnection' -as [type]) } catch { $script:HasSql = $false }
}
BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:Read = { param([string]$Rel) [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, $Rel)) }
    $script:SettingsSql = & $script:Read 'sql/si-pro-settings.sql'

    # the values of one SQL VALUES (...) / SELECT list, split at its own commas (a string or a nested bracket is one value)
    $script:SplitList = {
        param([string]$Text)
        $out = New-Object System.Collections.Generic.List[string]; $depth = 0; $quoted = $false; $part = New-Object System.Text.StringBuilder
        foreach ($ch in $Text.ToCharArray()) {
            if ($ch -eq "'") { $quoted = -not $quoted }
            if (-not $quoted) {
                if ($ch -eq '(') { $depth++ } elseif ($ch -eq ')') { if ($depth -eq 0) { break }; $depth-- }
                elseif ($ch -eq ',' -and $depth -eq 0) { $out.Add($part.ToString().Trim()); $null = $part.Clear(); continue }
            }
            $null = $part.Append($ch)
        }
        $out.Add($part.ToString().Trim())
        return , $out.ToArray()
    }
    # every INSERT into the change log of one text: @{ File; Line; Kind } -- Kind = the value's own text, $null = the column is
    # not named (the row keeps NULL), '?' = the statement could not be read
    $script:WritersOf = {
        param([string]$File, [string]$Text)
        $glue = '(?:\\n"\s*\)\s*;\s*\w+\.Append\(\s*\$?")?'   # a C# statement built from two pieces
        foreach ($m in [regex]::Matches($Text, '(?i)\bINSERT\s+(?:INTO\s+)?\[?cfg\]?\.\[?ChangeLog\]?(?=[\s(])')) {
            $line = $Text.Substring(0, $m.Index).Split("`n").Count
            $rest = $Text.Substring($m.Index + $m.Length, [Math]::Min(4000, $Text.Length - $m.Index - $m.Length))
            $h = [regex]::Match($rest, '^\s*\((?<cols>[^)]*)\)' + $glue + '\s*(?:VALUES\s*\(|SELECT\s+)', 'IgnoreCase')
            if (-not $h.Success) { [pscustomobject]@{ File = $File; Line = $line; Kind = '?' }; continue }
            $cols = @($h.Groups['cols'].Value.Split(',') | ForEach-Object { $_.Trim().Trim('[', ']') })
            $i = [array]::IndexOf($cols, 'Kind')
            if ($i -lt 0) { [pscustomobject]@{ File = $File; Line = $line; Kind = $null }; continue }
            $v = & $script:SplitList $rest.Substring($h.Length)
            [pscustomobject]@{ File = $File; Line = $line; Kind = $(if ($v.Count -gt $i) { $v[$i] } else { '?' }) }
        }
    }
    $script:LiteralOf = { param([string]$Kind) $m = [regex]::Match($Kind, "^N?'{1,2}(?<v>[^']+)'{1,2}$"); if ($m.Success) { $m.Groups['v'].Value } else { $null } }

    $script:Writers = @(foreach ($d in 'engine', 'setup', 'container', 'launcher', 'auth', 'ops', 'sql', 'pro-management/src', 'pro-management/deploy') {
        $dir = [IO.Path]::Combine($script:SIRoot, $d); if (-not (Test-Path -LiteralPath $dir)) { continue }
        foreach ($f in (Get-ChildItem -LiteralPath $dir -Recurse -File)) {
            if ($f.Extension -notin '.ps1', '.psm1', '.cs', '.cshtml', '.sql' -or $f.FullName -match '[\\/](bin|obj|vendor)[\\/]') { continue }
            $t = [IO.File]::ReadAllText($f.FullName); if ($t -notmatch '(?i)ChangeLog') { continue }
            & $script:WritersOf $f.FullName.Substring($script:SIRoot.Length + 1).Replace('\', '/') $t
        }
    })

    # ---- the closed lists a variable kind comes from, read from the code itself ----
    $strings = { param([string]$Text, [string]$Pattern) $m = [regex]::Match($Text, $Pattern); if ($m.Success) { @([regex]::Matches($m.Groups['l'].Value, '["''](?<v>[A-Za-z0-9_-]+)["'']') | ForEach-Object { $_.Groups['v'].Value }) } }
    $cfg = & $script:Read 'engine/pro-settings/SI-ProConfig.ps1'
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($cfg, [ref]$null, [ref]$null)
    $items = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$script:SIProItemKinds' }, $true)
    $table = $items.Right.Find({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $true)
    $web = 'pro-management/src/SI.Management.Web/'
    $const = { param([string]$Rel, [string]$Name) & $strings (& $script:Read ($web + $Rel)) ('const string ' + $Name + ' = (?<l>"[^"]+")') }
    $script:Lists = @{
        item     = @($table.KeyValuePairs | ForEach-Object { $_.Item1.Extent.Text })
        document = @(& $strings (& $script:Read 'engine/pro-settings/SI-ProSettings.ps1') '(?m)^\$script:SIProDocKinds = @\((?<l>[^)]+)\)')
        webdoc   = @(& $strings (& $script:Read ($web + 'Changes/DocumentValidator.cs')) 'IReadOnlyList<string> Kinds = \[(?<l>[^\]]+)\]')
        # what the web app writes as an item: its own names, every one of them an item kind of the engine (checked below)
        webitem  = @(
            & $const 'Changes/ItemValidator.cs' 'Rule'; & $const 'Changes/ItemValidator.cs' 'AssetTagging'; & $const 'Changes/ItemValidator.cs' 'SchemaOverlay'
            & $const 'Changes/DataModelItemValidator.cs' 'Kind'; & $const 'Changes/ItemOverrideRepository.cs' 'RuleTierKind'; & $const 'Changes/OwnershipMapValidator.cs' 'Kind'
            & $strings (& $script:Read ($web + 'Changes/TemplateConformance.cs')) 'TemplatedKinds = \{(?<l>[^}]+)\}'; & $strings (& $script:Read ($web + 'Changes/TemplateConformance.cs')) 'FormerTemplateKinds = \{(?<l>[^}]+)\}'
        )
        report   = @(& $strings (& $script:Read ($web + 'Reports/ReportStore.cs')) 'IReadOnlyList<string> Kinds = \[(?<l>[^\]]+)\]')
        journal  = @(& $const 'ChangeJournal/ConfigRevertHandler.cs' 'SourceUndo'; & $const 'ChangeJournal/ConfigRevertHandler.cs' 'SourceRestore')
    }
    # ---- the writers whose kind is a variable, and the list each one's values come from ----
    $script:Known = @{
        'engine/pro-settings/SI-OutputColumnWrite.ps1|@Kind'        = 'item'
        'engine/pro-settings/SI-ProConfig.ps1|@Kind'                = 'item'
        'engine/pro-settings/SI-ProConfig.ps1|@k{0}'                = 'item'
        'engine/pro-settings/SI-TemplateVersioning.ps1|@Kind'       = 'item'
        'engine/pro-settings/SI-ProSettings.ps1|@Kind'              = 'document'
        ($web + 'Changes/DocumentRepository.cs|@Kind')              = 'webdoc'
        ($web + 'Changes/ItemOverrideRepository.cs|@Kind')          = 'webitem'
        ($web + 'Changes/ItemStoreCore.cs|@Kind')                   = 'webitem'
        ($web + 'Changes/TemplateConformance.cs|@Kind')             = 'webitem'
        ($web + 'Reports/ReportStore.cs|@kd{i}')                    = 'report'
        ($web + 'ChangeJournal/ConfigApplier.cs|@LogKind')          = 'journal'
        # DATA-SI3-B004: the one settings writer cfg.SettingSet takes its change-log kind as @LogKind -- passed ONLY by the web app's
        # ConfigApplier (its undo / restore source, the journal list); every PowerShell writer leaves it NULL (checked below)
        'sql/si-pro-settings.sql|@LogKind'                          = 'journal'
    }
    $script:LogKindCallers = @(foreach ($d in 'engine', 'setup', 'container') {
        foreach ($f in (Get-ChildItem -LiteralPath ([IO.Path]::Combine($script:SIRoot, $d)) -Recurse -File -Filter *.ps1)) { if ([IO.File]::ReadAllText($f.FullName) -match '@LogKind\b') { $f.FullName.Substring($script:SIRoot.Length + 1) } }
    })
    $script:Kinds = @(
        foreach ($x in $script:Writers) {
            if (-not $x.Kind) { continue }
            $lit = & $script:LiteralOf $x.Kind
            if ($lit) { [pscustomobject]@{ Kind = $lit; From = ('{0}:{1}' -f $x.File, $x.Line) }; continue }
            $list = $script:Known[('{0}|{1}' -f $x.File, $x.Kind)]
            if ($list) { foreach ($k in $script:Lists[$list]) { [pscustomobject]@{ Kind = $k; From = ('{0}:{1}' -f $x.File, $x.Line) } } }
        }
    )
    # the shipped width: what a new install's column gets (the additive statement of the settings schema)
    $script:Width = [int][regex]::Match($script:SettingsSql, "(?m)^IF COL_LENGTH\('cfg\.ChangeLog', 'Kind'\) IS NULL\r?\nALTER TABLE cfg\.ChangeLog ADD Kind NVARCHAR\((\d+)\) NULL;").Groups[1].Value
}

Describe 'every kind written to the change log fits in its column' -Tag 'database' {
    It 'the scan sees the writers (control: it cannot pass by reading nothing)' {
        $script:Writers.Count | Should -BeGreaterThan 80
        @($script:Kinds.Kind | Select-Object -Unique).Count | Should -BeGreaterThan 30
        @($script:Writers | Where-Object { $_.Kind -eq '?' } | ForEach-Object { '{0}:{1}' -f $_.File, $_.Line }) | Should -BeNullOrEmpty -Because 'every statement is read'
        foreach ($n in $script:Lists.Keys) { $script:Lists[$n].Count | Should -BeGreaterThan 1 -Because "the list '$n' is read from the code" }
    }
    It 'a kind that comes from a variable is a writer this file knows, with the list its values come from' {
        $unknown = @($script:Writers | Where-Object { $_.Kind -and -not (& $script:LiteralOf $_.Kind) -and -not $script:Known.ContainsKey(('{0}|{1}' -f $_.File, $_.Kind)) } | ForEach-Object { '{0}:{1}  {2}' -f $_.File, $_.Line, $_.Kind })
        $unknown | Should -BeNullOrEmpty -Because 'name the closed list its values come from in this file, so that each of them is measured'
        $seen = @($script:Writers | ForEach-Object { '{0}|{1}' -f $_.File, $_.Kind })
        @($script:Known.Keys | Where-Object { $_ -notin $seen }) | Should -BeNullOrEmpty -Because 'no entry for a writer that is gone'
        $script:LogKindCallers | Should -BeNullOrEmpty -Because 'cfg.SettingSet''s @LogKind comes only from the web app''s ConfigApplier (the journal list) -- a PowerShell caller would need its own list here'
        [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'pro-management/src/SI.Management.Web/ChangeJournal/ConfigApplier.cs')) | Should -Match '@LogKind = @LogKind' -Because 'the web app passes it to cfg.SettingSet'
    }
    It 'every item kind the web app writes is one of the engine''s' {
        @($script:Lists.webitem + $script:Lists.report | Where-Object { $_ -notin $script:Lists.item } | Select-Object -Unique) | Should -BeNullOrEmpty
    }
    It 'no kind is longer than the column' {
        $script:Width | Should -BeGreaterThan 0
        @($script:Kinds | Where-Object { $_.Kind.Length -gt $script:Width } | ForEach-Object { "'{0}' has {1} characters, the column holds {2} ({3})" -f $_.Kind, $_.Kind.Length, $script:Width, $_.From }) | Should -BeNullOrEmpty -Because 'SQL Server refuses it, and the change is not saved'
    }
    It 'on a real SQL Server: the column is as wide as shipped, and every kind is written and read back' -Skip:(-not $script:HasSql) {
        $db = 'si_clk_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $run = {
            param([string]$Database, [string]$Sql, $Kind, [switch]$Scalar)
            $cn = New-Object System.Data.SqlClient.SqlConnection ("Server={0};Database={1};{2};TrustServerCertificate=True;Pooling=false" -f "$env:SI_TEST_LOCALSQL".Trim(), $Database, $env:SI_TEST_SQL_AUTH)
            $cn.Open()
            try { $c = $cn.CreateCommand(); $c.CommandTimeout = 300; $c.CommandText = $Sql; if ($Kind) { $null = $c.Parameters.AddWithValue('@k', $Kind) }; if ($Scalar) { $c.ExecuteScalar() } else { $null = $c.ExecuteNonQuery() } } finally { $cn.Close() }
        }
        & $run 'master' "CREATE DATABASE [$db];"
        try {
            foreach ($b in ([regex]::Split($script:SettingsSql, '(?m)^\s*$') | Where-Object { ($_ -replace '(?m)^\s*--.*$', '').Trim() })) { & $run $db $b }
            (& $run $db "SELECT COL_LENGTH('cfg.ChangeLog', 'Kind') / 2;" -Scalar) | Should -Be $script:Width
            foreach ($k in @($script:Kinds.Kind | Select-Object -Unique)) {
                & $run $db "INSERT cfg.ChangeLog (Name, Scope, Kind, Action, ChangedBy) VALUES (N'x', N'item', @k, N'Set', N'test');" $k
                (& $run $db 'SELECT TOP (1) Kind FROM cfg.ChangeLog ORDER BY ChangeId DESC;' -Scalar) | Should -Be $k
            }
            { & $run $db "INSERT cfg.ChangeLog (Name, Scope, Kind, Action, ChangedBy) VALUES (N'x', N'item', @k, N'Set', N'test');" ('a' * ($script:Width + 1)) } | Should -Throw '*truncated*' -Because 'a longer one is refused, never cut'
        } finally { try { & $run 'master' "ALTER DATABASE [$db] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$db];" } catch { } }
    }
}
