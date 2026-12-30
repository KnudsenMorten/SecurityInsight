#Requires -Version 5.1
<#
    The settings' shared definitions: the settings catalog and its validation (Test-SISettingValue), the JSON documents'
    and tier rules' readers and validators -- used by the settings database layer (SI-ProSettings.ps1, SI-ProConfig.ps1,
    SI-ProSettingWrite.ps1), the updater and the web app's twins.

    DATA-SI3-B004/B007: the old Settings page's FILE EDITOR (it rewrote config\SecurityInsight.custom.ps1,
    launcher\<engine>\LauncherConfig.custom.ps1, the *.custom.json documents and the *.custom.yaml rules) is gone -- every
    setting and item is written to the settings database only (cfg.SettingSet). What stays that reads a settings file
    (Get-SIPs1Assignments, Get-SISettingsTargets, Read-SISettingsText) is the one-time IMPORT of an operator's file into
    the database (setup\Import-SIProSettings.ps1), on the accepted list until the delete release.#>


function Get-SIPs1Assignments {
    <#
        PURE. Every `$global:Name = ...` assignment in a PowerShell text. Per assignment: Name, Line, TopLevel (not
        inside an if / function / loop), Literal (a plain value: string, number, $true/$false/$null, or an array of
        those), Value (when literal), ValueText, and the offsets needed to edit it.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$tokens, [ref]$errors)
    $found = $ast.FindAll({ param($n)
        $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
        $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
        $n.Left.VariablePath.UserPath -match '^global:[A-Za-z_][A-Za-z0-9_]*$'
    }, $true)
    foreach ($a in $found) {
        $name = ($a.Left.VariablePath.UserPath -replace '^global:', '')
        # Top level = the statement's parent chain reaches the script block without an if / loop / function / try.
        $p = $a.Parent; $top = $true
        while ($p -and -not ($p -is [System.Management.Automation.Language.ScriptBlockAst] -and $null -eq $p.Parent)) {
            if ($p -isnot [System.Management.Automation.Language.NamedBlockAst] -and $p -isnot [System.Management.Automation.Language.ScriptBlockAst]) { $top = $false; break }
            $p = $p.Parent
        }
        $expr = $null
        $right = $a.Right
        if ($right -is [System.Management.Automation.Language.PipelineAst] -and $right.PipelineElements.Count -eq 1 -and
            $right.PipelineElements[0] -is [System.Management.Automation.Language.CommandExpressionAst]) {
            $expr = $right.PipelineElements[0].Expression
        } elseif ($right -is [System.Management.Automation.Language.CommandExpressionAst]) {
            $expr = $right.Expression
        }
        $literal = $false; $value = $null
        if ($expr -and $a.Operator -eq [System.Management.Automation.Language.TokenKind]::Equals) {
            $isVar = $expr -is [System.Management.Automation.Language.VariableExpressionAst]
            $okVar = (-not $isVar) -or ($expr.VariablePath.UserPath -in 'true', 'false', 'null')
            $hasVar = @($expr.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] -and $n.VariablePath.UserPath -notin 'true', 'false', 'null' }, $true)).Count -gt 0
            $hasCall = @($expr.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -or $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -or $n -is [System.Management.Automation.Language.SubExpressionAst] }, $true)).Count -gt 0
            $isHash = @($expr.FindAll({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] -or $n -is [System.Management.Automation.Language.ScriptBlockExpressionAst] }, $true)).Count -gt 0
            if ($okVar -and -not $hasVar -and -not $hasCall -and -not $isHash) {
                try { $value = $expr.SafeGetValue(); $literal = $true } catch { $literal = $false }
            }
        }
        $vs = if ($expr) { $expr.Extent.StartOffset } else { $right.Extent.StartOffset }
        $ve = if ($expr) { $expr.Extent.EndOffset } else { $right.Extent.EndOffset }
        [pscustomobject]@{
            Name = $name; Line = $a.Extent.StartLineNumber; TopLevel = $top; Literal = $literal
            Value = $value; ValueText = $Text.Substring($vs, $ve - $vs)
            StatementStart = $a.Extent.StartOffset; StatementEnd = $a.Extent.EndOffset; ValueStart = $vs; ValueEnd = $ve
        }
    }
}

function Get-SISettingsTargets {
    <#
        PURE given a root. The ONLY files the page may write, by key -- the browser names a key, never a path:
        'solution' = config\SecurityInsight.custom.ps1; 'engine:<name>' = launcher\<name>\LauncherConfig.custom.ps1 for
        every engine folder that ships a LauncherConfig.defaults.ps1 or LauncherConfig.custom.sample.ps1.
    #>
    param([Parameter(Mandatory)][string]$SIRoot)
    $t = [ordered]@{ 'solution' = (Join-Path $SIRoot 'config\SecurityInsight.custom.ps1') }
    foreach ($d in @(Get-ChildItem -LiteralPath (Join-Path $SIRoot 'launcher') -Directory -ErrorAction SilentlyContinue | Sort-Object Name)) {
        if ($d.Name -eq '_lib') { continue }
        if ((Test-Path -LiteralPath (Join-Path $d.FullName 'LauncherConfig.defaults.ps1')) -or (Test-Path -LiteralPath (Join-Path $d.FullName 'LauncherConfig.custom.sample.ps1'))) {
            $t[('engine:{0}' -f $d.Name)] = (Join-Path $d.FullName 'LauncherConfig.custom.ps1')
        }
    }
    $t
}

function Get-SIFileHash {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { -join ($sha.ComputeHash([System.IO.File]::ReadAllBytes($Path)) | ForEach-Object { $_.ToString('x2') }) } finally { $sha.Dispose() }
}

function Read-SISettingsText {
    <# The text of a settings file (empty when absent) and whether it carries a UTF-8 BOM. #>
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return [pscustomobject]@{ Text = ''; Bom = $true; Exists = $false } }
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $bom = $bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF
    $text = if ($bom) { [System.Text.Encoding]::UTF8.GetString($bytes, 3, $bytes.Length - 3) } else { [System.Text.Encoding]::UTF8.GetString($bytes) }
    [pscustomobject]@{ Text = $text; Bom = $bom; Exists = $true }
}

function Get-SISettingsCatalog {
    param([Parameter(Mandatory)][string]$SIRoot)
    $p = Join-Path $SIRoot 'config\settings.catalog.locked.json'
    if (-not (Test-Path -LiteralPath $p)) { throw "settings catalog not found: $p" }
    (Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json).settings
}

function Get-SISettingsRetiredNames {
    <#
        The settings that no longer exist (the catalog's "retired" list). A value left for one -- in a configuration file
        or a Pro settings row -- is ignored without a message: never imported, never refused, never applied.
    #>
    param([string]$SIRoot)
    # default: the solution root this function's own file ships in (engine\pro-settings\ -> root) -- read from the
    # function itself, so it holds however and from whichever scope this file was loaded
    if (-not $SIRoot) { $SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.ScriptBlock.File)) }
    if (-not $SIRoot) { return @() }
    $p = Join-Path $SIRoot 'config\settings.catalog.locked.json'
    if (-not (Test-Path -LiteralPath $p)) { return @() }
    $c = Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json
    if (-not $c.PSObject.Properties['retired']) { return @() }
    @($c.retired | Where-Object { $_ } | ForEach-Object { [string]$_ })
}

function ConvertTo-SISettingNumber {
    <#
        PURE. A 'number' setting's value as a finite [double], or $null when it is not one. A real number (any integer or
        decimal type) is taken as is; text is parsed with the INVARIANT culture only -- '0.01' is a number, '0,01' is not,
        whatever the machine's culture -- so the same text means the same value on every host. NaN and infinity are not
        numbers here. Booleans, lists and everything else are refused.
    #>
    param([AllowNull()]$Value)
    if ($null -eq $Value -or $Value -is [bool]) { return $null }
    $d = [double]::NaN
    if ($Value -is [string]) {
        if (-not [double]::TryParse($Value, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return $null }
    } elseif ($Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal] -or $Value -is [single] -or
              $Value -is [int16] -or $Value -is [byte] -or $Value -is [sbyte] -or $Value -is [uint16] -or $Value -is [uint32] -or $Value -is [uint64]) {
        $d = [double]$Value
    } else { return $null }
    if ([double]::IsNaN($d) -or [double]::IsInfinity($d)) { return $null }
    $d
}

function Test-SISettingValue {
    <# PURE. $null when the value fits the setting's type, else the reason. #>
    param([Parameter(Mandatory)]$Setting, [AllowNull()]$Value)
    switch ([string]$Setting.type) {
        'number' {
            $d = ConvertTo-SISettingNumber $Value
            if ($null -eq $d) { return 'must be a number' }
            $inv = [System.Globalization.CultureInfo]::InvariantCulture
            if ($null -ne $Setting.min -and $d -lt [double]$Setting.min) { return [string]::Format($inv, 'must be at least {0}', [double]$Setting.min) }
            if ($null -ne $Setting.max -and $d -gt [double]$Setting.max) { return [string]::Format($inv, 'must be at most {0}', [double]$Setting.max) }
        }
        'bool'   { if ($Value -isnot [bool]) { return 'must be true or false' } }
        'int'    {
            $n = 0L
            if (-not [long]::TryParse([string]$Value, [ref]$n)) { return 'must be a whole number' }
            if ($null -ne $Setting.min -and $n -lt [long]$Setting.min) { return ('must be at least {0}' -f $Setting.min) }
            if ($null -ne $Setting.max -and $n -gt [long]$Setting.max) { return ('must be at most {0}' -f $Setting.max) }
        }
        'list'   { if ($null -ne $Value -and -not ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string])) { return 'must be a list' } }
        'enum'   { if (@($Setting.values) -notcontains [string]$Value) { return ('must be one of: {0}' -f (@($Setting.values) -join ', ')) } }
        default  { if ($null -ne $Value -and $Value -isnot [string]) { return 'must be text' } }
    }
    if ($Setting.pattern -and $null -ne $Value -and [string]$Value -ne '' -and [string]$Value -notmatch [string]$Setting.pattern) { return ('does not match the expected format ({0})' -f $Setting.patternHint) }
    $null
}

# =====================================================================================================================
#  PHASE 2 -- the JSON settings: Risk Analysis exclusions and risk weights (risk-analysis-detection\*.custom.json)
#  🔴 Every exclusion value and every weight field / value-map key is pasted into a KQL query by the engine, which
#  escapes only a double quote. A backslash, a quote or a line break could break or change the query, so each value
#  is checked against a strict pattern here -- the page's only way in.
# =====================================================================================================================
$script:SIJsonPatterns = @{
    Cve      = '^CVE-\d{4}-\d{4,7}$'
    ConfigId = '^[A-Za-z0-9._:\-]{1,128}$'
    Tag      = '^[^"\\\r\n]{1,128}$'
    Field    = '^[A-Za-z_][A-Za-z0-9_]{0,63}$'
    MapKey   = '^[^"\\\r\n]{1,64}$'
    IpRange  = '^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$'
}
$script:SIWeightEngines = @('endpoint', 'identity', 'azure', 'publicip')

function ConvertTo-SIJsonText {
    <# PURE. Stable, readable JSON (2-space indent). A list is ALWAYS an array -- PS 5.1's ConvertTo-Json writes a one-item list as a bare value. #>
    param([AllowNull()]$Value, [int]$Level = 0)
    $pad = '  ' * $Level; $pad1 = '  ' * ($Level + 1)
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [bool]) { if ($Value) { return 'true' } else { return 'false' } }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal] -or $Value -is [single]) {
        return ([string]::Format([System.Globalization.CultureInfo]::InvariantCulture, '{0}', $Value))
    }
    if ($Value -is [string]) {
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.Append('"')
        foreach ($ch in $Value.ToCharArray()) {
            switch ($ch) {
                '"'  { [void]$sb.Append('\"') } '\' { [void]$sb.Append('\\') }
                "`n" { [void]$sb.Append('\n') } "`r" { [void]$sb.Append('\r') } "`t" { [void]$sb.Append('\t') }
                default { if ([int]$ch -lt 32) { [void]$sb.Append(('\u{0:x4}' -f [int]$ch)) } else { [void]$sb.Append($ch) } }
            }
        }
        [void]$sb.Append('"'); return $sb.ToString()
    }
    $pairs = $null
    if ($Value -is [System.Collections.IDictionary]) { $pairs = @(foreach ($k in $Value.get_Keys()) { ,@([string]$k, $Value[$k]) }) }
    elseif ($Value -is [pscustomobject]) { $pairs = @(foreach ($p in $Value.PSObject.Properties) { ,@($p.Name, $p.Value) }) }
    if ($null -ne $pairs) {
        if ($pairs.Count -eq 0) { return '{}' }
        $items = foreach ($p in $pairs) { $pad1 + (ConvertTo-SIJsonText $p[0]) + ': ' + (ConvertTo-SIJsonText $p[1] ($Level + 1)) }
        return "{`n" + ($items -join ",`n") + "`n$pad}"
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $arr = @($Value)
        if ($arr.Count -eq 0) { return '[]' }
        $items = foreach ($v in $arr) { $pad1 + (ConvertTo-SIJsonText $v ($Level + 1)) }
        return "[`n" + ($items -join ",`n") + "`n$pad]"
    }
    return (ConvertTo-SIJsonText ([string]$Value) $Level)
}

function Get-SIRaReportNames {
    <# The Risk Analysis report names in the shipped query file -- the only names an exclusion file may be created for. #>
    param([Parameter(Mandatory)][string]$SIRoot)
    $p = Join-Path $SIRoot 'risk-analysis-detection\RiskAnalysis_Queries_Locked.yaml'
    if (-not (Test-Path -LiteralPath $p)) { return @() }
    @([regex]::Matches([System.IO.File]::ReadAllText($p), '(?m)^\s*-\s*ReportName:\s*([A-Za-z0-9_]+)\s*$') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
}

function Resolve-SIJsonTarget {
    <# A JSON settings key -> its file, or $null. 'exclusions:global' | 'exclusions:<Report>' (a shipped report) | 'weights'. #>
    param([Parameter(Mandatory)][string]$SIRoot, [Parameter(Mandatory)][string]$Key, [string[]]$Reports)
    $dir = Join-Path $SIRoot 'risk-analysis-detection'
    if ($Key -eq 'exclusions:global') { return (Join-Path $dir 'RiskAnalysisGlobalExclusions.custom.json') }
    if ($Key -eq 'weights') { return (Join-Path $dir 'riskscore_weighted.schema.custom.json') }
    if ($Key -match '^exclusions:([A-Za-z0-9_]+)$') {
        $r = $Matches[1]
        if (-not $Reports) { $Reports = Get-SIRaReportNames -SIRoot $SIRoot }
        if ($Reports -contains $r) { return (Join-Path $dir ('{0}.exclude.custom.json' -f $r)) }
    }
    $null
}

function Test-SIJsonChange {
    <# PURE. The reasons a change to a JSON settings file is not allowed (empty = allowed). #>
    param([Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)][string]$Property, [AllowNull()]$Value)
    $why = New-Object System.Collections.Generic.List[string]
    function _list($v, $rx, $what) {
        foreach ($x in @($v)) { if ([string]$x -notmatch $rx) { $why.Add(("'{0}' is not a valid {1}" -f $x, $what)) } }
    }
    if ($Key -eq 'exclusions:global') {
        # #541: the global exclusions -- asset tags, assets (CI ids or names) and address ranges -- reach every report whose
        # scope declares them (data-model/report-scope, the Risk Analysis scope preamble)
        switch ($Property) {
            'ExcludedAssetTags' { _list $Value $script:SIJsonPatterns.Tag 'tag (no quotes, backslashes or line breaks)' }
            'ExcludedAssets'    { _list $Value $script:SIJsonPatterns.Tag 'asset id or name (no quotes, backslashes or line breaks)' }
            'ExcludedIpRanges'  { _list $Value $script:SIJsonPatterns.IpRange 'IPv4 address or range (a.b.c.d/nn)' }
            default             { $why.Add('only ExcludedAssetTags, ExcludedAssets and ExcludedIpRanges can be set globally'); return $why.ToArray() }
        }
    } elseif ($Key -like 'exclusions:*') {
        switch ($Property) {
            'ExcludedCves'             { _list $Value $script:SIJsonPatterns.Cve 'CVE id (CVE-YYYY-NNNN)' }
            'ExcludedConfigurationIds' { _list $Value $script:SIJsonPatterns.ConfigId 'configuration id (letters, digits, . _ : -)' }
            'ExcludedAssetTags'        { _list $Value $script:SIJsonPatterns.Tag 'tag (no quotes, backslashes or line breaks)' }
            'ExcludedAssets'           { _list $Value $script:SIJsonPatterns.Tag 'asset id or name (no quotes, backslashes or line breaks)' }
            'ExcludedIpRanges'         { _list $Value $script:SIJsonPatterns.IpRange 'IPv4 address or range (a.b.c.d/nn)' }
            'CveMinAgeDays'            { $n = 0; if (-not [int]::TryParse([string]$Value, [ref]$n) -or $n -lt 0 -or $n -gt 3650) { $why.Add('CveMinAgeDays must be a whole number from 0 to 3650') } }
            default                    { $why.Add("'$Property' is not an exclusion setting") }
        }
    } elseif ($Key -eq 'weights') {
        if ($script:SIWeightEngines -notcontains $Property) { $why.Add("'$Property' is not an engine (endpoint, identity, azure, publicip)"); return $why.ToArray() }
        if ($null -eq $Value) { return $why.ToArray() }   # null = remove this engine's weights
        # Multipliers are BASIS-100 WHOLE NUMBERS, as the engine reads them (RA-WeightedFactors.ps1 casts each to [int]
        # and divides by 100): 100 = 1.0x, 150 = 1.5x. A decimal like 1.5 would become 2 = 0.02x -- silently no weight --
        # so it is refused rather than accepted. A multiplier is 1..1000 (up to 10x); the cap is 0 (none) .. 10000 (100x,
        # what two fields at 10x can reach). The real weights in use run 100..175.
        function _whole($v, [double]$lo, [double]$hi) {
            $d = 0.0
            if (-not [double]::TryParse([string]$v, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return $false }
            ($d -eq [Math]::Floor($d)) -and $d -ge $lo -and $d -le $hi
        }
        $combine = [string]$Value.combine
        if ($combine -and $combine -notin 'product', 'max', 'sum-of-deltas') { $why.Add("combine must be product, max or sum-of-deltas") }
        if ($null -ne $Value.maxMultiplier -and -not (_whole $Value.maxMultiplier 0 10000)) { $why.Add('maxMultiplier must be a whole number from 0 to 10000 (100 = 1.0x, 500 = a 5x cap, 0 = no cap)') }
        $fields = @($Value.fields)
        if ($fields.Count -eq 0) { $why.Add('at least one weighted field is needed') }
        foreach ($fl in $fields) {
            if ([string]$fl.field -notmatch $script:SIJsonPatterns.Field) { $why.Add(("'{0}' is not a valid field name" -f $fl.field)); continue }
            $map = $fl.valueMap
            $props = if ($map -is [System.Collections.IDictionary]) { @($map.get_Keys()) } elseif ($map) { @($map.PSObject.Properties.Name) } else { @() }
            if ($props.Count -eq 0) { $why.Add(("{0}: the value map is empty" -f $fl.field)) }
            foreach ($k in $props) {
                if ([string]$k -notmatch $script:SIJsonPatterns.MapKey) { $why.Add(("{0}: '{1}' is not a valid value" -f $fl.field, $k)) }
                $mv = if ($map -is [System.Collections.IDictionary]) { $map[$k] } else { $map.$k }
                if (-not (_whole $mv 1 1000)) { $why.Add(("{0}: the multiplier for '{1}' must be a whole number from 1 to 1000 (100 = 1.0x, 150 = 1.5x)" -f $fl.field, $k)) }
            }
            if ($null -ne $fl.default -and -not (_whole $fl.default 1 1000)) { $why.Add(("{0}: the default multiplier must be a whole number from 1 to 1000 (100 = 1.0x)" -f $fl.field)) }
        }
    } else {
        $why.Add("unknown settings file '$Key'")
    }
    $why.ToArray()
}

function ConvertTo-SIOrderedJson {
    <# PURE. ConvertFrom-Json output -> ordered dictionaries / lists, so a property can be set while every other key keeps its place. #>
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return $null }
    # Text, numbers, dates and lists FIRST: a value that came through a pipe answers $true to -is [pscustomobject] as well, and
    # was then written as an object with only its length -- two different lists of the same length looked the same.
    if ($Value -is [string]) { return [string]$Value }
    if ($Value -is [System.ValueType]) { return $Value.PSObject.BaseObject }
    if ($Value -is [System.Collections.IDictionary]) {
        $o = [ordered]@{}; foreach ($k in $Value.get_Keys()) { $o[[string]$k] = ConvertTo-SIOrderedJson $Value[$k] }; return $o
    }
    if ($Value -is [System.Collections.IEnumerable]) { return ,@(foreach ($v in $Value) { ConvertTo-SIOrderedJson $v }) }
    if ($Value -is [pscustomobject]) {
        $o = [ordered]@{}; foreach ($p in $Value.PSObject.Properties) { $o[$p.Name] = ConvertTo-SIOrderedJson $p.Value }; return $o
    }
    $Value
}

# =====================================================================================================================
#  PHASE 3 -- tier rules (asset-profiling-enrichment\<engine>\...\<id>.custom.yaml)
#  A custom rule with the same id REPLACES the shipped one; `mode: disable` turns it off; a rule in the overlay folder
#  (SI_EnrichmentDataRoot, outside the code tree) wins over both. The page writes only rules it created (marked on the
#  first line) -- a hand-written custom rule is shown read-only, because a YAML round trip would drop its comments.
# =====================================================================================================================
$script:SIRuleMarker = '# Created by the SecurityInsight Settings page'
$script:SIRuleEngines = @('endpoint', 'identity', 'azure', 'shared')

function Get-SIRuleKinds {
    <# The detection kinds the engine evaluates, read from its registry (the page never guesses). #>
    param([Parameter(Mandatory)][string]$SIRoot)
    $p = Join-Path $SIRoot 'engine\asset-profiling\shared\RuleEval.ps1'
    if (-not (Test-Path -LiteralPath $p)) { return @() }
    $t = [System.IO.File]::ReadAllText($p)
    $i = $t.IndexOf('$script:SIKindRegistry = @{'); if ($i -lt 0) { return @() }
    $j = $t.IndexOf("`n}", $i)
    @([regex]::Matches($t.Substring($i, $j - $i), "(?m)^\s*'([A-Za-z]+)'\s*=") | ForEach-Object { $_.Groups[1].Value })
}

function Get-SIRuleHeader {
    <# PURE. The few fields the list shows, read from the text (no YAML round trip): id, mode, purpose, category, tiers set, page-created. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    $f = { param($k) $m = [regex]::Match($Text, "(?m)^$k\s*:\s*(.+?)\s*$"); if ($m.Success) { $m.Groups[1].Value.Trim("'", '"', ' ') } else { '' } }
    [pscustomobject]@{
        Id = (& $f 'id'); Mode = (& $f 'mode'); Purpose = (& $f 'purpose'); Category = (& $f 'category')
        Tiers = @([regex]::Matches($Text, '(?m)^\s*Tier\s*:\s*(\d+)') | ForEach-Object { [int]$_.Groups[1].Value } | Sort-Object -Unique)
        PageCreated = $Text.TrimStart([char]0xFEFF).StartsWith($script:SIRuleMarker)
    }
}

function Get-SIRuleView {
    <#
        Every rule by id: its shipped file, an in-tree custom file, an overlay custom file, which one the engine uses, and
        whether the page may edit it. Paths are relative (to the solution, or to the overlay as 'overlay:...').
    #>
    param([Parameter(Mandatory)][string]$SIRoot, [string]$OverlayRoot)
    $tree = Join-Path $SIRoot 'asset-profiling-enrichment'
    $byId = [ordered]@{}
    function _add($file, $base, $where) {
        $rel = $file.FullName.Substring($base.Length).TrimStart('\', '/').Replace('/', '\')
        $parts = $rel -split '\\'
        $engine = $parts[0].ToLowerInvariant()
        if ($script:SIRuleEngines -notcontains $engine) { return }
        $relDir = if ($parts.Count -gt 2) { ($parts[1..($parts.Count - 2)] -join '\') } else { '' }
        $text = [System.IO.File]::ReadAllText($file.FullName)
        $h = Get-SIRuleHeader -Text $text
        $id = if ($h.Id) { $h.Id } else { $file.Name -replace '\.(locked|custom)\.yaml$', '' }
        $key = "$engine|$id"
        if (-not $byId.Contains($key)) { $byId[$key] = [ordered]@{ id = $id; engine = $engine; relDir = $relDir; locked = $null; custom = $null; overlay = $null } }
        $entry = [pscustomobject]@{ path = $(if ($where -eq 'overlay') { 'overlay:' + $rel } else { 'asset-profiling-enrichment\' + $rel }); mode = $h.Mode
            purpose = $h.Purpose; category = $h.Category; tiers = $h.Tiers; pageCreated = $h.PageCreated; hash = (Get-SIFileHash -Path $file.FullName) }
        $byId[$key][$where] = $entry
        if (-not $byId[$key].relDir -and $relDir) { $byId[$key].relDir = $relDir }
    }
    foreach ($f in @(Get-ChildItem -LiteralPath $tree -Recurse -File -Filter '*.yaml' -ErrorAction SilentlyContinue)) {
        if ($f.Name -like '*.locked.yaml') { _add $f $tree 'locked' } elseif ($f.Name -like '*.custom.yaml') { _add $f $tree 'custom' }
    }
    if ($OverlayRoot -and (Test-Path -LiteralPath $OverlayRoot)) {
        foreach ($f in @(Get-ChildItem -LiteralPath $OverlayRoot -Recurse -File -Filter '*.custom.yaml' -ErrorAction SilentlyContinue)) { _add $f $OverlayRoot 'overlay' }
    }
    $rows = foreach ($k in $byId.Keys) {
        $r = $byId[$k]
        $eff = if ($r.overlay) { $r.overlay } elseif ($r.custom) { $r.custom } else { $r.locked }
        $state = if (-not $r.locked) { 'added' } elseif ($eff -eq $r.locked) { 'shipped' } elseif ($eff.mode -eq 'disable') { 'turned off' } else { 'overridden' }
        $show = if ($eff.mode -eq 'disable' -and $r.locked) { $r.locked } else { $eff }
        [pscustomobject]@{ id = $r.id; engine = $r.engine; relDir = $r.relDir; state = $state
            purpose = $show.purpose; category = $show.category; tiers = $show.tiers
            locked = $r.locked; custom = $r.custom; overlay = $r.overlay; effective = $eff.path
            editable = ($eff -ne $r.locked -and $eff.pageCreated) }
    }
    @($rows | Sort-Object engine, relDir, id)
}

function New-SIRuleText {
    <# PURE. The text the page writes: turn a shipped rule off, start an override from the shipped text, or a new rule. #>
    param([Parameter(Mandatory)][ValidateSet('disable', 'override', 'add')][string]$Kind, [Parameter(Mandatory)][string]$Id,
          [string]$Engine = 'endpoint', [AllowEmptyString()][string]$LockedText = '')
    switch ($Kind) {
        'disable'  { return ("{0} -- turns off the shipped rule {1}.`r`nid: {1}`r`nmode: disable`r`n" -f $script:SIRuleMarker, $Id) }
        'override' {
            $body = ($LockedText.TrimStart([char]0xFEFF) -replace '(?m)^mode:\s*\S+', 'mode: overwrite')
            return ("{0} -- replaces the shipped rule {1}; edit below.`r`n{2}" -f $script:SIRuleMarker, $Id, $body)
        }
        'add' {
            $applies = if ($Engine -eq 'shared') { 'any' } else { $Engine }
            return (@(
                "$($script:SIRuleMarker) -- a rule of this installation.",
                "id: $Id", "appliesTo: $applies", 'mode: append', "purpose: 'Describe what this rule finds'", "category: 'Custom'", "description: ''",
                '', 'detections:', "  - id: $Id", '    detect:', '      any:', '        - kind: nameMatches', '          namePatterns:', "            - '(?i)^example-'",
                '    set:', '      Tier: 3', "      Purpose: 'Describe what this rule finds'", "      Category: 'Custom'", ''
            ) -join "`r`n")
        }
    }
}

function Test-SIRuleText {
    <# The reasons a rule text is not accepted (empty = accepted): it must parse, carry the expected id, and use only known kinds and tiers 0-3. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)][string[]]$Kinds)
    $why = New-Object System.Collections.Generic.List[string]
    if (-not (Get-Command -Name ConvertFrom-SIYaml -ErrorAction SilentlyContinue)) {
        . ([System.IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), '_shared', 'SI-Yaml.ps1'))
    }
    $o = $null
    try { $o = ConvertFrom-SIYaml -Yaml $Text -SourceName ('rule ' + $Id) } catch { $why.Add('the rule is not valid YAML: ' + $_.Exception.Message); return $why.ToArray() }
    if ($o -isnot [System.Collections.IDictionary]) { $why.Add('the rule must be a YAML mapping'); return $why.ToArray() }
    if ([string]$o['id'] -ne $Id) { $why.Add("the id must stay '$Id' -- it is what replaces the shipped rule") }
    if ([string]$o['mode'] -eq 'disable') { return $why.ToArray() }
    $ap = @($o['appliesTo'] | ForEach-Object { ([string]$_) -split '[,;]\s*' } | Where-Object { $_ })
    foreach ($a in $ap) { if ($a.ToLowerInvariant() -notin 'endpoint', 'identity', 'azure', 'publicip', 'any') { $why.Add("appliesTo '$a' is not an engine") } }
    $dets = @($o['detections'])
    if ($dets.Count -eq 0 -or $null -eq $dets[0]) { $why.Add('a rule needs at least one detection'); return $why.ToArray() }
    foreach ($d in $dets) {
        $dt = $d['detect']
        $list = if ($dt -and $dt['any']) { @($dt['any']) } elseif ($dt -and $dt['all']) { @($dt['all']) } else { @() }
        if ($list.Count -eq 0) { $why.Add(("detection '{0}': detect needs an 'any' or 'all' list" -f $d['id'])) }
        foreach ($k in $list) { if ($Kinds -notcontains [string]$k['kind']) { $why.Add(("detection '{0}': '{1}' is not a detection kind the engine knows" -f $d['id'], $k['kind'])) } }
        $set = $d['set']
        if ($set -and $null -ne $set['Tier']) { $n = 0; if (-not [int]::TryParse([string]$set['Tier'], [ref]$n) -or $n -lt 0 -or $n -gt 3) { $why.Add(("detection '{0}': Tier must be 0, 1, 2 or 3" -f $d['id'])) } }
    }
    $why.ToArray()
}

# #908: every shipped sample rule (*.custom.sample.yaml) starts with this header line. A live rule that still carries it
# is the shipped EXAMPLE copied as it was -- on one install the IP-subnet sample (10.100.1.0/24 -> Tier 0, a "Domain
# Controller") became a live rule that way. The web app keys on the same text (RuleEntry.IsShippedExample).
$script:SIRuleSampleMarkerPattern = '(?m)^[ \t]*#[ \t]*SAMPLE[ \t]*/[ \t]*TEMPLATE\b'

function Test-SIRuleSampleMarker {
    <# PURE. $true when the rule text declares itself a shipped sample / template (the '# SAMPLE / TEMPLATE' header line). #>
    param([AllowEmptyString()][AllowNull()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $false }
    [regex]::IsMatch($Text, $script:SIRuleSampleMarkerPattern)
}

function Get-SIRuleSamplePath {
    <#
        The shipped sample a custom rule file was copied from: <rel>.custom.yaml -> asset-profiling-enrichment\<rel>.custom.sample.yaml,
        for a file in the tree or in the overlay (whose paths are relative to the overlay root, engine first). $null when none.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, [Parameter(Mandatory)][string]$Path, [string]$OverlayRoot)
    $tree = Join-Path $SIRoot 'asset-profiling-enrichment'
    $full = [System.IO.Path]::GetFullPath($Path)
    $rel = $null
    foreach ($base in @($tree, $OverlayRoot)) {
        if (-not $base) { continue }
        $b = [System.IO.Path]::GetFullPath($base).TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
        if ($full.StartsWith($b, [StringComparison]::OrdinalIgnoreCase)) { $rel = $full.Substring($b.Length); break }
    }
    if (-not $rel -or $rel -notmatch '(?i)\.custom\.yaml$') { return $null }
    $p = Join-Path $tree ($rel -replace '(?i)\.custom\.yaml$', '.custom.sample.yaml')
    if (Test-Path -LiteralPath $p) { $p } else { $null }
}

function Get-SIRuleSampleReason {
    <#
        PURE (#908). Why a custom rule text must NOT become a live rule, or $null:
          * it still carries the sample header ('# SAMPLE / TEMPLATE -- not loaded by the engine ...'), or
          * it is the shipped sample unchanged (-SampleText; compared with all whitespace removed).
        The importer refuses such a document and says so; the run only warns (it never drops a rule on suspicion).
    #>
    param([AllowEmptyString()][AllowNull()][string]$Text, [AllowEmptyString()][AllowNull()][string]$SampleText)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $squash = { param([string]$s) [regex]::Replace($s.TrimStart([char]0xFEFF), '\s+', '') }
    if (-not [string]::IsNullOrWhiteSpace($SampleText) -and (& $squash $Text) -ceq (& $squash $SampleText)) {
        return 'it is the shipped sample (.custom.sample.yaml) copied unchanged -- an example, not your rule. Edit it to describe your own assets (and remove the SAMPLE / TEMPLATE header), then import again'
    }
    if (Test-SIRuleSampleMarker -Text $Text) {
        return "it still starts with the shipped sample's '# SAMPLE / TEMPLATE -- not loaded by the engine' header, so it is the example, not a reviewed rule. Check every detection (example names, subnets and tiers), remove that header line, then import again"
    }
    $null
}

