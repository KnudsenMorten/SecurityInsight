#Requires -Version 5.1
<#
    SecurityInsight -- UPGRADE an existing config\SecurityInsight.custom.ps1 without losing anything (#176).

    Re-running setup on an install that already has a config used to be a choice between two failures:
    refuse (the wizard threw "Refusing to overwrite" AFTER its SPN and infrastructure steps had run; the CLI
    skipped the config entirely, so no new setting was ever added) or regenerate (every hand-added setting --
    and there are many on a long-lived install -- silently gone).

    MERGE instead: every value the customer has stays exactly as it is; only settings the file does not
    assign yet are appended, in one marked block. The file is parsed with the PowerShell parser, not matched
    line by line, so a multi-line value is one statement and is never cut in half.

    Scope, stated: only TOP-LEVEL `$global:Name = ...` assignments are candidates. Logic in the generated file
    (e.g. `if (-not $global:SI_SPN_Secret) { <Key Vault read> }`) is not merged -- a block that reads secrets
    is exactly what must not be duplicated into a file that already has its own.
#>

$script:SIMergeBlockBegin = '# >>> added by SecurityInsight setup -- settings this file did not have yet >>>'
$script:SIMergeBlockEnd   = '# <<< added by SecurityInsight setup <<<'

function Get-SIConfigAssignments {
    <#
      PURE. The top-level $global: assignments in a config script: name -> the statement's full text, in order.
      Throws when the text does not parse -- a broken customer config is reported, never "merged into".
    #>
    param([AllowEmptyString()][string]$Text)
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput([string]$Text, [ref]$tokens, [ref]$errors)
    if (@($errors).Count) { throw ("the config does not parse: {0} (line {1})" -f $errors[0].Message, $errors[0].Extent.StartLineNumber) }
    $out = [ordered]@{}
    foreach ($st in $ast.EndBlock.Statements) {
        if ($st -isnot [System.Management.Automation.Language.AssignmentStatementAst]) { continue }
        $left = $st.Left
        if ($left -is [System.Management.Automation.Language.ConvertExpressionAst]) { $left = $left.Child }
        if ($left -isnot [System.Management.Automation.Language.VariableExpressionAst]) { continue }
        $vp = $left.VariablePath
        if (-not $vp.IsGlobal -and $vp.UserPath -notlike 'global:*') { continue }
        $name = ($vp.UserPath -replace '^global:', '')
        if (-not $out.Contains($name)) { $out[$name] = $st.Extent.Text }
    }
    return $out
}

function Merge-SICustomConfig {
    <#
      PURE. Returns @{ Text; Added } -- the existing text with every assignment from -Generated that the existing
      file does not make appended in one marked block (dated). Nothing already there is changed, re-ordered or
      re-quoted. Nothing missing = the existing text unchanged and Added empty.
    #>
    param(
        [AllowEmptyString()][string]$Existing,
        [AllowEmptyString()][string]$Generated,
        [string]$Stamp = (Get-Date).ToString('yyyy-MM-dd')
    )
    $have = Get-SIConfigAssignments -Text $Existing
    $new  = Get-SIConfigAssignments -Text $Generated
    $added = @($new.Keys | Where-Object { -not $have.Contains($_) })
    if (-not $added.Count) { return [pscustomobject]@{ Text = $Existing; Added = @() } }
    $nl = if ($Existing -match "`r`n") { "`r`n" } else { "`n" }
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('')
    $lines.Add("$($script:SIMergeBlockBegin) ($Stamp)")
    foreach ($n in $added) { $lines.Add(($new[$n] -replace "`r?`n", $nl)) }
    $lines.Add($script:SIMergeBlockEnd)
    $sep = if ($Existing.Length -eq 0 -or $Existing.EndsWith("`n")) { '' } else { $nl }
    [pscustomobject]@{ Text = $Existing + $sep + ($lines -join $nl) + $nl; Added = $added }
}

function Get-SIConfigSecretSettingNames {
    <#
      DATA-SI3-B008: the settings whose VALUE is a secret -- every catalog setting marked "secret" (config\settings.catalog.
      locked.json) that holds a value, not a name (...Name) -- plus the known ones even when the catalog cannot be read.
    #>
    param([string]$CatalogPath = ([IO.Path]::Combine($PSScriptRoot, '..', '..', 'config', 'settings.catalog.locked.json')))
    $names = [System.Collections.Generic.List[string]]::new()
    foreach ($n in 'SMTPPassword', 'OpenAI_apiKey', 'SI_Shodan_ApiKey', 'SHODAN_ApiKey', 'SI_SPN_Secret') { $names.Add($n) }
    try {
        if (Test-Path -LiteralPath $CatalogPath) {
            $cat = [IO.File]::ReadAllText($CatalogPath) | ConvertFrom-Json
            foreach ($s in @($cat.settings)) {
                if ($s -and $s.PSObject.Properties['secret'] -and [bool]$s.secret -and [string]$s.name -and [string]$s.name -notmatch 'Name$' -and -not $names.Contains([string]$s.name)) { $names.Add([string]$s.name) }
            }
        }
    } catch { }
    @($names)
}

# DATA-SI3-B008: the commands that READ a secret from a store -- an assignment that calls one holds a secret NAME, not a value
$script:SISecretReaderCommands = @('Get-SIKvSecret', 'Get-PlatformSecret', 'Get-AzKeyVaultSecret', 'Get-SIShodanKey')

function Test-SIConfigSecretValue {
    <#
      DATA-SI3-B008: PURE. -Right = the right-hand side (an AST) of an assignment to a secret setting. $true when it can carry a
      value written into the file: it holds a non-empty text anywhere inside it -- a quoted or a here-string, an expandable
      string with text of its own, a bare word given to a command -- WHATEVER wraps it: a cast ([string]'x'), ConvertTo-
      SecureString 'x' ..., a concatenation, a sub-expression, a script block. $false when it holds no text at all ($null, '',
      a variable, $env:X, "$env:X") or when it reads the secret from a store (a call of $script:SISecretReaderCommands -- the
      Key Vault read setup writes). The ONE test for the backups (Protect-SIConfigSecretText) and for setup's "held as text"
      warning (Write-SICustomConfig.ps1). Command names and member names are names, not values.
    #>
    param($Right)
    if ($null -eq $Right) { return $false }
    $cmds = @($Right.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
    foreach ($c in $cmds) { $cn = $c.GetCommandName(); if ($cn -and ($script:SISecretReaderCommands -contains $cn)) { return $false } }
    # the name parts: a command's name, a member's name (.Replace / ::Combine) -- never a value
    $names = New-Object 'System.Collections.Generic.HashSet[object]'
    foreach ($c in $cmds) { if ($c.CommandElements.Count) { [void]$names.Add($c.CommandElements[0]) } }
    foreach ($m in @($Right.FindAll({ param($n) $n -is [System.Management.Automation.Language.MemberExpressionAst] }, $true))) { [void]$names.Add($m.Member) }
    foreach ($s in @($Right.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true))) {
        if ($names.Contains($s)) { continue }
        $t = [string]$s.Value
        if ($s -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
            # only the text of its own counts: "$env:X" carries no value, "abc$x" does
            foreach ($ne in @($s.NestedExpressions)) { $t = $t.Replace($ne.Extent.Text, '') }
        }
        if (-not [string]::IsNullOrWhiteSpace($t)) { return $true }
    }
    $false
}

function Protect-SIConfigSecretText {
    <#
      DATA-SI3-B008: PURE apart from reading the catalog. A config text with every assignment of a secret setting that can hold
      a value (Test-SIConfigSecretValue: a quoted / here-string, [string]'x', ConvertTo-SecureString 'x' ..., a concatenation,
      any form) -- top level or inside a block (an if, a try) -- replaced WHOLE by a marker without the value. For BACKUPS: a
      backup never keeps a secret value. A text that does not parse is returned as an empty marker file, never as it was.
    #>
    param([AllowEmptyString()][string]$Text, [string[]]$Names = (Get-SIConfigSecretSettingNames))
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput([string]$Text, [ref]$null, [ref]$errors)
    if (@($errors).Count) { return "# SecurityInsight setup: the previous file did not parse, so its content is not kept in this backup (it may hold secret values).`n" }
    $all = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true) | ForEach-Object {
        $v = $_.Left; if ($v -is [System.Management.Automation.Language.ConvertExpressionAst]) { $v = $v.Child }
        if ($v -isnot [System.Management.Automation.Language.VariableExpressionAst]) { return }
        $n = ([string]$v.VariablePath.UserPath) -replace '^global:', ''
        $hit = @($Names | Where-Object { $_ -eq $n })
        if (-not $hit.Count) { return }
        if (Test-SIConfigSecretValue -Right $_.Right) {
            [pscustomobject]@{ Name = $hit[0]; Start = $_.Extent.StartOffset; End = $_.Extent.EndOffset }
        }
    })
    # an assignment inside another one's right-hand side goes with the outer one (one replacement, the offsets stay true)
    $hits = @($all | Where-Object { $h = $_; -not @($all | Where-Object { $_ -ne $h -and $_.Start -le $h.Start -and $_.End -ge $h.End }).Count } | Sort-Object Start -Descending)
    foreach ($h in $hits) {
        $Text = $Text.Substring(0, $h.Start) + ('$global:{0} = $null   # value removed by SecurityInsight setup (rotate it -- it was on disk)' -f $h.Name) + $Text.Substring($h.End)
    }
    $Text
}

function Save-SIConfigBackup {
    <# DATA-SI3-B008: writes -Text to -Backup with every secret value removed (Protect-SIConfigSecretText), UTF-8 with a BOM. #>
    param([Parameter(Mandatory)][string]$Backup, [AllowEmptyString()][string]$Text)
    [IO.File]::WriteAllText($Backup, (Protect-SIConfigSecretText -Text $Text), [Text.UTF8Encoding]::new($true))
}

function Update-SICustomConfigFile {
    <#
      Merge -Generated into the config file at -Path. A changed file is backed up to *.bak.<timestamp> first -- without any
      secret value (DATA-SI3-B008) -- and written UTF-8 WITH a BOM (Windows PowerShell 5.1 reads a BOM-less file as ANSI).
      Returns @{ Path; Added; Backup }.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][AllowEmptyString()][string]$Generated)
    $existing = [IO.File]::ReadAllText($Path)
    $m = Merge-SICustomConfig -Existing $existing -Generated $Generated
    if (-not @($m.Added).Count) { return [pscustomobject]@{ Path = $Path; Added = @(); Backup = $null } }
    $backup = '{0}.bak.{1:yyyyMMdd-HHmmss}' -f $Path, (Get-Date)
    Save-SIConfigBackup -Backup $backup -Text $existing
    [IO.File]::WriteAllText($Path, $m.Text, [Text.UTF8Encoding]::new($true))
    [pscustomobject]@{ Path = $Path; Added = @($m.Added); Backup = $backup }
}
