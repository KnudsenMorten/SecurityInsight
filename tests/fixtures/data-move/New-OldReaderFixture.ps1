#Requires -Version 7.0
<#
.SYNOPSIS
    The REAL settings reader of an earlier release, frozen for SIv3-DataMoveHeldRows.Tests.ps1 (the update matrix): what an engine
    job of that release does with the rows of cfg.Setting, and how its updater writes the install record.
.DESCRIPTION
    Takes from the release's git tag, unchanged: the functions of its settings reader (engine\pro-settings), of its install record
    (engine\_shared\SI-InstallNames.ps1), and its settings catalog with only the fields the reader reads (+ the retired names).
    Writes reader-<version>\reader.ps1.txt, catalog.json, schema.sql.txt (its settings schema), writers.ps1.txt (its updater's own
    write functions) and web-writes.json (its web app's write statements). A release added to the matrix: run this with its version.
        ./New-OldReaderFixture.ps1 -Version 3.1.111
    -OutDir: another folder (the suite compares a fresh extract with the frozen one where the tag is in the clone).
#>
param([Parameter(Mandatory)][string]$Version, [string]$OutDir = '')
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$repo = (Resolve-Path ([IO.Path]::Combine($PSScriptRoot, '..', '..', '..', '..', '..'))).ProviderPath
$tag = 'SecurityInsight-v' + $Version
if (-not $OutDir) { $OutDir = Join-Path $PSScriptRoot ('reader-' + $Version) }
$null = New-Item -ItemType Directory -Force -Path $OutDir
$show = { param($Path) $t = (@(git -C $repo show "${tag}:SOLUTIONS/SecurityInsight/$Path") -join "`n"); if ($LASTEXITCODE) { throw "$tag has no $Path" }; $t }
$want = [ordered]@{
    'engine/pro-settings/SI-Settings.ps1'    = 'ConvertTo-SISettingNumber', 'Test-SISettingValue'
    'engine/pro-settings/SI-ProSettings.ps1' = 'Test-SISecretSettingReference', 'ConvertFrom-SIProSettingRows'
    'engine/_shared/SI-InstallNames.ps1'     = 'Get-SIInstallNameRoles', 'Test-SIInstallNameValue', 'ConvertFrom-SIInstallNamesValue', 'Get-SIInstallNameProp', 'New-SIInstallNamesRecord'
}
# (what the release writes and reads itself: its updater's writers of the install state and the settings, its engines' SELECT)
$wantWriters = [ordered]@{
    'container/updater/Start-SIUpdater.ps1'                    = ,'Save-SIUpdaterInstallStateValue'
    'container/updater/_shared/SI-UpdaterImagePrune.ps1'       = ,'Clear-SIUpdaterImageOnlyPending'
    'container/updater/_shared/SI-UpdaterWebApp.ps1'           = ,'Set-SIUpdaterPublicAddress'
    'container/updater/_shared/SI-UpdaterSecretHandover.ps1'   = ,'Complete-SIPendingSecret'
    'engine/pro-settings/SI-ProSettings.ps1'                   = ,'Read-SIProSettings'
}
$freeze = { param($want)
$out = New-Object System.Collections.Generic.List[string]
$out.Add("# FROZEN from $tag by New-OldReaderFixture.ps1 -- never edit by hand")
foreach ($file in $want.Keys) {
    $ast = [System.Management.Automation.Language.Parser]::ParseInput((& $show $file), [ref]$null, [ref]$null)
    # the wanted functions, and every function of the same file they call
    $names = New-Object System.Collections.Generic.List[string]; foreach ($n in $want[$file]) { $names.Add($n) }
    for ($i = 0; $i -lt $names.Count; $i++) {
        $n = $names[$i]
        $f = $ast.Find({ param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq $n }.GetNewClosure(), $true)
        if (-not $f) { throw "$tag $file has no function $n" }
        # the script-level values the function reads, in front of it
        foreach ($v in @($f.FindAll({ param($a) $a -is [System.Management.Automation.Language.VariableExpressionAst] -and $a.VariablePath.IsScript }, $true) | ForEach-Object { $_.VariablePath.UserPath } | Sort-Object -Unique)) {
            $as = $ast.Find({ param($a) $a -is [System.Management.Automation.Language.AssignmentStatementAst] -and $a.Left.Extent.Text -eq ('$' + $v) }.GetNewClosure(), $true)
            if ($as) { $out.Add($as.Extent.Text) }
        }
        $out.Add("# $file"); $out.Add($f.Extent.Text)
        foreach ($c in @($f.FindAll({ param($a) $a -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ -and -not $names.Contains($_) } | Sort-Object -Unique)) {
            if ($ast.Find({ param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq $c }.GetNewClosure(), $true)) { $names.Add($c) }
        }
    }
}
, $out
}
$out = & $freeze $want; $writers = & $freeze $wantWriters
$cat = (& $show 'config/settings.catalog.locked.json') | ConvertFrom-Json
$set = @(foreach ($s in $cat.settings) {
    $h = [ordered]@{ name = [string]$s.name; type = [string]$s.type; secret = [bool]$s.secret }
    foreach ($k in 'min', 'max', 'values', 'pattern', 'patternHint') { if ($s.PSObject.Properties[$k] -and $null -ne $s.$k) { $h[$k] = $s.$k } }
    '    ' + ($h | ConvertTo-Json -Compress -Depth 5)
})
$json = "{`n  `"release`": `"$Version`",`n  `"retired`": " + (ConvertTo-Json -InputObject @($cat.retired) -Compress) + ",`n  `"settings`": [`n" + ($set -join ",`n") + "`n  ]`n}`n"
$enc = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText((Join-Path $OutDir 'reader.ps1.txt'), ($out -join "`n") + "`n", $enc)
[IO.File]::WriteAllText((Join-Path $OutDir 'catalog.json'), $json, $enc)
"$($set.Count) settings, $(@($cat.retired).Count) retired -> $OutDir"
# the settings schema of that release, byte for byte: the database every install of it has before its first update
$sch = $enc.GetBytes((& $show 'sql/si-pro-settings.sql')); $size = [int](git -C $repo cat-file -s "${tag}:SOLUTIONS/SecurityInsight/sql/si-pro-settings.sql")
if ($size -eq $sch.Length + 1) { $sch = [byte[]]($sch + 10) }   # (the last line break: git show through the pipeline does not say whether there is one)
if ($size -ne $sch.Length) { throw "$tag sql/si-pro-settings.sql: $size bytes, read $($sch.Length)" }
[IO.File]::WriteAllBytes((Join-Path $OutDir 'schema.sql.txt'), $sch)
[IO.File]::WriteAllText((Join-Path $OutDir 'writers.ps1.txt'), ($writers -join "`n") + "`n", $enc)
# the web app's own write statements: the C# constant put together as the compiler does (raw strings, "..." and other constants)
$web = 'pro-management/src/SI.Management.Web/'
$const = $null
$const = { param([string]$File, [string]$Name)
    $src = & $show ($web + $File); $m = [regex]::Match($src, 'const string ' + $Name + '\s*='); if (-not $m.Success) { throw "$tag $File has no constant $Name" }
    $i = $m.Index + $m.Length; $text = ''
    while ($true) {
        $r = $src.Substring($i)
        if ($r -match '\A[\s+]+') { $i += $matches[0].Length; continue }
        if ($r -match '\A;') { return $text }
        if ($r -match '(?s)\A"""\n(.*?)\n"""') { $text += $matches[1]; $i += $matches[0].Length; continue }
        if ($r -match '\A"((?:[^"\\\n]|\\["\\n])*)"') { $text += $matches[1].Replace('\n', "`n").Replace('\"', '"').Replace('\\', '\'); $i += $matches[0].Length; continue }
        if ($r -match '\A[A-Za-z_][\w.]*') {
            $id = $matches[0]; $i += $id.Length; $p = $id.Split('.')
            $text += & $const $(if ($p.Count -gt 1 -and $p[-2] -eq 'V1Parity') { 'Settings/V1Parity.cs' } elseif ($p.Count -eq 1) { $File } else { throw "$tag $File ${Name}: $id is not known here" }) $p[-1]; continue
        }
        throw "$tag $File ${Name}: not read at '$($r.Substring(0, [Math]::Min(40, $r.Length)))'"
    }
}
$sql = [ordered]@{ '_' = "FROZEN from $tag by New-OldReaderFixture.ps1 -- never edit by hand" }
foreach ($w in @('Setting', 'Settings/SettingsStore.cs'), @('Document', 'Changes/DocumentRepository.cs'), @('ItemOverride', 'Changes/ItemOverrideRepository.cs'), @('Connector', 'Changes/ConnectorRepository.cs')) { $sql[$w[0]] = & $const $w[1] 'WriteSql' }
[IO.File]::WriteAllText((Join-Path $OutDir 'web-writes.json'), (($sql | ConvertTo-Json).Replace("`r", '')) + "`n", $enc)
