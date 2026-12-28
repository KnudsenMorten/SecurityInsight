#Requires -Version 5.1
<#
    SecurityInsight -- THE OPERATOR'S OWN SETTINGS FILES MOVE INTO THE DATABASE, ONCE (DATA-SI3-B004; framework DATA-IN-SQL-1 point 3).

    The settings files on the machine a person runs setup from -- config\SecurityInsight.custom.ps1, launcher\<engine>\
    LauncherConfig.custom.ps1 and launcher\<engine>\launcher.override.ps1 -- are read by no part of this release. So the FIRST
    run of any setup script of this release (setup\_shared\SI-ScriptRun.ps1 Start-SIScriptRun) moves them:
      1. setup\Import-SIProSettings.ps1 -Apply -RetireFiles, in a process of its own (the import keeps a value changed in the
         web app -- DATA-SI3-019 -- and writes through cfg.SettingSet, the one settings writer);
      2. a value the file SETS BY CODE (a Key Vault pull, a condition) cannot be imported. The file is run once, as setup always
         ran it, and each such value is compared with what the database gives (its row, else the shipped default): the same =
         nothing is lost (a note); different = it is listed (file:line), the file is NOT retired, and the setup script STOPS --
         the local twin of the update's hold. Set the value on the Settings page and run the script again;
      3. a file whose every value is in the database is renamed <name>.imported and made read-only: kept for one release,
         read by nothing, deleted by the next release's setup.
    The database is named by the file's own LITERAL SI_ProSqlServer / SI_ProSqlDatabase (read from its syntax tree; the file is
    not run for it). Without them: one line names the command to run by hand, and the script stops.
    Never for Import-SIProSettings itself, never in a quiet (test) run, never with -WhatIf (the plan is said, nothing changes).
    No module; PowerShell 5.1 and 7.
#>

function Get-SILocalSettingsFiles {
    <# The settings files present under -SIRoot: @{ Rel; Path } -- config\SecurityInsight.custom.ps1, every launcher\<engine>\
       LauncherConfig.custom.ps1 and launcher.override.ps1. #>
    param([Parameter(Mandatory)][string]$SIRoot)
    $out = New-Object System.Collections.Generic.List[object]
    $sol = [IO.Path]::Combine($SIRoot, 'config', 'SecurityInsight.custom.ps1')
    if (Test-Path -LiteralPath $sol -PathType Leaf) { $out.Add([pscustomobject]@{ Rel = 'config\SecurityInsight.custom.ps1'; Path = $sol }) }
    $lr = [IO.Path]::Combine($SIRoot, 'launcher')
    foreach ($d in @(Get-ChildItem -LiteralPath $lr -Directory -ErrorAction SilentlyContinue | Sort-Object Name)) {
        foreach ($n in 'LauncherConfig.custom.ps1', 'launcher.override.ps1') {
            $p = [IO.Path]::Combine($d.FullName, $n)
            if (Test-Path -LiteralPath $p -PathType Leaf) { $out.Add([pscustomobject]@{ Rel = ('launcher\{0}\{1}' -f $d.Name, $n); Path = $p }) }
        }
    }
    $out.ToArray()
}

function Get-SILocalLiteralSettings {
    <# PURE given a file. The top-level LITERAL `$global:<Name> = <value>` assignments of -Path among -Names (the file is
       parsed, never run): name -> value. #>
    param([Parameter(Mandatory)][string]$Path, [string[]]$Names = @())
    $out = @{}
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
    if (-not $ast) { return $out }
    foreach ($st in @($ast.EndBlock.Statements)) {
        if ($st -isnot [System.Management.Automation.Language.AssignmentStatementAst]) { continue }
        $left = $st.Left; if ($left -is [System.Management.Automation.Language.ConvertExpressionAst]) { $left = $left.Child }
        if ($left -isnot [System.Management.Automation.Language.VariableExpressionAst] -or -not $left.VariablePath.IsGlobal) { continue }
        $n = $left.VariablePath.UserPath.Substring($left.VariablePath.UserPath.IndexOf(':') + 1)
        if (@($Names).Count -and @($Names) -notcontains $n) { continue }
        $rhs = $st.Right
        if ($rhs -is [System.Management.Automation.Language.CommandExpressionAst]) { $rhs = $rhs.Expression }
        if ($rhs -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $out[$n] = $rhs.Value }
        elseif ($rhs -is [System.Management.Automation.Language.ExpandableStringExpressionAst] -and -not @($rhs.NestedExpressions).Count) { $out[$n] = $rhs.Value }
    }
    $out
}

function Get-SILocalCodeValues {
    <# The values -Names have after -Path is run ONCE in a child scope, as setup always ran the file (a Key Vault pull runs
       with the operator's own sign-in). A file that fails part-way keeps what it set before the failure. name -> value;
       a name it did not set is absent. #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string[]]$Names)
    $out = @{}
    try { & { . $Path } 3>$null 6>$null | Out-Null } catch { }
    foreach ($n in $Names) {
        $v = Get-Variable -Name $n -Scope Global -ErrorAction SilentlyContinue
        if ($v) { $out[$n] = $v.Value }
    }
    $out
}

function Set-SILocalCodeSettingInfo {
    <#
        After the import's writes (-Store: the Pro database, -Catalog, -SIRoot; -Plan: Get-SIProImportPlan's, changed here):
        every setting the files set BY CODE is compared with what the database gives now (the row at its scope, else the
        install-wide row, else the catalog default). The same value = the entry becomes a note (Info: nothing is lost, the file
        may retire); a different value stays "needs manual review" (exit code 2, the file is kept). -Evaluate (tests):
        { param($Path, $Names) -> name -> value }. Returns the lines said.
    #>
    param([Parameter(Mandatory)]$Plan, $Store, [Parameter(Mandatory)][object[]]$Catalog, [Parameter(Mandatory)][string]$SIRoot, [scriptblock]$Evaluate)
    $lines = New-Object System.Collections.Generic.List[string]
    if (-not $Store -or -not $Store.Invoke) { return $lines.ToArray() }
    $byCode = @(@($Plan.Skipped) | Where-Object { $_ -and ([string]$_.Reason -match '^set by code' -or [string]$_.Reason -match 'sets it by code') -and [string]$_.Name -match '^[A-Za-z_][A-Za-z0-9_]*$' })
    if (-not $byCode.Count) { return $lines.ToArray() }
    $catBy = @{}; foreach ($s in $Catalog) { $catBy[[string]$s.name] = $s }
    $rows = @(& $Store.Invoke "SELECT Name, Scope, ValueJson, KeyVaultSecretName FROM cfg.Setting;" @{} 'reader' | ForEach-Object { $_ } | Where-Object { $_ })
    $rowAt = @{}; foreach ($r in $rows) { $rowAt[('{0}|{1}' -f $r.Name, $r.Scope)] = $r }
    if (-not $Evaluate) { $Evaluate = { param($Path, $Names) Get-SILocalCodeValues -Path $Path -Names $Names } }
    $files = @{}; foreach ($f in @(Get-SILocalSettingsFiles -SIRoot $SIRoot)) { $files[$f.Rel.ToLowerInvariant()] = $f.Path }
    $keepInfo = New-Object System.Collections.Generic.List[object]
    $stay = New-Object System.Collections.Generic.List[object]
    foreach ($e in @($Plan.Skipped)) {
        if (-not $e -or $byCode -notcontains $e) { $stay.Add($e); continue }
        $name = [string]$e.Name; $def = $catBy[$name]
        $rel = ([string]$e.Path -split ':')[0]
        $path = $files[$rel.ToLowerInvariant()]
        if (-not $def -or [bool]$def.secret -or -not $path) { $stay.Add($e); continue }
        $vals = & $Evaluate $path @($name)
        if (-not $vals.ContainsKey($name)) { $stay.Add($e); continue }
        $scope = [string]$e.Scope; if (-not $scope) { $scope = 'solution' }
        $row = if ($rowAt.ContainsKey("$name|$scope")) { $rowAt["$name|$scope"] } elseif ($rowAt.ContainsKey("$name|solution")) { $rowAt["$name|solution"] } else { $null }
        $after = if ($row) { $vj = $row.ValueJson; if ($null -ne $vj -and "$vj" -ne '') { try { ConvertFrom-Json -InputObject ([string]$vj) } catch { [string]$vj } } else { $null } } else { $def.default }
        $a = (ConvertTo-SIDataMoveTyped -Value $vals[$name] -Type ([string]$def.type)).Text
        $b = (ConvertTo-SIDataMoveTyped -Value $after -Type ([string]$def.type)).Text
        if ($a -ceq $b) {
            $keepInfo.Add([pscustomobject]@{ Name = $name; Path = $e.Path; Reason = ('set by code; the value it gives today is the database''s value -- nothing is lost') })
            $lines.Add(('  same    {0} ({1}) -- set by code in {2}, the same value as the database' -f $name, $scope, $e.Path))
        } else {
            $e.Reason = ('{0} -- its value today differs from the database''s: set it on the Settings page, then run again' -f $e.Reason)
            $stay.Add($e)
            $lines.Add(('  differs {0} ({1}) -- set by code in {2}; the database gives another value' -f $name, $scope, $e.Path))
        }
    }
    $Plan.Skipped = $stay.ToArray()
    $info = @(@($(if ($Plan.PSObject.Properties['Info']) { $Plan.Info })) | Where-Object { $_ }) + $keepInfo.ToArray()
    if ($Plan.PSObject.Properties['Info']) { $Plan.Info = $info } else { Add-Member -InputObject $Plan -NotePropertyName Info -NotePropertyValue $info }
    $lines.ToArray()
}

function Get-SILocalRetireFiles {
    <# PURE given a root. The settings files that may retire: present, and named by no entry still to review (-Plan.Skipped:
       an entry's Path is the file, or file:line). @{ Rel; Path; Kind = 'settings' }. #>
    param([Parameter(Mandatory)]$Plan, [Parameter(Mandatory)][string]$SIRoot)
    $open = @{}
    foreach ($e in @($Plan.Skipped)) { if ($e -and $e.PSObject.Properties['Path'] -and [string]$e.Path) { $open[(([string]$e.Path -split ':')[0]).ToLowerInvariant()] = $true } }
    @(Get-SILocalSettingsFiles -SIRoot $SIRoot | Where-Object { -not $open.ContainsKey($_.Rel.ToLowerInvariant()) } | ForEach-Object { [pscustomobject]@{ Rel = $_.Rel; Path = $_.Path; Kind = 'settings' } })
}

function Invoke-SILocalSettingsMove {
    <#
        The hook every setup script passes (Start-SIScriptRun). -Script: the script's name; -SIRoot: the solution folder.
        Nothing to move: nothing said. Moved: the import's own lines. A file that cannot move: THROWS with the reason (the
        script stops). -Run (tests): { param($Exe, $ArgList) -> exit code }.
    #>
    param([Parameter(Mandatory)][string]$Script, [Parameter(Mandatory)][string]$SIRoot, [bool]$WhatIfOn = $false, [scriptblock]$Run)
    # never for the import itself, and never for the tool that SETS a setting: it is how the operator resolves what the move
    # lists (no one is locked out of setup by a value to review)
    if ($Script -in 'Import-SIProSettings', 'Set-SIProSetting') { return 'skipped' }
    $files = @(Get-SILocalSettingsFiles -SIRoot $SIRoot)
    if (-not $files.Count) { return 'none' }
    $imp = [IO.Path]::Combine($SIRoot, 'setup', 'Import-SIProSettings.ps1')
    if (-not (Test-Path -LiteralPath $imp)) { return 'none' }
    $list = ($files | ForEach-Object { $_.Rel }) -join ', '
    if ($WhatIfOn) { Write-Host ('-WhatIf: this release reads settings from the database only; {0} would be imported and retired first (setup\Import-SIProSettings.ps1 -Apply -RetireFiles).' -f $list) -ForegroundColor Yellow; return 'plan' }
    $sol = @($files | Where-Object { $_.Rel -eq 'config\SecurityInsight.custom.ps1' })[0]
    $lit = if ($sol) { Get-SILocalLiteralSettings -Path $sol.Path -Names @('SI_ProSqlServer', 'SI_ProSqlDatabase', 'SI_SPN_AppId', 'SI_SPN_TenantId', 'SI_SPN_CertThumbprint') } else { @{} }
    if (-not "$($lit['SI_ProSqlServer'])".Trim() -or -not "$($lit['SI_ProSqlDatabase'])".Trim()) {
        throw ('This release reads settings from the database only, and {0} still holds settings. Its database is not written as a plain value in config\SecurityInsight.custom.ps1, so it cannot be moved by itself: run setup\Import-SIProSettings.ps1 -Server <your SQL server> -Database <your database> -Apply -RetireFiles once, then run this script again.' -f $list)
    }
    Write-Host ('This release reads settings from the database only: {0} is moved into the database first (once).' -f $list) -ForegroundColor Cyan
    $argList = @('-NoProfile', '-File', $imp, '-Apply', '-RetireFiles', '-Server', $lit['SI_ProSqlServer'], '-Database', $lit['SI_ProSqlDatabase'])
    foreach ($p in @(@('SI_SPN_AppId', '-AppId'), @('SI_SPN_TenantId', '-TenantId'), @('SI_SPN_CertThumbprint', '-CertThumbprint'))) { if ("$($lit[$p[0]])".Trim()) { $argList += @($p[1], $lit[$p[0]]) } }
    $exe = try { [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName } catch { 'pwsh' }
    $code = if ($Run) { & $Run $exe $argList } else { & $exe @argList; $LASTEXITCODE }
    if ([int]$code -eq 0) { return 'moved' }
    if ([int]$code -eq 2) {
        throw ('Your settings files were imported, but some values could not be moved, so the files were kept (each is listed above under "Not imported -- review" with its file and line, also in OUTPUT\Import-SIProSettings.report.json). This release reads settings from the database only, so set each listed value where it belongs, then run this script again -- the move runs again and retires the files: on the Settings page of the web app, or with setup\Set-SIProSetting.ps1 -Name <setting> -Value <value> -Reason ''moved from {0}'' -Apply (that script is never stopped by this step). A value you no longer want: remove its line from the file. Nothing runs from these files any more.' -f $list)
    }
    throw ('The settings files could not be moved into the database (setup\Import-SIProSettings.ps1 ended with exit code {0}, see above); nothing was retired. Run this script again once that is solved.' -f $code)
}
