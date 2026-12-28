<#
    WHAT A SUITE READS -- the quick gate's selection by read set (3.1.122; tests\Invoke-FastGate.ps1 loads this file).

    A suite runs when a changed file is in what it reads. That is worked out from the suite's own code, every time: no suite and
    no file is named here or in fast-gate.map.json for it. The hand-kept scan guards of the map stay as a floor.

    THE RULES (their numbers stand in every reason the gate prints):
      1  data        a json / yaml / csv file: every suite that names it other than to test that it exists
      2  walk        a folder walk (Get-ChildItem, Directory.GetFiles / EnumerateFiles, git ls-files, Select-String on a wildcard)
                     whose folder and file filter take the changed file in
      3  text        code read as text, also through a helper (& $Read 'x.ps1') or a list: a changed line holds a text the suite
                     looks for (the fixed parts of its regexes included), or the change is in a function it names
      4  load        code the suite loads or runs: the change is in a function it names; a change OUTSIDE every function reaches
                     every suite that loads the file -- not for a hub (Get-SIGateReadSet HubLoadersNotRun names those left out)
      5  fast        a suite measured at 10 seconds or less, or never measured: every read and every load counts, a hub's too
      7  unknown     a walk whose folder cannot be worked out: the suite runs, and the reason says which walk
    (6 is not here on purpose: a part of a suite is never run alone -- it could miss its set-up. 8, the web classes, is
    Get-SIFastGateDotnetFilter's.)

    A suite reads what its helpers read too: a script under tests/ that it names (tests/pester/_*.ps1, tests/fixtures/...).
    And it reads what its test data names: a json / yaml / csv file under tests/ that the suite or its helper opens and that holds the
    changed file's whole path (from the product folder) counts under rule 1 -- one level, the data of that data is not followed. A saved
    copy of such data that no suite works from is a .txt: it names nothing.
    A file named as a pattern ('SI-Name\.ps1', with or without folders before it) is named like any other: the suite holds that file's name
    in another file's text, or in a list.
    Read only: nothing is run, no suite is loaded.
#>

$script:SIGateHome = '@/SOLUTIONS/SecurityInsight'      # '@' = the repository root; '#' = outside it (TestDrive, temp); '?' = not known

function Get-SIGateCode {
    <# PURE. PowerShell text without block comments and whole-line comments; every line keeps its place. #>
    param([AllowEmptyString()][string]$Text)
    $t = [regex]::Replace($Text, '(?s)<' + '#.*?#' + '>', { param($m) "`n" * ($m.Value.Split("`n").Count - 1) })
    [regex]::Replace($t, '(?m)^[ \t]*#.*$', '')
}

function Join-SIGatePath {
    <# PURE. Two parts of a path ('/'): '..' and '.' are worked out; a second part that is whole ('@', '#') stands alone. #>
    param([string]$A, [string]$B)
    $b2 = "$B".Replace('\', '/')
    if ($b2 -match '^[@#]') { return $b2 }
    if ($b2 -match '^[A-Za-z]:') { return '#' }
    $a2 = "$A".Replace('\', '/')
    if ($a2.StartsWith('#')) { return '#' }
    $o = [System.Collections.Generic.List[string]]::new()
    foreach ($s in (($a2 + '/' + $b2) -split '/')) {
        if ($s -eq '' -or $s -eq '.') { continue }
        if ($s -eq '..' -and $o.Count -and $o[$o.Count - 1] -notin '..', '?') { if ($o[$o.Count - 1] -eq '@') { return '#' }; $o.RemoveAt($o.Count - 1); continue }
        $o.Add($s)
    }
    $o -join '/'
}

function New-SIGatePathWorld {
    <# The variables, parameters and calls of one script, for Resolve-SIGatePath. -Folder: where the script itself lies ('@/...'). #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [Parameter(Mandatory)][string]$Folder)
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$null, [ref]$null)
    $w = @{ Folder = $Folder; Vars = @{}; Params = @{}; Calls = @{}; Memo = @{}; Busy = @{}; Walks = [System.Collections.Generic.List[object]]::new() }
    $isWalk = { param($n) $n -in 'Get-ChildItem', 'gci', 'dir', 'ls' }
    foreach ($n in $ast.FindAll({ param($x) $x -is [System.Management.Automation.Language.AssignmentStatementAst] -or $x -is [System.Management.Automation.Language.ForEachStatementAst] -or $x -is [System.Management.Automation.Language.ParamBlockAst] -or
                $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -or $x -is [System.Management.Automation.Language.CommandAst] -or $x -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true)) {
        if ($n -is [System.Management.Automation.Language.AssignmentStatementAst]) {
            $l = $n.Left; while ($l -is [System.Management.Automation.Language.ConvertExpressionAst]) { $l = $l.Child }
            if ($l -is [System.Management.Automation.Language.VariableExpressionAst]) { $k = Get-SIGateVarName $l; if (-not $w.Vars.ContainsKey($k)) { $w.Vars[$k] = [System.Collections.Generic.List[object]]::new() }; $w.Vars[$k].Add($n.Right) }
        } elseif ($n -is [System.Management.Automation.Language.ForEachStatementAst]) {
            $k = Get-SIGateVarName $n.Variable; if (-not $w.Vars.ContainsKey($k)) { $w.Vars[$k] = [System.Collections.Generic.List[object]]::new() }; $w.Vars[$k].Add($n.Condition)
        } elseif ($n -is [System.Management.Automation.Language.ParamBlockAst] -or $n -is [System.Management.Automation.Language.FunctionDefinitionAst]) {
            # whose parameters: a function's by its name, a script block's by the variable it is kept in
            $ps = if ($n -is [System.Management.Automation.Language.ParamBlockAst]) { $n.Parameters } else { $n.Parameters }
            if (-not $ps) { continue }
            $owner = if ($n -is [System.Management.Automation.Language.FunctionDefinitionAst]) { $n } else { $n.Parent.Parent }
            $name = ''
            if ($owner -is [System.Management.Automation.Language.FunctionDefinitionAst]) { $name = ($owner.Name -replace '^\w+:', '').ToLowerInvariant() }
            else { $u = $owner; while ($u -and $u -isnot [System.Management.Automation.Language.AssignmentStatementAst] -and $u -isnot [System.Management.Automation.Language.CommandAst]) { $u = $u.Parent }
                if ($u -is [System.Management.Automation.Language.AssignmentStatementAst] -and $u.Left -is [System.Management.Automation.Language.VariableExpressionAst]) { $name = '$' + (Get-SIGateVarName $u.Left) } }
            for ($i = 0; $i -lt $ps.Count; $i++) { $k = Get-SIGateVarName $ps[$i].Name; if (-not $w.Params.ContainsKey($k)) { $w.Params[$k] = [System.Collections.Generic.List[object]]::new() }; $w.Params[$k].Add(@{ Owner = $name; At = $i; Default = $ps[$i].DefaultValue }) }
        } elseif ($n -is [System.Management.Automation.Language.CommandAst]) {
            $c = $n.GetCommandName(); $first = $n.CommandElements[0]
            $k = if ($c) { $c.ToLowerInvariant() } elseif ($first -is [System.Management.Automation.Language.VariableExpressionAst]) { '$' + (Get-SIGateVarName $first) } else { '' }
            if ($k) { if (-not $w.Calls.ContainsKey($k)) { $w.Calls[$k] = [System.Collections.Generic.List[object]]::new() }; $w.Calls[$k].Add($n) }
            if ($c -and ((& $isWalk $c) -or $c -eq 'Select-String')) { $w.Walks.Add($n) }
            elseif ($c -match '^git(\.exe)?$' -and @($n.CommandElements | Where-Object { "$($_.Extent.Text)" -match '^[''"]?ls-files[''"]?$' }).Count) { $w.Walks.Add($n) }
        } elseif ("$($n.Member.Extent.Text)" -in 'GetFiles', 'EnumerateFiles', 'EnumerateFileSystemEntries') { $w.Walks.Add($n) }
    }
    $w
}

function Get-SIGateVarName { param($Var) ([string]$Var.VariablePath.UserPath -replace '^(script|global|local|private|using):', '').ToLowerInvariant() }

function Get-SIGateArgs {
    <# PURE. A command's arguments: @{ Named (parameter -> ast); Flags; Free (positional asts) }. -Switches: parameters without a value. #>
    param([Parameter(Mandatory)]$Command, [string[]]$Switches = @())
    $o = @{ Named = @{}; Flags = @(); Free = [System.Collections.Generic.List[object]]::new() }
    $e = $Command.CommandElements
    for ($i = 1; $i -lt $e.Count; $i++) {
        if ($e[$i] -is [System.Management.Automation.Language.CommandParameterAst]) {
            $n = $e[$i].ParameterName.ToLowerInvariant()
            if ($e[$i].Argument) { $o.Named[$n] = $e[$i].Argument }
            elseif ($Switches -contains $n -or $i + 1 -ge $e.Count -or $e[$i + 1] -is [System.Management.Automation.Language.CommandParameterAst]) { $o.Flags += $n }
            else { $i++; $o.Named[$n] = $e[$i] }
        } else { $o.Free.Add($e[$i]) }
    }
    $o
}

function Resolve-SIGatePath {
    <#
        PURE. The paths (or plain texts) an expression of a script can come to: '@/...' = in the repository, '#' = outside, '?' = not
        known (inside a path: from there on not known). Never runs anything: variables by every assignment, a parameter by every
        call, $_ by what is piped or by -ForEach.
    #>
    param($Ast, [Parameter(Mandatory)][hashtable]$World, [int]$Depth = 0)
    if ($null -eq $Ast -or $Depth -gt 24) { return '?' }
    $go = { param($a) Resolve-SIGatePath -Ast $a -World $World -Depth ($Depth + 1) }
    $L = 'System.Management.Automation.Language.'
    $r = switch ($Ast.GetType().Name) {
        'StringConstantExpressionAst' { [string]$Ast.Value }
        'ConstantExpressionAst' { [string]$Ast.Value }
        'ExpandableStringExpressionAst' {
            $all = @([string]$Ast.Value)
            foreach ($n in $Ast.NestedExpressions) { $v = @(& $go $n | Select-Object -Unique -First 40); $t = $n.Extent.Text; $all = @(foreach ($x in $all) { foreach ($y in $v) { $x.Replace($t, "$y") } }) | Select-Object -First 200 }
            $all | ForEach-Object { if ($_ -match '^[@#?]') { Join-SIGatePath '' $_ } else { $_ } }
        }
        'ParenExpressionAst' { & $go $Ast.Pipeline }
        'CommandExpressionAst' { & $go $Ast.Expression }
        'ConvertExpressionAst' { & $go $Ast.Child }
        'ArrayLiteralAst' { foreach ($x in $Ast.Elements) { & $go $x } }
        { $_ -in 'ArrayExpressionAst', 'SubExpressionAst' } { foreach ($s in $Ast.SubExpression.Statements) { & $go $s } }
        'IfStatementAst' { foreach ($c in $Ast.Clauses) { foreach ($s in $c.Item2.Statements) { & $go $s } }; if ($Ast.ElseClause) { foreach ($s in $Ast.ElseClause.Statements) { & $go $s } } }
        'TryStatementAst' { foreach ($s in $Ast.Body.Statements) { & $go $s } }
        'ForEachStatementAst' { foreach ($s in $Ast.Body.Statements) { & $go $s } }
        'IndexExpressionAst' { & $go $Ast.Target }
        'BinaryExpressionAst' {
            $op = "$($Ast.Operator)"
            if ($op -eq 'Plus') { $rv = @(& $go $Ast.Right | Select-Object -First 40); foreach ($x in @(& $go $Ast.Left | Select-Object -First 40)) { if ("$x" -match '^[@#]') { $x }; foreach ($y in $rv) { if ("$y" -match '^[@#]') { $y } else { "$x$y" } } } }
            elseif ($op -eq 'Format') {
                $items = @(if ($Ast.Right -is [System.Management.Automation.Language.ArrayLiteralAst]) { $Ast.Right.Elements } else { , $Ast.Right })
                $all = @(& $go $Ast.Left)
                for ($i = 0; $i -lt $items.Count; $i++) { $v = @(& $go $items[$i] | Select-Object -First 40); $all = @(foreach ($x in $all) { foreach ($y in $v) { [regex]::Replace("$x", '\{' + $i + '(:[^}]*)?\}', "$y".Replace('$', '$$')) } }) | Select-Object -First 200 }
                $all
            } elseif ($op -in 'Isplit', 'Csplit') { '?' } elseif ($op -in 'Ireplace', 'Creplace') { & $go $Ast.Left } else { '?' }
        }
        'PipelineAst' {
            $e = $Ast.PipelineElements; $lastFe = $null
            foreach ($x in $e) { if ($x -is [System.Management.Automation.Language.CommandAst] -and $x.GetCommandName() -in 'ForEach-Object', '%') { $lastFe = $x } }
            $v = $null
            if ($lastFe) { $sb = @($lastFe.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.ScriptBlockExpressionAst] })[0]; if ($sb -and $sb.ScriptBlock.EndBlock) { $v = @(foreach ($s in $sb.ScriptBlock.EndBlock.Statements) { & $go $s }) } }
            if ($v -and @($v | Where-Object { "$_" -match '^[@#]' }).Count) { $v } else { & $go $e[0] }
        }
        'VariableExpressionAst' {
            $n = Get-SIGateVarName $Ast
            if ($n -eq 'psscriptroot') { $World.Folder; break }
            if ($n -eq 'pscommandpath') { $World.Folder + '/this.Tests.ps1'; break }
            if ($n -eq 'env:si_test_root') { $script:SIGateHome; break }      # the same tree, handed in by the runner
            if ($n -like 'env:*' -or $n -in 'testdrive', 'pshome', 'home') { '#'; break }
            if ($n -in '_', 'psitem') {
                # what comes down the pipe, or the test's own -ForEach / -TestCases
                $u = $Ast.Parent; $hit = $null
                while ($u -and -not $hit) {
                    if ($u -is [System.Management.Automation.Language.CommandAst]) {
                        $cn = $u.GetCommandName()
                        if ($cn -in 'It', 'Describe', 'Context') { $g = Get-SIGateArgs $u; foreach ($k in 'foreach', 'testcases') { if ($g.Named[$k]) { $hit = $g.Named[$k] } } }
                        elseif ($u.Parent -is [System.Management.Automation.Language.PipelineAst] -and $u.Parent.PipelineElements[0] -ne $u) { $hit = $u.Parent.PipelineElements[0] }
                    }
                    $u = $u.Parent
                }
                if ($hit) { & $go $hit } else { '?' }
                break
            }
            if ($World.Memo.ContainsKey($n)) { $World.Memo[$n]; break }
            if ($World.Busy[$n]) { break }                      # itself again ($x = $x + ...): the other assignments say it
            $World.Busy[$n] = $true
            $v = @(if ($World.Vars.ContainsKey($n)) { foreach ($a in $World.Vars[$n]) { & $go $a } }
                if ($World.Params.ContainsKey($n)) {
                    foreach ($p in $World.Params[$n]) {
                        $given = 0
                        foreach ($c in @(if ($p.Owner -and $World.Calls.ContainsKey($p.Owner)) { $World.Calls[$p.Owner] })) {
                            $g = Get-SIGateArgs $c
                            if ($g.Named[$n]) { $given++; & $go $g.Named[$n] } elseif ($g.Free.Count -gt $p.At) { $given++; & $go $g.Free[$p.At] }
                        }
                        if ($p.Default) { & $go $p.Default } elseif (-not $given) { '?' }
                    }
                })
            $World.Busy.Remove($n)
            if (-not $v.Count) { $v = @('?') }
            $v = @($v | Select-Object -Unique -First 200)
            if (-not $World.Busy.Count) { $World.Memo[$n] = $v }
            $v
        }
        'MemberExpressionAst' {
            $m = "$($Ast.Member.Extent.Text)".Trim("'", '"')
            if ($m -in 'FullName', 'Path', 'ProviderPath', 'Value') { $x = @(& $go $Ast.Expression); if (@($x | Where-Object { "$_" -match '^[@#]' }).Count) { $x; break } }
            # a table's column: $_.File of @{ File = 'x' }, @{ ... }
            $src = $Ast.Expression; $seen = 0; $tables = @()
            while ($src -and $seen -lt 6) {
                $seen++
                $tables = @($src.FindAll({ param($q) $q -is [System.Management.Automation.Language.HashtableAst] }, $true)); if ($tables.Count) { break }
                if ($src -is [System.Management.Automation.Language.VariableExpressionAst]) {
                    $k = Get-SIGateVarName $src
                    if ($k -in '_', 'psitem') { $u = $src.Parent; $src = $null; while ($u -and -not $src) { if ($u -is [System.Management.Automation.Language.CommandAst]) { if ($u.GetCommandName() -in 'It', 'Describe', 'Context') { $g = Get-SIGateArgs $u; $src = $g.Named['foreach'] } elseif ($u.Parent -is [System.Management.Automation.Language.PipelineAst] -and $u.Parent.PipelineElements[0] -ne $u) { $src = $u.Parent.PipelineElements[0] } }; $u = $u.Parent } }
                    elseif ($World.Vars.ContainsKey($k)) { $src = $World.Vars[$k][0] } else { $src = $null }
                } else { $src = @($src.FindAll({ param($q) $q -is [System.Management.Automation.Language.VariableExpressionAst] }, $true))[0] }
            }
            $v = @(foreach ($t in $tables) { foreach ($kv in $t.KeyValuePairs) { if ("$($kv.Item1.Extent.Text)".Trim("'", '"') -ieq $m) { & $go $kv.Item2 } } })
            # what New-Something -Folder X gave back: its .Folder is X
            if (-not $v.Count -and $Ast.Expression -is [System.Management.Automation.Language.VariableExpressionAst]) {
                foreach ($a in $World.Vars[(Get-SIGateVarName $Ast.Expression)]) {
                    if (-not $a) { continue }
                    foreach ($c in @($a.FindAll({ param($q) $q -is [System.Management.Automation.Language.CommandAst] }, $true))) { $g = Get-SIGateArgs $c; if ($g.Named[$m]) { $v += @(& $go $g.Named[$m]) } }
                }
            }
            if ($v.Count) { $v } elseif ($m -in 'Directory', 'DirectoryName') { & $go $Ast.Expression } else { '?' }
        }
        'InvokeMemberExpressionAst' {
            $m = "$($Ast.Member.Extent.Text)"; $on = "$($Ast.Expression.Extent.Text)"
            if ($on -match 'Path\]$' -and $m -eq 'Combine') { $all = @(''); foreach ($a in $Ast.Arguments) { $v = @(& $go $a | Select-Object -Unique -First 40); $all = @(foreach ($x in $all) { foreach ($y in $v) { Join-SIGatePath $x $y } }) | Select-Object -First 200 }; $all }
            elseif ($on -match 'Path\]$' -and $m -in 'GetTempPath', 'GetTempFileName') { '#' }
            elseif ($on -match 'Path\]$' -and $m -eq 'GetFullPath') { & $go $Ast.Arguments[0] }
            elseif ($on -match 'Path\]$' -and $m -eq 'GetDirectoryName') { & $go $Ast.Arguments[0] | ForEach-Object { if ("$_" -match '^@') { Join-SIGatePath $_ '..' } else { $_ } } }
            elseif ($on -match '(Directory|File)\]$' -and $m -match '^(Get|Enumerate)') { & $go $Ast.Arguments[0] }
            elseif ($Ast.Expression -and $m -in 'Replace', 'TrimEnd', 'Trim', 'TrimStart', 'Substring', 'ToString', 'ToLowerInvariant', 'ToArray') { & $go $Ast.Expression }
            else { '?' }
        }
        'CommandAst' {
            $c = "$($Ast.GetCommandName())"
            switch -Regex ($c) {
                '^Join-Path$' {
                    $g = Get-SIGateArgs $Ast @('resolve'); $q = [System.Collections.Generic.Queue[object]]::new($g.Free.ToArray()); $parts = @()
                    foreach ($k in 'path', 'childpath') { if ($g.Named[$k]) { $parts += , $g.Named[$k] } elseif ($q.Count) { $parts += , $q.Dequeue() } }
                    while ($q.Count) { $parts += , $q.Dequeue() }
                    $all = $null
                    foreach ($a in $parts) { $v = @(& $go $a | Select-Object -Unique -First 60); $all = @(if ($null -eq $all) { $v } else { foreach ($x in $all) { foreach ($y in $v) { Join-SIGatePath $x $y } } }) | Select-Object -First 400 }
                    $all; break
                }
                '^Split-Path$' {
                    $g = Get-SIGateArgs $Ast @('parent', 'leaf', 'leafbase', 'extension', 'noqualifier', 'resolve')
                    $x = if ($g.Named['path']) { $g.Named['path'] } elseif ($g.Named['literalpath']) { $g.Named['literalpath'] } elseif ($g.Free.Count) { $g.Free[0] } else { $null }
                    if (@($g.Flags | Where-Object { $_ -in 'leaf', 'leafbase', 'extension' }).Count) { '?' } else { & $go $x | ForEach-Object { if ("$_" -match '^@') { Join-SIGatePath $_ '..' } else { $_ } } }
                    break
                }
                '^(Resolve-Path|Get-Item|Convert-Path|Get-ChildItem|gci|New-Item|Copy-Item|Select-Object|Sort-Object|Where-Object|Write-Output)$' {
                    $g = Get-SIGateArgs $Ast @('recurse', 'file', 'directory', 'force', 'raw', 'unique')
                    $x = if ($g.Named['path']) { $g.Named['path'] } elseif ($g.Named['literalpath']) { $g.Named['literalpath'] } elseif ($g.Free.Count -and $c -notin 'Select-Object', 'Sort-Object', 'Where-Object') { $g.Free[0] } else { $null }
                    & $go $x; break
                }
                default { '?' }
            }
        }
        default { '?' }
    }
    if ($null -eq $r) { return '?' }
    $r
}

function Get-SIGateWalks {
    <#
        The folder walks of one script: each @{ Folders ('' = all of SecurityInsight, relative, '/'); Recurse; Filters (names, wildcards);
        Known; Text }. A walk outside the product (TestDrive, temp) is not one of them. Known = $false: its folder cannot be worked out.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [Parameter(Mandatory)][string]$Folder, [string[]]$TopFolders = @())
    $w = New-SIGatePathWorld -Text $Text -Folder $Folder
    $rep = $script:SIGateHome + '/'
    foreach ($n in $w.Walks) {
        $paths = @(); $filters = @(); $rec = $false
        if ($n -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) {
            if (-not $n.Arguments) { if ("$($n.Expression.Extent.Text)" -match '\]$') { continue }; $paths = @(Resolve-SIGatePath -Ast $n.Expression -World $w) } else {
                $static = "$($n.Expression.Extent.Text)" -match '\]$'
                $paths = @(Resolve-SIGatePath -Ast $(if ($static) { $n.Arguments[0] } else { $n.Expression }) -World $w)
                $at = if ($static) { 1 } else { 0 }
                if ($n.Arguments.Count -gt $at) { $filters = @(Resolve-SIGatePath -Ast $n.Arguments[$at] -World $w) }
                $rec = "$($n.Extent.Text)" -match 'AllDirectories|\$true' -or $n.Arguments.Count -gt $at + 1
            }
        } elseif ($n.GetCommandName() -match '^git') {
            # git's own file list: the whole repository, narrowed by its patterns
            $rec = $true; $paths = @($script:SIGateHome); $after = $false
            foreach ($e in $n.CommandElements) {
                $t = "$($e.Extent.Text)".Trim("'", '"')
                if ($t -eq 'ls-files') { $after = $true; continue }
                if (-not $after -or $t -match '^-' -or $e -is [System.Management.Automation.Language.CommandParameterAst] -or $t -match '^:') { continue }
                foreach ($v in @(Resolve-SIGatePath -Ast $e -World $w)) { $leaf = ("$v".Replace('\', '/') -split '/')[-1]; $filters += $(if ($leaf -match '^[\w*-]*[*.][\w.*-]+$') { $leaf } else { '*' }) }
            }
        } else {
            $sel = $n.GetCommandName() -eq 'Select-String'
            $g = Get-SIGateArgs $n @('recurse', 'file', 'directory', 'force', 'name', 'readonly', 'hidden', 'quiet', 'simplematch', 'allmatches', 'casesensitive', 'list')
            $rec = [bool]@($g.Flags | Where-Object { $_ -in 'recurse', 'r', 's' }).Count -or [bool]$g.Named['recurse'] -or [bool]$g.Named['depth']
            $pa = if ($g.Named['literalpath']) { $g.Named['literalpath'] } elseif ($g.Named['path']) { $g.Named['path'] } elseif (-not $sel -and $g.Free.Count) { $g.Free[0] } else { $null }
            if (-not $pa) {
                if ($sel -or -not ($n.Parent -is [System.Management.Automation.Language.PipelineAst] -and $n.Parent.PipelineElements[0] -ne $n)) { if ($sel) { continue }; $paths = @('?') }
                else { $paths = @(Resolve-SIGatePath -Ast $n.Parent.PipelineElements[0] -World $w) }
            } else {
                # Env:, Cert:, function: are no folders
                if ("$($pa.Extent.Text)" -match '(?i)^[''"]?(env|cert|function|variable|hk\w+|registry\w*|alias):') { continue }
                $paths = @(Resolve-SIGatePath -Ast $pa -World $w)
            }
            foreach ($k in 'filter', 'include') { if ($g.Named[$k]) { $filters += @(Resolve-SIGatePath -Ast $g.Named[$k] -World $w) } }
            if (-not $sel -and $g.Free.Count -gt 1 -and -not $g.Named['filter']) { $filters += @(Resolve-SIGatePath -Ast $g.Free[1] -World $w) }
            if ($sel) { $paths = @($paths | Where-Object { "$_" -match '\*' }); if (-not $paths.Count) { continue } }
        }
        $filters = @($filters | ForEach-Object { if ("$_" -match '\?' -or -not "$_") { '*' } else { "$_" } } | Select-Object -Unique)
        $folders = [System.Collections.Generic.List[string]]::new(); $known = $true; $inside = $false
        foreach ($p in @($paths | Select-Object -Unique)) {
            $q = "$p".Replace('\', '/').TrimEnd('/')
            if ($q.StartsWith('#') -or $q -match '^[A-Za-z]:') { continue }
            if ($q -match '^\?/+([^?*]+)') {
                # only its last folders are known: every folder that ends so
                $tail = '*/' + $Matches[1].TrimEnd('/'); $inside = $true
                if (($q.Substring(1)).IndexOfAny([char[]]'?*') -ge 0) { if ($Matches[1] -notmatch '/') { $known = $false; continue }; $tail = '*/' + $Matches[1].Substring(0, $Matches[1].LastIndexOf('/')); $rec = $true }
                if (-not $folders.Contains($tail)) { $folders.Add($tail) }
                continue
            }
            if (-not $q.StartsWith('@')) { $top = ($q -split '/')[0]; if ($top -and $TopFolders -contains $top) { $q = $rep + $q } elseif ($q -eq '.') { $q = $script:SIGateHome } else { $known = $false; continue } }
            # not known from some part on: the folder above it, all of it
            $deep = $rec; $at = $q.IndexOf('?'); if ($at -ge 0) { $q = $q.Substring(0, $q.LastIndexOf('/', $at)); $deep = $true }
            if ($q -match '\*') { $leaf = ($q -split '/')[-1]; $cut = $q.Substring(0, $q.LastIndexOf('/', $q.IndexOf('*'))); if ($q.IndexOf('*') -gt $q.LastIndexOf('/')) { if (-not $filters.Count) { $filters = @($leaf) } } else { $deep = $true }; $q = $cut }
            $rel = if (($q + '/').StartsWith($rep)) { ($q + '/').Substring($rep.Length).TrimEnd('/') } elseif (($rep).StartsWith($q + '/')) { if (-not $deep) { continue }; '' } else { continue }
            $inside = $true; if ($deep) { $rec = $true }
            if (-not $folders.Contains($rel)) { $folders.Add($rel) }
        }
        if ($known -and -not $inside) { continue }
        [pscustomobject]@{ Folders = $folders.ToArray(); Recurse = [bool]$rec; Filters = $(if ($filters.Count) { $filters } else { , '*' }); Known = $known; Text = (("$($n.Extent.Text)" -replace '\s+', ' ')) }
    }
}

function Test-SIGateWalkTakes {
    <# PURE. Does a walk (Get-SIGateWalks) take -RelativePath in? #>
    param([Parameter(Mandatory)]$Walk, [Parameter(Mandatory)][string]$RelativePath)
    $leaf = ($RelativePath -split '/')[-1]; $dir = if ($RelativePath.Contains('/')) { $RelativePath.Substring(0, $RelativePath.LastIndexOf('/')) } else { '' }
    $named = $false; foreach ($f in @($Walk.Filters)) { if ($leaf -like $f) { $named = $true; break } }
    if (-not $named) { return $false }
    foreach ($d in @($Walk.Folders)) {
        if ($d.StartsWith('*/')) { $at = ('/' + $dir + '/').IndexOf($d.Substring(1) + '/', [StringComparison]::OrdinalIgnoreCase); if ($at -ge 0 -and ($Walk.Recurse -or $at + $d.Length -eq $dir.Length + 1)) { return $true }; continue }
        if ($d -ieq $dir -or ($Walk.Recurse -and (-not $d -or $dir.StartsWith($d + '/', [StringComparison]::OrdinalIgnoreCase)))) { return $true } }
    $false
}

function Get-SIGateMeasuredSeconds {
    <# suite -> its measured seconds, from the duration files beside the suites; a later file wins: this gate's own, the runner's, the nightly's. #>
    param([Parameter(Mandatory)][string]$Folder)
    $h = @{}
    if (-not (Get-Command -Name Get-SIProPartLeaf -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'engine', '_shared', 'SI-ProParts.ps1')) }
    foreach ($n in 'suite-durations.json', 'suite-durations.runner.json', (Get-SIProPartLeaf -Name 'tests.nightlyseconds')) {
        $p = Join-Path $Folder $n; if (-not [IO.File]::Exists($p)) { continue }
        try { $j = [IO.File]::ReadAllText($p) | ConvertFrom-Json } catch { continue }     # not measured = fast: it runs
        foreach ($k in 'pwsh', 'seconds') { if ($j.PSObject.Properties[$k] -and $j.$k) { foreach ($x in $j.$k.PSObject.Properties) { $h[$x.Name] = [double]$x.Value } } }
    }
    $h
}

function Get-SIGateDataText {
    <# relative path -> text of the test data a suite or a helper can open: every json / yaml / csv file under tests/ (-SIRoot: the product folder). #>
    param([Parameter(Mandatory)][string]$SIRoot)
    $h = @{}; $root = Join-Path $SIRoot 'tests'
    if (-not [IO.Directory]::Exists($root)) { return $h }
    foreach ($p in [IO.Directory]::EnumerateFiles($root, '*', [IO.SearchOption]::AllDirectories)) {
        if ($p -notmatch '\.(json|jsonc|yaml|yml|csv)$' -or $p -match '[\\/](bin|obj)[\\/]') { continue }
        $rel = $p.Substring($SIRoot.Length).TrimStart('\', '/').Replace('\', '/')
        # the gate's own files name every suite and script: they are how it chooses, not what a suite works from
        if ($rel -match '^tests/pester/(fast-gate\.map|suite-durations[\w.-]*)\.json$') { continue }
        $h[$rel] = [IO.File]::ReadAllText($p)
    }
    $h
}

function Get-SIGateTouched {
    <#
        PURE. Where the changed lines of a PowerShell file are: @{ Functions (the innermost ones that hold one); Outside (one is outside
        every function) }. A changed comment or an empty line is no change. -Change: Get-SIFastGateChangedLines' answer; one that carries
        Touched is taken as it is.
    #>
    param([Parameter(Mandatory)]$Change)
    if ($Change -is [System.Collections.IDictionary]) { $Change = [pscustomobject]$Change }
    if ($Change.PSObject.Properties['Touched'] -and $Change.Touched) { return $Change.Touched }
    $names = [System.Collections.Generic.List[string]]::new(); $out = $false
    foreach ($side in @(@{ T = $Change.OldText; L = $Change.OldLines }, @{ T = $Change.NewText; L = $Change.NewLines })) {
        if (-not $side.T -or -not @($side.L).Count) { continue }
        $tok = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput([string]$side.T, [ref]$tok, [ref]$null)
        # the lines that hold something else than a comment
        $real = [System.Collections.Generic.HashSet[int]]::new()
        foreach ($k in $tok) { if ("$($k.Kind)" -notin 'Comment', 'NewLine', 'EndOfInput') { for ($i = $k.Extent.StartLineNumber; $i -le $k.Extent.EndLineNumber; $i++) { [void]$real.Add($i) } } }
        $fs = @($ast.FindAll({ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))
        foreach ($ln in @($side.L)) {
            if (-not $real.Contains([int]$ln)) { continue }
            $best = $null
            foreach ($f in $fs) { if ($f.Extent.StartLineNumber -le $ln -and $f.Extent.EndLineNumber -ge $ln -and (-not $best -or $f.Extent.StartLineNumber -ge $best.Extent.StartLineNumber)) { $best = $f } }
            if (-not $best) { $out = $true } elseif (-not $names.Contains($best.Name)) { $names.Add($best.Name) }
        }
    }
    [pscustomobject]@{ Functions = $names.ToArray(); Outside = $out }
}

function Get-SIGateLookedFor {
    <# PURE. The texts a suite looks for: its string literals and the fixed parts of its regexes, -MinLength characters or more, each with something else than letters in it. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [int]$MinLength = 12, [hashtable]$Ignore = @{})
    $seen = [System.Collections.Generic.HashSet[string]]::new(); $special = [char[]]'\^$*+?|(['
    foreach ($s in @(Get-SIQuickGateNeedles -Text $Text -MinLength $MinLength -Ignore $Ignore)) {
        if ($s -match '^[\w./\\-]+\.[A-Za-z]\w{0,9}$') { continue }                      # a path says which file, not what is looked for in it
        if ($seen.Add($s)) { $s }
        # a text over several lines (a SQL batch, a script) is no regex
        if ($s.IndexOfAny($special) -lt 0 -or $s.IndexOf("`n") -ge 0) { continue }
        $plain = if ($s.IndexOf('\') -ge 0) { [regex]::Replace($s, '\\([^\w\s])', { param($m) [string][char](0xE000 + [int][char]$m.Groups[1].Value) }) } else { $s }
        foreach ($p in ($plain -split '\\[A-Za-z]|\[[^\]]*\]|\{\d+(?:,\d*)?\}|\(\?[a-z:=!<-]*|[.*+?^$|()]')) {
            if ($p.Length -lt $MinLength) { continue }
            $q = $(if ($plain -cne $s) { [regex]::Replace($p, '[\uE000-\uE0FF]', { param($m) [string][char]([int][char]$m.Value - 0xE000) }) } else { $p }).Trim()
            if ($q.Length -ge $MinLength -and $q -match '\W' -and -not $Ignore.ContainsKey($q) -and $seen.Add($q)) { $q }
        }
    }
}

function Get-SIGateReadSet {
    <#
        PURE (given the texts). Which suites run because a changed file is in what they read (the rules: the top of this file).
        -Changed: relative paths. -SuiteText: suite -> text. -CodeText: relative path -> text of the other scripts (the helpers under
        tests/ are taken from it). -DataText: relative path -> text of the test data (Get-SIGateDataText). -ChangedLines: path -> Get-SIFastGateChangedLines' answer; a path without one = every reader and loader.
        -Seconds: suite -> measured seconds; $null = rule 5 is off. -Hubs: the changed files that are hubs. -Without: rule numbers left
        out (the tests' proof that each rule is needed).
        Returns @{ Suites (name -> reason); HubLoaders (suite -> the changed hubs it loads); Unknown (suite -> its walks not worked out);
        Seconds (what this took) }.
    #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Changed, [Parameter(Mandatory)][hashtable]$SuiteText, [hashtable]$CodeText = @{},
          [hashtable]$DataText = @{}, [hashtable]$ChangedLines, [hashtable]$Seconds, [AllowEmptyCollection()][string[]]$Hubs = @(), [int]$FastSeconds = 10, [int]$MaxInFile = 10, [int[]]$Without = @())
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $o = [pscustomobject]@{ Suites = [ordered]@{}; HubLoaders = [ordered]@{}; Unknown = [ordered]@{}; Seconds = 0.0 }
    if (-not $Changed.Count) { return $o }
    $on = @(1, 2, 3, 4, 5, 7 | Where-Object { $Without -notcontains $_ })
    $names = @($SuiteText.Keys | Sort-Object)

    # one reason a suite: the one of the lowest rule ('rule N: ...')
    $add = { param($s, $why) if (-not $o.Suites.Contains($s) -or [int][string]$why[5] -lt [int][string]$o.Suites[$s][5]) { $o.Suites[$s] = $why } }
    $rx = { param([string[]]$x) (@($x | Sort-Object -Property Length -Descending | ForEach-Object { [regex]::Escape($_) }) -join '|') }
    # the scripts: each suite, and each helper under tests/ with the suites that name it (a helper of a helper too)
    $code = @{}; foreach ($s in $names) { $code[$s] = Get-SIGateCode ([string]$SuiteText[$s]) }
    # (a frozen copy of a product script under tests/fixtures is none: the suites that name it mean the product's own)
    $helpers = @{}; $own = @{}
    foreach ($c in $CodeText.Keys) { if ($c -notmatch '^tests/') { $own[($c -split '/')[-1]] = $true } }
    foreach ($c in $CodeText.Keys) { if ($c -match '^tests/(pester/_[^/]+|fixtures/.+)\.ps1$' -and -not $own[($c -split '/')[-1]]) { $helpers[($c -split '/')[-1].ToLowerInvariant()] = $c } }
    $users = @{}; foreach ($s in $names) { $users[$s] = @($s) }
    if ($helpers.Count) {
        $hrx = [regex]::new('(?i)(?<![\w.-])(' + (& $rx @($helpers.Keys)) + ')(?![\w-])')
        $names2 = @{}; $of = { param($t) @($hrx.Matches($t) | ForEach-Object { $_.Value.ToLowerInvariant() } | Select-Object -Unique) }
        foreach ($h in $helpers.Keys) { $code[$helpers[$h]] = Get-SIGateCode ([string]$CodeText[$helpers[$h]]); $names2[$h] = @(& $of $code[$helpers[$h]] | Where-Object { $_ -ne $h }) }
        foreach ($s in $names) {
            $todo = [System.Collections.Generic.Queue[string]]::new([string[]]@(& $of $code[$s])); $done = @{}
            while ($todo.Count) { $h = $todo.Dequeue(); if ($done[$h]) { continue }; $done[$h] = $true; $p = $helpers[$h]; if (-not $users.ContainsKey($p)) { $users[$p] = [System.Collections.Generic.List[string]]::new() }; $users[$p].Add($s); foreach ($x in $names2[$h]) { $todo.Enqueue($x) } }
        }
    }
    $units = @($names) + @($helpers.Values | Where-Object { $users.ContainsKey($_) } | Sort-Object)
    $by = { param($u) if ($SuiteText.ContainsKey($u)) { '' } else { ' (through {0})' -f ($u -split '/')[-1] } }


    # ---- 2 and 7: the walks
    if ($on -contains 2 -or $on -contains 7) {
        $tops = @(@($CodeText.Keys) + $Changed | ForEach-Object { ($_ -split '/')[0] } | Select-Object -Unique)
        foreach ($u in $units) {
            if ($code[$u] -notmatch '(?i)Get-ChildItem|\bgci\b|EnumerateFile|GetFiles|ls-files|Select-String') { continue }
            $folder = if ($SuiteText.ContainsKey($u)) { $script:SIGateHome + '/tests/pester' } else { $script:SIGateHome + '/' + $u.Substring(0, $u.LastIndexOf('/')) }
            foreach ($k in @(Get-SIGateWalks -Text $code[$u] -Folder $folder -TopFolders $tops)) {
                $short = if ($k.Text.Length -gt 90) { $k.Text.Substring(0, 87) + '...' } else { $k.Text }
                if ($on -contains 2) { $hit = @($Changed | Where-Object { Test-SIGateWalkTakes -Walk $k -RelativePath $_ } | Select-Object -First 1); if ($hit.Count) { foreach ($s in $users[$u]) { & $add $s ('rule 2: {0} is in a folder it walks ({1}, {2}){3}' -f $hit[0], ((@($k.Folders | ForEach-Object { if ($_) { $_ } else { 'all of SecurityInsight' } }) | Select-Object -First 4) -join ', '), ((@($k.Filters) | Select-Object -First 4) -join ', '), (& $by $u)) } } }
                # (a walk whose file filter takes none of the changed files reads none of them, wherever it goes)
                if (-not $k.Known -and @($Changed | Where-Object { $leaf = ($_ -split '/')[-1]; @($k.Filters | Where-Object { $leaf -like $_ }).Count }).Count) { foreach ($s in $users[$u]) { if (-not $o.Unknown.Contains($s)) { $o.Unknown[$s] = $short + (& $by $u) } } }
            }
        }
    }


    # ---- 1, 3, 4 and 5: the files named
    $byLeaf = @{}; foreach ($c in $Changed) { $l = ($c -split '/')[-1].ToLowerInvariant(); if (-not $byLeaf.ContainsKey($l)) { $byLeaf[$l] = @() }; $byLeaf[$l] += $c }
    # the test data that holds a changed file's path: a suite that opens it reads that file (rule 1)
    $dataNames = @{}
    foreach ($d in $DataText.Keys) {
        $x = ([string]$DataText[$d]) -replace '\\+', '/'; $hit = @()
        foreach ($c in $Changed) { if ($c.Contains('/') -and $c -ne $d -and $x.IndexOf($c, [StringComparison]::OrdinalIgnoreCase) -ge 0 -and $x -match ('(?i)(?<![\w./-])(?:SOLUTIONS/SecurityInsight/)?' + [regex]::Escape($c) + '(?![\w-]|\.\w)')) { $hit += $c } }
        if (-not $hit.Count) { continue }
        $dataNames[$d] = $hit; $l = ($d -split '/')[-1].ToLowerInvariant(); if (-not $byLeaf.ContainsKey($l)) { $byLeaf[$l] = @() }; if ($byLeaf[$l] -notcontains $d) { $byLeaf[$l] += $d }
    }
    # every file name in the text, looked up; what stands before it says whether it is named: a quote and a path, or a bare word of Join-Path
    $nrx = [regex]::new('[\w-][\w.-]*\.[A-Za-z]\w*'); $prx = [regex]::new('[''"]([^''"]*[\\/])?$'); $bare = [regex]::new('(?i)Join-Path\s+\S+\s+([\w.\\/-]*[\\/])?$')
    # a name written as a pattern ('SI-Name\.ps1', also after a \b), and the folders before it in the same text
    $erx = [regex]::new('(?:(?<=(?<!\\)\\[bBsSwWdDnrt])|(?<![\w-])(?<!(?<!\\)\\))[\w-](?:[\w.-]|\\\.)*\\\.[A-Za-z]\w*(?![\w-]|\\?\.\w)'); $epre = [regex]::new('([\w.\\/-]*[\\/])$')
    $touched = @{}; $common = Get-SIQuickGateCommonWords; $looked = @{}; $changedText = @{}
    foreach ($u in $units) {
        $t = $code[$u]; $facts = @{}
        for ($m = $nrx.Match($t); $m.Success; $m = $m.NextMatch()) {
            if (-not $byLeaf.ContainsKey($m.Value)) { continue }
            $a = $t.LastIndexOf("`n", $m.Index) + 1; $z = $t.IndexOf("`n", $m.Index); if ($z -lt 0) { $z = $t.Length }
            $line = $t.Substring($a, $z - $a); $before = $line.Substring(0, $m.Index - $a)
            # only asked whether it is there
            if ($before -match '(?i)Test-Path[^;|{}]*$|\bExists\([^)]*$') { continue }
            $p = $prx.Match($before); $next = if ($m.Index + $m.Length -lt $t.Length) { $t[$m.Index + $m.Length] } else { ' ' }
            if ($p.Success) { if ("$next" -notmatch '[''"]') { continue } } else { $p = $bare.Match($before); if (-not $p.Success) { continue } }
            $pre = $p.Groups[1].Value.Replace('\', '/').ToLowerInvariant() -replace '^(\.{1,2}/)+', ''
            if ($pre -match '[$})]') { $pre = $pre.Substring($pre.LastIndexOfAny([char[]]'$})') + 1) -replace '^[^/]*/', '' }
            foreach ($c in $byLeaf[$m.Value]) {
                if ($pre -and -not ('/' + $c.ToLowerInvariant()).EndsWith('/' + $pre.TrimStart('/') + $m.Value.ToLowerInvariant())) { continue }
                # loaded or run: . (Join-Path ... 'x'), & 'x', the same in a loop over a list, or a variable that is loaded later
                $load = $before -match '(?:^|[;{(=]|\|)\s*[.&]\s+\(?\s*(?:Join-Path[^''"]*|\[IO\.Path\]::Combine\([^)]*)?[''"]?[^''"]*$' -or $line -match '[{;]\s*\.\s+[(\$]'
                if (-not $load) { $v = [regex]::Match($line, '^\s*\$(?:script:|global:)?(\w+)\s*='); if ($v.Success) { $load = $t -match ('(?im)(?:^|[;{(])\s*[.&]\s+\(?\$(?:script:|global:)?' + $v.Groups[1].Value + '\b') } }
                if (-not $facts.ContainsKey($c)) { $facts[$c] = @{ Load = $false; Read = $false } }
                if ($load) { $facts[$c].Load = $true } else { $facts[$c].Read = $true }
            }
        }
        for ($m = $erx.Match($t); $m.Success; $m = $m.NextMatch()) {
            $name = $m.Value.Replace('\.', '.'); if (-not $byLeaf.ContainsKey($name)) { continue }
            $a = $t.LastIndexOf("`n", $m.Index) + 1; $before = $t.Substring($a, $m.Index - $a)
            $p = $epre.Match($before); $pre = if ($p.Success) { ($p.Groups[1].Value -replace '\\\.', '.' -replace '[\\/]+', '/').TrimStart('/').ToLowerInvariant() -replace '^(\.{1,2}/)+', '' } else { '' }
            foreach ($c in $byLeaf[$name]) {
                if ($pre -and -not ('/' + $c.ToLowerInvariant()).EndsWith('/' + $pre + $name.ToLowerInvariant())) { continue }
                if (-not $facts.ContainsKey($c)) { $facts[$c] = @{ Load = $false; Read = $false } }; $facts[$c].Read = $true
            }
        }
        foreach ($c in @($facts.Keys | Sort-Object)) {
            $f = $facts[$c]; $leaf = ($c -split '/')[-1]; $hub = $Hubs -contains $c; $who = $users[$u]; $via = & $by $u
            if ($dataNames.ContainsKey($c)) {
                if ($on -contains 1) { foreach ($s in $who) { & $add $s ('rule 1: reads {0}, named in {1}{2}' -f $dataNames[$c][0], $leaf, $via) } }
                if ($Changed -notcontains $c) { continue }
            }
            if ($hub -and $f.Load) { foreach ($s in $who) { if (-not $o.HubLoaders.Contains($s)) { $o.HubLoaders[$s] = @() }; if ($o.HubLoaders[$s] -notcontains $c) { $o.HubLoaders[$s] += $c } } }
            if ($c -match '\.(json|jsonc|yaml|yml|csv)$') { if ($on -contains 1) { foreach ($s in $who) { & $add $s ('rule 1: reads {0}{1}' -f $c, $via) } }; continue }
            # every suite of it runs already, by a rule before these
            if (-not @($who | Where-Object { -not $o.Suites.Contains($_) -or [int][string]$o.Suites[$_][5] -gt 2 }).Count) { continue }
            $chg = if ($null -ne $ChangedLines -and $ChangedLines.ContainsKey($c)) { $ChangedLines[$c] } else { $null }
            $why = ''; $n = 0
            if ($null -eq $chg) {
                if ($f.Read -and $on -contains 3) { $why = 'reads {0} (no diff known: every reader runs)' -f $c; $n = 3 }
                elseif ($f.Load -and -not $hub -and $on -contains 4) { $why = 'loads {0} (no diff known: every loader runs)' -f $c; $n = 4 }
            } else {
                if (-not $touched.ContainsKey($c)) { $touched[$c] = if ($c -match '\.(ps1|psm1)$') { Get-SIGateTouched -Change $chg } else { [pscustomobject]@{ Functions = @(); Outside = $false } }; $changedText[$c] = (@(@($chg.Old) + @($chg.New)) -join "`n") }
                $fn = @($touched[$c].Functions | Where-Object { $t -match ('(?i)(?<![\w-])' + [regex]::Escape($_) + '(?![\w-])') } | Select-Object -First 1)
                if ($fn.Count) { if ($f.Read -and $on -contains 3) { $n = 3 } elseif ($f.Load -and $on -contains 4) { $n = 4 }; if ($n) { $why = '{0} {1}, and the change is in {2}, which it names' -f $(if ($n -eq 3) { 'reads' } else { 'loads' }), $c, $fn[0] } }
                if (-not $n -and $f.Read -and $on -contains 3) {
                    if (-not $looked.ContainsKey($u)) { $looked[$u] = @(Get-SIGateLookedFor -Text $t -Ignore $common) }
                    foreach ($x in $looked[$u]) {
                        if ($changedText[$c].IndexOf($x, [StringComparison]::Ordinal) -lt 0) { continue }
                        # a text that stands all over the file says nothing about this change
                        if ([Math]::Max([regex]::Matches("$($chg.OldText)", [regex]::Escape($x)).Count, [regex]::Matches("$($chg.NewText)", [regex]::Escape($x)).Count) -gt $MaxInFile) { continue }
                        $n = 3; $why = "reads {0}, and a changed line holds '{1}'" -f $c, $(if ($x.Length -gt 60) { $x.Substring(0, 57) + '...' } else { $x }); break
                    }
                }
                if (-not $n -and $f.Load -and -not $hub -and $touched[$c].Outside -and $on -contains 4) { $n = 4; $why = 'loads {0}, and the change is outside every function' -f $c }
            }
            if ($n) { foreach ($s in $who) { & $add $s ('rule {0}: {1}{2}' -f $n, $why, $via) } }
            if ($on -contains 5 -and $null -ne $Seconds) {
                foreach ($s in $who) { $sec = if ($Seconds.ContainsKey($s)) { [double]$Seconds[$s] } else { -1.0 }; if ($sec -le $FastSeconds) { & $add $s ('rule 5: {0} {1}, and the suite is fast ({2}){3}' -f $(if ($f.Load) { 'loads' } else { 'reads' }), $c, $(if ($sec -lt 0) { 'never measured' } else { '{0:N0} s' -f $sec }), $via) } }
            }
        }
    }
    if ($on -contains 7) { foreach ($s in $o.Unknown.Keys) { & $add $s ('rule 7: a walk whose folder could not be worked out: {0}' -f $o.Unknown[$s]) } }

    $sw.Stop(); $o.Seconds = [Math]::Round($sw.Elapsed.TotalSeconds, 1)
    $o
}
