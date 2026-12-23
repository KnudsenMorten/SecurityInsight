#Requires -Version 5.1
<#
    DATA-SI3-040: the scan behind SIv3-AuditTrail's coverage case. Every key the shipped PowerShell (tests excluded) can
    put in an audit row's Before / After -- what engine\pro-settings\SI-Audit.ps1's allow-list ($script:SIAuditClearFields)
    must decide. Offline: it parses files, runs nothing.
#>
function Get-SIAuditKeyScan {
    <#
        Every key shipped PowerShell (tests excluded) can put in an audit row's Before / After. Scanned:
          * Write-SIAuditEvent / New-SIAuditRecord -Before / -After;
          * a WRAPPER that hands one of its own parameters to -Before / -After (a function, or a scriptblock in a variable):
            every hashtable given to it.
        A hashtable literal gives its keys (nested ones too); a variable is resolved in its file to the hashtable literals
        assigned to it, its $v['key'] = / $v.key = assignments, and $v[$k] inside a foreach over a literal list.
        Returns @{ Keys; Unresolved; Wrappers }.
    #>
    param([Parameter(Mandatory)][string]$Root)
    $base = @('Write-SIAuditEvent', 'New-SIAuditRecord')
    $all = @(Get-ChildItem -LiteralPath $Root -Recurse -File -Include '*.ps1', '*.psm1' | Where-Object { $_.FullName -notmatch '[\\/]tests[\\/]' })
    $text = @{}; foreach ($f in $all) { $text[$f.FullName] = [System.IO.File]::ReadAllText($f.FullName) }
    $asts = @{}
    $parse = { param($f) if (-not $asts.ContainsKey($f.FullName)) { $asts[$f.FullName] = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null) }; $asts[$f.FullName] }
    $keys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $unresolved = [System.Collections.Generic.List[string]]::new()
    $isBaseCall = { param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $base -contains [string]$n.GetCommandName() }
    # the parameters a node hands to -Before / -After of a base writer
    $handedParams = {
        param($body)
        $out = @()
        foreach ($c in @($body.FindAll($isBaseCall, $true))) {
            $els = $c.CommandElements
            for ($i = 1; $i -lt $els.Count; $i++) {
                $e = $els[$i]
                if ($e -is [System.Management.Automation.Language.CommandParameterAst] -and $e.ParameterName -in @('Before', 'After')) {
                    $arg = if ($e.Argument) { $e.Argument } elseif ($i + 1 -lt $els.Count) { $els[$i + 1] } else { $null }
                    if ($arg -is [System.Management.Automation.Language.VariableExpressionAst]) { $out += $arg.VariablePath.UserPath }
                }
            }
        }
        $out
    }
    $paramsOf = {
        param($node)
        if ($node -is [System.Management.Automation.Language.FunctionDefinitionAst]) {
            $p = @($node.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
            if ($node.Body.ParamBlock) { $p += @($node.Body.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }) }
            return $p
        }
        if ($node -is [System.Management.Automation.Language.ScriptBlockAst] -and $node.ParamBlock) { return @($node.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }) }
        @()
    }
    $enclosingParams = {
        param($node)
        $names = @(); $p = $node.Parent
        while ($p) { $names += & $paramsOf $p; $p = $p.Parent }
        $names
    }
    # 1. wrappers, from the files that call a base writer
    $wrapFns = @{}                                     # name -> the parameter names it hands on
    $writerFiles = @($all | Where-Object { $text[$_.FullName] -match '\b(Write-SIAuditEvent|New-SIAuditRecord)\b' })
    foreach ($f in $writerFiles) {
        $a = & $parse $f
        foreach ($fd in $a.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
            if ($base -contains $fd.Name) { continue }
            $handed = @(& $handedParams $fd.Body | Where-Object { (& $paramsOf $fd) -contains $_ })
            if ($handed.Count) { $wrapFns[$fd.Name] = $handed }
        }
    }
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $pureOf = { param($st) if ($st -is [System.Management.Automation.Language.PipelineAst]) { $st.GetPureExpression() } else { $null } }
    $addHt = {
        param($node, $fname, $ast)
        foreach ($ht in @($node.FindAll({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $true))) {
            foreach ($kv in $ht.KeyValuePairs) {
                if ($kv.Item1 -is [System.Management.Automation.Language.StringConstantExpressionAst]) { [void]$keys.Add($kv.Item1.Value) }
                else { $unresolved.Add(('{0}:{1} dynamic key {2}' -f $fname, $kv.Item1.Extent.StartLineNumber, $kv.Item1.Extent.Text)) }
                # a value held in a variable (or a variable's property) is a table too when it was built as one in this file
                $val = & $pureOf $kv.Item2
                while ($val -is [System.Management.Automation.Language.ConvertExpressionAst]) { $val = $val.Child }
                if ($val -is [System.Management.Automation.Language.VariableExpressionAst]) { & $valueVar $ast $val.VariablePath.UserPath $null $fname }
                elseif ($val -is [System.Management.Automation.Language.MemberExpressionAst] -and $val.Expression -is [System.Management.Automation.Language.VariableExpressionAst] -and $val.Member -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                    & $valueVar $ast $val.Expression.VariablePath.UserPath $val.Member.Value $fname
                }
            }
        }
    }
    # the tables a value variable ($v, or $v.Member) was given in this file -- silently nothing when it was not built here
    $valueVar = {
        param($ast, [string]$v, [string]$member, $fname)
        if (-not $ast -or -not $seen.Add(('{0}|{1}|{2}' -f $fname, $v, $member))) { return }
        foreach ($as in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)) {
            $l = $as.Left
            if ($l -is [System.Management.Automation.Language.ConvertExpressionAst]) { $l = $l.Child }
            $hit = if ($member) {
                $l -is [System.Management.Automation.Language.MemberExpressionAst] -and $l.Expression -is [System.Management.Automation.Language.VariableExpressionAst] -and
                $l.Expression.VariablePath.UserPath -eq $v -and $l.Member -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $l.Member.Value -eq $member
            } else { $l -is [System.Management.Automation.Language.VariableExpressionAst] -and $l.VariablePath.UserPath -eq $v }
            if ($hit) { & $addHt $as.Right $fname $ast }
        }
    }
    $foreachList = {
        param($node, [string]$var)
        $p = $node.Parent
        while ($p) {
            if ($p -is [System.Management.Automation.Language.ForEachStatementAst] -and $p.Variable.VariablePath.UserPath -eq $var) {
                $vals = @($p.Condition.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) | ForEach-Object { $_.Value })
                if ($vals.Count) { return , $vals }
                return $null
            }
            $p = $p.Parent
        }
        $null
    }
    $resolveVar = {
        param($ast, [string]$v, $at, $fname)
        if ((& $enclosingParams $at) -contains $v) { return }          # a wrapper's own parameter: its callers are scanned
        $found = $false
        foreach ($as in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)) {
            $l = $as.Left
            if ($l -is [System.Management.Automation.Language.ConvertExpressionAst]) { $l = $l.Child }
            if ($l -is [System.Management.Automation.Language.VariableExpressionAst] -and $l.VariablePath.UserPath -eq $v) { & $addHt $as.Right $fname $ast; $found = $true; continue }
            $tgt = if ($l -is [System.Management.Automation.Language.IndexExpressionAst]) { $l.Target } elseif ($l -is [System.Management.Automation.Language.MemberExpressionAst]) { $l.Expression } else { $null }
            if (-not ($tgt -is [System.Management.Automation.Language.VariableExpressionAst] -and $tgt.VariablePath.UserPath -eq $v)) { continue }
            $found = $true
            $ix = if ($l -is [System.Management.Automation.Language.IndexExpressionAst]) { $l.Index } else { $l.Member }
            if ($ix -is [System.Management.Automation.Language.StringConstantExpressionAst]) { [void]$keys.Add($ix.Value); continue }
            $lower = $false
            if ($ix -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $ix.Member.Value -eq 'ToLowerInvariant') { $lower = $true; $ix = $ix.Expression }
            if ($ix -is [System.Management.Automation.Language.VariableExpressionAst]) {
                $vals = & $foreachList $as $ix.VariablePath.UserPath
                if ($vals) { foreach ($x in $vals) { [void]$keys.Add($(if ($lower) { $x.ToLowerInvariant() } else { $x })) }; continue }
            }
            $unresolved.Add(('{0}:{1} dynamic key {2}' -f $fname, $l.Extent.StartLineNumber, $l.Extent.Text))
        }
        if (-not $found) { $unresolved.Add(('{0}:{1} ${2} (not built in this file)' -f $fname, $at.Extent.StartLineNumber, $v)) }
    }
    $scanArg = {
        param($ast, $arg, $fname)
        if ($arg -is [System.Management.Automation.Language.PipelineAst] -and $arg.GetPureExpression()) { $arg = $arg.GetPureExpression() }
        if ($null -eq $arg -or $arg -is [System.Management.Automation.Language.ScriptBlockExpressionAst]) { return }
        if (@($arg.FindAll({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $true)).Count) { & $addHt $arg $fname $ast; return }
        $x = $arg
        while ($x -is [System.Management.Automation.Language.ParenExpressionAst] -or $x -is [System.Management.Automation.Language.ConvertExpressionAst]) { $x = if ($x -is [System.Management.Automation.Language.ParenExpressionAst]) { $x.Pipeline.GetPureExpression() } else { $x.Child } }
        if ($x -is [System.Management.Automation.Language.VariableExpressionAst]) { & $resolveVar $ast $x.VariablePath.UserPath $arg $fname }
    }
    $callerRx = if ($wrapFns.Count) { '\b(Write-SIAuditEvent|New-SIAuditRecord|' + ((@($wrapFns.Keys) | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')\b' } else { '\b(Write-SIAuditEvent|New-SIAuditRecord)\b' }
    foreach ($f in @($all | Where-Object { $text[$_.FullName] -match $callerRx })) {
        $ast = & $parse $f; $fname = $f.Name
        # scriptblock wrappers of this file: $x = { param(..$p..) ... -After $p }
        $sbVars = @{}
        foreach ($as in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] }, $true)) {
            $sbe = $as.Right.Find({ param($n) $n -is [System.Management.Automation.Language.ScriptBlockExpressionAst] }, $true)
            if (-not $sbe -or -not $as.Right.Extent.Text.TrimStart().StartsWith('{')) { continue }
            $handed = @(& $handedParams $sbe.ScriptBlock | Where-Object { (& $paramsOf $sbe.ScriptBlock) -contains $_ })
            if ($handed.Count) { $sbVars[$as.Left.VariablePath.UserPath] = $true }
        }
        foreach ($c in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
            $name = [string]$c.GetCommandName(); $els = $c.CommandElements
            $isBase = $base -contains $name
            $isWrapFn = -not $isBase -and $name -and $wrapFns.ContainsKey($name)
            $isWrapSb = $els[0] -is [System.Management.Automation.Language.VariableExpressionAst] -and $sbVars.ContainsKey($els[0].VariablePath.UserPath)
            if (-not ($isBase -or $isWrapFn -or $isWrapSb)) { continue }
            for ($i = 1; $i -lt $els.Count; $i++) {
                $e = $els[$i]
                if ($isBase -and $e -is [System.Management.Automation.Language.VariableExpressionAst] -and $e.Splatted) {
                    # Write-SIAuditEvent @args: the Before / After of the splatted table (a literal, or $args['After'] = ...)
                    $sv = $e.VariablePath.UserPath; $any = $false
                    foreach ($as in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)) {
                        $l = $as.Left
                        if ($l -is [System.Management.Automation.Language.VariableExpressionAst] -and $l.VariablePath.UserPath -eq $sv) {
                            $ht = $as.Right.Find({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $true)
                            if ($ht) { $any = $true; foreach ($kv in $ht.KeyValuePairs) { if ($kv.Item1 -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $kv.Item1.Value -in @('Before', 'After')) { & $scanArg $ast $kv.Item2 $fname } } }
                        } elseif ($l -is [System.Management.Automation.Language.IndexExpressionAst] -and $l.Target -is [System.Management.Automation.Language.VariableExpressionAst] -and $l.Target.VariablePath.UserPath -eq $sv -and
                                  $l.Index -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $l.Index.Value -in @('Before', 'After')) { $any = $true; & $scanArg $ast $as.Right $fname }
                    }
                    if (-not $any) { $unresolved.Add(('{0}:{1} @{2} (splat not built in this file)' -f $fname, $e.Extent.StartLineNumber, $sv)) }
                    continue
                }
                if ($e -is [System.Management.Automation.Language.CommandParameterAst]) {
                    $arg = if ($e.Argument) { $e.Argument } elseif ($i + 1 -lt $els.Count -and $els[$i + 1] -isnot [System.Management.Automation.Language.CommandParameterAst]) { $i++; $els[$i] } else { $null }
                    if ($isBase -and $e.ParameterName -notin @('Before', 'After')) { continue }
                    if ($isWrapFn -and $wrapFns[$name] -notcontains $e.ParameterName) { continue }
                    & $scanArg $ast $arg $fname
                } elseif ($isWrapSb) { & $scanArg $ast $e $fname }
            }
        }
    }
    [pscustomobject]@{ Keys = @($keys); Unresolved = @($unresolved); Wrappers = @(@($wrapFns.Keys) + @('(scriptblock wrappers)') | Sort-Object) }
}
