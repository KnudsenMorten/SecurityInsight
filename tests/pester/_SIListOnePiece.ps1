#Requires -Version 7.0
<#
.SYNOPSIS
    THE SEARCH FOR A LIST THAT IS READ AS ONE ITEM. A function that ends with ", $list" hands its list on in ONE piece. A caller
    that puts @( ) round it, or pipes it, sees one item: the whole list. An empty list then counts as one, two rows are one.
    (F ...) in parentheses, or $x = F ..., gives the list itself.

.DESCRIPTION
    Read only, on the syntax tree: no script it reads is run or loaded.
      Get-SIOnePieceFunctions  the functions of one text that hand a list on in one piece
      Find-SIListOnePiece      every place of one text that reads such a function through @( ) or a pipe
      Get-SIListOnePiecePlaces both over a set of files. A name a file defines itself means that file's own function.
    A pipe to "ForEach-Object { $_ }" (the list taken apart) or to Out-Null is right and never reported.
#>

function Test-SICommaOutput {
    <# PURE. Is this statement ", <something>" or "return , <something>"? #>
    param($Statement)
    $p = $Statement
    if ($p -is [System.Management.Automation.Language.ReturnStatementAst]) { $p = $p.Pipeline }
    if ($p -isnot [System.Management.Automation.Language.PipelineAst] -or $p.PipelineElements.Count -ne 1) { return $false }
    $e = $p.PipelineElements[0]
    if ($e -isnot [System.Management.Automation.Language.CommandExpressionAst]) { return $false }
    # the parser reads ', $x' as an array of one element
    ($e.Expression -is [System.Management.Automation.Language.ArrayLiteralAst]) -and ($e.Expression.Elements.Count -eq 1)
}

function Get-SIAstOwner {
    <# PURE. The function a node belongs to; $null in the script itself, $false inside a script block of its own. #>
    param($Node)
    $n = $Node.Parent
    while ($n) {
        if ($n -is [System.Management.Automation.Language.FunctionDefinitionAst]) { return $n }
        if ($n -is [System.Management.Automation.Language.ScriptBlockExpressionAst]) { return $false }
        $n = $n.Parent
    }
    $null
}

function Test-SIAstIsOutput {
    <# PURE. Does this statement's value leave its function (not caught by a variable, an expression or a call)? #>
    param($Statement)
    $n = $Statement.Parent
    while ($n -and $n -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) {
        if ($n -is [System.Management.Automation.Language.AssignmentStatementAst] -or $n -is [System.Management.Automation.Language.SubExpressionAst] -or
            $n -is [System.Management.Automation.Language.ArrayExpressionAst] -or $n -is [System.Management.Automation.Language.ParenExpressionAst]) { return $false }
        $n = $n.Parent
    }
    $true
}

function Get-SIOnePieceFunctions {
    <# PURE. @{ OnePiece = names; All = every function name } of a syntax tree. #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Nodes)
    $one = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $all = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($f in $Nodes) { if ($f -is [System.Management.Automation.Language.FunctionDefinitionAst]) { [void]$all.Add(($f.Name -replace '^(global|script|local|private):', '')) } }
    foreach ($s in $Nodes) {
        if ($s -isnot [System.Management.Automation.Language.PipelineAst] -and $s -isnot [System.Management.Automation.Language.ReturnStatementAst]) { continue }
        if (-not (Test-SICommaOutput $s)) { continue }
        $o = Get-SIAstOwner $s
        if (-not $o -or -not (Test-SIAstIsOutput $s)) { continue }
        [void]$one.Add(($o.Name -replace '^(global|script|local|private):', ''))
    }
    @{ OnePiece = $one; All = $all }
}

function Find-SIListOnePiece {
    <# PURE. The places of a syntax tree that read a one-piece function through @( ) or a pipe: { Key; Line; Text }.
       -OnePiece: such functions of every file; -Own: Get-SIOnePieceFunctions of THIS text (its own definition decides). #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Nodes, [Parameter(Mandatory)][string]$File, [Parameter(Mandatory)]$OnePiece, [Parameter(Mandatory)]$Own)
    foreach ($c in $Nodes) {
        if ($c -isnot [System.Management.Automation.Language.CommandAst]) { continue }
        $name = [string]$c.GetCommandName()
        if (-not $name) { continue }
        if ($Own.All.Contains($name)) { if (-not $Own.OnePiece.Contains($name)) { continue } } elseif (-not $OnePiece.Contains($name)) { continue }
        $pipe = $c.Parent
        if ($pipe -isnot [System.Management.Automation.Language.PipelineAst] -or $pipe.PipelineElements[0] -ne $c) { continue }
        $how = ''
        if ($pipe.PipelineElements.Count -gt 1) {
            $next = $pipe.PipelineElements[1]
            $nn = if ($next -is [System.Management.Automation.Language.CommandAst]) { [string]$next.GetCommandName() } else { '' }
            if ($nn -eq 'Out-Null') { continue }
            if ($nn -in 'ForEach-Object', '%', 'foreach' -and $next.CommandElements.Count -eq 2 -and $next.CommandElements[1].Extent.Text -match '^\{\s*\$_\s*\}$') { continue }
            $how = 'pipe'
        } else {
            # @( F ... ), also with an if / else between: the value is caught by the @( ) before anything takes it apart
            $n = $pipe.Parent
            while ($n) {
                if ($n -is [System.Management.Automation.Language.ArrayExpressionAst]) { $how = 'list'; break }
                if ($n -is [System.Management.Automation.Language.StatementBlockAst] -or $n -is [System.Management.Automation.Language.IfStatementAst]) { $n = $n.Parent; continue }
                break
            }
            if (-not $how) { continue }
        }
        $fn = Get-SIAstOwner $c
        if ($fn -eq $false) { $x = $c.Parent; while ($x -and $x -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $x = $x.Parent }; $fn = $x }
        [pscustomobject]@{ Key = ('{0}|{1}|{2}|{3}' -f $File, $(if ($fn) { $fn.Name } else { '-' }), $how, $name); Line = $c.Extent.StartLineNumber; Text = ($c.Extent.Text -replace '\s+', ' ') }
    }
}

function Get-SIListOnePieceNodes {
    <# PURE. The nodes of one text the search looks at (functions, statements, calls), in one walk. #>
    param([AllowEmptyString()][string]$Text)
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$null, [ref]$null)
    , @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -or $n -is [System.Management.Automation.Language.PipelineAst] -or
                $n -is [System.Management.Automation.Language.ReturnStatementAst] -or $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))
}

function Get-SIListOnePiecePlaces {
    <# -Files: relative path -> text. Every place, over all files: a list-returning function of any file counts in every file. #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Files)
    $nodes = [ordered]@{}; $own = @{}
    $one = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($f in @($Files.Keys)) {
        $nodes[$f] = Get-SIListOnePieceNodes -Text ([string]$Files[$f])
        $own[$f] = Get-SIOnePieceFunctions -Nodes $nodes[$f]
        foreach ($n in $own[$f].OnePiece) { [void]$one.Add($n) }
    }
    foreach ($f in @($nodes.Keys)) { Find-SIListOnePiece -Nodes $nodes[$f] -File $f -OnePiece $one -Own $own[$f] }
}

function Compare-SIListOnePieceAllowed {
    <# PURE. The places against the exceptions file's entries: one line per problem (none = right). #>
    param([AllowEmptyCollection()][object[]]$Places = @(), [AllowEmptyCollection()][object[]]$Entries = @())
    $have = @{}; foreach ($p in $Places) { if (-not $have.ContainsKey($p.Key)) { $have[$p.Key] = New-Object System.Collections.Generic.List[object] }; $have[$p.Key].Add($p) }
    $known = @{}
    foreach ($e in $Entries) {
        if ($known.ContainsKey([string]$e.key)) { 'named twice: {0}' -f $e.key }
        $known[[string]$e.key] = [int]$e.count
        if (-not "$($e.reason)".Trim()) { 'an exception without a reason: {0}' -f $e.key }
        $n = if ($have.ContainsKey([string]$e.key)) { $have[[string]$e.key].Count } else { 0 }
        if ($n -lt [int]$e.count) { 'an exception with fewer places than it names ({0}, now {1}): {2}' -f $e.count, $n, $e.key }
    }
    foreach ($k in @($have.Keys | Sort-Object)) {
        $n = if ($known.ContainsKey($k)) { $known[$k] } else { 0 }
        if ($have[$k].Count -gt $n) { 'a list read as one item, write (F ...) in parentheses: {0} -- line {1}' -f $k, (@($have[$k] | ForEach-Object { $_.Line }) -join ', ') }
    }
}
