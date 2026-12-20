#Requires -Version 7.0
<#
    Framework SCRIPT-PARSE-1 (Invardia 2026-11-29): EVERY *.ps1 SecurityInsight ships or runs -- internal jobs, ops, deploy and
    test scripts included -- is parsed by the PowerShell parser in EVERY gate run, and the gate log says
    "parsed N scripts, 0 errors". N must equal the number of *.ps1 files tracked in git under SOLUTIONS/SecurityInsight
    (git ls-files), minus a LISTED exclusion that carries its reason (tests\pester\fast-gate.map.json scriptParse.exclude).
    Red on any parse error, on a tracked file that is not on disk (the count differs), on an exclusion without a reason, and
    when git cannot list the tracked files (an unknown count is never taken for a right one).
    Run by tests\Invoke-FastGate.ps1 before the suites; the files are parsed in parallel (a few seconds for ~2,200 files).
#>

function Get-SIGateTrackedScripts {
    <# The *.ps1 files git tracks under -SIRoot, relative to it with '/' separators. THROWS when git cannot list them. #>
    param([Parameter(Mandatory)][string]$SIRoot)
    $out = @(& git -C $SIRoot -c core.quotepath=false ls-files -- '*.ps1' 2>$null)
    $code = $LASTEXITCODE; $global:LASTEXITCODE = 0
    if ($code -ne 0) { throw ('git ls-files failed in {0} (exit {1})' -f $SIRoot, $code) }
    @($out | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() -replace '\\', '/' })
}

function Invoke-SIGateScriptParse {
    <#
        The parse step. -Tracked: the tracked list (tests); not given = git ls-files under -SIRoot. -Exclude: @(@{ path; why })
        (relative paths); an entry without a reason is refused (red). Returns @{ Ok; Tracked; Excluded; Parsed; Errors (count);
        Problems (text, at most 50); Line (the log line); Seconds }.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, [AllowEmptyCollection()][object[]]$Exclude = @(), [string[]]$Tracked, [int]$Throttle = 8)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $problems = New-Object System.Collections.Generic.List[string]
    $fin = {
        param([int]$t, [int]$e, [int]$p, [int]$errs)
        $ok = ($problems.Count -eq 0 -and $errs -eq 0 -and $p -eq ($t - $e))
        $line = 'SCRIPT-PARSE: parsed {0} scripts, {1} errors ({2} tracked in git, {3} excluded with a reason){4}' -f $p, $errs, $t, $e, $(if ($ok) { '' } else { ' -- RED' })
        [pscustomobject]@{ Ok = $ok; Tracked = $t; Excluded = $e; Parsed = $p; Errors = $errs; Problems = @($problems | Select-Object -First 50); Line = $line; Seconds = [Math]::Round($sw.Elapsed.TotalSeconds, 1) }
    }
    $list = $null
    if ($PSBoundParameters.ContainsKey('Tracked')) { $list = @($Tracked | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() -replace '\\', '/' }) }
    else {
        try { $list = @(Get-SIGateTrackedScripts -SIRoot $SIRoot) }
        catch { $problems.Add(('the tracked scripts could not be listed: {0}' -f $_.Exception.Message)); return (& $fin 0 0 0 0) }
    }
    $ex = @{}
    foreach ($x in @($Exclude | Where-Object { $_ })) {
        $p = "$($x.path)".Trim() -replace '\\', '/'
        if (-not $p) { $problems.Add('an exclusion names no path'); continue }
        if (-not "$($x.why)".Trim()) { $problems.Add(('the exclusion {0} carries no reason' -f $p)); continue }
        $ex[$p.ToLowerInvariant()] = $true
    }
    $todo = New-Object System.Collections.Generic.List[string]
    $excluded = 0
    foreach ($rel in $list) {
        if ($ex.ContainsKey($rel.ToLowerInvariant())) { $excluded++; continue }
        $todo.Add($rel)
    }
    # parse in parallel; a file not on disk is a problem (the count then differs)
    $root = $SIRoot
    $res = @($todo | ForEach-Object -ThrottleLimit ([Math]::Max(1, $Throttle)) -Parallel {
        $rel = $_
        $full = [IO.Path]::Combine($using:root, $rel)
        if (-not [IO.File]::Exists($full)) { return [pscustomobject]@{ Rel = $rel; Parsed = $false; Errors = @('tracked in git but not on disk') } }
        $tok = $null; $err = $null
        try { $null = [System.Management.Automation.Language.Parser]::ParseFile($full, [ref]$tok, [ref]$err) }
        catch { return [pscustomobject]@{ Rel = $rel; Parsed = $false; Errors = @("the parser stopped: $($_.Exception.Message)") } }
        [pscustomobject]@{ Rel = $rel; Parsed = $true; Errors = @($err | ForEach-Object { 'line {0}: {1}' -f $_.Extent.StartLineNumber, $_.Message }) }
    })
    $parsed = 0; $errs = 0
    foreach ($r in $res) {
        if ($r.Parsed) { $parsed++ }
        foreach ($e in @($r.Errors)) { if ($r.Parsed) { $errs++ }; $problems.Add(('{0}: {1}' -f $r.Rel, $e)) }
    }
    & $fin $list.Count $excluded $parsed $errs
}
