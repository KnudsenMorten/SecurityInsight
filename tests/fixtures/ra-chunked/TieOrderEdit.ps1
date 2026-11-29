#Requires -Version 7.0
<#
    #1321 the defined order of a slice's rows (RA-RiskScore.ps1 Sort-RAScoredRows: the sort columns, then the finding's
    key, then the position) applied to an OLD copy of RA-RiskScore.ps1 (a fixture copied verbatim before it): the same text
    edit as the engine's, so the old and the new code order rows the same way and every other difference still shows.
    Every old copy that is compared row for row with the current code takes it.
#>
function Undo-RA1321ScoreEdit {
    <# The current RA-RiskScore.ps1 with #1321's edits taken out (the defined order, the slice's key set, -NoSort): the
       file as it was at the base (ad4523a45), byte for byte -- for the suites that pin the file's earlier content by hash. #>
    param([Parameter(Mandatory)][string]$Text)
    # the checkout's line ending (LF on the Linux runner, CRLF on a Windows checkout): worked on as LF, given back as it was
    $crlf = $Text.Contains("`r`n")
    $t = $Text.Replace("`r`n", "`n")
    # (the block starts with the rule line above "# #1321 THE ORDER")
    $m = $t.IndexOf("`n# #1321 THE ORDER"); $a = $(if ($m -gt 0) { $t.LastIndexOf("`n", $m - 1) + 1 } else { -1 })
    $b = $t.IndexOf('function Calculate-RiskScore {')
    if ($a -lt 0 -or $b -le $a) { throw 'RA-RiskScore.ps1 no longer carries the #1321 order block' }
    $t = $t.Remove($a, $b - $a)
    $rx1 = [regex]'(?s)        \[switch\] \$Trace,\n\n        # #1321 one query slice.*?\[switch\] \$NoSort\n'
    if (-not $rx1.IsMatch($t)) { throw 'RA-RiskScore.ps1 no longer carries the #1321 parameters' }
    $t = $rx1.Replace($t, "        [switch] `$Trace`n", 1)
    $old2 = "    # (plain statements: an ``if`` used as a value would unroll the set -- an empty one would come back as nothing)`n    `$seenKeys = `$SharedSeenKeys`n    if (`$null -eq `$seenKeys) { `$seenKeys = New-Object 'System.Collections.Generic.HashSet[string]' }`n"
    if (-not $t.Contains($old2)) { throw 'RA-RiskScore.ps1 no longer carries the #1321 key set' }
    $t = $t.Replace($old2, "    `$seenKeys = New-Object 'System.Collections.Generic.HashSet[string]'`n")
    $rx3 = [regex]'if \(-not \$NoSort -and \$SortBy -and \$SortBy\.Count -gt 0\) \{\n(\s*)# #1321 the defined order[^\n]*\n\s*\$finalOut = \[object\[\]\]\(Sort-RAScoredRows[^\n]*\n'
    if ($rx3.Matches($t).Count -ne 2) { throw 'RA-RiskScore.ps1 no longer carries the two #1321 sorts' }
    $t = $rx3.Replace($t, { param($m) $i = $m.Groups[1].Value; "if (`$SortBy -and `$SortBy.Count -gt 0) {`n${i}if (`$Descending) { `$finalOut = @(`$finalOut | Sort-Object -Property `$SortBy -Descending) }`n${i}else             { `$finalOut = @(`$finalOut | Sort-Object -Property `$SortBy) }`n" })
    if ($crlf) { $t = $t.Replace("`n", "`r`n") }
    $t
}

function Invoke-RATieOrderEdit {
    param([Parameter(Mandatory)][string]$Text)
    $rx = [regex]'if \(\$Descending\) \{ \$finalOut = @\(\$finalOut \| Sort-Object -Property \$SortBy -Descending\) \}\r?\n\s*else\s+\{ \$finalOut = @\(\$finalOut \| Sort-Object -Property \$SortBy\) \}'
    if (-not $rx.IsMatch($Text)) { throw 'the old copy of RA-RiskScore.ps1 no longer carries the sort the defined order replaces' }
    $rx.Replace($Text, '$finalOut = [object[]](Sort-RAScoredRows -Rows $finalOut -SortBy @($SortBy) -Descending:$Descending -ConfigurationIdInputName $cnInName -IsSummary ([string]$ReportName -like ''*_Summary*''))')
}
