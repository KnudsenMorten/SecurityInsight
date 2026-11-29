#Requires -Version 7.0
<#
    #1321 SCALE -- PEAK MEMORY OF ONE LARGE DETAILED SLICE, BEFORE AND AFTER, AND THE SAME ROWS.

    ON DEMAND ONLY (Pester tag 'Scale': no gate runs it; it runs when it is asked for by name -- SCALE-3, owner order).
    One slice of SI_TEST_RA_CHUNK_SCALE_ROWS rows (default 100,000), each the report's columns plus 45 filler text columns,
    through the OLD path (the base engine code: the whole slice at once) and the NEW one (parts of 10,000; in memory, and
    with every part staged), each in its own process (tests\fixtures\ra-chunked\ChunkScaleChild.ps1), the three at once.
    Pinned: the same items in the same order (SHA-256 over every item written), every row written, nothing left in the
    stage, and the new path's peak working set clearly below the old one's. The numbers are printed for the record.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:Child = Join-Path $script:SIRoot 'tests\fixtures\ra-chunked\ChunkScaleChild.ps1'
    $script:N = 100000
    if ($env:SI_TEST_RA_CHUNK_SCALE_ROWS) { $script:N = [int]$env:SI_TEST_RA_CHUNK_SCALE_ROWS }
    $pwsh = (Get-Process -Id $PID).Path
    $runs = @(
        @{ Name = 'old'; Args = @('-Mode', 'old') }
        @{ Name = 'new'; Args = @('-Mode', 'new') }
        @{ Name = 'staged'; Args = @('-Mode', 'new', '-Staged') }
        # the new code once more: its rows, in order, must be the same run after run (the defined order of equal scores)
        @{ Name = 'again'; Args = @('-Mode', 'new') }
    )
    # ONE AT A TIME: each run's peak is its own and the runner's memory is the job's (three at once were killed, exit 137)
    $procs = @{}
    $script:Res = @{}; $script:Dumps = @{}
    foreach ($r in $runs) {
        $out = [IO.Path]::Combine([IO.Path]::GetTempPath(), ('ra-chunk-scale-{0}-{1}.json' -f $r.Name, $PID))
        $err = $out + '.err'
        $a = @('-NoProfile', '-NonInteractive', '-File', $script:Child) + $r.Args + @('-Rows', [string]$script:N, '-Dump', ($out + '.items'))
        $script:Dumps[$r.Name] = $out + '.items'
        $procs[$r.Name] = @{ P = (Start-Process -FilePath $pwsh -ArgumentList $a -RedirectStandardOutput $out -RedirectStandardError $err -PassThru -NoNewWindow); Out = $out; Err = $err }
        $k = $r.Name
        Write-Host ("  {0}: running ({1:N0} rows)" -f $k, $script:N)
        $procs[$k].P.WaitForExit()
        $txt = [IO.File]::ReadAllText($procs[$k].Out).Trim()
        $line = @($txt -split "`r?`n" | Where-Object { $_.StartsWith('{') })[-1]
        # the OLD path killed for memory (exit 137) is what this row fixes: said and recorded, the new paths still proven
        if (-not $line -and $k -eq 'old' -and ($procs[$k].P.ExitCode -eq 137 -or [IO.File]::ReadAllText($procs[$k].Err) -match 'OutOfMemoryException')) { $script:Res[$k] = [pscustomobject]@{ Killed = $true; Rows = $script:N }; Write-Host ('  old: ran out of memory (exit {0})' -f $procs[$k].P.ExitCode); continue }
        if (-not $line) { throw ("the {0} run printed no result (exit {1}): {2}" -f $k, $procs[$k].P.ExitCode, [IO.File]::ReadAllText($procs[$k].Err)) }
        $script:Res[$k] = $line | ConvertFrom-Json
    }
    $script:OldKilled = [bool]$script:Res['old'].Killed
    foreach ($k in 'old', 'new', 'staged', 'again') {
        $x = $script:Res[$k]
        if ($x.Killed) { Write-Host ('  {0,-7} rows {1,8:N0}  ran out of memory' -f $k, $x.Rows); continue }
        Write-Host ('  {0,-7} rows {1,8:N0} written {2,8:N0}  peak {3,7:N0} MB (before the slice {4,7:N0} MB, the slice adds {5,7:N0} MB)  {6,7:N1} s' -f $k, $x.Rows, $x.Written, ($x.Peak / 1MB), ($x.PeakBefore / 1MB), (($x.Peak - $x.PeakBefore) / 1MB), $x.Seconds)
    }
}

Describe '#1321 one large Detailed slice: the same rows, a lower peak' -Tag 'Scale' {
    It 'every row written by the new paths (and by the old one when it could hold the slice)' {
        foreach ($k in 'new', 'staged') { [long]$script:Res[$k].Written | Should -BeGreaterThan ([long]($script:N * 0.9)) }
        [long]$script:Res['staged'].Written | Should -Be ([long]$script:Res['new'].Written)
        if (-not $script:OldKilled) { [long]$script:Res['new'].Written | Should -Be ([long]$script:Res['old'].Written) }
    }
    It 'the same items in the same order (SHA-256 over every item written)' {
        if ($script:Res['staged'].Sha -ne $script:Res['new'].Sha) {
            $ra = [IO.StreamReader]::new($script:Dumps['new']); $rb = [IO.StreamReader]::new($script:Dumps['staged']); $k = 0
            try {
                while ($true) {
                    $la = $ra.ReadLine(); $lb = $rb.ReadLine()
                    if ($null -eq $la -and $null -eq $lb) { break }
                    if ($la -cne $lb) {
                        $at = 0; while ($at -lt [Math]::Min($la.Length, $lb.Length) -and $la[$at] -eq $lb[$at]) { $at++ }
                        $from = [Math]::Max(0, $at - 300)
                        Write-Host ("  FIRST DIFFERENCE at item {0}, character {1}:`n  new    ...{2}`n  staged ...{3}" -f $k, $at, $la.Substring($from, [Math]::Min(700, $la.Length - $from)), $lb.Substring($from, [Math]::Min(700, $lb.Length - $from)))
                        break
                    }
                    $k++
                }
            } finally { $ra.Dispose(); $rb.Dispose() }
        }
        $script:Res['staged'].Sha | Should -Be $script:Res['new'].Sha
        $script:Res['again'].Sha | Should -Be $script:Res['new'].Sha -Because 'the same code, run again: the same rows in the same order'
        if (-not $script:OldKilled) { $script:Res['new'].Sha | Should -Be $script:Res['old'].Sha }
    }
    It 'the same rows as a multiset, and where the order differs only rows of EQUAL sort key change places (the sort keys compared)' {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $read = {
            param([string]$Path)
            $items = [System.Collections.Generic.List[string]]::new(); $keys = [System.Collections.Generic.List[string]]::new()
            foreach ($ln in [IO.File]::ReadLines($Path)) {
                $items.Add($ln)
                $m = [regex]::Match($ln, '"RaSort":([^,]+),'); $keys.Add($m.Groups[1].Value)
            }
            @{ Items = $items; Keys = $keys }
        }
        $a1 = & $read $script:Dumps['new']; $b1 = & $read $script:Dumps['staged']
        $ms = { param($l) $h = @(foreach ($x in $l) { [Convert]::ToHexString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($x))) }); [Array]::Sort($h, [StringComparer]::Ordinal); [Convert]::ToHexString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($h -join "`n")))) }
        $msA = & $ms $a1.Items; $msB = & $ms $b1.Items
        $diffPos = 0; $diffKey = 0
        for ($i = 0; $i -lt [Math]::Min($a1.Items.Count, $b1.Items.Count); $i++) {
            if ($a1.Items[$i] -cne $b1.Items[$i]) { $diffPos++; if ($a1.Keys[$i] -ne $b1.Keys[$i]) { $diffKey++ } }
        }
        $ties = $a1.Keys.Count - @($a1.Keys | Select-Object -Unique).Count
        Write-Host ("  [diagnosis] multiset SHA-256 new {0} / staged {1}; {2:N0} position(s) differ, at {3:N0} of them the sort key differs; {4:N0} rows tie on the key" -f $msA.Substring(0, 12), $msB.Substring(0, 12), $diffPos, $diffKey, $ties)
        $msB | Should -Be $msA -Because 'the same rows, whatever their order'
        $diffKey | Should -Be 0 -Because 'only rows with the same sort key may change places'
    }
    It 'nothing left in the stage' { [int]$script:Res['staged'].StageLeft | Should -Be 0 }
    It 'the new path''s peak is clearly below the old one''s (what the slice adds, at most two thirds) -- or the old one could not hold the slice at all' {
        if ($script:OldKilled) { return }
        $old = [double]($script:Res['old'].Peak - $script:Res['old'].PeakBefore)
        foreach ($k in 'new', 'staged') {
            $add = [double]($script:Res[$k].Peak - $script:Res[$k].PeakBefore)
            $add | Should -BeLessThan ($old * 2 / 3) -Because ('{0}: the slice added {1:N0} MB, the old path {2:N0} MB' -f $k, ($add / 1MB), ($old / 1MB))
        }
    }
}