#Requires -Version 7.0
<#
    3.1.58 -- the data sync failed at every installation on 3.1.57 with "Invalid length parameter passed to the LEFT or
    SUBSTRING function": the report carry (SI-DataSync.ps1, Get-SIDataCarrySql) read SUBSTRING(v.Value, 3, CHARINDEX(...) - 3)
    over sidata.ViewState. SQL Server may compute that expression for EVERY row before the Name filter, and a short value
    ('1', 'ok') gives a negative length. A static guard: no T-SQL SUBSTRING/LEFT/RIGHT in the shipped engine takes a length of
    the form CHARINDEX(...) - n, LEN(...) - n or DATALENGTH(...) - n unless it can never be negative:
      * guarded where it is computed: IIF(<the same> > n, <the same> - n, 0), or right after CASE WHEN CHARINDEX/LEN(...) > m THEN;
      * CHARINDEX(N'c', x + N'c') - 1 with TWO arguments and the SAME separator appended (it is always found, at 1 or later) --
        a third argument (a start position) may pass the appended separator and answer 0 (3.1.58 tracked LOW, the
        correlation's Azure type);
      * DATALENGTH(x + 0x01) - 1 (the appended byte is always counted);
      * LEN(x [+ N'lit']) - n right after CASE WHEN RIGHT(x, k) = N'<k characters>' THEN, when n <= k + the literal's length;
      * LEN(@v) - n on a scalar variable after LEN(@v) > m on the same line (procedural code: no row is computed ahead).
    The whole file is read, so a call spread over several lines is checked too (3.1.58 tracked LOWs: multi-line, RIGHT, LEN).
#>
BeforeAll {
    $script:Root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
    $script:Files = @(foreach ($d in 'engine', 'setup', 'container', 'sql') {
        $p = Join-Path $script:Root $d
        if (Test-Path -LiteralPath $p) { Get-ChildItem -LiteralPath $p -Recurse -File -Include '*.ps1', '*.sql' }
    })

    function script:Get-NnsArgList([string]$t, [int]$open) {
        # from the '(' at $open: the top-level arguments and the index after the closing ')'; string literals skipped
        $d = 0; $out = New-Object System.Collections.Generic.List[string]; $from = $open + 1; $i = $open
        while ($i -lt $t.Length) {
            $c = $t[$i]
            if ($c -eq "'") { $j = $i + 1; while ($j -lt $t.Length) { if ($t[$j] -eq "'") { if ($j + 1 -lt $t.Length -and $t[$j + 1] -eq "'") { $j += 2; continue }; break }; $j++ }; $i = $j + 1; continue }
            if ($c -eq '(') { $d++ }
            elseif ($c -eq ')') { $d--; if ($d -eq 0) { $out.Add($t.Substring($from, $i - $from)); return @{ Args = $out.ToArray(); End = $i + 1 } } }
            elseif ($c -eq ',' -and $d -eq 1) { $out.Add($t.Substring($from, $i - $from)); $from = $i + 1 }
            elseif ($c -eq ';' -and $d -le 1) { return $null }
            $i++
        }
        $null
    }

    # every unguarded SUBSTRING/LEFT/RIGHT length of -Text: @{ Line; Text }
    function script:Find-NnsUnsafe([string]$Text) {
        $t = $Text
        foreach ($m in [regex]::Matches($t, '(?i)\b(SUBSTRING|LEFT|RIGHT)\s*\(')) {
            $a = Get-NnsArgList $t ($m.Index + $m.Length - 1)
            if (-not $a) { continue }
            $want = if ($m.Groups[1].Value -ieq 'SUBSTRING') { 3 } else { 2 }
            if ($a.Args.Count -ne $want) { continue }
            $lm = [regex]::Match($a.Args[$want - 1].Trim(), '(?is)^(CHARINDEX|LEN|DATALENGTH)\s*\((.*)\)\s*-\s*(\d+)$')
            if (-not $lm.Success) { continue }
            $inner = Get-NnsArgList ('(' + $lm.Groups[2].Value + ')') 0
            if (-not $inner -or $inner.End -ne ($lm.Groups[2].Value.Length + 2)) { continue }
            $k = $lm.Groups[1].Value.ToUpperInvariant(); $n = [int]$lm.Groups[3].Value
            $safe = $false
            if ($k -eq 'CHARINDEX' -and $n -eq 1 -and $inner.Args.Count -eq 2) {
                $sep = [regex]::Match($inner.Args[0].Trim(), "^N?'([^']+)'$")
                $app = [regex]::Match($inner.Args[1], "\+\s*N?'([^']+)'\s*$")
                if ($sep.Success -and $app.Success -and $app.Groups[1].Value.EndsWith($sep.Groups[1].Value)) { $safe = $true }
            }
            if (-not $safe -and $k -eq 'DATALENGTH' -and $n -eq 1 -and $inner.Args.Count -eq 1 -and $inner.Args[0] -match '\+\s*0x[0-9A-Fa-f]{2,}\s*\)*\s*$') { $safe = $true }
            $before = $t.Substring([Math]::Max(0, $m.Index - 400), [Math]::Min(400, $m.Index))
            if (-not $safe -and $k -eq 'LEN' -and $inner.Args.Count -eq 1) {
                $rc = [regex]::Match($before, "(?is)CASE\s+WHEN\s+RIGHT\s*\(\s*([^,()]+?)\s*,\s*(\d+)\s*\)\s*=\s*N?'+([^' ]+)'+\s+THEN\s*$")
                if ($rc.Success -and [int]$rc.Groups[2].Value -le $rc.Groups[3].Value.Length) {
                    $x = $rc.Groups[1].Value.Trim(); $la = $inner.Args[0].Trim(); $extra = 0
                    $pl = [regex]::Match($la, "^(.+?)\s*\+\s*N?'+([^']*)'+$")
                    if ($pl.Success) { $la = $pl.Groups[1].Value.Trim(); $extra = $pl.Groups[2].Value.Length }
                    if ($la -eq $x -and $n -le ([int]$rc.Groups[2].Value + $extra)) { $safe = $true }
                }
            }
            if (-not $safe -and $k -eq 'LEN' -and $inner.Args.Count -eq 1 -and $inner.Args[0].Trim() -match '^@\w+$') {
                $v = [regex]::Escape($inner.Args[0].Trim())
                $gm = [regex]::Match($before.Substring($before.LastIndexOf("`n") + 1), "(?i)\bLEN\(\s*$v\s*\)\s*>\s*(\d+)")
                if ($gm.Success -and ([int]$gm.Groups[1].Value + 1) -ge $n) { $safe = $true }
            }
            if (-not $safe -and $before -match '(?is)CASE\s+WHEN\s+(CHARINDEX|LEN|DATALENGTH)\s*\((?:[^()]|\([^()]*\))*\)\s*(>\s*(\d+)|>=\s*(\d+))\s+THEN\s*$') {
                $g = if ($Matches[3]) { [int]$Matches[3] + 1 } else { [int]$Matches[4] }
                if ($g -ge $n) { $safe = $true }
            }
            if (-not $safe) { [pscustomobject]@{ Line = ($t.Substring(0, $m.Index) -split "`n").Count; Text = ($t.Substring($m.Index, [Math]::Min(160, $a.End - $m.Index)) -replace '\s+', ' ') } }
        }
    }
}

Describe 'T-SQL lengths are never negative (3.1.58)' -Tag 'none' {
    It 'every SUBSTRING/LEFT/RIGHT whose length is CHARINDEX / LEN / DATALENGTH(...) - n is guarded (the whole file, every line)' {
        $bad = foreach ($f in $script:Files) {
            foreach ($u in @(Find-NnsUnsafe ([IO.File]::ReadAllText($f.FullName)))) { '{0}:{1}: {2}' -f $f.FullName.Substring($script:Root.Length + 1), $u.Line, $u.Text }
        }
        @($bad) | Should -BeNullOrEmpty -Because 'a short value makes the length negative; guard it: IIF(CHARINDEX(...) > n, CHARINDEX(...) - n, 0) (CHARINDEX(N''c'', x + N''c'') - 1 with two arguments is the one plain safe shape)'
    }
    It 'the detector: the unsafe shapes are found -- multi-line, RIGHT, LEN, a separator that is not the searched one, a start position' {
        foreach ($s in @(
            "SUBSTRING(x, 1, CHARINDEX(N';', x) - 1)",
            "LEFT(`n    x,`n    CHARINDEX(N'|', x) - 2)",
            "RIGHT(r.K, CHARINDEX(N'/', REVERSE(r.K)) - 1)",
            "LEFT(x, LEN(x) - 1)",
            "LEFT(x, CHARINDEX(N'|', x + N';') - 1)",
            "LEFT(a, CHARINDEX(N'/', a + N'/', CHARINDEX(N'/', a + N'/') + 1) - 1)",
            "SUBSTRING(v, 3, CHARINDEX(N';', v + N';') - 3)")) {
            @(Find-NnsUnsafe $s).Count | Should -Be 1 -Because $s
        }
    }
    It 'the detector: the safe shapes pass' {
        foreach ($s in @(
            "LEFT(x, CHARINDEX(N';', x + N';') - 1)",
            "SUBSTRING(v, 3, IIF(CHARINDEX(N';', v + N';') > 3, CHARINDEX(N';', v + N';') - 3, 0))",
            "CASE WHEN CHARINDEX(N'|', x) > 0 THEN LEFT(x, CHARINDEX(N'|', x) - 1) END",
            "SUBSTRING(MIN(CONVERT(varbinary(512), k.K) + 0x01), 1, DATALENGTH(MIN(CONVERT(varbinary(512), k.K) + 0x01)) - 1)",
            "CASE WHEN RIGHT(b.v1, 1) = N'`"' THEN LEFT(b.v1, LEN(b.v1 + N'x') - 2) ELSE b.v1 END",
            "WHILE LEN(@s) > 0 AND RIGHT(@s, 1) = N'.' SET @s = LEFT(@s, LEN(@s) - 1);",
            "LEFT(a, IIF(CHARINDEX(N'/', a + N'//', CHARINDEX(N'/', a + N'/') + 1) > 1, CHARINDEX(N'/', a + N'//', CHARINDEX(N'/', a + N'/') + 1) - 1, 0))")) {
            @(Find-NnsUnsafe $s).Count | Should -Be 0 -Because $s
        }
    }
    It 'the report carry reads its pin through the guarded length' {
        $t = [IO.File]::ReadAllText((Join-Path $script:Root 'engine\pro-data\_shared\SI-DataSync.ps1'))
        ([regex]::Matches($t, [regex]::Escape("SUBSTRING(v.Value, 3, IIF(CHARINDEX(N';', v.Value + N';') > 3, CHARINDEX(N';', v.Value + N';') - 3, 0))"))).Count | Should -Be 2
        $t | Should -Match ([regex]::Escape("SUBSTRING(v.Name, 4, IIF(CHARINDEX(N':', v.Name + N':', 4) > 4, CHARINDEX(N':', v.Name + N':', 4) - 4, 0))"))
    }
    It 'the correlation''s Azure type and the deletion proof''s record name are guarded (3.1.58 tracked LOW)' {
        (Get-Content -Raw -LiteralPath (Join-Path $script:Root 'engine\pro-data\_shared\SI-CorrelationSuspects.ps1')) | Should -Match ([regex]::Escape("LEFT(a.Rest, IIF(CHARINDEX(N'/', a.Rest + N'//', CHARINDEX(N'/', a.Rest + N'/') + 1) > 1,"))
        (Get-Content -Raw -LiteralPath (Join-Path $script:Root 'engine\data-model\SI-DeletionProof.ps1')) | Should -Match ([regex]::Escape("RIGHT(r2.RecordKey, IIF(CHARINDEX(N'/', REVERSE(r2.RecordKey)) > 1,"))
    }
}
