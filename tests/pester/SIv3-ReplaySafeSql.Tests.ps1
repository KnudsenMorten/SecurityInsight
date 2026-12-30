#Requires -Version 7.0
<#
    REQUIREMENTS #1538 (2) -- EVERY STATEMENT THE SQL RETRY HELPERS MAY RUN AGAIN IS SAFE TO RUN TWICE (static guard).
    The SQL helpers (engine\_shared\data-sql\SI-DataSql.ps1 New-SIDataSqlInvoke, engine\data-model\SI-RecordSql.ps1
    Invoke-SIRecordSqlDb) run a statement again on a new connection after a temporary Azure SQL answer -- and 4083 ("the
    connection was recovered") or a reset connection may hide a COMMIT of the first attempt. A statement is then safe only when
    running it twice gives what running it once gives.

    The guard reads EVERY SQL text of the engine (each PowerShell string of engine\**\*.ps1, each engine\**\*.sql file) and
    flags the two shapes that are not safe to run twice:
      add    -- 'SET x = x + ...' / 'x = x - ...' (also ISNULL(x, 0) + ...) on a stored table: a redo adds twice;
      insert -- a plain INSERT into a KEYED stored table (a primary key or a unique index in the schema; a table the guard
                cannot name counts as keyed) without NOT EXISTS / EXCEPT / NOT IN (SELECT / IF @@ROWCOUNT = 0 in its
                statement, and without a DELETE / TRUNCATE of that table before it in the same text: a redo hits a
                duplicate key or writes the row twice.
    #temp tables and table variables are never flagged (a redo runs on a new connection: they are gone).
    Each reviewed exception is in tests\replay-safe-sql.allow.json: file, kind, target, how many, and why. A new statement of
    either shape fails the guard -- make it safe or add it there with its reason. An entry that names 'requires' holds only
    while every flagged text of it carries that text (the scoped asset-count deltas: their step-done mark, #1538 (1)).
    PS 7, offline (static).
#>

BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:AllowPath = Join-Path $script:Root 'tests\replay-safe-sql.allow.json'

    function script:Get-RsName([string]$Raw) { ($Raw -replace '[\[\]]', '').Trim().ToLowerInvariant() }

    # every SQL text of a file: @{ Text; Line } (a .sql file is one text; a .ps1 file each of its strings)
    function script:Get-RsTexts([string]$Path) {
        if ($Path -like '*.sql') { return , @([pscustomobject]@{ Text = [IO.File]::ReadAllText($Path); Line = 1 }) }
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
        $out = New-Object System.Collections.Generic.List[object]
        foreach ($s in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true)) {
            $v = [string]$s.Value
            if ($v.Length -lt 12 -or $v -notmatch '(?i)\b(INSERT|UPDATE|SET)\b') { continue }
            $out.Add([pscustomobject]@{ Text = $v; Line = $s.Extent.StartLineNumber })
        }
        , $out.ToArray()
    }

    # the KEYED stored tables: a primary key or a unique constraint / index anywhere in the schema files or the engine's texts
    function script:Get-RsKeyedTables([object[]]$Texts) {
        $keyed = New-Object 'System.Collections.Generic.HashSet[string]'
        $name = '(?<n>\[?\w+\]?\.\[?\w+\]?)'
        foreach ($t in $Texts) {
            $x = [string]$t
            foreach ($m in [regex]::Matches($x, "(?i)\bCREATE\s+TABLE\s+$name\s*\(")) {
                $i = $m.Index + $m.Length; $depth = 1; $j = $i
                while ($j -lt $x.Length -and $depth -gt 0) { $c = $x[$j]; if ($c -eq '(') { $depth++ } elseif ($c -eq ')') { $depth-- }; $j++ }
                if ($x.Substring($i, $j - $i) -match '(?i)\bPRIMARY\s+KEY\b|\bUNIQUE\b') { [void]$keyed.Add((Get-RsName $m.Groups['n'].Value)) }
            }
            foreach ($m in [regex]::Matches($x, "(?i)\bALTER\s+TABLE\s+$name\s+(?:WITH\s+\w+\s+)?ADD\s+(?:CONSTRAINT\s+\[?\w+\]?\s+)?(?:PRIMARY\s+KEY|UNIQUE)\b")) { [void]$keyed.Add((Get-RsName $m.Groups['n'].Value)) }
            foreach ($m in [regex]::Matches($x, "(?i)\bCREATE\s+UNIQUE\s+(?:CLUSTERED\s+|NONCLUSTERED\s+)?INDEX\s+\[?\w+\]?\s+ON\s+$name")) { [void]$keyed.Add((Get-RsName $m.Groups['n'].Value)) }
        }
        , $keyed
    }

    # the statement around position $At: from the ';' before it to the ';' after it
    function script:Get-RsSegment([string]$Text, [int]$At) {
        $a = $Text.LastIndexOf(';', [Math]::Max(0, $At - 1)); if ($At -eq 0) { $a = -1 }
        $b = $Text.IndexOf(';', $At); if ($b -lt 0) { $b = $Text.Length }
        $Text.Substring($a + 1, $b - $a - 1)
    }

    # a table named by an alias in the statement (FROM sidata.X AS t): the table; else the token itself
    function script:Resolve-RsAlias([string]$Segment, [string]$Token) {
        if ($Token -match '\.') { return $Token }
        $m = [regex]::Match($Segment, '(?i)(?<t>\[?\w+\]?\.(?:\[?[\w$]+\]?|\{\w+\})|#\w+|@\w+)\s+(?:AS\s+)?' + [regex]::Escape($Token) + '\b')
        if ($m.Success) { return $m.Groups['t'].Value }
        $Token
    }

    # THE GUARD over ONE text: the findings @{ Kind; Target; Offset; Snippet }
    function script:Find-RsUnsafe([string]$Text, $Keyed) {
        $found = New-Object System.Collections.Generic.List[object]
        # add: SET x = x + ... / , x = ISNULL(x, 0) - ...
        $add = '(?i)(?:\bSET\b|,)\s*(?:\w+\.)?\[?(?<c>\w+)\]?\s*=\s*(?:(?:ISNULL|COALESCE)\s*\(\s*)?(?:\w+\.)?\[?\k<c>\]?(?:\s*,\s*[^,()]+\))?\s*[+-]'
        foreach ($m in [regex]::Matches($Text, $add)) {
            $before = $Text.Substring(0, $m.Index)
            $u = [regex]::Matches($before, '(?i)\bUPDATE\s+(?<t>\S+)'); $tok = ''
            if ($u.Count) { $tok = $u[$u.Count - 1].Groups['t'].Value }
            if (-not $tok -or $tok -match '^(?i)SET$') { $mm = [regex]::Matches($before, '(?i)\bMERGE\s+(?:INTO\s+)?(?<t>\S+)'); if ($mm.Count) { $tok = $mm[$mm.Count - 1].Groups['t'].Value } }
            $seg = Get-RsSegment $Text $m.Index
            $tbl = Resolve-RsAlias $seg ($tok.TrimEnd(';'))
            if ($tbl -match '^[#@]') { continue }
            $found.Add([pscustomobject]@{ Kind = 'add'; Target = ('{0}@{1}' -f $m.Groups['c'].Value, (Get-RsName $tbl)); Offset = $m.Index; Snippet = $m.Value })
        }
        # insert: a plain INSERT into a keyed stored table
        foreach ($m in [regex]::Matches($Text, '(?i)\bINSERT\s+(?:INTO\s+)?(?<t>\[?\w+\]?\.(?:\[?[\w$]+\]?|\{\w+\}))')) {
            $tbl = Get-RsName $m.Groups['t'].Value
            $plain = $tbl -notmatch '[$\{]'
            if ($plain -and -not $Keyed.Contains($tbl)) { continue }
            $seg = Get-RsSegment $Text $m.Index
            if ($seg -match '(?i)\bNOT\s+EXISTS\b|\bEXCEPT\b|\bNOT\s+IN\s*\(\s*SELECT\b|@@ROWCOUNT\s*=\s*0') { continue }
            $esc = '\[?' + [regex]::Escape(($m.Groups['t'].Value -replace '[\[\]]', '')).Replace('\.', '\]?\.\[?') + '\]?'
            $prior = $Text.Substring(0, $m.Index)
            if ($prior -match ('(?is)\bDELETE\b[^;]*?' + $esc + '(?![\w$])') -or $prior -match ('(?i)\bTRUNCATE\s+TABLE\s+' + $esc + '(?![\w$])')) { continue }
            # the upsert: the INSERT is the ELSE branch (or an IF @x = 0) of a look for the row in the same table before it
            # (the look: a SELECT from the same table before it -- EXISTS, COUNT, or the row read into a variable)
            if ($seg -match '(?i)\bELSE\b|\bIF\s+@\w+\s*(?:=\s*0|IS\s+NULL)\b' -and $prior -match ('(?is)\bSELECT\b[^;]*?\bFROM\s+' + $esc + '(?![\w$])')) { continue }
            $found.Add([pscustomobject]@{ Kind = 'insert'; Target = $tbl; Offset = $m.Index; Snippet = $m.Value })
        }
        # every finding on the pipeline (never ONE array: @() around the call then counted it as one -- PS-LIST-1)
        $found.ToArray()
    }

    # every engine file's SQL texts and the findings, keyed file|kind|target
    # #1762: the file set is this suite's scanGuards entry in fast-gate.map.json -- what the quick gate selects this suite on IS
    # what it scans: engine\**\*.ps1 / *.sql (the SQL texts) and sql\**\*.sql (the schema's keys)
    $map = [IO.File]::ReadAllText((Join-Path $script:Root 'tests\pester\fast-gate.map.json')) | ConvertFrom-Json
    $entry = @($map.scanGuards | Where-Object { $_.suite -eq 'SIv3-ReplaySafeSql.Tests.ps1' })
    if ($entry.Count -ne 1 -or -not "$($entry[0].scans)".Trim()) { throw 'fast-gate.map.json has no scanGuards entry for SIv3-ReplaySafeSql.Tests.ps1 (its file set)' }
    $scanRx = [regex][string]$entry[0].scans
    $scan = @(Get-ChildItem -LiteralPath $script:Root -Recurse -File | ForEach-Object { [pscustomobject]@{ Rel = $_.FullName.Substring($script:Root.Length + 1).Replace('\', '/'); Path = $_.FullName } } | Where-Object { $scanRx.IsMatch($_.Rel) } | Sort-Object Rel)
    $script:Texts = @{}
    foreach ($f in @($scan | Where-Object { $_.Rel.StartsWith('engine/') })) { $script:Texts[$f.Rel] = Get-RsTexts $f.Path }
    $schemaTexts = @($scan | Where-Object { $_.Rel.StartsWith('sql/') } | ForEach-Object { [IO.File]::ReadAllText($_.Path) })
    $script:Keyed = Get-RsKeyedTables -Texts (@($schemaTexts) + @($script:Texts.Values | ForEach-Object { $_ } | ForEach-Object { $_.Text }))
    $script:Findings = New-Object System.Collections.Generic.List[object]
    foreach ($rel in ($script:Texts.Keys | Sort-Object)) {
        foreach ($t in $script:Texts[$rel]) {
            foreach ($x in (Find-RsUnsafe -Text $t.Text -Keyed $script:Keyed)) {
                $line = $t.Line + ([regex]::Matches($t.Text.Substring(0, $x.Offset), "`n")).Count
                $script:Findings.Add([pscustomobject]@{ File = $rel; Kind = $x.Kind; Target = $x.Target; Line = $line; Snippet = $x.Snippet; Text = $t.Text })
            }
        }
    }
    $script:Allow = @((Get-Content -Raw $script:AllowPath | ConvertFrom-Json).entries)
}

Describe 'the guard itself (#1538): it flags what is not safe to run twice and passes what is' -Tag 'none' {
    It 'flags the 3.1.80 scoped delta (Assets = Assets + delta) and a plain INSERT into a keyed table; #temp and @table are never flagged' {
        $k = New-Object 'System.Collections.Generic.HashSet[string]'; [void]$k.Add('sidata.findingfacet'); [void]$k.Add('sidata.run')
        $old = "UPDATE t SET Assets = t.Assets + x.Delta`nFROM sidata.FindingFacet AS t JOIN #fd AS x ON x.Facet = t.Facet`nWHERE t.CollectionId = @CollectionId;"
        $f = @(Find-RsUnsafe -Text $old -Keyed $k)
        $f.Count | Should -Be 1; $f[0].Kind | Should -Be 'add'; $f[0].Target | Should -Be 'Assets@sidata.findingfacet'
        @(Find-RsUnsafe -Text 'UPDATE sidata.HistoryRun SET Members = ISNULL(Members, 0) + @m WHERE RunId = @r;' -Keyed $k)[0].Target | Should -Be 'Members@sidata.historyrun'
        @(Find-RsUnsafe -Text 'INSERT sidata.Run (RunId, At) VALUES (@r, @at);' -Keyed $k)[0].Kind | Should -Be 'insert'
        @(Find-RsUnsafe -Text 'INSERT INTO [sidata].[Run] (RunId) SELECT @r;' -Keyed $k)[0].Target | Should -Be 'sidata.run'
        @(Find-RsUnsafe -Text 'INSERT sidata.$table (CollectionId) SELECT @c;' -Keyed $k)[0].Target | Should -Be 'sidata.$table' -Because 'a table the guard cannot name counts as keyed'
        @(Find-RsUnsafe -Text 'UPDATE #a SET N = N + 1; UPDATE x SET N = x.N + 1 FROM #b AS x; INSERT #c (a) VALUES (1); INSERT @t (a) VALUES (1);' -Keyed $k).Count | Should -Be 0
    }
    It 'passes NOT EXISTS, EXCEPT, NOT IN (SELECT, IF @@ROWCOUNT = 0, a prior DELETE / TRUNCATE of the same table, a set value and a table without a key' {
        $k = New-Object 'System.Collections.Generic.HashSet[string]'; [void]$k.Add('sidata.run')
        foreach ($s in @(
            'INSERT sidata.Run (RunId) SELECT @r WHERE NOT EXISTS (SELECT 1 FROM sidata.Run WHERE RunId = @r);',
            'IF NOT EXISTS (SELECT 1 FROM sidata.Run WHERE RunId = @r) INSERT sidata.Run (RunId) VALUES (@r);',
            'INSERT sidata.Run (RunId) SELECT r FROM #n EXCEPT SELECT RunId FROM sidata.Run;',
            'INSERT sidata.Run (RunId) SELECT r FROM #n WHERE r NOT IN (SELECT RunId FROM sidata.Run);',
            'UPDATE sidata.Run SET At = @a WHERE RunId = @r; IF @@ROWCOUNT = 0 INSERT sidata.Run (RunId, At) VALUES (@r, @a);',
            'DELETE FROM sidata.Run WHERE RunId = @r; INSERT sidata.Run (RunId) VALUES (@r);',
            'DELETE r FROM [sidata].[Run] AS r WHERE r.RunId = @r; INSERT sidata.Run (RunId) VALUES (@r);',
            'TRUNCATE TABLE sidata.Run; INSERT sidata.Run (RunId) VALUES (@r);',
            'IF EXISTS (SELECT 1 FROM sidata.Run WITH (UPDLOCK) WHERE RunId = @r) UPDATE sidata.Run SET At = @a WHERE RunId = @r; ELSE INSERT sidata.Run (RunId, At) VALUES (@r, @a);',
            'DECLARE @has int = (SELECT COUNT(*) FROM sidata.Run WHERE RunId = @r); IF @has = 0 INSERT sidata.Run (RunId) VALUES (@r);',
            'UPDATE sidata.Run SET Attempts = @n + 1, At = SYSUTCDATETIME() WHERE RunId = @r;',
            'INSERT sidata.Heap (a) VALUES (1);')) {
            @(Find-RsUnsafe -Text $s -Keyed $k).Count | Should -Be 0 -Because $s
        }
        # a DELETE of ANOTHER table before it is not a delete of its own rows
        @(Find-RsUnsafe -Text 'DELETE FROM sidata.RunOld WHERE RunId = @r; INSERT sidata.Run (RunId) VALUES (@r);' -Keyed $k).Count | Should -Be 1
        # an ELSE that looked at ANOTHER table is not an upsert of this one
        @(Find-RsUnsafe -Text 'IF EXISTS (SELECT 1 FROM sidata.Other WHERE Id = @r) UPDATE sidata.Other SET V = 1 WHERE Id = @r; ELSE INSERT sidata.Run (RunId) VALUES (@r);' -Keyed $k).Count | Should -Be 1
    }
    It 'reads the schema''s keys: a primary key, a unique index, a constraint added later' {
        $k = Get-RsKeyedTables -Texts @(
            "CREATE TABLE sidata.A (Id int NOT NULL, CONSTRAINT PK_A PRIMARY KEY (Id));",
            "CREATE TABLE sidata.B (Id int NOT NULL); CREATE UNIQUE NONCLUSTERED INDEX UX_B ON sidata.B (Id);",
            "CREATE TABLE sidata.C (Id int NOT NULL); ALTER TABLE sidata.C ADD CONSTRAINT PK_C PRIMARY KEY (Id);",
            "CREATE TABLE sidata.D (Id int NOT NULL, V nvarchar(10) NULL);")
        @('sidata.a', 'sidata.b', 'sidata.c' | Where-Object { $k.Contains($_) }).Count | Should -Be 3
        $k.Contains('sidata.d') | Should -BeFalse
        $script:Keyed.Contains('sidata.contextdiscoveryrun') | Should -BeTrue -Because 'the real schema is read'
        $script:Keyed.Contains('sidata.mergescopestepdone') | Should -BeTrue
    }
}

Describe 'EVERY SQL text of the engine is safe to run twice, or a reviewed exception (#1538)' {
    It 'reads the engine (files and texts found)' {
        $script:Texts.Count | Should -BeGreaterThan 100
        @($script:Texts.Values | ForEach-Object { $_ }).Count | Should -BeGreaterThan 1000
        Write-Host ('replay guard: {0} file(s), {1} SQL text(s), {2} keyed table(s), {3} flagged statement(s) in {4} reviewed group(s)' -f $script:Texts.Count, @($script:Texts.Values | ForEach-Object { $_ }).Count, $script:Keyed.Count, $script:Findings.Count, $script:Allow.Count)
    }
    It 'no flagged statement is outside the allow-list, and no group has more than its reviewed count' {
        $bad = New-Object System.Collections.Generic.List[string]
        foreach ($g in ($script:Findings | Group-Object { '{0}|{1}|{2}' -f $_.File, $_.Kind, $_.Target })) {
            $p = $g.Name -split '\|', 3
            $e = @($script:Allow | Where-Object { $_.file -eq $p[0] -and $_.kind -eq $p[1] -and $_.target -eq $p[2] })[0]
            $where = (@($g.Group | ForEach-Object { 'line {0}: {1}' -f $_.Line, $_.Snippet }) -join '; ')
            if (-not $e) { $bad.Add(('NOT REVIEWED {0} x{1} -- {2}' -f $g.Name, $g.Count, $where)); continue }
            if ($g.Count -gt [int]$e.count) { $bad.Add(('MORE THAN REVIEWED {0}: {1} > {2} -- {3}' -f $g.Name, $g.Count, [int]$e.count, $where)) }
            if ($e.PSObject.Properties['requires'] -and $e.requires) {
                foreach ($x in $g.Group) { if (-not $x.Text.Contains([string]$e.requires)) { $bad.Add(('{0} line {1}: the text lacks "{2}"' -f $g.Name, $x.Line, $e.requires)) } }
            }
        }
        if ($bad.Count) {
            # the groups as allow-list entries to review (written only when the guard fails: tests\results, never committed)
            $dir = Join-Path $script:Root 'tests\results'; $null = New-Item -ItemType Directory -Force -Path $dir
            $groups = @($script:Findings | Group-Object { '{0}|{1}|{2}' -f $_.File, $_.Kind, $_.Target } | ForEach-Object { $p = $_.Name -split '\|', 3; [ordered]@{ file = $p[0]; kind = $p[1]; target = $p[2]; count = $_.Count; lines = @($_.Group | ForEach-Object { $_.Line }); reason = '' } })
            ConvertTo-Json -InputObject @($groups) -Depth 4 | Set-Content -Path (Join-Path $dir 'replay-safe-sql.findings.json') -Encoding utf8
        }
        $bad | Should -BeNullOrEmpty -Because ("statements the SQL helpers may run twice that are not safe to run twice -- make them safe (NOT EXISTS, MERGE, delete their own rows first, a done mark in the same transaction) or add them to tests\replay-safe-sql.allow.json with the reason:`n" + ($bad -join "`n"))
    }
    It 'every allow-list entry still names flagged statements (no stale entry), and gives a reason' {
        $stale = @(foreach ($e in $script:Allow) {
            $n = @($script:Findings | Where-Object { $_.File -eq $e.file -and $_.Kind -eq $e.kind -and $_.Target -eq $e.target }).Count
            if ($n -lt [int]$e.count) { '{0}|{1}|{2}: reviewed {3}, found {4}' -f $e.file, $e.kind, $e.target, $e.count, $n }
            if (-not ([string]$e.reason).Trim()) { '{0}|{1}|{2}: no reason' -f $e.file, $e.kind, $e.target }
        })
        $stale | Should -BeNullOrEmpty -Because ("lower the count or remove the entry:`n" + ($stale -join "`n"))
    }
    It 'the scoped asset-count deltas are allowed ONLY with their step-done mark (#1538 (1)) -- the 3.1.80 text would fail' {
        $d = @($script:Allow | Where-Object { $_.file -eq 'engine/_shared/data-sql/SI-DataSql.ps1' -and $_.kind -eq 'add' -and $_.target -like 'Assets@*' })
        $d.Count | Should -BeGreaterThan 0
        foreach ($e in $d) { [string]$e.requires | Should -Be '@sdDone = 0' }
        $f = @($script:Findings | Where-Object { $_.File -eq 'engine/_shared/data-sql/SI-DataSql.ps1' -and $_.Kind -eq 'add' -and $_.Target -like 'Assets@*' })
        $f.Count | Should -Be 3 -Because 'the facet delta and the two day-total deltas'
        # the 3.1.80 statement (no mark) is flagged and lacks the mark the entry requires
        $old = "UPDATE t SET Assets = t.Assets + x.Delta`nFROM sidata.`$table AS t JOIN #fd AS x ON x.Facet = t.Facet AND x.Value = t.Value`nWHERE t.CollectionId = @CollectionId;"
        $of = @(Find-RsUnsafe -Text $old -Keyed $script:Keyed)
        $of.Count | Should -Be 1
        $old.Contains('@sdDone = 0') | Should -BeFalse
    }
    It '#1539 (a): the context discovery''s run row is written only when not there (NOT EXISTS)' {
        @($script:Findings | Where-Object { $_.File -eq 'engine/data-model/SI-ContextDiscovery.ps1' -and $_.Target -eq 'sidata.contextdiscoveryrun' }).Count | Should -Be 0
        (Get-Content -Raw (Join-Path $script:Root 'engine/data-model/SI-ContextDiscovery.ps1')) | Should -Match '(?s)INSERT sidata\.ContextDiscoveryRun .{0,400}WHERE NOT EXISTS \(SELECT 1 FROM sidata\.ContextDiscoveryRun'
    }
}
