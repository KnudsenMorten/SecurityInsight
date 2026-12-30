#Requires -Version 5.1
<#
    THE ADDITIVE-ONLY SCHEMA GATE CANNOT BE WALKED AROUND BY FORMATTING (#128).

    Test-SISchemaIsAdditive scanned ONE LINE at a time, so ordinary SQL formatting defeated it: a
    statement split across lines, DELETE without FROM (optional in T-SQL), a /* */ block comment, a
    bracketed name with a space, and verbs it never listed (DROP VIEW/PROCEDURE/FUNCTION, MERGE). Each
    case below was accepted as additive by the pre-fix gate. The additive controls -- including
    `ON DELETE CASCADE` foreign keys and destructive words inside comments or string literals -- must
    still pass, or the gate teaches people to route around it.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\_shared\SI-SchemaGate.ps1')
}

Describe 'destructive SQL is refused however it is formatted' -Tag 'none' {
    It '<Name> is NOT additive' -ForEach @(
        @{ Name = 'UPDATE split across lines';      Sql = "UPDATE dbo.Assets`r`nSET Tier = 0" }
        @{ Name = 'DELETE without FROM';            Sql = 'DELETE dbo.Assets WHERE 1 = 1' }
        @{ Name = 'DELETE TOP';                     Sql = 'DELETE TOP (100) FROM dbo.Assets' }
        @{ Name = 'DROP VIEW';                      Sql = 'DROP VIEW dbo.vAssets' }
        @{ Name = 'DROP PROCEDURE';                 Sql = 'DROP PROCEDURE dbo.usp_Load' }
        @{ Name = 'DROP FUNCTION';                  Sql = 'DROP FUNCTION dbo.fn_Tier' }
        @{ Name = 'MERGE';                          Sql = "MERGE dbo.Assets AS t USING src AS s ON t.Id = s.Id`nWHEN MATCHED THEN DELETE;" }
        @{ Name = 'ALTER COLUMN on a bracketed name with a space'; Sql = 'ALTER TABLE [My Assets] ALTER COLUMN Name nvarchar(10)' }
        @{ Name = 'ALTER COLUMN split across lines'; Sql = "ALTER TABLE dbo.Assets`n    ALTER COLUMN Name nvarchar(10)" }
        @{ Name = 'a destructive line hidden AFTER a block comment'; Sql = "/* harmless */ DROP TABLE dbo.Assets" }
        @{ Name = 'sp_rename via EXECUTE and schema prefix'; Sql = "EXECUTE sys.sp_rename 'dbo.Assets.Name', 'Nm', 'COLUMN'" }
    ) {
        (Test-SISchemaIsAdditive -Sql $Sql).IsAdditive | Should -BeFalse
    }

    It 'the finding reports the line the statement STARTS on' {
        $r = Test-SISchemaIsAdditive -Sql "CREATE TABLE a (x int);`n`nUPDATE a`nSET x = 1;"
        @($r.Findings)[0].Line | Should -Be 3
    }
}

Describe 'additive SQL still passes' {
    It '<Name> IS additive' -ForEach @(
        @{ Name = 'CREATE TABLE';                         Sql = 'CREATE TABLE dbo.New (Id int NOT NULL)' }
        @{ Name = 'ALTER TABLE ADD';                      Sql = 'ALTER TABLE dbo.Assets ADD Owner nvarchar(200) NULL' }
        @{ Name = 'FK with ON DELETE CASCADE';            Sql = 'ALTER TABLE dbo.Child ADD CONSTRAINT FK_C FOREIGN KEY (PId) REFERENCES dbo.P(Id) ON DELETE CASCADE ON UPDATE CASCADE' }
        @{ Name = 'destructive words inside a comment';   Sql = "-- DROP TABLE dbo.Assets`n/* UPDATE x SET y */`nCREATE INDEX IX_A ON dbo.Assets(Name)" }
        @{ Name = 'destructive words inside a string';    Sql = "INSERT INTO dbo.Log (Msg) VALUES ('we never DELETE or DROP TABLE anything')" }
        @{ Name = 'CREATE STATISTICS';                    Sql = 'CREATE STATISTICS st_Name ON dbo.Assets(Name)' }
    ) {
        $r = Test-SISchemaIsAdditive -Sql $Sql
        $r.IsAdditive | Should -BeTrue -Because (@($r.Findings | ForEach-Object { $_.Why }) -join '; ')
    }
}

Describe 'what the additive check cannot see: a statement inside a text the schema runs' {
    <#
        Test-SISchemaIsAdditive blanks every string, so a statement in EXEC (N'...') / sp_executesql is not judged by it. Every text of
        the shipped schema files that changes data or drops / alters a table is listed HERE by name, with its reason; a new one is red
        until somebody read it. Read: every string literal, also one that is run through a variable or put together. Not read: the text
        that makes a trigger, a procedure, a function or a view (its body runs later, not at the update); statements on a table variable
        or a temp table. A keyword that is itself put together from pieces is not found.
        Start: the text as written, in full (Whole), so a change of its limits, or a statement put behind it, is red too. A named procedure
        called inside a text counts: what it does is not seen either.
    #>
    BeforeAll {
        function script:Get-HiddenStatement([string]$Sql) {
            $tokens = "(?s)/\*.*?\*/|--[^\r\n]*|'(?<text>(?:[^']|'')*)'"
            $verbs = '(?i)\bUPDATE\b(?!\s+STATISTICS\b)[^;]*?\bSET\b|\bDELETE\s+(TOP\b|FROM\b|[\w\[])|\bINSERT\s+(INTO\s+)?[\w\[]|\bMERGE\s+(INTO\s+)?[\w\[]|\bTRUNCATE\s+TABLE\b|\bDROP\s+[A-Z]|\bALTER\s+TABLE\b|\bEXEC(UTE)?\s+(@\w+\s*=\s*)?(?!AS\b)[\[A-Z]'
            foreach ($m in [regex]::Matches($Sql, $tokens)) {
                if (-not $m.Groups['text'].Success) { continue }
                $text = $m.Groups['text'].Value.Replace("''", "'")
                if ($text -match '(?i)^\s*(CREATE\s+(OR\s+ALTER\s+)?|ALTER\s+)(TRIGGER|PROC|PROCEDURE|FUNCTION|VIEW)\b') { continue }
                # (its own comments and strings are no statements)
                $code = [regex]::Replace($text, "(?s)/\*.*?\*/|--[^\r\n]*|'(?:[^']|'')*'", ' ')
                if ($code -notmatch $verbs) { continue }
                [pscustomobject]@{ Line = ($Sql.Substring(0, $m.Index) -split "`n").Count; Text = ($text -replace '\s+', ' ').Trim() }
            }
        }
        function script:Get-UnknownStatement([string]$File, [string]$Sql, [object[]]$Known) {
            $left = New-Object System.Collections.ArrayList; foreach ($k in @($Known | Where-Object { $_.File -eq $File })) { [void]$left.Add($k) }
            foreach ($h in @(Get-HiddenStatement $Sql)) {
                $hit = @($left | Where-Object { if ($_.Whole) { $h.Text -ceq $_.Start } else { $h.Text.StartsWith($_.Start, [StringComparison]::Ordinal) } })[0]
                if ($hit) { $left.Remove($hit); continue }
                '{0}:{1} {2}' -f $File, $h.Line, $h.Text.Substring(0, [Math]::Min(200, $h.Text.Length))
            }
            foreach ($k in $left) { '{0}: listed here and no longer in the file: {1}' -f $File, $k.Start }
        }
        $data = 'si-data-schema.sql'; $set = 'si-pro-settings.sql'
        $script:Known = @(
            # ---- 3.1.115
            @{ File = $set; Whole = $true; Reason = 'the settings move''s record starts empty with the first trigger that names it: one row, and only then (the cases of SIv3-DataMoveHeldRows)'
               Start = 'UPDATE cfg.InstallState SET Value = N''{}'', UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N''SecurityInsight update'' WHERE Name = N''DataMove'' AND Value <> N''{}'' AND @mine = 0' }
            # ---- in the files before 3.1.115: change rows
            @{ File = $data; Whole = $true; Reason = 'fills the column the statement before it adds, once'
               Start = 'UPDATE sidata.Collection SET ViewsReadyAt = ISNULL(LoadedAt, SYSUTCDATETIME()) WHERE Status = N''Complete''' }
            @{ File = $data; Whole = $true; Reason = 'a changed history shape: the readers use the collection''s own rows until the history is compared again'
               Start = 'UPDATE sidata.HistoryRun SET Serves = 0 WHERE Serves = 1;' }
            @{ File = $data; Whole = $true; Reason = 'the same, where the one-model setting is on (put together with its condition)'
               Start = 'UPDATE sidata.HistoryRun SET Serves = 0 WHERE Serves = 1' }
            @{ File = $data; Whole = $true; Reason = 'moves a bookkeeping column to its own table: the copy'
               Start = 'INSERT sidata.CollectionBuildInputs (CollectionId, Parts) SELECT c.CollectionId, c.BuildInputsParts FROM sidata.Collection AS c WHERE c.BuildInputsParts IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sidata.CollectionBuildInputs AS b WHERE b.CollectionId = c.CollectionId);' }
            @{ File = $data; Whole = $true; Reason = 'the same move: the old column is emptied where the copy is there'
               Start = 'UPDATE c SET BuildInputsParts = NULL FROM sidata.Collection AS c WHERE c.BuildInputsParts IS NOT NULL AND EXISTS (SELECT 1 FROM sidata.CollectionBuildInputs AS b WHERE b.CollectionId = c.CollectionId);' }
            @{ File = $data; Whole = $true; Reason = 'bookkeeping of a collection that is gone'
               Start = 'DELETE b FROM sidata.CollectionBuildInputs AS b WHERE NOT EXISTS (SELECT 1 FROM sidata.Collection AS c WHERE c.CollectionId = b.CollectionId);' }
            # ---- in the files before 3.1.115: change a table's shape
            @{ File = $data; Whole = $true; Reason = 'adds a column'; Start = 'ALTER TABLE sidata.FindingNarrow ADD' }
            @{ File = $data; Whole = $true; Reason = 'adds a column'; Start = 'ALTER TABLE sidata.FindingNarrow ADD Dj_si_fix_release_date NVARCHAR(4000) NULL;' }
            @{ File = $data; Whole = $true; Reason = 'adds an empty column, once (part of the remediation tasks'' fingerprint)'; Start = 'ALTER TABLE sidata.FindingNarrow ADD Dj_si_recommendation_remediation_type NVARCHAR(4000) NULL;' }
            @{ File = $data; Whole = $true; Reason = 'adds an empty column, once (part of the remediation tasks'' fingerprint)'; Start = 'ALTER TABLE sidata.FindingNarrow ADD Dj_si_recommendation_product NVARCHAR(4000) NULL;' }
            @{ File = $data; Whole = $true; Reason = 'adds an empty column, once (part of the remediation tasks'' fingerprint)'; Start = 'ALTER TABLE sidata.FindingNarrow ADD Dj_si_recommendation_vendor NVARCHAR(4000) NULL;' }
            @{ File = $data; Whole = $true; Reason = 'adds an empty column, once (part of the remediation tasks'' fingerprint)'; Start = 'ALTER TABLE sidata.FindingNarrow ADD FixRemediationFullHash BINARY(32) NULL;' }
            @{ File = $data; Whole = $true; Reason = 'adds an empty probe column: is the table free of a paused build'; Start = 'ALTER TABLE [sidata].[FindingStateMember] ADD [SiCleanupProbe] bit NULL;' }
            @{ File = $data; Whole = $true; Reason = 'takes that empty probe column off again'; Start = 'ALTER TABLE [sidata].[FindingStateMember] DROP COLUMN [SiCleanupProbe];' }
            @{ File = $data; Whole = $true; Reason = 'adds a column'; Start = 'ALTER TABLE sidata.FindingState ADD HomeCollectionId INT NULL' }
            @{ File = $data; Whole = $true; Reason = 'adds a column'; Start = 'ALTER TABLE sidata.FindingState ADD' }
            @{ File = $data; Whole = $true; Reason = 'adds a column (the member keys)'; Start = 'ALTER TABLE sidata.FindingStateMember ADD' }
            @{ File = $data; Whole = $true; Reason = 'adds a column (the member columns)'; Start = 'ALTER TABLE sidata.FindingStateMember ADD' }
            foreach ($tb in 'Setting', 'Document', 'ItemOverride', 'Connector', 'InstallState') {
                @{ File = $set; Whole = $true; Reason = 'the history of the settings: the period columns'; Start = "ALTER TABLE cfg.$tb ADD ValidFrom DATETIME2(7) GENERATED ALWAYS AS ROW START HIDDEN NOT NULL CONSTRAINT DF_${tb}_ValidFrom DEFAULT SYSUTCDATETIME(), ValidTo DATETIME2(7) GENERATED ALWAYS AS ROW END HIDDEN NOT NULL CONSTRAINT DF_${tb}_ValidTo DEFAULT CONVERT(DATETIME2(7), '9999-12-31 23:59:59.9999999'), PERIOD FOR SYSTEM_TIME (ValidFrom, ValidTo);" }
                if ($tb -ne 'InstallState') { @{ File = $set; Whole = $true; Reason = 'the history of the settings: switched on'; Start = "ALTER TABLE cfg.$tb SET (SYSTEM_VERSIONING = ON (HISTORY_TABLE = cfg.${tb}History, DATA_CONSISTENCY_CHECK = ON));" } }
            })
        # (the longest start first: a general start never takes the place of a full one)
        $script:Known = @($script:Known | Sort-Object { -([string]$_.Start).Length })
        $script:SchemaFiles = @(Get-ChildItem -LiteralPath (Join-Path $script:SIRoot 'sql') -Recurse -File -Filter '*.sql')
    }
    It 'every such text of every shipped schema file is listed here with its reason, and nothing listed is gone' {
        $script:SchemaFiles.Count | Should -BeGreaterThan 4
        $bad = @(foreach ($f in $script:SchemaFiles) { Get-UnknownStatement $f.Name ([IO.File]::ReadAllText($f.FullName)) $script:Known })
        ($bad -join "`n") | Should -BeNullOrEmpty -Because 'the additive check does not see it: read the statement, then list it with its reason'
        @($script:Known | Where-Object { -not "$($_.Reason)".Trim() }).Count | Should -Be 0
    }
    It 'found (counter-check): <Name>' -ForEach @(
        @{ Name = 'a DELETE in an EXEC text';                Sql = "EXEC (N'DELETE cfg.Setting WHERE Name = N''x''');" }
        @{ Name = 'a DELETE run by sp_executesql';           Sql = "EXEC sys.sp_executesql N'DELETE FROM cfg.Setting;';" }
        @{ Name = 'an UPDATE over two lines';                Sql = "EXEC (N'UPDATE cfg.Setting`n   SET ValueJson = NULL');" }
        @{ Name = 'a text run through a variable';           Sql = "DECLARE @s nvarchar(max) = N'DROP TABLE cfg.Setting'; EXEC (@s);" }
        @{ Name = 'a text put together';                     Sql = "SELECT @s = N'TRUNCATE TABLE ' + QUOTENAME(@t); EXEC (@s);" }
        @{ Name = 'INSERT';                                  Sql = "EXEC (N'INSERT INTO cfg.Setting (Name) VALUES (1)');" }
        @{ Name = 'MERGE';                                   Sql = "EXEC (N'MERGE cfg.Setting AS t USING s ON 1 = 1 WHEN MATCHED THEN DELETE;');" }
        @{ Name = 'a procedure called inside a text';       Sql = "EXEC (N'EXEC cfg.SettingSet @Name = N''x'';');" }
        @{ Name = 'a procedure called for its answer';      Sql = "EXEC (N'EXECUTE @rc = [cfg].[SettingSet];');" }
        @{ Name = 'ALTER TABLE ... ALTER COLUMN';            Sql = "EXEC (N'ALTER TABLE cfg.Setting ALTER COLUMN ValueJson nvarchar(10)');" }
    ) {
        (Test-SISchemaIsAdditive -Sql $Sql).IsAdditive | Should -BeTrue -Because 'this is what the additive check does not see'
        @(Get-HiddenStatement $Sql).Count | Should -Be 1
        # ... and in a shipped file it is named with its line
        $file = @($script:SchemaFiles | Where-Object { $_.Name -eq 'si-pro-settings.sql' })[0]
        @(Get-UnknownStatement $file.Name ([IO.File]::ReadAllText($file.FullName) + "`n`n" + $Sql) $script:Known).Count | Should -Be 1
    }
    It 'the one UPDATE of 3.1.115 with a wider limit is red' {
        $file = @($script:SchemaFiles | Where-Object { $_.Name -eq 'si-pro-settings.sql' })[0]
        $sql = [IO.File]::ReadAllText($file.FullName); $wide = $sql.Replace("WHERE Name = N''DataMove'' AND Value <> N''{}'' AND @mine = 0'", "WHERE Value <> N''{}'' AND @mine = 0'")
        $wide | Should -Not -BeExactly $sql
        @(Get-UnknownStatement $file.Name $wide $script:Known).Count | Should -Be 2 -Because 'the changed one is unknown, the listed one is gone'
    }
    It 'a second statement put behind a listed ALTER TABLE is red' {
        $file = @($script:SchemaFiles | Where-Object { $_.Name -eq 'si-data-schema.sql' })[0]
        $sql = [IO.File]::ReadAllText($file.FullName); $more = $sql.Replace('ADD Dj_si_fix_release_date NVARCHAR(4000) NULL;', 'ADD Dj_si_fix_release_date NVARCHAR(4000) NULL; ALTER TABLE sidata.FindingNarrow DROP COLUMN Dj_x;')
        $more | Should -Not -BeExactly $sql
        @(Get-UnknownStatement $file.Name $more $script:Known).Count | Should -Be 2 -Because 'the changed one is unknown, the listed one is gone'
    }
    It 'not counted: a comment, a message, a trigger''s own body, a table variable' {
        @(Get-HiddenStatement "-- EXEC (N'DELETE cfg.Setting')`nTHROW 51000, N'the row is written by the updater only', 1;`nEXEC (N'CREATE OR ALTER TRIGGER cfg.T ON cfg.Setting AFTER INSERT AS DELETE cfg.Setting;');`nEXEC (N'INSERT @t (N) SELECT 1');").Count | Should -Be 0
    }
}
