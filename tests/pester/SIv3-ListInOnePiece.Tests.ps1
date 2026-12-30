#Requires -Version 7.0
<#
    A LIST HANDED ON IN ONE PIECE (#1882). A function that ends with ", $list" gives its caller ONE object, the list. Read through
    @( ) or a pipe it counts as one item: an empty list is one, two rows are one, and a row's own fields come out glued together.
      * THE GATE: no script outside tests/ reads such a function that way, but for the places named with their reason in
        tests/list-one-piece.allow.json. The search itself is proven on small texts: a new place is found, a right one is not.
      * EVERY REPAIRED PLACE with zero, one and two rows: extra output columns, the application's version folder, the lock rows an
        update keeps alive, classification by a path with several values, the CI build's rules, a rule set's summary, the CIs read
        from Log Analytics, the comparison of two runs, and the grants step of the least-privilege script.
      * LEAST PRIVILEGE: an EMPTY list of what the engine needs is "not proven", never "all fine": the proof, the script and the
        database job's step. Nothing here switches a step on, and no right is taken away.
    The support grant job's own place is in SIv3-SupportGrantMessage. Offline: every service is a stand-in.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $PSScriptRoot '_SIListOnePiece.ps1')
    $script:FirstOf = { param([object[]]$All, [int]$N) , @($All | Select-Object -First $N) }
}

Describe 'THE GATE: a list handed on in one piece is read in parentheses' -Tag 'none' {
    BeforeAll {
        # every script of the product but the tests; read, never run
        $script:Files = [ordered]@{}
        foreach ($f in @(Get-ChildItem -LiteralPath $script:SIRoot -Recurse -File -Include '*.ps1', '*.psm1' | Sort-Object FullName)) {
            $rel = $f.FullName.Substring($script:SIRoot.Length + 1).Replace('\', '/')
            if ($rel -like 'tests/*' -or $rel -like '*.Tests.ps1' -or $rel -match '(^|/)(bin|obj|node_modules|\.git)/') { continue }
            $script:Files[$rel] = [IO.File]::ReadAllText($f.FullName)
        }
        $script:Places = @(Get-SIListOnePiecePlaces -Files $script:Files)
        $script:Allowed = @(([IO.File]::ReadAllText((Join-Path $script:SIRoot 'tests/list-one-piece.allow.json')) | ConvertFrom-Json).entries)
        $script:Search = { param([hashtable]$Texts) @(Get-SIListOnePiecePlaces -Files $Texts | ForEach-Object { $_.Key }) }
    }
    It 'reads the product''s scripts (a search over nothing is never green)' {
        $script:Files.Count | Should -BeGreaterThan 500
        $script:Files.Contains('engine/data-model/SI-OutputMapper.ps1') | Should -BeTrue
        $script:Places.Count | Should -BeGreaterThan 0 -Because 'the places named with a reason are found too'
    }
    It 'every place left is named with its reason, and every name still has its place' {
        (Compare-SIListOnePieceAllowed -Places $script:Places -Entries $script:Allowed) -join "`n" | Should -BeNullOrEmpty
    }
    It 'finds a new place, in the same file or another one: <Case>' -TestCases @(
        @{ Case = '@( ) round the call'; Text = 'function Use { $r = @(Get-Rows); $r.Count }'; Want = 'b.ps1|Use|list|Get-Rows' }
        @{ Case = '@( ) in a loop, with arguments'; Text = 'foreach ($r in @(Get-Rows -Name x)) { $r }'; Want = 'b.ps1|-|list|Get-Rows' }
        @{ Case = 'a cast before the @( )'; Text = 'function Use { [string[]]@(Get-Rows) }'; Want = 'b.ps1|Use|list|Get-Rows' }
        @{ Case = 'inside a script block'; Text = 'function Use { & { @(Get-Rows) } }'; Want = 'b.ps1|Use|list|Get-Rows' }
        @{ Case = 'a pipe'; Text = 'function Use { Get-Rows | Where-Object { $_.A } }'; Want = 'b.ps1|Use|pipe|Get-Rows' }
        @{ Case = 'a pipe inside @( )'; Text = 'function Use { @(Get-Rows | Select-Object -First 1) }'; Want = 'b.ps1|Use|pipe|Get-Rows' }
        @{ Case = 'the branch of an if inside @( )'; Text = 'function Use { @(if ($x) { Get-Rows }) }'; Want = 'b.ps1|Use|list|Get-Rows' }
    ) {
        $def = 'function Get-Rows { $l = 1, 2; , $l }'
        & $script:Search @{ 'a.ps1' = $def; 'b.ps1' = $Text } | Should -Be @($Want)
        & $script:Search @{ 'b.ps1' = "$def`n$Text" } | Should -Be @($Want)
    }
    It 'knows every way a function hands its list on in one piece: <Text>' -TestCases @(
        @{ Text = 'function Get-Rows { return , $l }' }
        @{ Text = 'function Get-Rows { return ,@($l) }' }
        @{ Text = 'function Get-Rows { if ($a) { return , @() }; $l }' }
        @{ Text = 'function script:Get-Rows { try { , $l.ToArray() } finally { } }' }
    ) { & $script:Search @{ 'a.ps1' = $Text; 'b.ps1' = '@(Get-Rows)' } | Should -Be @('b.ps1|-|list|Get-Rows') }
    It 'leaves what is right alone: <Case>' -TestCases @(
        @{ Case = 'parentheses'; Text = 'foreach ($r in (Get-Rows)) { $r }' }
        @{ Case = 'parentheses, then a pipe'; Text = '(Get-Rows) | Select-Object -First 1' }
        @{ Case = 'a variable'; Text = '$r = Get-Rows; @($r).Count' }
        @{ Case = 'taken apart first'; Text = '@(Get-Rows | ForEach-Object { $_ })' }
        @{ Case = 'not read'; Text = 'Get-Rows | Out-Null' }
        @{ Case = 'parentheses inside @( )'; Text = '@((Get-Rows))' }
        @{ Case = 'the file has its own function of that name'; Text = 'function Get-Rows { 1; 2 }; @(Get-Rows)' }
        @{ Case = 'a function whose block hands on, not itself'; Text = 'function Get-Other { $b = { , $l }; 1 }; @(Get-Other)' }
        @{ Case = 'a function that keeps such a list in a variable'; Text = 'function Get-Other { $b = @(, $l); $b.Count }; @(Get-Other)' }
    ) { & $script:Search @{ 'a.ps1' = 'function Get-Rows { , $l }'; 'b.ps1' = $Text } | Should -BeNullOrEmpty }
    It 'a second place, a name without a place, a name twice and a missing reason are each a problem' {
        $p = @([pscustomobject]@{ Key = 'k'; Line = 3 }, [pscustomobject]@{ Key = 'k'; Line = 9 })
        $e = { param($Count, $Reason = 'why', $Key = 'k') [pscustomobject]@{ key = $Key; count = $Count; reason = $Reason } }
        @(Compare-SIListOnePieceAllowed -Places $p -Entries @(& $e 2)).Count | Should -Be 0
        @(Compare-SIListOnePieceAllowed -Places $p -Entries @())[0] | Should -Match 'read as one item.*k -- line 3, 9$'
        @(Compare-SIListOnePieceAllowed -Places $p -Entries @(& $e 1))[0] | Should -Match 'read as one item'
        @(Compare-SIListOnePieceAllowed -Places $p -Entries @(& $e 3))[0] | Should -Match 'fewer places than it names \(3, now 2\)'
        @(Compare-SIListOnePieceAllowed -Places @() -Entries @(& $e 1))[0] | Should -Match 'fewer places'
        @(Compare-SIListOnePieceAllowed -Places $p -Entries @(& $e 2 '')) -join "`n" | Should -Match 'without a reason'
        @(Compare-SIListOnePieceAllowed -Places $p -Entries @((& $e 2), (& $e 2))) -join "`n" | Should -Match 'named twice'
    }
}

Describe 'the repaired places: zero, one and two rows' {
    It 'an output with <N> extra column(s): each column has its own value' -TestCases @(@{ N = 0 }, @{ N = 1 }, @{ N = 2 }) {
        . (Join-Path $script:SIRoot 'engine/data-model/SI-DataModelTemplates.ps1')
        . (Join-Path $script:SIRoot 'engine/data-model/SI-OutputMapper.ps1')
        $dm = Join-Path $script:SIRoot 'data-model'
        $ff = (Get-SIDataModelTemplate -Name 'finding-fields' -Root $dm).Document
        $vm = (Get-SIDataModelTemplate -Name 'value-maps' -Root $dm).Document.maps
        # one field of the finding for each column: asked for alone and together, the value is the same
        $item = [pscustomobject]@{ si_record_type = 'cve'; si_title = 't'; si_risk_score = 42; si_tier = 1; si_finding_id = 'CVE-2026-0001' }
        $names = 'si_risk_score', 'si_tier'
        $alone = @{}
        # ($f, not $n: PowerShell's names have no case, so $n IS the case's -N)
        foreach ($f in $names) {
            $m1 = [pscustomobject]@{ columns = @([pscustomobject]@{ target = 'u_' + $f; from = 'extra.' + $f }) }
            $alone[$f] = @(Invoke-SIOutputMap -Map $m1 -Items @($item) -ValueMaps $vm -Context @{ FindingFields = $ff })[0].('u_' + $f)
            "$($alone[$f])" | Should -Not -BeNullOrEmpty -Because "$f has a value in this finding (else the case proves nothing)"
        }
        $cols = @([pscustomobject]@{ target = 'u_t'; from = 'si_title' }) + @($names | Select-Object -First $N | ForEach-Object { [pscustomobject]@{ target = 'u_' + $_; from = 'extra.' + $_ } })
        $row = @(Invoke-SIOutputMap -Map ([pscustomobject]@{ columns = $cols }) -Items @($item) -ValueMaps $vm -Context @{ FindingFields = $ff })
        $row.Count | Should -Be 1; $row[0].u_t | Should -Be 't'
        @($row[0].PSObject.Properties).Count | Should -Be (1 + $N)
        foreach ($f in @($names | Select-Object -First $N)) { $row[0].('u_' + $f) | Should -Be $alone[$f] }
    }
    It 'the application''s version is found in a version folder at any depth, and never guessed' {
        . (Join-Path $script:SIRoot 'engine/_shared/SI-SoftwareEvidence.ps1')
        $v = { param($Path) Get-SIEvidenceApplicationVersion ([ordered]@{ FullPath = $Path; PathType = 'disk'; Application = 'App'; ApplicationSource = 'folder' }) }
        & $v 'C:\libssl.dll' | Should -Be '' -Because 'no folder'
        & $v 'C:\1.2.3\libssl.dll' | Should -Be '1.2.3' -Because 'one folder'
        & $v 'C:\App\1.2.3\libssl.dll' | Should -Be '1.2.3' -Because 'two folders'
        & $v 'C:\Program Files\Vendor\App\v4.5.6\bin\libssl.dll' | Should -Be '4.5.6'
        & $v '/opt/app/7.8.9/lib/libssl.so' | Should -Be '7.8.9'
        & $v 'C:\Program Files\App\bin\libssl.dll' | Should -Be ''
    }
    It 'an update keeps <N> lock row(s) alive, each under its own id; none = no beat' -TestCases @(@{ N = 0 }, @{ N = 1 }, @{ N = 2 }) {
        . (Join-Path $script:SIRoot 'setup/_shared/SI-UpdateSqlBeat.ps1')
        $keep = @{}; foreach ($k in 'SI_UPDATER_PRO_SQL_SERVER', 'SI_UPDATER_PRO_SQL_DATABASE') { $keep[$k] = [Environment]::GetEnvironmentVariable($k) }
        try {
            # the database is known, so only the rows decide
            $env:SI_UPDATER_PRO_SQL_SERVER = 'sql-x'; $env:SI_UPDATER_PRO_SQL_DATABASE = 'sqldb-pro'
            $global:SI_UpdaterExecBeat = $(if ($N -ge 1) { [pscustomobject]@{ Holder = 'h1'; Beat = $null } })
            $global:SI_UpdaterLockBeat = $(if ($N -ge 2) { [pscustomobject]@{ Holder = 'h2'; Real = $true; Beat = $null } })
            $t = Get-SIUpdateSqlBeatTarget -Token { 'tok' }
            if ($N -eq 0) { $t | Should -BeNullOrEmpty -Because 'no row to keep alive: no beat is started'; return }
            # read as the beat reads them
            @(foreach ($r in @($t.Rows)) { '{0}={1}' -f [string]$r.LockId, [string]$r.Holder }) | Should -Be @(@('updater=h1', 'install=h2') | Select-Object -First $N)
        } finally {
            $global:SI_UpdaterExecBeat = $null; $global:SI_UpdaterLockBeat = $null
            foreach ($k in $keep.Keys) { [Environment]::SetEnvironmentVariable($k, $keep[$k]) }
        }
    }
    It 'classification by a path with several values: any one of them matches, in any place; none = no match' {
        . (Join-Path $script:SIRoot 'engine/data-model/SI-Conditions.ps1')
        . (Join-Path $script:SIRoot 'engine/data-model/SI-Classification.ps1')
        $target = [pscustomobject]@{ Multi = $false; Values = @('production'); Rules = @([pscustomobject]@{ Id = 'r1'; Value = 'production'; SourcePath = 'tags[*].value'; LeafField = ''
                    Condition = (ConvertTo-SIClassificationCondition ([pscustomobject]@{ id = 'r1'; field = 'tags[*].value'; match = 'equals'; values = @('prod') })) }) }
        $of = { param([string[]]$Tags) @((Get-SIClassificationValue -Target $target -Item @{ tags = @($Tags | ForEach-Object { @{ value = $_ } }) }).Values) }
        & $of @() | Should -BeNullOrEmpty
        & $of @('prod') | Should -Be @('production')
        & $of @('web', 'prod') | Should -Be @('production')
        & $of @('prod', 'web') | Should -Be @('production')
        & $of @('web', 'test') | Should -BeNullOrEmpty -Because 'the values are never glued into one text'
    }
    It 'the CI build''s rules: <N> rule(s) for each engine come out one by one, a shared rule once, a rule of two engines under one id twice' -TestCases @(@{ N = 0 }, @{ N = 1 }, @{ N = 2 }) {
        . (Join-Path $script:SIRoot 'engine/data-model/SI-CiBuildRun.ps1')
        function Write-SIInfo { }
        # the loader as it answers: ONE list for each call; the default rule of the shared folder comes with every engine
        function Get-SIRuleSet {
            param([string]$Engine, [switch]$Fallback)
            $l = New-Object System.Collections.Generic.List[object]
            if ($Fallback) { $l.Add([pscustomobject]@{ Id = 'Default'; File = 'x/shared/Default.locked.yaml'; Fallback = $true }) }
            else { foreach ($i in 1..2) { if ($i -le $N) { $l.Add([pscustomobject]@{ Id = "Tags$i"; File = "x/$Engine/Tags$i.custom.yaml"; Fallback = $false }) } } }
            , $l.ToArray()
        }
        $got = @(Get-SICiRuleSetAll)
        @($got | Where-Object { $_ -is [array] }).Count | Should -Be 0 -Because 'rules, never lists of rules'
        @($got | Where-Object { $_.Fallback }).Count | Should -Be 1 -Because 'the same file is the same rule'
        @($got | Where-Object { -not $_.Fallback }).Count | Should -Be (4 * $N) -Because 'a customer''s tag rule for Azure is not the one for devices, although both carry one id'
        if ($N) { @($got | Where-Object Id -eq 'Tags1' | ForEach-Object File) | Should -Be @('endpoint', 'identity', 'azure', 'publicip' | ForEach-Object { "x/$_/Tags1.custom.yaml" }) }
    }
    It 'a rule set''s summary: <N> rule(s) = <N> line(s)' -TestCases @(@{ N = 0 }, @{ N = 1 }, @{ N = 2 }) {
        . (Join-Path $script:SIRoot 'engine/asset-profiling/shared/Get-SIRuleSet.ps1')
        $rule = { param($Id, $Tier) [pscustomobject]@{ Id = $Id; AppliesTo = 'endpoint'; Mode = 'locked'; Folder = 'f'; Detections = @([pscustomobject]@{ Detect = [pscustomobject]@{ any = @([pscustomobject]@{ kind = 'nameMatches' }); all = $null }; Set = [pscustomobject]@{ Tier = $Tier } }) } }
        $rules = & $script:FirstOf @((& $rule 'A' 0), (& $rule 'B' 2)) $N
        function Get-SIRuleSet { param([string]$Engine) , $rules }
        $s = @(Get-SIRuleSetSummary -Engine endpoint)
        $s.Count | Should -Be $N
        if ($N) { $s[0].Id | Should -BeExactly 'A'; $s[0].DetectionCount | Should -Be 1; $s[0].TierRange | Should -Be 'T0..T0' }
        if ($N -eq 2) { $s[1].Id | Should -BeExactly 'B'; $s[1].TierRange | Should -Be 'T2..T2' }
    }
    It 'the CIs read from Log Analytics: <N> CI(s) counted, looked up and walked' -TestCases @(@{ N = 0 }, @{ N = 1 }, @{ N = 2 }) {
        . (Join-Path $script:SIRoot 'engine/risk-analysis/_shared/RA-CiContext.ps1')
        $before = $global:SI_WorkspaceResourceId
        $global:SILopCis = @(@([pscustomobject]@{ si_ci_id = 'ci-1'; si_asset_name = 'srv01'; si_link_mde = 'm1'; si_tier = '0' }, [pscustomobject]@{ si_ci_id = 'ci-2'; si_asset_name = 'srv02'; si_link_mde = 'm2'; si_tier = '1' }) | Select-Object -First $N)
        try {
            $global:SI_WorkspaceResourceId = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/w'; $global:RA_CiIndex = $null
            # as the real one answers: its rows in ONE piece
            function global:Invoke-LogAnalyticsKqlQuery {
                param($WorkspaceResourceId, $Query, $TimeoutSec)
                if ($Query -match '\|\s*count\s*$') { return , @([pscustomobject]@{ Count = [long]($global:SILopCis.Count + 40) }) }
                $m = [regex]::Match($Query, 'where si_ci_id > "([^"]*)"')
                if ($m.Success) { return , @($global:SILopCis | Where-Object { [string]::CompareOrdinal($_.si_ci_id, $m.Groups[1].Value) -gt 0 }) }
                , @($global:SILopCis)
            }
            $ix = Get-RACiIndex -LogAnalytics
            $ix.Count | Should -Be ($N + 40) -Because 'the number the service counted, never the length of its answer'
            $rows = @([pscustomobject]@{ MdeDeviceId = 'm1' }, [pscustomobject]@{ MdeDeviceId = 'm2' })
            Use-RACiIndexSlice -Index $ix -Rows $rows | Should -Be $N
            for ($i = 0; $i -lt 2; $i++) {
                $f = Find-RACiForRow -Row $rows[$i] -Index $ix
                if ($i -lt $N) { $f.Ci.si_ci_id | Should -BeExactly ('ci-{0}' -f ($i + 1)) } else { $f | Should -BeNullOrEmpty }
            }
            (@(foreach ($c in $ix.ById.Values) { [string]$c.si_ci_id }) -join ',') | Should -Be (@(@('ci-1', 'ci-2') | Select-Object -First $N) -join ',')
        } finally {
            Remove-Item -Path Function:\Invoke-LogAnalyticsKqlQuery -ErrorAction SilentlyContinue
            Remove-Variable -Name SILopCis -Scope Global -ErrorAction SilentlyContinue
            $global:SI_WorkspaceResourceId = $before; $global:RA_CiIndex = $null
        }
    }
    It 'the comparison of two runs, <Grain>: <N> kind(s) of difference -- none is EQUAL, and the rows are counted' -TestCases @(
        @{ Grain = 'Detailed'; N = 0 }, @{ Grain = 'Detailed'; N = 1 }, @{ Grain = 'Detailed'; N = 2 }
        @{ Grain = 'Summary'; N = 0 }, @{ Grain = 'Summary'; N = 1 }, @{ Grain = 'Summary'; N = 2 }
    ) {
        # the script itself, only its database call replaced (its rows in ONE piece, as the real one hands them on)
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'diagnostics/Compare-SIRiskAnalysisRuns.ps1'))
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
        $fn = $ast.Find({ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq 'Invoke-CmpSql' }, $true)
        $fn | Should -Not -BeNullOrEmpty
        $fake = 'function Invoke-CmpSql { param([string]$Sql, [hashtable]$P = @{}) , @(& $global:SILopSql $Sql) }'
        $copy = Join-Path $TestDrive ("cmp-$Grain-$N.ps1")
        [IO.File]::WriteAllText($copy, $src.Substring(0, $fn.Extent.StartOffset) + $fake + $src.Substring($fn.Extent.EndOffset))
        $global:SILopN = $N
        $global:SILopSql = {
            param($Sql)
            $two = { param($a, $b) @($a, $b) | Select-Object -First $global:SILopN }
            $at = [datetime]'2026-12-01T00:00:00Z'
            if ($Sql -match 'AS ok$') { return [pscustomobject]@{ ok = 1 } }
            if ($Sql -match 'FROM sidata\.RiskExecView') { return }
            if ($Sql -match 'FROM sidata\.SummaryLoad') { return [pscustomobject]@{ CollectionTime = $at } }
            if ($Sql -match 'FROM sidata\.Collection ') { return [pscustomobject]@{ CollectionId = 7; CollectionTime = $at; Status = 'Complete'; Rows = 5; RaCompletedAt = $at; RaPartialReason = $null } }
            if ($Sql -match 'FROM sidata\.RaReportStatus') { return (& $two ([pscustomobject]@{ ReportName = 'R1'; State = 'NotComplete'; Reason = 'x' }) ([pscustomobject]@{ ReportName = 'R2'; State = 'Complete'; Reason = '' })) }
            if ($Sql -match 'GROUP BY Kind') { return (& $two ([pscustomobject]@{ Kind = 'differs'; Rows = 3; Groups = 3 }) ([pscustomobject]@{ Kind = 'only in the NEW run'; Rows = 4; Groups = 4 })) }
            if ($Sql -match 'SELECT TOP \(') { return (& $two ([pscustomobject]@{ Kind = 'differs'; Report = 'R1' }) ([pscustomobject]@{ Kind = 'only in the NEW run'; Report = 'R2' })) }
            & $two ([pscustomobject]@{ Report = 'R1'; OldRows = 1; NewRows = 1; OldGroups = 1; NewGroups = 1 }) ([pscustomobject]@{ Report = 'R2'; OldRows = 1; NewRows = 2; OldGroups = 1; NewGroups = 2 })
        }
        try {
            $out = @(& $copy -SqlConnectionString 'x' -Grain $Grain 6>&1)
            $said = @($out | Where-Object { $_ -is [System.Management.Automation.InformationRecord] } | ForEach-Object { [string]$_.MessageData }) -join "`n"
            $r = $out[-1]
            @($r.$Grain.Kinds).Count | Should -Be $N; @($r.$Grain.PerReport).Count | Should -Be $N; @($r.Status).Count | Should -Be $N
            $r.Differences | Should -Be @(0, 3, 7)[$N]
            if ($N -eq 0) { $said | Should -Match 'EQUAL: every'; $said | Should -Match 'NO DIFFERENCES' } else { $said | Should -Not -Match 'EQUAL: every'; $said | Should -Match "$(@(0, 3, 7)[$N]) difference\(s\)"; $said | Should -Match '1 report\(s\) are NOT COMPLETE in the new run: R1' }
        } finally { Remove-Variable -Name SILopSql, SILopN -Scope Global -ErrorAction SilentlyContinue }
    }
}

Describe 'LEAST PRIVILEGE: an empty list of what the engine needs is not proven' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'engine/pro-settings/SI-EngineGrants.ps1')
        $script:Refs = @([pscustomobject]@{ File = 'engine/x.ps1'; Line = 1; Function = 'X'; Verb = 'SELECT'; Object = 'sidata.Ci'; Permission = 'SELECT' }, [pscustomobject]@{ File = 'engine/x.ps1'; Line = 2; Function = 'X'; Verb = 'SELECT'; Object = 'sidata.Finding'; Permission = 'SELECT' })
        $script:StateOf = { param([string[]]$Tables) [pscustomobject]@{ UserPresent = $true; Roles = @('si_engine', 'db_datareader', 'db_datawriter'); Denied = @(); Gates = @(); Absent = @(); ObjectsRead = $true
                Granted = @($Tables | ForEach-Object { [pscustomobject]@{ Grantee = 'si_engine'; Kind = 'object'; Target = $_; Permission = 'SELECT' } }) } }
        # the script on a small tree of its own: its real files, only the search of the engine's code answers what the case says
        $script:Tree = Join-Path $TestDrive 'tree'
        foreach ($rel in 'setup', 'setup/_shared', 'engine/_shared', 'engine/pro-settings') { $null = New-Item -ItemType Directory -Force -Path (Join-Path $script:Tree $rel) }
        Copy-Item -LiteralPath (Join-Path $script:SIRoot 'setup/Move-SIEngineToLeastPrivilege.ps1') -Destination (Join-Path $script:Tree 'setup')
        Copy-Item -LiteralPath (Join-Path $script:SIRoot 'engine/pro-settings/SI-EngineGrants.ps1') -Destination (Join-Path $script:Tree 'engine/pro-settings')
        foreach ($rel in 'setup/_shared', 'engine/_shared') { Copy-Item -Path (Join-Path $script:SIRoot "$rel/*.ps1") -Destination (Join-Path $script:Tree $rel) }
        Add-Content -LiteralPath (Join-Path $script:Tree 'engine/pro-settings/SI-EngineGrants.ps1') -Value "`nfunction Get-SIEngineSqlReference { param(`$SIRoot) , @(`$global:SILopRefs) }"
        # a database where the engine has its role AND the broad roles, and the role may read what the case says
        $script:Cut = {
            param([string[]]$Steps)
            $global:SILopWrites = New-Object System.Collections.Generic.List[string]
            $seam = {
                param($Server, $Database, $Query, $Reason, $ReadOnly)
                if (-not $ReadOnly) { $global:SILopWrites.Add([string]$Query) }
                if ($Query -match 'GRANT VIEW DATABASE PERFORMANCE STATE') { return , @($global:SILopDbGrant) }
                if ($Query -match 'AS RoleName FROM sys\.database_role_members') { return , @(@{ RoleName = 'si_engine' }, @{ RoleName = 'db_datareader' }, @{ RoleName = 'db_datawriter' }) }
                if ($Query -match "N'gate'" -or $Query -match 'AS Kind') {
                    return , @(@(@{ Kind = 'member'; Name = 'si_engine' }, @{ Kind = 'user'; Name = 'id-si-x'; State = 'present' }) + @('sidata.Ci', 'sidata.Finding' | ForEach-Object { @{ Kind = 'perm'; Name = 'si_engine'; Class = 'OBJECT_OR_COLUMN'; Target = $_; Permission = 'SELECT'; State = 'GRANT' } }))
                }
                , @()
            }
            $a = @{ Server = 's'; EngineUser = 'id-si-x'; Environment = 'pester'; Sql = $seam; RecordDirectory = (Join-Path $TestDrive 'rec'); PassThru = $true; ObserveMinutes = 0 }
            if ($Steps) { $a.Apply = $true; $a.Steps = $Steps }
            @(& (Join-Path $script:Tree 'setup/Move-SIEngineToLeastPrivilege.ps1') @a 6> $null)[-1]
        }
    }
    AfterAll { Remove-Variable -Name SILopRefs, SILopWrites, SILopDbGrant -Scope Global -ErrorAction SilentlyContinue }
    It 'the proof: <N> statement(s) needed -- none = not proven, one or two = proven when the role allows each' -TestCases @(@{ N = 0 }, @{ N = 1 }, @{ N = 2 }) {
        $req = Get-SIEngineRequiredPermission -References @($script:Refs | Select-Object -First $N)
        @($req).Count | Should -Be $N
        $t = Test-SIEngineCutoverReady -State (& $script:StateOf @('sidata.Ci', 'sidata.Finding')) -Required $req -UserName 'id-si-x'
        $t.Ok | Should -Be ($N -gt 0)
        if ($N -eq 0) { @($t.Lines) | Should -HaveCount 1; $t.Lines[0] | Should -Match '^not proven: ' } else { @($t.Lines).Count | Should -Be 0 }
    }
    It 'the proof, the negative case: a statement the role does not allow is refused, with one and with two statements' {
        foreach ($n in 1, 2) {
            $req = Get-SIEngineRequiredPermission -References @($script:Refs | Select-Object -Last $n)
            $t = Test-SIEngineCutoverReady -State (& $script:StateOf @('sidata.Ci')) -Required $req -UserName 'id-si-x'
            $t.Ok | Should -BeFalse; @($t.Refused).Count | Should -Be 1
            ($t.Lines -join ' ') | Should -Not -Match 'not proven'
        }
        (Test-SIEngineCutoverReady -State (& $script:StateOf @('sidata.Ci')) -UserName 'id-si-x').Ok | Should -BeFalse -Because 'no list given is an empty list'
        (Test-SIEngineCutoverReady -State (& $script:StateOf @('sidata.Ci')) -Required @($null) -UserName 'id-si-x').Ok | Should -BeFalse
    }
    It 'the script with an EMPTY list: the plan is not green, the step that ended the broad roles does not exist any more, and nothing is written' {
        $global:SILopRefs = @()
        $p = & $script:Cut
        $p.Ok | Should -BeFalse; ($p.Lines -join ' ') | Should -Match 'not proven'
        $global:SILopWrites.Count | Should -Be 0
        { & $script:Cut @('remove-broad-roles') } | Should -Throw -Because 'the step that ended the broad roles is gone: the script does not know it'
        $global:SILopWrites.Count | Should -Be 0 -Because 'nothing takes a right away'
    }
    It 'the script with a ONE-row list: the plan is green and writes nothing' {
        $global:SILopRefs = @($script:Refs | Select-Object -First 1)
        $p = & $script:Cut
        $p.Ok | Should -BeTrue -Because (@($p.Lines) -join ' | ')
        $global:SILopWrites.Count | Should -Be 0
    }
    It 'the grants step says what the database answered about its own load: <N> row(s)' -TestCases @(@{ N = 0 }, @{ N = 1 }, @{ N = 2 }) {
        $global:SILopRefs = @($script:Refs)
        $global:SILopDbGrant = @(@(@{ Granted = 0; Reason = 'no permission' }, @{ Granted = 1; Reason = '' }) | Select-Object -First $N)
        $r = & $script:Cut @('grants')
        $l = @($r.Lines | Where-Object { $_ -match 'engine database rights' })
        if ($N -eq 0) { $l.Count | Should -Be 0 } else { $l.Count | Should -Be 1; $l[0] | Should -Match '^WARNING: engine database rights: .*\(no permission\)' -Because 'the first row is the answer' }
        @($global:SILopWrites | Where-Object { $_ -match 'DROP MEMBER' }).Count | Should -Be 0
    }
}
