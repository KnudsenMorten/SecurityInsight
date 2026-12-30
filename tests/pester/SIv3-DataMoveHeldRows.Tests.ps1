#Requires -Version 7.0
<#
    NOTHING THE RUNNING RELEASE REFUSES IS WRITTEN BEFORE THE ROLL (3.1.115, DATA-SI3-B004): the settings move (step 1d,
    container\updater\_shared\SI-UpdaterDataMove.ps1) keeps a value whose name the running release does not know in the move's own
    record until every engine job runs a release that knows it -- so an update that is held, fails, is stopped or is rolled back
    leaves jobs that start.

    THE UPDATE MATRIX is a table: $Updates (from-version, to-version, fixture jobs) x $Steps (every statement of the update that
    writes to the database, in the order the code writes them) x $Events (stopped right after it, or the statement itself fails). In
    every case each engine job then STARTS, judged by the REAL settings reader of the version it runs (frozen from that release's
    git tag: tests\fixtures\data-move\reader-<version>, New-OldReaderFixture.ps1); the next attempt finishes; a rollback to the
    from-version starts too.
    A LATER RELEASE adds: a row to $Updates (and the reader fixture of its from-version), a row to $Steps for each new write. The
    completeness test fails when the update writes something no row of $Steps names.
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:HasSql = [bool]($env:SI_TEST_LOCALSQL)
    $script:Updates = @(
        @{ From = '3.1.111'; To = '3.1.115'; Jobs = 'internal-3111-jobs' }
    )
    # Phase: 'dirty' = only when an earlier attempt left rows the running release refuses; 'pre' = step 1d, before the build; 'post' = after
    # the roll. Sql / Param: which statement it is (Param: the value of its @Name parameter).
    $script:Steps = @(
        @{ Phase = 'dirty'; Step = 'an earlier attempt''s rows: kept in the move''s record'; Sql = "SET Value = @Value.*N'DataMove'" }
        @{ Phase = 'dirty'; Step = 'an earlier attempt''s rows: taken out of the settings'; Sql = "EXEC cfg\.SettingSet.*N'Reset'" }
        @{ Phase = 'pre'; Step = 'the snapshot of the jobs'; Sql = 'INSERT cfg\.DataMoveSnapshot' }
        @{ Phase = 'pre'; Step = 'the import of a setting'; Sql = 'EXEC cfg\.SettingSet.*@IfAbsent' }
        @{ Phase = 'pre'; Step = 'the update ring'; Sql = 'INSERT cfg\.InstallState'; Param = 'Ring' }
        @{ Phase = 'pre'; Step = 'the install record'; Sql = 'JSON_MODIFY' }
        @{ Phase = 'pre'; Step = 'the close-loop connector'; Sql = 'INSERT cfg\.Connector' }
        @{ Phase = 'pre'; Step = 'the comparison'; Sql = 'INSERT cfg\.DataMoveResult' }
        @{ Phase = 'pre'; Step = 'the edition'; Sql = 'EXEC cfg\.InstallEditionSet' }
        @{ Phase = 'pre'; Step = 'the move''s record'; Sql = "SET Value = @Value.*N'DataMove'" }
        @{ Phase = 'pre'; Step = 'the audit record'; Sql = 'INSERT cfg\.AuditEvent' }
        # (the update of an updater before 3.1.115 writes nothing here; the post-roll run of the new updater does)
        @{ Phase = 'post'; Step = 'the values kept until the roll'; Sql = 'EXEC cfg\.SettingSet.*@IfAbsent' }
        @{ Phase = 'post'; Step = 'the move''s record after them'; Sql = "SET Value = @Value.*N'DataMove'" }
    )
    $script:Events = 'stopped', 'fails'
    $script:Matrix = @(foreach ($u in $script:Updates) { foreach ($s in $script:Steps) { foreach ($e in $script:Events) { @{ From = $u.From; To = $u.To; Jobs = $u.Jobs; Phase = $s.Phase; Step = $s.Step; Sql = $s.Sql; Param = $s.Param; Event = $e } } } })
    $script:UpdateCases = @(foreach ($u in $script:Updates) { $u + @{ Steps = $script:Steps } })
}

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    foreach ($f in 'engine/pro-settings/SI-Settings.ps1', 'engine/pro-settings/SI-V1Parity.ps1', 'engine/pro-settings/SI-ProSettings.ps1', 'engine/_shared/SI-InstallRing.ps1',
                   'container/_shared/SI-ContainerConfig.ps1', 'setup/_shared/SI-UpdateRest.ps1', 'setup/_shared/SI-FastRoll.ps1', 'engine/_shared/SI-InstallNames.ps1',
                   'engine/_shared/SI-ProParts.ps1') { . (Join-Path $script:SIRoot $f) }
    . (Join-SIProPartPath -Root $script:SIRoot -Name 'cmdb.connector')
    . (Join-Path $script:SIRoot 'container/updater/_shared/SI-UpdaterDataMove.ps1')
    $script:Fixtures = Join-Path $script:SIRoot 'tests/fixtures/data-move'
    $script:Catalog = @(Get-SISettingsCatalog -SIRoot $script:SIRoot)
    $script:Retired = @(Get-SISettingsRetiredNames -SIRoot $script:SIRoot)
    $script:TreeReads = Get-SIDataMoveTreeReads -Root $script:SIRoot
    $script:Default = [pscustomobject]@{ Server = 'server'; Database = 'sqldb-si'; KeyVault = 'kv-si-example' }

    # ---- the REAL reader of an earlier release, in a module of its own (never this session's functions)
    $script:Readers = @{}
    function script:Get-OldReader([string]$Version) {
        if (-not $script:Readers.ContainsKey($Version)) {
            $dir = Join-Path $script:Fixtures ('reader-' + $Version)
            $c = Get-Content -Raw -LiteralPath (Join-Path $dir 'catalog.json') | ConvertFrom-Json
            $script:Readers[$Version] = [pscustomobject]@{ Module = (New-Module -ScriptBlock ([scriptblock]::Create([IO.File]::ReadAllText((Join-Path $dir 'reader.ps1.txt'))))); Settings = @($c.settings); Retired = @($c.retired) }
        }
        $script:Readers[$Version]
    }
    # what an engine job of -Version does with the rows: the refusals, over every engine that has a row ('' = it starts)
    function script:Get-Refusals([string]$Version, [object[]]$Rows) {
        $engines = @(@('endpoint', 'identity', 'azure', 'publicip', 'risk-analysis') + @($Rows | Where-Object { $_.Scope -like 'engine:*' } | ForEach-Object { ([string]$_.Scope).Substring(7) }) | Sort-Object -Unique)
        $out = foreach ($e in $engines) {
            $r = if (Test-Path -LiteralPath (Join-Path $script:Fixtures ('reader-' + $Version))) {
                $o = Get-OldReader $Version
                & $o.Module { param($Rows, $Catalog, $Engine, $Retired) ConvertFrom-SIProSettingRows -Rows $Rows -Catalog $Catalog -Engine $Engine -Retired $Retired } $Rows $o.Settings $e $o.Retired
            } else { ConvertFrom-SIProSettingRows -Rows $Rows -Catalog $script:Catalog -Engine $e -Retired $script:Retired }
            foreach ($x in @($r.Refused)) { '{0} ({1}): {2}' -f $x.Name, $x.Scope, $x.Reason }
        }
        (@($out | Sort-Object -Unique) -join '; ')
    }

    # ---- the test database
    function script:Invoke-CaseSql([string]$Db, [string]$Sql, $P = @{}, [string]$As = '') {
        $c = New-Object System.Data.SqlClient.SqlConnection ("Server=$($env:SI_TEST_LOCALSQL);Database=$Db;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"); $c.Open()
        try {
            if ($As) { $ac = $c.CreateCommand(); $ac.CommandText = "EXECUTE AS USER = N'$As';"; $null = $ac.ExecuteNonQuery() }
            $cmd = $c.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 300
            if ($P) { foreach ($k in @($P.Keys)) { [void]$cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $P[$k]) { [DBNull]::Value } else { $P[$k] })) } }
            $rd = $cmd.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
            do { while ($rd.Read()) { $h = [ordered]@{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; $rows.Add([pscustomobject]$h) } } while ($rd.NextResult())
            $rd.Close(); , $rows.ToArray()
        } finally { $c.Dispose() }
    }
    $script:Dbs = New-Object System.Collections.Generic.List[string]

    # the settings schema applied once more, as the updater applies it (each module guarded)
    function script:Invoke-CaseSchema($Case) {
        if (-not (Get-Command -Name Add-SIProSchemaModuleGuards -ErrorAction SilentlyContinue)) { . (Join-Path $script:SIRoot 'engine/pro-settings/SI-ProSchema.ps1') }
        foreach ($b in @(([IO.File]::ReadAllText((Join-Path $script:SIRoot 'sql/si-pro-settings.sql')) -split '(?m)^\s*$') | Where-Object { ($_ -replace '(?m)^\s*--.*$', '').Trim() })) { $null = Invoke-CaseSql $Case.Db (Add-SIProSchemaModuleGuards -Sql $b) }
    }
    # the trigger as an earlier release's schema writes it: it does not name the move's record (-Fresh: a database that never had this release)
    function script:Set-CaseOldTrigger($Case, [switch]$Fresh) {
        $d = [string](@(Invoke-CaseSql $Case.Db "SELECT OBJECT_DEFINITION(OBJECT_ID(N'cfg.TR_InstallState_UpdaterRows')) AS D;" | ForEach-Object { $_ })[0].D)
        $o = $d -replace "N'DataMove'", "N'NotNamedThen'"; $o | Should -Not -Be $d
        if ($Fresh) { $null = Invoke-CaseSql $Case.Db 'DROP TRIGGER IF EXISTS cfg.TR_InstallState_DataMove;' }
        $null = Invoke-CaseSql $Case.Db 'DROP TRIGGER cfg.TR_InstallState_UpdaterRows;'; $null = Invoke-CaseSql $Case.Db $o
    }
    function script:Set-CaseRecord($Case, [object[]]$Rows, [string]$State = 'kept', [string]$Release = '3.1.115') {
        $v = ConvertTo-Json -InputObject ([ordered]@{ release = $Release; moveId = ''; state = $State; editionAlert = $null; heldRows = @($Rows) }) -Depth 6 -Compress
        $null = Invoke-CaseSql $Case.Db "DELETE cfg.InstallState WHERE Name = N'DataMove'; INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'DataMove', @V, N't');" @{ V = $v }
    }

    # a setting a person saves: on this release's schema through the procedure; on 3.1.111's schema with the statement 3.1.111's
    # own web app sends (from its tag, reader-3.1.111/web-writes.json)
    function script:Set-CaseSetting([string]$Db, [string]$Name, [string]$Json) {
        if (@(Invoke-CaseSql $Db "SELECT OBJECT_ID(N'cfg.SettingSet') AS P;" | ForEach-Object { $_ })[0].P) {
            $null = Invoke-CaseSql $Db "EXEC cfg.SettingSet @Name = @N, @Scope = N'solution', @ValueJson = @V, @ChangedBy = N'a person';" @{ N = $Name; V = $Json }; return
        }
        $sql = [string](Get-Content -Raw -LiteralPath (Join-Path $script:Fixtures 'reader-3.1.111/web-writes.json') | ConvertFrom-Json).Setting
        $r = @(Invoke-CaseSql $Db $sql @{ Name = $Name; Scope = 'solution'; Action = 'Set'; ValueJson = $Json; Kv = $null; By = 'a person'; Reason = 'case'; Expected = $null
                ParityGuard = 0; ParityWasOn = 0; ParitySeen = $null; ParityConfirmSeen = $null; ParityConfirmValue = $null; ParityBy = 'a person' } | ForEach-Object { $_ })[-1]
        $r.Outcome | Should -Be 'Saved' -Because "3.1.111's web app saves $Name"
    }

    # ---- one install: its database, its jobs, and what happens to the update. $Case.At = the statement something happens to
    # (Sql, Param), $Case.Event = stopped (it is written, then the updater is gone: nothing works any more) | fails
    function script:New-Case([string]$From = '3.1.111', [string]$To = '3.1.115', [string]$Jobs = 'internal-3111-jobs', [switch]$Dirty, [string]$Schema = 'sql/si-pro-settings.sql') {
        $db = 'sidh' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $null = Invoke-CaseSql 'master' "CREATE DATABASE [$db]"; $script:Dbs.Add($db)
        foreach ($b in @(([IO.File]::ReadAllText((Join-Path $script:SIRoot $Schema)) -split '(?m)^\s*$') | Where-Object { ($_ -replace '(?m)^\s*--.*$', '').Trim() })) { $null = Invoke-CaseSql $db $b }
        $null = Invoke-CaseSql $db "INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'Licence', N'{""status"":""Valid"",""sku"":""Pro-Enterprise"",""tenantOk"":true}', N't');"
        # a customer's own setting, there before the update
        Set-CaseSetting $db 'AI_MaxAttempts' '7'
        $case = [pscustomobject]@{ As = ''; Db = $db; From = $From; To = $To; Arm = [ordered]@{}; Dead = $false; At = $null; Event = ''; Hits = 0; PatchStatus = 200
                                   Log = (New-Object System.Collections.Generic.List[string]); Writes = (New-Object System.Collections.Generic.List[object]) }
        foreach ($j in @((Get-Content -Raw (Join-Path $script:Fixtures "$Jobs.json") | ConvertFrom-Json).value)) { $case.Arm[[string]$j.name] = $j }
        $case | Add-Member -NotePropertyName Engine -NotePropertyValue @($case.Arm.Values | Where-Object { @($_.properties.template.containers | Where-Object { [string]$_.image -like '*/si-orchestrator*' }).Count } | ForEach-Object { [string]$_.name })
        $case | Add-Member -NotePropertyName Updater -NotePropertyValue @($case.Arm.Values | Where-Object { @($_.properties.template.containers | Where-Object { [string]$_.image -like '*/si-updater*' }).Count } | ForEach-Object { [string]$_.name })
        Set-CaseVersion $case $From; Set-CaseVersion $case $From $case.Updater
        if ($Dirty) {   # what 3.1.112 - 3.1.114 left when they stopped after the import: the rows, no finished record
            foreach ($n in 'SI_ObjectMap_DcrName', 'SI_RunHealth_DcrName', 'SI_AssetProperties_DcrName') { $null = Invoke-CaseSql $db "EXEC cfg.SettingSet @Name = N'$n', @Scope = N'solution', @ValueJson = N'""dcr-of-this-install""', @ChangedBy = N'data-move (import)';" }
        }
        $case
    }
    function script:Set-CaseVersion($Case, [string]$Version, [string[]]$Names) {
        foreach ($n in @(if ($Names) { $Names } else { $Case.Engine })) {
            $j = $Case.Arm[$n]; if (-not $j.tags) { $j | Add-Member -NotePropertyName tags -NotePropertyValue ([pscustomobject]@{}) -Force }; $j.tags | Add-Member -NotePropertyName 'invardia-code-version' -NotePropertyValue $Version -Force
            foreach ($c in @($j.properties.template.containers)) { $c.image = $c.image -replace ':v?[0-9.]+-', (':v{0}-' -f $Version) }
        }
    }
    function script:Get-CaseStore($Case) {
        $fn = ${function:Invoke-CaseSql}; $c = $Case
        [pscustomobject]@{ Name = $Case.Db; Invoke = {
            param($Sql, $Params, $Mode)
            if ($c.Dead) { throw 'the updater is gone' }
            $isWrite = $Sql -match '(?is)\b(INSERT|UPDATE|DELETE|MERGE)\s+(INTO\s+|FROM\s+)?cfg\.|\bEXEC\s+cfg\.'
            $nm = if ($Params -and @($Params.Keys) -contains 'Name') { [string]$Params['Name'] } else { '' }
            $act = if ($Params -and @($Params.Keys) -contains 'Action') { [string]$Params['Action'] } else { '' }
            if ($isWrite) { $c.Writes.Add([pscustomobject]@{ Sql = $Sql; Name = $nm; Action = $act }) }
            $hit = $isWrite -and $c.At -and $Sql -match ('(?is)' + $c.At.Sql) -and (-not $c.At.Param -or $c.At.Param -eq $nm)
            if ($hit) { $c.Hits++ }
            if ($hit -and $c.Event -eq 'fails') { throw 'the database refused the statement' }
            $r = & $fn $c.Db $Sql $Params $c.As
            if ($hit -and $c.Event -eq 'stopped') { $c.Dead = $true; throw 'the updater is gone' }
            if ($Mode -ne 'nonquery') { $r }
        }.GetNewClosure() }
    }
    function script:Get-CaseSeams($Case) {
        $c = $Case
        @{ ListJobs = { if ($c.Dead) { throw 'the updater is gone' }; @($c.Arm.Values | ForEach-Object { $_ | ConvertTo-Json -Depth 30 | ConvertFrom-Json }) }.GetNewClosure()
           PatchJob = { param($Name, $Body) if ($c.Dead) { throw 'the updater is gone' }
                        if ($c.PatchStatus -ne 200) { return [pscustomobject]@{ Status = $c.PatchStatus; Body = 'refused' } }
                        $c.Arm[$Name].properties.template = ($Body | ConvertFrom-Json).properties.template; [pscustomobject]@{ Status = 200; Body = '' } }.GetNewClosure()
           Sleep = { param($s) }; Log = { param($m) $c.Log.Add([string]$m) }.GetNewClosure(); RgTag = { '' } }
    }
    function script:Invoke-Case1d($Case) {
        Invoke-SIDataMovePreRoll -Seams (Get-CaseSeams $Case) -Store (Get-CaseStore $Case) -Catalog $script:Catalog -Retired $script:Retired -Root $script:SIRoot `
            -Release $Case.To -EngineJobs $Case.Engine -Default $script:Default -Reads $script:TreeReads -Apply
    }
    # the update script's call right after the roll; then the updater moves itself and the post-roll run follows in its own code
    # (-Script: only the script's part, the updater still on the from-version)
    function script:Invoke-CaseLate($Case, [switch]$Script) {
        if (-not (Get-Command -Name Invoke-SIDataMoveLateRows -ErrorAction SilentlyContinue)) { return }
        $p = @{ Seams = (Get-CaseSeams $Case); Store = (Get-CaseStore $Case); Catalog = $script:Catalog; Release = $Case.To }
        Invoke-SIDataMoveLateRows @p
        if ($Script) { return }
        if (@($Case.Engine | Where-Object { [string]$Case.Arm[$_].tags.'invardia-code-version' -ne $Case.To }).Count -eq 0) { Set-CaseVersion $Case $Case.To $Case.Updater }
        Invoke-SIDataMoveLateRows @p -OwnUpdater
    }
    # one attempt of the update as setup\Invoke-SIContainerUpdate.ps1 runs it: 1d, (build), the roll, the late rows
    function script:Invoke-CaseUpdate($Case, $At = $null, [string]$Event = '', [string]$Phase = 'pre') {
        $Case.Dead = $false; $Case.At = $null; $Case.Event = $Event; $Case.Hits = 0
        if ($Phase -ne 'post') { $Case.At = $At }
        $r = Invoke-Case1d $Case
        if ($r.Hold -or $Case.Dead) { $Case.Dead = $false; $Case.At = $null; return $r }
        Set-CaseVersion $Case $Case.To
        if ($Phase -eq 'post') { $Case.At = $At }
        $null = Invoke-CaseLate $Case
        $Case.Dead = $false; $Case.At = $null
        $r
    }
    function script:Undo-CaseUpdate($Case) {   # the release's own updater goes back to the from-version (SI-UpdaterInvardia.ps1)
        $r = if (Get-Command -Name Invoke-SIDataMoveTakeBackForRollback -ErrorAction SilentlyContinue) { Invoke-SIDataMoveTakeBackForRollback -Store (Get-CaseStore $Case) -TargetVersion $Case.From -Log { param($m) $Case.Log.Add([string]$m) } }
        Set-CaseVersion $Case $Case.From; Set-CaseVersion $Case $Case.From $Case.Updater
        $r
    }
    function script:Get-CaseRows($Case) { @(Invoke-CaseSql $Case.Db 'SELECT Name, Scope, ValueJson, KeyVaultSecretName, UpdatedBy FROM cfg.Setting;' | ForEach-Object { $_ }) }
    function script:Get-CaseState($Case) { $v = @(Invoke-CaseSql $Case.Db "SELECT Value FROM cfg.InstallState WHERE Name = N'DataMove';" | ForEach-Object { $_ })[0]; if ($v) { $v.Value | ConvertFrom-Json } }
    function script:Get-CaseHeld($Case) { $s = Get-CaseState $Case; if ($s -and $s.PSObject.Properties['heldRows']) { @($s.heldRows | Where-Object { $_ }) } else { @() } }
    # EVERY engine job starts: the rows, read by the real reader of the version each job runs
    function script:Assert-JobsStart($Case, [string]$When) {
        $rows = @(Get-CaseRows $Case)
        foreach ($v in @($Case.Engine | ForEach-Object { [string]$Case.Arm[$_].tags.'invardia-code-version' } | Sort-Object -Unique)) {
            Get-Refusals $v $rows | Should -BeNullOrEmpty -Because "$When -- a job of $v must start"
        }
        @($rows | Where-Object { $_.Name -eq 'AI_MaxAttempts' -and $_.ValueJson -eq '7' -and $_.UpdatedBy -eq 'a person' }).Count | Should -Be 1 -Because "$When -- the customer's own row stays as it is"
    }
    $script:NewNames = 'SI_ObjectMap_DcrName', 'SI_RunHealth_DcrName', 'SI_AssetProperties_DcrName', 'SI_Updater_Source'
    function script:Assert-Finished($Case, [string]$When) {
        $have = @(Get-CaseRows $Case | ForEach-Object { $_.Name })
        foreach ($n in $script:NewNames) { $have | Should -Contain $n -Because "$When -- every value of the jobs is in the settings" }
        @(Get-CaseHeld $Case).Count | Should -Be 0 -Because "$When -- nothing waits any more"
        (Get-CaseState $Case).state | Should -Be 'done'
    }
}

AfterAll { foreach ($d in $script:Dbs) { try { $null = Invoke-CaseSql 'master' "ALTER DATABASE [$d] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$d];" } catch { } } }

Describe 'the frozen list of names an earlier release refuses (pure)' -Tag 'database' {
    It 'is exactly what this release''s catalogue has and 3.1.111''s has not -- a setting added later goes into a NEW row of the list' {
        $old = Get-OldReader '3.1.111'
        $known = @($old.Settings | ForEach-Object { $_.name }) + @($old.Retired)
        $diff = @(@($script:Catalog | ForEach-Object { [string]$_.name }) + $script:Retired | Where-Object { $known -notcontains $_ } | Sort-Object -Unique)
        $frozen = @($script:SIDataMoveUnknownNames | ForEach-Object { $_.Names } | Sort-Object -Unique)
        @($diff | Where-Object { $frozen -notcontains $_ }) | Should -BeNullOrEmpty -Because 'a new setting needs a row { Before = <the release that adds it>; Names } in $script:SIDataMoveUnknownNames (SI-UpdaterDataMove.ps1): the jobs of the release before it stop on its row'
        @($frozen | Where-Object { $diff -notcontains $_ }) | Should -BeNullOrEmpty -Because 'every name of the list is a setting (or a retired one) the release does not know'
        @(@($script:SIDataMoveUnknownNames | Where-Object { $_.Before -eq '3.1.112' })[0].Names).Count | Should -Be 111 -Because 'the row of a released version never changes'
    }
    It 'a setting both releases know keeps the rules the earlier reader checks (only NAMES are refused)' {
        $new = @{}; foreach ($s in $script:Catalog) { $new[[string]$s.name] = $s }
        $changed = foreach ($o in (Get-OldReader '3.1.111').Settings) {
            $n = $new[[string]$o.name]; if (-not $n) { continue }
            foreach ($k in 'type', 'secret', 'min', 'max', 'values', 'pattern') {
                $a = ConvertTo-Json -InputObject $(if ($o.PSObject.Properties[$k]) { $o.$k } else { $null }) -Compress
                $b = ConvertTo-Json -InputObject $(if ($n.PSObject.Properties[$k]) { $n.$k } else { $null }) -Compress
                if ($a -cne $b) { '{0}.{1}: {2} -> {3}' -f $o.name, $k, $a, $b }
            }
        }
        @($changed) | Should -BeNullOrEmpty -Because 'a value the earlier release refuses needs the same care as a name it does not know'
    }
    It 'the frozen reader is the release''s own (compared with a fresh extract where the clone has the tag)' {
        $null = git -C $script:SIRoot rev-parse -q --verify 'refs/tags/SecurityInsight-v3.1.111^{commit}' 2>$null
        if ($LASTEXITCODE) { Set-ItResult -Skipped -Because 'this clone has no tag SecurityInsight-v3.1.111'; return }
        $out = Join-Path $TestDrive 'reader'
        $null = & (Join-Path $script:Fixtures 'New-OldReaderFixture.ps1') -Version '3.1.111' -OutDir $out
        foreach ($f in 'reader.ps1.txt', 'catalog.json', 'schema.sql.txt', 'writers.ps1.txt', 'web-writes.json') { [IO.File]::ReadAllText((Join-Path $out $f)).Replace("`r", '') | Should -Be ([IO.File]::ReadAllText([IO.Path]::Combine($script:Fixtures, 'reader-3.1.111', $f)).Replace("`r", '')) }
    }
    It 'the version of a job: its mark and its image, the older one; not readable = every name is refused' {
        $job = { param($mark, $img) [pscustomobject]@{ name = 'j'; tags = [pscustomobject]@{ 'invardia-code-version' = $mark }; properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ image = $img }) } } } }
        Get-SIDataMoveJobVersion -Job (& $job '3.1.111' 'r.azurecr.io/si-orchestrator:v3.1.111-abc') | Should -Be '3.1.111'
        Get-SIDataMoveJobVersion -Job (& $job '3.1.115' 'r.azurecr.io/si-orchestrator:v3.1.111-abc') | Should -Be '3.1.111'
        Get-SIDataMoveJobVersion -Job (& $job '3.1.115.2' 'r.azurecr.io/si-orchestrator@sha256:00') | Should -Be '3.1.115'
        Get-SIDataMoveJobVersion -Job (& $job '' 'r.azurecr.io/si-orchestrator@sha256:00') | Should -Be ''
        @(Get-SIDataMoveRefusedNames -Versions @('3.1.115', '')).Count | Should -Be 120
        @(Get-SIDataMoveRefusedNames -Versions @('3.1.112', '3.1.115')).Count | Should -Be 9 -Because 'the four names of 3.1.122 and the five of 3.1.128 came after them'
        @(Get-SIDataMoveRefusedNames -Versions @('3.1.128')).Count | Should -Be 0 -Because 'it knows every name'
        @(Get-SIDataMoveRefusedNames -Versions @()).Count | Should -Be 0 -Because 'no engine job: nobody refuses anything'
        @(Get-SIDataMoveRefusedNames -Versions @('3.1.115', '3.1.111')) | Should -Contain 'SI_RunHealth_DcrName'
    }
    It 'every job that runs the engines'' reader counts, whatever registry its image comes from; the web app, MCP and updater never refuse a row' {
        $job = { param($img) [pscustomobject]@{ name = 'j'; tags = $null; properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ image = $img }) } } } }
        $v = @(Get-SIDataMoveReaderVersions -Jobs @((& $job 'a.azurecr.io/si-orchestrator:v3.1.115-a'), (& $job 'other.azurecr.io/si-orchestrator:v3.1.111-b'), (& $job 'a.azurecr.io/si-orchestrator@sha256:1'), (& $job 'a.azurecr.io/si-updater:v3.1.90-c')))
        ($v -join ',') | Should -Be '3.1.115,3.1.111,'
        # the strict reader is called by the two engine entry points only, and both are in the si-orchestrator image
        $callers = @(Get-ChildItem -LiteralPath (Join-Path $script:SIRoot 'container'), (Join-Path $script:SIRoot 'engine') -Recurse -File -Filter '*.ps1' | Where-Object { [IO.File]::ReadAllText($_.FullName) -match '(?m)^[^#\r\n]*=\s*Invoke-SIProSettingsLayer\b' } | ForEach-Object { $_.Name } | Sort-Object)
        ($callers -join ',') | Should -Be 'Start-RiskAnalysisInContainer.ps1,Start-SIInContainer.ps1'
        @($script:SIDataMoveUnknownNames | ForEach-Object { $_.Names } | Where-Object { Test-SIDataMoveSecretName -Name $_ }) | Should -BeNullOrEmpty -Because 'no waiting row is a secret by its name'
    }
    It 'which updater may meet the written rows: 3.1.115 or later, by its mark and its image; not known = no; no updater job = yes' {
        $job = { param($mark, $img) [pscustomobject]@{ name = 'j'; tags = [pscustomobject]@{ 'invardia-code-version' = $mark }; properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ image = $img }) } } } }
        Test-SIDataMoveUpdaterTakesBack -Jobs @((& $job '3.1.115' 'r.azurecr.io/si-updater:v3.1.115-a')) | Should -BeTrue
        Test-SIDataMoveUpdaterTakesBack -Jobs @((& $job '3.1.115' 'r.azurecr.io/si-updater:v3.1.115-a'), (& $job '' 'r.azurecr.io/si-updater:v3.1.111-a')) | Should -BeFalse
        Test-SIDataMoveUpdaterTakesBack -Jobs @((& $job '' 'r.azurecr.io/si-updater@sha256:1')) | Should -BeFalse
        Test-SIDataMoveUpdaterTakesBack -Jobs @((& $job '3.1.115' 'r.azurecr.io/si-orchestrator:v3.1.115-a')) | Should -BeTrue
    }
    It 'the real 3.1.111 reader refuses such a row (the finding), and takes the rows it knows' {
        Get-Refusals '3.1.111' @([pscustomobject]@{ Name = 'SI_RunHealth_DcrName'; Scope = 'solution'; ValueJson = '"x"'; KeyVaultSecretName = $null }) | Should -Match 'SI_RunHealth_DcrName \(solution\): not a known setting'
        Get-Refusals '3.1.111' @([pscustomobject]@{ Name = 'AI_MaxAttempts'; Scope = 'solution'; ValueJson = '3'; KeyVaultSecretName = $null }) | Should -BeNullOrEmpty
    }
}

Describe 'wiring: where the late rows and the take-back sit' {
    BeforeAll {
        $script:Upd = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup/Invoke-SIContainerUpdate.ps1'))
        $script:Inv = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container/updater/_shared/SI-UpdaterInvardia.ps1'))
    }
    It 'the late rows: after the roll read back, before the updater moves itself; and in the nightly size pass' {
        $iLate = $script:Upd.LastIndexOf('Invoke-SIUpdateDataMoveLate')
        $iLate | Should -BeGreaterThan $script:Upd.IndexOf("Step '5. ROLLBACK'")
        $iLate | Should -BeLessThan $script:Upd.LastIndexOf('Invoke-SIUpdateSelfMove')
        $i = $script:Upd.IndexOf("Info 'sizes: the code is current -- the SQL database")
        $script:Upd.Substring($i, 500) | Should -Match 'Invoke-SIUpdateDataMoveLate'
    }
    It 'the values still kept back apply in the same run (the updater''s own switches)' {
        $i = $script:Upd.IndexOf('Read-SIUpdateGlobals -Again')
        $script:Upd.Substring($i, 900) | Should -Match 'Add-SIUpdateHeldSettings'
    }
    It 'a rollback takes them back BEFORE the roll, and stops when it cannot' {
        $i = $script:Inv.IndexOf('Invoke-SIDataMoveTakeBackForRollback -Store $Store')
        $i | Should -BeGreaterThan 0
        $i | Should -BeLessThan $script:Inv.IndexOf('$roll = Invoke-SIUpdaterRoll')
        $script:Inv.Substring($i, 900) | Should -Match 'return 0'
    }
}

Describe 'the update matrix: <From> -> <To>' -Skip:(-not $script:HasSql) -ForEach $script:UpdateCases {
    It 'COMPLETE: every statement the update writes to the database is a row of the table, in the order the code writes them' {
        $case = New-Case -From $From -To $To -Jobs $Jobs -Dirty
        $r = Invoke-Case1d $case
        (@($r.Differences | ForEach-Object { '{0} ({1}): {2}' -f $_.Name, $_.Scope, $_.Why }) -join "`n") | Should -BeNullOrEmpty
        $r.Hold | Should -BeFalse -Because $r.Text
        $pre = $case.Writes.Count
        Set-CaseVersion $case $case.To
        $null = Invoke-CaseLate $case
        $last = -1
        $at = 0
        foreach ($s in $Steps) {
            $from0 = if ($s.Phase -eq 'post') { $pre } else { 0 }
            $hit = -1
            for ($i = [Math]::Max($from0, 0); $i -lt $case.Writes.Count; $i++) { if ($i -gt $last -and $case.Writes[$i].Sql -match ('(?is)' + $s.Sql) -and (-not $s.Param -or $s.Param -eq $case.Writes[$i].Name)) { $hit = $i; break } }
            $hit | Should -BeGreaterThan $last -Because "'$($s.Step)' is written after the step before it"
            $last = $hit; $at++
        }
        foreach ($w in $case.Writes) {
            @($Steps | Where-Object { $w.Sql -match ('(?is)' + $_.Sql) -and (-not $_.Param -or $_.Param -eq $w.Name) }).Count | Should -BeGreaterThan 0 -Because "the update writes this and no row of `$Steps names it: $($w.Sql)"
        }
    }
}

Describe 'the update matrix: something happens at a step' -Skip:(-not $script:HasSql) {
    It '<From> -> <To>, <Event> at "<Step>": every job starts; the next attempt finishes; a rollback to <From> starts' -ForEach $script:Matrix {
        $case = New-Case -From $From -To $To -Jobs $Jobs -Dirty:($Phase -eq 'dirty')
        $null = Invoke-CaseUpdate $case -At @{ Sql = $Sql; Param = $Param } -Event $Event -Phase $Phase
        $case.Hits | Should -BeGreaterThan 0 -Because 'the case happened'
        if ($Phase -eq 'dirty' -and $Event -eq 'fails') {
            # the attempt that could not take the rows out is held and says so; the next one does it
            (Get-CaseRows $case | Where-Object { $_.Name -eq 'SI_ObjectMap_DcrName' }).ValueJson | Should -Be '"dcr-of-this-install"' -Because 'nothing is lost'
        } elseif ($Phase -eq 'dirty') {
            (@(Get-CaseRows $case | ForEach-Object { $_.Name }) + @(Get-CaseHeld $case | ForEach-Object { $_.n })) | Should -Contain 'SI_ObjectMap_DcrName' -Because 'the value is in the settings or in the record, never lost'
        } else { Assert-JobsStart $case "after the $Event attempt" }
        $r = Invoke-CaseUpdate $case
        $r.Hold | Should -BeFalse -Because $r.Text
        Assert-JobsStart $case 'after the next attempt'
        Assert-Finished $case 'after the next attempt'
        if ($Phase -eq 'dirty') { (Get-CaseRows $case | Where-Object { $_.Name -eq 'SI_ObjectMap_DcrName' }).ValueJson | Should -Be '"dcr-of-this-install"' -Because 'the value an earlier attempt imported is the one that comes back' }
        $null = Undo-CaseUpdate $case
        Assert-JobsStart $case "after the rollback to $From"
    }
}

Describe 'a waiting row is checked before anybody uses it (pure)' {
    BeforeAll { $script:ByName = @{}; foreach ($s in $script:Catalog) { $script:ByName[[string]$s.name] = $s } }
    It 'passes: a name of the list, this release''s own setting, a valid scope and value' {
        foreach ($s in 'solution', 'engine:endpoint') { Get-SIWaitingSettingProblem -Row ([pscustomobject]@{ n = 'SI_RunHealth_DcrName'; s = $s; v = '"dcr-x"'; k = $null }) -ByName $script:ByName | Should -Be '' }
        Get-SIWaitingSettingProblem -Row ([pscustomobject]@{ n = 'SI_Correlation_BatchRows'; s = 'solution'; v = '3000'; k = $null }) -ByName $script:ByName | Should -Be ''
        Get-SIWaitingSettingProblem -Row ([pscustomobject]@{ n = 'DedupeKeyCandidates'; s = 'solution'; v = '["DeviceId"]'; k = $null }) -ByName $script:ByName | Should -Be ''
    }
    It 'refused: <Why>' -ForEach @(
        @{ Why = 'a setting that never waits'; Row = @{ n = 'AI_MaxAttempts'; s = 'solution'; v = '7' } }
        @{ Why = 'a name of a later release'; Row = @{ n = 'SI_OfALaterRelease'; s = 'solution'; v = '1' } }
        @{ Why = 'a name this release retired'; Row = @{ n = 'SI_SchemaAuditRowCap'; s = 'solution'; v = '1' } }
        @{ Why = 'a scope that is none'; Row = @{ n = 'SI_CiParallel'; s = 'everything'; v = '3' } }
        @{ Why = 'a value of the wrong type'; Row = @{ n = 'SI_Correlation_BatchRows'; s = 'solution'; v = '"many"' } }
        @{ Why = 'a value that is no JSON'; Row = @{ n = 'SI_CiParallel'; s = 'solution'; v = '{' } }
        @{ Why = 'no value'; Row = @{ n = 'SI_CiParallel'; s = 'solution'; v = $null } }
        @{ Why = 'a Key Vault name on a setting that is no secret'; Row = @{ n = 'SI_CiParallel'; s = 'solution'; v = $null; k = 'SI-Other' } }
    ) {
        $why = Get-SIWaitingSettingProblem -Row ([pscustomobject]$Row) -ByName $script:ByName
        $why | Should -Not -BeNullOrEmpty
        if ($Row.v -eq '"many"') { $why | Should -Not -Match 'many' -Because 'the value is never in the log' }
    }
}

Describe 'the record is the updater''s own, and what does not belong in it is never used' -Skip:(-not $script:HasSql) {
    BeforeAll {
        $script:Bad = @(
            [ordered]@{ n = 'AI_MaxAttempts'; s = 'solution'; v = '99'; k = $null; by = 'x'; at = ''; why = ''; ap = $null; p = 1 }
            [ordered]@{ n = 'SI_CiParallel'; s = 'everything'; v = '3'; k = $null; by = 'x'; at = ''; why = ''; ap = $null; p = 1 }
            [ordered]@{ n = 'SI_Correlation_BatchRows'; s = 'solution'; v = '"many"'; k = $null; by = 'x'; at = ''; why = ''; ap = $null; p = 1 }
            [ordered]@{ n = 'SI_OfALaterRelease'; s = 'solution'; v = '1'; k = $null; by = 'x'; at = ''; why = ''; ap = $null; p = 1 })
        $script:AsHash = { param($Db) $fn = ${function:Invoke-CaseSql}; { param($Sql, $P, $Mode) foreach ($r in @(& $fn $Db $Sql $P | ForEach-Object { $_ })) { $h = @{}; foreach ($x in $r.PSObject.Properties) { $h[$x.Name] = $x.Value }; $h } }.GetNewClosure() }
    }
    It 'a record from before the database kept it for the updater is started over by the schema; the update then moves the jobs'' values as always' {
        $case = New-Case
        Set-CaseOldTrigger $case -Fresh
        Set-CaseRecord $case @([ordered]@{ n = 'SI_RunHealth_DcrName'; s = 'solution'; v = '"not-ours"'; k = $null; by = 'x'; at = ''; why = ''; ap = $null; p = 1 }) 'done'
        Invoke-CaseSchema $case
        @(Get-CaseHeld $case).Count | Should -Be 0; (Get-CaseState $case).PSObject.Properties['state'] | Should -BeNullOrEmpty
        (Invoke-CaseUpdate $case).Hold | Should -BeFalse
        @(Get-CaseRows $case | Where-Object { $_.ValueJson -eq '"not-ours"' }).Count | Should -Be 0
        Assert-Finished $case 'after the update'
    }
    It 'the update''s own record stays when the schema is applied again -- also after a rollback applied the earlier release''s schema, a person''s row included' {
        $case = New-Case
        $null = Invoke-Case1d $case; $n = @(Get-CaseHeld $case).Count; $n | Should -BeGreaterThan 0
        Invoke-CaseSchema $case; @(Get-CaseHeld $case).Count | Should -Be $n
        # the trigger of 3.1.112 - 3.1.114 names the record; the second one does not exist there yet
        $null = Invoke-CaseSql $case.Db 'DROP TRIGGER cfg.TR_InstallState_DataMove;'
        Invoke-CaseSchema $case; @(Get-CaseHeld $case).Count | Should -Be $n
        $null = Invoke-CaseUpdate $case
        $null = Invoke-CaseSql $case.Db "EXEC cfg.SettingSet @Name = N'SI_CiParallel', @Scope = N'solution', @ValueJson = N'""3""', @ChangedBy = N'person@example.com';"
        (Undo-CaseUpdate $case).Ok | Should -BeTrue
        Set-CaseOldTrigger $case
        $null = Invoke-CaseSql $case.Db "IF DATABASE_PRINCIPAL_ID(N'si_engine') IS NULL CREATE ROLE si_engine;"
        $null = Invoke-CaseSql $case.Db "CREATE USER siengine WITHOUT LOGIN; ALTER ROLE si_engine ADD MEMBER siengine; GRANT SELECT, INSERT, UPDATE, DELETE ON SCHEMA::cfg TO siengine;"
        { Invoke-CaseSql $case.Db "UPDATE cfg.InstallState SET Value = N'{}' WHERE Name = N'DataMove';" @{} 'siengine' } | Should -Throw -Because 'the record stays the updater''s own on the earlier release too'
        Invoke-CaseSchema $case
        @(Get-CaseHeld $case | Where-Object { $_.n -eq 'SI_CiParallel' -and $_.p }).Count | Should -Be 1
        $null = Invoke-CaseUpdate $case
        (Get-CaseRows $case | Where-Object { $_.Name -eq 'SI_CiParallel' }).ValueJson | Should -Be '"3"'
        # nobody but the updater writes, changes or removes it
        foreach ($q in "UPDATE cfg.InstallState SET Value = N'{}' WHERE Name = N'DataMove';", "DELETE cfg.InstallState WHERE Name = N'DataMove';", "UPDATE cfg.InstallState SET Name = N'Other' WHERE Name = N'DataMove';") { { Invoke-CaseSql $case.Db $q @{} 'siengine' } | Should -Throw }
        $null = Invoke-CaseSql $case.Db "DELETE cfg.InstallState WHERE Name = N'DataMove';"
        { Invoke-CaseSql $case.Db "INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'DataMove', N'{}', N'x');" @{} 'siengine' } | Should -Throw
    }
    It 'the schema''s one change of the record touches that row only, only once, and nothing when there is no record' {
        $all = { ConvertTo-Json -InputObject @(Invoke-CaseSql $case.Db "SELECT Name, Value, [Version], CONVERT(nvarchar(30), UpdatedAt, 126) AS UpdatedAt, UpdatedBy FROM cfg.InstallState$($args[0]) ORDER BY Name;" | ForEach-Object { $_ }) -Depth 3 -Compress }
        # every write of a row, also one that leaves the same value: counted by a trigger of the test
        $count = { $null = Invoke-CaseSql $case.Db 'CREATE TABLE dbo.CaseWrites (N INT NOT NULL);'; $null = Invoke-CaseSql $case.Db 'CREATE TRIGGER cfg.TR_CaseWrites ON cfg.InstallState AFTER INSERT, UPDATE, DELETE AS BEGIN SET NOCOUNT ON; INSERT dbo.CaseWrites SELECT CASE WHEN (SELECT COUNT(*) FROM inserted) > (SELECT COUNT(*) FROM deleted) THEN (SELECT COUNT(*) FROM inserted) ELSE (SELECT COUNT(*) FROM deleted) END; END' }
        $ver = { @(Invoke-CaseSql $case.Db 'SELECT ISNULL(SUM(N), 0) AS N FROM dbo.CaseWrites;' | ForEach-Object { $_ })[0].N }
        $row = @([ordered]@{ n = 'SI_RunHealth_DcrName'; s = 'solution'; v = '"x"'; k = $null; by = 'x'; at = ''; why = ''; ap = $null; p = 1 })
        # the record and the earlier trigger: emptied, every other row as it was; a second run changes nothing
        $case = New-Case
        $null = Invoke-CaseSql $case.Db "INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'DataMoveOther', N'{""heldRows"":[1]}', N't'), (N'Empty', N'{}', N't');"
        Set-CaseOldTrigger $case -Fresh; Set-CaseRecord $case $row
        & $count; $rest = " WHERE Name <> N'DataMove'"; $others = & $all $rest; $n = & $ver
        Invoke-CaseSchema $case
        (@(Invoke-CaseSql $case.Db "SELECT Value FROM cfg.InstallState WHERE Name = N'DataMove';" | ForEach-Object { $_ })[0].Value) | Should -Be '{}'
        & $all $rest | Should -BeExactly $others
        & $ver | Should -Be ($n + 1) -Because 'one row was written, once'
        $after = & $all ''
        Invoke-CaseSchema $case
        & $all '' | Should -BeExactly $after; & $ver | Should -Be ($n + 1)
        # the record and a trigger that names it (3.1.112 - 3.1.114): untouched
        $case = New-Case; Set-CaseRecord $case $row
        $null = Invoke-CaseSql $case.Db 'DROP TRIGGER cfg.TR_InstallState_DataMove;'; & $count
        $before = & $all ''; $n = & $ver
        Invoke-CaseSchema $case
        & $all '' | Should -BeExactly $before; & $ver | Should -Be $n
        # no record, the earlier trigger: nothing is written
        $case = New-Case; Set-CaseOldTrigger $case -Fresh; & $count
        $before = & $all ''; $n = & $ver
        Invoke-CaseSchema $case
        & $all '' | Should -BeExactly $before; & $ver | Should -Be $n; $before | Should -Not -Match '"DataMove"'
    }
    It 'a trigger whose text cannot be read stops the schema' {
        $case = New-Case
        $null = Invoke-CaseSql $case.Db 'DROP TRIGGER cfg.TR_InstallState_DataMove; DROP TRIGGER cfg.TR_InstallState_UpdaterRows;'
        $null = Invoke-CaseSql $case.Db 'CREATE TRIGGER cfg.TR_InstallState_UpdaterRows ON cfg.InstallState WITH ENCRYPTION AFTER INSERT AS RETURN;'
        { Invoke-CaseSchema $case } | Should -Throw '*cannot be read*'
    }
    It 'step 1d holds the update when this release''s schema is not there yet, and writes nothing' {
        $case = New-Case
        Set-CaseOldTrigger $case -Fresh
        $r = Invoke-Case1d $case
        $r.Hold | Should -BeTrue; $r.Code | Should -Be 'si-upd-0829'
        $case.Writes.Count | Should -Be 0
        Assert-JobsStart $case 'held'
    }
    It 'rows that do not pass are named, never written at step 1d or after the roll, never a value of a job or of the updater -- and stay in the record' {
        $case = New-Case
        Set-CaseRecord $case $script:Bad
        # a job of this release: it starts, and none of them is a value
        $said = @(Read-SIProHeldSettings -Store (Get-CaseStore $case) -Catalog $script:Catalog 6>&1)
        @($said | Where-Object { $_ -isnot [System.Management.Automation.InformationRecord] }).Count | Should -Be 0
        foreach ($b in $script:Bad) { "$said" | Should -Match $b.n }
        . (Join-Path $script:SIRoot 'engine/_shared/SI-ProAutomation.ps1')
        $us = Read-SIProSolutionSettings -Invoke (& $script:AsHash $case.Db)
        $us.Ok | Should -BeTrue -Because $us.Error
        $us.Values['AI_MaxAttempts'] | Should -Be 7; foreach ($n in 'SI_CiParallel', 'SI_Correlation_BatchRows', 'SI_OfALaterRelease') { $us.Values.ContainsKey($n) | Should -BeFalse }
        (Invoke-CaseUpdate $case).Hold | Should -BeFalse
        Assert-JobsStart $case 'after the update'
        foreach ($b in $script:Bad) { ($case.Log -join "`n") | Should -Match ('{0} \({1}\) is in the move' -f $b.n, $b.s) }
        ($case.Log -join "`n") | Should -Not -Match '"many"'
        $rows = @(Get-CaseRows $case)
        @($rows | Where-Object { $_.Scope -eq 'everything' -or $_.ValueJson -in '99', '"many"' -or $_.Name -eq 'SI_OfALaterRelease' }).Count | Should -Be 0
        foreach ($n in $script:NewNames) { @($rows | ForEach-Object { $_.Name }) | Should -Contain $n }
        @(Get-CaseHeld $case | Where-Object { $_.n -eq 'SI_OfALaterRelease' }).Count | Should -Be 1 -Because 'another release may still need it'
    }
    It 'a record that is damaged stops every reader: the engines, the updater and step 1d' {
        $case = New-Case
        $null = Invoke-CaseSql $case.Db "INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'DataMove', N'{""heldRows"":[{""n"":', N't');"
        { Read-SIProHeldSettings -Store (Get-CaseStore $case) -Catalog $script:Catalog } | Should -Throw
        . (Join-Path $script:SIRoot 'engine/_shared/SI-ProAutomation.ps1')
        $us = Read-SIProSolutionSettings -Invoke (& $script:AsHash $case.Db)
        $us.Ok | Should -BeFalse; $us.Error | Should -Match 'JSON|deserializ'
        $r = Invoke-Case1d $case; $r.Hold | Should -BeTrue; $r.Code | Should -Be 'si-upd-0829'
    }
    It 'an install without a record: every reader goes on with the settings alone' {
        $case = New-Case
        @(Read-SIProHeldSettings -Store (Get-CaseStore $case) -Catalog $script:Catalog).Count | Should -Be 0
        . (Join-Path $script:SIRoot 'engine/_shared/SI-ProAutomation.ps1')
        $us = Read-SIProSolutionSettings -Invoke (& $script:AsHash $case.Db)
        $us.Ok | Should -BeTrue -Because $us.Error; $us.Values['AI_MaxAttempts'] | Should -Be 7
    }
    It 'no record, <Name>: the update script reads the same settings as without the waiting values; the late write and the edition alert do nothing' -ForEach @(
        @{ Name = 'a new install'; Schema = 'sql/si-pro-settings.sql'; Old = $false }
        @{ Name = 'the first update of an install on 3.1.111'; Schema = 'tests/fixtures/data-move/reader-3.1.111/schema.sql.txt'; Old = $true }
    ) {
        $case = New-Case -Schema $Schema
        $has = @(Invoke-CaseSql $case.Db "SELECT CASE WHEN OBJECT_ID(N'cfg.TR_InstallState_DataMove') IS NULL THEN 0 ELSE 1 END AS T;" | ForEach-Object { $_ })[0].T
        $has | Should -Be $(if ($Old) { 0 } else { 1 }) -Because 'this is the schema of the case'
        # a setting the update script itself decides with
        Set-CaseSetting $case.Db 'SI_Bootstrap_WebAppCpu' '2'
        # the script's OWN functions and name lists
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup/Invoke-SIContainerUpdate.ps1'))
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
        foreach ($n in 'ConvertFrom-SIUpdateSettingJson', 'Get-SIUpdateTestSettings', 'Get-SIUpdateSetting', 'Get-SIUpdateSettingValue', 'Read-SIUpdateGlobals', 'Add-SIUpdateHeldSettings') {
            $f = $ast.Find({ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }.GetNewClosure(), $true)
            $f | Should -Not -BeNullOrEmpty -Because "the update script has $n"
            . ([scriptblock]::Create($f.Extent.Text))
        }
        foreach ($as in @($ast.FindAll({ param($x) $x -is [System.Management.Automation.Language.AssignmentStatementAst] -and $x.Left.Extent.Text -in '$script:SIUpdateProSettingNames', '$script:SIUpdateGlobalNames' }, $true))) { . ([scriptblock]::Create($as.Extent.Text)) }
        $solRoot = $script:SIRoot; $globals = @{}
        $script:SIUpdateProSettings = $null; $script:SIUpdateProSettingsRaw = @{}; $script:SIUpdateRecordedEdition = ''; $script:SIUpdateSettingsError = ''
        $seen = { $o = [ordered]@{ error = "$script:SIUpdateSettingsError"; edition = "$script:SIUpdateRecordedEdition" }
                  foreach ($t in @(@('s', $script:SIUpdateProSettings), @('r', $script:SIUpdateProSettingsRaw), @('g', $globals))) { foreach ($k in @($t[1].Keys | Sort-Object)) { $o[$t[0] + ':' + $k] = $t[1][$k] } }
                  ConvertTo-Json -InputObject $o -Depth 5 -Compress }
        $global:SI_UpdateTestSettings = @{}
        try {
            foreach ($r in @(Get-CaseRows $case)) { if ($r.Scope -eq 'solution') { $global:SI_UpdateTestSettings[[string]$r.Name] = ($r.ValueJson | ConvertFrom-Json) } }
            # step 1b, then the second read after step 1d (-Again)
            foreach ($again in $false, $true) {
                if ($again) { Read-SIUpdateGlobals -Again } else { Read-SIUpdateGlobals }
                $before = & $seen; $before | Should -Match '"g:SI_Bootstrap_WebAppCpu":2'
                $w0 = $case.Writes.Count
                Add-SIUpdateHeldSettings -Store (Get-CaseStore $case)
                $script:SIUpdateSettingsError | Should -Be ''
                & $seen | Should -BeExactly $before -Because 'nothing waits: the update decides with the same settings'
                $case.Writes.Count | Should -Be $w0
            }
            # ---- the late write: the update script's (the updater still old), then the new updater's own run
            $rows0 = ConvertTo-Json -InputObject @(Get-CaseRows $case | Sort-Object Name, Scope) -Depth 4 -Compress
            Set-CaseVersion $case $case.To
            $p = @{ Seams = (Get-CaseSeams $case); Store = (Get-CaseStore $case); Catalog = $script:Catalog; Retired = $script:Retired; Root = $script:SIRoot; Release = $case.To; Reads = $script:TreeReads }
            foreach ($own in $false, $true) {
                $l = Invoke-SIDataMoveLateRows @p -OwnUpdater:$own
                $l.Written | Should -Be 0; $l.Waiting | Should -Be 0
            }
            # ---- the edition alert
            $sent = New-Object System.Collections.Generic.List[string]
            Invoke-SIDataMoveEditionAlert -Store (Get-CaseStore $case) -Send { param($Text, $Code) $sent.Add($Code) } | Should -BeFalse
            $sent.Count | Should -Be 0
            ConvertTo-Json -InputObject @(Get-CaseRows $case | Sort-Object Name, Scope) -Depth 4 -Compress | Should -BeExactly $rows0 -Because 'no setting is written or changed'
            Get-CaseState $case | Should -BeNullOrEmpty -Because 'no record is made'
            foreach ($w in $case.Writes) { $w.Sql | Should -Match 'JSON_MODIFY' -Because 'only the install record is filled from the jobs' }
            ($case.Log -join "`n") | Should -Not -Match 'not written|could not|not filled|Exception|null-valued'
            # the counter-check: a value that DOES wait is handed on by the same call
            $name = @($script:SIUpdateGlobalNames | Where-Object { $n = $_; @($script:SIDataMoveUnknownNames | ForEach-Object { $_.Names }) -contains $n -and @($script:Catalog | Where-Object { $_.name -eq $n -and $_.type -eq 'bool' }).Count })[0]
            $name | Should -Not -BeNullOrEmpty
            Set-CaseRecord $case @([ordered]@{ n = $name; s = 'solution'; v = 'true'; k = $null; by = 'x'; at = ''; why = ''; ap = $null })
            Add-SIUpdateHeldSettings -Store (Get-CaseStore $case)
            $script:SIUpdateSettingsError | Should -Be ''; $globals[$name] | Should -BeTrue
        } finally { Remove-Variable -Name SI_UpdateTestSettings -Scope Global -ErrorAction SilentlyContinue }
    }
    It 'a value changed while the waiting row is written stays: the newer change wins' {
        $case = New-Case
        $null = Invoke-Case1d $case
        Set-CaseVersion $case $case.To; Set-CaseVersion $case $case.To $case.Updater
        Set-CaseRecord $case @([ordered]@{ n = 'SI_CiParallel'; s = 'solution'; v = '"3"'; k = $null; by = 'person@example.com'; at = '2026-12-01T10:00:00'; why = ''; ap = $null; p = 1 })
        $null = Invoke-CaseSql $case.Db "EXEC cfg.SettingSet @Name = N'SI_CiParallel', @Scope = N'solution', @ValueJson = N'""2""', @ChangedBy = N'data-move (import)';"
        # between the read of the settings and the write, a person saves another value
        $st = Get-CaseStore $case; $inner = $st.Invoke; $db = $case.Db; $fn = ${function:Invoke-CaseSql}
        $st.Invoke = { param($Sql, $Params, $Mode) if ($Sql -match 'EXEC cfg\.SettingSet.*@IfAbsent') { $null = & $fn $db "EXEC cfg.SettingSet @Name = N'SI_CiParallel', @Scope = N'solution', @ValueJson = N'""4""', @ChangedBy = N'another person';" }; & $inner $Sql $Params $Mode }.GetNewClosure()
        $null = Invoke-SIDataMoveLateRows -Seams (Get-CaseSeams $case) -Store $st -Catalog $script:Catalog -Release $case.To -OwnUpdater
        $row = @(Get-CaseRows $case | Where-Object { $_.Name -eq 'SI_CiParallel' })[0]
        $row.ValueJson | Should -Be '"4"'; $row.UpdatedBy | Should -Be 'another person'
        ($case.Log -join "`n") | Should -Match 'the newer value stays'
        @(Get-CaseHeld $case).Count | Should -Be 0
    }
    It 'a value that was not copied and that no job carries any more, and a name this release retired, end with a clear line' {
        $case = New-Case
        Set-CaseVersion $case $case.To; Set-CaseVersion $case $case.To $case.Updater
        Set-CaseRecord $case @([ordered]@{ n = 'SI_InvardiaUpdate_BaseUrl'; s = 'engine:endpoint'; v = $null; k = $null; by = 'data-move (import)'; at = ''; why = ''; ap = $null; j = 1 },
                               [ordered]@{ n = 'SI_SchemaAuditRowCap'; s = 'solution'; v = '5'; k = $null; by = 'data-move (import)'; at = ''; why = ''; ap = $null })
        $null = Invoke-SIDataMoveLateRows -Seams (Get-CaseSeams $case) -Store (Get-CaseStore $case) -Catalog $script:Catalog -Retired $script:Retired -Root $script:SIRoot -Reads $script:TreeReads -Release $case.To -OwnUpdater
        @(Get-CaseHeld $case).Count | Should -Be 0
        ($case.Log -join "`n") | Should -Match 'SI_InvardiaUpdate_BaseUrl \(engine:endpoint\) is not taken over'; ($case.Log -join "`n") | Should -Match 'SI_SchemaAuditRowCap \(solution\) is not taken over'
        @(Get-CaseRows $case | Where-Object { $_.Name -in 'SI_InvardiaUpdate_BaseUrl', 'SI_SchemaAuditRowCap' }).Count | Should -Be 0
    }
}
Describe 'the update from 3.1.111, case by case' -Skip:(-not $script:HasSql) {
    It 'RED on 3.1.114: after step 1d the 3.1.111 jobs start; the values they refuse wait in the move''s record' {
        $case = New-Case
        $r = Invoke-Case1d $case
        $r.Hold | Should -BeFalse -Because $r.Text
        Assert-JobsStart $case 'after step 1d (the build runs now, or fails)'
        $held = @(Get-CaseHeld $case | ForEach-Object { $_.n })
        foreach ($n in $script:NewNames) { $held | Should -Contain $n }
        @(Get-CaseRows $case | Where-Object { $_.UpdatedBy -eq 'data-move (import)' }).Count | Should -BeGreaterThan 6 -Because 'every value 3.1.111 knows is imported as before'
        (@(Invoke-CaseSql $case.Db 'SELECT COUNT(*) AS N FROM cfg.DataMoveResult WHERE Same = 0;')[0].N) | Should -Be 0 -Because 'the compare counts the kept values'
    }
    It 'a normal update ends with every value in the settings, exactly what the jobs carried' {
        $case = New-Case
        (Invoke-CaseUpdate $case).Hold | Should -BeFalse
        Assert-JobsStart $case 'after the update'; Assert-Finished $case 'after the update'
        $env0 = @($case.Arm['caj-si-endpoint-worker'].properties.template.containers[0].env)
        $e = @($env0 | Where-Object { $_.name -eq 'SI_CFG_SI_RunHealth_DcrName' })
        if ($e.Count) { ((Get-CaseRows $case | Where-Object { $_.Name -eq 'SI_RunHealth_DcrName' }).ValueJson | ConvertFrom-Json) | Should -Be $e[0].value }
        # again: nothing changes
        $n = (@(Invoke-CaseSql $case.Db 'SELECT COUNT(*) AS N FROM cfg.ChangeLog;')[0].N)
        $null = Invoke-CaseUpdate $case
        (@(Invoke-CaseSql $case.Db 'SELECT COUNT(*) AS N FROM cfg.ChangeLog;')[0].N) | Should -Be $n
    }
    It 'the build fails, twice: the jobs start, nothing is written twice; the third attempt finishes' {
        $case = New-Case
        1..2 | ForEach-Object { (Invoke-Case1d $case).Hold | Should -BeFalse; Assert-JobsStart $case "after failed build $_" }
        @(Get-CaseHeld $case | Group-Object n, s | Where-Object { $_.Count -gt 1 }).Count | Should -Be 0
        $null = Invoke-CaseUpdate $case; Assert-Finished $case 'the third attempt'
    }
    It 'the roll fails half way and the jobs go back: nothing is written while one job still runs 3.1.111' {
        $case = New-Case
        $null = Invoke-Case1d $case
        Set-CaseVersion $case $case.To @($case.Engine | Select-Object -First 3)
        $null = Invoke-CaseLate $case
        Assert-JobsStart $case 'half rolled'
        @(Get-CaseHeld $case).Count | Should -BeGreaterThan 0
        Set-CaseVersion $case $case.From
        Assert-JobsStart $case 'put back'
    }
    It 'an install ALREADY in the bad state (the move done by 3.1.114, the rows there, 3.1.111 running) recovers at the next attempt -- also when that attempt is held again' {
        $case = New-Case -Dirty
        $null = Invoke-CaseSql $case.Db "INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'DataMove', N'{""release"":""3.1.114"",""moveId"":""3.1.114-1"",""state"":""done"",""differences"":0,""editionAlert"":null}', N'data-move');"
        Get-Refusals '3.1.111' (Get-CaseRows $case) | Should -Match 'not a known setting' -Because 'this is the bad state'
        $case.PatchStatus = 409   # the job PATCH of step 1d is refused: this attempt is held too
        $r = Invoke-Case1d $case
        $r.Hold | Should -BeTrue; $r.Code | Should -Be 'si-upd-0829'
        Assert-JobsStart $case 'after the attempt that was held again'
        $case.PatchStatus = 200
        (Invoke-CaseUpdate $case).Hold | Should -BeFalse
        foreach ($n in 'SI_ObjectMap_DcrName', 'SI_RunHealth_DcrName', 'SI_AssetProperties_DcrName') { (Get-CaseRows $case | Where-Object { $_.Name -eq $n }).ValueJson | Should -Be '"dcr-of-this-install"' }
        @(Get-CaseHeld $case).Count | Should -Be 0
    }
    It 'the rollback keeps aside every row the release refuses -- the move''s own and a PERSON''s; the person''s value comes back and wins, written by the update with the person named' {
        $case = New-Case
        $null = Invoke-CaseUpdate $case
        $null = Invoke-CaseSql $case.Db "EXEC cfg.SettingSet @Name = N'SI_ObjectMap_DcrName', @Scope = N'solution', @ValueJson = N'""mine""', @ChangedBy = N'person@example.com', @Reason = N'our own rule', @ApprovedBy = N'second@example.com';"
        $known = @(Get-CaseRows $case | Where-Object { $script:NewNames -notcontains $_.Name } | ForEach-Object { "$($_.Name)|$($_.Scope)|$($_.ValueJson)" } | Sort-Object)
        $r = Undo-CaseUpdate $case
        $r.Ok | Should -BeTrue -Because $r.Line
        Assert-JobsStart $case 'after the rollback'
        $rows = @(Get-CaseRows $case)
        @($rows | Where-Object { $script:NewNames -contains $_.Name }).Count | Should -Be 0
        @(@($rows | ForEach-Object { "$($_.Name)|$($_.Scope)|$($_.ValueJson)" } | Sort-Object)) | Should -Be $known -Because 'no other row is touched'
        $h = @(Get-CaseHeld $case | Where-Object { $_.n -eq 'SI_ObjectMap_DcrName' })[0]
        $h.p | Should -Be 1; $h.v | Should -Be '"mine"'; $h.by | Should -Be 'person@example.com'; "$($h.at)" | Should -Not -BeNullOrEmpty; $h.why | Should -Be 'our own rule'
        @(Invoke-CaseSql $case.Db "SELECT ChangedBy FROM cfg.ChangeLog WHERE Name = N'SI_ObjectMap_DcrName' AND Action = N'Reset';" | ForEach-Object { $_ }).Count | Should -Be 1 -Because 'the removal is in the change log'
        # a waiting move value never replaces the person's: an earlier release imported its own again meanwhile
        $null = Invoke-CaseSql $case.Db "EXEC cfg.SettingSet @Name = N'SI_ObjectMap_DcrName', @Scope = N'solution', @ValueJson = N'""imported""', @ChangedBy = N'data-move (import)';"
        $null = Invoke-CaseUpdate $case
        $row = @(Invoke-CaseSql $case.Db "SELECT ValueJson, UpdatedBy, ChangedReason, ApprovedBy FROM cfg.Setting WHERE Name = N'SI_ObjectMap_DcrName';" | ForEach-Object { $_ })[0]
        $row.ValueJson | Should -Be '"mine"'; $row.UpdatedBy | Should -Be 'data-move' -Because 'the update wrote it'; $row.ApprovedBy | Should -Be 'data-move'
        $row.ChangedReason | Should -Match '^written by the update; set by person@example\.com on \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d UTC, approved by second@example\.com: our own rule$'
        Assert-Finished $case 'forward again'
        # a second rollback still knows whose row it is, and it comes back again with the same words
        (Undo-CaseUpdate $case).Ok | Should -BeTrue
        $h2 = @(Get-CaseHeld $case | Where-Object { $_.n -eq 'SI_ObjectMap_DcrName' })[0]
        $h2.p | Should -Be 1; $h2.by | Should -Be 'person@example.com'; $h2.ap | Should -Be 'second@example.com'; $h2.why | Should -Be 'our own rule'; "$($h2.at)" | Should -Be "$($h.at)"
        $null = Invoke-CaseUpdate $case
        (@(Invoke-CaseSql $case.Db "SELECT ChangedReason FROM cfg.Setting WHERE Name = N'SI_ObjectMap_DcrName';" | ForEach-Object { $_ })[0]).ChangedReason | Should -Be $row.ChangedReason
    }
    It 'a person''s row is what keeps the 3.1.111 jobs from starting (no move row): the next attempt keeps it aside, and it comes back' {
        $case = New-Case
        $null = Invoke-CaseSql $case.Db "EXEC cfg.SettingSet @Name = N'SI_CiParallel', @Scope = N'solution', @ValueJson = N'""3""', @ChangedBy = N'person@example.com';"
        Get-Refusals '3.1.111' (Get-CaseRows $case) | Should -Match 'SI_CiParallel'
        $null = Invoke-Case1d $case
        Assert-JobsStart $case 'after step 1d'
        Set-CaseVersion $case $case.To; $null = Invoke-CaseLate $case
        $row = @(Get-CaseRows $case | Where-Object { $_.Name -eq 'SI_CiParallel' })[0]
        $row.ValueJson | Should -Be '"3"'; $row.UpdatedBy | Should -Be 'data-move'
    }
    It 'a person''s value that looks like a secret is never copied and never removed: the rollback is not started and names the setting' {
        $case = New-Case
        $null = Invoke-CaseUpdate $case
        $null = Invoke-CaseSql $case.Db "EXEC cfg.SettingSet @Name = N'SI_InvardiaUpdate_BaseUrl', @Scope = N'solution', @ValueJson = N'""https://x.example.com/f?sig=abc123""', @ChangedBy = N'a person';"
        $r = Invoke-SIDataMoveTakeBackForRollback -Store (Get-CaseStore $case) -TargetVersion $case.From -Log { param($m) $case.Log.Add([string]$m) }
        $r.Ok | Should -BeFalse; $r.Line | Should -Match 'SI_InvardiaUpdate_BaseUrl'; $r.Line | Should -Not -Match 'abc123'
        ((Get-CaseState $case) | ConvertTo-Json -Depth 6) + ($case.Log -join "`n") | Should -Not -Match 'abc123'
        @(Get-CaseRows $case | Where-Object { $_.Name -eq 'SI_InvardiaUpdate_BaseUrl' }).Count | Should -Be 1
    }
    It 'a job value that looks like a secret is not copied into the record either; it arrives in the settings after the roll' {
        $case = New-Case
        foreach ($n in $case.Engine) {
            $c = $case.Arm[$n].properties.template.containers[0]
            $c.env = @($c.env | Where-Object { $_.name -ne 'SI_CFG_SI_AssetProperties_AdSearchBase' }) + @([pscustomobject]@{ name = 'SI_CFG_SI_AssetProperties_AdSearchBase'; value = 'OU=a,Password=zz9911' })
        }
        $r = Invoke-Case1d $case; $r.Hold | Should -BeFalse -Because $r.Text
        ((Get-CaseState $case) | ConvertTo-Json -Depth 6) + ($case.Log -join "`n") | Should -Not -Match 'zz9911'
        @(Get-CaseHeld $case | Where-Object { $_.n -eq 'SI_AssetProperties_AdSearchBase' -and $_.j }).Count | Should -Be 1
        Set-CaseVersion $case $case.To; Set-CaseVersion $case $case.To $case.Updater
        $null = Invoke-SIDataMoveLateRows -Seams (Get-CaseSeams $case) -Store (Get-CaseStore $case) -Catalog $script:Catalog -Retired $script:Retired -Root $script:SIRoot -Reads $script:TreeReads -Release $case.To
        (Get-CaseRows $case | Where-Object { $_.Name -eq 'SI_AssetProperties_AdSearchBase' }).ValueJson | Should -Be '"OU=a,Password=zz9911"'
        Assert-Finished $case 'after the late rows'
    }
    It 'between the roll and the late write a job of the new release reads the waiting values from the record: never a default' {
        $case = New-Case
        $null = Invoke-Case1d $case
        $wait = @(Read-SIProHeldSettings -Store (Get-CaseStore $case))
        foreach ($n in $script:NewNames) { @($wait | ForEach-Object { $_.Name }) | Should -Contain $n }
        $c = ConvertFrom-SIProSettingRows -Rows (@(Get-CaseRows $case) + $wait) -Catalog $script:Catalog -Engine 'endpoint' -Retired $script:Retired
        @($c.Refused).Count | Should -Be 0
        $c.Values['SI_RunHealth_DcrName'] | Should -Not -BeNullOrEmpty
        # the layer reads the record BEFORE the settings, in the read that stops the run when it fails
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine/pro-settings/SI-ProSettings.ps1'))
        $src | Should -Match '(?s)try \{\s+\$waitRows = @\(Read-SIProHeldSettings -Store \$Store -Catalog \$Catalog\); \$rows = @\(Read-SIProSettings -Store \$Store\)'
        Set-CaseVersion $case $case.To; $null = Invoke-CaseLate $case
        @(Read-SIProHeldSettings -Store (Get-CaseStore $case)).Count | Should -Be 0
    }
    It 'the OLD updater takes the jobs back itself (it was stopped before it moved, then a rollback order): it keeps nothing aside, and the jobs still start' {
        $case = New-Case
        @($case.Updater).Count | Should -BeGreaterThan 0
        $null = Invoke-Case1d $case
        Set-CaseVersion $case $case.To
        $null = Invoke-CaseLate $case -Script
        # nothing refused is in the settings while the from-version's updater could still roll; the new jobs and the new updater read it
        @(Get-CaseRows $case | Where-Object { $script:NewNames -contains $_.Name }).Count | Should -Be 0
        @(Get-CaseHeld $case).Count | Should -BeGreaterThan 0
        . (Join-Path $script:SIRoot 'engine/_shared/SI-ProAutomation.ps1')
        $asRow = { param($Sql, $P, $Mode) foreach ($r in @(Invoke-CaseSql $case.Db $Sql $P | ForEach-Object { $_ })) { $h = @{}; foreach ($x in $r.PSObject.Properties) { $h[$x.Name] = $x.Value }; $h } }
        $us = Read-SIProSolutionSettings -Invoke $asRow
        $us.Ok | Should -BeTrue -Because $us.Error
        foreach ($n in $script:NewNames) { $us.Values.ContainsKey($n) | Should -BeTrue -Because "the updater decides with $n" }
        $us.Values['AI_MaxAttempts'] | Should -Be 7
        # the from-version's own code rolls the jobs back: no take-back
        Set-CaseVersion $case $case.From
        Assert-JobsStart $case 'after the old updater took the jobs back'
        (Invoke-CaseUpdate $case).Hold | Should -BeFalse
        Assert-Finished $case 'the next update'
    }
    It 'a rollback whose take-back fails says so and is not Ok (the caller rolls nothing); a forward update asks nothing' {
        $case = New-Case
        $null = Invoke-CaseUpdate $case
        $case.At = @{ Sql = "EXEC cfg\.SettingSet.*N'Reset'" }; $case.Event = 'fails'
        $r = Invoke-SIDataMoveTakeBackForRollback -Store (Get-CaseStore $case) -TargetVersion '3.1.111'
        $r.Ok | Should -BeFalse; $r.Line | Should -Match '3\.1\.111'
        (Invoke-SIDataMoveTakeBackForRollback -Store ([pscustomobject]@{ Invoke = { throw 'never asked' } }) -TargetVersion '3.1.128').Ok | Should -BeTrue -Because 'the first release that knows every setting named so far'
    }
    It 'the late rows wait for a second chance: the post-roll run writes what the update could not' {
        $case = New-Case
        $null = Invoke-Case1d $case
        Set-CaseVersion $case $case.To
        $null = Invoke-SIDataMovePostRoll -Seams (Get-CaseSeams $case) -Store (Get-CaseStore $case) -Root $script:SIRoot -Release $case.To -UpdaterJob 'caj-si-updater'
        Assert-Finished $case 'after the post-roll run'
    }
    It 'the same with the updater''s OWN database user (no db_owner): a long record is written, the update and the rollback end well' {
        $case = New-Case -Dirty
        $null = Invoke-CaseSql $case.Db "CREATE USER siupd WITHOUT LOGIN; ALTER ROLE si_updater ADD MEMBER siupd; GRANT SELECT, INSERT, UPDATE, DELETE, EXECUTE ON SCHEMA::cfg TO siupd;"
        $case.As = 'siupd'
        (@(Invoke-CaseSql $case.Db "SELECT ISNULL(IS_ROLEMEMBER(N'db_owner'), 0) AS O, IS_ROLEMEMBER(N'si_updater') AS U;" @{} 'siupd' | ForEach-Object { $_ })[0] | ForEach-Object { '{0}{1}' -f $_.O, $_.U }) | Should -Be '01'
        . (Join-Path $script:SIRoot 'setup/_shared/SI-SecurityImageReleases.ps1')
        $long = '{"rows":["' + ('a' * 12000) + '"]}'
        (@(Invoke-CaseSql $case.Db (Get-SISecurityImageReleaseSql -Kind write) @{ Name = 'SecurityImageReleases'; Value = $long; By = 'caj-si-updater' } 'siupd' | ForEach-Object { $_ })[0].Same) | Should -Be 1 -Because 'the security image release overview is a long record too'
        $r = Invoke-CaseUpdate $case
        $r.Hold | Should -BeFalse -Because ($r.Text + "`n" + ($case.Log -join "`n"))
        Assert-JobsStart $case 'after the update'; Assert-Finished $case 'after the update'
        $u = Undo-CaseUpdate $case; $u.Ok | Should -BeTrue -Because $u.Line
        Assert-JobsStart $case 'after the rollback'
        # the masking cutover keeps its rules for that user
        { Invoke-CaseSql $case.Db "UPDATE cfg.InstallState SET Value = N'2020-01-01T00:00:00' WHERE Name = N'AuditAllowListSince';" @{} 'siupd' } | Should -Throw
        $null = Invoke-CaseSql $case.Db "DELETE cfg.InstallState WHERE Name = N'AuditAllowListSince';"
        foreach ($bad in '2020-01-01T00:00:00', 'x', ('9' * 5000)) { { Invoke-CaseSql $case.Db "INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'AuditAllowListSince', @V, N't');" @{ V = $bad } 'siupd' } | Should -Throw }
        $null = Invoke-CaseSql $case.Db "INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'AuditAllowListSince', CONVERT(nvarchar(30), SYSUTCDATETIME(), 126), N't');" @{} 'siupd'
    }
    It 'a list and a text value come back exactly as the jobs carried them' {
        $case = New-Case
        foreach ($n in $case.Engine) {
            $c = $case.Arm[$n].properties.template.containers[0]
            $c.env = @($c.env | Where-Object { $_.name -notin 'SI_CFG_DedupeKeyCandidates', 'SI_CFG_SI_AssetProperties_AdSearchBase' }) + @([pscustomobject]@{ name = 'SI_CFG_DedupeKeyCandidates'; value = '["DeviceId"]' }, [pscustomobject]@{ name = 'SI_CFG_SI_AssetProperties_AdSearchBase'; value = 'OU=a,DC=b' })
        }
        (Invoke-CaseUpdate $case).Hold | Should -BeFalse
        $l = (Get-CaseRows $case | Where-Object { $_.Name -eq 'DedupeKeyCandidates' })
        ($l.ValueJson -replace '\s', '') | Should -Be '["DeviceId"]'
        (Get-CaseRows $case | Where-Object { $_.Name -eq 'SI_AssetProperties_AdSearchBase' }).ValueJson | Should -Be '"OU=a,DC=b"'
    }
    It 'the settings keep their history (four tables; the records of the install do not): after a rollback 3.1.111''s own schema applies, its jobs read, its web app and updater write, change and delete; the next update goes through' {
        . (Join-Path $script:SIRoot 'engine/pro-settings/SI-SettingsHistory.ps1')
        $dir = Join-Path $script:Fixtures 'reader-3.1.111'; $four = 'Setting', 'Document', 'ItemOverride', 'Connector'
        $kept = { $st = Test-SISettingsHistoryState -Rows @(Invoke-CaseSql $case.Db (Get-SISettingsHistoryStateSql) | ForEach-Object { $_ }); $st.Done -and -not @($st.Missing).Count }
        # a schema file as the UPDATER's user applies it (no owner): the statements that are refused
        $apply = { param($File)
            $e = foreach ($b in @(([IO.File]::ReadAllText($File) -split '(?m)^\s*$') | Where-Object { ($_ -replace '(?m)^\s*--.*$', '').Trim() })) {
                try { $null = Invoke-CaseSql $case.Db $b @{} 'siupd' } catch { (($b -split "`n" | Where-Object { $_.Trim() -and $_ -notmatch '^\s*--' } | Select-Object -First 1).Trim()) + ' => ' + $_.Exception.GetBaseException().Message }
            }
            @($e) -join "`n"
        }
        $old = Join-Path $dir 'schema.sql.txt'; $new = Join-Path $script:SIRoot 'sql/si-pro-settings.sql'
        # ---- an install of 3.1.111, its updater's user with the rights it has there
        $case = New-Case -Schema 'tests/fixtures/data-move/reader-3.1.111/schema.sql.txt'
        $null = Invoke-CaseSql $case.Db "IF DATABASE_PRINCIPAL_ID(N'si_updater') IS NULL CREATE ROLE si_updater; IF DATABASE_PRINCIPAL_ID(N'si_web') IS NULL CREATE ROLE si_web; CREATE USER siupd WITHOUT LOGIN; CREATE USER siweb WITHOUT LOGIN;"
        $null = Invoke-CaseSql $case.Db "ALTER ROLE si_updater ADD MEMBER siupd; ALTER ROLE db_ddladmin ADD MEMBER siupd; ALTER ROLE db_datareader ADD MEMBER siupd; ALTER ROLE db_datawriter ADD MEMBER siupd; GRANT EXECUTE ON SCHEMA::cfg TO siupd; ALTER ROLE si_web ADD MEMBER siweb; GRANT SELECT, INSERT, UPDATE, DELETE, EXECUTE ON SCHEMA::cfg TO siweb;"
        $oldRefused = & $apply $old      # (what this user may never do, on an install that never had the new release)
        $newRefused = & $apply $new
        & $kept | Should -BeFalse -Because 'the updater has no right to switch the history on'
        # ---- the database setup job switches it on; the update; the rollback
        foreach ($s in (Get-SISettingsHistorySql), (Get-SIInstallStateHistoryOffSql)) { $null = Invoke-CaseSql $case.Db $s }
        & $kept | Should -BeTrue
        $case.As = 'siupd'
        $r = Invoke-CaseUpdate $case; $r.Hold | Should -BeFalse -Because ($r.Text + "`n" + ($case.Log -join "`n"))
        Assert-Finished $case 'after the update'
        $u = Undo-CaseUpdate $case; $u.Ok | Should -BeTrue -Because $u.Line
        # ---- (a) 3.1.111's schema again: nothing is refused that was not refused before, the history stays on
        & $apply $old | Should -BeExactly $oldRefused
        & $kept | Should -BeTrue
        # ---- (b) 3.1.111's jobs: its own SELECT, its own reader
        $w = New-Module -ScriptBlock ([scriptblock]::Create([IO.File]::ReadAllText((Join-Path $dir 'writers.ps1.txt'))))
        $read = { @(& $w { param($Store) Read-SIProSettings -Store $Store } (Get-CaseStore $case)) }
        $rows = @(& $read); $rows.Count | Should -Be @(Get-CaseRows $case).Count; $rows.Count | Should -BeGreaterThan 5
        Get-Refusals '3.1.111' $rows | Should -BeNullOrEmpty
        Assert-JobsStart $case 'after the rollback'
        # ---- (c) its web app: four tables, each row written, changed, deleted, and written again (it stays for the next update)
        $web = Get-Content -Raw -LiteralPath (Join-Path $dir 'web-writes.json') | ConvertFrom-Json
        $one = { param($Sql) $x = @(Invoke-CaseSql $case.Db $Sql | ForEach-Object { $_ })[0]; if ($x) { @($x.PSObject.Properties)[0].Value } }
        $guard = @{ ParityGuard = 0; ParityWasOn = 0; ParitySeen = $null; ParityConfirmSeen = $null; ParityConfirmValue = $null; ParityBy = 'x' }
        $tables = @(
            @{ T = 'Setting'; Where = "Name = N'AI_MaxAttempts' AND Scope = N'engine:endpoint'"; Value = 'ValueJson'; Version = 'RowVersion'; A = '5'; B = '6'
               P = { param($v, $del) $guard + @{ Name = 'AI_MaxAttempts'; Scope = 'engine:endpoint'; Action = $(if ($del) { 'Reset' } else { 'Set' }); ValueJson = $v; Kv = $null } } }
            @{ T = 'Document'; Where = "Kind = N'weights' AND [Key] = N'history-case'"; Value = 'Body'; Version = '[Version]'; A = 'a: 1'; B = 'a: 2'
               P = { param($v, $del) @{ Kind = 'weights'; Key = 'history-case'; Action = $(if ($del) { 'Reset' } else { 'Set' }); Body = $v } } }
            @{ T = 'ItemOverride'; Where = "Kind = N'report' AND ItemKey = N'history-case'"; Value = 'BodyJson'; Version = 'RowVersion'; A = '{"a":1}'; B = '{"a":2}'
               P = { param($v, $del) @{ Kind = 'report'; Key = 'history-case'; State = $(if ($del) { 'inherit' } else { 'override' }); Body = $v; Format = 'json' } } }
            @{ T = 'Connector'; Where = "Name = N'history-case'"; Value = 'SettingsJson'; Version = 'RowVersion'; A = '{"a":1}'; B = '{"a":2}'
               P = { param($v, $del) $guard + @{ Name = 'history-case'; Action = $(if ($del) { 'Reset' } else { 'Set' }); Kind = 'sql'; Direction = 'vulnerability'; Enabled = 0; Mode = 'whatif'; AllowCreate = 0; AllowClose = 0; SettingsJson = $v; SecretRefsJson = $null; MappingJson = $null; New = $v } } }
        )
        foreach ($t in $tables) {
            foreach ($s in @($t.A, $false), @($t.B, $false), @($null, $true), @($t.A, $false)) {
                $p = (& $t.P $s[0] $s[1]) + @{ By = 'a person'; Reason = 'case'; Expected = (& $one "SELECT CONVERT(bigint, $($t.Version)) AS V FROM cfg.$($t.T) WHERE $($t.Where);") }
                $out = @(Invoke-CaseSql $case.Db ([string]$web.($t.T)) $p 'siweb' | ForEach-Object { $_ })[-1]
                $out.Outcome | Should -Be 'Saved' -Because "cfg.$($t.T)"
                & $one "SELECT $($t.Value) AS V FROM cfg.$($t.T) WHERE $($t.Where);" | Should -Be $s[0] -Because "cfg.$($t.T)"
            }
            & $one "SELECT COUNT(*) AS N FROM cfg.$($t.T)History WHERE $($t.Where);" | Should -Be 2 -Because "cfg.$($t.T): the history has the changed and the deleted version"
        }
        # its updater: the install state written, changed, deleted, and written again; a setting's address and a secret's name
        $state = "Name = N'ImageOnlyPrunePending'"
        foreach ($v in '{"a":1}', '{"a":2}', '', '{"a":1}') {
            $ok = if ($v) { & $w { param($Store, $v) Save-SIUpdaterInstallStateValue -Store $Store -Name 'ImageOnlyPrunePending' -Value $v } (Get-CaseStore $case) $v } else { & $w { param($Store) Clear-SIUpdaterImageOnlyPending -Store $Store } (Get-CaseStore $case) }
            $ok | Should -BeTrue; "$(& $one "SELECT Value FROM cfg.InstallState WHERE $state;")" | Should -Be $v
        }
        $null = Invoke-CaseSql $case.Db "INSERT cfg.Setting (Name, Scope, ValueJson, UpdatedBy) VALUES (N'SIWeb_PublicBaseUrl', N'engine:management-web', N'""https://old.example.com""', N'a person');"
        $a = & $w { param($Store) Set-SIUpdaterPublicAddress -Store $Store -From 'https://old.example.com' -To 'https://new.example.com' } (Get-CaseStore $case); $a.Ok | Should -BeTrue -Because $a.Why
        foreach ($kv in 'SI-OpenAI-apiKey', 'SI-OpenAI-apiKey-2') { & $w { param($Store, $kv) Complete-SIPendingSecret -Store $Store -PendingId 0 -SettingName 'OpenAI_apiKey' -SecretName $kv -By 'a person' } (Get-CaseStore $case) $kv; & $one "SELECT KeyVaultSecretName AS V FROM cfg.Setting WHERE Name = N'OpenAI_apiKey';" | Should -Be $kv }
        $null = Invoke-CaseSql $case.Db "DELETE cfg.Setting WHERE Name IN (N'OpenAI_apiKey', N'SIWeb_PublicBaseUrl');"
        Assert-JobsStart $case 'after 3.1.111 wrote'
        # ---- (d) the next update: the schema, the move, everything back; what was written on 3.1.111 is still there
        & $apply $new | Should -BeExactly $newRefused
        & $kept | Should -BeTrue
        $r = Invoke-CaseUpdate $case; $r.Hold | Should -BeFalse -Because ($r.Text + "`n" + ($case.Log -join "`n"))
        Assert-JobsStart $case 'after the next update'; Assert-Finished $case 'after the next update'
        & $kept | Should -BeTrue
        foreach ($t in $tables) { & $one "SELECT $($t.Value) AS V FROM cfg.$($t.T) WHERE $($t.Where);" | Should -Be $t.A -Because "cfg.$($t.T)" }
        & $one "SELECT temporal_type AS N FROM sys.tables WHERE object_id = OBJECT_ID(N'cfg.InstallState');" | Should -Be 0
        $four | ForEach-Object { & $one "SELECT COUNT(*) AS N FROM cfg.$($_)History;" | Should -BeGreaterThan 0 -Because $_ }
    }
    It 'the OLD updater writes the install record after step 1d: what it drops is back right after the roll' {
        $case = New-Case
        $null = Invoke-Case1d $case
        $read = { (@(Invoke-CaseSql $case.Db "SELECT Value FROM cfg.InstallState WHERE Name = N'InstallNames';" | ForEach-Object { $_ })[0].Value) | ConvertFrom-Json }
        (& $read).ledgerDatabase | Should -Be 'sqldb-si-identity'
        # 3.1.111's own record writer keeps only the role names it knows
        $rec = & (Get-OldReader '3.1.111').Module { param($cur) New-SIInstallNamesRecord -Names @{ web = 'ca-si-renamed' } -Current $cur } (& $read)
        $null = Save-SIInstallNamesRecord -Store (Get-CaseStore $case) -Value $rec.Value
        (& $read).PSObject.Properties['ledgerDatabase'] | Should -BeNullOrEmpty -Because 'this is what the old updater does'
        Set-CaseVersion $case $case.To
        $null = Invoke-CaseLate $case
        $now = & $read
        $now.ledgerDatabase | Should -Be 'sqldb-si-identity'; $now.ledgerSqlServer | Should -Not -BeNullOrEmpty; $now.web | Should -Be 'ca-si-renamed'
    }
}
