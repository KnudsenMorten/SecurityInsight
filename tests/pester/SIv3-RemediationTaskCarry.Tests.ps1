# TEST-NEEDS: database
#Requires -Version 7.0
<#
    #1484 THE REMEDIATION TASKS FROM CHANGES (SCALE-3; the ONE switch SI_Data_OneModel). The ORACLE is the base commit's code, read
    from git (git archive of SI_1484_BASE, default ad4523a45 = si-v3-rel/3.1.56): its software-evidence write and its full task
    build run in a process of their own (_SIv3-RemediationTaskCarry.Run.ps1) against a database of their own; this tree's code runs
    the same steps on the same seeds against a second database with the switch ON (the evidence written from changes, CIs carried)
    and a third with it OFF (the backup: the full path). Six collections in a row -- unchanged, a finding added, a finding gone (the
    lifecycle closes it), a CI's owner changed, an asset's department changed, a device's path changed, an exemption, a device not
    read, a closed task leaving by the retention, an incomplete report, the evidence written in full while the build is on -- and
    after each one the task rows, the link rows, the task reports, the SQL hand-off views, the software evidence as every reader
    returns it and the build's counts must be the SAME, row for row (multiset SHA-256; ChangedAt as "which build set it").
    Then: the change signal (carried CIs, untouched evidence rows), THE CHECK (a carried row that would differ is found, the
    collection built again in full, the next run in full), guards (every column hashed, every finding column the build reads
    in the CI's inputs, the OFF statements = the base's) and the wiring of the switch into the endpoint collection.
    RED ON THE BASE: SI_1484_UNDER_TEST_REF=<base> runs the code under test from that commit -- no carry, every evidence row
    rewritten. Scale (Tag Scale, on demand): the same comparison on SI_BENCH_CIS CIs (default 4,000; 40 findings each), timed.
    #1486 THE FLIP: a fifth database switches the one model ON / OFF / ON / OFF / ON / ON from collection to collection (the
    evidence write and the task build together, as a support switch-over does) -- every collection must still be the base's,
    row for row. At scale (Tag Scale, SI_1486_FLIP=1 -- the base and the flip database only) the same flip ON / OFF / ON over
    three collections (SI_BENCH_CIS 3,750 x 40 = 150,000 findings each).
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    try { $script:LocalSql = [bool]$env:SI_TEST_LOCALSQL -and $null -ne ('System.Data.SqlClient.SqlConnection' -as [type]) } catch { $script:LocalSql = $false }
    $script:Base = $(if ($env:SI_1484_BASE) { $env:SI_1484_BASE } else { 'ad4523a45' })
    $script:Runner = Join-Path $PSScriptRoot '_SIv3-RemediationTaskCarry.Run.ps1'
    $script:Repo = $null
    try { $script:Repo = ((& git -C $script:SIRoot rev-parse --show-toplevel 2>$null) | Select-Object -First 1) } catch { }
    function script:Get-Tree([string]$Ref) {
        # the engine, data model and schema of a commit (git archive), unpacked once per run
        $dst = Join-Path $TestDrive ('tree-' + ($Ref -replace '[^0-9A-Za-z]', ''))
        if (Test-Path -LiteralPath (Join-Path $dst 'SOLUTIONS\SecurityInsight\engine')) { return (Join-Path $dst 'SOLUTIONS\SecurityInsight') }
        if (-not $script:Repo) { throw 'not a git checkout -- the base code cannot be read' }
        $zip = Join-Path $TestDrive ('tree-' + ($Ref -replace '[^0-9A-Za-z]', '') + '.zip')
        & git -C $script:Repo archive --format=zip -o $zip $Ref 'SOLUTIONS/SecurityInsight/engine' 'SOLUTIONS/SecurityInsight/data-model' 'SOLUTIONS/SecurityInsight/sql' 2>&1 | Out-Null
        if (-not (Test-Path -LiteralPath $zip)) { throw "the code of $Ref could not be read from git" }
        Expand-Archive -LiteralPath $zip -DestinationPath $dst -Force
        Join-Path $dst 'SOLUTIONS\SecurityInsight'
    }
    function script:Sql([string]$Db, [string]$Text, [hashtable]$P = @{}, [string]$Mode = 'nonquery') {
        $cn = [System.Data.SqlClient.SqlConnection]::new("Server=$($env:SI_TEST_LOCALSQL);Database=$Db;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false")
        $cn.Open()
        try {
            $c = $cn.CreateCommand(); $c.CommandText = $Text; $c.CommandTimeout = 0
            foreach ($k in $P.Keys) { [void]$c.Parameters.AddWithValue('@' + $k, $(if ($null -eq $P[$k]) { [DBNull]::Value } else { $P[$k] })) }
            if ($Mode -eq 'scalar') { return $c.ExecuteScalar() }
            if ($Mode -eq 'reader') {
                $rd = $c.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
                try { while ($rd.Read()) { $h = [ordered]@{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; $rows.Add([pscustomobject]$h) } } finally { $rd.Dispose() }
                return $rows.ToArray()
            }
            [void]$c.ExecuteNonQuery()
        } finally { $cn.Dispose() }
    }
    function script:New-CarryDb([string]$Name, [string]$Tree) {
        $db = 'si1484_' + $Name + '_' + [guid]::NewGuid().ToString('N').Substring(0, 6)
        Sql 'master' "CREATE DATABASE [$db]"
        Sql $db "ALTER DATABASE [$db] SET RECOVERY SIMPLE"
        foreach ($f in 'si-pro-settings.sql', 'si-vulnerability-target.sql', 'si-data-schema.sql') { Sql $db ([IO.File]::ReadAllText((Join-Path $Tree ('sql\' + $f)))) }
        Sql $db 'CREATE TABLE dbo.BuildTimes (Ord INT NOT NULL, StartAt DATETIME2(7) NOT NULL, EndAt DATETIME2(7) NULL)'
        $db
    }
    function script:Remove-CarryDb([string]$Db) { try { Sql 'master' "ALTER DATABASE [$Db] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$Db]" } catch { } }
    function script:Invoke-Step($V, [string]$Step, $In, [int]$Ord = 0, [hashtable]$Extra = @{}) {
        $o = Join-Path $TestDrive ('{0}-{1}-{2}-{3}.json' -f $V.Name, $Step, $Ord, [guid]::NewGuid().ToString('N').Substring(0, 6))
        $pa = @('-NoProfile', '-File', $script:Runner, '-EngineRoot', (Join-Path $V.Tree 'engine'), '-DataModel', (Join-Path $script:SIRoot 'data-model'), '-Database', $V.Db, '-Step', $Step, '-Out', $o)
        if ($null -ne $In) { $i = Join-Path $TestDrive ('in-{0}.json' -f [guid]::NewGuid().ToString('N')); [IO.File]::WriteAllText($i, ($In | ConvertTo-Json -Depth 8)); $pa += @('-In', $i) }
        $om = $(if ($Extra.ContainsKey('OneModel')) { $Extra['OneModel'] } else { $V.OneModel })
        if ($om) { $pa += @('-OneModel', $om) }
        if ($Extra.ContainsKey('KeepClosedDays')) { $pa += @('-KeepClosedDays', [string]$Extra['KeepClosedDays']) }
        if ($Extra.ContainsKey('MinAssets')) { $pa += @('-MinAssets', [string]$Extra['MinAssets']) }
        if ($Extra.ContainsKey('CheckAll')) { $pa += '-CheckAll' }
        # 3.1.66 the finding hashes made first (the data sync's order) and every working row's hashes checked after the build
        if ($Step -eq 'build' -and $V.Hash) { $pa += '-FindingHash' }
        if ($Step -eq 'build') { Sql $V.Db 'INSERT dbo.BuildTimes (Ord, StartAt) VALUES (@o, SYSUTCDATETIME())' @{ o = $Ord } }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        # each step in a process of its own, bounded (a step that hangs is said and stopped -- never a silent wait)
        $psi = [System.Diagnostics.ProcessStartInfo]::new((Get-Process -Id $PID).Path)
        foreach ($a in $pa) { $psi.ArgumentList.Add([string]$a) }
        $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
        $pr = [System.Diagnostics.Process]::Start($psi)
        $so = $pr.StandardOutput.ReadToEndAsync(); $se = $pr.StandardError.ReadToEndAsync()
        if (-not $pr.WaitForExit(900000)) { try { $pr.Kill($true) } catch { }; throw ('{0} {1} {2}: the step did not end in 15 min' -f $V.Name, $Step, $Ord) }
        $sec = $sw.Elapsed.TotalSeconds
        Write-Host ('[#1484] {0,-5} {1,-8} collection {2}: {3,6:N1} s' -f $V.Name, $Step, $Ord, $sec)
        if ($pr.ExitCode -ne 0 -and $se.Result) { Write-Host ('[#1484]   stderr: ' + ($se.Result -split "`n" | Select-Object -First 5) -join ' | ') }
        if ($Step -eq 'build') { Sql $V.Db 'UPDATE dbo.BuildTimes SET EndAt = SYSUTCDATETIME() WHERE Ord = @o' @{ o = $Ord } }
        if (-not (Test-Path -LiteralPath $o)) { throw ('{0} {1}: the step wrote no answer' -f $V.Name, $Step) }
        $r = Get-Content -LiteralPath $o -Raw | ConvertFrom-Json
        if (-not $r.Ok) { throw ('{0} {1}: {2}' -f $V.Name, $Step, $r.Error) }
        # a build that did not build says why (its status, error and log) -- the comparisons below would only see "no rows"
        if ($Step -eq 'build' -and -not $r.Result.Built) {
            Write-Host ('[#1484] {0} build {1} NOT BUILT: status {2} {3} {4}' -f $V.Name, $Ord, $r.Result.Status, $r.Result.Why, $r.Result.Error)
            foreach ($l in @($r.Log)) { Write-Host ('[#1484]   ' + $l) }
        }
        $r | Add-Member -NotePropertyName WallSeconds -NotePropertyValue $sec -Force
        $r
    }
    # ---- THE SEEDS (the same SQL in every database) ----------------------------------------------------------------------
    # CI ci-<n> (Defender device mde-<n>) holds per = 8 x M findings: kind n % 8 -- 0/1 an OS update (two CVEs), 2 openssl on a
    # version of its own, 3 .NET on two versions, 4 log4j, 5 a CVE without a fix, 6/7 configurations (report R_cfg); plus two
    # findings of devices no CI holds ('asset:' owners). Variant v >= 3: ci-1 a finding more, ci-2 its openssl finding gone (the
    # lifecycle closes it as remediated), ci-5 an exemption, ci-6 a severity changed; v = 6: R_cfg not complete this run.
    function script:Get-FillSql([int]$Cis, [int]$Per) {
        $total = $Cis * $Per
        @"
DECLARE @t DATETIME2(3) = CONVERT(datetime2(3), @At, 126);
DECLARE @c INT;
INSERT sidata.Collection (CollectionTime, Kind, Status, ContextAt, RaPartialReason, RaPartialScope)
VALUES (@t, 'Detailed', 'Complete', SYSUTCDATETIME(), CASE WHEN @v = 6 THEN N'one report was not complete' END, CASE WHEN @v = 6 THEN N'reports' END);
SET @c = CONVERT(int, SCOPE_IDENTITY());
INSERT sidata.RaReportStatus (CollectionTime, Grain, ReportName, State) VALUES (@t, 'Detailed', N'R_cve', 'Complete'), (@t, 'Detailed', N'R_cfg', CASE WHEN @v = 6 THEN 'NotComplete' ELSE 'Complete' END);
WITH n AS (SELECT TOP ($total) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) - 1 AS i FROM sys.all_objects a CROSS JOIN sys.all_objects b CROSS JOIN sys.all_objects c)
INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, SecurityDomain, ConfigurationId, Cve, Title, Severity, Tier, RiskScore, RiskScoreWeighted, DepartmentId,
                       Component, FixRecommendedUpdate, FixRecommendedUpdateId, AffectedProduct, AffectedVendor, AffectedVersion, Category, RaFindingKey, FixRemediation)
SELECT @c, x.Ci, x.Ci + N'.contoso.test', CASE WHEN x.K IN (6, 7) THEN N'R_cfg' ELSE N'R_cve' END, N'Endpoint', x.Fk, CASE WHEN x.K IN (6, 7) THEN NULL ELSE x.Fk END,
       N'title ' + x.Fk, CASE WHEN @v >= 3 AND x.Ci = N'ci-6' AND x.K = 1 THEN N'Low' ELSE CASE x.K % 4 WHEN 0 THEN N'Very High' WHEN 1 THEN N'High' WHEN 2 THEN N'Medium' ELSE N'Low' END END,
       x.C % 4, 10 + x.K + 0.125, 10 + x.K + 0.25, 1 + x.C % 5,
       CASE WHEN x.K IN (0, 1, 6, 7) THEN N'OS' ELSE N'Application' END,
       CASE WHEN x.K IN (0, 1) THEN N'2026-' + RIGHT(N'0' + CONVERT(nvarchar(2), 1 + x.C % 12), 2) + N' Cumulative Update for Windows (KB50' + CONVERT(nvarchar(10), 10000 + x.C % 40) + N') (Last updated at 2026-10-20)' END,
       CASE WHEN x.K IN (0, 1) THEN N'KB50' + CONVERT(nvarchar(10), 10000 + x.C % 40) END,
       CASE x.K WHEN 2 THEN N'openssl' WHEN 3 THEN N'microsoft .net' WHEN 4 THEN N'log4j' END,
       CASE x.K WHEN 2 THEN N'openssl' WHEN 3 THEN N'microsoft' WHEN 4 THEN N'apache' END,
       CASE x.K WHEN 2 THEN N'3.0.' + CONVERT(nvarchar(4), x.C % 7) + N'.0' WHEN 3 THEN N'8.0.5.0;8.0.' + CONVERT(nvarchar(4), 6 + x.C % 3) + N'.0' WHEN 4 THEN N'2.14.1' END,
       N'Category ' + CONVERT(nvarchar(4), x.K), x.Ci + N'|' + LOWER(x.Fk), CASE WHEN x.K IN (6, 7) THEN N'Set the policy ' + x.Fk END
FROM n CROSS APPLY (SELECT n.i / $Per AS C, n.i % 8 AS K) AS b
CROSS APPLY (SELECT b.C, b.K, N'ci-' + CONVERT(nvarchar(10), b.C) AS Ci,
                    CASE WHEN b.K IN (6, 7) THEN N'scid-' + CONVERT(nvarchar(10), (n.i % $Per) % 50) ELSE N'CVE-2026-' + CONVERT(nvarchar(10), 10000 + (n.i % $Per) * 7 + b.K) END AS Fk) AS x
WHERE NOT (@v >= 3 AND x.Ci = N'ci-2' AND x.K = 2)
ORDER BY n.i;
INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, SecurityDomain, ConfigurationId, Cve, Title, Severity, Tier, RiskScore, Component, AffectedProduct, AffectedVendor, AffectedVersion, RaFindingKey)
SELECT @c, v.A, v.A, N'R_cve', N'Endpoint', v.F, v.F, N'title ' + v.F, N'High', 2, 30, N'Application', N'openssl', N'openssl', N'3.0.1.0', v.K
FROM (VALUES (1, N'mde-x1', N'CVE-2026-5555', N'asset:mde-x1|cve-2026-5555'), (2, N'mde-x2', N'CVE-2026-5556', N'asset:mde-x2|cve-2026-5556')) AS v (O, A, F, K) ORDER BY v.O;
IF @v >= 3
    INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, SecurityDomain, ConfigurationId, Cve, Title, Severity, Tier, RiskScore, Component, AffectedProduct, AffectedVendor, AffectedVersion, RaFindingKey)
    VALUES (@c, N'ci-1', N'ci-1.contoso.test', N'R_cve', N'Endpoint', N'CVE-2026-99999', N'CVE-2026-99999', N'title CVE-2026-99999', N'Critical', 1, 55, N'Application', N'openssl', N'openssl', N'3.0.9.0', N'ci-1|cve-2026-99999');
IF @v >= 3 UPDATE sidata.Finding SET ExemptionId = 1 WHERE CollectionId = @c AND AssetKey = N'ci-5' AND Component = N'OS' AND Cve IS NOT NULL;
-- the lifecycle, as the finding lifecycle leaves it: every key of the collection open; a key gone closed as remediated
MERGE sidata.CiFindingState AS s
USING (SELECT DISTINCT LEFT(f.RaFindingKey, CHARINDEX(N'|', f.RaFindingKey) - 1) AS OwnerKey, LEFT(SUBSTRING(f.RaFindingKey, CHARINDEX(N'|', f.RaFindingKey) + 1, 900), 256) AS FindingKey
       FROM sidata.Finding AS f WHERE f.CollectionId = @c) AS x
ON s.OwnerKey = x.OwnerKey AND s.FindingKey = x.FindingKey
WHEN MATCHED THEN UPDATE SET State = N'open', LastSeen = @t, LastSnapshot = @t, ClosedAt = NULL, CloseReason = NULL
WHEN NOT MATCHED BY TARGET THEN INSERT (OwnerKey, FindingKey, CiId, State, FirstDetected, LastSeen, LastSnapshot, DueAt)
     VALUES (x.OwnerKey, x.FindingKey, CASE WHEN x.OwnerKey LIKE N'asset:%' THEN NULL ELSE LEFT(x.OwnerKey, 64) END, N'open', @t, @t, @t, DATEADD(day, 30, @t))
WHEN NOT MATCHED BY SOURCE AND s.State = N'open' THEN UPDATE SET State = N'closed', CloseReason = N'remediated', ClosedAt = @t;
IF @v >= 5 UPDATE sidata.CiFindingState SET DueAt = '2026-12-15' WHERE OwnerKey = N'ci-9';
IF @v >= 3 UPDATE sidata.Ci SET Owner = N'owner-2' WHERE CiId = N'ci-3';
IF @v >= 3 UPDATE sidata.Asset SET DepartmentId = 2 WHERE AssetKey = N'ci-8';
-- the lifecycle marker of the collection, and the findings within their accepted lifecycle (ci-10)
INSERT sidata.KeyFigure (CollectionId, Block, Figure, Value) VALUES (@c, N'meta', N'lifecycle_rows', 1);
INSERT sidata.FindingLifecycleRisk (CollectionId, FindingId) SELECT @c, FindingId FROM sidata.Finding WHERE CollectionId = @c AND (AssetKey = N'ci-10' OR (@v >= 5 AND AssetKey = N'ci-11'));
-- 3.1.66 a joined input as the derive writes it onto the finding (the department of ci-12's asset) from variant 4
IF @v >= 4 UPDATE sidata.Finding SET DepartmentId = 9 WHERE CollectionId = @c AND AssetKey = N'ci-12';
-- 3.1.66 review B (M2) PREPARED view columns the finding hash leaves out move from variant 5 (as a release that fills them otherwise):
-- a due date (ci-14), an end of support (ci-15), a CMDB name (ci-16) -- the finding hash stays, the row hash must be worked out again
IF @v >= 5 UPDATE sidata.Finding SET FixDueDate = '2027-01-15' WHERE CollectionId = @c AND AssetKey = N'ci-14';
IF @v >= 5 UPDATE sidata.Finding SET EosDate = '2027-02-01', EosStatus = N'End of support' WHERE CollectionId = @c AND AssetKey = N'ci-15';
IF @v >= 5 UPDATE sidata.Finding SET ContextCmdbName = N'cmdb-ci-16-renamed' WHERE CollectionId = @c AND AssetKey = N'ci-16';
MERGE sidata.CiBuildState AS b USING (SELECT N'FindingStateSnapshot' AS Name, CONVERT(NVARCHAR(400), @t, 127) AS Value) AS v ON b.Name = v.Name
WHEN MATCHED THEN UPDATE SET Value = v.Value WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (v.Name, v.Value);
SELECT @c;
"@
    }
    function script:Get-CiSql([int]$Cis) {
        @"
WITH n AS (SELECT TOP ($Cis) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) - 1 AS i FROM sys.all_objects a CROSS JOIN sys.all_objects b)
INSERT sidata.Ci (CiId, Class, Name, Tier, Lifecycle, CollectionTime, Owner, Department, AssetType, OsName, OsVersion, IpAddress, Environment)
SELECT N'ci-' + CONVERT(nvarchar(10), i), 'device', N'ci-' + CONVERT(nvarchar(10), i), i % 4, 'active', '2026-11-01', N'owner', N'IT', N'Server', N'Windows Server 2022', N'10.0.20348', N'10.0.0.' + CONVERT(nvarchar(4), i % 250), N'Production' FROM n;
INSERT sidata.CiLink (CiId, Provider, RecordType, NativeId, IsPrimary, State, LastSeen) SELECT CiId, 'mde', 'device', N'mde-' + SUBSTRING(CiId, 4, 20), 1, 'active', '2026-11-01' FROM sidata.Ci;
INSERT sidata.Asset (AssetKey, AssetName, KeySource, FirstSeen, LastSeen, DepartmentId) SELECT CiId, CiId, 'asset', '2026-11-01', '2026-11-01', 1 FROM sidata.Ci;
INSERT cfg.Setting (Name, Scope, ValueJson, UpdatedBy) VALUES (N'SI_DataOut_Outputs', N'solution', N'"servicenow-vulnerable-item,servicenow-remediation-task,servicenow-remediation-task-finding"', N'test');
INSERT vuln.VulnerabilityItem (SysId, CorrelationId, Cve, State, FirstSeen, LastSeen, Source)
SELECT NEWID(), CiId, N'CVE-2026-10000', 'Open', '2026-11-01', '2026-11-02', 'SecurityInsight' FROM sidata.Ci;
"@
    }
    # the software evidence of a collection: openssl installed on every device (ci-11's path moves from v >= 3), log4j bundled in an
    # application on the first five; Defender's LastSeen moves every run; mde-13 not read in variant 4
    function script:Get-Evidence([int]$Cis, [int]$V, [string]$At) {
        $rows = New-Object System.Collections.Generic.List[object]; $devs = New-Object System.Collections.Generic.List[object]
        $ids = @(0..($Cis - 1) | ForEach-Object { "mde-$_" }) + @('mde-x1', 'mde-x2')
        foreach ($d in $ids) {
            if ($V -eq 4 -and $d -eq 'mde-13') { $devs.Add(@{ DeviceId = $d; State = 'unknown'; Rows = 0 }); continue }
            $n = 0; $ci = $(if ($d -match '^mde-(\d+)$') { [int]$Matches[1] } else { 1 })
            $ver = '3.0.{0}.0' -f ($ci % 7)
            $dir = $(if ($V -ge 3 -and $d -eq 'mde-11') { 'C:\Tools\OpenSSL\bin' } else { 'C:\Program Files\OpenSSL\bin' })
            $rows.Add([ordered]@{ DeviceId = $d; Vendor = 'openssl'; Product = 'openssl'; Version = $ver; PathType = 'disk'; FullPath = "$dir\libssl-3.dll"; Drive = 'C:'; InstallKind = 'installed'; Application = 'OpenSSL'; ApplicationVendor = 'openssl'; ApplicationVersion = $ver; ApplicationSource = 'inventory'; LastSeen = $At }); $n++
            $rows.Add([ordered]@{ DeviceId = $d; Vendor = 'openssl'; Product = 'openssl'; Version = $ver; PathType = 'registry'; FullPath = 'HKLM\SOFTWARE\OpenSSL'; Drive = $null; InstallKind = 'unknown'; Application = $null; ApplicationVendor = $null; ApplicationVersion = $null; ApplicationSource = $null; LastSeen = $At }); $n++
            if ($ci -lt 5 -and $d -notlike 'mde-x*') {
                $rows.Add([ordered]@{ DeviceId = $d; Vendor = 'apache'; Product = 'log4j'; Version = '2.14.1'; PathType = 'disk'; FullPath = 'D:\Apps\AppA\lib\log4j-core.jar'; Drive = 'D:'; InstallKind = 'bundled'; Application = 'AppA'; ApplicationVendor = $null; ApplicationVersion = $null; ApplicationSource = 'folder'; LastSeen = $At }); $n++
            }
            $devs.Add(@{ DeviceId = $d; State = 'read'; Rows = $n })
        }
        @{ CollectionTime = $At; Devices = $devs.ToArray(); Rows = $rows.ToArray() }
    }
    # ---- WHAT IS COMPARED: every row of the collection as one SHA-256 each (the multiset), ChangedAt as the build that set it ----
    function script:Get-Snapshot([string]$Db, [int]$Cid) {
        $cols = { param($t, $skip) @(Sql $Db "SELECT c.name FROM sys.columns AS c WHERE c.object_id = OBJECT_ID(N'$t') ORDER BY c.column_id" @{} 'reader' | ForEach-Object { $_.name } | Where-Object { $_ -notin $skip }) }
        $tc = (& $cols 'sidata.RemediationTask' @('ChangedAt') | ForEach-Object { "t.[$_]" }) -join ', '
        $lc = (& $cols 'sidata.RemediationTaskFinding' @() | ForEach-Object { "l.[$_]" }) -join ', '
        $rc = (& $cols 'sidata.RemediationTaskRollup' @() | ForEach-Object { "r.[$_]" }) -join ', '
        $trc = (& $cols 'sidata.RemediationTaskTrend' @() | ForEach-Object { "r.[$_]" }) -join ', '
        $q = @"
SELECT 'task' AS K, CONVERT(varchar(64), HASHBYTES('SHA2_256', (SELECT $tc, (SELECT MAX(b.Ord) FROM dbo.BuildTimes AS b WHERE t.ChangedAt >= DATEADD(millisecond, -5, b.StartAt) AND t.ChangedAt <= DATEADD(millisecond, 5, b.EndAt)) AS ChangedBy FOR JSON PATH, INCLUDE_NULL_VALUES, WITHOUT_ARRAY_WRAPPER)), 2) AS H
FROM sidata.RemediationTask AS t WHERE t.CollectionId = @c
UNION ALL SELECT 'link', CONVERT(varchar(64), HASHBYTES('SHA2_256', (SELECT $lc FOR JSON PATH, INCLUDE_NULL_VALUES, WITHOUT_ARRAY_WRAPPER)), 2) FROM sidata.RemediationTaskFinding AS l WHERE l.CollectionId = @c
UNION ALL SELECT 'rollup', CONVERT(varchar(64), HASHBYTES('SHA2_256', (SELECT $rc FOR JSON PATH, INCLUDE_NULL_VALUES, WITHOUT_ARRAY_WRAPPER)), 2) FROM sidata.RemediationTaskRollup AS r WHERE r.CollectionId = @c
UNION ALL SELECT 'trend', CONVERT(varchar(64), HASHBYTES('SHA2_256', (SELECT $trc FOR JSON PATH, INCLUDE_NULL_VALUES, WITHOUT_ARRAY_WRAPPER)), 2) FROM sidata.RemediationTaskTrend AS r WHERE r.CollectionId = @c
UNION ALL SELECT 'mark', CONVERT(varchar(64), HASHBYTES('SHA2_256', CONCAT(CASE WHEN x.RemediationTasksAt IS NULL THEN N'-' ELSE N'built' END, N'|', x.RemediationTaskMinAssets)), 2) FROM sidata.Collection AS x WHERE x.CollectionId = @c
"@
        $rows = @(Sql $Db $q @{ c = $Cid } 'reader' | ForEach-Object { '{0}:{1}' -f $_.K, $_.H } | Sort-Object)
        # the SQL hand-off views (the newest built collection): every column but the moments of the row
        foreach ($vw in 'snowstage.vImportRemediationTask', 'snowstage.vImportRemediationTaskFinding') {
            $vc = (& $cols $vw @() | Where-Object { $_ -notmatch 'Changed|Updated|Modified' } | ForEach-Object { "v.[$_]" }) -join ', '
            $rows += @(Sql $Db "SELECT CONVERT(varchar(64), HASHBYTES('SHA2_256', (SELECT $vc FOR JSON PATH, INCLUDE_NULL_VALUES, WITHOUT_ARRAY_WRAPPER)), 2) AS H FROM $vw AS v" @{} 'reader' | ForEach-Object { 'view:' + $_.H } | Sort-Object)
        }
        $rows += @(Sql $Db "SELECT CONVERT(varchar(64), HASHBYTES('SHA2_256', (SELECT v.CollectionTime, v.CiId, v.DeviceId, v.Vendor, v.Product, v.Version, v.PathType, v.FullPath, v.Drive, v.InstallKind, v.Application, v.ApplicationVendor, v.ApplicationVersion, v.ApplicationSource, v.LastSeen FOR JSON PATH, INCLUDE_NULL_VALUES, WITHOUT_ARRAY_WRAPPER)), 2) AS H FROM sidata.vSoftwareEvidence AS v" @{} 'reader' | ForEach-Object { 'evview:' + $_.H } | Sort-Object)
        , $rows
    }
    function script:Compare-Snapshot($A, $B) {
        $d = @(Compare-Object -ReferenceObject @($A) -DifferenceObject @($B) | ForEach-Object { '{0} {1}' -f $_.SideIndicator, $_.InputObject })
        , $d
    }
    $script:Counts = 'Tasks', 'Open', 'Closed', 'NewlyClosed', 'Kept', 'Reopened', 'Links', 'Findings', 'NoTask', 'OwnRows', 'CompleteReports', 'Held', 'HeldLists'
}

Describe 'the remediation tasks from changes are the full build, row for row, collection after collection' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'engine\pro-data\_shared\SI-DataRemediationTask.ps1')
        if (-not $script:LocalSql) { return }
        $script:BaseTree = Get-Tree $script:Base
        $script:NewTree = $(if ($env:SI_1484_UNDER_TEST_REF) { Get-Tree $env:SI_1484_UNDER_TEST_REF } else { $script:SIRoot })
        $script:V = [ordered]@{
            base  = @{ Name = 'base'; Tree = $script:BaseTree; OneModel = '' }
            on    = @{ Name = 'on'; Tree = $script:NewTree; OneModel = 'on'; Hash = (-not $env:SI_1484_UNDER_TEST_REF) }
            off   = @{ Name = 'off'; Tree = $script:NewTree; OneModel = 'off' }
            check = @{ Name = 'check'; Tree = $script:NewTree; OneModel = 'on' }
            flip  = @{ Name = 'flip'; Tree = $script:NewTree; OneModel = 'on'; Hash = (-not $env:SI_1484_UNDER_TEST_REF) }
            # 3.1.66 (owner 2026-12-01 "i propose these chk go out"): the check out of the run -- 'every' makes it ON DEMAND
            # (-CheckAll) on every collection, 'on' never does; the output must be the same, row for row
            every = @{ Name = 'every'; Tree = $script:NewTree; OneModel = 'on'; Hash = (-not $env:SI_1484_UNDER_TEST_REF) }
            # 2026-12-04 (datasync speed batch A item 1): the data sync makes NO finding hash any more -- the build from changes with the
            # one model on and no finding hashes (every finding hashed, the fallback) must be the base's, row for row
            nohash = @{ Name = 'nohash'; Tree = $script:NewTree; OneModel = 'on' }
        }
        # #1486 the flip database's switch per collection (the evidence write and the build of that collection alike)
        $script:FlipAt = @{ 1 = 'on'; 2 = 'off'; 3 = 'on'; 4 = 'off'; 5 = 'on'; 6 = 'on' }
        $cis = 24; $per = 8
        foreach ($k in @($script:V.Keys)) {
            $script:V[$k].Db = New-CarryDb $k $script:V[$k].Tree
            Sql $script:V[$k].Db (Get-CiSql $cis)
        }
        # the collections: 1 the first, 2 unchanged, 3 changed, 4 unchanged (a device not read), 5 unchanged (a closed task leaves by the
        # retention: kept 1 day), 6 a report incomplete -- and in the switched-on database the evidence written IN FULL (one model off
        # in the collection while the build is on: never trusted as unchanged)
        $script:Plan = @(@{ V = 1 }, @{ V = 1 }, @{ V = 3 }, @{ V = 4 }, @{ V = 5 }, @{ V = 6 })
        $script:Res = @{}; $script:Snap = @{}; $script:EvIds = @{}; $script:Cid = @{}
        foreach ($k in @($script:V.Keys)) { $script:Res[$k] = @{}; $script:Snap[$k] = @{}; $script:EvIds[$k] = @{}; $script:Cid[$k] = @{} }
        $fill = Get-FillSql $cis $per
        for ($i = 0; $i -lt $script:Plan.Count; $i++) {
            $ord = $i + 1; $vv = [int]$script:Plan[$i].V
            $at = ([datetime]'2026-11-01T03:00:00').AddDays($i).ToString('yyyy-MM-ddTHH:mm:ss.fff')

            $ev = Get-Evidence $cis $vv $at
            foreach ($k in @($script:V.Keys)) {
                $vr = $script:V[$k]
                if ($k -eq 'check' -and $ord -gt 5) { continue }
                $script:Cid[$k][$ord] = [int](Sql $vr.Db $fill @{ At = $at; v = $vv } 'scalar')
                $evx = @{}
                if ($k -eq 'on' -and $ord -eq 6) { $evx['OneModel'] = 'off' }
                if ($k -eq 'flip') { $evx['OneModel'] = $script:FlipAt[$ord] }
                $null = Invoke-Step $vr 'evidence' $ev $ord $evx
                $script:EvIds[$k][$ord] = @(Sql $vr.Db 'SELECT CONCAT(DeviceId, N''|'', EvidenceId) AS X FROM sidata.SoftwareEvidence' @{} 'reader' | ForEach-Object { $_.X } | Sort-Object)
                $bx = @{ KeepClosedDays = 1 }
                if ($k -eq 'flip') { $bx['OneModel'] = $script:FlipAt[$ord] }
                if ($k -eq 'every') { $bx['CheckAll'] = $true }
                if ($k -eq 'check' -and $ord -eq 4) {
                    # THE CHECK'S OWN PROOF: a stored row of the previous build a carry would copy, but the full build works out
                    # again (its context words) -- the check must find it, build the collection in full and say so
                    # a CI collection 3 CARRIED (not one its check built in full: that one is decided again by the next build anyway)
                    $script:Tampered = [string](Sql $vr.Db "SELECT TOP (1) ci.OwnerKey FROM sidata.RemediationTaskCiInput AS ci WHERE ci.CollectionId = @c AND ci.Dirty = 0 AND EXISTS (SELECT 1 FROM sidata.RemediationTask AS t WHERE t.CollectionId = @c AND t.OwnerKey = ci.OwnerKey AND t.InThisCollection = 1) ORDER BY ci.OwnerKey" @{ c = $script:Cid[$k][3] } 'scalar')
                    $script:Tampered | Should -Not -BeNullOrEmpty -Because 'collection 3 carries CIs'
                    Sql $vr.Db "UPDATE sidata.RemediationTask SET WhatToDo = N'tampered' WHERE CollectionId = @c AND OwnerKey = @o AND InThisCollection = 1" @{ c = $script:Cid[$k][3]; o = $script:Tampered }
                    $bx['CheckAll'] = $true
                }
                $script:Res[$k][$ord] = Invoke-Step $vr 'build' $null $ord $bx
                $script:Snap[$k][$ord] = Get-Snapshot $vr.Db $script:Cid[$k][$ord]
                # A SEED (reviewer A, #1492): a collection is folded AFTER its build -- the data sync folds every kept collection
                # that is due, so a finding of the base moves out of sidata.Finding into sidata.FindingEvidence after its tasks
                # were built. The same move in every database: ci-2's openssl finding of collection 2 (the next collection closes
                # its task: the build reads the base's row through the link) and ci-20's of collection 4 (unchanged next time:
                # carried). The next collection must still be the base commit's, row for row.
                $fold = @{ 2 = 'ci-2'; 4 = 'ci-20' }
                if ($fold.ContainsKey($ord)) {
                    Sql $vr.Db @"
INSERT sidata.FindingEvidence (CollectionId, FindingId, OwnKey, CanonicalKey, RuleId, ReportName, ConfigurationId, Title, Severity, CarriedFrom, MovedAt, RowJson)
SELECT f.CollectionId, f.FindingId, f.RaFindingKey,
       (SELECT TOP (1) g.RaFindingKey FROM sidata.Finding AS g WHERE g.CollectionId = f.CollectionId AND g.AssetKey = f.AssetKey AND g.FindingId <> f.FindingId ORDER BY g.FindingId),
       N'test-fold', f.ReportName, f.ConfigurationId, f.Title, f.Severity, f.CarriedFrom, SYSUTCDATETIME(), (SELECT f.FindingId, f.RaFindingKey FOR JSON PATH, WITHOUT_ARRAY_WRAPPER)
FROM sidata.Finding AS f WHERE f.CollectionId = @c AND f.AssetKey = @a AND f.AffectedProduct = N'openssl';
DELETE FROM sidata.Finding WHERE CollectionId = @c AND AssetKey = @a AND AffectedProduct = N'openssl';
"@ @{ c = $script:Cid[$k][$ord]; a = $fold[$ord] }
                }
            }
        }
    }
    AfterAll { if ($script:LocalSql -and $script:V) { foreach ($k in @($script:V.Keys)) { if ($script:V[$k].Db) { Remove-CarryDb $script:V[$k].Db } } } }

    It 'collection <Ord>: the switch ON and OFF give EXACTLY the base commit''s tasks, links, task reports, hand-off views and evidence' -TestCases @(1..6 | ForEach-Object { @{ Ord = $_ } }) {
        param($Ord)
        if (-not $script:LocalSql) { Set-ItResult -Skipped -Because 'needs SI_TEST_LOCALSQL'; return }
        $b = $script:Snap['base'][$Ord]
        @($b | Where-Object { $_ -like 'task:*' }).Count | Should -BeGreaterThan 0 -Because 'the proof is not empty'
        @($b | Where-Object { $_ -like 'link:*' }).Count | Should -BeGreaterThan 0
        foreach ($k in 'on', 'off', 'flip', 'nohash') {
            $d = Compare-Snapshot $b $script:Snap[$k][$Ord]
            ($d -join "`n") | Should -BeNullOrEmpty -Because ("{0}: collection {1} must be row for row the base's ({2} row(s) differ)" -f $k, $Ord, @($d).Count)
            foreach ($n in $script:Counts) { [string]$script:Res[$k][$Ord].Result.$n | Should -Be ([string]$script:Res['base'][$Ord].Result.$n) -Because "$k collection $Ord count $n" }
            # the software evidence as every reader returns it (Get-SISoftwareEvidence: the device's run, every column)
            $e = @(Compare-Object @($script:Res['base'][$Ord].Evidence | Sort-Object) @($script:Res[$k][$Ord].Evidence | Sort-Object))
            $e.Count | Should -Be 0 -Because "$k collection ${Ord}: the evidence read back is the base's"
        }
    }
    It '3.1.66 THE HASHES OF AN UNCHANGED FINDING ARE KEPT: every working row of every build from changes holds exactly the hashes worked out fresh from its row; unchanged collections keep most, a changed input (a department on the finding, a lifecycle-risk mark, an incomplete report) is hashed again' {
        if (-not $script:LocalSql) { Set-ItResult -Skipped -Because 'needs SI_TEST_LOCALSQL'; return }
        if ($env:SI_1484_UNDER_TEST_REF) { Set-ItResult -Skipped -Because 'the code under test is another commit'; return }
        $kept = @{}
        foreach ($k in 'on', 'flip') {
            foreach ($o in 1..6) {
                $r = $script:Res[$k][$o].Result
                if (-not $r.FromChanges) { continue }
                $r.HashCheck | Should -Not -BeNullOrEmpty -Because "$k $o"
                [long]$r.HashCheck.Missing | Should -Be 0 -Because "$k collection ${o}: every finding has its working row"
                [long]$r.HashCheck.Differ | Should -Be 0 -Because "$k collection ${o}: a kept hash equals the fresh one"
                [long]$r.HashCheck.Staged | Should -Be ([long]$r.HashCheck.N) -Because "$k collection ${o}: one working row per finding"
                if ($k -eq 'on') { $kept[$o] = @{ Kept = [long]$r.HashesKept; N = [long]$r.HashCheck.N } }
            }
        }
        # 2026-12-04 (speed batch A item 1, review 1): the 'nohash' database -- no finding hash, so the build keeps no hash (every
        # finding hashed, the fallback) and the 'on' one kept some: the comparison above is a comparison with teeth
        foreach ($o in 1..6) { [long]$script:Res['nohash'][$o].Result.HashesKept | Should -Be 0 -Because "nohash collection ${o}: nothing to keep a hash from" }
        @($kept.Values | Where-Object { $_.Kept -gt 0 }).Count | Should -BeGreaterThan 0 -Because 'the database with finding hashes did keep hashes'
        Write-Host ('[3.1.66] hashes kept per collection (on): ' + ((@($kept.Keys | Sort-Object | ForEach-Object { '{0}: {1}/{2}' -f $_, $kept[$_].Kept, $kept[$_].N })) -join '; '))
        $kept[3].Kept | Should -BeGreaterThan 0 -Because 'collection 3 keeps the hashes of its unchanged findings'
        foreach ($o in 3, 4, 5, 6) { if ($kept.ContainsKey($o)) { $kept[$o].Kept | Should -BeLessThan $kept[$o].N -Because "collection $o changed some inputs: those findings are hashed again" } }
        # M2: collection 5 moved the lifecycle-risk mark of ci-11 AND the prepared due date / end of support / CMDB name of ci-14..16
        # (8 findings each): at least those 32 are hashed again although their finding hashes did not move
        ($kept[5].N - $kept[5].Kept) | Should -BeGreaterOrEqual 32 -Because 'a changed prepared column hashes the finding again'
    }
    It 'THE FLIP (#1486): switching the one model on and off from collection to collection is the base''s, row for row; each ON collection after an OFF one is worked out in full, never carried from the OFF build' {
        if (-not $script:LocalSql) { Set-ItResult -Skipped -Because 'needs SI_TEST_LOCALSQL'; return }
        foreach ($ord in 1..6) {
            ((Compare-Snapshot $script:Snap['base'][$ord] $script:Snap['flip'][$ord]) -join "`n") | Should -BeNullOrEmpty -Because "flip collection $ord ($($script:FlipAt[$ord])) is the base's"
            [string]$script:Res['flip'][$ord].Result.OneModel | Should -Be $script:FlipAt[$ord] -Because "collection $ord was built with the switch $($script:FlipAt[$ord])"
        }
        foreach ($ord in 3, 5) { [int]$script:Res['flip'][$ord].Result.Carried | Should -Be 0 -Because "collection $ord is ON after an OFF build: nothing is carried from it" }
        Write-Host ('[#1486] FLIP carried per collection: ' + ((1..6 | ForEach-Object { '{0}:{1}={2}' -f $_, $script:FlipAt[$_], [int]$script:Res['flip'][$_].Result.Carried }) -join ', '))
    }
    It 'A BASE FOLDED AFTER ITS BUILD (#1492): the next collection is still the full build, and the unchanged CI is still carried' {
        if (-not $script:LocalSql) { Set-ItResult -Skipped -Because 'needs SI_TEST_LOCALSQL'; return }
        foreach ($p in @(@(2, 'ci-2'), @(4, 'ci-20'))) {
            foreach ($k in 'base', 'on', 'off') {
                [int](Sql $script:V[$k].Db "SELECT COUNT(*) FROM sidata.FindingEvidence WHERE CollectionId = @c AND RuleId = N'test-fold' AND OwnKey LIKE @a + N'|%'" @{ c = $script:Cid[$k][$p[0]]; a = $p[1] } 'scalar') |
                    Should -BeGreaterThan 0 -Because "control: collection $($p[0]) of $k was folded after its build"
            }
            $n = $p[0] + 1
            foreach ($k in 'on', 'off') { ((Compare-Snapshot $script:Snap['base'][$n] $script:Snap[$k][$n]) -join "`n") | Should -BeNullOrEmpty -Because "$k collection $n after its base was folded" }
        }
        # ci-20 did not change in collection 5: its inputs match the base's, so it is carried (or built as the check)
        $row = @(Sql $script:V['on'].Db 'SELECT Dirty, Sample FROM sidata.RemediationTaskCiInput WHERE CollectionId = @c AND OwnerKey = N''ci-20''' @{ c = $script:Cid['on'][5] } 'reader')
        $row.Count | Should -Be 1
        ((-not [bool]$row[0].Dirty) -or [bool]$row[0].Sample) | Should -BeTrue -Because 'the base folded after its build changes nothing the carry reads'
    }
    It 'THE CHANGE SIGNAL: on carries the CIs that did not change, and says how; off and the first build build every CI' {
        if (-not $script:LocalSql) { Set-ItResult -Skipped -Because 'needs SI_TEST_LOCALSQL'; return }
        $on = $script:Res['on']
        # a first build has nothing to carry from: the full build with no bookkeeping, said
        $on[1].Result.FirstBuild | Should -BeTrue; $on[1].Result.FromChanges | Should -BeFalse
        ($on[1].Log -join "`n") | Should -Match 'a first build: there is no previous build'
        [int]$on[1].Result.Carried | Should -Be 0 -Because 'no previous build'
        $on[2].Result.FromChanges | Should -BeTrue; $on[2].Result.FullWhy | Should -Match 'the previous build was a full build'
        # the first build has no base, so no CI of it is Stable (its build is not yet shown to change nothing): collection 2 builds
        # every CI again and shows that; the carry starts at collection 3 (its changed CIs aside)
        [int]$on[2].Result.Carried | Should -Be 0 -Because 'the first build has no base: nothing is shown Stable yet'
        foreach ($o in 4, 5) {
            [int]$on[$o].Result.Carried | Should -BeGreaterThan 0 -Because "collection $o is (mostly) unchanged"
            ([int]$on[$o].Result.Carried + [int]$on[$o].Result.BuiltCis) | Should -BeGreaterThan 20
            ($on[$o].Log -join "`n") | Should -Match 'carried \d+ CI\(s\) \(states not listed\)'
        }
        [int]$on[3].Result.BuiltCis | Should -BeGreaterOrEqual 8 -Because 'ci-1, -2, -3, -5, -6, -8, -11 and the bundled ones changed'
        [int]$on[6].Result.Carried | Should -Be 0 -Because 'a report incomplete changes every CI, and evidence written in full is never trusted as unchanged'
        foreach ($o in 1..6) {
            $script:Res['off'][$o].Result.FromChanges | Should -BeFalse
            [int]$script:Res['off'][$o].Result.Carried | Should -Be 0
            ($script:Res['off'][$o].Log -join "`n") | Should -Match 'built in full \(one model off'
        }
    }
    It 'THE EVIDENCE FROM CHANGES: an unchanged device keeps its rows (the same EvidenceId), a changed one only its changed rows; off rewrites every row' {
        if (-not $script:LocalSql) { Set-ItResult -Skipped -Because 'needs SI_TEST_LOCALSQL'; return }
        $on = $script:EvIds['on']; $off = $script:EvIds['off']
        @(Compare-Object $on[1] $on[2]).Count | Should -Be 0 -Because 'collection 2 changed no path: no row written again'
        $moved = @(Compare-Object $on[2] $on[3] | ForEach-Object { ($_.InputObject -split '\|')[0] } | Sort-Object -Unique)
        $moved | Should -Be @('mde-11') -Because 'only the device whose path moved'
        @($off[1] | Where-Object { $off[2] -contains $_ }).Count | Should -Be 0 -Because 'the full write replaces every row'
        $db = $script:V['on'].Db
        $ch = @(Sql $db "SELECT DeviceId, CONVERT(varchar(23), ChangedAt, 126) AS C, CASE WHEN HashAt = CollectionTime THEN 1 ELSE 0 END AS Trusted FROM sidata.SoftwareEvidenceDevice WHERE DeviceId IN (N'mde-0', N'mde-11', N'mde-12')" @{} 'reader')
        # collection 6 was written in full (one model off): no device's content is trusted after it
        @($ch | Where-Object { $_.Trusted -eq 1 }).Count | Should -Be 0
        $db2 = $script:V['check'].Db
        $c2 = @(Sql $db2 "SELECT DeviceId, CONVERT(varchar(19), ChangedAt, 126) AS C FROM sidata.SoftwareEvidenceDevice WHERE DeviceId IN (N'mde-11', N'mde-12', N'mde-13')" @{} 'reader')
        ($c2 | Where-Object DeviceId -eq 'mde-11').C | Should -Be '2026-11-03T03:00:00' -Because 'its path changed in collection 3'
        ($c2 | Where-Object DeviceId -eq 'mde-12').C | Should -Be '2026-11-01T03:00:00' -Because 'unchanged since collection 1 (LastSeen moves in place)'
        ($c2 | Where-Object DeviceId -eq 'mde-13').C | Should -Be '2026-11-05T03:00:00' -Because 'read again after collection 4 did not read it'
    }
    It 'THE CHECK: a carry that would differ from the full build is found; the collection is built again in full before it is marked, said, and the next run builds in full' {
        if (-not $script:LocalSql) { Set-ItResult -Skipped -Because 'needs SI_TEST_LOCALSQL'; return }
        $c = $script:Res['check']
        [int]$c[4].Result.CheckDifferences | Should -BeGreaterThan 0
        ($c[4].Log -join "`n") | Should -Match 'WARN\] remediation tasks: the check of the build from changes found \d+ CI'
        Get-SIRemediationTaskWarningText -Result $c[4].Result | Should -Match 'built again with every CI in full'
        $d = Compare-Snapshot $script:Snap['base'][4] $script:Snap['check'][4]
        ($d -join "`n") | Should -BeNullOrEmpty -Because 'what is marked is the full build'
        [int](Sql $script:V['check'].Db 'SELECT Differences FROM sidata.RemediationTaskBuildInput WHERE CollectionId = @c' @{ c = $script:Cid['check'][4] } 'scalar') | Should -BeGreaterThan 0
        $c[5].Result.FullWhy | Should -Match 'found a difference in its check'
        [int]$c[5].Result.Carried | Should -Be 0
        $d5 = Compare-Snapshot $script:Snap['base'][5] $script:Snap['check'][5]
        ($d5 -join "`n") | Should -BeNullOrEmpty
    }
    It '3.1.66 THE CHECK OUT OF THE RUN: a run checks no CI and says nothing of it; the check made on demand (-CheckAll) on every collection gives the SAME rows -- it was pure verification' {
        if (-not $script:LocalSql) { Set-ItResult -Skipped -Because 'needs SI_TEST_LOCALSQL'; return }
        foreach ($ord in 1..6) {
            $d = Compare-Snapshot $script:Snap['on'][$ord] $script:Snap['every'][$ord]
            ($d -join "`n") | Should -BeNullOrEmpty -Because "collection ${ord}: with the check (every carriable CI built in full and compared) and without it, the same tasks, links, reports, hand-off views"
            foreach ($n in $script:Counts) { [string]$script:Res['every'][$ord].Result.$n | Should -Be ([string]$script:Res['on'][$ord].Result.$n) -Because "collection $ord count $n" }
            [int]$script:Res['on'][$ord].Result.Checked | Should -Be 0 -Because "collection ${ord}: a run checks no CI"
            [int]$script:Res['every'][$ord].Result.CheckDifferences | Should -Be 0 -Because "collection ${ord}: nothing to find"
            ($script:Res['on'][$ord].Log -join "`n") | Should -Not -Match 'checked in full' -Because 'a run says nothing about the check'
        }
        foreach ($ord in 3..5) { [int]$script:Res['every'][$ord].Result.Checked | Should -BeGreaterThan 0 -Because "control: collection $ord had carriable CIs the on-demand check built in full" }
        $tOn = (3..6 | ForEach-Object { [double]$script:Res['on'][$_].WallSeconds } | Measure-Object -Sum).Sum
        $tEv = (3..6 | ForEach-Object { [double]$script:Res['every'][$_].WallSeconds } | Measure-Object -Sum).Sum
        Write-Host ('[3.1.66] remediation tasks, collections 3-6: without the check {0:N1} s, with the check on every carriable CI {1:N1} s' -f $tOn, $tEv)
    }
    It 'OFF IS THE BASE: with the switch off the task statements are the base commit''s, word for word' {
        if (-not $script:LocalSql) { Set-ItResult -Skipped -Because 'needs SI_TEST_LOCALSQL'; return }
        . (Join-Path $script:NewTree 'engine\pro-data\_shared\SI-DataRemediationTask.ps1')
        $plan = Get-SIFindingFieldPlan -Map ((Get-SIDataModelTemplate -Name 'finding-fields' -Root (Join-Path $script:SIRoot 'data-model')).Document)
        $f = [string[]]@((Get-SIRemediationTaskRuleFields -Plan $plan).Known)
        $now = [ordered]@{ build = (Get-SIRemediationTaskBuildSql -Fields $f); sig = (Get-SIRemediationTaskSigSql -Fields $f); soft = (Get-SIRemediationTaskSoftwareSql); write = (Get-SISoftwareEvidenceWriteSql) }
        $o = Join-Path $TestDrive 'base-sql.json'
        & pwsh -NoProfile -Command ". '$(Join-Path $script:BaseTree 'engine\pro-data\_shared\SI-DataRemediationTask.ps1')'; `$f = '$(($f -join ','))'.Split(','); @{ build = (Get-SIRemediationTaskBuildSql -Fields `$f); sig = (Get-SIRemediationTaskSigSql -Fields `$f); soft = (Get-SIRemediationTaskSoftwareSql); write = (Get-SISoftwareEvidenceWriteSql) } | ConvertTo-Json | Set-Content -LiteralPath '$o'" | Out-Null
        $was = Get-Content -LiteralPath $o -Raw | ConvertFrom-Json
        $norm = { param($t) ([regex]::Replace([string]$t, '\s+', ' ')).Trim() }
        # #1625 (3.1.86) a DECLARED change of the full build, in both modes on purpose (a retired CI's asset key is retired): taken
        # out here, exactly and only its own text, so the rest of the statement is still the base's word for word
        $ra = & $norm (Get-SIDataRetiredAssetApplySql -Owner 'x.OwnerKey' -Alias 'ra')
        $new1624 = & $norm "-- #1625 an asset key whose asset a RETIRED CI holds or held is that CI's: retired (its tasks close as asset retired, none opens) WHEN x.OwnerKey LIKE N'asset:%' THEN CASE WHEN ra.CiId IS NULL THEN N'active' ELSE N'retired' END WHEN c.CiId IS NULL"
        $was1624 = "WHEN x.OwnerKey LIKE N'asset:%' THEN N'active' WHEN c.CiId IS NULL"
        $b = & $norm $now['build']
        $b.Contains($new1624) | Should -BeTrue -Because 'the #1625 change is where it is declared'
        $b.Contains("LEFT(x.OwnerKey, 64) $ra;") | Should -BeTrue -Because 'the #1625 resolution is where it is declared'
        $now['build'] = $b.Replace($new1624, $was1624).Replace("LEFT(x.OwnerKey, 64) $ra;", 'LEFT(x.OwnerKey, 64);')
        foreach ($k in $now.Keys) { (& $norm $now[$k]) | Should -Be (& $norm $was.$k) -Because "the $k statement with the switch off is the base's" }
    }
}

Describe 'guards: every value the build reads is in a CI''s inputs; every stored column is hashed' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'engine\pro-data\_shared\SI-DataRemediationTask.ps1')
        $script:Map = (Get-SIDataModelTemplate -Name 'finding-fields' -Root (Join-Path $script:SIRoot 'data-model')).Document
        $script:Plan = Get-SIFindingFieldPlan -Map $script:Map
        $script:F = [string[]]@((Get-SIRemediationTaskRuleFields -Plan $script:Plan).Known)
        $script:Build = Get-SIRemediationTaskBuildSql -Fields $script:F
        $script:Input = Get-SIRemediationTaskInputSql -Fields $script:F
    }
    It 'every finding column the build and the task context read (alias f over sidata.Finding) is in the row hash' {
        $b = $script:Build
        $parts = @()
        $i = $b.IndexOf('    INSERT #f'); $j = $b.IndexOf('    INSERT #o', $i); $parts += $b.Substring($i, $j - $i)
        $i = $b.IndexOf('UPDATE x SET RaKey'); $j = $b.IndexOf('LEFT JOIN sidata.CiFindingState AS st ON st.OwnerKey = x.Ok', $i); $parts += $b.Substring($i, $j - $i)
        $i = $b.IndexOf('CREATE TABLE #fo'); $j = $b.IndexOf('CREATE CLUSTERED INDEX CX_fo', $i); $parts += $b.Substring($i, $j - $i)
        $read = @([regex]::Matches(($parts -join "`n"), '\bf\.([A-Za-z_][A-Za-z0-9_]*)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        $read.Count | Should -BeGreaterThan 15 -Because 'control: the build reads the finding'
        # the row hash holds the signature as it was worked out (sg.SigHash = Get-SIRemediationTaskSigExpr) and every other column
        $h = (Get-SIRemediationTaskRowHashSql -Fields $script:F) + "`n" + (Get-SIRemediationTaskSigExpr -Fields $script:F)
        (Get-SIRemediationTaskInputSql -Fields $script:F) | Should -Match ([regex]::Escape("CROSS APPLY (SELECT CONVERT(binary(32), " + (Get-SIRemediationTaskSigExpr -Fields $script:F) + ") AS SigHash) AS sg"))
        foreach ($c in $read) { if ($c -in 'FindingId', 'CollectionId') { continue }; $h | Should -Match ('\bf\.' + $c + '\b') -Because "the build reads f.$c" }
    }
    It 'every CI and lifecycle column the build reads is in the CI''s inputs' {
        $b = $script:Build
        # the CI's values: the owners' lifecycle (#o: alias c over sidata.Ci) and the task's context (alias ci over sidata.Ci)
        $i = $b.IndexOf('    INSERT #o'); $j = $b.IndexOf('    INSERT #p SELECT', $i); $seg = $b.Substring($i, $j - $i)
        $i = $b.IndexOf("-- the CI's values"); $j = $b.IndexOf("-- #1364's evidence", $i); $seg2 = $b.Substring($i, $j - $i)
        $ci = @(@([regex]::Matches($seg, '\bc\.([A-Za-z]+)\b')) + @([regex]::Matches($seg2, '\bci\.([A-Za-z]+)\b')) | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        $ci.Count | Should -BeGreaterThan 8 -Because 'control: the build reads the CI'
        foreach ($c in $ci) { if ($c -eq 'CiId') { continue }; $script:Input | Should -Match ('\bc\.' + $c + '\b') -Because "the build reads the CI's $c" }
        $st = @([regex]::Matches($b, '\bst\.([A-Za-z]+)\b') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        foreach ($c in $st) { if ($c -in 'OwnerKey', 'FindingKey') { continue }; $script:Input | Should -Match ('\bst\.' + $c + '\b') -Because "the build reads the lifecycle's $c" }
        $script:Input | Should -Match 'sidata\.Asset AS ad' ; $script:Input | Should -Match 'sidata\.SoftwareEvidenceDevice' ; $script:Input | Should -Match 'sidata\.FindingEvidence'
    }
    It 'EVERY COLUMN of every input table the build reads -- through any alias, in every statement -- is in the CI''s inputs; a column added later fails here' {
        # (reviewer B, #1484: a column the build starts to read but the inputs leave out would carry a stale value until the check
        # met that CI.) The real columns of each table come from the schema (sys.columns), so an alias another table also uses in
        # a statement adds no false column; every column the build reads through an alias of the table must be read by the inputs.
        if (-not $script:LocalSql) { Set-ItResult -Skipped -Because 'needs SI_TEST_LOCALSQL'; return }
        $reads = {
            param([string]$Text, [string]$Table, [switch]$SkipBase)
            $set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            foreach ($st in ($Text -split ';\s*\r?\n')) {
                # the alias: with or without AS, a table hint (WITH (...)) before it allowed; a keyword after the table is no alias
                $al = @([regex]::Matches($st, "sidata\.$Table\b(?:\s+WITH\s*\((?:[^()]|\([^()]*\))*\))?\s+(?:AS\s+)?(?!(?i:AS|WITH|ON|WHERE|SET|JOIN|INNER|LEFT|RIGHT|FULL|CROSS|OUTER|GROUP|ORDER|UNION|EXCEPT|INTERSECT|HAVING|OPTION|OUTPUT|VALUES|SELECT|FROM|INTO|WHEN|THEN|ELSE|END|AND|OR|NOT|PIVOT|UNPIVOT|TABLESAMPLE|DEFAULT)\b)([A-Za-z_][A-Za-z0-9_]*)\b") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
                # -SkipBase: an alias whose statement reads the PREVIOUS (base) collection's rows (<alias>.CollectionId = @b) -- fixed once
                # that collection was built; the same alias over the current collection, or by any other name, is checked
                foreach ($a in $al) { if ($SkipBase -and $st -match ("(?<![\w.@#])$a\.CollectionId\s*=\s*@b\b")) { continue }; foreach ($m in [regex]::Matches($st, "(?<![\w.@#])$a\.\[?([A-Za-z_][A-Za-z0-9_]*)")) { [void]$set.Add($m.Groups[1].Value) } }
            }
            @($set)
        }
        # the reader's own proof: every way T-SQL names an alias is found; a keyword after the table, another table of a longer
        # name and a base-collection read are not taken for the current collection's columns
        $self = @(
            @('SELECT a.Title FROM sidata.Finding a WHERE a.Cve = N''x'';', @('Cve', 'Title')),
            @('SELECT b.Severity FROM sidata.Finding WITH (NOLOCK) b;', @('Severity')),
            @('SELECT c.Tier FROM sidata.Finding WITH (NOLOCK, INDEX(IX_x)) AS c;', @('Tier')),
            @('SELECT d.RiskScore FROM sidata.Finding AS d WITH (NOLOCK);', @('RiskScore')),
            @(('SELECT e.Title FROM sidata.Finding' + "`n" + '    AS e;'), @('Title')),
            @('DELETE FROM sidata.Finding WHERE CollectionId = 1; UPDATE sidata.Finding SET Tier = 1;', @()),
            @('SELECT z.Title FROM sidata.FindingEvidence z JOIN sidata.FindingEvidence AS y ON y.Title = z.Title;', @()),
            @('SELECT bf.Tier FROM x LEFT JOIN sidata.Finding AS bf ON bf.CollectionId = @b AND bf.FindingId = x.F;', @()),
            @('SELECT bf.Title FROM sidata.Finding AS bf WHERE bf.CollectionId = @c;', @('CollectionId', 'Title'))
        )
        foreach ($s in $self) {
            $got = @(& $reads $s[0] 'Finding' -SkipBase | Sort-Object)
            ($got -join ',') | Should -Be ((@($s[1]) | Sort-Object) -join ',') -Because "the reader over: $($s[0])"
        }
        # what the build runs: the full statements (the CIs built) and the statements from changes (the carry), the signatures,
        # the software units and the working rows
        $build = @((Get-SIRemediationTaskBuildSql -Fields $script:F), (Get-SIRemediationTaskBuildSql -Fields $script:F -Changes),
                   (Get-SIRemediationTaskSigSql -Fields $script:F), (Get-SIRemediationTaskSigSql -Fields $script:F -Changes),
                   (Get-SIRemediationTaskSoftwareSql), (Get-SIRemediationTaskSoftwareSql -Changes),
                   (Get-SIRemediationTaskStageSql -Part 'sig'), (Get-SIRemediationTaskStageSql -Part 'split')) -join ";`n"
        # what the inputs read: the CI's parts (any alias of the table), plus each finding row's hash and its signature (alias f
        # over sidata.Finding, lr over sidata.FindingLifecycleRisk -- fragments the input statement places in its finding read)
        $inputs = $script:Input
        $rowHash = (Get-SIRemediationTaskRowHashSql -Fields $script:F) + "`n" + (Get-SIRemediationTaskSigExpr -Fields $script:F)
        $frag = @{ Finding = 'f'; FindingLifecycleRisk = 'lr' }
        $inputReads = {
            param([string]$T)
            $i = @(& $reads $inputs $T)
            if ($frag.ContainsKey($T)) { $i += @([regex]::Matches($rowHash, "(?<![\w.@#])$($frag[$T])\.([A-Za-z_][A-Za-z0-9_]*)") | ForEach-Object { $_.Groups[1].Value }) }
            @($i | Sort-Object -Unique)
        }
        # the software evidence's content is in the device's content hash (every column but the three per-run ones below)
        if (-not (Get-Command -Name Get-SISoftwareEvidenceRowHashSql -ErrorAction SilentlyContinue)) { . (Join-Path $script:SIRoot 'engine\_shared\SI-SoftwareEvidence.ps1') }
        $evHash = Get-SISoftwareEvidenceRowHashSql -A 'x'
        $db = New-CarryDb 'guard' $script:SIRoot
        try {
            $colsOf = { param($t) @(Sql $db "SELECT name FROM sys.columns WHERE object_id = OBJECT_ID(N'sidata.$t')" @{} 'reader' | ForEach-Object { $_.name }) }
            # the keys a row is found by (they decide WHICH rows are read; the rows' values are what is hashed)
            $keys = @{ Finding = @('FindingId', 'CollectionId'); Ci = @('CiId'); CiFindingState = @('OwnerKey', 'FindingKey'); Asset = @('AssetKey')
                       CiLink = @(); FindingEvidence = @('CollectionId'); FindingLifecycleRisk = @('CollectionId', 'FindingId'); SoftwareEvidenceDevice = @('DeviceId') }
            $check = {
                param([string]$BuildText)
                $miss = New-Object System.Collections.Generic.List[string]; $seen = 0
                foreach ($t in $keys.Keys) {
                    $real = & $colsOf $t
                    $real.Count | Should -BeGreaterThan 1 -Because "control: sidata.$t is in the schema"
                    # the PREVIOUS collection's rows (read through the previous build's links; <alias>.CollectionId = @b) are fixed once that
                    # collection was built (a fold of it after its build is the seed above: the carry still equals the full build)
                    $b = @(& $reads $BuildText $t -SkipBase:($t -eq 'Finding') | Where-Object { $_ -in $real -and $_ -notin $keys[$t] })
                    $seen += $b.Count
                    $i = @(& $inputReads $t)
                    foreach ($c in $b) { if ($c -notin $i) { $miss.Add("sidata.$t.$c") } }
                }
                # the software evidence: every content column the build reads is in the content hash; the per-run ones never are read
                $real = & $colsOf 'SoftwareEvidence'
                foreach ($c in @(& $reads $BuildText 'SoftwareEvidence' | Where-Object { $_ -in $real -and $_ -ne 'DeviceId' })) {
                    $seen++
                    if ($c -in 'EvidenceId', 'CollectionTime', 'LastSeen' -or $evHash -notmatch ('\bx\.' + $c + '\b')) { $miss.Add("sidata.SoftwareEvidence.$c") }
                }
                [pscustomobject]@{ Missing = @($miss); Seen = $seen }
            }
            $r = & $check $build
            $r.Seen | Should -BeGreaterThan 30 -Because 'control: the build reads the input tables'
            ($r.Missing -join ', ') | Should -BeNullOrEmpty -Because 'every column the build reads must be in the CI''s inputs (else a carried CI keeps a stale value)'
            # the guard itself: a column the build starts to read later, through any alias, is found
            $spare = @(& $colsOf 'Finding' | Where-Object { $_ -notin $keys['Finding'] -and $_ -notin @(& $inputReads 'Finding') } | Sort-Object | Select-Object -First 1)
            $spare.Count | Should -Be 1 -Because 'control: sidata.Finding has a column the inputs do not read'
            $later = $build + ";`nSELECT z.$($spare[0]) FROM sidata.Finding AS z WHERE z.CollectionId = @c;`n"
            (& $check $later).Missing | Should -Contain "sidata.Finding.$($spare[0])"
            $later = $build + ";`nSELECT q.Lifecycle, q.Name FROM #o AS o JOIN sidata.Ci AS q ON q.CiId = o.CiId;`n"
            if ('Name' -notin @(& $inputReads 'Ci')) { (& $check $later).Missing | Should -Contain 'sidata.Ci.Name' }
        } finally { Remove-CarryDb $db }
    }
    It 'the hashed columns of the task and link tables are exactly the tables'' columns (a column added later is never left out)' {
        if (-not $script:LocalSql) { Set-ItResult -Skipped -Because 'needs SI_TEST_LOCALSQL'; return }
        $db = New-CarryDb 'cols' $script:SIRoot
        try {
            foreach ($p in @(@('Task', 'sidata.RemediationTask'), @('Link', 'sidata.RemediationTaskFinding'))) {
                $want = @(Sql $db "SELECT name FROM sys.columns WHERE object_id = OBJECT_ID(N'$($p[1])') ORDER BY column_id" @{} 'reader' | ForEach-Object { $_.name })
                @(Get-SIRemediationTaskOutColumns -Table $p[0] | ForEach-Object { $_.Name }) | Should -Be $want
            }
        } finally { Remove-CarryDb $db }
    }
    It 'the fingerprint: the same for the same build, another for another field map, value map or setting' {
        $vm = (Get-SIDataModelTemplate -Name 'value-maps' -Root (Join-Path $script:SIRoot 'data-model')).Document.maps
        $mp = $script:Map
        $a = Get-SIRemediationTaskFingerprint -Fields $script:F -Map $mp -ValueMaps $vm -KeepDays 365 -MinAssets 5
        Get-SIRemediationTaskFingerprint -Fields $script:F -Map $mp -ValueMaps $vm -KeepDays 365 -MinAssets 5 | Should -Be $a
        Get-SIRemediationTaskFingerprint -Fields $script:F -Map $mp -ValueMaps $vm -KeepDays 30 -MinAssets 5 | Should -Not -Be $a
        Get-SIRemediationTaskFingerprint -Fields $script:F -Map $mp -ValueMaps @{ x = 1 } -KeepDays 365 -MinAssets 5 | Should -Not -Be $a
        Get-SIRemediationTaskFingerprint -Fields $script:F -Map $mp -ValueMaps $vm -KeepDays 365 -MinAssets 6 | Should -Not -Be $a
        Get-SIRemediationTaskFingerprint -Fields $script:F -Map @{ other = 'map' } -ValueMaps $vm -KeepDays 365 -MinAssets 5 | Should -Not -Be $a
        $a | Should -Match '^[0-9a-f]{64}$'
    }
}

Describe 'THE WIRING: the endpoint collection reads the SAME switch (SI_Data_OneModel) through the one shared reader' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'engine\asset-profiling\discovery\Get-SIDefenderSoftwareEvidence.ps1')
        . (Join-Path $script:SIRoot 'engine\pro-data\_shared\SI-DataOneModel.ps1')
        . (Join-Path $script:SIRoot 'engine\pro-data\_shared\SI-DataRemediationTask.ps1')
        $script:D = 'aaaa0000aaaa0000aaaa0000aaaa0000aaaa0001'
        $script:Q = {
            param($kql)
            if ($kql -match 'take 1') { return @([pscustomobject]@{ DeviceId = $script:D }) }
            @([pscustomobject]@{ DeviceId = $script:D; Kind = 'e'; SoftwareVendor = 'openssl'; SoftwareName = 'openssl'; SoftwareVersion = '3.0.1'; DiskPaths = '["C:\\Program Files\\OpenSSL\\bin\\libssl-3.dll"]'; RegistryPaths = '[]'; LastSeenTime = '2026-11-15T03:00:00Z' })
        }
        function script:Invoke-Collector([string]$Setting, $Job) {
            $global:SI_Data_OneModel = $Job
            $seen = New-Object System.Collections.Generic.List[string]
            $sql = {
                param($s, $p, $m)
                $seen.Add([string]$s)
                if ($s -match 'FROM cfg\.Setting') { if ($null -eq $Setting) { return , @() }; return , @([pscustomobject]@{ ValueJson = $Setting }) }
                if ($s -match 'INSERT sidata\.SoftwareEvidence') { return @([pscustomobject]@{ Written = 1; Changed = 0 }) }
                @([pscustomobject]@{ Removed = 0 })
            }.GetNewClosure()
            try { $r = Read-SIDefenderSoftwareEvidence -DeviceIds @($script:D) -Query $script:Q -Invoke $sql -CollectionTime ([datetime]'2026-11-16T03:00:00Z') }
            finally { $global:SI_Data_OneModel = $null }
            [pscustomobject]@{ Result = $r; Sql = @($seen) }
        }
    }
    It 'the collection''s call site leaves the mode to the shared reader (no switch of its own), and that reader ships beside the collector' {
        $c = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\asset-profiling\stages\Invoke-Collect.ps1'))
        $c | Should -Match 'Read-SIDefenderSoftwareEvidence -DeviceIds'
        $c | Should -Not -Match 'OneModel' -Because 'the collector never decides the mode itself'
        $ev = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-SoftwareEvidence.ps1'))
        $ev | Should -Match "Combine\(\(Split-Path -Parent \`$PSScriptRoot\), 'pro-data', '_shared', 'SI-DataOneModel\.ps1'\)"
        Test-Path -LiteralPath (Join-Path $script:SIRoot 'engine\pro-data\_shared\SI-DataOneModel.ps1') | Should -BeTrue
        $ev | Should -Not -Match 'SI_Data_OneModel\s*='
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\Dockerfile')) | Should -Match '(?m)^COPY \. /app/' -Because 'the collector image carries the whole solution, the shared reader included'
        $pub = Get-Content -LiteralPath (Join-Path $script:SIRoot 'solution.publish.json') -Raw | ConvertFrom-Json
        @($pub.excludePaths | Where-Object { $_ -match 'SI-DataOneModel|pro-data/_shared/?$|pro-data/?$' }).Count | Should -Be 0 -Because 'both editions carry it'
        (Get-SIDataOneModelContract).Setting | Should -Be 'SI_Data_OneModel'
    }
    It 'the database setting decides the collector''s write (off = the full write of the base; on = from changes), the job''s own value wins, and the run says which' {
        $off = Invoke-Collector '"off"' $null
        $off.Result.OneModel | Should -Be 'off'
        @($off.Sql | Where-Object { $_ -match 'INSERT sidata\.SoftwareEvidence' }) | ForEach-Object { $_ | Should -Match '@first = 1' }
        @($off.Sql | Where-Object { $_ -match 'HashAt' }).Count | Should -Be 0
        Format-SIDefenderSoftwareEvidenceLine -Result $off.Result -Asked 1 | Should -Match 'written in full: one model off'
        $on = Invoke-Collector $null $null
        $on.Result.OneModel | Should -Be 'on' -Because 'not set = on, the default'
        @($on.Sql | Where-Object { $_ -match 'INSERT sidata\.SoftwareEvidence' -and $_ -match 'HashAt = @t' }).Count | Should -BeGreaterThan 0
        Format-SIDefenderSoftwareEvidenceLine -Result $on.Result -Asked 1 | Should -Match 'written from changes'
        (Invoke-Collector '"on"' 'off').Result.OneModel | Should -Be 'off' -Because 'the job''s own value (the custom file) wins, as in every part'
        # every write of ONE read takes the same mode (read once)
        @($on.Sql | Where-Object { $_ -match 'FROM cfg\.Setting' }).Count | Should -Be 1
    }
    It 'a collection written in full is never taken as unchanged by a task build that is on (the two parts cannot disagree into wrong tasks)' {
        $i = Get-SIRemediationTaskInputSql -Fields @('si_title')
        $i | Should -Match 'WHEN s\.HashAt = s\.CollectionTime THEN ISNULL\(CONVERT\(varchar\(64\), s\.ContentHash, 2\)'
        $i | Should -Match 'ELSE CONVERT\(nvarchar\(36\), NEWID\(\)\) END'
        Get-SISoftwareEvidenceWriteSql | Should -Not -Match 'HashAt' -Because 'the full write never vouches for a device''s content'
    }
}

if ($env:SI_TEST_SCALE -eq '1') { Describe 'the remediation tasks from changes at a large install''s size: the same rows, the time measured (on demand)' -Tag 'Scale' {
    BeforeAll {
        if (-not $script:LocalSql) { return }
        $script:BaseTree = Get-Tree $script:Base
        $cis = 4000; if ($env:SI_BENCH_CIS) { $cis = [int]$env:SI_BENCH_CIS }
        $per = 40
        # #1486 SI_1486_FLIP=1: the base and the FLIP database only (the runner's SQL disk holds two databases of three 150,000-finding
        # collections, not three; the ON database's own proof is #1484's run of this describe without the variable)
        if ($env:SI_1486_FLIP -eq '1') { $script:SV = [ordered]@{ base = @{ Name = 'sbase'; Tree = $script:BaseTree; OneModel = '' }; flip = @{ Name = 'sflip'; Tree = $script:SIRoot; OneModel = 'on' } } }
        else { $script:SV = [ordered]@{ base = @{ Name = 'sbase'; Tree = $script:BaseTree; OneModel = '' }; on = @{ Name = 'son'; Tree = $script:SIRoot; OneModel = 'on' } } }
        $script:SFlip = @{ 1 = 'on'; 2 = 'off'; 3 = 'on' }
        foreach ($k in @($script:SV.Keys)) { $script:SV[$k].Db = New-CarryDb $script:SV[$k].Name $script:SV[$k].Tree; Sql $script:SV[$k].Db (Get-CiSql $cis) }
        $fill = Get-FillSql $cis $per
        $script:SR = @{ base = @{}; on = @{}; flip = @{} }; $script:SS = @{ base = @{}; on = @{}; flip = @{} }
        # 1 the first, 2 unchanged, 3 changed (the variant's CIs + a severity on 2 % of the CIs)
        foreach ($ord in 1, 2, 3) {
            $at = ([datetime]'2026-11-01T03:00:00').AddDays($ord - 1).ToString('yyyy-MM-ddTHH:mm:ss.fff')
            $vv = $(if ($ord -eq 3) { 3 } else { 1 })
            $ev = Get-Evidence $cis $vv $at
            foreach ($k in @($script:SV.Keys)) {
                $vr = $script:SV[$k]
                $cid = [int](Sql $vr.Db $fill @{ At = $at; v = $vv } 'scalar')
                if ($ord -eq 3) { Sql $vr.Db "UPDATE sidata.Finding SET Severity = N'Critical' WHERE CollectionId = @c AND ABS(CHECKSUM(AssetKey)) % 50 = 0 AND Component = N'Application'" @{ c = $cid } }
                $ex = @{}; $bxs = @{ KeepClosedDays = 1 }
                if ($k -eq 'flip') { $ex['OneModel'] = $script:SFlip[$ord]; $bxs['OneModel'] = $script:SFlip[$ord] }
                $w = Invoke-Step $vr 'evidence' $ev $ord $ex
                $b = Invoke-Step $vr 'build' $null $ord $bxs
                $script:SR[$k][$ord] = @{ Build = $b; Evidence = $w }
                $script:SS[$k][$ord] = Get-Snapshot $vr.Db $cid
                Write-Host ('SCALE {0,-4} collection {1}: evidence write {2,7:N1} s; task build {3,7:N1} s (phases: {4}); carried {5}, built {6}' -f $k, $ord, $w.WallSeconds, [double]$b.Result.Seconds, $b.Result.Phases, $b.Result.Carried, $b.Result.BuiltCis)
            }
        }
    }
    AfterAll { if ($script:LocalSql -and $script:SV) { foreach ($k in @($script:SV.Keys)) { if ($script:SV[$k].Db) { Remove-CarryDb $script:SV[$k].Db } } } }
    It 'THE FLIP AT SCALE (#1486): ON / OFF / ON over three collections is the base''s, row for row' {
        if (-not $script:LocalSql) { Set-ItResult -Skipped -Because 'needs SI_TEST_LOCALSQL'; return }
        if (-not $script:SV.Contains('flip')) { Set-ItResult -Skipped -Because 'the flip runs with SI_1486_FLIP=1'; return }
        foreach ($ord in 1, 2, 3) {
            $d = Compare-Snapshot $script:SS['base'][$ord] $script:SS['flip'][$ord]
            ($d | Select-Object -First 20) -join "`n" | Should -BeNullOrEmpty -Because ("flip collection {0} ({1}): {2} row(s) differ" -f $ord, $script:SFlip[$ord], @($d).Count)
            [string]$script:SR['flip'][$ord].Build.Result.OneModel | Should -Be $script:SFlip[$ord]
        }
        $t = foreach ($ord in 1, 2, 3) { 'collection {0} ({1}): build {2:N1} s, evidence {3:N1} s' -f $ord, $script:SFlip[$ord], [double]$script:SR['flip'][$ord].Build.Result.Seconds, [double]$script:SR['flip'][$ord].Evidence.WallSeconds }
        Write-Host ('SCALE FLIP ' + ($t -join '; '))
        if ($env:SI_MEASURE_OUT) { Add-Content -LiteralPath $env:SI_MEASURE_OUT -Value ('[#1486 flip] ' + ($t -join '; ')) }
    }
    It 'every collection row for row the base''s; the unchanged collection mostly carried and faster' {
        if (-not $script:LocalSql) { Set-ItResult -Skipped -Because 'needs SI_TEST_LOCALSQL'; return }
        if (-not $script:SV.Contains('on')) { Set-ItResult -Skipped -Because 'SI_1486_FLIP=1 runs the flip database in its place'; return }
        foreach ($ord in 1, 2, 3) {
            $d = Compare-Snapshot $script:SS['base'][$ord] $script:SS['on'][$ord]
            ($d | Select-Object -First 20) -join "`n" | Should -BeNullOrEmpty -Because ("collection {0}: {1} row(s) differ" -f $ord, @($d).Count)
        }
        [int]$script:SR['on'][2].Build.Result.Carried | Should -Be 0 -Because 'the first build has no base: nothing is Stable yet'
        [int]$script:SR['on'][3].Build.Result.Carried | Should -BeGreaterThan 0 -Because 'collection 3 carries every CI that did not change'
        $t = foreach ($ord in 1, 2, 3) { 'collection {0}: base {1:N1} s, on {2:N1} s (evidence base {3:N1} s, on {4:N1} s)' -f $ord, [double]$script:SR['base'][$ord].Build.Result.Seconds, [double]$script:SR['on'][$ord].Build.Result.Seconds, $script:SR['base'][$ord].Evidence.WallSeconds, $script:SR['on'][$ord].Evidence.WallSeconds }
        Write-Host ('SCALE TIMING ' + ($t -join '; '))
        if ($env:SI_MEASURE_OUT) { Add-Content -LiteralPath $env:SI_MEASURE_OUT -Value ('[#1484] ' + ($t -join '; ')) }
        # THE BAR (coordinator 2026-11-28): switch on is no slower than the base on every collection (a 10 % margin for the
        # runner's noise), and clearly faster where it carries
        foreach ($ord in 1, 2, 3) { [double]$script:SR['on'][$ord].Build.Result.Seconds | Should -BeLessOrEqual ([double]$script:SR['base'][$ord].Build.Result.Seconds * 1.10) -Because "collection $ord with the switch on is no slower than the full build" }
        [double]$script:SR['on'][3].Build.Result.Seconds | Should -BeLessThan ([double]$script:SR['base'][3].Build.Result.Seconds * 0.8) -Because 'the collection that carries is clearly faster'
    }
} }
