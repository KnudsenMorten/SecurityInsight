#Requires -Version 7.0
<#
    SecurityInsight Pro -- THE KEY FIGURES (#636, owner 2026-10-19: "we need to have some core stats relevant for mgmt like
    Missing patches (cve's) on windows vs. linux, servers vs clients and others" / "one could be report and other could be
    click to see the stats with buttons of most interesting topics so they can click around").

    ONE SOURCE for Overview > Executive overview (the topics to explore) AND Overview > Executive report (the page to read,
    its PDF and the scheduled management mail): sidata.KeyFigure, one row per collection + block + figure + two dimensions,
    written HERE once per collection by the data sync -- never computed per page load, so the two pages can never disagree.
    "Change since the last report" is the same row of the collection before.

    FROM WHAT (all stored tables; no Log Analytics read):
      sidata.Finding        the collection's findings (open = not exempted): CVE, severity, tier, exploit, end of support,
                            fix due date, the source's first-detected date
      sidata.Ci (+ CiLink)  each finding's CI (the CI id, else the CI that carries the id as a linked object) and the CI's
                            OS family (si_os_platform: windows / windows_server -> Windows, linux -> Linux, macos, ios,
                            android), device type (si_asset_type: Server, Workstation, Mobile, IoT, Network device, else
                            Other), class, lifecycle, onboarding, internet exposure, Azure VM / Defender agent, MFA, sign-in
      sidata.CiFindingState the finding lifecycle: opened / fixed in the last N days and the mean time to fix (#859: every
                            window is a setting, Get-SIKeyFigureWindowSettings)
    A device / identity attribute is the CI's CURRENT one (the CI list is current state). A figure the data cannot answer
    (no first-detected date, no due date, no MFA state ...) is written Available = 0 with the reason -- never as 0.
    Never fails the data sync. No PowerShell module.
#>

$script:SIKeyFigureBlocks = @('headline', 'patching', 'exposure', 'coverage', 'identity', 'cloud')

function Get-SIDataKeyFiguresSchemaCheckSql {
    <# 1 when the database carries the table and every column the figures read; else 0. #>
    $need = @("OBJECT_ID('sidata.KeyFigure')", "COL_LENGTH('sidata.Collection', 'KeyFiguresAt')", "COL_LENGTH('sidata.Collection', 'ContextAt')")
    foreach ($c in 'Cve', 'Severity', 'Tier', 'HasExploit', 'EosStatus', 'FixDueDate', 'SourceFirstDetected', 'ExemptionId', 'AssetKey', 'FixRecommendedUpdate', 'FixRecommendedUpdateId', 'FixRemediation', 'AffectedProduct', 'AffectedVersion', 'AffectedSoftware', 'SecurityDomain', 'ReportName') { $need += "COL_LENGTH('sidata.Finding', '$c')" }
    foreach ($c in 'Class', 'AssetType', 'OsPlatform', 'Lifecycle', 'LastSeen', 'OnboardingStatus', 'InternetExposed', 'AzureResourceType', 'MdeDeviceId',
                   'AccountEnabled', 'MfaRegistered', 'LastSignIn', 'PrivilegedAccessCount', 'AzureSubscriptionName', 'AzureSubscriptionId', 'Tier') { $need += "COL_LENGTH('sidata.Ci', '$c')" }
    $need += "OBJECT_ID('sidata.CiLink')"; $need += "OBJECT_ID('sidata.RiskExecView')"; $need += "OBJECT_ID('sidata.CiFindingState')"; $need += "COL_LENGTH('sidata.CiFindingState', 'CloseReason')"
    'SELECT CASE WHEN ' + (($need | ForEach-Object { "$_ IS NOT NULL" }) -join ' AND ') + ' THEN 1 ELSE 0 END'
}

function Get-SIDataUnfiguredSql {
    <#
        Complete Detailed collections with their prepared context and no key figures (or figures older than the context),
        among the -Newest complete ones only (#818, owner 2026-10-20: a run can be compared with the ones before it right after
        an update -- the back-fill of runs synced before the figures existed is bounded, never every stored run). Newest first.
        A run figured before the per-view finding counts existed (no protection / findings_lifecycle row, owner 2026-10-20) is
        figured again -- in the same bounded set.
    #>
    # #1218: the newest -Newest are counted among the collections the retention keeps (a removed one never takes a place)
    param([int]$Newest = 4)
    $live = ''; $liveN = ''; if (Get-Command -Name Get-SIDataLiveFilter -ErrorAction SilentlyContinue) { $live = Get-SIDataLiveFilter; $liveN = Get-SIDataLiveFilter -Alias 'n' }
    if (Get-Command -Name Get-SIDataBuildFilter -ErrorAction SilentlyContinue) { $live += Get-SIDataBuildFilter }   # #1226
    $n = [Math]::Max(1, $Newest)
    "SELECT CollectionId, CollectionTime FROM sidata.Collection WHERE Kind = N'Detailed' AND Status = 'Complete' AND ContextAt IS NOT NULL" +
    " AND (KeyFiguresAt IS NULL OR KeyFiguresAt < ContextAt OR NOT EXISTS (SELECT 1 FROM sidata.KeyFigure AS kx WHERE kx.CollectionId = sidata.Collection.CollectionId AND kx.Block = N'protection' AND kx.Figure = N'findings_lifecycle')" +
    " OR NOT EXISTS (SELECT 1 FROM sidata.KeyFigure AS ka WHERE ka.CollectionId = sidata.Collection.CollectionId AND ka.Block = N'meta' AND ka.Figure = N'active_assets_only')" +
    " OR NOT EXISTS (SELECT 1 FROM sidata.KeyFigure AS kg WHERE kg.CollectionId = sidata.Collection.CollectionId AND kg.Block = N'meta' AND kg.Figure = N'grace_by_kind')" +
    # #855 W11: a run figured before the not-onboarded devices were split by status is figured again (bounded as above)
    " OR NOT EXISTS (SELECT 1 FROM sidata.KeyFigure AS ko WHERE ko.CollectionId = sidata.Collection.CollectionId AND ko.Block = N'meta' AND ko.Figure = N'onboarding_by_status'))$live" +
    " AND CollectionId IN (SELECT TOP ($n) n.CollectionId FROM sidata.Collection AS n WHERE n.Kind = N'Detailed' AND n.Status = 'Complete'$liveN ORDER BY n.CollectionTime DESC) ORDER BY CollectionTime DESC"
}

function Get-SIKeyFigureDomainSql {
    <#
        PURE. The security domain of a finding (alias f) as the Risk Analysis domain x severity table counts it
        (Invoke-RiskAnalysis: SecurityDomain, PublicIp = PublicIP, else _DomainFromReportName on the report's name): Endpoint |
        Identity | Azure | PublicIP | Other.
    #>
    "CASE WHEN NULLIF(LTRIM(RTRIM(f.SecurityDomain)), N'') IS NOT NULL THEN CASE LOWER(LTRIM(RTRIM(f.SecurityDomain))) WHEN N'endpoint' THEN N'Endpoint' WHEN N'identity' THEN N'Identity' WHEN N'azure' THEN N'Azure' WHEN N'publicip' THEN N'PublicIP' ELSE N'Other' END" +
    " WHEN LOWER(f.ReportName) LIKE N'%public[_]ip[_]to[_]vm%' OR LOWER(f.ReportName) LIKE N'%device[_]with[_]high[_]severity[_]vulnerabilities%' THEN N'Endpoint'" +
    " WHEN LOWER(f.ReportName) LIKE N'publicip[_]%' THEN N'PublicIP'" +
    " WHEN LOWER(f.ReportName) LIKE N'device[_]%' OR LOWER(f.ReportName) LIKE N'endpoint[_]%' THEN N'Endpoint'" +
    " WHEN LOWER(f.ReportName) LIKE N'identity[_]%' OR LOWER(f.ReportName) LIKE N'%credential[_]based[_]lateral[_]movement%' OR LOWER(f.ReportName) LIKE N'%identity[_]group[_]membership%' OR LOWER(f.ReportName) LIKE N'%data[_]sensitivity[_]to[_]exposed[_]credentials%' THEN N'Identity'" +
    " WHEN LOWER(f.ReportName) LIKE N'azure[_]%' OR LOWER(f.ReportName) LIKE N'%github[_]to[_]azure%' OR LOWER(f.ReportName) LIKE N'%to[_]azure[_]resources%' THEN N'Azure'" +
    " ELSE N'Other' END"
}

function Get-SIKeyFigureOsFamilySql {
    <# PURE. The OS family of a CI (alias c) from si_os_platform. #>
    "CASE LOWER(c.OsPlatform) WHEN N'windows' THEN N'Windows' WHEN N'windows_server' THEN N'Windows' WHEN N'linux' THEN N'Linux' WHEN N'macos' THEN N'macOS' WHEN N'ios' THEN N'iOS' WHEN N'android' THEN N'Android' WHEN N'other' THEN N'Other' ELSE N'Unknown' END"
}

function Get-SIKeyFigureDeviceTypeSql {
    <# PURE. The device type of a CI (alias c) from si_asset_type (a Windows server platform without a type counts as a server). #>
    "CASE WHEN c.AssetType = N'Server' OR (c.AssetType IS NULL AND LOWER(c.OsPlatform) = N'windows_server') THEN N'Server' WHEN c.AssetType = N'Workstation' THEN N'Workstation' WHEN c.AssetType = N'Mobile' THEN N'Mobile' WHEN c.AssetType = N'IoT' THEN N'IoT' WHEN c.AssetType = N'Network device' THEN N'Network device' ELSE N'Other' END"
}

function Get-SIKeyFigurePatchesSql {
    <#
        PURE. The topic "Missing patches & findings" (owner 2026-10-19: "is it possible to detail the windows more into the sub
        categories like os, browser, etc so i can figure out what is happening. what patches are missing" / "with the
        breakdown to show fx CVEs but also all security findings like this" / "we need a filter option, where we filter
        between 'being fixed during monthly lifecycle' vs. 'catch-up older than 1 month'"): over the open findings on ACTIVE
        DEVICES, with CVEs only (mode cve) and with every security finding (mode all), and for each PATCH CYCLE (cyc): all |
        cycle (in the monthly cycle) | catchup (catch-up, the fix is older than -CatchUpDays) | nofix (no fix available) |
        unknown -- Block 'patches', figure '<what>_<mode>_<cyc>':
          matrix    Dim1 OS family ('(all)' = every), Dim2 Server | Client | Other ('(all)'): findings, devices, distinct CVEs /
                    recommendations (Items), Very High findings; Total = the findings of that mode and cycle (a share)
          component Dim1 the component (si_component), Dim2 Server | Client | Other | '(all)'
          software  Dim1 the affected software (product + version), the 50 with the most findings
          fix       Dim1 the recommended update's id, Dim2 its name (the 50 that close the most); a finding without an update
                    id is grouped by its remediation text under Dim1 '(no single update)'. Servers / Clients = the devices of
                    each; Note = how far behind: current | 1 month behind | 2+ months behind | not known (the update's month,
                    from its name, against the collection's month)
          fixlag    Dim1 that months-behind split
          devices   Dim1 the CI id, Dim2 its name: the 50 devices with the most findings of that cycle (Note = Server | Client | Other)
        and 'cycle_<mode>': Dim1 the cycle -- findings and devices (the two headline numbers side by side).
        THE PATCH CYCLE: the finding's si_patch_cycle when its source gives one ("In monthly cycle", "Catch-up (older than 1
        month)", "No fix available", "Unknown"); else: no recommended update = no single update (browsers, third-party
        software, configuration: fixed by their own owner); an update whose month is known
        = in the cycle while its release (the 2nd Tuesday of its month) is at most -CatchUpDays before the collection, else
        catch-up; anything else unknown.
        Needs #fd / #d / #kf of Get-SIDataKeyFiguresSql (and @t).
    #>
    param([int]$CatchUpDays = 30)
    @"
CREATE TABLE #pm (Mode VARCHAR(3) NOT NULL, Cyc VARCHAR(8) NOT NULL, CiId NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL, Fam NVARCHAR(16) NOT NULL, Dc NVARCHAR(8) NOT NULL, Cls CHAR(2) NOT NULL,
                  Rec NVARCHAR(256) COLLATE DATABASE_DEFAULT NULL, Comp NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL, Soft NVARCHAR(200) COLLATE DATABASE_DEFAULT NULL,
                  FixKey NVARCHAR(200) COLLATE DATABASE_DEFAULT NOT NULL, FixName NVARCHAR(120) COLLATE DATABASE_DEFAULT NOT NULL, Lag NVARCHAR(24) NOT NULL);
WITH x AS (
    SELECT fd.*, d.Fam, CASE d.Typ WHEN N'Server' THEN N'Server' WHEN N'Workstation' THEN N'Client' ELSE N'Other' END AS Dc,
           -- the 2nd Tuesday of the update's month: its release (Patch Tuesday)
           CASE WHEN fd.FixMonth IS NULL THEN NULL
                ELSE DATEADD(day, 7 + ((1 - (DATEDIFF(day, '19000101', fd.FixMonth) % 7) + 7) % 7), fd.FixMonth) END AS Released,
           LOWER(fd.Cycle) AS Given
    FROM #fd AS fd JOIN #d AS d ON d.CiId = fd.CiId
    WHERE d.Class = N'device' AND d.Active = 1
), y AS (
    SELECT x.*, CASE WHEN x.Given LIKE N'in monthly%' THEN 'cycle' WHEN x.Given LIKE N'catch%' THEN 'catchup' WHEN x.Given LIKE N'no fix%' THEN 'nofix' WHEN x.Given LIKE N'unknown%' THEN 'unknown'
                     WHEN x.FixId IS NULL AND x.FixName IS NULL THEN 'nofix'
                     WHEN x.Released IS NOT NULL AND DATEDIFF(day, x.Released, @t) <= $CatchUpDays THEN 'cycle'
                     WHEN x.Released IS NOT NULL THEN 'catchup'
                     ELSE 'unknown' END AS Own
    FROM x
)
INSERT #pm
SELECT m.Mode, c.Cyc, y.CiId, y.Fam, y.Dc, y.Cls, y.Rec, ISNULL(y.Comp, N'Other'), y.Soft,
       COALESCE(y.FixId, N'(no single update)'), LEFT(COALESCE(CASE WHEN y.FixId IS NOT NULL THEN COALESCE(y.FixName, N'Security update ' + y.FixId) END, y.Remedy, N'(no remediation given)'), 120),
       CASE WHEN y.FixMonth IS NULL THEN N'not known'
            WHEN DATEDIFF(month, y.FixMonth, DATEFROMPARTS(YEAR(@t), MONTH(@t), 1)) <= 0 THEN N'current'
            WHEN DATEDIFF(month, y.FixMonth, DATEFROMPARTS(YEAR(@t), MONTH(@t), 1)) = 1 THEN N'1 month behind'
            ELSE N'2+ months behind' END
FROM y
CROSS JOIN (VALUES ('cve'), ('all')) AS m (Mode)
CROSS APPLY (VALUES ('all'), (y.Own)) AS c (Cyc)
WHERE m.Mode = 'all' OR y.Cve IS NOT NULL;
-- SI:TIME patches: rows
-- #1500 / #1473 THE ONE SPELLING of the names the patch figures group by (component, software, update id, update name): the
-- case-insensitive collation makes 'OS' and 'os' (and 'x' and 'x ') one group, and the group's name was whichever spelling
-- the plan met first. Each name is now the binary-first spelling of its class among the rows (Latin1_General_100_BIN2, then
-- the shorter), set once on #pm -- the classes, the counts and every order between classes are unchanged.
CREATE TABLE #pmSp (Col TINYINT NOT NULL, K NVARCHAR(200) COLLATE DATABASE_DEFAULT NOT NULL, PRIMARY KEY (Col, K));
INSERT #pmSp (Col, K)
SELECT r.Col, r.V FROM (
    SELECT v.Col, v.V, ROW_NUMBER() OVER (PARTITION BY v.Col, v.V ORDER BY v.V COLLATE Latin1_General_100_BIN2, DATALENGTH(v.V)) AS Rn
    FROM (SELECT b.Col, CONVERT(nvarchar(200), b.B) COLLATE DATABASE_DEFAULT AS V
          FROM (SELECT DISTINCT 1 AS Col, CONVERT(varbinary(400), p.Comp) AS B FROM #pm AS p
                UNION SELECT DISTINCT 2, CONVERT(varbinary(400), p.Soft) FROM #pm AS p WHERE p.Soft IS NOT NULL
                UNION SELECT DISTINCT 3, CONVERT(varbinary(400), p.FixKey) FROM #pm AS p
                UNION SELECT DISTINCT 4, CONVERT(varbinary(400), p.FixName) FROM #pm AS p) AS b) AS v) AS r
WHERE r.Rn = 1;
UPDATE p SET Comp = s1.K, Soft = ISNULL(s2.K, p.Soft), FixKey = s3.K, FixName = s4.K
FROM #pm AS p
JOIN #pmSp AS s1 ON s1.Col = 1 AND s1.K = p.Comp
LEFT JOIN #pmSp AS s2 ON s2.Col = 2 AND s2.K = p.Soft
JOIN #pmSp AS s3 ON s3.Col = 3 AND s3.K = p.FixKey
JOIN #pmSp AS s4 ON s4.Col = 4 AND s4.K = p.FixName
WHERE CONVERT(varbinary(400), p.Comp) <> CONVERT(varbinary(400), s1.K) OR CONVERT(varbinary(400), p.FixKey) <> CONVERT(varbinary(400), s3.K)
   OR CONVERT(varbinary(400), p.FixName) <> CONVERT(varbinary(400), s4.K) OR (s2.K IS NOT NULL AND CONVERT(varbinary(400), p.Soft) <> CONVERT(varbinary(400), s2.K));
-- SI:TIME patches: one spelling
CREATE TABLE #pt (Mode VARCHAR(3) NOT NULL, Cyc VARCHAR(8) NOT NULL, N INT NOT NULL, PRIMARY KEY (Mode, Cyc));
INSERT #pt SELECT v.Mode, w.Cyc, ISNULL((SELECT COUNT(*) FROM #pm AS p WHERE p.Mode = v.Mode AND p.Cyc = w.Cyc), 0)
FROM (VALUES ('cve'), ('all')) AS v (Mode) CROSS JOIN (VALUES ('all'), ('cycle'), ('catchup'), ('nofix'), ('unknown')) AS w (Cyc);
-- SI:TIME patches: totals
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note, Items, VeryHigh, Servers, Clients)
SELECT N'patches', N'cycle_' + p.Mode, p.Cyc, N'', COUNT(*), COUNT(DISTINCT p.CiId), t.N, 1, NULL, COUNT(DISTINCT p.Rec), SUM(CASE WHEN p.Cls = 'vh' THEN 1 ELSE 0 END),
       COUNT(DISTINCT CASE WHEN p.Dc = N'Server' THEN p.CiId END), COUNT(DISTINCT CASE WHEN p.Dc = N'Client' THEN p.CiId END)
FROM #pm AS p JOIN #pt AS t ON t.Mode = p.Mode AND t.Cyc = 'all' WHERE p.Cyc <> 'all' GROUP BY p.Mode, p.Cyc, t.N;
-- SI:TIME patches: cycle
-- #1500 THE DISTINCT COUNTS FROM ONE ROW A DEVICE. ASSUMED HERE (and in #pcd / #pfd below): each #pm row's Fam and Dc are its
-- CI's -- taken from the CI's ONE #d row (#d's PRIMARY KEY is CiId), never from the finding -- so within a mode and cycle a CI
-- is in exactly one (Fam, Dc) cell. A change that takes Fam or Dc from anything else must count the devices with
-- COUNT(DISTINCT) again. Given that: a device's OS family and type come from its one #d row, so the devices of any
-- union of cells are the sum of the cells' devices -- the per-device rows (#pmd: its findings and Very High findings per mode,
-- cycle, family, type) give the findings, devices, servers, clients and Very High of every grouping set; the distinct
-- recommendations come from the distinct (mode, cycle, family, type, recommendation) rows (#pmr). The same numbers as one
-- COUNT(DISTINCT) per column over every row, without a pass over #pm per distinct column.
CREATE TABLE #pmd (Mode VARCHAR(3) NOT NULL, Cyc VARCHAR(8) NOT NULL, Fam NVARCHAR(16) NOT NULL, Dc NVARCHAR(8) NOT NULL, CiId NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL, N INT NOT NULL, Vh INT NOT NULL);
INSERT #pmd SELECT p.Mode, p.Cyc, p.Fam, p.Dc, p.CiId, COUNT(*), SUM(CASE WHEN p.Cls = 'vh' THEN 1 ELSE 0 END) FROM #pm AS p GROUP BY p.Mode, p.Cyc, p.Fam, p.Dc, p.CiId;
CREATE TABLE #pmr (Mode VARCHAR(3) NOT NULL, Cyc VARCHAR(8) NOT NULL, Fam NVARCHAR(16) NOT NULL, Dc NVARCHAR(8) NOT NULL, Rec NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL);
INSERT #pmr SELECT DISTINCT p.Mode, p.Cyc, p.Fam, p.Dc, p.Rec FROM #pm AS p WHERE p.Rec IS NOT NULL;
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note, Items, VeryHigh, Servers, Clients)
SELECT N'patches', N'matrix_' + g.Mode + N'_' + g.Cyc, g.Fam, g.Dc, g.N, g.Devices, t.N, 1, NULL, ISNULL(i.Items, 0), g.Vh, g.Servers, g.Clients
FROM (SELECT d.Mode, d.Cyc, GROUPING(d.Fam) AS GF, GROUPING(d.Dc) AS GD, CASE WHEN GROUPING(d.Fam) = 1 THEN N'(all)' ELSE d.Fam END AS Fam, CASE WHEN GROUPING(d.Dc) = 1 THEN N'(all)' ELSE d.Dc END AS Dc,
             SUM(d.N) AS N, COUNT(*) AS Devices, SUM(d.Vh) AS Vh,
             SUM(CASE WHEN d.Dc = N'Server' THEN 1 ELSE 0 END) AS Servers, SUM(CASE WHEN d.Dc = N'Client' THEN 1 ELSE 0 END) AS Clients
      FROM #pmd AS d GROUP BY GROUPING SETS ((d.Mode, d.Cyc, d.Fam, d.Dc), (d.Mode, d.Cyc, d.Fam), (d.Mode, d.Cyc, d.Dc), (d.Mode, d.Cyc))) AS g
JOIN #pt AS t ON t.Mode = g.Mode AND t.Cyc = g.Cyc
LEFT JOIN (SELECT r.Mode, r.Cyc, GROUPING(r.Fam) AS GF, GROUPING(r.Dc) AS GD, CASE WHEN GROUPING(r.Fam) = 1 THEN N'(all)' ELSE r.Fam END AS Fam, CASE WHEN GROUPING(r.Dc) = 1 THEN N'(all)' ELSE r.Dc END AS Dc,
                  COUNT(DISTINCT r.Rec) AS Items
           FROM #pmr AS r GROUP BY GROUPING SETS ((r.Mode, r.Cyc, r.Fam, r.Dc), (r.Mode, r.Cyc, r.Fam), (r.Mode, r.Cyc, r.Dc), (r.Mode, r.Cyc))) AS i
       ON i.Mode = g.Mode AND i.Cyc = g.Cyc AND i.GF = g.GF AND i.GD = g.GD AND i.Fam = g.Fam AND i.Dc = g.Dc;
-- SI:TIME patches: matrix
-- #1500 the same shape per component: one row a device per (mode, cycle, component, type), the distinct recommendations apart
CREATE TABLE #pcd (Mode VARCHAR(3) NOT NULL, Cyc VARCHAR(8) NOT NULL, Comp NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL, Dc NVARCHAR(8) NOT NULL, CiId NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL, N INT NOT NULL, Vh INT NOT NULL);
INSERT #pcd SELECT p.Mode, p.Cyc, p.Comp, p.Dc, p.CiId, COUNT(*), SUM(CASE WHEN p.Cls = 'vh' THEN 1 ELSE 0 END) FROM #pm AS p GROUP BY p.Mode, p.Cyc, p.Comp, p.Dc, p.CiId;
CREATE TABLE #pcr (Mode VARCHAR(3) NOT NULL, Cyc VARCHAR(8) NOT NULL, Comp NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL, Dc NVARCHAR(8) NOT NULL, Rec NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL);
INSERT #pcr SELECT DISTINCT p.Mode, p.Cyc, p.Comp, p.Dc, p.Rec FROM #pm AS p WHERE p.Rec IS NOT NULL;
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note, Items, VeryHigh, Servers, Clients)
SELECT N'patches', N'component_' + g.Mode + N'_' + g.Cyc, g.Comp, g.Dc, g.N, g.Devices, t.N, 1, NULL, ISNULL(i.Items, 0), g.Vh, NULL, NULL
FROM (SELECT d.Mode, d.Cyc, d.Comp, GROUPING(d.Dc) AS GD, CASE WHEN GROUPING(d.Dc) = 1 THEN N'(all)' ELSE d.Dc END AS Dc, SUM(d.N) AS N, COUNT(*) AS Devices, SUM(d.Vh) AS Vh
      FROM #pcd AS d GROUP BY GROUPING SETS ((d.Mode, d.Cyc, d.Comp, d.Dc), (d.Mode, d.Cyc, d.Comp))) AS g
JOIN #pt AS t ON t.Mode = g.Mode AND t.Cyc = g.Cyc
LEFT JOIN (SELECT r.Mode, r.Cyc, r.Comp, GROUPING(r.Dc) AS GD, CASE WHEN GROUPING(r.Dc) = 1 THEN N'(all)' ELSE r.Dc END AS Dc, COUNT(DISTINCT r.Rec) AS Items
           FROM #pcr AS r GROUP BY GROUPING SETS ((r.Mode, r.Cyc, r.Comp, r.Dc), (r.Mode, r.Cyc, r.Comp))) AS i
       ON i.Mode = g.Mode AND i.Cyc = g.Cyc AND i.Comp = g.Comp AND i.GD = g.GD AND i.Dc = g.Dc;
-- SI:TIME patches: component
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note, Items, VeryHigh, Servers, Clients)
SELECT N'patches', N'software_' + s.Mode + N'_' + s.Cyc, s.Soft, N'', s.N, s.Devices, t.N, 1, NULL, s.Items, s.Vh, s.Servers, s.Clients
FROM (SELECT p.Mode, p.Cyc, p.Soft, COUNT(*) AS N, COUNT(DISTINCT p.CiId) AS Devices, COUNT(DISTINCT p.Rec) AS Items, SUM(CASE WHEN p.Cls = 'vh' THEN 1 ELSE 0 END) AS Vh,
             COUNT(DISTINCT CASE WHEN p.Dc = N'Server' THEN p.CiId END) AS Servers, COUNT(DISTINCT CASE WHEN p.Dc = N'Client' THEN p.CiId END) AS Clients,
             ROW_NUMBER() OVER (PARTITION BY p.Mode, p.Cyc ORDER BY COUNT(*) DESC, p.Soft) AS Rn
      FROM #pm AS p WHERE p.Soft IS NOT NULL GROUP BY p.Mode, p.Cyc, p.Soft) AS s
JOIN #pt AS t ON t.Mode = s.Mode AND t.Cyc = s.Cyc WHERE s.Rn <= 50;
-- SI:TIME patches: software
-- #1500 the same shape per update: one row a device per (mode, cycle, update, its name) -- its findings, Very High and the
-- furthest behind -- the distinct recommendations apart; the 50 that close the most, ranked as before (findings, update, name).
-- Grouped by the update's and its name's one spelling (#pmSp above) under a binary collation: after #pmSp every name of a class
-- carries the same spelling, so the groups are the classes of the database's collation -- compared byte for byte, faster
CREATE TABLE #pfd (Mode VARCHAR(3) NOT NULL, Cyc VARCHAR(8) NOT NULL, FixKey NVARCHAR(200) COLLATE DATABASE_DEFAULT NOT NULL, FixName NVARCHAR(120) COLLATE DATABASE_DEFAULT NOT NULL,
                   CiId NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL, Dc NVARCHAR(8) NOT NULL, N INT NOT NULL, Vh INT NOT NULL, Lag NVARCHAR(24) NOT NULL);
INSERT #pfd WITH (TABLOCK) SELECT p.Mode, p.Cyc, p.FixKey COLLATE Latin1_General_100_BIN2, p.FixName COLLATE Latin1_General_100_BIN2, p.CiId, p.Dc, COUNT(*), SUM(CASE WHEN p.Cls = 'vh' THEN 1 ELSE 0 END), MAX(p.Lag)
FROM #pm AS p GROUP BY p.Mode, p.Cyc, p.FixKey COLLATE Latin1_General_100_BIN2, p.FixName COLLATE Latin1_General_100_BIN2, p.CiId, p.Dc;
CREATE TABLE #pfr (Mode VARCHAR(3) NOT NULL, Cyc VARCHAR(8) NOT NULL, FixKey NVARCHAR(200) COLLATE DATABASE_DEFAULT NOT NULL, FixName NVARCHAR(120) COLLATE DATABASE_DEFAULT NOT NULL, Rec NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL);
INSERT #pfr WITH (TABLOCK) SELECT DISTINCT p.Mode, p.Cyc, p.FixKey COLLATE Latin1_General_100_BIN2, p.FixName COLLATE Latin1_General_100_BIN2, p.Rec FROM #pm AS p WHERE p.Rec IS NOT NULL;
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note, Items, VeryHigh, Servers, Clients)
SELECT N'patches', N'fix_' + s.Mode + N'_' + s.Cyc, s.FixKey, s.FixName, s.N, s.Devices, t.N, 1, s.Lag, ISNULL(i.Items, 0), s.Vh, s.Servers, s.Clients
FROM (SELECT g.Mode, g.Cyc, g.FixKey, g.FixName, g.Lag, g.N, g.Devices, g.Vh, g.Servers, g.Clients,
             -- ranked as before: by findings, then the update and its name under the database's own collation
             ROW_NUMBER() OVER (PARTITION BY g.Mode, g.Cyc ORDER BY g.N DESC, g.FixKey COLLATE DATABASE_DEFAULT, g.FixName COLLATE DATABASE_DEFAULT) AS Rn
      FROM (SELECT d.Mode, d.Cyc, d.FixKey COLLATE Latin1_General_100_BIN2 AS FixKey, d.FixName COLLATE Latin1_General_100_BIN2 AS FixName, MAX(d.Lag) AS Lag, SUM(d.N) AS N, COUNT(*) AS Devices, SUM(d.Vh) AS Vh,
                   SUM(CASE WHEN d.Dc = N'Server' THEN 1 ELSE 0 END) AS Servers, SUM(CASE WHEN d.Dc = N'Client' THEN 1 ELSE 0 END) AS Clients
            FROM #pfd AS d GROUP BY d.Mode, d.Cyc, d.FixKey COLLATE Latin1_General_100_BIN2, d.FixName COLLATE Latin1_General_100_BIN2) AS g) AS s
JOIN #pt AS t ON t.Mode = s.Mode AND t.Cyc = s.Cyc
LEFT JOIN (SELECT r.Mode, r.Cyc, r.FixKey COLLATE Latin1_General_100_BIN2 AS FixKey, r.FixName COLLATE Latin1_General_100_BIN2 AS FixName, COUNT(DISTINCT r.Rec) AS Items
           FROM #pfr AS r GROUP BY r.Mode, r.Cyc, r.FixKey COLLATE Latin1_General_100_BIN2, r.FixName COLLATE Latin1_General_100_BIN2) AS i
       ON i.Mode = s.Mode AND i.Cyc = s.Cyc AND i.FixKey = s.FixKey AND i.FixName = s.FixName
WHERE s.Rn <= 50;
-- SI:TIME patches: fix
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note, Items, VeryHigh, Servers, Clients)
SELECT N'patches', N'fixlag_' + p.Mode + N'_' + p.Cyc, p.Lag, N'', COUNT(*), COUNT(DISTINCT p.CiId), t.N, 1, NULL, COUNT(DISTINCT CASE WHEN p.FixKey <> N'(no single update)' THEN p.FixKey END),
       SUM(CASE WHEN p.Cls = 'vh' THEN 1 ELSE 0 END), COUNT(DISTINCT CASE WHEN p.Dc = N'Server' THEN p.CiId END), COUNT(DISTINCT CASE WHEN p.Dc = N'Client' THEN p.CiId END)
FROM #pm AS p JOIN #pt AS t ON t.Mode = p.Mode AND t.Cyc = p.Cyc WHERE p.FixKey <> N'(no single update)' GROUP BY p.Mode, p.Cyc, p.Lag, t.N;
-- SI:TIME patches: fix lag
-- the devices that carry the most of each cycle (the devices behind, the single machines far behind): Dim1 the CI id, Dim2
-- its name, Items = the distinct updates / software, Servers = 1 when it is a server; the 50 with the most findings
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note, Items, VeryHigh, Servers, Clients)
SELECT N'patches', N'devices_' + s.Mode + N'_' + s.Cyc, s.CiId, LEFT(ISNULL(d.Name, s.CiId), 120), s.N, 1, t.N, 1, s.Dc, s.Items, s.Vh,
       CASE WHEN s.Dc = N'Server' THEN 1 ELSE 0 END, CASE WHEN s.Dc = N'Client' THEN 1 ELSE 0 END
FROM (SELECT p.Mode, p.Cyc, p.CiId, MAX(p.Dc) AS Dc, COUNT(*) AS N, COUNT(DISTINCT COALESCE(NULLIF(p.FixKey, N'(no single update)'), p.Soft)) AS Items,
             SUM(CASE WHEN p.Cls = 'vh' THEN 1 ELSE 0 END) AS Vh, ROW_NUMBER() OVER (PARTITION BY p.Mode, p.Cyc ORDER BY COUNT(*) DESC, p.CiId) AS Rn
      FROM #pm AS p GROUP BY p.Mode, p.Cyc, p.CiId) AS s
JOIN #pt AS t ON t.Mode = s.Mode AND t.Cyc = s.Cyc
LEFT JOIN #d AS d ON d.CiId = s.CiId
WHERE s.Rn <= 50;
-- SI:TIME patches: devices
"@
}
function Get-SIProtectionPointsSql {
    <#
        PURE. #1361: THE ONE PLACE the Pro SQL takes an item's points from -- the twin of Get-SIProtectionItemPoints: the points
        of its severity rank (-Rank: a column, 4 Very High .. 1 Low) from the install's SI_ProtectionScore_SeverityPoints
        (@pVH / @pH / @pM / @pL, declared by Get-SIKeyFigureProtectionSql).
    #>
    param([Parameter(Mandatory)][ValidatePattern('^[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_]*$')][string]$Rank)
    "CASE $Rank WHEN 4 THEN @pVH WHEN 3 THEN @pH WHEN 2 THEN @pM WHEN 1 THEN @pL ELSE 0 END"
}

function Get-SIKeyFigureProtectionSql {
    <#
        PURE. THE PROTECTION SCORE (#636, owner 2026-10-19: "here i propose we define a new number which defines our ability to
        protect our assets. that is a % from 0-100. a higher number is good" / "i think we need to have 2 views as both are
        accepted by mgmt: view 1 shows the raw protection score where a new patch coming out yesterday impacts our score ...
        the other includes our lifecycle, which are under 'accepted risks' lifecycle process"):
          #1361 (owner 2026-11-25, "Yes, this model"): over the in-scope ACTIVE CIs (devices, identities but groups, cloud
          resources, public IPs), each CI's HEALTH = max(0, 100 - its open Very High / High items' points - min(@MinorCap, its
          Medium / Low items' points)); an ITEM = a fix (one recommended update, however many CVEs; its highest severity) or any
          other open, non-exempted finding; points per severity @PointsVeryHigh .. @PointsLow (25 / 10 / 3 / 1). A tier's % =
          its CIs' average health; the SCORE = sum of the tier shares (@S0..@S3, 40 / 30 / 20 / 10; unclassified = Tier 3) x
          the tier's %, a tier without CIs handing its share to the others pro rata. Assets = CIs in good standing (no open
          Very High / High item). The engine's twin: Complete-SIProtectionTally. Two views:
            technical  every such finding counts
            lifecycle  "within accepted lifecycle": a finding younger than its asset type's grace (@GraceDevice,
                       @GraceIdentity, @GraceCloud, @GracePublicIp; SI_ProtectionScore_GraceDays_*, default 30) does not count
                       -- #860 (owner 2026-10-21: "grace 0 for non-patch"): that grace is for a PATCH finding only (a
                       vulnerability with a vendor fix: a fix release date, a recommended update -- its name or id -- or a
                       source's patch cycle In monthly cycle / Catch-up; Test-SIProtectionPatchFinding is the engine's twin).
                       Every other finding (configuration, identity, Azure, attack paths) has its own grace per asset type
                       (@OtherGraceDevice ...; SI_ProtectionScore_OtherGraceDays_*, default 0 = it counts from day one)
          THE AGE of a finding, the first that is known: the fix's release (si_fix_release_date, else the 2nd Tuesday of the
          update's month), the source's own first-seen (sidata.Finding.SourceFirstDetected), SI's first detection (the finding
          lifecycle: "first seen by SecurityInsight on <date>", the dates kept in the basis row's Note); no date = it COUNTS
          (a risk with no first-seen date) -- and how many had no date is stored ('no date (counted)').
        Block 'protection': figure technical | lifecycle, Dim1 Devices | Identities | Cloud resources | Public IPs | (all),
        Dim2 Tier 0..3 | Unclassified | (all): Value = the %, Assets = CIs in good standing, Total = CIs in scope; 'agebasis'
        Dim1 = where the age came from; and the headline twins headline / protection_technical, protection_lifecycle.
        The findings of each view (owner 2026-10-20, the wall board's domain x severity table follows the view chosen):
        figure findings_technical | findings_lifecycle, Dim1 Endpoint | Identity | Azure | PublicIP | Other | (all), Dim2
        Critical | High | Medium | Low | Other | (all): Value = the findings the view counts, Total = every open finding there.
        Needs #f / #m / #d of Get-SIDataKeyFiguresSql (and @t).
    #>
    # #860: a PATCH finding (alias f of #f) -- the engine's twin is Test-SIProtectionPatchFinding (SI-ProtectionScore.ps1)
    $patch = "CASE WHEN f.FixRelease IS NOT NULL OR f.FixId IS NOT NULL OR f.FixName IS NOT NULL OR LOWER(f.Cycle) LIKE N'in monthly%' OR LOWER(f.Cycle) LIKE N'catch%' THEN 1 ELSE 0 END"
    $graceOf = "CASE d.Class WHEN N'device' THEN @pgDev WHEN N'identity' THEN @pgId WHEN N'cloud_resource' THEN @pgCloud ELSE @pgIp END"
    $otherOf = "CASE d.Class WHEN N'device' THEN @ogDev WHEN N'identity' THEN @ogId WHEN N'cloud_resource' THEN @ogCloud ELSE @ogIp END"
    # #1361: a finding's severity rank on SI's scale (Very High 4 .. Low 1; Critical = Very High, Medium-High = High) -- the
    # engine's twin is ConvertTo-SIProtectionSeverity; its points come from ONE place (Get-SIProtectionPointsSql)
    $rank = "CASE LOWER(LTRIM(RTRIM(f.Sev))) WHEN N'very high' THEN 4 WHEN N'critical' THEN 4 WHEN N'high' THEN 3 WHEN N'medium-high' THEN 3 WHEN N'mediumhigh' THEN 3 WHEN N'medium' THEN 2 WHEN N'low' THEN 1 ELSE 0 END"
    $pointsOfSv = Get-SIProtectionPointsSql -Rank 'sv.R'
    $pointsOfI = Get-SIProtectionPointsSql -Rank 'i.R'
    @"
DECLARE @ps0 float = TRY_CONVERT(float, @S0), @ps1 float = TRY_CONVERT(float, @S1), @ps2 float = TRY_CONVERT(float, @S2), @ps3 float = TRY_CONVERT(float, @S3),
        @pVH int = TRY_CONVERT(int, @PointsVeryHigh), @pH int = TRY_CONVERT(int, @PointsHigh), @pM int = TRY_CONVERT(int, @PointsMedium), @pL int = TRY_CONVERT(int, @PointsLow),
        @pCap int = TRY_CONVERT(int, @MinorCap),
        @pgDev int = TRY_CONVERT(int, @GraceDevice), @pgId int = TRY_CONVERT(int, @GraceIdentity), @pgCloud int = TRY_CONVERT(int, @GraceCloud), @pgIp int = TRY_CONVERT(int, @GracePublicIp),
        @ogDev int = TRY_CONVERT(int, @OtherGraceDevice), @ogId int = TRY_CONVERT(int, @OtherGraceIdentity), @ogCloud int = TRY_CONVERT(int, @OtherGraceCloud), @ogIp int = TRY_CONVERT(int, @OtherGracePublicIp);
-- #1361: every counted finding (points > 0) on a CI: its age, whether it counts in the lifecycle view, its severity rank
-- (Very High 4 .. Low 1) and its ITEM -- a fix (its recommended update: the id, else the name) or the finding itself (Rid)
-- #1500 a finding without a fix is an item of its own by ITS OWN id (the collection's FindingId: one #pf row a finding, never
-- NULL) -- was a running number, which made the insert run on one thread; the items are the same
CREATE TABLE #pf (Rid BIGINT NOT NULL, CiId NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL, AgeDate DATETIME2(3) NULL, Basis TINYINT NOT NULL, Patch BIT NOT NULL,
                  R TINYINT NOT NULL, Life BIT NOT NULL, Fix NVARCHAR(400) COLLATE DATABASE_DEFAULT NULL);
INSERT #pf WITH (TABLOCK) (Rid, CiId, AgeDate, Basis, Patch, R, Life, Fix)
SELECT f.FindingId, m.CiId, a.AgeDate,
       CASE WHEN f.FixRelease IS NOT NULL OR r.Released IS NOT NULL THEN 1 WHEN f.First IS NOT NULL THEN 2 WHEN s.FirstDetected IS NOT NULL THEN 3 ELSE 0 END,
       pt.Patch, sv.R,
       CASE WHEN a.AgeDate IS NULL OR DATEDIFF(day, a.AgeDate, @t) >= CASE WHEN pt.Patch = 1 THEN $graceOf ELSE $otherOf END THEN 1 ELSE 0 END,
       COALESCE(NULLIF(LTRIM(RTRIM(CONVERT(nvarchar(400), f.FixId))), N''), NULLIF(LTRIM(RTRIM(CONVERT(nvarchar(400), f.FixName))), N''))
FROM #f AS f
JOIN #m AS m ON m.AssetKey = f.AssetKey AND m.CiId IS NOT NULL
LEFT JOIN #d AS d ON d.CiId = m.CiId
CROSS APPLY (SELECT $rank AS R) AS sv
CROSS APPLY (SELECT $patch AS Patch) AS pt
CROSS APPLY (SELECT CASE WHEN f.FixMonth IS NULL THEN NULL ELSE DATEADD(day, 7 + ((1 - (DATEDIFF(day, '19000101', f.FixMonth) % 7) + 7) % 7), CONVERT(datetime2(3), f.FixMonth)) END AS Released) AS r
-- #1500 SI's first detection only when the finding carries no other date (the Basis and the age take the earlier dates first)
OUTER APPLY (SELECT MIN(st.FirstDetected) AS FirstDetected FROM sidata.CiFindingState AS st
             WHERE f.FixRelease IS NULL AND r.Released IS NULL AND f.First IS NULL
               AND st.OwnerKey = m.CiId AND st.FindingKey IN (f.Rec, f.Cve) AND st.State <> N'closed') AS s
CROSS APPLY (SELECT COALESCE(f.FixRelease, r.Released, f.First, s.FirstDetected) AS AgeDate) AS a
WHERE sv.R > 0 AND $pointsOfSv > 0;
CREATE INDEX IX_pf ON #pf (CiId);
-- SI:TIME protection: counted findings and their age
-- the ITEMS: a fix once per CI (its highest severity; it counts in the lifecycle view when one of its findings does), every
-- other finding once -- GROUP BY, never a list per finding (the twin: Add-SIProtectionFinding / Complete-SIProtectionTally)
CREATE TABLE #pi (CiId NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL, R TINYINT NOT NULL, Life BIT NOT NULL);
INSERT #pi (CiId, R, Life)
SELECT p.CiId, MAX(p.R), MAX(CONVERT(tinyint, p.Life))
FROM #pf AS p
GROUP BY p.CiId, CASE WHEN p.Fix IS NULL THEN N'#' + CONVERT(nvarchar(20), p.Rid) ELSE N'u:' + p.Fix END;
CREATE INDEX IX_pi ON #pi (CiId);
-- SI:TIME protection: items
-- each in-scope CI's health per view: max(0, 100 - its Very High / High points - min(the minor cap, its Medium / Low points));
-- good standing = no Very High / High item; B = the tier whose share it counts in (unclassified = Tier 3)
CREATE TABLE #pc (CiId NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY, TypeName NVARCHAR(24) NOT NULL, TierName NVARCHAR(16) NOT NULL, B TINYINT NOT NULL,
                  HTech FLOAT NOT NULL, HLife FLOAT NOT NULL, GoodTech BIT NOT NULL, GoodLife BIT NOT NULL);
INSERT #pc
SELECT d.CiId,
       CASE d.Class WHEN N'device' THEN N'Devices' WHEN N'identity' THEN N'Identities' WHEN N'cloud_resource' THEN N'Cloud resources' ELSE N'Public IPs' END,
       CASE d.Tier WHEN 0 THEN N'Tier 0' WHEN 1 THEN N'Tier 1' WHEN 2 THEN N'Tier 2' WHEN 3 THEN N'Tier 3' ELSE N'Unclassified' END,
       CASE WHEN d.Tier IN (0, 1, 2) THEN d.Tier ELSE 3 END,
       CONVERT(float, CASE WHEN 100 - x.TMaj - CASE WHEN x.TMin < @pCap THEN x.TMin ELSE @pCap END < 0 THEN 0 ELSE 100 - x.TMaj - CASE WHEN x.TMin < @pCap THEN x.TMin ELSE @pCap END END),
       CONVERT(float, CASE WHEN 100 - x.LMaj - CASE WHEN x.LMin < @pCap THEN x.LMin ELSE @pCap END < 0 THEN 0 ELSE 100 - x.LMaj - CASE WHEN x.LMin < @pCap THEN x.LMin ELSE @pCap END END),
       CASE WHEN x.THi = 0 THEN 1 ELSE 0 END, CASE WHEN x.LHi = 0 THEN 1 ELSE 0 END
FROM #d AS d
CROSS APPLY (SELECT ISNULL(SUM(CASE WHEN i.R >= 3 THEN $pointsOfI ELSE 0 END), 0) AS TMaj,
                    ISNULL(SUM(CASE WHEN i.R < 3 THEN $pointsOfI ELSE 0 END), 0) AS TMin,
                    ISNULL(SUM(CASE WHEN i.Life = 1 AND i.R >= 3 THEN $pointsOfI ELSE 0 END), 0) AS LMaj,
                    ISNULL(SUM(CASE WHEN i.Life = 1 AND i.R < 3 THEN $pointsOfI ELSE 0 END), 0) AS LMin,
                    ISNULL(MAX(CASE WHEN i.R >= 3 THEN 1 ELSE 0 END), 0) AS THi,
                    ISNULL(MAX(CASE WHEN i.Life = 1 AND i.R >= 3 THEN 1 ELSE 0 END), 0) AS LHi
             FROM #pi AS i WHERE i.CiId = d.CiId) AS x
WHERE d.Active = 1 AND d.Class IN (N'device', N'identity', N'cloud_resource', N'public_ip') AND ISNULL(d.AssetType, N'') NOT IN (N'Group', N'Security group', N'Microsoft 365 group');
-- SI:TIME protection: health per CI
-- the rows: a tier's cell (and type x tier) = the average health; the cells over every tier ((all), each type) are then set to
-- the tier-share score below. Assets = in good standing, Total = in scope.
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note)
SELECT N'protection', v.Fig, CASE WHEN GROUPING(c.TypeName) = 1 THEN N'(all)' ELSE c.TypeName END, CASE WHEN GROUPING(c.TierName) = 1 THEN N'(all)' ELSE c.TierName END,
       ROUND(AVG(CASE WHEN v.Fig = N'technical' THEN c.HTech ELSE c.HLife END), 1),
       SUM(CASE WHEN (v.Fig = N'technical' AND c.GoodTech = 1) OR (v.Fig = N'lifecycle' AND c.GoodLife = 1) THEN 1 ELSE 0 END), COUNT(*), 1, NULL
FROM #pc AS c CROSS JOIN (VALUES (N'technical'), (N'lifecycle')) AS v (Fig)
GROUP BY GROUPING SETS ((v.Fig, c.TypeName, c.TierName), (v.Fig, c.TypeName), (v.Fig, c.TierName), (v.Fig));
-- SI:TIME protection: score rows
-- #1361 THE SCORE: sum over the tiers with assets of share x the tier's average health, the shares scaled to 100 (a tier with no
-- asset hands its share to the others); every share 0 = the plain average (kept above). The twin: Get-SIProtectionShareScore.
;WITH tb AS (
    SELECT v.Fig, CASE WHEN GROUPING(c.TypeName) = 1 THEN N'(all)' ELSE c.TypeName END AS D1, c.B, AVG(CASE WHEN v.Fig = N'technical' THEN c.HTech ELSE c.HLife END) AS A
    FROM #pc AS c CROSS JOIN (VALUES (N'technical'), (N'lifecycle')) AS v (Fig)
    GROUP BY GROUPING SETS ((v.Fig, c.TypeName, c.B), (v.Fig, c.B))
), sc AS (
    SELECT tb.Fig, tb.D1, SUM(sh.S * tb.A) AS Num, SUM(sh.S) AS Den
    FROM tb JOIN (VALUES (0, @ps0), (1, @ps1), (2, @ps2), (3, @ps3)) AS sh (B, S) ON sh.B = tb.B
    GROUP BY tb.Fig, tb.D1
)
UPDATE k SET Value = ROUND(sc.Num / sc.Den, 1)
FROM #kf AS k JOIN sc ON k.Block = N'protection' AND k.Figure = sc.Fig COLLATE DATABASE_DEFAULT AND k.Dim1 = sc.D1 COLLATE DATABASE_DEFAULT AND k.Dim2 = N'(all)'
WHERE sc.Den > 0;
-- SI:TIME protection: tier-share score
-- the figure's name from the view list, never from the joined row: a collection with NO active asset in scope has no
-- protection row to join, and its two headline rows still say so (Available = 0, the reason) -- the mail prints that line
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note)
SELECT N'headline', N'protection_' + f.Fig, N'', N'', k.Value, k.Assets, ISNULL(k.Total, 0), CASE WHEN k.Total > 0 THEN 1 ELSE 0 END,
       CASE WHEN k.Total IS NULL OR k.Total = 0 THEN N'no active asset is in scope yet' END
FROM (VALUES (N'technical'), (N'lifecycle')) AS f (Fig)
LEFT JOIN #kf AS k ON k.Block = N'protection' AND k.Figure = f.Fig AND k.Dim1 = N'(all)' AND k.Dim2 = N'(all)';
-- SI:TIME protection: headline
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note)
SELECT N'protection', N'agebasis', b.Name, N'', COUNT(p.CiId), COUNT(DISTINCT p.CiId), (SELECT COUNT(*) FROM #pf AS q WHERE q.CiId IN (SELECT CiId FROM #pc)), 1,
       -- #860 (b): "first seen by SecurityInsight on <date>" -- the first and the last such date, for the page to say
       CASE WHEN b.Basis = 3 AND COUNT(p.CiId) > 0 THEN CONVERT(nvarchar(10), MIN(p.AgeDate), 23) + N'|' + CONVERT(nvarchar(10), MAX(p.AgeDate), 23) END
FROM (VALUES (1, N'fix release'), (2, N'source first seen'), (3, N'SI first detected'), (0, N'no date (counted)')) AS b (Basis, Name)
LEFT JOIN #pf AS p ON p.Basis = b.Basis AND p.CiId IN (SELECT c.CiId FROM #pc AS c)
GROUP BY b.Basis, b.Name;
-- SI:TIME protection: age basis
-- the FINDINGS of each view by domain x severity (owner 2026-10-20: "the toggle is also confusing as it just flips the 2
-- numbers around, but the numbers below doesnt chg"): findings_technical = every open finding of the run; findings_lifecycle =
-- the ones the lifecycle view counts -- on an active in-scope CI and past its asset type's grace (no date = it counts)
CREATE TABLE #pg (Dom NVARCHAR(16) NOT NULL, SevB NVARCHAR(16) NOT NULL, Life BIT NOT NULL,
                  AssetKey NVARCHAR(400) COLLATE DATABASE_DEFAULT NULL, Sev NVARCHAR(30) NULL, InScope BIT NOT NULL, FindingId BIGINT NULL);
INSERT #pg (Dom, SevB, Life, AssetKey, Sev, InScope, FindingId)
SELECT f.Dom,
       CASE WHEN f.Sev IN (N'Very High', N'Critical') THEN N'Critical' WHEN f.Sev IN (N'High', N'Medium-High', N'MediumHigh') THEN N'High'
            WHEN f.Sev = N'Medium' THEN N'Medium' WHEN f.Sev = N'Low' THEN N'Low' ELSE N'Other' END,
       CASE WHEN d.CiId IS NULL THEN 0
            WHEN a.AgeDate IS NULL THEN 1
            WHEN DATEDIFF(day, a.AgeDate, @t) >= CASE WHEN $patch = 1 THEN $graceOf ELSE $otherOf END THEN 1
            ELSE 0 END,
       f.AssetKey, f.Sev, CASE WHEN d.CiId IS NULL THEN 0 ELSE 1 END, f.FindingId
FROM #f AS f
LEFT JOIN #m AS m ON m.AssetKey = f.AssetKey
LEFT JOIN #d AS d ON d.CiId = m.CiId AND d.Active = 1 AND d.Class IN (N'device', N'identity', N'cloud_resource', N'public_ip')
                 AND ISNULL(d.AssetType, N'') NOT IN (N'Group', N'Security group', N'Microsoft 365 group')
CROSS APPLY (SELECT CASE WHEN f.FixMonth IS NULL THEN NULL ELSE DATEADD(day, 7 + ((1 - (DATEDIFF(day, '19000101', f.FixMonth) % 7) + 7) % 7), CONVERT(datetime2(3), f.FixMonth)) END AS Released) AS r
-- SI's first detection only when the finding carries no other date (the same order as #pf)
OUTER APPLY (SELECT MIN(st.FirstDetected) AS FirstDetected FROM sidata.CiFindingState AS st
             WHERE d.CiId IS NOT NULL AND f.FixRelease IS NULL AND r.Released IS NULL AND f.First IS NULL
               AND st.OwnerKey = d.CiId AND st.FindingKey IN (f.Rec, f.Cve) AND st.State <> N'closed') AS s
CROSS APPLY (SELECT COALESCE(f.FixRelease, r.Released, f.First, s.FirstDetected) AS AgeDate) AS a;
-- SI:TIME protection: findings per view and their age
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note)
SELECT N'protection', v.Fig, CASE WHEN GROUPING(g.Dom) = 1 THEN N'(all)' ELSE g.Dom END, CASE WHEN GROUPING(g.SevB) = 1 THEN N'(all)' ELSE g.SevB END,
       SUM(CASE WHEN v.Fig = N'findings_technical' OR g.Life = 1 THEN 1 ELSE 0 END), NULL, COUNT(*), 1, NULL
FROM #pg AS g CROSS JOIN (VALUES (N'findings_technical'), (N'findings_lifecycle')) AS v (Fig)
GROUP BY GROUPING SETS ((v.Fig, g.Dom, g.SevB), (v.Fig, g.Dom), (v.Fig, g.SevB), (v.Fig));
-- SI:TIME protection: findings rows
-- a run with no open finding still has its two (all) rows (0), so the page shows 0s, never "not computed"
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note)
SELECT N'protection', v.Fig, N'(all)', N'(all)', 0, NULL, 0, 1, NULL
FROM (VALUES (N'findings_technical'), (N'findings_lifecycle')) AS v (Fig)
WHERE NOT EXISTS (SELECT 1 FROM #pg);
-- FINDINGS PAST THEIR DUE DATE when no source gives one (owner 2026-11-10: the tile said "not available yet" at every
-- install -- only a Defender for Cloud governance assignment sets a source due date): a finding is due at its age date
-- + the accepted time to fix of its asset type, the SAME rule as the lifecycle view above (a patch: the grace; any other
-- finding: the other grace; no date = it counts) -- per severity, on the active in-scope assets. A source's own due date
-- (the figures step) always wins: this only replaces the not-available row.
IF NOT EXISTS (SELECT 1 FROM #kf WHERE Block = N'patching' AND Figure = N'sla_breaches' AND Available = 1)
BEGIN
    DELETE FROM #kf WHERE Block = N'patching' AND Figure = N'sla_breaches';
    INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note)
    SELECT N'patching', N'sla_breaches', CASE WHEN GROUPING(ISNULL(g.Sev, N'(none)')) = 1 THEN N'(all)' ELSE ISNULL(g.Sev, N'(none)') END, N'',
           SUM(CONVERT(int, g.Life)), COUNT(DISTINCT CASE WHEN g.Life = 1 THEN g.AssetKey END), COUNT(*), 1,
           N'due = first seen + the accepted time to fix of its asset type'
    FROM #pg AS g WHERE g.InScope = 1
    GROUP BY GROUPING SETS ((ISNULL(g.Sev, N'(none)')), ());
    IF NOT EXISTS (SELECT 1 FROM #kf WHERE Block = N'patching' AND Figure = N'sla_breaches')
        INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note)
        VALUES (N'patching', N'sla_breaches', N'(all)', N'', 0, 0, 0, 1, N'due = first seen + the accepted time to fix of its asset type');
END
-- SI:TIME protection: past due
"@
}
function Get-SIDataKeyFiguresSql {
    <#
        ONE collection (@CollectionId): every figure into #kf, then the collection's sidata.KeyFigure rows replaced and
        Collection.KeyFiguresAt stamped in one transaction. Answers the number of figure rows. -CatchUpDays: the patch cycle's
        threshold (SI_PatchCycle_CatchUpDays, default 30).
    #>
    param([int]$CatchUpDays = 30)
    $fam = Get-SIKeyFigureOsFamilySql
    $dom = Get-SIKeyFigureDomainSql
    $protection = Get-SIKeyFigureProtectionSql
    $typ = Get-SIKeyFigureDeviceTypeSql
    $patches = Get-SIKeyFigurePatchesSql -CatchUpDays $CatchUpDays
    @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @c int = CONVERT(int, @CollectionId);
DECLARE @t datetime2(3) = (SELECT CollectionTime FROM sidata.Collection WHERE CollectionId = @c);
-- #859: every window is the install's setting (Get-SIKeyFigureWindowSettings; never a literal here): opened / fixed in the
-- last N days, the mean time to fix over the last N days, privileged accounts without a sign-in for N days, the CVE age bands
DECLARE @kfRecent int = CONVERT(int, @RecentDays), @kfMttr int = CONVERT(int, @MttrDays), @kfStale int = CONVERT(int, @StaleAdminDays);
DECLARE @kfLo bigint = 0, @kfHi bigint = 9223372036854775807;
-- SI:STEP setup
CREATE TABLE #ageBand (Dim NVARCHAR(40) NOT NULL, Days INT NOT NULL);
INSERT #ageBand (Dim, Days) SELECT DISTINCT N'older than ' + CONVERT(nvarchar(10), b.Days) + N' days', b.Days
FROM (SELECT TRY_CONVERT(int, v.[value]) AS Days FROM OPENJSON(@CveAgeBands) AS v) AS b WHERE b.Days > 0;
CREATE TABLE #kf (Block NVARCHAR(16) NOT NULL, Figure NVARCHAR(48) NOT NULL, Dim1 NVARCHAR(200) NOT NULL, Dim2 NVARCHAR(120) NOT NULL,
                  Value FLOAT NULL, Assets INT NULL, Total INT NULL, Available BIT NOT NULL, Note NVARCHAR(400) NULL,
                  Items INT NULL, VeryHigh INT NULL, Servers INT NULL, Clients INT NULL);
-- the collection's OPEN findings (not exempted), narrow; severity as a class: vh = Very High / Critical, h = High
CREATE TABLE #f (AssetKey NVARCHAR(400) COLLATE DATABASE_DEFAULT NULL, Cve NVARCHAR(100) COLLATE DATABASE_DEFAULT NULL, Sev NVARCHAR(30) NULL, Cls CHAR(2) NOT NULL,
                 Tier TINYINT NULL, Exploit BIT NOT NULL, Eos BIT NOT NULL, Due DATETIME2(3) NULL, First DATETIME2(3) NULL,
                 Rec NVARCHAR(256) COLLATE DATABASE_DEFAULT NULL, Comp NVARCHAR(64) COLLATE DATABASE_DEFAULT NULL, Soft NVARCHAR(200) COLLATE DATABASE_DEFAULT NULL,
                 FixId NVARCHAR(200) COLLATE DATABASE_DEFAULT NULL, FixName NVARCHAR(120) COLLATE DATABASE_DEFAULT NULL, Remedy NVARCHAR(120) COLLATE DATABASE_DEFAULT NULL, FixMonth DATE NULL, Cycle NVARCHAR(40) COLLATE DATABASE_DEFAULT NULL,
                 FixRelease DATETIME2(3) NULL, Dom NVARCHAR(16) NOT NULL, FindingId BIGINT NULL);
-- SI:STEP findings
-- (one key range of the collection's findings at a time when run in steps: @kfLo < FindingId <= @kfHi, a clustered-key seek)
INSERT #f
SELECT f.AssetKey, NULLIF(f.Cve, N''), f.Severity,
       CASE WHEN f.Severity IN (N'Very High', N'Critical') THEN 'vh' WHEN f.Severity = N'High' THEN 'h' ELSE 'o' END,
       f.Tier, ISNULL(f.HasExploit, 0), CASE WHEN f.EosStatus LIKE N'EOS%' THEN 1 ELSE 0 END, f.FixDueDate, f.SourceFirstDetected,
       LEFT(COALESCE(NULLIF(f.Cve, N''), NULLIF(f.ConfigurationId, N''), f.Title), 256),
       -- the component (si_component: OS, Browser, Application, Office, SQL, Network, Hardware, Other), read once per finding
       COALESCE(CASE WHEN jj.J = 1 THEN NULLIF(LEFT(LTRIM(RTRIM(JSON_VALUE(f.DetailJson, '$.si_component'))), 64), N'') END, N'Other'),
       LEFT(NULLIF(LTRIM(RTRIM(COALESCE(NULLIF(LTRIM(RTRIM(f.AffectedProduct)), N'') + COALESCE(N' ' + NULLIF(LTRIM(RTRIM(f.AffectedVersion)), N''), N''), f.AffectedSoftware))), N''), 200),
       LEFT(NULLIF(LTRIM(RTRIM(f.FixRecommendedUpdateId)), N''), 200), LEFT(NULLIF(LTRIM(RTRIM(f.FixRecommendedUpdate)), N''), 120),
       LEFT(NULLIF(LTRIM(RTRIM(f.FixRemediation)), N''), 120),
       -- the month of the recommended update, from its name ("October 2026 Security Updates"); none = not known. #1500: the
       -- first month (January .. December) its name holds, in one expression per finding (was a sorted lookup per finding)
       CASE WHEN PATINDEX(N'%20[0-9][0-9]%', f.FixRecommendedUpdate) > 0
            THEN DATEFROMPARTS(TRY_CONVERT(int, SUBSTRING(f.FixRecommendedUpdate, PATINDEX(N'%20[0-9][0-9]%', f.FixRecommendedUpdate), 4)),
                               CASE WHEN f.FixRecommendedUpdate LIKE N'%January%' THEN 1 WHEN f.FixRecommendedUpdate LIKE N'%February%' THEN 2 WHEN f.FixRecommendedUpdate LIKE N'%March%' THEN 3
                                    WHEN f.FixRecommendedUpdate LIKE N'%April%' THEN 4 WHEN f.FixRecommendedUpdate LIKE N'%May%' THEN 5 WHEN f.FixRecommendedUpdate LIKE N'%June%' THEN 6
                                    WHEN f.FixRecommendedUpdate LIKE N'%July%' THEN 7 WHEN f.FixRecommendedUpdate LIKE N'%August%' THEN 8 WHEN f.FixRecommendedUpdate LIKE N'%September%' THEN 9
                                    WHEN f.FixRecommendedUpdate LIKE N'%October%' THEN 10 WHEN f.FixRecommendedUpdate LIKE N'%November%' THEN 11 WHEN f.FixRecommendedUpdate LIKE N'%December%' THEN 12 END, 1) END,
       -- the patch cycle a source gave the finding (si_patch_cycle), else worked out below from the update's month
       CASE WHEN jj.J = 1 THEN NULLIF(LEFT(LTRIM(RTRIM(JSON_VALUE(f.DetailJson, '$.si_patch_cycle'))), 40), N'') END,
       -- the fix's release date a source gives (si_fix_release_date), the protection score's first age basis
       CASE WHEN jj.J = 1 THEN TRY_CONVERT(datetime2(3), LEFT(JSON_VALUE(f.DetailJson, '$.si_fix_release_date'), 23), 126) END,
       $dom, f.FindingId
FROM sidata.Finding AS f
-- #1500 whether the document is JSON, once per finding (was asked three times)
CROSS APPLY (SELECT CASE WHEN f.DetailJson IS NOT NULL AND ISJSON(f.DetailJson) = 1 THEN 1 ELSE 0 END AS J) AS jj
WHERE f.CollectionId = @c AND f.FindingId > @kfLo AND f.FindingId <= @kfHi AND f.ExemptionId IS NULL;
-- SI:STEP assets
-- each finding's CI: the CI id itself, else the CI that carries the id as a linked object (built ONCE per distinct asset)
-- #860 (d) THE COMPOSITE KEY FORMS, resolved the way the CI list resolves an asset key (CiViews.CiOfAsset: the CI id, else the
-- CI that links the id, else an 'az:' key by its ARM id) plus the forms the Risk Analysis reports write:
--   'tenantid=<t>;objectid=<o>' (the identity / attack-path reports) -> the Entra object id <o>: the CI that links it, else
--                                   the CI whose record carries it as AadObjectId (sidata.RecordIdentifier)
--   '<prefix>/subscriptions/...[;...]' (an ARM id inside a composite key) -> that ARM id
-- One alternative key per DISTINCT asset key (Alt), then index seeks (IX_CiLink_Native, IX_RecordIdentifier_Id) -- set-based.
CREATE TABLE #m (AssetKey NVARCHAR(400) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY, CiId NVARCHAR(64) COLLATE DATABASE_DEFAULT NULL,
                 Alt NVARCHAR(450) COLLATE DATABASE_DEFAULT NULL, Oid NVARCHAR(36) COLLATE DATABASE_DEFAULT NULL);
INSERT #m (AssetKey, CiId, Alt, Oid)
SELECT a.AssetKey, COALESCE(ci.CiId, lk.CiId), x.Alt, x.Oid
FROM (SELECT DISTINCT AssetKey FROM #f WHERE AssetKey IS NOT NULL) AS a
CROSS APPLY (SELECT LOWER(a.AssetKey) AS K, CHARINDEX(N'objectid=', LOWER(a.AssetKey)) AS O, CHARINDEX(N'/subscriptions/', LOWER(a.AssetKey)) AS S) AS k
CROSS APPLY (SELECT CASE WHEN k.O > 0 AND TRY_CONVERT(uniqueidentifier, SUBSTRING(k.K, k.O + 9, 36)) IS NOT NULL THEN SUBSTRING(k.K, k.O + 9, 36) END AS Oid,
                    CASE WHEN k.K LIKE N'az:%' THEN SUBSTRING(k.K, 4, 450)
                         WHEN k.S > 1 THEN LEFT(SUBSTRING(k.K, k.S, 450), CHARINDEX(N';', SUBSTRING(k.K, k.S, 450) + N';') - 1) END AS Arm) AS y
CROSS APPLY (SELECT y.Oid, COALESCE(y.Oid, y.Arm) AS Alt) AS x
LEFT JOIN sidata.Ci AS ci ON LEN(a.AssetKey) <= 64 AND ci.CiId = a.AssetKey
OUTER APPLY (SELECT TOP (1) l.CiId FROM sidata.CiLink AS l WHERE ci.CiId IS NULL AND LEN(a.AssetKey) <= 450 AND l.NativeId = LOWER(a.AssetKey) ORDER BY l.IsPrimary DESC, l.LastSeen DESC) AS lk;
-- SI:TIME assets: keys by CI id and link
UPDATE m SET CiId = lk.CiId
FROM #m AS m
CROSS APPLY (SELECT TOP (1) l.CiId FROM sidata.CiLink AS l WHERE l.NativeId = m.Alt ORDER BY l.IsPrimary DESC, l.LastSeen DESC) AS lk
WHERE m.CiId IS NULL AND m.Alt IS NOT NULL;
-- SI:TIME assets: keys by ARM or object id link
IF OBJECT_ID('sidata.RecordIdentifier') IS NOT NULL AND OBJECT_ID('sidata.CiRecord') IS NOT NULL
    UPDATE m SET CiId = r.CiId
    FROM #m AS m
    CROSS APPLY (SELECT TOP (1) cr.CiId FROM sidata.RecordIdentifier AS ri JOIN sidata.CiRecord AS cr ON cr.RecordKey = ri.RecordKey
                 WHERE ri.IdType = N'AadObjectId' AND ri.IdValue = m.Oid AND cr.CiId IS NOT NULL ORDER BY cr.CollectionTime DESC) AS r
    WHERE m.CiId IS NULL AND m.Oid IS NOT NULL;
-- SI:TIME assets: keys by Entra object id record
-- the CIs with their dimensions
CREATE TABLE #d (CiId NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY, Class NVARCHAR(16) NULL, Fam NVARCHAR(16) NOT NULL, Typ NVARCHAR(32) NOT NULL,
                 Active BIT NOT NULL, Tier TINYINT NULL, Internet BIT NOT NULL, Onboarded NVARCHAR(32) NULL, NotSeen BIT NOT NULL, AzureVm BIT NOT NULL, HasMde BIT NOT NULL,
                 AssetType NVARCHAR(128) NULL, Enabled BIT NULL, Mfa BIT NULL, LastSignIn DATETIME2(3) NULL, Privileged BIT NOT NULL, Sub NVARCHAR(400) NULL, Name NVARCHAR(400) NULL);
INSERT #d
SELECT c.CiId, c.Class, $fam, $typ,
       CASE WHEN ISNULL(c.Lifecycle, N'active') = N'active' THEN 1 ELSE 0 END, c.Tier, ISNULL(c.InternetExposed, 0), LOWER(c.OnboardingStatus),
       CASE WHEN c.Lifecycle = N'not_seen' THEN 1 ELSE 0 END,
       CASE WHEN LOWER(c.AzureResourceType) = N'microsoft.compute/virtualmachines' THEN 1 ELSE 0 END, CASE WHEN NULLIF(c.MdeDeviceId, N'') IS NULL THEN 0 ELSE 1 END,
       c.AssetType, c.AccountEnabled, c.MfaRegistered, c.LastSignIn, CASE WHEN c.Tier = 0 OR ISNULL(c.PrivilegedAccessCount, 0) > 0 THEN 1 ELSE 0 END,
       COALESCE(NULLIF(c.AzureSubscriptionName, N''), NULLIF(c.AzureSubscriptionId, N'')), c.Name
FROM sidata.Ci AS c WHERE ISNULL(c.Lifecycle, N'active') <> N'retired';
-- an active device the customer left out by its tag is no device that still has to be onboarded: the page Not onboarded
-- (NotOnboardedSql.ExcludedSql) leaves it out too. Its own word here, so it counts in no onboarding figure
UPDATE d SET Onboarded = N'left_out' FROM #d AS d JOIN sidata.Ci AS c ON c.CiId = d.CiId
WHERE d.Class = N'device' AND d.Active = 1 AND ISNULL(d.Onboarded, N'') <> N'onboarded'
  AND LOWER(CASE WHEN ISJSON(c.DocJson) = 1 THEN JSON_VALUE(c.DocJson, '`$.si_is_excluded') END) IN (N'true', N'1');
-- SI:TIME assets: CIs
-- #855 (owner 2026-10-21: "we need to be able to trust all data" / "default filter is active, so it should be active only"):
-- every figure counts the findings of ACTIVE assets only -- a finding on a CI that is not seen or retired is left out here,
-- once, before any figure reads #f. A finding no CI carries stays (its asset is not known to be gone).
DELETE f FROM #f AS f JOIN #m AS m ON m.AssetKey = f.AssetKey
WHERE m.CiId IS NOT NULL AND NOT EXISTS (SELECT 1 FROM #d AS d WHERE d.CiId = m.CiId AND d.Active = 1);
CREATE TABLE #fd (CiId NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL, Cve NVARCHAR(100) COLLATE DATABASE_DEFAULT NULL, Cls CHAR(2) NOT NULL, Tier TINYINT NULL, Exploit BIT NOT NULL, Eos BIT NOT NULL,
                  Rec NVARCHAR(256) COLLATE DATABASE_DEFAULT NULL, Comp NVARCHAR(64) COLLATE DATABASE_DEFAULT NULL, Soft NVARCHAR(200) COLLATE DATABASE_DEFAULT NULL,
                  FixId NVARCHAR(200) COLLATE DATABASE_DEFAULT NULL, FixName NVARCHAR(120) COLLATE DATABASE_DEFAULT NULL, Remedy NVARCHAR(120) COLLATE DATABASE_DEFAULT NULL, FixMonth DATE NULL, Cycle NVARCHAR(40) COLLATE DATABASE_DEFAULT NULL);
INSERT #fd SELECT m.CiId, f.Cve, f.Cls, f.Tier, f.Exploit, f.Eos, f.Rec, f.Comp, f.Soft, f.FixId, f.FixName, f.Remedy, f.FixMonth, f.Cycle FROM #f AS f JOIN #m AS m ON m.AssetKey = f.AssetKey WHERE m.CiId IS NOT NULL;
CREATE INDEX IX_fd ON #fd (CiId);
-- SI:TIME assets: inactive CIs' findings left out, findings per CI

-- SI:STEP figures
-- ==== (0) HEADLINE ================================================================================================
-- the Risk Analysis KPI (0-100) of the run behind this collection (the kept Risk Analysis view) -- kept per collection for its own
-- trend. It is NOT the protection score (owner 2026-10-19: the 0-100 management number is the protection score, below); a run
-- that kept no view is not available, never 0
DECLARE @score float = (SELECT TOP (1) TRY_CONVERT(float, JSON_VALUE(v.PayloadJson, '$.Kpi.GlobalScore')) FROM sidata.RiskExecView AS v
                        WHERE v.CollectionTime = @t AND ISJSON(v.PayloadJson) = 1 ORDER BY CASE v.Grain WHEN N'Detailed' THEN 0 ELSE 1 END);
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) VALUES (N'headline', N'ra_kpi', N'', N'', @score, NULL, NULL, CASE WHEN @score IS NULL THEN 0 ELSE 1 END,
                   CASE WHEN @score IS NULL THEN N'the Risk Analysis run of this collection kept no KPI' END);
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) SELECT N'headline', N'open_findings', N'', N'', COUNT_BIG(*), COUNT(DISTINCT AssetKey), NULL, 1, NULL FROM #f;
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) SELECT N'headline', N'very_high_high', N'', N'', SUM(CASE WHEN Cls IN ('vh', 'h') THEN 1 ELSE 0 END), COUNT(DISTINCT CASE WHEN Cls IN ('vh', 'h') THEN AssetKey END), COUNT(DISTINCT AssetKey), 1, NULL FROM #f;
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) SELECT N'headline', N'known_exploited', N'', N'', COUNT(DISTINCT CASE WHEN Exploit = 1 THEN Cve END), COUNT(DISTINCT CASE WHEN Exploit = 1 AND Cve IS NOT NULL THEN AssetKey END), NULL, 1, NULL FROM #f;
-- SI:TIME figures: headline

-- ==== (1) PATCHING ================================================================================================
-- missing patches (open CVE findings) and the devices they are on, per OS family x device type, with every total
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note)
SELECT N'patching', N'missing_patches', CASE WHEN GROUPING(d.Fam) = 1 THEN N'(all)' ELSE d.Fam END, CASE WHEN GROUPING(d.Typ) = 1 THEN N'(all)' ELSE d.Typ END,
       COUNT(x.Cve), COUNT(DISTINCT CASE WHEN x.Cve IS NOT NULL THEN d.CiId END), COUNT(DISTINCT d.CiId), 1, NULL
FROM #d AS d LEFT JOIN #fd AS x ON x.CiId = d.CiId AND x.Cve IS NOT NULL
WHERE d.Class = N'device' AND d.Active = 1
GROUP BY GROUPING SETS ((d.Fam, d.Typ), (d.Fam), (d.Typ), ());
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note)
SELECT N'patching', N'very_high_cve_devices', CASE WHEN GROUPING(d.Fam) = 1 THEN N'(all)' ELSE d.Fam END, CASE WHEN GROUPING(d.Typ) = 1 THEN N'(all)' ELSE d.Typ END,
       COUNT(x.Cve), COUNT(DISTINCT CASE WHEN x.Cve IS NOT NULL THEN d.CiId END), COUNT(DISTINCT d.CiId), 1, NULL
FROM #d AS d LEFT JOIN #fd AS x ON x.CiId = d.CiId AND x.Cve IS NOT NULL AND x.Cls = 'vh'
WHERE d.Class = N'device' AND d.Active = 1
GROUP BY GROUPING SETS ((d.Fam, d.Typ), (d.Fam), (d.Typ), ());
-- SI:TIME figures: missing patches
-- known-exploited CVEs open: how many CVEs, on how many devices, and on how many servers
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) SELECT N'patching', N'known_exploited', N'', N'', COUNT(DISTINCT x.Cve), COUNT(DISTINCT x.CiId), (SELECT COUNT(*) FROM #d WHERE Class = N'device' AND Active = 1), 1, NULL
FROM #fd AS x WHERE x.Exploit = 1 AND x.Cve IS NOT NULL;
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) SELECT N'patching', N'known_exploited_servers', N'', N'', COUNT(DISTINCT x.Cve), COUNT(DISTINCT x.CiId), (SELECT COUNT(*) FROM #d WHERE Class = N'device' AND Active = 1 AND Typ = N'Server'), 1, NULL
FROM #fd AS x JOIN #d AS d ON d.CiId = x.CiId WHERE x.Exploit = 1 AND x.Cve IS NOT NULL AND d.Typ = N'Server';
-- SI:TIME figures: known exploited
-- age of open CVE findings (the source's first-detected date)
IF EXISTS (SELECT 1 FROM #f WHERE Cve IS NOT NULL AND First IS NOT NULL)
    INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) SELECT N'patching', N'cve_age', a.Dim, N'', SUM(CASE WHEN f.First < DATEADD(day, -a.Days, @t) THEN 1 ELSE 0 END),
                      COUNT(DISTINCT CASE WHEN f.First < DATEADD(day, -a.Days, @t) THEN f.AssetKey END), COUNT(*), 1, NULL
    FROM #f AS f CROSS JOIN #ageBand AS a
    WHERE f.Cve IS NOT NULL GROUP BY a.Dim;
ELSE INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) VALUES (N'patching', N'cve_age', N'', N'', NULL, NULL, NULL, 0, N'the sources give no first-detected date for these vulnerabilities');
-- SI:TIME figures: CVE age
-- SLA breaches: open findings past their fix due date, per severity
IF EXISTS (SELECT 1 FROM #f WHERE Due IS NOT NULL)
    INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) SELECT N'patching', N'sla_breaches', CASE WHEN GROUPING(ISNULL(Sev, N'(none)')) = 1 THEN N'(all)' ELSE ISNULL(Sev, N'(none)') END, N'',
                      SUM(CASE WHEN Due < @t THEN 1 ELSE 0 END), COUNT(DISTINCT CASE WHEN Due < @t THEN AssetKey END), SUM(CASE WHEN Due IS NOT NULL THEN 1 ELSE 0 END), 1, NULL
    FROM #f GROUP BY GROUPING SETS ((ISNULL(Sev, N'(none)')), ());
ELSE INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) VALUES (N'patching', N'sla_breaches', N'(all)', N'', NULL, NULL, NULL, 0, N'no finding has a fix due date yet');
-- SI:TIME figures: due dates
-- opened vs fixed in the last @kfRecent days (SI_KeyFigures_RecentDays) and the mean time to fix over the last @kfMttr days
-- (SI_KeyFigures_MeanTimeToFixDays) -- the finding lifecycle, CVE findings. The figures' keys keep their old names
-- (opened_30d / fixed_30d); the window in force is the meta 'window' row below
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) SELECT N'patching', N'opened_30d', N'', N'', COUNT_BIG(*), COUNT(DISTINCT s.CiId), NULL, 1, NULL FROM sidata.CiFindingState AS s
WHERE s.FindingKey LIKE N'CVE-%' AND s.FirstDetected > DATEADD(day, -@kfRecent, @t) AND s.FirstDetected <= @t;
-- SI:TIME figures: lifecycle opened
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) SELECT N'patching', N'fixed_30d', N'', N'', COUNT_BIG(*), COUNT(DISTINCT s.CiId), NULL, 1, NULL FROM sidata.CiFindingState AS s
WHERE s.FindingKey LIKE N'CVE-%' AND s.ClosedAt > DATEADD(day, -@kfRecent, @t) AND s.ClosedAt <= @t AND s.CloseReason = N'remediated';
-- SI:TIME figures: lifecycle fixed
-- #855: FIXED means remediated -- a finding closed because its asset was retired, is no longer monitored or its report changed
-- was not fixed, and never counts here (nor in the mean time to fix)
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) SELECT N'patching', N'mean_days_to_fix', N'', N'', AVG(CONVERT(float, DATEDIFF(hour, s.FirstDetected, s.ClosedAt)) / 24.0), COUNT(DISTINCT s.CiId), COUNT_BIG(*),
                  CASE WHEN COUNT_BIG(*) > 0 THEN 1 ELSE 0 END, CASE WHEN COUNT_BIG(*) = 0 THEN N'no vulnerability was fixed in the last ' + CONVERT(nvarchar(10), @kfMttr) + N' days' END
FROM sidata.CiFindingState AS s WHERE s.FindingKey LIKE N'CVE-%' AND s.ClosedAt > DATEADD(day, -@kfMttr, @t) AND s.ClosedAt <= @t AND s.CloseReason = N'remediated';
-- SI:TIME figures: lifecycle mean time to fix

-- ==== (2) EXPOSURE ================================================================================================
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) SELECT N'exposure', N'tier0_very_high_high', N'', N'', COUNT(DISTINCT CASE WHEN x.Cls IN ('vh', 'h') THEN d.CiId END), COUNT(DISTINCT CASE WHEN x.Cls IN ('vh', 'h') THEN d.CiId END), COUNT(DISTINCT d.CiId), 1, NULL
FROM #d AS d LEFT JOIN #fd AS x ON x.CiId = d.CiId WHERE d.Tier = 0 AND d.Active = 1;
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) SELECT N'exposure', N'internet_very_high_cve', N'', N'', COUNT(DISTINCT CASE WHEN x.Cls = 'vh' AND x.Cve IS NOT NULL THEN d.CiId END), COUNT(DISTINCT CASE WHEN x.Cls = 'vh' AND x.Cve IS NOT NULL THEN d.CiId END), COUNT(DISTINCT d.CiId), 1, NULL
FROM #d AS d LEFT JOIN #fd AS x ON x.CiId = d.CiId WHERE d.Internet = 1 AND d.Active = 1;
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) SELECT N'exposure', N'end_of_support', CASE WHEN GROUPING(CASE WHEN d.Typ = N'Server' THEN N'Servers' ELSE N'Other devices' END) = 1 THEN N'(all)' ELSE CASE WHEN d.Typ = N'Server' THEN N'Servers' ELSE N'Other devices' END END, N'',
                  COUNT(DISTINCT CASE WHEN x.Eos = 1 THEN d.CiId END), COUNT(DISTINCT CASE WHEN x.Eos = 1 THEN d.CiId END), COUNT(DISTINCT d.CiId), 1, NULL
FROM #d AS d LEFT JOIN #fd AS x ON x.CiId = d.CiId WHERE d.Class = N'device' AND d.Active = 1
GROUP BY GROUPING SETS ((CASE WHEN d.Typ = N'Server' THEN N'Servers' ELSE N'Other devices' END), ());
-- SI:TIME figures: exposure

-- ==== (3) COVERAGE ================================================================================================
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) SELECT N'coverage', N'not_onboarded', N'', N'', SUM(CASE WHEN ISNULL(Onboarded, N'') <> N'onboarded' THEN 1 ELSE 0 END), SUM(CASE WHEN ISNULL(Onboarded, N'') <> N'onboarded' THEN 1 ELSE 0 END), COUNT(*), 1, NULL
FROM #d WHERE Class = N'device' AND Active = 1 AND ISNULL(Onboarded, N'') <> N'left_out';
-- #855 W11 / #858 (owner 2026-10-21: "another filter can easily be unonboarded"): the active devices not onboarded, split by
-- Defender's onboarding status -- can be onboarded (the actionable part), unsupported, insufficient info, offboarded, and
-- unknown (no status) -- each linked to the CI list's Onboarding filter; the total above stays the sum of the parts
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note)
SELECT N'coverage', N'not_onboarded_status', s.Dim1, N'', COUNT(*), COUNT(*), (SELECT COUNT(*) FROM #d WHERE Class = N'device' AND Active = 1 AND ISNULL(Onboarded, N'') <> N'left_out'), 1, NULL
FROM (SELECT CASE WHEN ISNULL(Onboarded, N'') IN (N'can_be_onboarded', N'unsupported', N'insufficient_info', N'offboarded') THEN Onboarded ELSE N'unknown' END AS Dim1
      FROM #d WHERE Class = N'device' AND Active = 1 AND ISNULL(Onboarded, N'') NOT IN (N'onboarded', N'left_out')) AS s
GROUP BY s.Dim1;
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) SELECT N'coverage', N'not_seen_30d', N'', N'', SUM(CONVERT(int, NotSeen)), SUM(CONVERT(int, NotSeen)), COUNT(*), 1, NULL FROM #d WHERE Class = N'device';
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) SELECT N'coverage', N'azure_vm_no_agent', N'', N'', SUM(CASE WHEN HasMde = 0 THEN 1 ELSE 0 END), SUM(CASE WHEN HasMde = 0 THEN 1 ELSE 0 END), COUNT(*), 1, NULL FROM #d WHERE AzureVm = 1 AND Active = 1;
-- SI:TIME figures: coverage

-- ==== (4) IDENTITY ================================================================================================
IF EXISTS (SELECT 1 FROM #d WHERE Class = N'identity' AND AssetType = N'User' AND Mfa IS NOT NULL)
    INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) SELECT N'identity', N'users_without_mfa', N'', N'', SUM(CASE WHEN Mfa = 0 THEN 1 ELSE 0 END), SUM(CASE WHEN Mfa = 0 THEN 1 ELSE 0 END), COUNT(*), 1, NULL
    FROM #d WHERE Class = N'identity' AND AssetType = N'User' AND ISNULL(Enabled, 1) = 1 AND Active = 1 AND Mfa IS NOT NULL;
ELSE INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) VALUES (N'identity', N'users_without_mfa', N'', N'', NULL, NULL, NULL, 0, N'no user carries an MFA registration state (the identity profile reads it from Entra ID)');
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) SELECT N'identity', N'tier0_identities_at_risk', N'', N'', COUNT(DISTINCT CASE WHEN x.Cls IN ('vh', 'h') THEN d.CiId END), COUNT(DISTINCT CASE WHEN x.Cls IN ('vh', 'h') THEN d.CiId END), COUNT(DISTINCT d.CiId), 1, NULL
FROM #d AS d LEFT JOIN #fd AS x ON x.CiId = d.CiId WHERE d.Class = N'identity' AND d.Tier = 0 AND d.Active = 1;
IF EXISTS (SELECT 1 FROM #d WHERE Class = N'identity' AND Privileged = 1 AND LastSignIn IS NOT NULL)
    INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) SELECT N'identity', N'stale_admins', N'', N'', SUM(CASE WHEN LastSignIn < DATEADD(day, -@kfStale, @t) THEN 1 ELSE 0 END), SUM(CASE WHEN LastSignIn < DATEADD(day, -@kfStale, @t) THEN 1 ELSE 0 END), COUNT(*), 1, NULL
    FROM #d WHERE Class = N'identity' AND Privileged = 1 AND ISNULL(Enabled, 1) = 1 AND Active = 1 AND LastSignIn IS NOT NULL;
ELSE INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) VALUES (N'identity', N'stale_admins', N'', N'', NULL, NULL, NULL, 0, N'no privileged account carries a last sign-in time (the identity profile reads it from Entra ID sign-in activity)');
-- SI:TIME figures: identity

-- ==== (5) CLOUD ===================================================================================================
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) SELECT N'cloud', N'high_recommendations', LEFT(ISNULL(d.Sub, N'(no subscription)'), 128), N'', COUNT_BIG(*), COUNT(DISTINCT d.CiId), NULL, 1, NULL
FROM #fd AS x JOIN #d AS d ON d.CiId = x.CiId WHERE d.Class = N'cloud_resource' AND x.Cls IN ('vh', 'h')
GROUP BY LEFT(ISNULL(d.Sub, N'(no subscription)'), 128);
-- SI:TIME figures: cloud

-- SI:STEP patches
$patches
-- SI:STEP protection
$protection

-- SI:STEP write
-- #855 the marker: these figures count active assets only and remediated as fixed (a collection without it is figured again)
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) VALUES (N'meta', N'active_assets_only', N'', N'', 1, NULL, NULL, 1, NULL);
-- #860 the marker: the grace is by kind (patch / other), the composite keys are resolved (a collection without it is figured again)
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) VALUES (N'meta', N'grace_by_kind', N'', N'', 1, NULL, NULL, 1, NULL);
-- #859 the windows these figures were worked out with (the labels say the value in force for THIS collection)
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note)
VALUES (N'meta', N'window', N'recent_days', N'', @kfRecent, NULL, NULL, 1, NULL), (N'meta', N'window', N'mttr_days', N'', @kfMttr, NULL, NULL, 1, NULL),
       (N'meta', N'window', N'stale_admin_days', N'', @kfStale, NULL, NULL, 1, NULL);
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note)
SELECT N'meta', N'window', N'cve_age_band', CONVERT(nvarchar(10), Days), Days, NULL, NULL, 1, NULL FROM #ageBand;
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) VALUES (N'meta', N'onboarding_by_status', N'', N'', 1, NULL, NULL, 1, NULL);
-- #1382 how the protection score of these figures was calculated: 2 = the tier-share score of the assets' health (#1361). The web
-- app says a score change across two calculations is not comparable (no collection is figured again for it)
INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) VALUES (N'meta', N'protection_model', N'', N'', 2, NULL, NULL, 1, NULL);
-- #1355 the marker: this collection's findings the lifecycle view counts are stored (sidata.FindingLifecycleRisk, below). The
-- security recommendations views offer "Within Accepted Lifecycle" only for a collection that has it (no collection is figured
-- again for it: a collection figured before it simply does not offer the choice)
IF OBJECT_ID('sidata.FindingLifecycleRisk') IS NOT NULL
    INSERT #kf (Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note) VALUES (N'meta', N'lifecycle_rows', N'', N'', 1, NULL, NULL, 1, NULL);

BEGIN TRAN;
DELETE FROM sidata.KeyFigure WHERE CollectionId = @c;
INSERT sidata.KeyFigure (CollectionId, Block, Figure, Dim1, Dim2, Value, Assets, Total, Available, Note, Items, VeryHigh, Servers, Clients)
SELECT @c, Block, Figure, LEFT(Dim1, 200), LEFT(Dim2, 120), Value, Assets, Total, Available, Note, Items, VeryHigh, Servers, Clients FROM #kf;
DECLARE @n INT = @@ROWCOUNT;
-- SI:TIME write: key figures
-- #1355 THE FINDINGS THE LIFECYCLE VIEW COUNTS -- the same verdict findings_lifecycle above counts (#pg.Life = 1: an open finding
-- on an active in-scope CI past its asset type's accepted time to fix; no date = it counts), for the security recommendations
-- views (Detailed filters on it, the lifecycle Summary groupings are built from it) -- one calculation, never two
IF OBJECT_ID('sidata.FindingLifecycleRisk') IS NOT NULL
BEGIN
    DELETE FROM sidata.FindingLifecycleRisk WHERE CollectionId = @c;
    INSERT sidata.FindingLifecycleRisk (CollectionId, FindingId) SELECT @c, g.FindingId FROM #pg AS g WHERE g.Life = 1 AND g.FindingId IS NOT NULL;
END
-- SI:TIME write: lifecycle rows
-- #1334 the CI rows this build read (#d), as one order-free fingerprint: the build from the changes carries the CI figures only
-- when the collection before it read the same (SI-DataHistory.ps1 Get-SIDataHistoryKeyFiguresCheckSql)
IF OBJECT_ID('sidata.KeyFigureInput') IS NOT NULL
BEGIN
    DELETE FROM sidata.KeyFigureInput WHERE CollectionId = @c;
    INSERT sidata.KeyFigureInput (CollectionId, CiRows, CiFp1, CiFp2)
    SELECT @c, COUNT_BIG(*), ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(x.H, 1, 8)))), 0), ISNULL(SUM(CONVERT(decimal(38, 0), CONVERT(bigint, SUBSTRING(x.H, 9, 8)))), 0)
    FROM (SELECT HASHBYTES('SHA2_256', CONCAT(ISNULL(CiId, N'~'), NCHAR(31), ISNULL(Class, N'~'), NCHAR(31), Fam, NCHAR(31), Typ, NCHAR(31), CONVERT(nchar(1), Active), NCHAR(31), ISNULL(CONVERT(nvarchar(4), Tier), N'~'), NCHAR(31), CONVERT(nchar(1), Internet), NCHAR(31), ISNULL(Onboarded, N'~'), NCHAR(31), CONVERT(nchar(1), NotSeen), NCHAR(31), CONVERT(nchar(1), AzureVm), NCHAR(31), CONVERT(nchar(1), HasMde), NCHAR(31), ISNULL(AssetType, N'~'), NCHAR(31), ISNULL(CONVERT(nchar(1), Enabled), N'~'), NCHAR(31), ISNULL(CONVERT(nchar(1), Mfa), N'~'), NCHAR(31), ISNULL(CONVERT(nvarchar(30), LastSignIn, 126), N'~'), NCHAR(31), CONVERT(nchar(1), Privileged), NCHAR(31), ISNULL(Sub, N'~'), NCHAR(31), ISNULL(Name, N'~'))) AS H FROM #d) AS x;
END
UPDATE sidata.Collection SET KeyFiguresAt = SYSUTCDATETIME() WHERE CollectionId = @c;
COMMIT;
SELECT @n;
"@
}


function Get-SIProtectionScoreParams {
    <#
        PURE. The key-figure SQL's parameters: the protection score's settings (ONE reader for both editions:
        Get-SIProtectionScoreSettings in engine\_shared\SI-ProtectionScore.ps1) and the figures' windows (#859, ONE reader:
        Get-SIKeyFigureWindowSettings).
    #>
    param($Settings)
    if (-not (Get-Command -Name Get-SIProtectionScoreSettings -ErrorAction SilentlyContinue)) {
        . ([System.IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'SI-ProtectionScore.ps1'))
    }
    $c = Get-SIProtectionScoreSettings -Settings $Settings
    $w = Get-SIKeyFigureWindowSettings -Settings $Settings
    $inv = [Globalization.CultureInfo]::InvariantCulture
    [ordered]@{
        # #1361: the tier shares, the points per SI severity and the cap of the Medium / Low points per asset
        S0 = ([double]$c.Shares[0]).ToString($inv); S1 = ([double]$c.Shares[1]).ToString($inv); S2 = ([double]$c.Shares[2]).ToString($inv); S3 = ([double]$c.Shares[3]).ToString($inv)
        PointsVeryHigh = ([int]$c.Points['Very High']).ToString($inv); PointsHigh = ([int]$c.Points['High']).ToString($inv)
        PointsMedium = ([int]$c.Points['Medium']).ToString($inv); PointsLow = ([int]$c.Points['Low']).ToString($inv)
        MinorCap = ([int]$c.MinorCap).ToString($inv)
        GraceDevice = [string]$c.Grace.device; GraceIdentity = [string]$c.Grace.identity
        GraceCloud = [string]$c.Grace.cloud_resource; GracePublicIp = [string]$c.Grace.public_ip
        OtherGraceDevice = [string]$c.OtherGrace.device; OtherGraceIdentity = [string]$c.OtherGrace.identity
        OtherGraceCloud = [string]$c.OtherGrace.cloud_resource; OtherGracePublicIp = [string]$c.OtherGrace.public_ip
        RecentDays = $w.RecentDays.ToString($inv); MttrDays = $w.MeanTimeToFixDays.ToString($inv); StaleAdminDays = $w.StaleAdminDays.ToString($inv)
        CveAgeBands = (ConvertTo-Json -InputObject @($w.CveAgeBands) -Compress)
    }
}

# #859 (owner 2026-10-21: "do we have static values in the code ?" / "why not use the settings values (customer specific)"):
# every window a key figure counts over is a setting of the install, today's value as its shipped default.
$script:SIKeyFigureWindowDefaults = [ordered]@{
    SI_KeyFigures_RecentDays        = 30          # "opened / fixed in the last N days"
    SI_KeyFigures_MeanTimeToFixDays = 90          # "mean time to fix (days, last N days)"
    SI_KeyFigures_StaleAdminDays    = 90          # "privileged accounts without a sign-in for N days"
    SI_KeyFigures_CveAgeBands       = '30,60,90'  # "age of open CVE findings: older than N days", one band per number
}

function Get-SIKeyFigureWindowSettings {
    <#
        PURE. THE reader of the key figures' windows (#859), from -Settings (a dictionary: the update passes the install's own)
        or the globals (the data sync loads the config and the Settings page's values): @{ RecentDays; MeanTimeToFixDays;
        StaleAdminDays; CveAgeBands (ascending, distinct, 1..3650) }. A missing or invalid value = its default
        ($script:SIKeyFigureWindowDefaults); a band list with no valid number = the default bands.
    #>
    param($Settings)
    $val = {
        param($n)
        if ($Settings -is [System.Collections.IDictionary]) { if ($Settings.Contains($n)) { return $Settings[$n] }; return $null }
        Get-Variable -Scope Global -Name $n -ValueOnly -ErrorAction SilentlyContinue
    }
    $days = {
        param($n)
        $x = 0; $v = & $val $n
        if ($null -ne $v -and [int]::TryParse(([string]$v).Trim(), [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [ref]$x) -and $x -ge 1 -and $x -le 3650) { return $x }
        [int]$script:SIKeyFigureWindowDefaults[$n]
    }
    $bandsOf = {
        param($raw)
        $out = New-Object System.Collections.Generic.List[int]
        foreach ($p in @(([string]$raw) -split '[,;\s]+')) { $x = 0; if ($p -ne '' -and [int]::TryParse($p, [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [ref]$x) -and $x -ge 1 -and $x -le 3650 -and -not $out.Contains($x)) { $out.Add($x) } }
        , @($out | Sort-Object)
    }
    $rawBands = & $val 'SI_KeyFigures_CveAgeBands'
    if ($rawBands -is [System.Array]) { $rawBands = (@($rawBands) | ForEach-Object { "$_" }) -join ',' }
    $bands = & $bandsOf $rawBands
    if ($bands.Count -eq 0) { $bands = & $bandsOf $script:SIKeyFigureWindowDefaults['SI_KeyFigures_CveAgeBands'] }
    @{
        RecentDays        = (& $days 'SI_KeyFigures_RecentDays')
        MeanTimeToFixDays = (& $days 'SI_KeyFigures_MeanTimeToFixDays')
        StaleAdminDays    = (& $days 'SI_KeyFigures_StaleAdminDays')
        CveAgeBands       = [int[]]$bands
    }
}
function Get-SIDataKeyFiguresSteps {
    <#
        PURE. The key-figure script (Get-SIDataKeyFiguresSql) cut at its '-- SI:STEP <name>' lines: @{ Prologue; Steps =
        [ordered] name -> text }. The prologue is the declarations every step needs (@c, @t, the windows, @kfLo / @kfHi);
        the step 'findings' reads one key range of the collection's findings (@kfLo < FindingId <= @kfHi).
    #>
    param([int]$CatchUpDays = 30)
    $all = Get-SIDataKeyFiguresSql -CatchUpDays $CatchUpDays
    $parts = [regex]::Split($all, '(?m)^-- SI:STEP (\w+)\s*$')
    $head = $parts[0] -replace '(?m)^SET (NOCOUNT|XACT_ABORT) ON;\s*$', ''
    $steps = [ordered]@{}
    for ($i = 1; $i -lt $parts.Count; $i += 2) { $steps[$parts[$i]] = $parts[$i + 1] }
    [pscustomobject]@{ Prologue = $head.Trim(); Steps = $steps }
}

function ConvertTo-SIKeyFigureParamDeclare {
    <#
        PURE. The parameters of the key-figure script as T-SQL declarations (DECLARE @Name nvarchar(max) = N'value';) -- a step
        runs as a plain batch, because a parameterised command runs in sp_executesql and drops the #temp tables the next step
        reads. Names are identifiers only; every value is a quoted N'' string (quotes doubled), as the script converts each one.
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Params)
    $lines = foreach ($k in @($Params.Keys)) {
        if ([string]$k -notmatch '^[A-Za-z_][A-Za-z0-9_]*$') { throw ("key figures: '{0}' is not a parameter name" -f $k) }
        $v = $Params[$k]
        if ($null -eq $v) { "DECLARE @$k nvarchar(max) = NULL;" } else { "DECLARE @$k nvarchar(max) = N'" + ([string]$v).Replace("'", "''") + "';" }
    }
    ($lines -join "`n")
}

function Get-SIKeyFigureTimeTableSql {
    <# PURE. #1500 MEASUREMENT ONLY: the session's time marks (ConvertTo-SIKeyFigureTimedSql writes them; nothing else reads them). #>
    "IF OBJECT_ID('tempdb..#kfTime') IS NULL CREATE TABLE #kfTime (Seq INT IDENTITY(1, 1) NOT NULL PRIMARY KEY, L NVARCHAR(128) NOT NULL, N BIGINT NULL, At DATETIME2(7) NOT NULL DEFAULT SYSUTCDATETIME());"
}

function ConvertTo-SIKeyFigureTimedSql {
    <#
        PURE. #1500 MEASUREMENT ONLY: one step of the key-figure script with a time mark at its start, at every
        '-- SI:TIME <name>' line (the statement group that ends there: its name and the rows of its last statement) and at its
        end ('(rest)'). A mark is an INSERT into the session's #kfTime -- the figures' own statements are unchanged.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Sql)
    $body = [regex]::Replace($Sql, '(?m)^-- SI:TIME (.+?)\s*$', { param($m) "INSERT #kfTime (L, N) VALUES (N'" + $m.Groups[1].Value.Replace("'", "''") + "', @@ROWCOUNT);" })
    "INSERT #kfTime (L, N) VALUES (N'', NULL);`n" + $body + "`nINSERT #kfTime (L, N) VALUES (N'(rest)', @@ROWCOUNT);"
}

function Invoke-SIDataKeyFiguresStepped {
    <#
        THE KEY FIGURES OF ONE COLLECTION AT ANY SIZE (owner 2026-10-22: "i accept no limits ... this must work for customers
        with 50 mio objects"): the same script as Get-SIDataKeyFiguresSql, run as its steps on ONE connection (the seam's mode
        'session'), each its own command with no time limit, with a progress line per step -- and the collection's findings
        read into the working set one key range at a time (a clustered-key seek on (CollectionId, FindingId)), the range
        sized from the measured seconds of the one before (aim -TargetSeconds a range; never a fixed row count). The result
        is identical to the one-statement run (the same text, the same order). Answers the number of figure rows.
    #>
    # -Narrow (#1213 B4): the step 'findings' reads this run's narrow findings of the collection (Get-SIDataKeyFiguresFindingsSource)
    # -PhaseTime (#1500, MEASUREMENT ONLY): { param($Name, $Seconds, $Rows) } -- each step's seconds ('step <name>', always) and,
    # with -StatementTiming only (a parameter for measuring -- the scale tests; never read from a setting), each statement
    # group's inside a step (the '-- SI:TIME <name>' lines of the script: a time mark in the session's #kfTime, read after the
    # step). The marks are put in only AFTER #kfTime exists on THIS session, into this attempt's own copy of the steps (never
    # the shared plan: a retry on a new connection whose #kfTime cannot be made runs the steps unmarked). It never changes a
    # figure, and a failed read or callback is left out -- the timing never fails the figures.
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][System.Collections.IDictionary]$Params, [int]$CatchUpDays = 30,
          [scriptblock]$Log, [double]$TargetSeconds = 20, [long]$FirstSpan = 200000, [switch]$Narrow, [scriptblock]$PhaseTime, [switch]$StatementTiming)
    if (-not $Log) { $Log = { param($l, $m) } }
    $plan = Get-SIDataKeyFiguresSteps -CatchUpDays $CatchUpDays
    if ($Narrow) { $plan.Steps['findings'] = ConvertTo-SIDataNarrowSql -Sql $plan.Steps['findings'] }
    $decl = ConvertTo-SIKeyFigureParamDeclare -Params $Params
    $cid = [string]$Params['CollectionId']
    $batchOf = {
        param([string]$Text, [long]$Lo, [long]$Hi)
        $pro = $plan.Prologue -replace 'DECLARE @kfLo bigint = \d+, @kfHi bigint = \d+;', ('DECLARE @kfLo bigint = {0}, @kfHi bigint = {1};' -f $Lo, $Hi)
        "SET NOCOUNT ON;`nSET XACT_ABORT ON;`n$decl`n$pro`n$Text"
    }
    $onSession = {
        param($Run)
        $clock = [Diagnostics.Stopwatch]::StartNew(); $sw = [Diagnostics.Stopwatch]::new()
        # THIS attempt's steps (a seam may run this block again on a new connection): the plan's, unmarked -- and with the
        # statement marks only once the table exists on this session. The shared plan is never changed.
        $steps = [ordered]@{}
        foreach ($k in @($plan.Steps.Keys)) { $steps[$k] = $plan.Steps[$k] }
        $timed = $false
        if ($PhaseTime -and $StatementTiming) {
            try { $null = & $Run (Get-SIKeyFigureTimeTableSql) 'nonquery'; $timed = $true } catch { $timed = $false }
            if ($timed) {
                try {
                    $marked = [ordered]@{}
                    foreach ($k in @($plan.Steps.Keys)) { $marked[$k] = $(if ($k -eq 'findings') { $plan.Steps[$k] } else { ConvertTo-SIKeyFigureTimedSql -Sql $plan.Steps[$k] }) }
                    $steps = $marked
                } catch { $timed = $false }
            }
        }
        $tell = {
            param([string]$Name, [double]$Seconds, [long]$Rows = -1)
            if ($PhaseTime) { try { & $PhaseTime $Name $Seconds $Rows } catch { } }
        }
        $marks = {
            param([string]$Step)
            if (-not $timed) { return }
            try {
                $rows = @(@(& $Run 'SELECT Seq, L, N, At FROM #kfTime ORDER BY Seq; TRUNCATE TABLE #kfTime;' 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
                for ($i = 1; $i -lt $rows.Count; $i++) {
                    $l = [string]$rows[$i]['L']; $sec = ([datetime]$rows[$i]['At'] - [datetime]$rows[$i - 1]['At']).TotalSeconds
                    if ($l -eq '(rest)') { if ($sec -lt 0.05) { continue }; $l = "$Step`: rest" }
                    $nr = -1L; if ($null -ne $rows[$i]['N'] -and $rows[$i]['N'] -isnot [System.DBNull]) { $nr = [long]$rows[$i]['N'] }
                    & $tell $l $sec $nr
                }
            } catch { }
        }
        $sw.Restart()
        $null = & $Run (& $batchOf $steps['setup'] 0 ([long]::MaxValue)) 'nonquery'
        & $marks 'setup'; & $tell 'step setup' $sw.Elapsed.TotalSeconds
        $readSw = [Diagnostics.Stopwatch]::StartNew()
        # the collection's finding ids: two seeks on the clustered key, never a count of the rows
        $rg = @(& $Run ("SELECT MIN(FindingId) AS Lo, MAX(FindingId) AS Hi FROM sidata.Finding WHERE CollectionId = CONVERT(int, N'{0}');" -f ([int]$cid)) 'reader') | Select-Object -First 1
        $lo = $null; $hi = $null
        if ($rg) { $lo = $rg.Lo; $hi = $rg.Hi; if ($lo -is [System.DBNull]) { $lo = $null }; if ($hi -is [System.DBNull]) { $hi = $null } }
        if ($null -ne $lo -and $null -ne $hi) {
            $from = [long]$lo - 1; $top = [long]$hi; $span = [Math]::Max(1L, $FirstSpan); $said = [Diagnostics.Stopwatch]::StartNew()
            # #1180: the step's progress record (the collection's findings read of all, by their ids) moves with the read,
            # every few minutes -- the stall check sees a long read moving; the line below stays the log's word
            $kfTick = $null
            if (Get-Command -Name New-SIStepProgressTicker -ErrorAction SilentlyContinue) { $kfTick = New-SIStepProgressTicker -What ('key figures of collection {0}' -f $cid) -Unit 'findings read' -Total ($top - [long]$lo + 1) -Invoke $Invoke }
            while ($from -lt $top) {
                $to = [long][Math]::Min([double]$top, [double]$from + $span)
                $sw.Restart()
                $null = & $Run (& $batchOf $steps['findings'] $from $to) 'nonquery'
                $sec = [Math]::Max(0.05, $sw.Elapsed.TotalSeconds)
                $from = $to
                if ($kfTick) { $null = Step-SIStepProgressTicker -Ticker $kfTick -Done ($from - [long]$lo + 1) }
                # the next range from the measured pace (at most twice / half the last one, so one slow range never swings it)
                $span = [long][Math]::Max(1, [Math]::Round($span * [Math]::Min(2.0, [Math]::Max(0.5, $TargetSeconds / $sec))))
                if ($said.Elapsed.TotalSeconds -ge 60 -or $from -ge $top) {
                    & $Log 'INFO' ("key figures : collection {0} -- findings read {1:N0}% ({2:N0} s so far)" -f $cid, (100.0 * ($from - [long]$lo + 1) / [Math]::Max(1, ($top - [long]$lo + 1))), $clock.Elapsed.TotalSeconds)
                    $said.Restart()
                }
            }
        }
        & $tell 'step findings (read in key ranges)' $readSw.Elapsed.TotalSeconds
        $n = 0L
        foreach ($name in @($steps.Keys)) {
            if ($name -in 'setup', 'findings') { continue }
            $sw.Restart()
            if ($name -eq 'write') { $n = [long](& $Run (& $batchOf $steps[$name] 0 ([long]::MaxValue)) 'scalar') }
            else { $null = & $Run (& $batchOf $steps[$name] 0 ([long]::MaxValue)) 'nonquery' }
            $stepSec = $sw.Elapsed.TotalSeconds
            & $Log 'INFO' ("key figures : collection {0} -- {1} done in {2:N1} s ({3:N0} s so far)" -f $cid, $name, $stepSec, $clock.Elapsed.TotalSeconds)
            & $marks $name; & $tell ('step ' + $name) $stepSec
        }
        $n
    }
    [long](& $Invoke $null $null 'session' $onSession)
}

function Get-SIDataKeyFiguresFindingsSource {
    <#
        #1213 B4 (SCALE-3): the key-figure script (-Sql) carried over to this run's narrow findings (ConvertTo-SIDataNarrowSql:
        the same statement, sidata.Finding -> sidata.FindingNarrow, each document field -> its column) when THIS run has
        filled them whole for -CollectionId (Test-SIDataFindingNarrowReady), else $null: read sidata.Finding as before. Never
        throws (a statement that cannot be carried over exactly is read from the wide rows).
    #>
    param([Parameter(Mandatory)][long]$CollectionId, [Parameter(Mandatory)][string]$Sql)
    if (-not (Get-Command -Name Test-SIDataFindingNarrowReady -ErrorAction SilentlyContinue) -or -not (Get-Command -Name ConvertTo-SIDataNarrowSql -ErrorAction SilentlyContinue)) { return $null }
    try { if (-not (Test-SIDataFindingNarrowReady -CollectionId $CollectionId)) { return $null }; return (ConvertTo-SIDataNarrowSql -Sql $Sql) } catch { return $null }
}

function Invoke-SIDataKeyFigures {
    <#
    .SYNOPSIS  Writes the key figures of the newest complete collections that have none (newest first). Never throws.
    .NOTES     -Keep: how many of the newest pending collections get figures in one run (the trend reads every one that has
               them; older ones follow on the next runs). A collection without them: the Executive pages say "being prepared".
               NO TIME LIMIT ON THE WORK (owner 2026-10-22): a seam that runs a session (SISqlSession: the data sync's and the
               update's) works each collection out in steps with progress (Invoke-SIDataKeyFiguresStepped), no command time
               limit. -BudgetSeconds never stops a collection that has started: it only says when the OLDER pending
               collections are left to the next run (resume in parts -- the newest is always done first).
    #>
    # -Settings: the protection score's settings (a dictionary; none = the globals, as the data sync loads them) -- the update
    # passes the install's own when it figures the collections again (Invoke-SIContainerUpdate.ps1 step 9g)
    # #1218 -Keep: the data sync's keep count (the collections the retention keeps, SI_Data_KeepCollections): the newest -Keep
    # kept collections without figures get them in THIS run, each once -- the budget never leaves one of them to a later run
    # (paced by the database's load between collections). 0 = as before (the newest 4, the budget paces the older ones).
    # -PhaseTime (#1500, measurement only): handed to the stepped run (Invoke-SIDataKeyFiguresStepped) -- each step's seconds; the
    # data sync writes them to cfg.StepPhaseTime as 'key figures: <name>'. -StatementTiming: also each statement group's -- a
    # parameter for measuring only (the scale tests), off unless passed, never read from a setting
    param([Parameter(Mandatory)][scriptblock]$Invoke, [switch]$DryRun, [scriptblock]$Log, [int]$BudgetSeconds = 600, $Settings = $null, [int]$Keep = 0, [scriptblock]$PhaseTime,
          [switch]$StatementTiming)
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    try {
        if (([int](& $Invoke (Get-SIDataKeyFiguresSchemaCheckSql) @{} 'scalar')) -ne 1) {
            & $Log 'INFO' 'key figures : the database does not have the key figures table yet (the updater adds it) -- the Executive overview and report say they are being prepared.'
            return [pscustomobject]@{ Status = 'no-schema'; Collections = 0 }
        }
        $unfigured = if ($Keep -gt 0) { Get-SIDataUnfiguredSql -Newest ([Math]::Max(2, $Keep)) } else { Get-SIDataUnfiguredSql }
        $pending = @(@(& $Invoke $unfigured @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if ($DryRun) {
            & $Log 'INFO' ("key figures : {0} collection(s) would get their key figures; nothing is written." -f $pending.Count)
            return [pscustomobject]@{ Status = 'dry-run'; Collections = 0; Pending = $pending.Count }
        }
        if ($pending.Count -eq 0) { return [pscustomobject]@{ Status = 'ok'; Collections = 0; Pending = 0 } }
        $days = 30; if ($global:SI_PatchCycle_CatchUpDays -and [int]$global:SI_PatchCycle_CatchUpDays -gt 0) { $days = [int]$global:SI_PatchCycle_CatchUpDays }
        $sql = Get-SIDataKeyFiguresSql -CatchUpDays $days
        $clock = [Diagnostics.Stopwatch]::StartNew(); $done = 0; $rows = [long]0
        $paced = ($Keep -gt 0) -and [bool](Get-Command -Name Invoke-SISqlPacing -ErrorAction SilentlyContinue); $lastMs = 0L
        foreach ($p in $pending) {
            # #1218: with -Keep every pending collection is a kept one -- never left to a later run, only paced
            if ($Keep -le 0 -and $done -gt 0 -and $clock.Elapsed.TotalSeconds -gt $BudgetSeconds) { break }
            if ($paced -and $done -gt 0) { $null = Invoke-SISqlPacing -Invoke $Invoke -LastBatchMs $lastMs -Log $Log }
            $one = [Diagnostics.Stopwatch]::StartNew()
            $cid = $(if ($p -is [System.Collections.IDictionary]) { $p['CollectionId'] } else { $p.CollectionId })
            $ps = Get-SIProtectionScoreParams -Settings $Settings; $ps['CollectionId'] = [string][int]$cid
            # #1213 B4: the findings from this run's narrow findings of the collection when the run has them (never a fill of
            # its own -- the figures read the collection once either way), else from sidata.Finding as before
            $narrow = Get-SIDataKeyFiguresFindingsSource -CollectionId ([long]$cid) -Sql $sql
            $pt = $null
            if ($PhaseTime) { $ptOuter = $PhaseTime; $ptCid = [int]$cid; $pt = { param($n, $s, $r) & $ptOuter ('{0} (collection {1})' -f $n, $ptCid) $s $r }.GetNewClosure() }
            if ($Invoke.PSObject.Properties['SISqlSession'] -and $Invoke.SISqlSession) {
                $rows += Invoke-SIDataKeyFiguresStepped -Invoke $Invoke -Params $ps -CatchUpDays $days -Log $Log -Narrow:([bool]$narrow) -PhaseTime $pt -StatementTiming:$StatementTiming
            } else {
                $rows += [long](& $Invoke $(if ($narrow) { $narrow } else { $sql }) $ps 'scalar')
            }
            $one.Stop(); $lastMs = $one.ElapsedMilliseconds
            $done++
        }
        $left = $pending.Count - $done
        & $Log 'OK' ("key figures : {0} collection(s) got their key figures ({1} figure row(s))" -f $done, $rows)
        if ($left -gt 0) { & $Log 'INFO' ("key figures : {0} older collection(s) follow on the next run(s)" -f $left) }
        return [pscustomobject]@{ Status = 'ok'; Collections = $done; Rows = $rows; Pending = $left }
    } catch {
        & $Log 'WARN' ("key figures : not completed this run -- {0}. Tried again on the next run; the Executive pages show the last complete set." -f $_.Exception.Message)
        return [pscustomobject]@{ Status = 'failed'; Error = $_.Exception.Message }
    }
}
