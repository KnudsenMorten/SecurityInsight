#Requires -Version 5.1
<#
    WHAT CHANGED AND THE WALL BOARD'S TOP TIER-0 ASSETS, PRE-COMPUTED (REQUIREMENTS #812, 2026-10-19 -- a large customer,
    1,117,524 finding rows per collection; owner rule "SI views: SQL-cached + indexed columns").

    (1) /Collection/Changes grouped EVERY finding of BOTH collections per request (CollectionViewSql.FindingChanges /
        FindingChangesExcluding / AssetChanges, and ChangeSummary twice more for the counts). The data sync now writes, once
        per complete Detailed collection B, its comparison with the PREVIOUS complete Detailed collection A -- the pair the
        page opens with (CollectionPageModel.Previous: the collection listed before it) -- into sidata.FindingChange
        (new / gone / changed findings; unchanged ones are counted, not listed), sidata.AssetChange (every CI), sidata.ChangeCount
        (the headline) and their counted twins (#264: exempted findings left out on both sides, the 'exempted' reason
        included), with sidata.ChangeState (the pair, when) -- ONE pass per side, ONE transaction. Exactly the per-request
        statements the page ran before (a real-SQL test holds them equal: tests\pester\SIv3-StoredChanges.Tests.ps1).
    (2) The wall board's top Tier-0 assets (ProDataSql.Tier0TopText: distinct Very High / High CVEs per asset, the total risk
        score, the asset's own name) grouped every finding of the collection per refresh. Now sidata.Tier0Asset + counted
        twin + sidata.Tier0AssetState, once per collection.
    EXISTING INSTALLS: the schema adds the tables (the updater applies sql\si-data-schema.sql); the next data sync fills every
    stored complete collection, newest first, within a time budget (the rest follow on the next runs). A pair is written again
    when either collection was derived again after it, or when the collection before B is another one (one retired). Until
    then the pages say the comparison / the list is being prepared -- they never compare the finding rows themselves. The
    retention removes a pair when either collection goes (Get-SIDataPurgeCollectionSql). Never fails the data sync.
#>

# the page's own change rule (CollectionViewSql.ChangeCase) -- a C# test holds the two texts equal
$script:SIDataChangeCase = @'
CASE WHEN ka.IssueKey IS NULL THEN N'new'
     WHEN kb.IssueKey IS NULL THEN N'gone'
     WHEN ISNULL(ka.Severity, N'') <> ISNULL(kb.Severity, N'') OR ISNULL(ka.RiskScore, -1) <> ISNULL(kb.RiskScore, -1)
       OR ISNULL(ka.Tier, 255) <> ISNULL(kb.Tier, 255) OR ISNULL(ka.RiskRating, N'') <> ISNULL(kb.RiskRating, N'') THEN N'changed'
     ELSE N'unchanged' END
'@

# the 'exempted' reason of the counted variant (CollectionViewSql.ExemptedInB, B = @CollectionId) -- a C# test holds them alike
$script:SIDataChangeExemptedInB = @"

            WHEN EXISTS (SELECT 1 FROM sidata.Finding AS ex_xb
                         WHERE ex_xb.CollectionId = @CollectionId AND ex_xb.ExemptionId IS NOT NULL
                           AND COALESCE(ex_xb.AssetKey, N'') = ka.AssetKey AND COALESCE(ex_xb.Cve, ex_xb.ConfigurationId, ex_xb.Title, N'') = ka.IssueKey
                           AND COALESCE(ex_xb.ReportName, N'') = ka.ReportName) THEN N'exempted'
"@

function Get-SIDataChangePrevSql {
    <#
        The previous complete Detailed collection of the collection aliased <Of> -- what the page compares a collection with
        by default: the collection listed before it (a collection that never got its view data written is left out while any
        collection carries the mark, as CollectionViewSql.CollectionsReady lists them; never a retired one).
    #>
    param([Parameter(Mandatory)][string]$Of, [string]$Columns = 'p.CollectionId')
    $live = ''; if (Get-Command -Name Get-SIDataLiveFilter -ErrorAction SilentlyContinue) { $live = Get-SIDataLiveFilter -Alias 'p' }
    "SELECT TOP (1) $Columns FROM sidata.Collection AS p WHERE p.Status = 'Complete' AND p.Kind = 'Detailed' AND p.CollectionTime < $Of.CollectionTime AND (p.ViewsReadyAt IS NOT NULL OR NOT EXISTS (SELECT 1 FROM sidata.Collection AS r WHERE r.ViewsReadyAt IS NOT NULL))$live ORDER BY p.CollectionTime DESC"
}

function Get-SIDataChangesSchemaCheckSql {
    <# 1 when the database carries the change tables and the finding columns they are built from; else 0. #>
    "SELECT CASE WHEN OBJECT_ID('sidata.FindingChange') IS NOT NULL AND OBJECT_ID('sidata.FindingChangeCounted') IS NOT NULL AND OBJECT_ID('sidata.AssetChange') IS NOT NULL AND OBJECT_ID('sidata.AssetChangeCounted') IS NOT NULL AND OBJECT_ID('sidata.ChangeCount') IS NOT NULL AND OBJECT_ID('sidata.ChangeCountCounted') IS NOT NULL AND OBJECT_ID('sidata.ChangeState') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'ExemptionId') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'RiskRating') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'ViewsReadyAt') IS NOT NULL THEN 1 ELSE 0 END"
}

function Get-SIDataChangesPendingSql {
    <#
        Complete Detailed collections (with the view data mark rule of the listing) that HAVE a previous collection and whose
        stored comparison is missing, is with another collection, or is older than either collection's derive. Newest first.
    #>
    $live = ''; if (Get-Command -Name Get-SIDataLiveFilter -ErrorAction SilentlyContinue) { $live = Get-SIDataLiveFilter -Alias 'c' }
    if (Get-Command -Name Get-SIDataBuildFilter -ErrorAction SilentlyContinue) { $live += Get-SIDataBuildFilter -Alias 'c' }   # #1226
    $prev = Get-SIDataChangePrevSql -Of 'c' -Columns 'p.CollectionId AS PrevId, p.DerivedAt AS PrevDerivedAt'
    "SELECT c.CollectionId, c.CollectionTime FROM sidata.Collection AS c OUTER APPLY ($prev) AS pv LEFT JOIN sidata.ChangeState AS s ON s.CollectionId = c.CollectionId WHERE c.Status = 'Complete' AND c.Kind = 'Detailed' AND c.DerivedAt IS NOT NULL AND pv.PrevId IS NOT NULL AND (c.ViewsReadyAt IS NOT NULL OR NOT EXISTS (SELECT 1 FROM sidata.Collection AS r WHERE r.ViewsReadyAt IS NOT NULL)) AND (s.CollectionId IS NULL OR s.PrevCollectionId <> pv.PrevId OR s.BuiltAt < c.DerivedAt OR s.BuiltAt < pv.PrevDerivedAt)$live ORDER BY c.CollectionTime DESC"
}

function Get-SIDataChangesSql {
    <#
        ONE collection B (@CollectionId) against its previous collection A: the finding comparison (listed rows: new / gone /
        changed), the CI comparison (every CI), the headline counts, both variants, and the state row -- replacing what B held,
        in ONE transaction. Answers the number of listed finding rows (every finding); -1 when B has no previous collection.
        Reads the narrow finding columns only (never DetailJson). Exactly CollectionViewSql.FindingChanges (every finding),
        FindingChangesExcluding over the counted rows (the counted variant), AssetChanges and ChangeSummary.
        -Scoped (#1480, a new asset merge into an older built collection): the SAME statement over only the merged assets of
        the pair (#sa: every FromKey / ToKey sidata.MergeScope holds for A or B) -- their rows replaced, the counts moved by
        exactly the rows taken out and put in; see Get-SIDataChangesScopedTail. Answers -1 when the pair is not stored.
    #>
    param([switch]$Scoped,
          # Get-SIDataChangesDeltaSql only: the cut of the finding keys grouped (both sides) and of collection A's CI rows --
          # an extra predicate on f (' AND ...'); empty = every key and CI (the full build)
          [string]$KeyCut = '', [string]$CiCutA = '')
    $prev = Get-SIDataChangePrevSql -Of 'b'
    $saAnd = ''; $saHead = ''
    if ($Scoped) {
        $saAnd = ' AND f.AssetKey IN (SELECT sa.K FROM #sa AS sa)'
        $saHead = @'

IF NOT EXISTS (SELECT 1 FROM sidata.ChangeState AS cs WHERE cs.CollectionId = @CollectionId AND cs.PrevCollectionId = @A) BEGIN SELECT CONVERT(bigint, -1); RETURN; END;
CREATE TABLE #sa (K NVARCHAR(400) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
INSERT #sa (K) SELECT ms.FromKey FROM sidata.MergeScope AS ms WHERE ms.CollectionId IN (@A, @CollectionId) UNION SELECT ms.ToKey FROM sidata.MergeScope AS ms WHERE ms.CollectionId IN (@A, @CollectionId);
'@
    }
    $tierA = $script:SIDataAssetTierWords.Replace('f.Tier', 'ka.Tier'); $tierB = $script:SIDataAssetTierWords.Replace('f.Tier', 'kb.Tier')
    $tierAa = $script:SIDataAssetTierWords.Replace('f.Tier', 'aa.Tier'); $tierAb = $script:SIDataAssetTierWords.Replace('f.Tier', 'ab.Tier')
    # 2026-10-20 (owner: "fix the things i reported"): the build that did not finish within 40 minutes at 1.1 M findings per
    # collection joined the two sides on three wide text keys (up to 1,400 characters) over temp tables without an index, and
    # asked the 'exempted' reason with a correlated probe of sidata.Finding per row. Now: a 32-byte key K per finding key
    # (HASHBYTES over the three keys, upper-cased and right-trimmed as the database's case-insensitive '=' compares them) with
    # the full keys kept as the residual of the join (the same match as before), clustered indexes on the temp tables (merge
    # joins), the newer collection's exempted keys and its CIs read ONCE into indexed sets. Same rows (the real-SQL test).
    $fcInsert = foreach ($c in 0, 1) {
        # the 'exempted' reason of the counted variant: $script:SIDataChangeExemptedInB, answered from #xb (B's exempted keys)
        $reason = if ($c -eq 1) { "`n            WHEN EXISTS (SELECT 1 FROM #xb AS xb WHERE xb.XK = ka.XK) THEN N'exempted'" } else { '' }
@"
INSERT #fc
SELECT $c, COALESCE(kb.IdKey, ka.IdKey) + N'|' + COALESCE(kb.IssueKey, ka.IssueKey) + N'|' + COALESCE(kb.ReportName, ka.ReportName),
       $($script:SIDataChangeCase.Trim()),
       CASE WHEN kb.IssueKey IS NOT NULL OR ka.IssueKey IS NULL THEN NULL$reason
            WHEN kba.AssetKey IS NOT NULL AND ka.AssetKey <> N'' THEN N'absent' ELSE NULL END,
       COALESCE(kb.AssetKey, ka.AssetKey), COALESCE(kb.AssetName, ka.AssetName), COALESCE(kb.IssueKey, ka.IssueKey), COALESCE(kb.Title, ka.Title), COALESCE(kb.ReportName, ka.ReportName),
       ka.Severity, kb.Severity, ka.RiskScore, kb.RiskScore, COALESCE(kb.RiskScore, 0) - COALESCE(ka.RiskScore, 0),
       CASE WHEN ka.IssueKey IS NULL THEN NULL ELSE $tierA END,
       CASE WHEN kb.IssueKey IS NULL THEN NULL ELSE $tierB END
FROM (SELECT * FROM #v WHERE Counted = $c AND Side = 0) AS ka
FULL OUTER JOIN (SELECT * FROM #v WHERE Counted = $c AND Side = 1) AS kb
  ON kb.K = ka.K AND kb.IdKey = ka.IdKey AND kb.IssueKey = ka.IssueKey AND kb.ReportName = ka.ReportName
LEFT JOIN #ba AS kba ON kba.Counted = $c AND kba.AssetKey = ka.AssetKey;
"@
    }
    $acInsert = foreach ($c in 0, 1) {
@"
INSERT #ac
SELECT $c, COALESCE(ab.AssetKey, aa.AssetKey), COALESCE(ab.AssetName, aa.AssetName),
       CASE WHEN aa.AssetKey IS NULL THEN N'new' WHEN ab.AssetKey IS NULL THEN N'gone'
            WHEN aa.Findings <> ab.Findings OR ISNULL(aa.TotalRisk, -1) <> ISNULL(ab.TotalRisk, -1) OR ISNULL(aa.Tier, 255) <> ISNULL(ab.Tier, 255) THEN N'changed'
            ELSE N'unchanged' END,
       aa.Findings, ab.Findings, aa.TotalRisk, ab.TotalRisk, COALESCE(ab.TotalRisk, 0) - COALESCE(aa.TotalRisk, 0),
       CASE WHEN aa.AssetKey IS NULL THEN NULL ELSE $tierAa END,
       CASE WHEN ab.AssetKey IS NULL THEN NULL ELSE $tierAb END
FROM (SELECT * FROM #w WHERE Counted = $c AND Side = 0) AS aa
FULL OUTER JOIN (SELECT * FROM #w WHERE Counted = $c AND Side = 1) AS ab ON ab.AssetKey = aa.AssetKey;
"@
    }
    # 3.1.72 (live, a large install, ~1.27 M findings per collection: ONE statement of this build ran 4.5 h, 1.65 billion
    # logical reads, 0 rows): every read of sidata.Finding below is now ONE statement PER SIDE -- a seek on its own
    # CollectionId (IX_Finding_Views / the collection's partition), never a join of the findings to a (VALUES (@A, 0),
    # (@CollectionId, 1)) list; the asset names are read once into #an (only the CIs of the two collections, indexed), never
    # sidata.Asset per finding row; the one-spelling pass (#ku) and the key cut of the build from the changed keys join the
    # findings to their small key sets by HASH (OPTION (HASH JOIN): one pass over each side's findings, the key computed once
    # per row) -- the plan that ran per key a probe of the whole collection, or per finding a scan of the key set, is no longer
    # possible. Same rows (the real-SQL tests: the old statement, tests\fixtures\lifecycle-delta\before, byte for byte).
    $sideOf = { param($s) if ($s -eq 0) { '@A' } else { '@CollectionId' } }
    $keyGroup = "COALESCE(f.AssetKey, N'name:' + LOWER(COALESCE(f.AssetName, N''))), COALESCE(f.Cve, f.ConfigurationId, f.Title, N''), COALESCE(f.ReportName, N'')"
    $kInsert = foreach ($s in 0, 1) {
@"
INSERT #k
SELECT CONVERT(tinyint, $s), MIN(COALESCE(f.AssetKey, N'name:' + LOWER(COALESCE(f.AssetName, N''))) COLLATE Latin1_General_100_BIN2), MIN(COALESCE(f.Cve, f.ConfigurationId, f.Title, N'') COLLATE Latin1_General_100_BIN2), MIN(COALESCE(f.ReportName, N'') COLLATE Latin1_General_100_BIN2),
       MIN(COALESCE(f.AssetKey, N'') COLLATE Latin1_General_100_BIN2), COALESCE(MAX(an.AssetName), MAX(f.AssetName)), MAX(f.Title), MAX(f.Severity), MAX(f.RiskScore), MIN(f.Tier), MAX(f.RiskRating),
       SUM(CASE WHEN f.ExemptionId IS NULL THEN 1 ELSE 0 END), MIN(CASE WHEN f.ExemptionId IS NULL THEN COALESCE(f.AssetKey, N'') END COLLATE Latin1_General_100_BIN2),
       COALESCE(MAX(CASE WHEN f.ExemptionId IS NULL THEN an.AssetName END), MAX(CASE WHEN f.ExemptionId IS NULL THEN f.AssetName END)),
       MAX(CASE WHEN f.ExemptionId IS NULL THEN f.Title END), MAX(CASE WHEN f.ExemptionId IS NULL THEN f.Severity END), MAX(CASE WHEN f.ExemptionId IS NULL THEN f.RiskScore END),
       MIN(CASE WHEN f.ExemptionId IS NULL THEN f.Tier END), MAX(CASE WHEN f.ExemptionId IS NULL THEN f.RiskRating END), COUNT_BIG(*)
FROM sidata.Finding AS f
LEFT JOIN #an AS an ON an.AssetKey = f.AssetKey
WHERE f.CollectionId = $(& $sideOf $s){SAAND}$KeyCut
GROUP BY $keyGroup
OPTION (HASH JOIN);
"@
    }
    $kuInsert = foreach ($s in 0, 1) {
        $head = if ($s -eq 0) { '' } else { "INSERT #ku (Side, IdKey, IssueKey, ReportName, AssetName, Title, Severity, RiskRating, cAssetName, cTitle, cSeverity, cRiskRating)`n    " }
        $into = if ($s -eq 0) { "`n    INTO #ku" } else { '' }
@"
    ${head}SELECT d.Side, d.IdKey, d.IssueKey, d.ReportName,
           COALESCE(MIN(CASE WHEN an.AssetName = d.AssetName COLLATE DATABASE_DEFAULT THEN an.AssetName COLLATE Latin1_General_100_BIN2 END), MIN(CASE WHEN f.AssetName = d.AssetName COLLATE DATABASE_DEFAULT THEN f.AssetName COLLATE Latin1_General_100_BIN2 END)) AS AssetName,
           MIN(CASE WHEN f.Title = d.Title COLLATE DATABASE_DEFAULT THEN f.Title COLLATE Latin1_General_100_BIN2 END) AS Title,
           MIN(CASE WHEN f.Severity = d.Severity COLLATE DATABASE_DEFAULT THEN f.Severity COLLATE Latin1_General_100_BIN2 END) AS Severity,
           MIN(CASE WHEN f.RiskRating = d.RiskRating COLLATE DATABASE_DEFAULT THEN f.RiskRating COLLATE Latin1_General_100_BIN2 END) AS RiskRating,
           COALESCE(MIN(CASE WHEN f.ExemptionId IS NULL AND an.AssetName = d.cAssetName COLLATE DATABASE_DEFAULT THEN an.AssetName COLLATE Latin1_General_100_BIN2 END), MIN(CASE WHEN f.ExemptionId IS NULL AND f.AssetName = d.cAssetName COLLATE DATABASE_DEFAULT THEN f.AssetName COLLATE Latin1_General_100_BIN2 END)) AS cAssetName,
           MIN(CASE WHEN f.ExemptionId IS NULL AND f.Title = d.cTitle COLLATE DATABASE_DEFAULT THEN f.Title COLLATE Latin1_General_100_BIN2 END) AS cTitle,
           MIN(CASE WHEN f.ExemptionId IS NULL AND f.Severity = d.cSeverity COLLATE DATABASE_DEFAULT THEN f.Severity COLLATE Latin1_General_100_BIN2 END) AS cSeverity,
           MIN(CASE WHEN f.ExemptionId IS NULL AND f.RiskRating = d.cRiskRating COLLATE DATABASE_DEFAULT THEN f.RiskRating COLLATE Latin1_General_100_BIN2 END) AS cRiskRating$into
    FROM #kd AS d
    JOIN sidata.Finding AS f ON f.CollectionId = $(& $sideOf $s) AND COALESCE(f.AssetKey, N'name:' + LOWER(COALESCE(f.AssetName, N''))) = d.IdKey COLLATE DATABASE_DEFAULT AND COALESCE(f.Cve, f.ConfigurationId, f.Title, N'') = d.IssueKey COLLATE DATABASE_DEFAULT AND COALESCE(f.ReportName, N'') = d.ReportName COLLATE DATABASE_DEFAULT
    LEFT JOIN #an AS an ON an.AssetKey = f.AssetKey
    WHERE d.Side = $s{SAAND}
    GROUP BY d.Side, d.IdKey, d.IssueKey, d.ReportName
    OPTION (HASH JOIN);
"@
    }
    $aInsert = foreach ($s in 0, 1) {
        $cut = if ($s -eq 0) { $CiCutA } else { '' }
@"
INSERT #a
SELECT CONVERT(tinyint, $s), MIN(f.AssetKey COLLATE Latin1_General_100_BIN2), COALESCE(MAX(an.AssetName), MAX(f.AssetName)), COUNT_BIG(*), CONVERT(float, SUM(CONVERT(decimal(38, 10), f.RiskScore))), MIN(f.Tier),
       SUM(CASE WHEN f.ExemptionId IS NULL THEN 1 ELSE 0 END),
       COALESCE(MAX(CASE WHEN f.ExemptionId IS NULL THEN an.AssetName END), MAX(CASE WHEN f.ExemptionId IS NULL THEN f.AssetName END)),
       CONVERT(float, SUM(CONVERT(decimal(38, 10), CASE WHEN f.ExemptionId IS NULL THEN f.RiskScore END))), MIN(CASE WHEN f.ExemptionId IS NULL THEN f.Tier END),
       CASE WHEN MAX(an.AssetName) IS NULL THEN CONVERT(bit, 0) ELSE CONVERT(bit, 1) END
FROM sidata.Finding AS f
LEFT JOIN #an AS an ON an.AssetKey = f.AssetKey
WHERE f.CollectionId = $(& $sideOf $s) AND f.AssetKey IS NOT NULL{SAAND}$cut
GROUP BY f.AssetKey;
"@
    }
    $auInsert = foreach ($s in 0, 1) {
        $head = if ($s -eq 0) { '' } else { "INSERT #au (Side, AssetKey, AssetName, cAssetName)`n    " }
        $into = if ($s -eq 0) { "`n    INTO #au" } else { '' }
@"
    ${head}SELECT a.Side, a.AssetKey, MIN(CASE WHEN f.AssetName = a.AssetName COLLATE DATABASE_DEFAULT THEN f.AssetName COLLATE Latin1_General_100_BIN2 END) AS AssetName,
           MIN(CASE WHEN f.ExemptionId IS NULL AND f.AssetName = a.cAssetName COLLATE DATABASE_DEFAULT THEN f.AssetName COLLATE Latin1_General_100_BIN2 END) AS cAssetName$into
    FROM #a AS a
    JOIN sidata.Finding AS f ON f.CollectionId = $(& $sideOf $s) AND f.AssetKey = a.AssetKey COLLATE DATABASE_DEFAULT
    WHERE a.Side = $s AND a.HasAn = 0 AND a.Findings > 1{SAAND}
    GROUP BY a.Side, a.AssetKey;
"@
    }
    $text = (@'
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @A INT = (SELECT pv.CollectionId FROM sidata.Collection AS b CROSS APPLY ({PREV}) AS pv WHERE b.CollectionId = @CollectionId);
IF @A IS NULL BEGIN SELECT -1; RETURN; END;{SAHEAD}
-- the asset names, read ONCE: the asset rows of the CIs the two collections hold (each side a seek on its CollectionId),
-- indexed -- the finding reads below join this set, never sidata.Asset per finding row
SELECT a.AssetKey, a.AssetName INTO #an FROM sidata.Asset AS a
WHERE a.AssetKey IN (SELECT f.AssetKey FROM sidata.Finding AS f WHERE f.CollectionId = @A AND f.AssetKey IS NOT NULL
                     UNION SELECT f.AssetKey FROM sidata.Finding AS f WHERE f.CollectionId = @CollectionId AND f.AssetKey IS NOT NULL);
CREATE UNIQUE CLUSTERED INDEX cx ON #an (AssetKey);
-- one row per finding key and side: every finding (the plain columns) and the findings without an exemption mark (c*)
CREATE TABLE #k (Side TINYINT NOT NULL, IdKey NVARCHAR(410) COLLATE DATABASE_DEFAULT NOT NULL, IssueKey NVARCHAR(1000) COLLATE DATABASE_DEFAULT NOT NULL,
                 ReportName NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL,
                 AssetKey NVARCHAR(400) COLLATE DATABASE_DEFAULT NULL, AssetName NVARCHAR(400) NULL, Title NVARCHAR(1000) NULL, Severity NVARCHAR(30) NULL, RiskScore FLOAT NULL, Tier TINYINT NULL, RiskRating NVARCHAR(16) NULL,
                 cN INT NOT NULL, cAssetKey NVARCHAR(400) COLLATE DATABASE_DEFAULT NULL, cAssetName NVARCHAR(400) NULL, cTitle NVARCHAR(1000) NULL, cSeverity NVARCHAR(30) NULL, cRiskScore FLOAT NULL, cTier TINYINT NULL, cRiskRating NVARCHAR(16) NULL,
                 N BIGINT NOT NULL);
{KINSERTS}
-- #1478 THE ONE SPELLING: the keys above are their binary-first spelling (MIN under a binary collation, #1358's rule); a key
-- held by more than one finding (duplicates) takes, of each text MAX gave it, the binary-first spelling among its findings
-- that is equal to it under the collation -- the same value as before, never the spelling the plan met first (the full
-- build and the build from the changes, or two builds of the same rows, spelled a title another way)
IF EXISTS (SELECT 1 FROM #k WHERE N > 1)
BEGIN
    SELECT Side, IdKey, IssueKey, ReportName, AssetName, Title, Severity, RiskRating, cAssetName, cTitle, cSeverity, cRiskRating INTO #kd FROM #k WHERE N > 1;
    CREATE CLUSTERED INDEX cx ON #kd (Side, IdKey, IssueKey, ReportName);
{KUINSERTS}
    UPDATE k SET AssetName = COALESCE(u.AssetName COLLATE DATABASE_DEFAULT, k.AssetName), Title = COALESCE(u.Title COLLATE DATABASE_DEFAULT, k.Title), Severity = COALESCE(u.Severity COLLATE DATABASE_DEFAULT, k.Severity), RiskRating = COALESCE(u.RiskRating COLLATE DATABASE_DEFAULT, k.RiskRating),
                 cAssetName = COALESCE(u.cAssetName COLLATE DATABASE_DEFAULT, k.cAssetName), cTitle = COALESCE(u.cTitle COLLATE DATABASE_DEFAULT, k.cTitle), cSeverity = COALESCE(u.cSeverity COLLATE DATABASE_DEFAULT, k.cSeverity), cRiskRating = COALESCE(u.cRiskRating COLLATE DATABASE_DEFAULT, k.cRiskRating)
    FROM #k AS k JOIN #ku AS u ON u.Side = k.Side AND u.IdKey = k.IdKey AND u.IssueKey = k.IssueKey AND u.ReportName = k.ReportName;
END
CREATE TABLE #v (Counted BIT NOT NULL, Side TINYINT NOT NULL, K BINARY(32) NOT NULL, XK BINARY(32) NULL,
                 IdKey NVARCHAR(410) COLLATE DATABASE_DEFAULT NOT NULL, IssueKey NVARCHAR(1000) COLLATE DATABASE_DEFAULT NOT NULL,
                 ReportName NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, AssetKey NVARCHAR(400) COLLATE DATABASE_DEFAULT NULL, AssetName NVARCHAR(400) NULL, Title NVARCHAR(1000) NULL,
                 Severity NVARCHAR(30) NULL, RiskScore FLOAT NULL, Tier TINYINT NULL, RiskRating NVARCHAR(16) NULL);
-- K: the finding key (CI, issue, report) as the join compares it; XK (the counted rows): the key the 'exempted' reason looks up
INSERT #v SELECT 0, Side, HASHBYTES('SHA2_256', CONCAT(UPPER(RTRIM(IdKey)), NCHAR(31), UPPER(RTRIM(IssueKey)), NCHAR(31), UPPER(RTRIM(ReportName)))), NULL,
                 IdKey, IssueKey, ReportName, AssetKey, AssetName, Title, Severity, RiskScore, Tier, RiskRating FROM #k;
INSERT #v SELECT 1, Side, HASHBYTES('SHA2_256', CONCAT(UPPER(RTRIM(IdKey)), NCHAR(31), UPPER(RTRIM(IssueKey)), NCHAR(31), UPPER(RTRIM(ReportName)))),
                 HASHBYTES('SHA2_256', CONCAT(UPPER(RTRIM(cAssetKey)), NCHAR(31), UPPER(RTRIM(IssueKey)), NCHAR(31), UPPER(RTRIM(ReportName)))),
                 IdKey, IssueKey, ReportName, cAssetKey, cAssetName, cTitle, cSeverity, cRiskScore, cTier, cRiskRating FROM #k WHERE cN > 0;
DROP TABLE #k;
CREATE CLUSTERED INDEX cx ON #v (Counted, Side, K);
-- the newer collection's CIs per variant (a finding no longer reported on a CI still reported = 'absent')
SELECT Counted, AssetKey INTO #ba FROM #v WHERE Side = 1 AND AssetKey IS NOT NULL GROUP BY Counted, AssetKey;
CREATE CLUSTERED INDEX cx ON #ba (Counted, AssetKey);
-- the newer collection's EXEMPTED finding keys ($script:SIDataChangeExemptedInB: an exempted finding of B with the CI, issue
-- and report of the A row), read once
SELECT DISTINCT HASHBYTES('SHA2_256', CONCAT(UPPER(RTRIM(COALESCE(f.AssetKey, N''))), NCHAR(31), UPPER(RTRIM(COALESCE(f.Cve, f.ConfigurationId, f.Title, N''))), NCHAR(31), UPPER(RTRIM(COALESCE(f.ReportName, N''))))) AS XK
INTO #xb FROM sidata.Finding AS f WHERE f.CollectionId = @CollectionId AND f.ExemptionId IS NOT NULL{SAAND};
CREATE CLUSTERED INDEX cx ON #xb (XK);
CREATE TABLE #fc (Counted BIT NOT NULL, ChangeKey NVARCHAR(1800) NOT NULL, Change NVARCHAR(16) NOT NULL, ChangeReason NVARCHAR(16) NULL, AssetKey NVARCHAR(400) NULL, AssetName NVARCHAR(400) NULL,
                  Issue NVARCHAR(1000) NULL, Title NVARCHAR(1000) NULL, ReportName NVARCHAR(256) NULL, SeverityBefore NVARCHAR(30) NULL, SeverityAfter NVARCHAR(30) NULL,
                  RiskBefore FLOAT NULL, RiskAfter FLOAT NULL, RiskDelta FLOAT NULL, TierBefore NVARCHAR(12) NULL, TierAfter NVARCHAR(12) NULL);
{FCINSERTS}
-- SI:RETURNED a finding the collection before did not report and an earlier one did is 'returned', not 'new'. Known from the 'gone'
-- rows of the last 30 collections up to A, and from the collection before A while A's own comparison is not stored yet. What
-- can't be known stays 'new'
IF EXISTS (SELECT 1 FROM #fc WHERE Change = N'new')
BEGIN
    DECLARE @P INT = (SELECT pa.CollectionId FROM sidata.Collection AS a0 CROSS APPLY ({PREVA}) AS pa WHERE a0.CollectionId = @A);
    CREATE TABLE #rk (K BINARY(32) NOT NULL);
    INSERT #rk (K)
    SELECT DISTINCT CONVERT(binary(32), HASHBYTES('SHA2_256', UPPER(RTRIM(h.ChangeKey)))) FROM sidata.FindingChange AS h
    WHERE h.Change = N'gone' AND h.CollectionId IN (SELECT TOP (30) e.CollectionId FROM sidata.Collection AS e JOIN sidata.Collection AS a1 ON a1.CollectionId = @A WHERE e.CollectionTime <= a1.CollectionTime ORDER BY e.CollectionTime DESC);
    IF @P IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sidata.ChangeState AS cs WHERE cs.CollectionId = @A AND cs.PrevCollectionId = @P)
        INSERT #rk (K)
        SELECT DISTINCT CONVERT(binary(32), HASHBYTES('SHA2_256', UPPER(RTRIM(CONCAT(COALESCE(f.AssetKey, N'name:' + LOWER(COALESCE(f.AssetName, N''))), N'|', COALESCE(f.Cve, f.ConfigurationId, f.Title, N''), N'|', COALESCE(f.ReportName, N''))))))
        FROM sidata.Finding AS f WHERE f.CollectionId = @P;
    CREATE CLUSTERED INDEX cx ON #rk (K);
    UPDATE c SET Change = N'returned' FROM #fc AS c WHERE c.Change = N'new' AND EXISTS (SELECT 1 FROM #rk AS r WHERE r.K = CONVERT(binary(32), HASHBYTES('SHA2_256', UPPER(RTRIM(c.ChangeKey)))));
END
-- SI:RETURNED end
-- one row per CI and side, both variants (#1334: the risk totals summed EXACTLY, decimal(38,10) -- the same bits in whatever order SQL adds)
CREATE TABLE #a (Side TINYINT NOT NULL, AssetKey NVARCHAR(400) COLLATE DATABASE_DEFAULT NOT NULL, AssetName NVARCHAR(400) NULL, Findings BIGINT NOT NULL, TotalRisk FLOAT NULL, Tier TINYINT NULL,
                 cFindings BIGINT NOT NULL, cAssetName NVARCHAR(400) NULL, cTotalRisk FLOAT NULL, cTier TINYINT NULL, HasAn BIT NOT NULL);
{AINSERTS}
-- #1478 the one spelling of a CI's name taken from its findings (no asset row names it) when more than one finding gives it
IF EXISTS (SELECT 1 FROM #a WHERE HasAn = 0 AND Findings > 1)
BEGIN
{AUINSERTS}
    UPDATE a SET AssetName = COALESCE(u.AssetName COLLATE DATABASE_DEFAULT, a.AssetName), cAssetName = COALESCE(u.cAssetName COLLATE DATABASE_DEFAULT, a.cAssetName) FROM #a AS a JOIN #au AS u ON u.Side = a.Side AND u.AssetKey = a.AssetKey;
END
CREATE TABLE #w (Counted BIT NOT NULL, Side TINYINT NOT NULL, AssetKey NVARCHAR(400) COLLATE DATABASE_DEFAULT NOT NULL, AssetName NVARCHAR(400) NULL, Findings BIGINT NOT NULL, TotalRisk FLOAT NULL, Tier TINYINT NULL);
INSERT #w SELECT 0, Side, AssetKey, AssetName, Findings, TotalRisk, Tier FROM #a;
INSERT #w SELECT 1, Side, AssetKey, cAssetName, cFindings, cTotalRisk, cTier FROM #a WHERE cFindings > 0;
CREATE CLUSTERED INDEX cx ON #w (Counted, Side, AssetKey);
CREATE TABLE #ac (Counted BIT NOT NULL, AssetKey NVARCHAR(400) NOT NULL, AssetName NVARCHAR(400) NULL, Change NVARCHAR(16) NOT NULL, FindingsBefore BIGINT NULL, FindingsAfter BIGINT NULL,
                  RiskBefore FLOAT NULL, RiskAfter FLOAT NULL, RiskDelta FLOAT NULL, TierBefore NVARCHAR(12) NULL, TierAfter NVARCHAR(12) NULL);
{ACINSERTS}
DECLARE @rows BIGINT = (SELECT COUNT_BIG(*) FROM #fc WHERE Counted = 0 AND Change <> N'unchanged');
DECLARE @assets INT = (SELECT COUNT(*) FROM #ac WHERE Counted = 0);
BEGIN TRAN;
DELETE FROM sidata.FindingChange WHERE CollectionId = @CollectionId;
INSERT sidata.FindingChange (CollectionId, PrevCollectionId, ChangeKey, Change, ChangeReason, AssetKey, AssetName, Issue, Title, ReportName, SeverityBefore, SeverityAfter, RiskBefore, RiskAfter, RiskDelta, TierBefore, TierAfter)
SELECT @CollectionId, @A, ChangeKey, Change, ChangeReason, AssetKey, AssetName, Issue, Title, ReportName, SeverityBefore, SeverityAfter, RiskBefore, RiskAfter, RiskDelta, TierBefore, TierAfter
FROM #fc WHERE Counted = 0 AND Change <> N'unchanged';
DELETE FROM sidata.FindingChangeCounted WHERE CollectionId = @CollectionId;
INSERT sidata.FindingChangeCounted (CollectionId, PrevCollectionId, ChangeKey, Change, ChangeReason, AssetKey, AssetName, Issue, Title, ReportName, SeverityBefore, SeverityAfter, RiskBefore, RiskAfter, RiskDelta, TierBefore, TierAfter)
SELECT @CollectionId, @A, ChangeKey, Change, ChangeReason, AssetKey, AssetName, Issue, Title, ReportName, SeverityBefore, SeverityAfter, RiskBefore, RiskAfter, RiskDelta, TierBefore, TierAfter
FROM #fc WHERE Counted = 1 AND Change <> N'unchanged';
DELETE FROM sidata.AssetChange WHERE CollectionId = @CollectionId;
INSERT sidata.AssetChange (CollectionId, PrevCollectionId, AssetKey, AssetName, Change, FindingsBefore, FindingsAfter, RiskBefore, RiskAfter, RiskDelta, TierBefore, TierAfter)
SELECT @CollectionId, @A, AssetKey, AssetName, Change, FindingsBefore, FindingsAfter, RiskBefore, RiskAfter, RiskDelta, TierBefore, TierAfter FROM #ac WHERE Counted = 0;
DELETE FROM sidata.AssetChangeCounted WHERE CollectionId = @CollectionId;
INSERT sidata.AssetChangeCounted (CollectionId, PrevCollectionId, AssetKey, AssetName, Change, FindingsBefore, FindingsAfter, RiskBefore, RiskAfter, RiskDelta, TierBefore, TierAfter)
SELECT @CollectionId, @A, AssetKey, AssetName, Change, FindingsBefore, FindingsAfter, RiskBefore, RiskAfter, RiskDelta, TierBefore, TierAfter FROM #ac WHERE Counted = 1;
DELETE FROM sidata.ChangeCount WHERE CollectionId = @CollectionId;
INSERT sidata.ChangeCount (CollectionId, PrevCollectionId, What, Change, N)
SELECT @CollectionId, @A, N'findings', Change, COUNT_BIG(*) FROM #fc WHERE Counted = 0 GROUP BY Change
UNION ALL SELECT @CollectionId, @A, N'assets', Change, COUNT_BIG(*) FROM #ac WHERE Counted = 0 GROUP BY Change;
DELETE FROM sidata.ChangeCountCounted WHERE CollectionId = @CollectionId;
INSERT sidata.ChangeCountCounted (CollectionId, PrevCollectionId, What, Change, N)
SELECT @CollectionId, @A, N'findings', Change, COUNT_BIG(*) FROM #fc WHERE Counted = 1 GROUP BY Change
UNION ALL SELECT @CollectionId, @A, N'assets', Change, COUNT_BIG(*) FROM #ac WHERE Counted = 1 GROUP BY Change;
DELETE FROM sidata.ChangeState WHERE CollectionId = @CollectionId;
INSERT sidata.ChangeState (CollectionId, PrevCollectionId, BuiltAt, FindingRows, AssetRows) VALUES (@CollectionId, @A, SYSUTCDATETIME(), @rows, @assets);
COMMIT;
SELECT @rows;
'@).Replace('{PREV}', $prev).Replace('{PREVA}', (Get-SIDataChangePrevSql -Of 'a0')).Replace('{FCINSERTS}', ($fcInsert -join "`n")).Replace('{ACINSERTS}', ($acInsert -join "`n"))
    $text = $text.Replace('{KINSERTS}', ($kInsert -join "`n").TrimEnd()).Replace('{KUINSERTS}', ($kuInsert -join "`n").TrimEnd()).Replace('{AINSERTS}', ($aInsert -join "`n").TrimEnd()).Replace('{AUINSERTS}', ($auInsert -join "`n").TrimEnd())
    $text = $text.Replace('{SAHEAD}', $saHead).Replace('{SAAND}', $saAnd)
    if (-not $Scoped) { return $text }
    $m = [regex]::Match($text, '(?s)DECLARE @rows BIGINT = .*SELECT @rows;')
    if (-not $m.Success) { throw 'the comparison statement has no write part to replace' }
    $text.Substring(0, $m.Index) + (Get-SIDataChangesScopedTail) + $text.Substring($m.Index + $m.Length)
}

function Get-SIDataChangesScopedTail {
    <#
        PURE. #1480 The write part of Get-SIDataChangesSql -Scoped: the pair's rows of the merged assets (#sa) replaced by the
        rows just built for them (#fc / #ac), in ONE transaction, and the counts moved by exactly the rows taken out and put in
        (so a repeated pass gives the same counts). The unchanged findings are not stored as rows, so their count is worked out
        from the number of finding keys of B (new + changed + unchanged): counted once from B's findings when B's own findings
        moved (B has scope rows), else the stored counts already hold it. A count that would go below zero stops the statement
        (nothing is written; the collection is then built again in full). The state row keeps its time (no mark moves).
    #>
    $u = { param($t, $c) "INSERT #n SELECT $c, N'$t', Change, -COUNT_BIG(*) FROM sidata.{0} WHERE CollectionId = @CollectionId AND AssetKey IN (SELECT sa.K FROM #sa AS sa) GROUP BY Change;" }
    $cols = 'CollectionId, PrevCollectionId, ChangeKey, Change, ChangeReason, AssetKey, AssetName, Issue, Title, ReportName, SeverityBefore, SeverityAfter, RiskBefore, RiskAfter, RiskDelta, TierBefore, TierAfter'
    $vals = 'ChangeKey, Change, ChangeReason, AssetKey, AssetName, Issue, Title, ReportName, SeverityBefore, SeverityAfter, RiskBefore, RiskAfter, RiskDelta, TierBefore, TierAfter'
    $acols = 'CollectionId, PrevCollectionId, AssetKey, AssetName, Change, FindingsBefore, FindingsAfter, RiskBefore, RiskAfter, RiskDelta, TierBefore, TierAfter'
    $avals = 'AssetKey, AssetName, Change, FindingsBefore, FindingsAfter, RiskBefore, RiskAfter, RiskDelta, TierBefore, TierAfter'
    $sa = 'AssetKey IN (SELECT sa.K FROM #sa AS sa)'
@"
-- the finding keys of B (both variants): counted from its findings when they moved, else from the stored counts
DECLARE @nb BIGINT, @nbc BIGINT;
IF EXISTS (SELECT 1 FROM sidata.MergeScope AS ms WHERE ms.CollectionId = @CollectionId)
BEGIN
    SELECT @nb = COUNT_BIG(*), @nbc = ISNULL(SUM(CASE WHEN x.c > 0 THEN 1 ELSE 0 END), 0)
    FROM (SELECT SUM(CASE WHEN f.ExemptionId IS NULL THEN 1 ELSE 0 END) AS c FROM sidata.Finding AS f WHERE f.CollectionId = @CollectionId
          GROUP BY COALESCE(f.AssetKey, N'name:' + LOWER(COALESCE(f.AssetName, N''))), COALESCE(f.Cve, f.ConfigurationId, f.Title, N''), COALESCE(f.ReportName, N'')) AS x;
END
ELSE
BEGIN
    SET @nb = (SELECT ISNULL(SUM(N), 0) FROM sidata.ChangeCount WHERE CollectionId = @CollectionId AND What = N'findings' AND Change <> N'gone');
    SET @nbc = (SELECT ISNULL(SUM(N), 0) FROM sidata.ChangeCountCounted WHERE CollectionId = @CollectionId AND What = N'findings' AND Change <> N'gone');
END
CREATE TABLE #n (Counted BIT NOT NULL, What NVARCHAR(16) COLLATE DATABASE_DEFAULT NOT NULL, Change NVARCHAR(16) COLLATE DATABASE_DEFAULT NOT NULL, N BIGINT NOT NULL);
BEGIN TRAN;
INSERT #n SELECT 0, What, Change, N FROM sidata.ChangeCount WHERE CollectionId = @CollectionId AND NOT (What = N'findings' AND Change = N'unchanged');
INSERT #n SELECT 1, What, Change, N FROM sidata.ChangeCountCounted WHERE CollectionId = @CollectionId AND NOT (What = N'findings' AND Change = N'unchanged');
$((& $u 'findings' 0) -f 'FindingChange')
$((& $u 'findings' 1) -f 'FindingChangeCounted')
$((& $u 'assets' 0) -f 'AssetChange')
$((& $u 'assets' 1) -f 'AssetChangeCounted')
DELETE FROM sidata.FindingChange WHERE CollectionId = @CollectionId AND $sa;
INSERT sidata.FindingChange ($cols)
SELECT @CollectionId, @A, $vals FROM #fc WHERE Counted = 0 AND Change <> N'unchanged';
DELETE FROM sidata.FindingChangeCounted WHERE CollectionId = @CollectionId AND $sa;
INSERT sidata.FindingChangeCounted ($cols)
SELECT @CollectionId, @A, $vals FROM #fc WHERE Counted = 1 AND Change <> N'unchanged';
DELETE FROM sidata.AssetChange WHERE CollectionId = @CollectionId AND $sa;
INSERT sidata.AssetChange ($acols)
SELECT @CollectionId, @A, $avals FROM #ac WHERE Counted = 0;
DELETE FROM sidata.AssetChangeCounted WHERE CollectionId = @CollectionId AND $sa;
INSERT sidata.AssetChangeCounted ($acols)
SELECT @CollectionId, @A, $avals FROM #ac WHERE Counted = 1;
INSERT #n SELECT Counted, N'findings', Change, COUNT_BIG(*) FROM #fc WHERE Change <> N'unchanged' GROUP BY Counted, Change;
INSERT #n SELECT Counted, N'assets', Change, COUNT_BIG(*) FROM #ac GROUP BY Counted, Change;
SELECT Counted, What, Change, SUM(N) AS N INTO #t FROM #n GROUP BY Counted, What, Change;
INSERT #t (Counted, What, Change, N)
SELECT v.Counted, N'findings', N'unchanged',
       CASE WHEN v.Counted = 0 THEN @nb ELSE @nbc END - ISNULL((SELECT SUM(t.N) FROM #t AS t WHERE t.Counted = v.Counted AND t.What = N'findings' AND t.Change IN (N'new', N'returned', N'changed')), 0)
FROM (VALUES (CONVERT(bit, 0)), (CONVERT(bit, 1))) AS v (Counted);
IF EXISTS (SELECT 1 FROM #t WHERE N < 0) THROW 50001, N'the stored comparison''s counts do not add up for the merged assets -- nothing was written', 1;
DELETE FROM sidata.ChangeCount WHERE CollectionId = @CollectionId;
INSERT sidata.ChangeCount (CollectionId, PrevCollectionId, What, Change, N) SELECT @CollectionId, @A, What, Change, N FROM #t WHERE Counted = 0 AND N > 0;
DELETE FROM sidata.ChangeCountCounted WHERE CollectionId = @CollectionId;
INSERT sidata.ChangeCountCounted (CollectionId, PrevCollectionId, What, Change, N) SELECT @CollectionId, @A, What, Change, N FROM #t WHERE Counted = 1 AND N > 0;
UPDATE sidata.ChangeState SET FindingRows = (SELECT ISNULL(SUM(N), 0) FROM #t WHERE Counted = 0 AND What = N'findings' AND Change <> N'unchanged'),
                              AssetRows = (SELECT ISNULL(SUM(N), 0) FROM #t WHERE Counted = 0 AND What = N'assets')
WHERE CollectionId = @CollectionId;
COMMIT;
SELECT (SELECT COUNT_BIG(*) FROM #fc WHERE Counted = 0 AND Change <> N'unchanged');
"@
}

function Get-SIDataChangesDeltaSql {
    <#
        PURE. DATASYNC-DELTA (owner 2026-12-01 "all phases" -- every phase works on what changed): WHAT CHANGED OF ONE PAIR FROM
        ITS CHANGED KEYS. THE SAME statement as Get-SIDataChangesSql (the full build), with the finding keys and CIs it groups
        cut to those that changed between the two collections; what it writes is the full build's, row for row:
          THE CHANGED FINDINGS   per finding of A and of B a 32-byte hash of exactly the columns the statement reads from it
                                 (the three key parts, the CI key and name, the title, severity, risk score, tier, rating and the
                                 exemption), each NULL-marked, length-prefixed, its bytes as stored. A hash held by as many findings
                                 of A as of B is balanced; every other one is CHANGED (new, gone, or a value moved).
          THE CHANGED KEYS       the finding keys (CI, issue, report -- compared as the full build groups them) of the changed
                                 findings. Only these keys are grouped, compared and listed. Every other key has the same findings,
                                 value for value, in both collections: it is 'unchanged' in both variants and never listed --
                                 an unchanged key contributes nothing to the diff, only to the 'unchanged' count.
          THE CHANGED CIs        the CIs of the changed findings: both sides grouped as before. Every other CI holds the same
                                 findings in both: its row is grouped from B once and is the same on both sides ('unchanged').
          'ABSENT'               the newer collection's CIs are read from ALL of its findings (keys only), never from the cut set.
          THE COUNTS             new / changed / gone from the listed rows; 'unchanged' = the finding keys of B (per variant)
                                 less its new and changed ones -- exactly the full build's count. A count below zero stops
                                 the statement (nothing is written; the next run builds the pair again).
        -AllKeys: every key and CI counts as changed -- the full build, by the same code (the proof compares both with
        Get-SIDataChangesSql byte for byte). Answers what Get-SIDataChangesSql answers.
    #>
    param([switch]$AllKeys)
    $keyEq = "tk.IdKey = COALESCE(f.AssetKey, N'name:' + LOWER(COALESCE(f.AssetName, N''))) AND tk.IssueKey = COALESCE(f.Cve, f.ConfigurationId, f.Title, N'') AND tk.ReportName = COALESCE(f.ReportName, N'')"
    # (2) + (4) the cut, given to the full statement (empty = every key and CI): only the changed keys are grouped (both sides,
    # joined to #tk by HASH -- one pass over each side's findings; the one-spelling pass reads the grouped keys only); only the
    # changed CIs of A are grouped (#tca, indexed), B's every CI
    $cutK = if ($AllKeys) { '' } else { "`nAND EXISTS (SELECT 1 FROM #tk AS tk WHERE $keyEq)" }
    $cutA = if ($AllKeys) { '' } else { ' AND EXISTS (SELECT 1 FROM #tca AS t WHERE t.AssetKey = f.AssetKey)' }
    $full = (Get-SIDataChangesSql -KeyCut $cutK -CiCutA $cutA) -replace "`r`n", "`n"
    $hp = { param($c) "CASE WHEN f.[$c] IS NULL THEN 0x00 ELSE 0x01 + CAST(DATALENGTH(f.[$c]) AS binary(4)) + CAST(f.[$c] AS varbinary(max)) END" }
    $hash = "HASHBYTES('SHA2_256', " + ((@('AssetKey', 'AssetName', 'Cve', 'ConfigurationId', 'Title', 'ReportName', 'Severity', 'RiskScore', 'Tier', 'RiskRating', 'ExemptionId') | ForEach-Object { & $hp $_ }) -join ' + ') + ')'
    $swap = {
        param([string]$Text, [string]$From, [string]$To, [string]$What)
        $i = $Text.IndexOf($From)
        if ($i -lt 0 -or $Text.IndexOf($From, $i + 1) -ge 0) { throw ("What changed's statement is not the one the build from the changed keys was written for ({0})" -f $What) }
        $Text.Substring(0, $i) + $To + $Text.Substring($i + $From.Length)
    }
    # (1) the changed findings, keys and CIs -- right after the pair is known
    $declA = 'IF @A IS NULL BEGIN SELECT -1; RETURN; END;'
    $prep = $declA + @"

DECLARE @All BIT = $(if ($AllKeys) { '1' } else { '0' });
-- the changed findings: a hash of the columns this statement reads, per finding of both sides; a hash not held by as many
-- findings of A as of B is changed (the full build: none needed, every key is grouped)
CREATE TABLE #hc (Side TINYINT NOT NULL, FindingId BIGINT NOT NULL, C BINARY(32) NOT NULL);
IF @All = 0
BEGIN
    -- each side its own seek on its CollectionId
    INSERT #hc (Side, FindingId, C)
    SELECT 0, f.FindingId, $hash
    FROM sidata.Finding AS f WHERE f.CollectionId = @A;
    INSERT #hc (Side, FindingId, C)
    SELECT 1, f.FindingId, $hash
    FROM sidata.Finding AS f WHERE f.CollectionId = @CollectionId;
END
CREATE TABLE #tc (C BINARY(32) NOT NULL PRIMARY KEY);
INSERT #tc (C) SELECT h.C FROM #hc AS h GROUP BY h.C HAVING SUM(CASE WHEN h.Side = 0 THEN 1 ELSE -1 END) <> 0;
-- the changed finding keys (as the full build groups them) and the changed CIs: those of the changed findings
CREATE TABLE #tk (IdKey NVARCHAR(410) COLLATE DATABASE_DEFAULT NOT NULL, IssueKey NVARCHAR(1000) COLLATE DATABASE_DEFAULT NOT NULL, ReportName NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL);
CREATE TABLE #tca (AssetKey NVARCHAR(400) COLLATE DATABASE_DEFAULT NOT NULL);
SELECT h.Side, h.FindingId INTO #tf FROM #hc AS h JOIN #tc AS t ON t.C = h.C;
DROP TABLE #hc;
INSERT #tk (IdKey, IssueKey, ReportName)
SELECT DISTINCT COALESCE(f.AssetKey, N'name:' + LOWER(COALESCE(f.AssetName, N''))), COALESCE(f.Cve, f.ConfigurationId, f.Title, N''), COALESCE(f.ReportName, N'')
FROM #tf AS x JOIN sidata.Finding AS f ON f.CollectionId = CASE WHEN x.Side = 0 THEN @A ELSE @CollectionId END AND f.FindingId = x.FindingId;
INSERT #tca (AssetKey)
SELECT DISTINCT f.AssetKey
FROM #tf AS x JOIN sidata.Finding AS f ON f.CollectionId = CASE WHEN x.Side = 0 THEN @A ELSE @CollectionId END AND f.FindingId = x.FindingId
WHERE f.AssetKey IS NOT NULL;
CREATE CLUSTERED INDEX cx ON #tca (AssetKey);
DROP TABLE #tf;
"@
    $full = & $swap $full $declA $prep 'the pair'
    # (3) 'absent': the newer collection's CIs from ALL of its findings, per variant (keys only)
    $ba = 'SELECT Counted, AssetKey INTO #ba FROM #v WHERE Side = 1 AND AssetKey IS NOT NULL GROUP BY Counted, AssetKey;'
    $baTo = "SELECT x.Counted, x.AssetKey INTO #ba FROM (SELECT CONVERT(bit, 0) AS Counted, COALESCE(f.AssetKey, N'') AS AssetKey FROM sidata.Finding AS f WHERE f.CollectionId = @CollectionId UNION SELECT CONVERT(bit, 1), COALESCE(f.AssetKey, N'') FROM sidata.Finding AS f WHERE f.CollectionId = @CollectionId AND f.ExemptionId IS NULL) AS x GROUP BY x.Counted, x.AssetKey;"
    $full = & $swap $full $ba $baTo 'the CIs of the newer collection'
    # (4) the CI rows: a changed CI from both sides (the cut above); every other CI from B once, then the same row for A
    $w = 'CREATE TABLE #w ('
    $wTo = @'
-- an unchanged CI holds the same findings in both collections: its row of A is its row of B
INSERT #a (Side, AssetKey, AssetName, Findings, TotalRisk, Tier, cFindings, cAssetName, cTotalRisk, cTier, HasAn)
SELECT 0, a.AssetKey, a.AssetName, a.Findings, a.TotalRisk, a.Tier, a.cFindings, a.cAssetName, a.cTotalRisk, a.cTier, a.HasAn
FROM #a AS a WHERE @All = 0 AND a.Side = 1 AND NOT EXISTS (SELECT 1 FROM #tca AS t WHERE t.AssetKey = a.AssetKey);
CREATE TABLE #w (
'@
    $full = & $swap $full $w $wTo 'the CI work table'
    # (5) the 'findings' counts: 'unchanged' = B's finding keys (per variant) less its new and changed ones
    $rowsDecl = 'DECLARE @rows BIGINT = '
    $cnt = @'
-- the finding keys of each collection per report (both variants), keys only
CREATE TABLE #kr (Side TINYINT NOT NULL, ReportName NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, N BIGINT NOT NULL, NC BIGINT NOT NULL);
INSERT #kr (Side, ReportName, N, NC)
SELECT x.Side, x.R, COUNT_BIG(*), SUM(CASE WHEN x.c > 0 THEN 1 ELSE 0 END)
FROM (SELECT CONVERT(tinyint, 0) AS Side, COALESCE(f.ReportName, N'') AS R, SUM(CASE WHEN f.ExemptionId IS NULL THEN 1 ELSE 0 END) AS c
      FROM sidata.Finding AS f WHERE f.CollectionId = @A
      GROUP BY COALESCE(f.AssetKey, N'name:' + LOWER(COALESCE(f.AssetName, N''))), COALESCE(f.Cve, f.ConfigurationId, f.Title, N''), COALESCE(f.ReportName, N'')
      UNION ALL
      SELECT CONVERT(tinyint, 1), COALESCE(f.ReportName, N''), SUM(CASE WHEN f.ExemptionId IS NULL THEN 1 ELSE 0 END)
      FROM sidata.Finding AS f WHERE f.CollectionId = @CollectionId
      GROUP BY COALESCE(f.AssetKey, N'name:' + LOWER(COALESCE(f.AssetName, N''))), COALESCE(f.Cve, f.ConfigurationId, f.Title, N''), COALESCE(f.ReportName, N'')) AS x
GROUP BY x.Side, x.R /* one-statement-ok: the total check reads the FULL key set of both collections by design (keys only, a count per report -- never decided from a delta) */;
DECLARE @nb BIGINT = (SELECT ISNULL(SUM(N), 0) FROM #kr WHERE Side = 1), @nbc BIGINT = (SELECT ISNULL(SUM(NC), 0) FROM #kr WHERE Side = 1);
-- THE TOTAL CHECK, per (collection pair, report): the keys that did not change are in BOTH collections, so per report A's keys
-- less those it has in the listed rows equal B's keys less those it has there (both variants). Anything else = the changed
-- keys missed one: nothing is written (the run builds the pair again with every key -- Invoke-SIDataChanges)
SELECT x.R, SUM(x.a0) AS a0, SUM(x.b0) AS b0, SUM(x.a1) AS a1, SUM(x.b1) AS b1 INTO #ck
FROM (SELECT k.ReportName AS R, CASE WHEN k.Side = 0 THEN k.N ELSE 0 END AS a0, CASE WHEN k.Side = 1 THEN k.N ELSE 0 END AS b0,
             CASE WHEN k.Side = 0 THEN k.NC ELSE 0 END AS a1, CASE WHEN k.Side = 1 THEN k.NC ELSE 0 END AS b1 FROM #kr AS k
      UNION ALL
      SELECT ISNULL(c.ReportName, N'') COLLATE DATABASE_DEFAULT,
             CASE WHEN c.Counted = 0 AND c.Change NOT IN (N'new', N'returned') THEN -1 ELSE 0 END, CASE WHEN c.Counted = 0 AND c.Change <> N'gone' THEN -1 ELSE 0 END,
             CASE WHEN c.Counted = 1 AND c.Change NOT IN (N'new', N'returned') THEN -1 ELSE 0 END, CASE WHEN c.Counted = 1 AND c.Change <> N'gone' THEN -1 ELSE 0 END FROM #fc AS c) AS x
GROUP BY x.R;
IF EXISTS (SELECT 1 FROM #ck WHERE a0 <> b0 OR a1 <> b1) THROW 50003, N'What changed from the changed keys: the key totals per report of the two collections do not agree -- nothing was written', 1;
CREATE TABLE #cf (Counted BIT NOT NULL, Change NVARCHAR(16) COLLATE DATABASE_DEFAULT NOT NULL, N BIGINT NOT NULL);
INSERT #cf (Counted, Change, N) SELECT Counted, Change, COUNT_BIG(*) FROM #fc WHERE Change <> N'unchanged' GROUP BY Counted, Change;
INSERT #cf (Counted, Change, N)
SELECT v.Counted, N'unchanged', v.N - ISNULL((SELECT SUM(q.N) FROM #cf AS q WHERE q.Counted = v.Counted AND q.Change IN (N'new', N'returned', N'changed')), 0)
FROM (VALUES (CONVERT(bit, 0), @nb), (CONVERT(bit, 1), @nbc)) AS v (Counted, N);
IF EXISTS (SELECT 1 FROM #cf WHERE N < 0) THROW 50001, N'What changed from the changed keys: the counts do not add up -- nothing was written', 1;
DELETE FROM #cf WHERE N = 0;
DECLARE @rows BIGINT =
'@
    $full = & $swap $full $rowsDecl $cnt 'the counts'
    $full = & $swap $full "SELECT @CollectionId, @A, N'findings', Change, COUNT_BIG(*) FROM #fc WHERE Counted = 0 GROUP BY Change" "SELECT @CollectionId, @A, N'findings', Change, N FROM #cf WHERE Counted = 0" 'the counts (every finding)'
    $full = & $swap $full "SELECT @CollectionId, @A, N'findings', Change, COUNT_BIG(*) FROM #fc WHERE Counted = 1 GROUP BY Change" "SELECT @CollectionId, @A, N'findings', Change, N FROM #cf WHERE Counted = 1" 'the counts (counted)'
    $full
}

function Test-SIDataChangesAllKeys {
    <# DATASYNC-DELTA: $true = build with every key changed (the full path). -ChangedSet given = that mode; '' = the data sync's
       one switch SI_Data_ChangedSet read through its own reader (Read-SIDataChangedSetMode) when it is loaded, else the
       default (from the changed keys). Only the mode 'off' is the full path. Never throws. #>
    param([scriptblock]$Invoke, [string]$ChangedSet = '')
    $m = "$ChangedSet".Trim().ToLowerInvariant()
    if (-not $m -and $Invoke -and (Get-Command -Name Read-SIDataChangedSetMode -ErrorAction SilentlyContinue)) {
        try { $m = [string](Read-SIDataChangedSetMode -Invoke $Invoke).Mode } catch { $m = '' }
    }
    $m -eq 'off'
}

function Invoke-SIDataChangesScoped {
    <#
        #1480 The scoped "what changed" step for ONE collection C whose findings a new merge moved (-Scope: Get-SIDataScopedScope):
        the pair (the collection before C, C) and every pair (C, D) where D's stored comparison is with C -- only the merged
        assets' rows (Get-SIDataChangesSql -Scoped). A pair not stored (or stored with another collection) is left to the run's
        step, as today. -Parts: which pairs ('before', 'after'; the tests leave one out on purpose). Throws on a failure (the
        collection then takes today's full path).
    #>
    param([Parameter(Mandatory)]$Scope, [string[]]$Parts = @('before', 'after'))
    $i = $Scope.Invoke; $c = [int]$Scope.CollectionId
    if ([int](& $i (Get-SIDataChangesSchemaCheckSql) @{} 'scalar') -ne 1) { return }
    $sql = Get-SIDataChangesSql -Scoped
    $pairs = New-Object System.Collections.Generic.List[int]
    if ($Parts -contains 'before') { $pairs.Add($c) }
    if ($Parts -contains 'after') {
        foreach ($r in @(@(& $i 'SET NOCOUNT ON; SELECT CollectionId FROM sidata.ChangeState WHERE PrevCollectionId = @C AND CollectionId <> @C ORDER BY CollectionId;' @{ C = $c } 'reader') | ForEach-Object { $_ } | Where-Object { $_ })) { $pairs.Add([int]$r['CollectionId']) }
    }
    foreach ($b in $pairs) { [void](& $i $sql @{ CollectionId = $b } 'scalar') }
}

function Invoke-SIDataChanges {
    <# .SYNOPSIS Writes the comparison of every complete collection with the one before it (missing or stale). Never throws.
       DATASYNC-DELTA (2026-12-01): each pair from its changed keys (Get-SIDataChangesDeltaSql) -- the full build's rows. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [switch]$DryRun, [scriptblock]$Log, [int]$BudgetSeconds = 900,
          # the data sync's ONE switch SI_Data_ChangedSet (Read-SIDataChangedSetMode): 'off' = every key changed (the full build,
          # the same code) -- no release needed to go back; '' = read it here; anything else = from the changed keys
          [string]$ChangedSet = '')
    $all = Test-SIDataChangesAllKeys -Invoke $Invoke -ChangedSet $ChangedSet
    if ($all -and $Log) { & $Log 'INFO' 'changes     : SI_Data_ChangedSet is off -- every pair is built with every key (the full build)' }
    $r = Invoke-SIDataCollectionSummary -Invoke $Invoke -Tag 'changes' -Rows 'stored comparison' -Page 'What changed' `
        -SchemaSql (Get-SIDataChangesSchemaCheckSql) -PendingSql (Get-SIDataChangesPendingSql) -BuildSql (Get-SIDataChangesDeltaSql -AllKeys:$all) `
        -DryRun:$DryRun -Log $Log -BudgetSeconds $BudgetSeconds
    # THE TOTAL CHECK said no (the key totals per report of a pair did not agree; nothing of that pair was written): the pairs
    # still pending are built again with every key -- the full build -- this run, and the run says so (a fix request)
    if (-not $all -and $r -and $r.PSObject.Properties['Error'] -and [string]$r.Error -match 'key totals per report') {
        if ($Log) { & $Log 'WARN' 'changes     : WARNING -- What changed from the changed keys did not add up per report for a collection pair; nothing of it was written and the pairs are built again in full now. A fix request: the build from the changed keys missed a key.' }
        $r = Invoke-SIDataCollectionSummary -Invoke $Invoke -Tag 'changes' -Rows 'stored comparison' -Page 'What changed' `
            -SchemaSql (Get-SIDataChangesSchemaCheckSql) -PendingSql (Get-SIDataChangesPendingSql) -BuildSql (Get-SIDataChangesDeltaSql -AllKeys) `
            -DryRun:$DryRun -Log $Log -BudgetSeconds $BudgetSeconds
        $r | Add-Member -NotePropertyName FullAfterCheck -NotePropertyValue $true -Force
    }
    $r
}

# ---------------------------------------------------------------------------------------------------------------------
#  THE WALL BOARD'S TOP TIER-0 ASSETS
# ---------------------------------------------------------------------------------------------------------------------

function Get-SIDataTier0SchemaCheckSql {
    "SELECT CASE WHEN OBJECT_ID('sidata.Tier0Asset') IS NOT NULL AND OBJECT_ID('sidata.Tier0AssetCounted') IS NOT NULL AND OBJECT_ID('sidata.Tier0AssetState') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'ExemptionId') IS NOT NULL THEN 1 ELSE 0 END"
}

function Get-SIDataTier0PendingSql {
    <# Complete Detailed collections whose views' columns are derived and whose tier-0 rows are missing or older than the derive. Newest first. #>
    $live = ''; if (Get-Command -Name Get-SIDataLiveFilter -ErrorAction SilentlyContinue) { $live = Get-SIDataLiveFilter -Alias 'c' }
    if (Get-Command -Name Get-SIDataBuildFilter -ErrorAction SilentlyContinue) { $live += Get-SIDataBuildFilter -Alias 'c' }   # #1226
    "SELECT c.CollectionId, c.CollectionTime FROM sidata.Collection AS c LEFT JOIN sidata.Tier0AssetState AS s ON s.CollectionId = c.CollectionId WHERE c.Status = 'Complete' AND c.Kind = 'Detailed' AND c.DerivedAt IS NOT NULL AND (s.CollectionId IS NULL OR s.BuiltAt < c.DerivedAt)$live ORDER BY c.CollectionTime DESC"
}

function Get-SIDataTier0Sql {
    <#
        ONE collection: per asset with tier-0 findings, the distinct Very High and High CVEs, the total risk score, the asset's
        own name and kind -- every finding and the counted variant -- and the state row, ONE transaction. Exactly
        ProDataSql.Tier0TopText's aggregate (without its TOP: every tier-0 asset is stored, the board reads the first ten).
        -Scoped (#1480): the SAME aggregate over only the merged assets of the collection (#sa: sidata.MergeScope's FromKey /
        ToKey) -- their rows replaced, the state's counts read from the stored rows, its time kept. -1 when the collection has
        no tier-0 rows stored yet (the run's step builds them).
    #>
    param([switch]$Scoped)
    $rank = $script:SIDataCveSeverityRank
    $t0 = "$($script:SIDataAssetTierWords) = N'0'"
    $head = ''; $and = ''
    if ($Scoped) {
        $head = @'
IF NOT EXISTS (SELECT 1 FROM sidata.Tier0AssetState AS s WHERE s.CollectionId = @CollectionId) BEGIN SELECT -1; RETURN; END;
CREATE TABLE #sa (K NVARCHAR(400) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
INSERT #sa (K) SELECT ms.FromKey FROM sidata.MergeScope AS ms WHERE ms.CollectionId = @CollectionId UNION SELECT ms.ToKey FROM sidata.MergeScope AS ms WHERE ms.CollectionId = @CollectionId;

'@
        $and = ' AND f.AssetKey IN (SELECT sa.K FROM #sa AS sa)'
    }
    $text = (@'
SET NOCOUNT ON;
SET XACT_ABORT ON;
{HEAD}CREATE TABLE #t (AssetKey NVARCHAR(400) COLLATE DATABASE_DEFAULT NULL, AssetName NVARCHAR(400) NULL, AssetKind NVARCHAR(16) NULL, VeryHigh INT NOT NULL, High INT NOT NULL, RiskTotal FLOAT NULL,
                 cN INT NOT NULL, cAssetName NVARCHAR(400) NULL, cAssetKind NVARCHAR(16) NULL, cVeryHigh INT NOT NULL, cHigh INT NOT NULL, cRiskTotal FLOAT NULL,
                 Lc NVARCHAR(16) COLLATE DATABASE_DEFAULT NULL);
-- #855: each asset row carries its CI's lifecycle -- the wall board's top ten are the active CIs' (a retired tier-0 CI is never on it)
INSERT #t
SELECT f.AssetKey, COALESCE(MAX(a.AssetName), MAX(f.AssetName)), MAX(a.AssetKind),
       COUNT(DISTINCT CASE WHEN COALESCE(f.Cve, N'') <> N'' AND {RANK} = 0 THEN f.Cve END),
       COUNT(DISTINCT CASE WHEN COALESCE(f.Cve, N'') <> N'' AND {RANK} = 1 THEN f.Cve END),
       SUM(COALESCE(f.RiskScore, 0)),
       SUM(CASE WHEN f.ExemptionId IS NULL THEN 1 ELSE 0 END),
       COALESCE(MAX(CASE WHEN f.ExemptionId IS NULL THEN a.AssetName END), MAX(CASE WHEN f.ExemptionId IS NULL THEN f.AssetName END)), MAX(CASE WHEN f.ExemptionId IS NULL THEN a.AssetKind END),
       COUNT(DISTINCT CASE WHEN f.ExemptionId IS NULL AND COALESCE(f.Cve, N'') <> N'' AND {RANK} = 0 THEN f.Cve END),
       COUNT(DISTINCT CASE WHEN f.ExemptionId IS NULL AND COALESCE(f.Cve, N'') <> N'' AND {RANK} = 1 THEN f.Cve END),
       SUM(CASE WHEN f.ExemptionId IS NULL THEN COALESCE(f.RiskScore, 0) END),
       MAX(f.CiLifecycle)
FROM sidata.Finding AS f
LEFT JOIN sidata.Asset AS a ON a.AssetKey = f.AssetKey
WHERE f.CollectionId = @CollectionId AND {T0}{AND}
GROUP BY f.AssetKey;
DECLARE @assets INT = (SELECT COUNT(*) FROM #t);
DECLARE @counted INT = (SELECT COUNT(*) FROM #t WHERE cN > 0);
BEGIN TRAN;
DELETE FROM sidata.Tier0Asset WHERE CollectionId = @CollectionId;
INSERT sidata.Tier0Asset (CollectionId, AssetKey, AssetName, AssetKind, VeryHigh, High, RiskTotal, CiLifecycle)
SELECT @CollectionId, AssetKey, AssetName, AssetKind, VeryHigh, High, RiskTotal, Lc FROM #t;
DELETE FROM sidata.Tier0AssetCounted WHERE CollectionId = @CollectionId;
INSERT sidata.Tier0AssetCounted (CollectionId, AssetKey, AssetName, AssetKind, VeryHigh, High, RiskTotal, CiLifecycle)
SELECT @CollectionId, AssetKey, cAssetName, cAssetKind, cVeryHigh, cHigh, cRiskTotal, Lc FROM #t WHERE cN > 0;
DELETE FROM sidata.Tier0AssetState WHERE CollectionId = @CollectionId;
INSERT sidata.Tier0AssetState (CollectionId, BuiltAt, Assets, CountedAssets) VALUES (@CollectionId, SYSUTCDATETIME(), @assets, @counted);
COMMIT;
SELECT @assets;
'@).Replace('{RANK}', $rank).Replace('{T0}', $t0).Replace('{HEAD}', $head).Replace('{AND}', $and)
    if (-not $Scoped) { return $text }
    $m = [regex]::Match($text, '(?s)BEGIN TRAN;.*COMMIT;')
    if (-not $m.Success) { throw 'the tier-0 statement has no write part to replace' }
    $sa = 'AssetKey IN (SELECT sa.K FROM #sa AS sa)'
    $tail = @"
BEGIN TRAN;
DELETE FROM sidata.Tier0Asset WHERE CollectionId = @CollectionId AND $sa;
INSERT sidata.Tier0Asset (CollectionId, AssetKey, AssetName, AssetKind, VeryHigh, High, RiskTotal, CiLifecycle)
SELECT @CollectionId, AssetKey, AssetName, AssetKind, VeryHigh, High, RiskTotal, Lc FROM #t;
DELETE FROM sidata.Tier0AssetCounted WHERE CollectionId = @CollectionId AND $sa;
INSERT sidata.Tier0AssetCounted (CollectionId, AssetKey, AssetName, AssetKind, VeryHigh, High, RiskTotal, CiLifecycle)
SELECT @CollectionId, AssetKey, cAssetName, cAssetKind, cVeryHigh, cHigh, cRiskTotal, Lc FROM #t WHERE cN > 0;
UPDATE sidata.Tier0AssetState SET Assets = (SELECT COUNT(*) FROM sidata.Tier0Asset WHERE CollectionId = @CollectionId),
                                  CountedAssets = (SELECT COUNT(*) FROM sidata.Tier0AssetCounted WHERE CollectionId = @CollectionId)
WHERE CollectionId = @CollectionId;
COMMIT;
"@
    $text.Substring(0, $m.Index) + $tail + $text.Substring($m.Index + $m.Length)
}

function Invoke-SIDataTier0Scoped {
    <# #1480 The scoped tier-0 step for ONE collection whose findings a new merge moved: only the merged assets' rows
       (Get-SIDataTier0Sql -Scoped). Throws on a failure (the collection then takes today's full path). #>
    param([Parameter(Mandatory)]$Scope)
    $i = $Scope.Invoke
    if ([int](& $i (Get-SIDataTier0SchemaCheckSql) @{} 'scalar') -ne 1) { return }
    [void](& $i (Get-SIDataTier0Sql -Scoped) @{ CollectionId = [int]$Scope.CollectionId } 'scalar')
}

function Register-SIDataScopedStepsChanges {
    <# #1480 This file's scoped steps (what changed, the wall board's tier-0 rows), registered with the scoped re-derive
       (SI-DataScopedRederive.ps1 calls every Register-SIDataScopedSteps* function once it is loaded). #>
    if (-not (Get-Command -Name Register-SIDataScopedStep -ErrorAction SilentlyContinue)) { return }
    Register-SIDataScopedStep -Name 'Invoke-SIDataChanges' -Block { param($Scope) Invoke-SIDataChangesScoped -Scope $Scope }
    Register-SIDataScopedStep -Name 'Invoke-SIDataTier0' -Block { param($Scope) Invoke-SIDataTier0Scoped -Scope $Scope }
}
Register-SIDataScopedStepsChanges

function Invoke-SIDataTier0 {
    <# .SYNOPSIS Writes the wall board's tier-0 rows of every complete collection that has none (or older ones). Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [switch]$DryRun, [scriptblock]$Log, [int]$BudgetSeconds = 900)
    Invoke-SIDataCollectionSummary -Invoke $Invoke -Tag 'tier0' -Rows 'tier-0 rows' -Page 'the wall board' `
        -SchemaSql (Get-SIDataTier0SchemaCheckSql) -PendingSql (Get-SIDataTier0PendingSql) -BuildSql (Get-SIDataTier0Sql) `
        -DryRun:$DryRun -Log $Log -BudgetSeconds $BudgetSeconds
}
