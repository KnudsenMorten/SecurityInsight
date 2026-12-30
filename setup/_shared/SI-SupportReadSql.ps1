#Requires -Version 5.1
<#
    #1637 (framework PRIVATE-SUPPORT-READ-1 v2; owner decision 15f4b90b, 2026-12-10: "Approve all as listed") -- THE DATABASE
    SIDE OF THE SUPPORT READ, made by SI's database setup job caj-si-dbinit (the SQL admin group) in the Pro database, the same
    way as every other SI identity's user and grants. Nothing here runs as the engine, the web app or the updater.

      * THE READ IDENTITY id-si-support-read: its contained user by its client id (TYPE = E), in NO role.
      * THE JOURNAL: the shared helper's journal (engine/_shared/vendor/support-query, Get-SupportQueryJournalSql) deployed
        VERBATIM with the two schema names sisupportread / cfg -- the two append-only ledger tables in cfg, the procedure
        sisupportread.usp_SupportQueryJournal and the customer-facing audit view sisupportread.SupportQueryAuditVisible.
      * THE THIRTEEN VIEWS of sisupportread (Get-SISupportReadViews): each reads ONE base schema's TABLES only (no view, function or
        synonym), explicit columns, no JSON / free-text / person column, CIs of the non-identity classes only (device,
        cloud_resource, public_ip; point (a): device and asset names stay), the last-N limit inside the view.
        ONE EXCEPTION, by decision (#1749 a review, coordinator 2026-12-20, AUTO-DECIDE-1): finding_endpoint_pair reads
        sidata.Finding, which carries no CI class, and keeps the KPI statement's REPORT-NAME filter (Device_ / Endpoint_; its
        rows without an asset key stay as '(none)'). What keeps an identity out is a GUARD TEST
        (tests/pester/SIv3-SupportReadSql.Tests.ps1): every Device_ / Endpoint_ report of the shipped Risk Analysis catalogue is
        about devices only in data-model/report-scope.locked.json and carries no user or person column -- a planted
        identity report named Device_X turns it red.
      * THE RIGHTS, exactly the approved list: SELECT on the thirteen views (by object), EXECUTE on the journal procedure, VIEW
        DEFINITION on the database; DENY SELECT / INSERT / UPDATE / DELETE / EXECUTE / ALTER / REFERENCES / TAKE OWNERSHIP on
        SI's own schemas (sidata, cfg, vuln, cmdbsync, snowstage, si). No role, no other grant.
      * THE READ-BACK: the helper's Test-SupportQueryOwnership (exact text, ledger shape, owners, no function / synonym, no
        broad grant to public / guest), every view's text against the text shipped here, the base schemas' owner = the read
        schema's owner (ownership chaining), and the reader's permission set EXACTLY the list above.
    Never part of the database setup job's verdict: its own row cfg.InstallState 'DbJobSupportRead'; a failure is a warning and
    the next update runs it again. No existing object, user or admin is changed or removed.
    PS 5.1 safe (the helper itself is PowerShell 7.2+: it is loaded by the job's container, Import-SIDbInitSqlSources).
#>

function Get-SISupportReadNames {
    <# PURE. The fixed names (the helper's formats for product 'si'). #>
    [ordered]@{
        Product      = 'si'
        ReadSchema   = 'sisupportread'
        BaseSchema   = 'cfg'
        Reader       = 'id-si-support-read'
        Procedure    = 'usp_SupportQueryJournal'
        AuditView    = 'SupportQueryAuditVisible'
        Record       = 'DbJobSupportRead'
        # SI's own schemas: the read identity holds a DENY on each (DIRECT reads only -- a view or the procedure reads
        # through the ownership chain, as designed)
        DenySchemas  = @('sidata', 'cfg', 'vuln', 'cmdbsync', 'snowstage', 'si')
        DenyRights   = @('SELECT', 'INSERT', 'UPDATE', 'DELETE', 'EXECUTE', 'ALTER', 'REFERENCES', 'TAKE OWNERSHIP')
        # the base schemas the views read: each must have the read schema's owner (ownership chaining)
        ViewSchemas  = @('sidata', 'cfg')
    }
}

function Get-SISupportReadViews {
    <#
        PURE. THE THIRTEEN VIEWS of sisupportread (the nine support views, the two of #1749 (3.1.109: finding_endpoint_pair, collection_detailed), table_copystate (#1848, 3.1.124) + the job's own install values), in order: @{ Name; Sources (the base tables it reads, schema.table); Text (the
        exact CREATE OR ALTER VIEW batch -- its SHA-256 by Get-SupportQueryViewHash is the viewSha256 in the signed pack) }.
        Non-identity CIs only; no JSON, free text or person column; the last-N limit inside each view.
        THE CAPS: a view caps its rows PER KEY (per name, per CI, per CVE, per feed); WHICH key a request reads is enforced by
        the signed pack (a required, typed, bound parameter on that key column) -- a view read without its key returns the
        capped rows of every key, which only the pack's own queries (and the 500-row inline cap) ever do.
        A view for 500 rows gives ONE MORE (501): the helper answers 500 and says 'truncated', and rowsInAll says of how many.
    #>
    $nonIdentity = "N'device', N'cloud_resource', N'public_ip'"
    $linkTypes = "N'device', N'azure_resource', N'child_resource', N'cmdb_ci', N'public_ip'"
    $v = New-Object System.Collections.Generic.List[object]
    $add = { param($name, $sources, $body) $v.Add([pscustomobject]@{ Name = $name; Sources = @($sources); Text = (("CREATE OR ALTER VIEW [sisupportread].[{0}]`nAS`n" -f $name) + $body.Replace("`r`n", "`n").Trim() + "`n") }) }

    & $add 'asset_byname' @('sidata.CiPub', 'sidata.CiLinkPub') @"
SELECT x.ciId, x.name, x.class, x.assetType, x.tier, x.lifecycle, x.internetExposed, x.lastSeen, x.collectionTime,
  x.linkProvider, x.linkRecordType, x.linkNativeId, x.linkIsPrimary, x.linkState, x.linkLastSeen
FROM (
  SELECT c.CiId AS ciId, c.Name AS name, c.Class AS class, c.AssetType AS assetType, c.Tier AS tier, c.Lifecycle AS lifecycle,
    c.InternetExposed AS internetExposed, c.LastSeen AS lastSeen, c.CollectionTime AS collectionTime,
    l.Provider AS linkProvider, l.RecordType AS linkRecordType, l.NativeId AS linkNativeId, l.IsPrimary AS linkIsPrimary,
    l.State AS linkState, l.LastSeen AS linkLastSeen,
    ROW_NUMBER() OVER (PARTITION BY c.Name ORDER BY c.LastSeen DESC, c.CiId, l.Provider, l.NativeId) AS rn
  FROM sidata.CiPub AS c
  LEFT JOIN sidata.CiLinkPub AS l ON l.CiId = c.CiId AND l.RecordType IN ($linkTypes)
  WHERE c.Class IN ($nonIdentity)
) AS x
WHERE x.rn <= 50;
"@

    & $add 'asset_sourcecounts' @('sidata.CiRecordPub', 'sidata.RecordCollection') @"
SELECT x.provider, x.recordType, x.class, x.heldRecords, x.lastHeldAt, x.lastCollectionAt, x.lastCollectionRecords, x.lastCollectionState
FROM (
  SELECT r.Provider AS provider, r.RecordType AS recordType, r.Class AS class, r.heldRecords, r.lastHeldAt,
    lc.CollectionTime AS lastCollectionAt, lc.Records AS lastCollectionRecords, lc.State AS lastCollectionState,
    ROW_NUMBER() OVER (ORDER BY r.Provider, r.RecordType, r.Class) AS rn
  FROM (
    SELECT p.Provider, p.RecordType, p.Class, COUNT_BIG(*) AS heldRecords, MAX(p.CollectionTime) AS lastHeldAt
    FROM sidata.CiRecordPub AS p
    GROUP BY p.Provider, p.RecordType, p.Class
  ) AS r
  OUTER APPLY (
    SELECT TOP (1) rc.CollectionTime, rc.Records, rc.State
    FROM sidata.RecordCollection AS rc
    WHERE rc.Provider = r.Provider AND rc.RecordType = r.RecordType
    ORDER BY rc.CollectionTime DESC
  ) AS lc
) AS x
WHERE x.rn <= 200;
"@

    $vulnCols = @"
s.CiId AS ciId, c.Name AS ciName, c.Class AS class, c.Tier AS tier, s.FindingKey AS findingKey, s.FindingType AS findingType,
    s.Severity AS severity, s.State AS state, s.FirstDetected AS firstDetected, s.LastSeen AS lastSeen, s.ClosedAt AS closedAt,
    s.CloseReason AS closeReason, s.ReopenCount AS reopenCount, s.Excluded AS excluded, s.ExemptionId AS exemptionId, s.DueAt AS dueAt
"@
    & $add 'vuln_byasset' @('sidata.CiFindingStatePub', 'sidata.CiPub') @"
SELECT x.ciId, x.ciName, x.class, x.tier, x.findingKey, x.findingType, x.severity, x.state, x.firstDetected, x.lastSeen, x.closedAt,
  x.closeReason, x.reopenCount, x.excluded, x.exemptionId, x.dueAt, x.rowsInAll
FROM (
  SELECT $vulnCols,
    COUNT_BIG(*) OVER (PARTITION BY s.CiId) AS rowsInAll,
    ROW_NUMBER() OVER (PARTITION BY s.CiId ORDER BY s.LastSeen DESC, s.FindingKey) AS rn
  FROM sidata.CiFindingStatePub AS s
  JOIN sidata.CiPub AS c ON c.CiId = s.CiId
  WHERE c.Class IN ($nonIdentity)
) AS x
WHERE x.rn <= 501;
"@

    $cveSelect = @"
SELECT x.findingKey, x.assetCount, x.ciId, x.ciName, x.class, x.tier, x.state, x.severity, x.firstDetected, x.lastSeen, x.closedAt
FROM (
  SELECT s.FindingKey AS findingKey, COUNT_BIG(*) OVER (PARTITION BY s.FindingKey) AS assetCount, s.CiId AS ciId, c.Name AS ciName,
    c.Class AS class, c.Tier AS tier, s.State AS state, s.Severity AS severity, s.FirstDetected AS firstDetected, s.LastSeen AS lastSeen,
    s.ClosedAt AS closedAt,
    ROW_NUMBER() OVER (PARTITION BY s.FindingKey ORDER BY s.LastSeen DESC, s.CiId) AS rn
  FROM sidata.CiFindingStatePub AS s
  JOIN sidata.CiPub AS c ON c.CiId = s.CiId
  WHERE c.Class IN ($nonIdentity) AND s.FindingKey LIKE N'CVE-%'
) AS x
"@
    & $add 'vuln_bycve' @('sidata.CiFindingStatePub', 'sidata.CiPub') ($cveSelect + "`nWHERE x.rn <= 200;")

    & $add 'collection_lastruns' @('sidata.RecordCollection', 'sidata.CollectionLeftOut', 'sidata.SourceState') @"
SELECT x.kind, x.source, x.recordType, x.at, x.records, x.state, x.leftOut, x.kept, x.held, x.applied, x.lastGoodAt, x.lastAttemptOk, x.droppedSince
FROM (
  SELECT u.kind, u.source, u.recordType, u.at, u.records, u.state, u.leftOut, u.kept, u.held, u.applied, u.lastGoodAt, u.lastAttemptOk, u.droppedSince,
    ROW_NUMBER() OVER (ORDER BY u.at DESC, u.kind, u.source, u.recordType) AS rn
  FROM (
    SELECT CONVERT(nvarchar(16), N'collection') AS kind, rc.Provider AS source, CONVERT(nvarchar(64), rc.RecordType) AS recordType,
      rc.CollectionTime AS at, CONVERT(bigint, rc.Records) AS records, rc.State AS state, CONVERT(bigint, NULL) AS leftOut,
      CONVERT(bigint, NULL) AS kept, CONVERT(bigint, NULL) AS held, CONVERT(bit, NULL) AS applied, CONVERT(datetime2(3), NULL) AS lastGoodAt,
      CONVERT(bit, NULL) AS lastAttemptOk, CONVERT(datetime2(3), NULL) AS droppedSince
    FROM (
      SELECT r.Provider, r.RecordType, r.CollectionTime, r.Records, r.State,
        ROW_NUMBER() OVER (PARTITION BY r.Provider, r.RecordType ORDER BY r.CollectionTime DESC) AS n
      FROM sidata.RecordCollection AS r
    ) AS rc
    WHERE rc.n <= 3
    UNION ALL
    SELECT N'leftout', lo.Feed, lo.Setting, lo.CollectedAt, NULL, NULL, lo.LeftOut, lo.Kept, lo.Held, lo.Applied, NULL, NULL, NULL
    FROM (
      SELECT l.Feed, l.Setting, l.CollectedAt, l.LeftOut, l.Kept, l.Held, l.Applied,
        ROW_NUMBER() OVER (PARTITION BY l.Feed, l.Setting ORDER BY l.CollectedAt DESC) AS n
      FROM sidata.CollectionLeftOut AS l
    ) AS lo
    WHERE lo.n <= 3
    UNION ALL
    SELECT N'source', ss.Source, NULL, COALESCE(ss.LastAttemptAt, ss.UpdatedAt), NULL, NULL, NULL, NULL, NULL, NULL, ss.LastGoodAt,
      ss.LastAttemptOk, ss.DroppedSince
    FROM sidata.SourceState AS ss
  ) AS u
) AS x
WHERE x.rn <= 200;
"@

    & $add 'datahealth_current' @('cfg.DataHealthCycle', 'cfg.DataHealthState', 'cfg.DataHealthResult') @"
SELECT st.State AS healthState, st.Since AS healthSince, st.ConsecutiveAnomalous AS consecutiveAnomalous, cy.CycleId AS cycleId,
  cy.StartedAt AS cycleStartedAt, cy.FinishedAt AS cycleFinishedAt, cy.Complete AS cycleComplete, cy.Anomalous AS cycleAnomalous,
  r.Kind AS kind, r.Name AS name, r.Label AS label, r.Sampled AS sampled, r.Found AS found, r.Missing AS missing,
  r.FieldMismatches AS fieldMismatches, r.Allowed AS allowed, r.Verdict AS verdict
FROM (
  SELECT TOP (1) dc.CycleId, dc.StartedAt, dc.FinishedAt, dc.Complete, dc.Anomalous
  FROM cfg.DataHealthCycle AS dc
  WHERE dc.FinishedAt IS NOT NULL
  ORDER BY dc.CycleId DESC
) AS cy
LEFT JOIN cfg.DataHealthState AS st ON st.Id = 1
LEFT JOIN (
  SELECT dr.CycleId, dr.Kind, dr.Name, dr.Label, dr.Sampled, dr.Found, dr.Missing, dr.FieldMismatches, dr.Allowed, dr.Verdict,
    ROW_NUMBER() OVER (PARTITION BY dr.CycleId ORDER BY dr.Kind, dr.Name) AS rn
  FROM cfg.DataHealthResult AS dr
) AS r ON r.CycleId = cy.CycleId AND r.rn <= 200;
"@

    & $add 'run_last' @('cfg.FlowRun', 'cfg.FlowStepRun') @"
SELECT x.flowRunId, x.flowId, x.runDay, x.runTrigger, x.runState, x.runStartedUtc, x.runEndedUtc, x.heartbeatUtc, x.stepOrder,
  x.groupNo, x.job, x.stepState, x.execution, x.stepStartedUtc, x.stepEndedUtc, x.errorClass, x.attempts, x.rowsInAll
FROM (
  SELECT r.FlowRunId AS flowRunId, r.FlowId AS flowId, r.Day AS runDay, r.Trg AS runTrigger, r.State AS runState,
    r.StartedUtc AS runStartedUtc, r.EndedUtc AS runEndedUtc, r.HeartbeatUtc AS heartbeatUtc, s.StepOrder AS stepOrder,
    s.GroupNo AS groupNo, s.Job AS job, s.State AS stepState, s.Execution AS execution, s.StartedUtc AS stepStartedUtc,
    s.EndedUtc AS stepEndedUtc, s.ErrorClass AS errorClass, s.Attempts AS attempts,
    COUNT_BIG(*) OVER () AS rowsInAll,
    ROW_NUMBER() OVER (ORDER BY r.StartedUtc DESC, r.FlowRunId, s.StepOrder) AS rn
  FROM (
    SELECT TOP (10) fr.FlowRunId, fr.FlowId, fr.Day, fr.Trg, fr.State, fr.StartedUtc, fr.EndedUtc, fr.HeartbeatUtc
    FROM cfg.FlowRun AS fr
    ORDER BY fr.StartedUtc DESC, fr.FlowRunId
  ) AS r
  LEFT JOIN cfg.FlowStepRun AS s ON s.FlowRunId = r.FlowRunId
) AS x
WHERE x.rn <= 501;
"@

    & $add 'finding_byasset' @('sidata.CiFindingPub', 'sidata.CiPub') @"
SELECT x.ciId, x.ciName, x.class, x.tier, x.ciRiskScore, x.ciWeightedRiskScore, x.ciOpenFindings, x.findingKey, x.findingType,
  x.severity, x.riskScore, x.weightedRiskScore, x.riskRating, x.securityDomain, x.exemptionId, x.collectionTime, x.rowsInAll
FROM (
  SELECT f.CiId AS ciId, c.Name AS ciName, c.Class AS class, c.Tier AS tier, c.RiskScore AS ciRiskScore,
    c.WeightedRiskScore AS ciWeightedRiskScore, c.OpenFindings AS ciOpenFindings, f.FindingKey AS findingKey,
    f.FindingType AS findingType, f.Severity AS severity, f.RiskScore AS riskScore, f.WeightedRiskScore AS weightedRiskScore,
    f.RiskRating AS riskRating, f.SecurityDomain AS securityDomain, f.ExemptionId AS exemptionId, f.CollectionTime AS collectionTime,
    COUNT_BIG(*) OVER (PARTITION BY f.CiId) AS rowsInAll,
    ROW_NUMBER() OVER (PARTITION BY f.CiId ORDER BY f.WeightedRiskScore DESC, f.FindingKey) AS rn
  FROM sidata.CiFindingPub AS f
  JOIN sidata.CiPub AS c ON c.CiId = f.CiId
  WHERE c.Class IN ($nonIdentity)
) AS x
WHERE x.rn <= 501;
"@

    # the export view: the same columns and rules as vuln_bycve, only the row limit differs (the helper caps an export)
    & $add 'vuln_bycve_export' @('sidata.CiFindingStatePub', 'sidata.CiPub') ($cveSelect.TrimEnd() + ';')

    # 3.1.109 (#1749 a, framework PRIVATE-SUPPORT-READ-1 v5): ENDPOINT FINDINGS PER ASSET BETWEEN TWO COLLECTIONS -- the ticket
    # question that needed a raw statement (the 3.1.108 KPI read). Per pair of COMPLETE Detailed collections (never one still
    # loading; both among the newest 100): per asset (AssetKey, '(none)' when a row has none) the Device_ / Endpoint_ findings
    # and the Critical ones (SI's own Severity 'Critical') in A and in B, their differences, and ONE total row per pair (rowKind
    # 'total', always changed = 1 so a changed-only read keeps it). The pair is chosen by the pack's two bound times; the view's
    # window is PARTITIONED BY those two columns so the filter reaches the pair before the findings are read. Last-N inside the
    # view: the total row + 500 assets per pair, changed first, biggest change first.
    & $add 'finding_endpoint_pair' @('sidata.Collection', 'sidata.Finding') @"
SELECT x.rowKind, x.collectionTimeA, x.collectionTimeB, x.runIdA, x.runIdB, x.assetKey, x.assetName, x.findingsA, x.findingsB,
  x.findingsDiff, x.findingsChange, x.criticalA, x.criticalB, x.criticalDiff, x.changed
FROM (
  SELECT g.rowKind, p.collectionTimeA, p.collectionTimeB, p.runIdA, p.runIdB, g.assetKey, g.assetName, g.findingsA, g.findingsB,
    g.findingsB - g.findingsA AS findingsDiff, ABS(g.findingsB - g.findingsA) AS findingsChange, g.criticalA, g.criticalB,
    g.criticalB - g.criticalA AS criticalDiff,
    CONVERT(bit, CASE WHEN g.rowKind = N'total' OR g.findingsA <> g.findingsB OR g.criticalA <> g.criticalB THEN 1 ELSE 0 END) AS changed,
    ROW_NUMBER() OVER (PARTITION BY p.collectionTimeA, p.collectionTimeB
      ORDER BY CASE WHEN g.rowKind = N'total' THEN 0 ELSE 1 END, CASE WHEN g.findingsA <> g.findingsB OR g.criticalA <> g.criticalB THEN 0 ELSE 1 END,
        ABS(g.findingsB - g.findingsA) DESC, g.assetKey) AS rn
  FROM (
    SELECT ca.CollectionId AS idA, cb.CollectionId AS idB, ca.CollectionTime AS collectionTimeA, cb.CollectionTime AS collectionTimeB,
      ca.RunId AS runIdA, cb.RunId AS runIdB
    FROM sidata.Collection AS ca
    CROSS JOIN sidata.Collection AS cb
    WHERE ca.Kind = N'Detailed' AND ca.Status = N'Complete' AND cb.Kind = N'Detailed' AND cb.Status = N'Complete'
      AND ca.CollectionId IN (SELECT TOP (100) na.CollectionId FROM sidata.Collection AS na WHERE na.Kind = N'Detailed' AND na.Status = N'Complete' ORDER BY na.CollectionTime DESC)
      AND cb.CollectionId IN (SELECT TOP (100) nb.CollectionId FROM sidata.Collection AS nb WHERE nb.Kind = N'Detailed' AND nb.Status = N'Complete' ORDER BY nb.CollectionTime DESC)
  ) AS p
  CROSS APPLY (
    SELECT CASE WHEN GROUPING(k.assetKey) = 1 THEN N'total' ELSE N'asset' END AS rowKind,
      CASE WHEN GROUPING(k.assetKey) = 1 THEN NULL ELSE k.assetKey END AS assetKey,
      CASE WHEN GROUPING(k.assetKey) = 1 THEN NULL ELSE COALESCE(MAX(k.nameA), MAX(k.nameB)) END AS assetName,
      ISNULL(SUM(k.inA), 0) AS findingsA, ISNULL(SUM(k.inB), 0) AS findingsB,
      ISNULL(SUM(k.critA), 0) AS criticalA, ISNULL(SUM(k.critB), 0) AS criticalB
    FROM (
      SELECT ISNULL(f.AssetKey, N'(none)') AS assetKey,
        CASE WHEN f.CollectionId = p.idA THEN f.AssetName END AS nameA, CASE WHEN f.CollectionId = p.idB THEN f.AssetName END AS nameB,
        CASE WHEN f.CollectionId = p.idA THEN 1 ELSE 0 END AS inA, CASE WHEN f.CollectionId = p.idB THEN 1 ELSE 0 END AS inB,
        CASE WHEN f.CollectionId = p.idA AND f.Severity = N'Critical' THEN 1 ELSE 0 END AS critA,
        CASE WHEN f.CollectionId = p.idB AND f.Severity = N'Critical' THEN 1 ELSE 0 END AS critB
      FROM sidata.Finding AS f
      WHERE f.CollectionId IN (p.idA, p.idB) AND (f.ReportName LIKE N'Device[_]%' OR f.ReportName LIKE N'Endpoint[_]%')
    ) AS k
    GROUP BY GROUPING SETS ((k.assetKey), ())
  ) AS g
) AS x
WHERE x.rn <= 501;
"@

    # 3.1.109 (#1749 a): the collections themselves -- how support finds the two times finding.endpointPair takes. The newest 60,
    # every kind and state (a collection still loading shows as such); metadata only.
    & $add 'collection_detailed' @('sidata.Collection') @"
SELECT x.collectionTime, x.kind, x.runId, x.loadedRows, x.status, x.loadedAt, x.solutionVersion
FROM (
  SELECT c.CollectionTime AS collectionTime, c.Kind AS kind, c.RunId AS runId, c.[Rows] AS loadedRows, c.Status AS status,
    c.LoadedAt AS loadedAt, c.SolutionVersion AS solutionVersion,
    ROW_NUMBER() OVER (ORDER BY c.CollectionTime DESC, c.CollectionId DESC) AS rn
  FROM sidata.Collection AS c
) AS x
WHERE x.rn <= 60;
"@

    # 3.1.124 (#1848, Invardia 2026-12-27): did a large table change over to its copy, and what did the check afterwards say -- one row
    # per table, metadata only. The state is one of the known words (else 'other') and reason a FIXED text of that state: the
    # record's own note is never read, because it can hold the database's error text and with it a value from the data.
    & $add 'table_copystate' @('sidata.PartitionMove') @"
SELECT x.tableName, x.moveState, x.reason, x.changedOverAt, x.checkedAt, x.updatedAt, x.originalKept, x.copyThere
FROM (
  SELECT t.TableName AS tableName,
    CASE WHEN m.State IS NULL THEN N'none'
      WHEN m.State IN (N'copying', N'ready', N'swapped', N'checked', N'done', N'stopped', N'blocked', N'gave-up', N'check-differs', N'waiting-space') THEN m.State
      ELSE N'other' END AS moveState,
    CASE m.State WHEN N'check-differs' THEN N'the check after the change-over found a difference to the original'
      WHEN N'gave-up' THEN N'the move stopped after repeated failures' WHEN N'blocked' THEN N'the move cannot be made'
      WHEN N'waiting-space' THEN N'the move waits for free space' WHEN N'stopped' THEN N'the move was stopped' ELSE N'' END AS reason,
    m.SwappedAt AS changedOverAt, m.CheckedAt AS checkedAt, m.UpdatedAt AS updatedAt,
    CASE WHEN OBJECT_ID(N'sidata.' + t.TableName + N'_Unpartitioned', N'U') IS NULL THEN 0 ELSE 1 END AS originalKept,
    CASE WHEN OBJECT_ID(N'sidata.' + t.TableName + N'_Partitioned', N'U') IS NULL THEN 0 ELSE 1 END AS copyThere
  FROM (VALUES (N'Finding'), (N'Recommendation'), (N'IssueContext')) AS t (TableName)
  LEFT JOIN sidata.PartitionMove AS m ON m.TableName = t.TableName
) AS x;
"@

    # framework PRIVATE-SUPPORT-READ-1 point 10 (Invardia 2026-12-10): THE JOB'S OWN INSTALL VALUES, from stored state the ENGINE
    # CANNOT WRITE -- never from the job's environment (a start override or a jobs/write principal could set that), never from
    # cfg.InstallState (the engine holds INSERT / UPDATE there). One row: the product; the Invardia environment and the
    # install's lasting id (cfg.SupportQueryInstall, written only by the updater, the engine DENIED every write); the job; the
    # support level of EVERY kind (none | read | troubleshoot | setup), the time it became that level and the Support app
    # Invardia names (pinned) -- the same updater-written row, from Invardia's own answer (cfg.SupportConsent keeps its own
    # use and is not read here). Scalars only; no person data. No row, or no level / app yet = the job answers nothing.
    # NO ROW AT ALL unless the engine role holds all three DENYs on that table (sys.database_permissions, which the read
    # identity sees through its VIEW DEFINITION): a database where the engine could write the row refuses on its own. And
    # only a row the UPDATER wrote (UpdatedBy): one written by anyone else gives no values until the updater rewrites it.
    & $add 'v_support_query_install' @('cfg.SupportQueryInstall') @"
SELECT N'si' AS productId,
  CONVERT(nvarchar(64), q.EnvironmentId) AS environmentId,
  CONVERT(nvarchar(64), q.InstallId) AS installId,
  N'caj-si-support-query' AS jobName,
  CONVERT(nvarchar(16), q.SupportLevel) AS supportLevel,
  CONVERT(nvarchar(32), CONVERT(varchar(19), q.SupportLevelAt, 126)) AS supportLevelAt,
  CONVERT(nvarchar(64), q.SupportAppId) AS supportAppId
FROM (SELECT 1 AS one) AS x
LEFT JOIN cfg.SupportQueryInstall AS q ON q.Id = 1 AND q.UpdatedBy = N'caj-si-updater'
WHERE 3 = (SELECT COUNT(DISTINCT p.permission_name) FROM sys.database_permissions AS p
  WHERE p.class = 1 AND p.major_id = OBJECT_ID(N'cfg.SupportQueryInstall') AND p.minor_id = 0 AND p.[state] = 'D'
    AND p.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'si_engine') AND p.permission_name IN (N'INSERT', N'UPDATE', N'DELETE'));
"@
    $v.ToArray()
}

function Get-SISupportReadSourcesSql {
    <# PURE. READ ONLY: one row per base table the views read -- Name (schema.table), There (1 = a user table). #>
    $all = @(Get-SISupportReadViews | ForEach-Object { $_.Sources } | Select-Object -Unique)
    $rows = foreach ($t in $all) { "SELECT N'$t' AS Name, CASE WHEN OBJECT_ID(N'$t', N'U') IS NULL THEN 0 ELSE 1 END AS There" }
    'SET NOCOUNT ON; ' + ($rows -join ' UNION ALL ') + ';'
}

function Get-SISupportReadUserSql {
    <#
        PURE. The read identity's contained user by its client id (TYPE = E, the SID from the client id), named
        id-si-support-read -- made only when no user has that SID. A user of that NAME with another SID, or the SID under
        another name, stops the step (THROW: nothing is changed). No role.
    #>
    param([Parameter(Mandatory)][string]$ClientId)
    $g = [guid]::Empty
    if (-not [guid]::TryParse($ClientId, [ref]$g) -or $g -eq [guid]::Empty) { throw 'the read identity''s client id is not a GUID' }
    $sid = '0x' + (($g.ToByteArray() | ForEach-Object { $_.ToString('X2') }) -join '')
    $n = (Get-SISupportReadNames).Reader
    @"
DECLARE @bySid sysname = (SELECT name FROM sys.database_principals WHERE sid = $sid);
DECLARE @byNameSid varbinary(85) = (SELECT sid FROM sys.database_principals WHERE name = N'$n');
DECLARE @msg nvarchar(2048);
IF @bySid IS NOT NULL AND @bySid <> N'$n'
BEGIN
    SET @msg = N'the read identity''s client id already has the database user [' + @bySid + N'] (another name) -- it is never renamed or dropped automatically; nothing was changed';
    THROW 51901, @msg, 1;
END
-- a STALE user: the read identity was made again (a new SID); the old user is reported with its SID, NEVER dropped (dropping a
-- principal is not on the approved list) -- a person removes it, then the next update makes the new one
IF @byNameSid IS NOT NULL AND @byNameSid <> $sid
BEGIN
    SET @msg = N'the database user [$n] belongs to an EARLIER identity (SID ' + CONVERT(nvarchar(70), @byNameSid, 1) + N', not this one''s $sid) -- it is never dropped automatically; nothing was changed';
    THROW 51902, @msg, 1;
END
IF @bySid IS NULL EXEC (N'CREATE USER [$n] WITH SID = $sid, TYPE = E');
"@
}

function Get-SISupportReadGrantSql {
    <#
        PURE. THE RIGHTS, exactly the approved list: SELECT on each view of -Views (the ones that exist), EXECUTE on the journal
        procedure, VIEW DEFINITION on the database; a DENY of the fixed rights on each of SI's schemas that exists. Idempotent
        (a GRANT / DENY that is there is a no-op).
    #>
    param([string[]]$Views = @())
    $n = Get-SISupportReadNames
    $l = New-Object System.Collections.Generic.List[string]
    foreach ($v in @($Views | Where-Object { $_ })) {
        if ($v -notmatch '^[a-z_]{1,64}$') { throw ("'{0}' is not a view name of the read schema" -f $v) }
        $l.Add(("GRANT SELECT ON OBJECT::[{0}].[{1}] TO [{2}];" -f $n.ReadSchema, $v, $n.Reader))
    }
    $l.Add(("GRANT EXECUTE ON OBJECT::[{0}].[{1}] TO [{2}];" -f $n.ReadSchema, $n.Procedure, $n.Reader))
    $l.Add(("GRANT VIEW DEFINITION TO [{0}];" -f $n.Reader))
    foreach ($s in $n.DenySchemas) {
        $l.Add(("IF SCHEMA_ID(N'{0}') IS NOT NULL DENY {1} ON SCHEMA::[{0}] TO [{2}];" -f $s, ($n.DenyRights -join ', '), $n.Reader))
    }
    $l.ToArray() -join "`n"
}

function Get-SISupportReadPermissionSql {
    <# PURE. READ ONLY: every permission of the read identity's user (Item = class|state|permission|target) and its role
       memberships (Item = role|<role>). #>
    $n = (Get-SISupportReadNames).Reader
    @"
SET NOCOUNT ON;
DECLARE @u int = DATABASE_PRINCIPAL_ID(N'$n');
SELECT CONVERT(nvarchar(400), p.class_desc + N'|' + p.state_desc + N'|' + p.permission_name + N'|' +
    CASE p.class WHEN 0 THEN N'' WHEN 1 THEN ISNULL(OBJECT_SCHEMA_NAME(p.major_id) + N'.' + OBJECT_NAME(p.major_id), N'?')
                 WHEN 3 THEN ISNULL(SCHEMA_NAME(p.major_id), N'?') ELSE CONVERT(nvarchar(20), p.major_id) END
    + CASE WHEN p.minor_id <> 0 THEN N':' + CONVERT(nvarchar(10), p.minor_id) ELSE N'' END) COLLATE DATABASE_DEFAULT AS Item
FROM sys.database_permissions AS p
WHERE p.grantee_principal_id = @u
UNION ALL
SELECT CONVERT(nvarchar(400), N'role|' + r.name) COLLATE DATABASE_DEFAULT
FROM sys.database_role_members AS m
JOIN sys.database_principals AS r ON r.principal_id = m.role_principal_id
WHERE m.member_principal_id = @u;
"@
}

function Get-SISupportReadExpectedPermissions {
    <# PURE. The exact permission set the read identity must hold (the items Get-SISupportReadPermissionSql reads), for the
       views -Views and the denied schemas that exist (-Schemas). #>
    param([string[]]$Views = @(), [string[]]$Schemas = @())
    $n = Get-SISupportReadNames
    $x = New-Object System.Collections.Generic.List[string]
    $x.Add('DATABASE|GRANT|CONNECT|')
    $x.Add('DATABASE|GRANT|VIEW DEFINITION|')
    foreach ($v in @($Views | Where-Object { $_ })) { $x.Add(('OBJECT_OR_COLUMN|GRANT|SELECT|{0}.{1}' -f $n.ReadSchema, $v)) }
    $x.Add(('OBJECT_OR_COLUMN|GRANT|EXECUTE|{0}.{1}' -f $n.ReadSchema, $n.Procedure))
    foreach ($s in @($Schemas | Where-Object { $_ })) { foreach ($r in $n.DenyRights) { $x.Add(('SCHEMA|DENY|{0}|{1}' -f $r, $s)) } }
    @($x | Sort-Object -Unique)
}

function Test-SISupportReadPermissions {
    <# PURE. The reader's permission items against the expected set: @{ Ok; Missing; Extra }. Case-insensitive. #>
    param([string[]]$Have = @(), [string[]]$Want = @())
    $h = @($Have | Where-Object { $_ } | ForEach-Object { $_.Trim().ToUpperInvariant() } | Sort-Object -Unique)
    $w = @($Want | Where-Object { $_ } | ForEach-Object { $_.Trim().ToUpperInvariant() } | Sort-Object -Unique)
    $missing = @($w | Where-Object { $h -notcontains $_ })
    $extra = @($h | Where-Object { $w -notcontains $_ })
    [pscustomobject]@{ Ok = (-not $missing.Count -and -not $extra.Count); Missing = $missing; Extra = $extra }
}

function Get-SISupportReadSchemaOwnerSql {
    <# PURE. READ ONLY: the owner of the read schema, the journal's base schema and each base schema the views read. #>
    $n = Get-SISupportReadNames
    $all = @(@($n.ReadSchema, $n.BaseSchema) + @($n.ViewSchemas) | Select-Object -Unique)
    ($all | ForEach-Object { "SELECT CONVERT(nvarchar(128), N'$_') COLLATE DATABASE_DEFAULT AS SchemaName, CONVERT(nvarchar(128), (SELECT USER_NAME(principal_id) FROM sys.schemas WHERE name = N'$_')) COLLATE DATABASE_DEFAULT AS OwnerName" }) -join ' UNION ALL '
}

function Get-SISupportReadEngineDenySql {
    <# PURE. READ ONLY: the engine role's DENYs on the ONE source of the job's install values and level
       (cfg.SupportQueryInstall) -- one row when it exists: Obj, Role (1 = si_engine is there), Denied ('DELETE,INSERT,UPDATE'),
       Member (the ENGINE IDENTITY's user, found by its client id's SID -EngineClientId, is a member of si_engine: 1 / 0;
       -1 = no user of that SID here; -2 = no client id given). A DENY binds only the role's MEMBERS: an engine user outside
       the role would not be held by it. #>
    param([AllowEmptyString()][string]$EngineClientId = '')
    $g = [guid]::Empty
    $member = if ([guid]::TryParse("$EngineClientId".Trim(), [ref]$g)) {
        $sid = '0x' + (($g.ToByteArray() | ForEach-Object { $_.ToString('X2') }) -join '')
        "ISNULL((SELECT ISNULL(IS_ROLEMEMBER(N'si_engine', dp.name), 0) FROM sys.database_principals AS dp WHERE dp.sid = $sid), -1)"
    } else { '-2' }
    @"
SET NOCOUNT ON;
DECLARE @r int = DATABASE_PRINCIPAL_ID(N'si_engine');
SELECT CONVERT(nvarchar(128), o.name) COLLATE DATABASE_DEFAULT AS Obj, CASE WHEN @r IS NULL THEN 0 ELSE 1 END AS Role,
  CONVERT(nvarchar(200), ISNULL((SELECT STRING_AGG(CONVERT(nvarchar(64), p.permission_name), N',') WITHIN GROUP (ORDER BY p.permission_name)
     FROM sys.database_permissions AS p WHERE p.class = 1 AND p.major_id = o.object_id AND p.minor_id = 0 AND p.state = 'D' AND p.grantee_principal_id = @r
       AND p.permission_name IN (N'INSERT', N'UPDATE', N'DELETE')), N'')) COLLATE DATABASE_DEFAULT AS Denied,
  $member AS Member
FROM sys.objects AS o
WHERE o.schema_id = SCHEMA_ID(N'cfg') AND o.name = N'SupportQueryInstall' AND o.type = 'U';
"@
}

function Test-SISupportReadEngineDenies {
    <# PURE. The rows of Get-SISupportReadEngineDenySql -> the problems (empty = the engine identity cannot write the source:
       the role is there, it holds all three DENYs, and the engine's user is its member). #>
    param([object[]]$Rows = @())
    $get = { param($o, $k) if ($o -is [System.Collections.IDictionary]) { if ($o.Contains($k)) { $o[$k] } else { $null } } elseif ($o.PSObject.Properties[$k]) { $o.$k } else { $null } }
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($r in @($Rows | Where-Object { $null -ne $_ })) {
        $obj = [string](& $get $r 'Obj')
        if ([int](& $get $r 'Role') -ne 1) { $out.Add('the engine role si_engine is not there -- nothing holds the engine off cfg.' + $obj); continue }
        if ([string](& $get $r 'Denied') -ne 'DELETE,INSERT,UPDATE') { $out.Add(('the engine role may write cfg.{0} (DENY INSERT, UPDATE, DELETE is not all there: {1}) -- the job''s install values would be in the engine''s reach' -f $obj, $(if ([string](& $get $r 'Denied')) { [string](& $get $r 'Denied') } else { 'none' }))) }
        $m = & $get $r 'Member'
        switch ([int]$(if ($null -eq $m) { -2 } else { $m })) {
            1 { }
            0 { $out.Add(('the engine identity''s user is NOT a member of si_engine -- the DENY on cfg.{0} does not hold it' -f $obj)) }
            -1 { $out.Add(('the engine identity has no user here (by its client id) -- its DENY on cfg.{0} could not be checked' -f $obj)) }
            default { $out.Add(('the engine identity was not named -- its membership of si_engine (what makes the DENY on cfg.{0} hold it) was not checked' -f $obj)) }
        }
    }
    # unrolled on purpose: callers collect it with @( )
    $out.ToArray()
}

function Split-SISupportReadBatches {
    <# PURE. A script with GO lines -> its batches (each trimmed of outer blank lines; empty ones dropped). #>
    param([Parameter(Mandatory)][string]$Script)
    $parts = [regex]::Split($Script.Replace("`r`n", "`n"), '(?m)^[ \t]*GO[ \t]*$')
    @($parts | ForEach-Object { $_.Trim("`n", ' ', "`t") } | Where-Object { $_ })
}

function New-SISupportReadRecordValue {
    <# PURE. The row DbJobSupportRead: compact JSON { state (ok | partial | failed | skipped), at, run, views, why }, <= 400. #>
    param([Parameter(Mandatory)][ValidateSet('ok', 'partial', 'failed', 'skipped')][string]$State, [string]$Run = '', [int]$Views = 0,
          [string]$Why = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $o = [ordered]@{ state = $State; at = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    if ($Run) { $o.run = $Run }
    $o.views = $Views
    $w = [regex]::Replace([regex]::Replace("$Why", '[\x00-\x1F]', ' '), '\s+', ' ').Trim()
    if ($w.Length -gt 280) { $w = $w.Substring(0, 277).TrimEnd() + '...' }
    if ($w) { $o.why = $w }
    ConvertTo-Json -InputObject $o -Compress
}

function Invoke-SIDbInitSupportRead {
    <#
        THE JOB'S SIDE (caj-si-dbinit, as the SQL admin group): in -Database, the read identity's user (-ClientId), the helper's
        journal (verbatim), the thirteen views (each only when every base table it reads is there -- else left out, said, the next
        update tries again), the rights, then the read-back. -Sql: the job's seam { param($Database, $Query, $Params, $Mode) }.
        Needs the vendored helper loaded (PowerShell 7.2+). Returns @{ State (ok | partial | failed); Views (made); Lines; Why }.
        NEVER throws; changes nothing but the read schema, the two journal tables, the reader's user and its rights.
    #>
    param([Parameter(Mandatory)][scriptblock]$Sql, [Parameter(Mandatory)][string]$Database, [Parameter(Mandatory)][string]$ClientId, [AllowEmptyString()][string]$EngineClientId = '')
    $n = Get-SISupportReadNames
    $lines = New-Object System.Collections.Generic.List[string]
    $problems = New-Object System.Collections.Generic.List[string]
    $out = { param($st, $cnt, $why) [pscustomobject]@{ State = $st; Views = [int]$cnt; Lines = $lines.ToArray(); Why = [string]$why } }
    $rows = { param($q, $p) @(& $Sql $Database $q $(if ($p) { $p } else { @{} }) 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) }
    $get = { param($o, $k) if ($null -eq $o) { $null } elseif ($o -is [System.Collections.IDictionary]) { if ($o.Contains($k)) { $o[$k] } else { $null } } elseif ($o.PSObject.Properties[$k]) { $o.$k } else { $null } }
    $made = @()
    try {
        foreach ($f in 'Get-SupportQueryJournalSql', 'Get-SupportQueryOwnershipSql', 'Test-SupportQueryOwnership', 'Get-SupportQueryViewHash') {
            if (-not (Get-Command -Name $f -ErrorAction SilentlyContinue)) { return (& $out 'failed' 0 'the support-query helper is not loaded (PowerShell 7.2+ needed) -- nothing was changed') }
        }
        $schemaList = (@($n.DenySchemas) + @($n.BaseSchema) | Select-Object -Unique | ForEach-Object { "N'$_'" }) -join ', '
        $schemasThere = @(& $rows ("SELECT name AS Name FROM sys.schemas WHERE name IN ({0})" -f $schemaList) | ForEach-Object { [string](& $get $_ 'Name') })
        if ($schemasThere -notcontains $n.BaseSchema) {
            return (& $out 'failed' 0 ('the schema {0} is not there yet -- nothing was changed; the next update runs it again' -f $n.BaseSchema))
        }
        # 1. the user (no role)
        # the user and the rights batches wait at most 30 s for a lock (SET LOCK_TIMEOUT: each call of the job's seam is its own
        # connection, so it leads each batch; the CREATE VIEW / PROCEDURE batches must start with their CREATE and cannot carry it)
        $lockTimeout = "SET LOCK_TIMEOUT 30000;`n"
        $null = & $Sql $Database ($lockTimeout + (Get-SISupportReadUserSql -ClientId $ClientId)) @{} 'nonquery'
        $lines.Add(('support read: the read identity {0} has its database user (no role)' -f $n.Reader))
        # 2. the journal, verbatim (the read schema is made by it, owned by the base schema's owner)
        foreach ($b in @(Split-SISupportReadBatches -Script (Get-SupportQueryJournalSql -Product $n.Product -BaseSchema $n.BaseSchema -ReaderPrincipal $n.Reader))) {
            $null = & $Sql $Database $b @{} 'nonquery'
        }
        $lines.Add(('support read: the journal ({0}.{1}, its two ledger tables in {2}, the audit view {3}) as the helper ships it' -f $n.ReadSchema, $n.Procedure, $n.BaseSchema, $n.AuditView))
        # 3. the views whose base tables are there
        $there = @{}
        foreach ($r in @(& $rows (Get-SISupportReadSourcesSql))) { $there[[string](& $get $r 'Name')] = ([int](& $get $r 'There') -eq 1) }
        foreach ($v in @(Get-SISupportReadViews)) {
            $miss = @($v.Sources | Where-Object { -not $there[$_] })
            if ($miss.Count) { $lines.Add(('support read: the view {0} is left out for now -- {1} is not there yet; the next update makes it' -f $v.Name, ($miss -join ', '))); $problems.Add(('{0} waits for {1}' -f $v.Name, ($miss -join ', '))); continue }
            try { $null = & $Sql $Database $v.Text @{} 'nonquery'; $made += $v.Name }
            catch { $problems.Add(('{0}: {1}' -f $v.Name, ($_.Exception.Message -replace '\s+', ' '))); $lines.Add(('WARNING: support read: the view {0} could not be made: {1}' -f $v.Name, ($_.Exception.Message -replace '\s+', ' '))) }
        }
        # the views that exist now (made in this run or an earlier one) are the ones granted
        $existing = @(& $rows ("SELECT o.name AS Name FROM sys.objects AS o WHERE o.schema_id = SCHEMA_ID(N'{0}') AND o.type = 'V' AND o.name <> N'{1}'" -f $n.ReadSchema, $n.AuditView) | ForEach-Object { [string](& $get $_ 'Name') })
        $known = @(Get-SISupportReadViews | ForEach-Object { $_.Name })
        $grantViews = @($known | Where-Object { $existing -contains $_ })
        # 4. the rights
        $null = & $Sql $Database ($lockTimeout + (Get-SISupportReadGrantSql -Views $grantViews)) @{} 'nonquery'
        $lines.Add(('support read: {0} granted SELECT on {1} view(s), EXECUTE on the journal procedure, VIEW DEFINITION; DENY on SI''s schemas' -f $n.Reader, $grantViews.Count))
        # 5. THE READ-BACK
        $own = Get-SupportQueryOwnershipSql
        $pRead = @{ ReadSchema = $n.ReadSchema; BaseSchema = $n.BaseSchema }
        $objects = @(& $rows $own.Objects $pRead)
        $tables = @(& $rows $own.Tables @{ BaseSchema = $n.BaseSchema })
        $deps = @(& $rows $own.Dependencies @{ ReadSchema = $n.ReadSchema })
        $t = Test-SupportQueryOwnership -Product $n.Product -ReaderPrincipal $n.Reader -Rows $objects -TableRows $tables -DependencyRows $deps
        foreach ($e in @($t.Errors)) { $problems.Add(('journal / read schema: {0}' -f $e)) }
        # every view of the read schema is one of the ten (or the audit view), with exactly the text shipped here
        $byName = @{}; foreach ($v in @(Get-SISupportReadViews)) { $byName[$v.Name] = $v }
        foreach ($o in @($objects | Where-Object { [string](& $get $_ 'ObjectType') -match '^V' })) {
            $on = [string](& $get $o 'ObjectName')
            if ($on -ceq $n.AuditView) { continue }
            if (-not $byName.ContainsKey($on)) { $problems.Add(('the read schema holds a view SI does not ship: {0}' -f $on)); continue }
            if ((Get-SupportQueryViewHash -Definition ([string](& $get $o 'Definition'))) -cne (Get-SupportQueryViewHash -Definition $byName[$on].Text)) { $problems.Add(('the view {0} is not the text this release ships' -f $on)) }
        }
        # ownership chaining: every base schema the views read has the read schema's owner
        $owners = @{}; foreach ($r in @(& $rows (Get-SISupportReadSchemaOwnerSql))) { $owners[[string](& $get $r 'SchemaName')] = [string](& $get $r 'OwnerName') }
        foreach ($s in $n.ViewSchemas) { if ($owners[$s] -and $owners[$s] -cne $owners[$n.ReadSchema]) { $problems.Add(('the schema {0} is owned by {1}, the read schema by {2} -- the views could not read through the ownership chain' -f $s, $owners[$s], $owners[$n.ReadSchema])) } }
        # the ENGINE may not write the source of the job's install values and level (cfg.SupportQueryInstall)
        foreach ($x in @(Test-SISupportReadEngineDenies -Rows @(& $rows (Get-SISupportReadEngineDenySql -EngineClientId $EngineClientId)))) { $problems.Add($x) }
        # the reader's rights: exactly the approved list
        $have = @(& $rows (Get-SISupportReadPermissionSql) | ForEach-Object { [string](& $get $_ 'Item') })
        $pc = Test-SISupportReadPermissions -Have $have -Want (Get-SISupportReadExpectedPermissions -Views $grantViews -Schemas $schemasThere)
        foreach ($m in @($pc.Missing)) { $problems.Add(('the read identity lacks: {0}' -f $m)) }
        foreach ($x in @($pc.Extra)) { $problems.Add(('the read identity holds more than the approved list: {0}' -f $x)) }
        if ($pc.Ok) { $lines.Add(('read back: {0} holds exactly the approved rights ({1} items)' -f $n.Reader, @($have).Count)) }
        if ($t.Ok) { $lines.Add('read back: the journal, the audit view and the read schema are the helper''s, owned by the base schema''s owner') }
        $hard = @($problems | Where-Object { $_ -notmatch ' waits for ' })
        if ($hard.Count) { foreach ($p in $hard) { $lines.Add(('WARNING: support read: {0}' -f $p)) }; return (& $out 'failed' $made.Count (($hard | Select-Object -First 2) -join '; ')) }
        if ($problems.Count) { return (& $out 'partial' $grantViews.Count (($problems | Select-Object -First 2) -join '; ')) }
        & $out 'ok' $grantViews.Count ''
    } catch {
        $why = ([string]$_.Exception.Message -replace '\s+', ' ')
        $lines.Add(('WARNING: support read: not done ({0}) -- the next update runs it again' -f $why))
        & $out 'failed' $made.Count $why
    }
}
