#Requires -Version 5.1
<#
    SecurityInsight -- FINDINGS PER CI WITH THEIR LIFECYCLE, AND THE CI TREND (#464, V3-DATA-MODEL 2.8.2 / 2.8.3), set-based in
    the install database after the data sync stored the newest findings (sidata.CiFinding, from SI_Finding_CL -- Risk
    Analysis's findings, already DE-DUPLICATED per (CI, finding key): the same CVE from Defender vulnerability management,
    Exposure Graph and a scanner on one CI is ONE finding, every report that found it in si_detected_by, RA-Findings.ps1).

      LIFECYCLE   sidata.CiFindingState, one row per (owner, finding key) -- owner = the CI, or 'asset:<id>' when no CI holds
                  the finding: first detected, last seen, open | reopened | closed, close reason. A finding seen again after a
                  close is REOPENED (counted). A finding absent from SI_VulnSync_CloseAfterRuns (default 2) COMPLETE Risk
                  Analysis runs in a row closes: asset_retired (its CI is retired), no_longer_monitored (its CI is gone
                  from the database; while a CI is only not seen its findings stay open), left out by ... (the customer's own list or
                  rule leaves it out, SI-LeftOut.ps1), rekeyed (a finding under an asset key that this collection reports under a CI
                  instead -- proven by the stored findings: the CI's finding names the same asset id and finding key; a
                  change of key, not a fix; an empty CI id counts as none), report changed (#690 (34): a report that found it asks something else now -- its
                  query fingerprint, sidata.RaReportStatus QueryHash, differs from the one at the finding's last sighting, or
                  the report is no longer run -- so its absence says nothing about a fix; or it only said "not known" and was read since) or remediated. An INCOMPLETE run (or one whose completeness cannot be shown) changes
                  nothing -- unknown never closes (the vulnerability loop's rule, Test-SIVulnSnapshotComplete). The same
                  collection twice is processed once (sidata.CiBuildState FindingStateSnapshot).
      TREND       sidata.CiDaily of today: open findings by severity and the risk-factor count (the new columns; a database
                  the updater has not updated yet skips them); #495 the CI's lifecycle, internet exposure, services, the
                  criticality it inherits, its active relations and its overdue / exempted findings.
      HISTORY     #495 every finding opened, reopened or closed on a CI is a sidata.CiChange row (field 'finding').
      ONE MODEL   #494 the lifecycle row joined with what the other parts know of the finding (Get-SIDataFindingModelSql):
                  type and title, owner (the CI's most critical service's owner, else its CMDB owner, else its own owner),
                  the services it inherits, the SLA by severity (SI_Pro_FindingSla_<severity>Days) and the due date, the
                  exemption (reason, expiry), the close-loop ticket (vuln.VulnerabilityItem) and Excluded (#533: a disabled
                  asset left out by a setting -- kept as it was). Read through sidata.vCiFindingModel / vServiceFinding.
      RETENTION   sidata.CiChange older than SI_Pro_CiChangeRetentionDays (730), sidata.CiDaily older than
                  SI_Pro_CiDailyRetentionDays (400), closed lifecycle rows older than SI_Pro_FindingStateRetentionDays (365).

    Every statement is guarded: a database without the tables answers zeros, never an error. PS 5.1: no ?. / ??.
#>

# ---------------------------------------------------------------------------------------------------------------------
#  #1334 THE LIFECYCLE'S OWN CHANGE MARKS (owner 2026-11-23: no trigger -- the every-run update of LastSeen must cost nothing)
#  Every statement of this file that changes a column the key figures or the remediation tasks read (OwnerKey, FindingKey,
#  CiId, State, FirstDetected, ClosedAt, CloseReason) sets sidata.CiFindingState.ChangedAt in the same statement -- where the
#  column moves -- and a row that leaves (a DELETE, a key moved) is written to sidata.CiFindingStateGone by its OUTPUT. The
#  marks are written between /*M{*/ and /*}M*/: on a database that has the mark (the schema apply adds it) they are kept, on
#  one that does not yet they are taken out and the statement is exactly the one of before. A guard test
#  (SIv3-LifecycleChangeSignal) lists every write statement here that touches those columns and requires its mark.
# ---------------------------------------------------------------------------------------------------------------------
$script:SIDataLifecycleMarks = $false

function ConvertTo-SIDataLifecycleMarkText {
    <# PURE. -Sql with its marks kept (marks on: $script:SIDataLifecycleMarks) or taken out (off, the default). #>
    param([Parameter(Mandatory, Position = 0)][AllowEmptyString()][string]$Sql)
    if ($script:SIDataLifecycleMarks) { return $Sql.Replace('/*M{*/', '').Replace('/*}M*/', '') }
    [regex]::Replace($Sql, '/\*M\{\*/.*?/\*\}M\*/', '', [System.Text.RegularExpressions.RegexOptions]::Singleline)
}

function Set-SIDataLifecycleMarks {
    <# The marks on when this database has them (the column and the tombstone table), off otherwise. Answers the state. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    $on = $false
    try { $on = ([string](& $Invoke "SELECT CASE WHEN COL_LENGTH('sidata.CiFindingState', 'ChangedAt') IS NOT NULL AND OBJECT_ID('sidata.CiFindingStateGone') IS NOT NULL THEN 1 ELSE 0 END" @{} 'scalar') -eq '1') } catch { $on = $false }
    $script:SIDataLifecycleMarks = $on
    # the first run that writes the marks says so: the build from the changes trusts them only for what came after
    if ($on) { try { $null = & $Invoke "IF OBJECT_ID('sidata.CiBuildState') IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sidata.CiBuildState WHERE Name = N'LifecycleMarksSince') INSERT sidata.CiBuildState (Name, Value) VALUES (N'LifecycleMarksSince', CONVERT(nvarchar(30), SYSUTCDATETIME(), 127));" @{} 'nonquery' } catch { } }
    $on
}
function ConvertTo-SIDataFindingStateItems {
    <# PURE. The stored-finding items (Invoke-SIDataCiSync's) -> the lifecycle input: owner key, finding key, CI, severity, detectors. #>
    param([AllowEmptyCollection()][object[]]$Items = @())
    foreach ($f in $Items) {
        if ($null -eq $f) { continue }
        $key = [string]$f.FindingKey; if (-not $key) { continue }
        $ci = [string]$f.CiId; $aid = [string]$f.AssetId
        $owner = if ($ci) { $ci } elseif ($aid) { 'asset:' + $aid.ToLowerInvariant() } else { '' }
        if (-not $owner) { continue }
        [ordered]@{ OwnerKey = $owner; FindingKey = $key; CiId = $ci; Severity = [string]$f.Severity; DetectedBy = [string]$f.DetectedBy; ExemptionId = [string]$f.ExemptionId }
    }
}

function ConvertTo-SIDataFindingAliasItems {
    <#
        PURE. #464 -- the key changes the recommendation equivalence made: for every stored finding merged under a canonical
        key, one { o (owner); a (the provider's own key, the alias); c (the canonical key) } per alias. The lifecycle step
        carries an existing row under an alias onto the canonical key (Get-SIDataFindingStateSql -WithEquivalence).
    #>
    param([AllowEmptyCollection()][object[]]$Items = @())
    foreach ($f in $Items) {
        if ($null -eq $f) { continue }
        $key = [string](Get-SIItemValueOrNull $f 'FindingKey'); $al = [string](Get-SIItemValueOrNull $f 'Aliases')
        if (-not $key -or -not $al) { continue }
        $ci = [string](Get-SIItemValueOrNull $f 'CiId'); $aid = [string](Get-SIItemValueOrNull $f 'AssetId')
        $owner = if ($ci) { $ci } elseif ($aid) { 'asset:' + $aid.ToLowerInvariant() } else { '' }
        if (-not $owner) { continue }
        foreach ($a in ($al -split '\s*;\s*')) { if ($a -and $a -ne $key) { [ordered]@{ o = $owner; a = $a; c = $key } } }
    }
}

function Get-SIDataRetiredAssetApplySql {
    <#
        PURE. #1625 (3.1.86, SUP-2026-00964) THE RETIRED CI BEHIND AN ASSET KEY -- one OUTER APPLY, answering one column CiId (alias
        -Alias): for an owner key 'asset:<id>' (-Owner, a SQL expression) the CI that holds or held that asset id, when EVERY CI
        that does is RETIRED; NULL otherwise (a CI owner, an asset no CI ever held, or one a current CI holds). Risk Analysis
        matches a finding only to a CURRENT CI (RA-CiContext.ps1 Get-RACiSqlKeyedSql), so a deleted server's findings the source
        still lists arrive under the bare asset key; the finding lifecycle and the remediation tasks read this ONE resolution so
        those findings close as the CI's retirement (never as fixed, never as new open tasks). The same ids Risk Analysis
        matches by -- the id lower case, with and without SI's id prefixes, against the CI id (PK_Ci) and a linked object's id
        (IX_CiLink_Native): indexed seeks per asset owner, never a scan; a CI owner reads nothing.
    #>
    param([Parameter(Mandatory)][string]$Owner, [string]$Alias = 'ra')
    @"
OUTER APPLY (SELECT CASE WHEN MAX(CASE WHEN LOWER(LTRIM(RTRIM(ISNULL(m.Lifecycle, N'')))) = N'retired' THEN 0 ELSE 1 END) = 0 THEN MIN(m.CiId) END AS CiId
             FROM (SELECT LOWER(SUBSTRING($Owner, 7, 450)) AS a WHERE $Owner LIKE N'asset:%') AS a0
             CROSS APPLY (SELECT CASE WHEN a0.a LIKE N'eg:az:%' THEN SUBSTRING(a0.a, 7, 450) WHEN a0.a LIKE N'eg:dev:%' THEN SUBSTRING(a0.a, 8, 450)
                                      WHEN a0.a LIKE N'eg:%' THEN SUBSTRING(a0.a, 4, 450) WHEN a0.a LIKE N'az:%' THEN SUBSTRING(a0.a, 4, 450)
                                      WHEN a0.a LIKE N'mde:%' THEN SUBSTRING(a0.a, 5, 450) WHEN a0.a LIKE N'entra-user:%' THEN SUBSTRING(a0.a, 12, 450)
                                      WHEN a0.a LIKE N'entra-sp:%' THEN SUBSTRING(a0.a, 10, 450) WHEN a0.a LIKE N'entra-device:%' THEN SUBSTRING(a0.a, 14, 450)
                                      WHEN a0.a LIKE N'aad:%' THEN SUBSTRING(a0.a, 5, 450) ELSE a0.a END AS k) AS k0
             CROSS APPLY (VALUES (N''), (N'az:'), (N'eg:az:'), (N'eg:dev:'), (N'eg:'), (N'mde:'), (N'entra-user:'), (N'entra-sp:'), (N'entra-device:'), (N'aad:')) AS px (p)
             CROSS APPLY (SELECT c.CiId, c.Lifecycle FROM sidata.Ci AS c WHERE c.CiId = px.p + k0.k
                          UNION ALL
                          SELECT c.CiId, c.Lifecycle FROM sidata.CiLink AS l JOIN sidata.Ci AS c ON c.CiId = l.CiId WHERE l.NativeId = px.p + k0.k) AS m
             WHERE k0.k <> N'') AS $Alias
"@
}

function Get-SIDataFindingStateSql {
    <#
        The lifecycle step, ONE statement. @j = the newest collection's findings (ConvertTo-SIDataFindingStateItems), @snap = its
        collection time (ISO), @complete = 1 when the producing Risk Analysis run(s) were complete, @closeAfter = complete runs a
        finding must be absent to close. Answers one row: Opened, Seen, Reopened, Closed, Absent, Frozen, Skipped, Carried,
        Repaired. ONE result set, the last statement -- read it with Get-SIDataSeamRows (the seam answers its rows as one array).
        REPAIR -- a collection that was processed before (Skipped = 1) whose findings have no lifecycle record: the missing
        records are added (Repaired), first detected = that collection's time; nothing is counted absent or closed.
        #533 rule 4 -- -WithDisabledOwners: the statement also takes @disabledOwners, a JSON array of OWNER keys (CI id, or
        'asset:<id>') whose asset is disabled and left out by a setting (Get-SIDataFindingFrozenOwners). An open finding of
        such an owner that is absent is FROZEN: no absence counted, never closed (counted in Frozen); enabled again, the same
        row carries on. Without the switch the statement is exactly as before.
        #464 rule 4 -- -WithEquivalence: the statement also takes @equivalence (ConvertTo-SIDataFindingAliasItems): a lifecycle
        row still under a provider's own key that the recommendation equivalence now keys on a canonical id is CARRIED onto
        that key before anything else -- FirstDetected, LastSeen and the reopen count kept, several alias rows folded into
        one (the earliest first detection), never closed and reopened because the key changed (counted in Carried).
    #>
    # #639 -FromStage: the input is read from sidata.CiFindingLifecycleStage (staged in chunks, page by page: the findings as
    # Kind f, the equivalence's key changes as Kind a) instead of @j / @equivalence -- never the whole collection as ONE JSON
    # string in one parameter. Everything else in the statement is the same.
    # -WithFrozenReports (per report): the statement also takes @frozenReports, a JSON array of report names this run could
    # not complete (Resolve-SIReportScopedComplete) -- an absent finding one of them found is FROZEN (counted in Frozen).
    # -Ranged (2026-10-29, with -FromStage): the same statement for ONE OwnerKey range (@RangeLo / @RangeHi, its /*R:..*/
    # markers; Invoke-SIDataFindingStateRanged) -- every lifecycle row and staged finding of an owner is in its owner's range,
    # so each row ends exactly as in the one statement. Each range is its own transaction and writes its mark (the snapshot
    # and the last owner key done, sidata.CiBuildState) in it; only the LAST range moves FindingStateSnapshot. A range run
    # again for the same snapshot (a statement retried after its commit) writes nothing; an absence is counted only on a
    # row this snapshot has not touched yet (LastSnapshot < @t) -- a finding closes one run later at worst, never earlier.
    # -WithMdcNotUsed (3.1.85, framework TRUST-1 point 9): the statement also takes @mdcNotUsed, a JSON array of subscription ids
    # the newest collection found "Defender for Cloud not used" (Read-SIMdcNotUsedState). An absent open finding a Defender for
    # Cloud recommendations report found on an asset in one of them (an 'asset:/subscriptions/<id>/...' owner, or a CI with an
    # Azure link there) is FROZEN -- PER FINDING: every other finding of the same asset is counted and closes as usual.
    param([switch]$WithDisabledOwners, [switch]$WithEquivalence, [switch]$FromStage, [switch]$WithFrozenReports, [switch]$Ranged, [switch]$WithMdcNotUsed)
    $sql = @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
IF OBJECT_ID('sidata.CiFindingState') IS NULL
BEGIN
    SELECT 0 AS Opened, 0 AS Seen, 0 AS Reopened, 0 AS Closed, 0 AS Absent, 0 AS Frozen, 1 AS Skipped, N'no table' AS Note;
    RETURN;
END
DECLARE @t DATETIME2(3) = TRY_CONVERT(DATETIME2(3), @snap, 127);
DECLARE @last DATETIME2(3) = (SELECT TOP 1 TRY_CONVERT(DATETIME2(3), Value, 127) FROM sidata.CiBuildState WHERE Name = N'FindingStateSnapshot');
IF @t IS NULL OR (@last IS NOT NULL AND @t <= @last)
BEGIN
    -- REPAIR: the collection was processed before, yet a finding of it has no lifecycle record -- it gets one now (first
    -- detected = the collection's time). Only records are ADDED: nothing is counted absent, nothing is closed or reopened.
    DECLARE @missing INT = 0;
    IF @t IS NOT NULL AND @t = @last
    BEGIN
        INSERT sidata.CiFindingState (OwnerKey, FindingKey, CiId, State, FirstDetected, LastSeen, LastSnapshot, AbsentRuns, Severity, DetectedBy, ExemptionId/*M{*/, ChangedAt/*}M*/)
        SELECT LEFT(x.OwnerKey, 450), LEFT(x.FindingKey, 256), NULLIF(MAX(x.CiId), N''), N'open', @t, @t, @t, 0, MAX(x.Severity), LEFT(MAX(x.DetectedBy), 2000), NULLIF(MAX(x.ExemptionId), N'')/*M{*/, SYSUTCDATETIME()/*}M*/
        FROM OPENJSON(@j) WITH (OwnerKey NVARCHAR(MAX), FindingKey NVARCHAR(MAX), CiId NVARCHAR(64), Severity NVARCHAR(16), DetectedBy NVARCHAR(MAX), ExemptionId NVARCHAR(64)) x
        WHERE x.OwnerKey IS NOT NULL AND x.FindingKey IS NOT NULL/*R:x.OwnerKey*/
          AND NOT EXISTS (SELECT 1 FROM sidata.CiFindingState s WHERE s.OwnerKey = LEFT(x.OwnerKey, 450) AND s.FindingKey = LEFT(x.FindingKey, 256))
        GROUP BY LEFT(x.OwnerKey, 450), LEFT(x.FindingKey, 256);
        SET @missing = @@ROWCOUNT;
    END
    SELECT 0 AS Opened, 0 AS Seen, 0 AS Reopened, 0 AS Closed, 0 AS Absent, 0 AS Frozen, 1 AS Skipped, N'collection already processed' AS Note, 0 AS Carried, @missing AS Repaired;
    RETURN;
END
DECLARE @after INT = TRY_CONVERT(INT, @closeAfter); IF @after IS NULL OR @after < 1 SET @after = 2;/*RSKIP*/
-- the collection's findings: a #temp table (it has statistics -- the table variable this was planned every join below as
-- one row, at a large install 1.47 million), keyed as before; in the database's collation, as the table variable was
IF OBJECT_ID('tempdb..#lcf') IS NOT NULL DROP TABLE #lcf;
CREATE TABLE #lcf (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL, FindingKey NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, CiId NVARCHAR(64) COLLATE DATABASE_DEFAULT,
    Severity NVARCHAR(16) COLLATE DATABASE_DEFAULT, DetectedBy NVARCHAR(2000) COLLATE DATABASE_DEFAULT, ExemptionId NVARCHAR(64) COLLATE DATABASE_DEFAULT,
    PRIMARY KEY (OwnerKey, FindingKey));
-- an empty CI id is NO CI id: '' is not NULL, and a finding no CI holds kept '' as its CI and closed as 'no longer
-- monitored' (no CI row has the id '') instead of with its real reason
INSERT #lcf SELECT LEFT(x.OwnerKey, 450), LEFT(x.FindingKey, 256), NULLIF(MAX(x.CiId), N''), MAX(x.Severity), LEFT(MAX(x.DetectedBy), 2000), MAX(x.ExemptionId)
FROM OPENJSON(@j) WITH (OwnerKey NVARCHAR(MAX), FindingKey NVARCHAR(MAX), CiId NVARCHAR(64), Severity NVARCHAR(16), DetectedBy NVARCHAR(MAX), ExemptionId NVARCHAR(64)) x
WHERE x.OwnerKey IS NOT NULL AND x.FindingKey IS NOT NULL/*R:x.OwnerKey*/
GROUP BY LEFT(x.OwnerKey, 450), LEFT(x.FindingKey, 256);
DECLARE @opened INT = 0, @seen INT = 0, @reopened INT = 0, @closed INT = 0, @absent INT = 0, @frozen INT = 0;
DECLARE @fz TABLE (OwnerKey NVARCHAR(450) NOT NULL PRIMARY KEY);
/*SI_DISABLED_OWNERS*/
-- per report: the reports this run could not complete -- an absent finding one of them found (or one that names no report)
-- is FROZEN like a left-out asset's: no absence counted, never closed
DECLARE @fr TABLE (Name NVARCHAR(256) NOT NULL PRIMARY KEY);
/*SI_FROZEN_REPORTS*/
DECLARE @carried INT = 0;
-- #690 (34) REPORT CHANGED: per LastSeen of an open finding, the reports whose query fingerprint (sidata.RaReportStatus
-- QueryHash) at this collection differs from the one recorded at the latest earlier collection up to that LastSeen -- or
-- that are not in this collection at all while it recorded fingerprints (the report was removed). An absent finding one of
-- them found closes as 'report changed', never 'remediated'. Unknown (no fingerprint on either side) = as before.
-- #692 A STRUCTURE-ONLY CHANGE IS NOT A CHANGE: a report whose fingerprint now CARRIES the one at the finding's last
-- sighting (sidata.RaReportStatus QueryHashCarry -- the fingerprint it had before a declared structure-only change, the
-- owner's one-time change of 2026-10-19) asks the same as before: its findings keep their history and close only as they
-- would have. A database without the column reads as before.
DECLARE @rc TABLE (Seen DATETIME2(3) NOT NULL, Name NVARCHAR(256) NOT NULL, PRIMARY KEY (Seen, Name));
DECLARE @rcCarry NVARCHAR(200) = CASE WHEN COL_LENGTH('sidata.RaReportStatus', 'QueryHashCarry') IS NOT NULL THEN N'MAX(r.QueryHashCarry)' ELSE N'CAST(NULL AS NVARCHAR(400))' END;
-- 3.1.66 (moved on purpose 2026-12-01: owner 'are there more findings that kills time unneccassary'): the fingerprint each
-- report had at a sighting is read from its SEGMENTS (#rcs: a run of the same fingerprint, cut where it changes or where
-- 400 days pass without a row -- Get-SIDataReportChangeSegmentSql), computed once (once per run in ranges: @rcSeg), never
-- a sort of every earlier row per distinct sighting -- the same reports, the same sightings.
IF OBJECT_ID('tempdb..#rcs') IS NOT NULL DROP TABLE #rcs;
CREATE TABLE #rcs (ReportName NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, FromTime DATETIME2(3) NOT NULL, LastTime DATETIME2(3) NOT NULL,
    NextFrom DATETIME2(3) NULL, QueryHash NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL);
DECLARE @rcSql NVARCHAR(MAX) = N'
;WITH seen AS (SELECT DISTINCT s.LastSeen AS Seen FROM sidata.CiFindingState s WHERE s.State <> N''closed'' AND s.LastSeen < @t/*R:s.OwnerKey*/),
cur AS (SELECT r.ReportName, MAX(r.QueryHash) AS H, ' + @rcCarry + N' AS C FROM sidata.RaReportStatus r
        WHERE r.Grain = N''Detailed'' AND r.CollectionTime BETWEEN DATEADD(second, -5, @t) AND DATEADD(second, 5, @t) GROUP BY r.ReportName),
prev AS (SELECT x.Seen, g.ReportName, g.QueryHash FROM seen x
         JOIN #rcs g ON g.FromTime <= DATEADD(second, 5, x.Seen) AND (g.NextFrom IS NULL OR g.NextFrom > DATEADD(second, 5, x.Seen))
                    AND g.LastTime >= DATEADD(day, -400, x.Seen))
SELECT DISTINCT p.Seen, LEFT(p.ReportName, 256) FROM prev p LEFT JOIN cur c ON c.ReportName = p.ReportName
WHERE (c.ReportName IS NOT NULL AND c.H IS NOT NULL AND c.H <> p.QueryHash
       AND NOT (c.C IS NOT NULL AND CHARINDEX(N'';'' + p.QueryHash + N'';'', N'';'' + REPLACE(c.C, N'' '', N'''') + N'';'') > 0))
   OR (c.ReportName IS NULL AND EXISTS (SELECT 1 FROM cur WHERE cur.H IS NOT NULL));';
IF @complete = N'1' AND OBJECT_ID('sidata.RaReportStatus') IS NOT NULL AND COL_LENGTH('sidata.RaReportStatus', 'QueryHash') IS NOT NULL
BEGIN
/*SI_RC_SEGMENTS*/
    INSERT @rc EXEC sp_executesql @rcSql, N'@t DATETIME2(3)/*RPL*/', @t = @t/*RPV*/;
END
/*SI_EQUIVALENCE_DECL*/
-- #1625 (3.1.86) AN ASSET KEY WHOSE ASSET A RETIRED CI HOLDS (or held) IS THAT CI'S: Risk Analysis matches only current CIs, so a
-- deleted server's findings the source still lists arrive under 'asset:<id>' (no CI). Such an owner (Get-SIDataRetiredAssetApplySql:
-- every CI holding that id is retired) -- its findings of this collection, and its open lifecycle rows -- is given that CI below:
-- its findings are closed as the CI's retirement (asset_retired / asset deleted in <source>), never seen, opened or reopened, and
-- never closed as remediated (absence is never a fix). An asset key no CI ever held stays as it was.
DECLARE @reta TABLE (OwnerKey NVARCHAR(450) NOT NULL PRIMARY KEY, CiId NVARCHAR(64) NOT NULL);
IF OBJECT_ID('sidata.Ci') IS NOT NULL AND OBJECT_ID('sidata.CiLink') IS NOT NULL
    INSERT @reta (OwnerKey, CiId)
    SELECT o.OwnerKey, ra.CiId
    FROM (SELECT f.OwnerKey FROM #lcf f WHERE f.OwnerKey LIKE N'asset:%' AND f.CiId IS NULL
          UNION SELECT s.OwnerKey FROM sidata.CiFindingState s WHERE s.OwnerKey LIKE N'asset:%' AND s.State <> N'closed' AND NULLIF(s.CiId, N'') IS NULL/*R:s.OwnerKey*/) o
    /*SI_RETIRED_ASSET_APPLY*/
    WHERE ra.CiId IS NOT NULL;
UPDATE f SET CiId = a.CiId FROM #lcf f JOIN @reta a ON a.OwnerKey = f.OwnerKey WHERE f.CiId IS NULL;
-- #406 OWNER DECISION 2026-10-19 ("Close as asset retired"): the CIs SecurityInsight has RETIRED (sidata.Ci Lifecycle). A
-- finding on such a CI is closed as 'asset_retired' -- also one this collection still reports -- and is neither seen nor
-- reopened while the CI stays retired. A CI that is active again (reactivated) reopens its still-reported findings as usual,
-- the history says 'asset reactivated'.
-- #1057 a CI retired on a PROOF OF DELETION closes its findings as 'asset deleted in <source>' (Why) -- never as fixed
DECLARE @ret TABLE (CiId NVARCHAR(64) NOT NULL PRIMARY KEY, Why NVARCHAR(32) NULL);
IF OBJECT_ID('sidata.Ci') IS NOT NULL INSERT @ret (CiId, Why)
    SELECT c.CiId, CASE WHEN ISJSON(c.DocJson) = 1 THEN CASE WHEN JSON_VALUE(c.DocJson, '$.si_lifecycle_reason') LIKE N'retired at once: deleted in Entra ID%' THEN N'asset deleted in Entra ID'
                                                             WHEN JSON_VALUE(c.DocJson, '$.si_lifecycle_reason') LIKE N'retired at once: deleted in Azure%' THEN N'asset deleted in Azure'
                                                             WHEN JSON_VALUE(c.DocJson, '$.si_lifecycle_reason') LIKE N'retired at once: deleted in Intune%' THEN N'asset deleted in Intune' END END
    FROM sidata.Ci c WHERE c.Lifecycle = N'retired';
-- 2026-11-09 A REPLACED DEVICE RECORD IS NOT A FIX: the CIs that carry a not_seen / gone record of a provider they have a
-- current (active / frozen) record of -- Risk Analysis left the old record's findings out (RA-CiKql.ps1), so an absent
-- finding there closes as 'report changed', never 'remediated' (SI-VulnDesired.ps1 Get-SIVulnReplacedRecordKeysSql, the same rule)
DECLARE @rpl TABLE (CiId NVARCHAR(64) NOT NULL PRIMARY KEY);
IF OBJECT_ID('sidata.CiLink') IS NOT NULL AND COL_LENGTH('sidata.CiLink', 'State') IS NOT NULL
    INSERT @rpl (CiId) SELECT DISTINCT o.CiId FROM sidata.CiLink AS o
    WHERE o.RecordType <> N'child_resource' AND ((o.State IN (N'not_seen', N'gone')
      AND EXISTS (SELECT 1 FROM sidata.CiLink AS c WHERE c.CiId = o.CiId AND c.Provider = o.Provider AND c.State IN (N'active', N'frozen')))
      -- a CI that stays active because another source still sees it, while Entra ID lists its user as deleted: a finding only
      -- the deleted user's record carried leaves the report -- not a fix either
      OR (o.State = N'gone' AND o.Provider = N'entra' AND o.RecordType = N'user'));
DECLARE @reo TABLE (OwnerKey NVARCHAR(450) NOT NULL, FindingKey NVARCHAR(256) NOT NULL, WasReason NVARCHAR(64) NULL, PRIMARY KEY (OwnerKey, FindingKey));
DECLARE @retiredClosed INT = 0, @rekeyed INT = 0;
-- REKEYED: an open finding under an asset key ('asset:<id>', no CI) that this collection reports under a CI instead -- the
-- stored finding (sidata.CiFinding) of that CI names the same asset id and the same finding key, and the CI's finding is in
-- this collection. Its absence under the old key is a change of key, not a fix: it closes (after the usual absences) as
-- 'rekeyed', while the CI's own record carries on. Only what the stored findings PROVE; anything else closes as before.
IF OBJECT_ID('tempdb..#rk') IS NOT NULL DROP TABLE #rk;
CREATE TABLE #rk (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL, FindingKey NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, PRIMARY KEY (OwnerKey, FindingKey));
IF @complete = N'1' AND OBJECT_ID('sidata.CiFinding') IS NOT NULL
    INSERT #rk (OwnerKey, FindingKey)
    SELECT DISTINCT s.OwnerKey, s.FindingKey
    FROM sidata.CiFindingState s
    JOIN sidata.CiFinding cf ON cf.FindingKey = s.FindingKey AND NULLIF(cf.CiId, N'') IS NOT NULL AND NULLIF(cf.AssetId, N'') IS NOT NULL
                            AND N'asset:' + LOWER(cf.AssetId) = s.OwnerKey
    JOIN #lcf f ON f.OwnerKey = cf.CiId AND f.FindingKey = cf.FindingKey
    WHERE s.State <> N'closed' AND s.OwnerKey LIKE N'asset:%' AND NULLIF(s.CiId, N'') IS NULL/*R:s.OwnerKey*/
      AND NOT EXISTS (SELECT 1 FROM #lcf x WHERE x.OwnerKey = s.OwnerKey AND x.FindingKey = s.FindingKey);
-- THE SAME PROOF BY THE CI'S OWN LINKS: a finding that has its CI does not keep the asset id (sidata.CiFinding.AssetId is empty,
-- and holds 400 characters at most), but the CI is linked to that id -- with and without SI's id prefixes
IF @complete = N'1' AND OBJECT_ID('sidata.CiLink') IS NOT NULL AND OBJECT_ID('sidata.CiRecord') IS NOT NULL
BEGIN
    INSERT #rk (OwnerKey, FindingKey)
    SELECT DISTINCT s.OwnerKey, s.FindingKey
    FROM sidata.CiFindingState s
    CROSS APPLY (SELECT LOWER(SUBSTRING(s.OwnerKey, 7, 450)) AS a) a0
    CROSS APPLY (VALUES (a0.a), (CASE WHEN CHARINDEX(N':', a0.a) > 0 THEN SUBSTRING(a0.a, CHARINDEX(N':', a0.a) + 1, 450) END),
                        (CASE WHEN a0.a LIKE N'eg:az:%' THEN SUBSTRING(a0.a, 7, 450) WHEN a0.a LIKE N'eg:dev:%' THEN SUBSTRING(a0.a, 8, 450) END)) k (Id)
    JOIN sidata.CiLink l ON l.NativeId = k.Id
    JOIN #lcf f ON f.OwnerKey = l.CiId AND f.FindingKey = s.FindingKey
    WHERE s.State <> N'closed' AND s.OwnerKey LIKE N'asset:%' AND LEN(s.OwnerKey) < 450 AND NULLIF(s.CiId, N'') IS NULL AND k.Id <> N''/*R:s.OwnerKey*/
      AND NOT EXISTS (SELECT 1 FROM #lcf x WHERE x.OwnerKey = s.OwnerKey AND x.FindingKey = s.FindingKey)
      AND NOT EXISTS (SELECT 1 FROM #rk r WHERE r.OwnerKey = s.OwnerKey AND r.FindingKey = s.FindingKey);
    -- an owner key of 406 characters (a stored finding keeps 400 of its asset id) or 450 is the beginning of a longer id: the link holds that id, or its fingerprint
    -- (SI-RecordSql.ps1 Get-SIRecordStoredKey) and the record's document the whole one (looked for only when there is such a key)
    IF EXISTS (SELECT 1 FROM sidata.CiFindingState s WHERE s.State <> N'closed' AND s.OwnerKey LIKE N'asset:%' AND LEN(s.OwnerKey) IN (406, 450)/*R:s.OwnerKey*/)
    INSERT #rk (OwnerKey, FindingKey)
    SELECT DISTINCT s.OwnerKey, s.FindingKey
    FROM sidata.CiFindingState s
    CROSS APPLY (SELECT LOWER(SUBSTRING(s.OwnerKey, 7, 450)) AS a) a0
    CROSS APPLY (SELECT CASE WHEN a0.a LIKE N'eg:az:%' THEN SUBSTRING(a0.a, 7, 450) WHEN a0.a LIKE N'az:%' THEN SUBSTRING(a0.a, 4, 450) ELSE a0.a END AS Id) k
    JOIN sidata.CiLink l ON l.NativeId LIKE N'sha256:%' OR (l.NativeId >= k.Id AND LEFT(l.NativeId, LEN(k.Id)) = k.Id)
    JOIN #lcf f ON f.OwnerKey = l.CiId AND f.FindingKey = s.FindingKey
    LEFT JOIN sidata.CiRecord r ON l.NativeId LIKE N'sha256:%' AND r.RecordKey = l.Provider + N':' + l.NativeId
    CROSS APPLY (SELECT CASE WHEN l.NativeId NOT LIKE N'sha256:%' THEN LOWER(l.NativeId) WHEN ISJSON(r.DocJson) = 1 THEN LOWER(JSON_VALUE(r.DocJson, '$.si_record_key')) END AS Id) w
    WHERE s.State <> N'closed' AND s.OwnerKey LIKE N'asset:%' AND LEN(s.OwnerKey) IN (406, 450) AND NULLIF(s.CiId, N'') IS NULL/*R:s.OwnerKey*/
      AND LEFT(CASE WHEN l.NativeId LIKE N'sha256:%' THEN SUBSTRING(w.Id, CHARINDEX(N':', w.Id) + 1, 4000) ELSE w.Id END, LEN(k.Id)) = k.Id
      AND NOT EXISTS (SELECT 1 FROM #lcf x WHERE x.OwnerKey = s.OwnerKey AND x.FindingKey = s.FindingKey)
      AND NOT EXISTS (SELECT 1 FROM #rk y WHERE y.OwnerKey = s.OwnerKey AND y.FindingKey = s.FindingKey);
END
-- A SPLIT IS NOT A FIX: an open finding on a CI that was split, last seen before the split and absent since, moved with its
-- record to the CI that was split off -- 'rekeyed', never 'remediated'. A finding seen after the split stays that CI's own.
IF @complete = N'1' AND OBJECT_ID('sidata.CiSplit') IS NOT NULL
    INSERT #rk (OwnerKey, FindingKey)
    SELECT DISTINCT s.OwnerKey, s.FindingKey
    FROM sidata.CiFindingState s
    JOIN (SELECT FromCiId, MAX(SplitAt) AS SplitAt FROM sidata.CiSplit GROUP BY FromCiId) sp ON sp.FromCiId = s.CiId
    WHERE s.State <> N'closed' AND s.LastSeen <= sp.SplitAt/*R:s.OwnerKey*/
      AND NOT EXISTS (SELECT 1 FROM #lcf x WHERE x.OwnerKey = s.OwnerKey AND x.FindingKey = s.FindingKey)
      AND NOT EXISTS (SELECT 1 FROM #rk k WHERE k.OwnerKey = s.OwnerKey AND k.FindingKey = s.FindingKey);
-- THE SAME WEAKNESS UNDER ITS OTHER KEY: two reports found it and one of them was stored as proof on the other's finding
-- (sidata.FindingEvidence of the collection it was last seen in). When this collection still holds the one that was proof, the
-- weakness is still there -- 'rekeyed', never 'remediated'. Only the findings that would close now are looked up.
IF @complete = N'1' AND OBJECT_ID('sidata.FindingEvidence') IS NOT NULL AND OBJECT_ID('sidata.Collection') IS NOT NULL
    INSERT #rk (OwnerKey, FindingKey)
    SELECT DISTINCT s.OwnerKey, s.FindingKey
    FROM sidata.CiFindingState s
    JOIN sidata.Collection k ON k.CollectionTime BETWEEN DATEADD(second, -5, s.LastSeen) AND DATEADD(second, 5, s.LastSeen)
    JOIN sidata.FindingEvidence e ON e.CollectionId = k.CollectionId AND e.CanonicalKey = CONCAT(s.CiId, N'|', s.FindingKey)
    JOIN #lcf f ON f.OwnerKey = s.OwnerKey AND f.FindingKey = SUBSTRING(e.OwnKey, LEN(s.CiId) + 2, 256)
    WHERE s.State <> N'closed' AND NULLIF(s.CiId, N'') IS NOT NULL AND s.AbsentRuns + 1 >= @after/*R:s.OwnerKey*/
      AND NOT EXISTS (SELECT 1 FROM #lcf x WHERE x.OwnerKey = s.OwnerKey AND x.FindingKey = s.FindingKey)
      AND NOT EXISTS (SELECT 1 FROM #rk r WHERE r.OwnerKey = s.OwnerKey AND r.FindingKey = s.FindingKey);
-- HANDED TO ANOTHER REPORT IS NOT A FIX: the graph report (its findings are named by their title) leaves out what the Defender
-- report tells (RA-ReportHandoff.ps1). When this collection holds the same advice, by title, on the same asset from the Defender
-- report, it still stands -- 'rekeyed', never 'remediated'. Only the findings that would close now are looked up.
IF @complete = N'1' AND OBJECT_ID('sidata.CiFinding') IS NOT NULL
    INSERT #rk (OwnerKey, FindingKey)
    SELECT DISTINCT s.OwnerKey, s.FindingKey
    FROM sidata.CiFindingState s
    JOIN #lcf f ON f.OwnerKey = s.OwnerKey AND f.DetectedBy LIKE N'%Azure[_]DefenderRecommendations%'
    JOIN sidata.CiFinding cf ON cf.CiId = f.CiId AND cf.FindingKey = f.FindingKey AND LEFT(LOWER(LTRIM(RTRIM(cf.Title))), 256) = s.FindingKey
    WHERE s.State <> N'closed' AND s.DetectedBy LIKE N'%Azure[_]Recommendations%' AND s.AbsentRuns + 1 >= @after/*R:s.OwnerKey*/
      AND NOT EXISTS (SELECT 1 FROM #lcf x WHERE x.OwnerKey = s.OwnerKey AND x.FindingKey = s.FindingKey)
      AND NOT EXISTS (SELECT 1 FROM #rk r WHERE r.OwnerKey = s.OwnerKey AND r.FindingKey = s.FindingKey);
-- LEFT OUT IS NOT SOLVED: what the customer's own list or rule left out of the report that found it (sidata.RaLeftOut, written by
-- Risk Analysis) closes as 'left out by ...', never as 'remediated'. Only the findings that would close now are looked up.
IF OBJECT_ID('tempdb..#lo') IS NOT NULL DROP TABLE #lo;
CREATE TABLE #lo (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL, FindingKey NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, LeftOutBy NVARCHAR(100) COLLATE DATABASE_DEFAULT NOT NULL, PRIMARY KEY (OwnerKey, FindingKey));
IF @complete = N'1' AND OBJECT_ID('sidata.RaLeftOut') IS NOT NULL
    INSERT #lo (OwnerKey, FindingKey, LeftOutBy)
    SELECT s.OwnerKey, s.FindingKey, MIN(l.LeftOutBy)
    FROM sidata.CiFindingState s
    JOIN sidata.RaLeftOut l ON l.FindingKey = s.FindingKey AND l.CiId IN (N'', ISNULL(s.CiId, N''))
         AND CHARINDEX(N';' + REPLACE(l.ReportName, N' ', N'') + N';', N';' + REPLACE(ISNULL(s.DetectedBy, N''), N' ', N'') + N';') > 0
    WHERE s.State <> N'closed' AND s.AbsentRuns + 1 >= @after/*R:s.OwnerKey*/
      AND NOT EXISTS (SELECT 1 FROM #lcf x WHERE x.OwnerKey = s.OwnerKey AND x.FindingKey = s.FindingKey)
    GROUP BY s.OwnerKey, s.FindingKey;
-- a setting that filters the report names no finding: one last seen before the setting got this value, and gone since, may be left out by it
-- (whether it is, the report can't say: the words on the finding say both). Not when another report found it too, one whose filters did
-- not change: that one would still have it, so it is really gone
IF @complete = N'1' AND OBJECT_ID('sidata.RaLeftOut') IS NOT NULL
    INSERT #lo (OwnerKey, FindingKey, LeftOutBy)
    SELECT s.OwnerKey, s.FindingKey, MIN(l.LeftOutBy)
    FROM sidata.CiFindingState s
    JOIN sidata.RaLeftOut l ON l.FindingKey LIKE N'*setting %' AND l.LeftOutBy NOT LIKE N'%(off)' AND s.LastSeen < l.CollectionTime
         AND CHARINDEX(N';' + REPLACE(l.ReportName, N' ', N'') + N';', N';' + REPLACE(ISNULL(s.DetectedBy, N''), N' ', N'') + N';') > 0
    WHERE s.State <> N'closed' AND s.AbsentRuns + 1 >= @after/*R:s.OwnerKey*/
      AND NOT EXISTS (SELECT 1 FROM #lcf x WHERE x.OwnerKey = s.OwnerKey AND x.FindingKey = s.FindingKey)
      AND NOT EXISTS (SELECT 1 FROM #lo o WHERE o.OwnerKey = s.OwnerKey AND o.FindingKey = s.FindingKey)
      AND NOT EXISTS (SELECT 1 FROM STRING_SPLIT(REPLACE(REPLACE(ISNULL(s.DetectedBy, N''), N' ', N''), N',', N';'), N';') d WHERE d.value <> N''
                      AND NOT EXISTS (SELECT 1 FROM sidata.RaLeftOut n WHERE n.FindingKey LIKE N'*setting %' AND n.LeftOutBy NOT LIKE N'%(off)' AND s.LastSeen < n.CollectionTime AND REPLACE(n.ReportName, N' ', N'') = d.value COLLATE DATABASE_DEFAULT))
    GROUP BY s.OwnerKey, s.FindingKey;
-- a tag on the asset, the list of excluded assets, or an exclusion in Defender leaves out the whole asset: none of its findings is solved by that.
-- Asked at EVERY absence, not only at the one that closes: a night in which it is not known ('?') is no answer, so it never counts as an
-- absence, and a finding that waited closes after the usual number of runs, counted from the first one that knew
IF OBJECT_ID('tempdb..#loa') IS NOT NULL DROP TABLE #loa;
IF OBJECT_ID('tempdb..#loh') IS NOT NULL DROP TABLE #loh;
IF OBJECT_ID('tempdb..#lon') IS NOT NULL DROP TABLE #lon;
CREATE TABLE #lon (CiId NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL, Rep NVARCHAR(MAX) COLLATE DATABASE_DEFAULT NOT NULL);
CREATE TABLE #loa (N INT IDENTITY(1, 1) NOT NULL PRIMARY KEY, OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL, FindingKey NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL,
                   CiId NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL, Rep NVARCHAR(MAX) COLLATE DATABASE_DEFAULT NOT NULL);
IF @complete = N'1'
    INSERT #loa (OwnerKey, FindingKey, CiId, Rep)
    SELECT s.OwnerKey, s.FindingKey, s.CiId, N';' + REPLACE(ISNULL(s.DetectedBy, N''), N' ', N'') + N';'
    FROM sidata.CiFindingState s
    WHERE s.State <> N'closed' AND NULLIF(s.CiId, N'') IS NOT NULL/*R:s.OwnerKey*/
      AND NOT EXISTS (SELECT 1 FROM #lcf x WHERE x.OwnerKey = s.OwnerKey AND x.FindingKey = s.FindingKey)
      -- (a report without its whole result, and an asset that is not seen now, are held below)
      AND NOT EXISTS (SELECT 1 FROM @fr r WHERE s.DetectedBy IS NULL OR s.DetectedBy = N'' OR CHARINDEX(N';' + REPLACE(r.Name, N' ', N'') + N';', N';' + REPLACE(s.DetectedBy, N' ', N'') + N';') > 0)
      AND NOT EXISTS (SELECT 1 FROM sidata.Ci c WHERE c.CiId = s.CiId AND c.Lifecycle = N'not_seen')
      AND NOT EXISTS (SELECT 1 FROM #lo o WHERE o.OwnerKey = s.OwnerKey AND o.FindingKey = s.FindingKey);
INSERT #lon (CiId, Rep) SELECT DISTINCT f.CiId, N';' + REPLACE(ISNULL(f.DetectedBy, N''), N' ', N'') + N';' FROM #lcf f WHERE f.CiId IN (SELECT a.CiId FROM #loa a);
/*SI_LEFTOUT_ASSET*/
-- ('?' = not known whether Defender excludes the computer: that finding stays as it is)
INSERT #lo (OwnerKey, FindingKey, LeftOutBy) SELECT a.OwnerKey, a.FindingKey, MIN(h.LeftOutBy) FROM #loh h JOIN #loa a ON a.N = h.N GROUP BY a.OwnerKey, a.FindingKey;
-- the findings that would close now and only said "not known" (SI-LeftOut.ps1): read since then is not solved
IF OBJECT_ID('tempdb..#nra') IS NOT NULL DROP TABLE #nra;
IF OBJECT_ID('tempdb..#nrh') IS NOT NULL DROP TABLE #nrh;
CREATE TABLE #nra (N INT NOT NULL, OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL, FindingKey NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL);
INSERT #nra (N, OwnerKey, FindingKey) SELECT a.N, a.OwnerKey, a.FindingKey FROM #loa a JOIN sidata.CiFindingState s ON s.OwnerKey = a.OwnerKey AND s.FindingKey = a.FindingKey
WHERE (a.OwnerKey = a.CiId OR a.OwnerKey LIKE N'asset:%') AND s.AbsentRuns + 1 >= @after;
-- and those whose owner is no CI of ours (not in #loa, which is about the CI: their numbers go below zero)
IF @complete = N'1'
    INSERT #nra (N, OwnerKey, FindingKey)
    SELECT -CONVERT(INT, ROW_NUMBER() OVER (ORDER BY s.OwnerKey, s.FindingKey)), s.OwnerKey, s.FindingKey
    FROM sidata.CiFindingState s
    WHERE s.State <> N'closed' AND s.OwnerKey LIKE N'asset:%' AND NULLIF(s.CiId, N'') IS NULL AND s.AbsentRuns + 1 >= @after/*R:s.OwnerKey*/
      AND NOT EXISTS (SELECT 1 FROM #lcf x WHERE x.OwnerKey = s.OwnerKey AND x.FindingKey = s.FindingKey)
      AND NOT EXISTS (SELECT 1 FROM #rk r WHERE r.OwnerKey = s.OwnerKey AND r.FindingKey = s.FindingKey)
      AND NOT EXISTS (SELECT 1 FROM #lo o WHERE o.OwnerKey = s.OwnerKey AND o.FindingKey = s.FindingKey);
/*SI_NOT_READ*/
IF OBJECT_ID('tempdb..#nrf') IS NOT NULL DROP TABLE #nrf;
SELECT a.OwnerKey, a.FindingKey INTO #nrf FROM #nrh h JOIN #nra a ON a.N = h.N;
DROP TABLE #loa; DROP TABLE #lon; DROP TABLE #loh; DROP TABLE #nra; DROP TABLE #nrh;
BEGIN TRANSACTION;
/*SI_EQUIVALENCE*/
-- SEEN AGAIN, in two parts (the end state is the one update of before): the times this collection moves, on every finding
-- seen again; the finding's own values (CI, severity, detectors, exemption) only where one of them differs -- told apart
-- exactly (binary, with the length: a change of case or of a trailing space is a change)
UPDATE s SET LastSeen = @t, LastSnapshot = @t, AbsentRuns = 0
FROM sidata.CiFindingState s JOIN #lcf f ON f.OwnerKey = s.OwnerKey AND f.FindingKey = s.FindingKey
WHERE s.State <> N'closed' AND NOT EXISTS (SELECT 1 FROM @ret r WHERE r.CiId = ISNULL(NULLIF(f.CiId, N''), s.CiId));
SET @seen = @@ROWCOUNT;
UPDATE s SET CiId = ISNULL(f.CiId, s.CiId), Severity = f.Severity, DetectedBy = f.DetectedBy, ExemptionId = NULLIF(f.ExemptionId, N'')/*M{*/, ChangedAt = CASE WHEN EXISTS (SELECT CAST(s.CiId AS varbinary(200)) EXCEPT SELECT CAST(ISNULL(f.CiId, s.CiId) AS varbinary(200))) THEN SYSUTCDATETIME() ELSE s.ChangedAt END/*}M*/ /* one-statement-ok: the second half of the one seen-again update of before (same rows, only where a value differs), inside the lifecycle's one transaction */
FROM sidata.CiFindingState s JOIN #lcf f ON f.OwnerKey = s.OwnerKey AND f.FindingKey = s.FindingKey
WHERE s.State <> N'closed' AND NOT EXISTS (SELECT 1 FROM @ret r WHERE r.CiId = ISNULL(NULLIF(f.CiId, N''), s.CiId))
  AND EXISTS (SELECT s.CiId COLLATE Latin1_General_BIN2, DATALENGTH(s.CiId), s.Severity COLLATE Latin1_General_BIN2, DATALENGTH(s.Severity),
                     s.DetectedBy COLLATE Latin1_General_BIN2, DATALENGTH(s.DetectedBy), s.ExemptionId COLLATE Latin1_General_BIN2, DATALENGTH(s.ExemptionId)
              EXCEPT
              SELECT ISNULL(f.CiId, s.CiId) COLLATE Latin1_General_BIN2, DATALENGTH(ISNULL(f.CiId, s.CiId)), f.Severity COLLATE Latin1_General_BIN2, DATALENGTH(f.Severity),
                     f.DetectedBy COLLATE Latin1_General_BIN2, DATALENGTH(f.DetectedBy), NULLIF(f.ExemptionId, N'') COLLATE Latin1_General_BIN2, DATALENGTH(NULLIF(f.ExemptionId, N'')));
UPDATE s SET State = N'reopened', ReopenedAt = @t, ReopenCount = s.ReopenCount + 1, ClosedAt = NULL, CloseReason = NULL, LastSeen = @t, LastSnapshot = @t, AbsentRuns = 0,
       CiId = ISNULL(f.CiId, s.CiId), Severity = f.Severity, DetectedBy = f.DetectedBy, ExemptionId = NULLIF(f.ExemptionId, N'')/*M{*/, ChangedAt = SYSUTCDATETIME()/*}M*/
OUTPUT inserted.OwnerKey, inserted.FindingKey, deleted.CloseReason INTO @reo (OwnerKey, FindingKey, WasReason)
FROM sidata.CiFindingState s JOIN #lcf f ON f.OwnerKey = s.OwnerKey AND f.FindingKey = s.FindingKey
WHERE s.State = N'closed' AND NOT EXISTS (SELECT 1 FROM @ret r WHERE r.CiId = ISNULL(NULLIF(f.CiId, N''), s.CiId));
SET @reopened = @@ROWCOUNT;
INSERT sidata.CiFindingState (OwnerKey, FindingKey, CiId, State, FirstDetected, LastSeen, LastSnapshot, AbsentRuns, Severity, DetectedBy, ExemptionId/*M{*/, ChangedAt/*}M*/)
SELECT f.OwnerKey, f.FindingKey, NULLIF(f.CiId, N''), N'open', @t, @t, @t, 0, f.Severity, f.DetectedBy, NULLIF(f.ExemptionId, N'')/*M{*/, SYSUTCDATETIME()/*}M*/
FROM #lcf f WHERE NOT EXISTS (SELECT 1 FROM sidata.CiFindingState s WHERE s.OwnerKey = f.OwnerKey AND s.FindingKey = f.FindingKey)
  AND NOT EXISTS (SELECT 1 FROM @ret r WHERE r.CiId = f.CiId);
SET @opened = @@ROWCOUNT;
-- a NEW finding on a retired CI gets its record, closed as asset_retired at once (it is known, never counted open)
INSERT sidata.CiFindingState (OwnerKey, FindingKey, CiId, State, FirstDetected, LastSeen, LastSnapshot, AbsentRuns, Severity, DetectedBy, ExemptionId, ClosedAt, CloseReason/*M{*/, ChangedAt/*}M*/)
SELECT f.OwnerKey, f.FindingKey, f.CiId, N'closed', @t, @t, @t, 0, f.Severity, f.DetectedBy, NULLIF(f.ExemptionId, N''), @t, ISNULL((SELECT r.Why FROM @ret r WHERE r.CiId = f.CiId), N'asset_retired')/*M{*/, SYSUTCDATETIME()/*}M*/
FROM #lcf f WHERE EXISTS (SELECT 1 FROM @ret r WHERE r.CiId = f.CiId)
  AND NOT EXISTS (SELECT 1 FROM sidata.CiFindingState s WHERE s.OwnerKey = f.OwnerKey AND s.FindingKey = f.FindingKey);
SET @retiredClosed = @@ROWCOUNT;
-- every open finding of a retired CI closes now as asset_retired -- still reported or not; a still-reported one records
-- that this collection saw it (LastSeen) -- whatever the run's completeness: the retirement is the CI's decision, not an absence
UPDATE s SET State = N'closed', ClosedAt = @t, CloseReason = ISNULL(r.Why, N'asset_retired'), LastSnapshot = @t, AbsentRuns = 0,/*M{*/ ChangedAt = SYSUTCDATETIME(),/*}M*/
       LastSeen = CASE WHEN EXISTS (SELECT 1 FROM #lcf f WHERE f.OwnerKey = s.OwnerKey AND f.FindingKey = s.FindingKey) THEN @t ELSE s.LastSeen END
FROM sidata.CiFindingState s JOIN @ret r ON r.CiId = s.CiId
WHERE s.State <> N'closed'/*R:s.OwnerKey*/;
SET @retiredClosed = @retiredClosed + @@ROWCOUNT;
-- #1625 so does every open finding under an asset key whose asset a retired CI holds or held (@reta): closed as that CI's
-- retirement, the CI named on the row
UPDATE s SET State = N'closed', ClosedAt = @t, CloseReason = ISNULL(r.Why, N'asset_retired'), CiId = a.CiId, LastSnapshot = @t, AbsentRuns = 0,/*M{*/ ChangedAt = SYSUTCDATETIME(),/*}M*/
       LastSeen = CASE WHEN EXISTS (SELECT 1 FROM #lcf f WHERE f.OwnerKey = s.OwnerKey AND f.FindingKey = s.FindingKey) THEN @t ELSE s.LastSeen END
FROM sidata.CiFindingState s JOIN @reta a ON a.OwnerKey = s.OwnerKey LEFT JOIN @ret r ON r.CiId = a.CiId
WHERE s.State <> N'closed' AND NULLIF(s.CiId, N'') IS NULL/*R:s.OwnerKey*/;
SET @retiredClosed = @retiredClosed + @@ROWCOUNT;
IF @complete = N'1'
BEGIN
    UPDATE s SET AbsentRuns = s.AbsentRuns + 1, LastSnapshot = @t,/*M{*/ ChangedAt = CASE WHEN s.AbsentRuns + 1 >= @after THEN SYSUTCDATETIME() ELSE s.ChangedAt END,/*}M*/
           State = CASE WHEN s.AbsentRuns + 1 >= @after THEN N'closed' ELSE s.State END,
           ClosedAt = CASE WHEN s.AbsentRuns + 1 >= @after THEN @t ELSE s.ClosedAt END,
           CloseReason = CASE WHEN s.AbsentRuns + 1 < @after THEN s.CloseReason
                              WHEN NULLIF(s.CiId, N'') IS NOT NULL AND c.Lifecycle = N'retired' THEN ISNULL((SELECT r.Why FROM @ret r WHERE r.CiId = s.CiId), N'asset_retired')
                              WHEN NULLIF(s.CiId, N'') IS NOT NULL AND c.CiId IS NULL THEN N'no_longer_monitored'
                              -- the same finding is reported under a CI now (proven above) -- a change of key, not a fix
                              WHEN EXISTS (SELECT 1 FROM #rk k WHERE k.OwnerKey = s.OwnerKey AND k.FindingKey = s.FindingKey) THEN N'rekeyed'
                              -- the customer's own list or rule leaves it out -- not a fix
                              WHEN EXISTS (SELECT 1 FROM #lo o WHERE o.OwnerKey = s.OwnerKey AND o.FindingKey = s.FindingKey)
                                   THEN (SELECT CASE WHEN o.LeftOutBy LIKE N'the exclusion rule%' THEN N'left out by an exclusion rule' WHEN o.LeftOutBy LIKE N'the exclusion list%' THEN N'left out by the exclusion list' WHEN o.LeftOutBy LIKE N'the tag %' THEN N'left out by a tag' WHEN o.LeftOutBy = N'the exclusion of this computer in Defender' THEN N'left out by a Defender exclusion' ELSE N'left out by a setting' END
                                         FROM #lo o WHERE o.OwnerKey = s.OwnerKey AND o.FindingKey = s.FindingKey)
                              -- #690 (34): it left because a report that found it changed (or was removed) -- not a fix
                              WHEN EXISTS (SELECT 1 FROM @rc g WHERE g.Seen = s.LastSeen
                                             AND CHARINDEX(N';' + REPLACE(g.Name, N' ', N'') + N';', N';' + REPLACE(ISNULL(s.DetectedBy, N''), N' ', N'') + N';') > 0) THEN N'report changed'
                              -- 2026-11-09: the device record that reported it was replaced -- not a fix
                              WHEN NULLIF(s.CiId, N'') IS NOT NULL AND EXISTS (SELECT 1 FROM @rpl p WHERE p.CiId = s.CiId) THEN N'report changed'
                              -- it only said "not known", and it was read since then -- not a fix
                              WHEN EXISTS (SELECT 1 FROM #nrf n WHERE n.OwnerKey = s.OwnerKey AND n.FindingKey = s.FindingKey) THEN N'report changed'
                              ELSE N'remediated' END
    FROM sidata.CiFindingState s LEFT JOIN sidata.Ci c ON c.CiId = s.CiId
    WHERE s.State <> N'closed'/*R:s.OwnerKey*//*ABS*/ AND NOT EXISTS (SELECT 1 FROM #lcf f WHERE f.OwnerKey = s.OwnerKey AND f.FindingKey = s.FindingKey)
      AND NOT EXISTS (SELECT 1 FROM @fr r WHERE s.DetectedBy IS NULL OR s.DetectedBy = N'' OR CHARINDEX(N';' + REPLACE(r.Name, N' ', N'') + N';', N';' + REPLACE(s.DetectedBy, N' ', N'') + N';') > 0)
      -- an asset that is not seen now was not looked at: its findings stay open, with the day they were last seen, until it is
      -- seen again (then they are judged) or retired (then they close as that)
      AND ISNULL(c.Lifecycle, N'') <> N'not_seen'
      AND NOT EXISTS (SELECT 1 FROM #lo o WHERE o.OwnerKey = s.OwnerKey AND o.FindingKey = s.FindingKey AND o.LeftOutBy = N'?')
      AND NOT EXISTS (SELECT 1 FROM @fz z WHERE z.OwnerKey = s.OwnerKey)/*SI_MDC_HOLD*/;
    SET @absent = @@ROWCOUNT;
    -- which list or rule it is, in full (LeftOutBy; a database that does not have the column yet keeps the short reason)
    IF EXISTS (SELECT 1 FROM #lo) AND COL_LENGTH('sidata.CiFindingState', 'LeftOutBy') IS NOT NULL
        EXEC sp_executesql N'UPDATE s SET LeftOutBy = LEFT(N''left out by '' + o.LeftOutBy + CASE WHEN o.LeftOutBy LIKE N''the setting %'' THEN N'', or solved since then'' ELSE N'''' END, 200) FROM sidata.CiFindingState s JOIN #lo o ON o.OwnerKey = s.OwnerKey AND o.FindingKey = s.FindingKey WHERE s.State = N''closed'' AND s.ClosedAt = @t AND s.CloseReason LIKE N''left out by%'';', N'@t DATETIME2(3)', @t = @t;
    -- #533: absent findings of a disabled, left-out asset are FROZEN -- untouched above (no count, no close)
    SELECT @frozen = COUNT(*) FROM sidata.CiFindingState s
    WHERE s.State <> N'closed'/*R:s.OwnerKey*/ AND NOT EXISTS (SELECT 1 FROM #lcf f WHERE f.OwnerKey = s.OwnerKey AND f.FindingKey = s.FindingKey)
      AND EXISTS (SELECT 1 FROM @fz z WHERE z.OwnerKey = s.OwnerKey);
    -- per report: so are the absent findings of a report this run could not complete, and those of an asset not seen now (counted once)
    SET @frozen = @frozen + (SELECT COUNT(*) FROM sidata.CiFindingState s
        WHERE s.State <> N'closed'/*R:s.OwnerKey*/ AND NOT EXISTS (SELECT 1 FROM #lcf f WHERE f.OwnerKey = s.OwnerKey AND f.FindingKey = s.FindingKey)
          AND NOT EXISTS (SELECT 1 FROM @fz z WHERE z.OwnerKey = s.OwnerKey)
          AND (EXISTS (SELECT 1 FROM @fr r WHERE s.DetectedBy IS NULL OR s.DetectedBy = N'' OR CHARINDEX(N';' + REPLACE(r.Name, N' ', N'') + N';', N';' + REPLACE(s.DetectedBy, N' ', N'') + N';') > 0)
               OR EXISTS (SELECT 1 FROM sidata.Ci c WHERE c.CiId = s.CiId AND c.Lifecycle = N'not_seen')));
    SET @frozen = @frozen + (SELECT COUNT(*) FROM #lo o WHERE o.LeftOutBy = N'?' AND NOT EXISTS (SELECT 1 FROM @fz z WHERE z.OwnerKey = o.OwnerKey));
/*SI_MDC_COUNT*/
    -- (2026-12-03) the closes of this collection and how many of them were a change of key, in ONE read (IX_CiFindingState_Closed:
    -- a seek on the closed state and this time, the reason carried) -- the same two numbers as the two counts before
    SELECT @closed = COUNT(*), @rekeyed = COUNT(CASE WHEN CloseReason = N'rekeyed' THEN 1 END) FROM sidata.CiFindingState WHERE State = N'closed' AND ClosedAt = @t/*R:OwnerKey*/;
END
ELSE
BEGIN
    SELECT @frozen = COUNT(*) FROM sidata.CiFindingState s
    WHERE s.State <> N'closed'/*R:s.OwnerKey*/ AND NOT EXISTS (SELECT 1 FROM #lcf f WHERE f.OwnerKey = s.OwnerKey AND f.FindingKey = s.FindingKey);
    SET @closed = @retiredClosed;
END
-- #495 HISTORY PER CI: every finding opened, reopened or closed on a CI in this collection is a change of the CI
IF OBJECT_ID('sidata.CiChange') IS NOT NULL
    INSERT sidata.CiChange (CiId, Field, OldValue, NewValue, Source, Reason, RunId)
    SELECT s.CiId, N'finding',
           CASE WHEN s.ReopenedAt = @t THEN N'closed' WHEN s.State = N'closed' THEN N'open' END,
           CASE WHEN s.State = N'closed' THEN N'closed' WHEN s.ReopenedAt = @t THEN N'reopened' ELSE N'open' END,
           LEFT(s.DetectedBy, 64),
           LEFT(CONCAT(s.FindingKey, CASE WHEN s.State = N'closed' THEN CONCAT(N' -- ', s.CloseReason)
                                          WHEN EXISTS (SELECT 1 FROM @reo o WHERE o.OwnerKey = s.OwnerKey AND o.FindingKey = s.FindingKey AND (o.WasReason = N'asset_retired' OR o.WasReason LIKE N'asset deleted in %')) THEN N' -- asset reactivated'
                                          ELSE N'' END), 512), NULL
    FROM sidata.CiFindingState s
    WHERE NULLIF(s.CiId, N'') IS NOT NULL/*R:s.OwnerKey*/
      AND ((s.FirstDetected = @t AND s.State = N'open' AND s.ReopenCount = 0) OR s.ReopenedAt = @t OR (s.State = N'closed' AND s.ClosedAt = @t));
/*SNAP{*/MERGE sidata.CiBuildState AS b USING (SELECT N'FindingStateSnapshot' AS Name, CONVERT(NVARCHAR(400), @t, 127) AS Value) AS v ON b.Name = v.Name
WHEN MATCHED THEN UPDATE SET Value = v.Value, UpdatedAt = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (v.Name, v.Value);/*}SNAP*/
COMMIT TRANSACTION;
DROP TABLE #lcf;
DROP TABLE #rk;
DROP TABLE #lo;
DROP TABLE #rcs;
SELECT @opened AS Opened, @seen AS Seen, @reopened AS Reopened, @closed AS Closed, @absent AS Absent, @frozen AS Frozen, 0 AS Skipped, N'' AS Note, @carried AS Carried, 0 AS Repaired,
       @retiredClosed AS RetiredClosed, (SELECT COUNT(*) FROM @reo WHERE WasReason = N'asset_retired' OR WasReason LIKE N'asset deleted in %') AS Reactivated, @rekeyed AS Rekeyed;
'@
    $fill = ''
    if ($WithDisabledOwners) {
        $fill = 'INSERT @fz SELECT DISTINCT LEFT(z.k, 450) FROM OPENJSON(ISNULL(@disabledOwners, N''[]'')) WITH (k NVARCHAR(MAX) ''$'') z WHERE z.k IS NOT NULL AND z.k <> N'''';'
        # #639: or the owner keys staged in chunks (sidata.CiOwnerStage) -- @disabledOwners is then { stage, kind }, never the list
        $fill += "`n" + (Get-SIDataCiOwnerStageFillSql -Table '@fz' -Column 'OwnerKey' -Param '@disabledOwners')
    }
    $eqDecl = ''; $eqStep = ''
    if ($WithEquivalence) {
        # #464 rule 4: a finding the recommendation equivalence now keys on its canonical id keeps its history. @equivalence =
        # [ { o: owner, a: the provider's own key (alias), c: the canonical key } ] (ConvertTo-SIDataFindingAliasItems).
        $eqDecl = @'
DECLARE @eq TABLE (OwnerKey NVARCHAR(450) NOT NULL, Alias NVARCHAR(256) NOT NULL, Canonical NVARCHAR(256) NOT NULL, PRIMARY KEY (OwnerKey, Alias));
INSERT @eq SELECT LEFT(x.o, 450), LEFT(x.a, 256), MAX(LEFT(x.c, 256))
FROM OPENJSON(ISNULL(@equivalence, N'[]')) WITH (o NVARCHAR(MAX), a NVARCHAR(MAX), c NVARCHAR(MAX)) x
WHERE x.o IS NOT NULL AND x.a IS NOT NULL AND x.c IS NOT NULL AND x.a <> x.c/*R:x.o*/
GROUP BY LEFT(x.o, 450), LEFT(x.a, 256);
DECLARE @mv TABLE (OwnerKey NVARCHAR(450) NOT NULL, Alias NVARCHAR(256) NOT NULL, Canonical NVARCHAR(256) NOT NULL, PRIMARY KEY (OwnerKey, Alias));
'@
        $eqStep = @'
-- #464: the lifecycle rows still under a provider's own key that the equivalence now keys on the canonical id
INSERT @mv SELECT s.OwnerKey, s.FindingKey, e.Canonical FROM sidata.CiFindingState s JOIN @eq e ON e.OwnerKey = s.OwnerKey AND e.Alias = s.FindingKey;
IF EXISTS (SELECT 1 FROM @mv)
BEGIN
    -- 1. no row under the canonical key yet: the EARLIEST alias row takes the canonical key (its FirstDetected and state stay)
    ;WITH pick AS (
        SELECT m.OwnerKey, m.Alias, m.Canonical, ROW_NUMBER() OVER (PARTITION BY m.OwnerKey, m.Canonical ORDER BY s.FirstDetected, m.Alias) AS rn
        FROM @mv m JOIN sidata.CiFindingState s ON s.OwnerKey = m.OwnerKey AND s.FindingKey = m.Alias
        WHERE NOT EXISTS (SELECT 1 FROM sidata.CiFindingState c WHERE c.OwnerKey = m.OwnerKey AND c.FindingKey = m.Canonical))
    UPDATE s SET FindingKey = p.Canonical/*M{*/, ChangedAt = SYSUTCDATETIME() OUTPUT deleted.OwnerKey, deleted.FindingKey, deleted.CiId INTO sidata.CiFindingStateGone (OwnerKey, FindingKey, CiId)/*}M*/
    FROM sidata.CiFindingState s JOIN pick p ON p.OwnerKey = s.OwnerKey AND p.Alias = s.FindingKey
    WHERE p.rn = 1;
    SET @carried = @@ROWCOUNT;
    DELETE m FROM @mv m WHERE NOT EXISTS (SELECT 1 FROM sidata.CiFindingState s WHERE s.OwnerKey = m.OwnerKey AND s.FindingKey = m.Alias);
    -- 2. the other alias rows fold into the canonical row: the earliest first detection, the latest sighting, the most
    --    reopens; an alias still open keeps the finding open (a closed canonical row is opened again WITHOUT a reopen)
    UPDATE c SET FirstDetected = CASE WHEN a.FirstDetected < c.FirstDetected THEN a.FirstDetected ELSE c.FirstDetected END,
                 LastSeen = CASE WHEN a.LastSeen > c.LastSeen THEN a.LastSeen ELSE c.LastSeen END,
                 ReopenCount = CASE WHEN a.ReopenCount > c.ReopenCount THEN a.ReopenCount ELSE c.ReopenCount END,
                 AbsentRuns = CASE WHEN c.State = N'closed' AND a.OpenN > 0 THEN a.MinAbsent ELSE c.AbsentRuns END,
                 ClosedAt = CASE WHEN c.State = N'closed' AND a.OpenN > 0 THEN NULL ELSE c.ClosedAt END,
                 CloseReason = CASE WHEN c.State = N'closed' AND a.OpenN > 0 THEN NULL ELSE c.CloseReason END,
                 State = CASE WHEN c.State = N'closed' AND a.OpenN > 0 THEN N'open' ELSE c.State END/*M{*/,
                 ChangedAt = CASE WHEN a.FirstDetected < c.FirstDetected OR (c.State = N'closed' AND a.OpenN > 0) THEN SYSUTCDATETIME() ELSE c.ChangedAt END/*}M*/
    FROM sidata.CiFindingState c
    JOIN (SELECT m.OwnerKey, m.Canonical, MIN(s.FirstDetected) AS FirstDetected, MAX(s.LastSeen) AS LastSeen, MAX(s.ReopenCount) AS ReopenCount,
                 SUM(CASE WHEN s.State <> N'closed' THEN 1 ELSE 0 END) AS OpenN, MIN(CASE WHEN s.State <> N'closed' THEN s.AbsentRuns END) AS MinAbsent
          FROM @mv m JOIN sidata.CiFindingState s ON s.OwnerKey = m.OwnerKey AND s.FindingKey = m.Alias
          GROUP BY m.OwnerKey, m.Canonical) a ON a.OwnerKey = c.OwnerKey AND a.Canonical = c.FindingKey;
    DELETE s/*M{*/ OUTPUT deleted.OwnerKey, deleted.FindingKey, deleted.CiId INTO sidata.CiFindingStateGone (OwnerKey, FindingKey, CiId)/*}M*/ FROM sidata.CiFindingState s JOIN @mv m ON m.OwnerKey = s.OwnerKey AND m.Alias = s.FindingKey;
    SET @carried = @carried + @@ROWCOUNT;
END
'@
    }
    $frFill = ''
    if ($WithFrozenReports) { $frFill = 'INSERT @fr SELECT DISTINCT LEFT(z.k, 256) FROM OPENJSON(ISNULL(@frozenReports, N''[]'')) WITH (k NVARCHAR(MAX) ''$'') z WHERE z.k IS NOT NULL AND z.k <> N'''';' }
    # 3.1.66 the report segments: computed here (the one statement), or -- in ranges -- read from @rcSeg, which the ranged
    # runner computes ONCE per run (Invoke-SIDataFindingStateRanged); an empty @rcSeg computes them here as well
    # (the ranged runner swaps the marked block for Get-SIDataReportChangeSegmentFromParamSql when it has read them; any
    # other caller of the ranged statement -- a range run again on its own -- computes them here, no parameter needed)
    $rcSeg = "    INSERT #rcs (ReportName, FromTime, LastTime, NextFrom, QueryHash)`n" + (Get-SIDataReportChangeSegmentSql) + ';'
    if ($Ranged) { $rcSeg = '/*RCJ{*/' + $rcSeg + '/*}RCJ*/' }
    if (-not (Get-Command -Name Get-SILeftOutAssetSql -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'SI-LeftOut.ps1')) }
    $out = $sql.Replace('/*SI_LEFTOUT_ASSET*/', (Get-SILeftOutAssetSql)).Replace('/*SI_NOT_READ*/', (Get-SINotReadFindingSql)).Replace('/*SI_RC_SEGMENTS*/', $rcSeg).Replace('/*SI_RETIRED_ASSET_APPLY*/', (Get-SIDataRetiredAssetApplySql -Owner 'o.OwnerKey' -Alias 'ra').Trim())
    $mdcHold = ''; $mdcCount = ''
    if ($WithMdcNotUsed) {
        $frFill += "`n" + (Get-SIDataMdcNotUsedDeclSql)
        $mdcHold = "`n      AND NOT " + (Get-SIDataMdcHeldSql)
        $mdcCount = @"
    -- 3.1.85 (TRUST-1 point 9): so are the absent Defender for Cloud findings of a subscription where it is not used (counted once)
    SET @frozen = @frozen + (SELECT COUNT(*) FROM sidata.CiFindingState s
        WHERE s.State <> N'closed'/*R:s.OwnerKey*/ AND NOT EXISTS (SELECT 1 FROM #lcf f WHERE f.OwnerKey = s.OwnerKey AND f.FindingKey = s.FindingKey)
          AND NOT EXISTS (SELECT 1 FROM @fz z WHERE z.OwnerKey = s.OwnerKey)
          AND NOT EXISTS (SELECT 1 FROM @fr r WHERE s.DetectedBy IS NULL OR s.DetectedBy = N'' OR CHARINDEX(N';' + REPLACE(r.Name, N' ', N'') + N';', N';' + REPLACE(s.DetectedBy, N' ', N'') + N';') > 0)
          AND NOT EXISTS (SELECT 1 FROM sidata.Ci c WHERE c.CiId = s.CiId AND c.Lifecycle = N'not_seen')
          AND $(Get-SIDataMdcHeldSql));
"@
    }
    $out = $out.Replace('/*SI_MDC_HOLD*/', $mdcHold).Replace('/*SI_MDC_COUNT*/', $mdcCount.TrimEnd())
    $out = $out.Replace('/*SI_DISABLED_OWNERS*/', $fill).Replace('/*SI_FROZEN_REPORTS*/', $frFill).Replace('/*SI_EQUIVALENCE_DECL*/', $eqDecl).Replace('/*SI_EQUIVALENCE*/', $eqStep)
    $out = Convert-SIDataFindingStateRangeText -Sql $out -Ranged:$Ranged
    if ($FromStage) {
        # 2026-11-07: NO forced seek on the staged rows (review): an install without the key index (Kind, OwnerKey) would then
        # FAIL the data sync (error 8622) instead of running slower -- stability first. The large fixed cost per range was the
        # read of every retired CI (fixed in Convert-SIDataFindingStateRangeText); a range the planner guesses large may still
        # scan the staging table once in a while.
        $hint = ''
        $out = $out.Replace('OPENJSON(@j) WITH (OwnerKey NVARCHAR(MAX), FindingKey NVARCHAR(MAX), CiId NVARCHAR(64), Severity NVARCHAR(16), DetectedBy NVARCHAR(MAX), ExemptionId NVARCHAR(64)) x',
                            "(SELECT OwnerKey, FindingKey, CiId, Severity, DetectedBy, ExemptionId FROM sidata.CiFindingLifecycleStage$hint WHERE Kind = N'f') x")
        $out = $out.Replace("OPENJSON(ISNULL(@equivalence, N'[]')) WITH (o NVARCHAR(MAX), a NVARCHAR(MAX), c NVARCHAR(MAX)) x",
                            "(SELECT OwnerKey AS o, FindingKey AS a, Canonical AS c FROM sidata.CiFindingLifecycleStage$hint WHERE Kind = N'a') x")
    }
    ConvertTo-SIDataLifecycleMarkText $out
}

function Convert-SIDataFindingStateRangeText {
    <#
        PURE. The lifecycle statement's range markers: without -Ranged every marker goes and the statement is the one of
        before; with -Ranged the range's own parts are written in (the /*R:..*/ predicates stay for Expand-SIDataRangeMarker):
        the skip of a range already done for this snapshot, the absence only on a row this snapshot has not touched yet, the
        rekey's proof read from the staged input (an owner of another range), and the marks instead of the one snapshot move.
    #>
    param([Parameter(Mandatory)][string]$Sql, [switch]$Ranged)
    if (-not $Ranged) {
        return [regex]::Replace($Sql, '/\*(R:[A-Za-z0-9_\.\[\]]+|RPL|RPV|RP|ABS|RSKIP|SNAP\{|\}SNAP)\*/', '')
    }
    $skip = @"

DECLARE @rangeSnap NVARCHAR(400) = (SELECT TOP (1) Value FROM sidata.CiBuildState WHERE Name = N'FindingStateRangeSnap');
DECLARE @rangeKey NVARCHAR(400) = (SELECT TOP (1) Value FROM sidata.CiBuildState WHERE Name = N'FindingStateRangeKey');
IF @rangeSnap = CONVERT(NVARCHAR(400), @snap) AND @RangeHi IS NOT NULL AND @rangeKey >= @RangeHi
BEGIN
    SELECT 0 AS Opened, 0 AS Seen, 0 AS Reopened, 0 AS Closed, 0 AS Absent, 0 AS Frozen, 0 AS Skipped, N'range done' AS Note, 0 AS Carried, 0 AS Repaired,
           0 AS RetiredClosed, 0 AS Reactivated, 0 AS Rekeyed;
    RETURN;
END
"@
    $m = [regex]::Match($Sql, '/\*SNAP\{\*/(?<merge>.*?)/\*\}SNAP\*/', [System.Text.RegularExpressions.RegexOptions]::Singleline)
    if (-not $m.Success) { throw 'the lifecycle statement is not in the shape its ranges are cut from' }
    $marks = @"
IF @RangeLast = N'1'
BEGIN
$($m.Groups['merge'].Value)
    DELETE FROM sidata.CiBuildState WHERE Name IN (N'FindingStateRangeSnap', N'FindingStateRangeKey');
END
ELSE
    MERGE sidata.CiBuildState AS b USING (SELECT N'FindingStateRangeSnap' AS Name, CONVERT(NVARCHAR(400), @snap) AS Value UNION ALL SELECT N'FindingStateRangeKey', CONVERT(NVARCHAR(400), @RangeHi)) AS v ON b.Name = v.Name
    WHEN MATCHED THEN UPDATE SET Value = v.Value, UpdatedAt = SYSUTCDATETIME()
    WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (v.Name, v.Value);
"@
    $out = $Sql.Substring(0, $m.Index) + $marks + $Sql.Substring($m.Index + $m.Length)
    $join = 'JOIN #lcf f ON f.OwnerKey = cf.CiId AND f.FindingKey = cf.FindingKey'
    if ($out.IndexOf($join) -lt 0) { throw 'the lifecycle statement is not in the shape its ranges are cut from' }
    $out = $out.Replace($join, "JOIN sidata.CiFindingLifecycleStage f ON f.Kind = N'f' AND f.OwnerKey = cf.CiId AND f.FindingKey = cf.FindingKey")
    # ... and the same proof by the CI's links
    $out = $out.Replace('JOIN #lcf f ON f.OwnerKey = l.CiId AND f.FindingKey = s.FindingKey', "JOIN sidata.CiFindingLifecycleStage f ON f.Kind = N'f' AND f.OwnerKey = l.CiId AND f.FindingKey = s.FindingKey")
    # 2026-11-07 THE RETIRED CIs OF THIS RANGE ONLY. The list of retired CIs (@ret, with the reason read from each CI's
    # document) was read in full by EVERY range: a scan of sidata.Ci and three JSON reads of every retired CI's document,
    # whatever the range's size -- at a large install about 8 s per range, 1,000+ ranges of one owner each. Every use of @ret
    # asks for the CI of a row of this range (a lifecycle row in the range, or a staged finding of #lcf, which holds only this
    # range), so the CIs those rows name are the whole answer: a seek per CI instead of the whole table.
    $ret = "    FROM sidata.Ci c WHERE c.Lifecycle = N'retired';"
    if ($out.IndexOf($ret) -lt 0) { throw 'the lifecycle statement is not in the shape its ranges are cut from' }
    # #1625 the retired CIs behind this range's asset keys (@reta) too -- only where the statement declares @reta: the cut never
    # names a table variable the statement it cuts does not have (a statement of before #1625 is cut as it was)
    $retA = ''; if ($out.Contains('DECLARE @reta TABLE')) { $retA = ' UNION SELECT a.CiId FROM @reta a' }
    $out = $out.Replace($ret, ("    FROM sidata.Ci c WHERE c.Lifecycle = N'retired'`n" +
        "      AND c.CiId IN (SELECT s.CiId FROM sidata.CiFindingState s WHERE s.CiId IS NOT NULL/*R:s.OwnerKey*/ UNION SELECT f.CiId FROM #lcf f WHERE f.CiId IS NOT NULL$retA);"))
    $out.Replace('/*RSKIP*/', $skip).Replace('/*ABS*/', ' AND s.LastSnapshot < @t')
}

function Get-SIDataReportChangeSegmentSql {
    <#
        PURE. 3.1.66 (moved on purpose 2026-12-01: owner 'are there more findings that kills time unneccassary') -- #690 (34)
        REPORT CHANGED read from SEGMENTS instead of one sort of every earlier row per distinct sighting: per report (as the
        database's collation groups its names), the Detailed rows before this collection (@t) with a fingerprint, cut into
        runs where the fingerprint or the spelling of the name changes (exactly, binary) or where more than 400 days pass
        between two rows. A sighting X (+5 s) falls in exactly one segment (FromTime <= X < NextFrom); its newest row at or
        before X is in that segment, and it is within the 400 days of before exactly when the segment's LastTime is (inside a
        segment no gap is over 400 days) -- so the segment's fingerprint and name are the ones the per-sighting sort picked.
        Only of a run in which the report was complete: a report that was not shows the findings of its last complete result
        (the data sync carries them in), so they were found by the text of THAT run, not by the one of the run that failed.
        Columns: ReportName, FromTime, LastTime, NextFrom, QueryHash (aliases n, f, l, x, h with -Json).
    #>
    param([switch]$Json)
    $names = if ($Json) { 'g.ReportName AS n, g.FromTime AS f, g.LastTime AS l, LEAD(g.FromTime) OVER (PARTITION BY g.ReportName ORDER BY g.FromTime) AS x, g.QueryHash AS h' }
             else { 'g.ReportName, g.FromTime, g.LastTime, LEAD(g.FromTime) OVER (PARTITION BY g.ReportName ORDER BY g.FromTime), g.QueryHash' }
    @"
    SELECT $names
    FROM (SELECT MAX(b.ReportName) AS ReportName, b.Seg, MIN(b.CollectionTime) AS FromTime, MAX(b.CollectionTime) AS LastTime, MAX(b.QueryHash) AS QueryHash
          FROM (SELECT a.ReportName, a.CollectionTime, a.QueryHash,
                       SUM(CASE WHEN a.PT IS NULL OR a.CollectionTime > DATEADD(day, 400, a.PT)
                                  OR CAST(a.PH AS VARBINARY(MAX)) <> CAST(a.QueryHash AS VARBINARY(MAX))
                                  OR CAST(a.PN AS VARBINARY(MAX)) <> CAST(a.ReportName AS VARBINARY(MAX)) THEN 1 ELSE 0 END)
                           OVER (PARTITION BY a.ReportName ORDER BY a.CollectionTime ROWS UNBOUNDED PRECEDING) AS Seg,
                       MIN(a.ReportName) OVER (PARTITION BY a.ReportName) AS Grp
                FROM (SELECT r.ReportName, r.CollectionTime, r.QueryHash,
                             LAG(r.QueryHash) OVER (PARTITION BY r.ReportName ORDER BY r.CollectionTime) AS PH,
                             LAG(r.ReportName) OVER (PARTITION BY r.ReportName ORDER BY r.CollectionTime) AS PN,
                             LAG(r.CollectionTime) OVER (PARTITION BY r.ReportName ORDER BY r.CollectionTime) AS PT
                      FROM sidata.RaReportStatus r
                      WHERE r.Grain = N'Detailed' AND r.QueryHash IS NOT NULL AND r.State <> N'NotComplete' AND r.CollectionTime < DATEADD(second, -5, @t)) a) b
          GROUP BY b.Grp, b.Seg) g
"@
}

function Get-SIDataReportChangeSegmentFromParamSql {
    <# PURE. The segments' fill from @rcSeg (the JSON Get-SIDataReportChangeSegmentJsonSql answered once for the run); a text
       that is not JSON computes them as the statement does. #>
    "    IF ISJSON(@rcSeg) = 1`n        INSERT #rcs (ReportName, FromTime, LastTime, NextFrom, QueryHash)`n" +
    "        SELECT j.n, j.f, j.l, j.x, j.h FROM OPENJSON(@rcSeg) WITH (n NVARCHAR(256) '`$.n', f DATETIME2(3) '`$.f', l DATETIME2(3) '`$.l', x DATETIME2(3) '`$.x', h NVARCHAR(64) '`$.h') AS j;`n" +
    "    ELSE BEGIN`n    INSERT #rcs (ReportName, FromTime, LastTime, NextFrom, QueryHash)`n" + (Get-SIDataReportChangeSegmentSql) + ";`n    END"
}

function Get-SIDataReportChangeSegmentJsonSql {
    <# PURE. The report segments of collection @snap as ONE JSON text (the ranged lifecycle's @rcSeg, read once per run);
       '[]' when the run is not complete or the database has no fingerprints (the statement then has none either). #>
    @"
SET NOCOUNT ON;
DECLARE @t DATETIME2(3) = TRY_CONVERT(DATETIME2(3), @snap, 127);
IF @t IS NULL OR @complete <> N'1' OR OBJECT_ID('sidata.RaReportStatus') IS NULL OR COL_LENGTH('sidata.RaReportStatus', 'QueryHash') IS NULL
    SELECT N'[]';
ELSE
    SELECT ISNULL((
$(Get-SIDataReportChangeSegmentSql -Json)
    FOR JSON PATH), N'[]');
"@
}

function Get-SIDataMdcNotUsedDeclSql {
    <# PURE. 3.1.85 (TRUST-1 point 9): @fm, the subscriptions in @mdcNotUsed (Get-SIDataFindingStateSql -WithMdcNotUsed). #>
    @'
DECLARE @fm TABLE (Sub NVARCHAR(36) NOT NULL PRIMARY KEY);
INSERT @fm SELECT DISTINCT LOWER(LEFT(z.k, 36)) FROM OPENJSON(ISNULL(@mdcNotUsed, N'[]')) WITH (k NVARCHAR(64) '$') z WHERE z.k IS NOT NULL AND z.k <> N'';
'@
}

function Get-SIDataMdcHeldSql {
    <#
        PURE. 3.1.85 (TRUST-1 point 9): the condition "this lifecycle row (s) is a Defender for Cloud finding of a subscription
        in @fm". Evaluated only on the rows the absence step already reads (open, absent from this collection) -- no read of
        its own: the CI's Azure link is a seek on sidata.CiLink's clustered key (CiId, ...), the 'asset:' owner key is read
        as it is. A finding another report also found is held with it (its absence is not known either). A link that holds the
        fingerprint of a longer id (SI-RecordSql.ps1 Get-SIRecordStoredKey) does not say its subscription: the record's document
        does, and when that cannot be read the subscription is not known -- the finding is held, never closed.
    #>
    # ONE parenthesised condition: it is used as 'AND NOT <this>' (NOT must cover all of it)
    "((ISNULL(s.DetectedBy, N'') LIKE N'%Azure[_]Recommendations[_]%' OR ISNULL(s.DetectedBy, N'') LIKE N'%Azure[_]DefenderRecommendations[_]%')" +
    " AND EXISTS (SELECT 1 FROM @fm m WHERE s.OwnerKey LIKE N'asset:/subscriptions/' + m.Sub + N'/%'" +
    " OR EXISTS (SELECT 1 FROM sidata.CiLink l WHERE l.CiId = s.CiId AND l.NativeId LIKE N'/subscriptions/' + m.Sub + N'/%')" +
    " OR EXISTS (SELECT 1 FROM sidata.CiLink l LEFT JOIN sidata.CiRecord lr ON lr.RecordKey = l.Provider + N':' + l.NativeId" +
    " WHERE l.CiId = s.CiId AND l.Provider IN (N'azure', N'mdc') AND l.NativeId LIKE N'sha256:%'" +
    " AND ISNULL(CASE WHEN ISJSON(lr.DocJson) = 1 THEN JSON_VALUE(lr.DocJson, '$.si_record_key') END, N':/subscriptions/' + m.Sub + N'/') LIKE N'%:/subscriptions/' + m.Sub + N'/%')))"
}

function Get-SIDataCiStagedFrozenOwnersSql {
    <#
        #533 rule 4 with the staged input (#639): the OWNER keys in @freeze (JSON array) that have an OPEN lifecycle row absent
        from this collection (sidata.CiFindingLifecycleStage, Kind f) -- the same answer Get-SIDataFindingFrozenOwners gives
        from the open rows and the items in memory, computed in SQL so neither is held by the job.
    #>
    @'
IF OBJECT_ID('sidata.CiFindingState') IS NULL OR OBJECT_ID('sidata.CiFindingLifecycleStage') IS NULL
    SELECT CAST(NULL AS NVARCHAR(450)) AS OwnerKey WHERE 1 = 0;
ELSE IF ISJSON(@freeze) = 1 AND LEFT(LTRIM(@freeze), 1) = N'{' AND OBJECT_ID('sidata.CiOwnerStage') IS NOT NULL
    SELECT DISTINCT s.OwnerKey
    FROM sidata.CiFindingState AS s
    JOIN (SELECT DISTINCT o.OwnerKey AS k FROM sidata.CiOwnerStage AS o WHERE o.StageId = TRY_CONVERT(uniqueidentifier, JSON_VALUE(@freeze, '$.stage')) AND o.Kind = JSON_VALUE(@freeze, '$.kind')) AS z ON z.k = s.OwnerKey
    WHERE s.State <> N'closed'
      AND NOT EXISTS (SELECT 1 FROM sidata.CiFindingLifecycleStage AS f WHERE f.Kind = N'f' AND f.OwnerKey = s.OwnerKey AND f.FindingKey = s.FindingKey);
ELSE
    SELECT DISTINCT s.OwnerKey
    FROM sidata.CiFindingState AS s
    JOIN (SELECT DISTINCT LEFT(z.k, 450) AS k FROM OPENJSON(ISNULL(@freeze, N'[]')) WITH (k NVARCHAR(MAX) '$') z WHERE z.k IS NOT NULL AND z.k <> N'') AS z ON z.k = s.OwnerKey
    WHERE s.State <> N'closed'
      AND NOT EXISTS (SELECT 1 FROM sidata.CiFindingLifecycleStage AS f WHERE f.Kind = N'f' AND f.OwnerKey = s.OwnerKey AND f.FindingKey = s.FindingKey);
'@
}

# =====================================================================================================================
#  #639 THE OWNER KEYS IN ONE STAGING TABLE (sidata.CiOwnerStage), WRITTEN IN CHUNKS: the owners left out (r), the owners
#  whose absent findings may freeze (f) and the owners that freeze this run (o) went to the lifecycle, the one-time repair
#  and the finding model as FOUR JSON parameters, each the whole list. With the table they are staged in chunks and the
#  parameter carries only { "stage": <id>, "kind": <r|f|o> }; a database without the table is sent the list as before.
# =====================================================================================================================

function Get-SIDataCiOwnerStageTableSql {
    <# The staging table (the same text as sql/si-data-schema.sql; additive), then a marker row when it is there. #>
    @'
IF OBJECT_ID(N'sidata.CiOwnerStage') IS NULL
CREATE TABLE sidata.CiOwnerStage (
    StageId   UNIQUEIDENTIFIER NOT NULL,
    Kind      NCHAR(1)         NOT NULL,
    OwnerKey  NVARCHAR(450)    NOT NULL,
    StagedAt  DATETIME2(3)     NOT NULL CONSTRAINT DF_CiOwnerStage_StagedAt DEFAULT SYSUTCDATETIME()
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'CX_CiOwnerStage' AND object_id = OBJECT_ID('sidata.CiOwnerStage'))
    CREATE CLUSTERED INDEX CX_CiOwnerStage ON sidata.CiOwnerStage (StageId, Kind, OwnerKey);
IF OBJECT_ID(N'sidata.CiOwnerStage') IS NOT NULL SELECT N'si-owner-stage' AS Ready;
'@
}

function Get-SIDataCiOwnerStageFillSql {
    <# PURE. The statement line that fills a statement's owner table from the staging table when its parameter is
       { stage, kind } (guarded: a database without the table never runs it). #>
    param([Parameter(Mandatory)][string]$Table, [Parameter(Mandatory)][string]$Column, [Parameter(Mandatory)][string]$Param)
    ("IF OBJECT_ID('sidata.CiOwnerStage') IS NOT NULL AND ISJSON({2}) = 1 AND LEFT(LTRIM({2}), 1) = N'{{' " +
     "INSERT {0} ({1}) SELECT DISTINCT o.OwnerKey FROM sidata.CiOwnerStage AS o WHERE o.StageId = TRY_CONVERT(uniqueidentifier, JSON_VALUE({2}, '`$.stage')) AND o.Kind = JSON_VALUE({2}, '`$.kind');") -f $Table, $Column, $Param
}

function New-SIDataCiOwnerStage {
    <# A staging of owner keys for one lifecycle run, or $null when the database cannot say it has the table (the lists go as
       parameters as before). Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try {
        $a = & $Invoke (Get-SIDataCiOwnerStageTableSql) @{} 'reader'
        if (@(@($a) | Where-Object { $_ -is [System.Collections.IDictionary] -and [string]$_['Ready'] -eq 'si-owner-stage' }).Count -eq 0) { return $null }
        # what a run that stopped left behind (a day old)
        while ([long](& $Invoke 'SET NOCOUNT ON; DELETE TOP (50000) FROM sidata.CiOwnerStage WHERE StagedAt < DATEADD(day, -1, SYSUTCDATETIME()); SELECT @@ROWCOUNT;' @{} 'scalar') -gt 0) { }
        return @{ Invoke = $Invoke; Id = [guid]::NewGuid().ToString(); Kinds = @{} }
    } catch { return $null }
}

function ConvertTo-SIDataCiOwnerParam {
    <#
        The value of one owner-list parameter: with a staging (-Stage, New-SIDataCiOwnerStage) the keys are written to it in
        chunks of 5,000 under -Kind (once per kind) and the parameter is { "stage": <id>, "kind": <kind> }; without one, the
        JSON array as before.
    #>
    param($Stage, [Parameter(Mandatory)][string]$Kind, [AllowEmptyCollection()][string[]]$Keys = @())
    $ks = @($Keys | Where-Object { $_ })
    if ($null -eq $Stage) { return (ConvertTo-Json -InputObject @($ks) -Compress) }
    if (-not $Stage.Kinds.ContainsKey($Kind)) {
        for ($i = 0; $i -lt $ks.Count; $i += 5000) {
            $part = @($ks[$i..([Math]::Min($i + 5000, $ks.Count) - 1)])
            [void](& $Stage.Invoke "INSERT sidata.CiOwnerStage (StageId, Kind, OwnerKey) SELECT CONVERT(uniqueidentifier, @StageId), @Kind, LEFT(z.k, 450) FROM OPENJSON(@klist) WITH (k NVARCHAR(MAX) '$') z WHERE z.k IS NOT NULL AND z.k <> N'';" @{ StageId = $Stage.Id; Kind = $Kind; klist = (ConvertTo-Json -InputObject ([string[]]$part) -Compress) } 'nonquery')
        }
        $Stage.Kinds[$Kind] = $ks.Count
    }
    ConvertTo-Json -InputObject ([ordered]@{ stage = $Stage.Id; kind = $Kind }) -Compress
}

function Clear-SIDataCiOwnerStage {
    param($Stage)
    if ($null -eq $Stage) { return }
    try { while ([long](& $Stage.Invoke 'SET NOCOUNT ON; DELETE TOP (50000) FROM sidata.CiOwnerStage WHERE StageId = CONVERT(uniqueidentifier, @StageId); SELECT @@ROWCOUNT;' @{ StageId = $Stage.Id } 'scalar') -gt 0) { } } catch { }
}

function Get-SIDataSeamRows {
    <#
        The rows of a statement read through the database seam, ONE BY ONE. The data sync's seam (New-SIDataSqlInvoke) answers
        its rows as ONE array object (', $rows'): '@(& $Invoke ...)' then holds the whole answer as a single item, and a
        caller that reads a column of "the first row" reads nothing -- every count 0, no row of a list. That is how the
        finding lifecycle reported "0 new, 0 seen again" over 12,000 stored findings and how the owners to freeze were never
        found (2026-10-12). A seam that answers the rows themselves (the tests') is read the same way.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Sql, $Params = @{})
    $answer = & $Invoke $Sql $Params 'rows'
    foreach ($x in @($answer)) {
        if ($null -eq $x) { continue }
        if ($x -is [array]) { foreach ($y in $x) { if ($null -ne $y) { $y } } } else { $x }
    }
}

function Get-SIDataFindingFreezeRepairSql {
    <#
        ONE-TIME REPAIR. Until 2026-10-12 the owners whose absent findings must freeze were never found (Get-SIDataSeamRows),
        so the open findings of an asset that is left out (disabled and left out by a setting, or outside the collection
        scope) were counted absent and CLOSED AS FIXED after the usual complete runs -- absence is not a fix. This statement
        puts them back: a finding of an owner in @owners (every owner left out NOW) that was closed as 'remediated' (or, #690
        (34), as 'report changed' -- an absence close like it) on or
        after @since is open again as it was -- first detected and the reopen count kept, NOT counted as a reopen -- and the
        change is a row of the CI's history. It runs once: sidata.CiBuildState 'FindingFreezeRepair' holds when; a close made
        after that is never touched (from then on such a finding freezes while it is open). Other close reasons are kept.
        Answers one row: Reopened, Skipped.
    #>
    (@'
SET NOCOUNT ON;
SET XACT_ABORT ON;
IF OBJECT_ID('sidata.CiFindingState') IS NULL OR OBJECT_ID('sidata.CiBuildState') IS NULL
   OR EXISTS (SELECT 1 FROM sidata.CiBuildState WHERE Name = N'FindingFreezeRepair')
BEGIN
    SELECT 0 AS Reopened, 1 AS Skipped;
    RETURN;
END
DECLARE @from DATETIME2(3) = TRY_CONVERT(DATETIME2(3), @since, 127);
IF @from IS NULL
BEGIN
    SELECT 0 AS Reopened, 1 AS Skipped;
    RETURN;
END
DECLARE @o TABLE (OwnerKey NVARCHAR(450) NOT NULL PRIMARY KEY);
INSERT @o SELECT DISTINCT LEFT(z.k, 450) FROM OPENJSON(ISNULL(@owners, N'[]')) WITH (k NVARCHAR(MAX) '$') z WHERE z.k IS NOT NULL AND z.k <> N'';
/*ownstage:@o:@owners*/
DECLARE @r TABLE (CiId NVARCHAR(64) NULL, FindingKey NVARCHAR(256) NOT NULL, DetectedBy NVARCHAR(2000) NULL);
DECLARE @n INT = 0;
BEGIN TRANSACTION;
UPDATE s SET State = CASE WHEN s.ReopenedAt IS NOT NULL THEN N'reopened' ELSE N'open' END, ClosedAt = NULL, CloseReason = NULL, AbsentRuns = 0/*M{*/, ChangedAt = SYSUTCDATETIME()/*}M*/
OUTPUT inserted.CiId, inserted.FindingKey, inserted.DetectedBy INTO @r (CiId, FindingKey, DetectedBy)
FROM sidata.CiFindingState s JOIN @o o ON o.OwnerKey = s.OwnerKey
WHERE s.State = N'closed' AND s.CloseReason IN (N'remediated', N'report changed') AND s.ClosedAt >= @from;
SET @n = @@ROWCOUNT;
IF OBJECT_ID('sidata.CiChange') IS NOT NULL
    INSERT sidata.CiChange (CiId, Field, OldValue, NewValue, Source, Reason, RunId)
    SELECT r.CiId, N'finding', N'closed', N'open', LEFT(r.DetectedBy, 64),
           LEFT(CONCAT(r.FindingKey, N' -- closed while the asset was left out; open again as it was'), 512), NULL
    FROM @r r WHERE NULLIF(r.CiId, N'') IS NOT NULL;
INSERT sidata.CiBuildState (Name, Value) VALUES (N'FindingFreezeRepair', CONVERT(NVARCHAR(400), SYSUTCDATETIME(), 127));
COMMIT TRANSACTION;
SELECT @n AS Reopened, 0 AS Skipped;
'@).Replace('/*ownstage:@o:@owners*/', (Get-SIDataCiOwnerStageFillSql -Table '@o' -Column 'OwnerKey' -Param '@owners')) | ForEach-Object { ConvertTo-SIDataLifecycleMarkText $_ }
}

function Get-SIDataFindingFrozenOwners {
    <#
        PURE. #533 rule 4 -- the OWNER keys whose absent open findings this run must FREEZE. -OpenStates: the open lifecycle rows
        (OwnerKey, FindingKey); -Items: this collection's findings (ConvertTo-SIDataFindingStateItems' input); -DisabledOwners:
        the owner keys of disabled assets left out by a setting (Get-SIDataDisabledOwnerKeys). Of the open findings ABSENT from
        this collection, Split-SIAbsentByDisabled keeps those of a disabled owner apart; their owners are returned (distinct).
    #>
    param([AllowEmptyCollection()][object[]]$OpenStates = @(), [AllowEmptyCollection()][object[]]$Items = @(), [AllowEmptyCollection()][string[]]$DisabledOwners = @())
    if (@($DisabledOwners).Count -eq 0) { return }
    if (-not (Get-Command -Name Split-SIAbsentByDisabled -ErrorAction SilentlyContinue)) {
        . ([System.IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'SI-DisabledAssets.ps1'))
    }
    $present = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($i in @(ConvertTo-SIDataFindingStateItems -Items @($Items))) { [void]$present.Add(('{0}|{1}' -f $i.OwnerKey, $i.FindingKey)) }
    $absent = @(foreach ($s in @($OpenStates)) {
            if ($null -eq $s) { continue }
            $o = [string](Get-SIItemValueOrNull $s 'OwnerKey'); $k = [string](Get-SIItemValueOrNull $s 'FindingKey')
            if ($o -and -not $present.Contains(('{0}|{1}' -f $o, $k))) { [pscustomobject]@{ OwnerKey = $o; FindingKey = $k } }
        })
    $split = Split-SIAbsentByDisabled -Items $absent -FrozenKeys @($DisabledOwners) -KeyOf { param($x) $x.OwnerKey }
    # the owner keys as items: the caller's @(...) is the list of keys (one wrapped array would be sent as [[...]] and
    # freeze nothing)
    @($split.Frozen | ForEach-Object { $_.OwnerKey }) | Sort-Object -Unique
}

function Get-SIDataDisabledOwnerKeys {
    <#
        PURE. #533 -- the lifecycle OWNER keys of disabled assets: 'asset:<id lower>' for each SI_AssetId, and the CI id (the
        correlation map's SI_CorrelationId -- the CI key) each one is a member of. -MapRows: SI_AssetId, SI_CorrelationId.
    #>
    param([AllowEmptyCollection()][string[]]$AssetIds = @(), [AllowEmptyCollection()][object[]]$MapRows = @())
    $ids = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($a in @($AssetIds)) { if ($a) { [void]$ids.Add($a.Trim()) } }
    $out = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($a in $ids) { [void]$out.Add('asset:' + $a.ToLowerInvariant()) }
    foreach ($m in @($MapRows)) {
        if ($null -eq $m) { continue }
        $aid = [string](Get-SIItemValueOrNull $m 'SI_AssetId'); $ci = [string](Get-SIItemValueOrNull $m 'SI_CorrelationId')
        if ($aid -and $ci -and $ids.Contains($aid.Trim())) { [void]$out.Add($ci.Trim()) }
    }
    # the keys as items: the caller's @(...) is the list of keys (one wrapped array bound to [string[]] is ONE joined key)
    @($out)
}

function Get-SIDataCiDailyDetailSql {
    <#
        Today's sidata.CiDaily rows get the open findings by severity (not exempted) and the risk-factor count -- dynamic SQL so a
        database without the new columns compiles and skips. Answers the rows updated.
        #855 W7: only OPEN findings count, as the CI's own totals (Get-SIDataCiTotalsSql): a finding whose lifecycle row is
        closed is not, and a RETIRED CI has none.
    #>
    param([switch]$Ranged)
    $sql = @'
SET NOCOUNT ON;
IF COL_LENGTH('sidata.CiDaily', 'FactorCount') IS NULL OR COL_LENGTH('sidata.CiDaily', 'OpenCritical') IS NULL BEGIN SELECT 0; RETURN; END
EXEC sp_executesql N'
UPDATE d SET OpenCritical = ISNULL(s.Crit, 0), OpenHigh = ISNULL(s.High, 0), OpenMedium = ISNULL(s.Med, 0), OpenLow = ISNULL(s.Low, 0),
       FactorCount = CASE WHEN ISNULL(c.RiskFactors, N'''') = N'''' THEN 0 ELSE LEN(c.RiskFactors) - LEN(REPLACE(c.RiskFactors, N'';'', N'''')) + 1 END
FROM sidata.CiDaily d JOIN sidata.Ci c ON c.CiId = d.CiId
LEFT JOIN (SELECT CiId, SUM(CASE WHEN Severity = N''critical'' THEN 1 ELSE 0 END) AS Crit, SUM(CASE WHEN Severity = N''high'' THEN 1 ELSE 0 END) AS High,
                  SUM(CASE WHEN Severity = N''medium'' THEN 1 ELSE 0 END) AS Med, SUM(CASE WHEN Severity = N''low'' THEN 1 ELSE 0 END) AS Low
           FROM sidata.CiFinding AS f WHERE f.CiId IS NOT NULL AND ISNULL(f.ExemptionId, N'''') = N''''/*R:f.CiId*/
             AND NOT EXISTS (SELECT 1 FROM sidata.CiFindingState AS x WHERE x.OwnerKey = f.CiId AND x.FindingKey = f.FindingKey AND x.State = N''closed'')
           GROUP BY f.CiId) s ON s.CiId = d.CiId AND ISNULL(c.Lifecycle, N'''') <> N''retired''
WHERE d.[Day] = CONVERT(date, SYSUTCDATETIME())/*R:d.CiId*/;
SELECT @@ROWCOUNT;'/*RP*/;
'@
    if ($Ranged) { return $sql }
    Convert-SIDataFindingStateRangeText -Sql $sql
}

function Get-SIDataFindingSlaDays {
    <#
        PURE. #494 the SLA in days per severity from the settings SI_Pro_FindingSla_CriticalDays / _HighDays / _MediumDays /
        _LowDays (defaults 15 / 30 / 60 / 90 -- #1388 owner 2026-11-25 "Stricter: 15/30/60/90", medium was 90, low 180; 0 = no
        due date for that severity; anything not a whole number 0-3650 = the default). The critical days are the days of a
        Very High finding too (SI's top severity; the Rating column says Critical).
        #1388 SI_Pro_FindingSla_ExploitedDays (default 14, 0 = off -- owner 2026-11-25 "Exploit verified/kit only", then
        "Verified/kit, build now"): the days a CVE finding whose exploit is VERIFIED or IN AN EXPLOIT KIT has to be fixed,
        whatever its severity -- its due date is the first detection + the smaller of the two (CISA BOD 22-01).
        Answers @{ critical; high; medium; low; exploited }.
    #>
    param($Critical = $global:SI_Pro_FindingSla_CriticalDays, $High = $global:SI_Pro_FindingSla_HighDays, $Medium = $global:SI_Pro_FindingSla_MediumDays,
          $Low = $global:SI_Pro_FindingSla_LowDays, $Exploited = $global:SI_Pro_FindingSla_ExploitedDays)
    $one = {
        param($v, [int]$d)
        $x = 0
        if ($null -ne $v -and "$v".Trim() -ne '' -and [int]::TryParse(([string]$v).Trim(), [ref]$x) -and $x -ge 0 -and $x -le 3650) { return $x }
        $d
    }
    [ordered]@{ critical = (& $one $Critical 15); high = (& $one $High 30); medium = (& $one $Medium 60); low = (& $one $Low 90); exploited = (& $one $Exploited 14) }
}

function Get-SIDataFindingModelSql {
    <#
        #494 FINDINGS PER CI -- ONE MODEL. After the lifecycle step, the open lifecycle rows (and those closed at this
        collection) get what the other parts know of the finding, set-based, written only where a value differs:
          FindingType, Title     the finding as stored (sidata.CiFinding)
          Owner, OwnerSource     the owner of the CI's most critical business service (si_service_owner, 'service'), else the
                                 CI's CMDB owner (si_cmdb_owner, 'cmdb'), else the CI's own owner (si_owner, 'ci')
          ServiceKeys, ServiceCriticality   the services that own the CI (sidata.CiService) and the criticality it inherits
          SlaDays, DueAt         the SLA of the severity (@crit / @high / @med / @low days; 0 = none) from the first detection,
                                 or from the last reopen. #1388 a CVE whose exploit is VERIFIED or IN AN EXPLOIT KIT
                                 (sidata.CveSummary.ExploitVerified / InExploitKit of the newest collection that has them,
                                 Get-SIDataCveExploitSql -- never the mere "exploit available"; owner 2026-11-25 "Verified/kit,
                                 build now") gets @exp days when that is fewer (or its severity has none); @exp 0 = off. The remediation
                                 tasks, their pages and the ticket fields (u_due_date) take the provider's own due date
                                 (si_fix_due_date) where it is set ("Provider's date wins if set") and DueAt for the rest.
          ExemptionReason, ExemptedUntil    the exemption in force (cfg.Exemption, Pro)
          TicketState / ClosedAt / CloseReason   the vulnerability close-loop's record (vuln.VulnerabilityItem, Pro)
          Excluded               #533: the asset is disabled and left out by a setting (@dis = its owner keys) -- its findings
                                 are kept as they were, never resolved or closed
        Every part a database does not carry is skipped (dynamic SQL); a database without the new columns answers Skipped = 1.
    #>
    # -Ranged (2026-10-29): ONE OwnerKey range of the states (/*R:s.OwnerKey*/; Invoke-SIDataFindingModel) -- each state is
    # written from its own CI, finding and exemption, so the ranges write exactly what the one statement wrote
    param([switch]$Ranged)
    $sql = (@'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.CiFindingState') IS NULL OR COL_LENGTH('sidata.CiFindingState', 'DueAt') IS NULL OR COL_LENGTH('sidata.CiFindingState', 'Excluded') IS NULL
BEGIN
    SELECT 0 AS Updated, 0 AS Exempted, 0 AS Tickets, 1 AS Skipped;
    RETURN;
END
DECLARE @n INT = 0, @ne INT = 0, @nt INT = 0;
DECLARE @cr INT = TRY_CONVERT(INT, @crit), @hi INT = TRY_CONVERT(INT, @high), @me INT = TRY_CONVERT(INT, @med), @lo INT = TRY_CONVERT(INT, @low);
-- #1388 the days of an actively exploited CVE (verified / in a kit; 0 = off) and the newest collection whose per-CVE rows say
-- which are (named through dynamic SQL: the statement compiles on a database the updater has not updated yet)
DECLARE @ex INT = ISNULL(TRY_CONVERT(INT, @exp), 0);
CREATE TABLE #xc (Cve NVARCHAR(100) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
IF @ex > 0 AND OBJECT_ID('sidata.CveSummary') IS NOT NULL AND COL_LENGTH('sidata.CveSummary', 'ExploitVerified') IS NOT NULL AND COL_LENGTH('sidata.CveSummary', 'InExploitKit') IS NOT NULL
    EXEC sp_executesql N'
DECLARE @o INT = (SELECT TOP (1) c.CollectionId FROM sidata.Collection c WHERE EXISTS (SELECT 1 FROM sidata.CveSummary cv WHERE cv.CollectionId = c.CollectionId AND cv.ExploitVerified IS NOT NULL) ORDER BY c.CollectionTime DESC);
INSERT #xc (Cve) SELECT cv.Cve FROM sidata.CveSummary cv WHERE cv.CollectionId = @o AND (cv.ExploitVerified = 1 OR cv.InExploitKit = 1);';
DECLARE @last DATETIME2(3) = (SELECT TOP 1 TRY_CONVERT(DATETIME2(3), Value, 127) FROM sidata.CiBuildState WHERE Name = N'FindingStateSnapshot');
IF @last IS NULL SET @last = '19000101';
CREATE TABLE #fz (OwnerKey NVARCHAR(450) NOT NULL PRIMARY KEY);
INSERT #fz SELECT DISTINCT LEFT(z.k, 450) FROM OPENJSON(ISNULL(@dis, N'[]')) WITH (k NVARCHAR(MAX) '$') z WHERE z.k IS NOT NULL AND z.k <> N'';
/*ownstage:#fz:@dis*/
-- 3.1.66 (moved on purpose 2026-12-01: owner 'are there more findings that kills time unneccassary') a state WITHOUT a CI
-- reads its stored finding by asset id: N'asset:' + LOWER(AssetId) can use no index, so it was matched per state against
-- every stored finding of its key. Now ONCE per statement (per range): the newest stored finding per (asset owner key,
-- finding key) of the finding keys those states have, hash-joined -- the same candidates, the same newest one.
-- Its CI too: Risk Analysis may have left a finding under its asset id while the data sync found the CI of that id -- the finding
-- then stands at the CI, and the state gets the CI's owner and services as well.
CREATE TABLE #am (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL, FindingKey NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL,
    FindingType NVARCHAR(32) COLLATE DATABASE_DEFAULT NULL, Title NVARCHAR(1000) COLLATE DATABASE_DEFAULT NULL, CiId NVARCHAR(64) COLLATE DATABASE_DEFAULT NULL, PRIMARY KEY (OwnerKey, FindingKey));
INSERT #am (OwnerKey, FindingKey, FindingType, Title, CiId)
SELECT x.OwnerKey, x.FindingKey, x.FindingType, x.Title, x.CiId
FROM (SELECT N'asset:' + LOWER(cf.AssetId) AS OwnerKey, cf.FindingKey, cf.FindingType, cf.Title, NULLIF(cf.CiId, N'') AS CiId,
             ROW_NUMBER() OVER (PARTITION BY N'asset:' + LOWER(cf.AssetId), cf.FindingKey ORDER BY cf.CollectionTime DESC, cf.CiFindingId DESC) AS rn
      FROM sidata.CiFinding cf
      WHERE cf.AssetId IS NOT NULL
        AND cf.FindingKey IN (SELECT s.FindingKey FROM sidata.CiFindingState s WHERE s.CiId IS NULL AND (s.State <> N'closed' OR s.ClosedAt >= @last)/*R:s.OwnerKey*/)) x
WHERE x.rn = 1
  AND EXISTS (SELECT 1 FROM sidata.CiFindingState s WHERE s.CiId IS NULL AND s.OwnerKey = x.OwnerKey AND s.FindingKey = x.FindingKey/*R:s.OwnerKey*/);
-- per CI once (not per finding): its owner, the services that own it, the criticality it inherits
CREATE TABLE #o (CiId NVARCHAR(64) NOT NULL PRIMARY KEY, Owner NVARCHAR(256) NULL, OwnerSource NVARCHAR(16) NULL, ServiceKeys NVARCHAR(1000) NULL, ServiceCriticality NVARCHAR(64) NULL);
INSERT #o (CiId, Owner, OwnerSource, ServiceCriticality)
SELECT c.CiId,
       LEFT(COALESCE(NULLIF(JSON_VALUE(c.DocJson, '$.si_service_owner'), N''), NULLIF(JSON_VALUE(c.DocJson, '$.si_cmdb_owner'), N''), NULLIF(JSON_VALUE(c.DocJson, '$.si_owner'), N'')), 256),
       CASE WHEN NULLIF(JSON_VALUE(c.DocJson, '$.si_service_owner'), N'') IS NOT NULL THEN N'service'
            WHEN NULLIF(JSON_VALUE(c.DocJson, '$.si_cmdb_owner'), N'') IS NOT NULL THEN N'cmdb'
            WHEN NULLIF(JSON_VALUE(c.DocJson, '$.si_owner'), N'') IS NOT NULL THEN N'ci' END,
       LEFT(JSON_VALUE(c.DocJson, '$.si_service_criticality'), 64)
FROM sidata.Ci c
WHERE ISJSON(c.DocJson) = 1 AND c.CiId IN (SELECT s.CiId FROM sidata.CiFindingState s WHERE s.CiId IS NOT NULL AND (s.State <> N'closed' OR s.ClosedAt >= @last)/*R:s.OwnerKey*/
                                             UNION SELECT a.CiId FROM #am a WHERE a.CiId IS NOT NULL);
IF OBJECT_ID('sidata.CiService') IS NOT NULL
    UPDATE o SET ServiceKeys = LEFT((SELECT STRING_AGG(CAST(cs.ServiceKey AS NVARCHAR(MAX)), N';') WITHIN GROUP (ORDER BY cs.ServiceKey) FROM sidata.CiService cs WHERE cs.CiId = o.CiId), 1000)
    FROM #o o;
-- the new columns are written through dynamic SQL: this statement compiles on a database the updater has not updated yet
EXEC sp_executesql N'
UPDATE s SET
    FindingType = COALESCE(LEFT(f.FindingType, 32), s.FindingType),
    Title = COALESCE(LEFT(f.Title, 400), s.Title),
    Owner = o.Owner, OwnerSource = o.OwnerSource, ServiceKeys = o.ServiceKeys, ServiceCriticality = o.ServiceCriticality,
    SlaDays = x.Sla,
    DueAt = CASE WHEN x.Sla > 0 THEN DATEADD(day, x.Sla, COALESCE(s.ReopenedAt, s.FirstDetected)) END,
    Excluded = CASE WHEN s.State <> N''closed'' AND EXISTS (SELECT 1 FROM #fz z WHERE z.OwnerKey = s.OwnerKey) THEN 1 ELSE 0 END,
    ModelAt = SYSUTCDATETIME()
FROM sidata.CiFindingState s
LEFT JOIN #am ac ON s.CiId IS NULL AND ac.OwnerKey = s.OwnerKey AND ac.FindingKey = s.FindingKey
LEFT JOIN #o o ON o.CiId = COALESCE(s.CiId, ac.CiId)
-- #881 the two cases apart (the one OR made every state scan the findings per CI): a state of a CI seeks the clustered key
-- (CiId, FindingKey) -- only a state without a CI reads by its asset id -- the same candidates, the same newest one
OUTER APPLY (SELECT TOP (1) u.FindingType, u.Title FROM (
                 SELECT TOP (1) cf.FindingType, cf.Title, cf.CollectionTime FROM sidata.CiFinding cf
                 WHERE s.CiId IS NOT NULL AND cf.CiId = s.CiId AND cf.FindingKey = s.FindingKey ORDER BY cf.CollectionTime DESC
                 UNION ALL
                 SELECT am.FindingType, am.Title, CAST(NULL AS DATETIME2(3)) FROM #am am
                 WHERE s.CiId IS NULL AND am.OwnerKey = s.OwnerKey AND am.FindingKey = s.FindingKey) u
             ORDER BY u.CollectionTime DESC) f
CROSS APPLY (SELECT CASE LOWER(REPLACE(REPLACE(ISNULL(s.Severity, N''''), N'' '', N''''), N''-'', N''''))
                        WHEN N''critical'' THEN @crit WHEN N''veryhigh'' THEN @crit WHEN N''high'' THEN @high
                        WHEN N''mediumhigh'' THEN @med WHEN N''medium'' THEN @med WHEN N''moderate'' THEN @med WHEN N''low'' THEN @low ELSE NULL END AS Sla) x0
-- #1388 an ACTIVELY EXPLOITED CVE -- its exploit VERIFIED or IN AN EXPLOIT KIT (sidata.CveSummary.ExploitVerified / InExploitKit
-- of the newest collection that has them; never the exploit-available flag): the exploited days when they are fewer than its
-- severity''s (or it has none) -- a seek per state, only when @exp > 0
CROSS APPLY (SELECT CASE WHEN @exp > 0 AND (x0.Sla IS NULL OR x0.Sla = 0 OR x0.Sla > @exp) AND s.FindingKey LIKE N''CVE-%''
                          AND EXISTS (SELECT 1 FROM #xc xc WHERE xc.Cve = s.FindingKey)
                         THEN @exp ELSE x0.Sla END AS Sla) x
WHERE (s.State <> N''closed'' OR s.ClosedAt >= @last)/*R:s.OwnerKey*/
  AND (ISNULL(s.Owner, N'''') <> ISNULL(o.Owner, N'''') OR ISNULL(s.OwnerSource, N'''') <> ISNULL(o.OwnerSource, N'''')
       OR ISNULL(s.ServiceKeys, N'''') <> ISNULL(o.ServiceKeys, N'''') OR ISNULL(s.ServiceCriticality, N'''') <> ISNULL(o.ServiceCriticality, N'''')
       OR ISNULL(s.SlaDays, -1) <> ISNULL(x.Sla, -1)
       OR ISNULL(s.DueAt, ''19000101'') <> ISNULL(CASE WHEN x.Sla > 0 THEN DATEADD(day, x.Sla, COALESCE(s.ReopenedAt, s.FirstDetected)) END, ''19000101'')
       OR s.Excluded <> CASE WHEN s.State <> N''closed'' AND EXISTS (SELECT 1 FROM #fz z WHERE z.OwnerKey = s.OwnerKey) THEN 1 ELSE 0 END
       OR (f.Title IS NOT NULL AND ISNULL(s.Title, N'''') <> LEFT(f.Title, 400)) OR (f.FindingType IS NOT NULL AND ISNULL(s.FindingType, N'''') <> LEFT(f.FindingType, 32)));
SET @n = @@ROWCOUNT;',
    N'@crit INT, @high INT, @med INT, @low INT, @exp INT, @last DATETIME2(3), @n INT OUTPUT/*RPL*/',
    @crit = @cr, @high = @hi, @med = @me, @low = @lo, @exp = @ex, @last = @last, @n = @n OUTPUT/*RPV*/;
-- the exemption in force (Pro: cfg.Exemption)
IF OBJECT_ID('cfg.Exemption') IS NOT NULL
    EXEC sp_executesql N'
UPDATE s SET ExemptionReason = CASE WHEN s.ExemptionId IS NULL THEN NULL ELSE LEFT(e.Reason, 400) END,
             ExemptedUntil = CASE WHEN s.ExemptionId IS NULL THEN NULL ELSE e.ExpiresAt END
FROM sidata.CiFindingState s
LEFT JOIN cfg.Exemption e ON CONVERT(NVARCHAR(64), e.ExemptionId) = s.ExemptionId AND e.RevokedAt IS NULL
WHERE s.State <> N''closed''/*R:s.OwnerKey*/
  AND (ISNULL(s.ExemptionReason, N'''') <> ISNULL(CASE WHEN s.ExemptionId IS NULL THEN NULL ELSE LEFT(e.Reason, 400) END, N'''')
       OR ISNULL(s.ExemptedUntil, ''19000101'') <> ISNULL(CASE WHEN s.ExemptionId IS NULL THEN NULL ELSE e.ExpiresAt END, ''19000101''));
SET @ne = @@ROWCOUNT;', N'@ne INT OUTPUT/*RPL*/', @ne = @ne OUTPUT/*RPV*/;
-- the vulnerability close-loop's record of the same finding (Pro: vuln.VulnerabilityItem -- the CI key and the finding key)
IF OBJECT_ID('vuln.VulnerabilityItem') IS NOT NULL
    EXEC sp_executesql N'
UPDATE s SET TicketState = v.State, TicketClosedAt = v.ClosedAt, TicketCloseReason = LEFT(v.CloseReason, 400)
FROM sidata.CiFindingState s
CROSS APPLY (SELECT TOP (1) vi.State, vi.ClosedAt, vi.CloseReason FROM vuln.VulnerabilityItem vi
             WHERE vi.CorrelationId = s.CiId AND vi.Cve = LEFT(s.FindingKey, 100) ORDER BY vi.UpdatedAt DESC) v
WHERE s.CiId IS NOT NULL/*R:s.OwnerKey*/
  AND (ISNULL(s.TicketState, N'''') <> ISNULL(v.State, N'''') OR ISNULL(s.TicketClosedAt, ''19000101'') <> ISNULL(v.ClosedAt, ''19000101'')
       OR ISNULL(s.TicketCloseReason, N'''') <> ISNULL(LEFT(v.CloseReason, 400), N''''));
SET @nt = @@ROWCOUNT;', N'@nt INT OUTPUT/*RPL*/', @nt = @nt OUTPUT/*RPV*/;
SELECT @n AS Updated, @ne AS Exempted, @nt AS Tickets, 0 AS Skipped;
'@).Replace('/*ownstage:#fz:@dis*/', (Get-SIDataCiOwnerStageFillSql -Table '#fz' -Column 'OwnerKey' -Param '@dis'))
    if ($Ranged) { return $sql }
    Convert-SIDataFindingStateRangeText -Sql $sql
}

function Get-SIDataCiDailyGraphSql {
    <#
        #495 today's sidata.CiDaily rows get the CI's lifecycle, internet exposure, how many services own it, the criticality
        it inherits, its active relations and its overdue / exempted findings -- dynamic SQL so a database without the
        columns (or the graph tables) skips. Answers the rows updated.
    #>
    param([switch]$Ranged)
    $sql = @'
SET NOCOUNT ON;
IF COL_LENGTH('sidata.CiDaily', 'RelationCount') IS NULL OR OBJECT_ID('sidata.CiService') IS NULL OR OBJECT_ID('sidata.CiRelation') IS NULL
   OR COL_LENGTH('sidata.CiFindingState', 'DueAt') IS NULL BEGIN SELECT 0; RETURN; END
EXEC sp_executesql N'
UPDATE d SET Lifecycle = c.Lifecycle, InternetExposed = c.InternetExposed,
       ServiceCount = (SELECT COUNT(*) FROM sidata.CiService sv WHERE sv.CiId = d.CiId),
       ServiceCriticality = LEFT(JSON_VALUE(c.DocJson, ''$.si_service_criticality''), 64),
       -- 3.1.66 (moved on purpose 2026-12-01: owner ''are there more findings that kills time unneccassary''): the relations
       -- from the CI (From index) plus those to it (To index) minus those both from and to it -- the count of the one OR,
       -- which could use neither index
       RelationCount = (SELECT COUNT(*) FROM sidata.CiRelation r WHERE r.FromCiId = d.CiId AND r.State = N''active'')
                     + (SELECT COUNT(*) FROM sidata.CiRelation r WHERE r.ToCiId = d.CiId AND r.State = N''active'')
                     - (SELECT COUNT(*) FROM sidata.CiRelation r WHERE r.FromCiId = d.CiId AND r.ToCiId = d.CiId AND r.State = N''active''),
       OverdueFindings = (SELECT COUNT(*) FROM sidata.CiFindingState s WHERE s.CiId = d.CiId AND s.State <> N''closed'' AND s.Excluded = 0 AND s.DueAt < SYSUTCDATETIME()
                            AND NOT (s.ExemptionId IS NOT NULL AND (s.ExemptedUntil IS NULL OR s.ExemptedUntil > SYSUTCDATETIME()))),
       ExemptedFindings = (SELECT COUNT(*) FROM sidata.CiFindingState s WHERE s.CiId = d.CiId AND s.State <> N''closed''
                            AND s.ExemptionId IS NOT NULL AND (s.ExemptedUntil IS NULL OR s.ExemptedUntil > SYSUTCDATETIME()))
FROM sidata.CiDaily d JOIN sidata.Ci c ON c.CiId = d.CiId
WHERE d.[Day] = CONVERT(date, SYSUTCDATETIME()) AND ISJSON(c.DocJson) = 1/*R:d.CiId*/;
SELECT @@ROWCOUNT;'/*RP*/;
'@
    if ($Ranged) { return $sql }
    Convert-SIDataFindingStateRangeText -Sql $sql
}

function Get-SIDataCiRetentionSql {
    <#
        The history tables kept as long as set: @change / @daily / @state = days. Answers the rows removed. ONE BATCH of at
        most -Batch rows per table (a literal whole number): the caller repeats it until a batch removes less than that
        (Invoke-SIDataCiRetention -- every expired row goes, however many; owner 2026-10-22: "i accept no limits").
    #>
    param([int]$Batch = 50000)
    $b = [Math]::Max(1, $Batch)
    $text = @'
SET NOCOUNT ON;
DECLARE @n INT = 0;
IF OBJECT_ID('sidata.CiChange') IS NOT NULL BEGIN DELETE TOP (50000) FROM sidata.CiChange WHERE ChangedAt < DATEADD(day, -TRY_CONVERT(INT, @change), SYSUTCDATETIME()); SET @n += @@ROWCOUNT; END
IF OBJECT_ID('sidata.CiDaily') IS NOT NULL BEGIN DELETE TOP (50000) FROM sidata.CiDaily WHERE [Day] < DATEADD(day, -TRY_CONVERT(INT, @daily), CONVERT(date, SYSUTCDATETIME())); SET @n += @@ROWCOUNT; END
IF OBJECT_ID('sidata.CiFindingState') IS NOT NULL BEGIN DELETE TOP (50000) FROM sidata.CiFindingState/*M{*/ OUTPUT deleted.OwnerKey, deleted.FindingKey, deleted.CiId INTO sidata.CiFindingStateGone (OwnerKey, FindingKey, CiId)/*}M*/ WHERE State = N'closed' AND ClosedAt < DATEADD(day, -TRY_CONVERT(INT, @state), SYSUTCDATETIME()); SET @n += @@ROWCOUNT; END
SELECT @n;
'@
    ConvertTo-SIDataLifecycleMarkText ($text.Replace('TOP (50000)', ('TOP ({0})' -f $b)))
}

function Invoke-SIDataCiRetention {
    <#
        Removes EVERY expired history row (Get-SIDataCiRetentionSql), batch after batch until a batch removes less than its
        size -- never one batch per run (a large install adds more rows a day than one batch). The batch is sized from the
        measured time of the one before (aim -TargetMs; Get-SIDataNextSize -- a measurement, not a ceiling) and paced by
        the database's own load (SI-SqlPacing.ps1). One progress line a minute while it runs. Answers the rows removed.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][hashtable]$Params, [scriptblock]$Log, [long]$TargetMs = 5000, [long]$Batch = 50000)
    if (-not $Log) { $Log = { param($l, $m) } }
    $total = 0L; $clock = [Diagnostics.Stopwatch]::StartNew(); $said = 0.0; $lastMs = 0L
    $paced = [bool](Get-Command -Name Invoke-SISqlPacing -ErrorAction SilentlyContinue)
    # 2026-12-01 (3.1.66) a delete of retention: paced as before, whether people use the web app or not
    $always = @{}; if ($paced -and (Get-Command -Name Invoke-SISqlPacing).Parameters.ContainsKey('AlwaysPace')) { $always['AlwaysPace'] = $true }
    while ($true) {
        if ($paced) { $pace = Invoke-SISqlPacing -Invoke $Invoke -LastBatchMs $lastMs -Log $Log @always; if ($pace.Shrink) { $Batch = [Math]::Max(1000L, [long][Math]::Floor($Batch / 2)) } }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $v = & $Invoke (Get-SIDataCiRetentionSql -Batch ([int][Math]::Min([double][int]::MaxValue, [double]$Batch))) $Params 'scalar'
        $n = 0L; if ($null -ne $v -and -not ($v -is [System.DBNull])) { $n = [long]$v }
        $lastMs = $sw.ElapsedMilliseconds
        $total += $n
        if ($n -lt $Batch) { break }
        if (($clock.Elapsed.TotalSeconds - $said) -ge 60) { $said = $clock.Elapsed.TotalSeconds; & $Log 'INFO' ("v3 model    : history kept as long as set -- {0:N0} expired row(s) removed so far" -f $total) }
        $Batch = Get-SIDataNextSize -Current $Batch -ElapsedMs $lastMs -TargetMs $TargetMs -Minimum 1000
    }
    $total
}

function Get-SIDataRetentionDays {
    <# PURE. A whole number of days from a setting value, or the default (also for anything below 1). #>
    param($Value, [int]$Default)
    $n = 0
    if ($null -ne $Value -and [int]::TryParse(([string]$Value).Trim(), [ref]$n) -and $n -ge 1) { return $n }
    $Default
}

function Test-SIDataFindingCollectionComplete {
    <#
        Was the finding collection (-SnapshotTime) produced by COMPLETE Risk Analysis runs? The vulnerability loop's rule
        (Test-SIVulnSnapshotComplete over the run-health END heartbeats). Anything that cannot be shown -- no reader, no heartbeat,
        an error -- is NOT complete: unknown never closes a finding. Returns @{ Complete; Reason; FrozenReports }.
        -Invoke (the data database, 'reader'): PER REPORT -- a run that is partial only because named reports could not be
        completed is complete for every other report; FrozenReports names those reports (Resolve-SIReportScopedComplete).
        #1786: the list is asked on EVERY run, also one that ended well -- it names the reports that can't be verified in it,
        and when it cannot be read nothing closes in that run.
    #>
    param([AllowNull()]$SnapshotTime, [scriptblock]$ReadOrSkip, [datetime]$Now = [datetime]::UtcNow, [scriptblock]$Invoke)
    try {
        $snap = $null
        if ($SnapshotTime -is [datetime]) { $snap = $SnapshotTime } elseif ($SnapshotTime) { $snap = [datetime]::Parse([string]$SnapshotTime, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) }
        if ($null -eq $snap) { return [pscustomobject]@{ Complete = $false; Reason = 'the collection has no time' } }
        if (-not $ReadOrSkip) { return [pscustomobject]@{ Complete = $false; Reason = 'no run-health reader' } }
        if (-not (Get-Command -Name Test-SIVulnSnapshotComplete -ErrorAction SilentlyContinue)) {
            . ([System.IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'close-loop', '_shared', 'SI-VulnDesired.ps1'))
        }
        $a = & $ReadOrSkip (Get-SIVulnRunHealthKql) 'SI_RunHealth_CL'
        $runs = @(@($a) | Where-Object { $_ } | ForEach-Object {
                $st = $null; try { $st = [datetime]::Parse([string]$_.StartedAt, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { }
                [pscustomobject]@{ StartedAt = $st; DurationSec = $_.DurationSec; ExitReason = [string]$_.ExitReason } })
        $v = Test-SIVulnSnapshotComplete -SnapshotTime $snap.ToUniversalTime() -Runs $runs -Now $Now
        if ($Invoke -and (Get-Command -Name Resolve-SIReportScopedComplete -ErrorAction SilentlyContinue)) {
            $rep = Read-SIReportCompleteness -Invoke $Invoke -SnapshotTime $snap -Mode reader
            return (Resolve-SIReportScopedComplete -Complete $v -SnapshotTime $snap.ToUniversalTime() -Runs $runs -Reports $rep -Now $Now)
        }
        return [pscustomobject]@{ Complete = [bool]$v.Complete; Reason = [string]$v.Reason; FrozenReports = [string[]]@() }
    } catch {
        return [pscustomobject]@{ Complete = $false; Reason = ('completeness could not be shown -- {0}' -f $_.Exception.Message) }
    }
}

function Get-SIDataFindingFreezeRepairSince {
    <# PURE. The one-time repair looks at closes from the day the freeze of a left-out asset's findings was shipped: before it nothing claimed to freeze them. #>
    '2026-10-10T00:00:00.000'
}

# =====================================================================================================================
#  ONE-TIME REPAIR OF STALE OPEN LIFECYCLE ROWS (REMOVE-ME once it has run everywhere: the setting, these two functions
#  and their call in Invoke-SIDataCiLifecycle). Before the empty-CI-id fix, a finding no CI holds could keep '' as its
#  CI id, and a finding moved from an asset key to a CI key stayed open under the old key while it was frozen. Setting
#  SI_Pro_LifecycleStaleOpenRepair: off (the default) = nothing; count = read only, says per install how many rows it would
#  change and what they would become; apply = once (sidata.CiBuildState 'LifecycleStaleOpenRepair'), in one transaction,
#  after the lifecycle of a COMPLETE collection: an empty CI id becomes none (nothing visible changes), and an open
#  finding under an asset key that the newest collection reports open under the CI its stored finding names closes as
#  'rekeyed'. Nothing is deleted; every other open row is only counted -- it goes through the normal absence rule.
# =====================================================================================================================

function Get-SIDataLifecycleStaleOpenRepairMode {
    <# PURE. off | count | apply from the setting value (anything else = off). #>
    param($Value = $(Get-Variable -Name SI_Pro_LifecycleStaleOpenRepair -Scope Global -ValueOnly -ErrorAction SilentlyContinue))
    $v = ([string]$Value).Trim().ToLowerInvariant()
    if ($v -in 'count', 'apply') { return $v }
    'off'
}

function Get-SIDataLifecycleStaleOpenRepairSql {
    <#
        The repair's ONE statement. @apply = '1' changes the rows (once), anything else only counts. Answers one row:
        Skipped, Note, EmptyCiId (rows whose CI id is '' -- they get none), Rekeyed (open under an asset key, not in the
        newest processed collection, open under the CI the stored finding links that asset to and seen in it -- they close
        as 'rekeyed'), LinkedOpen / UnlinkedOpen (the other open asset-key rows absent from the newest collection whose
        asset the stored findings or the CI links tie to exactly one CI / to none or several -- counted only), NoDetectedBy
        (open rows absent from the newest collection that name no report -- counted only), Applied.
    #>
    @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
IF OBJECT_ID('sidata.CiFindingState') IS NULL OR OBJECT_ID('sidata.CiBuildState') IS NULL OR OBJECT_ID('sidata.CiFinding') IS NULL OR OBJECT_ID('sidata.CiLink') IS NULL
BEGIN
    SELECT 1 AS Skipped, N'the database does not have the lifecycle tables' AS Note, 0 AS EmptyCiId, 0 AS Rekeyed, 0 AS LinkedOpen, 0 AS UnlinkedOpen, 0 AS NoDetectedBy, 0 AS Applied;
    RETURN;
END
IF EXISTS (SELECT 1 FROM sidata.CiBuildState WHERE Name = N'LifecycleStaleOpenRepair')
BEGIN
    SELECT 1 AS Skipped, N'already applied' AS Note, 0 AS EmptyCiId, 0 AS Rekeyed, 0 AS LinkedOpen, 0 AS UnlinkedOpen, 0 AS NoDetectedBy, 0 AS Applied;
    RETURN;
END
DECLARE @last DATETIME2(3) = (SELECT TOP 1 TRY_CONVERT(DATETIME2(3), Value, 127) FROM sidata.CiBuildState WHERE Name = N'FindingStateSnapshot');
IF @last IS NULL
BEGIN
    SELECT 1 AS Skipped, N'no finding collection was processed yet' AS Note, 0 AS EmptyCiId, 0 AS Rekeyed, 0 AS LinkedOpen, 0 AS UnlinkedOpen, 0 AS NoDetectedBy, 0 AS Applied;
    RETURN;
END
DECLARE @empty INT = (SELECT COUNT(*) FROM sidata.CiFindingState WHERE CiId = N'');
CREATE TABLE #rk (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL, FindingKey NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, PRIMARY KEY (OwnerKey, FindingKey));
INSERT #rk (OwnerKey, FindingKey)
SELECT DISTINCT s.OwnerKey, s.FindingKey
FROM sidata.CiFindingState s
JOIN sidata.CiFinding cf ON cf.FindingKey = s.FindingKey AND NULLIF(cf.CiId, N'') IS NOT NULL AND NULLIF(cf.AssetId, N'') IS NOT NULL
                        AND N'asset:' + LOWER(cf.AssetId) = s.OwnerKey
JOIN sidata.CiFindingState c ON c.OwnerKey = cf.CiId AND c.FindingKey = cf.FindingKey AND c.State <> N'closed' AND c.LastSeen = @last
WHERE s.State <> N'closed' AND s.OwnerKey LIKE N'asset:%' AND NULLIF(s.CiId, N'') IS NULL AND s.LastSeen < @last;
-- the other open asset-key rows absent from the newest collection, by how many CIs their asset is tied to
CREATE TABLE #o (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
INSERT #o (OwnerKey)
SELECT DISTINCT s.OwnerKey FROM sidata.CiFindingState s
WHERE s.State <> N'closed' AND s.OwnerKey LIKE N'asset:%' AND NULLIF(s.CiId, N'') IS NULL AND s.LastSeen < @last
  AND NOT EXISTS (SELECT 1 FROM #rk k WHERE k.OwnerKey = s.OwnerKey AND k.FindingKey = s.FindingKey);
CREATE TABLE #m (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL, CiId NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL);
INSERT #m (OwnerKey, CiId)
SELECT DISTINCT o.OwnerKey, cf.CiId FROM #o o JOIN sidata.CiFinding cf ON N'asset:' + LOWER(cf.AssetId) = o.OwnerKey
WHERE NULLIF(cf.CiId, N'') IS NOT NULL AND NULLIF(cf.AssetId, N'') IS NOT NULL;
INSERT #m (OwnerKey, CiId)
SELECT DISTINCT o.OwnerKey, l.CiId FROM #o o JOIN sidata.CiLink l ON l.NativeId = SUBSTRING(o.OwnerKey, 7, 450);
DECLARE @linked INT = 0, @unlinked INT = 0, @nodet INT = 0, @applied INT = 0;
SELECT @linked = ISNULL(SUM(CASE WHEN x.N = 1 THEN 1 ELSE 0 END), 0), @unlinked = ISNULL(SUM(CASE WHEN x.N = 1 THEN 0 ELSE 1 END), 0)
FROM (SELECT s.OwnerKey, (SELECT COUNT(DISTINCT m.CiId) FROM #m m WHERE m.OwnerKey = s.OwnerKey) AS N
      FROM sidata.CiFindingState s JOIN #o o ON o.OwnerKey = s.OwnerKey
      WHERE s.State <> N'closed' AND NULLIF(s.CiId, N'') IS NULL AND s.LastSeen < @last
        AND NOT EXISTS (SELECT 1 FROM #rk k WHERE k.OwnerKey = s.OwnerKey AND k.FindingKey = s.FindingKey)) x;
SELECT @nodet = COUNT(*) FROM sidata.CiFindingState s WHERE s.State <> N'closed' AND s.LastSeen < @last AND ISNULL(s.DetectedBy, N'') = N'';
DECLARE @rekeyed INT = (SELECT COUNT(*) FROM #rk);
IF @apply = N'1'
BEGIN
    -- in TOP batches, each its own short transaction (however many rows an install has): both steps are idempotent -- a
    -- repair that stops half-way is completed by the next run (the cleared ids are not '' any more, the closed rows are
    -- not open any more); the mark that it ran is written only after both
    WHILE 1 = 1
    BEGIN
        UPDATE TOP (50000) sidata.CiFindingState SET CiId = NULL/*M{*/, ChangedAt = SYSUTCDATETIME()/*}M*/ WHERE CiId = N'';
        IF @@ROWCOUNT < 50000 BREAK;
    END
    WHILE 1 = 1
    BEGIN
        UPDATE TOP (50000) s SET State = N'closed', ClosedAt = @last, CloseReason = N'rekeyed'/*M{*/, ChangedAt = SYSUTCDATETIME()/*}M*/
        FROM sidata.CiFindingState s JOIN #rk k ON k.OwnerKey = s.OwnerKey AND k.FindingKey = s.FindingKey
        WHERE s.State <> N'closed';
        IF @@ROWCOUNT < 50000 BREAK;
    END
    INSERT sidata.CiBuildState (Name, Value)
    VALUES (N'LifecycleStaleOpenRepair', LEFT(CONCAT(CONVERT(NVARCHAR(30), SYSUTCDATETIME(), 127), N' empty CI id ', @empty, N'; rekeyed ', @rekeyed), 400));
    SET @applied = 1;
END
DROP TABLE #rk; DROP TABLE #o; DROP TABLE #m;
SELECT 0 AS Skipped, N'' AS Note, @empty AS EmptyCiId, @rekeyed AS Rekeyed, @linked AS LinkedOpen, @unlinked AS UnlinkedOpen, @nodet AS NoDetectedBy, @applied AS Applied;
'@ | ForEach-Object { ConvertTo-SIDataLifecycleMarkText $_ }
}

function Invoke-SIDataLifecycleStaleOpenRepair {
    <#
        The repair in the data sync, after the lifecycle step (REMOVE-ME, see above). -Mode off | count | apply; apply only
        with -Complete (a complete collection) -- otherwise it counts. Never throws; answers the counts (or $null when off).
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [string]$Mode = (Get-SIDataLifecycleStaleOpenRepairMode), [bool]$Complete = $false, [scriptblock]$Log)
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    if ($Mode -notin 'count', 'apply') { return $null }
    $apply = ($Mode -eq 'apply' -and $Complete)
    try {
        $r = @(Get-SIDataSeamRows -Invoke $Invoke -Sql (Get-SIDataLifecycleStaleOpenRepairSql) -Params @{ apply = $(if ($apply) { '1' } else { '0' }) } |
               Where-Object { $null -ne (Get-SIItemValueOrNull $_ 'Skipped') }) | Select-Object -First 1
        if (-not $r) { & $Log 'WARN' 'v3 model    : stale lifecycle repair -- the database gave no answer; nothing was changed'; return $null }
        $o = [ordered]@{ Mode = $Mode; Applied = ([int](Get-SIItemValueOrNull $r 'Applied') -eq 1); Skipped = ([int](Get-SIItemValueOrNull $r 'Skipped') -eq 1); Note = [string](Get-SIItemValueOrNull $r 'Note') }
        foreach ($k in 'EmptyCiId', 'Rekeyed', 'LinkedOpen', 'UnlinkedOpen', 'NoDetectedBy') { $o[$k] = [int](Get-SIItemValueOrNull $r $k) }
        if ($o.Skipped) { & $Log 'INFO' ('v3 model    : stale lifecycle repair ({0}) -- nothing to do: {1}' -f $Mode, $o.Note); return [pscustomobject]$o }
        $what = ('{0} row(s) with an empty CI id {1} none (nothing visible changes); {2} open finding(s) under an old asset key, open under their CI in the newest collection, {3} as rekeyed (not a fix); ' +
                 '{4} open finding(s) under an asset key tied to one CI are counted absent from the next run when that CI''s sources are current; {5} under an asset key tied to no CI (or to several) stay as they are while a source is on its last good collection; ' +
                 '{6} open finding(s) that name no report stay as they are while a report is not complete') -f $o.EmptyCiId, $(if ($o.Applied) { 'got' } else { 'would get' }), $o.Rekeyed, $(if ($o.Applied) { 'closed' } else { 'would close' }), $o.LinkedOpen, $o.UnlinkedOpen, $o.NoDetectedBy
        if ($o.Applied) { & $Log 'WARN' ('v3 model    : stale lifecycle repair APPLIED (once) -- {0}' -f $what) }
        elseif ($Mode -eq 'apply') { & $Log 'INFO' ('v3 model    : stale lifecycle repair waits for a complete collection (counted only, nothing changed) -- {0}' -f $what) }
        else { & $Log 'INFO' ('v3 model    : stale lifecycle repair, count only (nothing changed) -- {0}' -f $what) }
        return [pscustomobject]$o
    } catch {
        & $Log 'WARN' ('v3 model    : stale lifecycle repair not run -- {0}. Nothing was changed.' -f $_.Exception.Message)
        return $null
    }
}

function Test-SIDataLifecycleRanged {
    <# A real database's seam with the range helpers loaded (SI-DataCi.ps1): the lifecycle steps run in key ranges. #>
    param($Invoke)
    [bool]((Get-Command -Name Test-SIDataRangedSeam -ErrorAction SilentlyContinue) -and (Test-SIDataRangedSeam $Invoke))
}

function Invoke-SIDataFindingStateRanged {
    <#
        2026-10-29 THE FINDING LIFECYCLE IN OWNERKEY RANGES (Get-SIDataFindingStateSql -FromStage -Ranged): one range of the
        lifecycle rows' owners at a time (the first open below, the last open above, so a staged owner new to the lifecycle is
        in a range too), each ONE command and its own transaction with its mark; the range's size from the measured time of the
        one before; one log line per range. A run that stopped part-way goes on after the last owner key its mark holds, when
        the mark is of the same snapshot. The bounds are cut to the 400 characters the mark can hold (any value cuts the keys
        into ranges, so every owner is still in exactly one). -Params: the statement's own; -Snap: the snapshot (ISO text, as
        the statement's @snap). Answers ONE row: the counts summed over the ranges (Skipped = 1 when the collection was
        processed before: only missing records were added). Throws when a range gives no answer.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Sql, [Parameter(Mandatory)][hashtable]$Params,
          [Parameter(Mandatory)][string]$Snap, [scriptblock]$Log, [long]$FirstTake = 50000, [long]$TargetMs = 5000,
          # tests only: stop after this many ranges, as a run that ends part-way
          [int]$StopAfterRanges = 0)
    $sum = [ordered]@{ Opened = 0L; Seen = 0L; Reopened = 0L; Closed = 0L; Absent = 0L; Frozen = 0L; Carried = 0L; Repaired = 0L; RetiredClosed = 0L; Reactivated = 0L; Rekeyed = 0L }
    $skipped = 0; $note = ''
    $one = { param($q) $v = & $Invoke $q @{} 'scalar'; if ($null -eq $v -or $v -is [System.DBNull]) { '' } else { [string]$v } }
    $hasLo = $false; $lo = $null
    $ms = & $one "IF OBJECT_ID('sidata.CiBuildState') IS NULL SELECT N'' ELSE SELECT ISNULL((SELECT TOP (1) Value FROM sidata.CiBuildState WHERE Name = N'FindingStateRangeSnap'), N'');"
    $mk = & $one "IF OBJECT_ID('sidata.CiBuildState') IS NULL SELECT N'' ELSE SELECT ISNULL((SELECT TOP (1) Value FROM sidata.CiBuildState WHERE Name = N'FindingStateRangeKey'), N'');"
    if ($ms -and $ms -eq $Snap -and $mk) {
        $hasLo = $true; $lo = $mk
        if ($Log) { & $Log 'INFO' 'v3 model    : finding lifecycle -- goes on where the last run left this collection (the owners before its mark are done)' }
    }
    if ($Invoke.PSObject.Properties['SIRangeFirstTake'] -and [long]$Invoke.SIRangeFirstTake -gt 0) { $FirstTake = [long]$Invoke.SIRangeFirstTake }
    # 3.1.66 the reports' fingerprint segments (report changed) ONCE for the run, not once per range; not read = '' and every
    # range computes them itself (the same rows, only slower)
    $rcm = [regex]::Match($Sql, '/\*RCJ\{\*/.*?/\*\}RCJ\*/', [System.Text.RegularExpressions.RegexOptions]::Singleline)
    if ($rcm.Success) {
        $seg = $null
        if ($Params.ContainsKey('rcSeg')) { $seg = [string]$Params['rcSeg'] }
        else {
            try { $v = & $Invoke (Get-SIDataReportChangeSegmentJsonSql) @{ snap = $Snap; complete = [string]$Params['complete'] } 'scalar'; if ($null -ne $v -and $v -isnot [System.DBNull]) { $seg = [string]$v } } catch { $seg = $null }
        }
        if ($seg) {
            $Sql = $Sql.Substring(0, $rcm.Index) + (Get-SIDataReportChangeSegmentFromParamSql) + $Sql.Substring($rcm.Index + $rcm.Length)
            $Params = @{} + $Params; $Params['rcSeg'] = $seg
        } elseif ($Params.ContainsKey('rcSeg')) { $Params = @{} + $Params; $Params.Remove('rcSeg') }
    }
    $take = [Math]::Max(1L, $FirstTake); $i = 0; $lastMs = 0L
    # 2026-11-07 the fixed cost per range, learned from the ranges of a tiny size (Update-SIDataFixedCostMs): the next size is
    # worked out on the part of the time that grows with it (a large install: ~8 s per range whatever its size kept every
    # range at one owner for 1,000+ ranges)
    $fixedMs = 0L
    $paced = [bool](Get-Command -Name Invoke-SISqlPacing -ErrorAction SilentlyContinue)
    $val = { param($row, $n) if ($null -eq $row) { $null } elseif ($row -is [System.Collections.IDictionary]) { $v = $row[$n]; if ($v -is [System.DBNull]) { $null } else { $v } } else { $p = $row.PSObject.Properties[$n]; if ($p) { $v = $p.Value; if ($v -is [System.DBNull]) { $null } else { $v } } else { $null } } }
    while ($true) {
        if ($paced) { $pace = Invoke-SISqlPacing -Invoke $Invoke -LastBatchMs $lastMs -Log $Log; if ($pace.Shrink) { $take = [Math]::Max(1L, [long][Math]::Floor($take / 2)) } }
        $lop = ''; if ($hasLo) { $lop = ' AND OwnerKey > @RangeLo' }
        $b = @(Get-SIDataSeamRows -Invoke $Invoke -Sql ("SELECT LEFT(MAX(x.k), 400) AS Hi, COUNT_BIG(*) AS N, CASE WHEN @RangeLo IS NULL OR LEFT(MAX(x.k), 400) > @RangeLo THEN 1 ELSE 0 END AS Adv FROM (SELECT TOP (CONVERT(bigint, @Take)) OwnerKey AS k FROM sidata.CiFindingState WHERE 1 = 1{0} ORDER BY OwnerKey) AS x;" -f $lop) -Params @{ Take = [string]$take; RangeLo = $lo }) | Select-Object -First 1
        $hi = & $val $b 'Hi'; $n = & $val $b 'N'; if ($null -eq $n) { $n = 0 }; $adv = [int](& $val $b 'Adv')
        $last = ([long]$n -lt $take) -or ($null -eq $hi)
        # a cut bound that does not go past the last one (owner keys over 400 characters sharing their first 400): a larger range
        if (-not $last -and $adv -ne 1) { $take = $take * 2; continue }
        $i++
        $range = [pscustomobject]@{ Index = $i; HasLo = $hasLo; Lo = $lo; HasHi = (-not $last); Hi = $(if ($last) { $null } else { [string]$hi }) }
        $p = @{}; foreach ($k in $Params.Keys) { $p[$k] = $Params[$k] }
        $null = Add-SIDataRangeParams -Params $p -Range $range
        $p['RangeLast'] = $(if ($last) { '1' } else { '0' })
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $rows = @(Get-SIDataSeamRows -Invoke $Invoke -Sql (Expand-SIDataRangeMarker -Sql $Sql -Range $range) -Params $p)
        $lastMs = $sw.ElapsedMilliseconds
        $r = @($rows | Where-Object { $null -ne (& $val $_ 'Skipped') }) | Select-Object -First 1
        if (-not $r) { throw ('the database gave no answer for the finding lifecycle''s range {0}' -f $i) }
        foreach ($k in @($sum.Keys)) { $v = & $val $r $k; if ($null -ne $v) { $sum[$k] += [long]$v } }
        if ([int](& $val $r 'Skipped') -eq 1) { $skipped = 1; $note = [string](& $val $r 'Note') }
        if ($Log) { & $Log 'INFO' ('v3 model    : finding lifecycle -- range {0}: {1:N0} new, {2:N0} seen again, {3:N0} reopened, {4:N0} closed, {5:N0} absent -- {6:N1} s' -f $i, [long](& $val $r 'Opened'), [long](& $val $r 'Seen'), [long](& $val $r 'Reopened'), [long](& $val $r 'Closed'), [long](& $val $r 'Absent'), ($lastMs / 1000.0)) }
        if ($last) { break }
        if ($StopAfterRanges -gt 0 -and $i -ge $StopAfterRanges) { throw ('stopped after {0} range(s) (a test of a run that ends part-way)' -f $i) }
        $hasLo = $true; $lo = [string]$hi
        if (Get-Command -Name Update-SIDataFixedCostMs -ErrorAction SilentlyContinue) { $fixedMs = Update-SIDataFixedCostMs -FixedMs $fixedMs -Size $take -ElapsedMs $lastMs }
        if (Get-Command -Name Get-SIDataNextSize -ErrorAction SilentlyContinue) { $take = Get-SIDataNextSize -Current $take -ElapsedMs $lastMs -TargetMs $TargetMs -Minimum 1 -FixedMs $fixedMs }
    }
    $o = [ordered]@{}; foreach ($k in $sum.Keys) { $o[$k] = [int]$sum[$k] }
    $o['Skipped'] = $skipped; $o['Note'] = $note
    # #960 THE ROW ITSELF, never wrapped: the caller collects it with @(...) and reads 'Skipped' with Get-SIItemValueOrNull --
    # ', @(row)' made its first item an array, every count was lost and the run said "nothing was closed" after the closes
    # were written (live 2026-10-30, every 3.0.9 data sync)
    [pscustomobject]$o
}

function Get-SIDataFindingLeftOutNameSql {
    <# The open findings of an asset that a setting leaves out say WHICH setting (sidata.CiFindingState.LeftOutBy, read while
       Excluded = 1): @scope = the owner keys outside the collection scope, @dis = every owner key that is left out (the rest are
       disabled accounts and devices, @disname). Looked up by owner, written only where it differs, at most 20,000 rows a time. #>
    @'
SET NOCOUNT ON;
IF COL_LENGTH('sidata.CiFindingState', 'LeftOutBy') IS NULL OR COL_LENGTH('sidata.CiFindingState', 'Excluded') IS NULL BEGIN SELECT 0; RETURN; END
CREATE TABLE #ls (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
INSERT #ls SELECT DISTINCT LEFT(z.k, 450) FROM OPENJSON(ISNULL(@scope, N'[]')) WITH (k NVARCHAR(MAX) '$') z WHERE z.k IS NOT NULL AND z.k <> N'';
/*ownstage:#ls:@scope*/
CREATE TABLE #ld (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
INSERT #ld SELECT DISTINCT LEFT(z.k, 450) FROM OPENJSON(ISNULL(@dis, N'[]')) WITH (k NVARCHAR(MAX) '$') z WHERE z.k IS NOT NULL AND z.k <> N'';
/*ownstage:#ld:@dis*/
DECLARE @n INT = 1, @all INT = 0;
WHILE @n > 0
BEGIN
    EXEC sp_executesql N'
UPDATE TOP (20000) s SET LeftOutBy = x.Name
FROM #ld d JOIN sidata.CiFindingState s ON s.OwnerKey = d.OwnerKey
CROSS APPLY (SELECT CASE WHEN EXISTS (SELECT 1 FROM #ls o WHERE o.OwnerKey = d.OwnerKey) THEN N''left out by the collection scope'' ELSE LEFT(@disname, 200) END AS Name) x
WHERE s.State <> N''closed'' AND s.Excluded = 1 AND ISNULL(s.LeftOutBy, N'''') <> x.Name;
SET @n = @@ROWCOUNT;', N'@disname NVARCHAR(200), @n INT OUTPUT', @disname = @disname, @n = @n OUTPUT;
    SET @all += @n;
END
SELECT @all;
'@.Replace('/*ownstage:#ls:@scope*/', (Get-SIDataCiOwnerStageFillSql -Table '#ls' -Column 'OwnerKey' -Param '@scope')).Replace('/*ownstage:#ld:@dis*/', (Get-SIDataCiOwnerStageFillSql -Table '#ld' -Column 'OwnerKey' -Param '@dis'))
}

function Invoke-SIDataFindingModel {
    <# 2026-10-29 The one finding model (Get-SIDataFindingModelSql): per OwnerKey range of the states on a real database (each
       range one command, written only where a value differs), the one statement otherwise. Answers ONE row: Updated,
       Exempted, Tickets summed; Skipped = 1 on a database without the model's columns. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][hashtable]$Params, [scriptblock]$Log)
    # #1388 a caller that does not name the exploited days runs without them (0 = off: the severity's days alone)
    if (-not $Params.ContainsKey('exp')) { $Params = @{} + $Params; $Params['exp'] = '0' }
    if (-not (Test-SIDataLifecycleRanged $Invoke)) { return @(Get-SIDataSeamRows -Invoke $Invoke -Sql (Get-SIDataFindingModelSql) -Params $Params) | Select-Object -First 1 }
    $sql = Get-SIDataFindingModelSql -Ranged; $inv = $Invoke; $prm = $Params
    $ans = Invoke-SIDataKeyRanges -Invoke $Invoke -Table 'sidata.CiFindingState' -Column 'OwnerKey' -What 'v3 model    : the finding model' -Log $Log -FirstTake 50000 -Step {
        param($r)
        $p = @{}; foreach ($k in $prm.Keys) { $p[$k] = $prm[$k] }
        $null = Add-SIDataRangeParams -Params $p -Range $r
        $row = @(Get-SIDataSeamRows -Invoke $inv -Sql (Expand-SIDataRangeMarker -Sql $sql -Range $r) -Params $p) | Select-Object -First 1
        $u = [int](Get-SIItemValueOrNull $row 'Updated'); $e = [int](Get-SIItemValueOrNull $row 'Exempted'); $t = [int](Get-SIItemValueOrNull $row 'Tickets')
        [pscustomobject]@{ Updated = $u; Exempted = $e; Tickets = $t; Skipped = [int](Get-SIItemValueOrNull $row 'Skipped'); Text = ('{0:N0} written, {1:N0} exemption(s), {2:N0} ticket state(s)' -f $u, $e, $t) }
    }
    $o = [ordered]@{ Updated = 0; Exempted = 0; Tickets = 0; Skipped = 0 }
    foreach ($a in @($ans)) { $o.Updated += $a.Updated; $o.Exempted += $a.Exempted; $o.Tickets += $a.Tickets; if ($a.Skipped -eq 1) { $o.Skipped = 1 } }
    [pscustomobject]$o
}

function Invoke-SIDataCiLifecycle {
    <#
        After the findings were stored: the lifecycle, today's trend detail, the retention. Never throws; returns a summary.
        -Invoke the database seam; -Items the stored-finding items; -SnapshotTime their collection time; -Complete the verdict.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [AllowEmptyCollection()][object[]]$Items = @(), $SnapshotTime, [bool]$Complete = $false, [scriptblock]$Log,
          # #533: owner keys of disabled assets left out by a setting (Get-SIDataDisabledOwnerKeys) -- their absent findings freeze
          [AllowEmptyCollection()][string[]]$DisabledOwners = @(),
          # ... and which of them are left out by the collection scope (the others: disabled accounts and devices)
          [AllowEmptyCollection()][string[]]$ScopeOwners = @(),
          # $false when the owners that are left out could not be read this run: the one-time repair of findings closed while
          # their asset was left out then waits for a run that knows them
          [bool]$OwnersKnown = $true,
          # owner keys whose absent findings freeze THIS RUN ONLY, for a reason that is not "left out by a setting": what rests
          # on a source that is on its last good collection (Get-SISourceDropoutOwners). Frozen exactly like the owners above,
          # but never part of the one-time repair (their earlier closes were real)
          [AllowEmptyCollection()][string[]]$SourceOwners = @(),
          # ... and which source that is, with the time of its last good data (Get-SISourceDropoutText): the user reads it on the finding
          [string]$SourceName = '',
          # per report: the reports this run could not complete (Test-SIDataFindingCollectionComplete's FrozenReports) -- the
          # absent findings they found freeze this run; everything else closes as usual
          [AllowEmptyCollection()][string[]]$FrozenReports = @(),
          # 3.1.85 (TRUST-1 point 9): the subscriptions the newest collection found "Defender for Cloud not used"
          # (Read-SIMdcNotUsedState) -- the absent Defender for Cloud findings there freeze, PER FINDING (-WithMdcNotUsed)
          [AllowEmptyCollection()][string[]]$MdcNotUsed = @(),
          # #639: this collection's input is already in sidata.CiFindingLifecycleStage (staged page by page by the data sync):
          # nothing is read from -Items. Without it, -Items are staged here in chunks when the database has the staging table
          # (a database without it -- not updated yet -- is sent the input as before)
          [switch]$Staged)
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    # #1334 the lifecycle's own change marks, where the database has them (read once per run)
    $null = Set-SIDataLifecycleMarks -Invoke $Invoke
    $out = [ordered]@{ Opened = 0; Seen = 0; Reopened = 0; Closed = 0; Absent = 0; Frozen = 0; Carried = 0; Skipped = $true; Daily = 0; Purged = 0; FrozenOwners = 0
                       Repaired = 0; RetiredClosed = 0; Reactivated = 0; Rekeyed = 0; StaleRepair = $null; Unclosed = 0; Answered = $false; ModelUpdated = 0; ModelExempted = 0; ModelTickets = 0; DailyGraph = 0
                       # #639 what kept the lifecycle from being updated this run ('' = nothing) -- the data sync's run record says it
                       Problem = '' }
    $frozenOwners = @()
    # #639 the owner lists staged in chunks (sidata.CiOwnerStage) where the database has the table
    $ownStage = $null
    if (@($DisabledOwners).Count -or @($SourceOwners).Count) { $ownStage = New-SIDataCiOwnerStage -Invoke $Invoke }
    try {
        $snapIso = ''
        if ($SnapshotTime -is [datetime]) { $snapIso = $SnapshotTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fff') } elseif ($SnapshotTime) { $snapIso = [string]$SnapshotTime }
        # ONE-TIME REPAIR, before anything is read: the findings of an asset left out NOW that were closed as fixed while the
        # owners to freeze were never found are open again (not counted as reopened). Not when the owners are unknown.
        if ($OwnersKnown) {
            $fr = @(Get-SIDataSeamRows -Invoke $Invoke -Sql (Get-SIDataFindingFreezeRepairSql) -Params @{ owners = (ConvertTo-SIDataCiOwnerParam -Stage $ownStage -Kind 'r' -Keys ([string[]]@($DisabledOwners))); since = (Get-SIDataFindingFreezeRepairSince) }) | Select-Object -First 1
            if ($fr -and $null -ne (Get-SIItemValueOrNull $fr 'Reopened') -and [int](Get-SIItemValueOrNull $fr 'Skipped') -ne 1) { $out.Unclosed = [int](Get-SIItemValueOrNull $fr 'Reopened') }
            if ($out.Unclosed -gt 0) {
                & $Log 'WARN' ("v3 model    : finding lifecycle -- {0} finding(s) of account(s) or device(s) that are left out had been closed as fixed although nothing showed a fix; they are open again as they were (first detected kept, not counted as reopened) and stay as they are while the asset is left out" -f $out.Unclosed)
            }
        }
        if ($snapIso -and (@($Items).Count -gt 0 -or $Staged)) {
            $after = Get-SIDataRetentionDays -Value $global:SI_VulnSync_CloseAfterRuns -Default 2
            # #639: the input through the staging table, in chunks -- never the whole collection as ONE JSON string
            $useStage = [bool]$Staged
            if (-not $useStage) {
                if (-not (Get-Command -Name Get-SIDataCiLifecycleStageCheckSql -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-DataCi.ps1') }
                $hasStage = $false
                try { $hasStage = ([string](& $Invoke (Get-SIDataCiLifecycleStageCheckSql) @{} 'scalar') -eq '1') } catch { $hasStage = $false }
                if ($hasStage) { $null = Write-SIDataCiLifecycleStage -Invoke $Invoke -Items @($Items) -First $true; $useStage = $true }
            }
            # #533 rule 4: which owners' absent findings freeze this run (the open rows absent from this collection, split by
            # Split-SIAbsentByDisabled against the disabled owners)
            $freezeKeys = @(@($DisabledOwners) + @($SourceOwners) | Where-Object { $_ })
            if ($freezeKeys.Count -gt 0) {
                if ($useStage) {
                    # computed in SQL against the staged input: neither the open rows nor the collection is held here
                    $frozenOwners = @(Get-SIDataSeamRows -Invoke $Invoke -Sql (Get-SIDataCiStagedFrozenOwnersSql) -Params @{ freeze = (ConvertTo-SIDataCiOwnerParam -Stage $ownStage -Kind 'f' -Keys ([string[]]@($freezeKeys))) } |
                            ForEach-Object { [string](Get-SIItemValueOrNull $_ 'OwnerKey') } | Where-Object { $_ } | Sort-Object -Unique)
                } else {
                    $open = @(Get-SIDataSeamRows -Invoke $Invoke -Sql "IF OBJECT_ID('sidata.CiFindingState') IS NULL SELECT CAST(NULL AS NVARCHAR(450)) AS OwnerKey, CAST(NULL AS NVARCHAR(256)) AS FindingKey WHERE 1 = 0 ELSE SELECT OwnerKey, FindingKey FROM sidata.CiFindingState WHERE State <> N'closed'")
                    $frozenOwners = @(Get-SIDataFindingFrozenOwners -OpenStates $open -Items $Items -DisabledOwners $freezeKeys)
                }
            }
            $out.FrozenOwners = $frozenOwners.Count
            $lp = @{ snap = $snapIso; complete = $(if ($Complete) { '1' } else { '0' }); closeAfter = [string]$after; disabledOwners = (ConvertTo-SIDataCiOwnerParam -Stage $ownStage -Kind 'o' -Keys ([string[]]@($frozenOwners))) }
            if (-not $useStage) {
                # (a database not updated yet: the input as before; #464 rule 4: the key changes of the recommendation
                # equivalence -- the lifecycle rows under an alias are carried)
                $lp['j'] = ConvertTo-Json -InputObject @(ConvertTo-SIDataFindingStateItems -Items $Items) -Compress -Depth 4
                $lp['equivalence'] = ConvertTo-Json -InputObject @(ConvertTo-SIDataFindingAliasItems -Items $Items) -Compress -Depth 3
            }
            $frz = @($FrozenReports | Where-Object { "$_".Trim() })
            if ($frz.Count) { $lp['frozenReports'] = ConvertTo-Json -InputObject @($frz) -Compress }
            $mnu = @($MdcNotUsed | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Select-Object -Unique)
            if ($mnu.Count) { $lp['mdcNotUsed'] = ConvertTo-Json -InputObject @($mnu) -Compress }
            if ($useStage -and (Test-SIDataLifecycleRanged $Invoke)) {
                # 2026-10-29 a real database: one OwnerKey range at a time, each its own transaction (one transaction over every
                # lifecycle row ran past the platform's limit at the largest installs)
                $rows = @(Invoke-SIDataFindingStateRanged -Invoke $Invoke -Sql (Get-SIDataFindingStateSql -WithDisabledOwners -WithEquivalence -FromStage -WithFrozenReports:($frz.Count -gt 0) -WithMdcNotUsed:($mnu.Count -gt 0) -Ranged) -Params $lp -Snap $snapIso -Log $Log)
            } else {
                $rows = @(Get-SIDataSeamRows -Invoke $Invoke -Sql (Get-SIDataFindingStateSql -WithDisabledOwners -WithEquivalence -FromStage:$useStage -WithFrozenReports:($frz.Count -gt 0) -WithMdcNotUsed:($mnu.Count -gt 0)) -Params $lp)
            }
            if ($useStage) { try { Clear-SIDataCiStage -Invoke $Invoke -Table 'sidata.CiFindingLifecycleStage' } catch { } }
            # the answer is the row that carries the counts -- anything else (no row, a row without them) is NOT "0 new": it
            # is said as such, never reported as a lifecycle that found nothing
            $r = @($rows | Where-Object { $null -ne (Get-SIItemValueOrNull $_ 'Skipped') }) | Select-Object -First 1
            if ($r) {
                $out.Answered = $true
                foreach ($k in 'Opened', 'Seen', 'Reopened', 'Closed', 'Absent', 'Frozen', 'Carried', 'Repaired', 'RetiredClosed', 'Reactivated', 'Rekeyed') { $v = Get-SIItemValueOrNull $r $k; if ($null -ne $v -and $v -isnot [System.DBNull]) { $out[$k] = [int]$v } }
                $out.Skipped = ([int](Get-SIItemValueOrNull $r 'Skipped')) -eq 1
                # the computers of which it is not known whether Defender excludes them: named once a run, never a reason to stop
                if (-not $out.Skipped -and $Complete -and (Get-Command -Name Get-SIDefenderExclusionHeldSql -ErrorAction SilentlyContinue)) {
                    try {
                        if ([string](& $Invoke (Get-SIDefenderExclusionCollectedSql) @{} 'scalar') -eq '0') {
                            & $Log 'INFO' 'v3 model    : finding lifecycle -- Defender gives for none of the computers here whether it is excluded, so a finding that leaves the reports by an exclusion in Defender counts as solved (as before)'
                        } else {
                            $dl = Get-SIDefenderExclusionLine -Rows @(Get-SIDataSeamRows -Invoke $Invoke -Sql (Get-SIDefenderExclusionHeldSql) -Params @{})
                            if ($dl) { & $Log 'WARN' ('v3 model    : finding lifecycle -- ' + $dl) }
                        }
                    } catch { & $Log 'INFO' ('v3 model    : finding lifecycle -- the computers of which it is not known whether Defender excludes them could not be named: {0}' -f $_.Exception.Message) }
                }
            } else {
                $out.Problem = 'the database gave no answer for this collection'
                & $Log 'WARN' 'v3 model    : finding lifecycle -- the database gave no answer for this collection, so what was new, seen again or closed is not known this run. The findings are stored; it is read again on the next run.'
            }
        } else { $out.Answered = $true }
        # REMOVE-ME with the setting: the one-time repair of stale open rows (off by default; count = read only)
        if ($out.Answered) { $out.StaleRepair = Invoke-SIDataLifecycleStaleOpenRepair -Invoke $Invoke -Complete $Complete -Log $Log }
        # #494 the one finding model: owner, services, SLA and due date, exemption, ticket, excluded
        $sla = Get-SIDataFindingSlaDays
        $fm = @(Invoke-SIDataFindingModel -Invoke $Invoke -Log $Log -Params @{ dis = (ConvertTo-SIDataCiOwnerParam -Stage $ownStage -Kind 'o' -Keys ([string[]]@($frozenOwners))); crit = [string]$sla.critical; high = [string]$sla.high
                                                          med = [string]$sla.medium; low = [string]$sla.low; exp = [string]$sla.exploited }) | Select-Object -First 1
        if ($fm -and [int](Get-SIItemValueOrNull $fm 'Skipped') -ne 1) { $out.ModelUpdated = [int](Get-SIItemValueOrNull $fm 'Updated'); $out.ModelExempted = [int](Get-SIItemValueOrNull $fm 'Exempted'); $out.ModelTickets = [int](Get-SIItemValueOrNull $fm 'Tickets') }
        # which setting leaves the kept findings out: the user reads it on the finding
        if (@($DisabledOwners | Where-Object { $_ }).Count) {
            $ds = 'SI_DisabledAssets_RiskAnalysis'
            if (Get-Command -Name Get-SIDisabledAssetPolicy -ErrorAction SilentlyContinue) { try { if ((Get-SIDisabledAssetPolicy).Effective.RiskAnalysis) { $ds = 'SI_DisabledAssets_StateActions' } } catch { } }
            $null = & $Invoke (Get-SIDataFindingLeftOutNameSql) @{ scope = (ConvertTo-SIDataCiOwnerParam -Stage $ownStage -Kind 's' -Keys ([string[]]@($ScopeOwners))); dis = (ConvertTo-SIDataCiOwnerParam -Stage $ownStage -Kind 'r' -Keys ([string[]]@($DisabledOwners)))
                                                                     disname = ('left out by the setting for disabled accounts and devices ({0})' -f $ds) } 'scalar'
        }
        # ... and which source a finding waits for that no setting leaves out
        if ($SourceName -and @($SourceOwners | Where-Object { $_ }).Count) {
            $named = New-Object 'System.Collections.Generic.HashSet[string]' ([string[]]@($DisabledOwners | Where-Object { $_ })), ([StringComparer]::OrdinalIgnoreCase)
            $waits = @($SourceOwners | Where-Object { $_ -and -not $named.Contains([string]$_) })
            if ($waits.Count) {
                $null = & $Invoke (Get-SIDataFindingLeftOutNameSql) @{ scope = '[]'; dis = (ConvertTo-SIDataCiOwnerParam -Stage $ownStage -Kind 'w' -Keys ([string[]]$waits))
                                                                         disname = ('kept as it was, waiting for a whole collection of {0}' -f $SourceName) } 'scalar'
            }
        }
        if (Test-SIDataLifecycleRanged $Invoke) {
            $out.Daily = [int](Invoke-SIDataCiRangedStatement -Invoke $Invoke -Sql (Get-SIDataCiDailyDetailSql -Ranged) -What 'v3 model    : today''s trend row of the CIs' -Log $Log)
        } else { $out.Daily = [int](& $Invoke (Get-SIDataCiDailyDetailSql) @{} 'scalar') }
        # #495 the daily row's graph detail (lifecycle, exposure, services, relations, overdue / exempted findings)
        if (Test-SIDataLifecycleRanged $Invoke) {
            $out.DailyGraph = [int](Invoke-SIDataCiRangedStatement -Invoke $Invoke -Sql (Get-SIDataCiDailyGraphSql -Ranged) -What 'v3 model    : today''s trend row''s graph detail' -Log $Log)
        } else { $out.DailyGraph = [int](& $Invoke (Get-SIDataCiDailyGraphSql) @{} 'scalar') }
        $out.Purged = [long](Invoke-SIDataCiRetention -Invoke $Invoke -Log $Log -Params @{ change = [string](Get-SIDataRetentionDays $global:SI_Pro_CiChangeRetentionDays 730); daily = [string](Get-SIDataRetentionDays $global:SI_Pro_CiDailyRetentionDays 400)
                                                                    state = [string](Get-SIDataRetentionDays $global:SI_Pro_FindingStateRetentionDays 365) })
        if ($out.ModelUpdated -gt 0 -or $out.ModelExempted -gt 0 -or $out.ModelTickets -gt 0) {
            & $Log 'INFO' ("v3 model    : findings per CI -- {0} finding(s) got their owner, services, SLA or due date, {1} their exemption, {2} their ticket state" -f $out.ModelUpdated, $out.ModelExempted, $out.ModelTickets)
        }
        if (-not $out.Answered) { }   # said above: no answer is not "0 new"
        elseif ($out.Skipped) {
            if ($out.Repaired -gt 0) { & $Log 'WARN' ("v3 model    : finding lifecycle -- {0} finding(s) of the collection already processed had no lifecycle record and got one (first detected = the time of that collection); nothing was counted absent or closed" -f $out.Repaired) }
            else { & $Log 'INFO' 'v3 model    : finding lifecycle -- nothing new to process (the collection was already processed, or the database is not updated yet)' }
        }
        else {
            if ($out.Carried -gt 0) { & $Log 'INFO' ("v3 model    : finding lifecycle -- {0} finding(s) now reported under one shared recommendation keep their history (first detected carried over)" -f $out.Carried) }
            # #406 owner 2026-10-19: a retired asset's findings close as asset retired, also those still reported
            if ($out.RetiredClosed -gt 0) { & $Log 'INFO' ("v3 model    : finding lifecycle -- {0} finding(s) of retired assets closed as asset retired (also those still reported -- never as fixed)" -f $out.RetiredClosed) }
            if ($out.Rekeyed -gt 0) { & $Log 'INFO' ("v3 model    : finding lifecycle -- {0} finding(s) closed as rekeyed: the same finding is reported under its CI or under another key now (not a fix; that record carries on)" -f $out.Rekeyed) }
            if ($out.Reactivated -gt 0) { & $Log 'INFO' ("v3 model    : finding lifecycle -- {0} finding(s) reopened because their asset is active again (asset reactivated)" -f $out.Reactivated) }
            & $Log 'OK' ("v3 model    : finding lifecycle -- {0} new, {1} seen again, {2} reopened, {3} closed{4}" -f $out.Opened, $out.Seen, $out.Reopened, $out.Closed,
                $(if ($Complete) { $(if ($out.Frozen -gt 0 -and @($FrozenReports).Count) { ('; {0} absent finding(s) are kept as they are -- found by a report this run could not complete ({1}), or of a disabled account or device left out by a setting -- not resolved or closed' -f $out.Frozen, (@($FrozenReports) -join ', ')) }
                                   elseif ($out.Frozen -gt 0) { ('; {0} absent finding(s) of disabled accounts or devices left out by a setting ({1}), of assets not seen now, of computers that Defender may exclude (not known) or of a source without a good collection are kept as they are (not resolved or closed)' -f $out.Frozen, $out.FrozenOwners) } else { '' }) }
                  else { ('; {0} absent finding(s) left open: the Risk Analysis run was not shown complete' -f $out.Frozen) }))
        }
    } catch {
        $out.Problem = $_.Exception.Message
        & $Log 'WARN' ("v3 model    : the finding lifecycle was not updated this run -- {0}. The findings are stored; it is tried again on the next run." -f $_.Exception.Message)
    } finally { Clear-SIDataCiOwnerStage -Stage $ownStage }
    [pscustomobject]$out
}

function Get-SIItemValueOrNull {
    <# PURE. A property / key of a row, or $null. #>
    param($Row, [string]$Name)
    if ($null -eq $Row) { return $null }
    if ($Row -is [System.Collections.IDictionary]) { return $Row[$Name] }
    $p = $Row.PSObject.Properties[$Name]; if ($p) { return $p.Value }
    $null
}
