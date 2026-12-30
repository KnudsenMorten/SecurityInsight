#Requires -Version 5.1
<#
    WHAT A LIST, A RULE OR A SETTING LEAVES OUT IS NOT SOLVED. A finding that leaves the report because the customer's own
    exclusion list or an exclusion rule hides it looks, to everything that comes after, like a finding that is fixed. So Risk
    Analysis keeps what it left out and by what (sidata.RaLeftOut, per report), and the finding lifecycle closes such a finding
    as 'left out by ...', never as 'remediated'. When it is no longer left out it is found again, and it is open again.

    A SETTING that filters a report (SI_CVE_MinSeverity ...) names no finding. It is kept as '*setting <name>' with its value, and its
    CollectionTime is the first result that was asked with that value: a finding last seen before that, and gone since, is left out
    by the setting, or solved in the same time: the report can't tell, so the words say both. Another report that found it too and whose
    filters did not change does tell: gone there as well is solved. The first time a report is noted, nothing changed: that is no reason
    to call anything left out.

    A TAG or the list of excluded assets leaves out a whole ASSET, so no finding is named: each report keeps its tags ('*tag <tag>';
    '*tags none' = it leaves out by no tag) and its excluded assets ('*asset <entry>'), and a finding is matched by the asset it is
    on (Get-SILeftOutAssetSql). A report that noted no tags yet leaves out the shipped tag, --Excluded--SI.

    A COMPUTER THAT SOMEBODY EXCLUDES IN DEFENDER leaves every report that asks Defender ('*defender', noted from the report's own
    question). Its weaknesses are still there, so they are left out, not solved. A report that noted nothing yet counts as one that
    asks Defender. A yes: si_is_excluded, or a reason of exclusion. A no: si_is_excluded, or such a report names the computer in this
    same run (Defender leaves an excluded computer out of its tables). Neither = '?', not known: the finding stays open and the run
    names the computer (Get-SIDefenderExclusionHeldSql), as long as Defender lists it. An installation where no computer has the
    answer does not collect it: nothing is held there, and the run says so.

    AN APP WHOSE PERMISSIONS COULD NOT BE READ (its mark: si_permissions_not_read) is '?' too: its findings stay open until a read
    answers. No permission at all is no such mark: an app that is left out of the collection on purpose, or one without a record in
    Entra, is judged as any other. A '?' never counts as an absence.

    A run notes what it leaves out in $global:SI_LeftOut (report -> 'ci|finding key' -> the name; an empty ci = every asset);
    Save-SILeftOut stores it with the report's result (Set-RAStreamReportStatus: every result but 'not complete'), and drops what
    an older run left out.
    Read by the lifecycle: Get-SIDataFindingStateSql (SI-DataCiLifecycle.ps1), and by the vulnerability connectors before they
    close a record at the customer's other systems: Set-SIVulnLeftOutReason. PowerShell 5.1: no ?. / ??, no ternary.
#>

function Get-SILeftOutSaveSql {
    <# One chunk (@Rows, JSON of { c, k, n }) of what a report left out in the collection @At. A database that does not have the
       table yet (not updated) keeps nothing. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.RaLeftOut') IS NULL RETURN;
DECLARE @t DATETIME2(3) = CONVERT(DATETIME2(3), @At, 126);
SELECT DISTINCT LEFT(ISNULL(x.c, N''), 64) AS CiId, LEFT(x.k, 256) AS FindingKey, LEFT(x.n, 100) AS LeftOutBy INTO #lo
FROM OPENJSON(@Rows) WITH (c NVARCHAR(64), k NVARCHAR(256), n NVARCHAR(100)) x WHERE x.k <> N'' AND x.n <> N'';
-- the settings: a new value starts now, the same value keeps its start, and a report never noted before had it already
DELETE o FROM #lo o WHERE o.FindingKey LIKE N'*setting %' AND EXISTS (SELECT 1 FROM sidata.RaLeftOut l WHERE l.ReportName = @Report AND l.FindingKey = o.FindingKey AND l.LeftOutBy = o.LeftOutBy);
DECLARE @new TABLE (FindingKey NVARCHAR(256) NOT NULL, LeftOutBy NVARCHAR(100) NOT NULL, Since DATETIME2(3) NOT NULL);
INSERT @new SELECT o.FindingKey, o.LeftOutBy, CASE WHEN EXISTS (SELECT 1 FROM sidata.RaLeftOut l WHERE l.ReportName = @Report AND l.FindingKey = o.FindingKey) THEN @t ELSE '2000-01-01' END
FROM #lo o WHERE o.FindingKey LIKE N'*setting %';
BEGIN TRANSACTION;
DELETE l FROM sidata.RaLeftOut l JOIN @new n ON n.FindingKey = l.FindingKey WHERE l.ReportName = @Report;
INSERT sidata.RaLeftOut (ReportName, CiId, FindingKey, LeftOutBy, CollectionTime) SELECT @Report, N'', n.FindingKey, n.LeftOutBy, n.Since FROM @new n;
COMMIT TRANSACTION;
DELETE FROM #lo WHERE FindingKey LIKE N'*setting %';
UPDATE l SET CollectionTime = @t FROM sidata.RaLeftOut l JOIN #lo o ON o.FindingKey = l.FindingKey AND o.CiId = l.CiId AND o.LeftOutBy = l.LeftOutBy WHERE l.ReportName = @Report;
INSERT sidata.RaLeftOut (ReportName, CiId, FindingKey, LeftOutBy, CollectionTime)
SELECT @Report, o.CiId, o.FindingKey, o.LeftOutBy, @t FROM #lo o
WHERE NOT EXISTS (SELECT 1 FROM sidata.RaLeftOut l WHERE l.FindingKey = o.FindingKey AND l.CiId = o.CiId AND l.ReportName = @Report AND l.LeftOutBy = o.LeftOutBy);
DROP TABLE #lo;
'@
}

function Get-SILeftOutAssetSql {
    <#
        PURE. The SQL that says, for the findings of #loa (N, CiId, Rep = ';report;report;' without spaces), which are on an asset
        that a tag, the list of excluded assets or an exclusion in Defender leaves out: rows of #loh (N, LeftOutBy; '?' = not known, the
        caller keeps the finding open). The caller makes #loa and
        #lon (CiId, Rep: the findings these assets do have in this run) and drops the three.
        The same tests as the report's own (RA-ScopePreamble.ps1 Get-RAScopeCiPredicate: a tag as a whole word in a tag's name or
        value; an asset by its id, its name, an id of a source, or the start of its name with a * at the end).
    #>
    @'
CREATE TABLE #loh (N INT NOT NULL, LeftOutBy NVARCHAR(100) COLLATE DATABASE_DEFAULT NOT NULL);
IF EXISTS (SELECT 1 FROM #loa) AND OBJECT_ID('sidata.Ci') IS NOT NULL
BEGIN
    CREATE TABLE #lor (Rep NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, Kind NVARCHAR(8) COLLATE DATABASE_DEFAULT NOT NULL, Val NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL,
                       Esc NVARCHAR(800) COLLATE DATABASE_DEFAULT NOT NULL, LeftOutBy NVARCHAR(100) COLLATE DATABASE_DEFAULT NOT NULL);
    IF OBJECT_ID('sidata.RaLeftOut') IS NOT NULL
        INSERT #lor (Rep, Kind, Val, Esc, LeftOutBy)
        SELECT DISTINCT REPLACE(l.ReportName, N' ', N''), x.Kind, x.Val, REPLACE(REPLACE(REPLACE(x.Val, N'[', N'[[]'), N'%', N'[%]'), N'_', N'[_]'), l.LeftOutBy
        FROM sidata.RaLeftOut l
        CROSS APPLY (SELECT CASE WHEN l.FindingKey LIKE N'*tag %' THEN N'tag' WHEN l.FindingKey LIKE N'*asset %' THEN N'asset' WHEN l.FindingKey = N'*defender' THEN N'defender' ELSE N'none' END AS Kind,
                            LOWER(CASE WHEN l.FindingKey LIKE N'*tag %' THEN SUBSTRING(l.FindingKey, 6, 256) WHEN l.FindingKey LIKE N'*asset %' THEN SUBSTRING(l.FindingKey, 8, 256) ELSE N'' END) AS Val) x
        WHERE l.FindingKey LIKE N'*tag %' OR l.FindingKey LIKE N'*asset %' OR l.FindingKey IN (N'*tags none', N'*defender');
    CREATE TABLE #loc (CiId NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY, Tags NVARCHAR(MAX) COLLATE DATABASE_DEFAULT NULL, Ids NVARCHAR(MAX) COLLATE DATABASE_DEFAULT NULL,
                       Name NVARCHAR(400) COLLATE DATABASE_DEFAULT NULL, Shown NVARCHAR(400) COLLATE DATABASE_DEFAULT NULL,
                       InDefender NVARCHAR(100) COLLATE DATABASE_DEFAULT NULL);
    INSERT #loc (CiId, Tags, Ids, Name, Shown, InDefender)
    SELECT c.CiId, (SELECT STRING_AGG(CONVERT(NVARCHAR(MAX), LOWER(CONCAT(N'"', t.name, N'"', t.value, N'"'))), N'') FROM OPENJSON(d.Doc, N'$.si_tags') WITH (name NVARCHAR(400) N'$.name', value NVARCHAR(400) N'$.value') t),
           LOWER(CONCAT(N'|', c.CiId, N'|', c.Name, N'|', JSON_VALUE(d.Doc, N'$.si_display_name'), N'|', JSON_VALUE(d.Doc, N'$.si_app_id'), N'|', JSON_VALUE(d.Doc, N'$.si_link_entra'), N'|', JSON_VALUE(d.Doc, N'$.si_link_mde'), N'|',
                        JSON_VALUE(d.Doc, N'$.si_link_azure'), N'|', JSON_VALUE(d.Doc, N'$.si_link_eg'), N'|', JSON_VALUE(d.Doc, N'$.si_link_ad'), N'|', JSON_VALUE(d.Doc, N'$.si_link_intune'), N'|')),
           LOWER(c.Name), LOWER(LEFT(JSON_VALUE(d.Doc, N'$.si_display_name'), 400)),
           CASE WHEN LOWER(JSON_VALUE(d.Doc, N'$.si_is_excluded')) IN (N'true', N'1') OR NULLIF(JSON_VALUE(d.Doc, N'$.si_excluded_reason'), N'') IS NOT NULL THEN N'the exclusion of this computer in Defender'
                WHEN c.Lifecycle = N'active' AND JSON_VALUE(d.Doc, N'$.si_is_excluded') IS NULL AND NULLIF(JSON_VALUE(d.Doc, N'$.si_link_mde'), N'') IS NOT NULL
                     -- Defender no longer lists it: the road of an asset that is gone
                     AND NOT EXISTS (SELECT 1 FROM OPENJSON(d.Doc, N'$.si_linked_objects') WITH (p NVARCHAR(40) N'$.provider', st NVARCHAR(40) N'$.state') o WHERE o.p = N'mde'
                                     HAVING COUNT(*) > 0 AND COUNT(CASE WHEN o.st IN (N'active', N'frozen') THEN 1 END) = 0) THEN N'?' END
    FROM sidata.Ci c CROSS APPLY (SELECT CASE WHEN ISJSON(c.DocJson) = 1 THEN c.DocJson ELSE N'{}' END AS Doc) d
    WHERE c.CiId IN (SELECT a.CiId FROM #loa a);
    -- no computer has the answer: this installation does not collect it (looked for only when a computer is without it)
    IF EXISTS (SELECT 1 FROM #loc WHERE InDefender = N'?')
       AND NOT EXISTS (SELECT 1 FROM (SELECT TOP (5000) k.DocJson FROM sidata.Ci k WHERE k.Class = N'device' AND k.Lifecycle = N'active') k WHERE k.DocJson LIKE N'%"si_is_excluded":[tf]%')
        UPDATE #loc SET InDefender = NULL WHERE InDefender = N'?';
    -- a report that asks Defender names the computer in this run: Defender does not exclude it
    UPDATE c SET InDefender = NULL FROM #loc c WHERE c.InDefender = N'?'
       AND EXISTS (SELECT 1 FROM #lon n JOIN #lor v ON v.Kind = N'defender' AND CHARINDEX(N';' + v.Rep + N';', n.Rep) > 0 WHERE n.CiId = c.CiId);
    INSERT #loh (N, LeftOutBy)
    SELECT a.N, v.LeftOutBy FROM #loa a JOIN #loc c ON c.CiId = a.CiId JOIN #lor v ON v.Kind = N'tag' AND CHARINDEX(N';' + v.Rep + N';', a.Rep) > 0
    WHERE c.Tags LIKE N'%' + CASE WHEN v.Val LIKE N'[0-9a-z]%' THEN N'[^0-9a-z]' ELSE N'' END + v.Esc + CASE WHEN v.Val LIKE N'%[0-9a-z]' THEN N'[^0-9a-z]' ELSE N'' END + N'%'
    UNION ALL
    SELECT a.N, N'the tag --Excluded--SI' FROM #loa a JOIN #loc c ON c.CiId = a.CiId
    WHERE c.Tags LIKE N'%--excluded--si[^0-9a-z]%' AND (REPLACE(a.Rep, N';', N'') = N'' OR EXISTS (SELECT 1 FROM STRING_SPLIT(a.Rep, N';') r WHERE r.value <> N''
          AND NOT EXISTS (SELECT 1 FROM #lor v WHERE v.Rep = r.value COLLATE DATABASE_DEFAULT AND v.Kind IN (N'tag', N'none'))))
    UNION ALL
    SELECT a.N, c.InDefender FROM #loa a JOIN #loc c ON c.CiId = a.CiId
    WHERE c.InDefender IS NOT NULL AND (REPLACE(a.Rep, N';', N'') = N'' OR EXISTS (SELECT 1 FROM STRING_SPLIT(a.Rep, N';') r WHERE r.value <> N''
          AND (EXISTS (SELECT 1 FROM #lor v WHERE v.Rep = r.value COLLATE DATABASE_DEFAULT AND v.Kind = N'defender')
               OR NOT EXISTS (SELECT 1 FROM #lor v WHERE v.Rep = r.value COLLATE DATABASE_DEFAULT AND v.Kind IN (N'tag', N'none')))))
    UNION ALL
    SELECT a.N, v.LeftOutBy FROM #loa a JOIN #loc c ON c.CiId = a.CiId JOIN #lor v ON v.Kind = N'asset' AND CHARINDEX(N';' + v.Rep + N';', a.Rep) > 0
    WHERE (v.Val NOT LIKE N'%*' AND CHARINDEX(N'|' + v.Val + N'|', c.Ids) > 0)
       OR (v.Val LIKE N'_%*' AND (c.Name LIKE LEFT(v.Esc, LEN(v.Esc) - 1) + N'%' OR c.Shown LIKE LEFT(v.Esc, LEN(v.Esc) - 1) + N'%'));
    -- a finding about a computer open to the internet is on the PERSON who signs in there. While of a computer that is not known (its
    -- Defender details could not be read, Invoke-Collect.ps1), it is not known whether such a finding is solved
    IF EXISTS (SELECT 1 FROM #loa WHERE Rep LIKE N'%InternetExposedDevice%')
       AND EXISTS (SELECT 1 FROM sidata.Ci k CROSS APPLY (SELECT CASE WHEN ISJSON(k.DocJson) = 1 THEN k.DocJson END AS Doc) d
                   WHERE k.Class = N'device' AND k.Lifecycle = N'active' AND k.DocJson LIKE N'%"NotRead"%'
                   AND N'true' IN (JSON_VALUE(d.Doc, N'$.si_internet_exposed_detail.NotRead'), JSON_VALUE(d.Doc, N'$.si_internet_exposed_detail[0].NotRead')) -- one object, or a list of one
                   AND ISNULL(JSON_VALUE(d.Doc, N'$.si_internet_exposed'), N'') <> N'true'
                   -- Defender no longer lists it, by a whole collection (one that was not whole leaves the link frozen): the road of an asset that is gone
                   AND NOT EXISTS (SELECT 1 FROM OPENJSON(d.Doc, N'$.si_linked_objects') WITH (p NVARCHAR(40) N'$.provider', st NVARCHAR(40) N'$.state') o WHERE o.p = N'mde'
                                   HAVING COUNT(*) > 0 AND COUNT(CASE WHEN o.st IN (N'active', N'frozen') THEN 1 END) = 0))
        INSERT #loh (N, LeftOutBy) SELECT a.N, N'?' FROM #loa a WHERE a.Rep LIKE N'%InternetExposedDevice%';
    -- the permissions of an app could not be read (the mark that a failed read leaves on it, si_permissions_not_read), or its owners (whether it
    -- has one is empty, or its list names a side that was not read; SI-RecordDerived.ps1): what they gave is not known, so none of its
    -- findings is solved until they are read. Not when the app is out of scope (then it is not looked at) or no
    -- longer in Entra (the road of an asset that is gone)
    INSERT #loh (N, LeftOutBy)
    SELECT a.N, N'?' FROM #loa a JOIN sidata.Ci k ON k.CiId = a.CiId CROSS APPLY (SELECT CASE WHEN ISJSON(k.DocJson) = 1 THEN k.DocJson END AS Doc) d
    WHERE k.Class = N'identity' AND k.Lifecycle = N'active' AND JSON_VALUE(d.Doc, N'$.si_identity_type') IN (N'service_principal', N'managed_identity')
      AND (JSON_VALUE(d.Doc, N'$.si_permissions_not_read') IN (N'true', N'1') OR JSON_VALUE(d.Doc, N'$.si_is_orphan_sp') IS NULL
           OR EXISTS (SELECT 1 FROM OPENJSON(d.Doc, N'$.si_owners') WITH (o NVARCHAR(100) N'$.of') w WHERE w.o LIKE N'%not read'))
      AND ISNULL(JSON_VALUE(d.Doc, N'$.si_in_scope'), N'') NOT IN (N'false', N'0')
      AND EXISTS (SELECT 1 FROM OPENJSON(d.Doc, N'$.si_linked_objects') WITH (p NVARCHAR(40) N'$.provider', st NVARCHAR(40) N'$.state') o WHERE o.p = N'entra' AND o.st IN (N'active', N'frozen'));
    -- a public address that could not be scanned, with no earlier scan (its record names the address and nothing else, Get-DiscoveryFromShodan.ps1):
    -- its open ports are not known. A scan that answered always gives the network it is in. (An address can be one asset with the Azure resource it belongs to)
    INSERT #loh (N, LeftOutBy)
    SELECT a.N, N'?' FROM #loa a JOIN sidata.Ci k ON k.CiId = a.CiId CROSS APPLY (SELECT CASE WHEN ISJSON(k.DocJson) = 1 THEN k.DocJson END AS Doc) d
    WHERE k.Class IN (N'public_ip', N'cloud_resource') AND k.Lifecycle = N'active' AND JSON_VALUE(d.Doc, N'$.si_link_shodan') IS NOT NULL AND JSON_VALUE(d.Doc, N'$.si_open_port_count') IS NULL
      AND JSON_VALUE(d.Doc, N'$.si_asn') IS NULL AND JSON_VALUE(d.Doc, N'$.si_isp') IS NULL AND JSON_VALUE(d.Doc, N'$.si_org_name') IS NULL
      AND EXISTS (SELECT 1 FROM OPENJSON(d.Doc, N'$.si_linked_objects') WITH (p NVARCHAR(40) N'$.provider', st NVARCHAR(40) N'$.state') o WHERE o.p = N'shodan' AND o.st IN (N'active', N'frozen'));
    -- another reason that is known goes first
    DELETE h FROM #loh h WHERE h.LeftOutBy = N'?' AND EXISTS (SELECT 1 FROM #loh o WHERE o.N = h.N AND o.LeftOutBy <> N'?');
    DROP TABLE #lor; DROP TABLE #loc;
END
'@
}

# THE ONE LIST of the texts a report writes in a row that it lists ONLY because something is not known. A row with such a text says
# nothing else: the same report leaves the text out when it knows (tests\core\NotKnownTexts.Tests.ps1 holds the list against the reports).
function Get-SINotKnownTexts { @(
    'SI could not read this application'                    # its permissions
    'SI could not read its permissions'
    'SI could not read this account'
    'SI could not read whether this device is open to the internet'
    'Level of its role not known'                           # an Entra or Azure role that has no tier. The row does not name the role, so a role
    'Level of its permission not known'                     # that was taken away and one that got its tier look the same: never called solved
    '(not known whether the resources are under it)'        # a role above the subscription, and no resource that is surely under it
    '(not known whether the resource is under it)'          # the same, as an earlier version wrote it
    'User MFA registration not readable from Entra'
    'PasswordNeverExpiresNoDataSource'
    'PasswordAgeNoDataSource'
    'no data source for the last sign-in'                   # an emergency account
    'whose permissions could not be read', 'whose roles could not be read', 'whose level is not known'   # the titles of such rows
) }
# Texts with 'not known' in a row that is a finding all the same (looked at one by one): the path, the role or the resource is there.
function Get-SINotKnownBesideAFinding { @(
    'of which it is not known whether the role reaches'     # stands beside resources that are surely reached, or beside the text above
    'tier not known'                                        # of the end of an attack path; the path itself is there
    'an Azure role (name not collected)'
    'or its owners could not be read'                       # the owners of the other side are named; an app whose owners are not read is held anyway
    'sign-in activity not collected'
) }
# The reports that write a text of the first list. No other finding is looked at.
function Get-SINotKnownReports { @(
    'Attack_Paths_Detailed_Owner_to_Privileged_Service_Principal'
    'Identity_AdminAccount_NeverUsed_Detailed', 'Identity_AdminAccount_OnPremSynced_Detailed'
    'Identity_Admin_LogonTo_InternetExposedDevice_Detailed', 'Identity_Admin_LogonTo_VulnerableDevice_Detailed'
    'Identity_BreakGlass_Anomaly_Detailed', 'Identity_DisabledPrivilegedUser_Detailed', 'Identity_ExternalUser_PrivilegedRole_Detailed'
    'Identity_MultiTenant_HighPermission_SPN_Detailed', 'Identity_NewAccount_ImmediateTier0Role_Detailed', 'Identity_NoMFA_Detailed'
    'Identity_PasswordNeverExpires_Privileged_Detailed', 'Identity_PermanentPrivilegedRole_Detailed', 'Identity_PIM_EligibleNeverActivated_Detailed'
    'Identity_PrivilegedSPN_NoLogin180Days_Detailed', 'Identity_PrivilegedUser_StalePassword_Detailed'
    'Identity_SPN_AppRoleAssignmentWrite_Detailed', 'Identity_SPN_MailboxAccess_Detailed', 'Identity_SPN_MailboxImpersonation_Detailed'
    'Identity_SPN_OwnsResourcePublicAccess_Detailed', 'Identity_SPN_PrivilegedAccessWrite_Detailed', 'Identity_SPN_RoleManagementWrite_Detailed'
    'Identity_SPN_UnverifiedPublisher_HighPermission_Detailed'
) }

function Get-SINotReadFindingSql {
    <#
        PURE. NOT KNOWN, AND THEN KNOWN, IS NOT SOLVED. A finding of which every row only said "not known" (Get-SINotKnownTexts) goes
        when the read answers: nobody solved anything. The SQL that says which of #nra (N, OwnerKey, FindingKey) were such findings: rows of
        #nrh (N). From the finding's own rows in the collection it was last seen in; one row that says anything else = a real finding.
        Only findings of the reports that write such a text are looked at (first into #nrq: none = no finding is read), and of those only
        the rows of the one asset in the one collection (IX_Finding_Asset; every one of these reports gives the CI's id as the asset's id).
        OwnerKey is the owner as sidata.CiFindingState has it: the CI's id, or 'asset:<id>' when the report found no CI of ours. The
        rows of the second kind stand under that id itself (a stored asset id has at most 400 characters).
        The caller makes #nra and drops both.
    #>
    $q = { param($s) "N'" + ([string]$s).Replace("'", "''") + "'" }
    $like = @(Get-SINotKnownTexts | ForEach-Object { 'f.DetailJson LIKE ' + (& $q ('%' + ([string]$_).Replace('[', '[[]').Replace('%', '[%]').Replace('_', '[_]') + '%')) }) -join "`n                     OR "
    $names = @(Get-SINotKnownReports | ForEach-Object { '(' + (& $q $_) + ')' }) -join ', '
    $inner = @"
CREATE TABLE #nrq (N INT NOT NULL, AssetKey NVARCHAR(400) COLLATE DATABASE_DEFAULT NOT NULL, FindingKey NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, CollectionId INT NOT NULL);
INSERT #nrq (N, AssetKey, FindingKey, CollectionId)
SELECT DISTINCT a.N, CASE WHEN s.OwnerKey LIKE N'asset:%' THEN SUBSTRING(s.OwnerKey, 7, 400) ELSE LEFT(s.OwnerKey, 400) END, s.FindingKey, c.CollectionId
FROM #nra a JOIN sidata.CiFindingState s ON s.OwnerKey = a.OwnerKey AND s.FindingKey = a.FindingKey
JOIN sidata.Collection c ON c.Kind = N'Detailed' AND c.CollectionTime BETWEEN DATEADD(second, -5, s.LastSeen) AND DATEADD(second, 5, s.LastSeen)
WHERE EXISTS (SELECT 1 FROM (VALUES $names) r (Name) WHERE CHARINDEX(N';' + r.Name + N';', N';' + REPLACE(s.DetectedBy, N' ', N'') + N';') > 0);
IF @@ROWCOUNT > 0
    INSERT #nrh (N)
    SELECT q.N FROM #nrq q JOIN sidata.Finding f ON f.AssetKey = q.AssetKey AND f.CollectionId = q.CollectionId AND f.ConfigurationId = q.FindingKey
    GROUP BY q.N
    HAVING MIN(CASE WHEN $like THEN 1 ELSE 0 END) = 1
    OPTION (FORCE ORDER, LOOP JOIN);
"@
    "CREATE TABLE #nrh (N INT NOT NULL);`n" +
    "IF EXISTS (SELECT 1 FROM #nra) AND OBJECT_ID('sidata.CiFindingState') IS NOT NULL AND OBJECT_ID('sidata.Finding') IS NOT NULL`n" +
    "    EXEC sp_executesql N'`n" + $inner.Replace("'", "''") + "';`n"
}

function Get-SIDefenderExclusionHeldSql {
    <# Which computers have findings that stay open because it is not known whether Defender excludes them: the first ten by name, and
       of all of them the number (Computers, Findings). Needs the lifecycle to be done. #>
    $sql = @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.CiFindingState') IS NULL BEGIN SELECT TOP (0) N'' AS Name, 0 AS Computers, 0 AS Findings; RETURN; END
DECLARE @t DATETIME2(3) = (SELECT MAX(LastSeen) FROM sidata.CiFindingState WHERE State <> N'closed');
CREATE TABLE #loa (N INT IDENTITY(1, 1) NOT NULL PRIMARY KEY, CiId NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL, Rep NVARCHAR(MAX) COLLATE DATABASE_DEFAULT NOT NULL);
INSERT #loa (CiId, Rep) SELECT s.CiId, N';' + REPLACE(ISNULL(s.DetectedBy, N''), N' ', N'') + N';' FROM sidata.CiFindingState s
WHERE s.State <> N'closed' AND NULLIF(s.CiId, N'') IS NOT NULL AND s.LastSeen < @t;
CREATE TABLE #lon (CiId NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL, Rep NVARCHAR(MAX) COLLATE DATABASE_DEFAULT NOT NULL);
INSERT #lon (CiId, Rep) SELECT DISTINCT s.CiId, N';' + REPLACE(ISNULL(s.DetectedBy, N''), N' ', N'') + N';' FROM sidata.CiFindingState s
WHERE s.State <> N'closed' AND s.LastSeen = @t AND s.CiId IN (SELECT a.CiId FROM #loa a);
/*SI_LEFTOUT_ASSET*/
SELECT TOP (10) g.Name, COUNT(*) OVER () AS Computers, SUM(g.Findings) OVER () AS Findings
FROM (SELECT ISNULL(NULLIF(c.Name, N''), c.CiId) AS Name, c.CiId, COUNT(*) AS Findings FROM #loh h JOIN #loa a ON a.N = h.N JOIN sidata.Ci c ON c.CiId = a.CiId AND c.Class = N'device' WHERE h.LeftOutBy = N'?' GROUP BY c.CiId, c.Name) g
ORDER BY g.Name;
DROP TABLE #loa; DROP TABLE #lon; DROP TABLE #loh;
'@
    $sql.Replace('/*SI_LEFTOUT_ASSET*/', (Get-SILeftOutAssetSql))
}

function Get-SIDefenderExclusionCollectedSql {
    <# 1 = at least one computer has a yes or no from Defender on the exclusion, 0 = none of the computers with a Defender link has it, '' = there is no such computer. #>
    @'
SELECT CASE WHEN EXISTS (SELECT 1 FROM sidata.Ci c WHERE c.Class = N'device' AND c.Lifecycle = N'active' AND c.DocJson LIKE N'%"si_is_excluded":[tf]%') THEN N'1'
            WHEN EXISTS (SELECT 1 FROM sidata.Ci c WHERE c.Class = N'device' AND c.Lifecycle = N'active' AND c.DocJson LIKE N'%"si_link_mde":"_%') THEN N'0' ELSE N'' END;
'@
}

function Get-SIDefenderExclusionLine {
    <# PURE. The line of the run about the computers that are held (-Rows: Get-SIDefenderExclusionHeldSql), '' when there are none. #>
    param([AllowEmptyCollection()][object[]]$Rows = @())
    $r = @($Rows | Where-Object { $null -ne $_ }); if (-not $r.Count) { return '' }
    $all = [int]$r[0].Computers; $more = $all - $r.Count
    $names = (@($r | ForEach-Object { [string]$_.Name }) -join ', '); if ($more -gt 0) { $names += ' and {0} more' -f $more }
    '{0} finding(s) on {1} computer(s) stay open because it is not known whether Defender excludes the computer: {2}. Look the computer up in Microsoft Defender: when it is excluded there, give it the exclusion tag here; when it is no longer in use, remove it from Defender' -f [int]$r[0].Findings, $all, $names
}

function Get-SILeftOutLookupSql {
    <# Of the records that would close as solved (@Rows, JSON of { i, c, a, k, r, s }: the place in the list, its asset key and the key it has
       now, the finding key, the reports that found it, when it was last seen) the ones that are left out, and by what. Only these keys are looked up. The finding
       key of an id longer than 100 characters is cut (Get-SIVulnFindingKey): those are matched by the same cut. #>
    $sql = @'
SET NOCOUNT ON; SET XACT_ABORT ON; -- one part that fails = no answer at all, and then nothing closes as solved
IF OBJECT_ID('sidata.RaLeftOut') IS NULL BEGIN SELECT TOP (0) 0 AS I, N'' AS LeftOutBy; RETURN; END
SELECT x.i, x.c, x.a, x.k, REPLACE(REPLACE(ISNULL(x.r, N''), N' ', N''), N',', N';') AS r, TRY_CONVERT(DATETIME2(3), x.s, 126) AS s INTO #ask
FROM OPENJSON(@Rows) WITH (i INT, c NVARCHAR(400), a NVARCHAR(400), k NVARCHAR(256), r NVARCHAR(MAX), s NVARCHAR(40)) x;
CREATE TABLE #loa (N INT NOT NULL, CiId NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL, Rep NVARCHAR(MAX) COLLATE DATABASE_DEFAULT NOT NULL);
INSERT #loa (N, CiId, Rep) SELECT DISTINCT x.i, LEFT(k.v, 64), N';' + x.r + N';' FROM #ask x CROSS APPLY (VALUES (x.c), (x.a)) k (v) WHERE k.v <> N'';
CREATE TABLE #lon (CiId NVARCHAR(64) COLLATE DATABASE_DEFAULT NOT NULL, Rep NVARCHAR(MAX) COLLATE DATABASE_DEFAULT NOT NULL);
IF OBJECT_ID('sidata.CiFindingState') IS NOT NULL
    INSERT #lon (CiId, Rep) SELECT DISTINCT s.CiId, N';' + REPLACE(ISNULL(s.DetectedBy, N''), N' ', N'') + N';' FROM sidata.CiFindingState s
    WHERE s.State <> N'closed' AND s.CiId IN (SELECT a.CiId FROM #loa a) AND s.LastSeen = (SELECT MAX(m.LastSeen) FROM sidata.CiFindingState m WHERE m.State <> N'closed');
/*SI_LEFTOUT_ASSET*/
CREATE TABLE #nra (N INT NOT NULL, OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL, FindingKey NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL);
-- (a record has the asset's id alone; when that is no CI of ours, the finding stands here under 'asset:<id>'. From #ask: #loa keeps 64 characters of an id)
INSERT #nra (N, OwnerKey, FindingKey) SELECT DISTINCT x.i, k.v, x.k
FROM #ask x CROSS APPLY (VALUES (x.c), (x.a), (CASE WHEN x.c <> N'' THEN N'asset:' + LOWER(x.c) END), (CASE WHEN x.a <> N'' THEN N'asset:' + LOWER(x.a) END)) k (v)
WHERE x.k <> N'' AND k.v <> N'';
/*SI_NOT_READ*/
-- a reason that is known goes before 'not known' (?), and that before 'it only said not known, and now it was read' (!)
SELECT q.I, ISNULL(MIN(CASE WHEN q.LeftOutBy NOT IN (N'?', N'!') THEN q.LeftOutBy END), CASE WHEN SUM(CASE WHEN q.LeftOutBy = N'?' THEN 1 ELSE 0 END) > 0 THEN N'?' ELSE N'!' END) AS LeftOutBy FROM (
    SELECT x.i AS I, l.LeftOutBy FROM #ask x JOIN sidata.RaLeftOut l ON l.FindingKey = x.k
    WHERE l.CiId IN (N'', x.c, x.a) AND (x.r = N'' OR CHARINDEX(N';' + REPLACE(l.ReportName, N' ', N'') + N';', N';' + x.r + N';') > 0)
    UNION ALL
    SELECT x.i, l.LeftOutBy FROM #ask x JOIN sidata.RaLeftOut l ON LEN(l.FindingKey) > 100 AND l.FindingKey LIKE REPLACE(REPLACE(REPLACE(LEFT(x.k, 59), N'[', N'[[]'), N'%', N'[%]'), N'_', N'[_]') + N'%'
         AND x.k = LEFT(l.FindingKey, 59) + N'~' + LOWER(CONVERT(varchar(40), HASHBYTES('SHA1', CONVERT(varchar(8000), UPPER(l.FindingKey))), 2))
    WHERE LEN(x.k) = 100 AND SUBSTRING(x.k, 60, 1) = N'~' AND l.CiId IN (N'', x.c, x.a) AND (x.r = N'' OR CHARINDEX(N';' + REPLACE(l.ReportName, N' ', N'') + N';', N';' + x.r + N';') > 0)
    UNION ALL
    SELECT h.N, h.LeftOutBy FROM #loh h
    UNION ALL
    SELECT h.N, N'!' FROM #nrh h
    UNION ALL
    SELECT x.i, l.LeftOutBy FROM #ask x JOIN sidata.RaLeftOut l ON l.FindingKey LIKE N'*setting %' AND l.LeftOutBy NOT LIKE N'%(off)' AND x.s < l.CollectionTime
    WHERE CHARINDEX(N';' + REPLACE(l.ReportName, N' ', N'') + N';', N';' + x.r + N';') > 0
      AND NOT EXISTS (SELECT 1 FROM STRING_SPLIT(x.r, N';') d WHERE d.value <> N''
                      AND NOT EXISTS (SELECT 1 FROM sidata.RaLeftOut n WHERE n.FindingKey LIKE N'*setting %' AND n.LeftOutBy NOT LIKE N'%(off)' AND x.s < n.CollectionTime AND REPLACE(n.ReportName, N' ', N'') = d.value COLLATE DATABASE_DEFAULT))
) q GROUP BY q.I;
DROP TABLE #ask; DROP TABLE #loa; DROP TABLE #lon; DROP TABLE #loh; DROP TABLE #nra; DROP TABLE #nrh;
'@
    $sql.Replace('/*SI_LEFTOUT_ASSET*/', (Get-SILeftOutAssetSql)).Replace('/*SI_NOT_READ*/', (Get-SINotReadFindingSql))
}

function Set-SIVulnLeftOutReason {
    <#
        LEFT OUT IS NOT SOLVED, at the customer's other systems. Of a plan's records that would close as solved, the ones the
        customer's own list or rule leaves out of the report close with 'Left out by <which one>'. When that can't be read,
        nobody knows which of them are solved: they are held (open, as they are) and the reason is given back.
        The same for the records of which this run would only COUNT the absence: a run that does not know is no absence. So a finding
        that waited closes after the usual number of runs, counted from the first one that knew.
        Returns @{ LeftOut; Held; Why }.
    #>
    param([Parameter(Mandatory)]$Plan, [AllowNull()][scriptblock]$Invoke, [hashtable]$AssetAlias = @{}, $SnapshotTime, [int]$ChunkRows = 2000)
    $out = [pscustomobject]@{ LeftOut = 0; Held = 0; Why = '' }
    $val = { param($o, [string]$n) if ($o -is [System.Collections.IDictionary]) { $o[$n] } else { $o.$n } }
    $solved = 'Remediated', '', 'No longer reported by SecurityInsight -- reason not determined'
    # (the source itself says that it is fixed: that is an answer, and no list or setting changes it)
    $ask = @(foreach ($x in $Plan.ToClose) { if ($null -ne $x -and [string]$x.CloseReason -in $solved -and [string]$x.CloseWhy -ne 'the source reports it fixed on an asset seen this run') { $x } })
    $count = @(); if ($Plan -is [System.Collections.IDictionary] -or $Plan.PSObject.Properties['ToCount']) { $count = @($Plan.ToCount | Where-Object { $null -ne $_ }) }
    $closing = $ask.Count; $ask = @($ask) + @($count | ForEach-Object { $_.Record })
    if (-not $ask.Count) { return $out }
    $by = @{}
    try {
        if (-not $Invoke) { throw 'the database is not reachable' }
        # what Risk Analysis left out in this same process and did not store itself
        if ($global:SI_LeftOut -is [hashtable] -and $global:SI_LeftOut.Count -and $SnapshotTime) {
            foreach ($rn in @($global:SI_LeftOut.Keys)) { Save-SILeftOut -Invoke $Invoke -ReportName ([string]$rn) -At ([datetime]$SnapshotTime).ToUniversalTime() -Done }
        }
        $toUtc = [bool](Get-Command -Name ConvertTo-SIReportChangeUtc -ErrorAction SilentlyContinue)
        for ($i = 0; $i -lt $ask.Count; $i += $ChunkRows) {
            $rows = @(for ($x = $i; $x -lt [Math]::Min($i + $ChunkRows, $ask.Count); $x++) {
                $c = ([string]$ask[$x].CorrelationId).Trim(); $a = $c; $rep = $ask[$x].Report
                if ($AssetAlias) { foreach ($n in $c, $c.ToLowerInvariant()) { if ($n -and $AssetAlias.ContainsKey($n)) { $a = [string]$AssetAlias[$n]; break } } }
                $s = $null; if ($toUtc) { $s = ConvertTo-SIReportChangeUtc $ask[$x].LastSeen }
                $sText = ''; if ($s) { $sText = ([datetime]$s).ToString('yyyy-MM-ddTHH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture) }
                @{ s = $sText; i = $x; c = $c; a = $a; k = ([string]$ask[$x].Cve).Trim(); r = (@($rep) -join ';') }
            })
            foreach ($r in @(& $Invoke (Get-SILeftOutLookupSql) @{ Rows = (ConvertTo-Json -InputObject @($rows) -Compress -Depth 3) } 'rows' | ForEach-Object { $_ } | Where-Object { $_ })) { $by[[int](& $val $r 'I')] = [string](& $val $r 'LeftOutBy') }
        }
    } catch {
        $out.Why = 'what the exclusion lists and rules left out could not be read ({0}) -- {1} finding(s) that are no longer reported stay open this run' -f $_.Exception.Message, $ask.Count
        # an ArrayList, as the plan's own: @( ) over a List[object] from New-Object throws, and then nothing of the run was written
        $close = New-Object System.Collections.ArrayList; $held = New-Object System.Collections.ArrayList
        foreach ($h in @($Plan.Held)) { if ($null -ne $h) { [void]$held.Add($h) } }
        foreach ($a in @($Plan.ToClose)) {
            if ([string](& $val $a 'CloseReason') -notin $solved) { [void]$close.Add($a); continue }
            [void]$held.Add([pscustomobject]@{ Record = $a; AssetState = [string](& $val $a 'AssetState'); Reason = 'not known whether it is solved or left out, held' }); $out.Held++
        }
        foreach ($c in $count) { [void]$held.Add([pscustomobject]@{ Record = $c.Record; AssetState = ''; Reason = 'not known whether it is solved or left out, not counted' }); $out.Held++ }
        $Plan.ToClose = $close; $Plan.Held = $held; if ($count.Count) { $Plan.ToCount = New-Object System.Collections.ArrayList }
        return $out
    }
    $unknown = New-Object System.Collections.Generic.List[object]; $notCounted = @{}
    foreach ($x in $by.Keys) {
        $a = $ask[$x]
        if ($by[$x] -eq '?') { $unknown.Add($a); if ($x -ge $closing) { $notCounted[$x - $closing] = $true }; continue }
        if ($x -ge $closing) { continue }   # its absence counts; why it closes is asked when it closes
        # it only said that something is not known, and now it is: nothing was solved
        if ($by[$x] -eq '!') {
            Set-SIVulnRecordValue $a 'CloseReason' 'Report changed'
            Set-SIVulnRecordValue $a 'CloseWhy' 'it only said that something about this app or account was not known to SecurityInsight; that is not so any more -- not closed as fixed'
            continue
        }
        $bySetting = $by[$x] -like 'the setting *'
        Set-SIVulnRecordValue $a 'CloseReason' ('Left out by ' + $by[$x] + $(if ($bySetting) { ', or solved since then' }))
        Set-SIVulnRecordValue $a 'CloseWhy' $(if ($bySetting) { 'SecurityInsight does not report it any more since that setting changed -- left out by it or solved, the report cannot tell' }
                                              else { 'SecurityInsight does not report it any more because it is left out there -- not solved' })
        $out.LeftOut++
    }
    if ($unknown.Count) {
        $out.Held = $unknown.Count
        $out.Why = 'of some computers it is not known whether Defender excludes them, or whether they are open to the internet, or the permissions or owners of an app, or the open ports of an address, could not be read -- {0} finding(s) that are no longer reported stay open this run; the data sync and the collection of the computers and the identities say which' -f $unknown.Count
        # an ArrayList, as above: with a List[object] one such computer stopped all writing of the run
        $held = New-Object System.Collections.ArrayList; $close = New-Object System.Collections.ArrayList
        foreach ($h in @($Plan.Held)) { if ($null -ne $h) { [void]$held.Add($h) } }
        foreach ($a in @($Plan.ToClose)) { if (-not $unknown.Contains($a)) { [void]$close.Add($a) } }
        foreach ($a in $unknown) { [void]$held.Add([pscustomobject]@{ Record = $a; AssetState = [string](& $val $a 'AssetState'); Reason = 'not known whether Defender excludes the computer, or whether it is open to the internet, or what the app may do or who owns it, or which ports the address has open, held' }) }
        $Plan.ToClose = $close; $Plan.Held = $held
        if ($notCounted.Count) {
            $still = New-Object System.Collections.ArrayList
            for ($i = 0; $i -lt $count.Count; $i++) { if (-not $notCounted.ContainsKey($i)) { [void]$still.Add($count[$i]) } }
            $Plan.ToCount = $still
        }
    }
    $out
}

function Save-SILeftOut {
    <#
        Stores what this run left out of one report. -Done: the report has its result -- what only an older run left out goes.
        Without it (a part of a report) rows are only added. Throws when it could not be stored: the caller then takes the report
        as not complete, so that nothing of it closes on it.
        -Invoke: the database seam ($Sql, $Params, $Mode). -At: the collection's time (ISO text or datetime).
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$ReportName, [Parameter(Mandatory)]$At, [switch]$Done, [int]$ChunkRows = 5000)
    $atText = [string]$At; if ($At -is [datetime]) { $atText = $At.ToString('yyyy-MM-ddTHH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture) }
    $atText = $atText -replace '(Z|[+-]00:00)$', ''
    $noted = @{}
    if ($global:SI_LeftOut -is [hashtable] -and $global:SI_LeftOut[$ReportName] -is [hashtable]) { $noted = $global:SI_LeftOut[$ReportName] }
    if ($noted.Count) {
        # a finding of a recommendation that several sources share is stored under the shared id
        $eq = $null
        if (Get-Command -Name Get-SIRecommendationEquivalence -ErrorAction SilentlyContinue) {
            if ($null -eq $script:SILeftOutEq) { try { $script:SILeftOutEq = Get-SIRecommendationEquivalence } catch { $script:SILeftOutEq = $null } }
            $eq = $script:SILeftOutEq
        }
        $rows = New-Object System.Collections.Generic.List[object]
        foreach ($k in @($noted.Keys)) {
            $cut = ([string]$k).IndexOf('|'); $ci = ([string]$k).Substring(0, $cut); $id = ([string]$k).Substring($cut + 1)
            $rows.Add(@{ c = $ci; k = $id; n = [string]$noted[$k] })
            if ($null -ne $eq -and -not $id.StartsWith('*')) { $e = Resolve-SIRecommendationKey -Index $eq -Key $id -Title '' -Owner $ci; if ($e -and $e.CanonicalId -and $e.CanonicalId -ne $id) { $rows.Add(@{ c = $ci; k = [string]$e.CanonicalId; n = [string]$noted[$k] }) } }
        }
        for ($i = 0; $i -lt $rows.Count; $i += $ChunkRows) {
            $null = & $Invoke (Get-SILeftOutSaveSql) @{ Report = $ReportName; At = $atText; Rows = (ConvertTo-Json -InputObject @($rows.GetRange($i, [Math]::Min($ChunkRows, $rows.Count - $i))) -Compress -Depth 3) } 'nonquery'
        }
    }
    if ($Done) {
        $null = & $Invoke "SET NOCOUNT ON; IF OBJECT_ID('sidata.RaLeftOut') IS NOT NULL DELETE FROM sidata.RaLeftOut WHERE ReportName = @Report AND FindingKey NOT LIKE N'*setting %' AND CollectionTime < CONVERT(DATETIME2(3), @At, 126);" @{ Report = $ReportName; At = $atText } 'nonquery'
    }
    if ($global:SI_LeftOut -is [hashtable]) { $global:SI_LeftOut.Remove($ReportName) }
}
