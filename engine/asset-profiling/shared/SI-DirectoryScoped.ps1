#Requires -Version 5.1
<#
    WHAT THE WEB APP READ FROM MICROSOFT GRAPH UNTIL 3.1.82, NOW READ BY THE ENGINE (framework PEOPLE-SEARCH-1 point 2(a);
    owner + Invardia 2026-12-04: the GraphLookup removal ships ONLY with this collect -- nothing that works today may become
    "unknown"). No Graph permission is granted to the web app any more (its own lookup stays only as a fallback where it is on today, until 3.1.83); the ENGINE reads, with its OWN app-only
    identity and rights it ALREADY holds (setup\_shared\si-identity-rights.json: engine.graph.Group.Read.All,
    engine.graph.Application.Read.All), SCOPED to what SecurityInsight's own rows name -- never a whole-directory crawl:

      GROUPS   every group cfg.AccessAssignment (PrincipalType Group) and cfg.DepartmentMember (PrincipalType group) name, and
               the groups holding a role on the sign-in application: its TRANSITIVE USER members
               (GET /groups/{id}/transitiveMembers/microsoft.graph.user?$select=id, paged) -> sidata.DirectoryGroupMember /
               DirectoryGroupLoad. The web app answers a sign-in token's "too many groups to list" (the group overage) from
               there (pro-management\...\Auth\SqlDirectory.cs SqlGroupMembership). Oldest read first, within -BudgetSeconds.
      SIGN-IN  the sign-in application(s) the web app NAMED itself (sidata.SignInAppLoad, written only through
      APP      sidata.SignInAppAsk): who holds a role on it (GET /servicePrincipals?$filter=appId eq ..., then
               /servicePrincipals/{id}/appRoleAssignedTo) -> sidata.SignInAppRoleHolder, and the web hosts its redirect
               addresses send people back to (GET /applications(appId='...')?$select=web; localhost left out) ->
               sidata.SignInAppHost. The Access page's Entra role holders, Get started's count, the automatic Reader and the
               sign-in carry-over (#765 / #999) read them.

    UNKNOWN IS NOT GONE. A COMPLETE read replaces what it covers; one that failed (an error, throttling past the retries, the
    budget) changes nothing but its ReadAt / Complete = 0 -- the last complete read (and its CompleteAt) stays, and the web app
    stops using a group's members once that complete read is older than 2 hours (fail closed). A group Graph answers 404
    for (deleted) is a complete read with no members.

    NEVER FAILS THE JOB: no database, the tables not there yet (a database one update behind), an error = one line, and the
    job goes on. PowerShell 5.1 and 7. Graph and SQL only behind seams: -ProInvoke / -DataInvoke { param($Sql, $Params,
    $Mode) } (New-SIRecordSqlInvoke shape), -Fetch { param($Url) } -> the parsed page (throws on an HTTP error).
    Tests: tests\pester\SIv3-DirectoryScoped.Tests.ps1.
#>

# BudgetSeconds: the run's budget, checked BETWEEN groups; GroupMaxSeconds: one group's read once started (a very large group --
# e.g. every user -- is read to its end in one run rather than left incomplete for ever by the run's budget)
# ResumeMaxMinutes: a read left part-way older than this (from its START) is begun again -- the freshness window the web app
# uses, so a complete read's CompleteAt (its start) is never already stale. What a read keeps between runs has NO fixed cap (SI rule 5:
# NVARCHAR(MAX) holds it); only when SQL refuses to store it is the read begun again, said in one line
$script:SIDirectoryScoped = @{ BudgetSeconds = 180; GroupMaxSeconds = 900; MaxGroups = 500; ResumeMaxMinutes = 120 }

# =====================================================================================================================
#  PURE
# =====================================================================================================================
function Get-SIDirectoryScopedValue {
    <# PURE. A property of an object or dictionary; $null when absent. #>
    param([AllowNull()]$Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] }; return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    $null
}

function Get-SIDirectoryScopedBudgetSeconds {
    <# PURE. The scoped read's seconds INSIDE the run's budget (3.1.82 review): on its own job (-TickBudgetMinutes 0) its own
       BudgetSeconds; in the folded tick at most a third of the minutes the tick has left, never more than BudgetSeconds;
       under 20 s = 0 (it waits for the next tick). #>
    param([int]$TickBudgetMinutes = 0)
    $own = [int]$script:SIDirectoryScoped.BudgetSeconds
    if ($TickBudgetMinutes -le 0) { return $own }
    $s = [int][Math]::Floor($TickBudgetMinutes * 60 / 3)
    if ($s -lt 20) { return 0 }
    [Math]::Min($own, $s)
}
function Test-SIDirectoryScopedId {
    <# PURE. A directory object id / client id: a GUID. #>
    param([AllowNull()][string]$Id)
    $g = [guid]::Empty
    [guid]::TryParse(("$Id").Trim(), [ref]$g)
}

function Get-SIDirectoryScopedMembersUrl {
    <# PURE. The transitive USER members of one group: ids only, 999 a page. #>
    param([Parameter(Mandatory)][string]$GroupId)
    'https://graph.microsoft.com/v1.0/groups/{0}/transitiveMembers/microsoft.graph.user?$select=id&$top=999' -f ("$GroupId".Trim().ToLowerInvariant())
}

function Get-SIDirectoryScopedAppUrls {
    <# PURE. The sign-in application's enterprise application (id, appRoles), and its registration's web redirect addresses. #>
    param([Parameter(Mandatory)][string]$ClientId)
    $c = "$ClientId".Trim().ToLowerInvariant()
    [pscustomobject]@{
        ServicePrincipal = ('https://graph.microsoft.com/v1.0/servicePrincipals?$select=id,appRoles&$filter={0}' -f [uri]::EscapeDataString("appId eq '$c'"))
        Application      = ("https://graph.microsoft.com/v1.0/applications(appId='{0}')?`$select=web" -f $c)
    }
}

function Get-SIDirectoryScopedHosts {
    <# PURE. The distinct hosts of redirect addresses, lower case, localhost / loopback left out (the web app's #999 rule). #>
    param([AllowNull()][object[]]$Uris)
    $out = [System.Collections.Generic.List[string]]::new(); $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($u in @($Uris)) {
        $x = $null
        if (-not [uri]::TryCreate("$u", [UriKind]::Absolute, [ref]$x)) { continue }
        $h = $x.Host.ToLowerInvariant()
        if (-not $h -or $h -in @('localhost', '127.0.0.1', '[::1]')) { continue }
        if ($seen.Add($h)) { $out.Add($h) }
    }
    $out.ToArray()   # enumerated (PS-LIST-1): callers wrap the call in @( )
}

function Test-SIDirectoryScopedNotFound {
    <# PURE. Is this error Graph's "not found" (a group / application that no longer exists)? #>
    param([AllowNull()]$ErrorRecord)
    $st = 0
    try { $st = [int]$ErrorRecord.Exception.Response.StatusCode } catch { $st = 0 }
    if ($st -eq 404) { return $true }
    ("$($ErrorRecord.Exception.Message)" -match '(?i)\b404\b|Request_ResourceNotFound|ResourceNotFound|does not exist')
}

# =====================================================================================================================
#  SQL (the seams: -ProInvoke reads cfg; -DataInvoke reads / writes sidata)
# =====================================================================================================================
function Get-SIDirectoryScopedNamedGroupsSql {
    <# The groups SecurityInsight's own rows name (Pro database). Lower-case ids, GUIDs only. #>
    @"
SET NOCOUNT ON;
DECLARE @g TABLE (GroupId nvarchar(64) NOT NULL PRIMARY KEY);
IF OBJECT_ID(N'cfg.AccessAssignment') IS NOT NULL
    INSERT @g (GroupId) SELECT DISTINCT LOWER(PrincipalId) FROM cfg.AccessAssignment WHERE PrincipalType = N'Group' AND TRY_CONVERT(uniqueidentifier, PrincipalId) IS NOT NULL;
IF OBJECT_ID(N'cfg.DepartmentMember') IS NOT NULL
    INSERT @g (GroupId) SELECT DISTINCT LOWER(m.ObjectId) FROM cfg.DepartmentMember AS m
    WHERE LOWER(m.PrincipalType) = N'group' AND TRY_CONVERT(uniqueidentifier, m.ObjectId) IS NOT NULL AND NOT EXISTS (SELECT 1 FROM @g AS x WHERE x.GroupId = LOWER(m.ObjectId));
-- a group that was taken off the Access page: the web app must know who is in it, so that their role in Entra doesn't count
IF OBJECT_ID(N'cfg.AccessCarriedOver') IS NOT NULL
    INSERT @g (GroupId) SELECT DISTINCT LOWER(c.PrincipalId) FROM cfg.AccessCarriedOver AS c
    WHERE c.Role = N'Removed' AND TRY_CONVERT(uniqueidentifier, c.PrincipalId) IS NOT NULL AND NOT EXISTS (SELECT 1 FROM @g AS x WHERE x.GroupId = LOWER(c.PrincipalId));
SELECT GroupId FROM @g;
"@
}

$script:SIDirectoryScopedMissingTables = "IF OBJECT_ID(N'sidata.DirectoryGroupMember') IS NULL OR OBJECT_ID(N'sidata.DirectoryGroupLoad') IS NULL OR OBJECT_ID(N'sidata.SignInAppLoad') IS NULL OR OBJECT_ID(N'sidata.SignInAppRoleHolder') IS NULL OR OBJECT_ID(N'sidata.SignInAppHost') IS NULL THROW 50000, N'the tables of the scoped directory read are not in the database yet (the next update adds them)', 1;"

function Get-SIDirectoryScopedStateSql {
    <# The data database's side: the groups holding a role on a named sign-in app, every group read so far (oldest first), and
       the named sign-in applications. Three result kinds in one row set: Kind = holder-group | group | app. #>
    @"
SET NOCOUNT ON;
$($script:SIDirectoryScopedMissingTables)
SELECT N'holder-group' AS Kind, LOWER(ObjectId) AS Id, CAST(NULL AS datetime2(3)) AS ReadAt, CAST(NULL AS nvarchar(max)) AS NextLink, CAST(NULL AS nvarchar(max)) AS PartialJson, CAST(NULL AS datetime2(3)) AS ReadStartedAt FROM sidata.SignInAppRoleHolder WHERE PrincipalType = N'Group'
UNION ALL SELECT N'group', GroupId, ReadAt, NextLink, PartialJson, ReadStartedAt FROM sidata.DirectoryGroupLoad
UNION ALL SELECT N'app', ClientId, ReadAt, NextLink, PartialJson, ReadStartedAt FROM sidata.SignInAppLoad;
"@
}

function Get-SIDirectoryScopedGroupDoneSql {
    <# One group's read: COMPLETE = its members written as a DIFF (@members = JSON array of ids: the ones no longer there go,
       the new ones come, the rest is not touched) in ONE transaction, CompleteAt now, the resume cleared; not complete =
       only ReadAt / Complete 0 / Detail (the last complete read and its members stay) -- with @next (the Graph next page)
       and @partial (the ids read so far, JSON) kept so the NEXT run resumes there (review round 2: a large group is never
       restarted for ever); @next empty = the resume is cleared (a failed read starts again). Answers Members. #>
    @"
SET NOCOUNT ON; SET XACT_ABORT ON;
$($script:SIDirectoryScopedMissingTables)
DECLARE @g nvarchar(64) = LOWER(@group), @ok bit = CASE WHEN @complete = N'1' THEN 1 ELSE 0 END, @n int = 0;
-- @started: when this read BEGAN (a resumed read: its first run) -- a complete read's CompleteAt, never the finish
DECLARE @s datetime2(3) = ISNULL(TRY_CONVERT(datetime2(3), NULLIF(LTRIM(RTRIM(@started)), N''), 127), SYSUTCDATETIME());
DECLARE @keep bit = CASE WHEN @ok = 0 AND ISNULL(@next, N'') <> N'' THEN 1 ELSE 0 END;
IF TRY_CONVERT(uniqueidentifier, @g) IS NULL THROW 50000, N'a group is named by its object id', 1;
DECLARE @m TABLE (MemberId nvarchar(64) NOT NULL PRIMARY KEY);
IF @ok = 1 INSERT @m (MemberId) SELECT DISTINCT LOWER(j.[value]) FROM OPENJSON(@members) AS j WHERE TRY_CONVERT(uniqueidentifier, j.[value]) IS NOT NULL;
BEGIN TRANSACTION;
IF @ok = 1
BEGIN
    DELETE d FROM sidata.DirectoryGroupMember AS d WHERE d.GroupId = @g AND NOT EXISTS (SELECT 1 FROM @m AS m WHERE m.MemberId = d.MemberId);
    INSERT sidata.DirectoryGroupMember (GroupId, MemberId)
    SELECT @g, m.MemberId FROM @m AS m WHERE NOT EXISTS (SELECT 1 FROM sidata.DirectoryGroupMember AS d WHERE d.GroupId = @g AND d.MemberId = m.MemberId);
    SELECT @n = COUNT(*) FROM @m;
END
MERGE sidata.DirectoryGroupLoad AS t
USING (SELECT @g AS GroupId) AS x ON t.GroupId = x.GroupId
WHEN MATCHED THEN UPDATE SET ReadAt = SYSUTCDATETIME(), Complete = @ok, CompleteAt = CASE WHEN @ok = 1 THEN @s ELSE t.CompleteAt END,
     Members = CASE WHEN @ok = 1 THEN @n ELSE t.Members END, Detail = LEFT(@detail, 400),
     NextLink = CASE WHEN @keep = 1 THEN @next ELSE NULL END,
     PartialJson = CASE WHEN @keep = 1 THEN @partial ELSE NULL END,
     ReadStartedAt = CASE WHEN @keep = 1 THEN @s ELSE NULL END
WHEN NOT MATCHED THEN INSERT (GroupId, ReadAt, Complete, CompleteAt, Members, Detail, NextLink, PartialJson, ReadStartedAt)
     VALUES (@g, SYSUTCDATETIME(), @ok, CASE WHEN @ok = 1 THEN @s ELSE NULL END, @n, LEFT(@detail, 400),
             CASE WHEN @keep = 1 THEN @next ELSE NULL END, CASE WHEN @keep = 1 THEN @partial ELSE NULL END, CASE WHEN @keep = 1 THEN @s ELSE NULL END);
COMMIT TRANSACTION;
SELECT @n AS Members;
"@
}

function Get-SIDirectoryScopedPruneSql {
    <# The groups no longer named (@keep = JSON array of the group ids named now): their members and load rows go. Only after
       the named groups were read in full. Answers Removed (groups). #>
    @"
SET NOCOUNT ON; SET XACT_ABORT ON;
$($script:SIDirectoryScopedMissingTables)
DECLARE @k TABLE (GroupId nvarchar(64) NOT NULL PRIMARY KEY);
INSERT @k (GroupId) SELECT DISTINCT LOWER(j.[value]) FROM OPENJSON(@keep) AS j WHERE TRY_CONVERT(uniqueidentifier, j.[value]) IS NOT NULL;
DECLARE @gone TABLE (GroupId nvarchar(64) NOT NULL PRIMARY KEY);
INSERT @gone (GroupId) SELECT l.GroupId FROM sidata.DirectoryGroupLoad AS l WHERE NOT EXISTS (SELECT 1 FROM @k AS k WHERE k.GroupId = l.GroupId);
BEGIN TRANSACTION;
DELETE m FROM sidata.DirectoryGroupMember AS m WHERE EXISTS (SELECT 1 FROM @gone AS g WHERE g.GroupId = m.GroupId) OR NOT EXISTS (SELECT 1 FROM @k AS k WHERE k.GroupId = m.GroupId);
DELETE l FROM sidata.DirectoryGroupLoad AS l WHERE EXISTS (SELECT 1 FROM @gone AS g WHERE g.GroupId = l.GroupId);
COMMIT TRANSACTION;
SELECT COUNT(*) AS Removed FROM @gone;
"@
}

function Get-SIDirectoryScopedAppDoneSql {
    <# One sign-in application's read: COMPLETE = its holders (@holders JSON: ObjectId, PrincipalType, DisplayName, Role) and
       hosts (@hosts JSON array) replaced in ONE transaction, CompleteAt now; not complete = only ReadAt / Complete 0 / Detail. #>
    @"
SET NOCOUNT ON; SET XACT_ABORT ON;
$($script:SIDirectoryScopedMissingTables)
DECLARE @c nvarchar(64) = LOWER(@client), @ok bit = CASE WHEN @complete = N'1' THEN 1 ELSE 0 END, @h int = 0, @w int = 0;
DECLARE @s datetime2(3) = ISNULL(TRY_CONVERT(datetime2(3), NULLIF(LTRIM(RTRIM(@started)), N''), 127), SYSUTCDATETIME());
DECLARE @keep bit = CASE WHEN @ok = 0 AND ISNULL(@next, N'') <> N'' THEN 1 ELSE 0 END;
IF TRY_CONVERT(uniqueidentifier, @c) IS NULL THROW 50000, N'a sign-in application is named by its client id', 1;
BEGIN TRANSACTION;
IF @ok = 1
BEGIN
    DELETE FROM sidata.SignInAppRoleHolder WHERE ClientId = @c;
    INSERT sidata.SignInAppRoleHolder (ClientId, ObjectId, PrincipalType, DisplayName, [Role])
    SELECT @c, LOWER(x.ObjectId), MAX(LEFT(x.PrincipalType, 32)), MAX(LEFT(x.DisplayName, 256)), LEFT(x.[Role], 64)
    FROM OPENJSON(@holders) WITH (ObjectId nvarchar(64), PrincipalType nvarchar(64), DisplayName nvarchar(400), [Role] nvarchar(200)) AS x
    WHERE TRY_CONVERT(uniqueidentifier, x.ObjectId) IS NOT NULL AND ISNULL(x.[Role], N'') <> N''
    GROUP BY LOWER(x.ObjectId), LEFT(x.[Role], 64);
    SET @h = @@ROWCOUNT;
    DELETE FROM sidata.SignInAppHost WHERE ClientId = @c;
    INSERT sidata.SignInAppHost (ClientId, Host)
    SELECT DISTINCT @c, LOWER(LEFT(j.[value], 256)) FROM OPENJSON(@hosts) AS j WHERE ISNULL(j.[value], N'') <> N'';
    SET @w = @@ROWCOUNT;
END
UPDATE sidata.SignInAppLoad SET ReadAt = SYSUTCDATETIME(), Complete = @ok, CompleteAt = CASE WHEN @ok = 1 THEN @s ELSE CompleteAt END,
       Holders = CASE WHEN @ok = 1 THEN @h ELSE Holders END, Hosts = CASE WHEN @ok = 1 THEN @w ELSE Hosts END, Detail = LEFT(@detail, 400),
       NextLink = CASE WHEN @keep = 1 THEN @next ELSE NULL END,
       PartialJson = CASE WHEN @keep = 1 THEN @holders ELSE NULL END,
       ReadStartedAt = CASE WHEN @keep = 1 THEN @s ELSE NULL END
WHERE ClientId = @c;
COMMIT TRANSACTION;
SELECT @h AS Holders, @w AS Hosts;
"@
}

function Get-SIDirectoryScopedTrustedSql {
    <# The web app's OWN sign-in client id as the UPDATER recorded it from the web app's config (Pro database,
       cfg.InstallState 'WebSignInClientId', container\updater\_shared\SI-UpdaterWebGraphRoles.ps1 Save-SIUpdaterWebSignInClientId). #>
    "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.InstallState') IS NULL BEGIN SELECT CAST(NULL AS nvarchar(400)) AS Value WHERE 1 = 0; RETURN; END SELECT Value FROM cfg.InstallState WHERE Name = N'WebSignInClientId';"
}

function Resolve-SIDirectoryScopedTrustedClientId {
    <# The one sign-in client id the engine reads: -Given, else the updater's record, else the install's SI_Web_SignInClientId.
       A GUID (lower case) or ''. Never throws. #>
    param([scriptblock]$ProInvoke, [string]$Given = '', [string]$Mode = 'rows')
    $ok = { param($v) $x = "$v".Trim().ToLowerInvariant(); if (Test-SIDirectoryScopedId $x) { ([guid]$x).ToString('D') } else { '' } }
    $g = & $ok $Given; if ($g) { return $g }
    if ($ProInvoke) { try { $r = @(& $ProInvoke (Get-SIDirectoryScopedTrustedSql) @{} $Mode | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1; $g = & $ok (Get-SIDirectoryScopedValue $r 'Value'); if ($g) { return $g } } catch { } }
    $s = ''; try { $s = [string]$global:SI_Web_SignInClientId } catch { $s = '' }
    & $ok $s
}

function Get-SIDirectoryScopedSeedSql {
    <# Review round 2: the engine names the web app's OWN sign-in application itself (@client, the updater's record) when no row
       names it -- the one slot: any other id's rows go, this one is added if missing. #>
    @"
SET NOCOUNT ON; SET XACT_ABORT ON;
$($script:SIDirectoryScopedMissingTables)
IF TRY_CONVERT(uniqueidentifier, @client) IS NULL THROW 50000, N'a sign-in application is named by its client id', 1;
BEGIN TRANSACTION;
DELETE FROM sidata.SignInAppRoleHolder WHERE ClientId <> LOWER(@client);
DELETE FROM sidata.SignInAppHost WHERE ClientId <> LOWER(@client);
DELETE FROM sidata.SignInAppLoad WHERE ClientId <> LOWER(@client);
IF NOT EXISTS (SELECT 1 FROM sidata.SignInAppLoad WITH (UPDLOCK, HOLDLOCK) WHERE ClientId = LOWER(@client)) INSERT sidata.SignInAppLoad (ClientId) VALUES (LOWER(@client));
COMMIT TRANSACTION;
SELECT 1 AS Done;
"@
}

function Get-SIDirectoryScopedForeignAppSql {
    <# Every sign-in application row that is NOT @client (the web app's own) goes -- its load row, role holders and hosts. #>
    @"
SET NOCOUNT ON; SET XACT_ABORT ON;
$($script:SIDirectoryScopedMissingTables)
BEGIN TRANSACTION;
DELETE FROM sidata.SignInAppRoleHolder WHERE ClientId <> LOWER(@client);
DELETE FROM sidata.SignInAppHost WHERE ClientId <> LOWER(@client);
DELETE FROM sidata.SignInAppLoad WHERE ClientId <> LOWER(@client);
COMMIT TRANSACTION;
SELECT 1 AS Done;
"@
}

function Get-SIDirectoryScopedCompletenessSql {
    <# READ ONLY (the heartbeat's scoped-read field, Invardia 2026-12-05): over the groups SecurityInsight names (@named, a JSON
       array) and the web app's sign-in application (@client): how many are named, how many have a complete read at most
       @maxAge minutes old, the oldest such complete read, and whether the application's newest complete read is that fresh. #>
    @"
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.DirectoryGroupLoad') IS NULL OR OBJECT_ID(N'sidata.SignInAppLoad') IS NULL BEGIN SELECT CAST(1 AS int) AS NoTable; RETURN; END
DECLARE @n TABLE (GroupId nvarchar(64) NOT NULL PRIMARY KEY);
INSERT @n (GroupId) SELECT DISTINCT LOWER(j.[value]) FROM OPENJSON(@named) AS j WHERE TRY_CONVERT(uniqueidentifier, j.[value]) IS NOT NULL;
SELECT (SELECT COUNT(*) FROM @n) AS GroupsNamed,
       (SELECT COUNT(*) FROM @n AS n JOIN sidata.DirectoryGroupLoad AS l ON l.GroupId = n.GroupId WHERE l.CompleteAt >= DATEADD(MINUTE, -CAST(@maxAge AS int), SYSUTCDATETIME())) AS GroupsFresh,
       (SELECT MIN(l.CompleteAt) FROM @n AS n JOIN sidata.DirectoryGroupLoad AS l ON l.GroupId = n.GroupId) AS OldestCompleteAt,
       CASE WHEN @client = N'' THEN NULL WHEN EXISTS (SELECT 1 FROM sidata.SignInAppLoad WHERE ClientId = LOWER(@client) AND CompleteAt >= DATEADD(MINUTE, -CAST(@maxAge AS int), SYSUTCDATETIME())) THEN 1 ELSE 0 END AS AppFresh;
"@
}

function Get-SIDirectoryScopedCompleteness {
    <# The heartbeat's scoped-read field (Invardia's soft key ScopedDirectory, 2026-12-05 -- engine\_shared\SI-HeartbeatFields.ps1): whether the
       engine's scoped read is COMPLETE and fresh (2 h, the web app's own rule) for every named group and the web app's sign-in
       application. @{ complete (bool); groupsNamed; groupsFresh; appState (fresh | stale | unknown); oldestCompleteUtc; graphLookup } or $null
       when it cannot be told (no database, the tables not there, a read failed). Never throws. #>
    param([scriptblock]$ProInvoke, [scriptblock]$DataInvoke, [int]$MaxAgeMinutes = 120,
          # each seam's read mode: the heartbeat passes its Pro reader ('reader': ONE wrapped array -- flattened here) and its
          # data seam (New-SIRecordSqlInvoke, 'rows'); the engine passes 'rows' for both
          [string]$ProMode = 'rows', [string]$DataMode = 'rows')
    if (-not $ProInvoke -or -not $DataInvoke) { return $null }
    try {
        $named = [System.Collections.Generic.List[string]]::new(); $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($r in @(& $ProInvoke (Get-SIDirectoryScopedNamedGroupsSql) @{} $ProMode | ForEach-Object { $_ } | Where-Object { $null -ne $_ })) { $g = "$(Get-SIDirectoryScopedValue $r 'GroupId')".Trim().ToLowerInvariant(); if ((Test-SIDirectoryScopedId $g) -and $set.Add($g)) { $named.Add($g) } }
        $client = Resolve-SIDirectoryScopedTrustedClientId -ProInvoke $ProInvoke -Mode $ProMode
        $nj = ConvertTo-Json -InputObject @($named.ToArray()) -Compress; if (-not $nj -or -not $nj.TrimStart().StartsWith('[')) { $nj = if ($nj) { '[' + $nj + ']' } else { '[]' } }
        $row = @(& $DataInvoke (Get-SIDirectoryScopedCompletenessSql) @{ named = $nj; client = $client; maxAge = $MaxAgeMinutes } $DataMode | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        if (-not $row) { return $null }
        $nt = Get-SIDirectoryScopedValue $row 'NoTable'; if ($null -ne $nt -and $nt -isnot [DBNull] -and [int]$nt -eq 1) { return $null }
        $gn = [int](Get-SIDirectoryScopedValue $row 'GroupsNamed'); $gf = [int](Get-SIDirectoryScopedValue $row 'GroupsFresh')
        $af = Get-SIDirectoryScopedValue $row 'AppFresh'
        $app = if ($null -eq $af -or $af -is [DBNull]) { 'unknown' } elseif ([int]$af -eq 1) { 'fresh' } else { 'stale' }
        $old = Get-SIDirectoryScopedValue $row 'OldestCompleteAt'
        # the web app's Graph lookup (the fallback until 3.1.83) as the updater recorded it: on | off | $null (not recorded)
        $lk = $null
        try { $lr = @(& $ProInvoke "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.InstallState') IS NULL BEGIN SELECT CAST(NULL AS nvarchar(400)) AS Value WHERE 1 = 0; RETURN; END SELECT Value FROM cfg.InstallState WHERE Name = N'WebGraphLookup';" @{} $ProMode | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1; $lv = "$(Get-SIDirectoryScopedValue $lr 'Value')".Trim().ToLowerInvariant(); if ($lv -in 'on', 'off') { $lk = ($lv -eq 'on') } } catch { $lk = $null }
        [ordered]@{
            complete = [bool]($gf -eq $gn -and $app -eq 'fresh')
            groupsNamed = $gn; groupsFresh = $gf; appState = $app; graphLookup = $lk
            oldestCompleteUtc = $(if ($null -eq $old -or $old -is [DBNull]) { $null } else { ([datetime]$old).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) })
        }
    } catch { $null }
}
# =====================================================================================================================
#  Graph reads (the seam: -Fetch { param($Url) } -> the parsed page; throws on an HTTP error)
# =====================================================================================================================
function Read-SIDirectoryScopedGroupMembers {
    <# The transitive user members of one group, every page. Answers @{ Complete; Members (ids); Why; NextLink }. A 404 = a
       group that no longer exists: complete, no members. -StartUrl / -Seed (review round 2): RESUME a read an earlier run left
       at -StartUrl with the ids it had read (-Seed). The -Deadline reached: not complete, with NextLink = where the next run
       goes on. Never throws. #>
    param([Parameter(Mandatory)][string]$GroupId, [Parameter(Mandatory)][scriptblock]$Fetch, [scriptblock]$Clock, [datetime]$Deadline = [datetime]::MaxValue,
          [string]$StartUrl = '', [string[]]$Seed = @())
    if (-not $Clock) { $Clock = { [datetime]::UtcNow } }
    $ids = [System.Collections.Generic.List[string]]::new(); $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($s in @($Seed)) { $x = "$s".Trim().ToLowerInvariant(); if ((Test-SIDirectoryScopedId $x) -and $seen.Add($x)) { $ids.Add($x) } }
    $next = if ("$StartUrl".Trim()) { "$StartUrl".Trim() } else { Get-SIDirectoryScopedMembersUrl -GroupId $GroupId }
    $asked = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    while ($next) {
        if (-not $asked.Add($next)) { return [pscustomobject]@{ Complete = $false; Members = $ids.ToArray(); Why = 'Microsoft Graph gave the same next page twice -- the list could not be read whole'; NextLink = '' } }
        if ([datetime](& $Clock) -ge $Deadline) { return [pscustomobject]@{ Complete = $false; Members = $ids.ToArray(); Why = 'the time budget of this run was used -- the next run goes on from here'; NextLink = $next } }
        try { $page = & $Fetch $next }
        catch {
            if (Test-SIDirectoryScopedNotFound $_) { return [pscustomobject]@{ Complete = $true; Members = @(); Why = 'the group no longer exists'; NextLink = '' } }
            return [pscustomobject]@{ Complete = $false; Members = $ids.ToArray(); Why = ('Microsoft Graph answered: {0}' -f ((("$($_.Exception.Message)") -split "`n")[0])); NextLink = '' }
        }
        foreach ($m in @(Get-SIDirectoryScopedValue $page 'value')) {
            $id = "$(Get-SIDirectoryScopedValue $m 'id')".Trim().ToLowerInvariant()
            if ((Test-SIDirectoryScopedId $id) -and $seen.Add($id)) { $ids.Add($id) }
        }
        $next = "$(Get-SIDirectoryScopedValue $page '@odata.nextLink')"
    }
    [pscustomobject]@{ Complete = $true; Members = $ids.ToArray(); Why = ''; NextLink = '' }
}

function Read-SIDirectoryScopedApp {
    <# One sign-in application: its role holders (each assignment whose app role the application defines: ObjectId,
       PrincipalType, DisplayName, Role) and its web hosts. Answers @{ Complete; Holders; Hosts; Why; NextLink }. Never throws.
       Review round 2 (SI rule 5): NO fixed cap -- every page, bounded by the run's -Deadline; reached = not complete with
       NextLink and the holders read so far, and the next run RESUMES there (-StartUrl, -Seed). #>
    param([Parameter(Mandatory)][string]$ClientId, [Parameter(Mandatory)][scriptblock]$Fetch, [scriptblock]$Clock, [datetime]$Deadline = [datetime]::MaxValue,
          [string]$StartUrl = '', [object[]]$Seed = @())
    if (-not $Clock) { $Clock = { [datetime]::UtcNow } }
    $u = Get-SIDirectoryScopedAppUrls -ClientId $ClientId
    $fail = { param($w) [pscustomobject]@{ Complete = $false; Holders = @(); Hosts = @(); Why = $w; NextLink = '' } }
    try {
        $sps = @(Get-SIDirectoryScopedValue (& $Fetch $u.ServicePrincipal) 'value' | Where-Object { $_ })
        if ($sps.Count -ne 1) { return (& $fail ('the enterprise application of the sign-in application was found {0} time(s), not once' -f $sps.Count)) }
        $spId = "$(Get-SIDirectoryScopedValue $sps[0] 'id')".Trim()
        $roles = @{}
        foreach ($r in @(Get-SIDirectoryScopedValue $sps[0] 'appRoles')) {
            $rid = "$(Get-SIDirectoryScopedValue $r 'id')".Trim().ToLowerInvariant(); $rv = "$(Get-SIDirectoryScopedValue $r 'value')".Trim()
            if ($rid -and $rv) { $roles[$rid] = $rv }
        }
        $holders = [System.Collections.Generic.List[object]]::new()
        foreach ($h in @($Seed)) { if ($h) { $holders.Add([pscustomobject]@{ ObjectId = "$(Get-SIDirectoryScopedValue $h 'ObjectId')"; PrincipalType = "$(Get-SIDirectoryScopedValue $h 'PrincipalType')"; DisplayName = "$(Get-SIDirectoryScopedValue $h 'DisplayName')"; Role = "$(Get-SIDirectoryScopedValue $h 'Role')" }) } }
        $next = if ("$StartUrl".Trim()) { "$StartUrl".Trim() } else { 'https://graph.microsoft.com/v1.0/servicePrincipals/{0}/appRoleAssignedTo?$top=999' -f $spId }
        $asked = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        while ($next) {
            if (-not $asked.Add($next)) { throw 'the same next page was given twice -- the list could not be read whole' }
            if ([datetime](& $Clock) -ge $Deadline) { return [pscustomobject]@{ Complete = $false; Holders = $holders.ToArray(); Hosts = @(); Why = 'the time budget of this run was used -- the next run goes on from here'; NextLink = $next } }
            $page = & $Fetch $next
            foreach ($a in @(Get-SIDirectoryScopedValue $page 'value')) {
                $pid_ = "$(Get-SIDirectoryScopedValue $a 'principalId')".Trim().ToLowerInvariant(); $role = "$(Get-SIDirectoryScopedValue $a 'appRoleId')".Trim().ToLowerInvariant()
                if (-not (Test-SIDirectoryScopedId $pid_) -or -not $roles.ContainsKey($role)) { continue }
                $t0 = "$(Get-SIDirectoryScopedValue $a 'principalType')".Trim(); if (-not $t0) { $t0 = 'User' }
                $n = "$(Get-SIDirectoryScopedValue $a 'principalDisplayName')".Trim(); if (-not $n) { $n = $pid_ }
                $holders.Add([pscustomobject]@{ ObjectId = $pid_; PrincipalType = $t0; DisplayName = $n; Role = $roles[$role] })
            }
            $next = "$(Get-SIDirectoryScopedValue $page '@odata.nextLink')"
        }
        $app = & $Fetch $u.Application
        $uris = @(Get-SIDirectoryScopedValue (Get-SIDirectoryScopedValue $app 'web') 'redirectUris')
        [pscustomobject]@{ Complete = $true; Holders = $holders.ToArray(); Hosts = @(Get-SIDirectoryScopedHosts -Uris $uris); Why = ''; NextLink = '' }
    } catch { & $fail ('Microsoft Graph answered: {0}' -f ((("$($_.Exception.Message)") -split "`n")[0])) }
}
# =====================================================================================================================
#  The one entry point (the engine's background job)
# =====================================================================================================================
function Invoke-SIDirectoryScopedRead {
    <#
        PEOPLE-SEARCH-1 2(a): the sign-in application(s) the web app named, then every named group (never read first, then the
        oldest read), within -BudgetSeconds; the groups no longer named let go (only when the named list was read). -Fetch: the
        Graph page reader (made from -TokenProvider only when there is something to read). Never throws. Answers
        @{ Apps; Groups; Incomplete; Removed; Lines }.
    #>
    param([scriptblock]$ProInvoke, [scriptblock]$DataInvoke, [scriptblock]$Fetch, [scriptblock]$TokenProvider, [scriptblock]$Clock,
          [string]$TrustedClientId = '',
          [int]$BudgetSeconds = $script:SIDirectoryScoped.BudgetSeconds, [int]$MaxGroups = $script:SIDirectoryScoped.MaxGroups,
          [int]$GroupMaxSeconds = $script:SIDirectoryScoped.GroupMaxSeconds,
          # the folded tick: no group read runs past the budget (3.1.82 review -- the scoped read stays INSIDE the tick's budget)
          [switch]$StrictBudget)
    if (-not $Clock) { $Clock = { [datetime]::UtcNow } }
    $out = [pscustomobject]@{ Apps = 0; Groups = 0; Incomplete = 0; Removed = 0; Foreign = 0; Lines = ([System.Collections.Generic.List[string]]::new()) }
    $say = { param($m) $out.Lines.Add('[directory] ' + $m) }
    if (-not $ProInvoke -or -not $DataInvoke) { & $say 'the scoped read for the web app (group members, the sign-in application): no database on this install'; return $out }
    $deadline = ([datetime](& $Clock)).AddSeconds($BudgetSeconds)
    # what SecurityInsight's rows name
    $named = [System.Collections.Generic.List[string]]::new(); $namedSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    try {
        foreach ($r in @(& $ProInvoke (Get-SIDirectoryScopedNamedGroupsSql) @{} 'rows')) { $g = "$(Get-SIDirectoryScopedValue $r 'GroupId')".Trim().ToLowerInvariant(); if ((Test-SIDirectoryScopedId $g) -and $namedSet.Add($g)) { $named.Add($g) } }
        $namedOk = $true
    } catch { & $say ('the groups SecurityInsight names could not be read ({0}) -- nothing is let go this run' -f ((("$($_.Exception.Message)") -split "`n")[0])); $namedOk = $false }
    $state = @()
    try { $state = @(& $DataInvoke (Get-SIDirectoryScopedStateSql) @{} 'rows' | Where-Object { $_ }) }
    catch { & $say ('the scoped read for the web app: its tables could not be read ({0}) -- nothing read this run' -f ((("$($_.Exception.Message)") -split "`n")[0])); return $out }
    foreach ($r in $state) { if ("$(Get-SIDirectoryScopedValue $r 'Kind')" -eq 'holder-group') { $g = "$(Get-SIDirectoryScopedValue $r 'Id')".Trim().ToLowerInvariant(); if ((Test-SIDirectoryScopedId $g) -and $namedSet.Add($g)) { $named.Add($g) } } }
    # 3.1.82 review B3: ONLY the web app's OWN sign-in application is read -- its AzureAd__ClientId as the UPDATER recorded it from
    # the web app's config (cfg.InstallState 'WebSignInClientId'), else the install's SI_Web_SignInClientId. A row naming any
    # other id is never read and is let go; no trusted id known = no application read this run (the web app's answer stays unknown)
    $trusted = Resolve-SIDirectoryScopedTrustedClientId -ProInvoke $ProInvoke -Given $TrustedClientId
    $asked = @($state | Where-Object { "$(Get-SIDirectoryScopedValue $_ 'Kind')" -eq 'app' } | ForEach-Object { "$(Get-SIDirectoryScopedValue $_ 'Id')".Trim().ToLowerInvariant() } | Where-Object { Test-SIDirectoryScopedId $_ })
    $apps = @($asked | Where-Object { $trusted -and $_ -eq $trusted })
    $foreign = @($asked | Where-Object { -not $trusted -or $_ -ne $trusted })
    if ($foreign.Count -and $trusted) {
        try { $null = & $DataInvoke (Get-SIDirectoryScopedForeignAppSql) @{ client = $trusted } 'rows'; $out.Foreign = $foreign.Count; & $say ('{0} sign-in application id(s) that are not the web app''s own were let go, never read' -f $foreign.Count) }
        catch { & $say ('a sign-in application id that is not the web app''s own could not be let go ({0}) -- it is not read' -f ((("$($_.Exception.Message)") -split "`n")[0])) }
    } elseif ($asked.Count -and -not $trusted) { & $say 'the sign-in application is not read this run: the web app''s own client id is not recorded yet (the next update records it)' }
    # review round 2: the trusted id known but NOT named (the web app has not asked yet, or its row went) -- the engine seeds it
    # itself (the one slot), so the application is read without waiting for the web app
    if ($trusted -and -not $apps.Count) {
        try { $null = & $DataInvoke (Get-SIDirectoryScopedSeedSql) @{ client = $trusted } 'rows'; $apps = @($trusted); & $say 'the web app''s own sign-in application was named for the scoped read by the engine itself (from the updater''s record)' }
        catch { & $say ('the web app''s own sign-in application could not be named for the scoped read ({0})' -f ((("$($_.Exception.Message)") -split "`n")[0])) }
    }
    $readAt = @{}; $resume = @{}
    foreach ($r in $state) {
        $k0 = "$(Get-SIDirectoryScopedValue $r 'Kind')"; $id0 = "$(Get-SIDirectoryScopedValue $r 'Id')".Trim().ToLowerInvariant()
        if ($k0 -eq 'group') { $readAt[$id0] = Get-SIDirectoryScopedValue $r 'ReadAt' }
        $nx = Get-SIDirectoryScopedValue $r 'NextLink'
        if ($k0 -in 'group', 'app' -and $null -ne $nx -and $nx -isnot [DBNull] -and "$nx".Trim()) {
            # the scoped review: a cursor older than the freshness window (from the read's START) is dropped -- begun again
            $rs0 = Get-SIDirectoryScopedValue $r 'ReadStartedAt'
            $startAt = if ($null -ne $rs0 -and $rs0 -isnot [DBNull]) { [datetime]::SpecifyKind([datetime]$rs0, [DateTimeKind]::Utc) } else { $null }
            if ($null -eq $startAt -or ([datetime](& $Clock)).ToUniversalTime().Subtract($startAt).TotalMinutes -gt $script:SIDirectoryScoped.ResumeMaxMinutes) {
                & $say ('a {0} read left part-way began more than {1} minutes ago -- it is begun again' -f $(if ($k0 -eq 'app') { 'sign-in application' } else { 'group' }), $script:SIDirectoryScoped.ResumeMaxMinutes)
                continue
            }
            $pj = Get-SIDirectoryScopedValue $r 'PartialJson'; $seed = @()
            try { if ($null -ne $pj -and $pj -isnot [DBNull] -and "$pj".Trim()) { $seed = @(ConvertFrom-Json -InputObject "$pj") } } catch { $seed = @() }
            $resume["$k0|$id0"] = [pscustomobject]@{ Next = "$nx".Trim(); Seed = $seed; Started = $startAt }
        }
    }
    if (-not $apps.Count -and -not $named.Count) {
        if ($namedOk) { try { $null = & $DataInvoke (Get-SIDirectoryScopedPruneSql) @{ keep = '[]' } 'rows' } catch { } }
        return $out
    }
    if (-not $Fetch -and $TokenProvider) {
        try { $tk = [string](& $TokenProvider); if ($tk) { if (-not (Get-Command -Name New-SIDirectoryGraphFetch -ErrorAction SilentlyContinue)) { throw 'the Graph page reader (SI-DirectoryNames.ps1) is not loaded' }; $Fetch = New-SIDirectoryGraphFetch -Token $tk } }
        catch { $Fetch = $null }
    }
    if (-not $Fetch) { & $say 'the scoped read for the web app: no Microsoft Graph sign-in for the engine this run -- the last complete read stays'; return $out }
    # 1. the sign-in application(s)
    foreach ($c in $apps) {
        $rs = $resume["app|$c"]
        $aStarted = $(if ($rs) { $rs.Started } else { [datetime]::UtcNow }).ToString('yyyy-MM-ddTHH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture)
        $a = Read-SIDirectoryScopedApp -ClientId $c -Fetch $Fetch -Clock $Clock -Deadline $deadline -StartUrl $(if ($rs) { $rs.Next } else { '' }) -Seed $(if ($rs) { @($rs.Seed) } else { @() })
        if ($rs -and -not $a.Complete -and -not $a.NextLink) {
            # the resume itself failed (an expired next page): from the start next run
            & $say 'the sign-in application''s resumed read failed -- it starts again on the next run'
        }
        try {
            $hj = ConvertTo-Json -InputObject @($a.Holders) -Compress -Depth 4; if (-not $hj -or -not $hj.TrimStart().StartsWith('[')) { $hj = if ($hj) { '[' + $hj + ']' } else { '[]' } }
            $wj = ConvertTo-Json -InputObject @($a.Hosts) -Compress; if (-not $wj -or -not $wj.TrimStart().StartsWith('[')) { $wj = if ($wj) { '[' + $wj + ']' } else { '[]' } }
            $aNext = "$($a.NextLink)"
            $aDetail = $(if ($a.Complete) { ('{0} role holder(s), {1} web address(es)' -f @($a.Holders).Count, @($a.Hosts).Count) } else { 'not complete: ' + $a.Why })
            try { $null = & $DataInvoke (Get-SIDirectoryScopedAppDoneSql) @{ client = $c; complete = $(if ($a.Complete) { '1' } else { '0' }); holders = $hj; hosts = $wj; next = $aNext; started = $aStarted; detail = $aDetail } 'rows' }
            catch {
                if (-not $aNext) { throw }
                # SQL refused to keep what was read so far (its own limit, never a fixed number of ours): said once, begun again
                & $say ('the sign-in application''s holders read so far could not be kept between runs ({0}) -- the read is begun again' -f ((("$($_.Exception.Message)") -split "`n")[0]))
                $null = & $DataInvoke (Get-SIDirectoryScopedAppDoneSql) @{ client = $c; complete = '0'; holders = '[]'; hosts = '[]'; next = ''; started = $aStarted; detail = $aDetail } 'rows'
            }
            $out.Apps++
            if ($a.Complete) { & $say ('the sign-in application: {0} role holder(s) and {1} web address(es) saved for the web app' -f @($a.Holders).Count, @($a.Hosts).Count) }
            else { $out.Incomplete++; & $say ('the sign-in application: not read in full ({0}) -- the last complete read stays' -f $a.Why) }
        } catch { $out.Incomplete++; & $say ('the sign-in application could not be saved ({0})' -f ((("$($_.Exception.Message)") -split "`n")[0])) }
    }
    # 2. the named groups: a read left part-way first (it goes on where it stopped), then never read, then the oldest read
    $order = @($named | Sort-Object @{ Expression = { if ($resume.ContainsKey("group|$_")) { 0 } else { 1 } } }, @{ Expression = { $v = $readAt[$_]; if ($null -eq $v -or $v -is [DBNull]) { [datetime]::MinValue } else { [datetime]$v } } }, @{ Expression = { $_ } })
    if ($order.Count -gt $MaxGroups) { & $say ('{0} groups are named; {1} are read this run (the oldest reads first), the rest next run' -f $order.Count, $MaxGroups); $order = @($order | Select-Object -First $MaxGroups) }
    $done = 0
    foreach ($g in $order) {
        if ([datetime](& $Clock) -ge $deadline) { & $say ('{0} of {1} named group(s) read this run (the time budget of {2} s used) -- the rest next run' -f $done, $order.Count, $BudgetSeconds); break }
        $gd = ([datetime](& $Clock)).AddSeconds($GroupMaxSeconds); if ($StrictBudget -and $gd -gt $deadline) { $gd = $deadline }
        $rs = $resume["group|$g"]
        $gStarted = $(if ($rs) { $rs.Started } else { [datetime]::UtcNow }).ToString('yyyy-MM-ddTHH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture)
        $m = Read-SIDirectoryScopedGroupMembers -GroupId $g -Fetch $Fetch -Clock $Clock -Deadline $gd -StartUrl $(if ($rs) { $rs.Next } else { '' }) -Seed $(if ($rs) { @($rs.Seed | ForEach-Object { "$_" }) } else { @() })
        try {
            $mj = ConvertTo-Json -InputObject @($m.Members) -Compress; if (-not $mj -or -not $mj.TrimStart().StartsWith('[')) { $mj = if ($mj) { '[' + $mj + ']' } else { '[]' } }
            $gNext = "$($m.NextLink)"
            $gDetail = $(if ($m.Complete) { ('{0} member(s){1}' -f @($m.Members).Count, $(if ($m.Why) { ' -- ' + $m.Why } else { '' })) } else { 'not complete: ' + $m.Why })
            try { $null = & $DataInvoke (Get-SIDirectoryScopedGroupDoneSql) @{ group = $g; complete = $(if ($m.Complete) { '1' } else { '0' }); members = $mj; next = $gNext; partial = $(if ($gNext) { $mj } else { '' }); started = $gStarted; detail = $gDetail } 'rows' }
            catch {
                if (-not $gNext) { throw }
                # SQL refused to keep what was read so far (its own limit, never a fixed number of ours): said once, begun again
                & $say ('a group''s members read so far could not be kept between runs ({0}) -- its read is begun again' -f ((("$($_.Exception.Message)") -split "`n")[0]))
                $null = & $DataInvoke (Get-SIDirectoryScopedGroupDoneSql) @{ group = $g; complete = '0'; members = '[]'; next = ''; partial = ''; started = $gStarted; detail = $gDetail } 'rows'
            }
            $out.Groups++; $done++
            if (-not $m.Complete) { $out.Incomplete++ }
        } catch { $out.Incomplete++; & $say ('a group''s members could not be saved ({0})' -f ((("$($_.Exception.Message)") -split "`n")[0])) }
    }
    # 3. the groups no longer named let go -- only when the named list was read
    if ($namedOk) {
        try {
            $kj = ConvertTo-Json -InputObject @($named.ToArray()) -Compress; if (-not $kj -or -not $kj.TrimStart().StartsWith('[')) { $kj = if ($kj) { '[' + $kj + ']' } else { '[]' } }
            $r = @(& $DataInvoke (Get-SIDirectoryScopedPruneSql) @{ keep = $kj } 'rows' | Where-Object { $_ }) | Select-Object -Last 1
            $v = Get-SIDirectoryScopedValue $r 'Removed'; if ($null -ne $v -and $v -isnot [DBNull]) { $out.Removed = [int]$v }
        } catch { }
    }
    & $say ('the scoped read for the web app: {0} named group(s) read ({1} not complete), {2} no longer named let go' -f $out.Groups, $out.Incomplete, $out.Removed)
    $out
}
