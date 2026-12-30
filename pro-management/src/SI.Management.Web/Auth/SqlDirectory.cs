using SI.Management.Web.Data;

namespace SI.Management.Web.Auth;

/// How a person lookup in SecurityInsight's names answered (the scoped review).
public static class FindState { public const string Found = "found", NotFound = "not-found", NotRead = "not-read", Failed = "failed"; }

/// When the people picker's names were read: the newest read of the users and of the groups by SecurityInsight's engine
/// (sidata.DirectoryNameLoad), and whether each read was complete. Null times = no run has saved names yet.
public sealed record DirectoryFreshness(DateTime? UsersAt, bool UsersComplete, DateTime? GroupsAt, bool GroupsComplete)
{
    /// The newer of the two reads.
    public DateTime? At => UsersAt is { } u && GroupsAt is { } g ? (u > g ? u : g) : UsersAt ?? GroupsAt;
    public bool Any => At is not null;
    public bool Complete => UsersComplete && (GroupsAt is null || GroupsComplete);
}

/// <summary>
/// THE PEOPLE PICKER FROM SECURITYINSIGHT'S OWN DATA (owner 2026-11-16: "can engine provide the data"; framework GRAPH-PICKER
/// under SECURE-WEB-1; PEOPLE-SEARCH-1, 3.1.82: no Graph permission is granted to the web app any more; its own lookup stays only as the fallback where it is on today, until 3.1.83 (ScopedFirstDirectory) -- the first
/// directory of the web app). Users and groups are searched in sidata.DirectoryName -- filled by the ENGINE (the identity
/// collection's user pages and one light group read; an Admin's "Search the tenant", engine\asset-profiling\shared\
/// SI-DirectoryNames.ps1) -- with the web app's database reader right: a CONTAINS match on the name, the sign-in name and
/// the mail (PEOPLE-SEARCH-1 point 1). A database without the tables (one schema behind), or a failed read: the picker says
/// "directory-unavailable" (HTTP 503, <see cref="PeopleSearchAsync"/>) -- never an empty "nobody found" (point 3).
/// Who holds a role on the sign-in application (AppRoleHoldersAsync) and the web addresses it sends people back to
/// (SignInHostsAsync) come from the engine's SCOPED collect of that one application (PEOPLE-SEARCH-1 2(a),
/// engine\asset-profiling\shared\SI-DirectoryScoped.ps1: sidata.SignInAppRoleHolder / SignInAppHost), which the web app asks
/// for by writing its OWN client id through sidata.SignInAppAsk (<see cref="AskSignInAppAsync"/>). Not read yet = null
/// (unknown), as before.
/// </summary>
public sealed class SqlDirectoryNames(ISqlExecutor sql, ILogger<SqlDirectoryNames> log) : IDirectoryNames
{
    /// The picker shows at most this many people and groups (enabled ones first).
    public const int Top = 10;

    /// The size of the search's LIKE patterns (nvarchar) in <see cref="SearchSql"/>: the longest escaped text fits.
    public const int PatternMax = 400;
    /// The longest text the search takes (<see cref="Clean"/>).
    public const int TextMax = 100;

    /// CONTAINS search (PEOPLE-SEARCH-1 point 1, as PIM and EPS): the name, the sign-in name or the mail holding the text; a
    /// mail address also finds a guest by the start of the sign-in name Entra made of it (anna@contoso.com ->
    /// anna_contoso.com#EXT#...). Enabled people and groups first, then by name. Only the picker's columns. No table = ONE
    /// row NoTable = 1 (directory-unavailable, never "nobody found").
    /// The LIKE patterns hold the ESCAPED text: every character may become three ('[' -> '[[]', '%' -> '[%]', '_' -> '[_]'),
    /// plus the leading and trailing '%'. <see cref="PatternMax"/> fits the longest text the search takes (<see cref="Clean"/>: 100, a
    /// guest's sign-in name start: 105) escaped in full -- a pattern is never cut short.
    public const string SearchSql = """
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.DirectoryName') IS NULL BEGIN SELECT CAST(1 AS int) AS NoTable; RETURN; END
DECLARE @p nvarchar(400) = N'%' + REPLACE(REPLACE(REPLACE(@q, N'[', N'[[]'), N'%', N'[%]'), N'_', N'[_]') + N'%';
DECLARE @g nvarchar(400) = CASE WHEN @guest IS NULL THEN NULL ELSE REPLACE(REPLACE(REPLACE(@guest, N'[', N'[[]'), N'%', N'[%]'), N'_', N'[_]') + N'%' END;
SELECT TOP (@n) ObjectId, Kind, DisplayName, Upn, Mail, AccountEnabled, Guest
FROM (
    SELECT ObjectId, Kind, DisplayName, Upn, Mail, AccountEnabled, Guest FROM sidata.DirectoryName WHERE DisplayName LIKE @p
    UNION SELECT ObjectId, Kind, DisplayName, Upn, Mail, AccountEnabled, Guest FROM sidata.DirectoryName WHERE Upn LIKE @p
    UNION SELECT ObjectId, Kind, DisplayName, Upn, Mail, AccountEnabled, Guest FROM sidata.DirectoryName WHERE Mail LIKE @p
    UNION SELECT ObjectId, Kind, DisplayName, Upn, Mail, AccountEnabled, Guest FROM sidata.DirectoryName WHERE @g IS NOT NULL AND Upn LIKE @g
) AS x
ORDER BY CASE WHEN x.AccountEnabled = 0 THEN 1 ELSE 0 END, x.DisplayName, x.ObjectId;
""";

    public const string NameSql = """
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.DirectoryName') IS NULL BEGIN SELECT CAST(NULL AS nvarchar(64)) AS ObjectId WHERE 1 = 0; RETURN; END
SELECT ObjectId, Kind, DisplayName, Upn, Mail, AccountEnabled, Guest FROM sidata.DirectoryName WHERE ObjectId = @id;
""";

    /// A person by mail or sign-in name: only an exact match of exactly one user counts.
    public const string FindByMailSql = """
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.DirectoryName') IS NULL BEGIN SELECT CAST(NULL AS nvarchar(64)) AS ObjectId WHERE 1 = 0; RETURN; END
SELECT TOP (2) ObjectId, Kind, DisplayName, Upn, Mail, AccountEnabled, Guest FROM (
    SELECT ObjectId, Kind, DisplayName, Upn, Mail, AccountEnabled, Guest FROM sidata.DirectoryName WHERE Kind = N'user' AND Mail = @m
    UNION SELECT ObjectId, Kind, DisplayName, Upn, Mail, AccountEnabled, Guest FROM sidata.DirectoryName WHERE Kind = N'user' AND Upn = @m) AS x;
""";

    /// #995b: the users whose mail or sign-in name is this address (up to 3, so "more than one" is told apart) -- disabled
    /// accounts left out. No table = NoTable 1 (the lookup is not possible yet, never "not found").
    public const string MatchMailSql = """
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.DirectoryName') IS NULL BEGIN SELECT CAST(1 AS int) AS NoTable; RETURN; END
SELECT TOP (3) ObjectId, Kind, DisplayName, Upn, Mail, AccountEnabled, Guest FROM (
    SELECT ObjectId, Kind, DisplayName, Upn, Mail, AccountEnabled, Guest FROM sidata.DirectoryName WHERE Kind = N'user' AND Mail = @m AND (AccountEnabled IS NULL OR AccountEnabled = 1)
    UNION SELECT ObjectId, Kind, DisplayName, Upn, Mail, AccountEnabled, Guest FROM sidata.DirectoryName WHERE Kind = N'user' AND Upn = @m AND (AccountEnabled IS NULL OR AccountEnabled = 1)) AS x;
""";

    public const string FreshnessSql = """
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.DirectoryNameLoad') IS NULL BEGIN SELECT CAST(NULL AS nvarchar(8)) AS Kind WHERE 1 = 0; RETURN; END
SELECT Kind, ReadAt, CAST(Complete AS int) AS Complete FROM sidata.DirectoryNameLoad;
""";

    /// Graph lookup: off (this is the web app WITHOUT it). The picker searches SecurityInsight's own names.
    public bool Enabled => false;
    public bool CanSearch => true;
    public bool CanAskTenant => true;

    /// PURE. The text as the search takes it (2..100 characters, no control character), else null.
    public static string? Clean(string? text)
    {
        var t = (text ?? "").Trim();
        return t.Length < 2 || t.Length > TextMax || t.Any(char.IsControl) ? null : t;
    }

    /// PURE. A guest's sign-in name Entra made of a home address (anna@contoso.com -> anna_contoso.com#EXT#), else null.
    public static string? GuestUpnStart(string t)
    {
        var at = t.LastIndexOf('@');
        return at > 0 && at < t.Length - 1 && !t.Contains("#EXT#", StringComparison.OrdinalIgnoreCase) ? $"{t[..at]}_{t[(at + 1)..]}#EXT#" : null;
    }

    private static DirectoryPerson? Person(SqlRow r)
    {
        var id = r.Str("ObjectId");
        if (string.IsNullOrEmpty(id)) return null;
        var group = string.Equals(r.Str("Kind"), "group", StringComparison.OrdinalIgnoreCase);
        var name = r.Str("DisplayName") is { Length: > 0 } n ? n : r.Str("Mail") ?? r.Str("Upn") ?? id;
        var mail = r.Str("Mail") ?? (group ? null : r.Str("Upn"));
        var enabled = r.TryGetValue("AccountEnabled", out var e) && e is not null ? Convert.ToBoolean(e, System.Globalization.CultureInfo.InvariantCulture) : (bool?)null;
        var guest = r.TryGetValue("Guest", out var g) && g is not null && Convert.ToBoolean(g, System.Globalization.CultureInfo.InvariantCulture);
        return new DirectoryPerson(group ? "group" : "user", id.ToLowerInvariant(), name, mail, guest) { Disabled = enabled == false };
    }

    public async Task<IReadOnlyList<DirectoryPerson>> SearchAsync(string text, CancellationToken ct) => (await PeopleSearchAsync(text, ct)).Found;

    /// The words of a 503 "directory-unavailable" answer (PEOPLE-SEARCH-1 point 3).
    public const string NoTableWords = "SecurityInsight's names are not in the database yet (the next update adds them)";

    /// PEOPLE-SEARCH-1 point 3: what was found, or WHY the directory could not be searched (no table, a failed read) -- the
    /// picker then answers 503 "directory-unavailable", never an empty "nobody found".
    public async Task<DirectorySearchAnswer> PeopleSearchAsync(string text, CancellationToken ct)
    {
        if (Clean(text) is not { } t) return new DirectorySearchAnswer(Array.Empty<DirectoryPerson>(), null);
        try
        {
            var rows = await sql.QueryAsync(SearchSql, new Dictionary<string, object?> { ["q"] = t, ["guest"] = GuestUpnStart(t), ["n"] = Top }, ct);
            if (rows.Count == 1 && rows[0].Long("NoTable") == 1) return new DirectorySearchAnswer(Array.Empty<DirectoryPerson>(), NoTableWords);
            return new DirectorySearchAnswer(rows.Select(Person).Where(p => p is not null).Select(p => p!).ToList(), null);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log.LogWarning(ex, "the people picker could not read SecurityInsight's names");
            return new DirectorySearchAnswer(Array.Empty<DirectoryPerson>(), "SecurityInsight's names could not be read: " + ViewerError.Text(ex));
        }
    }

    // ---- PEOPLE-SEARCH-1 2(a): the sign-in application's role holders and web addresses, from the engine's scoped collect ----

    /// The web app asks for its OWN sign-in application (its client id, a GUID) to be read by the engine: ONE row through
    /// sidata.SignInAppAsk (the procedure checks the caller and the id; an id already asked for is left as it is).
    public const string SignInAppAskSql = "EXEC sidata.SignInAppAsk @ClientId = @ClientId;";

    /// The role holders of the sign-in application as the engine read them; NotRead = 1 when no complete read at most @maxAge minutes
    /// old is stored (fail closed, as the group overage; ScopedFirstDirectory then asks its Graph fallback where there is one).
    public const string AppRoleHoldersSql = """
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.SignInAppLoad') IS NULL OR OBJECT_ID(N'sidata.SignInAppRoleHolder') IS NULL BEGIN SELECT CAST(1 AS int) AS NotRead; RETURN; END
IF NOT EXISTS (SELECT 1 FROM sidata.SignInAppLoad WHERE ClientId = @c AND CompleteAt >= DATEADD(MINUTE, -@maxAge, SYSUTCDATETIME())) BEGIN SELECT CAST(1 AS int) AS NotRead; RETURN; END
SELECT ObjectId, PrincipalType, DisplayName, [Role] FROM sidata.SignInAppRoleHolder WHERE ClientId = @c ORDER BY DisplayName, ObjectId;
""";

    /// The web hosts the sign-in application sends people back to, as the engine read them; NotRead = 1 when not read (fresh) yet.
    public const string SignInHostsSql = """
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.SignInAppLoad') IS NULL OR OBJECT_ID(N'sidata.SignInAppHost') IS NULL BEGIN SELECT CAST(1 AS int) AS NotRead; RETURN; END
IF NOT EXISTS (SELECT 1 FROM sidata.SignInAppLoad WHERE ClientId = @c AND CompleteAt >= DATEADD(MINUTE, -@maxAge, SYSUTCDATETIME())) BEGIN SELECT CAST(1 AS int) AS NotRead; RETURN; END
SELECT Host FROM sidata.SignInAppHost WHERE ClientId = @c ORDER BY Host;
""";

    private static string? ClientIdOf(string? clientId) => Guid.TryParse(clientId ?? "", out var g) ? g.ToString("D") : null;

    public async Task AskSignInAppAsync(string clientId, CancellationToken ct)
    {
        if (ClientIdOf(clientId) is not { } c) return;
        try { await sql.QueryAsync(SignInAppAskSql, new Dictionary<string, object?> { ["ClientId"] = c }, ct); }
        catch (Exception ex) when (ex is not OperationCanceledException) { log.LogInformation(ex, "the sign-in application could not be named to SecurityInsight's engine (the database may be one update behind)"); }
    }

    public async Task<IReadOnlyList<AppRoleHolder>?> AppRoleHoldersAsync(string clientId, CancellationToken ct)
    {
        if (ClientIdOf(clientId) is not { } c) return null;
        try
        {
            var rows = await sql.QueryAsync(AppRoleHoldersSql, new Dictionary<string, object?> { ["c"] = c, ["maxAge"] = SqlGroupMembership.MaxAgeMinutes }, ct);
            if (rows.Count == 1 && rows[0].Long("NotRead") == 1) return null;
            return rows.Where(r => r.Str("ObjectId") is { Length: > 0 } && r.Str("Role") is { Length: > 0 })
                       .Select(r => new AppRoleHolder(r.Str("ObjectId")!.ToLowerInvariant(), r.Str("PrincipalType") ?? "User", r.Str("DisplayName") ?? r.Str("ObjectId")!, r.Str("Role")!))
                       .ToList();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log.LogWarning(ex, "the sign-in application's role holders could not be read from SecurityInsight's tables");
            return null;
        }
    }

    public async Task<IReadOnlyList<string>?> SignInHostsAsync(string clientId, CancellationToken ct)
    {
        if (ClientIdOf(clientId) is not { } c) return null;
        try
        {
            var rows = await sql.QueryAsync(SignInHostsSql, new Dictionary<string, object?> { ["c"] = c, ["maxAge"] = SqlGroupMembership.MaxAgeMinutes }, ct);
            if (rows.Count == 1 && rows[0].Long("NotRead") == 1) return null;
            return SignInHosts.Of(rows.Select(r => r.Str("Host") is { } h ? "https://" + h + "/" : null));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log.LogWarning(ex, "the sign-in application's web addresses could not be read from SecurityInsight's tables");
            return null;
        }
    }

    public async Task<(string Type, string Name)?> NameOfAsync(string objectId, CancellationToken ct) => (await NameOfStateAsync(objectId, ct)).Value;

    /// #1659: ids per query (one parameter each, far under SQL Server's 2100).
    public const int SignInNamesBatch = 500;

    /// PURE. #1659: the read of these ids' sign-in names -- a primary key seek on sidata.DirectoryName, one parameter per id.
    public static string SignInNamesSql(int count) =>
        "SET NOCOUNT ON;\nIF OBJECT_ID(N'sidata.DirectoryName') IS NULL BEGIN SELECT CAST(NULL AS nvarchar(64)) AS ObjectId WHERE 1 = 0; RETURN; END\n" +
        "SELECT ObjectId, Kind, Upn, Mail, Guest FROM sidata.DirectoryName WHERE ObjectId IN (" +
        string.Join(", ", Enumerable.Range(0, count).Select(i => "@i" + i.ToString(System.Globalization.CultureInfo.InvariantCulture))) + ");";

    /// #1659: the sign-in names (UPN) and mail of these users and groups. Ids not read yet are absent; no table or a failed
    /// read = what was read so far (a display only: the Access page then shows what it showed before).
    public async Task<IReadOnlyDictionary<string, DirectorySignInName>> SignInNamesAsync(IReadOnlyCollection<string> objectIds, CancellationToken ct)
    {
        var found = new Dictionary<string, DirectorySignInName>(StringComparer.OrdinalIgnoreCase);
        var ids = objectIds.Where(i => SqlAccessStore.ObjectId().IsMatch(i ?? "")).Select(i => i.Trim().ToLowerInvariant()).Distinct(StringComparer.Ordinal).ToList();
        try
        {
            foreach (var batch in ids.Chunk(SignInNamesBatch))
            {
                var args = new Dictionary<string, object?>();
                for (var i = 0; i < batch.Length; i++) args["i" + i.ToString(System.Globalization.CultureInfo.InvariantCulture)] = batch[i];
                foreach (var r in await sql.QueryAsync(SignInNamesSql(batch.Length), args, ct))
                {
                    if (r.Str("ObjectId") is not { Length: > 0 } id) continue;
                    var guest = r.TryGetValue("Guest", out var g) && g is not null && Convert.ToBoolean(g, System.Globalization.CultureInfo.InvariantCulture);
                    found[id] = new DirectorySignInName(r.Str("Kind") ?? "user", r.Str("Upn"), r.Str("Mail"), guest);
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log.LogWarning(ex, "the sign-in names could not be read from SecurityInsight's names");
        }
        return found;
    }

    /// 3.1.82 review round 2: the name, and whether SecurityInsight's names could NOT answer (no table, a failed read, or no
    /// read of the users yet) -- only then may a fallback ask elsewhere; a plain "not found" is an answer.
    public async Task<((string Type, string Name)? Value, bool Unavailable)> NameOfStateAsync(string objectId, CancellationToken ct)
    {
        if (!SqlAccessStore.ObjectId().IsMatch(objectId ?? "")) return (null, false);
        try
        {
            var rows = await sql.QueryAsync(NameSql, new Dictionary<string, object?> { ["id"] = objectId!.Trim().ToLowerInvariant() }, ct);
            if (rows.Count == 1 && Person(rows[0]) is { } p) return ((p.Type == "group" ? AccessAssignment.Group : AccessAssignment.User, p.Name), false);
            return (null, !await NamesReadAsync(ct));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log.LogWarning(ex, "a name could not be read from SecurityInsight's names");
            return (null, true);
        }
    }

    public async Task<DirectoryPerson?> FindAsync(string mailOrObjectId, CancellationToken ct) => (await FindStateAsync(mailOrObjectId, ct)).Value;

    /// The person, and how SecurityInsight's names answered (the scoped review): <see cref="FindState"/> found | not-found (the
    /// names were read and do not hold it) | not-read (no read of the users yet) | failed (the read failed, or no table).
    public async Task<(DirectoryPerson? Value, string State)> FindStateAsync(string mailOrObjectId, CancellationToken ct)
    {
        var q = (mailOrObjectId ?? "").Trim();
        string query; Dictionary<string, object?> args;
        if (SqlAccessStore.ObjectId().IsMatch(q)) { query = NameSql; args = new() { ["id"] = q.ToLowerInvariant() }; }
        else if (SI.Management.Web.Departments.DepartmentPeople.IsMail(q)) { query = FindByMailSql; args = new() { ["m"] = q }; }
        else return (null, FindState.NotFound);
        try
        {
            var rows = await sql.QueryAsync(query, args, ct);
            if (rows.Count == 1 && Person(rows[0]) is { } p) return (p, FindState.Found);
            if (rows.Count > 1) return (null, FindState.NotFound);
            var fresh = await FreshnessAsync(ct);
            // an INCOMPLETE users read is "not read yet" too -- never "not found in Entra ID" (the scoped review)
            return (null, fresh is null ? FindState.Failed : fresh.UsersAt is null || !fresh.UsersComplete ? FindState.NotRead : FindState.NotFound);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log.LogWarning(ex, "a person could not be looked up in SecurityInsight's names");
            return (null, FindState.Failed);
        }
    }

    /// Whether SecurityInsight's engine has read the users at least once (sidata.DirectoryNameLoad): no read = "not read yet",
    /// never "not found". A freshness that cannot be read counts as not read.
    public async Task<bool> NamesReadAsync(CancellationToken ct) => await FreshnessAsync(ct) is { UsersAt: not null };

    /// #995b: the names SecurityInsight's engine read from Microsoft Graph (the identity collection, User.Read.All -- a
    /// right it already holds); the web app reads them with its database reader right. No Graph call in this class.
    public async Task<MailMatch> MatchMailAsync(string mail, CancellationToken ct)
    {
        var q = (mail ?? "").Trim();
        if (!SI.Management.Web.Departments.DepartmentPeople.IsMail(q)) return MailMatch.NotFound;
        try
        {
            var rows = await sql.QueryAsync(MatchMailSql, new Dictionary<string, object?> { ["m"] = q }, ct);
            if (rows.Count == 1 && rows[0].Long("NoTable") == 1) return MailMatch.Unavailable;
            return MailMatch.Judge(q, rows.Select(r => (Person(r), r.Str("Mail"), r.Str("Upn"))).Where(x => x.Item1 is not null).Select(x => (x.Item1!, x.Item2, x.Item3)));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log.LogWarning(ex, "an address could not be looked up in SecurityInsight's names");
            return MailMatch.Unavailable;
        }
    }

    public async Task<DirectoryFreshness?> FreshnessAsync(CancellationToken ct)
    {
        try
        {
            DateTime? users = null, groups = null; bool uOk = false, gOk = false;
            foreach (var r in await sql.QueryAsync(FreshnessSql, new Dictionary<string, object?>(), ct))
            {
                var at = r.Date("ReadAt") is { } d ? DateTime.SpecifyKind(d, DateTimeKind.Utc) : (DateTime?)null;
                var ok = r.Long("Complete") == 1;
                if (string.Equals(r.Str("Kind"), "user", StringComparison.OrdinalIgnoreCase)) { users = at; uOk = ok; }
                else if (string.Equals(r.Str("Kind"), "group", StringComparison.OrdinalIgnoreCase)) { groups = at; gOk = ok; }
            }
            return new DirectoryFreshness(users, uOk, groups, gOk);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log.LogWarning(ex, "the time of SecurityInsight's names could not be read");
            return null;
        }
    }
}

/// <summary>
/// THE GROUP OVERAGE WITHOUT GRAPH (PEOPLE-SEARCH-1 2(a), 3.1.82). When a sign-in token says "too many groups to list", the
/// person's groups that MATTER here -- the groups SecurityInsight's own rows name (cfg.AccessAssignment, cfg.DepartmentMember)
/// -- are read from sidata.DirectoryGroupMember: their TRANSITIVE user members, read by the ENGINE (its own app-only identity,
/// Group.Read.All -- a right it holds; engine\asset-profiling\shared\SI-DirectoryScoped.ps1) for exactly those groups, never
/// a whole-directory crawl. The web app reads them with its database reader right (no Graph call in this class). Where the web app's own lookup is ON today, the live lookup stays the PRIMARY overage answer in 3.1.82 (ScopedFirstDirectory); this read then feeds only the heartbeat's completeness field.
/// A group counts only while its newest COMPLETE read is at most <see cref="MaxAgeMinutes"/> old -- that read's CompleteAt is
/// the time the read BEGAN (a read spread over several runs counts from its first run), so a member removed during a long read
/// is never counted as fresh for longer than the age above. A named group that is not fresh (older, or never read -- a group
/// added to Access a moment ago) is LEFT OUT, and only that one (decided 2026-12-29: one old group never shuts out the people
/// of the other groups): it gives nobody a right, the sign-in marks the access incomplete, and a person who is left without a
/// role reads that it is about the groups. No table = nothing is known (null).
/// The groups that were taken off the Access page (cfg.AccessCarriedOver, Role 'Removed') are read too: what Entra gives their
/// people does not count any more (AccessClaimsTransformation).
/// </summary>
public sealed class SqlGroupMembership(ISqlExecutor sql, ILogger<SqlGroupMembership> log) : IGroupMembershipSource
{
    /// The newest complete read of a group older than this is not used (8 missed reads of the engine's 15-minute job).
    public const int MaxAgeMinutes = 120;

    /// One row per group SecurityInsight's rows name: whether its newest complete read is fresh, and whether @oid is in it.
    public const string GroupsOfSql = """
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.DirectoryGroupMember') IS NULL OR OBJECT_ID(N'sidata.DirectoryGroupLoad') IS NULL BEGIN SELECT CAST(1 AS int) AS NoTable; RETURN; END
DECLARE @named TABLE (GroupId nvarchar(64) NOT NULL PRIMARY KEY);
IF OBJECT_ID(N'cfg.AccessAssignment') IS NOT NULL
    INSERT @named (GroupId) SELECT DISTINCT LOWER(PrincipalId) FROM cfg.AccessAssignment WHERE PrincipalType = N'Group' AND TRY_CONVERT(uniqueidentifier, PrincipalId) IS NOT NULL;
IF OBJECT_ID(N'cfg.DepartmentMember') IS NOT NULL
    INSERT @named (GroupId) SELECT DISTINCT LOWER(m.ObjectId) FROM cfg.DepartmentMember AS m
    WHERE LOWER(m.PrincipalType) = N'group' AND TRY_CONVERT(uniqueidentifier, m.ObjectId) IS NOT NULL AND NOT EXISTS (SELECT 1 FROM @named AS x WHERE x.GroupId = LOWER(m.ObjectId));
IF OBJECT_ID(N'cfg.AccessCarriedOver') IS NOT NULL
    INSERT @named (GroupId) SELECT DISTINCT LOWER(c.PrincipalId) FROM cfg.AccessCarriedOver AS c
    WHERE c.Role = N'Removed' AND TRY_CONVERT(uniqueidentifier, c.PrincipalId) IS NOT NULL AND NOT EXISTS (SELECT 1 FROM @named AS x WHERE x.GroupId = LOWER(c.PrincipalId));
SELECT n.GroupId,
       CASE WHEN l.CompleteAt IS NOT NULL AND l.CompleteAt >= DATEADD(MINUTE, -@maxAge, SYSUTCDATETIME()) THEN 1 ELSE 0 END AS Fresh,
       CASE WHEN EXISTS (SELECT 1 FROM sidata.DirectoryGroupMember AS g WHERE g.GroupId = n.GroupId AND g.MemberId = @oid) THEN 1 ELSE 0 END AS Member
FROM @named AS n LEFT JOIN sidata.DirectoryGroupLoad AS l ON l.GroupId = n.GroupId;
""";

    /// PURE. The rows of <see cref="GroupsOfSql"/> judged: the groups with a fresh read the person is in, and the groups without
    /// one; null when the tables are not there.
    public static GroupsRead? Read(IReadOnlyList<SqlRow> rows)
    {
        if (rows.Count == 1 && rows[0].Long("NoTable") == 1) return null;
        IReadOnlyList<string> Ids(Func<SqlRow, bool> which) => rows.Where(r => which(r) && r.Str("GroupId") is { Length: > 0 }).Select(r => r.Str("GroupId")!).ToList();
        return new GroupsRead(Ids(r => r.Long("Fresh") == 1 && r.Long("Member") == 1), Ids(r => r.Long("Fresh") != 1));
    }
    public static IReadOnlyList<string>? Judge(IReadOnlyList<SqlRow> rows) => Read(rows)?.In;

    public async Task<IReadOnlyList<string>?> GroupsOfAsync(string userObjectId, CancellationToken ct) => (await ReadGroupsAsync(userObjectId, ct))?.In;

    public async Task<GroupsRead?> ReadGroupsAsync(string userObjectId, CancellationToken ct)
    {
        if (!SqlAccessStore.ObjectId().IsMatch(userObjectId ?? "")) return null;
        try { return Read(await sql.QueryAsync(GroupsOfSql, new Dictionary<string, object?> { ["oid"] = userObjectId!.Trim().ToLowerInvariant(), ["maxAge"] = MaxAgeMinutes }, ct)); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log.LogWarning(ex, "the group membership could not be read from SecurityInsight's tables");
            return null;
        }
    }
}

/// One "Search the tenant" request as the person who asked sees it.
public sealed record DirectorySearchStatus(long RequestId, string State, int? Found, string? Detail);

/// <summary>
/// "SEARCH THE TENANT" (framework GRAPH-PICKER): a name the picker did not find is looked up by SecurityInsight's ENGINE, not
/// by the web app. An Admin's request (the text, a reason) becomes ONE row through sidata.DirectorySearchAsk (the procedure
/// checks it: 2..100 characters, a reason; a pending one for the same text reused, 2-minute and per-minute limits --
/// PEOPLE-SEARCH-1 point 4); the engine's background job
/// (caj-si-signin-methods, every 15 minutes, and between its batches while it runs) reads Microsoft Graph as the engine
/// identity -- names starting with the text, reads only -- and stores what it finds as names the picker then finds in SQL.
/// The web app holds no Graph right and starts no job.
/// </summary>
public sealed class DirectorySearchRequests(ISqlExecutor sql, ILogger<DirectorySearchRequests> log)
{
    /// PEOPLE-SEARCH-1 point 4 (3.1.82; replaces "no limit", owner 2026-11-17): the procedure checks the text and the reason,
    /// REUSES a pending request for the same text, does not ask again a text answered in the last 2 minutes, and refuses past
    /// 10 asks a minute per person / 30 new requests a minute in all; every ask is recorded as an asker row.
    public const string AskSql = "EXEC sidata.DirectorySearchAsk @Text = @Text, @Reason = @Reason, @By = @By;";

    /// Only a request this person asked for (their own, or one their ask reused) is answered.
    public const string StatusSql = """
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.DirectorySearchRequest') IS NULL BEGIN SELECT CAST(NULL AS bigint) AS RequestId WHERE 1 = 0; RETURN; END
SELECT r.RequestId, r.Outcome, r.Found, r.Detail FROM sidata.DirectorySearchRequest AS r
WHERE r.RequestId = @id AND (r.RequestedBy = @by
      OR (OBJECT_ID(N'sidata.DirectorySearchAsker') IS NOT NULL AND EXISTS (SELECT 1 FROM sidata.DirectorySearchAsker AS a WHERE a.RequestId = r.RequestId AND a.RequestedBy = @by)));
""";

    /// The words the picker shows after asking.
    public const string AskedWords = "Asked. SecurityInsight's engine looks this up in Microsoft Entra within about 15 minutes (reads only); the people and groups it finds then show in the list -- type the name again.";

    /// (RequestId, null) when written; (null, the reason) when refused or not possible.
    public async Task<(long? RequestId, string? Refused)> AskAsync(string? text, string? reason, string by, CancellationToken ct)
    {
        if (SqlDirectoryNames.Clean(text) is not { } t) return (null, "type 2 to 100 characters of the name, sign-in name or mail");
        var r = (reason ?? "").Trim();
        if (r.Length < 3) return (null, "give a reason");
        if (string.IsNullOrWhiteSpace(by)) return (null, "the person asking is not known");
        try
        {
            var rows = await sql.QueryAsync(AskSql, new Dictionary<string, object?> { ["Text"] = t, ["Reason"] = r.Length > 400 ? r[..400] : r, ["By"] = by.Length > 256 ? by[..256] : by }, ct);
            if (rows.Count == 0) return (null, "the request was not written");
            if (rows[0].Long("RequestId") is { } id) return (id, null);
            return (null, rows[0].Str("Refused") ?? "the request was refused");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log.LogWarning(ex, "a tenant search could not be asked for");
            return (null, "the request could not be written (the database may be one update behind): " + ViewerError.Text(ex));
        }
    }

    /// waiting | done | failed | refused | expired; null = not this person's request (or not readable).
    public async Task<DirectorySearchStatus?> StatusAsync(long id, string by, CancellationToken ct)
    {
        try
        {
            var rows = await sql.QueryAsync(StatusSql, new Dictionary<string, object?> { ["id"] = id, ["by"] = by }, ct);
            if (rows.Count != 1) return null;
            return new DirectorySearchStatus(id, rows[0].Str("Outcome") ?? "waiting", rows[0].Long("Found") is { } f ? (int?)f : null, rows[0].Str("Detail"));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log.LogWarning(ex, "a tenant search's state could not be read");
            return null;
        }
    }
}
