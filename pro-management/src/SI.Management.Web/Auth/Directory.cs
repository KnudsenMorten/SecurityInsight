using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Azure.Core;

namespace SI.Management.Web.Auth;

// PEOPLE-SEARCH-1 (3.1.82, EXPAND-THEN-CONTRACT -- Invardia 2026-12-05): every answer below comes FIRST from SecurityInsight's
// own tables, filled by the engine's scoped read (Auth/SqlDirectory.cs). The web app's own Microsoft Graph lookup
// (Access:GraphLookup, GraphDirectory) stays ONLY as a FALLBACK where it is on today, for an answer whose scoped data is not
// complete / fresh yet (ScopedFirstDirectory). It grants no new right: it uses only what the web identity holds today. The
// lookup and its grants are removed in 3.1.83, decided from the heartbeat's scoped-read field.

/// Settings section "Access".
public sealed class AccessOptions
{
    public const string Section = "Access";
    /// The web app's OWN Microsoft Graph lookup as a FALLBACK only (3.1.82): used where it is on today and the engine's scoped
    /// read of that answer is not complete / fresh yet. Needs the APPLICATION permissions the web identity already holds where
    /// it is on (GroupMember.Read.All, User.ReadBasic.All, Application.Read.All); nothing grants them any more. Removed in 3.1.83.
    public bool GraphLookup { get; set; }
}

/// The groups a user is in, when the token could not list them. Null = unknown (not looked up or the lookup failed).
public interface IGroupMembershipSource
{
    Task<IReadOnlyList<string>?> GroupsOfAsync(string userObjectId, CancellationToken ct);
    /// The same with the groups that could not be read named: only those are left out. Null = nothing is known.
    async Task<GroupsRead?> ReadGroupsAsync(string userObjectId, CancellationToken ct) => await GroupsOfAsync(userObjectId, ct) is { } g ? new GroupsRead(g, []) : null;
}

/// The groups a user is in, and the groups named in SecurityInsight nobody can say that of now (read too long ago, or never).
public sealed record GroupsRead(IReadOnlyList<string> In, IReadOnlyList<string> Unread);

/// The display name of a user or group, for the Access page. Null = unknown (not read yet, or the read failed).
public interface IDirectoryNames
{
    /// A LIVE directory lookup (a test double only since 3.1.82: the product has none -- PEOPLE-SEARCH-1). Nothing in the
    /// product gates on it any more; the people picker uses CanSearch, the rest checks for a null (unknown) answer.
    bool Enabled { get; }
    /// A person not found was looked for in a LIVE directory (a test double's Enabled, or the Graph fallback where
    /// Access:GraphLookup is on today) -- a mail-only department person is then external (the meaning IsExternal always had).
    bool LiveLookup => Enabled;
    /// The people picker can search: SecurityInsight's own names from its last run (SqlDirectoryNames).
    bool CanSearch => Enabled;
    /// "Search the tenant" is offered: SecurityInsight's engine looks a name up that the picker did not find (SQL names only).
    bool CanAskTenant => false;
    /// When the picker's names were read by SecurityInsight's engine; null = a live directory (or unknown).
    Task<DirectoryFreshness?> FreshnessAsync(CancellationToken ct) => Task.FromResult<DirectoryFreshness?>(null);
    Task<(string Type, string Name)?> NameOfAsync(string objectId, CancellationToken ct);
    /// True only when a LIVE directory answered that nobody (and no group) has this object id. No live directory, a refusal
    /// or a failed read = false: not known is never "gone".
    Task<bool> IsGoneAsync(string objectId, CancellationToken ct) => Task.FromResult(false);
    /// #335: a person typed into a department's people field -- a mail address (a user's mail or sign-in name) or an
    /// object id (a user or group) -- as the directory knows them. Null = unknown (lookup off, not found, or failed).
    Task<DirectoryPerson?> FindAsync(string mailOrObjectId, CancellationToken ct) => Task.FromResult<DirectoryPerson?>(null);
    /// #995b: the ONE user whose mail or sign-in name is EXACTLY this address -- to store a mail-only department person's or
    /// advisor's object id once (they are matched by object id only from then on). Resolved = exactly one user; NotFound /
    /// Ambiguous = none or more than one (never a guess); Unavailable = no lookup here, or it failed.
    Task<MailMatch> MatchMailAsync(string mail, CancellationToken ct) => Task.FromResult(MailMatch.Unavailable);
    /// #335: the people picker -- users and groups whose name, mail or sign-in name starts with the text typed (a few of
    /// each). Empty when the lookup is off or fails.
    Task<IReadOnlyList<DirectoryPerson>> SearchAsync(string text, CancellationToken ct) => Task.FromResult<IReadOnlyList<DirectoryPerson>>(Array.Empty<DirectoryPerson>());
    /// PEOPLE-SEARCH-1 point 3: the picker's search with WHY it could not run -- Unavailable set = the picker answers 503
    /// "directory-unavailable", never an empty "nobody found".
    async Task<DirectorySearchAnswer> PeopleSearchAsync(string text, CancellationToken ct) => new(await SearchAsync(text, ct), null);
    /// PEOPLE-SEARCH-1 2(a): the web app names its OWN sign-in application to the engine (which reads its role holders and
    /// web addresses for AppRoleHoldersAsync / SignInHostsAsync). Never throws.
    Task AskSignInAppAsync(string clientId, CancellationToken ct) => Task.CompletedTask;
    /// #446: who holds a role on the enterprise application of this web app (its client id) -- the app role assignments
    /// made in Entra (the installer, the named administrators). Null = unknown (lookup off or failed).
    Task<IReadOnlyList<AppRoleHolder>?> AppRoleHoldersAsync(string clientId, CancellationToken ct) => Task.FromResult<IReadOnlyList<AppRoleHolder>?>(null);
    /// #999: the web hosts the sign-in application (this client id) sends people back to (its redirect URIs, localhost left
    /// out) -- one per install that shares the application. Null = unknown (lookup off or failed).
    Task<IReadOnlyList<string>?> SignInHostsAsync(string clientId, CancellationToken ct) => Task.FromResult<IReadOnlyList<string>?>(null);
    /// #1659: the sign-in names (UPN) and mail of these users and groups, as SecurityInsight's engine read them
    /// (sidata.DirectoryName, the web app's database reader right). Ids not read yet are absent; a failed read = empty.
    Task<IReadOnlyDictionary<string, DirectorySignInName>> SignInNamesAsync(IReadOnlyCollection<string> objectIds, CancellationToken ct) =>
        Task.FromResult<IReadOnlyDictionary<string, DirectorySignInName>>(new Dictionary<string, DirectorySignInName>(StringComparer.OrdinalIgnoreCase));
}

/// <summary>
/// #1659: a user's or group's sign-in name (UPN) and mail as SecurityInsight's engine read them. <see cref="Shown"/> is what
/// Admin &gt; Access shows under the name: a person's UPN; a guest's the address they sign in with (the directory mail, else
/// the address rebuilt from the UPN's part before #EXT#); a group's mail.
/// </summary>
public sealed record DirectorySignInName(string Kind, string? Upn, string? Mail, bool Guest)
{
    public bool IsGroup => string.Equals(Kind, "group", StringComparison.OrdinalIgnoreCase);

    /// PURE. What the Access table shows under the name; null = nothing known.
    public string? Shown
    {
        get
        {
            static string? T(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
            if (IsGroup) return T(Mail);
            var upn = T(Upn);
            var ext = upn?.IndexOf("#EXT#", StringComparison.OrdinalIgnoreCase) ?? -1;
            if (Guest || ext >= 0)
            {
                if (T(Mail) is { } m) return m;
                return ext > 0 ? HomeAddress(upn![..ext]) ?? upn : upn;
            }
            return upn ?? T(Mail);
        }
    }

    /// PURE. A guest UPN's start (anna_contoso.com) back to the address Entra made it of (anna@contoso.com): the LAST '_'
    /// is the '@'. Null when there is no '_' with text on both sides.
    public static string? HomeAddress(string start)
    {
        var at = start.LastIndexOf('_');
        return at > 0 && at < start.Length - 1 ? start[..at] + "@" + start[(at + 1)..] : null;
    }
}

/// PEOPLE-SEARCH-1 point 3: what the people picker found, or why the directory could not be searched (null = it was searched).
/// Both set = one of the two searches (people, groups) failed: Found holds what the other found.
public sealed record DirectorySearchAnswer(IReadOnlyList<DirectoryPerson> Found, string? Unavailable);

/// A user or group found in the directory: Type "user" | "group", its object id, name and mail (null when it has none);
/// Guest = a B2B guest user (#765: guests are found and added like members).
public sealed record DirectoryPerson(string Type, string ObjectId, string Name, string? Mail, bool Guest = false)
{
    /// A user whose account is disabled (known from SecurityInsight's own names only; shown after the enabled ones).
    public bool Disabled { get; init; }
}

/// #995b: what an exact address lookup found (<see cref="IDirectoryNames.MatchMailAsync"/>).
public enum MailMatchOutcome { Resolved, NotFound, Ambiguous, Unavailable }

/// #995b: the outcome, and the one user when Resolved.
public sealed record MailMatch(MailMatchOutcome Outcome, DirectoryPerson? Person = null)
{
    public static readonly MailMatch Unavailable = new(MailMatchOutcome.Unavailable);
    public static readonly MailMatch NotFound = new(MailMatchOutcome.NotFound);
    public static readonly MailMatch Ambiguous = new(MailMatchOutcome.Ambiguous);

    /// <summary>
    /// PURE. The users a lookup returned, judged: only users whose mail or sign-in name EQUALS the address (any case) count --
    /// a looser answer of the source is never trusted -- and exactly one of them resolves; none = NotFound, more = Ambiguous.
    /// </summary>
    public static MailMatch Judge(string mail, IEnumerable<(DirectoryPerson User, string? Mail, string? Upn)> users)
    {
        var m = (mail ?? "").Trim();
        if (m.Length == 0) return NotFound;
        var exact = users.Where(u => u.User.Type == "user" && !u.User.Disabled && u.User.ObjectId.Length > 0
                                     && (string.Equals(u.Mail?.Trim(), m, StringComparison.OrdinalIgnoreCase) || string.Equals(u.Upn?.Trim(), m, StringComparison.OrdinalIgnoreCase)))
                         .Select(u => u.User).GroupBy(u => u.ObjectId, StringComparer.OrdinalIgnoreCase).Select(g => g.First()).ToList();
        return exact.Count switch { 0 => NotFound, 1 => new MailMatch(MailMatchOutcome.Resolved, exact[0]), _ => Ambiguous };
    }
}

/// #446: one app role assignment on the web app's enterprise application: who (User | Group | ServicePrincipal), and the
/// role's value (SuperAdmin, Admin, Viewer, Wallboard, Department).
public sealed record AppRoleHolder(string ObjectId, string Type, string Name, string Role);

/// The default: no directory reads at all. Groups come only from the `groups` claim of the sign-in token.
public sealed class NoDirectoryLookup : IGroupMembershipSource, IDirectoryNames
{
    public bool Enabled => false;
    public Task<IReadOnlyList<string>?> GroupsOfAsync(string userObjectId, CancellationToken ct) => Task.FromResult<IReadOnlyList<string>?>(null);
    public Task<(string Type, string Name)?> NameOfAsync(string objectId, CancellationToken ct) => Task.FromResult<(string, string)?>(null);
}
/// <summary>
/// #999: the web hosts of a sign-in application's redirect addresses (PURE). Until 3.1.82 the web app read them from
/// Microsoft Graph itself; since PEOPLE-SEARCH-1 the engine reads them (engine\asset-profiling\shared\SI-DirectoryScoped.ps1,
/// the same rule: hosts only, localhost / loopback left out) and the web app reads sidata.SignInAppHost.
/// </summary>
public static class SignInHosts
{
    /// PURE. The distinct hosts of these addresses, localhost / loopback left out.
    public static IReadOnlyList<string> Of(IEnumerable<string?> uris) =>
        uris.Select(u => Uri.TryCreate(u ?? "", UriKind.Absolute, out var x) ? x.Host.ToLowerInvariant() : null)
            .Where(h => h is { Length: > 0 } && h != "localhost" && h != "127.0.0.1" && h != "[::1]")
            .Select(h => h!).Distinct(StringComparer.Ordinal).ToList();
}

/// <summary>
/// Microsoft Graph as the app's own identity (Access:GraphLookup = true). Transitive group membership through
/// <c>POST /users/{id}/getMemberGroups</c>; names through <c>GET /directoryObjects/{id}</c>. Any failure answers
/// "unknown" -- it never raises anyone, and the sign-in still works with the token's own information.
/// </summary>
public sealed class GraphDirectory : IGroupMembershipSource, IDirectoryNames
{
    private const string Graph = "https://graph.microsoft.com/v1.0";
    private static readonly string[] Scope = ["https://graph.microsoft.com/.default"];
    private readonly HttpClient _http;
    private readonly TokenCredential _credential;
    private readonly ILogger<GraphDirectory> _log;

    public GraphDirectory(HttpClient http, TokenCredential credential, ILogger<GraphDirectory> log) { _http = http; _credential = credential; _log = log; }

    public bool Enabled => true;

    /// Microsoft Graph gave no answer that can be read. A time-out of the call is one of them (only the person's own page
    /// that went away is not): it must never break the page.
    private static bool NotRead(Exception ex, CancellationToken ct) =>
        ex is HttpRequestException or JsonException or KeyNotFoundException or InvalidOperationException or Azure.Identity.AuthenticationFailedException
        || (ex is OperationCanceledException && !ct.IsCancellationRequested);

    private async Task<HttpRequestMessage> Request(HttpMethod m, string url, CancellationToken ct)
    {
        var token = await _credential.GetTokenAsync(new TokenRequestContext(Scope), ct);
        var r = new HttpRequestMessage(m, url);
        r.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.Token);
        return r;
    }

    public async Task<IReadOnlyList<string>?> GroupsOfAsync(string userObjectId, CancellationToken ct)
    {
        if (!SqlAccessStore.ObjectId().IsMatch(userObjectId)) return null;
        try
        {
            using var req = await Request(HttpMethod.Post, $"{Graph}/users/{userObjectId}/getMemberGroups", ct);
            req.Content = JsonContent.Create(new { securityEnabledOnly = false });
            using var res = await _http.SendAsync(req, ct);
            if (!res.IsSuccessStatusCode) { _log.LogWarning("group membership lookup answered {Status}", (int)res.StatusCode); return null; }
            using var d = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
            return d.RootElement.GetProperty("value").EnumerateArray().Select(v => v.GetString() ?? "").Where(v => v.Length > 0).ToList();
        }
        catch (Exception ex) when (NotRead(ex, ct))
        {
            _log.LogWarning(ex, "group membership could not be read from Microsoft Graph");
            return null;
        }
    }

    public async Task<(string Type, string Name)?> NameOfAsync(string objectId, CancellationToken ct)
    {
        if (!SqlAccessStore.ObjectId().IsMatch(objectId)) return null;
        try
        {
            using var req = await Request(HttpMethod.Get, $"{Graph}/directoryObjects/{objectId}", ct);
            using var res = await _http.SendAsync(req, ct);
            if (!res.IsSuccessStatusCode) return null;
            using var d = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
            var odata = d.RootElement.TryGetProperty("@odata.type", out var t) ? t.GetString() ?? "" : "";
            var name = d.RootElement.TryGetProperty("displayName", out var n) ? n.GetString() ?? "" : "";
            var type = odata.EndsWith("group", StringComparison.OrdinalIgnoreCase) ? AccessAssignment.Group
                : odata.EndsWith("user", StringComparison.OrdinalIgnoreCase) ? AccessAssignment.User : "";
            return type.Length == 0 || name.Length == 0 ? null : (type, name);
        }
        catch (Exception ex) when (NotRead(ex, ct))
        {
            _log.LogWarning(ex, "a name could not be read from Microsoft Graph");
            return null;
        }
    }

    /// Only Entra's own "not found" for the object id counts; anything else is not known (false).
    public async Task<bool> IsGoneAsync(string objectId, CancellationToken ct)
    {
        if (!SqlAccessStore.ObjectId().IsMatch(objectId)) return false;
        try
        {
            using var req = await Request(HttpMethod.Get, $"{Graph}/directoryObjects/{objectId}", ct);
            using var res = await _http.SendAsync(req, ct);
            return res.StatusCode == System.Net.HttpStatusCode.NotFound;
        }
        catch (Exception ex) when (NotRead(ex, ct))
        {
            _log.LogWarning(ex, "it could not be read from Microsoft Graph whether a person is still there");
            return false;
        }
    }

    /// <summary>
    /// #765: the users' filter of the people picker -- members AND B2B guests (GET /users lists both): the name, the mail
    /// (a guest's real address) or the sign-in name (a guest's is name_domain#EXT#@tenant) starting with the text. A text
    /// that is a guest's home address (anna@contoso.com) also finds the guest by the start of the sign-in name Entra made of
    /// it (anna_contoso.com#EXT#...). Null = nothing to search.
    /// </summary>
    public static string? UserSearchFilter(string? text)
    {
        var t = (text ?? "").Trim();
        if (t.Length < 2 || t.Length > 100 || t.Any(char.IsControl)) return null;
        var v = t.Replace("'", "''", StringComparison.Ordinal);
        var f = $"startswith(displayName,'{v}') or startswith(mail,'{v}') or startswith(userPrincipalName,'{v}')";
        var at = v.LastIndexOf('@');
        if (at > 0 && at < v.Length - 1 && !v.Contains("#EXT#", StringComparison.OrdinalIgnoreCase))
            f += $" or startswith(userPrincipalName,'{v[..at]}_{v[(at + 1)..]}#EXT#')";
        return f;
    }

    /// Users -- members and guests (name, mail or sign-in name starting with the text) -- and groups (name starting with
    /// it), up to 8 of each.
    public async Task<IReadOnlyList<DirectoryPerson>> SearchAsync(string text, CancellationToken ct) => (await PeopleSearchAsync(text, ct)).Found;

    /// The same, and why Microsoft could not be searched: a search that failed is never "nobody found". What the
    /// other search found is answered beside the reason: a web app that may read only people, or only groups, keeps working.
    public async Task<DirectorySearchAnswer> PeopleSearchAsync(string text, CancellationToken ct)
    {
        var userFilter = UserSearchFilter(text);
        if (userFilter is null) return new DirectorySearchAnswer(Array.Empty<DirectoryPerson>(), null);
        var v = (text ?? "").Trim().Replace("'", "''", StringComparison.Ordinal);
        var found = new List<DirectoryPerson>();
        async Task<string?> Read(string url, string type)
        {
            var what = type == "group" ? "groups" : "people";
            try
            {
                using var req = await Request(HttpMethod.Get, url, ct);
                using var res = await _http.SendAsync(req, ct);
                if (!res.IsSuccessStatusCode)
                {
                    _log.LogWarning("the people search answered {Status}", (int)res.StatusCode);
                    return res.StatusCode is System.Net.HttpStatusCode.Forbidden or System.Net.HttpStatusCode.Unauthorized
                        ? $"{what} could not be searched: the web app has no right to search them in Microsoft Entra ID"
                        : $"{what} could not be searched: Microsoft Entra ID is not available now -- try again in a few minutes";
                }
                using var d = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
                foreach (var e in d.RootElement.GetProperty("value").EnumerateArray())
                {
                    string? S(string p) => e.TryGetProperty(p, out var x) && x.ValueKind == JsonValueKind.String ? x.GetString() : null;
                    if (S("id") is not { } id) continue;
                    var guest = type == "user" && (string.Equals(S("userType"), "Guest", StringComparison.OrdinalIgnoreCase) || (S("userPrincipalName") ?? "").Contains("#EXT#", StringComparison.OrdinalIgnoreCase));
                    found.Add(new DirectoryPerson(type, id.ToLowerInvariant(), S("displayName") ?? S("mail") ?? id, S("mail") ?? (type == "user" ? S("userPrincipalName") : null), guest));
                }
                return null;
            }
            catch (Exception ex) when (NotRead(ex, ct))
            {
                _log.LogWarning(ex, "the people search could not read Microsoft Graph");
                return $"{what} could not be searched: Microsoft Entra ID did not answer -- try again in a few minutes";
            }
        }
        // userType is not part of the basic profile (User.ReadBasic.All): a guest is known by the #EXT# of its sign-in name
        var people = await Read($"{Graph}/users?$select=id,displayName,mail,userPrincipalName&$top=8&$filter=" + Uri.EscapeDataString(userFilter), "user");
        var groups = await Read($"{Graph}/groups?$select=id,displayName,mail&$top=8&$filter=" + Uri.EscapeDataString($"startswith(displayName,'{v}')"), "group");
        return new DirectorySearchAnswer(found, people ?? groups);
    }

    /// #446: the enterprise application's app role assignments (GET /servicePrincipals?$filter=appId eq ... then
    /// /servicePrincipals/{id}/appRoleAssignedTo) -- needs Application.Read.All on the web app's identity. Any failure: null.
    public async Task<IReadOnlyList<AppRoleHolder>?> AppRoleHoldersAsync(string clientId, CancellationToken ct)
    {
        if (!Guid.TryParse(clientId, out var appId)) return null;
        try
        {
            using var spReq = await Request(HttpMethod.Get, $"{Graph}/servicePrincipals?$select=id,appRoles&$filter=" + Uri.EscapeDataString($"appId eq '{appId}'"), ct);
            using var spRes = await _http.SendAsync(spReq, ct);
            if (!spRes.IsSuccessStatusCode) { _log.LogWarning("the enterprise application could not be read ({Status})", (int)spRes.StatusCode); return null; }
            using var spDoc = JsonDocument.Parse(await spRes.Content.ReadAsStringAsync(ct));
            var sps = spDoc.RootElement.GetProperty("value");
            if (sps.GetArrayLength() != 1) return null;
            var sp = sps[0];
            var spId = sp.GetProperty("id").GetString();
            var roles = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (sp.TryGetProperty("appRoles", out var ar))
                foreach (var r in ar.EnumerateArray())
                    if (r.TryGetProperty("id", out var rid) && r.TryGetProperty("value", out var rv) && rid.GetString() is { } k && rv.GetString() is { } v) roles[k] = v;
            using var req = await Request(HttpMethod.Get, $"{Graph}/servicePrincipals/{spId}/appRoleAssignedTo?$top=999", ct);
            using var res = await _http.SendAsync(req, ct);
            if (!res.IsSuccessStatusCode) { _log.LogWarning("the app role assignments could not be read ({Status})", (int)res.StatusCode); return null; }
            using var d = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
            var list = new List<AppRoleHolder>();
            foreach (var e in d.RootElement.GetProperty("value").EnumerateArray())
            {
                string? S(string p) => e.TryGetProperty(p, out var x) && x.ValueKind == JsonValueKind.String ? x.GetString() : null;
                if (S("principalId") is not { } pid || S("appRoleId") is not { } role || !roles.TryGetValue(role, out var value)) continue;
                list.Add(new AppRoleHolder(pid.ToLowerInvariant(), S("principalType") ?? "User", S("principalDisplayName") ?? pid, value));
            }
            return list;
        }
        catch (Exception ex) when (NotRead(ex, ct))
        {
            _log.LogWarning(ex, "the app role holders could not be read from Microsoft Graph");
            return null;
        }
    }

    /// #999: GET /applications(appId='...')?$select=web -- the redirect URIs' hosts (localhost left out). Any failure: null.
    public async Task<IReadOnlyList<string>?> SignInHostsAsync(string clientId, CancellationToken ct)
    {
        if (!Guid.TryParse(clientId, out var appId)) return null;
        try
        {
            using var req = await Request(HttpMethod.Get, $"{Graph}/applications(appId='{appId}')?$select=web", ct);
            using var res = await _http.SendAsync(req, ct);
            if (!res.IsSuccessStatusCode) { _log.LogWarning("the sign-in application could not be read ({Status})", (int)res.StatusCode); return null; }
            using var d = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
            if (!d.RootElement.TryGetProperty("web", out var web) || web.ValueKind != JsonValueKind.Object || !web.TryGetProperty("redirectUris", out var uris)) return Array.Empty<string>();
            return SignInHosts.Of(uris.EnumerateArray().Select(u => u.GetString()));
        }
        catch (Exception ex) when (NotRead(ex, ct))
        {
            _log.LogWarning(ex, "the sign-in application's addresses could not be read from Microsoft Graph");
            return null;
        }
    }


    /// An object id: GET /directoryObjects/{id}; a mail address: the user whose mail or sign-in name it is (exactly one).
    public async Task<DirectoryPerson?> FindAsync(string mailOrObjectId, CancellationToken ct)
    {
        var q = (mailOrObjectId ?? "").Trim();
        string url;
        if (SqlAccessStore.ObjectId().IsMatch(q)) url = $"{Graph}/directoryObjects/{q}?$select=id,displayName,mail,userPrincipalName";
        else if (SI.Management.Web.Departments.DepartmentPeople.IsMail(q))
        {
            var v = q.Replace("'", "''", StringComparison.Ordinal);
            url = $"{Graph}/users?$select=id,displayName,mail,userPrincipalName&$top=2&$filter=" + Uri.EscapeDataString($"mail eq '{v}' or userPrincipalName eq '{v}'");
        }
        else return null;
        try
        {
            using var req = await Request(HttpMethod.Get, url, ct);
            using var res = await _http.SendAsync(req, ct);
            if (!res.IsSuccessStatusCode) return null;
            using var d = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
            var root = d.RootElement;
            if (root.TryGetProperty("value", out var list))
            {
                if (list.GetArrayLength() != 1) return null;
                root = list[0];
            }
            string? S(string p) => root.TryGetProperty(p, out var e) && e.ValueKind == JsonValueKind.String ? e.GetString() : null;
            var odata = S("@odata.type") ?? "#microsoft.graph.user";
            var type = odata.EndsWith("group", StringComparison.OrdinalIgnoreCase) ? "group" : odata.EndsWith("user", StringComparison.OrdinalIgnoreCase) ? "user" : "";
            var id = S("id");
            if (type.Length == 0 || id is null) return null;
            return new DirectoryPerson(type, id.ToLowerInvariant(), S("displayName") ?? S("mail") ?? id, S("mail") ?? (type == "user" ? S("userPrincipalName") : null));
        }
        catch (Exception ex) when (NotRead(ex, ct))
        {
            _log.LogWarning(ex, "a person could not be looked up in Microsoft Graph");
            return null;
        }
    }

    /// <summary>
    /// #995b: GET /users?$filter=mail eq '...' or userPrincipalName eq '...' (the same standard read as <see cref="FindAsync"/>,
    /// User.ReadBasic.All -- no other right) -- members and guests; a guest's mail is the address it was invited with.
    /// Up to 3 are read so that "more than one" is told apart; <see cref="MailMatch.Judge"/> keeps only exact matches.
    /// </summary>
    public async Task<MailMatch> MatchMailAsync(string mail, CancellationToken ct)
    {
        var q = (mail ?? "").Trim();
        if (!SI.Management.Web.Departments.DepartmentPeople.IsMail(q)) return MailMatch.NotFound;
        var v = q.Replace("'", "''", StringComparison.Ordinal);
        var url = $"{Graph}/users?$select=id,displayName,mail,userPrincipalName&$top=3&$filter=" + Uri.EscapeDataString($"mail eq '{v}' or userPrincipalName eq '{v}'");
        try
        {
            using var req = await Request(HttpMethod.Get, url, ct);
            using var res = await _http.SendAsync(req, ct);
            if (!res.IsSuccessStatusCode) { _log.LogWarning("the address lookup answered {Status}", (int)res.StatusCode); return MailMatch.Unavailable; }
            using var d = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
            var found = new List<(DirectoryPerson, string?, string?)>();
            foreach (var e in d.RootElement.GetProperty("value").EnumerateArray())
            {
                string? S(string p) => e.TryGetProperty(p, out var x) && x.ValueKind == JsonValueKind.String ? x.GetString() : null;
                if (S("id") is not { } id) continue;
                var upn = S("userPrincipalName");
                found.Add((new DirectoryPerson("user", id.ToLowerInvariant(), S("displayName") ?? S("mail") ?? id, S("mail") ?? upn,
                    (upn ?? "").Contains("#EXT#", StringComparison.OrdinalIgnoreCase)), S("mail"), upn));
            }
            return MailMatch.Judge(q, found);
        }
        catch (Exception ex) when (NotRead(ex, ct))
        {
            _log.LogWarning(ex, "an address could not be looked up in Microsoft Graph");
            return MailMatch.Unavailable;
        }
    }
}

/// <summary>
/// PEOPLE-SEARCH-1 EXPAND-THEN-CONTRACT (3.1.82, Invardia 2026-12-05; the scoped review's final form):
///   * Access:GraphLookup ON at this install today -- EVERY answer comes from the web app's own Graph lookup
///     (<see cref="GraphDirectory"/>) FIRST and ONLY, exactly as 3.1.81 answered (groups, names, a person, an address, the
///     picker, the sign-in application's role holders and web addresses) -- no stale window from SecurityInsight's tables.
///     The engine's scoped read still runs and feeds only the heartbeat's completeness key (ScopedDirectory) until 3.1.83
///     removes the lookup.
///   * Lookup OFF (the default, and every new install) -- SecurityInsight's OWN tables only (<see cref="SqlGroupMembership"/>,
///     <see cref="SqlDirectoryNames"/>); an answer they cannot give stays unknown. No new right anywhere.
/// </summary>
public sealed class ScopedFirstDirectory(SqlGroupMembership groups, SqlDirectoryNames names, GraphDirectory? fallback, ILogger<ScopedFirstDirectory> log) : IGroupMembershipSource, IDirectoryNames
{
    /// Whether the web app's own Graph lookup is on at this install (Access:GraphLookup).
    public bool HasFallback => fallback is not null;
    /// A person not found was looked for in a LIVE directory (the lookup on) -- the meaning IsExternal always had.
    public bool LiveLookup => fallback is not null;
    /// As 3.1.81: the live directory with the lookup on; SecurityInsight's names (and "Search the tenant") with it off.
    public bool Enabled => fallback is not null;
    public bool CanSearch => true;
    public bool CanAskTenant => fallback is null;
    public Task<DirectoryFreshness?> FreshnessAsync(CancellationToken ct) => fallback is null ? names.FreshnessAsync(ct) : Task.FromResult<DirectoryFreshness?>(null);
    /// The engine's scoped read is asked for in both cases (it feeds the completeness key while the lookup is on).
    public Task AskSignInAppAsync(string clientId, CancellationToken ct) => names.AskSignInAppAsync(clientId, ct);

    private GraphDirectory? Live(string what)
    {
        if (fallback is not null) log.LogDebug("{What}: answered by the web app's own Graph lookup (Access:GraphLookup, removed in 3.1.83)", what);
        return fallback;
    }

    /// The group OVERAGE: lookup ON -- the live Graph answer (exactly today's behaviour: no lower role, no delayed removal);
    /// lookup OFF -- SecurityInsight's tables: a named group that is not fresh is left out, and only that one.
    public async Task<IReadOnlyList<string>?> GroupsOfAsync(string userObjectId, CancellationToken ct) =>
        Live("group membership") is { } g ? await g.GroupsOfAsync(userObjectId, ct) : await groups.GroupsOfAsync(userObjectId, ct);

    public async Task<GroupsRead?> ReadGroupsAsync(string userObjectId, CancellationToken ct) =>
        Live("group membership") is { } g ? await ((IGroupMembershipSource)g).ReadGroupsAsync(userObjectId, ct) : await groups.ReadGroupsAsync(userObjectId, ct);

    public async Task<IReadOnlyList<AppRoleHolder>?> AppRoleHoldersAsync(string clientId, CancellationToken ct) =>
        Live("the sign-in application's role holders") is { } g ? await g.AppRoleHoldersAsync(clientId, ct) : await names.AppRoleHoldersAsync(clientId, ct);

    public async Task<IReadOnlyList<string>?> SignInHostsAsync(string clientId, CancellationToken ct) =>
        Live("the sign-in application's web addresses") is { } g ? await g.SignInHostsAsync(clientId, ct) : await names.SignInHostsAsync(clientId, ct);

    public async Task<DirectorySearchAnswer> PeopleSearchAsync(string text, CancellationToken ct) =>
        Live("the people picker") is { } g ? await g.PeopleSearchAsync(text, ct) : await names.PeopleSearchAsync(text, ct);

    public async Task<IReadOnlyList<DirectoryPerson>> SearchAsync(string text, CancellationToken ct) => (await PeopleSearchAsync(text, ct)).Found;

    public async Task<(string Type, string Name)?> NameOfAsync(string objectId, CancellationToken ct) =>
        Live("a name") is { } g ? await g.NameOfAsync(objectId, ct) : (await names.NameOfStateAsync(objectId, ct)).Value;

    /// SecurityInsight's own names hold only who was read last: somebody missing there is not known to be gone.
    public async Task<bool> IsGoneAsync(string objectId, CancellationToken ct) =>
        Live("whether a person is still there") is { } g && await g.IsGoneAsync(objectId, ct);

    public async Task<DirectoryPerson?> FindAsync(string mailOrObjectId, CancellationToken ct) => (await FindWithStateAsync(mailOrObjectId, ct)).Person;

    /// The person and how the answer came (<see cref="FindState"/>): lookup ON -- Graph (found, else not-found, as 3.1.81);
    /// lookup OFF -- SecurityInsight's names' own state (found | not-found | not-read | failed): the automatic Reader says
    /// "not checked" / "not read yet" / "not found" from it.
    public async Task<(DirectoryPerson? Person, string State)> FindWithStateAsync(string mailOrObjectId, CancellationToken ct)
    {
        if (Live("a person") is { } g) { var p = await g.FindAsync(mailOrObjectId, ct); return (p, p is null ? FindState.NotFound : FindState.Found); }
        return await names.FindStateAsync(mailOrObjectId, ct);
    }

    public async Task<MailMatch> MatchMailAsync(string mail, CancellationToken ct) =>
        Live("the address lookup") is { } g ? await g.MatchMailAsync(mail, ct) : await names.MatchMailAsync(mail, ct);

    /// #1659: always SecurityInsight's own names (a display only; the Graph lookup has no UPN read and gets none).
    public Task<IReadOnlyDictionary<string, DirectorySignInName>> SignInNamesAsync(IReadOnlyCollection<string> objectIds, CancellationToken ct) =>
        names.SignInNamesAsync(objectIds, ct);
}
