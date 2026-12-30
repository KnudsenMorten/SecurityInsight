using System.Security.Claims;
using System.Text.Json;
using SI.Management.Web.Data;

namespace SI.Management.Web.Auth;

/// Is the signed-in person the one a record names?
public enum PersonMatch { Same, Other, NotProven }

/// <summary>
/// FOUR EYES: is the person who decides somebody else than the person who asked? Compared by the account's OBJECT ID, which
/// stays the same when a sign-in name changes and is never given to somebody else. A record made before the object id was
/// kept has only a name: the same name is the same person; another name proves nothing (a person can get a new sign-in name),
/// so the name is looked up among the names SecurityInsight read from the directory, and when it isn't found there the
/// answer is "not proven" -- never "somebody else".
/// </summary>
public static class RecordedPerson
{
    public static PersonMatch Compare(ClaimsPrincipal user, string? recordedObjectId, string? recordedName)
    {
        var me = (AccessClaims.ObjectId(user) ?? "").Trim();
        var them = (recordedObjectId ?? "").Trim();
        if (me.Length > 0 && them.Length > 0) return string.Equals(me, them, StringComparison.OrdinalIgnoreCase) ? PersonMatch.Same : PersonMatch.Other;
        var name = user.ChangeName().Trim();
        if (name.Length > 0 && string.Equals(name, (recordedName ?? "").Trim(), StringComparison.OrdinalIgnoreCase)) return PersonMatch.Same;
        // an account without any object id is never an Entra account (the sign-in of a test host): there only the name exists
        return me.Length == 0 && them.Length == 0 && name.Length > 0 ? PersonMatch.Other : PersonMatch.NotProven;
    }

    /// The one account each name (sign-in name or mail address) belongs to now; a name of no account, or of two, is left out.
    public const string LookupSql = """
IF OBJECT_ID(N'sidata.DirectoryName') IS NOT NULL
SELECT x.Name, MIN(x.ObjectId) AS ObjectId
FROM (SELECT w.Name, d.ObjectId FROM OPENJSON(@Names) WITH (Name nvarchar(256) '$') AS w JOIN sidata.DirectoryName AS d ON d.Kind = N'user' AND d.Upn = w.Name
      UNION
      SELECT w.Name, d.ObjectId FROM OPENJSON(@Names) WITH (Name nvarchar(256) '$') AS w JOIN sidata.DirectoryName AS d ON d.Kind = N'user' AND d.Mail = w.Name) AS x
GROUP BY x.Name
HAVING COUNT(*) = 1;
""";

    /// The object ids of recorded names (<see cref="LookupSql"/>). Not readable = none: the name then stays "not proven".
    public static async Task<IReadOnlyDictionary<string, string>> ObjectIdsAsync(ISqlExecutor sql, IEnumerable<string?> names, CancellationToken ct)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var ask = names.Select(n => (n ?? "").Trim()).Where(n => n.Length is > 0 and <= 256).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (ask.Count == 0) return map;
        try
        {
            foreach (var r in await sql.QueryAsync(LookupSql, new Dictionary<string, object?> { ["Names"] = JsonSerializer.Serialize(ask) }, ct))
                if (r.Str("Name") is { Length: > 0 } n && r.Str("ObjectId") is { Length: > 0 } id) map[n.Trim()] = id.Trim().ToLowerInvariant();
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { map.Clear(); }
        return map;
    }
}
