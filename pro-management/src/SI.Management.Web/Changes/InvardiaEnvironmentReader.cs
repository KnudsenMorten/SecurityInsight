using System.Text.Json;
using SI.Management.Web.Data;

namespace SI.Management.Web.Changes;

/// <summary>
/// #1569 (framework ENV-NAME-MASTER, owner 2026-10-11): Invardia is the master of the environment's name. The heartbeat job
/// reads it from Invardia with the install key (GET /api/enrollments/environment, engine\_shared\SI-InvardiaEnvironment.ps1)
/// and keeps the LAST GOOD answer in cfg.InstallState 'InvardiaEnvironment' = { name, id, kind, handle, tenantId, displayName,
/// readUtc } -- a failed read never blanks it, and an install without an install key never has the row (its own configured
/// name then stays). The header shows displayName, else name. Names are never keys: this value is only ever SHOWN.
/// </summary>
public sealed record InvardiaEnvironment(string Name, string? Handle, DateTime? ReadUtc);

public sealed class InvardiaEnvironmentReader
{
    public const string Sql = """
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'InvardiaEnvironment';
""";

    /// The longest name shown (the heartbeat keeps at most 200 characters).
    public const int NameMax = 200;

    private readonly ISqlExecutor _sql;
    public InvardiaEnvironmentReader(ISqlExecutor sql) => _sql = sql;

    /// null = nothing kept (no install key, or Invardia never answered).
    public async Task<InvardiaEnvironment?> ReadAsync(CancellationToken ct)
    {
        var rows = await _sql.QueryAsync(Sql, new Dictionary<string, object?>(), ct);
        var row = rows.FirstOrDefault(r => r.ContainsKey("Value"));
        return row is null ? null : Parse(row.Str("Value"));
    }

    /// The kept value: displayName, else name; null when neither is a usable name.
    public static InvardiaEnvironment? Parse(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var o = doc.RootElement;
            if (o.ValueKind != JsonValueKind.Object) return null;
            static string? S(JsonElement e, string n) => e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String && v.GetString() is { } s && s.Trim().Length > 0 ? s.Trim() : null;
            var name = S(o, "displayName") ?? S(o, "name");
            if (name is null || name.Any(char.IsControl)) return null;
            if (name.Length > NameMax) name = name[..NameMax];
            DateTime? at = DateTime.TryParse(S(o, "readUtc"), System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out var d) ? d : null;
            return new InvardiaEnvironment(name, S(o, "handle"), at);
        }
        catch (JsonException) { return null; }
    }
}
