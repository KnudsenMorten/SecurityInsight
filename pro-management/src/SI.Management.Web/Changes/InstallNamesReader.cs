using System.Text.Json;
using System.Text.RegularExpressions;
using SI.Management.Web.Data;

namespace SI.Management.Web.Changes;

/// <summary>
/// The names of THIS install's own parts by role, as the install RECORDED them (#1755, framework NAMING-PROGRAMME-1):
/// cfg.InstallState 'InstallNames', compact JSON { web, mcp, updater, templates, webIdentity, mcpIdentity, updaterIdentity,
/// taggingIdentity, recordedUtc } (engine\_shared\SI-InstallNames.ps1). The updater adds each identity the role's own app or
/// job signs in as (fill only); an identity move changes one. The web app only reads it, so a command it shows names the
/// install's REAL identity -- never a shipped default of an earlier release. A value that is not a resource name is dropped.
/// </summary>
public sealed record InstallNames(string? Web, string? Mcp, string? Updater, string? WebIdentity, string? McpIdentity, string? UpdaterIdentity, string? TaggingIdentity);

public sealed class InstallNamesReader
{
    public const string Sql = """
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'InstallNames';
""";

    // the same rule as Test-SIInstallNameValue: an Azure resource name, 2-90 letters, digits, '-', '_', '.'
    private static readonly Regex Name = new(@"^[A-Za-z0-9][A-Za-z0-9._-]{1,89}$", RegexOptions.CultureInvariant);

    private readonly ISqlExecutor _sql;
    public InstallNamesReader(ISqlExecutor sql) => _sql = sql;

    /// null = nothing recorded (or not readable as the record).
    public async Task<InstallNames?> ReadAsync(CancellationToken ct)
    {
        var rows = await _sql.QueryAsync(Sql, new Dictionary<string, object?>(), ct);
        var row = rows.FirstOrDefault(r => r.ContainsKey("Value"));
        return row is null ? null : Parse(row.Str("Value"));
    }

    public static InstallNames? Parse(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var o = doc.RootElement;
            if (o.ValueKind != JsonValueKind.Object) return null;
            string? S(string n) => o.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String && v.GetString() is { } s && Name.IsMatch(s.Trim()) ? s.Trim() : null;
            return new InstallNames(S("web"), S("mcp"), S("updater"), S("webIdentity"), S("mcpIdentity"), S("updaterIdentity"), S("taggingIdentity"));
        }
        catch (JsonException) { return null; }
    }
}
