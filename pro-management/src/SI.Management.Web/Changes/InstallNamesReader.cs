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

    /// DATA-SI3-043: where the install's parts are, from the same record (InstallTopologyReader). null = nothing recorded.
    public Task<InstallTopology?> ReadTopologyAsync(CancellationToken ct) => InstallTopologyReader.ReadAsync(_sql, ct);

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

/// <summary>
/// DATA-SI3-043 (framework DATA-IN-SQL-1 point 1: an app setting holds only a bootstrap pointer): WHERE this install's parts
/// are, from the same install record (cfg.InstallState 'InstallNames': jobsSubscriptionId, jobsResourceGroup, storageAccount,
/// workspaceResourceId, ... -- engine\_shared\SI-InstallNames.ps1 Get-SIInstallTopologyKeys; written only by setup and the
/// updater). The web app's one reader of it: the header's resource group and the default pipeline's start time and zone
/// (the settings SI_Pipeline_StartTime / SI_Pipeline_TimeZone in cfg.Setting) -- never an app setting.
/// </summary>
public sealed record InstallTopology(string? JobsSubscriptionId, string? JobsResourceGroup, string? StorageAccount, string? WorkspaceResourceId);

public static class InstallTopologyReader
{
    public const string PipelineSql = """
IF OBJECT_ID(N'cfg.Setting') IS NOT NULL SELECT Name, ValueJson FROM cfg.Setting WHERE Scope = N'solution' AND Name IN (N'SI_Pipeline_StartTime', N'SI_Pipeline_TimeZone');
""";

    // a value of the record: 1-400 characters with no control character (a resource id carries '/')
    private static string? Clean(string? s) => s is { } v && v.Trim() is { Length: > 0 and <= 400 } t && !t.Any(char.IsControl) ? t : null;

    // 3.1.115 release review B-S1: THE FORMAT of every key (Azure's naming rules; the same as engine\_shared\SI-InstallNames.ps1
    // $script:SIInstallTopologyRules) -- a value that does not fit is not known (null), so it never reaches an ARM path
    private const string GuidRx = "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}";
    private const string Rg = @"[-\w.()]{0,89}[-\w()]";
    private static readonly Regex SubscriptionRule = new("^" + GuidRx + @"\z", RegexOptions.CultureInvariant);
    private static readonly Regex ResourceGroupRule = new("^" + Rg + @"\z", RegexOptions.CultureInvariant);
    private static readonly Regex StorageRule = new(@"^[a-z0-9]{3,24}\z", RegexOptions.CultureInvariant);
    private static readonly Regex WorkspaceRule = new("^/subscriptions/" + GuidRx + "/resourceGroups/" + Rg + @"/providers/Microsoft\.OperationalInsights/workspaces/[a-z0-9][a-z0-9-]{2,61}[a-z0-9]\z",
                                                      RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

    /// PURE. The value when it fits -rule, else null.
    public static string? Checked(string? value, Regex rule) => Clean(value) is { } t && rule.IsMatch(t) ? t : null;

    /// null = nothing recorded (or not readable as the record).
    public static async Task<InstallTopology?> ReadAsync(ISqlExecutor sql, CancellationToken ct)
    {
        var rows = await sql.QueryAsync(InstallNamesReader.Sql, new Dictionary<string, object?>(), ct);
        var row = rows.FirstOrDefault(r => r.ContainsKey("Value"));
        return row is null ? null : Parse(row.Str("Value"));
    }

    public static InstallTopology? Parse(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var o = doc.RootElement;
            if (o.ValueKind != JsonValueKind.Object) return null;
            string? S(string n, Regex rule) => o.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? Checked(v.GetString(), rule) : null;
            return new InstallTopology(S("jobsSubscriptionId", SubscriptionRule), S("jobsResourceGroup", ResourceGroupRule), S("storageAccount", StorageRule), S("workspaceResourceId", WorkspaceRule));
        }
        catch (JsonException) { return null; }
    }

    /// The default pipeline's start time and time zone as the install's settings hold them (null = not set / not readable).
    public static async Task<(string? StartTime, string? TimeZone)> PipelineStartAsync(ISqlExecutor sql, CancellationToken ct)
    {
        try
        {
            var rows = await sql.QueryAsync(PipelineSql, new Dictionary<string, object?>(), ct);
            string? V(string name)
            {
                var r = rows.FirstOrDefault(x => x.ContainsKey("Name") && string.Equals(x.Str("Name"), name, StringComparison.OrdinalIgnoreCase));
                return JsonText(r?.Str("ValueJson"));
            }
            return (V("SI_Pipeline_StartTime"), V("SI_Pipeline_TimeZone"));
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { return (null, null); }
    }

    /// PURE. A setting's ValueJson as text: a JSON string's value, else null.
    public static string? JsonText(string? valueJson)
    {
        if (string.IsNullOrWhiteSpace(valueJson)) return null;
        try
        {
            using var d = JsonDocument.Parse(valueJson);
            return d.RootElement.ValueKind == JsonValueKind.String ? Clean(d.RootElement.GetString()) : null;
        }
        catch (JsonException) { return null; }
    }
}
