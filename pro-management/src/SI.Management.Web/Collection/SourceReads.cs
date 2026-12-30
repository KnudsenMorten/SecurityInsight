using System.Text.Json;
using SI.Management.Web.Data;

namespace SI.Management.Web.Collection;

/// <summary>
/// What the newest collection of one engine says about its sources: which product the tenant has no licence for, and what could
/// not be read. Written by the engine at every collection (cfg.InstallState 'SourceReads:&lt;engine&gt;', engine\_shared\SI-SourceStreak.ps1).
/// Three different things on every page: read whole / not in this tenant / not read. No row = no statement (nothing is claimed).
/// </summary>
public sealed record SourceReads(string Engine, IReadOnlyList<string> NotInTenant, IReadOnlyList<string> NotRead)
{
    public const string Sql = """
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
SELECT N'reads' AS K, SUBSTRING(Name, 13, 40) AS Name, Value AS Txt FROM cfg.InstallState WHERE Name LIKE N'SourceReads:%';
""";

    /// Null for a row that is not one, or that can not be understood.
    public static SourceReads? Of(SqlRow row)
    {
        if (row.Str("K") != "reads" || row.Str("Name") is not { Length: > 0 } engine || row.Str("Txt") is not { Length: > 0 } json) return null;
        try
        {
            using var d = JsonDocument.Parse(json);
            var absent = d.RootElement.TryGetProperty("notInTenant", out var a) && a.ValueKind == JsonValueKind.Object
                ? a.EnumerateObject().Select(p => p.Value.GetString() ?? "").Where(x => x.Length > 0).Distinct(StringComparer.Ordinal).ToList() : [];
            var notRead = d.RootElement.TryGetProperty("notRead", out var n) && n.ValueKind == JsonValueKind.Array
                ? n.EnumerateArray().Select(x => Label(x.GetString() ?? "")).Where(x => x.Length > 0).Distinct(StringComparer.Ordinal).ToList() : [];
            return new SourceReads(engine, absent, notRead);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException) { return null; }
    }

    public static IReadOnlyList<SourceReads> All(IEnumerable<SqlRow> rows) => rows.Select(Of).OfType<SourceReads>().ToList();
    public static SourceReads? For(IEnumerable<SourceReads> all, string engine) => all.FirstOrDefault(r => r.Engine.Equals(engine, StringComparison.OrdinalIgnoreCase));

    /// A source by the name a reader knows.
    public static string Label(string source) => source switch
    {
        "MDE" => "Microsoft Defender for Endpoint", "EndpointEG" or "ExposureGraph" or "ExposureGraphPeople" or "AdComputersEG" => "Microsoft Security Exposure Management",
        "Entra" => "the devices in Entra ID", "EntraUsers" => "the users in Entra ID", "EntraServicePrincipals" => "the apps in Entra ID",
        "ARG" or "AzureResources" => "the resources in Azure", "Shodan" => "Shodan", _ => source,
    };

    public string? NotInTenantText => NotInTenant.Count == 0 ? null
        : "Not in this tenant: " + string.Join(", ", NotInTenant) + ". There is no licence for it, so there is nothing to read. This is not a fault.";
    public string? NotReadText => NotRead.Count == 0 ? null
        : "Not read, or not completely: " + string.Join(", ", NotRead) + ". What is missing there is not known. The log of the job says why; missing permissions are under Get Started.";
}
