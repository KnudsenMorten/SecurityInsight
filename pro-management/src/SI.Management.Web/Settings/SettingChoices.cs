namespace SI.Management.Web.Settings;

/// One value a person can pick, with the words they read.
public sealed record SettingChoice(string Value, string Label);

/// <summary>
/// Framework WIZARD-1 ("every field with a known set of values ... is a searchable list, never free text -- in Settings
/// AND Get Started"): the known set of values of each setting that the catalog keeps as free text (or a free list). The
/// set lives HERE, in the web app only -- the catalog's type and rules are unchanged, so an engine never refuses a value
/// it accepted before. A setting named here gets <see cref="EditorKind.List"/> (one value, a searchable list) or
/// <see cref="EditorKind.Checks"/> (several values, a searchable set of boxes) on the Settings page and in Get Started
/// (both draw _SettingField). A stored value outside the set is kept and shown as "not one of the choices", never lost.
/// </summary>
public static class SettingChoices
{
    private static SettingChoice C(string v, string? l = null) => new(v, l ?? v);

    /// The settings with ONE value from a known set.
    private static readonly Dictionary<string, Func<IReadOnlyList<SettingChoice>>> Single = new(StringComparer.OrdinalIgnoreCase)
    {
        ["SI_Pipeline_TimeZone"] = () => TimeZones.Value,
        ["SI_Location"] = () => AzureRegions,
        ["SI_Bootstrap_Location"] = () => AzureRegions,
        ["SI_UpdateRing"] = () => new[] { C("0", "0 -- development"), C("1", "1 -- internal test"), C("2", "2 -- early release"), C("3", "3 -- broad") },
        ["SI_CVE_MinSeverity"] = () => new[] { C("Critical"), C("High", "High (and Critical)"), C("Medium", "Medium (and above)") },
        ["SI_AuthMethod"] = () => new[] { C("ManagedIdentity", "Managed identity"), C("Certificate", "Service principal with a certificate"), C("Secret", "Service principal with a client secret") },
        ["SI_RiskAnalysis_Mode"] = () => new[] { C("Summary"), C("Detailed") },
        ["SI_Trend_Grain"] = () => new[] { C("Summary", "Summary (the Risk Analysis summary results)"), C("Detailed", "Detailed (the per-asset results)") },
        ["SI_RA_StaleDeviceFilter"] = () => new[] { C("off", "Off -- no devices are filtered out"), C("lenient", "Lenient"), C("strict", "Strict") },
        ["SI_PayloadProfile"] = () => new[] { C("cmdb", "cmdb -- every collected property"), C("security", "security -- only the columns the schema declares") },
        ["SI_RA_SourceFirstSeen"] = () => new[] { C("on", "On"), C("off", "Off") },
        ["WebAppAlwaysOn"] = () => new[] { C("true", "Around the clock (one replica always)"), C("false", "Starts when someone opens it") },
        ["SI_SPN_CertStoreLocation"] = () => new[] { C("LocalMachine"), C("CurrentUser") },
        ["SI_Bootstrap_SqlServiceObjective"] = () => new[] { "S1", "S2", "S3", "S4", "S6", "S7", "S9", "S12" }.Select(v => C(v)).ToList(),
        ["SI_Bootstrap_WebAppCpu"] = () => Steps(0.5m, 4m, 0.25m).Select(v => C(v, v + " CPU")).ToList(),
        ["SI_Bootstrap_WebAppMemory"] = () => Steps(1m, 8m, 0.5m).Select(v => C(v + "Gi", v + " GiB")).ToList(),
    };

    /// The settings with SEVERAL values from a known set: the set, and how the values are joined in the stored text
    /// (a catalog list = one per line; a text setting = comma separated, as its engine reads it).
    private static readonly Dictionary<string, Func<IReadOnlyList<SettingChoice>>> Multi = new(StringComparer.OrdinalIgnoreCase)
    {
        ["SI_Sinks_Azure"] = () => Sinks,
        ["SI_Sinks_Endpoint"] = () => Sinks,
        ["SI_Sinks_Identity"] = () => Sinks,
        ["SI_Sinks_PublicIp"] = () => Sinks,
        ["SI_Pro_CmdbSql_Kinds"] = () => new[] { C("endpoint", "endpoint -- devices"), C("azure", "azure -- Azure resources"), C("publicip", "publicip -- public IP addresses") },
        ["SI_DataOut_Outputs"] = () => SI.Management.Core.ProData.OutputMapRules.Catalog.Select(e => C(e.Output, e.Label)).ToList(),
        ["SI_Endpoint_PrivilegedLogon_LogonTypes"] = () => new[]
        {
            C("Interactive"), C("RemoteInteractive", "RemoteInteractive (Remote Desktop)"), C("CachedInteractive"), C("CachedRemoteInteractive"),
            C("Unlock"), C("CachedUnlock"), C("Network"), C("Batch"), C("Service"), C("NetworkCleartext"), C("NewCredentials"),
        },
    };

    private static readonly IReadOnlyList<SettingChoice> Sinks = new[] { C("LA", "Log Analytics"), C("JSON"), C("Excel") };

    /// The known set of a one-value setting, else null.
    public static IReadOnlyList<SettingChoice>? SingleOf(CatalogSetting s) =>
        s.Type is "text" or "int" or "number" && !s.Secret && Single.TryGetValue(s.Name, out var f) ? f() : null;

    /// The known set of a several-values setting, else null.
    public static IReadOnlyList<SettingChoice>? MultiOf(CatalogSetting s) =>
        s.Type is "list" or "text" && !s.Secret && Multi.TryGetValue(s.Name, out var f) ? f() : null;

    /// Every time zone, as the pipeline's time zone field lists them (also the Jobs page's pipeline schedule).
    public static IReadOnlyList<SettingChoice> TimeZoneChoices => TimeZones.Value;

    /// Every setting this class gives a known set (for the tests and the docs).
    public static IEnumerable<string> Names => Single.Keys.Concat(Multi.Keys);

    /// The choices of a field: its known set, or for a plain enum the catalog's own values.
    public static IReadOnlyList<SettingChoice> Of(CatalogSetting s) =>
        SingleOf(s) ?? MultiOf(s) ?? (s.Values ?? Array.Empty<string>()).Select(v => new SettingChoice(v, s.ChoiceLabel(v))).ToList();

    /// True when the value is one of the choices (case ignored, as the engines read them).
    public static bool Known(IReadOnlyList<SettingChoice> choices, string? value) =>
        !string.IsNullOrWhiteSpace(value) && choices.Any(c => string.Equals(c.Value, value.Trim(), StringComparison.OrdinalIgnoreCase));

    /// The values a several-values field holds now: a list's items, or a text setting's comma separated parts.
    public static IReadOnlyList<string> ItemsOf(CatalogSetting s, string? valueJson, string text) =>
        s.Type == "list" ? SettingsLayout.Items(valueJson)
        : text.Split(new[] { ',', ';', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    /// How a several-values field joins its values into the one form value the save reads.
    public static string Separator(CatalogSetting s) => s.Type == "list" ? "newline" : "comma";

    private static IEnumerable<string> Steps(decimal from, decimal to, decimal step)
    {
        for (var v = from; v <= to; v += step) yield return v.ToString("0.##", System.Globalization.CultureInfo.InvariantCulture);
    }

    /// The time zones this host knows, as IANA ids (what the pipeline's start time is read in; a Windows id is turned into
    /// its IANA id), UTC first, then A-Z.
    private static readonly Lazy<IReadOnlyList<SettingChoice>> TimeZones = new(() =>
    {
        var seen = new Dictionary<string, SettingChoice>(StringComparer.OrdinalIgnoreCase);
        foreach (var z in TimeZoneInfo.GetSystemTimeZones())
        {
            var id = z.HasIanaId ? z.Id : TimeZoneInfo.TryConvertWindowsIdToIanaId(z.Id, out var iana) ? iana : z.Id;
            if (!seen.ContainsKey(id)) seen[id] = new SettingChoice(id, id + " -- " + z.DisplayName);
        }
        if (!seen.ContainsKey("UTC")) seen["UTC"] = new SettingChoice("UTC", "UTC -- Coordinated Universal Time");
        return seen.Values.OrderBy(c => c.Value == "UTC" ? 0 : 1).ThenBy(c => c.Value, StringComparer.Ordinal).ToList();
    });

    /// The Azure public regions (the name Azure uses, then the words people read).
    private static readonly IReadOnlyList<SettingChoice> AzureRegions = new (string Id, string Name)[]
    {
        ("australiacentral", "Australia Central"), ("australiacentral2", "Australia Central 2"), ("australiaeast", "Australia East"),
        ("australiasoutheast", "Australia Southeast"), ("austriaeast", "Austria East"), ("belgiumcentral", "Belgium Central"),
        ("brazilsouth", "Brazil South"), ("brazilsoutheast", "Brazil Southeast"), ("canadacentral", "Canada Central"),
        ("canadaeast", "Canada East"), ("centralindia", "Central India"), ("centralus", "Central US"), ("chilecentral", "Chile Central"),
        ("denmarkeast", "Denmark East"), ("eastasia", "East Asia"), ("eastus", "East US"), ("eastus2", "East US 2"),
        ("francecentral", "France Central"), ("francesouth", "France South"), ("germanynorth", "Germany North"),
        ("germanywestcentral", "Germany West Central"), ("indonesiacentral", "Indonesia Central"), ("israelcentral", "Israel Central"),
        ("italynorth", "Italy North"), ("japaneast", "Japan East"), ("japanwest", "Japan West"), ("koreacentral", "Korea Central"),
        ("koreasouth", "Korea South"), ("malaysiawest", "Malaysia West"), ("mexicocentral", "Mexico Central"),
        ("newzealandnorth", "New Zealand North"), ("northcentralus", "North Central US"), ("northeurope", "North Europe"),
        ("norwayeast", "Norway East"), ("norwaywest", "Norway West"), ("polandcentral", "Poland Central"), ("qatarcentral", "Qatar Central"),
        ("southafricanorth", "South Africa North"), ("southafricawest", "South Africa West"), ("southcentralus", "South Central US"),
        ("southeastasia", "Southeast Asia"), ("southindia", "South India"), ("spaincentral", "Spain Central"), ("swedencentral", "Sweden Central"),
        ("switzerlandnorth", "Switzerland North"), ("switzerlandwest", "Switzerland West"), ("uaecentral", "UAE Central"), ("uaenorth", "UAE North"),
        ("uksouth", "UK South"), ("ukwest", "UK West"), ("westcentralus", "West Central US"), ("westeurope", "West Europe"),
        ("westindia", "West India"), ("westus", "West US"), ("westus2", "West US 2"), ("westus3", "West US 3"),
    }.Select(r => new SettingChoice(r.Id, r.Name + " (" + r.Id + ")")).ToList();
}
