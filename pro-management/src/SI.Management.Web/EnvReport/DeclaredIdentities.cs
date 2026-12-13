using System.Text.RegularExpressions;

namespace SI.Management.Web.EnvReport;

/// <summary>
/// Framework DOC-RIGHTS-1: the System Documentation shows ONLY SecurityInsight's own identities -- the ones the approved rights
/// list declares (setup\_shared\si-identity-rights.json: each role's standard name id-si-&lt;role&gt; and its earlier names) --
/// never an operator, automation or admin account, another product's identity or a person, even when it holds a role on the
/// install's resource group. The names are written here because the web image carries no setup files;
/// DocRightsTests fails when they differ from the list.
/// </summary>
public static class DeclaredIdentities
{
    /// Each role's standard name, as the list writes it.
    public static readonly IReadOnlyList<string> StandardNames =
    [
        "id-si-engine", "id-si-web", "id-si-mcp", "id-si-updater", "id-si-tagging", "id-si-dbinit", "id-si-sql", "id-si-keys",
        "id-si-image-patch", "id-si-watch", "id-si-support-read",
    ];

    /// The earlier names the list keeps for its roles (an install before the identity move still runs as one of them).
    public static readonly IReadOnlyList<string> OldNames =
    [
        "id-si-prod-pro-ca", "id-si-r1-pro-ca", "id-si-prod-community-ca", "uami-securityinsight", "uami-si-management", "uami-si-mcp",
        "uami-si-updater", "uami-securityinsight-tagging",
    ];

    /// The earlier names the list gives as a pattern (id-si-&lt;ring&gt;-&lt;edition&gt;-&lt;hosting&gt;).
    public static readonly IReadOnlyList<string> OldNamePatterns = [@"^id-si-(r0|r1|r2|prod)-(community|pro)-(ca|vm)$"];

    /// PURE. Whether a managed identity's name is one of SecurityInsight's declared identities.
    public static bool IsDeclared(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return false;
        var n = name.Trim();
        return StandardNames.Contains(n, StringComparer.OrdinalIgnoreCase)
            || OldNames.Contains(n, StringComparer.OrdinalIgnoreCase)
            || OldNamePatterns.Any(p => Regex.IsMatch(n, p, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1)));
    }
}
