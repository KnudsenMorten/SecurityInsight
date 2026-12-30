using Microsoft.Extensions.Options;
using SI.Management.Core;
using SI.Management.Web.Changes;
using SI.Management.Web.ChangeJournal;
using SI.Management.Web.GetStarted;
using SI.Management.Web.Pages;
using SI.Management.Web.Settings;

namespace SI.Management.Web.EnvReport;

/// <summary>
/// Reads the environment report's facts NOW, each part on its own (one that cannot be read says so; the others still
/// show): Get Started's facts (licence, access, mail, the engines' runs and permission self-checks, ring, settings,
/// connectors -- the same reads its steps make), the header facts (tenant, environment, ring), the Azure resource group
/// as the updater last read it (SI #1268: from the Pro database, with its age -- the web app never calls ARM for it), the
/// permission list, the settings catalog and the configuration commits.
/// </summary>
public sealed class EnvironmentReportService(GetStartedService getStarted, HeaderContext header, InstallTenantReader tenant, IAzureFactsReader azure,
    SettingsCatalog catalog, IConfigJournalStore journal, IOptions<EstateOptions> estate, IConfiguration config, TimeProvider clock, ILogger<EnvironmentReportService> log)
{
    public async Task<EnvironmentReport> BuildAsync(CancellationToken ct)
    {
        var now = clock.GetUtcNow().UtcDateTime;
        GetStartedResult? gs = null;
        try { gs = await getStarted.EvaluateAsync(fresh: false, ct); } catch (Exception ex) when (ex is not OperationCanceledException) { log.LogWarning(ex, "system documentation: Get Started facts"); }
        var f = gs?.Facts;
        HeaderInfo? h = null;
        try { h = await header.ReadAsync(ct); } catch (Exception ex) when (ex is not OperationCanceledException) { log.LogWarning(ex, "system documentation: header"); }
        // the page shows what it has; in the file a missing part would read as "there is none", so then there is no file
        var unread = (f is null ? ["setup steps, the settings and the licence"] : new[] { ("settings", "settings"), ("licence", "licence"), ("mail", "mail sender"), ("runs", "permissions of the jobs") }
            .Where(x => !f.Read(x.Item1) && (x.Item1 != "runs" || !string.IsNullOrWhiteSpace(estate.Value.WorkspaceId))).Select(x => x.Item2)).Concat(h is null ? ["name of this installation"] : Array.Empty<string>()).ToList();
        if (unread.Count > 0) SI.Management.Web.Data.ExportSession.CouldNotRead("The " + string.Join(", the ", unread) + " could not be read.");
        InstallTenant? t = null;
        try { t = await tenant.ReadAsync(ct); } catch (Exception ex) when (ex is not OperationCanceledException) { log.LogInformation(ex, "system documentation: tenant"); }
        AzureFacts az;
        try { az = await azure.ReadAsync(ct); } catch (Exception ex) when (ex is not OperationCanceledException) { log.LogWarning(ex, "system documentation: Azure"); az = AzureFacts.NotConfigured with { Error = "the Azure part could not be read: " + ViewerError.Text(ex) }; }
        IReadOnlyList<ConfigCommit> commits = Array.Empty<ConfigCommit>();
        string? changesNote = null;
        try
        {
            if (await journal.ExistsAsync(ct)) commits = (await journal.CommitsAsync(null, null, null, 0, 25, ct)).Rows;
            else changesNote = "the change journal is not in this database yet";
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { log.LogWarning(ex, "system documentation: commits"); changesNote = "the configuration commits could not be read: " + ViewerError.Text(ex); }

        var settings = f?.Settings ?? Array.Empty<SettingRow>();
        var licence = f?.Licence;
        // DOC-RIGHTS-1: the document shows only the rights the identities HOLD; a missing / unread right is Get Started's
        // (Permissions), where it is fixed -- never a row or a finding here
        var perms = EnvironmentReportBuilder.DocumentPermissions(PermissionCatalog.Default is { } pc
            ? EnvironmentReportBuilder.Permissions(pc, f?.Permissions ?? Array.Empty<EnginePermissions>(), settings)
            : Array.Empty<PermissionLine>());
        az = DeclaredRoles(az);
        var summary = new ReportSummary(
            licence?.Customer ?? h?.Tenant ?? "not recorded", h?.Tenant ?? t?.Name ?? "not recorded", h?.TenantId ?? t?.TenantId, "SecurityInsight Pro",
            LicenceDimension.TextOrBeingChecked(licence, now), licence is null ? "no licence recorded" : InstalledLicence.Describe(licence.StateOn(now)).Text + (licence.ValidTo is { } to ? " (until " + InstalledLicence.Day(to) + ")" : ""),
            AppInfo.Version, h?.Ring, h?.Environment ?? "not named", t?.SetAt,
            gs is null ? "not read" : gs.Ready ? "every required setup step is done" : $"{gs.OpenRequired} required setup step(s) open",
            gs?.Done ?? 0, gs?.Total ?? 0, gs?.OpenRequired ?? 0);
        var identities = Identities(az, f, config["AzureAd:ClientId"]);
        var features = EnvironmentReportBuilder.Features(catalog, settings);
        var flows = EnvironmentReportBuilder.Flows(f, estate.Value.WorkspaceId, !string.IsNullOrWhiteSpace(estate.Value.SqlServer), settings);
        var findings = EnvironmentReportBuilder.Findings(perms, az, gs, now);
        return new EnvironmentReport(now, summary, az, identities, perms, features, flows, commits, changesNote, findings);
    }

    /// PURE. DOC-RIGHTS-1: SecurityInsight's OWN identities only -- the managed identities the rights list declares (by name,
    /// <see cref="DeclaredIdentities"/>), the web app's sign-in app registration and the mail sender. A system-assigned
    /// identity, an identity of another product, an operator's or a person's account is never printed, even when it holds a
    /// role on the install's resource group.
    public static IReadOnlyList<ReportIdentity> Identities(AzureFacts az, GetStartedFacts? f, string? webClientId)
    {
        var list = new List<ReportIdentity>();
        foreach (var r in DeclaredManagedIdentities(az))
        {
            var users = az.Resources.Where(x => x.UserAssigned?.Contains(r.Name, StringComparer.OrdinalIgnoreCase) == true).Select(x => x.Name).ToList();
            list.Add(new ReportIdentity(r.Name, r.PrincipalId ?? r.ClientId, "managed identity (user-assigned)", users.Count == 0 ? "not attached to a resource of this group" : "used by " + string.Join(", ", users)));
        }
        if (!string.IsNullOrWhiteSpace(webClientId)) list.Add(new ReportIdentity("web app sign-in", webClientId, "app registration", "Entra sign-in to this web app; its app roles are the web app's roles"));
        if (f?.Mail is { } m && m.Mode.IsSharedMailbox && !string.IsNullOrWhiteSpace(m.From))
            list.Add(new ReportIdentity(m.From!, m.Identity, "mail sender (shared mailbox)", "every SecurityInsight mail is sent as this mailbox"));
        return list;
    }

    /// PURE. The install's user-assigned identities whose names the rights list declares.
    public static IEnumerable<AzureResource> DeclaredManagedIdentities(AzureFacts az) =>
        az.Resources.Where(r => r.Type.Equals("Microsoft.ManagedIdentity/userAssignedIdentities", StringComparison.OrdinalIgnoreCase) && DeclaredIdentities.IsDeclared(r.Name));

    /// PURE. DOC-RIGHTS-1: the Azure role assignments the document shows -- only those of a declared identity (by its principal
    /// id); a foreign principal's assignment is left out.
    public static AzureFacts DeclaredRoles(AzureFacts az)
    {
        var ids = new HashSet<string>(DeclaredManagedIdentities(az).Where(r => !string.IsNullOrWhiteSpace(r.PrincipalId)).Select(r => r.PrincipalId!), StringComparer.OrdinalIgnoreCase);
        return az with { Roles = az.Roles.Where(ra => ids.Contains(ra.PrincipalId)).ToList() };
    }
}
