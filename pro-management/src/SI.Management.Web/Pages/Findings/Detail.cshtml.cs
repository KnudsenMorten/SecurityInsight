using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SI.Management.Core.ProData;
using SI.Management.Web.Auth;
using SI.Management.Web.Changes;
using SI.Management.Web.Export;

namespace SI.Management.Web.Pages.Findings;

/// One finding: every field, its detail JSON rendered as a readable list, the asset's identifiers, the exemptions that
/// cover it -- and (Admin) the form that STAGES an exemption for it.
public sealed class DetailModel : PageModel
{
    private readonly IProDataQueries _q;
    private readonly ExemptionRepository _exemptions;
    private readonly ChangeService _changes;
    private readonly ILogger<DetailModel> _log;

    public DetailModel(IProDataQueries q, ExemptionRepository exemptions, ChangeService changes, ILogger<DetailModel> log)
    { _q = q; _exemptions = exemptions; _changes = changes; _log = log; }

    [BindProperty(SupportsGet = true)] public string? C { get; set; }
    [BindProperty(SupportsGet = true)] public string? Id { get; set; }

    public FindingDetail? Detail { get; private set; }
    public IReadOnlyList<(string Key, string Value)> Fields { get; private set; } = Array.Empty<(string, string)>();
    public IReadOnlyList<ExemptionRow> Covering { get; private set; } = Array.Empty<ExemptionRow>();
    public string? Query { get; private set; }
    public string? Error { get; private set; }
    public IReadOnlyList<string> Problems { get; private set; } = Array.Empty<string>();

    [BindProperty] public string ExemptScope { get; set; } = ExemptionRepository.ScopeFinding;
    [BindProperty] public string? ExemptReason { get; set; }
    [BindProperty] public DateTime? ExemptUntil { get; set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct)) return Error is null ? NotFound() : Page();
        await LoadTasksAsync(Detail!.Finding, ct);
        return Page();
    }

    // ---- owner 2026-11-18: a finding leads to its task(s) and to its asset --------------------------------------------------

    /// The person's view is limited to some rows (departments, or a role's visibility).
    public bool Limited { get; private set; }
    /// What a limited person may see (null = everything).
    private RowVisibility? _scope;

    /// The remediation task(s) this finding belongs to (null = not read).
    public SI.Management.Web.Pages.Remediations.AssetTasksView? Tasks { get; private set; }

    /// The asset page of the finding's asset -- its linked objects and identifiers, its tasks and findings -- for a person who
    /// sees everything (the asset page is not limited to departments, so a limited person is not offered it); null = none.
    public string? AssetHref(FindingRow f) => Limited || string.IsNullOrWhiteSpace(f.AssetKey) ? null
        : "/Collection/Asset?c=" + Uri.EscapeDataString(f.CollectionId) + "&key=" + Uri.EscapeDataString(f.AssetKey);

    private async Task LoadTasksAsync(FindingRow f, CancellationToken ct)
    {
        if (HttpContext?.RequestServices.GetService<ICollectionViews>() is not { } views) return;
        var here = "/Findings/Detail?c=" + Uri.EscapeDataString(f.CollectionId) + "&id=" + Uri.EscapeDataString(f.FindingId);
        // a limited person: the task's link to this finding must be one they may see (Task findings' own rule)
        Tasks = await SI.Management.Web.Pages.Remediations.AssetTasks.OfFindingAsync(views, f.CollectionId, f.FindingId, _scope,
            SI.Management.Web.Pages.Remediations.AssetTasks.PageOf(Request.Query[SI.Management.Web.Pages.Remediations.AssetTasks.PageParameter]),
            n => here + "&" + SI.Management.Web.Pages.Remediations.AssetTasks.PageParameter + "=" + n.ToString(System.Globalization.CultureInfo.InvariantCulture) + "#h-tasks-finding", _log, ct);
        Tasks = Tasks with { AssetHref = Limited ? null : key => "/Collection/Asset?c=" + Uri.EscapeDataString(f.CollectionId) + "&key=" + Uri.EscapeDataString(key) };
    }

    private async Task<bool> LoadAsync(CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(Id)) return false;
        try
        {
            // #264: one finding is always shown -- exempted or not -- with its mark when the database carries it
            var schema = HttpContext?.RequestServices.GetService<SI.Management.Web.Exemptions.IExemptedSchema>();
            var ready = schema is not null && await schema.ReadyAsync(ct);
            SI.Management.Core.QueryResult<FindingDetail?> r;
            using (SI.Management.Core.ProData.Exempted.Use(ready ? SI.Management.Core.ProData.ExemptedScope.IncludeAll : null)) r = await _q.FindingAsync(C, Id, ct);
            Query = r.Query;
            Detail = r.Data;
            if (Detail is null) return false;
            // #990: a person whose view is limited to some departments opens only a finding of one of them -- any other
            // finding is "not found" (404: the page never says it exists), on the page, its export and its exempt post
            if (!await SeesAsync(Detail.Finding, ct)) { Detail = null; Query = null; return false; }
            // the run line says when THIS finding's report is from an earlier run
            SI.Management.Web.Collection.ReportAgeView.Shows(HttpContext, Detail.Finding.CollectionId, Detail.Finding.ReportName);
            Fields = Flatten(Detail.DetailJson);
            try
            {
                var f = Detail.Finding;
                Covering = (await _exemptions.ActiveAsync(f.AssetKey, 500, ct)).Rows
                    .Where(e => ExemptionRepository.Covers(e, f.AssetKey, f.ReportName, f.ConfigurationId, f.Cve)).ToList();
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { _log.LogWarning(ex, "exemptions could not be read"); SI.Management.Web.Data.ExportSession.CouldNotRead("The exemptions of this finding could not be read from the Pro database: " + ViewerError.Text(ex)); }
            await LoadGovernanceAsync(Detail.Finding, ct);
            await LoadLinksAsync(Detail.Finding, ct);
            return true;
        }
        catch (ArgumentException ex) { Error = ViewerError.Text(ex); return false; }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log.LogError(ex, "reading a finding failed");
            Error = "The finding could not be read: " + ViewerError.Text(ex);
            SI.Management.Web.Data.ExportSession.CouldNotRead(Error);
            return false;
        }
    }

    /// <summary>
    /// #990: may the signed-in person see this finding? Everyone whose view is not limited: yes. A person limited to some
    /// departments: only when the finding's department (the one the data sync stamped, read from the governance store) is
    /// one of theirs. FAIL CLOSED: no resolver, no governance store, no department or an unreadable one = not seen.
    /// </summary>
    private async Task<bool> SeesAsync(FindingRow f, CancellationToken ct)
    {
        var access = HttpContext?.RequestServices.GetService<IAccessScope>();
        // no limit on this person's view (the role framework says so -- every role on the ladder whose scopes do not limit
        // what it sees, and a one-page link, which is bound to this very finding): every finding
        Limited = false; _scope = null;
        if (access?.Visibility(User) is null) return true;
        Limited = true;
        var resolver = HttpContext?.RequestServices.GetService<SI.Management.Web.Departments.IDepartmentScopeResolver>();
        if (resolver is null) return false;
        var mine = await resolver.ResolveAsync(User, ct);
        if (mine.Unrestricted) { Limited = false; return true; }
        _scope = mine.Rows;
        if (HttpContext?.RequestServices.GetService<SI.Management.Web.Departments.GovernanceService>() is not { } gov) return false;
        try
        {
            var dept = await gov.Repository.FindingDepartmentAsync(f.CollectionId, f.FindingId, ct);
            return dept?.DepartmentId is { } d && mine.Sees(d);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log.LogWarning(ex, "the finding's department could not be read; a department-limited person does not see it");
            return false;
        }
    }

    [SI.Management.Web.Audit.Audited("exemption.finding.stage")]
    public async Task<IActionResult> OnPostExemptAsync(CancellationToken ct)
    {
        if (!User.MayChange()) return Forbid();
        if (!await LoadAsync(ct)) return Error is null ? NotFound() : Page();
        var f = Detail!.Finding;
        // role + scope (#253), server-side: a Delegated user only inside their scopes (403, nothing staged)
        var target = ChangeAccess.ForFinding(f, ExemptScope);
        var gate = HttpContext.RequestServices.GetRequiredService<IAccessScope>().Can(User, AccessAction.Exempt, target);
        if (!gate.Allowed) return AccessResults.Refused(Request, gate);
        var req = new ExemptionRequest(ExemptScope, Blank(f.ReportName), Blank(f.Cve) is null ? Blank(f.ConfigurationId) : null, Blank(f.Cve),
            ExemptScope == ExemptionRepository.ScopeIssue ? null : f.AssetKey, f.AssetName, ExemptReason ?? "",
            ExemptUntil is { } u ? DateTime.SpecifyKind(u.Date.AddDays(1).AddSeconds(-1), DateTimeKind.Utc) : null, Blank(f.SecurityDomain)) { FindingId = Id };
        var (change, why) = _changes.NewExemption(req);
        if (change is null) { Problems = why; return Page(); }
        await _changes.StageAsync(User, ChangeAccess.Stamp(change, target), ct);
        TempData["toast"] = "Staged: " + change.Title + ". Nothing is written until you review and commit.";
        return RedirectToPage(new { c = C, id = Id });
    }

    /// Excel workbook of this finding: its fields and detail, the asset's identifiers, the exemptions that cover it.
    [SI.Management.Web.Audit.Audited("data.export.download")]
    public async Task<IActionResult> OnGetXlsxAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct)) return Error is null ? NotFound() : BadRequest(Error);
        var d = Detail!;
        var f = d.Finding;
        return await ExcelExport.FileAsync("finding", f.CollectionId, (x, info) =>
        {
            info.Collection = f.CollectionId;
            info.Add("Finding", f.FindingId);
            var fields = new List<object?[]>
            {
                new object?[] { "Finding", "Title", f.Title }, new object?[] { "Finding", "Asset", f.AssetName },
                new object?[] { "Finding", "Asset kind", f.AssetKind }, new object?[] { "Finding", "Asset key", f.AssetKey },
                new object?[] { "Finding", "Asset tier", ExcelExport.Tier(f.Tier) }, new object?[] { "Finding", "Report", f.ReportName },
                new object?[] { "Finding", "Security domain", f.SecurityDomain }, new object?[] { "Finding", "CVE", ExcelExport.Blank(f.Cve) },
                new object?[] { "Finding", "Configuration", ExcelExport.Blank(f.ConfigurationId) }, new object?[] { "Finding", "Severity", f.Severity },
                new object?[] { "Finding", "Risk Score", f.RiskScore }, new object?[] { "Finding", "Collection time", f.CollectionTime },
                new object?[] { "Finding", "Collection", f.CollectionId }, new object?[] { "Finding", "Finding id", f.FindingId },
            };
            fields.AddRange(Fields.Select(kv => new object?[] { "Detail", kv.Key, kv.Value }));
            if (d.AssetPropertiesJson is { Length: > 0 } props) fields.Add(new object?[] { "Asset", "Properties (JSON)", props });
            x.Sheet(info, "Finding", new[] { "Section", "Field", "Value" }, fields);
            x.Sheet(info, "Asset identifiers", new[] { "Asset", "Identifier type", "Identifier" },
                d.Identifiers.Select(i => new object?[] { f.AssetName, i.Item1, i.Item2 }));
            x.Sheet(info, "Exemptions", new[] { "Scope", "Reason", "Report", "CVE", "Configuration", "Asset key", "Created by", "Created", "Expires" },
                Covering.Select(e => new object?[] { e.Scope, e.Reason, e.ReportName, e.Cve, e.ConfigurationId, e.AssetKey, e.CreatedBy, e.CreatedAt, e.ExpiresAt }));
            return Task.CompletedTask;
        }, ct);
    }

    private static string? Blank(string? s) => string.IsNullOrWhiteSpace(s) ? null : s;

    // ---------------------------------------------------------------- #693 the findings this one is linked with

    /// The links this finding is in (active first, then the undone ones as history); empty when there is none or the
    /// database does not record them yet.
    public IReadOnlyList<FindingLink> Links { get; private set; } = Array.Empty<FindingLink>();
    /// #1364 what else reported the same weakness on this CI (evidence on this finding, never a finding of its own).
    public IReadOnlyList<FindingEvidenceRow> Evidence { get; private set; } = Array.Empty<FindingEvidenceRow>();
    /// The CI Risk Analysis keyed this finding on (null = not recorded yet: linking is offered after the next run).
    public string? LinkOwner { get; private set; }
    [BindProperty] public string? LinkId { get; set; }
    [BindProperty] public string? UnlinkReason { get; set; }

    private async Task LoadLinksAsync(FindingRow f, CancellationToken ct)
    {
        if (HttpContext?.RequestServices.GetService(typeof(FindingLinks)) is not FindingLinks links) return;
        try
        {
            var owners = await links.OwnersAsync(f.CollectionId, new[] { f.FindingId }, ct);
            LinkOwner = owners is not null && owners.TryGetValue(f.FindingId, out var o) ? o : null;
            Links = await links.ForFindingAsync(LinkOwner, FindingLinks.KeyOf(f.ConfigurationId, f.Cve), ct);
            Evidence = await links.EvidenceAsync(f.CollectionId, f.FindingId, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { _log.LogWarning(ex, "the finding's links could not be read"); }
    }

    /// Admin only: undo a link (the link is kept as history, marked not used, with who, when and why). The findings are
    /// separate again from the next Risk Analysis run.
    [SI.Management.Web.Audit.Audited("finding.link.remove")]
    public async Task<IActionResult> OnPostUnlinkAsync(CancellationToken ct)
    {
        var gate = HttpContext.RequestServices.GetRequiredService<IAccessScope>().Can(User, AccessAction.Administer);
        if (!gate.Allowed) return AccessResults.Refused(Request, gate);
        if (!await LoadAsync(ct)) return Error is null ? NotFound() : Page();
        var links = HttpContext.RequestServices.GetRequiredService<FindingLinks>();
        var mine = Links.FirstOrDefault(l => l.Id == LinkId && l.Active);
        if (mine is null) { TempData["toast"] = "Not unlinked: this finding is not in that link."; TempData["toastKind"] = "error"; return RedirectToPage(new { c = C, id = Id }); }
        var r = await links.UnlinkAsync(mine.Id, UnlinkReason ?? "", User.ChangeName(), ct);
        TempData["toast"] = r.Status == SI.Management.Web.Settings.WriteStatus.Saved
            ? $"Unlinked: the {mine.Members.Count} findings of {mine.Id} are separate again from the next Risk Analysis run (the link is kept as history)."
            : "Not unlinked: " + r.Message;
        TempData["toastKind"] = r.Status == SI.Management.Web.Settings.WriteStatus.Saved ? "ok" : "error";
        return RedirectToPage(new { c = C, id = Id });
    }

    /// The finding's ONE thread (#265): its governance log and status (#254), its comments / recommendations / approvals
    /// (#258) and its follow-up tasks -- for everyone who may see the finding (the department scope decides; a finding
    /// outside a department-limited user's departments shows no thread).
    public SI.Management.Web.Tasks.FindingThreadView? Thread { get; private set; }

    private async Task LoadGovernanceAsync(FindingRow f, CancellationToken ct)
    {
        if (HttpContext?.RequestServices.GetService(typeof(SI.Management.Web.Tasks.FindingThreadService)) is not SI.Management.Web.Tasks.FindingThreadService threads) return;
        if (GovernanceKeys.Recommendation(f.ConfigurationId, f.Cve) is null || string.IsNullOrWhiteSpace(f.AssetKey)) return;
        try
        {
            var here = "/Findings/Detail?c=" + Uri.EscapeDataString(f.CollectionId) + "&id=" + Uri.EscapeDataString(f.FindingId);
            Thread = await threads.LoadAsync(User, await threads.TargetAsync(f, ct), here, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { _log.LogWarning(ex, "the finding's thread could not be read"); }
    }

    /// The detail JSON as (key, value) rows: top-level scalars as text, nested objects/arrays as compact JSON, empty
    /// values skipped. Invalid JSON is shown as one raw row.
    public static IReadOnlyList<(string Key, string Value)> Flatten(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return Array.Empty<(string, string)>();
        try
        {
            using var d = JsonDocument.Parse(json);
            if (d.RootElement.ValueKind != JsonValueKind.Object) return new[] { ("(detail)", d.RootElement.GetRawText()) };
            return d.RootElement.EnumerateObject()
                .Select(p => (p.Name, p.Value.ValueKind switch
                {
                    JsonValueKind.String => p.Value.GetString() ?? "",
                    JsonValueKind.Null or JsonValueKind.Undefined => "",
                    _ => p.Value.GetRawText(),
                }))
                .Where(x => x.Item2.Length > 0 && x.Item2 != "[]" && x.Item2 != "{}")
                .ToList();
        }
        catch (JsonException) { return new[] { ("(detail, not JSON)", json) }; }
    }
}
