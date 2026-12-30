using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SI.Management.Core.ProData;

namespace SI.Management.Web.Pages.Cis;

/// <summary>
/// One CI (V3-DATA-MODEL 2.13 "CI page"): the summary; its tier and how it was decided (every claim -- rule, stage,
/// mechanism, claimed tier, whether it was allowed to decide and why not, the winner marked); its criticality (the CMDB
/// value, the mapping, the factor); its risk factors (axis, impact, stage -- a testing factor counts 0); its coverage
/// gaps; its linked objects; where each field came from; its findings; its trend; and its provider records.
/// </summary>
public sealed class DetailModel : PageModel
{
    private readonly ICiViews _cis;
    private readonly ILogger<DetailModel> _log;
    private readonly SI.Management.Web.Changes.CiOverrideStore? _overrides;
    private readonly ICiGraphViews? _graph;
    private readonly SI.Management.Web.Changes.CorrelationSuspectStore? _suspects;

    public DetailModel(ICiViews cis, ILogger<DetailModel> log, SI.Management.Web.Changes.CiOverrideStore? overrides = null, ICiGraphViews? graph = null,
        SI.Management.Web.Changes.CorrelationSuspectStore? suspects = null, SI.Management.Web.Changes.SoftwareExceptionStore? software = null,
        SI.Management.Web.Licensing.IProLicence? licence = null)
    { _cis = cis; _log = log; _overrides = overrides; _graph = graph; _suspects = suspects; _software = software; _licence = licence; }

    private readonly SI.Management.Web.Changes.SoftwareExceptionStore? _software;
    private readonly SI.Management.Web.Licensing.IProLicence? _licence;

    /// #1219 (4) the software behind the tier detections: each detection with its evidence paths, install kind and
    /// application, and the per-server exceptions (the evidence is shown in both editions; marking one is Pro).
    public CiSoftwareView? Software { get; private set; }
    /// The installation has a Pro licence (the exception forms are shown; their page refuses without it anyway).
    public bool Pro { get; private set; }

    /// #1053 the correlation suspects this CI is part of (the gatekeeper's current set); empty = none, or not readable.
    public IReadOnlyList<SI.Management.Web.Changes.CorrelationSuspectGroup> Suspects { get; private set; } = Array.Empty<SI.Management.Web.Changes.CorrelationSuspectGroup>();

    /// #462 the manual overrides of this CI (in force, expired, recently removed); null = could not be read / no table.
    public IReadOnlyList<SI.Management.Web.Changes.CiOverrideRow>? Overrides { get; private set; }
    public DateTime NowUtc { get; } = DateTime.UtcNow;

    /// #493 / #494 / #495 / #496 the CI's services, relations, findings with their lifecycle and changes (empty until the
    /// CI build and the data sync of this release have run; a part that cannot be read is said, never an error page).
    public CiGraph Graph { get; private set; } = CiGraph.Empty;
    public string? GraphError { get; private set; }

    [BindProperty(SupportsGet = true)] public string? Id { get; set; }

    public bool NotLoaded { get; private set; }
    public CiDetail? Ci { get; private set; }
    public ChartSpec? TrendChart { get; private set; }
    public List<QueryInfo> Queries { get; } = new();
    public string? Error { get; private set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(Id)) return Redirect("/Cis");
        try
        {
            var resolver = HttpContext?.RequestServices.GetService<SI.Management.Web.Departments.IDepartmentScopeResolver>();
            if (resolver is not null && (await resolver.ResolveAsync(User, ct)).Rows is not null)
            {
                Error = "This view is not available to an account limited to departments: it shows CIs across every department.";
                return Page();
            }
            var schema = await _cis.SchemaAsync(ct);
            if (!schema.Data.Ci) { NotLoaded = true; return Page(); }
            var r = await _cis.CiAsync(Id, schema.Data, FindingsPage, ct);
            Ci = r.Data;
            Queries.Add(QueryInfo.From(r, "This CI"));
            if (Ci is null) { Response.StatusCode = StatusCodes.Status404NotFound; Error = "That CI is not in the Pro database (it may have been retired, or the id is wrong)."; return Page(); }
            if (_overrides is not null)
            {
                try { if (await _overrides.TableExistsAsync(ct)) Overrides = await _overrides.ListAsync(Ci.Ci.CiId, ct); }
                catch (Exception ex) when (ex is not OperationCanceledException) { _log.LogWarning(ex, "the manual overrides of CI {Id} could not be read", Id); }
            }
            Software = await CiSoftwareView.LoadAsync(_software, Ci.Ci.CiId, Ci.Doc, _log, ct);
            try { Pro = _licence is not null && await _licence.IsProAsync(ct); } catch (Exception ex) when (ex is not OperationCanceledException) { Pro = false; }
            if (_suspects is not null)
            {
                try { if (await _suspects.TableExistsAsync(ct)) Suspects = (await _suspects.ForCiAsync(Ci.Ci.CiId, ct)).Where(s => !s.Dismissed).ToList(); }
                catch (Exception ex) when (ex is not OperationCanceledException) { _log.LogWarning(ex, "the correlation suspects of CI {Id} could not be read", Id); }
            }
            if (_graph is not null)
            {
                try
                {
                    var g = await _graph.CiGraphAsync(Id, LifecyclePage, ct);
                    Graph = g.Data;
                    if (Graph.Schema.Any) Queries.Add(QueryInfo.From(g, "Services, relations, finding lifecycle and changes"));
                }
                catch (Exception ex) when (ex is not OperationCanceledException and not ArgumentException)
                {
                    _log.LogWarning(ex, "the graph of CI {Id} could not be read", Id);
                    GraphError = "The services, relations and history of this CI could not be read: " + ViewerError.Text(ex);
                }
            }
            await LoadTasksAsync(Ci.Ci.CiId, ct);
            if (Ci.Trend.Count > 0)
                TrendChart = new ChartSpec("ci-trend", "line", Ci.Trend.Select(d => Fmt.Day(d.Day)).ToList(), new[]
                {
                    new ChartSeries("Weighted asset risk score", Ci.Trend.Select(d => d.WeightedRiskScore).ToList(), 1),
                    new ChartSeries("Asset risk score", Ci.Trend.Select(d => d.RiskScore).ToList(), 2),
                    new ChartSeries("Open findings", Ci.Trend.Select(d => (double?)d.OpenFindings).ToList(), 3),
                }, null, "The CI's risk per day");
        }
        catch (ArgumentException ex) { Error = "The request is not valid: " + ViewerError.Text(ex); }
        catch (ViewTimeoutException ex) { Error = SI.Management.Web.Pages.Collection.CollectionPageModel.TimeoutText(ex.Limit, null); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log.LogError(ex, "the CI {Id} could not be read", Id);
            Error = "The CI could not be read from the Pro database: " + ViewerError.Text(ex);
        }
        return Page();
    }

    // ---- owner 2026-11-18: the CI's remediation tasks, and its findings paged (never a silent cut) ----------------------------

    /// The address parameters of the pages of the findings list, the findings-with-lifecycle list and the tasks.
    public const string FindingsPageParameter = "fp", LifecyclePageParameter = "lp";

    /// The page of the findings list asked for (1 = the first).
    public int FindingsPage => SI.Management.Web.Pages.Remediations.AssetTasks.PageOf(Request.Query[FindingsPageParameter]);
    /// The page of the findings-with-lifecycle list asked for.
    public int LifecyclePage => SI.Management.Web.Pages.Remediations.AssetTasks.PageOf(Request.Query[LifecyclePageParameter]);

    /// The CI's remediation tasks (one page, open first); null = not read.
    public SI.Management.Web.Pages.Remediations.AssetTasksView? Tasks { get; private set; }

    /// This CI page with one list's page changed (the other lists keep theirs), at that list.
    public string PageLink(string parameter, int page, string anchor)
    {
        var parts = new List<string> { "id=" + Uri.EscapeDataString(Id ?? "") };
        foreach (var p in new[] { FindingsPageParameter, LifecyclePageParameter, SI.Management.Web.Pages.Remediations.AssetTasks.PageParameter })
        {
            var n = p == parameter ? page : SI.Management.Web.Pages.Remediations.AssetTasks.PageOf(Request.Query[p]);
            if (n > 1) parts.Add(p + "=" + n.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        return "/Cis/Detail?" + string.Join("&", parts) + "#" + anchor;
    }

    /// The tasks of this CI in the newest collection: the data sync keys every task on its CI id (the task's owner), so the
    /// CI page reads them by that id exactly. (This page is refused to a person limited to some rows, before anything is read.)
    private async Task LoadTasksAsync(string ciId, CancellationToken ct)
    {
        if (HttpContext?.RequestServices.GetService<ICollectionViews>() is not { } views) return;
        try
        {
            var cols = (await views.CollectionsAsync(ct)).Data;
            if (cols.Count == 0) { Tasks = new() { Note = "No collection has been loaded yet, so there are no remediation tasks." }; return; }
            Tasks = await SI.Management.Web.Pages.Remediations.AssetTasks.OfAssetAsync(views, cols[0].CollectionId, RemediationTaskSql.OneAsset.CiId, ciId, null,
                SI.Management.Web.Pages.Remediations.AssetTasks.PageOf(Request.Query[SI.Management.Web.Pages.Remediations.AssetTasks.PageParameter]),
                n => PageLink(SI.Management.Web.Pages.Remediations.AssetTasks.PageParameter, n, "h-tasks-asset"), _log, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log.LogWarning(ex, "the remediation tasks of CI {Id} could not be read", ciId);
            Tasks = new() { Note = "The remediation tasks could not be read just now: " + ViewerError.Text(ex) };
        }
    }

    /// PURE. What a machine's page says when Defender gives no data about its weaknesses: then no finding is no proof that there is
    /// none, and a 0 is shown as "not known". Null = Defender gave its data, or this is no machine. A device without data has no
    /// such field at all; si_*_summary_status says that the whole tenant has none.
    public static string? WeaknessesNotKnown(CiRow ci, CiDocument doc)
    {
        if (ci.Class != "device") return null;
        bool Has(string field) => doc.Fields.Any(f => f.Field == field && !string.IsNullOrWhiteSpace(f.Text));
        bool vulns = Has("si_vuln_count"), settings = Has("si_config_assessed_count");
        var what = !vulns && !settings ? "vulnerabilities and security settings"
            : !vulns && Has("si_vuln_summary_status") ? "vulnerabilities"
            : !settings && Has("si_config_summary_status") ? "security settings" : null;
        return what is null ? null : $"Defender gives no data about the {what} of this machine, so it is not known which weaknesses it has there.";
    }

    /// "Tier 2" / "Unclassified".
    public static string TierText(int? tier) => tier is >= 0 and <= 3 ? "Tier " + tier : "Unclassified";

    /// The tier dot's class suffix.
    public static string TierDot(int? tier) => tier is >= 0 and <= 3 ? tier.Value.ToString(System.Globalization.CultureInfo.InvariantCulture) : ProDataFilters.Unclassified;

    /// Who set the tier, in words.
    public static string SetByText(string? setBy) => setBy switch
    {
        "rule" => "a tier rule",
        "tag" => "your tag (no SI rule claims a tier)",
        "default" => "the default tier rule (no other rule matched)",
        "override" => "a pin (an Admin's override)",
        "cmdb" => "the CMDB",
        null or "" => "not recorded",
        _ => setBy,
    };

    /// #579 what kind of claim it is, in words.
    public static string ClaimKindText(string? kind) => kind switch
    {
        "rule" => "SI rule",
        "tag" => "your tag",
        "default" => "default",
        null or "" => "",
        _ => kind,
    };

    /// Why a claim did or did not decide, in words.
    public static string Decided(CiTierClaim c) => c.Winner ? "decided the tier" : c.Admissible ? "allowed, but another claim won" : "recorded only";

    /// How a criticality mapping reads.
    public static string MappingText(string? mapping) => mapping switch
    {
        "criticality" => "the criticality mapping",
        "default" => "no CMDB value -- the default factor",
        "unmapped value -> default" => "a value the mapping does not know -- the default factor",
        null or "" => "",
        _ => mapping,
    };

    /// How a CI came to belong to a service, in words.
    public static string ServiceSourceText(string? source) => source switch
    {
        "cmdb_link" => "linked on the CMDB page",
        "service_model" => "a service model rule",
        "cmdb" => "the CI's own CMDB record",
        null or "" => "",
        _ => source,
    };

    /// A relation kind in words ("owned_by" -> "owned by").
    public static string KindText(string kind) => kind.Replace('_', ' ');

    /// Who owns a finding, and where that came from.
    public static string OwnerSourceText(string? source) => source switch
    {
        "service" => "the CI's business service",
        "cmdb" => "the CI's CMDB record",
        "ci" => "the CI's owner",
        null or "" => "",
        _ => source,
    };

    /// A finding's status in words.
    public static string StatusText(string status) => status switch
    {
        "open" => "open",
        "reopened" => "reopened",
        "exempted" => "exempted",
        "fixed" => "fixed",
        "closed" => "closed",
        _ => status,
    };

    /// A changed field in words (the CI history).
    public static string FieldText(string field) => field switch
    {
        "ci" => "CI",
        "link" => "linked object",
        "finding" => "finding",
        "service" => "business service",
        "relation" => "relation",
        "relation_in" => "relation to this CI",
        "software" => "software",
        _ => field.StartsWith("si_", StringComparison.Ordinal) ? SI.Management.Core.ProData.CiColumns.LabelOf(field) : field,
    };

    /// A number from a document (invariant text) in the viewer's format; anything else as it is.
    public static string Value(string text) =>
        double.TryParse(text, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var d) && text.Trim().Length > 0 && !text.Contains(':')
            ? ScoreFormat.Number(d) : text;
}
