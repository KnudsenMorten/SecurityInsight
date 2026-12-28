namespace SI.Management.Core.ProData;

// =====================================================================================================================
// IS A FIGURE COMPLETE -- ONE PLACE (3.1.122). A report that never gave a result leaves its findings out of every score,
// count, average and "nothing found" sentence made of the findings. Every page, mail and export that shows one asks HERE and
// shows what comes back; nothing else words it.
//   score (0-100, more findings never raise it)  -> "at most 87", with "without: [report]" beside it, no band, no colour
//   score with settings where a finding can raise it -> "not known"
//   count                                         -> "at least 12"; 0 -> "not known"
//   highest score, sum of scores                  -> "at least 412"; 0 -> "not known"
//   average, share                                -> "not known"
//   "nothing was found"                           -> "Not known, without: [report]."
//   a change since another run                    -> only between two complete ones; "now includes [report]" when it is new
//   the page, mail or file, once                  -> "1 report has no result yet: [report]. The scores and counts are therefore not complete: ..."
// A figure of one domain or one subject asks for that only (InDomain, On): a report that adds nothing to it does not touch it.
// A report with an earlier result (carried) keeps its figures: its date is on the run line (ReportAge). The engine's twin for
// its own mails: engine/_shared/SI-FigureCompleteness.ps1 (the words are held equal by a test).
// =====================================================================================================================

/// <summary>What the figures of one collection are made without: the reports with no result (each named once). Known = false: that
/// could not be read; Partial: an Admin released the collection although its run did not finish.</summary>
public sealed record FigureCompleteness(bool Known, bool Partial, IReadOnlyList<CarriedReport> Missing)
{
    public static readonly FigureCompleteness Whole = new(true, false, []);
    public const string NotKnown = "not known";
    public const string TailNotRead = "whether a report is missing could not be read";
    public const string TailPartial = "without what its run did not finish";

    /// PURE. The completeness of one collection's figures (null = the run the pages show). No data yet: nothing to say.
    public static FigureCompleteness Of(ReportAgeFacts facts, string? collectionId, string? page = null, string? report = null) =>
        Of(ReportAge.For(facts, collectionId, page, report));

    public static FigureCompleteness Of(ReportAge? age) => age is null || age.Quiet ? Whole
        : new(age.Known, age.Partial, age.Reports.Where(r => r.FromUtc is null).DistinctBy(r => r.DisplayName).ToList());

    /// PURE. Of a figure made of the runs of several days (new and closed of a week): what ANY run in [fromUtc, toUtc) was made
    /// without. A mark whose run is not known counts: it is never left out on a guess.
    public static FigureCompleteness During(ReportAgeFacts facts, DateTime fromUtc, DateTime toUtc, string? page = null) => !facts.Known ? new(false, false, [])
        : All(facts.Marks.Values.Where(m => (m.RunUtc ?? m.ReleasedUtc) is not { } t || (t >= fromUtc && t < toUtc)).Select(m => Of(facts, m.CollectionId, page)));

    /// PURE. Several runs as one: complete when all of them are.
    public static FigureCompleteness All(IEnumerable<FigureCompleteness> parts)
    {
        var p = parts.ToList();
        return p.All(x => x.Complete) ? Whole : new(p.All(x => x.Known), p.Any(x => x.Partial), p.SelectMany(x => x.Missing).DistinctBy(r => r.DisplayName).ToList());
    }

    public bool Complete => Known && !Partial && Missing.Count == 0;

    /// The figures of ONE report only: complete unless that report is the one without a result.
    public FigureCompleteness OnReport(string reportName) =>
        Missing.Count == 0 ? this : this with { Missing = Missing.Where(r => r.ReportName.Equals(reportName, StringComparison.OrdinalIgnoreCase)).ToList() };

    /// The figures made of the findings about one subject only ("vulnerability"): a report about something else does not count.
    /// A report the scope does not know (a customer's own) always counts.
    public FigureCompleteness On(string subject) =>
        Missing.Count == 0 ? this : this with { Missing = Missing.Where(r => ReportScopeSubjects.Of(r.ReportName) is not { } s || s.Contains(subject)).ToList() };

    /// The figures of one security domain only ("Endpoint", "Identity", "Azure", "PublicIP"): a report whose findings count in
    /// another domain does not touch them. A report whose domain is not known (a customer's own) always counts.
    public FigureCompleteness InDomain(string domain) =>
        Missing.Count == 0 ? this : this with { Missing = Missing.Where(r => ReportDomains.Of(r.ReportName) is not { } d || d.Equals(domain, StringComparison.OrdinalIgnoreCase)).ToList() };

    /// "without: No MFA, Device recommendations" ("" when complete).
    public string Tail => !Known ? TailNotRead : Missing.Count > 0 ? "without: " + string.Join(", ", Missing.Select(r => r.DisplayName)) : Partial ? TailPartial : "";

    /// A score that more findings never raise (onlyFalls: the settings in force keep that true).
    public string Score(string shown, bool onlyFalls = true) => Complete ? shown : onlyFalls ? "at most " + shown : NotKnown;

    /// A count of findings, or of what has one.
    public string Count(long? value, Func<long, string> show, string none = "–") =>
        value is not { } v ? none : Complete ? show(v) : v == 0 ? NotKnown : "at least " + show(v);

    /// A count in a table that says once, under it, that every number is at least what is shown (<see cref="TableNote"/>).
    public string Cell(long? value, Func<long, string> show, string none = "–") =>
        value is not { } v ? none : !Complete && v == 0 ? NotKnown : show(v);

    /// A highest score or a sum of scores: another finding can only raise it.
    public string Least(double? value, Func<double, string> show, string none = "–") =>
        value is not { } v ? none : Complete ? show(v) : v == 0 ? NotKnown : "at least " + show(v);

    /// An average or a share: another finding can move it either way.
    public string Other(string shown) => Complete ? shown : NotKnown;

    /// The colour or class for good or bad of a value as shown: none for one that is not known.
    public static string Tone(string shown, string tone) => shown.Contains(NotKnown, StringComparison.OrdinalIgnoreCase) ? "" : tone;

    /// A sentence that says nothing was found, or that all is well.
    public string Nothing(string sentence) => Complete ? sentence : "Not known" + Because + ".";

    // ", without: No MFA" and ": whether a report is missing could not be read"
    private string Because => (Known ? ", " : ": ") + Tail;

    /// Under a table of counts ("" when complete).
    public string TableNote => Complete ? "" : "Every number is at least what is shown" + Because + ".";

    /// A value for a cell of a file: the number, 0 -> "not known" (the file says the line once).
    public object? Value(long? value) => value == 0 && !Complete ? NotKnown : value;
    public object? Value(double? value) => value == 0 && !Complete ? NotKnown : value;

    // ---- a table's columns: which are made of several findings (a finding's own score is not)
    private static readonly HashSet<string> Counts = new(StringComparer.OrdinalIgnoreCase)
    {
        "Findings", "OpenFindings", "Critical", "High", "Medium", "Low", "VeryHigh", "CriticalFindings", "HighFindings", "Tier0Findings", "Tier0Assets", "Tier01Assets",
        "Tier0", "Tier1", "Tier2", "Tier3", "TierUnclassified", "RatedHighFindings", "RatedCriticalFindings", "RatedCriticalOrHigh", "HighRated", "Recommendations", "Vulnerabilities",
        "Cves", "Assets", "OpenAssets", "OpenItems", "OpenTasks", "Opened", "Reopened", "ClosedFixed", "RiskTotal", "TotalRisk", "TotalWeighted", "WeightedTotal", "SumWeightedRisk",
        "MaxRisk", "MaxRiskScore", "MaxWeighted", "MaxWeightedRisk", "TopAssetWeightedRisk", "WeightedRisk", "RiskRemoved", "OverdueFindings", "OpenCritical", "OpenHigh",
    };
    private static readonly HashSet<string> Averages = new(StringComparer.OrdinalIgnoreCase) { "WeightedRiskPerAsset", "WeightedPerAsset", "RiskAverage", "AverageRisk", "average" };

    /// A table's cell by its column: "not known" for a 0 of a count, a sum or a highest score, and for an average. Null = as it is.
    public string? Column(string key, object? value) => Complete || value is null or DBNull ? null
        : Averages.Contains(key) || (Counts.Contains(key) && double.TryParse(Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture), System.Globalization.NumberStyles.Float,
            System.Globalization.CultureInfo.InvariantCulture, out var v) && v == 0) ? NotKnown : null;

    /// The count with its noun, for a heading: "12 findings", "at least 12 findings", "findings: not known".
    public string Counted(long value, Func<long, string> show, string one, string many) =>
        !Complete && value == 0 ? many + ": " + NotKnown : Count(value, show) + " " + (value == 1 ? one : many);

    /// For a page that shows earlier runs beside the newest one ("" when they are all complete).
    public string EarlierLine => Complete ? "" : "The figures of some earlier runs shown are not complete" + Because + ". Every count of them is at least what is shown.";

    /// What a report without a result means for the figures: said right after the report is named.
    public const string Therefore = "The scores and counts are therefore not complete: every count is at least what is shown.";

    /// For a page, a mail or a file that says it once above its figures ("" when complete).
    public string Line => Complete ? "" : Known && Missing.Count > 0 ? Named + ". " + Therefore
        : "The figures shown are not complete" + Because + ". Every count is at least what is shown.";

    // "1 report has no result yet: No MFA" (a mark from before #1746 can show what the run found: then no COMPLETE result)
    private string Named => Missing.Count.ToString(System.Globalization.CultureInfo.InvariantCulture) + (Missing.Count == 1 ? " report has" : " reports have")
        + (Missing.All(r => r.NoResult) ? " no result yet: " : " no complete result yet: ") + string.Join(", ", Missing.Select(r => r.DisplayName));

    /// The run line of a page names these very reports already (<see cref="ReportAge.Gap"/>): it only adds <see cref="Therefore"/>.
    public bool NamedBy(ReportAge? age) => age is { Gap: true } && Known && !Partial && Missing.Count > 0 && Missing.All(m => age.Reports.Any(r => r.DisplayName == m.DisplayName));

    /// "The newest complete data is from ..." / "The newest data is from ...": a run with a report without a result is not called complete.
    public string NewestData => Missing.Count == 0 ? "newest complete data" : "newest data";

    /// The age of a file's or an answer's data, and -- when a report gave no result -- that every count is at least what it says.
    public static string Sentence(ReportAge age) =>
        age.Sentence() + (Of(age) is { Complete: false } c ? " " + (c.NamedBy(age) ? Therefore : c.Line) : "");

    /// What stands in the place of "better" / "worse" (null = both are complete and can be compared). A report that has its first
    /// result is named, so a figure that moved because of it says so itself. The report that is missing NOW is not named here: it
    /// stands beside the figure (<see cref="Tail"/>) or once on the page (<see cref="Line"/>).
    public string? InsteadOfChange(FigureCompleteness before)
    {
        if (Complete && before.Complete) return null;
        var added = before.Known && Known ? before.Missing.Where(b => Missing.All(m => m.DisplayName != b.DisplayName)).Select(b => b.DisplayName).ToList() : [];
        var now = added.Count > 0 ? "now includes " + string.Join(", ", added) + "; " : "";
        return now + "not compared with the earlier run" + (Complete && added.Count == 0 ? ", " + before.Tail : "");
    }
}

/// <summary>
/// The security domain the findings of a shipped report count in: each report writes ONE (its SecurityDomain in
/// risk-analysis-detection/RiskAnalysis_Queries_Locked.yaml; a test holds this to that file, report by report). Null = not a shipped
/// report. The subjects can't answer it: an Azure recommendation is about a device too, and counts in Azure. The engine's twin:
/// Get-SIFigureReportDomain in engine/_shared/SI-FigureCompleteness.ps1.
/// </summary>
public static class ReportDomains
{
    public static string? Of(string? reportName)
    {
        if (ReportScopeSubjects.Of(reportName) is null) return null;
        var n = reportName!.Trim().ToLowerInvariant();
        bool Has(string s) => n.Contains(s, StringComparison.Ordinal);
        return n.StartsWith("publicip_", StringComparison.Ordinal) ? "PublicIP"
            : n.StartsWith("identity_", StringComparison.Ordinal) ? "Identity"
            : n.StartsWith("azure_", StringComparison.Ordinal) ? "Azure"
            : n.StartsWith("device_", StringComparison.Ordinal) || n.StartsWith("endpoint_", StringComparison.Ordinal) || Has("device_with_high_severity_vulnerabilities") ? "Endpoint"
            : Has("serviceprincipal_impersonates_users") || Has("signin_entitlement_to_tier0_servers") || Has("owner_to_privileged_service_principal") ? "Identity"
            : n.StartsWith("attack_paths_", StringComparison.Ordinal) ? "Azure" : null;
    }
}
