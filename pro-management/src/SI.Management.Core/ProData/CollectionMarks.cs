using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SI.Management.Core.ProData;

// The marks of a collection's reports (sidata.CollectionPartial, sidata.CollectionReportCarry), read by the web app, the
// assistant and the MCP server. What a page, an export, a mail or an answer says about age is written in ONE place from
// them: ReportAge.cs.

/// One report of a collection that its run could not finish (sidata.CollectionReportCarry, written by the data sync): it
/// shows its last complete result from <see cref="FromUtc"/> (null = no complete earlier result exists: #1746 it shows NO
/// rows -- "not complete in this run", no result yet; a record from before #1746 with rows of this run showed only what this
/// run found). Reason is the technical cause (support / Admin only, never in the customer line).
public sealed record CarriedReport(string ReportName, DateTime? FromUtc, long CarriedRows, long ThisRunRows, string? Reason)
{
    /// The report as a person reads it ("Admin sign-ins to lower-tier devices"), never its template id.
    public string DisplayName => ReportNames.Display(ReportName);

    /// #1746 (owner 2026-12-19: "when we excempt reports then run must be trusted"): not complete in this run and no complete
    /// earlier result -- no rows of it are shown (no result yet).
    public bool NoResult => FromUtc is null && ThisRunRows == 0;

    /// 3.1.122: the first run of the unbroken row of runs, this one included, that did not complete the report, and how many
    /// they are (from the reports' own verdicts, sidata.RaReportStatus). One run, or not known: null / 0.
    public DateTime? NotCompleteSinceUtc { get; init; }
    public long NotCompleteRuns { get; init; }

    /// Not complete on several runs in a row: "not complete since [date]" is said wherever the report is marked.
    public DateTime? Since => NotCompleteRuns >= 2 ? NotCompleteSinceUtc : null;
}

/// A collection an Admin released although its Risk Analysis run was not shown complete: loaded once and MARKED PARTIAL
/// (sidata.CollectionPartial, written by the data sync). Reason = why it was held (which part of the run was incomplete).
public sealed record PartialMark(string CollectionId, string? Reason, string? ReleasedBy, DateTime? ReleasedUtc)
{
    /// The data sync's mark of a collection whose run could not complete only some named reports (per-report loading): the
    /// collection is current, those reports show their last complete result.
    public const string PerReportBy = "per report";

    /// 3.1.122: the run the mark belongs to (null = not known): a figure made of several days asks for the marks of its days.
    public DateTime? RunUtc { get; init; }

    /// The reports of a per-report mark (sidata.CollectionReportCarry). Empty for a whole-collection mark, and for a
    /// database the updater has not given the table yet (then nothing is known per report: the mark shows everywhere).
    public IReadOnlyList<CarriedReport> Reports { get; init; } = Array.Empty<CarriedReport>();

    /// True when only named reports of the run could not be completed (the rest of the collection is current).
    public bool PerReport => string.Equals(ReleasedBy, PerReportBy, StringComparison.OrdinalIgnoreCase);

    /// The badge word: "partial", or per report "older data" (owner 2026-10-19: plain words, no internals).
    public string Badge => PerReport ? "older data" : "partial";

    /// The reports of this mark whose data a page shows (<see cref="ReportPages.Feeds"/>); -report narrows to one report
    /// (a page filtered to one report, or to several: "a,b"). Every report when the page is not known.
    public IReadOnlyList<CarriedReport> ReportsOn(string? page, string? report = null) =>
        Reports.Where(r => ReportPages.Feeds(r.ReportName, page) && (string.IsNullOrWhiteSpace(report) || report.Split(['|', ','], StringSplitOptions.TrimEntries).Contains(r.ReportName, StringComparer.OrdinalIgnoreCase))).ToList();

    /// Whether the mark is shown on a page: a whole-collection mark always; a per-report mark only where one of its reports
    /// feeds the page -- or everywhere when its reports are not known (never hidden on a guess: no silent data loss).
    public bool ShowsOn(string? page, string? report = null) => !PerReport || Reports.Count == 0 || ReportsOn(page, report).Count > 0;

    /// The words of the mark without its reports: the whole-collection partial text, or -- per report, when the reports are
    /// not known -- one plain line. The per-report line with its reports and dates is the shared notice
    /// (Pages/Shared/_RunLine.cshtml).
    public string Text => PerReport
        ? "Some reports show data from an earlier run: this run could not finish them."
        : "Partial collection: loaded on request of " + (string.IsNullOrWhiteSpace(ReleasedBy) ? "an Admin" : ReleasedBy) +
        " although the Risk Analysis run that produced it did not finish completely" + (string.IsNullOrWhiteSpace(Reason) ? "." : " -- " + Reason.TrimEnd('.') + ".") +
        " Findings missing from it are unknown, not resolved.";
}

/// <summary>
/// Which reports feed which page (owner 2026-10-19: "shown only where it is relevant"). A page of CVE rows (Vulnerabilities,
/// CVSS, Vulnerabilities per collection) shows the findings of the reports about vulnerabilities only -- the report scope's
/// subject "vulnerability" (data-model/report-scope.locked.json, embedded in SI.Management.Core); a page about the CIs'
/// correlation shows no report's findings. Every other page shows every report. A report the scope does not know (a
/// customer's own) feeds every page: it is never hidden on a guess.
/// </summary>
public static class ReportPages
{
    /// The pages whose rows are CVEs.
    public static readonly IReadOnlySet<string> CvePages = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    { "/Collection/Vulnerabilities", "/Collection/Cvss", "/Collection/Lifecycle" };

    /// The pages that show no report's findings (the correlation of the CIs).
    public static readonly IReadOnlySet<string> NoReportPages = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    { "/Collection/Correlation" };

    public static bool Feeds(string reportName, string? page)
    {
        if (string.IsNullOrWhiteSpace(page)) return true;
        if (NoReportPages.Contains(page)) return false;
        if (CvePages.Contains(page)) return ReportScopeSubjects.Of(reportName) is not { } s || s.Contains("vulnerability");
        return true;
    }
}

/// The subjects of each shipped report (data-model/report-scope.locked.json: "identity-user", "device", "vulnerability"...),
/// read once from the copy embedded in SI.Management.Core (held to the original by a test). Null = not a shipped report.
public static class ReportScopeSubjects
{
    private static readonly Lazy<IReadOnlyDictionary<string, IReadOnlySet<string>>> All = new(Load);

    public static IReadOnlySet<string>? Of(string? reportName) =>
        reportName is not null && All.Value.TryGetValue(reportName.Trim(), out var s) ? s : null;

    private static IReadOnlyDictionary<string, IReadOnlySet<string>> Load()
    {
        var map = new Dictionary<string, IReadOnlySet<string>>(StringComparer.OrdinalIgnoreCase);
        using var stream = typeof(CiColumns).Assembly.GetManifestResourceStream("DataModel/report-scope.locked.json");
        if (stream is null) return map;
        using var doc = JsonDocument.Parse(stream);
        if (!doc.RootElement.TryGetProperty("reports", out var reports) || reports.ValueKind != JsonValueKind.Array) return map;
        foreach (var r in reports.EnumerateArray())
        {
            if (!r.TryGetProperty("id", out var id) || id.GetString() is not { Length: > 0 } name) continue;
            var subjects = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (r.TryGetProperty("subjects", out var s) && s.ValueKind == JsonValueKind.Array)
                foreach (var x in s.EnumerateArray()) if (x.GetString() is { Length: > 0 } v) subjects.Add(v);
            map[name] = subjects;
        }
        return map;
    }
}

/// <summary>
/// A report as a person reads it, from its template id: the grain (Summary / Detailed) and a leading Identity / Endpoint
/// domain dropped, the words split and in lower case, acronyms kept, and the few compound words SI's report ids use
/// written out ("Identity_Admin_LogonTo_LowTierDevice_Detailed" -> "Admin sign-ins to lower-tier devices"). PURE.
/// </summary>
public static class ReportNames
{
    private static readonly Dictionary<string, string> Phrases = new(StringComparer.Ordinal)
    {
        ["LogonTo"] = "sign-ins to",
        ["LowTierDevice"] = "lower-tier devices",
        ["InternetExposedDevice"] = "internet-exposed devices",
        ["VulnerableDevice"] = "vulnerable devices",
        ["ExploitableDevice"] = "exploitable devices",
        ["NoMFA"] = "no MFA",
        ["CVEs"] = "CVEs",
        ["PublicIP"] = "public IP",
    };

    private static readonly HashSet<string> Domains = new(StringComparer.Ordinal) { "Identity", "Endpoint" };
    private static readonly HashSet<string> Grains = new(StringComparer.Ordinal) { "Detailed", "Summary" };

    public static string Display(string? reportName)
    {
        if (string.IsNullOrWhiteSpace(reportName)) return "";
        var tokens = reportName.Trim().Split('_', StringSplitOptions.RemoveEmptyEntries).Where(t => !Grains.Contains(t)).ToList();
        if (tokens.Count > 1 && Domains.Contains(tokens[0])) tokens.RemoveAt(0);
        var words = new List<string>();
        foreach (var t in tokens)
        {
            if (Phrases.TryGetValue(t, out var p)) { words.Add(p); continue; }
            if (Regex.IsMatch(t, "^[A-Z0-9]{2,}s?$")) { words.Add(t); continue; }
            foreach (var w in Regex.Split(t, "(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])"))
                if (w.Length > 0) words.Add(Regex.IsMatch(w, "^[A-Z0-9]{2,}s?$") ? w : w.ToLowerInvariant());
        }
        if (words.Count == 0) return reportName.Trim();
        var s = string.Join(" ", words);
        return char.ToUpperInvariant(s[0]) + s[1..];
    }
}

/// <summary>The two reads of the marks and their rows as marks. The callers run the statements (each over its own reader).</summary>
public static class CollectionMarks
{
    public const string MarksSql = """
IF OBJECT_ID(N'sidata.CollectionPartial') IS NULL
    SELECT TOP (0) CAST(NULL AS nvarchar(64)) AS CollectionId, CAST(NULL AS nvarchar(2000)) AS Reason, CAST(NULL AS nvarchar(256)) AS ReleasedBy, CAST(NULL AS datetime2(0)) AS ReleasedUtc, CAST(NULL AS datetime2(3)) AS RunUtc;
ELSE
    SELECT CONVERT(nvarchar(64), p.CollectionId) AS CollectionId, p.Reason, p.ReleasedBy, p.ReleasedUtc, (SELECT c.CollectionTime FROM sidata.Collection AS c WHERE c.CollectionId = p.CollectionId) AS RunUtc FROM sidata.CollectionPartial AS p;
""";

    /// The reports of the marked collections that their run could not finish (one row per collection and report; a small
    /// table -- the data sync clears the rows of collections that are gone). A database without the table answers none.
    public const string ReportsSql = """
IF OBJECT_ID(N'sidata.CollectionReportCarry') IS NULL OR OBJECT_ID(N'sidata.CollectionPartial') IS NULL
    SELECT TOP (0) CAST(NULL AS nvarchar(64)) AS CollectionId, CAST(NULL AS nvarchar(256)) AS ReportName, CAST(NULL AS datetime2(3)) AS FromTime, CAST(NULL AS int) AS CarriedRows, CAST(NULL AS int) AS ThisRunRows, CAST(NULL AS nvarchar(2000)) AS Reason,
           CAST(NULL AS datetime2(3)) AS NotCompleteSince, CAST(NULL AS int) AS NotCompleteRuns;
ELSE IF OBJECT_ID(N'sidata.RaReportStatus') IS NULL
    SELECT CONVERT(nvarchar(64), r.CollectionId) AS CollectionId, r.ReportName, r.FromTime, r.CarriedRows, r.ThisRunRows, r.Reason,
           CAST(NULL AS datetime2(3)) AS NotCompleteSince, CAST(NULL AS int) AS NotCompleteRuns
    FROM sidata.CollectionReportCarry AS r
    WHERE EXISTS (SELECT 1 FROM sidata.CollectionPartial AS p WHERE p.CollectionId = r.CollectionId)
    ORDER BY r.CollectionId, r.ReportName;
ELSE
    -- 3.1.122: and since when it is not complete: its NotComplete verdicts after the newest run that finished it, up to this one
    SELECT CONVERT(nvarchar(64), r.CollectionId) AS CollectionId, r.ReportName, r.FromTime, r.CarriedRows, r.ThisRunRows, r.Reason,
           n.Since AS NotCompleteSince, n.Runs AS NotCompleteRuns
    FROM sidata.CollectionReportCarry AS r
    OUTER APPLY (SELECT c.CollectionTime AS At FROM sidata.Collection AS c WHERE c.CollectionId = r.CollectionId) AS t
    OUTER APPLY (SELECT MIN(s.CollectionTime) AS Since, COUNT(*) AS Runs FROM sidata.RaReportStatus AS s
                 WHERE s.Grain = N'Detailed' AND s.ReportName = r.ReportName AND s.State = N'NotComplete' AND s.CollectionTime <= t.At
                   AND s.CollectionTime > ISNULL((SELECT MAX(d.CollectionTime) FROM sidata.RaReportStatus AS d
                                                  WHERE d.Grain = N'Detailed' AND d.ReportName = r.ReportName AND d.State <> N'NotComplete' AND d.CollectionTime < t.At), '19000101')) AS n
    WHERE EXISTS (SELECT 1 FROM sidata.CollectionPartial AS p WHERE p.CollectionId = r.CollectionId)
    ORDER BY r.CollectionId, r.ReportName;
""";

    /// PURE. The rows of <see cref="MarksSql"/> and <see cref="ReportsSql"/> as marks per collection id.
    public static IReadOnlyDictionary<string, PartialMark> From(IEnumerable<IReadOnlyDictionary<string, object?>> marks, IEnumerable<IReadOnlyDictionary<string, object?>> reports)
    {
        static string S(IReadOnlyDictionary<string, object?> r, string c) => r.TryGetValue(c, out var v) && v is not null and not DBNull ? Convert.ToString(v, CultureInfo.InvariantCulture) ?? "" : "";
        static DateTime? T(IReadOnlyDictionary<string, object?> r, string c) => r.TryGetValue(c, out var v) && v is DateTime d ? DateTime.SpecifyKind(d, DateTimeKind.Utc) : null;
        static long N(IReadOnlyDictionary<string, object?> r, string c) => r.TryGetValue(c, out var v) && v is not null and not DBNull ? Convert.ToInt64(v, CultureInfo.InvariantCulture) : 0;
        static string? O(string s) => s.Length == 0 ? null : s;
        var by = reports.Where(r => S(r, "CollectionId").Length > 0 && S(r, "ReportName").Trim().Length > 0).GroupBy(r => S(r, "CollectionId"), StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => (IReadOnlyList<CarriedReport>)g.Select(r => new CarriedReport(S(r, "ReportName").Trim(), T(r, "FromTime"), N(r, "CarriedRows"), N(r, "ThisRunRows"), O(S(r, "Reason")))
                { NotCompleteSinceUtc = T(r, "NotCompleteSince"), NotCompleteRuns = N(r, "NotCompleteRuns") }).ToList(), StringComparer.Ordinal);
        return marks.Where(r => S(r, "CollectionId").Length > 0).GroupBy(r => S(r, "CollectionId"), StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => new PartialMark(g.Key, O(S(g.First(), "Reason")), O(S(g.First(), "ReleasedBy")), T(g.First(), "ReleasedUtc"))
                { RunUtc = T(g.First(), "RunUtc"), Reports = by.TryGetValue(g.Key, out var l) ? l : Array.Empty<CarriedReport>() }, StringComparer.Ordinal);
    }
}
