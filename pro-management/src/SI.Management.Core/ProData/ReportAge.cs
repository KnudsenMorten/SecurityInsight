using System.Globalization;

namespace SI.Management.Core.ProData;

// =====================================================================================================================
// HOW OLD THE DATA IS -- ONE PLACE (3.1.121). A report its run could not finish keeps its last complete result, so a run
// can be complete and still show one report from an earlier day. Everything that says which run its data is from -- the
// header of every page, the wall board, Excel, CSV, PowerPoint, the mails, the assistant and the MCP server -- says it with
// THIS text, from the same marks (CollectionMarks.cs). Nothing else words an age.
//   every report from the run       -> no text: "Data from the run of [time]" is true for all of it
//   a report from an earlier run    -> "complete, with 1 carried report: Device recommendations: from [date], the last run did not finish it"
//   a report without any result     -> "1 report has no result yet: No MFA" -- and the run is not called complete (3.1.122); a
//                                      report from an earlier run beside it: ". 1 report is from an earlier run: ..."
//   not complete on several runs    -> "..., not complete since [date]" behind either (3.1.122)
//   the marks could not be read     -> said so, never silence
// =====================================================================================================================

/// <summary>What was read: whether the marks (Known) and the run the pages show (RunKnown) could be read, that run, and the marks of every collection.</summary>
public sealed record ReportAgeFacts(bool Known, bool RunKnown, string? PublishedId, DateTime? PublishedTime, IReadOnlyDictionary<string, PartialMark> Marks)
{
    public static readonly ReportAgeFacts NotRead = new(false, false, null, null, new Dictionary<string, PartialMark>());
    /// The copies of the machines and other assets the web app reads are still being brought up to the run shown (PublishedRunState).
    public bool CiCopiesUpdating { get; init; }
}

/// <summary>The one source of the ages. NEVER throws (but for a cancelled request): a failed read answers Known = false.</summary>
public interface IReportAgeSource
{
    Task<ReportAgeFacts> ReadAsync(CancellationToken ct);
}

/// <summary>A report an administrator switched off in Settings: Risk Analysis does not run it. By / SinceUtc = what the setting
/// says, null when it does not (never made up).</summary>
public sealed record SwitchedOffReport(string ReportName, string? By, DateTime? SinceUtc)
{
    public string DisplayName => ReportNames.Display(ReportName);

    /// The words around the date: "[report]: switched off in Settings by [who], [date]; no date is set for looking at it again".
    public (string Before, DateTime? Date, string After) Words() =>
        (DisplayName + ": switched off in Settings" + (string.IsNullOrWhiteSpace(By) ? "" : " by " + By.Trim()) + (SinceUtc is null ? "" : ", "), SinceUtc, "; no date is set for looking at it again");
}

/// <summary>The age of the data one page, export, mail or answer shows.</summary>
public sealed record ReportAge(bool Known, bool Partial, string? CollectionId, DateTime? RunTime, IReadOnlyList<CarriedReport> Reports)
{
    /// Said when the marks could not be read, or a mark is there and its reports could not be read.
    public const string NotRead = "some reports can be from an earlier run: how old each report is could not be read";
    /// Said for a collection an Admin released although its run did not finish.
    public const string PartialWords = "partial: its run did not finish";

    /// <summary>
    /// PURE. The age of <paramref name="collectionId"/> (null = the run the pages show) as <paramref name="page"/> shows it: the
    /// reports that feed the page (<see cref="ReportPages.Feeds"/>), or the one report it is narrowed to, the oldest first and
    /// a report without a result last. Null = there is no data yet, so there is nothing to say.
    /// </summary>
    public static ReportAge? For(ReportAgeFacts facts, string? collectionId, string? page = null, string? report = null)
    {
        var id = string.IsNullOrWhiteSpace(collectionId) ? facts.PublishedId : collectionId.Trim();
        if (id is null && facts.Known && facts.RunKnown) return null;
        var published = id is not null && id == facts.PublishedId;
        var updating = published && facts.CiCopiesUpdating;
        if (!facts.Known || id is null) return new(false, false, id, published ? facts.PublishedTime : null, []) { CiCopiesUpdating = updating };
        if (!facts.Marks.TryGetValue(id, out var mark)) return new(true, false, id, published ? facts.PublishedTime : null, []) { CiCopiesUpdating = updating };
        var known = !mark.PerReport || mark.Reports.Count > 0;
        return new(known, !mark.PerReport, id, published ? facts.PublishedTime : null,
            mark.ReportsOn(page, report).OrderBy(r => r.FromUtc is null).ThenBy(r => r.FromUtc).ThenBy(r => r.DisplayName, StringComparer.Ordinal).ToList()) { CiCopiesUpdating = updating };
    }

    /// The reports the page is narrowed to that are switched off in Settings: an empty list of one is not "nothing found".
    public IReadOnlyList<SwitchedOffReport> Off { get; init; } = [];
    /// False = whether the report is switched off could not be read.
    public bool OffKnown { get; init; } = true;

    /// Every report shown is from the run: nothing to add.
    public bool Quiet => Known && !Partial && Reports.Count == 0 && Off.Count == 0;

    /// The machines and other assets were still being brought up to this run. A page says it in its run line; everything else says it here.
    public bool CiCopiesUpdating { get; init; }
    public const string CiCopiesUpdatingWords = "its machines and other assets were still being updated, so an asset and its findings can be of two runs";

    /// Nothing at all to say in a file, a mail or an answer.
    public bool NothingToSay => Quiet && !CiCopiesUpdating;

    /// The report whose data is the oldest (null = none has an earlier result).
    public CarriedReport? Oldest => Reports.FirstOrDefault(r => r.FromUtc is not null);

    /// A report of the run has no complete result, now or earlier: the run is not called complete anywhere.
    public bool Gap => Known && !Partial && Reports.Any(r => r.FromUtc is null);

    /// The sentences of the line, each with the reports it names: "complete, with 1 carried report: " and them; with a gap
    /// "1 report has no result yet: " first, then "1 report is from an earlier run: ".
    public IReadOnlyList<(string Lead, IReadOnlyList<CarriedReport> Reports)> Groups
    {
        get
        {
            if (!Known) return [(NotRead, [])];
            static string N(int n, string one, string many) => n.ToString(CultureInfo.InvariantCulture) + " " + (n == 1 ? one : many);
            if (!Gap)
                return [((Partial ? PartialWords : "complete") + (Reports.Count == 0 ? "" : ", with " + N(Reports.Count, "carried report", "carried reports") + ": "), Reports)];
            var g = new List<(string, IReadOnlyList<CarriedReport>)>();
            void Add(IEnumerable<CarriedReport> of, string one, string many) { var r = of.ToList(); if (r.Count > 0) g.Add((N(r.Count, one, many) + ": ", r)); }
            Add(Reports.Where(r => r.NoResult), "report has no result yet", "reports have no result yet");
            Add(Reports.Where(r => r.FromUtc is null && !r.NoResult), "report shows only what the last run found, which did not finish it", "reports show only what the last run found, which did not finish them");
            Add(Reports.Where(r => r.FromUtc is not null), "report is from an earlier run", "reports are from an earlier run");
            return g;
        }
    }

    /// One report's words around its dates (Date null = the words are all in Before), after the lead of its group: from when its
    /// result is, and -- when several runs in a row did not complete it -- since when (Since, always the last word; null = After
    /// ends the sentence).
    public static (string Before, DateTime? Date, string After, DateTime? Since) Words(CarriedReport r) =>
        r.FromUtc is { } from ? (r.DisplayName + ": from ", from, r.Since is null ? ", the last run did not finish it" : SinceWords, r.Since)
        : (r.DisplayName, null, r.Since is null ? "" : SinceWords, r.Since);

    private const string SinceWords = ", not complete since ";

    /// What an empty list of this report does NOT show, in the words of its subject.
    public static string Unknown(string reportName)
    {
        if (reportName.StartsWith("Attack_Paths", StringComparison.OrdinalIgnoreCase)) return "whether there are attack paths";
        var s = ReportScopeSubjects.Of(reportName);
        if (s is null) return "whether there is something to find";
        if (s.Contains("identity-user") || s.Contains("service-principal")) return "whether accounts are at risk";
        if (s.Contains("vulnerability")) return "whether CVEs are missing";
        if (s.Contains("recommendation")) return "whether recommendations are open";
        if (s.Contains("public-ip")) return "whether ports are open";
        return "whether assets need attention";
    }

    /// The words around the date in the place of an empty list: "[report] has not been completed since [date]: an empty list does not show ..."
    public static (string Before, DateTime? Date, string After) EmptyWords(CarriedReport r) =>
        r.FromUtc is { } from ? (r.DisplayName + " has not been completed since ", from, ": an empty list does not show " + Unknown(r.ReportName) + ".")
        : r.Since is { } since ? (r.DisplayName + " is not complete since ", since, " and has never been completed: an empty list does not show " + Unknown(r.ReportName) + ".")
        : (r.DisplayName + " has never been completed: an empty list does not show " + Unknown(r.ReportName) + ".", null, "");

    /// The whole sentence as plain text, dates as yyyy-MM-dd ("" = nothing to say): exports, mails and answers.
    public string Text() => (Quiet ? CiCopiesUpdating ? "complete" : "" : AgeText()) + (CiCopiesUpdating ? "; " + CiCopiesUpdatingWords : "");

    private string AgeText() => string.Join(". ", Groups.Select(g => g.Lead + string.Join("; ", g.Reports.Select(r =>
    {
        var (before, date, after, since) = Words(r);
        return before + (date is { } d ? d.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : "") + after + (since is { } n ? n.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : "");
    })))) + string.Concat(Off.Select(o =>
    {
        var (before, date, after) = o.Words();
        return "; " + before + (date is { } d ? d.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : "") + after;
    }));

    /// "The run is complete, with ..." for a slide that names the run itself; with a gap only what is missing ("" = nothing to say).
    public string OfTheRun() => NothingToSay ? "" : (Gap ? "" : "The run is ") + Text() + ".";

    /// The sentence with its run ("Run of 2026-12-25 06:00 UTC: complete, with ..."), for an answer or a file without a page around it.
    public string Sentence() => NothingToSay ? "" : (RunTime is { } t ? "Run of " + t.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC: " : "The data shown: ") + Text() + ".";

    /// A file name's part for a file whose columns are fixed by its receiver ("" = nothing to say): "_oldest-device-recommendations-20261219".
    public string FileNamePart()
    {
        if (Quiet) return CiCopiesUpdating ? "_assets-being-updated" : "";
        if (!Known) return "_report-ages-not-read";
        if (Reports.Count == 0 && !Partial) return "_switched-off-" + Slug(Off[0].DisplayName);
        if (Oldest is not { FromUtc: { } from } o) return Reports.Count > 0 ? "_no-result-" + Slug(Reports[0].DisplayName) : "_partial";
        return "_oldest-" + Slug(o.DisplayName) + "-" + from.ToString("yyyyMMdd", CultureInfo.InvariantCulture);
    }

    private static string Slug(string s)
    {
        var t = new string(s.ToLowerInvariant().Select(c => char.IsAsciiLetterOrDigit(c) ? c : '-').ToArray());
        while (t.Contains("--", StringComparison.Ordinal)) t = t.Replace("--", "-", StringComparison.Ordinal);
        return t.Trim('-') is { Length: > 60 } l ? l[..60].TrimEnd('-') : t.Trim('-');
    }
}

/// <summary>The ages read through the Core's SQL reader: the MCP server (the web app has its own, over the same rows and the
/// same text). Kept for a minute, a failed read for a few seconds.</summary>
public sealed class ProSqlReportAges(IProSql sql, TimeProvider clock) : IReportAgeSource
{
    private static readonly IReadOnlyDictionary<string, object?> None = new Dictionary<string, object?>();
    // one reference, so that a request never reads the facts of one read with the time of another
    private sealed record Kept(DateTimeOffset Until, ReportAgeFacts Facts);
    private volatile Kept? _kept;

    public async Task<ReportAgeFacts> ReadAsync(CancellationToken ct)
    {
        if (_kept is { } k && k.Until > clock.GetUtcNow()) return k.Facts;
        ReportAgeFacts facts;
        try
        {
            var run = PublishedRunState.From(await sql.QueryAsync(new SqlQuery(PublishedRun.State, None), ct).ConfigureAwait(false));
            var marks = await sql.QueryAsync(new SqlQuery(CollectionMarks.MarksSql, None), ct).ConfigureAwait(false);
            var reports = marks.Count == 0 ? [] : await sql.QueryAsync(new SqlQuery(CollectionMarks.ReportsSql, None), ct).ConfigureAwait(false);
            facts = new(true, run.ShownTime is null || run.ShownId is not null, run.ShownId, run.ShownTime, CollectionMarks.From(marks, reports));
        }
        catch (Exception) when (!ct.IsCancellationRequested) { facts = ReportAgeFacts.NotRead; }
        _kept = new(clock.GetUtcNow().AddSeconds(facts.Known ? 60 : 10), facts);
        return facts;
    }
}
