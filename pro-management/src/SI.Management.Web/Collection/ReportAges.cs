using SI.Management.Core.ProData;
using SI.Management.Web.Auth;
using SI.Management.Web.Data;

namespace SI.Management.Web.Collection;

/// <summary>The web app's source of the reports' ages: the run line's state and the marks, each kept as it already was. The
/// words are <see cref="ReportAge"/>'s (SI.Management.Core), for every page, export, mail and answer.</summary>
public sealed class WebReportAges(IPublishedRunNotices runs, IPartialCollections marks) : IReportAgeSource
{
    public async Task<ReportAgeFacts> ReadAsync(CancellationToken ct)
    {
        var run = await runs.CurrentAsync(ct);
        var (known, m) = await marks.ReadAsync(ct);
        return new(known, !run.Unread && (run.ShownTime is null || run.ShownId is not null), run.ShownId, run.ShownTime, m) { CiCopiesUpdating = run.CiCopiesUpdating };
    }
}

/// <summary>The reports switched off in Settings. NEVER throws (but for a cancelled request): a failed read answers Known = false.</summary>
public interface ISwitchedOffReports
{
    Task<(bool Known, IReadOnlyList<SwitchedOffReport> Reports)> ReadAsync(CancellationToken ct);
}

/// <summary>From the settings database, kept for a minute (a failed read for a few seconds). Only a report this release ships.</summary>
public sealed class SqlSwitchedOffReports(ISqlExecutor sql, TimeProvider clock, ILogger<SqlSwitchedOffReports> log) : ISwitchedOffReports
{
    public const string ReadSql = """
IF OBJECT_ID(N'cfg.ItemOverride') IS NULL OR OBJECT_ID(N'cfg.Template') IS NULL
    SELECT CAST(NULL AS nvarchar(256)) AS SwitchedOffReport, CAST(NULL AS nvarchar(256)) AS UpdatedBy, CAST(NULL AS datetime2(0)) AS UpdatedAt WHERE 1 = 0;
ELSE
    SELECT SUBSTRING(o.ItemKey, 8, 256) AS SwitchedOffReport, o.UpdatedBy, o.UpdatedAt
    FROM cfg.ItemOverride AS o JOIN cfg.Template AS t ON t.Kind = o.Kind AND t.ItemKey = o.ItemKey AND t.RetiredAt IS NULL
    WHERE o.Kind = N'rareport' AND o.State = N'disable' AND o.ItemKey LIKE N'report/%' ORDER BY o.ItemKey;
""";
    private sealed record Kept(DateTimeOffset Until, bool Known, IReadOnlyList<SwitchedOffReport> Reports);
    private volatile Kept? _kept;

    public async Task<(bool Known, IReadOnlyList<SwitchedOffReport> Reports)> ReadAsync(CancellationToken ct)
    {
        if (_kept is { } k && k.Until > clock.GetUtcNow()) return (k.Known, k.Reports);
        Kept now;
        try
        {
            var rows = await sql.QueryAsync(ReadSql, new Dictionary<string, object?>(), ct);
            now = new(clock.GetUtcNow().AddSeconds(60), true, rows.Where(r => r.Str("SwitchedOffReport") is { Length: > 0 })
                .Select(r => new SwitchedOffReport(r.Str("SwitchedOffReport")!, r.Str("UpdatedBy"), r.Date("UpdatedAt"))).ToList());
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            log.LogWarning(ex, "the reports switched off in Settings could not be read");
            now = new(clock.GetUtcNow().AddSeconds(10), false, []);
        }
        _kept = now;
        return (now.Known, now.Reports);
    }
}

/// <summary>
/// The age of what ONE request shows. A page says what it shows -- the collection when the reader chose one, the report when
/// it is narrowed to one -- with <see cref="Shows"/>; the layouts, the exports and the file names then ask here. A page that
/// says nothing shows the published run and every report that feeds it, so a new page is right without knowing about this.
/// </summary>
public static class ReportAgeView
{
    private const string CollectionKey = "si:report-age:collection";
    private const string ReportKey = "si:report-age:report";
    private static readonly AsyncLocal<HttpContext?> Ambient = new();

    /// The request, for code without it at hand (the exports): set per request in Program.cs.
    public static HttpContext? Current { get => Ambient.Value; set => Ambient.Value = value; }

    public static void Shows(HttpContext? http, string? collectionId, string? report = null)
    {
        if (http is null) return;
        if (!string.IsNullOrWhiteSpace(collectionId)) http.Items[CollectionKey] = collectionId;
        if (!string.IsNullOrWhiteSpace(report)) http.Items[ReportKey] = report;
    }

    /// PURE. What the request shows, of facts already read (the figures of a page ask this: Pages/Shared/Found.cs).
    public static ReportAge? Of(HttpContext http, ReportAgeFacts facts, string? collectionId) =>
        ReportAge.For(facts, collectionId ?? http.Items[CollectionKey] as string, http.Request.RouteValues["page"] as string, http.Items[ReportKey] as string);

    /// The age for the request (null = nothing to say: no data yet).
    public static async Task<ReportAge?> OfAsync(HttpContext http, string? collectionId, CancellationToken ct)
    {
        if (http.RequestServices.GetService<IReportAgeSource>() is not { } source) return null;
        var report = http.Items[ReportKey] as string;
        var age = Of(http, await source.ReadAsync(ct), collectionId);
        // narrowed to a report that is switched off: it says so (a one-page link never names who did it)
        if (age is null || string.IsNullOrWhiteSpace(report) || http.RequestServices.GetService<ISwitchedOffReports>() is not { } offs) return age;
        var (known, off) = await offs.ReadAsync(ct);
        var asked = report.Split(['|', ','], StringSplitOptions.TrimEntries);
        return age with { OffKnown = known, Off = off.Where(o => asked.Contains(o.ReportName, StringComparer.OrdinalIgnoreCase)).Select(o => http.User.IsMagic() ? o with { By = null } : o).ToList() };
    }

    /// The age for an export of <paramref name="collectionId"/> (null = what the page shows); null when there is nothing to add.
    public static async Task<ReportAge?> ExportAsync(string? collectionId, CancellationToken ct) =>
        Current is { } http && await OfAsync(http, collectionId, ct) is { NothingToSay: false } age ? age : null;

    /// The age of a collection outside a request (the mails, the presentation): every report counts.
    public static async Task<ReportAge?> OfAsync(IServiceProvider? services, string? collectionId, CancellationToken ct) =>
        services?.GetService(typeof(IReportAgeSource)) is IReportAgeSource s && ReportAge.For(await s.ReadAsync(ct), collectionId) is { NothingToSay: false } age ? age : null;
}
