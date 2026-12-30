using Microsoft.AspNetCore.Mvc.Filters;
using SI.Management.Core.ProData;
using SI.Management.Web.Auth;
using SI.Management.Web.Collection;

namespace SI.Management.Web.Pages;

/// <summary>
/// A FIGURE MADE OF FINDINGS, AS A PAGE OR AN EXPORT SHOWS IT (3.1.122). The rule and the words are <see cref="FigureCompleteness"/>'s;
/// this only knows which run and which reports THIS request shows, so a page writes Found.AtLeast(n) where it wrote Fmt.Int(n).
/// Asked at the time of use: what the page narrowed itself to (<see cref="ReportAgeView.Shows"/>) counts. When a figure was not
/// complete, the run line of the layout says once what is missing (<see cref="Said"/>, _RunLine.cshtml).
/// A mail or a file made outside a request gives its own completeness (<see cref="With"/>).
/// </summary>
public static class Found
{
    private const string FactsKey = "si:found:facts";
    private const string SaidKey = "si:found:said";
    private const string EarlierKey = "si:found:earlier";
    private static readonly AsyncLocal<FigureCompleteness?> Given = new();

    /// What the request's figures are read against, read once before the handler (<see cref="FoundPageFilter"/>).
    public static void Keep(HttpContext http, ReportAgeFacts facts) => http.Items[FactsKey] = facts;

    /// The completeness for code outside a request, until the returned scope ends.
    public static IDisposable With(FigureCompleteness completeness)
    {
        var before = Given.Value;
        Given.Value = completeness;
        return new Scope(before);
    }

    private sealed class Scope(FigureCompleteness? before) : IDisposable
    {
        public void Dispose() => Given.Value = before;
    }

    /// Of the run the page shows.
    public static FigureCompleteness Now => Of(null);

    /// Of one run (null = the one the page shows): a trend asks for every point's own run.
    public static FigureCompleteness Of(string? collectionId)
    {
        if (Given.Value is { } given) return given;
        return Ask((http, facts) => FigureCompleteness.Of(ReportAgeView.Of(http, facts, collectionId)),
            (facts, c) => collectionId is null || collectionId == facts?.PublishedId ? SaidKey : EarlierKey);
    }

    /// Of a figure made of several days: every run from the day <paramref name="from"/> up to and with the day <paramref name="to"/>.
    public static FigureCompleteness During(DateOnly from, DateOnly to)
    {
        if (Given.Value is { } given) return given;
        return Ask((http, facts) => FigureCompleteness.During(facts, Utc(from), Utc(to.AddDays(1)), http.Request.RouteValues["page"] as string), (_, _) => EarlierKey);
    }
    private static DateTime Utc(DateOnly d) => d.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc);

    private static FigureCompleteness Ask(Func<HttpContext, ReportAgeFacts, FigureCompleteness> of, Func<ReportAgeFacts?, FigureCompleteness, string> key)
    {
        if (ReportAgeView.Current is not { } http) return FigureCompleteness.Whole;
        var facts = http.Items[FactsKey] as ReportAgeFacts;
        // a request that never read them (no page: an endpoint) does not know, unless this app has no source at all
        var c = facts is not null ? of(http, facts) : http.RequestServices?.GetService(typeof(IReportAgeSource)) is null ? FigureCompleteness.Whole : new(false, false, []);
        if (!c.Complete)
        {
            var k = key(facts, c);
            http.Items[k] = http.Items[k] is FigureCompleteness before ? FigureCompleteness.All([before, c]) : c;
        }
        return c;
    }

    /// What the layout says once for the figures of the page ("" = every figure asked for was complete, or none was asked for).
    public static string Said(HttpContext http) => http.Items[SaidKey] is FigureCompleteness c ? c.Line : http.Items[EarlierKey] is FigureCompleteness e ? e.EarlierLine : "";

    /// What the figures of the run shown are made without (null = none asked, or they are complete): the run line adds it to its own sentence.
    public static FigureCompleteness? SaidOfRun(HttpContext http) => http.Items[SaidKey] as FigureCompleteness;

    /// A count on a tile or in a sentence: "at least 12"; 0 = "not known". <paramref name="of"/>: another run, or one subject only.
    public static string AtLeast(long? value, FigureCompleteness? of = null) => (of ?? Now).Count(value, v => Fmt.Int(v));

    /// A count in a table: the number, 0 = "not known"; the page says once that every number is at least what is shown.
    public static string Cell(long? value, FigureCompleteness? of = null) => (of ?? Now).Cell(value, v => Fmt.Int(v));

    /// The count with its noun, for a heading.
    public static string Counted(long value, string one, string many, FigureCompleteness? of = null) => (of ?? Now).Counted(value, v => Fmt.Int(v), one, many);

    /// A highest risk score or a sum of scores: another finding can only raise it.
    public static string Highest(double? score, FigureCompleteness? of = null) => (of ?? Now).Least(score, v => Fmt.Score(v));

    /// The same in a table.
    public static string HighestCell(double? score, FigureCompleteness? of = null) => score is null ? "–" : (of ?? Now) is { Complete: false } && score == 0 ? FigureCompleteness.NotKnown : Fmt.Score(score);

    /// An average risk score, a share.
    public static string Average(double? score, FigureCompleteness? of = null) => score is null ? "–" : (of ?? Now).Other(Fmt.Score(score));
    public static string Share(string shown, FigureCompleteness? of = null) => (of ?? Now).Other(shown);

    /// A table's cell by its column (null = shown as it is).
    public static string? Column(string key, IReadOnlyDictionary<string, object?> row) => row.TryGetValue(key, out var v) ? Now.Column(key, v) : null;
    /// The same for a list of CIs: a CI's own scores are the sum of its findings.
    public static string? CiColumn(string key, IReadOnlyDictionary<string, object?> row) => key is "RiskScore" or "WeightedRiskScore" ? row.TryGetValue(key, out var v) ? Now.Column("RiskTotal", v) : null : Column(key, row);

    /// "Nothing was found."
    public static string Nothing(string sentence, FigureCompleteness? of = null) => (of ?? Now).Nothing(sentence);

    /// A change between two runs: not judged when one of them misses a report the other has, or both miss one.
    public static ChangeSince Change(ChangeSince change, string? nowId, string? thenId) => change with { Instead = Of(nowId).InsteadOfChange(Of(thenId)) };
}

/// <summary>Reads, once per page request and before its handler, what the figures are made without. A read that fails answers "not
/// known" (the source never throws), and so does the page.</summary>
public sealed class FoundPageFilter : IAsyncPageFilter
{
    public Task OnPageHandlerSelectionAsync(PageHandlerSelectedContext context) => Task.CompletedTask;

    public async Task OnPageHandlerExecutionAsync(PageHandlerExecutingContext context, PageHandlerExecutionDelegate next)
    {
        var http = context.HttpContext;
        if (http.RequestServices.GetService<IReportAgeSource>() is { } source) Found.Keep(http, await source.ReadAsync(http.RequestAborted));
        if (http.RequestServices.GetService<IPublishedRunNotices>() is { } runs) 
            await HeldRun.KeepAsync(http, await runs.CurrentAsync(http.RequestAborted), async () => !http.User.IsMagic()
                && !(http.RequestServices.GetService<DepartmentScopePageFilter>() is { } limit && await limit.LimitedAsync(http.User, http.RequestAborted)));
        await next();
    }
}
