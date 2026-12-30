using Microsoft.Extensions.Caching.Memory;
using SI.Management.Core.ProData;
using SI.Management.Web.Data;

namespace SI.Management.Web.Collection;

/// <summary>
/// ONE TRUSTED RUN (owner 2026-10-19: "we need the views to use last know good run" / "and not show some parts from recent
/// run and some from last known good run"): the line in the header of every page that says which run the pages show, in
/// plain words -- "Data from the run of 19-10-2026 08:00 · a newer run is in progress", or "· the newest run did not
/// complete -- showing the last complete one" (an admin also gets the link to the pipeline). No internal names.
/// </summary>
public static class PublishedRunNoticeText
{
    public const string Lead = "Data from the run of ";
    /// 3.1.121: which run is shown could not be read (never silence).
    public const string NotRead = "Which run this page shows could not be read right now";
    public const string Running = " · a newer run is in progress";
    public const string NotComplete = " · the newest run did not complete — showing the last complete one";
    /// ... and there is no complete one to show: no run was ever published (HeldRun.cs says why and what to do).
    public const string HeldFirst = " · the last run was held back by its check and there is no earlier complete one, so some figures are not shown";
    public const string Partial = " · a part of this run is from an earlier result";
    /// review S2: the findings per CI are not the shown run's (their part of the data sync failed) -- followed by their time,
    /// so the CI pages never present that copy as current.
    public const string CiFindingsAsOf = " · findings per CI as of ";

    /// 3.1.88 (#1650, owner 2026-12-09): a run is shown as soon as its data sync has finished -- since SI_Data_ShowFindingsFirst as
    /// soon as its findings are stored, before its remediation tasks. While its last steps still run
    /// the line says so -- no newer data is on its way from it ...
    public const string Finishing = " · this run is finishing its last steps (its remediation tasks, the daily mail and the checks)";
    /// ... and when those last steps then did not complete, its data is still what the pages show: said plainly, not as a warning.
    public const string LastStepsIncomplete = " · the last steps of this run (its remediation tasks, the daily mail or the checks) did not complete";

    /// 3.1.107 (#1741): the pointer moved to the run shown, and the copies the CI and asset pages read are still being written
    /// (sidata.PublishedRun CopiedAt older than PublishedAt) -- said plainly until they are done.
    public const string CiCopiesUpdating = " · CI pages are being updated to the newest run";

    /// PURE. What follows the time ("" = nothing): a run going now wins over a run that did not complete.
    public static string Tail(PublishedRunState s) =>
        (s.Running ? (s.ShownRunFinishing ? Finishing : Running)
         : s.RefusedAt is not null ? (s.ShownRunIncomplete ? LastStepsIncomplete : HeldRun.Is(s) ? HeldFirst : NotComplete) : "") + (s.Partial ? Partial : "")
        + (s.CiCopiesUpdating ? CiCopiesUpdating : "");

    /// PURE. Whether the line is a warning: the newest run did not complete and the pages show an earlier one. Not when the
    /// run that did not complete is the one shown (its data is complete; only its last steps did not finish).
    public static bool Warn(PublishedRunState s) => !s.Running && s.RefusedAt is not null && !s.ShownRunIncomplete;

    /// PURE. Whether the line links to the pipeline (an admin, and the newest run did not complete).
    public static bool LinkToPipeline(PublishedRunState s, bool isAdmin) => isAdmin && !s.Running && s.RefusedAt is not null && !HeldRun.Is(s);
}

/// <summary>Which run the pages show, for the header line. Read-only, one small read, kept for <see cref="SqlPublishedRunNotices.Ttl"/>. NEVER throws.</summary>
public interface IPublishedRunNotices
{
    /// <see cref="PublishedRunState.None"/> when there is nothing to say (no data yet, or a database the update has not reached).
    Task<PublishedRunState> CurrentAsync(CancellationToken ct);
}

public sealed class SqlPublishedRunNotices : IPublishedRunNotices
{
    public static readonly TimeSpan Ttl = TimeSpan.FromSeconds(30);
    private const string CacheKey = "published-run-notice";

    private readonly ISqlExecutor _sql;
    private readonly IMemoryCache? _cache;
    private readonly ILogger<SqlPublishedRunNotices>? _log;
    public SqlPublishedRunNotices(ISqlExecutor sql, IMemoryCache? cache = null, ILogger<SqlPublishedRunNotices>? log = null) { _sql = sql; _cache = cache; _log = log; }

    public async Task<PublishedRunState> CurrentAsync(CancellationToken ct)
    {
        if (_cache is not null && _cache.TryGetValue(CacheKey, out PublishedRunState? hit) && hit is not null) return hit;
        var state = PublishedRunState.None;
        try
        {
            var rows = await _sql.QueryAsync(PublishedRun.State, new Dictionary<string, object?>(), ct);
            state = PublishedRunState.From(rows.Select(r => (IReadOnlyDictionary<string, object?>)r).ToList());
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log?.LogWarning(ex, "which run the pages show could not be read -- the pages say so");
            state = PublishedRunState.None with { Unread = true };
        }
        _cache?.Set(CacheKey, state, Ttl);
        return state;
    }
}
