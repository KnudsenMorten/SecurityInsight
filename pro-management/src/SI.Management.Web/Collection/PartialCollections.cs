using System.Globalization;
using Microsoft.Extensions.Caching.Memory;
using SI.Management.Core.ProData;
using SI.Management.Web.Data;

namespace SI.Management.Web.Collection;

/// <summary>
/// The partial marks, for the "partial" badge wherever a collection is shown (the collection views' picker and header,
/// the departments, the findings browser, the Guards page). Read-only; a database without sidata.CollectionPartial (the
/// data sync adds it with the first released load) has no marks. NEVER throws: a failed read shows no badge and is logged.
/// </summary>
public interface IPartialCollections
{
    Task<IReadOnlyDictionary<string, PartialMark>> MarksAsync(CancellationToken ct);
    /// The marks, and whether they could be read (false = nobody may take "no mark" for "every report is current").
    async Task<(bool Known, IReadOnlyDictionary<string, PartialMark> Marks)> ReadAsync(CancellationToken ct) => (true, await MarksAsync(ct));
}

public sealed class SqlPartialCollections : IPartialCollections
{
    public const string MarksSql = CollectionMarks.MarksSql;
    public const string ReportsSql = CollectionMarks.ReportsSql;

    private readonly ISqlExecutor _sql;
    private readonly IMemoryCache? _cache;
    private readonly ILogger<SqlPartialCollections>? _log;
    public SqlPartialCollections(ISqlExecutor sql, IMemoryCache? cache = null, ILogger<SqlPartialCollections>? log = null) { _sql = sql; _cache = cache; _log = log; }

    public async Task<IReadOnlyDictionary<string, PartialMark>> MarksAsync(CancellationToken ct) => (await ReadAsync(ct)).Marks;

    private sealed record Kept(bool Known, IReadOnlyDictionary<string, PartialMark> Marks);

    public async Task<(bool Known, IReadOnlyDictionary<string, PartialMark> Marks)> ReadAsync(CancellationToken ct)
    {
        if (_cache is not null && _cache.TryGetValue("partial-collections", out Kept? hit) && hit is not null) return (hit.Known, hit.Marks);
        var known = true;
        IReadOnlyDictionary<string, PartialMark> marks = new Dictionary<string, PartialMark>();
        try
        {
            var rows = await _sql.QueryAsync(MarksSql, new Dictionary<string, object?>(), ct);
            IReadOnlyList<SqlRow> reports = Array.Empty<SqlRow>();
            if (rows.Count > 0)
            {
                try { reports = await _sql.QueryAsync(ReportsSql, new Dictionary<string, object?>(), ct); }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    known = false;
                    _log?.LogWarning(ex, "the reports of the partial collections could not be read -- the pages say so");
                }
            }
            marks = CollectionMarks.From(rows, reports);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            known = false;
            _log?.LogWarning(ex, "the partial collection marks could not be read -- the pages say so");
        }
        // a failed read is tried again soon: the pages say "could not be read" until it is answered
        _cache?.Set("partial-collections", new Kept(known, marks), TimeSpan.FromSeconds(known ? 60 : 10));
        return (known, marks);
    }

    public static string Id(long id) => id.ToString(CultureInfo.InvariantCulture);
}
