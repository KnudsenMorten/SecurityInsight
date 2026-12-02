using System.Globalization;
using Microsoft.Extensions.Caching.Memory;
using SI.Management.Web.Data;

namespace SI.Management.Web.Collection;

/// <summary>
/// 3.1.66 S0-7b: an EARLIER collection whose assets a merge changed after it was built, and that the data sync has not rebuilt
/// yet (sidata.ViewState 'merge-pending:&lt;collection&gt;', written by the data sync's run, removed by its idle mode once the
/// collection is rebuilt -- engine\pro-data\_shared\SI-DataSyncIdle.ps1). Its findings already carry the merged assets; its
/// counts, summaries and lists show it as it was built until then. Said on its pages and in its exports, never hidden.
/// </summary>
public sealed record MergeRebuildMark(string CollectionId, DateTime? SinceUtc)
{
    /// The words of the picker's badge and the exports' line.
    public const string Badge = "Updating";

    /// The page's notice.
    public const string Text = "Updating after a device merge - shown as before until done";
}

/// <summary>
/// 3.1.66 S0-7c: What changed of collection B was compared with the collection before it (A) while A waited for its rebuild
/// (Pending), or was compared again once A was rebuilt (Rebuilt, with when) -- sidata.ViewState 'changes-span:&lt;B&gt;' =
/// 'pending:&lt;A&gt;' | 'rebuilt:&lt;A&gt;:&lt;time&gt;'. The page says so for that pair only.
/// </summary>
public sealed record ChangesSpanMark(string CollectionId, string PrevCollectionId, bool Pending, DateTime? RebuiltUtc)
{
    public string Text => Pending
        ? "Compared across two versions"
        : "This comparison was made again after the earlier collection was rebuilt (after an asset merge or a rules update) -- a few rows may have moved since it was first shown.";
}

/// The marks, read together (one small read, kept a minute like the partial marks).
public sealed record RebuildMarks(IReadOnlyDictionary<string, MergeRebuildMark> Merge, IReadOnlyDictionary<string, ChangesSpanMark> Changes)
{
    public static readonly RebuildMarks None = new(new Dictionary<string, MergeRebuildMark>(), new Dictionary<string, ChangesSpanMark>());

    /// The merge mark of a collection, or null.
    public MergeRebuildMark? MergeOf(string? collectionId) => collectionId is not null && Merge.TryGetValue(collectionId, out var m) ? m : null;

    /// The What changed mark of the pair (B = <paramref name="collectionId"/>, A = <paramref name="prevCollectionId"/>), or null
    /// when the shown pair is another one.
    public ChangesSpanMark? ChangesOf(string? collectionId, string? prevCollectionId) =>
        collectionId is not null && prevCollectionId is not null && Changes.TryGetValue(collectionId, out var c) && c.PrevCollectionId == prevCollectionId ? c : null;

    /// PURE. The marks from the rows (Name, Value); a row in no known form is left out.
    public static RebuildMarks Parse(IEnumerable<(string? Name, string? Value)> rows)
    {
        var merge = new Dictionary<string, MergeRebuildMark>(StringComparer.Ordinal);
        var changes = new Dictionary<string, ChangesSpanMark>(StringComparer.Ordinal);
        foreach (var (name, value) in rows)
        {
            if (string.IsNullOrEmpty(name)) continue;
            if (name.StartsWith("merge-pending:", StringComparison.Ordinal))
            {
                var id = name["merge-pending:".Length..].Trim();
                if (id.Length == 0) continue;
                merge[id] = new MergeRebuildMark(id, Time(value));
            }
            else if (name.StartsWith("changes-span:", StringComparison.Ordinal) && value is not null)
            {
                var id = name["changes-span:".Length..].Trim();
                if (id.Length == 0) continue;
                var parts = value.Split(':', 3);
                if (parts.Length < 2 || parts[1].Trim().Length == 0) continue;
                if (parts[0] == "pending") changes[id] = new ChangesSpanMark(id, parts[1], true, null);
                else if (parts[0] == "rebuilt") changes[id] = new ChangesSpanMark(id, parts[1], false, parts.Length > 2 ? Time(parts[2]) : null);
            }
        }
        return new RebuildMarks(merge, changes);
    }

    private static DateTime? Time(string? text) =>
        DateTime.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var t) ? DateTime.SpecifyKind(t, DateTimeKind.Utc) : null;
}

/// The lines an export of a marked collection carries (the Export sheet), the same words the page shows.
public static class RebuildMarkView
{
    /// The export's lines for <paramref name="collectionId"/>: the merge mark's sentence when it has one, else none. Never throws.
    public static async Task<IReadOnlyList<string>> ExportLinesAsync(IRebuildMarks marks, string? collectionId, CancellationToken ct)
    {
        try { return (await marks.MarksAsync(ct)).MergeOf(collectionId) is null ? Array.Empty<string>() : new[] { MergeRebuildMark.Text }; }
        catch (Exception ex) when (ex is not OperationCanceledException) { return Array.Empty<string>(); }
    }

    /// The CSV file name's part for a marked collection ('' when not marked): a CSV has no Export sheet, so its name says it.
    public static async Task<string> CsvNamePartAsync(IRebuildMarks? marks, string? collectionId, CancellationToken ct)
    {
        if (marks is null || collectionId is null) return "";
        try { return (await marks.MarksAsync(ct)).MergeOf(collectionId) is null ? "" : "-updating"; }
        catch (Exception ex) when (ex is not OperationCanceledException) { return ""; }
    }
}

/// The request's marks, for code without services at hand (the Excel export): set per request in Program.cs.
public static class RebuildMarkScope
{
    private static readonly AsyncLocal<IRebuildMarks?> Ambient = new();
    public static IRebuildMarks? Current { get => Ambient.Value; set => Ambient.Value = value; }
}

/// Read-only; a database without sidata.ViewState has no marks. NEVER throws: a failed read shows no mark and is logged.
public interface IRebuildMarks
{
    Task<RebuildMarks> MarksAsync(CancellationToken ct);
}

public sealed class SqlRebuildMarks : IRebuildMarks
{
    public const string MarksSql = """
IF OBJECT_ID(N'sidata.ViewState') IS NULL
    SELECT TOP (0) CAST(NULL AS nvarchar(64)) AS Name, CAST(NULL AS nvarchar(64)) AS Value;
ELSE
    SELECT Name, Value FROM sidata.ViewState WHERE Name LIKE N'merge-pending:%' OR Name LIKE N'changes-span:%';
""";

    private readonly ISqlExecutor _sql;
    private readonly IMemoryCache? _cache;
    private readonly ILogger<SqlRebuildMarks>? _log;
    public SqlRebuildMarks(ISqlExecutor sql, IMemoryCache? cache = null, ILogger<SqlRebuildMarks>? log = null) { _sql = sql; _cache = cache; _log = log; }

    public async Task<RebuildMarks> MarksAsync(CancellationToken ct)
    {
        if (_cache is not null && _cache.TryGetValue("rebuild-marks", out RebuildMarks? hit) && hit is not null) return hit;
        RebuildMarks marks;
        try
        {
            var rows = await _sql.QueryAsync(MarksSql, new Dictionary<string, object?>(), ct);
            marks = RebuildMarks.Parse(rows.Select(r => (r.Str("Name"), r.Str("Value"))));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log?.LogWarning(ex, "the rebuild marks could not be read -- no mark is shown");
            marks = RebuildMarks.None;
        }
        _cache?.Set("rebuild-marks", marks, TimeSpan.FromSeconds(60));
        return marks;
    }
}
