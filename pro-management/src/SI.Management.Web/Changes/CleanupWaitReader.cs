using System.Globalization;
using System.Text.RegularExpressions;
using SI.Management.Web.Data;

namespace SI.Management.Web.Changes;

/// <summary>
/// 3.1.121: the rebuild of the findings table that makes the removal of older collections light (engine/pro-settings/
/// SI-ProPartitionMove.ps1) never waits silently. The index build job records why it waits in sidata.PartitionMove
/// '(inplace-state)'; this reads that one row and says it in a full sentence of its own -- the recorded text itself is never shown.
/// </summary>
public sealed class CleanupWaitReader
{
    /// The row only while the findings table is not rebuilt, the feature works (blocked / switched off = no wait) and the job
    /// looked at it lately (it looks again within a week at the latest).
    public const string Sql = """
IF OBJECT_ID(N'sidata.PartitionMove') IS NOT NULL
SELECT s.Note, s.SwappedAt AS NextAt FROM sidata.PartitionMove AS s
 WHERE s.TableName = N'(inplace-state)' AND s.UpdatedAt > DATEADD(day, -14, SYSUTCDATETIME())
   AND NOT EXISTS (SELECT 1 FROM sidata.PartitionMove AS f WHERE f.TableName = N'Finding' AND f.State IN (N'done', N'blocked', N'stopped'));
""";

    private readonly ISqlExecutor _sql;
    public CleanupWaitReader(ISqlExecutor sql) => _sql = sql;

    /// null = nothing waits, or nothing is recorded.
    public async Task<string?> ReadAsync(CancellationToken ct)
    {
        var row = (await _sql.QueryAsync(Sql, new Dictionary<string, object?>(), ct)).FirstOrDefault(r => r.ContainsKey("Note"));
        return row is null ? null : Text(row.Str("Note"), row.Date("NextAt"));
    }

    /// PURE. The sentence for what is recorded: a table too large to be rebuilt by itself, too short a window (with the hours), a full log, a full database; null = anything else.
    public static string? Text(string? note, DateTime? nextUtc)
    {
        if (string.IsNullOrWhiteSpace(note)) return null;
        const string meanwhile = "Older collections are removed as before until then.";
        var big = Regex.Match(note, @"^too large: the table has about (\d{1,6}) GB, more than the (\d{1,6}) GB");
        if (big.Success)
            return $"The table with your findings is not rebuilt: it has about {big.Groups[1].Value} GB, and SecurityInsight rebuilds it by itself up to {big.Groups[2].Value} GB. The table stays as it is, older collections are removed a little at a time, and there is nothing for you to do.";
        var w = Regex.Match(note, @"^waits for about (\d{1,4}) free hour");
        if (w.Success)
            return $"The table with your findings is rebuilt once in the hours when nothing runs. It waits for about {w.Groups[1].Value} free hour(s) in a row. {meanwhile}";
        var log = note.Contains("the database's log is full", StringComparison.Ordinal) || note.Contains("the database's log has too little free room", StringComparison.Ordinal);
        if (!log && !note.Contains("the database is full", StringComparison.Ordinal)) return null;
        var after = nextUtc is { } n ? $" after {n.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)} UTC" : "";
        return (log ? "The table with your findings was not rebuilt: the database's log has too little room. "
                    : "The table with your findings was not rebuilt: the database is full. ")
             + $"Nothing was changed, and SecurityInsight tries again by itself{after}. {meanwhile} "
             + (log ? "The administrator can give the database's log more room; on Azure SQL Database, ask SecurityInsight support if this stays."
                    : "The administrator can raise the database's maximum size.");
    }
}
