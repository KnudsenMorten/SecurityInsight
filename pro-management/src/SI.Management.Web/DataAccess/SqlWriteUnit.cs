using Microsoft.Data.SqlClient;

namespace SI.Management.Web.Data;

/// <summary>
/// ONE write of a settings table (cfg.Setting, cfg.Document, cfg.ItemOverride, cfg.Connector). These tables keep their history,
/// and SQL Server refuses a change of a row (error 13535) that a transaction which began LATER has changed first. Nothing is
/// wrong with either write. THE CALLER SAYS BY CALLING THIS that its batch is one unit -- one transaction the batch itself
/// begins and ends with XACT_ABORT ON -- so a failure rolled ALL of it back; the batch text is never judged here. Refused by
/// the history = the WHOLE unit runs again, 3 times in all, after a short random pause: it then begins after the other write,
/// and the version check inside it is made again. Every other failure, and the third refusal, is thrown as it came.
/// The engines' twin: Invoke-SISqlWriteUnit (engine\_shared\SI-SqlRetry.ps1).
/// </summary>
public static class SqlWriteUnit
{
    public const int HistoryRefusal = 13535;
    public const int Attempts = 3;

    /// <summary>PURE. SQL error 13535, by its number.</summary>
    public static bool IsHistoryRefusal(Exception? ex)
    {
        for (; ex is not null; ex = ex.InnerException)
            if (ex is SqlException s && s.Errors.Cast<SqlError>().Any(e => e.Number == HistoryRefusal)) return true;
        return false;
    }

    public static async Task<IReadOnlyList<SqlRow>> WriteUnitAsync(this ISqlExecutor sql, string unit, IReadOnlyDictionary<string, object?> parameters, CancellationToken ct)
    {
        for (var attempt = 1; ; attempt++)
        {
            try { return await sql.QueryAsync(unit, parameters, ct); }
            catch (Exception ex) when (attempt < Attempts && IsHistoryRefusal(ex)) { }
            await Task.Delay(Random.Shared.Next(50 * attempt, 400 * attempt), ct);
        }
    }
}
