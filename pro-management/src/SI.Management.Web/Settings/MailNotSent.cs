using Microsoft.Extensions.Options;
using SI.Management.Web.Data;
using SI.Management.Web.Exemptions;
using SI.Management.Web.Jobs;

namespace SI.Management.Web.Settings;

/// One mail that did not reach anybody and is not tried again by itself: to whom, what, when, and why in plain words.
public sealed record MailNotSent(string Queue, long Id, string To, string Subject, DateTime? QueuedAt, string Why, bool CanTryAgain, bool MayComeTwice);

/// The list for Settings > E-mail, and the subject of the newest mail that failed.
public sealed record MailNotSentList(IReadOnlyList<MailNotSent> Mails, bool More, string? NewestFailed)
{
    public static readonly MailNotSentList None = new(Array.Empty<MailNotSent>(), false, null);
}

/// <summary>
/// The mails of the queues that are not sent any more: given up after five tries, too old when mail worked again, or not known
/// if they arrived. A person can send one again (never a sign-in mail: its link or code is dead, a new one is asked for).
/// </summary>
public sealed class MailNotSentStore(ISqlExecutor sql, IJobsClient jobs, IOptions<JobsOptions> options, ILogger<MailNotSentStore> log)
{
    public const int Shown = 50;
    /// The tries of the mail job (engine/close-loop/_shared/SI-MailOutbox.ps1).
    public const int MaxTries = 5;
    public const string SignIn = "sign-in";
    public static readonly IReadOnlyList<string> Queues = ["exemption", "report", "governance"];

    private const string All = """
(
    SELECT N'exemption' AS Queue, MailId, Kind, ToList, Subject, QueuedAt, Attempts, LastError FROM cfg.ExemptionMail WHERE SentAt IS NULL AND QueuedAt > DATEADD(day, -30, SYSUTCDATETIME())
    UNION ALL SELECT N'report', MailId, N'report', ToList, Subject, QueuedAt, Attempts, LastError FROM cfg.ReportMail WHERE SentAt IS NULL AND QueuedAt > DATEADD(day, -30, SYSUTCDATETIME())
    UNION ALL SELECT N'governance', MailId, Kind, ToList, Subject, QueuedAt, Attempts, LastError FROM cfg.GovernanceMail WHERE SentAt IS NULL AND QueuedAt > DATEADD(day, -30, SYSUTCDATETIME())
    UNION ALL SELECT N'sign-in', MailId, Kind, ToList, Subject, QueuedAt, Attempts, LastError FROM cfg.SignInMail WHERE SentAt IS NULL AND QueuedAt > DATEADD(day, -30, SYSUTCDATETIME())
) AS q
""";

    /// Not sent and not waiting any more ('sent, not marked' = the mail server took it: not in the list).
    public const string ListSql = "SELECT TOP (51) q.Queue, q.MailId, q.Kind, q.ToList, q.Subject, q.QueuedAt, q.Attempts, q.LastError, DATEDIFF(hour, q.QueuedAt, SYSUTCDATETIME()) AS Hours FROM " + All + """
 WHERE ISNULL(q.LastError, N'') NOT LIKE N'sent, not marked%'
   AND (q.Attempts >= 5 OR q.QueuedAt <= DATEADD(day, -7, SYSUTCDATETIME()) OR (q.Queue = N'sign-in' AND q.QueuedAt <= DATEADD(hour, -24, SYSUTCDATETIME())))
 ORDER BY q.QueuedAt DESC, q.MailId DESC;
""";

    public const string NewestFailedSql = "SELECT TOP (1) q.Queue, q.Kind, q.Subject FROM " + All + " WHERE q.LastError IS NOT NULL AND q.LastError NOT LIKE N'sent, not marked%' ORDER BY q.QueuedAt DESC, q.MailId DESC;";

    /// The mails that stand in no queue (task digest, department report, alarms of the updater ...): somebody did not get one
    /// (engine/_shared/SI-MailTransport.ps1, Write-SIMailNotDelivered). Not sent again: the next one goes to the corrected address.
    public const string Direct = "direct";
    public const string DirectSql = """
IF OBJECT_ID(N'sidata.MailSendRecord') IS NOT NULL AND HAS_PERMS_BY_NAME(N'sidata.MailSendRecord', N'OBJECT', N'SELECT') = 1
SELECT TOP (51) N'direct' AS Queue, CAST(0 AS bigint) AS MailId, JSON_VALUE(LastError, N'$.to') AS ToList, JSON_VALUE(LastError, N'$.subject') AS Subject,
       CreatedAt AS QueuedAt, CAST(5 AS int) AS Attempts, JSON_VALUE(LastError, N'$.why') AS LastError
FROM sidata.MailSendRecord WHERE Kind = N'not-delivered' AND CreatedAt > DATEADD(day, -30, SYSUTCDATETIME()) AND ISJSON(LastError) = 1 ORDER BY CreatedAt DESC;
""";

    /// The Detailed mail of a Risk Analysis run (engine/_shared/data-sql/SI-RaMailOutbox.ps1): finished, but an address never took it or
    /// nobody knows if it arrived. Not sent again: the next run has its own mail.
    public const string RiskAnalysis = "risk-analysis";
    public const string RiskAnalysisSql = """
IF OBJECT_ID(N'sidata.RaMailOutbox') IS NOT NULL AND HAS_PERMS_BY_NAME(N'sidata.RaMailOutbox', N'OBJECT', N'SELECT') = 1
SELECT TOP (51) N'risk-analysis' AS Queue, MailId, CASE WHEN ISJSON(ToJson) = 1 THEN (SELECT STRING_AGG(CONVERT(nvarchar(max), j.[value]), N', ') FROM OPENJSON(ToJson) AS j) ELSE ToJson END AS ToList,
       Subject, CreatedAt AS QueuedAt, Attempts, LastError
FROM sidata.RaMailOutbox WHERE State = N'sent' AND (LastError LIKE N'given up%' OR LastError LIKE N'not known if it arrived%') AND CreatedAt > DATEADD(day, -30, SYSUTCDATETIME()) ORDER BY CreatedAt DESC;
""";

    /// The web app holds no write right on the queues beyond adding a mail: "try again" is this one procedure.
    public const string AgainSql = "EXEC cfg.MailQueueAgain @Queue = @Queue, @MailId = @MailId;";

    private static string SubjectOf(string? queue, string? kind, string? subject) =>
        queue == SignIn && kind != MailTestResult.Kind ? "Sign-in link or code" : subject ?? "";

    /// PURE. Why a mail did not go, in plain words.
    public static string WhyOf(string queue, long tries, string? error)
    {
        var e = (error ?? "").Trim();
        if (queue == Direct && e.StartsWith("not known if it arrived", StringComparison.OrdinalIgnoreCase)) return "Not known if it arrived: " + After(e, ':');
        if (e.StartsWith("not known if it arrived", StringComparison.OrdinalIgnoreCase)) return "Not known if it arrived: the mail server did not answer. " + After(e, ':');
        if (queue == SignIn && !e.StartsWith("given up", StringComparison.OrdinalIgnoreCase) && tries < MaxTries || e.StartsWith("not sent: too old", StringComparison.OrdinalIgnoreCase))
            return "Not sent: too old. The link or code in it was only valid for a short time. Ask for a new one.";
        if (e.StartsWith("not sent:", StringComparison.OrdinalIgnoreCase)) return "Not sent:" + e["not sent:".Length..];
        if (e.StartsWith("given up", StringComparison.OrdinalIgnoreCase)) return "Given up" + e["given up".Length..];
        if (tries >= MaxTries) return $"Given up after {tries} tries: {(e.Length > 0 ? e : "no reason was kept")}";
        return "Not sent: older than 7 days when mail could be sent again." + (e.Length > 0 ? " The last try: " + e : "");
    }
    private static string After(string text, char c) => text.IndexOf(c) is var i and >= 0 ? text[(i + 1)..].Trim() : "";

    public async Task<MailNotSentList> ReadAsync(CancellationToken ct)
    {
        var none = new Dictionary<string, object?>();
        var rows = (await sql.QueryAsync(ListSql, none, ct)).Where(r => r.ContainsKey("Queue")).ToList();
        rows.AddRange((await sql.QueryAsync(DirectSql, none, ct)).Where(r => r.ContainsKey("Queue")));
        rows.AddRange((await sql.QueryAsync(RiskAnalysisSql, none, ct)).Where(r => r.ContainsKey("Queue")));
        rows = rows.OrderByDescending(r => r.Date("QueuedAt")).ToList();
        var newest = (await sql.QueryAsync(NewestFailedSql, none, ct)).FirstOrDefault(r => r.ContainsKey("Queue"));
        var list = rows.Take(Shown).Select(r =>
        {
            var queue = r.Str("Queue") ?? "";
            var why = WhyOf(queue, r.Long("Attempts") ?? 0, r.Str("LastError"));
            return new MailNotSent(queue, r.Long("MailId") ?? 0, (r.Str("ToList") ?? "").Replace(";", ", "), SubjectOf(queue, r.Str("Kind"), r.Str("Subject")), r.Date("QueuedAt"), why,
                Queues.Contains(queue), why.StartsWith("Not known", StringComparison.Ordinal));
        }).ToList();
        return new MailNotSentList(list, rows.Count > Shown, newest is null ? null : SubjectOf(newest.Str("Queue"), newest.Str("Kind"), newest.Str("Subject")));
    }

    /// Puts one mail back in its queue with new tries and wakes the mail job. False = it is not in the list any more.
    public async Task<bool> AgainAsync(string queue, long id, CancellationToken ct)
    {
        if (!Queues.Contains(queue)) return false;
        var n = (await sql.QueryAsync(AgainSql, new Dictionary<string, object?> { ["Queue"] = queue, ["MailId"] = id }, ct)).FirstOrDefault()?.Long("N") ?? 0;
        if (n != 1) return false;
        if (jobs.IsConfigured && !string.IsNullOrWhiteSpace(options.Value.CloseLoopMailJob))
        {
            try { await jobs.StartWithEnvAsync(options.Value.CloseLoopMailJob, new Dictionary<string, string> { [OutboxExemptionMailer.OnlyEnv] = "1" }, ct); }
            catch (Exception ex) when (ex is not OperationCanceledException) { log.LogWarning(ex, "the mail job could not be started -- the mail goes with its next run"); }
        }
        return true;
    }
}
