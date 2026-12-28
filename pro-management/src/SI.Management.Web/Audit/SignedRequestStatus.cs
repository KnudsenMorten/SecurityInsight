using System.Globalization;
using System.Text.Json;
using SI.Management.Web.Data;

namespace SI.Management.Web.Audit;

/// <summary>
/// #1375 (owner 2026-11-25 ~17:45Z, "Automatic, hide details"): the signed-request state as ONE status line under
/// Operations (on Operations &gt; Guards (safety checks)), and the support-only details (the recorded hashes, the adoption
/// requests, a SuperAdmin's manual adoption) collapsed under it. SecurityInsight adopts by itself once the install has been
/// observe only for 14 days with nothing it would refuse (engine\_shared\SI-SignedRequests.ps1,
/// Get-SISignedRequestAutoDecision); this only reads what the pipeline runner recorded and the audit trail's counts of the
/// last 14 days. Nothing here changes anything.
/// </summary>
public sealed class SignedRequestStatus
{
    public const string StateSql = "IF OBJECT_ID(N'cfg.SignedRequestEnforcement') IS NULL SELECT CAST(NULL AS NVARCHAR(64)) AS RecordedHash WHERE 1 = 0; ELSE SELECT StartedUtc, RecordedHash, Manifest, AdoptedUtc, AdoptedBy, Basis FROM cfg.SignedRequestEnforcement WHERE Id = 1;";
    public const string RequestsSql = "IF OBJECT_ID(N'cfg.SignedRequestAdoption') IS NULL SELECT CAST(NULL AS NVARCHAR(256)) AS RequestedBy WHERE 1 = 0; ELSE SELECT TOP (5) RequestedBy, RequestedUtc, Decision, Reason, DecidedUtc FROM cfg.SignedRequestAdoption ORDER BY AdoptionId DESC;";
    public const string WouldSql = "SELECT COUNT(*) AS N FROM cfg.AuditEvent WHERE Action = N'signedrequest.change.would-refuse' AND TsUtc >= DATEADD(DAY, -14, SYSUTCDATETIME());";
    public const string RefusedSql = "SELECT COUNT(*) AS N FROM cfg.AuditEvent WHERE Action = N'signedrequest.change.refuse' AND TsUtc >= DATEADD(DAY, -14, SYSUTCDATETIME());";
    /// the newest reason SecurityInsight gave (once a day) for not adopting by itself yet
    public const string WaitSql = "SELECT TOP (1) Reason, TsUtc FROM cfg.AuditEvent WHERE Action = N'signedrequest.adoption.auto-wait' AND TsUtc >= DATEADD(DAY, -2, SYSUTCDATETIME()) ORDER BY TsUtc DESC;";
    /// 3.1.122: the newest word on changes that wait because Microsoft's sign-in keys cannot be read (the engine's two actions)
    public const string KeyWaitAction = "signedrequest.change.wait";
    public const string KeyWaitSql = "SELECT TOP (1) Action, Reason FROM cfg.AuditEvent WHERE Action IN (N'signedrequest.change.wait', N'signedrequest.change.wait-over') ORDER BY TsUtc DESC;";
    /// who adopted when SecurityInsight adopted by itself (the engine's $script:SISignedAutoActor)
    public const string AutoActor = "SecurityInsight";
    public const int Days = 14;
    public const string Anchor = "signed-requests";

    public sealed record Kind(string Name, long Rows, string Sha256);
    public sealed record Request(string By, DateTime? At, string? Decision, string? Reason);

    public bool Recorded { get; private set; }
    public DateTime? RecordedUtc { get; private set; }
    public string RecordedHash { get; private set; } = "";
    public DateTime? AdoptedUtc { get; private set; }
    public string? AdoptedBy { get; private set; }
    public List<Kind> Kinds { get; } = new();
    public List<Request> Requests { get; } = new();
    public long WouldRefuse { get; private set; }
    public long Refused { get; private set; }
    public string? WaitReason { get; private set; }
    /// why changes wait and no new run starts (the engine's sentence), null = nothing waits for the keys
    public string? KeyWait { get; private set; }
    /// #1375: how the engine said a SuperAdmin switched it back to observe only ("switched back to observe only by ..."), else null
    public string? Reverted { get; private set; }
    public const string RevertedPrefix = "switched back to observe only";
    public string? Error { get; private set; }
    public bool Adopted => AdoptedUtc is not null;

    private static DateTime? Time(object? v) => v switch { DateTime d => DateTime.SpecifyKind(d, DateTimeKind.Utc), _ => null };
    private static long Count(SqlRow? r) => r?.GetValueOrDefault("N") is { } n and not DBNull ? Convert.ToInt64(n, CultureInfo.InvariantCulture) : 0;

    /// Reads the state; a failed read is said (Error), never thrown.
    public static async Task<SignedRequestStatus> LoadAsync(ISqlExecutor sql, ILogger? log, CancellationToken ct)
    {
        var s = new SignedRequestStatus();
        var none = new Dictionary<string, object?>();
        try
        {
            var row = (await sql.QueryAsync(StateSql, none, ct)).FirstOrDefault();
            if (row is not null)
            {
                s.Recorded = true;
                s.RecordedUtc = Time(row.GetValueOrDefault("StartedUtc"));
                s.RecordedHash = row.GetValueOrDefault("RecordedHash") as string ?? "";
                s.AdoptedUtc = Time(row.GetValueOrDefault("AdoptedUtc"));
                s.AdoptedBy = row.GetValueOrDefault("AdoptedBy") as string;
                if (s.AdoptedUtc is null && row.GetValueOrDefault("Basis") is string b && b.StartsWith(RevertedPrefix, StringComparison.OrdinalIgnoreCase)) s.Reverted = b.Trim();
                if (row.GetValueOrDefault("Manifest") is string m && m.Length > 0)
                {
                    using var doc = JsonDocument.Parse(m);
                    if (doc.RootElement.TryGetProperty("kinds", out var ks) && ks.ValueKind == JsonValueKind.Array)
                        foreach (var k in ks.EnumerateArray())
                            s.Kinds.Add(new Kind(k.GetProperty("kind").GetString() ?? "", k.GetProperty("rows").GetInt64(), k.GetProperty("sha256").GetString() ?? ""));
                }
            }
            foreach (var r in await sql.QueryAsync(RequestsSql, none, ct))
                s.Requests.Add(new Request(r.GetValueOrDefault("RequestedBy") as string ?? "", Time(r.GetValueOrDefault("RequestedUtc")), r.GetValueOrDefault("Decision") as string, r.GetValueOrDefault("Reason") as string));
            s.WouldRefuse = Count((await sql.QueryAsync(WouldSql, none, ct)).FirstOrDefault());
            if (s.Adopted)
            {
                s.Refused = Count((await sql.QueryAsync(RefusedSql, none, ct)).FirstOrDefault());
                if ((await sql.QueryAsync(KeyWaitSql, none, ct)).FirstOrDefault() is { } kw && kw.GetValueOrDefault("Action") as string == KeyWaitAction) s.KeyWait = kw.GetValueOrDefault("Reason") as string;
            }
            else s.WaitReason = (await sql.QueryAsync(WaitSql, none, ct)).FirstOrDefault()?.GetValueOrDefault("Reason") as string;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log?.LogError(ex, "the signed-request state could not be read");
            s.Error = "The signed-request state could not be read from the database. The details are in the web app's log; try again in a few minutes.";
        }
        return s;
    }

    /// The states of the one line.
    public enum LineState { Unknown, NotRecorded, Protected, Observing, WouldRefuse, Waiting, Reverted, KeysWait }

    /// PURE. The state of the line and its words (plain, the page's own terms).
    public static (LineState State, string Text) Line(SignedRequestStatus s, DateTime nowUtc)
    {
        static string D(DateTime? d) => d is { } x ? x.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : "?";
        if (s.Error is not null) return (LineState.Unknown, "Signed requests: the state could not be read -- try again in a few minutes.");
        if (!s.Recorded) return (LineState.NotRecorded, "Signed requests: not recorded yet -- the pipeline runner records the configuration at its next wake-up.");
        if (s.Adopted && !string.IsNullOrWhiteSpace(s.KeyWait)) return (LineState.KeysWait, "Signed requests: " + s.KeyWait.Trim());
        if (s.Adopted)
        {
            var by = string.Equals(s.AdoptedBy, AutoActor, StringComparison.OrdinalIgnoreCase)
                ? "adopted by SecurityInsight by itself" : "adopted by " + (string.IsNullOrWhiteSpace(s.AdoptedBy) ? "a SuperAdmin" : s.AdoptedBy);
            return (LineState.Protected, string.Create(CultureInfo.InvariantCulture,
                $"Signed requests: protected since {D(s.AdoptedUtc)} ({by}) · {s.Refused} refused in {Days} days"));
        }
        if (s.WouldRefuse > 0)
            return (LineState.WouldRefuse, string.Create(CultureInfo.InvariantCulture,
                $"Signed requests: {s.WouldRefuse} change(s) would be refused -- not adopted. Observing since {D(s.RecordedUtc)}; SecurityInsight adopts by itself once {Days} days in a row show none ({SI.Management.Web.Navigation.NavModel.PathOf("/Admin/History")} lists them: signedrequest.change.would-refuse)."));
        var on = s.RecordedUtc?.AddDays(Days);
        // #1375: a SuperAdmin switched it back -- said as a warning, with who, when and why; the 14 days start again
        if (s.Reverted is not null && !(on is { } r && r <= nowUtc))
            return (LineState.Reverted, "Signed requests: " + s.Reverted + ". Observing since " + D(s.RecordedUtc) + " · adopts by itself on " + D(on) + " if nothing would be refused");
        if (on is { } o && o <= nowUtc)
            return (LineState.Waiting, "Signed requests: observing since " + D(s.RecordedUtc) + " · "
                + (string.IsNullOrWhiteSpace(s.WaitReason) ? "adopts by itself at the pipeline runner's next wake-up if nothing would be refused" : s.WaitReason.Trim()));
        return (LineState.Observing, "Signed requests: observing since " + D(s.RecordedUtc) + " · adopts by itself on " + D(on) + " if nothing would be refused");
    }
}
