using System.Security.Claims;
using SI.Management.Web.Auth;
using SI.Management.Web.Data;

namespace SI.Management.Web.ChangeJournal;

/// A request waiting for a second SuperAdmin (CONFIG-1.5): a restore or a guard release.
public sealed record ConfigApproval(long Id, string Kind, string Title, string PayloadJson, string? Reason, string RequestedBy, DateTime RequestedUtc,
    DateTime ExpiresUtc, string? CorrelationId, string State, string? DecidedBy, DateTime? DecidedUtc, string? DecisionNote, string? OutcomeText,
    string? RequestedByObjectId = null)
{
    public const string Restore = "restore";
    public const string GuardRelease = "guard-release";
    public bool IsOpen(DateTime nowUtc) => State == "pending" && ExpiresUtc > nowUtc;
    /// Is this the person who asked? By the account's object id, never by the sign-in name alone (<see cref="RecordedPerson"/>).
    public PersonMatch Asker(ClaimsPrincipal user) => RecordedPerson.Compare(user, RequestedByObjectId, RequestedBy);
    /// The person who asked can never decide their own request.
    public bool MayDecide(ClaimsPrincipal user, DateTime nowUtc) => IsOpen(nowUtc) && Asker(user) != PersonMatch.Same;
    /// A yes counts only from somebody who is PROVEN to be another person (a no is always possible: it changes nothing).
    public bool MayApprove(ClaimsPrincipal user, DateTime nowUtc) => IsOpen(nowUtc) && Asker(user) == PersonMatch.Other;

    /// Why this person can't decide it now (null = they can).
    public string? WhyNot(ClaimsPrincipal user, bool approve, DateTime nowUtc) =>
        !IsOpen(nowUtc) ? "it is no longer waiting (decided or expired)"
        : !MayDecide(user, nowUtc) ? "you asked for it -- another SuperAdmin decides"
        : approve && !MayApprove(user, nowUtc) ? $"SecurityInsight can't prove that {RequestedBy}, who asked for this, is somebody else than you (it was asked before SecurityInsight kept the account's id). Reject it, and ask for it again"
        : null;
}

public interface IConfigApprovalStore
{
    Task<bool> ExistsAsync(CancellationToken ct);
    Task<long> RequestAsync(string kind, string title, string payloadJson, string reason, ClaimsPrincipal by, string? correlationId, CancellationToken ct);
    Task<IReadOnlyList<ConfigApproval>> RecentAsync(string kind, CancellationToken ct);
    Task<ConfigApproval?> FindAsync(long id, CancellationToken ct);
    /// pending -> approved | rejected, ONCE, by someone other than the requester (checked here again, whoever calls); false
    /// when it is no longer pending or this person may not decide it.
    Task<bool> DecideAsync(long id, bool approve, ClaimsPrincipal by, string? note, CancellationToken ct);
    Task SetOutcomeAsync(long id, string state, string text, CancellationToken ct);
}

/// <summary>
/// #404 (framework CONFIG-1.5) -- the second person. When SIWeb_ConfigSecondPerson is on, a guard release or a restore is
/// stored here as a request; ANOTHER SuperAdmin approves (the release / the restore then happens, recorded with both
/// names) or rejects it. A request expires after 7 days. The web app's role: INSERT + UPDATE (SI-ManagementGrants).
/// </summary>
public sealed class SqlConfigApprovalStore : IConfigApprovalStore
{
    public const string ExistsSql = "SELECT CASE WHEN OBJECT_ID(N'cfg.ConfigApproval') IS NOT NULL THEN 1 ELSE 0 END AS HasTable;";
    // every column: RequestedByObjectId exists once the update applied the schema (it only adds), and reads as none before
    private const string Cols = "a.*";
    public const string InsertSql =
        "INSERT cfg.ConfigApproval (Kind, Title, PayloadJson, Reason, RequestedBy, ExpiresUtc, CorrelationId) VALUES (@Kind, @Title, @Payload, @Reason, @By, DATEADD(DAY, 7, SYSUTCDATETIME()), @Cid);\n" +
        "DECLARE @id BIGINT = SCOPE_IDENTITY();\n" +
        "IF @ByOid IS NOT NULL AND COL_LENGTH(N'cfg.ConfigApproval', N'RequestedByObjectId') IS NOT NULL\n" +
        "    EXEC sp_executesql N'UPDATE cfg.ConfigApproval SET RequestedByObjectId = @o WHERE ApprovalId = @i;', N'@o nvarchar(64), @i bigint', @o = @ByOid, @i = @id;\n" +
        "SELECT @id AS Id;";
    public const string RecentSql = "SELECT TOP (50) " + Cols + " FROM cfg.ConfigApproval AS a WHERE Kind = @Kind AND RequestedUtc >= DATEADD(DAY, -30, SYSUTCDATETIME()) ORDER BY ApprovalId DESC;";
    public const string FindSql = "SELECT " + Cols + " FROM cfg.ConfigApproval AS a WHERE ApprovalId = @Id;";
    public const string DecideSql =
        "UPDATE cfg.ConfigApproval SET State = @State, DecidedBy = @By, DecidedUtc = SYSUTCDATETIME(), DecisionNote = @Note\n" +
        "WHERE ApprovalId = @Id AND State = N'pending' AND ExpiresUtc > SYSUTCDATETIME();\nSELECT @@ROWCOUNT AS Changed;";
    public const string OutcomeSql = "UPDATE cfg.ConfigApproval SET State = @State, OutcomeText = LEFT(@Text, 2000) WHERE ApprovalId = @Id;";

    private readonly ISqlExecutor _sql;
    public SqlConfigApprovalStore(ISqlExecutor sql) => _sql = sql;
    private static Dictionary<string, object?> P(params (string K, object? V)[] kv) => kv.ToDictionary(x => x.K, x => x.V);
    private static DateTime? Utc(DateTime? d) => d is { } x ? DateTime.SpecifyKind(x, DateTimeKind.Utc) : null;

    private static ConfigApproval From(SqlRow r) => new(r.Long("ApprovalId") ?? 0, r.Str("Kind") ?? "", r.Str("Title") ?? "", r.Str("PayloadJson") ?? "{}", r.Str("Reason"),
        r.Str("RequestedBy") ?? "", Utc(r.Date("RequestedUtc")) ?? DateTime.MinValue, Utc(r.Date("ExpiresUtc")) ?? DateTime.MinValue, r.Str("CorrelationId"),
        r.Str("State") ?? "", r.Str("DecidedBy"), Utc(r.Date("DecidedUtc")), r.Str("DecisionNote"), r.Str("OutcomeText"),
        r.Str("RequestedByObjectId") is { Length: > 0 } oid ? oid.Trim() : null);

    /// A waiting request made before the object id was kept: the asker's name is looked up in the directory's names.
    private async Task<IReadOnlyList<ConfigApproval>> WithObjectIdsAsync(IReadOnlyList<ConfigApproval> list, CancellationToken ct)
    {
        var ids = await RecordedPerson.ObjectIdsAsync(_sql, list.Where(a => a.State == "pending" && a.RequestedByObjectId is null).Select(a => a.RequestedBy), ct);
        return ids.Count == 0 ? list : list.Select(a => a.State == "pending" && a.RequestedByObjectId is null && ids.TryGetValue(a.RequestedBy.Trim(), out var id) ? a with { RequestedByObjectId = id } : a).ToList();
    }

    public async Task<bool> ExistsAsync(CancellationToken ct) => (await _sql.QueryAsync(ExistsSql, P(), ct)).FirstOrDefault()?.Long("HasTable") == 1;

    public async Task<long> RequestAsync(string kind, string title, string payloadJson, string reason, ClaimsPrincipal by, string? correlationId, CancellationToken ct) =>
        (await _sql.QueryAsync(InsertSql, P(("Kind", kind), ("Title", title.Length > 400 ? title[..400] : title), ("Payload", payloadJson),
            ("Reason", reason.Length > 1000 ? reason[..1000] : reason), ("By", by.ChangeName()), ("ByOid", AccessClaims.ObjectId(by)?.Trim().ToLowerInvariant()), ("Cid", correlationId)), ct)).FirstOrDefault()?.Long("Id") ?? 0;

    public async Task<IReadOnlyList<ConfigApproval>> RecentAsync(string kind, CancellationToken ct) =>
        await ExistsAsync(ct) ? await WithObjectIdsAsync((await _sql.QueryAsync(RecentSql, P(("Kind", kind)), ct)).Select(From).ToList(), ct) : Array.Empty<ConfigApproval>();

    public async Task<ConfigApproval?> FindAsync(long id, CancellationToken ct) => (await WithObjectIdsAsync((await _sql.QueryAsync(FindSql, P(("Id", id)), ct)).Select(From).ToList(), ct)).FirstOrDefault();

    public async Task<bool> DecideAsync(long id, bool approve, ClaimsPrincipal by, string? note, CancellationToken ct)
    {
        if (await FindAsync(id, ct) is not { } a || a.WhyNot(by, approve, DateTime.UtcNow) is not null) return false;
        return (await _sql.QueryAsync(DecideSql, P(("Id", id), ("State", approve ? "approved" : "rejected"), ("By", by.ChangeName()), ("Note", note)), ct)).FirstOrDefault()?.Long("Changed") == 1;
    }

    public Task SetOutcomeAsync(long id, string state, string text, CancellationToken ct) =>
        _sql.QueryAsync(OutcomeSql, P(("Id", id), ("State", state), ("Text", text)), ct);
}
