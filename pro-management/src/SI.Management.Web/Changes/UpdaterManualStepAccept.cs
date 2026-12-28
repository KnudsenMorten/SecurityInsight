using System.Text.Json;
using System.Text.RegularExpressions;
using SI.Management.Web.Data;

namespace SI.Management.Web.Changes;

/// <summary>A release held for a manual step that an Admin may accept: its kind (code | templates) and sequence.</summary>
public sealed record ManualStepHold(string Kind, long Sequence, string Text);

/// <summary>An acceptance the updater has not taken yet.</summary>
public sealed record ManualStepAcceptance(string Kind, long Sequence, string? ApprovedBy, DateTime? ApprovedAt);

/// <summary>
/// DATA-SI3-B011: ACCEPT A RELEASE'S MANUAL STEP (Settings &gt; Updates, Admin). A release whose signed manifest names a
/// manual step is HELD by the updater and never applied by itself. Once the step is done, an Admin accepts exactly that
/// sequence here: one row in the existing approval table cfg.ConfigApproval (Kind 'update-manual-step', State 'approved',
/// DecidedBy = who accepted). The updater TAKES the row on its next run (marked 'applied' in the same statement), so it is
/// used once. Before 3.1.112 this was SI_UPDATER_ACCEPT_MANUAL_STEP on the updater job -- no longer read.
/// </summary>
public sealed class UpdaterManualStepAccept
{
    public const string Kind = "update-manual-step";

    public const string PendingSql = """
IF OBJECT_ID(N'cfg.ConfigApproval') IS NOT NULL
SELECT ApprovalId, PayloadJson, DecidedBy, DecidedUtc FROM cfg.ConfigApproval
WHERE Kind = N'update-manual-step' AND State = N'approved' AND ExpiresUtc > SYSUTCDATETIME() ORDER BY ApprovalId DESC;
""";

    public const string AcceptSql = """
INSERT cfg.ConfigApproval (Kind, Title, PayloadJson, Reason, RequestedBy, ExpiresUtc, CorrelationId, State, DecidedBy, DecidedUtc, DecisionNote)
VALUES (N'update-manual-step', @Title, @Payload, @Reason, @By, DATEADD(DAY, 7, SYSUTCDATETIME()), @Cid, N'approved', @By, SYSUTCDATETIME(), N'accepted on Settings > Updates');
""";

    private readonly ISqlExecutor _sql;
    public UpdaterManualStepAccept(ISqlExecutor sql) => _sql = sql;

    private static readonly Regex HoldRx = new(@"needs a manual step first", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>The holds of the update state that are a manual step (the updater's words), with the held sequence.</summary>
    public static IReadOnlyList<ManualStepHold> Holds(UpdateState? s)
    {
        var list = new List<ManualStepHold>();
        if (s is null) return list;
        foreach (var k in new[] { s.Code, s.Templates })
        {
            if (k is null || string.IsNullOrEmpty(k.Hold) || !HoldRx.IsMatch(k.Hold)) continue;
            if (k.Sequence is not { } seq || seq < 0) continue;
            list.Add(new ManualStepHold(k.Kind, seq, k.Hold!));
        }
        return list;
    }

    public static string Payload(string kind, long sequence) => JsonSerializer.Serialize(new { kind, sequence });

    /// The acceptances the updater has not taken yet (newest first).
    public async Task<IReadOnlyList<ManualStepAcceptance>> PendingAsync(CancellationToken ct)
    {
        var rows = await _sql.QueryAsync(PendingSql, new Dictionary<string, object?>(), ct);
        var list = new List<ManualStepAcceptance>();
        foreach (var r in rows)
        {
            try
            {
                using var doc = JsonDocument.Parse(r.Str("PayloadJson") ?? "{}");
                var kind = doc.RootElement.TryGetProperty("kind", out var kp) ? kp.GetString() ?? "" : "";
                var seq = doc.RootElement.TryGetProperty("sequence", out var sp) && sp.TryGetInt64(out var n) ? n : -1;
                if (seq >= 0 && (kind == "code" || kind == "templates")) list.Add(new ManualStepAcceptance(kind, seq, r.Str("DecidedBy"), r.Date("DecidedUtc")));
            }
            catch (JsonException) { }
        }
        return list;
    }

    public Task AcceptAsync(string kind, long sequence, string by, string? correlationId, CancellationToken ct) =>
        _sql.QueryAsync(AcceptSql, new Dictionary<string, object?>
        {
            ["Title"] = $"Accept the manual step of the {kind} release (sequence {sequence})",
            ["Payload"] = Payload(kind, sequence),
            ["Reason"] = "the manual step named by the release is done",
            ["By"] = by,
            ["Cid"] = correlationId,
        }, ct);
}
