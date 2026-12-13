using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SI.Management.Web.Audit;
using SI.Management.Web.Auth;
using SI.Management.Web.Data;

namespace SI.Management.Web.Pages.Admin;

/// <summary>
/// The former Configuration &gt; Signed requests (OPEN-04). #1375 (owner 2026-11-25 ~17:45Z, "Automatic, hide details"):
/// SecurityInsight adopts by itself after 14 days with nothing to refuse, so the page is ONE status line under Operations
/// (Operations &gt; Guards (safety checks), <see cref="SignedRequestStatus"/>) with the recorded hashes in a SuperAdmin-only
/// details view under it. This URL now only sends an old link there, and keeps the SuperAdmin's manual adoption (the
/// details view's button posts here): it adopts EXACTLY the recorded configuration, the request carries the hash the page
/// showed and -- through the global audit filter -- the person's own signed token; the runner verifies both (and that the
/// person is a SuperAdmin). Nothing here changes the configuration itself.
/// </summary>
public sealed class SignedRequestsModel : PageModel
{
    public const string StateSql = SignedRequestStatus.StateSql;
    public const string RequestsSql = SignedRequestStatus.RequestsSql;
    public const string WouldSql = SignedRequestStatus.WouldSql;
    public const string AdoptSql = "INSERT INTO cfg.SignedRequestAdoption (RecordedHash, RequestedBy, CorrelationId) VALUES (@Hash, @By, @Cid);";
    public const string Waiting = "Waiting for adoption";
    /// the new place of the signed-request state
    public const string Place = "/Admin/Guards#" + SignedRequestStatus.Anchor;

    private readonly ISqlExecutor _sql;
    private readonly ILogger<SignedRequestsModel> _log;
    public SignedRequestsModel(ISqlExecutor sql, ILogger<SignedRequestsModel> log) { _sql = sql; _log = log; }

    public string? Problem { get; private set; }

    [BindProperty] public string? Hash { get; set; }

    /// An old link or bookmark goes to the one status line under Operations.
    public IActionResult OnGet() => Redirect(Place);

    /// PURE. The hash a SuperAdmin adopts must be exactly the recorded one (the runner checks it again).
    public static bool SameHash(string? asked, string? recorded) =>
        !string.IsNullOrWhiteSpace(asked) && !string.IsNullOrWhiteSpace(recorded) && string.Equals(asked.Trim(), recorded.Trim(), StringComparison.OrdinalIgnoreCase);

    /// A SuperAdmin adopts EXACTLY the recorded configuration. Signed by the global audit filter with the person's own
    /// token; the pipeline runner decides it at its next wake-up.
    [Audited("signedrequest.adoption.request")]
    public async Task<IActionResult> OnPostAdoptAsync(CancellationToken ct)
    {
        if (!User.IsSuperAdmin()) return Forbid();
        var s = await SignedRequestStatus.LoadAsync(_sql, _log, ct);
        var audit = AuditScope.Current;
        if (audit is not null) { audit.Target = "/Admin/SignedRequests|hash=" + (Hash ?? ""); }
        string? why = null;
        if (s.Error is not null) why = s.Error;
        else if (!s.Recorded) why = "Nothing is recorded for adoption yet: the pipeline runner records the configuration at its next wake-up.";
        else if (s.Adopted) why = "This install is already adopted: signed requests are enforced.";
        else if (!SameHash(Hash, s.RecordedHash)) why = "The hash you adopt is not the recorded one: open the page again and adopt what it shows.";
        if (why is not null)
        {
            audit?.Refused(why);
            Problem = why;
            return Page();
        }
        await _sql.QueryAsync(AdoptSql, new Dictionary<string, object?>
        {
            ["Hash"] = s.RecordedHash, ["By"] = AuditScope.ActorOf(User), ["Cid"] = audit?.CorrelationId,
        }, ct);
        TempData["toast"] = "Adoption sent, signed with your sign-in. The pipeline runner verifies it at its next wake-up (within 5 minutes); then signed requests are enforced.";
        return Redirect(Place);
    }

    /// #1375 (owner 2026-11-25 ~19:35Z, "Yes, SuperAdmin + reason"): the SQL of a SuperAdmin's switch back to observe only.
    public const string RevertSql = "INSERT INTO cfg.SignedRequestAdoption (RecordedHash, RequestedBy, CorrelationId, Kind, RequestReason) VALUES (@Hash, @By, @Cid, N'revert', @Reason);";
    public const int MaxReason = 900;

    [BindProperty] public string? Reason { get; set; }

    /// A SuperAdmin switches an adopted install back to observe only, with a REQUIRED reason. Signed by the global audit
    /// filter with the person's own token, like the adoption; the pipeline runner verifies it (token + SuperAdmin) at its
    /// next wake-up and records signedrequest.adoption.revert. SecurityInsight adopts by itself again after another 14
    /// clean days.
    [Audited("signedrequest.adoption.revert-request")]
    public async Task<IActionResult> OnPostRevertAsync(CancellationToken ct)
    {
        if (!User.IsSuperAdmin()) return Forbid();
        var s = await SignedRequestStatus.LoadAsync(_sql, _log, ct);
        var audit = AuditScope.Current;
        var reason = (Reason ?? "").Trim();
        if (audit is not null) { audit.Target = "/Admin/SignedRequests|revert"; audit.Reason = reason; }
        string? why = null;
        if (s.Error is not null) why = s.Error;
        else if (!s.Recorded || !s.Adopted) why = "This install is not adopted: it is already observe only.";
        else if (reason.Length == 0) why = "Say why you switch back to observe only: the reason is required and goes on the audit trail.";
        else if (reason.Length > MaxReason) why = $"The reason is longer than {MaxReason} characters.";
        if (why is not null)
        {
            audit?.Refused(why);
            Problem = why;
            return Page();
        }
        await _sql.QueryAsync(RevertSql, new Dictionary<string, object?>
        {
            ["Hash"] = s.RecordedHash, ["By"] = AuditScope.ActorOf(User), ["Cid"] = audit?.CorrelationId, ["Reason"] = reason,
        }, ct);
        TempData["toast"] = "Switch back sent, signed with your sign-in. The pipeline runner verifies it at its next wake-up (within 5 minutes); then signed requests are observed only again.";
        return Redirect(Place);
    }
}
