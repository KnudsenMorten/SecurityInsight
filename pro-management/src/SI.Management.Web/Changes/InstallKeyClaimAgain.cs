using SI.Management.Web.Data;

namespace SI.Management.Web.Changes;

/// <summary>A request to claim the install key again that the updater has not taken yet.</summary>
public sealed record ClaimAgainRequest(string? RequestedBy, DateTime? RequestedAt);

/// <summary>Where the install key stands, in plain words, for the Updates card.</summary>
public sealed record InstallKeyStatus(string State, string Text, string Tone, bool CanClaimAgain);

/// <summary>
/// CLAIM THE INSTALL KEY AGAIN (Settings &gt; Updates). The updater claims the install key from Invardia once; a claim
/// Invardia answers 409 is HELD and never repeated by itself (no loop). After Invardia support said so,
/// an Admin asks for ONE more claim here: the web app writes the request row cfg.InstallState 'InstallKeyClaimAgain'
/// through cfg.InstallKeyClaimAgainRequest (it holds no write right on the table), and the updater takes the request
/// away before it claims -- claimed, or held again on another 409. The outcome comes back in the update state
/// ('claim' / 'claimAgain').
/// </summary>
public sealed class InstallKeyClaimAgain
{
    public const string PendingSql = """
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT UpdatedBy, UpdatedAt FROM cfg.InstallState WHERE Name = N'InstallKeyClaimAgain';
""";
    public const string RequestSql = "EXEC cfg.InstallKeyClaimAgainRequest @RequestedBy = @By;";

    private readonly ISqlExecutor _sql;
    public InstallKeyClaimAgain(ISqlExecutor sql) => _sql = sql;

    /// Invardia's own words (2026-12-25), word for word as the updater says them (engine\_shared\SI-InvardiaUpdate.ps1).
    public const string ElsewhereText = "Another installation of SecurityInsight in this tenant already holds the key. This one will not get updates or support. Use the installation you have, or contact Invardia before you remove it.";
    public const string LostText = "This installation was connected to Invardia before, and its key is no longer in its Key Vault. Contact Invardia support, then claim the key again.";

    /// What a held claim means, from the updater's one word for it ('claimWhy', Get-SIInvardiaClaimWhy); none (a row an earlier
    /// version wrote) or an unknown one = only what is certain.
    private static string HeldText(string? why, bool again)
    {
        var head = "Held -- Invardia refused the key" + (again ? " again" : "") + " (409). ";
        return head + why switch
        {
            "elsewhere" => ElsewhereText,
            "lost" => LostText,
            "company" => "This tenant belongs to another company at Invardia. Contact Invardia support.",
            "busy" => "Invardia has a key for this installation, but it did not arrive here. Ask Invardia support to send it again, then claim the key again.",
            _ => "Contact Invardia support, then claim the key again.",
        };
    }

    /// The request the updater has not taken yet; null = none.
    public async Task<ClaimAgainRequest?> PendingAsync(CancellationToken ct)
    {
        var rows = await _sql.QueryAsync(PendingSql, new Dictionary<string, object?>(), ct);
        var row = rows.FirstOrDefault(r => r.ContainsKey("UpdatedAt") || r.ContainsKey("UpdatedBy"));
        return row is null ? null : new ClaimAgainRequest(row.Str("UpdatedBy"), row.Date("UpdatedAt"));
    }

    public Task RequestAsync(string by, CancellationToken ct) =>
        _sql.QueryAsync(RequestSql, new Dictionary<string, object?> { ["By"] = by }, ct);

    /// <summary>
    /// The install key's state from the update state and a pending request: requested / refused-again / held / claimed /
    /// a claim problem; null = nothing to say (the key is in place). Claim again is offered only while the claim is held
    /// (Invardia answered 409) and no request is waiting.
    /// </summary>
    public static InstallKeyStatus? Describe(UpdateState? s, ClaimAgainRequest? pending)
    {
        var held = s?.Claim == "conflict";
        if (pending is not null)
            return new("requested", "Claim again requested" + (string.IsNullOrWhiteSpace(pending.RequestedBy) ? "" : " by " + pending.RequestedBy)
                + " -- the updater job claims the key once on its next run (every night, or start the job now).", "warn", false);
        if (held && s!.ClaimAgain == "conflict")
            return new("refused-again", HeldText(s.ClaimWhy, true), "bad", true);
        if (held)
            return new("held", HeldText(s!.ClaimWhy, false), "bad", true);
        if (!string.IsNullOrEmpty(s?.Claim))
            return new("problem", s!.Claim + " -- ask Invardia support", "warn", false);
        if (s?.ClaimAgain == "claimed")
            return new("claimed", "Claimed -- the install key was claimed again and is in the Key Vault.", "ok", false);
        return null;
    }
}
