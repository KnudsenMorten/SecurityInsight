using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SI.Management.Core.Licensing;

/// <summary>
/// THE MCP SERVER'S LICENCE GATE (owner 2026-10-27, SI #750 decision (3): "the AI summary is free, the chat and the MCP
/// server are Pro, and the MCP server gets a licence gate instead of an install-time edition check"). The MCP server is
/// deployed in every install (Community edition and Pro); what decides whether it ANSWERS is the installed licence, as the
/// updater verified it and recorded it in cfg.InstallState 'Licence' -- the same record and the same rule as the web app's
/// paid pages (SI.Management.Web: InstalledLicenceReader + LicenceDimension.Of + InstalledProLicence.Decide). So a licence
/// bought later switches the MCP server on at the updater's next licence check, and a licence that is removed or ends
/// (past its grace) switches it off -- no redeploy either way.
/// DENY BY DEFAULT: no record, a record that does not read, a database that does not answer = refused.
/// The MCP project references only this Core project, so the rule lives here as a PURE function of the record's JSON;
/// a test (McpLicenceGateTests) holds it to the web app's InstalledProLicence.Decide on the same records, so they cannot drift.
/// </summary>
public static class McpLicenceRule
{
    /// What an answer says while the licence was never read since the start and cannot be read now: not known, so never "needs Pro".
    public const string NotReadText = "The licence can't be read just now, try again in a minute. Nothing was answered.";
    /// The one sentence a refused MCP call carries.
    public const string RefusalText = "The SecurityInsight MCP server (AI tools over your data) is part of SecurityInsight Pro: this installation has no valid Pro licence, so nothing was answered. Licences: https://portal.invardia.com/ > Licences, or info@invardia.com.";

    /// ONE plain SELECT: the MCP server reads through SqlReader, whose SqlGuard.AssertReadOnly accepts only SELECT / WITH -- the
    /// earlier "IF OBJECT_ID(...) ... SELECT" was refused there, so the gate read "not Pro" at every Pro install. A database
    /// without the table fails the read, and a failed read is "not Pro" (deny by default) -- the same answer the IF gave.
    public const string Sql = """
SELECT Value FROM cfg.InstallState WHERE Name = N'Licence';
""";

    /// PURE. Pro = the record reads, its state today is Valid / EndsSoon / InGrace (not Missing, Invalid, WrongTenant,
    /// NotYetValid, Expired), and its signed sku names a Pro (or MSP) edition. Anything else = not Pro.
    public static bool IsPro(string? recordJson, DateTime todayUtc)
    {
        if (string.IsNullOrWhiteSpace(recordJson)) return false;
        try
        {
            using var doc = JsonDocument.Parse(recordJson);
            var o = doc.RootElement;
            if (o.ValueKind != JsonValueKind.Object) return false;
            string? S(string n) => o.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String && v.GetString() is { Length: > 0 } s ? s : null;
            DateTime? D(string n) => DateTime.TryParse(S(n), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var d) ? d : null;
            var status = S("status") ?? "Missing";
            if (status is "Missing" or "Invalid") return false;
            if (status is not ("Valid" or "Grace" or "Expired" or "NotYetValid")) return false;
            if (o.TryGetProperty("tenantOk", out var t) && t.ValueKind == JsonValueKind.False) return false;
            if (D("validTo") is not { } to) return false;
            var today = todayUtc.Date;
            if (D("validFrom") is { } from && today < from.Date) return false;
            var inForce = today <= to.Date || (D("graceUntil") is { } g && today <= g.Date);
            if (!inForce) return false;
            return EditionIsPro(S("sku"));
        }
        catch (JsonException) { return false; }
    }

    /// PURE. The engines' Get-SILicenceEdition rule: a sku naming msp as a word, or starting with Pro / Trial as a word.
    public static bool EditionIsPro(string? sku)
    {
        var s = (sku ?? "").Trim();
        return Regex.IsMatch(s, "(^|[^a-z])msp([^a-z]|$)", RegexOptions.IgnoreCase) || Regex.IsMatch(s, "^(pro|trial)([^a-z]|$)", RegexOptions.IgnoreCase);
    }
}

/// <summary>
/// What an installation's licence says: Pro, not Pro, or NOT KNOWN (never read since the start, and it cannot be read now). Only Pro
/// opens a paid feature; not known is refused too, with its own words.
/// </summary>
public enum LicenceAnswer { NotPro, Pro, Unknown }

/// <summary>
/// The MCP server's licence check over the Pro database (<see cref="ISqlReader"/>). Kept for one minute (the licence is
/// verified nightly; a removed licence stops the MCP server within a minute of the record changing). Never throws:
/// what was never read is not known (refused). 3.1.122: a read that fails later keeps the last record that WAS read, judged against
/// today again each time (its own validTo / graceUntil); a record that was read and says no licence or ended counts at once.
/// </summary>
public sealed class McpLicenceGate(ISqlReader sql, TimeProvider? clock = null, Action<Exception, LicenceAnswer>? readFailed = null)
{
    public static readonly TimeSpan Keep = TimeSpan.FromMinutes(1);
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private (LicenceAnswer Answer, DateTimeOffset At)? _known;
    private (bool Read, string? Record) _last;
    private readonly object _lock = new();

    public async Task<bool> IsProAsync(CancellationToken ct) => await AnswerAsync(ct) == LicenceAnswer.Pro;

    public async Task<LicenceAnswer> AnswerAsync(CancellationToken ct)
    {
        var now = _clock.GetUtcNow();
        lock (_lock) { if (_known is { } k && now - k.At < Keep) return k.Answer; }
        LicenceAnswer answer;
        try
        {
            var rows = await sql.QueryAsync(McpLicenceRule.Sql, new Dictionary<string, object?>(), ct);
            var row = rows.FirstOrDefault(r => r.ContainsKey("Value"));
            var record = row is null ? null : Cell.Str(row, "Value");
            lock (_lock) { _last = (true, record); }
            answer = Of(record, now.UtcDateTime);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            (bool Read, string? Record) last;
            lock (_lock) { last = _last; }
            answer = last.Read ? Of(last.Record, now.UtcDateTime) : LicenceAnswer.Unknown;
            readFailed?.Invoke(ex, answer);
        }
        lock (_lock) { _known = (answer, now); }
        return answer;
    }

    private static LicenceAnswer Of(string? record, DateTime nowUtc) => McpLicenceRule.IsPro(record, nowUtc) ? LicenceAnswer.Pro : LicenceAnswer.NotPro;

    /// The JSON-RPC error body a refused MCP call gets (HTTP 403): a client shows the message as the tool error.
    /// Not known (HTTP 503, Retry-After): it says so and never that Pro is needed.
    public static string RefusalBody(LicenceAnswer answer = LicenceAnswer.NotPro) => answer == LicenceAnswer.Unknown ? JsonSerializer.Serialize(new
    {
        jsonrpc = "2.0",
        id = (object?)null,
        error = new { code = -32002, message = McpLicenceRule.NotReadText, data = new { retry = true, feature = "mcp" } },
    }) : JsonSerializer.Serialize(new
    {
        jsonrpc = "2.0",
        id = (object?)null,
        error = new { code = -32001, message = McpLicenceRule.RefusalText, data = new { pro = true, feature = "mcp" } },
    });
}
