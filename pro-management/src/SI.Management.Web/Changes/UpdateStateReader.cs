using System.Globalization;
using System.Text.Json;
using SI.Management.Web.Data;

namespace SI.Management.Web.Changes;

/// <summary>One kind of update (code or templates): the last manifest the updater checked and what it did with it.
/// <see cref="Wave"/> (CR3, #657): the pre-release wave the code this install runs was served for (null = the ring's own
/// release) -- Invardia serves a wave member a version released to a lower ring early, with no ring move.</summary>
public sealed record UpdateKindState(string Kind, string? Version, long? Sequence, int? Ring, string? Action, long? Applied, string? Hold,
                                     string? Wave = null, string? WaveVersion = null, int? WaveRing = null)
{
    public string Summary
    {
        get
        {
            if (string.IsNullOrEmpty(Action)) return "not checked yet";
            // the feed's ring channel (#350) has no sequence -- a build is named by its version (3.0.0-rc.42)
            var m = string.IsNullOrEmpty(Version) ? "no manifest"
                  : Sequence is null ? $"{Version} (ring {Ring})"
                  : $"{Version} (sequence {Sequence}, ring {Ring})";
            var a = Applied is >= 0 ? $"; applied sequence {Applied}" : "";
            return $"{m} -- {Action}{a}";
        }
    }
}

/// <summary>
/// The update state the updater keeps (#240): where updates come from (Invardia or SI's own feed), the last manifest per
/// kind (version, sequence, ring), the last check and any HOLD. The updater writes it as compact JSON into
/// cfg.InstallState 'UpdateState' (the install key is never in it); this page only reads it.
/// </summary>
public sealed record UpdateState(string Source, DateTime? LastCheckUtc, UpdateKindState? Code, UpdateKindState? Templates,
                                 string? Claim, string? Error, DateTime? UpdatedAt, string? ClaimAgain = null, DateTime? ClaimAgainUtc = null,
                                 DateTime? WaitsSinceUtc = null, string? WaitsKind = null, string? WaitsWhy = null,
                                 string? ClaimWhy = null)
{
    /// <summary>
    /// 3.1.121: an update that WAITS says why and when it is tried again (null = none waits). The updater records the reason in
    /// short ("waits": since, kind, why -- engine/_shared/SI-InvardiaUpdate.ps1); it may be cut, so it is mapped to a full sentence.
    /// </summary>
    public string? WaitsText
    {
        get
        {
            if (WaitsKind is null) return null;
            var w = WaitsWhy ?? "";
            // neither the lock of a rebuild nor its record could be read (SI-UpdaterRunGate.ps1): the database itself answers
            var unseen = WaitsKind == "store" && w.StartsWith("update waits: whether a rebuild", StringComparison.Ordinal);
            var why = unseen ? "the update could not see whether a large table is being rebuilt"
                    : WaitsKind == "store" ? "the settings database could not be read"
                    : w.StartsWith("update waits: the database still", StringComparison.Ordinal) ? "the database still finishes the rebuild of a large table"
                    : w.StartsWith("update waits: the data sync works", StringComparison.Ordinal) ? "the data sync works on earlier collections and was asked to stop"
                    : "a run is going or just starting";
            var since = WaitsSinceUtc is { } s ? $" since {s.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)} UTC" : "";
            return $"The update waits{since}: {why}. Nothing was changed. It is tried again by itself"
                 + (unseen ? "" : WaitsKind == "store" ? " as soon as the database answers" : " as soon as that has ended") + ", at the latest with the next nightly update.";
        }
    }
    public IEnumerable<string> Holds => new[] { Code, Templates }.Where(k => k is not null && !string.IsNullOrEmpty(k.Hold)).Select(k => $"{k!.Kind}: {HoldText(k.Hold!)}");
    /// <summary>#1722: the customer's block (SI_UPDATER_BLOCK = engine-image), recorded by the updater in short, as the sentence a person reads.</summary>
    public static string HoldText(string hold) => hold.StartsWith("BLOCK: engine-image", StringComparison.Ordinal)
        ? "this installation takes its images through your own pipeline (SI_UPDATER_BLOCK = engine-image on the updater job). SecurityInsight installs no release here, and security releases are not installed either: your pipeline has to install them."
        : hold;
    /// <summary>3.1.121: the last problem as a person reads it (a held update in full, anything else as recorded).</summary>
    public string? ErrorText => Error is null ? null : HeldText(Error);
    /// <summary>
    /// An update that is HELD, recorded by the updater in short ("held si-upd-0828: NAME, NAME +2", container/updater/_shared/
    /// SI-UpdaterTelemetry.ps1 Get-SIUpdaterHoldShort), as sentences: that it is held, which settings by name (never a value), who
    /// does what, and that it goes on by itself.
    /// </summary>
    public static string HeldText(string error)
    {
        if (OldPartsText(error) is { } old) return old;
        var m = System.Text.RegularExpressions.Regex.Match(error, @"^held (si-upd-08(28|29|31|35))(?::\s*(.*))?$");
        if (!m.Success) return error;
        var names = m.Groups[3].Value.Trim();
        var why = m.Groups[2].Value switch
        {
            "28" => "a job and the settings database do not have the same value for " + (names.Length > 0 ? names : "a setting"),
            "29" => "the settings or the install record could not be read or written",
            "35" => "a job that works today would stop, because one of SecurityInsight's own identities misses a permission this version needs",
            _ => "the container registry in the install record is missing, or it is not the one registry the jobs pull their images from",
        };
        return $"The update is held: {why}. Nothing was built or changed, and this installation keeps running the version it has. "
             + "If it is connected to Invardia, there is nothing for you to do: SecurityInsight support has this report and puts it right. "
             + $"If it is not, send the update log to SecurityInsight support. The nightly update goes on by itself after that ({m.Groups[1].Value}).";
    }
    /// <summary>
    /// 3.1.122: an update whose web app, MCP server or updater still fails at the third attempt, recorded in short ("old since
    /// 2026-12-22: web 3.1.121, mcp 3.1.121", SI-UpdaterInvardia.ps1 Get-SIUpdaterOldParts), as sentences: which part, since when, who acts.
    /// </summary>
    public static string? OldPartsText(string error)
    {
        var m = System.Text.RegularExpressions.Regex.Match(error, @"^old(?: since (\d{4}-\d{2}-\d{2}))?: ((?:web|mcp|updater)(?: \d+(?:\.\d+){1,3})?(?:, (?:web|mcp|updater)(?: \d+(?:\.\d+){1,3})?)*)$");
        if (!m.Success) return null;
        var parts = m.Groups[2].Value.Split(", ").Select(p => p.Split(' ')).Select(p =>
            (p[0] switch { "web" => "this web app", "mcp" => "the MCP server", _ => "the updater" }) + (p.Length > 1 ? $" (version {p[1]})" : ""));
        var since = m.Groups[1].Success ? $" since {m.Groups[1].Value}" : "";
        return $"The last update is not finished{since}: the engine runs the new version, but these parts are not completely updated: {string.Join(", ", parts)}. "
             + "It was tried at least three times, and every nightly update tries the missing parts again. "
             + "If this installation is connected to Invardia, there is nothing for you to do: SecurityInsight support has this report. "
             + "If it is not, send the update log to SecurityInsight support.";
    }
    /// The update job runs every night: two days without a check is said on Home.
    public const int StillDays = 2;
    /// PURE. The warning when the last check is two days old or more; null = it is not, or no check is known.
    public string? StandsStill(DateTime nowUtc)
    {
        if (LastCheckUtc is not { } at || nowUtc - at < TimeSpan.FromDays(StillDays)) return null;
        return $"The update job has not looked for updates since {SI.Management.Web.Pages.Fmt.When(at)} ({(int)(nowUtc - at).TotalDays} days). Until it runs again, this installation gets no new versions and no security fixes. See on the Jobs page why it does not run, and start it there.";
    }
    public bool Refused => new[] { Code, Templates }.Any(k => k?.Action == "refused");
    public string SourceText => Source switch
    {
        "invardia" => "Invardia (signed manifests)",
        // SI #750 (b): a Community edition install's in-cloud updater (container/updater/_shared/SI-UpdaterCommunity.ps1)
        "community" => "Invardia's signed release of this install's update ring (the same updater as every install)",
        "feed" => "SecurityInsight's own update feed (internal test path)",
        _ => "not recorded",
    };
}

public sealed class UpdateStateReader
{
    public const string Sql = """
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value, UpdatedAt FROM cfg.InstallState WHERE Name = N'UpdateState';
""";

    private static readonly string[] Sources = { "invardia", "community", "feed" };
    private readonly ISqlExecutor _sql;
    public UpdateStateReader(ISqlExecutor sql) => _sql = sql;

    /// null = nothing recorded (no updater has run on this install).
    public async Task<UpdateState?> ReadAsync(CancellationToken ct)
    {
        var rows = await _sql.QueryAsync(Sql, new Dictionary<string, object?>(), ct);
        var row = rows.FirstOrDefault(r => r.ContainsKey("Value"));
        return row is null ? null : Parse(row.Str("Value"), row.Date("UpdatedAt"));
    }

    /// A wave name as the updater records it: trimmed, at most 60 characters of letters, digits, space and . _ ( ) + -;
    /// anything else is not a wave name (null) -- the same rule as engine\_shared\SI-ReleaseControl.ps1.
    public static string? WaveName(string? value)
    {
        var v = value?.Trim();
        return v is { Length: > 0 and <= 60 } && System.Text.RegularExpressions.Regex.IsMatch(v, @"^[A-Za-z0-9][A-Za-z0-9 ._()+-]{0,59}$") ? v : null;
    }

    public static UpdateState? Parse(string? json, DateTime? updatedAt)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var o = doc.RootElement;
            if (o.ValueKind != JsonValueKind.Object) return null;
            static string? S(JsonElement e, string n) => e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            static long? L(JsonElement e, string n) => e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var x) ? x : null;
            UpdateKindState? K(string kind)
            {
                if (!o.TryGetProperty(kind, out var k) || k.ValueKind != JsonValueKind.Object) return null;
                var ring = L(k, "ring");
                // CR3 (#657): the wave of the applied code -- { name, version, ring } (the updater writes it only while there is one)
                string? wave = null, waveVersion = null; int? waveRing = null;
                if (k.TryGetProperty("wave", out var w) && w.ValueKind == JsonValueKind.Object)
                {
                    wave = WaveName(S(w, "name"));
                    if (wave is not null) { waveVersion = S(w, "version"); waveRing = L(w, "ring") is { } wr and >= 0 and <= 3 ? (int)wr : null; }
                }
                return new UpdateKindState(kind, S(k, "version"), L(k, "sequence"), ring is null ? null : (int)ring, S(k, "action"), L(k, "applied"), S(k, "hold"),
                                           wave, waveVersion, waveRing);
            }
            var source = S(o, "source") ?? "";
            if (!Sources.Contains(source)) source = "";
            DateTime? last = DateTime.TryParse(S(o, "lastCheckUtc"), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var d) ? d : null;
            DateTime? again = DateTime.TryParse(S(o, "claimAgainUtc"), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var a) ? a : null;
            // 3.1.121: the update waits ({ since, kind, why }; written only while it does)
            DateTime? since = null; string? waitsKind = null, waitsWhy = null;
            if (o.TryGetProperty("waits", out var wt) && wt.ValueKind == JsonValueKind.Object)
            {
                waitsKind = S(wt, "kind") == "store" ? "store" : "run"; waitsWhy = S(wt, "why") is { } y && !string.IsNullOrWhiteSpace(y) ? y.Trim() : null;
                since = DateTime.TryParse(S(wt, "since"), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var ws) ? ws : null;
            }
            return new UpdateState(source, last, K("code"), K("templates"), S(o, "claim"), S(o, "error"), updatedAt, S(o, "claimAgain"), again, since, waitsKind, waitsWhy, S(o, "claimWhy"));
        }
        catch (JsonException) { return null; }
    }
}
