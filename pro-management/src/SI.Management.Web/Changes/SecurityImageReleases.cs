using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using SI.Management.Web.Data;

namespace SI.Management.Web.Changes;

/// One step of a security image release: its name ("Detected", "Ring 0"), the time it was recorded (null = not recorded) and
/// the hours since the step before it that has a time (null when either is not recorded).
public sealed record SecurityReleaseStep(string Name, DateTime? At, double? HoursSincePrevious);

/// One security image release as Invardia recorded it for this product (the updater's copy).
public sealed record SecurityImageRelease(string Label, DateTime? DetectedAt, DateTime? StartedAt, IReadOnlyDictionary<int, DateTime> Rings,
    double? HoursToNewestRing, int? NewestRing, bool Replaced)
{
    /// The steps in order: detected, work started, ring 0, 1, 2, 3 -- each with the hours since the step before it.
    public IReadOnlyList<SecurityReleaseStep> Steps()
    {
        var list = new List<SecurityReleaseStep>();
        DateTime? prev = null;
        void Add(string name, DateTime? at)
        {
            double? h = at is { } a && prev is { } p && a >= p ? Math.Round((a - p).TotalHours, 1, MidpointRounding.AwayFromZero) : null;
            list.Add(new SecurityReleaseStep(name, at, h));
            if (at is not null) prev = at;
        }
        Add(SecurityImageReleaseState.ColDetected, DetectedAt);
        Add(SecurityImageReleaseState.ColStarted, StartedAt);
        for (var r = 0; r <= 3; r++) Add(SecurityImageReleaseState.RingName(r), Rings.TryGetValue(r, out var t) ? t : null);
        return list;
    }
}

/// <summary>
/// SEC-RELEASE-TIMELINE-1 (owner 2026-11-25/26: "i also need to have a view, where i can see each security releases ... WHEN
/// agent detects a new release, when solution started the work, when it was released to ring 0, ring 1, ring 2 and ring 3" /
/// "customers wants to see this" / "both shown in invardia + solutions"; the name: "like security img release overview"):
/// SecurityInsight's own page "Security image release overview" (Operations; one page, so no tab strip). The UPDATER reads the rows from
/// Invardia with the install key (setup\_shared\SI-SecurityImageReleases.ps1) and records them in cfg.InstallState
/// 'SecurityImageReleases'; the web app only reads that record. READ ONLY. A step with no recorded time says "not recorded",
/// never a guess; a release is named by Microsoft's image (its imageLabel), else by the date it was detected or first
/// released -- never by a four-part patch number (SEC-LANGUAGE-1); an open detection is never shown (the rule's point 3).
/// </summary>
public sealed record SecurityImageReleaseState(DateTime? ReadUtc, IReadOnlyList<SecurityImageRelease> Releases)
{
    public const string Title = "Security image release overview";
    public const string Lede = "When each Microsoft security image update was detected, when work on it started, and when it reached each update ring.";
    public const string NotReadYet = "No security image updates are recorded here yet. The update check reads them once an hour.";
    public const string NoneYet = "No security image update has been released in the last 365 days.";
    public const string NotRecorded = "not recorded";
    public const string ColUpdate = "Security update";
    public const string ColDetected = "Detected";
    public const string ColStarted = "Work started";
    public const string ColTotal = "Detection to newest ring";
    public const string ReplacedText = "Replaced by a newer security update before it reached every ring.";
    public const string ReadAt = "Last read";
    public static string RingName(int ring) => "Ring " + ring.ToString(CultureInfo.InvariantCulture);
    public static string Day(DateTime d) => d.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    private static readonly Regex FourPart = new(@"\d+\.\d+\.\d+\.\d+", RegexOptions.CultureInvariant);

    /// PURE. A release's name: Microsoft's image label; else "Microsoft image update detected / released &lt;date&gt;".
    public static string LabelOf(string? imageLabel, DateTime? detectedAt, IReadOnlyDictionary<int, DateTime> rings)
    {
        var l = (imageLabel ?? "").Trim();
        if (l.Length is > 0 and <= 120 && !FourPart.IsMatch(l)) return l;
        if (detectedAt is { } d) return "Microsoft image update detected " + Day(d);
        if (rings.Count > 0) return "Microsoft image update released " + Day(rings.OrderBy(r => r.Key).First().Value);
        return "Microsoft image update";
    }

    /// PURE. The record as the updater wrote it; null for nothing readable. Rows with no ring time are left out.
    public static SecurityImageReleaseState? Parse(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var r = doc.RootElement;
            if (r.ValueKind != JsonValueKind.Object || !r.TryGetProperty("rows", out var rows) || rows.ValueKind != JsonValueKind.Array) return null;
            static string? S(JsonElement e, string n) => e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String && v.GetString() is { } s && s.Trim().Length > 0 ? s.Trim() : null;
            static DateTime? T(string? s) => s is not null && DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var d) ? d : null;
            var list = new List<SecurityImageRelease>();
            foreach (var x in rows.EnumerateArray())
            {
                if (x.ValueKind != JsonValueKind.Object) continue;
                var rings = new Dictionary<int, DateTime>();
                if (x.TryGetProperty("rings", out var rs) && rs.ValueKind == JsonValueKind.Array)
                    foreach (var g in rs.EnumerateArray())
                        if (g.ValueKind == JsonValueKind.Object && g.TryGetProperty("ring", out var rn) && rn.ValueKind == JsonValueKind.Number && rn.TryGetInt32(out var n)
                            && n is >= 0 and <= 3 && T(S(g, "at")) is { } at && !rings.ContainsKey(n))
                            rings[n] = at;
                if (rings.Count == 0) continue;
                var det = T(S(x, "detectedAt"));
                double? h = x.TryGetProperty("hoursToNewestRing", out var hv) && hv.ValueKind == JsonValueKind.Number && hv.TryGetDouble(out var hd) && hd >= 0 ? hd : null;
                int? nr = x.TryGetProperty("newestRing", out var nv) && nv.ValueKind == JsonValueKind.Number && nv.TryGetInt32(out var ni) && ni is >= 0 and <= 3 ? ni : null;
                var replaced = x.TryGetProperty("replaced", out var rp) && rp.ValueKind == JsonValueKind.True;
                list.Add(new SecurityImageRelease(LabelOf(S(x, "imageLabel"), det, rings), det, T(S(x, "startedAt")), rings, h, nr, replaced));
            }
            var ordered = list.OrderByDescending(x => x.Rings.OrderBy(g => g.Key).First().Value).ToList();
            return new SecurityImageReleaseState(T(S(r, "readUtc")), ordered);
        }
        catch (JsonException) { return null; }
    }
}

/// Reads cfg.InstallState 'SecurityImageReleases' (the updater writes it at most once an hour). Null = not recorded yet.
public sealed class SecurityImageReleaseReader
{
    public const string Sql = """
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value, UpdatedAt FROM cfg.InstallState WHERE Name = N'SecurityImageReleases';
""";

    private readonly ISqlExecutor _sql;
    public SecurityImageReleaseReader(ISqlExecutor sql) => _sql = sql;

    public async Task<SecurityImageReleaseState?> ReadAsync(CancellationToken ct)
    {
        var rows = await _sql.QueryAsync(Sql, new Dictionary<string, object?>(), ct);
        var row = rows.FirstOrDefault(r => r.ContainsKey("Value"));
        return row is null ? null : SecurityImageReleaseState.Parse(row.Str("Value"));
    }
}
