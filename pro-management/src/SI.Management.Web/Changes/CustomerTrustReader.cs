using System.Globalization;
using System.Text.Json;
using SI.Management.Web.Data;

namespace SI.Management.Web.Changes;

/// One customer CA certificate as the updater read it (subject, SHA-256 thumbprint, expiry) -- never the certificate itself.
public sealed record CustomerTrustCert(string Subject, string Thumbprint, DateTime NotAfter)
{
    /// Whole days left on <paramref name="todayUtc"/> (negative = expired).
    public int DaysLeft(DateTime todayUtc) => (int)Math.Floor((NotAfter - todayUtc).TotalDays);
    public bool Expired(DateTime todayUtc) => NotAfter <= todayUtc;
}

/// <summary>
/// #1639 (framework CUSTOMER-TRUST-LAYER-1 point 7; owner 2026-12-09: "no gui option, but info and alerts should be shown in
/// gui. we must also get warnings when the cert expire"): the customer CA layer as the UPDATER last read it --
/// cfg.InstallState 'TrustLayer' { block (the heartbeat's TrustLayer, built by Invardia's helper), decision, private,
/// fallback, checkedUtc }. READ ONLY: the web app holds no switch for it and never reads the Key Vault (its identity has no
/// Key Vault right); it is set up only by Invardia support with the customer (setup\Set-SICustomerTrustCa.ps1).
/// </summary>
public sealed record CustomerTrustState(bool Enabled, bool Unreadable, string? Reason, IReadOnlyList<CustomerTrustCert> Certs,
    IReadOnlyList<string> NotMounted, int InvalidBlocks, DateTime? ReadUtc, IReadOnlyList<string> Fallback)
{
    /// The customer-visible words of the shared text set (CUSTOMER-TRUST-LAYER-1 "Text set", word for word; {product} =
    /// SecurityInsight, {cmdlet} = Set-SICustomerTrustCa.ps1).
    public const string Title = "Customer CA certificate (firewall TLS inspection)";
    public const string On = "On.";
    public const string Off = "Off: no customer CA certificate is set.";
    public const string Partial = "Set, but not mounted on every app and job.";
    public const string NotReadYet = "Not read yet: the update check records it.";
    public const string Support = "Set up and changed only by Invardia support together with you (Set-SICustomerTrustCa.ps1). There is no switch in SecurityInsight.";
    public const string ColCertificate = "Certificate";
    public const string ColThumbprint = "SHA-256 thumbprint";
    public const string ColExpires = "Expires";
    /// CT-MAIL-5 (the alert's words when the certificate cannot be read).
    public const string CannotRead = "SecurityInsight could not read your company's CA certificate on its last check, so it kept the current setup unchanged. Ask Invardia support to check it.";
    /// An alert is shown from this many days before a certificate's expiry (30 / 14 / 7, and at expiry).
    public const int WarnDays = 30;

    public static string NotMountedOn(IEnumerable<string> names) => "Set but not mounted on: " + string.Join(", ", names);
    public static string InvalidParts(int n) => n.ToString(CultureInfo.InvariantCulture) + " part(s) of the stored certificate file could not be used.";
    public static string AlertExpired(DateTime d) => "Expired " + Day(d);
    public static string AlertExpiring(int days) => "Expires in " + days.ToString(CultureInfo.InvariantCulture) + " days or less";
    /// CT-GUI-COLUMNS: after the date "(expired)" or "({days} days left)".
    public static string AfterDate(CustomerTrustCert c, DateTime todayUtc) => c.Expired(todayUtc) ? "(expired)" : "(" + c.DaysLeft(todayUtc).ToString(CultureInfo.InvariantCulture) + " days left)";
    public static string Day(DateTime d) => d.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    public bool Mounted => Enabled && NotMounted.Count == 0;

    /// The tightest warning stage (30 / 14 / 7) a certificate is in, or null.
    public static int? Stage(CustomerTrustCert c, DateTime todayUtc)
    {
        if (c.Expired(todayUtc)) return null;
        var left = (c.NotAfter - todayUtc).TotalDays;
        foreach (var s in new[] { 7, 14, 30 }) if (left <= s) return s;
        return null;
    }

    /// The alerts the card shows (worst first): "bad" = expired / not mounted / cannot be read or used; "warn" = within 30 days.
    public IReadOnlyList<(string Tone, string Text)> Alerts(DateTime todayUtc)
    {
        var a = new List<(string, string)>();
        if (Unreadable) a.Add(("bad", CannotRead));
        foreach (var c in Certs.Where(c => c.Expired(todayUtc))) a.Add(("bad", c.Subject + ": " + AlertExpired(c.NotAfter)));
        if (Enabled && NotMounted.Count > 0) a.Add(("bad", NotMountedOn(NotMounted)));
        if (InvalidBlocks > 0) a.Add(("bad", InvalidParts(InvalidBlocks)));
        foreach (var c in Certs) if (Stage(c, todayUtc) is { } s) a.Add(("warn", c.Subject + ": " + AlertExpiring(s)));
        return a;
    }

    /// PURE. The record as the updater wrote it; null for nothing readable.
    public static CustomerTrustState? Parse(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var r = doc.RootElement;
            if (r.ValueKind != JsonValueKind.Object || !r.TryGetProperty("block", out var b) || b.ValueKind != JsonValueKind.Object) return null;
            static string? S(JsonElement e, string n) => e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String && v.GetString() is { } s && s.Trim().Length > 0 ? s.Trim() : null;
            static DateTime? T(string? s) => DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var d) ? d : null;
            var enabled = b.TryGetProperty("enabled", out var en) && en.ValueKind == JsonValueKind.True;
            var certs = new List<CustomerTrustCert>();
            if (b.TryGetProperty("certs", out var cs) && cs.ValueKind == JsonValueKind.Array)
                foreach (var c in cs.EnumerateArray())
                    if (c.ValueKind == JsonValueKind.Object && S(c, "thumbprint") is { } tp && T(S(c, "notAfter")) is { } na)
                        certs.Add(new CustomerTrustCert(S(c, "subject") ?? "", tp, na));
            var nm = new List<string>();
            if (b.TryGetProperty("notMounted", out var ns) && ns.ValueKind == JsonValueKind.Array)
                foreach (var n in ns.EnumerateArray()) if (n.ValueKind == JsonValueKind.String && n.GetString() is { Length: > 0 } x) nm.Add(x);
            var inv = b.TryGetProperty("invalidBlocks", out var ib) && ib.ValueKind == JsonValueKind.Number && ib.TryGetInt32(out var iv) ? iv : 0;
            var fb = new List<string>();
            if (r.TryGetProperty("fallback", out var fs) && fs.ValueKind == JsonValueKind.Array)
                foreach (var f in fs.EnumerateArray()) if (f.ValueKind == JsonValueKind.Object && S(f, "name") is { } fn) fb.Add(fn);
            return new CustomerTrustState(enabled, S(b, "state") == "unreadable", S(b, "reason"), certs.OrderBy(c => c.NotAfter).ToList(), nm, inv, T(S(b, "readUtc")), fb);
        }
        catch (JsonException) { return null; }
    }
}

/// Reads cfg.InstallState 'TrustLayer' (the updater writes it on every check). Null = not recorded yet.
public sealed class CustomerTrustReader
{
    public const string Sql = """
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value, UpdatedAt FROM cfg.InstallState WHERE Name = N'TrustLayer';
""";

    private readonly ISqlExecutor _sql;
    public CustomerTrustReader(ISqlExecutor sql) => _sql = sql;

    public async Task<CustomerTrustState?> ReadAsync(CancellationToken ct)
    {
        var rows = await _sql.QueryAsync(Sql, new Dictionary<string, object?>(), ct);
        var row = rows.FirstOrDefault(r => r.ContainsKey("Value"));
        return row is null ? null : CustomerTrustState.Parse(row.Str("Value"));
    }
}
