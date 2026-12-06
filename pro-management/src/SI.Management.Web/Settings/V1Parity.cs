using System.Globalization;
using System.Text.Json;
using SI.Management.Web.Data;

namespace SI.Management.Web.Settings;

/// <summary>
/// THE v2.2 IMPORT CHECK -- framework V1-PARITY-1 (§12.4b, owner 2026-12-04: "it should not write anything, as all users have been tagged with v1
/// today"; SI #1560). After a v2.2 -> Pro import (setup\Import-SIProSettings.ps1) the tenant writes stay OFF until a
/// Preview shows 0 differences with what v2.2 produced. The import records the parity in cfg.InstallState 'V1Parity'
/// (compact JSON { state, importedUtc, importedBy, differences, perKind, writesOff, connectorsDisarmed, note }):
///   state "not-checked"  the import ran, no Preview compared the tags with what v2.2 wrote yet -- OPEN (never silently 0)
///   state "differences"  a Preview found differences (per kind) -- OPEN
///   state "equal"        a Preview found 0 differences -- closed: writes may go on as usual
/// While it is OPEN, switching a tenant write on (the tagging switches below, a ServiceNow connector armed to create or
/// close) needs a confirmation that NAMES the open differences: the request carries that exact text, so a confirmation
/// given for other counts is refused. No record (an install that never imported from v2.2) = no gate, nothing changes.
/// A confirmation that passed is RECORDED (cfg.InstallState 'V1ParityConfirmed' = { record, words, by, utc }, naming THIS
/// record): the engines' run-time check (engine\pro-settings\SI-V1Parity.ps1 Resolve-SIV1ParityHold) lets the tenant writes
/// run only then; a new import or a new comparison writes a new record, and the check is open again.
/// </summary>
public sealed record V1ParityState(string State, int? Differences, IReadOnlyDictionary<string, int> PerKind, DateTime? ImportedUtc)
{
    /// The record's text as stored (what a confirmation names) and the confirmation's text (null = none).
    public string? Raw { get; init; }
    public string? ConfirmRaw { get; init; }
    /// The confirmation names THIS record.
    public bool Confirmed { get; init; }
}

public static class V1Parity
{
    public const string RecordName = "V1Parity";
    /// The form field (Settings: "parity-confirm:" + the setting's name; a connector: "parity-confirm") that carries the text.
    public const string ConfirmField = "parity-confirm";

    /// The switches the import turns OFF and the gate guards.
    public static readonly IReadOnlyList<string> GatedSettings = new[] { "SI_AssetTagging_Enabled", "SI_AssetTagging_Apply", "SI_Pro_AssetTagging_Apply" };

    public static bool Gated(string? name) => name is not null && GatedSettings.Contains(name, StringComparer.OrdinalIgnoreCase);

    public static bool IsOpen(V1ParityState? s) => s is not null && !(s.State == "equal" && (s.Differences ?? 0) == 0);

    /// Open and not confirmed: a write switched on needs the confirmation; the engines write nothing to the tenant.
    public static bool Held(V1ParityState? s) => IsOpen(s) && !s!.Confirmed;

    /// The open differences in words -- the text the confirmation must repeat.
    public static string Words(V1ParityState s)
    {
        if (s.State == "not-checked" || s.Differences is null)
            return "not compared with v2.2 yet: the tags v2.2 wrote may differ from what this version would write";
        var kinds = s.PerKind.Where(k => k.Value > 0).OrderBy(k => k.Key, StringComparer.Ordinal).Select(k => k.Key + " " + k.Value.ToString(CultureInfo.InvariantCulture));
        var per = string.Join(", ", kinds);
        return s.Differences.Value.ToString(CultureInfo.InvariantCulture) + " open difference(s) with v2.2" + (per.Length > 0 ? ": " + per : "");
    }

    /// The refusal, naming the differences and how to confirm them.
    public static string Refusal(V1ParityState s) =>
        "not switched on: the v2.2 import check is open (" + Words(s) + "). Writes stay off after a v2.2 import until an admin confirms the open differences; " +
        "the automatic comparison with v2.2 comes in a later version. Confirm them where the write is switched on: the setting on the Settings page, the connector on its Connectors page.";

    /// null = allowed; else why not. -TurnsOn: the change switches a write ON (from not on).
    public static string? Check(V1ParityState? s, bool turnsOn, string? confirm)
    {
        if (!turnsOn || !Held(s)) return null;
        return string.Equals((confirm ?? "").Trim(), Words(s!), StringComparison.Ordinal) ? null : Refusal(s!);
    }

    /// Does a JSON setting value switch ON? Only a real true (the catalog's rule: "Only a real true turns it on").
    public static bool IsOn(string? valueJson)
    {
        var t = (valueJson ?? "").Trim();
        return t.Equals("true", StringComparison.OrdinalIgnoreCase) || t.Equals("\"true\"", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsOnValue(JsonElement? value) => value is { } v && (v.ValueKind == JsonValueKind.True || (v.ValueKind == JsonValueKind.String && string.Equals(v.GetString(), "true", StringComparison.OrdinalIgnoreCase)));

    /// A CLOSE-LOOP connector ARMED: it may write to another system for real (the vulnerability direction; a ServiceNow or
    /// REST connector -- a sql connector is SecurityInsight's own record; on, apply, create or close allowed). The data-out
    /// connector sends CI rows, never tickets: not a close-loop write. The PowerShell twin: Test-SIV1ParityArmed.
    public static bool Armed(string? kind, string? direction, bool enabled, string? mode, bool allowCreate, bool allowClose) =>
        ((kind ?? "").Trim().ToLowerInvariant() is "servicenow" or "rest")
        && string.Equals(string.IsNullOrWhiteSpace(direction) ? "vulnerability" : direction.Trim(), "vulnerability", StringComparison.OrdinalIgnoreCase) && enabled
        && string.Equals((mode ?? "").Trim(), "apply", StringComparison.OrdinalIgnoreCase) && (allowCreate || allowClose);

    /// The confirmation as it is recorded: compact JSON { record, words, by, utc } naming the record it confirms.
    public static string ConfirmationJson(V1ParityState s, string by, DateTime utc) =>
        JsonSerializer.Serialize(new Dictionary<string, string?> { ["record"] = s.Raw, ["words"] = Words(s), ["by"] = by, ["utc"] = utc.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture) });

    /// Does a recorded confirmation name this record?
    public static bool ConfirmationNames(string? confirmJson, string? raw)
    {
        if (string.IsNullOrWhiteSpace(confirmJson) || raw is null) return false;
        try
        {
            using var doc = JsonDocument.Parse(confirmJson);
            return doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("record", out var r)
                && r.ValueKind == JsonValueKind.String && string.Equals(r.GetString(), raw, StringComparison.Ordinal);
        }
        catch (JsonException) { return false; }
    }

    /// THE GUARD inside a writer's transaction (the PowerShell twin: Get-SIV1ParityGuardSql): the record and its confirmation
    /// read again under UPDLOCK / HOLDLOCK; not what the check saw = THROW 51560 (nothing written); a write the check let on
    /// because the setting / connector was ALREADY on is checked again here, under lock (it may have been switched off in
    /// between); a confirmation the check accepted is recorded in the same transaction through cfg.V1ParityConfirm (the web
    /// app holds no write right on cfg.InstallState). Between GuardHead and GuardTail: the writer's own "already on / armed"
    /// test, under lock.
    private const string GuardHead = """
IF @ParityGuard = 1 AND OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    DECLARE @pv nvarchar(max) = (SELECT Value FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'V1Parity');
    DECLARE @pc nvarchar(max) = (SELECT Value FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'V1ParityConfirmed');
    IF ISNULL(@pv, N'') COLLATE Latin1_General_BIN2 <> ISNULL(@ParitySeen, N'') COLLATE Latin1_General_BIN2
       OR ISNULL(@pc, N'') COLLATE Latin1_General_BIN2 <> ISNULL(@ParityConfirmSeen, N'') COLLATE Latin1_General_BIN2
        THROW 51560, N'not switched on: the v2.2 import check changed while this was written -- nothing was written; try again', 1;
    IF @ParityWasOn = 1 AND NOT EXISTS (
""";
    private const string GuardTail = """
)
        THROW 51560, N'not switched on: the v2.2 import check changed while this was written -- nothing was written; try again', 1;
    IF @ParityConfirmValue IS NOT NULL
        EXEC cfg.V1ParityConfirm @Record = @pv, @Value = @ParityConfirmValue, @By = @ParityBy;
END;
""";

    /// The settings writer's "already on" under lock.
    public const string SettingWasOnSql = "SELECT 1 FROM cfg.Setting WITH (UPDLOCK, HOLDLOCK) WHERE Name = @Name AND Scope = @Scope AND LOWER(LTRIM(RTRIM(ValueJson))) IN (N'true', N'\"true\"')";

    /// The connector writer's "already armed" under lock (V1Parity.Armed in T-SQL).
    public const string ConnectorWasArmedSql = "SELECT 1 FROM cfg.Connector WITH (UPDLOCK, HOLDLOCK) WHERE Name = @Name AND LOWER(Kind) IN (N'servicenow', N'rest') AND LOWER(ISNULL(NULLIF(LTRIM(RTRIM(Direction)), N''), N'vulnerability')) = N'vulnerability' AND Enabled = 1 AND LOWER(Mode) = N'apply' AND (AllowCreate = 1 OR AllowClose = 1)";

    public const string SettingsGuardSql = GuardHead + "\n" + SettingWasOnSql + "\n" + GuardTail;
    public const string ConnectorGuardSql = GuardHead + "\n" + ConnectorWasArmedSql + "\n" + GuardTail;

    /// A database message as one plain sentence: its first line, at most 200 characters (never a stack or a server name).
    public static string Plain(string? message)
    {
        var first = (message ?? "").Split('\n')[0].Trim();
        return first.Length > 200 ? first[..200] : first;
    }

    /// The words of the guard's refusal (THROW 51560): a write that met it is told so, never a raw database error.
    public const string ChangedWhileWritten = "the v2.2 import check changed while this was written";

    /// The guard's parameters: -Seen = the state the check read (null = no record: no guard); -Confirm = the confirmation to record;
    /// -WasOn = the check let it on because it was already on / armed (checked again under lock).
    public static void AddGuardParams(IDictionary<string, object?> p, V1ParityState? seen, string? confirmValue, string by, bool wasOn = false)
    {
        var on = seen is not null;
        p["ParityGuard"] = on ? 1 : 0;
        p["ParityWasOn"] = on && wasOn ? 1 : 0;
        p["ParitySeen"] = on ? seen!.Raw : null;
        p["ParityConfirmSeen"] = on ? seen!.ConfirmRaw : null;
        p["ParityConfirmValue"] = confirmValue;
        p["ParityBy"] = by;
    }

    public static V1ParityState? Parse(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var o = doc.RootElement;
            if (o.ValueKind != JsonValueKind.Object || !o.TryGetProperty("state", out var st) || st.ValueKind != JsonValueKind.String) return null;
            var state = (st.GetString() ?? "").Trim().ToLowerInvariant();
            if (state is not ("not-checked" or "differences" or "equal")) state = "not-checked";
            int? diff = o.TryGetProperty("differences", out var d) && d.ValueKind == JsonValueKind.Number && d.TryGetInt32(out var n) && n >= 0 ? n : null;
            var per = new SortedDictionary<string, int>(StringComparer.Ordinal);
            if (o.TryGetProperty("perKind", out var pk) && pk.ValueKind == JsonValueKind.Object)
                foreach (var p in pk.EnumerateObject())
                    if (p.Value.ValueKind == JsonValueKind.Number && p.Value.TryGetInt32(out var c) && c >= 0 && p.Name.Length is > 0 and <= 40) per[p.Name] = c;
            // a record that says "equal" with differences is not believed
            if (state == "equal" && (diff ?? 0) > 0) state = "differences";
            if (state == "differences" && diff is null) state = "not-checked";
            DateTime? at = o.TryGetProperty("importedUtc", out var iu) && iu.ValueKind == JsonValueKind.String
                && DateTime.TryParse(iu.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var t) ? t : null;
            return new V1ParityState(state, state == "not-checked" ? null : diff, per, at);
        }
        catch (JsonException) { return new V1ParityState("not-checked", null, new SortedDictionary<string, int>(), null); }
    }
}

/// The record as the import wrote it (cfg.InstallState 'V1Parity') and its confirmation ('V1ParityConfirmed'); null = no record.
public sealed class V1ParityReader
{
    public const string Sql = """
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Name, Value FROM cfg.InstallState WHERE Name IN (N'V1Parity', N'V1ParityConfirmed');
""";
    private readonly ISqlExecutor _sql;
    public V1ParityReader(ISqlExecutor sql) => _sql = sql;

    public async Task<V1ParityState?> ReadAsync(CancellationToken ct)
    {
        var rows = await _sql.QueryAsync(Sql, new Dictionary<string, object?>(), ct);
        string? raw = null, conf = null;
        foreach (var r in rows)
        {
            if (!r.ContainsKey("Value")) continue;
            var name = r.ContainsKey("Name") ? r.Str("Name") : V1Parity.RecordName;
            if (name == "V1ParityConfirmed") conf = r.Str("Value"); else if (name == V1Parity.RecordName) raw = r.Str("Value");
        }
        if (string.IsNullOrWhiteSpace(raw)) return null;
        // a record that is there but cannot be read is OPEN (never "no record")
        var s = V1Parity.Parse(raw) ?? new V1ParityState("not-checked", null, new SortedDictionary<string, int>(StringComparer.Ordinal), null);
        return s with { Raw = raw, ConfirmRaw = conf, Confirmed = V1Parity.ConfirmationNames(conf, raw) };
    }
}
