using System.Text.Json;
using System.Text.RegularExpressions;
using SI.Management.Web.Data;

namespace SI.Management.Web.Settings;

public sealed record SettingRow(string Name, string Scope, string? ValueJson, string? KeyVaultSecretName, DateTime? UpdatedAt, string? UpdatedBy, long Version);
public sealed record ChangeLogRow(long ChangeId, string Name, string Scope, string Action, string? OldValue, string? NewValue, DateTime? ChangedAt, string ChangedBy, string? Reason);

/// Read side of cfg (sql\si-pro-settings.sql). Each read returns the SQL it ran, for the page's "query behind this".
public interface ISettingsStoreReader
{
    Task<(IReadOnlyList<SettingRow> Rows, string Query)> ReadSettingsAsync(CancellationToken ct);
    Task<(IReadOnlyList<ChangeLogRow> Rows, string Query)> ReadChangeLogAsync(string? nameContains, int top, CancellationToken ct);
}

public sealed class SqlSettingsReader : ISettingsStoreReader
{
    public const string SettingsSql =
        "SELECT Name, Scope, ValueJson, KeyVaultSecretName, UpdatedAt, UpdatedBy, CONVERT(bigint, RowVersion) AS Version\n" +
        "FROM cfg.Setting\nORDER BY Name, Scope;";

    // 2026-11-05 (the view plan guard): the newest changes' keys first (a narrow index), then the values of those rows only
    public const string ChangeLogSql =
        "WITH k AS (SELECT TOP (@Top) n.ChangeId FROM cfg.ChangeLog AS n WHERE (@Name IS NULL OR n.Name LIKE @Name) ORDER BY n.ChangeId DESC)\n" +
        "SELECT c.ChangeId, c.Name, c.Scope, c.Action, c.OldValue, c.NewValue, c.ChangedAt, c.ChangedBy, c.Reason\n" +
        "FROM k JOIN cfg.ChangeLog AS c ON c.ChangeId = k.ChangeId\nORDER BY c.ChangeId DESC;";

    private readonly ISqlExecutor _sql;
    public SqlSettingsReader(ISqlExecutor sql) => _sql = sql;

    public async Task<(IReadOnlyList<SettingRow> Rows, string Query)> ReadSettingsAsync(CancellationToken ct)
    {
        var rows = await _sql.QueryAsync(SettingsSql, new Dictionary<string, object?>(), ct);
        return (rows.Select(r => new SettingRow(r.Str("Name")!, r.Str("Scope")!, r.Str("ValueJson"), r.Str("KeyVaultSecretName"),
            r.Date("UpdatedAt"), r.Str("UpdatedBy"), r.Long("Version") ?? 0)).ToList(), SettingsSql);
    }

    public async Task<(IReadOnlyList<ChangeLogRow> Rows, string Query)> ReadChangeLogAsync(string? nameContains, int top, CancellationToken ct)
    {
        var p = new Dictionary<string, object?>
        {
            ["Top"] = Math.Clamp(top, 1, 2000),
            ["Name"] = string.IsNullOrWhiteSpace(nameContains) ? null : "%" + EscapeLike(nameContains.Trim()) + "%",
        };
        var rows = await _sql.QueryAsync(ChangeLogSql, p, ct);
        return (rows.Select(r => new ChangeLogRow(r.Long("ChangeId") ?? 0, r.Str("Name")!, r.Str("Scope")!, r.Str("Action")!, r.Str("OldValue"),
            r.Str("NewValue"), r.Date("ChangedAt"), r.Str("ChangedBy") ?? "", r.Str("Reason"))).ToList(), ChangeLogSql);
    }

    /// A user's filter text is matched literally: LIKE's own wildcards are escaped.
    internal static string EscapeLike(string s) => s.Replace("[", "[[]").Replace("%", "[%]").Replace("_", "[_]");
}

/// One change as the edit form posts it. ExpectedVersion is the row's RowVersion when the operator READ it (null = the
/// row did not exist then); a write is refused when the row has moved on since.
public sealed record SettingWrite(string Name, string Scope, string Action, JsonElement? Value, string? KeyVaultSecretName, long? ExpectedVersion, string? Reason)
{
    /// The v2.2 import check (V1Parity): the words of the open differences an admin confirmed for switching a tenant write on.
    public string? ParityConfirm { get; init; }
}

/// A change that passed validation: exactly what the SQL will store.
public sealed record PreparedChange(SettingWrite Change, CatalogSetting Setting, string? ValueJson, string? KeyVaultSecretName);

public enum WriteStatus { Saved, Refused, Stale }
public sealed record WriteResult(WriteStatus Status, string Message, long? NewVersion = null)
{
    /// SETTINGS-PAGE-1: the row as the save's own transaction READ IT BACK after the write (Saved only). StoredRow false =
    /// no row is there (a Reset); the values are what the table holds -- the answer the page shows, never the request.
    public bool StoredRow { get; init; }
    public string? StoredValueJson { get; init; }
    public string? StoredKeyVaultSecretName { get; init; }
    /// Saved as a REQUEST another person decides (an exemption, where one person can't make it alone): nothing is in force yet.
    public bool Asked { get; init; }
    /// What was saved is what was stored already: nothing was written, and the history has no line of it.
    public bool Unchanged { get; init; }
}

/// <summary>
/// The C# twin of Set-SIProSetting (engine\pro-settings\SI-ProSettings.ps1), plus the optimistic-concurrency check the
/// page needs: validation FIRST (no SQL is sent for a refused change); then ONE batch, ONE transaction carrying the
/// upsert (or the Reset's removal) and its cfg.ChangeLog row; a secret only ever as a Key Vault secret NAME; and a
/// write whose RowVersion no longer matches what the operator reviewed is refused, writing nothing.
/// </summary>
public sealed class SettingsWriter
{
    /// DATA-SI3-B004: the write goes through cfg.SettingSet, the ONE writer of cfg.Setting (sql\si-pro-settings.sql): under
    /// lock, the RowVersion the operator read is checked (@CheckVersion = 1 -- a row that moved on, or appeared since it was
    /// read, is Stale and nothing is written), then the upsert / the Reset's removal and its cfg.ChangeLog row; the answer is
    /// the row READ BACK as stored in the same transaction (SETTINGS-PAGE-1). The v2.2 import check stays in front of it, in
    /// this batch's transaction. The web app holds no write right on the table itself.
    public const string WriteSql = """
SET XACT_ABORT ON;
BEGIN TRAN;
""" + "\n" + V1Parity.SettingsGuardSql + "\n" + """
EXEC cfg.SettingSet @Name = @Name, @Scope = @Scope, @Action = @Action, @ValueJson = @ValueJson, @KvName = @Kv,
     @ChangedBy = @By, @Reason = @Reason, @ExpectedVersion = @Expected, @CheckVersion = 1;
COMMIT;
""";

    /// Key Vault secret names: 1-127 of letters, digits and dashes.
    private static readonly Regex KvName = new("^[0-9A-Za-z-]{1,127}$", RegexOptions.CultureInvariant);
    private static readonly Regex ScopePattern = new("^engine:[a-z0-9\\-]+$", RegexOptions.CultureInvariant);

    /// The words for a secret value typed where its Key Vault secret NAME belongs (operator 2026-10-09: the Azure OpenAI
    /// key typed into the name field).
    /// The start of the change log's reason for a change only a SuperAdmin makes (a secret's reference, a host a secret goes to).
    public const string SecurityChangeMark = "security change: ";

    public const string NotTheKey ="This field takes the name of the secret in your Key Vault, not the key itself";
    private static readonly Regex HexRun = new("^[0-9A-Fa-f]{32,}$", RegexOptions.CultureInvariant);
    private static readonly Regex KeyChars = new("[+/=]", RegexOptions.CultureInvariant);

    /// PURE. What a field for a secret's NAME shows again after a refusal: the text when it is such a name, else what stood there
    /// before. A text that is no name may be the secret itself, so it is never sent back to the page.
    public static string? NameToShow(string? typed, string? before) =>
        string.IsNullOrWhiteSpace(typed) || (KvName.IsMatch(typed.Trim()) && !LooksLikeKey(typed) && SI.Management.Web.Changes.ConnectorRepository.IsSecretName(typed.Trim())) ? typed : before;

    /// Does a "secret name" look like the secret itself? A key: 32+ hex characters (an Azure OpenAI / Cognitive Services
    /// key), base64 characters (+ / =), or a long run of letters AND digits without a dash -- a Key Vault secret name is
    /// letters, digits and dashes, and the names people give are words with dashes ("SI-OpenAI-Key").
    public static bool LooksLikeKey(string? text)
    {
        var t = (text ?? "").Trim();
        if (t.Length == 0) return false;
        if (HexRun.IsMatch(t)) return true;
        if (t.Length >= 20 && KeyChars.IsMatch(t)) return true;
        return t.Length >= 40 && !t.Contains('-') && t.Any(char.IsDigit) && t.Any(char.IsLetter);
    }

    private readonly ISqlExecutor _sql;
    private readonly SettingsCatalog _catalog;

    /// #302 (AUDIT-1.1): a saved setting is put in force by the jobs at their next run -- who saved it is recorded at the save.
    private readonly SI.Management.Web.Audit.IChangeAttributionWriter? _attribution;

    /// The web app's memory cache: the header's context (environment name, tenant name, update ring) is kept there for a
    /// minute, and a saved setting drops it so the next page shows the new value (null in tests that build a writer by hand).
    private readonly Microsoft.Extensions.Caching.Memory.IMemoryCache? _cache;

    /// DATA-SI3-B004: the local alert line of a changed CONTROL SWITCH (null in tests that build a writer by hand). The
    /// durable record is the audit row settings.control.changed that cfg.SettingSet writes in the change's own transaction.
    private readonly Microsoft.Extensions.Logging.ILogger<SettingsWriter>? _log;

    public SettingsWriter(ISqlExecutor sql, SettingsCatalog catalog, SI.Management.Web.Audit.IChangeAttributionWriter? attribution = null,
        Microsoft.Extensions.Caching.Memory.IMemoryCache? cache = null, Microsoft.Extensions.Logging.ILogger<SettingsWriter>? log = null)
    { _sql = sql; _catalog = catalog; _attribution = attribution; _cache = cache; _log = log; }

    /// <summary>Validate a change. Returns the prepared change, or the reason it is refused. Sends nothing.</summary>
    public (PreparedChange? Prepared, string? Refusal) Prepare(SettingWrite c)
    {
        var s = _catalog.Find(c.Name);
        if (s is null) return (null, $"'{c.Name}' is not a known setting");
        if (c.Scope != "solution" && !ScopePattern.IsMatch(c.Scope)) return (null, $"'{c.Scope}' is not a valid scope");
        // a web-app setting at any engine-visible scope would be refused at run start and stop the run
        if (s.WebOnly && c.Scope != CatalogSetting.WebScope) return (null, $"{s.Name} is a setting of the management web app: it is stored only at {CatalogSetting.WebScope}");
        if (!s.WebOnly && c.Scope == CatalogSetting.WebScope) return (null, $"{CatalogSetting.WebScope} holds only the web app's own settings");
        if (c.Action is not ("Set" or "Reset")) return (null, $"unknown action '{c.Action}'");
        // read only by setup: a stored value would change nothing until setup runs again (a Reset of an old row is allowed)
        if (s.SetupOnly && c.Action == "Set") return (null, $"{s.Name}: {CatalogSetting.SetupOnlyNote} -- it cannot be changed here");
        if (c.Action == "Reset")
        {
            if (c.ExpectedVersion is null) return (null, $"{s.Name} has no row at {c.Scope} -- nothing to reset");
            return (new PreparedChange(c with { Name = s.Name }, s, null, null), null);
        }
        if (s.Secret)
        {
            if (c.Value is { ValueKind: not (JsonValueKind.Null or JsonValueKind.Undefined) })
                return (null, $"{s.Name} is a secret: give its Key Vault secret name, never the value");
            var kv = c.KeyVaultSecretName?.Trim();
            if (string.IsNullOrEmpty(kv)) return (null, $"{s.Name} is a secret: give its Key Vault secret name, never the value");
            // a key typed into the name field would be stored as plain text in cfg.Setting: refused, and never echoed back
            if (LooksLikeKey(kv)) return (null, NotTheKey);
            if (!KvName.IsMatch(kv)) return (null, "This is not a Key Vault secret name (letters, digits and dashes, at most 127)");
            // a secret setting names its OWN Key Vault secret only (SecretSettingPolicy; the engine applies the same rule)
            if (SecretSettingPolicy.WhyNotNew(s.Name, kv) is { } own) return (null, own);
            return (new PreparedChange(c with { Name = s.Name }, s, null, kv), null);
        }
        if (!string.IsNullOrEmpty(c.KeyVaultSecretName)) return (null, $"only a secret setting may point at Key Vault -- {s.Name} is not a secret");
        var why = SettingValidator.Validate(s, c.Value);
        if (why is not null) return (null, $"{s.Name} {why}");
        // where a secret or the install's credential goes: the host is checked (OutboundHostPolicy; the engine checks it again)
        if (c.Value is { ValueKind: JsonValueKind.String } hv && OutboundHostPolicy.WhyNot(s.Name, hv.GetString()) is { } hostWhy) return (null, $"{s.Name} {hostWhy}");
        var json =c.Value is { } v ? SettingJson.ToStoredText(v) : "null";
        return (new PreparedChange(c with { Name = s.Name }, s, json, null), null);
    }

    /// The value a setting holds now at one scope (the v2.2 import check: a switch that is already on is not switched on).
    public const string CurrentValueSql = "IF OBJECT_ID(N'cfg.Setting') IS NOT NULL SELECT ValueJson FROM cfg.Setting WHERE Name = @Name AND Scope = @Scope;";

    /// <summary>Write one change. A CONTROL SWITCH (DATA-SI3-B004) is written at once by the one person who changes it -- no
    /// second approval (owner 2026-12-22: "there should be no second approval"); cfg.SettingSet writes its audit row
    /// settings.control.changed, and this writer adds the local alert line (<see cref="ControlAlertLine"/>).</summary>
    public async Task<WriteResult> WriteAsync(SettingWrite change, string changedBy, CancellationToken ct)
    {
        var (p, refusal) = Prepare(change);
        if (p is null) return new WriteResult(WriteStatus.Refused, refusal!);
        // THE v2.2 IMPORT CHECK, IN THE ONE WRITER every path uses (the Settings cards, the one-setting editor, Get Started):
        // after a v2.2 import a tagging write switch goes ON only with the confirmation that names the open differences, and
        // that confirmation is RECORDED (the engines' run-time check reads it). The record is read again INSIDE the write's
        // transaction (V1Parity.GuardSql): a change between this check and the write writes nothing.
        V1ParityState? paritySeen = null; string? parityConfirm = null; var parityWasOn = false;
        if (V1Parity.Gated(p.Change.Name) && p.Change.Action == "Set" && V1Parity.IsOn(p.ValueJson))
        {
            var parity = await new V1ParityReader(_sql).ReadAsync(ct);
            paritySeen = parity;
            if (V1Parity.Held(parity))
            {
                var cur = await _sql.QueryAsync(CurrentValueSql, new Dictionary<string, object?> { ["Name"] = p.Change.Name, ["Scope"] = p.Change.Scope }, ct);
                var wasOn = cur.Count > 0 && cur[0].ContainsKey("ValueJson") && V1Parity.IsOn(cur[0].Str("ValueJson"));
                if (!wasOn)
                {
                    if (V1Parity.Check(parity, true, change.ParityConfirm) is { } gate) return new WriteResult(WriteStatus.Refused, $"{p.Change.Name}: {gate}");
                    parityConfirm = V1Parity.ConfirmationJson(parity!, changedBy ?? "", DateTime.UtcNow);
                }
                else parityWasOn = true;   // checked again under lock, inside the write
            }
        }
        if (string.IsNullOrWhiteSpace(changedBy)) return new WriteResult(WriteStatus.Refused, "the signed-in user has no name to record");
        var reason = string.IsNullOrWhiteSpace(change.Reason) ? null : change.Reason.Trim();
        if (reason is { Length: > 400 }) return new WriteResult(WriteStatus.Refused, "the reason is longer than 400 characters");
        // a secret's reference or a host a secret is sent to: recorded as a SECURITY change in the change log and the audit row
        if (p.Setting.NeedsSuperAdmin)
        {
            reason = SecurityChangeMark + (reason ?? $"{p.Change.Name} {(p.Change.Action == "Reset" ? "reset" : "changed")}");
            if (reason.Length > 400) reason = reason[..400];
            if (SI.Management.Web.Audit.AuditScope.Current is { } audit && !(audit.Reason ?? "").StartsWith(SecurityChangeMark, StringComparison.Ordinal))
                audit.Reason = SecurityChangeMark + audit.Reason;
        }
        var parameters = new Dictionary<string, object?>
        {
            ["Name"] = p.Change.Name, ["Scope"] = p.Change.Scope, ["Action"] = p.Change.Action,
            ["ValueJson"] = p.ValueJson, ["Kv"] = p.KeyVaultSecretName,
            ["Expected"] = p.Change.ExpectedVersion, ["By"] = changedBy.Length > 256 ? changedBy[..256] : changedBy, ["Reason"] = reason,
        };
        V1Parity.AddGuardParams(parameters, paritySeen, parityConfirm, changedBy.Length > 256 ? changedBy[..256] : changedBy, parityWasOn);
        IReadOnlyList<SqlRow> rows;
        try { rows = await _sql.WriteUnitAsync(WriteSql, parameters, ct); }
        catch (Exception ex) when (ex is not OperationCanceledException && ex.Message.Contains(V1Parity.ChangedWhileWritten, StringComparison.Ordinal))
        {
            return new WriteResult(WriteStatus.Refused, $"{p.Change.Name}: not switched on -- {V1Parity.ChangedWhileWritten}; nothing was written -- review it again");
        }
        catch (Exception ex) when (ex is not OperationCanceledException && paritySeen is not null)
        {
            // any other failure of a write that carries the v2.2 import check is a plain refusal, never a raw database error
            return new WriteResult(WriteStatus.Refused, $"{p.Change.Name}: not switched on -- the v2.2 import check could not be recorded with it; nothing was written -- try again ({V1Parity.Plain(ex.Message)})");
        }
        var outcome = rows.Count > 0 ? rows[0].Str("Outcome") : null;
        // DATA-SI3-B004: a control switch's change is applied at once and ALERTED -- the audit row is the procedure's, this is
        // the local log line (the wire event settings.control-changed stays off until Invardia says its side is live)
        if (outcome == "Saved" && p.Setting.Control && _log is not null)
            _log.LogWarning("{Alert}", ControlAlertLine(p, rows[0].Str("OldValue"), changedBy));
        return outcome switch
        {
            "Saved" or "Same" => await SavedAsync(p, changedBy, rows[0], ct),
            "Stale" => new WriteResult(WriteStatus.Stale, $"{p.Change.Name} ({p.Change.Scope}) changed since you read it -- nothing was written; reload and review again"),
            _ => throw new InvalidOperationException("the settings write returned no outcome"),
        };
    }

    /// PURE. DATA-SI3-B004: the local alert line of a control switch's change -- the same words as the PowerShell writer's
    /// Send-SIControlChangedAlert (engine\pro-settings\SI-ProSettingWrite.ps1).
    public static string ControlAlertLine(PreparedChange p, string? oldValue, string changedBy) =>
        $"ALERT: control switch {p.Change.Name} ({p.Change.Scope}) {(p.Change.Action == "Reset" ? "reset" : "changed")}: {oldValue ?? "(not set)"} -> "
        + $"{(p.Change.Action == "Reset" ? "(default)" : p.KeyVaultSecretName is { } kv ? "keyvault:" + kv : p.ValueJson ?? "(default)")}; changed by {changedBy} (audit trail: settings.control.changed)";

    /// PURE. The stored row the write batch read back (SETTINGS-PAGE-1): whether a row is there, and its values.
    internal static (bool Row, string? ValueJson, string? Kv) StoredOf(SqlRow r)
    {
        var row = r.TryGetValue("StoredRow", out var v) && v is not null && Convert.ToBoolean(v, System.Globalization.CultureInfo.InvariantCulture);
        return (row, row ? r.Str("StoredValueJson") : null, row ? r.Str("StoredKeyVaultSecretName") : null);
    }

    private async Task<WriteResult> SavedAsync(PreparedChange p, string changedBy, SqlRow answer, CancellationToken ct)
    {
        var version = answer.Long("Version");
        var (storedRow, storedValue, storedKv) = StoredOf(answer);
        // a Set that reads back NO row is never answered as saved: the page would show a value the table does not hold
        if (p.Change.Action != "Reset" && !storedRow)
            return new WriteResult(WriteStatus.Refused, $"{p.Change.Name} ({p.Change.Scope}): the value could not be read back after the save -- reload the page to see what is stored");
        // the header read its values up to a minute ago: after a save the next page reads them again (owner 2026-10-12:
        // a new environment name was saved, the header kept the old one, and a second Save answered "Nothing changed.")
        if (_cache is not null) SI.Management.Web.Pages.HeaderContext.Forget(_cache);
        if (_attribution is not null && !p.Setting.WebOnly)
            await _attribution.RecordAsync(SI.Management.Web.Audit.ChangeAttribution.CorrelationId(),
                [new SI.Management.Web.Audit.AttributionEntry($"setting:{p.Change.Name}@{p.Change.Scope}", changedBy, SI.Management.Web.Audit.AttributionKinds.Change,
                    p.Change.Action == "Reset" ? SI.Management.Web.Audit.AttributionOps.Remove : SI.Management.Web.Audit.AttributionOps.Set) { Title = $"{p.Change.Name} ({p.Change.Scope}) {(p.Change.Action == "Reset" ? "reset" : "saved")}" }], ct);
        return new WriteResult(WriteStatus.Saved, $"{p.Change.Name} ({p.Change.Scope}) saved", version)
            { StoredRow = storedRow, StoredValueJson = storedValue, StoredKeyVaultSecretName = storedKv };
    }
}

public enum DiffKind { Added, Changed, Removed, Unchanged }
public sealed record DiffEntry(string Name, string Scope, DiffKind Kind, string Old, string New);

/// The review step: what the row is now, and what it becomes.
public static class SettingsDiff
{
    public const string NotSet = "(not set here -- the files / shipped default apply)";

    public static string Display(string? valueJson, string? kv) =>
        kv is not null ? $"Key Vault secret: {kv}" : valueJson ?? NotSet;

    public static DiffEntry Build(SettingRow? current, PreparedChange p)
    {
        var old = current is null ? NotSet : Display(current.ValueJson, current.KeyVaultSecretName);
        if (p.Change.Action == "Reset")
            return new DiffEntry(p.Change.Name, p.Change.Scope, current is null ? DiffKind.Unchanged : DiffKind.Removed, old, NotSet);
        var @new = Display(p.ValueJson, p.KeyVaultSecretName);
        if (current is null) return new DiffEntry(p.Change.Name, p.Change.Scope, DiffKind.Added, old, @new);
        var same = p.KeyVaultSecretName is not null
            ? string.Equals(current.KeyVaultSecretName, p.KeyVaultSecretName, StringComparison.Ordinal) && current.ValueJson is null
            : current.KeyVaultSecretName is null && JsonEquals(current.ValueJson, p.ValueJson);
        return new DiffEntry(p.Change.Name, p.Change.Scope, same ? DiffKind.Unchanged : DiffKind.Changed, old, @new);
    }

    /// Two stored values are the same when they are the same JSON (formatting aside).
    internal static bool JsonEquals(string? a, string? b)
    {
        if (a is null || b is null) return a == b;
        try
        {
            using var da = JsonDocument.Parse(a);
            using var db = JsonDocument.Parse(b);
            return SettingJson.ToStoredText(da.RootElement) == SettingJson.ToStoredText(db.RootElement);
        }
        catch (JsonException) { return a == b; }
    }
}
