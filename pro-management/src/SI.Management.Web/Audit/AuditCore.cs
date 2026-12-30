using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SI.Management.Web.Auth;
using SI.Management.Web.Data;

namespace SI.Management.Web.Audit;

/// <summary>
/// THE CLOSED LIST of audit actions (#260, framework AUDIT-1.1), read from config\audit-actions.locked.json -- the same
/// file the PowerShell writer (engine\pro-settings\SI-Audit.ps1) reads, linked into the build like the settings catalog.
/// <see cref="All"/> = the listed actions plus the change rows' <c>&lt;category&gt;.change.&lt;verb&gt;</c> (written by the
/// cfg.ChangeLog trigger). A test compares this list with PowerShell's.
/// </summary>
public sealed partial class AuditActions
{
    public IReadOnlyList<string> Listed { get; }
    public IReadOnlyList<string> ChangeCategories { get; }
    public IReadOnlyList<string> ChangeVerbs { get; }
    public IReadOnlyList<string> ActorSources { get; }
    public IReadOnlyList<string> Outcomes { get; }
    /// Every action a row may carry, sorted ordinally.
    public IReadOnlyList<string> All { get; }
    /// The action domains (the first segment) -- the Audit view's category filter.
    public IReadOnlyList<string> Categories { get; }
    private readonly HashSet<string> _all;

    public AuditActions(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var r = doc.RootElement;
        static IReadOnlyList<string> Strings(JsonElement e, string name) => e.GetProperty(name).EnumerateArray().Select(x => x.GetString()!).ToList();
        Listed = r.GetProperty("actions").EnumerateArray().Select(a => a.GetProperty("action").GetString()!).ToList();
        ChangeCategories = Strings(r, "changeCategories");
        ChangeVerbs = Strings(r, "changeVerbs");
        ActorSources = Strings(r, "actorSources");
        Outcomes = Strings(r, "outcomes");
        All = Listed.Concat(ChangeCategories.SelectMany(c => ChangeVerbs.Select(v => $"{c}.change.{v}"))).Distinct().OrderBy(x => x, StringComparer.Ordinal).ToList();
        foreach (var a in All) if (!Shape().IsMatch(a)) throw new InvalidOperationException($"audit action '{a}' is not lower-case domain.object.verb");
        _all = new HashSet<string>(All, StringComparer.Ordinal);
        Categories = All.Select(a => a[..a.IndexOf('.')]).Distinct().OrderBy(x => x, StringComparer.Ordinal).ToList();
    }

    public bool IsKnown(string? action) => action is not null && _all.Contains(action);

    [GeneratedRegex("^[a-z][a-z0-9-]*\\.[a-z][a-z0-9-]*\\.[a-z][a-z0-9-]*$", RegexOptions.CultureInvariant)]
    public static partial Regex Shape();

    public const string FileName = "audit-actions.locked.json";
    /// Next to the app (catalog\audit-actions.locked.json, linked by the csproj).
    public static string DefaultPath => Path.Combine(AppContext.BaseDirectory, "catalog", FileName);
    private static readonly Lazy<AuditActions> Shipped = new(() => new AuditActions(File.ReadAllText(Locate())));

    /// The linked copy next to the app; else (a source-tree run) config\ of the SecurityInsight folder above it.
    public static string Locate()
    {
        if (File.Exists(DefaultPath)) return DefaultPath;
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
        {
            var p = Path.Combine(d.FullName, "config", FileName);
            if (File.Exists(p)) return p;
        }
        throw new FileNotFoundException("the audit action list is missing", DefaultPath);
    }
    public static AuditActions Default => Shipped.Value;
}

/// The handler's audit action (one of <see cref="AuditActions"/>). Every mutating handler carries it, or <see cref="NotAuditedAttribute"/>.
[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
public sealed class AuditedAttribute(string action) : Attribute
{
    public string Action { get; } = action;
}

/// A mutating-verb handler that is NOT audited, with the reason. The set of these is a CLOSED list kept in a test.
[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
public sealed class NotAuditedAttribute(string reason) : Attribute
{
    public string Reason { get; } = reason;
}

public static class AuditOutcomes
{
    public const string Ok = "ok";
    public const string Error = "error";
    public const string Refused = "refused";
    public const string Held = "held";
}

public static class AuditSources
{
    public const string Web = "web";
    public const string Portal = "portal";
}

/// One row of the trail as a writer hands it over. TsUtc is never here: the store sets it.
public sealed record AuditRecord(string Action, string Actor, string ActorSource, string Outcome)
{
    public string? Target { get; init; }
    public string? Reason { get; init; }
    public string? OutcomeText { get; init; }
    public string? BeforeJson { get; init; }
    public string? AfterJson { get; init; }
    public string? CorrelationId { get; init; }
    public bool WhatIf { get; init; }
    public string? ScopeDomain { get; init; }
    public int? ScopeDepartmentId { get; init; }
}

/// <summary>
/// The audit context of ONE request (or one step): what the filter will write, which the handler may sharpen (target,
/// outcome, before / after, the exported row count). Ambient through <see cref="Current"/> (AsyncLocal), so the SQL
/// executor can put the correlation id into SESSION_CONTEXT and the cfg.ChangeLog trigger joins the change rows to it,
/// and so the role framework can note the target's domain / department as it checks it.
/// </summary>
public sealed class AuditScope
{
    private static readonly AsyncLocal<AuditScope?> Ambient = new();
    public static AuditScope? Current => Ambient.Value;

    public AuditScope(string action, string actor, string actorSource)
    {
        Action = action; Actor = actor; ActorSource = actorSource;
        CorrelationId = Guid.NewGuid().ToString("N");
    }

    public string Action { get; set; }
    public string Actor { get; set; }
    public string ActorSource { get; set; }
    public string CorrelationId { get; }
    public string? Target { get; set; }
    public string? Reason { get; set; }
    public string? Outcome { get; private set; }
    public string? OutcomeText { get; private set; }
    public string? BeforeJson { get; set; }
    public string? AfterJson { get; set; }
    public bool WhatIf { get; set; }
    /// Nothing happened that belongs on the trail (a sign-in link that was opened and not used yet): no row is written.
    public bool Nothing { get; set; }
    public string? Domain { get; set; }
    public int? DepartmentId { get; set; }
    /// The rows an export carried (null = not counted).
    public long? Rows { get; set; }
    /// The filter of an export, as the handler describes it (else the query string).
    public string? Filter { get; set; }
    /// #1400 what an export said about itself (its rows differ from the count it began with); null = nothing.
    public string? Note { get; set; }

    public void Set(string outcome, string? text = null) { Outcome = outcome; OutcomeText = text; }
    public void Refused(string? why) => Set(AuditOutcomes.Refused, why);
    public void Failed(string? why) => Set(AuditOutcomes.Error, why);

    /// The role framework noted the target of a scoped check (first one wins; a bulk over several domains leaves none).
    public void NoteTarget(string? domain, int? department)
    {
        if (domain is not null && Domain is null) Domain = domain;
        if (department is not null && DepartmentId is null) DepartmentId = department;
    }

    /// Makes this the ambient scope until the returned handle is disposed.
    public IDisposable Enter()
    {
        var prev = Ambient.Value;
        Ambient.Value = this;
        return new Restore(prev);
    }

    private sealed class Restore(AuditScope? prev) : IDisposable
    {
        public void Dispose() => Ambient.Value = prev;
    }

    // #404 (framework CONFIG-1.1): what the change journal's triggers record beyond the trail -- the journal source
    // (gui unless a handler says restore / undo / import), the person who initiated the change when it is not the actor
    // (an approver committing a colleague's request), the approver, the commit an undo reverses, and the reason.
    public string? ConfigSource { get; set; }
    public string? ConfigInitiatedBy { get; set; }
    public string? ConfigApprovedBy { get; set; }
    public string? ConfigUndoOf { get; set; }
    public string? ConfigReason { get; set; }

    /// Sets the journal context for one write and puts the previous one back when disposed (a commit of several staged
    /// changes writes each with its own source / undo-of under the ONE commit id).
    public IDisposable Journal(string? source, string? undoOf = null, string? initiatedBy = null, string? approvedBy = null, string? reason = null)
    {
        var prev = (ConfigSource, ConfigUndoOf, ConfigInitiatedBy, ConfigApprovedBy, ConfigReason);
        ConfigSource = source; ConfigUndoOf = undoOf; ConfigInitiatedBy = initiatedBy; ConfigApprovedBy = approvedBy; ConfigReason = reason;
        return new JournalRestore(this, prev);
    }

    private sealed class JournalRestore(AuditScope s, (string?, string?, string?, string?, string?) prev) : IDisposable
    {
        public void Dispose() => (s.ConfigSource, s.ConfigUndoOf, s.ConfigInitiatedBy, s.ConfigApprovedBy, s.ConfigReason) = prev;
    }

    /// The SESSION_CONTEXT keys the cfg.ChangeLog trigger and the change journal's triggers read (sql\si-pro-settings.sql).
    public IReadOnlyDictionary<string, object?> SessionContext() => new Dictionary<string, object?>
    {
        ["si.audit.cid"] = CorrelationId,
        ["si.audit.source"] = ActorSource,
        ["si.audit.domain"] = Domain,
        ["si.audit.department"] = DepartmentId?.ToString(System.Globalization.CultureInfo.InvariantCulture),
        ["si.audit.actor"] = Actor,
        ["si.cfg.source"] = ConfigSource,
        ["si.cfg.initiatedBy"] = ConfigInitiatedBy,
        ["si.cfg.approvedBy"] = ConfigApprovedBy,
        ["si.cfg.undoOf"] = ConfigUndoOf,
        ["si.cfg.reason"] = ConfigReason is { Length: > 400 } r ? r[..400] : ConfigReason,
    };

    public AuditRecord ToRecord(string outcome, string? outcomeText) => new(Action, Actor, ActorSource, outcome)
    {
        Target = Target, Reason = Reason, OutcomeText = outcomeText, BeforeJson = BeforeJson, AfterJson = AfterJson,
        CorrelationId = CorrelationId, WhatIf = WhatIf, ScopeDomain = Domain, ScopeDepartmentId = DepartmentId,
    };

    /// Who did it, as recorded: the UPN (Entra), the sign-in link's person, or "anonymous". Never the process identity.
    public static string ActorOf(ClaimsPrincipal? user)
    {
        if (user?.Identity?.IsAuthenticated != true) return "anonymous";
        var n = user.ChangeName();
        return string.IsNullOrWhiteSpace(n) ? "signed-in user (no name)" : n;
    }

    /// web for an Entra sign-in; portal for a magic-link / department sign-in-link session.
    public static string SourceOf(ClaimsPrincipal? user) =>
        user?.Identity?.IsAuthenticated == true && AuthMethods.Of(user) != AuthMethods.OAuth ? AuditSources.Portal : AuditSources.Web;
}

/// The health of the audit writer: a failed write never fails the action, but it is COUNTED and shown (AUDIT-1.3).
public sealed class AuditHealth
{
    private long _failed;
    private long _written;
    public long Failed => Interlocked.Read(ref _failed);
    public long Written => Interlocked.Read(ref _written);
    public string? LastError { get; private set; }
    public DateTime? LastFailureUtc { get; private set; }
    internal void Ok() => Interlocked.Increment(ref _written);
    internal void Fail(string error) { Interlocked.Increment(ref _failed); LastError = error; LastFailureUtc = DateTime.UtcNow; }
}

public interface IAuditWriter
{
    /// Writes one row. Never throws (except cancellation): a failure is logged, counted in <see cref="AuditHealth"/>, and
    /// answered false.
    Task<bool> WriteAsync(AuditRecord record, CancellationToken ct);
}

/// <summary>THE web writer: one INSERT into cfg.AuditEvent (TsUtc is the store's). No other statement touches the table.</summary>
public sealed class SqlAuditWriter : IAuditWriter
{
    public const string InsertSql = """
IF OBJECT_ID(N'cfg.AuditEvent') IS NULL
    SELECT N'Missing' AS Outcome;
ELSE
BEGIN
    INSERT cfg.AuditEvent (RecordType, Action, Actor, ActorSource, Target, Reason, Outcome, OutcomeText, BeforeJson, AfterJson, CorrelationId, WhatIf, ScopeDomain, ScopeDepartmentId)
    VALUES (N'event', @Action, @Actor, @ActorSource, @Target, @Reason, @Outcome, @OutcomeText, @BeforeJson, @AfterJson, @CorrelationId, @WhatIf, @ScopeDomain, @ScopeDepartmentId);
    SELECT N'Saved' AS Outcome;
END
""";

    private readonly ISqlExecutor _sql;
    private readonly AuditHealth _health;
    private readonly AuditActions _actions;
    private readonly ILogger<SqlAuditWriter> _log;

    public SqlAuditWriter(ISqlExecutor sql, AuditHealth health, AuditActions actions, ILogger<SqlAuditWriter> log)
    { _sql = sql; _health = health; _actions = actions; _log = log; }

    public static IReadOnlyDictionary<string, object?> Parameters(AuditRecord r) => new Dictionary<string, object?>
    {
        ["Action"] = Cut(r.Action, 64),
        ["Actor"] = Cut(string.IsNullOrWhiteSpace(r.Actor) ? "(unknown)" : r.Actor, 256),
        ["ActorSource"] = r.ActorSource,
        ["Target"] = Cut(r.Target, 400),
        ["Reason"] = Cut(r.Reason, 400),
        ["Outcome"] = r.Outcome,
        ["OutcomeText"] = Cut(AuditRedaction.Text(r.OutcomeText), 1000),
        // DATA-SI3-040: the ONE place every audit row's documents pass -- whoever built them (the request echo, a handler's
        // own JSON, a background service) -- through the allow-list; no handler can record a value around it
        ["BeforeJson"] = AuditRedaction.Json(r.BeforeJson),
        ["AfterJson"] = AuditRedaction.Json(r.AfterJson),
        ["CorrelationId"] = r.CorrelationId,
        ["WhatIf"] = r.WhatIf,
        ["ScopeDomain"] = Cut(r.ScopeDomain, 64),
        ["ScopeDepartmentId"] = r.ScopeDepartmentId,
    };

    private static string? Cut(string? s, int n) => s is null ? null : s.Length > n ? s[..n] : s;

    public async Task<bool> WriteAsync(AuditRecord record, CancellationToken ct)
    {
        try
        {
            if (!_actions.IsKnown(record.Action)) _log.LogError("audit action {Action} is not on the closed list (config\\audit-actions.locked.json) -- written anyway", record.Action);
            var rows = await _sql.QueryAsync(InsertSql, Parameters(record), ct);
            if (rows.FirstOrDefault()?.Str("Outcome") == "Missing")
            {
                // the schema is older than the trail: said in the log and counted, the action itself is not affected
                _health.Fail("the Pro database has no cfg.AuditEvent yet -- apply sql\\si-pro-settings.sql (it only adds)");
                _log.LogWarning("audit row {Action} not written: cfg.AuditEvent does not exist yet", record.Action);
                return false;
            }
            _health.Ok();
            return true;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            _health.Fail(ex.Message);
            _log.LogError(ex, "audit row {Action} by {Actor} ({Outcome}) could not be written", record.Action, record.Actor, record.Outcome);
            return false;
        }
    }
}

/// <summary>What reaches the trail in clear: only the values of allow-listed fields (AuditClearFields.cs, DATA-SI3-040).
/// A field whose NAME looks secret is a plain "(hidden)" -- never its length; any other field off the list is
/// "(hidden, N chars)". Token-shaped runs inside the kept text are cut out as well.</summary>
public static partial class AuditRedaction
{
    public const string Hidden = "(hidden)";

    /// A form / query field whose value looks like a secret or a credential: never in clear, even when allow-listed.
    public static bool IsSecretField(string name) =>
        name.StartsWith("__", StringComparison.Ordinal) || SecretName().IsMatch(name);

    /// THE secret-name word list -- the SAME text as engine\_shared\SI-Redact.ps1 (Test-SIRedactSecretName);
    /// SIv3-NoNameRedact.Tests.ps1 fails when the two differ.
    public const string SecretNamePattern = "(?i)(secret|password|passwd|pwd|token(?!s|budget|lifetime)|^otp|otp$|^pin$|code$|credential|api_?key|api-key|accesskey|signature|cookie|^t$|^sig$|cert(ificate)?thumbprint|licen[cs]e(?!request|state)|connectionstring|(account|storage|shared|private|signing|encryption|subscription|client)key|^sas|sas(token|url|uri)$|pfx|certificate|webhook)";

    [GeneratedRegex(SecretNamePattern, RegexOptions.CultureInvariant)]
    private static partial Regex SecretName();

    /// What the trail says for a field it does not record: a secret-looking NAME gives nothing away (plain "(hidden)");
    /// any other field off the allow-list says how long its value was.
    public static string HiddenFor(string name, IReadOnlyList<string?> values) => IsSecretField(name) ? Hidden : HiddenText(values);

    /// DATA-SI3-040: an audit document as the trail keeps it -- every key at every level kept only when allow-listed
    /// (<see cref="IsRecordField"/>), every other value hidden (<see cref="HiddenFor"/>). Text that is not JSON is
    /// recorded as its length only. Applied once, where the row is written (SqlAuditWriter.Parameters).
    public static string? Json(string? json, Func<string, bool?>? settingSecret = null)
    {
        if (string.IsNullOrWhiteSpace(json)) return json;
        JsonNode? node;
        try { node = JsonNode.Parse(json); }
        catch (JsonException) { return JsonSerializer.Serialize(HiddenText([json])); }
        return Walk(node, 0, settingSecret)?.ToJsonString() ?? "null";
    }

    /// Whether a key of an audit document keeps its value: a request field on the allow-list, a key the app's own
    /// records use (<see cref="RecordFields"/>), a report / alert id, a known non-secret setting -- and never a
    /// secret-looking name. -field reads a sibling key (a setting page's ValueText goes with its Name).
    public static bool IsRecordField(string key, Func<string, string?>? field = null, Func<string, bool?>? settingSecret = null)
    {
        if (string.IsNullOrEmpty(key) || IsSecretField(key)) return false;
        if (IsClearField(key, field, settingSecret)) return true;
        if (RecordFields.Contains(key) || NotifyIds.Contains(key)) return true;
        foreach (var p in RecordPrefixes) if (key.StartsWith(p, StringComparison.OrdinalIgnoreCase)) return true;
        return SettingIsClear(key, settingSecret);
    }

    private static JsonNode? Walk(JsonNode? n, int depth, Func<string, bool?>? settingSecret)
    {
        switch (n)
        {
            case JsonObject o:
                var r = new JsonObject();
                string? Sibling(string name) => o.TryGetPropertyValue(name, out var sv) && sv is JsonValue jv && jv.TryGetValue<string>(out var s) ? s : null;
                foreach (var (key, val) in o)
                    r[key] = IsRecordField(key, Sibling, settingSecret) && depth < 8 ? Walk(val, depth + 1, settingSecret) : JsonValue.Create(HiddenOf(key, val));
                return r;
            case JsonArray a:
                var arr = new JsonArray();
                foreach (var x in a) arr.Add(Walk(x, depth + 1, settingSecret));
                return arr;
            case JsonValue sv0 when sv0.TryGetValue<string>(out var str):
                return JsonValue.Create(Text(str));
            default:
                return n?.DeepClone();
        }
    }

    /// DATA-SI3-040: a value already hidden on the way in passes through ONLY when it is exactly a marker the writers
    /// themselves produce -- "(hidden)", "(hidden, N chars)" or "(hidden, N values)" with N digits (<see cref="Hidden"/>,
    /// <see cref="HiddenText"/>, the jobs' Get-SIRedactedText -Style Trail). Anything else that merely starts with
    /// "(hidden" -- "(hidden) my-secret" -- is a value and is hidden again.
    public static bool IsHiddenMarker(string? s) => s is not null && HiddenMarker().IsMatch(s);

    [GeneratedRegex(@"^\(hidden(, [0-9]{1,10} (chars|values))?\)\z", RegexOptions.CultureInvariant)]
    private static partial Regex HiddenMarker();

    /// The hidden text for one key's value; a value already hidden on the way in (the request echo) stays as it was --
    /// only when it is exactly a writer's marker (<see cref="IsHiddenMarker"/>).
    private static string HiddenOf(string key, JsonNode? v)
    {
        if (IsSecretField(key)) return Hidden;
        return v switch
        {
            JsonValue jv when jv.TryGetValue<string>(out var s) => IsHiddenMarker(s) ? s : HiddenText([s]),
            JsonArray ja => HiddenText(ja.Select(x => x?.ToJsonString()).ToList()),
            JsonObject jo => $"(hidden, {jo.Count} values)",
            null => HiddenText([]),
            _ => HiddenText([v.ToJsonString()]),
        };
    }

    /// Whether a setting is secret: true / false for a setting of the catalog, null for a name it does not know. Set once
    /// at start-up from the settings catalog (Program.cs); unset = no setting value is ever recorded in clear.
    public static Func<string, bool?>? SettingSecret { get; set; }

    private static bool SettingIsClear(string? setting, Func<string, bool?>? settingSecret) =>
        !string.IsNullOrWhiteSpace(setting) && !IsSecretField(setting) && (settingSecret ?? SettingSecret)?.Invoke(setting) == false;

    /// Whether a field's value is recorded in clear. -field reads another field of the same request (a setting's value is
    /// clear only when the setting it belongs to is a known, non-secret one); -settingSecret replaces
    /// <see cref="SettingSecret"/> for one call.
    public static bool IsClearField(string name, Func<string, string?>? field = null, Func<string, bool?>? settingSecret = null)
    {
        if (string.IsNullOrEmpty(name) || IsSecretField(name)) return false;
        if (name.StartsWith("v:", StringComparison.Ordinal)) return SettingIsClear(name[2..], settingSecret);                     // a settings card's value
        if (string.Equals(name, "ValueText", StringComparison.OrdinalIgnoreCase)) return SettingIsClear(field?.Invoke("Name"), settingSecret);   // the setting page's value
        var n = IndexPart().Replace(name, "[]");
        if (HiddenFields.Contains(n)) return false;
        if (ClearFields.Contains(n)) return true;
        foreach (var p in ClearPrefixes) if (name.StartsWith(p, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    [GeneratedRegex(@"\[[^\]]*\]", RegexOptions.CultureInvariant)]
    private static partial Regex IndexPart();

    /// What the trail says for a value it does not record: its length (one value) or how many values there were.
    public static string HiddenText(IReadOnlyList<string?> values) =>
        values.Count <= 1 ? $"(hidden, {(values.Count == 0 ? 0 : values[0]?.Length ?? 0)} chars)" : $"(hidden, {values.Count} values)";

    /// A long opaque run (a token, a key: 40+ characters with no '/', '.' or space -- a resource id or a path is not one)
    /// inside free text is cut out.
    [GeneratedRegex("(?<![A-Za-z0-9_\\-+=])(?=[A-Za-z0-9_\\-+=]*[0-9])(?=[A-Za-z0-9_\\-+=]*[A-Za-z])[A-Za-z0-9_\\-+=]{40,}", RegexOptions.CultureInvariant)]
    private static partial Regex Opaque();

    public static string? Text(string? s) => s is null ? null : Opaque().Replace(s, Hidden);

    /// The request's fields as JSON: an allow-listed field's value in clear (cut at 2,000 characters), every other one
    /// "(hidden, N chars)"; at most 60 fields, files by name and size only.
    public static string? Form(IEnumerable<KeyValuePair<string, string[]>> fields, IEnumerable<(string Name, string File, long Length)>? files = null,
        Func<string, bool?>? settingSecret = null)
    {
        var o = new SortedDictionary<string, object?>(StringComparer.Ordinal);
        var all = fields.ToList();
        string? Field(string name) => all.FirstOrDefault(kv => string.Equals(kv.Key, name, StringComparison.OrdinalIgnoreCase)).Value?.FirstOrDefault();
        foreach (var (k, v) in all)
        {
            if (o.Count >= 60) break;
            if (string.IsNullOrEmpty(k) || k.StartsWith("__", StringComparison.Ordinal)) continue;
            if (!IsClearField(k, Field, settingSecret)) { o[k] = HiddenFor(k, v); continue; }
            var vals = v.Select(x => x is null ? null : Text(x.Length > 2000 ? x[..2000] + "..." : x)).ToArray();
            o[k] = vals.Length == 1 ? vals[0] : vals;
        }
        foreach (var f in files ?? Array.Empty<(string, string, long)>()) o["file:" + f.Name] = $"{f.File} ({f.Length} bytes)";
        return o.Count == 0 ? null : JsonSerializer.Serialize(o);
    }
}
