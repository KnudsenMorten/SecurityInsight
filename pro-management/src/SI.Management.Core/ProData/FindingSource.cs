using System.Collections.Concurrent;
using System.Text.RegularExpressions;

namespace SI.Management.Core.ProData;

/// <summary>
/// #1332 THE READERS ON THE FINDING HISTORY (docs/DESIGN.md "Finding history model", "The readers"; owner 2026-11-23: the
/// new model serves, the old model is built every run as the check). Every statement the web app and the MCP server send
/// goes through ONE place (the SQL seams: the web app's executor, Core's <see cref="SqlReader"/>); there a statement that
/// READS sidata.Finding / sidata.vExemptedFinding / sidata.vCurrentFinding is sent to sidata.vFinding /
/// sidata.vExemptedFindingServed / sidata.vCurrentFindingServed (sql/si-data-schema.sql). Those give every collection back
/// either as its stored rows or as its history -- the history only for a collection whose every compare of its run was the
/// same, and the published collection only when its publish pointer says so (sidata.FindingSourceOf).
/// A statement that WRITES the findings is never changed, nor a quoted name (OBJECT_ID('sidata.Finding')). While no
/// collection is served from the history (sidata.FindingSourceActive, asked at most once a minute per database), or on a
/// database without these objects, every statement goes exactly as written -- the pages read the tables as before.
/// The engine's reader jobs do the same (engine/_shared/data-sql/SI-FindingSource.ps1: the same rules, the same cases).
/// </summary>
public static class FindingSource
{
    /// The names a reader reads -> the served views.
    public static readonly IReadOnlyList<(string From, string To)> Routes =
    [
        ("sidata.Finding", "sidata.vFinding"),
        ("sidata.vExemptedFinding", "sidata.vExemptedFindingServed"),
        ("sidata.vCurrentFinding", "sidata.vCurrentFindingServed"),
    ];

    /// The source lists (sidata.FindingSourceLists): the collections read from their history, every other one, the newest id,
    /// and the one switch (#1485 SI_Data_OneModel via sidata.OneModelOn -- the setting the data sync reads, on by default). A
    /// database without the lists answers no served collection; one without the switch's column answers the switch off.
    public const string ListsSql =
        "SET NOCOUNT ON; IF OBJECT_ID(N'sidata.FindingSourceLists') IS NULL OR OBJECT_ID(N'sidata.vFinding') IS NULL " +
        "SELECT CAST(N'[]' AS nvarchar(max)) AS Served, CAST(N'[]' AS nvarchar(max)) AS Stored, 0 AS MaxId, CONVERT(bit, 0) AS OneModel, CAST(N'[]' AS nvarchar(max)) AS WorkingSet " +
        "ELSE IF NOT EXISTS (SELECT 1 FROM sys.columns WHERE object_id = OBJECT_ID(N'sidata.FindingSourceLists') AND name = N'WorkingSet') OR OBJECT_ID(N'sidata.vFindingHistory') IS NULL " +
        "EXEC (N'SELECT Served, Stored, MaxId, CONVERT(bit, 0) AS OneModel, CAST(N''[]'' AS nvarchar(max)) AS WorkingSet FROM sidata.FindingSourceLists()') " +
        "ELSE EXEC (N'SELECT Served, Stored, MaxId, OneModel, WorkingSet FROM sidata.FindingSourceLists()');";

    /// #1485 the findings list's names when it reads ONE older collection the history serves (one model on): the history branch
    /// alone (sidata.vFindingHistory, no union); the two shared views keep their served twins.
    public static readonly IReadOnlyList<(string From, string To)> HistoryRoutes =
    [
        ("sidata.Finding", "sidata.vFindingHistory"),
        ("sidata.vExemptedFinding", "sidata.vExemptedFindingServed"),
        ("sidata.vCurrentFinding", "sidata.vCurrentFindingServed"),
    ];

    /// The most characters a list may have (one session-context value); longer = not active (the tables, as before).
    public const int MaxListChars = 3800;

    /// The ids a collection made after an answer can take within its cache time (read from their stored rows).
    public const int AheadIds = 20;

    /// One answer of <see cref="ListsSql"/>.
    public sealed record Lists(string Served, string Stored, long MaxId, bool OneModel = false, string WorkingSet = "[]", bool Fallback = false)
    {
        private static readonly Regex Ids = new(@"^\[(\d+(,\d+)*)?\]$", RegexOptions.CultureInvariant);
        private static bool In(string list, long id) =>
            Ids.IsMatch(list) && list.Trim('[', ']').Split(',', StringSplitOptions.RemoveEmptyEntries).Any(x => x == id.ToString(System.Globalization.CultureInfo.InvariantCulture));
        /// #1485 is the collection one of the working set (its rows in sidata.Finding are what its readers read)?
        public bool InWorkingSet(long id) => In(WorkingSet, id);
        /// Is the collection read from its history?
        public bool IsServed(long id) => In(Served, id);
        /// A collection is served and both lists are lists of ids that fit.
        public bool Active => Served != "[]" && Ids.IsMatch(Served) && Ids.IsMatch(Stored) && Served.Length <= MaxListChars && Stored.Length <= MaxListChars;
        public static readonly Lists None = new("[]", "[]", 0);
        /// #1486 the lists or the switch could not be read: nothing served (the stored rows, kept and complete under design (a));
        /// marked, so a collection whose stored rows are gone stops instead of reading fewer (<see cref="GuardStored"/>). Cached
        /// like any answer for <see cref="CacheFor"/> (15 s) on purpose: a database that fails is not asked on every statement.
        public static readonly Lists Unread = new("[]", "[]", 0, false, "[]", true);
        /// The statement that hands one statement its lists (session context of its connection).
        public string ContextSql() =>
            $"EXEC sys.sp_set_session_context @key = N'si.finding.served', @value = N'{Served}'; " +
            $"EXEC sys.sp_set_session_context @key = N'si.finding.stored', @value = N'{Stored}'; " +
            $"EXEC sys.sp_set_session_context @key = N'si.finding.maxid', @value = {MaxId.ToString(System.Globalization.CultureInfo.InvariantCulture)};";
        /// The lists' row (Served, Stored, MaxId) as an answer; anything else = none.
        public static Lists From(IReadOnlyDictionary<string, object?>? row)
        {
            if (row is null) return None;
            string S(string k) => row.TryGetValue(k, out var v) && v is not null && v is not DBNull ? Convert.ToString(v, System.Globalization.CultureInfo.InvariantCulture) ?? "[]" : "[]";
            var mx = row.TryGetValue("MaxId", out var m) && m is not null && m is not DBNull ? Convert.ToInt64(m, System.Globalization.CultureInfo.InvariantCulture) : 0L;
            var stored = S("Stored");
            // the ids a collection made AFTER this answer can take within its cache time: read from their stored rows
            if (Ids.IsMatch(stored))
            {
                var ahead = string.Join(",", Enumerable.Range(1, AheadIds).Select(i => (mx + i).ToString(System.Globalization.CultureInfo.InvariantCulture)));
                stored = stored == "[]" ? "[" + ahead + "]" : stored[..^1] + "," + ahead + "]";
            }
            // #1486 a row without the switch's column is a database before it (off, as before); a row with it that answers nothing
            // or no on / off is a switch that cannot be read: the stored rows answer (Unread), one warning per process (si-set-0401)
            var one = false;
            if (row.TryGetValue("OneModel", out var om))
            {
                if (om is null || om is DBNull) { WarnOnce("the one data model switch came back empty"); return Unread; }
                try { one = Convert.ToBoolean(om, System.Globalization.CultureInfo.InvariantCulture); }
                catch (Exception e) when (e is FormatException or InvalidCastException) { WarnOnce("the one data model switch came back as neither on nor off"); return Unread; }
            }
            var ws = S("WorkingSet");
            return new Lists(S("Served"), stored, mx, one, Ids.IsMatch(ws) ? ws : "[]");
        }
    }

    private const RegexOptions O = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline;
    private const string Table = @"(?:\[?sidata\]?\.\[?Finding\]?)(?![A-Za-z0-9_\]])";
    private static readonly Regex Mention = new(@"sidata\.(?:Finding|vExemptedFinding|vCurrentFinding)(?![A-Za-z0-9_])", O);
    private static readonly Regex WriteTarget = new(@"\b(?:UPDATE|INSERT(?:\s+INTO)?|DELETE(?:\s+TOP\s*\(\s*[^)]*\))?(?:\s+FROM)?|MERGE(?:\s+INTO)?|TRUNCATE\s+TABLE|ALTER\s+TABLE|ON|INTO)\s+" + Table, O);
    // #1485: a maintenance or DDL statement naming the table (a statistics update, statistics or the table dropped, a DBCC check)
    // is never routed -- the served view is no table (an index, statistics or a right ON it is a write target above already)
    private static readonly Regex Maintenance = new(@"\b(?:UPDATE\s+STATISTICS|DROP\s+(?:TABLE|STATISTICS)(?:\s+IF\s+EXISTS)?)\s+" + Table + @"|\bDBCC\s+\w+\s*\(\s*" + Table, O);
    private static readonly Regex AliasOf = new(Table + @"\s+(?:AS\s+)?([A-Za-z_][A-Za-z0-9_]*)", O);
    private static readonly HashSet<string> Keywords = new(StringComparer.OrdinalIgnoreCase)
    {
        "AS", "WITH", "WHERE", "JOIN", "INNER", "LEFT", "RIGHT", "FULL", "CROSS", "OUTER", "ON", "GROUP", "ORDER", "UNION", "SET", "SELECT",
        "FROM", "AND", "OR", "OPTION", "PIVOT", "UNPIVOT", "TABLESAMPLE",
    };
    private static readonly IReadOnlyList<(Regex Rx, string To)> Replacers =
        Routes.Select(r => (new Regex(@"(?<![A-Za-z0-9_.'\[\]])" + Regex.Escape(r.From) + "(?![A-Za-z0-9_])", O), r.To)).ToList();
    private static readonly IReadOnlyList<(Regex Rx, string To)> HistoryReplacers =
        HistoryRoutes.Select(r => (new Regex(@"(?<![A-Za-z0-9_.'\[\]])" + Regex.Escape(r.From) + "(?![A-Za-z0-9_])", O), r.To)).ToList();

    /// Does the statement WRITE sidata.Finding (a write target, an index ON it, an UPDATE / DELETE through its alias)?
    public static bool Writes(string sql)
    {
        if (string.IsNullOrEmpty(sql)) return false;
        if (WriteTarget.IsMatch(sql) || Maintenance.IsMatch(sql)) return true;
        foreach (Match m in AliasOf.Matches(sql))
        {
            var a = m.Groups[1].Value;
            if (Keywords.Contains(a)) continue;
            if (Regex.IsMatch(sql, @"\b(?:UPDATE|DELETE(?:\s+TOP\s*\(\s*[^)]*\))?(?:\s+FROM)?)\s+" + Regex.Escape(a) + @"\b(?!\.)", O)) return true;
        }
        return false;
    }

    /// A reader that keeps today's stored rows while its history plan is slower (the findings list: REQUIREMENTS #1332 --
    /// "findings list stays on the stored rows until its history plan is at or below today's"): a statement that carries it is
    /// never routed. The per-run compare still compares that reader's statement (SI-DataHistoryServe.ps1, 'findings page').
    public const string StoredMarker = "/* si.finding.source: stored */";

    // ---- a READER that keeps today's stored rows (the findings list: the raw findings grid and the findings browser) ----------
    private static readonly AsyncLocal<int> StoredDepth = new();

    /// While the returned scope is open and the one model is OFF (#1485 SI_Data_OneModel), every statement this flow sends goes
    /// exactly as written (today's stored rows) -- the findings list (REQUIREMENTS #1332). ON: the scope changes nothing --
    /// the findings list reads the history like every other reader.
    public static IDisposable KeepStored() { StoredDepth.Value++; return new StoredScope(); }

    /// Is this flow inside <see cref="KeepStored"/>?
    public static bool KeepingStored => StoredDepth.Value > 0;

    private sealed class StoredScope : IDisposable
    {
        private bool _done;
        public void Dispose() { if (_done) return; _done = true; StoredDepth.Value--; }
    }
    /// Does the statement name one of the routed names at all (no probe is needed for one that does not)?
    public static bool Mentions(string sql) => !string.IsNullOrEmpty(sql) && Mention.IsMatch(sql);

    /// The statement with every READ of the routed names sent to the served views; unchanged when it writes the findings.
    public static string Route(string sql) => Route(sql, oneModel: false);

    /// <see cref="Route(string)"/>; with the one model ON (#1485) the stored marker keeps nothing on the stored rows.
    public static string Route(string sql, bool oneModel)
    {
        if (!Mentions(sql) || Writes(sql) || (!oneModel && sql.Contains(StoredMarker, StringComparison.Ordinal))) return sql;
        var o = sql;
        foreach (var (rx, to) in Replacers) o = rx.Replace(o, to);
        return o;
    }

    /// #1485 the findings list's statement of ONE older served collection: its reads to the history branch alone -- re-checked
    /// in the same batch (review should-fix 1): served NOW (sidata.FindingHistoryServes, as the union view's
    /// FindingSourceOf asks it at every read) = the history branch; not = the statement exactly as written (the stored rows).
    public static string RouteHistory(string sql) => RouteHistory(sql, null);

    /// #1486 (review B on 8b808c84d 1): with the statement's <paramref name="parameters"/>, the ELSE -- the stored rows, when the
    /// collection is not served at READ time -- carries the stored-rows check (<see cref="GuardStored"/>) for the collections it names.
    public static string RouteHistory(string sql, IReadOnlyDictionary<string, object?>? parameters)
    {
        if (!Mentions(sql) || Writes(sql)) return sql;
        var o = sql;
        foreach (var (rx, to) in HistoryReplacers) o = rx.Replace(o, to);
        return HistoryGuard(o, parameters is null ? sql : GuardStored(sql, parameters, unnamed: false));
    }

    /// The served check around a history-only statement (the engine's seam builds the very same text).
    public static string HistoryGuard(string history, string asWritten) =>
        "IF EXISTS (SELECT 1 FROM sidata.FindingHistoryServes(TRY_CONVERT(int, @CollectionId)) AS siServes)\nBEGIN\n;" + history.TrimEnd() +
        "\nEND\nELSE\nBEGIN\n;" + asWritten.TrimEnd() + "\nEND";

    /// What the seam does with one statement.
    public enum Decision { AsWritten, Served, HistoryOnly }

    /// The collection a statement names by its parameter CollectionId: (named, its id or null for none / the published one).
    private static (bool Named, long? Id) CollectionOf(IReadOnlyDictionary<string, object?>? p)
    {
        if (p is null) return (false, null);
        object? v = null;
        var named = false;
        foreach (var (k, x) in p) if (string.Equals(k.TrimStart('@'), "CollectionId", StringComparison.OrdinalIgnoreCase)) { named = true; v = x; }
        if (!named) return (false, null);
        var s = v is null or DBNull ? "" : Convert.ToString(v, System.Globalization.CultureInfo.InvariantCulture) ?? "";
        return (true, long.TryParse(s.Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var id) ? id : null);
    }

    private static bool Names(IReadOnlyDictionary<string, object?>? p, string name) =>
        p is not null && p.Keys.Any(k => string.Equals(k.TrimStart('@'), name, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// PURE. What the seam does with a statement that reads the findings (the engine's seam decides by the same rules, the same
    /// cases: SI-FindingSource.ps1 Get-SIFindingSourceDecision).
    /// OFF (as before): the findings list keeps the stored rows; any other reader goes to the served views while any collection
    /// is served. ON (#1485): a statement whose CollectionId is a collection of the WORKING SET (or none = the published one,
    /// for the findings list) reads sidata.Finding as written -- byte-identical (the readers' compare) and no slower; the
    /// findings list's statement of an older served collection reads the history branch alone (no union); every other reader
    /// goes to the served views while any collection is served. A statement that also names a baseline collection is never
    /// sent as written on the working-set rule.
    /// </summary>
    public static Decision Decide(string sql, Lists lists, IReadOnlyDictionary<string, object?>? parameters, bool findingsList)
    {
        if (!Mentions(sql) || Writes(sql)) return Decision.AsWritten;
        findingsList = findingsList || sql.Contains(StoredMarker, StringComparison.Ordinal);
        if (!lists.OneModel) return findingsList || !lists.Active ? Decision.AsWritten : Decision.Served;
        var (named, id) = CollectionOf(parameters);
        if (findingsList)
        {
            if (id is null || lists.InWorkingSet(id.Value)) return Decision.AsWritten;
            return lists.Active && lists.IsServed(id.Value) ? Decision.HistoryOnly : Decision.AsWritten;
        }
        if (named && id is { } w && lists.InWorkingSet(w) && !Names(parameters, "BaselineId")) return Decision.AsWritten;
        return lists.Active ? Decision.Served : Decision.AsWritten;
    }

    // ---- the cached lists, per database -----------------------------------------------------------------------------------
    private static readonly ConcurrentDictionary<string, (Lists L, DateTime At)> Answers = new(StringComparer.OrdinalIgnoreCase);

    /// How long one answer is used. The source is decided ONCE per statement from it: a collection that stops being served
    /// keeps its (verified) history this long at most -- the engine's history step waits longer before it removes members
    /// it served (SI-DataHistory.ps1, CacheSeconds + 5).
    public static TimeSpan CacheFor { get; set; } = TimeSpan.FromSeconds(15);

    /// Forgets every cached answer (tests).
    public static void Forget() => Answers.Clear();

    /// The statement to send: while the database serves any collection from its history, its reads of the findings go to the
    /// served views and the statement is handed its source lists first; otherwise exactly as written. -probe asks the
    /// database (<see cref="ListsSql"/>); a probe that fails = the stored rows, one warning (si-set-0401), and a collection kept
    /// only in its history stops (#1486, <see cref="GuardStored"/>).
    public static async Task<string> RouteAsync(string sql, string database, Func<CancellationToken, Task<Lists>> probe, CancellationToken ct)
        => await RouteAsync(sql, database, probe, null, ct).ConfigureAwait(false);

    /// <see cref="RouteAsync(string, string, Func{CancellationToken, Task{Lists}}, CancellationToken)"/> with the statement's
    /// parameters (#1485: the collection it reads decides, <see cref="Decide"/>).
    public static async Task<string> RouteAsync(string sql, string database, Func<CancellationToken, Task<Lists>> probe, IReadOnlyDictionary<string, object?>? parameters, CancellationToken ct)
    {
        if (!Mentions(sql)) return sql;
        var now = DateTime.UtcNow;
        if (!Answers.TryGetValue(database, out var a) || now - a.At >= CacheFor)
        {
            Lists l;
            try { l = await probe(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { throw; }
            // #1486 lists that cannot be read (and the switch with them): the stored rows answer -- kept and complete under design
            // (a), the same data only slower, OFF exactly as 3.1.56 -- with one warning per process (si-set-0401); never a failed page
            catch (Exception e) when (!ct.IsCancellationRequested) { WarnOnce("the findings' sources could not be read (" + e.GetType().Name + ")"); l = Lists.Unread; }
            // a probe that answered: the next failure is a new incident and is said again (once)
            if (!l.Fallback) ForgetWarning();
            a = (l, now);
            Answers[database] = a;
        }
        if (a.L.Fallback) return GuardStored(sql, parameters);
        var d = Decide(sql, a.L, parameters, KeepingStored);
        var routed = d switch
        {
            Decision.Served => Route(sql, a.L.OneModel),
            Decision.HistoryOnly => RouteHistory(sql, parameters),
            _ => sql,
        };
        // #1486 (review B on 81459a1df) NEVER FEWER ROWS outside the fallback too: a read that reaches the stored rows of a
        // collection it names (as written; or the served views for a collection that is not served) first checks that
        // collection is not kept only in its history -- switched off, or on while it is unserved, it stops with si-set-0401
        // instead of reading 0 findings. A read naming no collection goes as before (only the fallback guards it as a whole).
        if (d == Decision.AsWritten) routed = GuardStored(routed, parameters, unnamed: false);
        else if (d == Decision.Served) routed = GuardStored(routed, parameters, unnamed: false, servedNow: true, routed: true);
        if (d == Decision.AsWritten) return routed;
        return ReferenceEquals(routed, sql) || routed == sql ? sql : a.L.ContextSql() + "\n" + routed;
    }

    /// #1486 THE COLLECTION-PARAMETER CONTRACT (review A L-1486-3) -- what <see cref="GuardStored"/> sees as a collection a read
    /// takes: a parameter named ...CollectionId or ...BaselineId (one id), ...CollectionIds or src (a JSON list of ids or of
    /// { FromId | CollectionId }), and ANY parameter the statement compares to a CollectionId column (CollectionId = @X,
    /// = TRY_CONVERT(int, @X), IN (@X ...)). A read that takes its collections any other way is NOT checked: it must read only
    /// the working set, go through the history-aware view, or say what it does not show -- FindingSourceCrossCollectionTests lists
    /// every such web statement. The engine's seam follows the same contract (SI-FindingSource.ps1).
    /// #1486 THE PICKERS' MARK: the collections kept ONLY in their history (history members, no stored rows) that the readers
    /// cannot read from it now -- the switch is off, or the collection is not served. A collection list marks them "kept in
    /// history, switch on to read" (a read of one stops with si-set-0401, <see cref="GuardStored"/>). Nothing on a database
    /// without the history. Send it inside <see cref="KeepStored"/> (it names the stored table itself).
    /// Two plain reads (the web app sends nothing else, SqlGuard): first whether the database has the history, then the list.
    public const string HistoryOnlySchemaSql =
        "SELECT CASE WHEN OBJECT_ID(N'sidata.HistoryRun') IS NOT NULL AND OBJECT_ID(N'sidata.FindingStateMember') IS NOT NULL AND OBJECT_ID(N'sidata.OneModelOn') IS NOT NULL AND COL_LENGTH(N'sidata.HistoryRun', N'Serves') IS NOT NULL THEN 1 ELSE 0 END AS HasHistory";
    public const string HistoryOnlyUnreadableSql =
        "SELECT CONVERT(nvarchar(64), h.CollectionId) AS CollectionId, CASE WHEN EXISTS (SELECT 1 FROM sidata.OneModelOn() AS om WHERE om.[On] = 1) THEN N'not-served' ELSE N'off' END AS Why FROM sidata.HistoryRun AS h WHERE NOT EXISTS (SELECT 1 FROM sidata.Finding AS f WHERE f.CollectionId = h.CollectionId) " +
        "AND EXISTS (SELECT 1 FROM sidata.FindingStateMember AS m WHERE m.CollectionId = h.CollectionId) " +
        "AND NOT (h.Serves = 1 AND EXISTS (SELECT 1 FROM sidata.OneModelOn() AS om WHERE om.[On] = 1))";

    /// #1486 where the one warning goes (the host's log; standard error by default). Said ONCE per incident, never per page: a
    /// probe that answers again resets it.
    public static Action<string> Warn { get; set; } = m => Console.Error.WriteLine(m);
    private static int _warned;
    /// Forgets that the warning was said (tests).
    public static void ForgetWarning() => Interlocked.Exchange(ref _warned, 0);
    private static void WarnOnce(string why)
    {
        if (Interlocked.Exchange(ref _warned, 1) != 0) return;
        try { Warn("si-set-0401: " + why + " -- the findings are read from their stored rows (complete, only slower) until the setting can be read; a collection kept only in its history is not read (the read stops with this code)"); } catch { }
    }

    /// #1486 the statement to send when the stored rows answer for want of the lists (<see cref="Lists.Fallback"/>): a read of
    /// the findings first checks that no collection it reads is kept ONLY in its history (history members, no stored rows) --
    /// such a read stops with si-set-0401 and nothing comes back, never fewer rows (a compare page never shows everything as new).
    /// EVERY collection parameter counts (a name ending in CollectionId or BaselineId); a read that names none may span
    /// collections, so it stops when ANY history-only collection exists. A collection with no findings at all (a history run
    /// without members) reads 0, as in 3.1.56. A write, or a statement that reads no finding, goes exactly as written. The
    /// engine sends the same text (SI-FindingSource.ps1 Get-SIFindingSourceStoredGuardSql).
    /// <paramref name="unnamed"/> false (outside the fallback): a read that names no collection goes as written.
    /// <paramref name="servedNow"/> (the served views): a collection the batch's session lists serve AND whose history serves it
    /// at read time is read from its history -- no stop for it; anything else the view takes from the stored rows is checked AT
    /// READ TIME (review B on 8b808c84d 1: a collection unserved within the 15 s cache window never reads 0).
    /// The collections a read takes: every parameter ending in CollectionId / BaselineId (one id each) and every LIST of them -- a
    /// parameter ending in CollectionIds, or src ([{ ReportName, FromId }], review B on 8b808c84d 2).
    /// <paramref name="routed"/>: <paramref name="sql"/> is already routed to the served views (decided to read the findings).
    public static string GuardStored(string sql, IReadOnlyDictionary<string, object?>? parameters, bool unnamed = true, bool servedNow = false, bool routed = false)
    {
        if (!routed && (!Mentions(sql) || Writes(sql))) return sql;
        var keys = (parameters?.Keys ?? Enumerable.Empty<string>()).Select(k => k.TrimStart('@'))
            .Where(k => Regex.IsMatch(k, "^[A-Za-z_][A-Za-z0-9_]*$", RegexOptions.CultureInvariant))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var lists = keys.Where(k => Regex.IsMatch(k, "(CollectionIds|^src)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)).OrderBy(k => k, StringComparer.OrdinalIgnoreCase).ToList();
        // (review B on 70e0dd10f) a parameter of ANY name the statement compares to a CollectionId column is a collection it reads
        // -- the compare page's @A / @B, a page's @c
        var used = Regex.Matches(sql, @"\bCollectionId\s*(?:=|IN\s*\()\s*(?:TRY_CONVERT\s*\(\s*int\s*,\s*|CONVERT\s*\(\s*int\s*,\s*)?@([A-Za-z_][A-Za-z0-9_]*)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)
            .Select(m => m.Groups[1].Value).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var names = keys.Where(k => !lists.Contains(k, StringComparer.OrdinalIgnoreCase) && (Regex.IsMatch(k, "(CollectionId|BaselineId)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant) || used.Contains(k))).OrderBy(k => k, StringComparer.OrdinalIgnoreCase).ToList();
        if (names.Count + lists.Count == 0 && !unnamed) return sql;
        var decl = string.Concat(names.Select((n, i) => $", @siC{i + 1} int = TRY_CONVERT(int, @{n})"))
                 + string.Concat(lists.Select((n, i) => $", @siL{i + 1} nvarchar(max) = CONVERT(nvarchar(max), @{n})"));
        var ins = names.Select((_, i) => $"h.CollectionId = @c{i + 1}")
            .Concat(lists.Select((_, i) => $"h.CollectionId IN (SELECT TRY_CONVERT(int, CASE WHEN j.type = 5 THEN COALESCE(JSON_VALUE(j.value, ''$.FromId''), JSON_VALUE(j.value, ''$.CollectionId'')) WHEN j.type IN (1, 2) THEN j.value END) FROM OPENJSON(CASE WHEN ISJSON(@l{i + 1}) = 1 THEN @l{i + 1} ELSE N''[]'' END) AS j)")).ToList();
        var inList = ins.Count > 0 ? "(" + string.Join(" OR ", ins) + ")" : "1 = 1";
        var plist = string.Join(", ", names.Select((_, i) => $"@c{i + 1} int").Concat(lists.Select((_, i) => $"@l{i + 1} nvarchar(max)")).Append("@o int OUTPUT"));
        var args = string.Concat(names.Select((_, i) => $"@c{i + 1} = @siC{i + 1}, ")) + string.Concat(lists.Select((_, i) => $"@l{i + 1} = @siL{i + 1}, "));
        var served = servedNow
            ? " AND NOT (EXISTS (SELECT 1 FROM OPENJSON(ISNULL(CONVERT(nvarchar(max), SESSION_CONTEXT(N''si.finding.served'')), N''[]'')) AS sj WHERE TRY_CONVERT(int, sj.value) = h.CollectionId) AND EXISTS (SELECT 1 FROM sidata.FindingHistoryServes(h.CollectionId) AS hs))"
            : "";
        return
            "IF OBJECT_ID(N'sidata.HistoryRun') IS NOT NULL AND OBJECT_ID(N'sidata.FindingStateMember') IS NOT NULL\n" +
            "BEGIN\n" +
            "    DECLARE @siStoredGone int = 0" + decl + ";\n" +
            "    EXEC sys.sp_executesql N'SELECT @o = CASE WHEN EXISTS (SELECT 1 FROM sidata.HistoryRun AS h WHERE " + inList + " AND NOT EXISTS (SELECT 1 FROM sidata.Finding AS f WHERE f.CollectionId = h.CollectionId) AND EXISTS (SELECT 1 FROM sidata.FindingStateMember AS m WHERE m.CollectionId = h.CollectionId)" + served + ") THEN 1 ELSE 0 END', N'" + plist + "', " + args + "@o = @siStoredGone OUTPUT;\n" +
            "    IF @siStoredGone = 1 THROW 50401, N'si-set-0401: a collection this read needs is kept only in its history (its stored findings are gone) and cannot be read from it now -- nothing is read rather than fewer findings', 1;\n" +
            // 3.1.69 review A M2: a NAMED collection that is no longer kept (retired) with neither stored rows nor history stops the
            // same way -- never an empty page (only when the database has the retirement mark; a read naming none goes as before).
            // The engine sends the same text (SI-FindingSource.ps1 Get-SIFindingSourceStoredGuardText).
            (ins.Count > 0
                ? "    IF COL_LENGTH(N'sidata.Collection', N'RetiredAt') IS NOT NULL EXEC sys.sp_executesql N'SELECT @o = CASE WHEN EXISTS (SELECT 1 FROM sidata.Collection AS h WHERE " + inList + " AND h.RetiredAt IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sidata.Finding AS f WHERE f.CollectionId = h.CollectionId) AND NOT EXISTS (SELECT 1 FROM sidata.FindingStateMember AS m WHERE m.CollectionId = h.CollectionId)) THEN 2 ELSE 0 END', N'" + plist + "', " + args + "@o = @siStoredGone OUTPUT;\n" +
                  "    IF @siStoredGone = 2 THROW 50401, N'si-set-0401: a collection this read needs is no longer kept (retired: its findings were removed) -- nothing is read rather than an empty page', 1;\n"
                : "") +
            "END;\n" + sql;
    }}