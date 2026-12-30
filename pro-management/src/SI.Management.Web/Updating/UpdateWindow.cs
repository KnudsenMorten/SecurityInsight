using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Options;
using SI.Management.Web.Data;

namespace SI.Management.Web.Updating;

/// <summary>
/// #1112 (live 2026-11-05): while an update changed the database, the serving web app waited behind the schema step's locks
/// -- a sign-in took 45 s and the health probes timed out. THE UPDATE WINDOW: while the updater runs the schema files'
/// transactions it marks the install's lock (cfg.PipelineLock 'install': Holder caj-si-updater:..., What starting with
/// <see cref="SqlUpdateWindowProbe.WindowWhat"/>, container\updater\_shared\SI-UpdaterRunGate.ps1). The web app reads that ONE
/// row (NOLOCK, a short timeout, cached for a few seconds) and meanwhile answers every page at once with a short "being
/// updated" notice (<see cref="UpdateWindowMiddleware"/>) -- never a hung request. A read that itself times out (the row's
/// table locked) counts as "being updated"; any other failure as "not" (the page then says what failed, as before).
/// Section "UpdateWindow" (the Container App's environment: UpdateWindow__Enabled ...).
/// </summary>
public sealed class UpdateWindowOptions
{
    public const string Section = "UpdateWindow";
    /// Off: no read, no notice, every query as before.
    public bool Enabled { get; set; } = true;
    /// How long one reading of the lock row is used (seconds).
    public int CacheSeconds { get; set; } = 5;
    /// The lock row's read: past this it counts as "being updated" (milliseconds).
    public int ProbeTimeoutMs { get; set; } = 2500;
    /// A page's query that runs longer than this is checked against the window; in the window it is ended and the page
    /// answers the notice (milliseconds).
    public int QueryBudgetMs { get; set; } = 5000;
    /// How often a query past its budget is checked again (milliseconds).
    public int PollMs { get; set; } = 1000;
    /// A lock whose heartbeat is older is an updater that stopped -- no window (the runner's own rule: 15 minutes).
    public int StaleMinutes { get; set; } = 15;
    /// The Retry-After of the notice (seconds) and the page's own refresh.
    public int RetryAfterSeconds { get; set; } = 20;
}

/// What one read of the lock row said.
public enum UpdateWindowReading
{
    /// No update is changing the database (or the row could not be read for another reason than time).
    NotUpdating,
    /// The updater's lock says "database schema".
    Updating,
    /// The read did not answer within its time -- the row's table is locked: counted as "being updated".
    TimedOut,
}

/// One read of the update window with the release being installed (UPDATE-NOTICE-1; "" when the lock does not say).
public readonly record struct UpdateWindowInfo(UpdateWindowReading Reading, string TargetVersion);

/// The ONE read of the update window (tests replace it).
public interface IUpdateWindowProbe
{
    Task<UpdateWindowReading> ReadAsync(CancellationToken ct);

    /// The read with the target version the updater wrote into the lock ("(to 3.1.74)"). A probe that knows no version
    /// answers its plain reading.
    async Task<UpdateWindowInfo> ReadInfoAsync(CancellationToken ct) => new(await ReadAsync(ct), "");

    /// The same; <paramref name="reached"/> is called when the database answered the connection and the row is being read. A
    /// read that then says nothing waits behind the update; one that never got there says that the database is away.
    Task<UpdateWindowInfo> ReadInfoAsync(Action reached, CancellationToken ct) => ReadInfoAsync(ct);
}

/// No Pro database: never an update window.
public sealed class NoUpdateWindowProbe : IUpdateWindowProbe
{
    public Task<UpdateWindowReading> ReadAsync(CancellationToken ct) => Task.FromResult(UpdateWindowReading.NotUpdating);
}

/// <summary>
/// The lock row, read on its own connection: READ UNCOMMITTED (NOLOCK) so a writer of the row never blocks it, a LOCK_TIMEOUT
/// and a command time of <see cref="UpdateWindowOptions.ProbeTimeoutMs"/> so a schema lock on the table cannot hold it. The
/// connection is opened BEFORE the timed part (a cold connection is not an update).
/// </summary>
public sealed class SqlUpdateWindowProbe : IUpdateWindowProbe
{
    /// The lock's What while the schema files run -- the SAME text as SI-UpdaterRunGate.ps1 WindowWhat (a Pester test checks both).
    public const string WindowWhat = "an update of SecurityInsight: database schema";

    /// The lock's What when the window is open, or no row (UPDATE-NOTICE-1: the What carries the target version).
    public const string Sql = """
        SET NOCOUNT ON; SET LOCK_TIMEOUT @LockMs;
        IF OBJECT_ID(N'cfg.PipelineLock') IS NULL SELECT CAST(NULL AS nvarchar(400)) AS What
        ELSE SELECT TOP (1) What FROM cfg.PipelineLock WITH (NOLOCK)
                    WHERE LockId = N'install' AND Holder LIKE N'caj-si-updater:%' AND What LIKE @What
                      AND HeartbeatUtc >= DATEADD(minute, -@StaleMinutes, SYSUTCDATETIME());
        """;

    private static readonly System.Text.RegularExpressions.Regex TargetRx =
        new(@"^\(to ([0-9]{1,9}(?:\.[0-9]{1,9}){2,3})\)", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    /// The target version in the lock's What ("an update of SecurityInsight: database schema (to 3.1.74) -- step"), else "".
    public static string TargetVersionOf(string? what)
    {
        if (string.IsNullOrEmpty(what) || !what.StartsWith(WindowWhat, StringComparison.Ordinal)) return "";
        var m = TargetRx.Match(what[WindowWhat.Length..].TrimStart());
        return m.Success ? m.Groups[1].Value : "";
    }

    private readonly AzureSqlExecutor _sql;
    private readonly UpdateWindowOptions _o;

    public SqlUpdateWindowProbe(AzureSqlExecutor sql, IOptions<UpdateWindowOptions> o) { _sql = sql; _o = o.Value; }

    public async Task<UpdateWindowReading> ReadAsync(CancellationToken ct) => (await ReadInfoAsync(ct)).Reading;

    public Task<UpdateWindowInfo> ReadInfoAsync(CancellationToken ct) => ReadInfoAsync(() => { }, ct);

    public async Task<UpdateWindowInfo> ReadInfoAsync(Action reached, CancellationToken ct)
    {
        SqlConnection? cn = null;
        try
        {
            // the connection first, with its own (normal) time: a slow sign-in to the database is not an update
            cn = new SqlConnection(_sql.ConnectionString) { AccessToken = await _sql.TokenAsync(ct) };
            await cn.OpenAsync(ct);
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            if (cn is not null) await cn.DisposeAsync();
            return new(UpdateWindowReading.NotUpdating, "");
        }
        reached();
        await using (cn)
        {
            var ms = Math.Max(250, _o.ProbeTimeoutMs);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(ms);
            try
            {
                await using var cmd = cn.CreateCommand();
                cmd.CommandText = Sql.Replace("@LockMs", Math.Max(100, ms - 200).ToString(System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal);
                cmd.CommandTimeout = (int)Math.Ceiling(ms / 1000.0);
                cmd.Parameters.AddWithValue("@What", WindowWhat + "%");
                cmd.Parameters.AddWithValue("@StaleMinutes", Math.Max(1, _o.StaleMinutes));
                var v = await cmd.ExecuteScalarAsync(cts.Token);
                // a row = the window is open; its What carries the release being installed (UPDATE-NOTICE-1)
                return v is string what
                    ? new UpdateWindowInfo(UpdateWindowReading.Updating, TargetVersionOf(what))
                    : new UpdateWindowInfo(UpdateWindowReading.NotUpdating, "");
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return new(UpdateWindowReading.TimedOut, ""); }
            // -2 = the command's time ran out; 1222 = the lock time ran out
            catch (SqlException ex) when (ex.Number is -2 or 1222) { return new(UpdateWindowReading.TimedOut, ""); }
            catch (Exception) when (!ct.IsCancellationRequested) { return new(UpdateWindowReading.NotUpdating, ""); }
        }
    }
}

/// <summary>
/// The update window as the requests see it: ONE reading used for <see cref="UpdateWindowOptions.CacheSeconds"/>, one read
/// at a time (the others wait for that read -- itself bounded by its timeout). Never throws.
/// </summary>
public sealed class UpdateWindowState
{
    private readonly IUpdateWindowProbe _probe;
    private readonly UpdateWindowOptions _o;
    private readonly ILogger<UpdateWindowState>? _log;
    private readonly Func<DateTime> _now;
    private readonly object _gate = new();
    private Task<bool>? _inflight;
    private bool _last;
    private DateTime _at = DateTime.MinValue;

    public UpdateWindowState(IUpdateWindowProbe probe, IOptions<UpdateWindowOptions> o, ILogger<UpdateWindowState>? log = null, Func<DateTime>? now = null)
    { _probe = probe; _o = o.Value; _log = log; _now = now ?? (() => DateTime.UtcNow); }

    public UpdateWindowOptions Options => _o;

    /// The last reading's raw answer (for the log and the tests).
    public UpdateWindowReading LastReading { get; private set; } = UpdateWindowReading.NotUpdating;

    /// UPDATE-NOTICE-1: the release the open window installs ("" = not known: the notice names no kind).
    public string TargetVersion { get; private set; } = "";

    /// Is an update changing the database now? Off (<see cref="UpdateWindowOptions.Enabled"/>): never.
    public Task<bool> IsUpdatingAsync()
    {
        if (!_o.Enabled) return Task.FromResult(false);
        lock (_gate)
        {
            if (_now() - _at < TimeSpan.FromSeconds(Math.Max(0, _o.CacheSeconds))) return Task.FromResult(_last);
            if (_inflight is not null) return _inflight;
            var t = RefreshAsync();
            if (!t.IsCompleted) _inflight = t;
            return t;
        }
    }

    private async Task<bool> RefreshAsync()
    {
        UpdateWindowReading r;
        var target = "";
        try
        {
            // bounded here too: a read that does not end within its own time (plus a second) is a locked table -- never a wait.
            // A connection that does not open in that time is no update: the database is away, and the page says that
            using var stop = new CancellationTokenSource();
            var reached = false;
            var read = _probe.ReadInfoAsync(() => Volatile.Write(ref reached, true), stop.Token);
            var bound = Task.Delay(Math.Max(250, _o.ProbeTimeoutMs) + 1000, stop.Token);
            if (await Task.WhenAny(read, bound) == read) { var info = await read; r = info.Reading; target = info.TargetVersion ?? ""; }
            else
            {
                r = Volatile.Read(ref reached) ? UpdateWindowReading.TimedOut : UpdateWindowReading.NotUpdating;
                _ = read.ContinueWith(t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
            }
            stop.Cancel();
        }
        catch (Exception) { r = UpdateWindowReading.NotUpdating; }
        var v = r != UpdateWindowReading.NotUpdating;
        lock (_gate)
        {
            if (v != _last) _log?.LogInformation("update window: {State} ({Reading})", v ? "SecurityInsight is being updated -- pages answer the notice" : "ended", r);
            // a timed-out read keeps the version the window last said (the same window, its table busy); no window = none
            if (r == UpdateWindowReading.Updating) TargetVersion = target;
            else if (r == UpdateWindowReading.NotUpdating) TargetVersion = "";
            _last = v; _at = _now(); _inflight = null; LastReading = r;
        }
        return v;
    }
}

/// <summary>
/// Thrown by <see cref="UpdateWindowSqlExecutor"/> instead of a query that would wait behind the update. An
/// OperationCanceledException ON PURPOSE: the app's many "catch (Exception ex) when (ex is not OperationCanceledException)"
/// let it through to <see cref="UpdateWindowMiddleware"/>, which answers the notice; a page that catches everything shows
/// <see cref="UpdateWindowNotice.Text"/> (ViewerError).
/// </summary>
public sealed class UpdateInProgressException : OperationCanceledException
{
    public UpdateInProgressException() : base(UpdateWindowNotice.Text) { }
}

/// The request being answered is guarded by the update window (set by the middleware; flows with the request's calls).
public static class UpdateWindowScope
{
    private static readonly AsyncLocal<bool> Guarded = new();
    private static readonly AsyncLocal<AwayNote?> Note = new();
    public static bool IsGuarded => Guarded.Value;
    public static void Enter(HttpContext? ctx = null)
    {
        Guarded.Value = true;
        // one note per request, also when the error page answers it (the request then comes by here a second time)
        Note.Value = ctx is null ? new AwayNote() : ctx.Items[typeof(AwayNote)] as AwayNote ?? new AwayNote();
        if (ctx is not null) ctx.Items[typeof(AwayNote)] = Note.Value;
    }
    public static void Exit() { Guarded.Value = false; Note.Value = null; }

    internal static AwayNote? Away => Note.Value;

    /// <summary>
    /// The database could not be reached for this request. An open that fails takes many seconds (it is tried again), and a page
    /// makes a dozen reads after each other: the ones after it fail at once, so that the person reads it soon.
    /// </summary>
    internal sealed class AwayNote
    {
        private static readonly TimeSpan For = TimeSpan.FromSeconds(15);
        private volatile Tuple<Exception, long>? _seen;
        public void Saw(Exception ex) => _seen = Tuple.Create(ex, System.Diagnostics.Stopwatch.GetTimestamp());
        public void ThrowIfAway()
        {
            if (_seen is { } s && System.Diagnostics.Stopwatch.GetElapsedTime(s.Item2) < For) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(s.Item1).Throw();
        }
    }
}

/// <summary>
/// THE SQL SEAM, guarded (a decorator of the one <see cref="ISqlExecutor"/>), for a request the middleware guards:
///   * in the window: no query is sent -- <see cref="UpdateInProgressException"/> at once;
///   * a query that runs past <see cref="UpdateWindowOptions.QueryBudgetMs"/>: the window is checked (and again every
///     <see cref="UpdateWindowOptions.PollMs"/>); once it is open the query is cancelled and the request answers the notice.
///   * after a call that could not reach the database: the calls that follow in the same request fail at once.
/// Outside a guarded request (background work, the key ring) every call goes through exactly as before.
/// </summary>
public sealed class UpdateWindowSqlExecutor : ISqlExecutor
{
    private readonly ISqlExecutor _inner;
    private readonly UpdateWindowState _window;

    public UpdateWindowSqlExecutor(ISqlExecutor inner, UpdateWindowState window) { _inner = inner; _window = window; }

    public ISqlExecutor Inner => _inner;

    public async Task<IReadOnlyList<SqlRow>> QueryAsync(string sql, IReadOnlyDictionary<string, object?> parameters, CancellationToken ct)
    {
        var o = _window.Options;
        if (!o.Enabled || !UpdateWindowScope.IsGuarded) return await _inner.QueryAsync(sql, parameters, ct);
        var note = UpdateWindowScope.Away;
        // the line in the audit trail is always tried: who pressed what is worth the wait
        if (sql != SI.Management.Web.Audit.SqlAuditWriter.InsertSql) note?.ThrowIfAway();
        if (await _window.IsUpdatingAsync()) throw new UpdateInProgressException();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var work = _inner.QueryAsync(sql, parameters, cts.Token);
        var wait = TimeSpan.FromMilliseconds(Math.Max(1, o.QueryBudgetMs));
        while (true)
        {
            var done = await Task.WhenAny(work, Task.Delay(wait, ct));
            if (done == work)
            {
                try { return await work; }
                catch (Exception ex) when (SI.Management.Web.Pages.ErrorModel.IsDatabaseUnreachable(ex)) { note?.Saw(ex); throw; }
            }
            ct.ThrowIfCancellationRequested();
            if (await _window.IsUpdatingAsync())
            {
                cts.Cancel();
                // the cancelled query's own end is observed, never awaited: the request answers now
                _ = work.ContinueWith(t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
                throw new UpdateInProgressException();
            }
            wait = TimeSpan.FromMilliseconds(Math.Max(1, o.PollMs));
        }
    }
}

/// The notice's words and its two shapes (a page, and an answer for a script / API call).
public static class UpdateWindowNotice
{
    public const string Title = "SecurityInsight is being updated";
    public const string Text = "SecurityInsight is being updated -- this page refreshes by itself.";
    /// The page's first line under its heading (the heading already says "being updated"; UPDATE-NOTICE-1 text round).
    public const string PageLine = "This page refreshes by itself.";
    public const string ApiText = "SecurityInsight is being updated -- try again in a moment.";

    public static bool Is(Exception? ex)
    {
        for (var e = ex; e is not null; e = e.InnerException) if (e is UpdateInProgressException) return true;
        return ex is AggregateException a && a.Flatten().InnerExceptions.Any(i => i is UpdateInProgressException);
    }

    /// A browser that shows the answer to a person (a page opened, or a form sent; not a script's fetch) gets the page; everything
    /// else the API shape.
    public static bool WantsPage(HttpRequest r)
    {
        if (!IsRead(r) && !HttpMethods.IsPost(r.Method)) return false;
        if (string.Equals(r.Headers["X-Requested-With"], "XMLHttpRequest", StringComparison.OrdinalIgnoreCase)) return false;
        var mode = r.Headers["Sec-Fetch-Mode"].ToString();
        if (mode.Length > 0) return string.Equals(mode, "navigate", StringComparison.OrdinalIgnoreCase);
        return r.Headers.Accept.ToString().Contains("text/html", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsRead(HttpRequest r) => HttpMethods.IsGet(r.Method) || HttpMethods.IsHead(r.Method);

    /// What somebody reads who pressed a button: nothing of it was done, or (the request had begun) that is not certain.
    public const string NotSavedLine = "What you were saving was not saved. Save it again when the update is done.";
    public const string LookFirstLine = "What you were saving may not have been saved. When the update is done, look first, and save it again if it is not there.";

    /// UPDATE-NOTICE-1 (framework, exact text): an image-only release -- a FOUR-part version (3.1.69.2; the same rule as
    /// SI-ImageOnlyRelease.ps1 / COMMUNITY-IMAGE-PATCH-1).
    public const string SecurityLine = "Security update: Microsoft base image patch (no feature changes)";
    /// UPDATE-NOTICE-1: a feature release -- a three-part version.
    public const string FeaturePrefix = "Feature update to ";
    public const string LaterLine = "It usually takes a few minutes. Nothing you saved is lost.";

    private static readonly System.Text.RegularExpressions.Regex VersionRx =
        new(@"^[0-9]{1,9}(\.[0-9]{1,9}){2,3}$", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    /// "security" (four parts), "feature" (three parts), "" (no or an unreadable version: the notice names no kind).
    public static string KindOf(string? targetVersion)
    {
        var v = (targetVersion ?? "").Trim();
        if (!VersionRx.IsMatch(v)) return "";
        return v.Split('.').Length == 4 ? "security" : "feature";
    }

    /// The kind line of the notice (exact text, UPDATE-NOTICE-1), or "" when the version is not known.
    public static string KindLine(string? targetVersion) => KindOf(targetVersion) switch
    {
        "security" => SecurityLine,
        "feature" => FeaturePrefix + targetVersion!.Trim(),
        _ => "",
    };

    /// The notice page. BRAND-2: the app's own stylesheets (site.css + app.css: its font stack and colour variables -- in the
    /// window the middleware answers them itself, also before sign-in: <see cref="Stylesheets"/>); the app's CSP allows no inline style, so the look lives in
    /// site.css (.update-notice).
    /// <paramref name="saving"/> = somebody pressed a button: what became of it, and a way back to the page; no refresh, which would
    /// open the address of the button.
    public static string Page(int refreshSeconds, string? targetVersion = null, string? pathBase = null, string? saving = null, string? path = null)
    {
        var enc = System.Text.Encodings.Web.HtmlEncoder.Default;
        var b = enc.Encode((pathBase ?? "").TrimEnd('/'));
        var kind = KindOf(targetVersion);
        var line = KindLine(targetVersion);
        var kindHtml = line.Length > 0 ? $"<p class=\"update-notice-kind\" data-update-kind=\"{kind}\">{enc.Encode(line)}</p>" : "";
        var back = path is { Length: > 0 } && path[0] == '/' && !path.StartsWith("//", StringComparison.Ordinal) ? path : "/";
        var lead = saving is null ? $"<p>{PageLine}</p>" : $"<p data-update-saving>{enc.Encode(saving)}</p><p><a href=\"{b}{enc.Encode(back)}\">Open the page again</a></p>";
        return "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            + "<meta name=\"color-scheme\" content=\"light dark\">"
            + (saving is null ? $"<meta http-equiv=\"refresh\" content=\"{refreshSeconds}\">" : "") + "<meta name=\"robots\" content=\"noindex\"><title>" + Title + "</title>"
            + $"<link rel=\"stylesheet\" href=\"{b}/css/site.css\"><link rel=\"stylesheet\" href=\"{b}/css/app.css\"></head>"
            + "<body class=\"update-notice-page\"><header class=\"topbar update-notice-bar\"><span class=\"update-notice-brand\">SecurityInsight</span></header>"
            + $"<main class=\"update-notice\"><h1>{Title}</h1>{kindHtml}{lead}<p class=\"update-notice-later\">{LaterLine}</p></main></body></html>\n";
    }

    /// The security headers the app sets on every answer (Program.cs) -- kept across the notice's Clear().
    public static readonly string[] SecurityHeaders = { "Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "X-Frame-Options", "Strict-Transport-Security" };
    /// The notice's own CSP when the app set none on the answer (behind the sign-in front the front adds its own): the page
    /// needs nothing but the app's stylesheets.
    public const string NoticeCsp = "default-src 'none'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

    /// Clears the answer for the notice, keeping the app's security headers (review A of 3.1.74: Clear() dropped them).
    public static void ClearKeepingSecurityHeaders(HttpResponse res)
    {
        var keep = new List<KeyValuePair<string, Microsoft.Extensions.Primitives.StringValues>>();
        foreach (var h in SecurityHeaders) if (res.Headers.TryGetValue(h, out var v) && v.Count > 0) keep.Add(new(h, v));
        res.Clear();
        foreach (var kv in keep) res.Headers[kv.Key] = kv.Value;
        if (!res.Headers.ContainsKey("Content-Security-Policy")) res.Headers.ContentSecurityPolicy = NoticeCsp;
        if (!res.Headers.ContainsKey("X-Content-Type-Options")) res.Headers.XContentTypeOptions = "nosniff";
    }

    /// The two stylesheets the notice links (BRAND-2), answered by the window itself while it is open -- also to a visitor who
    /// is not signed in (static files sit behind authorization, Program.cs UseStaticFiles; review A of 3.1.74: the notice
    /// showed unstyled to them). Exactly these paths, GET/HEAD only.
    public static readonly string[] Stylesheets = { "/css/site.css", "/css/app.css" };

    public static bool IsNoticeStylesheet(HttpRequest r) =>
        (HttpMethods.IsGet(r.Method) || HttpMethods.IsHead(r.Method))
        && Stylesheets.Any(s => string.Equals(r.Path.Value, s, StringComparison.OrdinalIgnoreCase));

    /// Writes the stylesheet from the web root (200 text/css, the security headers as on every answer). False when the file
    /// is not there (the request then goes on as before).
    public static async Task<bool> WriteStylesheetAsync(HttpContext ctx, Microsoft.Extensions.FileProviders.IFileProvider webRoot)
    {
        var f = webRoot.GetFileInfo((ctx.Request.Path.Value ?? "").TrimStart('/'));
        if (!f.Exists || f.IsDirectory) return false;
        var res = ctx.Response;
        ClearKeepingSecurityHeaders(res);
        res.StatusCode = StatusCodes.Status200OK;
        res.ContentType = "text/css; charset=utf-8";
        res.Headers.CacheControl = "no-cache";
        res.ContentLength = f.Length;
        if (HttpMethods.IsHead(ctx.Request.Method)) return true;
        await using var s = f.CreateReadStream();
        await s.CopyToAsync(res.Body, ctx.RequestAborted);
        return true;
    }

    /// <paramref name="begun"/> = the request had started its work when the update was met.
    public static async Task WriteAsync(HttpContext ctx, UpdateWindowOptions o, string? targetVersion = null, bool begun = false)
    {
        var res = ctx.Response;
        ClearKeepingSecurityHeaders(res);
        res.StatusCode = StatusCodes.Status503ServiceUnavailable;
        var retry = Math.Max(5, o.RetryAfterSeconds);
        res.Headers.RetryAfter = retry.ToString(System.Globalization.CultureInfo.InvariantCulture);
        res.Headers.CacheControl = "no-store";
        if (WantsPage(ctx.Request))
        {
            res.ContentType = "text/html; charset=utf-8";
            if (!HttpMethods.IsHead(ctx.Request.Method)) await res.WriteAsync(Page(retry, targetVersion, ctx.Request.PathBase.Value,
                IsRead(ctx.Request) ? null : begun ? LookFirstLine : NotSavedLine, ctx.Request.Path.ToUriComponent()));
        }
        else
        {
            res.ContentType = "application/json; charset=utf-8";
            var kind = KindOf(targetVersion);
            await res.WriteAsync(System.Text.Json.JsonSerializer.Serialize(new { status = "updating", message = ApiText, retryAfterSeconds = retry, kind, version = kind.Length > 0 ? targetVersion!.Trim() : "" }));
        }
    }
}

/// <summary>
/// The notice, before anything else of a request touches the database: in the window every page and call answers at once
/// (503 + Retry-After; a page refreshes by itself). Left alone: the health probe, /about, the sign-in's own paths and the
/// static files. A guarded request whose query meets the window on the way (<see cref="UpdateWindowSqlExecutor"/>) answers
/// the notice too, when nothing of its answer was sent yet.
/// </summary>
public sealed class UpdateWindowMiddleware
{
    private static readonly string[] OpenPaths = { "/healthz", "/about", "/signin-oidc", "/signout-callback-oidc", "/signout" };
    private static readonly HashSet<string> StaticExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot", ".txt", ".webmanifest",
    };

    private readonly RequestDelegate _next;
    private readonly UpdateWindowState _window;
    private readonly Microsoft.Extensions.FileProviders.IFileProvider? _webRoot;

    public UpdateWindowMiddleware(RequestDelegate next, UpdateWindowState window, IWebHostEnvironment? env = null)
    { _next = next; _window = window; _webRoot = env?.WebRootFileProvider; }

    /// Never answered with the notice (a path equal to one of them or under it; a static file by its extension).
    public static bool IsExcluded(PathString path)
    {
        var p = path.Value ?? "";
        foreach (var o in OpenPaths)
            if (p.Equals(o, StringComparison.OrdinalIgnoreCase) || p.StartsWith(o + "/", StringComparison.OrdinalIgnoreCase)) return true;
        var last = p[(p.LastIndexOf('/') + 1)..];
        var dot = last.LastIndexOf('.');
        return dot > 0 && StaticExtensions.Contains(last[dot..]);
    }

    public async Task InvokeAsync(HttpContext ctx)
    {
        if (!_window.Options.Enabled) { await _next(ctx); return; }
        // the notice's own stylesheets: in the window answered here, also before sign-in (one cached read of the window)
        if (_webRoot is not null && UpdateWindowNotice.IsNoticeStylesheet(ctx.Request) && await _window.IsUpdatingAsync()
            && await UpdateWindowNotice.WriteStylesheetAsync(ctx, _webRoot)) return;
        if (IsExcluded(ctx.Request.Path)) { await _next(ctx); return; }
        if (await _window.IsUpdatingAsync()) { await UpdateWindowNotice.WriteAsync(ctx, _window.Options, _window.TargetVersion); return; }
        UpdateWindowScope.Enter(ctx);
        try { await _next(ctx); }
        catch (Exception ex) when (UpdateWindowNotice.Is(ex) && !ctx.Response.HasStarted)
        {
            await UpdateWindowNotice.WriteAsync(ctx, _window.Options, _window.TargetVersion, begun: true);
        }
        finally { UpdateWindowScope.Exit(); }
    }
}
