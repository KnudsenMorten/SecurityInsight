namespace SI.Management.Web.Auth;

/// <summary>
/// #765 (owner 2026-10-19, "SI decides"): when the web app starts after the update, every Entra app role holder of its
/// enterprise application (users AND groups -- not applications, which never sign in to the web app) is carried over into
/// SecurityInsight's access table ONCE, with a change-history row "carried over from Entra": the people who never sign in
/// soon and the groups are in the Access table at once, and nobody gains or loses access. The same idempotent statement the
/// sign-in uses (<see cref="IAccessStore.CarryOverAsync"/>): a holder already carried over is not touched again, so a person
/// removed on the Access page stays removed. The holders and the application's web addresses come from SecurityInsight's own
/// tables (PEOPLE-SEARCH-1 2(a), 3.1.82: the engine reads that ONE application, the web app names it through
/// sidata.SignInAppAsk; the web app's own Graph lookup answers only as the fallback where it is on today, until 3.1.83); until the engine has read them the pass waits and tries again
/// (every <see cref="RetryEvery"/>, at most <see cref="Tries"/> times per start), meanwhile each holder is carried over at
/// their next sign-in. Never stops the app.
/// <para>
/// #999: the app role holders of the ONE sign-in application belong to THIS install only when no other install shares the
/// application -- every install in a tenant uses the same application, so a role given in Entra for one install is not a role
/// in another. The pass therefore runs ONCE per install (it is the move of the access people already had, nothing more):
/// only while this install has carried nothing over yet, and only when the application sends people back to exactly one
/// web address (this install's). A role given in Entra after that is carried over when that person signs in to THIS
/// install (the sign-in path; not while the application is shared -- <see cref="SignInAppSharing"/>) -- or is given on the Access page.
/// </para>
/// </summary>
public sealed class AccessCarryOverAtStart(IServiceProvider services, IConfiguration config, ILogger<AccessCarryOverAtStart> log) : BackgroundService
{
    /// The pass waits for the app to be up.
    public static readonly TimeSpan FirstDelay = TimeSpan.FromSeconds(45);
    /// Not read by the engine yet: asked again this often (the engine's job reads every 15 minutes) ...
    public static readonly TimeSpan RetryEvery = TimeSpan.FromMinutes(10);
    /// ... at most this many times per start of the web app.
    public const int Tries = 12;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // the web app's own timer, never a person: its SQL connections say so (the engine paces only for people, SqlApplicationName)
        SI.Management.Core.SqlApplicationName.MarkBackground();
        try { await Task.Delay(FirstDelay, stoppingToken); } catch (OperationCanceledException) { return; }
        var directory = services.GetRequiredService<IDirectoryNames>();
        var clientId = config["AzureAd:ClientId"] ?? "";
        // PEOPLE-SEARCH-1 2(a): name the web app's OWN sign-in application to the engine (one validated row) -- what it reads
        // answers the Access page's Entra role holders, Get started's count, the automatic Reader and this carry-over
        // review round 2: named again every AskEvery for as long as the app runs (a row lost or replaced is put back), not only at start
        var lastAsk = DateTimeOffset.MinValue; var tries = 0; var decided = false;
        while (!stoppingToken.IsCancellationRequested)
        {
            if (DateTimeOffset.UtcNow - lastAsk >= AskEvery) { await directory.AskSignInAppAsync(clientId, stoppingToken); lastAsk = DateTimeOffset.UtcNow; }
            if (!decided && tries < Tries)
            {
                tries++;
                try { decided = (await RunPassAsync(services.GetRequiredService<IAccessStore>(), directory, clientId, log, stoppingToken)).Decided; }
                catch (Exception ex) when (ex is not OperationCanceledException) { log.LogWarning(ex, "the Entra app roles could not be carried over into SecurityInsight's access table this time"); }
            }
            try { await Task.Delay(RetryEvery, stoppingToken); } catch (OperationCanceledException) { return; }
        }
    }

    /// The web app names its own sign-in application to the engine again this often while it runs (review round 2).
    public static readonly TimeSpan AskEvery = TimeSpan.FromHours(1);

    /// One pass. Returns how many identities were added or raised (the marks alone are not counted).
    public static async Task<int> RunOnceAsync(IAccessStore store, IDirectoryNames directory, string clientId, ILogger log, CancellationToken ct) =>
        (await RunPassAsync(store, directory, clientId, log, ct)).Changed;

    /// One pass: Changed (as RunOnceAsync); Decided = false only while the engine has not read the application yet (unknown
    /// -- the caller asks again later), true for every other outcome (done, nothing to do, shared, no table).
    public static async Task<(int Changed, bool Decided)> RunPassAsync(IAccessStore store, IDirectoryNames directory, string clientId, ILogger log, CancellationToken ct)
    {
        if (!await store.TableExistsAsync(ct)) return (0, true);
        var carried = await store.CarriedAsync(ct);
        // #999: this install already carried its people over -- a later Entra role is not bound to this install
        if (carried.Count > 0) return (0, true);
        var hosts = await directory.SignInHostsAsync(clientId, ct);
        if (hosts is null)
        {
            log.LogInformation("carry-over from Entra waits: SecurityInsight's engine has not read the sign-in application yet -- each person is carried over at their own sign-in meanwhile");
            return (0, false);
        }
        if (hosts.Count != 1)
        {
            log.LogInformation("carry-over from Entra skipped: the sign-in application is shared by {Count} web addresses -- its app role holders cannot be told apart per install; each person is carried over at their own sign-in here", hosts.Count);
            return (0, true);
        }
        var holders = await directory.AppRoleHoldersAsync(clientId, ct);
        if (holders is null) return (0, false);
        if (holders.Count == 0) return (0, true);
        var rows = await store.ListAsync(ct);
        var changed = 0;
        // the highest app role per identity (a holder can have several assignments)
        foreach (var g in holders.Where(h => h.Type is "User" or "Group")
                     .Select(h => (h, role: AccessClaims.ParseRole(h.Role)))
                     .Where(x => x.role is { } r && RoleDefinitions.RankOf(r) > 0)
                     .GroupBy(x => x.h.ObjectId, StringComparer.OrdinalIgnoreCase))
        {
            var best = g.OrderByDescending(x => RoleDefinitions.RankOf(x.role!.Value)).First();
            var role = best.role!.Value;
            if (carried.Contains(SqlAccessStore.CarriedKey(best.h.ObjectId, role))) continue;
            var row = rows.FirstOrDefault(r => string.Equals(r.PrincipalId, best.h.ObjectId, StringComparison.OrdinalIgnoreCase));
            var markOnly = row is not null && RoleDefinitions.RankOf(row.Role) >= RoleDefinitions.RankOf(role);
            var type = best.h.Type == "Group" ? AccessAssignment.Group : AccessAssignment.User;
            var w = await store.CarryOverAsync(new CarryOver(best.h.ObjectId, type, best.h.Name, null, role, markOnly), ct);
            if (w.Status != SI.Management.Web.Settings.WriteStatus.Saved) { log.LogInformation("carry-over from Entra: {Why}", w.Message); return (changed, true); }
            if (!markOnly) changed++;
        }
        if (changed > 0) log.LogInformation("carried {Count} Entra app role holder(s) over into SecurityInsight's access table", changed);
        return (changed, true);
    }
}

/// <summary>
/// #999: whether the sign-in application is SHARED by several installs (the directory lists more than one web address it
/// sends people back to) -- then the sign-in no longer copies an Entra app role into this install's access table. Asked on
/// every sign-in of a person not carried over yet, so the answer is kept for <see cref="Keep"/>. The web addresses come from
/// SecurityInsight's own tables (PEOPLE-SEARCH-1 2(a)), with the web app's Graph lookup as the fallback where it is on today.
/// UNKNOWN (not read yet, or the read failed) counts as SHARED -- FAIL CLOSED (3.1.82 review B2): an Entra role is never copied
/// into this install while it cannot be told that the application is this install's alone; the person is carried over once
/// the answer is known, or is given access on the Access page. An unknown answer is kept for <see cref="KeepUnknown"/> only.
/// </summary>
public sealed class SignInAppSharing(IDirectoryNames directory, string clientId, ILogger<SignInAppSharing> log, TimeProvider? clock = null)
{
    public static readonly TimeSpan Keep = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan KeepUnknown = TimeSpan.FromMinutes(1);
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private (bool Shared, DateTimeOffset At, bool Unknown)? _known;
    private readonly object _lock = new();

    public async Task<bool> SharedAsync(CancellationToken ct)
    {
        var now = _clock.GetUtcNow();
        lock (_lock) { if (_known is { } k && now - k.At < (k.Unknown ? KeepUnknown : Keep)) return k.Shared; }
        // fail closed: unknown = shared
        var shared = true; var unknown = true;
        if (clientId.Length > 0)
        {
            try
            {
                var hosts = await directory.SignInHostsAsync(clientId, ct);
                if (hosts is not null)
                {
                    unknown = false;
                    shared = hosts.Count > 1;
                    if (shared) log.LogInformation("the sign-in application is shared by {Count} web addresses: an Entra app role is not carried over into this install's access table at sign-in", hosts.Count);
                }
                else log.LogInformation("the sign-in application's web addresses are not read yet: an Entra app role is not carried over at sign-in until they are (fail closed)");
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { log.LogInformation(ex, "the sign-in application's web addresses could not be read (fail closed: treated as shared)"); }
        }
        lock (_lock) { _known = (shared, now, unknown); }
        return shared;
    }
}
