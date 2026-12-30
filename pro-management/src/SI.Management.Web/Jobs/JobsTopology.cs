using Microsoft.Extensions.Options;
using SI.Management.Web.Changes;
using SI.Management.Web.Data;

namespace SI.Management.Web.Jobs;

/// <summary>
/// DATA-SI3-043 (framework DATA-IN-SQL-1 point 1; Invardia 2026-12-23): WHERE the install's jobs are -- the "Jobs" section's
/// SubscriptionId and ResourceGroup -- comes from the install record (cfg.InstallState 'InstallNames': jobsSubscriptionId /
/// jobsResourceGroup, InstallTopologyReader), never from an app setting (the retired Jobs__SubscriptionId / Jobs__ResourceGroup
/// stay on the app, unread, for a rollback). Applied when the options are first built -- after start-up, when the database is
/// reachable; every other key of the section (ApiVersion, the job names, ChangeMode) stays the app's code configuration.
/// No database configured, or no record: both empty (the jobs view says it is not configured), never the app setting.
/// 3.1.115 review A-S5: a place that could not be read is NOT kept for the life of the process -- while it is still not known,
/// the next use of it reads the record again (one try, at most once per RetryAfter), so a database that was waking at the
/// first request (a serverless Community database takes up to a minute) no longer leaves the jobs "not configured" until the
/// app restarts. Once the place is known it is never read again.
/// </summary>
public sealed class JobsTopologyPostConfigure : IPostConfigureOptions<JobsOptions>
{
    /// The back-off between two reads on use while the place is not known.
    public static readonly TimeSpan RetryAfter = TimeSpan.FromSeconds(30);

    private readonly Func<ISqlExecutor?> _sql;
    private readonly ILogger<JobsTopologyPostConfigure>? _log;
    private readonly Action<int> _wait;
    private readonly Func<DateTimeOffset> _now;
    private readonly object _gate = new();
    private DateTimeOffset _nextTry = DateTimeOffset.MinValue;

    /// -Sql: the install's database, or null when none is configured. -Wait: the pause before a retry (tests: none). -Now: the
    /// clock of the back-off (tests).
    public JobsTopologyPostConfigure(Func<ISqlExecutor?> sql, ILogger<JobsTopologyPostConfigure>? log = null, Action<int>? wait = null, Func<DateTimeOffset>? now = null)
    { _sql = sql; _log = log; _wait = wait ?? (ms => Thread.Sleep(ms)); _now = now ?? (() => DateTimeOffset.UtcNow); }

    public void PostConfigure(string? name, JobsOptions options)
    {
        Apply(options, Read());
        if (!options.HasPlace) lock (_gate) { _nextTry = _now() + RetryAfter; }
        options.Refresh = RefreshIfUnknown;
    }

    /// PURE. The record's place over the options: both from the record, else both empty.
    public static void Apply(JobsOptions options, InstallTopology? topology)
    {
        options.SubscriptionId = topology?.JobsSubscriptionId ?? "";
        options.ResourceGroup = topology?.JobsResourceGroup ?? "";
    }

    /// On use, while the place is not known: ONE read of the record, at most once per RetryAfter; a place read is kept.
    public void RefreshIfUnknown(JobsOptions options)
    {
        if (options.HasPlace) return;
        lock (_gate)
        {
            if (options.HasPlace || _now() < _nextTry) return;
            _nextTry = _now() + RetryAfter;
            var t = Read(attempts: 1);
            if (t is { JobsSubscriptionId: { Length: > 0 }, JobsResourceGroup: { Length: > 0 } }) Apply(options, t);
        }
    }

    /// The record, read -attempts times (three by default, a few seconds apart: the database may be waking); null when there
    /// is no database, no record, or it cannot be read.
    public InstallTopology? Read(int attempts = 3)
    {
        var sql = _sql();
        if (sql is null) return null;
        for (var attempt = 1; attempt <= attempts; attempt++)
        {
            try { return InstallTopologyReader.ReadAsync(sql, CancellationToken.None).GetAwaiter().GetResult(); }
            catch (Exception ex)
            {
                _log?.LogWarning(ex, "the install record (where the jobs are) could not be read (attempt {Attempt} of {Attempts})", attempt, attempts);
                if (attempt < attempts) _wait(2000 * attempt);
            }
        }
        return null;
    }
}
