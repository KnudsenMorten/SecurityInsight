namespace SI.Management.Web.Jobs;

/// <summary>
/// RIGHTS-1 7b: what became of a start a person asked for. The web app only ASKS (a message on a queue, JobRequestQueue.cs); the job
/// is started after that, by one or two other jobs, so a failure there comes after the answer on the page. Here the page
/// looks at the job itself: a run that began after the click = started; none after <see cref="WaitFor"/> = it did not start, said in
/// plain words, whatever the cause was. Reads only what the Jobs page reads (the job's executions); nothing is stored.
/// </summary>
public sealed record StartFollow(string State, string Text)
{
    public const string Waiting = "waiting", Started = "started", NotStarted = "not-started", Unknown = "unknown";

    /// A start passes up to two queues, each with a container that has to come up first. Also how long the message of a start lives
    /// (JobRequestQueue) and how long a second click is held (StartsUnderWay).
    public static readonly TimeSpan WaitFor = TimeSpan.FromMinutes(6);
    /// The page asks again by itself this often while it waits.
    public const int RefreshSeconds = 30;
    /// ... and this often while the run it started is going, until the page can say that it is done.
    public const int GoingRefreshSeconds = 60;
    /// The run that was started is still going.
    public bool Going { get; init; }
    /// After how many seconds the page looks again by itself; null = there is nothing more to wait for.
    public int? LooksAgainAfter => State == Waiting ? RefreshSeconds : Going ? GoingRefreshSeconds : null;

    public string Kind => State switch { NotStarted => "error", Unknown => "warn", _ => "" };

    /// PURE. The job in a person's words, inside a sentence -- never a job's own name.
    public static string Name(string job) => JobSchedule.Key(job) switch
    {
        "updater" => "the updater",
        "dbinit" => "the database setup",
        "image-check" => "the update check",
        "index-build" => "the index build",
        "asset-tagging" => "asset tagging",
        var k => JobSchedule.Label(job) is var l && !l.StartsWith("caj-", StringComparison.OrdinalIgnoreCase) && l != k ? l : "the job",
    };

    /// PURE. <paramref name="askedUnix"/>: when the person asked (the page puts it in its own address); null, older than a day or in the
    /// future = nothing to follow. <paramref name="runs"/> null = the job's runs could not be read.
    public static StartFollow? From(string job, long? askedUnix, IReadOnlyList<JobExecution>? runs, DateTimeOffset now)
    {
        if (askedUnix is not { } s || s <= 0 || s > now.AddMinutes(5).ToUnixTimeSeconds() || s < now.AddDays(-1).ToUnixTimeSeconds()) return null;
        var asked = DateTimeOffset.FromUnixTimeSeconds(s);
        var name = Name(job);
        var cap = char.ToUpperInvariant(name[0]) + name[1..];
        if (runs is null) return new(Unknown, $"You asked for a start of {name}. Whether it started could not be read; look again in a few minutes.");
        // (the two clocks may differ by some seconds)
        if (runs.Where(r => r.StartTime is { } t && t >= asked.AddSeconds(-30)).MinBy(r => r.StartTime) is { } run)
            return run.Status switch
            {
                "Running" or "Processing" => new(Started, $"{cap} has started. This page looks again by itself until it is done.") { Going = true },
                "Succeeded" => new(Started, $"{cap} has started and is done."),
                "Failed" => new(Started, $"{cap} has started and has failed."),
                "Stopped" => new(Started, $"{cap} has started and was stopped before it was done."),
                _ => new(Started, $"{cap} has started."),
            };
        if (now - asked < WaitFor) return new(Waiting, $"You asked for a start of {name}. It has not started yet; that takes a few minutes. This page looks again by itself.");
        return new(NotStarted, $"{cap} did not start. Nothing runs because of your click, and nothing was changed. Ask for it once more; if it does not start then either, contact your support partner.");
    }
}
