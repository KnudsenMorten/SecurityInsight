using System.Collections.Concurrent;
using System.Globalization;

namespace SI.Management.Web.Jobs;

/// A start or stop that was sent and whose answer never came: it may have arrived all the same, so it is never "nothing was started".
public sealed class StartInDoubtException(string message) : InvalidOperationException(message);

/// <summary>
/// One click, one start. Between the click and the run that Azure shows there is up to <see cref="StartFollow.WaitFor"/>; in that time a
/// second click (the same person twice, or two people) found no run and started a second one beside the first. This keeps, in the web
/// app's memory, what was asked for and has not shown itself yet. It is let go when the start was surely refused, when Azure shows the
/// run, and after WaitFor (the page then says that it did not start and to ask once more). A restart of the web app forgets it, and then
/// a click works as it did before: this never keeps a start away for longer than WaitFor.
/// </summary>
public sealed class StartsUnderWay
{
    private readonly ConcurrentDictionary<string, DateTimeOffset> _asked = new(StringComparer.OrdinalIgnoreCase);

    /// Takes the place for one start of <paramref name="what"/>. null = taken, go on; else when the start that is still on its way was asked.
    public DateTimeOffset? Claim(string what, DateTimeOffset now)
    {
        while (true)
        {
            if (_asked.TryAdd(what, now)) return null;
            if (!_asked.TryGetValue(what, out var at)) continue;
            if (now - at < StartFollow.WaitFor) return at;
            if (_asked.TryUpdate(what, now, at)) return null;
        }
    }

    public void Release(string what) => _asked.TryRemove(what, out _);

    /// Did the start that was asked for show itself? A run that ended after the click began after it too: a run that was going then is
    /// answered with "already running" and never gets here.
    public void Seen(string job, IReadOnlyList<JobExecution> runs)
    {
        if (_asked.TryGetValue(job, out var at) && runs.Any(r => (r.StartTime is { } s && s >= at.AddSeconds(-30)) || (r.EndTime is { } e && e >= at)))
            _asked.TryRemove(new KeyValuePair<string, DateTimeOffset>(job, at));
    }

    public static string OnItsWayText(DateTimeOffset at) =>
        "not started again -- a start was already asked for at " + at.UtcDateTime.ToString("HH:mm", CultureInfo.InvariantCulture)
        + " UTC and is on its way. Look at the list of runs in a few minutes; if it did not start by then, ask for it once more";

    /// <summary>
    /// Starts <paramref name="job"/> once. Exec = what the start answered; Not = why nothing was started (it runs already, or a start is on its
    /// way). A person who closes the page after the click does not break off the start halfway: it is sent, or it is not, and that is known.
    /// </summary>
    public async Task<(string? Exec, string? Not)> StartOnceAsync(IJobsClient jobs, string job, CancellationToken ct)
    {
        if (JobRules.RunsSideBySide(job)) return (await jobs.StartAsync(job, ct), null);
        var runs = await jobs.ExecutionsAsync(job, 15, ct);
        Seen(job, runs);
        if (JobRules.RunningExecution(runs) is { } live) return (null, JobRules.AlreadyRunningText(live));
        if (Claim(job, DateTimeOffset.UtcNow) is { } at) return (null, OnItsWayText(at));
        try
        {
            var exec = await jobs.StartAsync(job, CancellationToken.None);
            // started by Azure itself: the list of runs shows it from now on
            if (!QueuedStartJobsClient.IsRequested(exec)) Release(job);
            return (exec, null);
        }
        catch (StartInDoubtException) { throw; }
        catch { Release(job); throw; }
    }
}
