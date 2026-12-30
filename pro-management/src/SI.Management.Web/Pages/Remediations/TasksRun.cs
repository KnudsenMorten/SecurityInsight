using SI.Management.Core.ProData;

namespace SI.Management.Web.Pages.Remediations;

/// <summary>
/// WHICH RUN THE TASKS ON A PAGE ARE FROM. A run's findings are shown before its remediation tasks are built
/// (SI_Data_ShowFindingsFirst), so a page can show the findings of one run and the tasks of the run before it. Every page
/// that shows tasks then says so: from which run they are, and whether the newer ones are being worked out or -- when that run
/// ended without them -- that these are old. Nothing is said while the tasks are the ones of the collection shown.
/// </summary>
public sealed record TasksRun(string MarkedId, DateTime? MarkedTime, string Tail, bool Old)
{
    public const string Lead = "The tasks here are from the run of ";
    public const string Coming = ", not from the run whose findings are shown. The tasks of that run are being worked out and replace these when they are done.";
    public const string AreOld = ", so they are old: the run whose findings are shown did not finish its tasks. The next complete run brings them up to date.";
    public const string Earlier = ": the collection picked has no tasks of its own.";

    /// PURE. What to say, or null = nothing. <paramref name="markedId"/>: the collection the tasks are read from;
    /// <paramref name="shownId"/>: the collection the page shows; <paramref name="run"/>: the run every page shows.
    public static TasksRun? Of(string? markedId, DateTime? markedTime, string? shownId, PublishedRunState run)
    {
        if (string.IsNullOrEmpty(markedId) || string.IsNullOrEmpty(shownId) || markedId == shownId) return null;
        // an older collection a person picked, or which run is shown is not known: only where the tasks are from
        if (run.Unread || run.ShownId != shownId) return new TasksRun(markedId, markedTime, Earlier, false);
        return run.ShownRunFinishing ? new TasksRun(markedId, markedTime, Coming, false) : new TasksRun(markedId, markedTime, AreOld, true);
    }
}

/// <summary>What the line needs from a page: the collection its tasks are from and the one it shows (_TasksRun.cshtml).</summary>
public sealed record TasksRunOf(string? MarkedId, DateTime? MarkedTime, string? ShownId);
