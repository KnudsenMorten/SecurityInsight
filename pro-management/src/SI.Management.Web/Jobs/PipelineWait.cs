using System.Globalization;
using System.Text.Json;

namespace SI.Management.Web.Jobs;

/// #1885: a forced update that holds new pipeline runs (cfg.InstallState 'UpdateForce', written by the updater). Installing:
/// it is being installed now; else it waits for the present run to end. Until: the latest time it can hold.
public sealed record ForcedUpdateHold(string Version, bool Installing, DateTimeOffset Until);

/// #1885: what a waiting pipeline request waits for, in plain words, and since when that has been so (null = not known).
/// Reason reads after "waits": "until the present run has finished: ...".
public sealed record PipelineWait(string Reason, DateTimeOffset? Since)
{
    /// The runner's own limits (SI-Pipeline.ps1 LockStaleMinutes; SI-ForceUpdate.ps1 HoldMinutes / WaitHoldMinutes / MaxAgeHours).
    public const int LockStaleMinutes = 15;
    public const int ForceHoldMinutes = 360, ForceWaitMinutes = 45, ForceMaxAgeHours = 24;
    public const string UpdaterHolderPrefix = "caj-si-updater:";

    /// PURE. The requests that wait, oldest first (the order the runner takes them in).
    public static IReadOnlyList<PipelineRequest> Waiting(IEnumerable<PipelineRequest> queue) =>
        queue.Where(q => q.State == "Queued").OrderBy(q => q.Id).ToList();

    /// PURE. Is the lock held by a runner that still shows signs of life? A lock without a sign for 15 minutes is taken over.
    public static bool Alive(PipelineLock? l, DateTimeOffset now) =>
        l is not null && l.HeartbeatUtc is { } hb && now - hb < TimeSpan.FromMinutes(LockStaleMinutes);

    /// PURE. The hold in the stored row, by the rule the runner itself goes by (Get-SIForceUpdateHold): a finished update, a
    /// hold whose time has passed, or one that names an impossible time holds nothing. Unreadable = null (nothing is claimed).
    public static ForcedUpdateHold? ReadForce(string? json, DateTimeOffset now)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            using var d = JsonDocument.Parse(json);
            if (d.RootElement.ValueKind != JsonValueKind.Object) return null;
            string S(string n) => d.RootElement.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
            DateTimeOffset? T(string n) => DateTimeOffset.TryParse(S(n), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var t) ? t : null;
            var phase = S("phase");
            if (phase is not ("holding" or "installing" or "waiting" or "started") || T("holdUntilUtc") is not { } until) return null;
            var raised = T("raisedAt");
            if (raised is { } r0 && r0 > now.AddMinutes(5)) return null;
            if (until > now.AddMinutes(phase is "holding" or "installing" ? ForceHoldMinutes : ForceWaitMinutes)) return null;
            if (raised is { } r && until > r.AddHours(ForceMaxAgeHours)) until = r.AddHours(ForceMaxAgeHours);
            if (until <= now) return null;
            var version = S("version").Trim();
            return new(version.Length == 0 ? "a new version" : version, phase == "installing", until);
        }
        catch (JsonException) { return null; }
    }

    /// PURE. What the FIRST waiting request waits for, read from what is stored: the install's lock (a run, the page update after a
    /// run, an update), a forced update that holds new runs, an update that runs without the lock (-updateSince: when its job
    /// started), or nothing at all -- then the runner takes it at its next wake-up.
    public static PipelineWait For(PipelineLock? l, FlowRun? last, ForcedUpdateHold? force, DateTimeOffset? updateSince, bool updateRunning, DateTimeOffset now)
    {
        if (Alive(l, now))
        {
            if (l!.Holder.StartsWith(UpdaterHolderPrefix, StringComparison.OrdinalIgnoreCase)) return new("until the update of SecurityInsight that is going now has finished", l.AcquiredUtc);
            var behind = force is null ? "" : ", and then until the update to " + force.Version + " that goes first is installed";
            // the runner keeps the lock while it publishes a finished run and updates the pages: nothing of the run is left to wait for
            if (last is { Finished: true } && IsPageUpdate(l.What)) return new("until the pages of the run that has just finished are updated" + behind, l.AcquiredUtc);
            var what = string.IsNullOrWhiteSpace(l.What) || l.What == "pipeline runner" ? "" : " (" + l.What.Trim() + ")";
            return new("until the present run lets go" + what + behind, l.AcquiredUtc);
        }
        if (force is not null)
            return new(force.Installing ? "until the update to " + force.Version + " that is being installed now is in place" : "until the update to " + force.Version + " that goes first is installed", null);
        if (updateRunning) return new("until the update of SecurityInsight that is going now has finished", updateSince);
        if (l is not null) return new("for the runner's next wake-up, within a few minutes: the run that held the pipeline stopped without letting go", l.HeartbeatUtc);
        return new("for the runner's next wake-up, within a few minutes: nothing else is running", null);
    }

    private static bool IsPageUpdate(string? what) =>
        what is not null && (what.StartsWith("publishing run", StringComparison.OrdinalIgnoreCase) || what.Contains("the CI and asset pages are updated", StringComparison.OrdinalIgnoreCase));

    /// PURE. The one line above the queue: "1 run waits until the present run lets go".
    public static string Line(int waiting, PipelineWait w) =>
        waiting == 1 ? "1 run waits " + w.Reason : waiting.ToString(CultureInfo.InvariantCulture) + " runs wait " + w.Reason + "; they start one after the other";

    /// PURE. The reason in a waiting request's own row: the first waits for what the line says, every later one for the one before it.
    public static string RowText(PipelineRequest q, IReadOnlyList<PipelineRequest> waiting, PipelineWait w)
    {
        for (var i = 1; i < waiting.Count; i++) if (waiting[i].Id == q.Id) return "until #" + waiting[i - 1].Id.ToString(CultureInfo.InvariantCulture) + " has run";
        return w.Reason;
    }
}
