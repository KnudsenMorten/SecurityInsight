using Microsoft.AspNetCore.Mvc.RazorPages;
using SI.Management.Web.Changes;

namespace SI.Management.Web.Pages.Security;

/// <summary>
/// Operations &gt; Security image release overview (framework SEC-RELEASE-TIMELINE-1).
/// READ ONLY, every reader: the updater's record of Invardia's step times for SecurityInsight's own security image releases
/// (<see cref="SecurityImageReleaseReader"/>). Nothing on it can be changed.
/// </summary>
public sealed class ReleaseTimelineModel : PageModel
{
    private readonly SecurityImageReleaseReader _reader;
    private readonly ILogger<ReleaseTimelineModel> _log;
    public ReleaseTimelineModel(SecurityImageReleaseReader reader, ILogger<ReleaseTimelineModel> log) { _reader = reader; _log = log; }

    /// The record; null = not recorded yet (or not readable now -- the page says the same plain words).
    public SecurityImageReleaseState? State { get; private set; }

    public async Task OnGetAsync()
    {
        try { State = await _reader.ReadAsync(HttpContext.RequestAborted); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log.LogWarning(ex, "security image release overview: the record could not be read");
            State = null;
        }
    }
}
