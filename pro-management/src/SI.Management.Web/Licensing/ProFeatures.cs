using System.Net;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.Extensions.Caching.Memory;
using SI.Management.Core.Licensing;
using SI.Management.Web.Changes;
using SI.Management.Web.Navigation;

namespace SI.Management.Web.Licensing;

/// <summary>
/// ONE WEB APP, BOTH VERSIONS (owner 2026-10-18, SI #750 (a); #480): the free version runs this web app too, and the paid
/// features are switched OFF BY THE LICENCE -- never left out as files. This is the one list of what is paid in the web app:
/// the Razor pages (by their page path, a folder covers every page under it) and the actions of the shared action bar.
/// Everything not listed is in both versions. The licence decides through <see cref="IProLicence"/>; the refusal is
/// SERVER-SIDE (<see cref="ProFeaturePageFilter"/> on every page and handler, <see cref="FindingActions.FindingActionRegistry"/>
/// for the actions) -- the menu only hides what would be refused anyway.
/// THE SPLIT (#480, "free = see your risk, Pro = work on it"): free = the collection, the CIs, Risk Analysis and every
/// view of it, settings, jobs, run health, the risk index, rules and outputs. Paid = governance (exemptions, departments,
/// tasks, security owners), the CMDB and its connectors (with the vulnerability close-loop), mail alerts and management
/// summary mails, templates with rings, and the AI chat. CORE SECURITY IS IN BOTH (owner 2026-11-04, framework section 0,
/// OPEN-26): the role and scope mapping (/Admin/Access) and the audit trail viewer (/Admin/History) are never paid;
/// <see cref="Access"/> / <see cref="Audit"/> stay named only so an older link to their "part of Pro" page still reads.
/// </summary>
public static class ProFeatures
{
    public const string Governance = "governance", CmdbConnectors = "cmdb-connectors", Alerts = "alerts", Access = "access",
        Audit = "audit", Templates = "templates", Ai = "ai",
        // the management presentation (PowerPoint): the Community edition keeps the Executive report's PDF print
        Presentation = "presentation",
        // the licence request to Invardia (Get Started's licence step): no licence to ask about without Pro
        Licence = "licence";

    /// The words a person reads for each paid feature (the "part of SecurityInsight Pro" page).
    public static readonly IReadOnlyDictionary<string, string> Titles = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        [Governance] = "Exemptions, departments, follow-up tasks and security owners",
        [CmdbConnectors] = "The CMDB, its connectors and the vulnerability close-loop",
        [Alerts] = "Mail alerts and management summary mails",
        [Access] = "Roles and scopes for people and groups",
        [Audit] = "The audit trail",
        [Templates] = "Template releases, conformance and deviations",
        [Ai] = "Ask about your estate (the AI chat)",
        [Presentation] = "Management presentations (PowerPoint)",
        [Licence] = "The licence request to Invardia",
    };

    /// Page path (a folder, or one page) -> the paid feature. The most specific path wins.
    public static readonly IReadOnlyDictionary<string, string> Pages = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["/Exemptions"] = Governance,
        ["/Departments"] = Governance,
        ["/Tasks"] = Governance,
        ["/Admin/Tasks"] = Governance,
        ["/Admin/Departments"] = Governance,
        ["/Admin/DomainRoles"] = Governance,
        // #1219 (4) a per-server exception of a software detection and the suggestions to review (the evidence on the CI page is free)
        ["/Cis/SoftwareExceptions"] = Governance,
        ["/Cmdb"] = CmdbConnectors,
        ["/Collection/Services"] = CmdbConnectors,
        ["/Collection/Connectors"] = CmdbConnectors,
        ["/Admin/Connectors"] = CmdbConnectors,
        ["/Admin/ConnectorSetup"] = CmdbConnectors,
        ["/Admin/CloseLoop"] = CmdbConnectors,
        ["/Admin/Resend"] = CmdbConnectors,
        // Configuration > Connectors (owner 2026-10-19, after the free branch): the fields and the scope the CMDB / ServiceNow /
        // SQL vulnerability connectors send -- connector configuration, so the same feature as the connectors themselves
        ["/Connectors"] = CmdbConnectors,
        ["/Admin/Settings/Reports"] = Alerts,
        ["/Admin/Settings/Notifications"] = Alerts,
        ["/Templates"] = Templates,
        ["/Admin/Deviations"] = Templates,
        ["/Chat"] = Ai,
        ["/Management/Presentation"] = Presentation,
    };

    /// The actions of the shared action bar that are paid: every governance action. Export stays in both versions.
    public static readonly IReadOnlyDictionary<string, string> Actions = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["exemption-request"] = Governance,
        ["comment"] = Governance,
        ["status"] = Governance,
        ["task"] = Governance,
        ["escalate-vendor"] = Governance,
        ["assign-department"] = Governance,
    };

    /// The paid feature of a Razor page ("/Exemptions/Index", "/Admin/Departments/Edit"), or null when it is in both versions.
    public static string? ForPage(string? page)
    {
        var p = (page ?? "").Trim().TrimEnd('/');
        if (p.Length == 0) return null;
        string? best = null; var bestLen = -1;
        foreach (var (path, feature) in Pages)
        {
            var hit = p.Equals(path, StringComparison.OrdinalIgnoreCase) || p.StartsWith(path + "/", StringComparison.OrdinalIgnoreCase);
            if (hit && path.Length > bestLen) { best = feature; bestLen = path.Length; }
        }
        return best;
    }

    /// The paid feature of a finding action by its key, or null when it is in both versions.
    public static string? ForAction(string? key) => key is not null && Actions.TryGetValue(key.Trim(), out var f) ? f : null;

    /// The page a menu item opens for this person: its own page, or -- for an item with tabs -- the first tab that is open
    /// to them (<paramref name="open"/>). null = nothing of the item is open.
    public static string? FirstOpenPage(NavItem item, Func<string, string, bool> open)
    {
        if (item.Tabs is { Count: > 0 } tabs) return tabs.FirstOrDefault(t => open(t.Page, t.Need))?.Page;
        return open(item.Page, item.Need) ? item.Page : null;
    }

    /// The "part of SecurityInsight Pro" page for a feature.
    public static string ProOnlyUrl(string feature) => "/ProOnly?feature=" + Uri.EscapeDataString(feature);

    /// The licence was never read since the start and cannot be read now -- not known, so never "needs Pro".
    public const string NotReadText = "The licence can't be read just now, try again in a minute. Nothing was done.";

    /// The one sentence a refused request carries. -why: an installed licence that does not count, or one that is not known
    /// (<see cref="IProLicence.WhyNotAsync"/>); null = there is none.
    public static string RefusalText(string feature, string? why = null) =>
        why == NotReadText ? NotReadText
        : (Titles.TryGetValue(feature, out var t) ? t : feature) + " is part of SecurityInsight Pro: "
        + (string.IsNullOrEmpty(why) ? "this installation has no Pro licence, so nothing was done." + InstalledLicence.LicenceRoute : "nothing was done. " + why);
}

/// <summary>
/// Is this installation licensed for the paid features? The installed licence as the updater verified it
/// (cfg.InstallState 'Licence', <see cref="InstalledLicenceReader"/>) -- the same record and the same rule as the header's
/// Licence group (<see cref="LicenceDimension.Of"/>: Pro while the licence is valid, ends soon or is in grace, AND its signed
/// sku names a Pro edition). DENY BY DEFAULT: no record or one that is no licence = not Pro; a database that does not answer = the last
/// record that WAS read, judged against today again (3.1.122), and none read since the start = not known: refused, in its own words.
/// Kept for a minute (the licence is verified nightly).
/// </summary>
public interface IProLicence
{
    Task<bool> IsProAsync(CancellationToken ct);
    /// Pro, not Pro, or not known (it could not be read, and was not since the start).
    async Task<LicenceAnswer> AnswerAsync(CancellationToken ct) => await IsProAsync(ct) ? LicenceAnswer.Pro : LicenceAnswer.NotPro;

    /// The Licence card's own sentence (<see cref="InstalledLicence.NextStep"/>) when a licence IS installed and does not count: it has
    /// ended, does not verify, or is for another tenant. Not known: <see cref="ProFeatures.NotReadText"/> (never "no licence").
    /// Null = anything else (none installed, or it counts).
    Task<string?> WhyNotAsync(CancellationToken ct) => Task.FromResult<string?>(null);
}

public sealed class InstalledProLicence(InstalledLicenceReader reader, IMemoryCache cache, ILogger<InstalledProLicence> log, TimeProvider? clock = null) : IProLicence
{
    public const string CacheKey = "si:licence:pro";
    public static readonly TimeSpan Keep = TimeSpan.FromMinutes(1);

    private sealed record LastRead(InstalledLicence? Licence);
    private volatile LastRead? _last;

    public async Task<bool> IsProAsync(CancellationToken ct) => await AnswerAsync(ct) == LicenceAnswer.Pro;

    public async Task<LicenceAnswer> AnswerAsync(CancellationToken ct)
    {
        if (cache.TryGetValue(CacheKey, out LicenceAnswer known)) return known;
        var today = Today;
        LicenceAnswer answer;
        try
        {
            var (licence, garbled) = await reader.ReadRecordAsync(ct);
            // a record that does not read as a licence is not known either, never "none recorded"
            if (garbled) throw new InvalidDataException("The recorded licence does not read as one.");
            _last = new LastRead(licence); answer = Of(licence, today);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // the last record that WAS read, for as long as that licence itself is in force; never read = not known (refused). Said in
            // the log, never an error page
            var last = _last;
            answer = last is null ? LicenceAnswer.Unknown : Of(last.Licence, today);
            if (last is null) log.LogWarning(ex, "The installed licence could not be read, and it was not since the start; the paid features are refused until it can.");
            else log.LogWarning(ex, "The installed licence could not be read; the last one that was read applies (licence {LicenceId}, answer {Answer}), for as long as it is in force.", last.Licence?.LicenceId, answer);
        }
        cache.Set(CacheKey, answer, Keep);
        return answer;
    }

    private DateTime Today => (clock ?? TimeProvider.System).GetUtcNow().UtcDateTime;

    public async Task<string?> WhyNotAsync(CancellationToken ct) => await AnswerAsync(ct) switch
    {
        LicenceAnswer.Pro => null,
        LicenceAnswer.Unknown => ProFeatures.NotReadText,
        _ => WhyNot(_last?.Licence, Today)
    };

    /// PURE. The sentence for Expired, Invalid and WrongTenant; null for every other state (their words stay as they were).
    public static string? WhyNot(InstalledLicence? licence, DateTime todayUtc)
    {
        if (licence is null) return null;
        var state = licence.StateOn(todayUtc);
        return state is (LicenceState.Expired or LicenceState.Invalid or LicenceState.WrongTenant) ? licence.NextStep(state) : null;
    }

    private static LicenceAnswer Of(InstalledLicence? licence, DateTime todayUtc) => Decide(licence, todayUtc) ? LicenceAnswer.Pro : LicenceAnswer.NotPro;

    /// PURE. Pro = a recorded licence whose dimension is not Community (valid / ends soon / in grace, a Pro sku); else not.
    public static bool Decide(InstalledLicence? licence, DateTime todayUtc) =>
        licence is not null && LicenceDimension.Of(licence, todayUtc) != LicenceDimension.Community;
}

/// <summary>
/// THE SERVER-SIDE REFUSAL of a paid page without a Pro licence -- on every Razor page and every handler of it, GET and
/// POST alike, before the handler runs. A page view (GET / HEAD) goes to the "part of SecurityInsight Pro" page; anything
/// else is answered 403 with the reason (JSON for a script, a short page otherwise) and nothing is done. A licence that is not known
/// (<see cref="LicenceAnswer.Unknown"/>) is answered 503 at the page's own address, so asking again after a minute is enough.
/// </summary>
public sealed class ProFeaturePageFilter(IProLicence licence) : IAsyncPageFilter
{
    public Task OnPageHandlerSelectionAsync(PageHandlerSelectedContext context) => Task.CompletedTask;

    public async Task OnPageHandlerExecutionAsync(PageHandlerExecutingContext context, PageHandlerExecutionDelegate next)
    {
        var feature = ProFeatures.ForPage(context.ActionDescriptor.ViewEnginePath);
        if (feature is null) { await next(); return; }
        var answer = await licence.AnswerAsync(context.HttpContext.RequestAborted);
        if (answer == LicenceAnswer.Pro) { await next(); return; }
        context.Result = Refuse(context.HttpContext.Request, feature, answer, await licence.WhyNotAsync(context.HttpContext.RequestAborted));
    }

    /// What the licence says for the refusal's words (the registered <see cref="IProLicence"/>; none registered = not Pro).
    public static async Task<LicenceAnswer> AnswerAsync(HttpRequest request, CancellationToken ct) =>
        request.HttpContext.RequestServices.GetService(typeof(IProLicence)) is IProLicence l ? await l.AnswerAsync(ct) : LicenceAnswer.NotPro;

    private static ContentResult NotRead(HttpRequest request)
    {
        request.HttpContext.Response.Headers.RetryAfter = "60";
        var html = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\" /><title>Try again in a minute</title>"
                 + "<link rel=\"stylesheet\" href=\"/css/site.css\" /></head><body><main id=\"main\"><h1>Try again in a minute</h1>"
                 + $"<div class=\"notice warn\" role=\"alert\" data-licence-not-read=\"true\">{WebUtility.HtmlEncode(ProFeatures.NotReadText)}</div>"
                 + "<p><a href=\"/\">Back to your start page</a></p></main></body></html>";
        return new ContentResult { StatusCode = StatusCodes.Status503ServiceUnavailable, ContentType = "text/html; charset=utf-8", Content = html };
    }

    public static IActionResult Refuse(HttpRequest request, string feature, LicenceAnswer answer, string? why = null)
    {
        if (answer == LicenceAnswer.Unknown)
        {
            if (!request.Headers.Accept.ToString().Contains("application/json", StringComparison.OrdinalIgnoreCase)) return NotRead(request);
            request.HttpContext.Response.Headers.RetryAfter = "60";
            return new JsonResult(new { ok = false, retry = true, feature, message = ProFeatures.NotReadText }) { StatusCode = StatusCodes.Status503ServiceUnavailable };
        }
        if (HttpMethods.IsGet(request.Method) || HttpMethods.IsHead(request.Method)) return new RedirectResult(ProFeatures.ProOnlyUrl(feature));
        var message = ProFeatures.RefusalText(feature, why);
        if (request.Headers.Accept.ToString().Contains("application/json", StringComparison.OrdinalIgnoreCase))
            return new JsonResult(new { ok = false, pro = true, feature, message }) { StatusCode = StatusCodes.Status403Forbidden };
        var html = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\" /><title>Part of SecurityInsight Pro</title>"
                 + "<link rel=\"stylesheet\" href=\"/css/site.css\" /></head><body><main id=\"main\"><h1>Part of SecurityInsight Pro</h1>"
                 + $"<div class=\"notice warn\" role=\"alert\" data-pro-refused=\"{WebUtility.HtmlEncode(feature)}\">{WebUtility.HtmlEncode(message)}</div>"
                 + "<p><a href=\"/\">Back to your start page</a></p></main></body></html>";
        return new ContentResult { StatusCode = StatusCodes.Status403Forbidden, ContentType = "text/html; charset=utf-8", Content = html };
    }
}
