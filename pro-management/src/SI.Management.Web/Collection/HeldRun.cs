using Microsoft.AspNetCore.Html;
using SI.Management.Core.ProData;
using SI.Management.Web.Auth;
using SI.Management.Web.Navigation;

namespace SI.Management.Web.Collection;

/// <summary>
/// THE FIRST RUN WAS HELD BACK: no run was ever published, because the check at the end of the last run did not accept it. Then
/// "it appears after the next data sync" is not true: the same run is held back again until its cause is gone. Every place that
/// waits for the figures asks <see cref="Or"/>, so all of them say the same: what is held back, why, and what an administrator can
/// do. With an earlier complete run on the pages, or while a run is going, nothing changes. This only words what the check
/// decided; it never shows what was held back.
/// </summary>
public static class HeldRun
{
    /// The page with the reports of the run and why each one was not accepted (every reader may open it).
    public const string Href = "/Admin/RunHealth/Reports";
    public const string LinkText = "Open Run health > Reports";
    public const string Lead = "Held back, so not shown: ";
    /// For one figure in a list, where the page says the rest once.
    public const string Short = "Held back by the check of the last run.";
    private const string Key = "si:held-run";

    /// PURE. No run was ever published, the last whole run was refused, and none is going now.
    public static bool Is(PublishedRunState s) => !s.Unread && !s.Running && s.PublishedAt is null && s.RefusedAt is not null;

    /// PURE. The check's own reason in words for a person (it is written for the log). What it does not know is said in general.
    public static string Why(string? reason)
    {
        var r = reason ?? "";
        bool Has(params string[] parts) => parts.Any(p => r.Contains(p, StringComparison.OrdinalIgnoreCase));
        return Has("fell back to an earlier result") ? "one or more reports could not be read completely"
            : Has("did not succeed", "did not run in this run", "the run ended", "did not finish", "did not build") ? "a step of the run did not finish"
            : Has("no Risk Analysis collection", "is not complete", "is empty", "not loaded completely", "not written", "wrote no") ? "the results of the run are not complete"
            : "the run did not pass the check at its end";
    }

    /// PURE. The whole sentence: what, why, what to do.
    public static string Text(PublishedRunState s) =>
        Lead + "the main figures of the last run, because " + Why(s.RefusedWhy) + ". They are shown from a complete run only, and there is no earlier one. "
        + "What an administrator can do: open " + NavModel.PathOf("/Admin/RunHealth") + " > Reports and see which report was not accepted and why (a step that did not finish stands on "
        + NavModel.PathOf("/Admin/Jobs") + "). Solve that, then start a new run.";

    /// Read once per page request, before its handler (<see cref="SI.Management.Web.Pages.FoundPageFilter"/>). <paramref name="mayOpen"/>:
    /// the page behind the link opens for this person; one whose view is limited to departments gets the sentence without the link.
    public static async Task KeepAsync(HttpContext http, PublishedRunState s, Func<Task<bool>> mayOpen)
    {
        http.Items[Key] = Is(s) ? Text(s) : null;
        http.Items[Key + ":link"] = Is(s) && await mayOpen();
    }

    /// The sentence for the request going on, null = nothing is held back (or no page is asked for).
    public static string? Now => ReportAgeView.Current?.Items[Key] as string;

    /// The text of a place that waits for its figures: <paramref name="waiting"/>, or that they are held back.
    public static string Or(string waiting) => Now ?? waiting;
    /// The same for one figure in a list.
    public static string OrShort(string waiting) => Now is null ? waiting : Short;

    /// A text as it stands on a page: with the link to the reason when it says that the figures are held back and this person may open that page.
    public static IHtmlContent Show(string? text)
    {
        var html = new HtmlContentBuilder().Append(text ?? "");
        if (text?.Contains(Lead, StringComparison.Ordinal) == true && ReportAgeView.Current is { } http && http.Items[Key + ":link"] is true)
            html.AppendHtml(" <a href=\"" + Href + "\" data-held-run-link>").Append(LinkText).AppendHtml("</a>");
        return html;
    }
}
