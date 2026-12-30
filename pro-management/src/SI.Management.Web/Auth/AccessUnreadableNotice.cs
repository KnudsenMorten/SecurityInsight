using System.Text.Encodings.Web;
using System.Text.Json;
using SI.Management.Web.Updating;

namespace SI.Management.Web.Auth;

/// <summary>
/// Somebody pressed a button while who has access could not be read, so nobody has a role and the request is refused before its
/// handler runs. The answer says at once that nothing was changed. Without it the person was sent on to the no-access page, which
/// reads the table again on the way (every try waits for the database) and says nothing about what they were saving.
/// Opening a page is not answered here: that goes to Pages/NoAccess, as before.
/// </summary>
public static class AccessUnreadableNotice
{
    public const string DatabaseAwayTitle = "The database cannot be reached right now";
    public const string UnreadableTitle = "Who has access could not be read";
    public const string DatabaseAwayLine = "SecurityInsight cannot reach its database right now, so it could not check your access.";
    public const string UnreadableLine = "SecurityInsight could not read who has access just now, so it could not check your access.";
    public const string NothingChangedLine = "Nothing was changed: what you were saving was not saved. Your own access is not changed.";
    public const string WhatToDoLine = "Wait a minute, open the page again and save again. If it stays like this, tell the people who run SecurityInsight in your organisation.";

    /// Whether this refused request is one to answer here: it would have changed something, and the access table could not be read.
    public static bool Applies(HttpContext ctx) =>
        !HttpMethods.IsGet(ctx.Request.Method) && !HttpMethods.IsHead(ctx.Request.Method) && AccessClaims.IsUnreadable(ctx.User);

    public static async Task WriteAsync(HttpContext ctx)
    {
        var away = AccessClaims.IsDatabaseAway(ctx.User);
        var (title, line) = away ? (DatabaseAwayTitle, DatabaseAwayLine) : (UnreadableTitle, UnreadableLine);
        var res = ctx.Response;
        UpdateWindowNotice.ClearKeepingSecurityHeaders(res);
        res.StatusCode = StatusCodes.Status503ServiceUnavailable;
        res.Headers.CacheControl = "no-store";
        if (!UpdateWindowNotice.WantsPage(ctx.Request))
        {
            res.ContentType = "application/json; charset=utf-8";
            await res.WriteAsync(JsonSerializer.Serialize(new { status = "error", message = line + " " + NothingChangedLine }));
            return;
        }
        var enc = HtmlEncoder.Default;
        var b = enc.Encode((ctx.Request.PathBase.Value ?? "").TrimEnd('/'));
        // the page the button stands on, without the name of the button; never another site
        var path = ctx.Request.Path.ToUriComponent();
        var back = path is { Length: > 0 } && path[0] == '/' && !path.StartsWith("//", StringComparison.Ordinal) ? path : "/";
        res.ContentType = "text/html; charset=utf-8";
        await res.WriteAsync("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            + "<meta name=\"color-scheme\" content=\"light dark\"><meta name=\"robots\" content=\"noindex\"><title>" + title + " - SecurityInsight</title>"
            + $"<link rel=\"stylesheet\" href=\"{b}/css/site.css\"><link rel=\"stylesheet\" href=\"{b}/css/app.css\"></head>"
            + $"<body><main class=\"container\"><h1>{title}</h1><div class=\"notice error\" role=\"alert\" data-not-saved><p>{line}</p><p>{NothingChangedLine}</p><p>{WhatToDoLine}</p></div>"
            + $"<p><a href=\"{b}{enc.Encode(back)}\">Open the page again</a></p></main></body></html>\n");
    }
}
