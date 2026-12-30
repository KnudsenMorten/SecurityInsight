using SI.Management.Web.Auth;

namespace SI.Management.Web.Navigation;

/// <summary>
/// An address or id that does not exist, opened in a browser by a signed-in person: the product's own page (Pages/NotFound --
/// the menu, one sentence, a way back) in place of the browser's empty one. The status stays 404. Only an EMPTY 404 of a page
/// address is answered this way: a page that says itself what is gone, a programmatic read, a file, /healthz, /about, the
/// sign-in's own addresses and the magic links answer as they always did. It runs after the sign-in and the policies have
/// decided, and says the same whether a thing never existed, is gone or may not be seen by this person.
/// </summary>
public static class NotFoundPage
{
    public const string Path = "/NotFound";
    private const string Ran = "si.not-found-page";

    /// Addresses that are no page: the probe, the build answer, the sign-in and the links that sign somebody in.
    private static readonly string[] NoPage = ["/healthz", "/about", "/signout", "/signin-oidc", "/signout-callback-oidc", "/.auth", "/MagicLink", "/MagicLinkRequest"];

    /// PURE. Did a browser ask for a page (typed, clicked or a form that was sent), and not a script, a file or an answer for a program?
    public static bool IsPageRequest(HttpRequest r)
    {
        if (!r.Headers.Accept.ToString().Contains("text/html", StringComparison.OrdinalIgnoreCase)) return false;
        // the page's own scripts ask for parts of a page with the same Accept; a browser marks a navigation
        var mode = r.Headers["Sec-Fetch-Mode"].ToString();
        if (mode.Length > 0 && !mode.Equals("navigate", StringComparison.OrdinalIgnoreCase)) return false;
        return !NoPage.Any(p => r.Path.StartsWithSegments(p, StringComparison.OrdinalIgnoreCase));
    }

    private static bool Applies(HttpContext ctx)
    {
        var res = ctx.Response;
        if (res.StatusCode != StatusCodes.Status404NotFound || res.HasStarted || res.ContentLength is > 0 || !string.IsNullOrEmpty(res.ContentType)) return false;
        if (ctx.Items.ContainsKey(Ran) || ctx.User.Identity?.IsAuthenticated != true) return false;
        // a link session has no menu and no other page to go back to
        if (LinkArea.IsLinkArea(ctx) || LinkArea.IsLinkPrincipal(ctx.User)) return false;
        // a file that is not there (/js/x.js) is no page
        if (ctx.GetEndpoint() is null && System.IO.Path.HasExtension(ctx.Request.Path.Value)) return false;
        return IsPageRequest(ctx.Request);
    }

    /// Before routing: the not-found page goes through the same sign-in and policies as every page.
    public static async Task Middleware(HttpContext ctx, Func<Task> next)
    {
        await next();
        if (!Applies(ctx)) return;
        ctx.Items[Ran] = true;
        var (path, query, method) = (ctx.Request.Path, ctx.Request.QueryString, ctx.Request.Method);
        ctx.Request.Path = Path;
        ctx.Request.QueryString = QueryString.Empty;
        if (!HttpMethods.IsHead(method)) ctx.Request.Method = HttpMethods.Get;
        ctx.SetEndpoint(null);
        ctx.Request.RouteValues.Clear();
        try { await next(); }
        finally { (ctx.Request.Path, ctx.Request.QueryString, ctx.Request.Method) = (path, query, method); }
    }
}
