using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace SI.Management.Web.Pages;

/// The page for an address or id that does not exist (Navigation/NotFoundPage.cs) -- always with status 404, and with the same
/// words for something that never existed, is gone or may not be seen.
public sealed class NotFoundModel : PageModel
{
    public IActionResult OnGet()
    {
        Response.StatusCode = StatusCodes.Status404NotFound;
        Response.Headers.CacheControl = "no-store";
        return Page();
    }
}
