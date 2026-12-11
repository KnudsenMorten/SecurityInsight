using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SI.Management.Web.Auth;

namespace SI.Management.Web.Pages.Admin;

/// <summary>
/// #1658 (framework WIZARD-1, owner 2026-12-10: "where is the dropdown so i can select a person everywhere in the gui"): the
/// person picker's search for EVERY field that takes a person or a mail address (wwwroot/js/app/access-picker.js
/// initPersonPick). The same answer as Admin &gt; Access's picker (id, type, name, mail, guest, disabled) from the same
/// source (SecurityInsight's own names, PEOPLE-SEARCH-1) -- Admin and up, like the Settings it serves (the Admin folder's
/// policy, checked again here). Names not there or not readable = HTTP 503 "directory-unavailable", never "nobody found".
/// </summary>
public sealed class PeopleSearchModel(IDirectoryNames names) : PageModel
{
    public async Task<IActionResult> OnGetAsync(string? q, CancellationToken ct)
    {
        if (!User.IsAdmin()) return Forbid();
        if (!names.CanSearch) return AccessModel.DirectoryUnavailable("SecurityInsight's names are not available");
        var a = await names.PeopleSearchAsync(q ?? "", ct);
        return a.Unavailable is { } why ? AccessModel.DirectoryUnavailable(why) : new JsonResult(AccessModel.PickerJson(a.Found));
    }
}
