using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Options;
using SI.Management.Core;
using SI.Management.Web.Auth;
using SI.Management.Web.Data;

namespace SI.Management.Web.Pages;

/// <summary>
/// #765 (owner 2026-10-19, "SI decides"): a person of the directory who signed in but has no role in SecurityInsight gets
/// this page and nothing else -- "You have no access to SecurityInsight yet", and the SuperAdmins who can give them one.
/// It shows no data: only the names (and mail) of the SuperAdmins on the Access page. Anyone with access goes to their
/// start page instead. While the access table can't be read it says that (AccessClaims.Unreadable): what to repair for a person
/// with SuperAdmin in Entra, "a disturbance" for everybody else.
/// </summary>
public sealed class NoAccessModel(IAccessStore access, IOptions<EstateOptions> estate, ILogger<NoAccessModel> log) : PageModel
{
    public IReadOnlyList<(string Name, string? Mail)> SuperAdmins { get; private set; } = Array.Empty<(string, string?)>();

    /// #995: a guest is never matched by an entry that names them by e-mail address only -- the page says so.
    public bool Guest => SI.Management.Web.Departments.MailOnlyMatch.IsGuest(User);

    public bool Unreadable => AccessClaims.IsUnreadable(User);
    /// It can't be read because this web app was never told which database is its own: waiting does not help, the setup does.
    public bool NoDatabase => Unreadable && !AzureSqlExecutor.IsConfigured(estate.Value);
    public bool UnreadableForSuperAdmin => AccessClaims.IsUnreadableForSuperAdmin(User);
    /// A group this person may be in could not be read, so it gave them nothing: the page says that, not "nobody gave you a role".
    public bool GroupsUnread => AccessClaims.IsGroupsUnread(User);

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (AnyAccessHandler.HasRole(User)) return LocalRedirect("~/");
        if (Unreadable) return Page();
        try
        {
            SuperAdmins = (await access.ListAsync(ct))
                .Where(a => a.Role == SiRole.SuperAdmin && a.PrincipalType == AccessAssignment.User)
                .OrderBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase)
                .Select(a => (a.DisplayName, MailForward.IsAddress(a.AccountMail) ? a.AccountMail : null))
                .Take(10).ToList();
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { log.LogWarning(ex, "the SuperAdmins could not be read for the no-access page"); }
        return Page();
    }
}
