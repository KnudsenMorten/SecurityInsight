using System.Security.Claims;
using SI.Management.Web.Auth;

namespace SI.Management.Web.Pages;

/// <summary>
/// #1658: the person picker's two attributes on a field (data-person-pick = what the pick writes, data-search-url) -- for
/// an Admin and up only: the search is theirs (opening the directory search to more roles is a new right, the owner's). For
/// anyone else both are null: Razor writes a data-* attribute even then, EMPTY (data-search-url=""), and the scripts
/// start the picker only on a non-empty search address -- the field stays the plain field it was.
/// </summary>
public static class PersonPick
{
    public const string SearchUrl = "/Admin/PeopleSearch";
    /// The text settings that hold ONE mail address (a person or a mailbox) -- the mail LISTS are the catalog's
    /// itemFormat "email" (CatalogSetting.IsMailList).
    public static readonly IReadOnlySet<string> MailSettings = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        { "SI_LicenseRequest_ContactEmail", "SI_Mail_From", "SI_Mail_ProbeMailbox" };
    public static string? Url(ClaimsPrincipal? user) => user?.IsAdmin() == true ? SearchUrl : null;
    /// "mail" (the field takes the person's mail) or "name" (the field takes the name; other fields via data-fill-*).
    public static string? Mode(ClaimsPrincipal? user, string mode = "mail") => user?.IsAdmin() == true ? mode : null;
}
