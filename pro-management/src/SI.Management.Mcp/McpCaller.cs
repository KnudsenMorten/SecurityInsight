using System.Security.Claims;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using SI.Management.Core;

namespace SI.Management.Mcp;

/// One row of this install's access table (cfg.AccessAssignment) as the MCP server reads it.
public sealed record McpAccessRow(string PrincipalId, string PrincipalType, string Role);

/// Whether this caller is answered, as whom (<see cref="ToolCaller"/>), and why not.
public sealed record McpCallerDecision(bool Allowed, ToolCaller? Caller, string Why)
{
    public static McpCallerDecision No(string why) => new(false, null, why);
}

/// <summary>
/// WHO MAY USE THIS INSTALL'S MCP SERVER, decided the way the web app decides (#765 "SI decides"): this install's own access
/// table (cfg.AccessAssignment, Admin &gt; Access) must give the person a role -- by their object id, or a group in their token.
/// An app role in Entra is neither needed nor enough: a person added only on the Access page is answered, a person removed or
/// lowered there is removed or lowered here too, and a role given for ANOTHER install of the same tenant (every install shares
/// the one app registration) opens nothing here, because that install's people are not in this install's table.
/// <list type="bullet">
/// <item>Reader: the read tools; Admin / SuperAdmin: also settings_read (<see cref="SettingsReaderHandler"/>).</item>
/// <item>Delegated (limited to scopes, "portal only"): refused here -- the MCP server does not apply scopes.</item>
/// <item>No row, an unreadable table, no object id: refused (fail closed).</item>
/// <item>PERSON-ONLY (framework SECURE-WEB-1 (3), the group standard, superseding APIDOC-1's read-only allowance): an
/// APPLICATION's token (idtyp = app, or no delegated scope with a calling application) is refused, whatever app role it
/// holds; a person's token must carry the dedicated delegated scope mcp.access in scp (a token for another scope of the
/// app, e.g. the web app's user_impersonation, is refused).</item>
/// </list>
/// PURE (<see cref="Decide"/>); <see cref="McpCallerResolver"/> reads the table.
/// </summary>
public static class McpCallerRule
{
    /// A plain SELECT (the MCP server's reader runs reads only); a database without the table fails the read = refused.
    public const string AccessSql = "SELECT PrincipalId, PrincipalType, Role FROM cfg.AccessAssignment;";

    public const string ScopeClaimLong = "http://schemas.microsoft.com/identity/claims/scope";
    public const string OidClaimLong = "http://schemas.microsoft.com/identity/claims/objectidentifier";

    public const string NotListed = "This SecurityInsight installation gives you no role: ask a SuperAdmin to add you on Admin > Access (the MCP server answers the people this installation lists).";
    public const string DelegatedRefused = "Your SecurityInsight role (Delegated) is limited to its scopes in the web app; the MCP server answers Reader and up.";
    public const string TableUnreadable = "This installation's access list could not be read, so nothing was answered. Try again shortly.";
    public const string AppRefused = "The SecurityInsight MCP server answers people only: sign in as yourself through your MCP client (an application's token is refused).";
    public const string ScopeMissing = "This token was not issued for the SecurityInsight MCP server: your MCP client must ask for the scope api://<client id>/mcp.access.";

    /// The dedicated delegated scope of the MCP server (framework SECURE-WEB-1 (3)).
    public const string McpScope = McpDiscovery.ScopeName;

    /// The delegated scopes in the token (scp, space-separated; both claim forms).
    public static IReadOnlyList<string> Scopes(ClaimsPrincipal user) =>
        user.FindAll("scp").Concat(user.FindAll(ScopeClaimLong))
            .SelectMany(c => c.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)).Distinct(StringComparer.Ordinal).ToList();

    /// The token carries mcp.access (exact, case-sensitive as Entra issues it).
    public static bool HasMcpScope(ClaimsPrincipal user) => Scopes(user).Contains(McpScope, StringComparer.Ordinal);

    /// The endpoint policy's check: a person's delegated access token for mcp.access -- never an application, never an ID token.
    public static bool IsPersonMcpToken(ClaimsPrincipal user) =>
        user.Identity?.IsAuthenticated == true && !IsAppOnly(user) && !IsIdTokenShaped(user) && HasMcpScope(user);

    public static int Rank(string? role) => (role ?? "").Trim().ToLowerInvariant() switch
    {
        "reader" or "viewer" => 1,
        "delegated" => 2,
        "admin" => 3,
        "superadmin" => 4,
        _ => 0,
    };


    /// A delegated access token: it carries the scope it was issued for (scp).
    public static bool HasScope(ClaimsPrincipal user) => user.FindFirst("scp") is not null || user.FindFirst(ScopeClaimLong) is not null;

    /// The application a token was issued to (azp in a v2 access token, appid in a v1 one) -- an ID token names none.
    public static bool NamesClientApp(ClaimsPrincipal user) =>
        !string.IsNullOrWhiteSpace(user.FindFirst("azp")?.Value) || !string.IsNullOrWhiteSpace(user.FindFirst("appid")?.Value);

    /// An app-only token: Entra's idtyp = app, or no delegated scope (scp) AND the calling application named (azp / appid).
    public static bool IsAppOnly(ClaimsPrincipal user) =>
        string.Equals(user.FindFirst("idtyp")?.Value, "app", StringComparison.OrdinalIgnoreCase)
        || (!HasScope(user) && NamesClientApp(user));

    /// #999: a person's ID token for the sign-in application (the web app and the MCP share it: its audience, its issuer
    /// and its app roles all match) -- no scope, and no calling application. It proves a sign-in to the web app, it is not an
    /// access token for this server: refused, whatever role it carries.
    /// SECURITY-BASELINE-1 v2 point 2: a token that carries a nonce is an ID token too, whatever else it carries.
    public static bool IsIdTokenShaped(ClaimsPrincipal user) =>
        !string.IsNullOrWhiteSpace(user.FindFirst("nonce")?.Value)
        || (!string.Equals(user.FindFirst("idtyp")?.Value, "app", StringComparison.OrdinalIgnoreCase) && !HasScope(user) && !NamesClientApp(user));

    public const string IdTokenRefused = "This is a sign-in (ID) token, not an access token for the SecurityInsight MCP server: sign in through your MCP client, which asks for an access token.";

    public static string? ObjectId(ClaimsPrincipal user) => user.FindFirst("oid")?.Value ?? user.FindFirst(OidClaimLong)?.Value;

    public static IReadOnlyList<string> Groups(ClaimsPrincipal user) =>
        user.FindAll("groups").Select(c => c.Value.Trim()).Where(v => v.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    /// The key a caller's limits are kept under: the object id, else the calling application, else "unknown".
    public static string PartitionKey(ClaimsPrincipal? user) =>
        user is null ? "unknown" : ObjectId(user) ?? user.FindFirst("azp")?.Value ?? user.FindFirst("appid")?.Value ?? "unknown";

    /// The caller of one request, as this install's access table knows them.
    internal static async Task<McpCallerDecision> OfAsync(IServiceProvider? services, ClaimsPrincipal? user, CancellationToken ct) =>
        services?.GetService(typeof(McpCallerResolver)) is McpCallerResolver callers
            ? await callers.ResolveAsync(user ?? new ClaimsPrincipal(), ct).ConfigureAwait(false) : McpCallerDecision.No(TableUnreadable);

    /// The list-tools filter Program.cs puts outermost: only a caller this server answers reads the list; the refusal says why.
    public static McpRequestFilter<ListToolsRequestParams, ListToolsResult> ListFilter() => next => async (context, ct) =>
    {
        var user = context.User ?? (context.Services?.GetService(typeof(IHttpContextAccessor)) as IHttpContextAccessor)?.HttpContext?.User;
        var who = await OfAsync(context.Services, user, ct).ConfigureAwait(false);
        if (!who.Allowed) throw new McpProtocolException(who.Why, McpErrorCode.InvalidRequest);
        return await next(context, ct).ConfigureAwait(false);
    };

    /// PURE. <paramref name="rows"/> null = the table could not be read.
    public static McpCallerDecision Decide(ClaimsPrincipal user, IReadOnlyList<McpAccessRow>? rows)
    {
        if (user.Identity?.IsAuthenticated != true) return McpCallerDecision.No("not signed in");

        if (IsIdTokenShaped(user)) return McpCallerDecision.No(IdTokenRefused);
        if (IsAppOnly(user)) return McpCallerDecision.No(AppRefused);
        if (!HasMcpScope(user)) return McpCallerDecision.No(ScopeMissing);
        if (rows is null) return McpCallerDecision.No(TableUnreadable);
        var oid = ObjectId(user);
        if (string.IsNullOrWhiteSpace(oid)) return McpCallerDecision.No(NotListed);
        var groups = Groups(user);
        var rank = rows.Where(r => string.Equals(r.PrincipalType, "Group", StringComparison.OrdinalIgnoreCase)
                ? groups.Contains(r.PrincipalId.Trim(), StringComparer.OrdinalIgnoreCase)
                : string.Equals(r.PrincipalId.Trim(), oid.Trim(), StringComparison.OrdinalIgnoreCase))
            .Select(r => Rank(r.Role)).DefaultIfEmpty(0).Max();
        if (rank == 0) return McpCallerDecision.No(NotListed);
        if (rank == 2) return McpCallerDecision.No(DelegatedRefused);
        return new(true, ToolCaller.Unscoped(isAdmin: rank >= 3), rank >= 3 ? "listed: Admin" : "listed: Reader");
    }
}

/// The settings tool is for who is Admin or SuperAdmin in THIS install's access table -- the same decision every tool call
/// takes, asked before the tool is listed or run. No row, a lower role, an unreadable table = not theirs.
public sealed class SettingsReaderRequirement : Microsoft.AspNetCore.Authorization.IAuthorizationRequirement { }

public sealed class SettingsReaderHandler(McpCallerResolver callers) : Microsoft.AspNetCore.Authorization.AuthorizationHandler<SettingsReaderRequirement>
{
    protected override async Task HandleRequirementAsync(Microsoft.AspNetCore.Authorization.AuthorizationHandlerContext context, SettingsReaderRequirement requirement)
    {
        if ((await callers.ResolveAsync(context.User, CancellationToken.None).ConfigureAwait(false)).Caller is { IsAdmin: true }) context.Succeed(requirement);
    }
}

/// Reads this install's access table for <see cref="McpCallerRule.Decide"/> (kept for 15 seconds; never throws: a table that
/// cannot be read refuses every person).
public sealed class McpCallerResolver(ISqlReader sql, TimeProvider? clock = null)
{
    public static readonly TimeSpan Keep = TimeSpan.FromSeconds(15);
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private (IReadOnlyList<McpAccessRow>? Rows, DateTimeOffset At)? _known;
    private readonly object _lock = new();

    public async Task<McpCallerDecision> ResolveAsync(ClaimsPrincipal user, CancellationToken ct)
    {
        // an application and an ID token (both refused) never need the table (and must not wait on it)
        if (McpCallerRule.IsAppOnly(user) || McpCallerRule.IsIdTokenShaped(user)) return McpCallerRule.Decide(user, Array.Empty<McpAccessRow>());
        return McpCallerRule.Decide(user, await RowsAsync(ct).ConfigureAwait(false));
    }

    private async Task<IReadOnlyList<McpAccessRow>?> RowsAsync(CancellationToken ct)
    {
        var now = _clock.GetUtcNow();
        lock (_lock) { if (_known is { } k && now - k.At < Keep) return k.Rows; }
        IReadOnlyList<McpAccessRow>? rows;
        try
        {
            rows = (await sql.QueryAsync(McpCallerRule.AccessSql, new Dictionary<string, object?>(), ct).ConfigureAwait(false))
                .Select(r => new McpAccessRow(Cell.Str(r, "PrincipalId") ?? "", Cell.Str(r, "PrincipalType") ?? "", Cell.Str(r, "Role") ?? ""))
                .Where(r => r.PrincipalId.Length > 0).ToList();
        }
        catch (OperationCanceledException) { throw; }
        catch { rows = null; }   // fail closed: no person is answered while the table cannot be read
        lock (_lock) { _known = (rows, now); }
        return rows;
    }
}
