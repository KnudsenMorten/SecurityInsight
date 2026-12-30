using System.Diagnostics;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

// the library marks its outer call pipeline (ResultOrAlternate) as open to change; the version is pinned (packages.lock.json), and only
// there can a call be seen that the check of the right refuses
#pragma warning disable MCPEXP002

namespace SI.Management.Mcp;

/// <summary>
/// L7 AUDIT (framework API-MCP-SECURE-DESIGN-1 L7: "FULL audit of every call tied to the real person (who / what / when)"):
/// EVERY tool call writes ONE structured line, "mcp.tool.call {json}", to the server's log -- the Container Apps console log,
/// which the install's environment sends to its Log Analytics workspace (ContainerAppConsoleLogs). No new right, no new table
/// (coordinator 2026-12-12: the log line, not cfg.AuditEvent). The SQL audit leaves the MCP identity's own read traffic out
/// (SECURITY-BASELINE-1 point 5), so this line is the record of who asked what.
/// <para>THE LINE: event, utc, the caller's object id, user principal name and tenant (from the validated token), the tool,
/// the outcome (ok | error | refused | failed), the duration in ms, the argument NAMES and a SHA-256 of the arguments --
/// NEVER an argument value (it may carry estate names a prompt put there) and never a result.</para>
/// </summary>
public static class McpCallAudit
{
    public const string EventName = "mcp.tool.call";
    public const string LoggerCategory = "SI.Mcp.Audit";

    public static string? Claim(ClaimsPrincipal? user, params string[] types)
    {
        if (user is null) return null;
        foreach (var t in types)
            if (user.FindFirst(t)?.Value is { Length: > 0 } v) return v;
        return null;
    }

    /// PURE. The SHA-256 (hex, lower case) of the arguments as the caller sent them; "" when there are none.
    public static string ArgumentsHash(IDictionary<string, JsonElement>? args)
    {
        if (args is null || args.Count == 0) return "";
        var json = JsonSerializer.Serialize(args.OrderBy(k => k.Key, StringComparer.Ordinal).ToDictionary(k => k.Key, k => k.Value));
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(json))).ToLowerInvariant();
    }

    /// PURE. The one audit line.
    public static string Line(ClaimsPrincipal? user, string? tool, IDictionary<string, JsonElement>? args, string outcome, long durationMs, DateTimeOffset utc) =>
        EventName + " " + JsonSerializer.Serialize(new
        {
            @event = EventName,
            utc = utc.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", System.Globalization.CultureInfo.InvariantCulture),
            oid = Claim(user, "oid", McpCallerRule.OidClaimLong) ?? "",
            upn = Claim(user, "preferred_username", "upn", ClaimTypes.Upn, "unique_name") ?? "",
            tid = Claim(user, "tid", "http://schemas.microsoft.com/identity/claims/tenantid") ?? "",
            tool = tool ?? "",
            outcome,
            durationMs,
            argumentNames = (args?.Keys ?? Enumerable.Empty<string>()).OrderBy(k => k, StringComparer.Ordinal).ToArray(),
            argumentsSha256 = ArgumentsHash(args),
        });

    /// The refusal of the MCP library's own check of the right on a tool ([Authorize]): it has no exception type or code of its own.
    private const string Forbidden = "Access forbidden";
    private static bool IsRefusal(Exception ex) => ex is UnauthorizedAccessException || ex.GetType().Name.Contains("Authoriz", StringComparison.Ordinal)
        || (ex is McpProtocolException && ex.Message.StartsWith(Forbidden, StringComparison.Ordinal));

    /// Runs one tool call (-next) and writes its line through -write, whatever the outcome; an exception is written as
    /// refused (an authorization refusal) or failed, then thrown on unchanged.
    public static async ValueTask<CallToolResult> RunAsync(ClaimsPrincipal? user, string? tool, IDictionary<string, JsonElement>? args,
        Func<ValueTask<CallToolResult>> next, Action<string> write, TimeProvider? clock = null) =>
        (await RunAnyAsync(user, tool, args, async () => new ResultOrAlternate<CallToolResult>(await next()), write, clock)).Result!;

    /// The same for the pipeline that carries the check of the right (a call may there be answered with another kind of result).
    public static async ValueTask<ResultOrAlternate<CallToolResult>> RunAnyAsync(ClaimsPrincipal? user, string? tool, IDictionary<string, JsonElement>? args,
        Func<ValueTask<ResultOrAlternate<CallToolResult>>> next, Action<string> write, TimeProvider? clock = null)
    {
        clock ??= TimeProvider.System;
        var started = Stopwatch.GetTimestamp();
        var outcome = "failed";
        try
        {
            var result = await next();
            outcome = !result.IsAlternate && result.Result?.IsError == true ? "error" : "ok";
            return result;
        }
        catch (Exception ex) when (IsRefusal(ex))
        {
            outcome = "refused";
            throw;
        }
        finally
        {
            var ms = (long)Stopwatch.GetElapsedTime(started).TotalMilliseconds;
            try { write(Line(user, tool, args, outcome, ms, clock.GetUtcNow())); } catch { /* the audit line never breaks the call */ }
        }
    }

    /// The call-tool filter Program.cs puts outermost: every tool call goes through RunAsync, also one the check of the right refuses.
    public static McpRequestInvocationFilter<CallToolRequestParams, ResultOrAlternate<CallToolResult>> Filter() => async (context, next, ct) =>
    {
        var services = context.Services;
        var log = services?.GetService(typeof(ILoggerFactory)) is ILoggerFactory f ? f.CreateLogger(LoggerCategory) : null;
        var user = context.User ?? (services?.GetService(typeof(IHttpContextAccessor)) as IHttpContextAccessor)?.HttpContext?.User;
        void Write(string line) => log?.LogInformation("{AuditLine}", line);
        // no role in this install, or one this server does not answer: refused here, with the reason, and written as refused.
        // An access list that could not be read says nothing about the person: that call failed
        var who = await McpCallerRule.OfAsync(services, user, ct);
        if (!who.Allowed)
        {
            var refusal = new CallToolResult { IsError = true, Content = [new TextContentBlock { Text = who.Why }] };
            try { Write(Line(user, context.Params?.Name, context.Params?.Arguments, who.Why == McpCallerRule.TableUnreadable ? "failed" : "refused", 0, DateTimeOffset.UtcNow)); } catch { /* the audit line never breaks the call */ }
            return new ResultOrAlternate<CallToolResult>(refusal);
        }
        return await RunAnyAsync(user, context.Params?.Name, context.Params?.Arguments, () => next(context, ct), Write);
    };
}
