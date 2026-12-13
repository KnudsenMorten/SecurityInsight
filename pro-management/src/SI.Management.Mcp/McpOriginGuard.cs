namespace SI.Management.Mcp;

/// <summary>
/// L2 TRANSPORT (framework API-MCP-SECURE-DESIGN-1 L2 + MCP rule 5): the Streamable-HTTP MCP endpoint validates the browser
/// Origin header (the DNS-rebinding defence) and is bound to the host names this server is expected to answer on.
/// <para>THE EXPECTED HOSTS: the names Azure Container Apps gives this app (CONTAINER_APP_HOSTNAME; CONTAINER_APP_NAME on its
/// own, which the apps of the same environment use; CONTAINER_APP_NAME.CONTAINER_APP_ENV_DNS_SUFFIX and its ".internal." form),
/// the host of "Mcp:PublicBaseUrl", the names in "Mcp:AllowedHosts" (comma- or semicolon-separated, for a custom domain), and
/// this machine (localhost / 127.0.0.1 / [::1]: a local run, the tests). Ports are ignored.</para>
/// <para>THE RULE, for /mcp only (the health probe and the RFC 9728 discovery document are not touched):
/// a Host outside the expected names = 421 Misdirected Request; an Origin header that is present and is "null", unreadable or
/// names a host outside the expected names = 403. NO Origin header = allowed (an MCP client that is not a browser sends none;
/// a browser always sends one on the POST the transport uses).</para>
/// PURE (<see cref="Decide"/>) apart from reading the environment once at start.
/// </summary>
public sealed class McpOriginGuard
{
    public const int MisdirectedStatus = 421;
    public const string HostRefusedText = "This SecurityInsight MCP server does not answer on this host name.";
    public const string OriginRefusedText = "This SecurityInsight MCP server does not accept calls from a web page on another site.";

    private readonly HashSet<string> _hosts;

    public McpOriginGuard(IEnumerable<string?> expectedHosts)
    {
        _hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "localhost", "127.0.0.1", "::1" };
        foreach (var h in expectedHosts)
        {
            var n = NormaliseHost(h);
            if (n is not null) _hosts.Add(n);
        }
    }

    public IReadOnlyCollection<string> ExpectedHosts => _hosts;

    /// The expected names from the configuration and the Container Apps environment variables (-env: the seam for tests).
    public static McpOriginGuard FromConfiguration(IConfiguration cfg, Func<string, string?>? env = null)
    {
        env ??= Environment.GetEnvironmentVariable;
        var names = new List<string?>();
        var app = env("CONTAINER_APP_NAME")?.Trim();
        var suffix = env("CONTAINER_APP_ENV_DNS_SUFFIX")?.Trim().Trim('.');
        names.Add(env("CONTAINER_APP_HOSTNAME"));
        if (!string.IsNullOrEmpty(app))
        {
            names.Add(app);
            if (!string.IsNullOrEmpty(suffix)) { names.Add(app + "." + suffix); names.Add(app + ".internal." + suffix); }
        }
        var configured = McpDiscovery.NormaliseConfiguredBase(cfg["Mcp:PublicBaseUrl"]);
        if (configured is not null) names.Add(configured);
        foreach (var h in (cfg["Mcp:AllowedHosts"] ?? "").Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)) names.Add(h);
        return new McpOriginGuard(names);
    }

    /// "host", "host:port", "https://host[:port][/...]", "[::1]:5000" -> the bare lower-case host; anything else -> null.
    public static string? NormaliseHost(string? value)
    {
        var v = value?.Trim();
        if (string.IsNullOrEmpty(v)) return null;
        if (v.Contains("://", StringComparison.Ordinal))
            return Uri.TryCreate(v, UriKind.Absolute, out var u) && u.Host.Length > 0 ? u.Host.Trim('[', ']').ToLowerInvariant() : null;
        if (v.StartsWith('['))
        {
            var end = v.IndexOf(']');
            return end > 1 ? v[1..end].ToLowerInvariant() : null;
        }
        if (v.Count(c => c == ':') > 1) return v.ToLowerInvariant();   // a bare IPv6 address
        var host = v.Split(':')[0];
        return host.Length > 0 && Uri.CheckHostName(host) != UriHostNameType.Unknown ? host.ToLowerInvariant() : null;
    }

    public bool IsExpected(string? host) => NormaliseHost(host) is { } h && _hosts.Contains(h);

    /// PURE. 0 = allowed; else the HTTP status the call is refused with.
    public int Decide(string? host, string? origin)
    {
        if (!IsExpected(host)) return MisdirectedStatus;
        if (origin is null) return 0;
        var o = origin.Trim();
        if (o.Length == 0 || string.Equals(o, "null", StringComparison.OrdinalIgnoreCase)) return StatusCodes.Status403Forbidden;
        if (!Uri.TryCreate(o, UriKind.Absolute, out var u) || (u.Scheme != Uri.UriSchemeHttps && u.Scheme != Uri.UriSchemeHttp)) return StatusCodes.Status403Forbidden;
        return _hosts.Contains(u.Host.Trim('[', ']').ToLowerInvariant()) ? 0 : StatusCodes.Status403Forbidden;
    }

    /// The middleware step: /mcp only; a refusal is written as the JSON-RPC error body (no data, no host names echoed).
    public async Task<bool> AllowAsync(HttpContext ctx)
    {
        if (!ctx.Request.Path.StartsWithSegments(McpDiscovery.McpPath)) return true;
        var origin = ctx.Request.Headers.TryGetValue("Origin", out var ov) ? ov.ToString() : null;
        var status = Decide(ctx.Request.Host.HasValue ? ctx.Request.Host.Value : null, origin);
        if (status == 0) return true;
        ctx.Response.StatusCode = status;
        ctx.Response.ContentType = "application/json; charset=utf-8";
        await ctx.Response.WriteAsync(System.Text.Json.JsonSerializer.Serialize(new
        {
            jsonrpc = "2.0",
            id = (object?)null,
            error = new { code = -32600, message = status == MisdirectedStatus ? HostRefusedText : OriginRefusedText },
        }), ctx.RequestAborted);
        return false;
    }
}
