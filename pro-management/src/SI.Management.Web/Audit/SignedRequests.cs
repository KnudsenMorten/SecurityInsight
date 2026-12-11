using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

namespace SI.Management.Web.Audit;

/// CR8 step 2, ENFORCED (framework 12.11f item 2, SI #659, OPEN-04): every change a person makes here is recorded in
/// cfg.SignedRequest with the person's signed Entra ID token and the time it was captured; the pipeline runner verifies it
/// (engine\_shared\SI-SignedRequests.ps1) BEFORE it acts: after the install's cut-over a web-written configuration change
/// without a verified row holds new pipeline runs (until it is undone or made again signed in), and a resend into a
/// connector without one is refused. The sign-in itself is not changed here.
/// #1653 (framework SECURITY-BASELINE-1 v2 point 2): a row NEVER holds a token SecurityInsight accepts as a bearer. Only an
/// ID token is stored as received; any other token is kept as its claims + SHA-256 (Token empty, the claims in Detail) --
/// "hash-only": the engine records it as not verifiable and it never authorises a change.
///   platform-id      with Microsoft's built-in authentication (SI_Web_BuiltInAuth on, and ONLY then), a BROWSER SESSION (no
///                    Authorization header): the token store's ID token (X-MS-TOKEN-AAD-ID-TOKEN), stored ONLY when it is
///                    ID-token-shaped and its oid / tid are the signed-in person's;
///   id-mismatch      that ID token names another person or tenant, or is not ID-token-shaped: not stored (claims + SHA-256);
///   platform-access  only the token store's access token: hash-only;
///   bearer           a request with an Authorization bearer (an access token): hash-only;
///   session          (built-in authentication off) the ID token kept with the sign-in session;
///   none             none of these -- recorded too, so the runner can say how many changes it would refuse today.
/// A failed write never changes the response (logged).
public interface ISignedRequestWriter
{
    Task WriteAsync(HttpContext http, AuditScope scope, CancellationToken ct);
}

/// What one request records: the token source, the token (an ID token only, else null) and, for a token not stored, its
/// claims + SHA-256 (Detail).
public readonly record struct SignedCapture(string Source, string? Token, string? Detail);

public sealed class SqlSignedRequestWriter : ISignedRequestWriter
{
    public const string InsertSql = """
INSERT INTO cfg.SignedRequest (CorrelationId, Action, Actor, TokenSource, Token, Audience, Detail) VALUES (@Cid, @Action, @Actor, @Source, @Token, @Aud, @Detail);
""";

    private readonly SI.Management.Web.Data.ISqlExecutor _sql;
    private readonly ILogger<SqlSignedRequestWriter> _log;
    private readonly string _audience;
    private readonly IConfiguration _config;
    public const string PlatformIdTokenHeader = "X-MS-TOKEN-AAD-ID-TOKEN";
    public const string PlatformAccessTokenHeader = "X-MS-TOKEN-AAD-ACCESS-TOKEN";
    /// The Detail of a token that is not stored starts with this (the engine reads the source, never this text).
    public const string HashOnlyPrefix = "hash-only";
    public const int DetailMax = 1000;

    public SqlSignedRequestWriter(SI.Management.Web.Data.ISqlExecutor sql, ILogger<SqlSignedRequestWriter> log, IConfiguration config)
    {
        _sql = sql; _log = log; _config = config; _audience = config["AzureAd:ClientId"] ?? "";
    }

    /// PURE. A token header's value exactly as received when it is one JWT-shaped value (three parts, no spaces), else null.
    public static string? TokenOf(Microsoft.Extensions.Primitives.StringValues values) =>
        values.Count == 1 && values[0] is { Length: > 0 } t && t.Count(c => c == '.') == 2 && !t.Any(char.IsWhiteSpace) ? t : null;

    /// PURE. With the built-in authentication: the token store's ID token (the one tied to the person's sign-in), else its
    /// access token, else none -- WHICH header carries a token (what is stored is decided by <see cref="Capture"/>).
    public static (string Source, string? Token) PlatformTokenOf(IHeaderDictionary headers) =>
        TokenOf(headers[PlatformIdTokenHeader]) is { } id ? ("platform-id", id)
        : TokenOf(headers[PlatformAccessTokenHeader]) is { } at ? ("platform-access", at)
        : ("none", null);

    /// PURE. The bearer token of an Authorization header, or null.
    public static string? BearerOf(string? header) =>
        header is { Length: > 7 } h && h.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) && h[7..].Trim() is { Length: > 0 } t && t.Count(c => c == '.') == 2 ? t : null;

    /// PURE. The readable claims of a token (no signature check -- nothing here grants anything), or null when unreadable.
    private static Microsoft.IdentityModel.JsonWebTokens.JsonWebToken? Read(string token)
    {
        try { return new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(token); }
        catch (Exception ex) when (ex is not OperationCanceledException) { return null; }
    }

    private static string? Claim(Microsoft.IdentityModel.JsonWebTokens.JsonWebToken? jwt, string type) =>
        jwt?.Claims.FirstOrDefault(c => c.Type == type && !string.IsNullOrWhiteSpace(c.Value))?.Value;

    /// PURE. Is the token ID-token-shaped: no delegated scope (scp), no calling application (azp / appid), and an audience
    /// that is not an api:// identifier (an access token for SI's API is never an ID token).
    public static bool IsIdTokenShaped(string token)
    {
        var jwt = Read(token);
        if (jwt is null) return false;
        if (Claim(jwt, "scp") is not null || Claim(jwt, "azp") is not null || Claim(jwt, "appid") is not null) return false;
        if (string.Equals(Claim(jwt, "idtyp"), "app", StringComparison.OrdinalIgnoreCase)) return false;
        return !jwt.Audiences.Any(a => a.StartsWith("api://", StringComparison.OrdinalIgnoreCase));
    }

    /// PURE. Does the token name the signed-in person: its oid AND tid equal the principal's (both required).
    public static bool SameCaller(string token, ClaimsPrincipal? user)
    {
        var jwt = Read(token);
        var uOid = user is null ? null : SI.Management.Web.Auth.AccessClaims.ObjectId(user);
        var uTid = user?.FindFirst("tid")?.Value ?? user?.FindFirst(SI.Management.Web.Auth.BuiltInAuth.LongTenant)?.Value;
        var tOid = Claim(jwt, "oid"); var tTid = Claim(jwt, "tid");
        return !string.IsNullOrWhiteSpace(uOid) && !string.IsNullOrWhiteSpace(uTid) && !string.IsNullOrWhiteSpace(tOid) && !string.IsNullOrWhiteSpace(tTid)
            && string.Equals(uOid.Trim(), tOid.Trim(), StringComparison.OrdinalIgnoreCase)
            && string.Equals(uTid.Trim(), tTid.Trim(), StringComparison.OrdinalIgnoreCase);
    }

    /// PURE. A token kept as its claims + SHA-256 only: "hash-only (why): claims aud=..; iss=..; tid=..; oid=..; upn=..;
    /// iat=..; exp=..; scp=yes|no; sha256 <hex>" (each value at most 100 characters, the whole at most 1000).
    public static string HashOnly(string token, string why)
    {
        var sha = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token))).ToLowerInvariant();
        var jwt = Read(token);
        string V(string? s) => s is null ? "-" : (s.Length > 100 ? s[..100] : s).Replace(';', ',');
        var claims = jwt is null ? "unreadable"
            : $"aud={V(string.Join(',', jwt.Audiences))}; iss={V(Claim(jwt, "iss"))}; tid={V(Claim(jwt, "tid"))}; oid={V(Claim(jwt, "oid"))}; upn={V(Claim(jwt, "preferred_username") ?? Claim(jwt, "upn"))}; iat={V(Claim(jwt, "iat"))}; exp={V(Claim(jwt, "exp"))}; scp={(Claim(jwt, "scp") is null ? "no" : "yes")}";
        var d = $"{HashOnlyPrefix} ({why}): claims {claims}; sha256 {sha}";
        return d.Length > DetailMax ? d[..(DetailMax - 74)] + "; sha256 " + sha : d;
    }

    /// PURE. What one request records (see the class comment): an ID token only as received, every other token hash-only.
    public static SignedCapture Capture(IHeaderDictionary headers, ClaimsPrincipal? user, bool builtIn, string? sessionIdToken)
    {
        var bearer = BearerOf(headers.Authorization.ToString());
        if (builtIn)
        {
            // an Authorization header = not a browser session: the platform's ID token is never taken as its evidence
            if (headers.Authorization.Count > 0 && headers.Authorization.ToString().Trim().Length > 0)
                return bearer is null ? new("none", null, null) : new("bearer", null, HashOnly(bearer, "a bearer is never stored"));
            if (TokenOf(headers[PlatformIdTokenHeader]) is { } id)
            {
                if (!IsIdTokenShaped(id)) return new("id-mismatch", null, HashOnly(id, "the ID token header carries no ID token"));
                if (!SameCaller(id, user)) return new("id-mismatch", null, HashOnly(id, "the ID token is not the signed-in person's"));
                return new("platform-id", id, null);
            }
            if (TokenOf(headers[PlatformAccessTokenHeader]) is { } at) return new("platform-access", null, HashOnly(at, "an access token is never stored"));
            return new("none", null, null);
        }
        if (bearer is not null) return new("bearer", null, HashOnly(bearer, "a bearer is never stored"));
        if (!string.IsNullOrWhiteSpace(sessionIdToken))
            return IsIdTokenShaped(sessionIdToken) ? new("session", sessionIdToken, null) : new("session", null, HashOnly(sessionIdToken, "the session carries no ID token"));
        return new("none", null, null);
    }

    public async Task WriteAsync(HttpContext http, AuditScope scope, CancellationToken ct)
    {
        try
        {
            var builtIn = SI.Management.Web.Auth.BuiltInAuth.IsEnabled(_config);
            string? saved = null;
            // the platform's token headers are read ONLY with the built-in authentication on (never otherwise); the sign-in
            // session's ID token only with it off
            if (!builtIn && BearerOf(http.Request.Headers.Authorization.ToString()) is null)
            {
                try { saved = await http.GetTokenAsync("id_token"); } catch (InvalidOperationException) { saved = null; }
            }
            var cap = Capture(http.Request.Headers, http.User, builtIn, saved);
            var actor = scope.Actor ?? "";
            await _sql.QueryAsync(InsertSql, new Dictionary<string, object?>
            {
                ["Cid"] = scope.CorrelationId, ["Action"] = scope.Action.Length > 128 ? scope.Action[..128] : scope.Action,
                ["Actor"] = actor.Length > 256 ? actor[..256] : actor, ["Source"] = cap.Source, ["Token"] = cap.Token,
                ["Aud"] = _audience.Length > 64 ? _audience[..64] : _audience, ["Detail"] = cap.Detail,
            }, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log.LogWarning(ex, "the signed-request record of {Action} could not be written -- the engine holds new pipeline runs until the change is made again or undone", scope.Action);
        }
    }
}
