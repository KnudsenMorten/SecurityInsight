namespace SI.Management.Core;

/// <summary>
/// THE NAME THE WEB APP'S SQL CONNECTIONS CARRY (owner 2026-12-01: "i want both" -- fast full runs AND the end users' pace).
/// The engine's large writers give way to a busy database only while PEOPLE use the web app
/// (engine\_shared\data-sql\SI-SqlPacing.ps1, the users signal): it reads the database's own sessions and counts the ones
/// named <see cref="People"/> that asked something in the last few minutes. So every connection the web app (and the MCP
/// server) opens for a person carries <see cref="People"/>; the web app's own timers (the summary mails, the reminders, the
/// support grant sweep ...) carry <see cref="Background"/> and are never counted as a person. Unmarked = a person: a flow
/// that forgets to say it is background makes the engine give way more, never less.
/// The engine side holds the same two texts ($script:SISqlPacingWebApp / ...Background) -- a Pester test checks both.
/// </summary>
public static class SqlApplicationName
{
    /// A person's request: a page, an export, an API or MCP call.
    public const string People = "SecurityInsight web";

    /// The web app's own background work (a hosted service's loop).
    public const string Background = "SecurityInsight web background";

    private static readonly AsyncLocal<bool> InBackground = new();

    /// The name for a connection opened now, on this flow.
    public static string Current => InBackground.Value ? Background : People;

    /// Marks the calling flow -- a hosted service's ExecuteAsync, called first in it -- as the web app's own background work
    /// for the rest of that flow. It does not reach the caller of an async method (its flow is restored when it returns).
    public static void MarkBackground() => InBackground.Value = true;
}
