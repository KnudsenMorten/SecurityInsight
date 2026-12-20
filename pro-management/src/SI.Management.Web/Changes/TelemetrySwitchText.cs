namespace SI.Management.Web.Changes;

/// <summary>
/// #1739 (framework UPDATE-1.4, Invardia decision 2026-12-19): the sentence beside the reports switch (SI_Telemetry_Enabled),
/// word for word. Switching the reports off sends ONE last report saying so, then none; the update calls go on. Where the
/// Pro updates from Invardia are off too (SI_InvardiaUpdate_Enabled), the last sentence is left out -- it would not be true.
/// </summary>
public static class TelemetrySwitchText
{
    public const string Setting = "SI_Telemetry_Enabled";

    public const string Told = "When you switch this off, Invardia is told once that reports are off for this installation.";
    public const string NoneAfter = "No reports are sent after that.";
    public const string StillAsks = "The installation still asks for updates.";

    /// The sentence beside the switch: all three sentences while updates are on, the first two while they are off.
    public static string For(bool updatesOn) =>
        updatesOn ? Told + " " + NoneAfter + " " + StillAsks : Told + " " + NoneAfter;
}
