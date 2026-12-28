namespace SI.Management.Web.Pages;

/// Which way a measure is good: a count of findings and the average risk score per finding are better LOWER; the 0-100 risk score
/// (higher = safer) is better HIGHER.
public enum Better { Lower, Higher }

/// How a measure is shown: a count (whole), a score (whole, as every risk score in the app) or a percentage.
public enum ChangeKind { Count, Score, Percent }

/// <summary>
/// THE ONE "change since" of every tile (#636, owner 2026-10-19: a zero change showed as "(worse)" in red). The change is
/// judged on the value AS SHOWN: a difference that rounds to 0 on screen is "no change" (neutral), never a colour; a
/// change the other way is better (green) or worse (red) by the measure's own direction (<see cref="Better"/>).
/// Rendered by Pages/Shared/_ChangeSince.cshtml. Null <see cref="Then"/> = no earlier value: nothing is shown.
/// </summary>
public sealed record ChangeSince(double? Now, double? Then, Better Better, ChangeKind Kind, string? Since)
{
    /// The difference as the screen shows it (rounded the way the value is shown).
    public double? Shown => Now is { } n && Then is { } t ? Round(n) - Round(t) : null;

    private double Round(double v) => Kind == ChangeKind.Percent ? Math.Round(v, 1) : Math.Round(v, MidpointRounding.AwayFromZero);

    /// 3.1.122: said in the place of the change when one of the two runs has no result of a report ("now includes [report]; not
    /// compared ..."): no better, no worse, no colour (<see cref="SI.Management.Core.ProData.FigureCompleteness.InsteadOfChange"/>).
    public string? Instead { get; init; }

    /// good | bad | neutral (no change) | none (nothing to compare with).
    public string Tone => Instead is not null ? "neutral" : Shown is not { } d ? "none" : d == 0 || NotComparable is not null ? "neutral" : (d < 0) == (Better == Better.Lower) ? "good" : "bad";

    /// The word after the numbers: better / worse / no change.
    public string Meaning => Tone switch { "good" => "better", "bad" => "worse", "neutral" => Instead is null ? "no change" : "not compared", _ => "" };

    /// #1382 (owner 2026-11-25: "this is for executives"): the unit after a percentage change -- " pp" by default; the
    /// Protection Score says " points" (a score out of 100).
    public string PercentUnit { get; init; } = " pp";

    /// #1382: the two values were worked out in different ways (the Protection Score's new calculation, #1361 / 3.1.46): the
    /// change is shown with this note instead of "better" / "worse", in no colour -- it is no real improvement or decline.
    public string? NotComparable { get; init; }

    /// "+3", "-1.234", or "no change".
    public string DeltaText => Shown is not { } d ? "" : d == 0 ? "no change"
        : Kind == ChangeKind.Percent ? Fmt.Signed(d, 1) + PercentUnit
        : Kind == ChangeKind.Score ? Fmt.SignedScore(d) : Fmt.Signed(d, 0);

    /// The whole line: "+3 since 2026-10-17 (worse)", "no change since 2026-10-17".
    public string Text => Instead is { } instead ? instead : Shown is not { } d ? "" : NotComparable is { } nc
        ? DeltaText + (Since is null ? "" : " since " + Since) + " – " + nc
        : d == 0
        ? "no change" + (Since is null ? "" : " since " + Since)
        : DeltaText + (Since is null ? "" : " since " + Since) + " (" + Meaning + ")";

    public static ChangeSince Of(double? now, double? then, Better better, ChangeKind kind = ChangeKind.Count, string? since = null) => new(now, then, better, kind, since);
}
