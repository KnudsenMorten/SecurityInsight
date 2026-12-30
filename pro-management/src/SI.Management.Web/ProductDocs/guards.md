# Guards and guard modes

SecurityInsight checks its own results before it acts on them. When a check finds something that could do damage
that does not heal by itself, it **holds, refuses or stops** that step, so incomplete or suspicious data never closes
tickets, retires CMDB items or replaces what you see. Each time that happens is a guard event. Everything else is
reported as a warning and never blocks your work.

You see every event on **Operations > Guards (safety checks)**.

![Check, hold and release: a safety check holds, refuses or stops a step that would do damage and records an event; the next good run clears it, or a SuperAdmin releases the held set once. The daily data health check turns Unhealthy after three anomalous days, then every data-out channel plans and reports only until one good day](images/guards-data-health.png)

## Which checks are on

Only the checks that stop damage which does not heal by itself are on by default:

| Check | What it protects |
|---|---|
| CI retire brake (the SQL CMDB and the CMDB hand-off) | Holds a run or a hand-off batch when far more configuration items would disappear than allowed. A CI retires only after its asset has been unseen for 7 days. |
| Duplicates brake (a target read only in part) | When a connector could read its target (for example ServiceNow) only in part, it writes nothing in that run, so no duplicate records are created. |
| Far fewer assets from one source | A collection that completes with far fewer assets than the last good one (30 % or more) is not taken as the truth at once. See [Operations](operations). |
| A Risk Analysis query that suddenly returns far more rows | Reported for review. |
| A second CI build started while one runs | Reported; the second build waits. |

Every other check is off by default and can be switched on in *Settings > Guards*, with or without its mail. Switching
a check off never switches off an integrity stop: a database change that could remove data, a failed database update or
a collection that could not be read in full still stops the step; the switch only stops the event and its mail.

While your data is not healthy, every data-out channel is held as well. See [Data health](data-health).

## What each event tells you

Every event is written in plain words, in four parts:

| Part | What it says |
|---|---|
| **What happened** | The step that was held, refused or stopped. |
| **Why** | The cause of this event. |
| **Consequence** | What you see or miss because of it. Where nothing is lost, it says so. |
| **What to do** | Numbered steps. |

The table shows *When*, *What happened*, a *Severity* chip (Critical, Warning or Info), the *Status* and the *Action*.
Open a row for the four parts, the measured value against its limit, and links to the run health and the Jobs page.

The same words go into the safety-check mail, at most once a day per check while it keeps tripping. Recipients are set
in *Configuration > Settings > Mail & notifications > Safety-check mails* (by default the report recipients).

## The Action column: what you can do

| Action | Meaning |
|---|---|
| **Release (SuperAdmin, once)** | A SuperAdmin releases the set the guard held (held vulnerability closes, a held asset-properties collection, or a held CMDB hand-off batch): for the next run only, or until a time of at most 24 hours. |
| **Release: load this collection anyway** | A SuperAdmin loads a held Risk Analysis collection once. It is marked *partial* wherever it is shown. |
| **Can't be released: fix the source** | The data itself is wrong. Fix the cause. |
| **Resolved by the next successful run** | Nothing to release. The next good run clears it. |
| **Re-run the job** | Start the job again on *Operations > Jobs*. |
| **Change the setting** | A setting or the licence needs attention. |
| **Review the result** | Check the result before you trust it. |
| **Nothing to do** | Information only. |

A release covers exactly the plan you saw: if what is held changed since you opened it, open it again and release it as
it is now. A held set can be released for 7 days. A reason is optional; left empty, it reads "Released by" and your
name. Every release is on the audit trail. An Admin sees what is held and can acknowledge the event, but only a
SuperAdmin releases. When your installation asks for a second person on changes, the release waits on this page until
another SuperAdmin approves or rejects it.

Every event can be **acknowledged** once you have read it. An acknowledgement also covers later repeats of exactly the
same event. Acknowledging does not release anything.

**Signed changes.** The web app's configuration changes carry the signed sign-in of the person who made them. The
protection that holds a change without it switches on by itself after 14 days in which it would have held nothing. A
SuperAdmin can switch it back, with a reason. One line on this page shows its state.

## Guard modes: Normal and Strict

A fault in new engine code shows most often in the first day after it is installed. So for **24 hours after a release that
changed engine code**, the safety checks warn earlier: when a run reaches **half of a limit**. Your limits stay as you set them,
and nothing is held because of the warning.

| | Normal | Strict |
|---|---|---|
| When | Always, except the period below | 24 hours from the moment the updater installed a release that changed engine code |
| Limits | As you configured them | The same: as you configured them |
| What happens at half of a limit | Nothing | A warning is recorded. The run goes on and writes everything, as in Normal |
| What happens at the limit | The check holds, refuses or stops | Exactly the same, at the same limit |

**What triggers it.** The updater compares the engine's code folders of the release it has just installed with those of the
release before (a SHA-256 fingerprint). When they differ, the period starts. A release that changed only templates, texts or the
web app starts nothing, and neither does the first release an install records.

**What the warning says.** One plain line: what moved, how much, against which limit, and after which release, with what to check.
It is never mailed and opens no ticket. These checks can give it:

| Safety check | Limit | Warns from (default) |
|---|---|---|
| Vulnerability close limit | Close at most 10 % of the open vulnerability records in one run (and, when set, at most a number of them) | 5 % |
| Asset-properties change limit | Change at most 10 % of a source's records | 5 % |
| CMDB hand-off change limit | Change at most 10 % of the handed-over CIs | 5 % |
| Far fewer assets from one source | Asset drop of a source, at most 30 % | 15 % |

Half is rounded down and is at least 1. A limit of 0 means no limit, so it gives no warning.

**Nothing is held because of it.** No limit is lowered, no run is stopped and no change is kept back for the warning.

**Where you see it.** *Operations > Guards* shows the period, its end, the release that started it, each limit with the point it
warns from, and the warnings among the events. The header shows **Guard mode: Strict** to SuperAdmins. The Invardia support link
carries the guard mode, so Invardia knows which installs are in this period.
**Ending it early.** A SuperAdmin may end the period early on *Operations > Guards*, with a reason. It is
recorded on the audit trail, and the header shows who ended it (by role) and when. Ending it never ends a later period.
