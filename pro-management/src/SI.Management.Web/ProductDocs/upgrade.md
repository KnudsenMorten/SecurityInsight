# Updates and upgrades

This page explains how a SecurityInsight 3 install keeps itself up to date, what is checked before anything changes,
and how you stay in control.

## How an install updates itself

Every install has one updater: a Container Apps job that checks for an update twice a day, at 18:30 and at 08:30 in the local time of the install's Azure region (Danish time when the region is not known). The 18:30 check
comes before the daily pipeline (19:00 in the same time zone). The 08:30 check means a release that comes out in the
evening is installed the next morning; it can install during working hours, and the web app is then briefly unavailable
while it restarts. A running pipeline run is never stopped: the update waits until the run has ended. There is one
exception: a step that runs far longer than it usually does and has written nothing for hours is stopped and reported,
and the update follows when the run has ended. A step that still shows progress is never stopped. The updater reads the
release of **its own update ring** and applies it. Nothing is pushed into your environment: the install pulls, checks
and applies, with its own identity. See [Releases, rings and waves](releases) for how a release travels from ring to
ring.

**Security updates of the images within 15 minutes.** A second schedule of the same updater asks every 15 minutes whether your ring has a newer security update of the base images. Such an update is applied at
once, without stopping a run that is going. A security release from Invardia is found by this check too: it starts the
updater at once, which waits while a pipeline runs and installs the release between two runs. Every other release
that changes SecurityInsight's code waits for the twice-daily update, 08:30 and 18:30 local time. An update that waited
for a running pipeline starts within about five minutes after the pipeline has ended. Only an update marked urgent for
your installation is different: the 15-minute check cancels the run that is going, installs the update, reads the new
version back and starts a full run. An installation whose updates are switched off takes only a security release from
Invardia and says so; Microsoft's security images reach it in any case.

| | Community | Pro |
|---|---|---|
| Where the updater reads the release | Invardia's public SecurityInsight Community channel, without sign-in | Invardia's Pro channel, with the install's own key |
| Update rings | 2 (early) or 3 (broad, the default) | 0 to 3 |
| What a release holds | The code, with its templates | The code, and template packs on their own channel |
| Licence | None | Requested and renewed by the updater |

The checks below and the update steps are the same for both editions.

![How a release reaches your install: Invardia signs one manifest per update channel; the updater in your subscription checks it, downloads and checks the release, waits while a pipeline run is going, applies the database changes, builds the images in your registry, rolls and verifies every job and app with a rollback to the previous image, then brings the install to the current defaults](images/update-process.png)

What one update does, in order:

1. **Signs in** with the updater's own identity and reads the install's switches from the database.
2. **Licence (Pro).** Requests or renews the Pro licence when there is none, when it ends within 30 days, or when it is
   in its grace period. A licence is installed only after it verifies offline.
3. **Asks for the manifest** of its ring and checks it (below).
4. **Downloads the release** and checks its size and SHA-256 against the signed manifest.
5. **Applies the database changes first**: the release's schema, then its grants through the certificate-signed grant
   procedure. See [SQL access](sql-access).
6. **Builds the new image inside your own container registry** from the signed source. No prebuilt image is ever
   shipped to you.
7. **Rolls the jobs, the web app and the MCP server** to the new image, verifies them, and **rolls back** to the
   previous image when the verification fails.
8. **Brings the install up to the current defaults**: job sizes, run limits, database size, the install's recorded
   names. A default that changed in a release reaches existing installs this way, never by hand.
9. **Records** what it did: the version, the ring, the engine fingerprint and the components the release changed.

An update never changes a security right on its own initiative: it applies only the release's shipped grant list,
through the signed procedure, and checks the rest for drift (a warning, never a change).

## What is checked before anything changes

| Check | What it protects against |
|---|---|
| The manifest's RS256 **signature**, against Invardia's update-signing public keys that ship inside SecurityInsight | A manifest someone else made, or one changed on the way. A key list fetched over the network is never trusted on its own. |
| The manifest is for SecurityInsight, for the kind asked for and for **this install's ring** | A valid manifest of another product, kind or ring |
| Its **sequence** is not lower than the one already applied | An old, validly signed manifest replayed to move you back |
| The **minimum starting version** | A jump the release was not built for: it waits, with the reason |
| The download's **size and SHA-256** | A file swapped or damaged on the way: it is deleted and nothing is applied |
| The archive holds SecurityInsight with exactly the version the manifest names | A release in the wrong place |

## Staying in control

| You want to ... | How |
|---|---|
| See what the install runs and waits for | *Settings > Updates* in the web app: the last manifest per kind, the last check, anything on hold, the last problem and the components still in testing after a release. The header shows the update ring. |
| Hold a release that needs a manual step | It is held by itself and shown. It is applied only after you accept it on the updater job (`SI_UPDATER_ACCEPT_MANUAL_STEP`). |
| Review template changes first | A template pack that would change templates in force is staged and waits until an Admin releases it on *Template releases*, per detection method. Your own overrides are never changed. |
| Stop feature updates (Pro) | Switch *Pro updates from Invardia* off (`SI_InvardiaUpdate_Enabled`). The updater then installs no feature release and no template pack. Security releases from Invardia are installed also when this is off; a security release brings everything released before it, also features that were held back. A hold, a release that needs a manual step and a stopped updater always win. Microsoft's security images are not part of this switch: they install in any case. Only update rings 2 and 3 get releases marked as security releases, so an install on ring 0 or 1 gets nothing while this is off. |
| Stop the automatic licence request (Pro) | Switch *Automatic licence request* off (`SI_LicenseRequest_Auto`). |
| Choose how early you get releases | Your installation's update ring. Pro: ask Invardia to change it; the ring Invardia has on record decides. Community: ring 2 or 3, with *Settings > Update ring* or `Set-SIInstallRing`. Most installs are on ring 3 (Broad). |
| Update by hand instead | Available from SecurityInsight 3.0.2, for both editions: one published script that you run yourself. It reads the same signed manifest, makes the same checks and applies the same steps as the updater. You can then leave the updater job switched off. |

An unreadable database never overrules your choice: when the updater cannot read the switches, it skips every
Invardia step for that run.

## After an update that changed engine code

When a release changed engine code (not only templates, texts or the web app), two things happen for a limited time:

- **Earlier warnings for 24 hours.** The safety checks warn when a run reaches half of a limit. Your limits do not change. See
  [Guards and guard modes](guards).
- **Release mode for 12 hours (Pro).** The install reports counts to Invardia every 30 minutes instead of once a day, so
  a problem in a new release is seen early. See [Releases, rings and waves](releases).

## Coming from SecurityInsight 2.2

There is no upgrade from 2.2. The updater on this page keeps a SecurityInsight 3 install up to date; it never touches
a 2.2 install. You install SecurityInsight 3 beside 2.2, compare the two, and switch 2.2 off when you are ready. See
[SecurityInsight 3 beside 2.2](side-by-side) for why, and for every step.

## Moving to another edition, or removing SecurityInsight

See [Remove SecurityInsight](remove). It also says why you do not have to remove anything to change edition.
