# Operations

What runs in a SecurityInsight install, where you watch it, and what it does by itself when something goes wrong.
SecurityInsight is built to run for years without anyone touching it: updates, sizing and recovery are automatic, and
anything that needs a person says so in plain words.

## What runs

![What runs and when: the pipeline runner every 5 minutes, the Invardia support link every 15 minutes and the configuration backup at 18:00 UTC on their own timers; the updater at 18:30 and the daily pipeline at 19:00 in the local time of the install's region, with its stages Collect, Correlate and Deliver; the updater and the pipeline never run at the same time](images/daily-schedule.png)

The drawing shows the evening. The updater also checks at 08:30, and a security image check runs every 15 minutes; see
the table below.

| Component | What it does | When |
|---|---|---|
| The pipeline job | Starts the daily run and follows each step to its end: Collect, Correlate, Deliver. See [The daily pipeline](pipeline). | Daily at the time you chose (default 19:00 in the local time of the install's Azure region; Danish time when the region is not known) |
| Collection jobs | Read Defender XDR, Entra ID, Azure and (optionally) Shodan, read only, and profile every asset. Large tenants are collected in parts by queue workers. | Steps of the pipeline |
| Correlation (the CI build) | Merges the records of every source into one configuration item (CI) per real asset, in the SecurityInsight database. | Step of the pipeline |
| Risk Analysis | Scores every finding and writes the reports to the database, Log Analytics, Excel and mail. | Step of the pipeline |
| Data sync | Loads complete collections into the web app's views. | Step of the pipeline |
| Connectors | Hand findings and assets to your CMDB, ServiceNow and ticketing, with their safety checks. | Steps of the pipeline, after a complete run only |
| Verification and data health | Read-only checks of SecurityInsight's own data against the sources. See [Data health](data-health). | Daily |
| The pipeline runner | Starts the daily pipeline at its time and each step when it is due; follows a running step. | Every 5 minutes |
| The Invardia support link | Sends SecurityInsight's health and run results to Invardia support, so support can see problems and updates can roll out. See [The Invardia support link](#the-invardia-support-link). | Every 15 minutes (it sends at most once per half hour) |
| Configuration backup | A daily backup of every configuration record you made, in the SecurityInsight database; kept 90 days by default. | Daily, 18:00 UTC |
| The updater | Keeps the install on its update ring. See [Updates and upgrades](upgrade). A running pipeline run is never stopped: the update waits until the run has ended and starts within about five minutes after it. | Twice a day, at 18:30 and at 08:30 in the local time of the install's Azure region (Danish time when the region is not known). The 08:30 check can install a release during working hours; the web app is then briefly unavailable while it restarts. |
| The security image check | Asks whether your update ring has a newer security update of SecurityInsight's images, and applies it at once without stopping a run that is going. A security release from Invardia is found by this check too: it starts the updater at once, which installs it between two runs; every other release waits for the updater, and an update that waited for a running pipeline starts within about five minutes after the pipeline has ended. The one exception is an update marked urgent for your installation: the check then stops the run that is going, installs the update, reads the new version back and starts a full run. An installation whose updates are switched off takes only a security release from Invardia here (security releases from Invardia are installed also when the switch is off; a hold, a release that needs a manual step and a stopped updater always win), and says so. Microsoft's security images are not part of that switch: they install in any case. | Every 15 minutes |
| The web app and MCP server | Views, settings, approvals; the MCP server answers read-only questions from MCP clients inside the installation (on a new installation it is closed to the internet). | On demand by default: the web app stops when nobody uses it and starts on the first visit, which can take some seconds. Switch on *Web app runs around the clock* to keep it running. Report and reminder mails still go out on time. |

## Where you watch it

| Page in the web app | What it shows |
|---|---|
| *Operations > Jobs* | Every job, its last executions, *Run now*, the pipeline and its steps |
| *Operations > Jobs > Run health* | Every run of every engine: outcome, duration, counts, the failed stage and the reason |
| *Operations > Guards (safety checks)* | Every held, refused or stopped step, in plain words. See [Guards and guard modes](guards). |
| *Configuration > Connectors > Data-health hold* | The daily check of SecurityInsight's own data and the data-out it holds. See [Data health](data-health). |
| *Operations > Security image release overview* | Each Microsoft security update of SecurityInsight's images: when it was found and when it was released |
| The header | Environment, tenant, update ring (with a pre-release wave when there is one), data health and, for SuperAdmins, the guard mode |

Every page of the web app carries one line per source that is running on an older collection, with the time that data
is from. Excel exports and data mails carry the same sentence.

An export holds every row of the list you see, with no row limit set by SecurityInsight. If the data changes while the
export runs, nothing is downloaded and you are asked to export again, so you never get a file that is cut short.

When no new data has been published for 36 hours (the setting *Warn when the newest complete data is older than*), a
warning appears at the top of every page for Admins, with the last run's result, and on the Home page and the wall
board for readers. It is a warning only: nothing is held or stopped by it.

## Mails

Every mail SecurityInsight sends has one subject format:

`[<Environment>] <Failed | Warning | Action needed, when relevant> <what happened> [<ticket number, if any>] [SecurityInsight]`

The environment is the name in the web app's header. Normal reports carry no severity word. Subjects are at most 120
characters; only the *what happened* part is shortened. Mail is sent from a shared mailbox that SecurityInsight's
identities may send from and nothing else, or through your own SMTP relay.

## What SecurityInsight does by itself

- **Sizing.** One rule sizes the jobs, the web app and the databases, at install and again on every update. The heavy
  jobs (collections, the CI build, Risk Analysis and the data jobs) start at 2 CPU / 4 GiB, or 4 CPU / 8 GiB from 5,000
  objects. The short 5- and 15-minute jobs run at 0.5 CPU / 1 GiB, the web app at 1 CPU / 2 GiB. A job that ran out of
  memory, or came close to its limit, is one step larger on its next run, by itself. A job is never made
  smaller by itself. A size you set yourself always stays, except that a job that ran out of memory is raised one step.
- **Run limits.** SecurityInsight chooses no run limit: every engine job gets the longest one Azure accepts (7 days).
  A step that runs long is reported once ("no sign of progress for 2 hours") and keeps running; a step stopped at its
  limit is given the longest limit and started again once in the same run. A step that runs far longer than it usually
  does and has written nothing for hours is stopped and reported, so that a waiting update can go on. A step that still
  shows progress is never stopped.
- **A source that fails.** The run goes on without it. That source's data stays exactly as its last good collection
  left it, nothing of it is shown as gone or fixed, and every page says how old it is. After 7 days without a good
  collection of a source, delivery waits until it collects again.
- **A collection with far fewer assets.** It is not taken as the truth at once: what it no longer lists is kept, and
  the drop is accepted only when the next complete collection shows the same level.
- **One CI build at a time, one pipeline run at a time.** A second start waits; a job that is already running is
  followed, never started twice.
- **A failed step costs only what depends on it.** Steps that work on stored data still run; nothing is closed, no
  ticket changed and no mail sent because a step failed.
- **Findings kept.** The newest 3 complete collections keep all their findings (the setting *Collections kept with all
  their findings*, never fewer than 2); older ones keep only their totals for the trends. While the database is 70 %
  full or more, one fewer is kept each run, with a warning. Clean-up of older data runs between runs, in small steps
  that stop as soon as a run starts. A run you asked for always starts before background clean-up.
- **The finding history is off by default.** SecurityInsight keeps no second copy of the findings beside the stored
  findings, so the data sync spends no time on it. Every page, export, connector and mail reads the stored findings.
  Support can switch the history on for a diagnosis (the setting *Keep the finding history*); a history kept by an
  earlier release is removed between runs.
- **The first run of a new install** shows nothing before the assets are built whole, then the merged assets, then the
  findings. A failed step is started again up to two times.

## Logs and records

| Record | Where | Kept |
|---|---|---|
| Run health (every engine run, start and end) | Log Analytics, `SI_RunHealth_CL` | Your workspace's retention |
| Run transcripts | Blob storage in the install | 30 days (`SI_LogRetentionDays`) |
| Container logs | Your Log Analytics workspace | Your workspace's retention |
| Audit trail and change history | the SecurityInsight database; the database refuses any change or deletion | Forever by default; at least 13 months when you set a retention |
| SQL audit | Your Log Analytics workspace (`SQLSecurityAuditEvents`) | 90 days |
| Script runs | A transcript on the machine the script ran on | Until you delete it |

## The Invardia support link

It sends SecurityInsight's health and run results to Invardia support, so support can see problems and updates can roll
out. On by default; `SI_Telemetry_Enabled = false` turns every report off: one last report tells Invardia that reports are off, and
nothing is sent after that. Counts and states only, never the content of
your data:

| Report | When | Carries |
|---|---|---|
| Status | A Pro install: every half hour, from the Invardia support link job (it runs every 15 minutes and sends at most once per half hour), whether or not the pipeline runs. A Community install: once a day, with its engine runs. | That the install is alive, and its edition, version, update ring, hosting, the kind of sign-in identity and licence state; how many users, guests and devices the tenant has; the guard mode, the pre-release wave and release mode when they apply; when the configuration backup last made a good copy, its last try and whether it worked; how many settings changed in the last 24 hours, never which ones or their values; and the oldest requests waiting in the run queue, at most five: what each one runs, when it was asked for, how it was started, and who asked as a kind (a person, Invardia support, an update or the schedule), never a person's name; the open problems at the install, at most 20: each one's published code, its title, how serious it is and since when it holds, and whether that list is complete (complete only when SecurityInsight could read everything it judges the problems from and left nothing out); codes and titles are SecurityInsight's own, never your data; a paused index build and a failed refresh of the database statistics; the install's links (the web app and the MCP server, https only) |
| Setup | An install with an install key: once a day, with the status report | The state of each of SecurityInsight's setup checks (unknown when one could not be checked), and for a few of them a value such as the update ring; never a secret, a user or group name or error text. Also the install's links (the web app and the MCP server, https only), the same links the status report sends. With *Send this install's links to Invardia* off, the links are left out of both reports. |
| Run | Every engine run | Job, outcome, duration, failed stage, an error class, a count |
| Guard | A safety check trips | Which check, the numbers against the limit, what was held |
| Health | Each data health cycle and at once on a change | The state and per-source counts; never a record's name, id or value |
| Image update | Every run of the image update job, every 15 minutes | Its own result: the Microsoft image it found, installed or kept, and whether that worked; nothing about your data. It reads `SI_Telemetry_Enabled` and *Connect this install to Invardia* at every run: switched off, or not readable, it sends nothing. |

A Pro install's reports are identified by its install key and include the tenant and a shortened, redacted error
text. Invardia uses them to see a problem before you report it, and to decide whether a release may go to the next
ring.

**When a report cannot be delivered.** Nothing else is affected: the report is retried next cycle, and no mail is sent
to you. *Operations > Jobs* shows it on the Invardia support link's line: green while it delivers; green with a line such
as "1 report could not be delivered; it is retried next cycle" after one or two undelivered cycles; amber after three in
a row. The next delivered cycle sets it back to green.
