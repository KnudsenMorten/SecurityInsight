# SecurityInsight — delivered feature catalog

- **Choose how many rows a page shows.** ✅ 2026-10-22 (3.0) -- every list in the web app offers more rows per page, remembered with the view's other choices.
- **The installed software of every device.** ✅ 2026-10-19 (3.0) -- each device's software list, with the number of products past their end of support, is part of the asset on every run.
This is the delivered feature set of **SecurityInsight**, written in plain language for IT
admins, security teams and decision-makers. Everything listed here is built and in production
use. It is grouped by area and is safe to share publicly. (Status as of 2026-12-23, SecurityInsight 3.1.111.)

SecurityInsight turns your Microsoft security telemetry into a **risk-based, prioritized** view
of what to fix first. It profiles every asset (endpoint, identity, Azure resource, public IP),
tiers it by business criticality, scores every finding by consequence × probability, and ships
the result as ranked reports, Log Analytics tables, Excel + an executive email summary, and
optional dashboards — all **read-only**, with no agents and no schema changes to your tenant.

Chapter numbering matches the internal backlog, so a feature
keeps its chapter as it moves from planned → delivered.

**Editions.** Everything in this catalog except the *SecurityInsight Pro* chapter at the end is part of the free **Community** edition, licensed under the
PolyForm Shield License 1.0.0. Both editions install, run and update the same way in your own Azure as Azure Container
Apps jobs, with the web app and a database: the same installer, the same jobs, identities, rights and settings, the
same updater at the nightly run. Only the licensed features differ, and each one checks the licence when it runs. A Community install is connected to Invardia (health reports, updates on request) only if you choose so at install; otherwise it sends nothing that identifies it. Cross-engine correlation, the full asset
properties, the web app's findings, views, tier board, management views, trends and wall board, and asset tagging are
in both editions; some lines in the Pro chapter below describe these and are in Community too.
**SecurityInsight Pro** adds governance (exemptions, departments, follow-up tasks, external advisors), the CMDB in
SecurityInsight and its connectors, the ServiceNow CMDB connector and the vulnerability close-loop, mail alerts and
management summary mails, roles and scopes, the audit trail, template releases by update ring, Ask SecurityInsight,
the MCP server and management presentations, and Invardia support. Pro comes as **Pro Business**
and **Pro Enterprise** with the same features: Pro Business carries a device limit in its signed licence, Pro
Enterprise has none. The limit counts only managed devices seen in the last 30 days -- onboarded to Defender for
Endpoint, managed by Intune, or joined / hybrid joined to Microsoft Entra; devices Defender only discovered on the
network, IoT and network devices, and printers never count. The licence banner, the Licence card and the status report
SecurityInsight sends all use this one count.

| | Community | Pro Business | Pro Enterprise |
|---|:---:|:---:|:---:|
| Runs in your own Azure as Container Apps jobs, with its own database, on managed identities | ✅ | ✅ | ✅ |
| Install in two lines: no PowerShell modules, no Azure CLI, no client secret | ✅ | ✅ | ✅ |
| Four profilers: devices, identities, Azure resources, public IPs (Shodan) | ✅ | ✅ | ✅ |
| Defender vulnerabilities and recommendations, Exposure Graph attack paths | ✅ | ✅ | ✅ |
| Tiers from real rights, privilege tier catalog, optional AI role classification | ✅ | ✅ | ✅ |
| One object across every source (correlation) | ✅ | ✅ | ✅ |
| Every Risk Analysis report, risk score and weighted risk score | ✅ | ✅ | ✅ |
| CMDB from a CSV file | ✅ | ✅ | ✅ |
| Excel, summary mail with optional AI summary, Log Analytics tables, JSON | ✅ | ✅ | ✅ |
| Web app: findings, management views, trends, wall board, Excel export | ✅ | ✅ | ✅ |
| Fast pages: every view reads stored, indexed columns, kept current after every run | ✅ | ✅ | ✅ |
| One daily pipeline; an update waits for a running pipeline and never stops it | ✅ | ✅ | ✅ |
| A database setup job: no person needs database admin rights | ✅ | ✅ | ✅ |
| Asset tagging with a dry run first | ✅ | ✅ | ✅ |
| Signed updates by update ring, at the nightly run (the same updater in every edition) | ✅ | ✅ | ✅ |
| The mail job: the mail check, safety-check mails, the Get Started reminder | ✅ | ✅ | ✅ |
| Departments, governed exemptions, follow-up tasks and governance mails | | ✅ | ✅ |
| CMDB in SecurityInsight, business services ranked by weighted risk | | ✅ | ✅ |
| ServiceNow CMDB and the vulnerability close-loop (ServiceNow, SQL, REST) | | ✅ | ✅ |
| Alert mails and management summary mails | | ✅ | ✅ |
| Roles and scopes for people and groups, audit trail | | ✅ | ✅ |
| Template releases by update ring, conformance and deviations | | ✅ | ✅ |
| Ask SecurityInsight (AI chat), the MCP server and management presentations | | ✅ | ✅ |
| A signed licence from Invardia | | ✅ | ✅ |
| Support from Invardia (support service, Support app, just-in-time database access - each optional) | Community help on GitHub; Support app optional | ✅ | ✅ |
| Number of devices | No limit | The limit in your licence | No limit |

Pro is delivered only to
licensed customers -- see [pricing](https://invardia.com/pricing/), [buy](https://invardia.com/order/) or start a [60-day Pro trial](https://invardia.com/trial/); licensed customers get support at
[support@invardia.com](mailto:support@invardia.com) or [portal.invardia.com](https://portal.invardia.com/) › Support. Without a licence, SecurityInsight runs as the Community edition with every
feature here working normally.

---

## 1. Risk-based prioritization

- **Risk Score, not just severity.** Every finding gets a Risk Score that combines *consequence*
  (severity) with *probability* (the asset's Tier 0–3 criticality) and amplifying *risk factors*
  (internet exposure, leaked credentials, legacy OS, and more). You fix what an attacker would
  reach for first, not what is alphabetically next on a flat dashboard.
- **Weighted Risk Score for your crown jewels.** When you connect a CMDB, business criticality
  and data sensitivity multiply the score, so the same finding ranks higher on a payroll server
  than on a sandbox — and your Excel sorts the way the business actually cares.
- **A management-friendly KPI.** A single overall Risk Score plus a per-domain breakdown lands in
  the summary email and in Log Analytics, so leadership sees one headline number and the trend
  over time.
- **Customizable scoring matrix.** The consequence/probability index and the per-finding weights
  are plain editable files — tune the scale (1–5 or 1–10), the multipliers, and the CMDB weighting
  to match your own risk appetite without touching code.

- **Actual Risks or Within Accepted Lifecycle.** ✅ 2026-11-24 (3.1.45) -- Security recommendations Summary and Detailed, and the wall board, let you choose: Actual Risks shows every open finding, Within Accepted Lifecycle only the findings past their accepted time to fix. The choice follows into the drill-down and the exports.
- **A protection score that gives credit for every fix.** ✅ 2026-11-25 (3.1.46) -- Each asset has a health from 0 to 100 that every open fix lowers by its severity, and each tier counts with a fixed share of the score (Tier 0 the most). The formula, with your own settings, is shown next to every protection score, and each executive tile says what it counts (3.1.51).
- **Every risk factor has its own weight.** ✅ 2026-10-10 (3.0) -- every condition that raises a finding's risk is a risk factor with an impact from 1 to 5, built-in or optional, on or off; the base values come from the risk index.
- **Findings and assets carry a component.** ✅ 2026-10-10 (3.0) -- each finding and asset is classed as OS, SQL, Network, Hardware, Browser, Office, Application or Other, so you can report on everything related to SQL in one column.
- **One severity scale, never green.** ✅ 2026-10-20 (3.0) -- a severity is never shown in green, and the Protection Score is shown in the words and colour of its band.

## 2. Asset profiling — four engines

- **Endpoints.** Servers are classified dynamically from installed software, detected roles,
  Defender machine-group tags, IP subnet and naming — matched against a built-in catalog of
  500+ known server applications. Clients inherit a tier from the most-privileged users who
  actually log on to them.
- **Identities.** Users, service principals and managed identities are tiered from their
  **actual assigned permissions** — Entra roles, Graph/API permissions, group memberships,
  PIM-eligible roles (including nested PIM-for-Groups chains) — not from static tags. MFA / SSPR /
  passwordless registration posture is captured per identity.
- **Azure resources.** Every resource is profiled from Azure Resource Graph and tags, including
  **parent-inherited tags** (resource → resource group → subscription → management group), so
  criticality flows down the hierarchy automatically.
- **Public IPs.** Internet-facing Tier 0/1 assets are scanned (via Shodan) for open ports and
  CVEs, and the results map straight back to the owning asset with its tier and CMDB context.
- **One queryable table per engine.** Each engine emits a flat, easy-to-query Log Analytics table
  with 700+ fields across all engines — supported-provider data plus calculated fields like Tier,
  resolved API/role permissions, and risk signals. Query them directly, or let Risk Analysis turn
  them into ranked findings.
- **Picks up new telemetry automatically.** New signals (a new Entra/Graph/Azure role, a new
  field like leaked-credential status) flow through without a redeploy; unknown roles are tiered
  by AI on the fly.

- **Excluding a device actually excludes it — and you can see what was excluded.** ✅ 2026-08-12 —
  tagging a device `--Excluded--SI` in the Defender portal now removes it from Risk Analysis, and a
  dedicated report lists every suppressed asset with the exact tag that did it, so an exclusion can
  never quietly hide an asset forever.
- **A failed data source no longer looks like a shrinking estate.** ✅ 2026-08-13 — if a discovery
  source returns nothing, the run says so. Previously your inventory simply got smaller, which is
  indistinguishable from assets genuinely going away.
- **When a device cannot be matched across MDE, Exposure Graph and Entra, the run names it.**
  ✅ 2026-08-12 — conflicting device identifiers are reported per asset with the source that claimed
  each one, instead of the asset silently splitting in two.
- **Reading an exclusion tag can no longer cost you a profiling run.** ✅ 2026-08-12
- **Container runs keep a log.** ✅ 2026-08-13 — runs in containers now write a transcript and upload
  it to your storage account, kept for 30 days.
- **One machine is one endpoint row.** ✅ 2026-10-05 — the duplicate device records Exposure Graph and
  Defender keep for the same machine are merged into one profile row, so a machine is no longer counted,
  tiered and reported twice.
- **One Azure resource is one row.** ✅ 2026-10-05 — Exposure Graph and Azure Resource Graph records of the
  same resource are correlated into one profile row.
- **The public IPs of your Azure resources are profiled too**, not only those of devices. ✅ 2026-10-05
- **Identities whose sign-in history is unavailable are profiled too.** ✅ 2026-10-05 — so a privileged
  account that never signs in is no longer left out of the identity reports (the earlier behaviour is one
  setting away).
- **A run that did not publish everything says so.** ✅ 2026-10-05 — when the upload to Log Analytics is
  incomplete, the run ends *partial* with the reason in its run-health record instead of reporting success, and
  Risk Analysis built on it is partial too, so a finding missing from it reads as unknown, never as fixed.

- **A device name is a real name, never a raw machine id.** ✅ 2026-10-01 -- When Defender knows no host name for a device, SecurityInsight leaves its display name empty instead of filling it with the raw machine id, so a workbook never shows an identifier that reads like a hostname.
- **Disabled accounts are profiled too.** ✅ 2026-10-27 -- Disabled users, guests and disabled service principals are part of the identity profile, so an account that is switched off but still holds rights shows up in the findings instead of being left out.
- **Defender for Cloud read from two sources.** ✅ 2026-11-20 (3.1.39) -- SecurityInsight reads your Defender for Cloud findings per subscription both from Azure Resource Graph and from Defender for Cloud itself and combines them, so a finding one source stops returning is still read from the other. Each read has a time limit and shows its progress; a read that gives up is marked unknown for that subscription, never empty (3.1.43.5).
- **Defender for Cloud is optional per subscription.** ✅ 2026-12-07 (3.1.85) -- Use Defender for Cloud on every subscription, on some, or on none: a subscription without it is a complete answer with no findings, counted in one line of the run log, never an incomplete read and never a data health alarm. Findings it reported there earlier are kept as not known, never closed as fixed, and carry on when Defender for Cloud answers again.
- **A short read of devices is never taken as devices removed.** ✅ 2026-12-07 (3.1.83) -- Where a source gives its own device count, SecurityInsight compares what it read with that count; a read that stops early is held, the devices it missed keep their last known data, and the run says so. Such a read never becomes the level a sudden drop in devices is measured against (3.1.82).
- **Excluding an asset is easier.** ✅ 2026-11-30 (3.1.60) -- An entry on the Exclusions page also matches an asset's display name, an application's id and the asset's id at each source, and an entry ending in `*` matches every name that starts with it.

## 3. Dynamic detection & classification

- **100% dynamic, rule-driven detection.** 20+ detection methods (name patterns, installed
  software, detected roles, Azure tags incl. parent inheritance, Entra/AD group membership,
  extension attributes, MDE tags, IP-subnet match, recent-logon windows, and KQL/Graph escape
  hatches) decide an asset's tier and purpose — no manual tagging required.
- **AI-assisted role tiering.** When a Microsoft role or permission isn't in the curated catalog,
  AI evaluates what it actually grants and slots it into Tier 0–3. Off by default; opt-in per
  engine. Identity tiering stays fully rule-driven by design.
- **Fully customizable without forking.** Every detection rule ships "locked" and accepts an
  optional customer override file that survives upgrades — add your own rule, extend a shipped
  one, or disable it, all in plain YAML next to the original.
- **Rules that cannot work are reported, never silently skipped.** ✅ 2026-08-07 — each run names
  any match type the engine does not recognise, with how many detections it affects, and any rule
  that loads with an empty detection block. A mistake in one of your own rules surfaces on the run
  that uses it instead of staying invisible. A rule you deliberately switched off is not flagged —
  suppression is a legitimate reason to have no detections.

- **Your own rules can live outside the folder we update.** ✅ 2026-08-07 — point the engine at your
  own rule directory and updates can never overwrite your work.
- **The example rules we ship are checked before they reach you.** ✅ 2026-08-07 — a broken sample
  propagates by instruction, so shipped samples are now validated in the build.
- **Okta identity servers are tiered, and an SCCM console no longer reports as a site server.**
  ✅ 2026-08-13
- **Profiling rules grouped by kind.** ✅ 2026-11-25 (3.1.50) -- Configuration > Profiling rules lists the rules in collapsible groups, one per kind of condition, so a rule is quick to find.
- **AI is off until you switch it on, and stays within your daily limit.** ✅ 2026-11-21 (3.1.41) -- Every AI feature is off by default in both editions. Switched on, AI is asked only about assets whose deciding facts changed, never with raw device data, and stops for the day at the token limit you set under Configuration > Settings > AI, which also shows what it costs per day. AI switched off is off for every engine and summary, and a missing AI connection never fails a run (3.1.43).

## 4. Inputs — supported data providers

- **Read-only, zero footprint.** SecurityInsight reads from Microsoft Defender for Endpoint
  (XDR + advanced hunting), Defender Exposure Graph, Defender for Identity, Entra ID + Microsoft
  Graph, on-prem Active Directory, Azure Resource Graph, Sentinel sign-in logs, and the Defender
  Vulnerabilities KB. No agents, no writes to your tenant during a run.
- **Pluggable provider model.** Data sources are plugins with a simple contract — adding a new
  source is a new folder, not an engine change. Built-in providers cover Entra and a CMDB CSV
  pull; you can write your own.
- **Optional external attack-surface intel.** Shodan adds open-port and CVE data for your public
  IPs.

## 5. Enrichment — joining external context

- **CMDB integration.** Drop a CSV (e.g. exported from ServiceNow) and SecurityInsight folds
  business criticality, data sensitivity, owner and any extra columns onto every matched asset —
  and uses them to weight the Risk Score. A reconciliation pass also reports CMDB items that
  nothing discovered, and discovered assets with no CMDB record.
- **Optional asset write-back to CMDB (SecurityInsight Pro).** The ServiceNow connector can push asset
  mapping back to the CMDB when you want it (opt-in).
- **Tenant-specific overlays.** Custom detection rules, custom Profile-table columns, custom Risk
  Index weights, and per-report finding exclusions are all customer-owned overlay files merged at
  load time.

- **CMDB enrichment: one source is in charge, and every row says which.** ✅ 2026-08-11 — criticality
  and data-sensitivity come from a single defined CMDB source per asset, the column names state what
  they mean, and each row records where its CMDB data came from.

## 6. Outputs — pick any combination

- **Excel + executive email.** A ranked XLSX of findings with an optional AI-written executive
  summary as the first sheet, sent to per-report recipients. The top-risky-assets list ranks by
  criticality tier first (Tier 0 at the top), then by weighted Risk Score within tier.
- **Log Analytics tables.** Durable, queryable time-series tables for Profile snapshots, Risk
  Analysis Summary/Detailed findings, and run health.
- **JSON sibling files.** One-line-per-row JSON next to every Excel — a drop-in feed for any other
  SIEM or downstream tool.
- **Azure blob and UNC upload.** Auto-publish each run's output to a blob container or file share,
  with backup-then-overwrite so re-runs never lose data.
- A pre-built **Azure Monitor Workbook** for visual exploration -- the Community edition's dashboard. SecurityInsight Pro has its own web app.
- **Run-health alerting.** A simple KQL alert fires when a run starts but never finishes.

- **Your Risk Analysis data reaches Log Analytics complete.** ✅ 2026-08-08 — every column produced by
  a report is included in the ingest schema, so nothing is dropped between the report and the table.
- **Detailed results land in the Detailed table.** ✅ 2026-08-07 — Detailed and Summary runs are routed
  to their own destinations rather than sharing one.
- **A finished run can no longer be lost at the final write.** ✅ 2026-08-18 — a column-naming clash
  between two reports used to discard a completed run's entire output at the last step. The workbook
  is now written regardless, and the accompanying `.json` and Log Analytics data are unaffected.

- **Every value reaches Log Analytics, decimals included.** ✅ 2026-09-29 -- Log Analytics silently drops a value whose type does not match its column. SecurityInsight reads each table's column types before it uploads and converts every value to them; a decimal CVSS score in a whole-number column is also kept exactly in a companion column, and a value that still cannot land is reported.
- **Mail from a shared mailbox that can send from nowhere else.** ✅ 2026-10-07 -- You choose how SecurityInsight sends every mail: a Microsoft 365 shared mailbox (recommended), your own SMTP relay, or no mail. With the shared mailbox, the setup script creates the mailbox and limits SecurityInsight to sending from that one mailbox, and SecurityInsight checks that limit before it sends.
- **Copying report rows to Log Analytics is your choice, and off by default.** ✅ 2026-10-28 -- The Pro web app, the vulnerability connectors and the trends read the Risk Analysis results from the SecurityInsight database. Copying the report rows and the findings per asset into Log Analytics is an optional output you switch on in Settings; an update switches the copy off on an install that never chose it, so no data is written twice.
- **Exports carry every row, consistently.** ✅ 2026-11-26 (3.1.52) -- Exports stream from the database with no row limit, read as of one moment, and continue on a second sheet when one sheet is full (3.1.53). An export whose data changed while it ran is refused, never handed out short or mixed.
- **Column titles in words everywhere.** ✅ 2026-11-25 (3.1.51) -- Every column on the pages and in the CSV and Excel exports carries a title in words, never its raw field name.
- **Mail that is not set up never stops the reports.** ✅ 2026-12-07 (3.1.83) -- When mail is not set up, incomplete or has no one to send to, the Risk Analysis reports are built and stored as usual; only the mail is skipped, with a warning that names what is missing.
- **A release that adds a column never holds back your data.** ✅ 2026-12-07 (3.1.85) -- After a release that adds a column, a run first confirms that Azure stores the new columns and then sends the rest, with no row sent twice. A value Azure stores late is named in the run log as not known for that run, and the collection stays trusted.

## 7. Risk Analysis reports

- **100+ ready-to-use reports** across Identity, Azure, Endpoint and Public IP domains, paired as
  Summary (one row per finding type) and Detailed (one row per affected asset).
- **Attack-path reports built on Exposure Graph.** Cross-domain reports trace credential-driven
  and lateral-movement paths to sensitive data and Tier 0 targets, prioritized by the business
  impact of the final target.
- **Findings carry full context.** Every row includes severity, criticality tier, the risk
  factors that amplified it, the weighted score, CMDB business context, and deep links to the
  Defender / Entra / Azure portal and MITRE ATT&CK.
- **Tunable per tenant.** Add reports, override a shipped report's query, narrow severity/tier
  scope, or exclude specific findings/CVEs/configurations per report — via overlay files.

- **SecurityInsight notices when a report quietly stops finding things.** ✅ 2026-08-10 — every report
  is compared against the previous run and a drop in findings is reported, so a report that breaks
  cannot look like an environment that improved.
- **The engine tells you when a column quietly stops carrying data.** ✅ 2026-08-11
- **Large reports are split so they finish, and both halves of the split stay correct.** ✅ 2026-08-12
  — oversized queries are divided automatically, and the CVE reports now split the work instead of
  computing all of it and discarding most.
- **The excluded-assets report exists in Summary as well as Detailed**, and Summary/Detailed parity is
  enforced so the two views cannot drift apart. ✅ 2026-08-12
- **An impacted-asset count always matches the list printed beside it.** ✅ 2026-08-18
- **The CVE reports see every vulnerability Defender lists.** ✅ 2026-09-28 — vulnerabilities are read from
  Defender Vulnerability Management directly, not only from the Exposure Graph, which carried about two in
  three of them.
- **Summary reports keep every asset when a report is split.** ✅ 2026-09-29 — a large Summary report divided
  into parts used to keep the assets of one part only; the devices with the most CVEs could be missing from it.
- **Defender for Cloud recommendations in their own reports.** ✅ 2026-10-01 — the azure engine collects
  Defender for Cloud recommendations and their CVEs, including those the Exposure Graph does not carry, and two
  reports rank them. A recommendation on a virtual machine is listed once, under the machine, and scored by what
  the machine is (a domain controller is Tier 0 even without a tag); a subscription-wide recommendation names the
  subscription, not its raw id (✅ 2026-10-02).
- **The AI executive summary can no longer cost you a run or reorder your Top 50.** ✅ 2026-09-29 — a timeout of
  the AI service no longer ends a Risk Analysis run whose data is already published, and scores reach the AI as
  plain numbers on every regional format, so it never re-ranks the Top-50 assets.
- **The weight columns are filled on every Detailed report.** ✅ 2026-09-29
- **You choose whether the Summary and Detailed reports show the same figures.** ✅ 2026-09-07 — the
  two reports count different things and always will: Summary counts distinct **assets**, Detailed
  counts individual **asset findings**, so the same estate produces different totals in each. Both
  mails now say so in a line under the Risk Score, instead of leaving the reader to wonder. Where
  management receives **both** reports you can have them show one agreed set of figures; where
  management receives **one**, each report shows its own. Which report's figures the other adopts is
  your choice too, and it no longer depends on which run happened to finish first — so the numbers an
  executive sees stay stable from day to day instead of changing with the schedule.

- **A finding's asset id is always an asset.** ✅ 2026-10-01 -- When a finding cannot be matched to an asset, its asset id stays empty instead of carrying the recommendation's own id, so a ticketing system or CMDB never keys a record on a recommendation.
- **Report rows are never stored half empty.** ✅ 2026-10-05 -- If a Risk Analysis run would publish rows whose key columns are empty, SecurityInsight stops the post and marks the run as failed instead of storing rows you cannot report on. Each run posts through the data collection rule it is configured for and checks that the rule covers every column first.
- **Defender for Cloud fix text reads as plain text.** ✅ 2026-10-27 -- The remediation steps of a Defender for Cloud recommendation arrive in reports, Excel and mail as readable text: links keep their address, list items become lines, and no HTML tag is left.
- **Public-IP reports run on your real scan data.** ✅ 2026-10-27 -- The public-IP reports read the current public-IP profile columns, so a run with scan data completes with every row it expects instead of failing with a query error.
- **Azure recommendation reports are complete whether Defender for Cloud runs or not.** ✅ 2026-10-27 -- A recommendation is moved to the Defender for Cloud report only when that report runs, and every run checks that each expected row was retrieved and stored.
- **The mail subject names your tenant.** ✅ 2026-10-27 -- A Risk Analysis mail shows your tenant's primary domain next to its id in the subject and the header, on every kind of install.
- **Every finding carries its fix.** ✅ 2026-10-27 -- Each finding says how to fix it; a vulnerability also names the affected software and the recommended security update, in the reports, the web app and the exports.
- **Mails that read well on a phone.** ✅ 2026-10-27 -- Every SecurityInsight mail opens with a short summary, then one line per fact with the topic in bold and space between the parts -- no tables.
- **Attack-path reports to Azure complete at the largest installations.** ✅ 2026-11-21 (3.1.42) -- The two reports on devices whose high-severity vulnerabilities allow lateral movement to Azure answer every part from the graph SecurityInsight stores once per run, and are built many times faster with the same rows in a fixed order (3.1.57).
- **One finding per weakness, whichever provider reports it.** ✅ 2026-11-25 (3.1.49) -- When Defender for Cloud and the Exposure Graph report the same recommendation, or Defender for Cloud asks to update software whose CVEs are already on the asset, you get one finding with the others listed as "Also reported by". A merged recommendation is sent to your ticketing system as closed "Linked", never as fixed, and Operations > Data quality shows any duplicate that could not be merged.
- **Deactivated applications and disabled service principals are treated like disabled users.** ✅ 2026-11-28 (3.1.57) -- An enterprise application that Entra shows as Deactivated, or a disabled service principal (3.1.44.2), no longer counts as an active, vulnerable asset in Risk Analysis, finding actions and connectors; its open findings are kept and carry on if it is activated again.
- **Inactive-account reports list only accounts proven inactive.** ✅ 2026-12-07 (3.1.84) -- A sign-in seen by any connected source, Entra ID or Defender for Identity's on-premises logons, proves an account active; an account whose last sign-in no source can decide is not listed. The same holds for the guest and break-glass reports.
- **A report whose data source your tenant does not have is not a failed report.** ✅ 2026-12-07 (3.1.83) -- When Microsoft answers that a source is not provisioned in your tenant, a report that never had findings is marked not applicable and the mail names the source in one line. A report that had findings before keeps them open: a missing source is never taken as everything fixed.
- **Very large reports always finish.** ✅ 2026-11-28 (3.1.57) -- A large report's rows are processed a part at a time, so a worker never runs out of memory, and a part that cannot be made smaller is named and its findings kept as unknown, never resolved, while the rest of the report is kept (3.1.82).

## 8. Severity, criticality & the tier model

- **A clear Tier 0–3 model.** Every asset lands in a tier with a documented meaning (Tier 0 =
  highest-impact / crown-jewel, down to Tier 3 = low impact), driving the probability side of the
  Risk Score and the scope of each report.
- **Traceable verdicts.** Tier decisions are fully introspectable — you can see which signals and
  top matches drove an asset's tier, so the "why" behind every classification is auditable.
- **Compliance-aligned.** The asset inventory + risk-classification model supports NIS2, DORA,
  ISO 27001 and GDPR Art. 32 evidence needs.

- **Every finding carries its asset's tier.** ✅ 2026-09-28 -- However a report links a finding to its asset (by id, name, resource path or device name), the tier, CMDB values and exclusion tags come along, so a recommendation on a Tier 0 resource is scored as Tier 0, not as the lowest tier.
- **Azure recommendations on virtual machines and subscriptions get a tier too.** ✅ 2026-10-01 -- A virtual machine that the Exposure Graph names by its full host name is matched to its Azure profile by short name, and a subscription-level recommendation takes the tier of the subscription's most critical resource, so these findings are scored by what they affect.
- **No unclassified assets.** ✅ 2026-10-27 -- Every asset gets a tier. An asset that no rule decides gets the default tier from a rule you can see and change, so nothing appears as "Unclassified".
- **Actively exploited findings are due within 14 days.** ✅ 2026-11-25 (3.1.51) -- A finding whose exploit is verified, or that is in an exploit kit, is due within 14 days whatever its severity. The default time to fix is 60 days for a medium and 90 days for a low finding; your own values and a due date set in Defender for Cloud governance are kept.

## 9. Configuration model

- **Layered config.** Settings resolve through clear layers — shared platform defaults → solution
  defaults → per-engine launcher config → CLI flags — with CLI flags always winning, so a one-off
  run never requires editing files.
- **Locked + custom everywhere.** Schemas, catalogs, detection rules, queries and scoring all ship
  "locked" with an optional gitignored customer override that survives upgrades; a sample file
  ships next to each as a starter.
- **No secrets in config.** Authentication uses an SPN with a certificate, a Key Vault pointer, or
  a managed identity; storage uses OAuth/RBAC by default (no shared key), and customer secrets
  never live in shipped files.

- **Every change is checked against the signed sign-in of the person who made it.** ✅ 2026-11-20 (3.1.40) -- The engine checks the signed sign-in behind every web app change before it acts; after 14 days in which nothing would have been held, the protection switches on by itself, and an unverified change is held and explained. Configuration > Access and Configuration > History are part of both editions.
- **People in many groups get their group's role.** ✅ 2026-12-05 (3.1.82) -- When a person belongs to more groups than a sign-in can carry, SecurityInsight reads the members of the groups named on the Access page itself, so the person still gets the group's role; a read older than two hours is never used.

## 10. Setup & onboarding

- **One guided install.** Two lines in Azure Cloud Shell install SecurityInsight: line 1 downloads the installer,
  line 2 runs it with your tenant and subscription. It checks your rights and the region first, then creates
  everything SecurityInsight needs. The former setup wizard and the unattended setup ended with 3.1.112.
- **Idempotent and re-runnable.** Every setup phase is safe to re-run; partial completion is fine
  and you can re-run just the failed phase.
- **Least-privilege footprint.** The install grants exactly the read scopes the engines need
  (Reader at the management-group root + Contributor on the target subscription, never Owner),
  and soft-fails optional Defender API grants when a tenant isn't licensed for them.
- **An upgrade from 2.2 that arrives unprepared keeps working.** ✅ 2026-10-05 — a 2.2 install that receives 3.0
  without anyone reading the upgrade notes runs every engine with its unchanged scheduled tasks and configuration;
  the first run explains once what changed (the upgrade itself, a retired Power BI setting, a configured dry run
  that is now ignored, the status reports and how to turn them off). Your 2.2 data stays queryable next to the new
  rows.
- **Get Started leads the menu.** ✅ 2026-12-04 (3.1.81) -- For admins, Get Started is the first menu entry and shows how many required setup steps are still open.
- **A first install sets up what Azure needs.** ✅ 2026-11-30 (3.1.60) -- When an Azure resource provider is not registered in your subscription yet, SecurityInsight registers it, waits until it is ready and goes on.
- **An installation keeps its update ring.** ✅ 2026-12-07 (3.1.83) -- Running the install again keeps the update ring on record instead of a default, and a Pro installation takes the ring Invardia has on record for it.
- **Know which hosts your firewall must let through.** ✅ 2026-12-13 (3.1.92) -- Before a private installation creates anything, it lists the internet hosts your firewall must not inspect, and its network check names any of them your firewall inspects or blocks.

## 11. Hosting & scheduling

- **Runs in containers in your own Azure.** Every engine runs as an Azure Container Apps job in your own
  subscription, created by the guided install. An installation on a Windows server ended with 3.1.112.
- **Built for large enterprises.** Container Apps Jobs with KEDA queue auto-scaling, plus
  performance machinery (row bucketing to beat the Advanced Hunting row ceiling, fingerprint
  caching, hash caching, per-tier scheduling) keep very large tenants tractable.
- **Recommended cadence built in.** A documented run order (tier catalog → profilers → Risk
  Analysis) with staggered scheduling; Risk Analysis never crashes on stale profile data — it
  reports the prior snapshot time instead.
- **Per-run transcripts + run health.** Every run writes a transcript and a Start/End health row,
  so failed or hung runs are easy to spot.

- **SecurityInsight states which platform version it needs**, and is declared as a code update, so an
  update cannot half-apply. ✅ 2026-08-09
- **No PowerShell modules.** ✅ 2026-10-05 — every engine calls Azure, Microsoft Graph and Defender over REST and
  sends its data through the Log Ingestion API itself, on Windows PowerShell 5.1 and PowerShell 7 alike. Nothing is
  installed from the PowerShell Gallery, and nothing breaks when a module elsewhere on the machine changes.
- **Run-health records are saved on every run.** ✅ 2026-10-02 — each engine writes its start and end record, so a
  failed or silent run is visible.
- **Each upload goes through the endpoint its rule is bound to**, also in a tenant with several data collection
  endpoints of the same name. ✅ 2026-10-01
- **Asset tagging has a Community launcher**, with a dry run that only reports the tags it would change. ✅ 2026-10-01

- **A container install applies every update itself.** ✅ 2026-09-30 -- When a new release reaches an install that runs in containers, SecurityInsight builds the new engine image in your own registry, moves every engine job to it and checks each one; if anything fails, every job goes back to its previous image.
- **Public-IP scanning works in containers too.** ✅ 2026-10-02 -- A container install receives its Shodan key as a Key Vault reference, so the public-IP engine fills its open-port and vulnerability fields instead of publishing them empty, and says so in one line when no key is set.
- **Container logs land in your own workspace.** ✅ 2026-10-03 -- When SecurityInsight sets up its container environment, it sends every job's console and system logs to the Log Analytics workspace you chose. You find them next to your other SecurityInsight data, and no extra workspace appears in your subscription.
- **The database is only ever extended by an update.** ✅ 2026-10-26 -- Before an update changes the SecurityInsight database, it checks every script; a statement that would drop or rewrite data is refused, also when it spans several lines or hides behind a comment.
- **One daily pipeline: Collect, Correlate, Deliver.** ✅ 2026-10-27 -- Every night one pipeline runs the three stages at the time you choose. Each step starts as soon as the steps it needs have finished, and you can run a single stage or step on its own.
- **The updater runs on its own schedule.** ✅ 2026-10-27 -- Updates are never a step of the pipeline, so an update never waits for the night's run and never holds it up.
- **Risk Analysis mail works in containers.** ✅ 2026-10-27 -- The mail password reaches the container jobs as a Key Vault reference, so a container install runs Risk Analysis and mails its result.
- **Every job gets the size it needs.** ✅ 2026-10-28 -- A new install gives every job the CPU and memory it needs, never below 2 CPU and 4 GiB. A size you set yourself is kept. (Checking and raising the sizes on every update arrives with the next update; until then an update leaves the sizes as they are.)
- **An update never stops a running pipeline.** ✅ 2026-11-05 -- An update that finds a pipeline run going waits for the run to end and is installed between two runs; only you stop a run. An update also waits up to 90 minutes for its image build.
- **The image build pool of a private install is never removed.** ✅ 2026-11-05 -- An update keeps the pool and only scales it to no agents between builds, so a private install can always build its next update.
- **Microsoft's own sign-in in front of the web app.** ✅ 2026-11-15 -- The web app and its API sit behind the built-in
  authentication of Azure Container Apps. Every visitor signs in with Microsoft Entra before any page of SecurityInsight
  answers, so your organisation's Conditional Access, MFA and sign-in policies apply. Microsoft always shows the account
  picker, so an admin can sign in with a separate admin account. The sign-in has no password, client secret or certificate:
  the web app proves itself to Entra with its own managed identity. Who may do what is still decided inside
  SecurityInsight, by its roles and the groups you give them. A request without a valid Microsoft sign-in -- also one
  with made-up sign-in headers or tokens -- gets no data. It is switched on per installation by the support partner:
  every step is read back, and anything that does not check out is put back as it was.
- **The parts reachable from the internet hold only the rights they need.** ✅ 2026-11-14 -- The identities of the web
  app and the MCP server can read the data they show, and nothing more: no right to start, stop or change jobs, no owner
  or contributor role, no right to give rights to anyone, no right to push images and no right to manage the Key Vault.
  Every update checks this and removes anything more, read back.
- **The MCP server is behind Microsoft's sign-in too.** ✅ 2026-11-15 (3.1.23) -- The MCP server answers only requests
  that carry a valid Microsoft sign-in, and still checks the token and the person's SecurityInsight role itself. Only
  its health answer is open, and it carries no data.
- **The MCP server is closed to the internet on new installations.** ✅ 2026-11-16 (3.1.29) -- A new installation deploys
  the MCP server with internal access only: it answers only inside the installation, and running the installation again
  never opens it.
- **The web app verifies who signed in.** ✅ 2026-11-15 (3.1.23) -- With Microsoft's sign-in, the person comes only from
  a sign-in token the web app verifies itself (signature, tenant, audience), never from a header alone. A refused save
  says who refused it.
- **No Key Vault access for the web app.** ✅ 2026-11-15 (3.1.23) -- Once Microsoft's sign-in is on, the web app keeps
  its sign-in keys in the installation's own storage and holds no Key Vault role at all. Open pages stay signed in
  through the move, and every step is read back.
- **Every public address is checked.** ✅ 2026-11-15 (3.1.23) -- Each update lists every part of the installation that
  is reachable from the internet and reports any that is not behind Microsoft's sign-in. Every release that touches
  sign-in is also checked from outside, as an anonymous visitor would try it, before it goes further.
- **The earlier sign-in leaves nothing behind.** ✅ 2026-11-15 (3.1.23) -- After the switch to Microsoft's sign-in, the
  settings and the database tables of the earlier sign-in are removed and read back; anything else it left is reported.
- **The updater only reads group membership.** ✅ 2026-11-15 (3.1.23) -- The updater holds no right to change any group
  membership. It checks that the database setup job's membership is in place and, when it is not, names the support
  step. Setup makes that membership direct and permanent, so nothing has to be renewed.
- **Security fixes of the .NET packages are applied.** ✅ 2026-11-12 (3.1.11) -- The web app and the MCP server build on
  the patched .NET package release, so a scanner finds none of the earlier package versions in the images.
- **Security updates of the base images within 15 minutes.** ✅ 2026-11-24 (3.1.44.1) -- Every installation checks every 15 minutes for a newer security update of its images and applies it at once, without stopping a run. Each code version the update rings run gets its own image-only update, proven on the first ring first, and never brings newer code (3.1.86).
- **Every release is built on Microsoft's newest base images.** ✅ 2026-12-02 (3.1.71) -- Before a release goes out, its base images are compared with the ones every installation already runs, and a release on an older base image stops before it reaches anyone (3.1.86).
- **Microsoft .NET 10.0.16 on every installation.** ✅ 2026-12-08 (security update) -- Every installation moved to Microsoft .NET 10.0.16 and SDK 10.0.405 on the code version it runs, with no code change and nothing for you to do; 3.1.87 is built on them.
- **Microsoft's sign-in in front of every web app.** ✅ 2026-12-05 (3.1.82) -- Microsoft's built-in sign-in for the web app is on for every new installation and is turned on at every update, so every visitor signs in with Microsoft Entra first.
- **Updates are checked twice a day.** ✅ 2026-11-28 (3.1.57) -- SecurityInsight looks for its update at 18:30 and at 08:30 in the installation's Azure region, so an update released in the evening is installed the next morning. A running pipeline run is never stopped: the update is shown as waiting and installs between runs.
- **An urgent update is applied at once.** ✅ 2026-11-30 (3.1.60) -- When an update is marked urgent for your installation, the next 15-minute check ends the running run, installs the update, reads the new version back and starts a full run; an installation whose updates are switched off is not updated and says so.
- **A run you asked for starts first.** ✅ 2026-12-02 (3.1.70) -- While a run waits, no background clean-up starts, and clean-up that is going stops at the end of its current piece, so the waiting run starts at the next check.
- **The web app runs only when someone uses it.** ✅ 2026-12-13 (3.1.93) -- The web app stops when nobody uses it and starts on the first visit, which lowers your Azure cost; the first page after a quiet time can take some seconds. The setting *Web app runs around the clock* keeps it running all the time, and an installation that chose that keeps it. Report and reminder mails still go out within about 15 minutes of their time, and install, update and health checks give the web app time to start before they report a problem.
- **Rights are checked at every update.** ✅ 2026-12-13 (3.1.92) -- Every update compares the rights of SecurityInsight's own identities with the approved list and reports any extra right; nothing is removed silently.
- **Database setup runs from the new version.** ✅ 2026-12-13 (3.1.92) -- At the end of every update the database setup runs again with the new version's code; if it cannot run then, the updater keeps trying until it has, and the status report shows it until then.
- **The MCP server answers only at its own address.** ✅ 2026-12-13 (3.1.92) -- The MCP server accepts requests only for its own address and records every tool call with who made it.
- **SecurityInsight sizes itself to what it uses.** ✅ 2026-11-30 (3.1.60) -- Jobs are sized to your tenant, grow one step by themselves after a run that came close to its memory limit and never shrink by themselves; at a small installation a database that stayed quiet for a full week is lowered one tier. A size you set yourself always stays.

## 12. Performance & scale

- **Bulk-fetch, never per-asset.** All external data is fetched once and indexed; the rule loop is
  pure CPU, so processing thousands of assets doesn't mean thousands of API calls.
- **Self-correcting bucketing.** The engine measures real row sizes and auto-sizes query buckets
  to fit Defender's request limits, escalating intelligently instead of brute-forcing.
- **Empirical, no artificial caps.** Scale tuning is measure-adapt-prune — no arbitrary "max N"
  limits that hide real problems.
- **Shared caches across replicas.** The AI executive summary and top-asset ranking are cached and
  shared across hosts within a freshness window, so parallel Summary and Detailed runs produce
  identical headline conclusions.

- **The workbook is written in one bulk operation, not cell by cell.** ✅ 2026-08-26 — spreadsheet
  libraries normally write one cell at a time, which is fine for a few thousand cells and painful for
  tens of millions: a large Detailed export measured **5 hours 34 minutes**. The whole sheet is now
  handed to the spreadsheet engine in a single call, taking that to a measured **21 minutes** at that exact size with the
  same rows, columns, order, table, filter, frozen header, widths and formatting. Two related wins:
  numbers are passed as numbers rather than converted to text, so on comma-decimal systems a value
  like `9.8` can no longer be misread as `98`; and container runs now produce the same column widths
  as Windows runs instead of falling back to a narrow default. It also uses **about five times less memory** than the old export (1.9 GB where the old needed 10 GB at the same size), so the faster path is also the one less likely to exhaust a collection host.
- **The asset build does only what changed.** ✅ 2026-10-28 -- The daily build of your assets works only on what changed since the last build, and a weekly full build checks the rest. Two builds never run at the same time: a second one waits for the first and then builds what is left.
- **Risk Analysis Detailed scales out.** ✅ 2026-10-27 -- The Detailed reports are shared over several worker jobs that run side by side, so a large estate is not processed one report after the other.
- **The data sync writes only what changed.** ✅ 2026-10-27 -- The findings per asset are replaced row by row only where they changed, and collections about to be removed are not prepared first. On a live install with a small database this more than halved the data sync, from 99.6 to 46 minutes.
- **Pages are fast by default.** ✅ 2026-11-05 -- Every view of the web app reads narrow indexes and stored columns instead of each row's full source record, also while a pipeline run is going; every rewritten view was checked to show exactly the same rows as before, and a built-in check refuses a new view that would scan a large table. While an update changes the database, the web app shows a short notice and comes back by itself instead of hanging.
- **The database's statistics are kept fresh.** ✅ 2026-11-05 -- At the end of every run the pipeline brings the statistics of the tables the run rewrote up to date, and every install updates a stale statistic in the background, so a page never waits for the database to refresh one. It changes no data; if it cannot run, the run still completes and the log says so in one line.
- **Large installations finish their runs much sooner.** ✅ 2026-11-24 (3.1.44) -- Risk Analysis stores each finding ready to show, the data sync works only on what changed since the last published run, and the largest tables get compact indexes built while the installation is idle. Every run still builds a rotating seventh of the assets and a sample in full and compares them, so every asset is checked in full at least once in seven runs.
- **The data sync finishes reliably and in about half the time.** ✅ 2026-12-01 (3.1.66) -- Heavy self-checks moved out of the nightly run into SecurityInsight's own tests, rows are looked up directly instead of searched for, the finding history writes only what changed (3.1.44.2) and keeps no second copy of the findings (3.1.69), and clean-up of older data runs between runs. 'What changed' finishes in minutes on very large installations (3.1.72). Every stored row is the same as before.
- **Asset profiling is five to seven times faster.** ✅ 2026-11-25 (3.1.51) -- Profiling builds its rows five to seven times faster with the same result and streams them instead of holding them all in memory (3.1.52), so large installations finish their collections sooner.
- **Faster Remediations pages and reads.** ✅ 2026-11-25 (3.1.50) -- The task reports' values are kept ready, so the first click on a Remediations page answers quickly; closed vulnerabilities, CI names and lifecycle views read through their own indexes (3.1.80).

## 13. Operations & day-2

- **Documented runbook.** Run-health KQL, cadence tuning, cache reset, and a troubleshooting
  table mapping the common Advanced-Hunting / KQL errors to their fix.
- **Latest-snapshot semantics.** Every row carries a consistent collection timestamp so KQL
  always selects one coherent snapshot, even across shards.
- **On-demand rule check that shows its denominator.** ✅ 2026-08-07 — validate your rule tree
  whenever you like; the verdict is printed together with **how many rule files were examined**, so
  a clean result can never mean "looked at nothing". Examining nothing is reported as a failure.

- **Certificate authentication is a first-class path.** ✅ 2026-08-12 — both Risk Analysis API tokens
  and Asset Tagging authenticate with a certificate instead of stopping at a sign-in prompt.
- **Limits announce themselves.** ✅ 2026-08-18 — where a run has to bound what it produces (links in
  a cell, rows in a worksheet, the size of an emailed report) it now states what was left out and
  where the complete data still is, rather than trimming silently.

- **Mail keeps working when your mailbox address changes.** ✅ 2026-10-07 -- When you change the primary address of the shared mailbox SecurityInsight sends from, for example to your own domain, the mail setup points the sending permission at that address. SecurityInsight keeps sending and stays limited to that one mailbox.
- **The web app keeps its address.** ✅ 2026-11-09 -- The web app keeps its name and its address at every installation,
  new and existing. An installation whose web app was recently given a new address got its earlier address back with the
  same settings and the same sign-in, checked before it was used; the recent address keeps sending visitors to the earlier
  one for a few days and is then removed, so bookmarks keep working throughout.
- **An update stays alive during long database work.** ✅ 2026-11-13 (3.1.16) -- A long database statement of an update
  reports every 5 minutes that the update is still working, so a working update is never stopped as if it had hung; a
  real hang is still stopped. The updater moves itself to the new version as soon as the engine jobs are healthy.
- **A short network fault to the database is tried again.** ✅ 2026-11-14 (3.1.18) -- When the connection to the
  database fails for a moment while it is being set up, also in its secure handshake, SecurityInsight tries again after
  a short wait instead of stopping the run.
- **Patching after a run is not counted as a data problem.** ✅ 2026-10-18 -- When SecurityInsight checks its stored results against your live sources, a vulnerability you fixed after the collection is counted and shown as drift, not as a missing finding. Your install stays healthy while you patch, and a finding that existed at collection time but is missing still raises a warning.
- **Every failed run names its cause.** ✅ 2026-11-20 (3.1.39) -- Each failed run reports a stable code that says what happened, and a failed step of the daily run records its own error and cause (3.1.83).
- **A warning when your data is old.** ✅ 2026-11-26 (3.1.52) -- When the newest data is older than 36 hours (a setting), Admins see a warning on every page, and readers on Home and the wall board, with the last run's result.
- **A brief database connection drop never fails the daily run.** ✅ 2026-12-04 (3.1.80) -- When Azure SQL drops and recovers a connection while assets are being correlated or their CIs built, those steps give the same result when they run again, and asset counts and queued mails are not doubled (3.1.81).
- **Database maintenance never stops the data sync.** ✅ 2026-11-30 (3.1.59) -- An index build that runs in the background never stops the data sync or the Detailed reports; a paused build is finished before a new one starts (3.1.85) and a build left paused is stopped and built again at a quiet time (3.1.83).
- **A stopped run is never shown as a collection.** ✅ 2026-11-28 (3.1.57) -- A collection whose run was cancelled, stopped or failed before it finished is never built, shown or sent, and a cancelled run reports its end (3.1.83).
- **Job buttons that need no rights in the web app.** ✅ 2026-11-25 (3.1.51) -- Run now, Stop, schedule changes, template release and mail send-now reach the installation through a queue, so the web app itself holds no right to start jobs.
- **The web app is always the current version after an update.** ✅ 2026-11-26 (3.1.52) -- After every update only the current web app version answers, and pages load their newest scripts or show "This page needs a reload" (3.1.51). While an update installs, the notice says whether it is a security update or a feature update (3.1.74).
- **SQL auditing records who made what change.** ✅ 2026-12-05 (3.1.82) -- Every update makes sure SQL auditing is on for the installation's own database server, with 90 days of retention, recording every sign-in and change by people and other identities. An audit you already send elsewhere is left as it is.

## 14. Documentation

- **A clear documentation set.** A single design document describes how the system works and this
  catalog describes what it does for you — plus a detailed README front door, curated release notes,
  and video walkthroughs.
- **Refreshed product documentation.** ✅ 2026-12-04 (3.1.80) -- The documentation pages are refreshed, with new pages on the protection score and on AI.

## SecurityInsight Pro

These run only with a Pro licence ([invardia.com/pricing](https://invardia.com/pricing/)); the Community edition runs without them.

- **Two editions from one code base.** ✅ 2026-09-29 — without a licence, a Pro component says so in one line and
  publishes nothing, and everything in the Community edition runs as before.
- **The licence installs, verifies and renews itself.** ✅ 2026-10-04 — a Pro install verifies its licence for its
  own tenant, and asks Invardia for a new one when it has none or it is about to end.
- **One machine is one asset across every source.** ✅ 2026-10-02 — an Azure virtual machine and its Defender device
  are correlated into one asset, so the reports show it once, with one tier.
- **Thousands of vulnerabilities to ServiceNow in minutes.** ✅ 2026-10-02 — the ServiceNow vulnerability hand-off
  sends records in batches: 12,271 real findings in under three minutes, with both sides agreeing afterwards.
- **Every engine runs in containers on a managed identity**, with AI classification through a Key Vault
  reference. ✅ 2026-10-02
- **Sample data for your ServiceNow team.** ✅ 2026-10-06 (built, not yet live) — a ServiceNow or SQL connector's page
  shows example rows on fictional demo data for everything SecurityInsight hands to ServiceNow (configuration items,
  tags, relations, proposed CIs, vulnerable items, batches), every column explained with the ServiceNow field it maps to,
  the cases to test with the result to expect, and an approval checklist; the test pack downloads as a zip (a CSV per
  object as the JDBC data source reads it, the Import Set request bodies, the how-to), and an Admin can preview the first
  rows of the install's own hand-off. The samples are generated from the shipped definitions, so they always match.
- **Template updates install themselves -- nothing to import.** ✅ 2026-10-27 — fixes to
  SecurityInsight's own reports and rules arrive with each update and are always installed; your own changes to tier
  rules, the risk index, the service model and asset tagging are never changed by an update, and Template conformance
  shows where SecurityInsight's default changed under one of them (compare, keep yours or take ours); reports and rules for
  new Microsoft data, such as a new attack-path type, arrive between updates as Microsoft content packs and are
  installed automatically -- or held for you with "Hold Microsoft content" -- and roll back with one click.
- **Undo a change, back up your configuration and restore just what you need.** ✅ 2026-10-06 (built, not yet live) —
  every change to your configuration (settings, departments and their people, access, exemptions, your template
  changes, connectors, the CMDB service model, the pipeline, reports and saved views) is recorded record by record with
  who made it, who approved it and what it was before. You can undo a commit (your own as an Admin, any as a
  SuperAdmin) -- it becomes pending changes you review and commit like any other, so an undo can be undone too. Your
  configuration is backed up every day (kept 90 days by default; pin a backup to keep it longer; a day without changes
  costs no extra copy), and "Back up now" takes one before a big change. To restore, pick a backup, see exactly what
  differs from today -- record by record, value by value -- and tick only what you want back. Backups can be downloaded
  as a signed file and imported in another environment. Secrets, the audit trail and run logs are never in a backup.
- **A week of runs to look back on.** ✅ 2026-11-12 (built, not yet live) — the Pro database keeps all the findings of
  the newest 7 complete collections of each kind (a setting, never fewer than 2), so What changed, the collection lists
  and the history pages go back a week. When the database reaches 70 % of its maximum size, SecurityInsight keeps one
  fewer each run and says so in one warning line -- with what you can do: a larger database tier, or a lower setting --
  instead of filling up; below 70 % it goes back to the setting.
- **Release a safety check, narrowly.** ✅ 2026-10-09 — a held set of closes or a held
  collection is released by a SuperAdmin, with a reason, for the next run or a few hours at most, and only for exactly
  what was held: if it changes, it needs a new release. The Guards page shows every safety check, whether it is holding
  something right now, and -- for the ones that can never be released -- why. Optionally a second SuperAdmin must
  approve releases and restores.
- **Every safety check has its own switch.** ✅ 2026-10-06 (built, not yet live) — Settings > Guards (safety checks):
  each of the 35 safety checks can be turned off, or only its mail, and the limits that have a number can be tuned; one
  master switch turns them all off, with a plain warning of what that means. Everything is on by default. A check that
  is off says so once in its job's log and lets the step go on. The vulnerability close limit now counts the share of
  the open records only (a patch round that closes hundreds out of thousands goes through); a held collection that a
  newer complete one replaced is no longer held; rows of one broken run are reported once, not on every data sync; and
  new report columns Azure has not started storing yet no longer make a Risk Analysis run partial.
- **Send an earlier collection again, or undo a connector's last run.** ✅ 2026-10-06 (built, not yet live) — after an
  outage or a mistake, send one of the last days' collections into a vulnerability connector again (it runs through the
  connector's normal checks), or put back what the SQL vulnerability connector's last run changed. Where a connector
  cannot be undone (ServiceNow, REST), the page says so plainly.
- **Every property of an asset, from every source, on its page -- when you want it.** ✅ 2026-10-27 — choose the level under Settings > Asset properties: *security* keeps what SecurityInsight needs for risk and
  nothing more; *full* also keeps every property Entra, Intune, Defender, Azure, Exposure Graph and the
  VM extensions report, for a few days. The asset page then shows them per source, searchable by property, with lists
  kept as lists (a VM's disks and network cards as a small table, not numbered fields). No database change is needed
  when a source adds a new field.
- **Every security recommendation is a vulnerability.** ✅ 2026-10-06 (built, not yet live) — the vulnerability
  connectors carry every finding SecurityInsight reports on an asset, not only CVEs: Defender for Cloud
  recommendations, Defender security configurations, identity findings, attack paths and exposures, each with its type
  and name, opened, closed and reopened exactly like a CVE under the same safety checks. A vulnerable item and its
  configuration item carry the same key, so ServiceNow links each finding to its CI, and the Import Set push sends the
  same columns as the SQL views, with one date format.
- **Assets that are gone are retired -- after a grace period you choose per kind.** ✅ 2026-10-27 — an asset SecurityInsight no longer sees is listed under Assets & services > CMDB > Not seen anymore with its
  open findings, and retired once it has been gone longer than the grace period of its kind (client PCs, servers,
  service principals, users, Azure VMs, other Azure resources; 30 days by default, so a laptop off during a long
  holiday is not retired). An Admin can retire one early. Its findings close as "asset retired", never as fixed, and
  everything comes back if the asset does. ServiceNow gets the state on the CI row; SecurityInsight never retires or
  deletes anything in ServiceNow.
- **Full asset metadata from the same single read, with its history.** ✅ 2026-10-06 (built, not yet live) — with
  *full* on, SecurityInsight still reads each source only once: the same read that builds the security profile keeps
  every property, so nothing is collected twice and the security profile is exactly the same as at the *security*
  level. The asset page shows, per source, every snapshot kept (for the days you set) with what changed between them --
  properties added, removed or changed, and for lists the items added and removed. The separate asset-properties job is
  no longer needed; an installation that still has it keeps working (it ends at once and says so).
- **The wall board is the home page, and it opens with the risk score.** ✅ 2026-10-06 (built, not yet live) — after
  signing in, everyone who may see the wall board lands on it, and Home (first in the menu, with a home icon) and the
  logo take you back. It opens with the risk score management reads: the score and its rating in large type, one plain
  sentence ("Moderate — 22 critical and 244 high findings need attention"), the rating scale as a coloured band with a
  marker at the score, and the findings per domain (Endpoint, Identity, Azure, Public IP) by Critical, High, Medium and
  Low with a Total row -- the same figures as the Risk Analysis page and the mail. Below it, the headline numbers and the
  top Tier-0 assets as before. It keeps refreshing itself; "Full screen" shows it without the menu for a wall screen,
  and the kiosk account always sees it that way. Score left and table right on a wide screen, stacked on a phone; light
  and dark; numbers in your own number format. A person of a department still starts on their departments.
- **Every tier says who set it, and why.** ✅ 2026-10-27 -- Every asset on the tier board shows whether its tier came from a rule, your own tag or the default, and the asset page explains the tier in one sentence with every claim behind it.
- **Services ranked by weighted risk.** ✅ 2026-10-27 -- Assets & services shows each business service from your CMDB with its weighted risk, assets, findings by severity and tier, and its riskiest asset, ordered by service criticality and then risk -- or the other way round.
- **An audit trail that cannot be changed.** ✅ 2026-10-27 -- Every action in SecurityInsight is recorded with who, when, why, and the value before and after. A change a job applies on your behalf names the person who asked for it. The database itself refuses any edit or removal of the trail.
- **Your assets in a SQL CMDB table.** ✅ 2026-10-27 -- Every night the SQL CMDB connector writes every asset SecurityInsight knows into a table in your Pro database, with its history: created, changed, not seen and retired.
- **A safety check that trips sends a mail and tells support.** ✅ 2026-10-22 -- When a safety check holds or warns, the people you named get a mail with what happened, why and what to do, and Invardia support receives the same event.
- **The Risk Analysis executive view in the web app.** ✅ 2026-10-27 -- Overview shows the executive view of every run exactly as the mail shows it. In Pro, each report shows its own figures by default.
- **Updates for your update ring arrive by themselves.** ✅ 2026-10-27 -- Every day, on its own schedule, a Pro install asks Invardia for the release meant for its update ring and installs it; the licence is requested and renewed the same way. Both are on by default and can be switched off.
- **Trends count each asset once.** ✅ 2026-10-27 -- The asset counts in Changes & trends are counted per day across every split you choose, so an asset with findings in several groups is never counted twice.
- **A daily reminder of what waits for you.** ✅ 2026-10-12 -- While Get Started has a required step open or a decision waits for a SuperAdmin, one mail a day lists each open item with a link to it. It stops by itself when nothing waits.
- **What changed on an asset, over time.** ✅ 2026-10-27 -- Every asset keeps its history: owner, services, exposure, software, relations and findings, each change with before, now, source and time.
- **The database fits your tenant.** ✅ 2026-10-28 -- The Pro database is never on the Basic tier: it is created on a Standard size for your tenant with its full 250 GB of storage, and every update raises an existing database that was left smaller.
- **The web app is sized to what it uses.** ✅ 2026-10-28 -- The web app runs on 2 CPU and 4 GiB, and you can lower the Pro database size yourself. A size you set is kept by every update.
- **Invardia support keeps its database access.** ✅ 2026-10-28 -- The Invardia Support app keeps its access to your SecurityInsight database after the install and through every update, so support can help you without a new grant.
- **One incomplete report never holds the rest.** ✅ 2026-10-26 -- When one Risk Analysis report could not be completed, every other report of the run is loaded and shown, the incomplete one is named in the mail, and its last good result is kept.
- **A data health check at the end of every run.** ✅ 2026-10-27 -- Every pipeline run ends with a check of your stored results against the live sources, and the result is sent to Invardia support every day. An install that lacks the step gets it with its next update.
- **Weekly context discovery for Risk Analysis.** ✅ 2026-10-25 -- Once a week SecurityInsight reads the current columns of its sources and proposes the context fields worth mapping into the reports.
- **The heavy jobs have room to work.** ✅ 2026-11-04 -- The collections, correlation, Risk Analysis, the data sync and vulnerabilities run with at least 4 CPU / 8 GiB; every update raises an existing install's heavy jobs to that size and never makes a job smaller.
- **Support can stop a run, update, and start again -- in order.** ✅ 2026-11-04 -- When an install must move to a fix, Invardia support stops the running pipeline run the product's own way, waits until it has really stopped, starts the update and reads back the installed version; a fresh run then starts on the new version.
- **No person needs database admin rights.** ✅ 2026-11-05 -- A database setup job runs as its own identity, a member of your SQL admin group, creates every database user and right SecurityInsight needs and reads each one back; every update keeps it in place.
- **Invardia support's database access for a support session.** ✅ 2026-11-05 -- When Invardia support opens a session at the level you allow in the portal, the access is granted in every SecurityInsight database and read back; when the session closes or its time runs out, it is removed again.
- **Support sees a run while it goes on.** ✅ 2026-10-28 -- Every half hour a Pro install tells Invardia support which step is running, when the run is expected to end, how each job did, how its sources and its database are doing and when the last mail went out -- also in the middle of a long run.
- **Remediation tasks per asset.** ✅ 2026-11-17 (3.1.30) -- SecurityInsight groups the findings into tasks to do on each asset: one per security update, one per software product and version, one per application for a library bundled in another program (with every path of that copy), and one per setting. Remediations > Tasks per asset lists them with the findings and CVEs each resolves; a task opens its findings, and both export. A task closes as fixed only when its findings are proven gone; otherwise it says why it closed (exempted, asset retired, report changed, task changed). People limited to some departments see the tasks with findings they may see.
- **Remediation tasks to ServiceNow.** ✅ 2026-11-17 (3.1.30) -- Two ServiceNow outputs send the tasks and their links to the findings, on the push and in the SQL hand-off views, in the vulnerable items' format. They are on for every installation that sends to ServiceNow and send once their Import Set table names are entered on the ServiceNow connector page; Verify table schema checks every table.
- **Fourteen more fields for ServiceNow vulnerable items.** ✅ 2026-11-17 (3.1.30) -- Security domain, category, subcategory, report, risk score and rating, tier, fix KB, affected vendor and product, the grouping fields and the detection exception can be sent with each vulnerable item. They are off by default and switched on per field under Connectors > Fields sent, once ServiceNow has the column.
- **A software false positive, on one server.** ✅ 2026-11-17 (3.1.30) -- An Admin marks a software detection a false positive for one server, with a reason, under Assets & services > Assets (CIs) > Software detection exceptions. It is recorded in the change log, can be undone, and changes only that server's tier for that rule; no finding is hidden.
- **Name search from SecurityInsight's own data.** ✅ 2026-11-17 (3.1.30) -- The people and group pickers search the names SecurityInsight has already collected; a name not collected yet is looked up by the engine.
- **Task reports for IT operations.** ✅ 2026-11-18 (3.1.32) -- Remediations > Task reports groups the remediation tasks for planning: Deploy once, fix many (one row per task across all assets, fleet-wide candidates first), by product, by tool, owner, IT service and more, the tasks no mass action fits, and the tasks opened and fixed per week. Every report exports and opens the tasks behind a row. Chapter 6 "Remediation" of the management report shows the open tasks, what was fixed since the last report, the work per tool and the Top 50 actions, also in the PDF, the mail and the presentation pack; the asset page, the CI page and a finding's page link their tasks.
- **Containers on Microsoft's newest base images.** ✅ 2026-11-19 (3.1.33) -- The engine, the updater, the web app and the MCP server are built on Microsoft's newest .NET base images, with their security fixes; every installation signs in with Microsoft's built-in sign-in.
- **Task views show where to fix.** ✅ 2026-11-19 (3.1.34) -- Tasks per asset and Task findings show where the product was found on each asset (the disk paths from Microsoft Defender), show every task column by default, and filter with the grid's own filter like every other view; they open with their paths from every task report (3.1.35).
- **Support switches off a report your licence does not cover.** ✅ 2026-11-19 (3.1.38) -- When a report's data source is not part of your licence, support can switch that report off for you through the update, the same way an Admin does under Reports. Only a report the release ships, and one SecurityInsight does not require, can be switched; the change is in the change log with who asked and why.
- **Support can load your licence edition.** ✅ 2026-11-20 (3.1.39) -- Support can request a licence edition for your installation, or switch back to the previous licence, through the nightly update; only a licence signed for your own tenant is ever installed.
- **Narrower database rights, step by step.** ✅ 2026-11-20 (3.1.40) -- Support can narrow each component's database rights to exactly its job through the nightly update: first a plan that changes nothing, then the change, read back, with a way back.
- **AI and mail set up through the update.** ✅ 2026-11-24 (3.1.44) -- Support can switch mail on and set its recipients and sender, or switch AI off (never on, 3.1.43), through your installation's own update; every change is in the change log and read back.
- **A page for every remediation task.** ✅ 2026-11-25 (3.1.47) -- Each remediation task has its own page: what to do, the application, its version and every path, the asset, the dates and every finding behind the task, with export.
- **The full task context to ServiceNow and the SQL hand-off.** ✅ 2026-11-25 (3.1.49) -- Every remediation task carries what to do first, detected paths, the recommended update, CVEs, risk, exploit, end of support, due date, lifecycle, the asset, "Also reported by" and a link to the task's page in SecurityInsight.
- **One task per application, product and version.** ✅ 2026-11-25 (3.1.51) -- A vulnerability naming several products gives one task per product and version, a library bundled with several applications gives one task per application (3.1.44.2), and a Defender recommendation's task follows Defender's own remediation type (3.1.50).
- **Task lists open on the open tasks, and a retired asset's tasks close.** ✅ 2026-12-08 (3.1.86) -- Remediations > Tasks per asset shows only open tasks at first, like the other task lists, and findings of a retired asset close as asset retired with no new task opened for them.
- **Deleted assets retire at once.** ✅ 2026-11-25 (3.1.51) -- An asset that Entra ID, Azure or Intune proves deleted retires at once and its findings close as "asset deleted", never as fixed; a deletion that is undone reopens it. An older sighting or a Defender for Cloud listing no longer keeps a deleted asset active (3.1.84), and a resource moved to another resource group is never retired (3.1.52).
- **ServiceNow sends that tell you when they are held.** ✅ 2026-12-03 (3.1.77) -- When ServiceNow cannot take a send, or starts storing rows empty part-way (3.1.78), an alert mail names the table, the cause and what was not sent, and a setting adds people who get only this alert. A task table that lacks a new column no longer holds the whole push (3.1.76), and every task and link carries its own stable id (3.1.79).
- **Owners and guests named by e-mail address are recognised.** ✅ 2026-11-25 (3.1.49) -- Guests on a department or as advisor, and security domain and category owners (3.1.50), named by e-mail address are recognised at sign-in, with no object id to enter by hand.
- **Compact views with full text.** ✅ 2026-11-25 (3.1.51) -- Views have a compact header and sensible column widths, long values wrap on two lines, every column can be resized and a "Full text" button shows every line; your choice is saved with your layout.
- **The support level Read only.** ✅ 2026-12-04 (3.1.81) -- Read only opens no support session and gives no admin rights in the database. When you lower the support level or close support, an open support session is closed at the next half-hourly report and recorded.
- **No tenant writes after a v2.2 import until an admin confirms.** ✅ 2026-12-05 (3.1.82) -- Settings imported from v2.2 bring asset tagging writes in switched off and a ServiceNow close-loop in what-if mode; an admin confirms the differences by name before they go live.
- **The header shows your environment's name.** ✅ 2026-12-07 (3.1.83) -- When Invardia has a name for this environment, the web app's header shows it; you rename it in the Invardia customer portal.
- **A timeline of every security image update.** ✅ 2026-12-13 (3.1.92) -- A page under Operations shows each security image update: when it was found, when work started, when each update ring got it and how long each step took.
- **Signed-change protection switches itself on.** ✅ 2026-12-13 (3.1.92) -- Protection by signed change requests switches on by itself after 14 days in which it would have refused nothing. A SuperAdmin can switch it back, with a reason, and Operations > Guards shows its state in one line.
- **System Documentation lists only SecurityInsight's own identities.** ✅ 2026-12-13 (3.1.92) -- The identities shown are the ones SecurityInsight itself uses, nothing else of your tenant.
- **Support rights on your subscription only while the install needs them.** ✅ 2026-12-13 (3.1.92) -- Support can be given rights on the installation's subscription just in time for the install, and they are removed when the install ends.
- **The MCP server works with a Pro licence again.** ✅ 2026-12-13 (3.1.92) -- A Pro installation's MCP server recognises its Pro licence again.
- **Keys and passwords stay in your Key Vault.** ✅ 2026-12-23 (3.1.111) -- The mail password and the Azure OpenAI and Shodan keys are kept only in your Key Vault, never written into the configuration file or shown on screen; every backup of the configuration file leaves them out.
- **Nothing private is written to disk.** ✅ 2026-12-23 (3.1.111) -- AI requests are never saved, and the asset collections write no JSON or Excel files; collected records go to the database and Log Analytics as before.
- **The audit trail shows a value only for fields known to be safe.** ✅ 2026-12-23 (3.1.111) -- Every other value is hidden and shows only its length; who changed what, and when, is recorded as before.

---

*Items still in progress or planned are tracked internally in the backlog. Only delivered, in-use
capabilities appear in this catalog.*

- **A fixed vulnerability is closed in your SQL database.** ✅ 2026-10-02 -- SecurityInsight keeps a vulnerability list in step with its findings: a new finding opens, a patched one closes as remediated only when the run that shows it was complete, and an asset that is missing or retired is held open or closed with its real reason.
- **The header shows how your install is updated from day one.** ✅ 2026-10-05 -- SecurityInsight records which update group your install belongs to when it is installed, so the web app header shows it from the first day instead of "not recorded" until the first update. You can also set it on the Settings page.

