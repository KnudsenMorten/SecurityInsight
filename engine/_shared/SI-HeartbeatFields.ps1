#Requires -Version 5.1
<#
    SecurityInsight Pro -- THE REMAINING TELEMETRY FIELDS ON THE HOURLY HEARTBEAT (#719; owner 2026-10-16 via Invardia: "i want
    data"). Eight optional fields of the identified heartbeat that caj-si-heartbeat sends every hour (SI-HeartbeatJob.ps1,
    Send-SIHeartbeatTick), each in EXACTLY the shape agreed with Invardia (validator live in Invardia 1.0.500, 2026-10-16):

      Pipeline  { runId, state, startedUtc, step, stepSinceUtc, lastEndedUtc, nextStartUtc, version }
                state running | idle | failed | succeeded | stopped -- the newest run record (cfg.FlowRun / cfg.FlowStepRun); nextStartUtc
                from the stored pipeline (cfg.JobFlow) by the runner's own rule (Get-SIJobFlowDue)
                + FLEET-STATUS-1 (2026-11-27): version = the version that run STARTED on (cfg.FlowRun.Version), null when not
                recorded; a run still Running whose runner has not beaten for KilledRunMinutes reads 'failed' with lastEndedUtc =
                its last beat + KilledRunMinutes; 'stopped' only for a run cancelled the product's way (State Cancelled), a run
                the runner ended Stopped reads 'failed'
                + THE PROGRESS AND ESTIMATED END (owner 2026-10-17: "give completion estimate of all env from last pipeline and
                show est completion"), its own switch SI_Uplink_SendPipelineEta (default ON on every ring):
                { stepsDone, stepsTotal, runningSteps[<= 12] { step, sinceUtc, prevMin, endUtc, estimate [, lastProgressUtc]
                [, progress] -- #1180, Invardia 452cb22c: the step's own progress record, each key only when known }, remainingSteps[<= 30]
                { step, group, estimateMin }, estimatedEndUtc, estimateConfidence, queuedRuns } (Get-SIPipelineEta: each step's
                estimate = its job's duration in the newest succeeded run; the steps of one group run together, so a group
                takes as long as its longest step). Invardia refusing these keys (4xx) = the heartbeat is sent again once with
                Pipeline WITHOUT them (Send-SIHeartbeatTick), so they never cost the rest of the record.
                + housekeepingRowsLeft (the LAST key when known, agreed with Invardia 2026-10-24): the rows of retired
                collections still waiting to be removed, index reads only (Get-SIHeartbeatHousekeepingSql); unknown = absent.
                + schedule { kind daily | interval | weekdays | weekly [, everyMinutes] } (#1823, framework PIPELINE-SCHEDULE-1):
                from the stored pipeline, else the default the runner takes; absent when the pipeline has no timer.
      Jobs      [<= 30] { name, lastStartUtc, lastEndUtc, lastResult?, durationMin, prevDurationMin, cpu, memoryGi, timeoutHours }
                lastResult succeeded | failed | stopped | running -- the pipeline's steps from the last 10 run records; the jobs
                that are never a step (updater, heartbeat, config backup) from their Container Apps executions; cpu / memory /
                run limit from ONE list of the install's jobs
      Sources   [<= 10] { source, lastGoodUtc, lastErrorCode, retries24h, throttled24h, lagMin }
                source defender | graph | azure | exposureGraph | logAnalytics -- from run health (SI_RunHealth_CL, ONE query);
                lastErrorCode = SecurityInsight's error class (the closed list of SI-ErrorClass.ps1); lagMin = the ingestion lag
                of the workspace (logAnalytics only): SI's run-health rows, else its job log (#1774)
      Database  { tier, dtu, maxSizeMb, usedMb, peakLogWritePct1h, minutesAtLimit1h } -- the Pro database from ARM + ONE
                metrics read; #904 (owner 2026-10-27): maxSizeMb / usedMb = the same cheap read as Counts.sqlMaxMb / sqlUsedMb
                (sys.database_files FILEPROPERTY SpaceUsed + DATABASEPROPERTYEX MaxSizeInBytes), taken from the Counts when
                they carry it -- a full database is seen before a write fails (Warnings si-data-1403 at 85 %)
                + #1210 (Invardia SQL-STATS-PROOF, its check PERF-01) EXACTLY three keys after the six: statsAsync, statsStalePct,
                statsRefreshedUtc -- ONE catalog read of the data database (Get-SIHeartbeatDatabaseStatsSql) and cfg.InstallState
                'StatisticsRefresh' (written by the pipeline's statistics refresh); a failed read leaves the three out
                + #1306 (behind DatabaseSendLoad, ON since Invardia accepted them 2026-11-23) two keys after those: tables [<= 15] { name,
                rows, reservedMb } and topQueries24h [<= 10] { queryHash, executions, durationMs, logicalReads } -- ONE read
                (Get-SIHeartbeatDatabaseLoadSql), never a query's text; a part that is not read is left out on its own
      Update    { installed, available, lastUpdaterRunUtc, lastUpdaterResult, nextUpdateUtc }
                lastUpdaterResult succeeded | failed | nothing-to-do -- cfg.InstallState 'UpdateState' + the updater's timer
                + signal, runningImages, imagePrune (#1424: { done, deleted, atUtc, version, repos[<= 20] { repo, before, kept,
                children, deleted, left, failed } } from cfg.InstallState 'ImagePrune', each value only when known) and revisions,
                each only when known, in that order
      Mail      { mailJob, lastSentUtc, lastFailedUtc, lastErrorCode, restriction, queued }
                mailJob present | missing (| unknown = the list of jobs could not be read, behind MailJobSendUnknown); restriction verified | not-verified | failed -- the two mail outboxes
                (cfg.ExemptionMail, cfg.SignInMail), cfg.InstallState 'MailRestriction', the mail step's records, the job by name
      Warnings  [<= 20] { code, sinceUtc } -- code ONLY from data-model/errors.locked.json (si-<area>-<nnnn>): the customer
                actions SecurityInsight already detects (Get-SIHeartbeatWarnings)
      Alerts    #1757 (framework HEARTBEAT-FIELDS v11, ALERT-MAIL-1 pt 4; accepted by Invardia 2026-12-21, every ring): { complete,
                open[<= 20] { type, object, severity, firstUtc, lastUtc, count, mailed }, level } -- the same codes as Warnings
                (every one, not only 20), each with its catalogue title and priority; complete = every source read and
                nothing cut (ConvertTo-SIHeartbeatAlerts)
      Security  { collectionUtc, domains[<= 4] { domain, reports, reportsComplete, findings, findingsCritical, findingsHigh,
                impactedAssets, detailedRows, cveDevicePairs, cveDevices, missingCves, recommendations, recommendationPairs } }
                domain endpoint | identity | azure | publicip -- the latest COMPLETE Risk Analysis collections
                (sidata.RaReportStatus + sidata.SummaryRow of ONE Summary collection) and the #719 Counts keys; never
                sidata.Finding; a domain without any report is left out, one with none complete is sent as 0 of n (3.1.121); partial = reportsComplete < reports
      Published { collectionId, collectionUtc, publishedUtc, copiedUtc, newestCompleteUtc } (2026-10-26, Invardia 1.0.593): the
                collection customers SEE (sidata.PublishedRun 'current') next to the newest complete one; left out when nothing is
                published yet. Its own switch; auto = ring 0 first (ConfirmedRings).
      LastRun   { runId, kind, startedUtc, endedUtc, totalSec, result, collectionUtc, steps[<= 40] { step, startedUtc, sec, result [, code, class -- a failed step's si-* code and cause class, 3.1.83] } [, version] [, firstOfModel]
                [, reportsNotComplete { total, count, withoutResult, names[<= 10] }] [, reportsNotApplicable { count, items[<= 40] { name, reason } }] }
                (3.1.121: sent whenever a run ended, also with count 0; total = the reports of the run, count = of them not completed
                by it, withoutResult = of those with no earlier complete result; reason switched-off | no-data-source | no-licence |
                removed (no longer in this version, renamed -- its old name -- or the customer's own and deleted; named when a result
                where it was not complete is stored, and until 90 days after its last stored verdict). Over 40 items: of those that were
                not complete in an earlier run removed / switched-off first, then no-data-source / no-licence, then the others. Left
                out only when not readable, or when no Risk Analysis has ever recorded a report. ONLY here, never in a per-version list)
                (FLEET-STATUS-1: a KILLED run -- see Pipeline -- is the last run, result failed, endedUtc = its detection time;
                result cancelled only for a run cancelled the product's way, a run ended Stopped is failed. version = the version
                the run STARTED on, the LAST key, left out when not known -- Invardia FLEET-TELEMETRY-1, live 9f8e838)
                (#1423, 3.1.53: every key only when known -- never null; sent on every ring; over 40 steps the most relevant go:
                failed, cancelled, then the newest that ran, skipped last -- in run order, the others named once a day)
                (#1395 LAST-RUN-1, owner 2026-11-26: "complete last run time" / "also time for each phase and total"; Invardia
                ACCEPTED the shape, soft): the LAST FINISHED run of the WHOLE pipeline, complete or not (a person's run of one
                stage / step is never it) -- cfg.FlowRun (the newest run of RunFinished by IX_FlowRun_Started) + its steps by PK_FlowStepRun, ONE read of the settings database; collectionUtc
                = the Detailed collection that run published (sidata.PublishedRun 'current' when its FlowRunId is the run's, ONE
                key read of the data database), else null. kind full | manual | scheduled | resume, result complete | cancelled |
                failed | partial, a step's result ok | failed | skipped | cancelled. No finished run / a read that fails = LEFT
                OUT, never a made-up value. Its own switch; auto = every ring (ConfirmedRings, #1423).
      DataOut  [<= 10, unique by output] { output, phase, batchId, startedUtc, rowsPlanned, rowsSent, rowsHeld, rowsPerSec,
                lastProgressUtc, stalled, lastEndedUtc, lastResult, lastErrorCode, heldReason } (#1043, AGREED with Invardia
                2026-11-01): one entry per data-out output, running or last finished -- from cfg.DataOutBatch (the progress the
                writer records there, batched) and cfg.ConnectorRun (the newest run of each data-out connector), ONE read when
                the heartbeat is built; nothing is added to the send. output + phase (read | build | send | close | readback |
                idle | held | failed) required; every other value soft (null when not known). lastResult complete | partial |
                held | failed; lastErrorCode only a catalogue code (si-snow-1301 for a ServiceNow output held by its check), else
                null; heldReason column-too-long | mapping | connection | auth | other -- never free text. Read = ONE array, an
                empty one too (no outputs). Its own switch; auto = ring 0 first (ConfirmedRings).
                #1188 (3.1.2): rowsHeld is the REAL holds only -- a row sent with u_action held because its finding is not in
                this run is kept open, not held, and is counted in cfg.DataOutBatch.KeptOpenRows. Its own key (rowsKeptOpen) is
                sent as the LAST key of each entry, a whole number (null when not known), behind DataOutSendKeptOpen = $true
                (Invardia accepts it since its deploy b03e7e72, 2026-11-11).
                #1237 (Invardia's wire contract 2026-11-13, "a held install must never go quiet"): an output whose newest
                attempt was held because the collection is not trusted (the data sync's record cfg.InstallState
                'DataOutTrust') reads phase / lastResult 'held', heldReason 'untrusted', + the SOFT keys heldSinceUtc /
                newestTrustedUtc after the others, each only when known -- behind DataOutSendTrustHold = $true.
      BuildPool { tier, count, building, checkedUtc } (framework rule 11g, 2026-11-05): a PRIVATE install's image build pool --
                tier as Azure names it (S2), its agents now (0 between builds), building = a run of the registry is Queued /
                Started / Running. Only an install with an agent pool sends it. NOT YET CONFIRMED by Invardia (its wire contract
                is closed: an unknown key drops the heartbeat): CONFIRMED live by Invardia 2026-11-05 (1a3a21c3) -- every ring;
                its own switch SI_Uplink_SendBuildPool 'off' turns it off.
      UplinkBacklog { pending, oldestUtc, checkedUtc } (framework 8.4, agreed with Invardia 2026-11-05): the run reports kept
                unsent in the install's outbox (cfg.UplinkOutbox, SI-UplinkOutbox.ps1) -- pending = how many (whole number >= 0),
                oldestUtc = when the oldest was kept (null when none), checkedUtc = when this was read (ALWAYS set: Invardia drops
                the field without it). EXACTLY these three keys. Caught up = pending 0 / oldestUtc null -- a value, never left
                out as "empty". Invardia judges "more than one cycle behind" from oldestUtc. Only an install with the Pro
                database sends it. DEPLOYED by Invardia 2026-11-05 (f0f2403b; its wire contract is closed): ON on every
                ring; its own switch SI_Uplink_SendUplinkBacklog 'off' turns it off.
      ScopedDirectory { complete, groupsNamed, groupsFresh, appState, oldestCompleteUtc, graphLookup, checkedUtc } (Invardia
                2026-12-05: a soft top-level key for every product) -- whether the product's scoped directory read is complete
                and fresh: complete = every group the product names and its own sign-in application read completely within
                the freshness window; groupsNamed / groupsFresh whole numbers 0..10000; appState fresh | stale | unknown;
                oldestCompleteUtc the oldest complete group read (null: none); graphLookup = the web app's own directory
                lookup on / off / not recorded (null); checkedUtc when this was read (required). EXACTLY these keys in this
                order; not known = left out. OFF on every ring until Invardia's contract carries it (ConfirmedRings, ONE line).
      Sizing    { countedUtc, webAppAlwaysOn (WEBAPP-ONDEMAND-1 point 4: the install's choice, reported here only), items[<= 20] { name, kind app | job | sql, reservedCpu, reservedMemGi, sku, peakCpu7d, peakMemGi7d,
                dtuP95Pct7d, dtuMaxPct7d [, dtuAvgPct7d, cpuAvgPct7d, cpuMaxPct7d: sql only], autoRaises[<= 3, newest first; sql
                none] { atUtc, from, to, reason oom-restart | cpu-sustained | other }, minReplicas, overridePinned } } (#1509
                framework SIZING-1, the shape shared by SI / PIM / EPS / ScheduleIT; #1548: EXACTLY Invardia's validator,
                heartbeatstate.ts:91-121, at most 12 000 bytes) -- the record cfg.InstallState 'Sizing' (the updater's sizing step
                and the 15-minute guard write it), with the WEB APP read LIVE on every heartbeat (#1548: its reserved size and
                minReplicas from ARM; webAppAlwaysOn = the setting / the app's tag / the default, as Resolve-SIWebAppAlwaysOn
                decides). ON on every ring and ALWAYS sent (#1548, owner 2026-12-04 "make sure all solutions report it daily"):
                SI_Uplink_SendSizing no longer turns it off.
      WebApp    { restarts1h, restarts24h, probeFailures1h, lastRestartUtc, lastRestartReason, readUtc } (3.1.86, framework
                WEBAPP-HEALTH-SIGNAL-1 + HEARTBEAT-FIELDS; Invardia 1.0.1674) -- the web app's container restarts and failed
                health probes, from ONE query of its Container Apps system log in the install's own workspace (the read
                Sources already makes): ConvertFrom-SIHeartbeatWebAppRows. EXACTLY these six keys; ON on every ring (owner:
                health telemetry on by default for identified installs; anonymous installs send no tick at all); no web app
                or a read that fails = left out (said once), never zeros that are not known.
      JobEnds   [<= 40] { job, runs24h, bad24h, badInARow, lastBadUtc, lastGoodUtc, lastBadReason, memoryPeakPercent, readUtc,
                runsPerDay } (framework JOB-ENDS-1) -- how each of the install's own jobs ended, from Azure's list of its runs:
                SI-JobEnds.ps1, where every key is explained. A job whose newest runs cannot be read is left out. On
                for every ring (ConfirmedRings, ONE line).

    THE RULES (the same as Collections, #718):
      * identified heartbeats only; each field behind ITS OWN switch (SI_Uplink_Send<Field>, job variable
        SI_UPLINK_SEND<FIELD>): on / off / a ring list / auto = the rings in ConfirmedRings (every ring, 0-3,
        since 2026-10-17). REMOVE-ME (#719): once every install sends them, drop the switches ('off' still turns a field off).
      * values: the closed lists EXACTLY as written; times ISO-8601 UTC or null; counts whole numbers >= 0 or null; NO free
        text in Pipeline..Warnings. Every value is checked against the agreed schema (Test-SIHeartbeatField) before it goes
        on the record -- a value that does not pass is left out, never sent half-right.
      * each field is read in its OWN try: a field that cannot be read is left out, never the heartbeat.
      * cheap: index reads on the two databases, ONE Container Apps job list (+ the executions of the at most three jobs that
        are never a step), ONE database GET + ONE metrics read, ONE Log Analytics query per tick. JobEnds adds one short read per
        job of the install, one attempt each, inside a time of its own (JobEndsBudgetSec), and stops at the first 429.
      * the identified heartbeat stays under 48 KB: over it, fields are dropped in a fixed order (Get-SIHeartbeatFieldDropOrder)
        and that is said once.
      * a heartbeat Invardia refuses WITH them is sent again once WITHOUT them (Get-SITelemetryOptionalFields).

    PS 5.1 and 7. No PowerShell modules. A test session never reads a database, ARM or Log Analytics (every reader is a seam).
#>
# DATA-SI3-043: the install's topology (subscription, resource group, storage, workspace) comes from the install record only
if (-not (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue)) { $siTopoLib = [IO.Path]::Combine($PSScriptRoot, 'SI-InstallNames.ps1'); if (Test-Path -LiteralPath $siTopoLib) { . $siTopoLib } }

if (-not (Get-Command -Name Get-SIErrorClass -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-ErrorClass.ps1')) }
if (-not (Get-Command -Name Get-SIErrorCatalogue -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-UplinkCauses.ps1')) }
if (-not (Get-Command -Name Get-SIJobFlowDue -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-JobFlow.ps1')) }
if (-not (Get-Command -Name Get-SIHeartbeatCronNext -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-CronNext.ps1')) }
# framework 8.4: UplinkBacklog -- the run reports kept unsent in the outbox
if (-not (Get-Command -Name Get-SIRunPlannedReports -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-RunPlannedReports.ps1')) }
if (-not (Get-Command -Name ConvertTo-SIUplinkBacklog -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-UplinkOutbox.ps1')) }
# framework SEC-LANE-1: Update.runningImages -- the images the install RUNS (the rule and the registry reader)
if (-not (Get-Command -Name Get-SIRunningImages -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-ImageOnlyRelease.ps1')) }
# #1335: Database.tierAdvice -- the measured tier recommendation (the rule and its wire check)
if (-not (Get-Command -Name Get-SIDatabaseTierAdvice -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-DatabaseTierAdvice.ps1')) }

# framework JOB-ENDS-1: JobEnds -- how the install's jobs ended (uses the contract and the helpers of this file when it runs)
if (-not (Get-Command -Name Get-SIHeartbeatJobEndsLive -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-JobEnds.ps1')) }

$script:SIHeartbeatFields = @{
    # the fields in the order they go on the record (Published: 2026-10-26, agreed with Invardia -- what customers see)
    # #1567: SignIn (framework HEARTBEAT-FIELDS, Invardia's any-product SIGNIN_STATE_CONTRACT, soft) after Sizing
    # 3.1.86: WebApp (framework WEBAPP-HEALTH-SIGNAL-1 + HEARTBEAT-FIELDS, Invardia's any-product WEBAPP_STATE_CONTRACT) last
    # #1639: TrustLayer (framework CUSTOMER-TRUST-LAYER-1 + HEARTBEAT-FIELDS, soft; LIVE at Invardia since 2026-12-09) after WebApp
    # 3.1.107 (framework HEARTBEAT-FIELDS v17, live at Invardia 2026-12-19): Backup and SettingsChanged last
    Names            = @('Pipeline', 'Jobs', 'Sources', 'Database', 'Update', 'Mail', 'Warnings', 'Security', 'Published', 'LastRun', 'DataOut', 'BuildPool', 'UplinkBacklog', 'Sizing', 'ScopedDirectory', 'SignIn', 'WebApp', 'TrustLayer', 'ResourceGroup', 'Backup', 'SettingsChanged', 'Alerts', 'JobEnds')
    # REMOVE-ME (#719): the rings whose heartbeat carries each field while its switch is 'auto' -- EVERY ring since 2026-10-17
    # (Invardia's validator has taken the eight fields since its migration 118; owner: "i want data" / "i need to see it in my
    # backend via telemetry"). SI_Uplink_Send<Field> 'off' still turns a field off per install; then drop the switches.
    ConfirmedRings   = @{ Pipeline = @(0, 1, 2, 3); Jobs = @(0, 1, 2, 3); Sources = @(0, 1, 2, 3); Database = @(0, 1, 2, 3); Update = @(0, 1, 2, 3); Mail = @(0, 1, 2, 3); Warnings = @(0, 1, 2, 3); Security = @(0, 1, 2, 3)
                         # Published and DataOut: Invardia accepts both on EVERY ring (SI_HEARTBEAT_CONTRACT, Invardia
                         # 2026-11-20), Pro and Community alike. SI_Uplink_SendPublished / SI_Uplink_SendDataOut 'off' still
                         # turns one off per install. (Published was ring 0 only since 2026-10-26, DataOut rings 0-1 since 2026-11-02.)
                         Published = @(0, 1, 2, 3)
                         DataOut = @(0, 1, 2, 3)
                         # REMOVE-ME (framework rule 11g, 2026-11-05): BuildPool { tier, count, building, checkedUtc } -- a private
                         # install's image build pool. Invardia's wire contract is CLOSED (an unknown key drops the heartbeat), so it
                         # Invardia confirmed it live 2026-11-05 (1a3a21c3): every ring. Only an install that HAS an agent pool sends it.
                         BuildPool = @(0, 1, 2, 3)
                         # REMOVE-ME (framework 8.4, 2026-11-05): UplinkBacklog { pending, oldestUtc, checkedUtc } -- the run reports kept
                         # unsent. Invardia's wire contract is CLOSED (an unknown key has dropped whole heartbeats); Invardia DEPLOYED
                         # the field 2026-11-05 (f0f2403b): every ring. SI_Uplink_SendUplinkBacklog 'off' still turns it off per install.
                         UplinkBacklog = @(0, 1, 2, 3)
                         # REMOVE-ME (#1395 LAST-RUN-1, owner 2026-11-26): LastRun -- the last FINISHED pipeline run, its total and
                         # each step. Invardia's parser carries it LIVE (SI_HEARTBEAT_CONTRACT.LastRun, heartbeatstate.ts, soft: a
                         # bad value drops LastRun alone; steps at most 40 since 844f8562), so #1423 (3.1.53) sends it on EVERY
                         # ring. SI_Uplink_SendLastRun 'off' still turns it off per install.
                         LastRun = @(0, 1, 2, 3)
                         # #1548 (3.1.81, framework WEBAPP-ONDEMAND-1 point 4; owner 2026-12-04 "make sure all solutions report
                         # it daily"; Invardia confirmed the SIZING block live, heartbeatstate.ts SIZING): Sizing on EVERY ring --
                         # and it is in AlwaysSentFields below, so SI_Uplink_SendSizing no longer turns it off (an unknown ring too).
                         Sizing = @(0, 1, 2, 3)
                         # ScopedDirectory (Invardia 2026-12-05: a soft top-level key for every product; PEOPLE-SEARCH-1 expand-then-
                         # contract): was OFF until Invardia's contract carried it live. #1624 (owner 2026-12-08 "health telemetry
                         # must be on acrosss all solutions"): Invardia's heartbeatstate.ts SCOPED_DIRECTORY_STATE_CONTRACT carries
                         # it (soft: a bad shape drops ScopedDirectory alone, never the heartbeat; the same seven keys in the same
                         # order as Fields.ScopedDirectory) -- every ring. SI_Uplink_SendScopedDirectory 'off' still turns it off.
                         ScopedDirectory = @(0, 1, 2, 3)
                         # #1567 (framework HEARTBEAT-FIELDS SignIn, agreed SI + PIM + Invardia 2026-10-20): Invardia's validator
                         # takes it from every product (heartbeatstate.ts SIGNIN_STATE_CONTRACT, soft: a bad shape drops SignIn
                         # alone) and PIM / EPS send it -- every ring; job variable SI_UPLINK_SENDSIGNIN 'off' turns it off
                         SignIn = @(0, 1, 2, 3)
                         # 3.1.86 (framework WEBAPP-HEALTH-SIGNAL-1; owner 2026-12-08: health telemetry ON by default for
                         # identified installs; Invardia back office 1.0.1674 takes the block, soft: a bad block drops alone):
                         # every ring; job variable SI_UPLINK_SENDWEBAPP 'off' turns it off
                         WebApp = @(0, 1, 2, 3)
                         # #1639 (framework CUSTOMER-TRUST-LAYER-1; Invardia 2026-12-11: TrustLayer is LIVE in its heartbeat
                         # contract, soft -- a bad block drops alone): every ring; job variable SI_UPLINK_SENDTRUSTLAYER 'off' turns it off
                         TrustLayer = @(0, 1, 2, 3)
                         # 3.1.97 (framework HEARTBEAT-FIELDS v14 / ENDPOINTS 8.9): ResourceGroup -- the install's own resource group name,
                         # a top-level SOFT string. LIVE at Invardia 2026-12-16 (d4d596334, migration 284): every install sends it --
                         # it is in AlwaysSentFields, so it has no switch
                         ResourceGroup = @(0, 1, 2, 3)
                         # 3.1.107 (framework HEARTBEAT-FIELDS v17, Invardia LIVE 2026-12-19 18:36Z, heartbeatstate.ts
                         # BACKUP_STATE_CONTRACT, soft: a bad block drops alone): every ring; SI_Uplink_SendBackup /
                         # SI_Uplink_SendSettingsChanged 'off' still turns one off per install
                         Backup = @(0, 1, 2, 3)
                         SettingsChanged = @(0, 1, 2, 3)
                         # >>> THE SWITCH (#1757, framework HEARTBEAT-FIELDS v11 Alerts with complete): Invardia ACCEPTED SI's
                         # shape 2026-12-21 (closed wire contract) -- every ring from 3.1.110; SI_Uplink_SendAlerts 'off' per install
                         Alerts = @(0, 1, 2, 3)
                         # >>> THE SWITCH (framework JOB-ENDS-1): JobEnds. On for every ring: Invardia takes it since 2026-12-30.
                         # SI_Uplink_SendJobEnds 'on' / 'off' (job variable SI_UPLINK_SENDJOBENDS) decides per install
                         JobEnds = @(0, 1, 2, 3) }
    # #1548: the fields EVERY install sends on every heartbeat, whatever their SI_Uplink_Send<Field> says (the owner wants them
    # daily from every install; a test's -Switch still overrides)
    # 3.1.97: ResourceGroup too (framework HEARTBEAT-FIELDS v14, live at Invardia: "Send resourceGroup from 3.1.97")
    AlwaysSentFields = @('Sizing', 'ResourceGroup')
    # over the size limit the fields go in THIS order (the least needed first); Collections (#718) is in the list too.
    # #1540: SupportSessions (up to 20 sessions, Invardia keeps its own record of them too) goes early, and SupportChanges
    # (owner 2026-12-16, behind its switch) right after it
    # #1548: Sizing (at most 12 000 bytes, Invardia's SIZING_MAX_BYTES) goes after Database -- never the first field dropped
    # 3.1.86: WebApp (six small keys) goes late -- the web app restart control reads "not known" without it
    # #1639: TrustLayer (at most ~2.5 KB: 10 certificates, 40 names) goes late -- the trust layer control reads "not known" without it
    # 3.1.107: SettingsChanged and Backup (two small blocks) go early, right after Jobs -- Invardia reads "not told" without them
    # #1757: Alerts right after Backup (Warnings carries the same codes and goes late)
    DropOrder        = @('Jobs', 'SettingsChanged', 'Backup', 'Alerts', 'ScopedDirectory', 'SupportSessions', 'SupportChanges', 'BuildPool', 'Security', 'DataOut', 'LastRun', 'Sources', 'Collections', 'Database', 'Sizing', 'JobEnds', 'Mail', 'Update', 'Published', 'UplinkBacklog', 'SignIn', 'WebApp', 'TrustLayer', 'Repairs', 'ResourceGroup', 'Warnings', 'Pipeline')
    # #1395 LAST-RUN-1 (Invardia's accepted shape, 2026-11-26): the closed lists and caps of LastRun
    LastRunKinds       = @('full', 'manual', 'scheduled', 'resume')
    LastRunResults     = @('complete', 'cancelled', 'failed', 'partial')
    LastRunStepResults = @('ok', 'failed', 'skipped', 'cancelled')
    # 3.1.83 (Invardia back office 1.0.1608, soft: a bad value drops only that field): a FAILED step's code (si-*) and cause class
    LastRunStepFields  = @('step', 'startedUtc', 'sec', 'result', 'code', 'class')
    # #1423: Invardia's cap (heartbeatstate.ts LastRun.steps max 40)
    MaxLastRunSteps    = 40
    # 3.1.121: LastRun.reportsNotComplete { total, count, withoutResult, names[<= 10] } and reportsNotApplicable { count, items[<= 40] { name, reason } }
    LastRunNotCompleteFields = @('total', 'count', 'withoutResult', 'names')
    LastRunNotApplicableReasons = @('switched-off', 'no-data-source', 'no-licence', 'removed')
    MaxLastRunReportNames = 10; MaxLastRunReportItems = 40
    # 3.1.122 (Invardia): 'removed' ends this long after the report's last stored verdict (the verdicts themselves are never deleted by age)
    LastRunRemovedDays = 90
    LastRunIdMax       = 80
    # a pipeline run whose record still says Running / Starting but whose runner has not beaten for this long was KILLED (its
    # executions stopped or crashed): Pipeline reads 'failed' and LastRun takes it as 'failed', both with endedUtc = its last
    # beat + this. The runner calls a beat older than 15 minutes dead and resumes the run on its next 5-minute wake-up
    # (SI-JobFlow StaleAfterMinutes) -- twice that, so a run the runner resumes normally never flips to 'failed' and back.
    # Invardia reads a Pipeline still 'running' with a stale beat as 'unknown' after 2 h; this ends it well before.
    # IT CAN FLIP BACK (on purpose): 'failed' is what the record says NOW. A runner that resumes the run LATER (after more than
    # 30 minutes -- its wake-up was held, e.g. an update ran) beats it again, so the next heartbeat reads it 'running' (and
    # LastRun goes back to the run before it) until it really ends; the heartbeat never writes the run record.
    KilledRunMinutes    = 30
    # FLEET-STATUS-1: an update's "installing now" mark (cfg.InstallState 'UpdateState'.updating) is honoured this long; older =
    # the update died part-way (the decided install clears it, and the next updater run's save always does; a roll takes well
    # under an hour), read as failed. Only how the heartbeat READS the mark -- it never stops or limits an update. KNOWN EDGE:
    # an update that really takes longer than this reads 'failed' while it is still running (until it saves its result)
    UpdateInProgressMaxHours = 6
    # framework rule 11g: the ACR tiers an agent pool can have; the registry and its runs are read with these api-versions
    BuildPoolTiers   = @('S1', 'S2', 'S3', 'I6')
    ArmAcrApi        = '2023-07-01'
    ArmAcrTasksApi   = '2019-06-01-preview'
    BuildPoolActiveRuns = @('Queued', 'Started', 'Running')
    MaxBytes         = 48 * 1024
    # framework 8.4: Invardia's cap on UplinkBacklog.pending (its heartbeat state contract)
    UplinkBacklogMax = 1000000
    # the closed lists and caps agreed with Invardia (2026-10-16)
    PipelineStates   = @('running', 'idle', 'failed', 'succeeded')
    # #1035 (2026-11-01): a run that was STOPPED or CANCELLED before its end reads 'stopped' -- NOT YET AGREED with Invardia,
    # so behind its own switch SI_Uplink_SendPipelineStopped, OFF on every ring (auto = PipelineStoppedRings, none). While
    # it is off such a run reads 'idle'; a heartbeat Invardia refuses with 'stopped' is sent again with 'idle'.
    # REMOVE-ME once Invardia takes it: move 'stopped' into PipelineStates and drop the switch.
    PipelineStoppedState = 'stopped'
    # Invardia 2026-11-20: 'stopped' and an open Pipeline object are accepted today (packages/core/src/heartbeatstate.ts:81)
    # -- on, on every ring; the per-install 'off' still turns it off
    PipelineStoppedRings = @(0, 1, 2, 3)
    # the run states a stopped run ends in (SI-JobFlow: RunFinished minus Succeeded / Failed)
    PipelineStoppedRunStates = @('Stopped', 'Cancelled')
    JobResults       = @('succeeded', 'failed', 'stopped', 'running')
    # 3.1.122: a job that did nothing because of the licence -- Invardia's word (2026-12-25), no failure there: sent
    # and allowed only with the switch on (Test-SIHeartbeatLicenceNotRunOn)
    JobNotRunResult  = 'skipped'
    Sources          = @('defender', 'graph', 'azure', 'exposureGraph', 'logAnalytics')
    UpdateResults    = @('succeeded', 'failed', 'nothing-to-do')
    MailJobStates    = @('present', 'missing')
    # the list of jobs could not be read: 'unknown', never read as missing. Agreed 2026-12-29 (MAIL-JOB-UNKNOWN-1), sent only
    # once Invardia says it is live there. >>> THE SWITCH: MailJobSendUnknown. $false = never sent; Mail then stays out of that
    # report, as before.
    MailJobSendUnknown = $false
    MailJobUnknown   = 'unknown'
    MailRestrictions = @('verified', 'not-verified', 'failed')
    # #1568 (framework ONE-SENDER-1 D + A1, Invardia's SI_HEARTBEAT_CONTRACT.Mail: sender / drift / mode soft, live since
    # 2026-11-25/26; PIM sends the same three, PIM-Uplink.ps1): after the agreed six, each only when known, in this order --
    # sender = the install's ONE sender (SI_Mail_From), mode = how it sends (graph | smtp), drift = a send went out from
    # another address, or the send right was checked on another mailbox than the sender
    MailOneSenderFields = @('sender', 'mode', 'drift')
    MailModes        = @('graph', 'smtp')
    MailSenderPattern = '^[^\s@<>"]{1,64}@[A-Za-z0-9.-]{1,189}$'
    # #1567 SignIn: the sign-in front's container name, the layers (heartbeatstate.ts SIGNIN_LAYERS), the authConfigs api
    SignInFrontContainer = 'signin-front'
    SignInLayers     = @('signin-front', 'easyauth', 'none')
    # #1296: si-upd-0807 is raised from the nightly update's record only while it is this fresh (an update that stopped running
    # never keeps an old record alive)
    RgOwnerTagRecordDays = 3
    # #1654: SignIn.version is never empty -- Invardia's VERSION shape (heartbeatstate.ts), else the literal 'none'
    SignInVersionPattern = '^[0-9A-Za-z.+-]{1,50}$'
    SignInVersionNone    = 'none'
    ArmAuthConfigApi = '2024-03-01'
    # 3.1.86 WEBAPP-HEALTH-SIGNAL-1: the WebApp block's closed list and cap (Invardia's WEBAPP_COUNT_MAX), and the ONE read
    # behind it -- the Container Apps system log of the install's environment, which reaches the install's own SI workspace
    # (Get-SIEnvironmentLogSettingBody, #220) and is read with the Log Analytics read the heartbeat already makes for Sources
    # (Invoke-SITelemetryLaQuery, the job's own identity): NO new right. The event reasons below are the platform's own.
    WebAppRestartReasons = @('probe-failed', 'oom', 'crash', 'deploy', 'scale', 'unknown')
    WebAppCountMax       = 10000
    WebAppLogTable       = 'ContainerAppSystemLogs'
    WebAppLookbackHours  = 48
    WebAppMaxEvents      = 3000
    WebAppNameRe         = '^[a-z0-9][a-z0-9-]{0,62}$'
    # a failed probe of the same replica this long before a restart names it probe-failed
    WebAppProbeNearMinutes = 15
    Domains         = @('endpoint', 'identity', 'azure', 'publicip')
    MaxJobs = 30; MaxSources = 10; MaxWarnings = 20; MaxDomains = 4
    # #1043 DataOut (agreed with Invardia 2026-11-01): the closed lists, the caps, the stall rule
    DataOutPhases      = @('read', 'build', 'send', 'close', 'readback', 'idle', 'held', 'failed')
    DataOutRunPhases   = @('readback', 'read', 'build', 'send', 'close')
    DataOutResults     = @('complete', 'partial', 'held', 'failed')
    # #1237 (Invardia's wire contract, 2026-11-13): 'untrusted' = the newest attempt was held because the collection is not trusted
    DataOutHeldReasons = @('column-too-long', 'mapping', 'connection', 'auth', 'other', 'untrusted')
    MaxDataOut = 10; DataOutStallMinutes = 10
    # #1237 (Invardia 2026-11-13: "a held install must never go quiet"): an output whose newest data-out attempt was HELD because
    # the collection is not trusted (the data sync's record, cfg.InstallState 'DataOutTrust') reads phase / lastResult 'held',
    # heldReason 'untrusted', + two SOFT keys after the others, each only when known (never null): heldSinceUtc = the first run
    # of the current row of held runs, newestTrustedUtc = the CollectionTime of the newest trusted collection. Invardia raises a
    # LASTING hold itself from the two. >>> THE SWITCH: DataOutSendTrustHold ($false = the entries as before 3.1.16).
    DataOutTrustHeldReason = 'untrusted'
    DataOutTrustFields     = @('heldSinceUtc', 'newestTrustedUtc')
    DataOutSendTrustHold   = $true
    # 3.1.77 (agreed with Invardia 2026-12-03; built OFF until its receiver took them) -- 3.1.78: both ON, Invardia's receiver
    # (1.0.1529) accepts heldSinceUtc on any held entry and heldReason 'missing-column' + si-snow-1301; $false = the entries
    # exactly as before (the fallback should Invardia ever refuse them): (a) heldSinceUtc on EVERY held entry, not only 'untrusted' -- the StartedAt of
    # the first held run after the output's newest complete / partial run (the K 'run' row's HeldSince), ISO-8601 UTC, a soft
    # key after the others, only when known (never null); >>> THE SWITCH: DataOutSendHeldSince. (b) heldReason
    # 'missing-column' for "the column X is missing in T: its values would be lost" (checked before the mapping words; with it
    # lastErrorCode si-snow-1301, as for the other named reasons); off = 'other' exactly as before. >>> THE SWITCH:
    # DataOutSendMissingColumnReason.
    DataOutHeldSinceField          = 'heldSinceUtc'
    DataOutSendHeldSince           = $true
    DataOutMissingColumnReason     = 'missing-column'
    DataOutSendMissingColumnReason = $true
    # the catalogue code of a ServiceNow output held by its check (data-model/errors.locked.json); every other result: null
    DataOutSnowHeldCode = 'si-snow-1301'
    # #1188 (owner 2026-11-11; Invardia 2026-11-11 asked for it): rowsHeld counts ONLY the real holds since 3.1.2 -- the rows
    # sent with u_action 'held' because their finding is not in this run are KEPT OPEN (cfg.DataOutBatch.KeptOpenRows), not
    # held. Their own count -- rowsKeptOpen, an integer per DataOut entry (the name Invardia accepted 2026-11-11, beside
    # rowsPlanned / rowsSent / rowsHeld) -- is SENT: Invardia's wire contract is CLOSED (an unknown key can drop the whole
    # heartbeat), and its backend accepts rowsKeptOpen since its deploy b03e7e72 (live 2026-11-11).
    # >>> THE SWITCH (#1188): DataOutSendKeptOpen. $true = the agreed fourteen keys + rowsKeptOpen (the last key); $false = the
    # >>> fourteen only (a fallback should Invardia ever refuse the key). The ONLY place to change.
    DataOutKeptOpenField = 'rowsKeptOpen'
    # findings closed in the last 7 days because another entry replaced their machine: a whole number, the very last key of an entry and only when known
    # (Invardia accepts it since 2026-12-31). Counted by the sending at its end (Save-SIDataOutReplacedWeek); older than 8 days = not known
    DataOutReplacedWeekField = 'rowsClosedReplaced7d'
    DataOutSendKeptOpen  = $true
    # the pipeline's progress and estimated end -- extra keys of Pipeline, after its agreed seven, behind their own switch
    # (SI_Uplink_SendPipelineEta). ON by default on every ring (owner 2026-10-17); a refusal resends Pipeline without them.
    PipelineEtaFields   = @('stepsDone', 'stepsTotal', 'runningSteps', 'remainingSteps', 'estimatedEndUtc', 'estimateConfidence', 'queuedRuns')
    RunningStepFields   = @('step', 'sinceUtc', 'prevMin', 'endUtc', 'estimate')
    # #1180 (Invardia 452cb22c, 2026-11-11): two OPTIONAL keys of a running step, after the five, in this order, each only when
    # known (never null, never empty): lastProgressUtc = when the step's own progress record last moved (never in the
    # future); progress = what it has done, in words ("batch 161 of 266"), at most 80 characters of RunningStepProgressChars
    RunningStepOptionalFields = @('lastProgressUtc', 'progress')
    RunningStepProgressMax    = 80
    RunningStepProgressChars  = 'A-Za-z0-9 .,:%()/_-'
    RemainingStepFields = @('step', 'group', 'estimateMin')
    StepEstimates       = @('known', 'overdue', 'unknown')
    EtaConfidences      = @('known', 'partial', 'overdue')
    MaxRunningSteps = 12; MaxRemainingSteps = 30
    PipelineEtaRings    = @(0, 1, 2, 3)
    # the rows of retired collections still waiting to be removed (agreed with Invardia 2026-10-24: no database-load ticket
    # while it is > 0) -- the LAST key of Pipeline when known (Get-SIHeartbeatHousekeepingRowsLeft); absent = not known
    PipelineHousekeepingField = 'housekeepingRowsLeft'
    # #1491 (Invardia 2026-11-28): normalRunMinutes -- the longest recent successful FULL run in whole minutes
    # (Get-SIPipelineNormalRunMinutes), so a source is judged "behind" against the install's own schedule + run length, never
    # a flat number of hours. A framework key, optional, after the progress keys and before stalledSteps / housekeepingRowsLeft.
    # 3.1.97: LIVE at Invardia (framework HEARTBEAT-FIELDS v15, SI-RUN-PROGRESS-STORE-1, 2026-12-16T19:26:49Z) -- sent whenever it
    # is known; its switch is gone. Whole minutes 1..PipelineNormalRunMax; a value outside that is never sent (left out = not known).
    PipelineNormalRunField = 'normalRunMinutes'
    PipelineNormalRunMax   = 10080
    # #1823 (framework PIPELINE-SCHEDULE-1, HEARTBEAT-FIELDS v22, live at Invardia 2026-12-25; a SOFT field): schedule
    # { kind[, everyMinutes] } -- when the next full run starts; after normalRunMinutes, left out when the pipeline has no timer
    PipelineScheduleField  = 'schedule'
    PipelineScheduleKinds  = @('daily', 'interval', 'weekdays', 'weekly')
    PipelineScheduleMaxMin = 10080
    # a start owed because the run before was still going at its time: that run's end + this many minutes (agreed with
    # Invardia 2026-12-25) -- a FIXED time, still to come right after a run ended, so its missed-start alarm is never false
    PipelineOwedAfterRunMinutes = 180
    # 2026-10-29 (owner): the running steps far past their last run's time with no progress -- an optional key of Pipeline after
    # the progress keys and before housekeepingRowsLeft, present only when there is one; a refusal resends Pipeline without it
    PipelineStalledField = 'stalledSteps'
    StalledStepFields    = @('step', 'sinceUtc', 'lastProgressUtc')
    MaxStalledSteps      = 12
    # #1753 (framework HEARTBEAT-QUEUED-REQUESTS-1, a SOFT field; LIVE at Invardia 2026-12-20, invardia.com 1.0.2020 =
    # HEARTBEAT-FIELDS v18): what waits in the run queue -- an optional key of Pipeline after stalledSteps and before
    # housekeepingRowsLeft: 1..5 entries, oldest first, each exactly { kind, target, trigger, requester, queuedUtc }; left out
    # (never []) when nothing waits, the queue is not read, or the switch is off. requester is a CLASS, never the stored text
    # (a person's sign-in name never leaves the install). target: Invardia's own check, mirrored exactly (QueuedRequestTarget):
    # letters, digits, spaces and . _ ( ) / : - only, 1-64 characters; null only for kind pipeline -- an entry outside it is
    # dropped alone, never the field.
    # >>> THE SWITCH: PipelineQueueRings -- every ring since 3.1.109 (Invardia: 'queuedRequests live'); per install 'off' still turns it off.
    PipelineQueueField      = 'queuedRequests'
    QueuedRequestTarget     = '^[A-Za-z0-9 ._()/:-]{1,64}$'
    QueuedRequestFields     = @('kind', 'target', 'trigger', 'requester', 'queuedUtc')
    QueuedRequestKinds      = @('pipeline', 'stage', 'step', 'from-step')
    QueuedRequestTriggers   = @('manual', 'schedule', 'catch-up', 'interval')
    QueuedRequestRequesters = @('person', 'support', 'update', 'schedule', 'unknown')
    MaxQueuedRequests       = 5
    # the waiting rows READ (oldest first): the invalid ones are dropped before the five are taken, so a few bad rows at the
    # head of the queue never hide the good ones behind them
    QueuedRequestsRead      = 50
    PipelineQueueRings      = @(0, 1, 2, 3)
    # 3.1.110 (#1759): the Support app's send right NOT KNOWN (error / pending / unknown) on every check for this long raises
    # si-upd-0827 too -- the third nightly check in a row (framework ALERT-QUIET-1). The same number as the updater's
    # (setup\_shared\SI-SupportQuerySetup.ps1 SenderUnknownHours); a test holds them equal
    SupportQuerySenderUnknownHours = 44
    # #1757 (framework HEARTBEAT-FIELDS v11 + ALERT-MAIL-1 point 4; Invardia heartbeatstate.ts ALERTS_STATE_CONTRACT): the open
    # problems SI already judges on every heartbeat (the Warnings codes, data-model/errors.locked.json), one item per code.
    # complete = every source of the list was read and nothing was cut (AlertsSources, all of them); resolved24h is NOT sent
    # (SI keeps no record of when a warning cleared); level = the framework's default (SI has no alert-level setting yet).
    AlertsMax           = 20
    # Invardia drops the block over 8000 bytes as sent; SI keeps a margin
    AlertsMaxBytes      = 7900
    AlertTypePattern    = '^[a-z0-9._-]{1,48}$'
    # Invardia's HB_ALERT_OBJECT, mirrored: letters, digits, spaces and . , : ; - _ / ( ) [ ] ' # @ + = % only, 1..120
    AlertObjectPattern  = '^[\p{L}\p{N}\p{Zs}.,:;\-_/()\[\]''#@+=%]{1,120}$'
    AlertObjectStrip    = '[^\p{L}\p{N}\p{Zs}.,:;\-_/()\[\]''#@+=%]'
    AlertObjectMax      = 120
    AlertSeverities     = @('critical', 'warning', 'info')
    AlertSeverityByPriority = @{ P1 = 'critical'; P2 = 'warning'; P3 = 'warning'; P4 = 'info' }
    AlertLevels         = @('critical', 'standard', 'everything')
    AlertLevel          = 'standard'
    AlertCountMax       = 1000000
    # the reads the list is judged from -- complete only when every one of them was read in this tick
    AlertsSources       = @('settings', 'jobs', 'sources', 'scores', 'copies', 'security', 'holds', 'space', 'catalogue')
    Fields = @{
        # version (framework FLEET-STATUS-1, 2026-11-27): the SecurityInsight version the run shown STARTED on
        # (cfg.FlowRun.Version), null when not known -- Invardia's Pipeline is an open object, so it is safe on every ring
        Pipeline = @('runId', 'state', 'startedUtc', 'step', 'stepSinceUtc', 'lastEndedUtc', 'nextStartUtc', 'version')
        Jobs     = @('name', 'lastStartUtc', 'lastEndUtc', 'lastResult', 'durationMin', 'prevDurationMin', 'cpu', 'memoryGi', 'timeoutHours')
        Sources  = @('source', 'lastGoodUtc', 'lastErrorCode', 'retries24h', 'throttled24h', 'lagMin')
        Database = @('tier', 'dtu', 'maxSizeMb', 'usedMb', 'peakLogWritePct1h', 'minutesAtLimit1h')
        Update   = @('installed', 'available', 'lastUpdaterRunUtc', 'lastUpdaterResult', 'nextUpdateUtc')
        Mail     = @('mailJob', 'lastSentUtc', 'lastFailedUtc', 'lastErrorCode', 'restriction', 'queued')
        Warnings = @('code', 'sinceUtc')
        Security = @('collectionUtc', 'domains')
        Published = @('collectionId', 'collectionUtc', 'publishedUtc', 'copiedUtc', 'newestCompleteUtc')
        # version (framework FLEET-STATUS-1; Invardia FLEET-TELEMETRY-1 LIVE, 9f8e838): the version the last finished run
        # STARTED on (cfg.FlowRun.Version), the LAST key, left out when not known
        # firstOfModel (#1567, RUN-HISTORY-1; Invardia soft bool, heartbeatstate.ts LastRun): after version, only when known
        LastRun  = @('runId', 'kind', 'startedUtc', 'endedUtc', 'totalSec', 'result', 'collectionUtc', 'steps', 'version', 'firstOfModel',
                     # 3.1.121 (Invardia 2026-12-24): ONLY in LastRun, never in a per-version list
                     'reportsNotComplete', 'reportsNotApplicable')
        DataOut  = @('output', 'phase', 'batchId', 'startedUtc', 'rowsPlanned', 'rowsSent', 'rowsHeld', 'rowsPerSec', 'lastProgressUtc', 'stalled',
                     'lastEndedUtc', 'lastResult', 'lastErrorCode', 'heldReason')
        BuildPool = @('tier', 'count', 'building', 'checkedUtc')
        UplinkBacklog = @('pending', 'oldestUtc', 'checkedUtc')
        # Invardia 2026-12-05 (ScopedDirectory, every product): EXACTLY these keys in this order
        ScopedDirectory = @('complete', 'groupsNamed', 'groupsFresh', 'appState', 'oldestCompleteUtc', 'graphLookup', 'checkedUtc')
        # #1509 SIZING-1 (agreed 2026-11-29): every key soft, each only when known
        # webAppAlwaysOn: WEBAPP-ONDEMAND-1 point 4 -- the install's choice, the ONE place it is reported
        # v9 (WEBAPP-ONDEMAND-1 v3 point 9): webAppAlwaysOnSource (default | install | settings | support) + webAppIdleHours24h (0..24)
        Sizing   = @('countedUtc', 'webAppAlwaysOn', 'webAppAlwaysOnSource', 'webAppIdleHours24h', 'items')
        # #1567 SignIn (heartbeatstate.ts SIGNIN_STATE_CONTRACT): layer always; #1654: version always (a version, else 'none')
        SignIn   = @('layer', 'version')
        # 3.1.86 WEBAPP-HEALTH-SIGNAL-1 (framework HEARTBEAT-FIELDS WebApp; Invardia heartbeatstate.ts WEBAPP_STATE_CONTRACT):
        # EXACTLY these six keys in this order, every one always there (the two last-restart keys null when there was none)
        WebApp   = @('restarts1h', 'restarts24h', 'probeFailures1h', 'lastRestartUtc', 'lastRestartReason', 'readUtc')
        # #1639 TrustLayer (framework HEARTBEAT-FIELDS TrustLayer, built by Invardia's helper Get-CustomerTrustHeartbeat): these
        # keys in this order, each only when known; enabled and readUtc required. NEVER the PEM.
        TrustLayer = @('enabled', 'certs', 'notMounted', 'invalidBlocks', 'state', 'reason', 'readUtc')
        TrustCert  = @('subject', 'thumbprint', 'notAfter')
        # 3.1.107 (framework HEARTBEAT-FIELDS v17; Invardia heartbeatstate.ts BACKUP_STATE_CONTRACT): EXACTLY these keys in this
        # order, every one always there (a time not known is null); what = plain words, never a server, account or file name
        Backup          = @('lastGoodUtc', 'lastTriedUtc', 'result', 'what')
        # a count only -- no names, no values: not which setting, not who changed it, not what it was or is
        SettingsChanged = @('count24h', 'lastUtc')
        # #1757: EXACTLY these keys in this order (resolved24h not sent); each item EXACTLY its seven
        Alerts          = @('complete', 'open', 'level')
        AlertItem       = @('type', 'object', 'severity', 'firstUtc', 'lastUtc', 'count', 'mailed')
        # framework JOB-ENDS-1: EXACTLY these keys in this order, every one always there (a value that is not known is null)
        JobEnds         = @('job', 'runs24h', 'bad24h', 'badInARow', 'lastBadUtc', 'lastGoodUtc', 'lastBadReason', 'memoryPeakPercent', 'readUtc', 'runsPerDay')
        # #1548: EXACTLY Invardia's sizingItem fields (heartbeatstate.ts:106-114, the order SI sends them in) -- an item's
        # 'alwaysOn' is NOT one (an unknown key dropped the whole block; WEBAPP-ONDEMAND-1 point 4 reports the choice ONLY as
        # Sizing.webAppAlwaysOn). dtuAvgPct7d / cpuAvgPct7d / cpuMaxPct7d: an sql item only (SIZING_SQL_LOAD, :105)
        SizingItem = @('name', 'kind', 'reservedCpu', 'reservedMemGi', 'sku', 'peakCpu7d', 'peakMemGi7d', 'dtuP95Pct7d', 'dtuMaxPct7d', 'dtuAvgPct7d', 'cpuAvgPct7d', 'cpuMaxPct7d', 'autoRaises', 'minReplicas', 'overridePinned')
        SizingRaise = @('atUtc', 'from', 'to', 'reason')
        Domain   = @('domain', 'reports', 'reportsComplete', 'findings', 'findingsCritical', 'findingsHigh', 'impactedAssets', 'detailedRows',
                     'cveDevicePairs', 'cveDevices', 'missingCves', 'recommendations', 'recommendationPairs')
    }
    # #1509 SIZING-1: the Sizing block's caps and closed lists -- #1548: EXACTLY Invardia's validator (packages/core/src/
    # heartbeatstate.ts:91-121; its wire contract is closed and Sizing is soft: ONE bad value drops the whole block, silently)
    MaxSizingItems   = 20                                          # SIZING_ITEMS_MAX (:91)
    MaxSizingRaises  = 3                                           # SIZING_RAISES_MAX (:92); an sql item none (:121)
    SizingMaxBytes   = 12000                                       # SIZING_MAX_BYTES (:93), dropOverBytes as sent (:115, :545)
    SizingSendBytes  = 11000                                       # what SI builds to: a margin under it for JSON spelling
    SizingKinds      = @('app', 'job', 'sql')                      # SIZING_KINDS (:96)
    SizingReasons    = @('oom-restart', 'cpu-sustained', 'other')  # SIZING_RAISE_REASONS (:98); any other reason sent as 'other'
    SizingNameRe     = '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$'         # SIZING_NAME (:99), str max 63 (:107)
    SizingSizeRe     = '^(\d{1,2}(\.\d{1,3})?/\d{1,3}(\.\d{1,3})?|[A-Za-z][A-Za-z0-9_]{0,19})$'   # SIZING_SIZE (:101), max 20 (:102)
    # the number caps (:108-109 num(64) / num(512) / num(100); :105 the sql load; :113 minReplicas int(false, 30))
    SizingNumMax     = @{ reservedCpu = 64; reservedMemGi = 512; peakCpu7d = 64; peakMemGi7d = 512; dtuP95Pct7d = 100; dtuMaxPct7d = 100
                          dtuAvgPct7d = 100; cpuAvgPct7d = 100; cpuMaxPct7d = 100 }
    SizingSqlOnly    = @('dtuAvgPct7d', 'cpuAvgPct7d', 'cpuMaxPct7d')
    SizingMaxReplicas = 30
    SizingState      = 'Sizing'
    # #1548 WEBAPP-ONDEMAND-1: the web app's 24 x 7 choice, read LIVE on each heartbeat -- the setting WebAppAlwaysOn (cfg.Setting,
    # else the run's config), else the app's tag, else the product's default. THE SAME RULE AND DEFAULT AS
    # setup\_shared\SI-JobSizing.ps1 Resolve-SIWebAppAlwaysOn / $script:SIWebAppAlwaysOnDefault (which the engine image does
    # not carry; SIv3-SizingReport.Tests.ps1 fails when the two differ)
    WebAppAlwaysOnSetting = 'WebAppAlwaysOn'
    WebAppAlwaysOnTag     = 'invardia-webapp-alwayson'
    WebAppAlwaysOnDefault = $false
    # v9 (WEBAPP-ONDEMAND-1 v3 point 9): Sizing.webAppAlwaysOnSource's closed list
    WebAppAlwaysOnSources = @('default', 'install', 'settings', 'support')
    # #1548 (owner decision 2026-12-04, relayed by Invardia): the web app's Sizing item is named EXACTLY this, kind 'app', with
    # minReplicas -- Invardia's daily check matches on the name, whatever the install named the app itself (Get-SIInstallName)
    WebAppItemName        = 'ca-si-management'
    # #1548 review 1: the names the web app may have, after the install's own (Get-SIInstallNameCandidates -Role web: the
    # record, the updater's variable, today's name) -- ca-si-web is the name after the move (SI-SetupSteps)
    WebAppMoreNames       = @('ca-si-web', 'ca-si-management')
    # #1548 review 1: the live read is at most SizingArmPages short ARM calls (one per page; one attempt each, SizingArmTimeoutSec,
    # no Retry-After wait) before the heartbeat goes; the block itself always goes. >>> THE EMERGENCY SWITCH (review 2: NOT a
    # Settings-page / cfg.Setting value -- it is not in settings.catalog.locked.json, and an unknown setting is refused): the
    # heartbeat job's variable SI_UPLINK_SIZINGLIVEREAD, or SI_CFG_SI_Uplink_SizingLiveRead, or $global:SI_Uplink_SizingLiveRead
    # in the config file = 'off' -> the record without the web app's live values, said in the one "leaves out" line. An 'off'
    # from ANY of the three routes wins (review 3).
    SizingLiveReadSetting = 'SI_Uplink_SizingLiveRead'
    SizingArmTimeoutSec   = 20
    SizingArmPages        = 2
    # the updater's job variable for WebAppAlwaysOn (Invoke-SIContainerUpdate.ps1 Get-SIUpdateSetting -EnvName)
    WebAppAlwaysOnEnv     = 'SI_UPDATER_WEBAPP_ALWAYSON'
    # the runs read for Jobs (the newest N run records and their steps -- by the FlowRun index and the step primary key)
    RunsRead         = 10
    ExecutionPages   = 3
    ArmJobsApi       = '2025-07-01'
    ArmSqlApi        = '2021-11-01'
    ArmMetricsApi    = '2023-10-01'
    MailJob          = 'caj-si-close-loop-mail'
    # #1618: the timer jobs (framework JOB-RUN-LIMIT timer exception; Get-SITimerJobNames) -- each reports its newest run in Jobs
    TimerJobKeys     = @('heartbeat', 'signin-methods', 'image-check', 'image-update')
    # framework JOB-ENDS-1 (Invardia's heartbeatstate.ts JOB_ENDS_MAX, JOB_PURPOSE, the closed list of reasons and the number caps)
    JobEndsMax        = 40
    JobEndsJobPattern = '^[a-z0-9][a-z0-9-]{0,47}$'
    JobEndsReasons    = @('oom', 'time-limit', 'image', 'failed', 'unknown')
    JobEndsCountMax   = 100000
    JobEndsPerDayMax  = 1440
    # the install's own jobs that are no entry of the job map (config/job-flow.locked.json): the helpers of the updater, the
    # support link, the database and the queue workers -- fixed names of the product, never a name somebody chose
    JobEndsMoreKeys   = @('updater-wake', 'image-check', 'image-update', 'index-build', 'dbinit', 'support-query', 'supportsql', 'supportread', 'insidecheck',
                          'identity-producer', 'identity-worker', 'azure-producer', 'azure-worker', 'endpoint-producer', 'endpoint-worker',
                          'raworker-detailed', 'raworker-summary')
    # how far back a bad run is still looked up in the system log, and how late its events can be (as SI-JobFlow.ps1
    # ContainerEventsLagMinutes); the memory window in hours; the seconds the reads may take together
    JobEndsReasonDays       = 7
    JobEndsEventsLagMinutes = 15
    JobEndsMemoryHours      = 4
    JobEndsBudgetSec        = 90
    # a metric minute at or above this is "at the limit"
    LimitPct         = 99
    # which collection engine reads which source (run health names the engine, not the source)
    EngineSources    = @{ 'identity' = @('graph', 'exposureGraph', 'azure'); 'endpoint' = @('defender', 'graph', 'exposureGraph'); 'azure' = @('azure')
                          'publicip' = @('azure'); 'privilege-tier-classifier' = @('graph', 'azure'); 'risk-analysis' = @('logAnalytics', 'defender')
                          'asset-correlation' = @('logAnalytics'); 'correlation' = @('logAnalytics') }
    # the source an error text names (first match wins: the Exposure Graph and Defender are both reached through Graph)
    SourcePatterns   = [ordered]@{ exposureGraph = '(?i)exposure\s*graph|exposuregraph'
                                   defender      = '(?i)api\.security\.microsoft\.com|securitycenter|runhuntingquery|advanced hunting|\bdefender\b'
                                   graph         = '(?i)graph\.microsoft\.com|microsoft graph'
                                   azure         = '(?i)management\.azure\.com|resource\s*graph|azure resource manager'
                                   logAnalytics  = '(?i)api\.loganalytics|log analytics|ods\.opinsights|ingestion' }
    ClassSources     = @{ 'graph-401' = 'graph'; 'graph-403' = 'graph'; 'defender-403' = 'defender'; 'arm-403' = 'azure' }
    # the report families of each security domain (Attack_Paths_* reports cross domains -- they are Counts.attackPaths)
    DomainPrefixes   = [ordered]@{ endpoint = @('Device_', 'Endpoint_'); identity = @('Identity_'); azure = @('Azure_'); publicip = @('PublicIP_') }
    # si-upd-0833: from this many days before the hand-over key's date (cfg.InstallState 'SecretHandover' expiresUtc)
    HandoverKeyWarnDays = 90
    # the customer-action codes of data-model/errors.locked.json this file can raise
    WarningCodes     = @{ SecretHandover = 'si-upd-0801'; SecretHandoverKeyExpiry = 'si-upd-0833'; UpdaterDatabase = 'si-upd-0802'; RgOwnerTagMissing = 'si-upd-0807'; SupportQueryChanged = 'si-upd-0808'; SupportQueryIdsMissing = 'si-upd-0820'; SupportQuerySenderMissing = 'si-upd-0827';WakeRightsFinding = 'si-upd-0811'; WakeCheckNotDone = 'si-upd-0816'; WakeStartsOff = 'si-upd-0817'; EngineRgRightKept = 'si-upd-0821'; WakeJobChanged = 'si-upd-0812'; VaultForeignRoles = 'si-upd-0813'; PostRollDbInitPending = 'si-upd-0814'; GraphPermission = 'si-perm-1001'; DefenderPermission = 'si-perm-1002'
                          AzurePermission = 'si-perm-1003'; ScoresPermission = 'si-perm-1004'; MailUnrestricted = 'si-mail-1101'; MailNotGranted = 'si-mail-1102'; MailNotVerified = 'si-mail-1103'
                          # #732: the pipeline runner (caj-si-flow) has no timer -- the pipeline never starts by itself
                          FlowRunnerNotScheduled = 'si-flow-1201'
                          # a ServiceNow output's newest check failed (connection, table, columns or column mapping): its push is held
                          ServiceNowCheckFailed = 'si-snow-1301'
                          # the merged assets' pages show a copy older than the run the web app shows (sidata.PublishedRun CopiedAt < PublishedAt)
                          PublishedCopyStale = 'si-data-1401'
                          # #871: the newest complete Risk Analysis collection has no groupings yet -- the report figures go out
                          # from the newest collection that has them, with its date (Security.collectionUtc)
                          FiguresFromEarlierCollection = 'si-data-1402'
                          # 2026-10-23: an update has waited more than 24 hours for a pipeline run to end (warning only)
                          UpdateWaitsLong = 'si-upd-0806'
                          # #1728: the run an update waited for ended more than 30 minutes ago and the update has not started
                          UpdateWaitsRunEnded = 'si-upd-0826'
                          # the update job has not looked for updates for more than two days (it did not start, or stopped before it could)
                          UpdaterStandsStill = 'si-upd-0836'
                          # #1735: the daily copy of the settings has not succeeded for more than 48 hours
                          ConfigBackupOld = 'si-data-1408'
                          # 2026-10-25: a scheduled collection waited for or skipped a pipeline run (information only)
                          CollectionHeld = 'si-flow-1202'
                          # 2026-10-26: the run going on, or one of its steps, has run much longer than usual here (warning only)
                          RunMuchLonger = 'si-flow-1203'
                          # 2026-10-29: a running step far past its last run's time that shows no progress (warning only)
                          StepStalled = 'si-flow-1204'
                          # #1096: an execution of a pipeline step's job belonged to no pipeline run and to no person's start (warning only)
                          RanOutsidePipeline = 'si-flow-1205'
                          # #904: the database uses DatabaseNearFullPct % or more of its maximum size (Database usedMb / maxSizeMb)
                          DatabaseNearFull = 'si-data-1403'
                          # 2026-11-10: the clean-up of old data cannot finish before the next run at the pace the database's load
                          # allows (cfg.InstallState 'Housekeeping' behind) -- support is told (the ticket)
                          HousekeepingBehind = 'si-data-1405'
                          # #1492: the data sync's linked-findings check found a collection not put through the linking rules, or a
                          # carried report's linked findings missing (cfg.InstallState 'LinkedFindings') -- support is told (the ticket)
                          LinkedFindings = 'si-data-1407'
                          # #1639 (framework CUSTOMER-TRUST-LAYER-1 point 7): the customer CA certificate -- within 30 days of its
                          # expiry / expired / set but not on every app and job / cannot be read or used (unreadable, invalid
                          # blocks, a Key Vault reference that did not resolve) -- from the updater's record cfg.InstallState 'TrustLayer'
                          TrustExpiring = 'si-trust-1801'; TrustExpired = 'si-trust-1802'; TrustNotMounted = 'si-trust-1803'; TrustUnusable = 'si-trust-1804' }
    # #1639: a TrustLayer record read more than this long ago is not sent (Invardia: "read more than 24 h ago = not known")
    TrustLayerMaxAgeHours = 24
    TrustLayerFallbackWarnDays = 7
    TrustLayerNameRe = '^[a-z0-9][a-z0-9-]{0,62}$'
    # #904: a database at or above this share of its maximum size is said (Warnings si-data-1403) before a write fails
    DatabaseNearFullPct = 85
    # #1210 (Invardia contract SQL-STATS-PROOF, framework §12.27 point 5; its check PERF-01): Database carries EXACTLY these
    # three keys after its agreed six, in this order -- statsAsync (bool: AUTO_UPDATE_STATISTICS_ASYNC on), statsStalePct
    # (0-100: the share of the user tables' statistics whose changes exceed DatabaseStatsStalePct % of the rows +
    # DatabaseStatsStaleRows), statsRefreshedUtc (the last statistics refresh SI ran after its writes, cfg.InstallState
    # 'StatisticsRefresh'; null = none recorded yet). ONE read of the database per heartbeat; a read that fails leaves the
    # three out (and adds no other key). Invardia's wire contract is CLOSED: never another key here.
    # >>> THE SWITCH: DatabaseSendStats. $false = the agreed six only (a fallback should Invardia ever refuse the keys).
    DatabaseStatsFields   = @('statsAsync', 'statsStalePct', 'statsRefreshedUtc')
    DatabaseSendStats     = $true
    DatabaseStatsStalePct = 20
    DatabaseStatsStaleRows = 500
    DatabaseStatsState    = 'StatisticsRefresh'
    # #1372 (owner 2026-11-25; measured at internal: the catalog read of every statistic took 17 s while the database's disk
    # was saturated): the read's answer is KEPT in cfg.InstallState 'StatisticsStaleRead' and sent again until a statistics
    # refresh was recorded after it, or it is DatabaseStatsReadEveryHours old -- the share moves only with a run's writes and a
    # refresh, so 2 reads an hour become a few a day. Same keys, same values' meaning.
    DatabaseStatsReadState      = 'StatisticsStaleRead'
    DatabaseStatsReadEveryHours = 6
    # 3.1.86 (framework SQL-STATS-PROOF; Invardia agreed 2026-12-08, relayed by the coordinator): statsStalePct counts only the
    # statistics SI's refresh CAN refresh -- it leaves out the statistic of a columnstore index (index type 5 / 6: it cannot be
    # updated) and the auto-created statistic on a column wider than 900 bytes or of max length (the refresh skips it on purpose,
    # si-data-schema.sql wide-skip) -- and Database carries ONE more key right after statsRefreshedUtc:
    #   statsExcluded -- a WHOLE NUMBER 0..DatabaseStatsExcludedMax: how many computed statistics are left out of statsStalePct
    #   (3.1.88, agreed with Invardia 2026-12-09, option a: the integer total its contract takes -- heartbeatstate.ts
    #   STATS_EXCLUDED_MAX, a soft key; the split by reason (columnstore / wide) goes to the heartbeat's LOG only).
    # WHAT CHANGES WITH THE SWITCH ON: statsStalePct's denominator AND numerator drop the two kinds (an install whose
    # NCCI_Finding_Load statistic is stale reads lower, never higher); statsExcluded is added. OFF = today's numbers exactly and no
    # statsExcluded key. A total over DatabaseStatsExcludedMax = the statistics keys are left out for that tick (said in the log):
    # Invardia would null the value and read statsStalePct as of all statistics, which it is not.
    # >>> THE SWITCH: SI_HB_STATS_COUNT_REFRESHABLE (job variable / setting; '0' / 'false' / 'off' / 'no' = off) -- DEFAULT ON
    # since 3.1.88 (Invardia's side live; 3.1.87 shipped it off over the shape).
    DatabaseStatsExcludedField   = 'statsExcluded'
    DatabaseStatsExcludedMax     = 100000
    DatabaseStatsRefreshableOn   = $true
    # the records a statistics refresh leaves (cfg.InstallState): any of them newer than the kept read = the share is read again
    DatabaseStatsRefreshStates   = @('StatisticsRefresh', 'StatisticsRefreshFailed')
    # #1306 / #1316 (SCALE-2; Invardia 2026-11-22, SUP-2026-00668: "which tables grow and which queries read is not visible
    # without a person in the database"): Database carries TWO more keys, after the six and the statistics keys, each only
    # when its part of ONE read of the database answered (Get-SIHeartbeatDatabaseLoadSql):
    #   tables         [<= DatabaseLoadTables] { name ('schema.table'), rows, reservedMb } -- the largest user tables by reserved
    #                  space (sys.dm_db_partition_stats), largest first
    #   topQueries24h  [<= DatabaseLoadQueries] { queryHash ('0x' + 16 hex), executions, durationMs, logicalReads } -- the
    #                  queries of the last 24 hours with the most logical reads (Query Store; the plan cache when it is off),
    #                  totals per query hash. NEVER the query text (it can carry customer values) -- the hash only.
    # A part that fails (a missing right, a lock that does not come within 5 s) is left out, said once; never the rest of
    # Database, never the heartbeat. The identity is the heartbeat's own (the engine role, VIEW DATABASE PERFORMANCE STATE
    # from #881) -- no new right. Invardia's wire contract is CLOSED (an unknown key drops the whole Database section), so:
    # >>> THE SWITCH: DatabaseSendLoad -- ON since Invardia accepted the two keys (deploy 4f12c7d0, 2026-11-23; soft keys: a bad
    #     entry nulls only that key). REMOVE-ME: the switch goes once every install carries the release that sends them.
    DatabaseLoadFields      = @('tables', 'topQueries24h')
    DatabaseSendLoad        = $true
    DatabaseLoadTables      = 15
    # ONLY SI's own schemas are read (every schema SI creates: sql\si-data-schema.sql sidata + snowstage, si-pro-settings.sql
    # cfg, si-vulnerability-target.sql vuln, si-cmdbsync-schema.sql cmdbsync, si-identity-schema.sql si, the sign-in front's
    # store signin). A table a customer or consultant made in the database (dbo.AcmeExport_2026) never sends its name.
    DatabaseLoadSchemas     = @('sidata', 'cfg', 'vuln', 'cmdbsync', 'snowstage', 'si', 'signin')
    DatabaseLoadQueries     = 10
    DatabaseLoadHours       = 24
    DatabaseLoadTableFields = @('name', 'rows', 'reservedMb')
    DatabaseLoadQueryFields = @('queryHash', 'executions', 'durationMs', 'logicalReads')
    # #1335 (SCALE-3): Database carries ONE more key, the LAST, tierAdvice { recommended, capacityNow, capacityNeeded, p95LoadPct,
    # minutesAtLimit24h, busyMinutes24h, boundBy, change } (engine\_shared\SI-DatabaseTierAdvice.ps1): the tier that keeps the run's
    # read-bound phases below the limit, measured from the database's own load of the last 24 hours (ONE metrics read, every
    # TierAdviceEveryHours hours) and the largest table above. A RECOMMENDATION ONLY: SecurityInsight never changes a tier; the
    # change is the owner's cost decision through Invardia. Accepted by Invardia (its wire contract is closed):
    # >>> THE SWITCH: DatabaseSendTierAdvice -- ON since Invardia accepted the key (ee2e9fab, 2026-11-23). $false = left out.
    DatabaseTierAdviceField = 'tierAdvice'
    DatabaseSendTierAdvice  = $true
    # 3.1.85 (Invardia's stability control reads telemetry, never SQL -- coordinator 2026-12-07, after a large install's index build
    # stayed paused for 2 days and its statistics refresh of sidata.Finding failed meanwhile): Database carries TWO more keys,
    # the LAST, each only when its own read answered (a read that fails = that key left out + one line, never a failed heartbeat):
    #   pausedIndexOps     { count, oldestPausedSinceUtc, table, index, percent } -- sys.index_resumable_operations: every build
    #                      PAUSED, or RUNNING past DatabasePausedRunningMinutes since it started and never paused (longer than
    #                      the longest window a build is given -- the job's run limit, 24 h, and a margin); the OLDEST is named;
    #                      count 0 = the other four null. Catalog only, through -DataInvoke (the heartbeat's own identity).
    #   statsRefreshFailed { count24h, lastUtc } -- the statistics refreshes that failed: cfg.InstallState DatabaseStatsFailState,
    #                      written where the refresh warns (engine\_shared\data-sql\SI-DataStatistics.ps1 Save-SIDataStatisticsFailure),
    #                      read in the settings read; none recorded = { 0, null }.
    # Invardia adds them to SI's CLOSED contract (an unknown key is dropped): exactly these names. >>> THE SWITCH: DatabaseSendHealth.
    DatabaseHealthFields        = @('pausedIndexOps', 'statsRefreshFailed')
    DatabaseSendHealth          = $true
    DatabasePausedFields        = @('count', 'oldestPausedSinceUtc', 'table', 'index', 'percent')
    # #1777 (agreed with Invardia 2026-12-23, a SOFT field of its receiver): the named build carries reason = 'partition-move' as its
    # LAST key when it is the partition move's own rebuild (sidata.PartitionMove '(inplace)', the marker the index build job and the
    # data sync's guard read); any other build carries no reason
    DatabasePausedReasonField   = 'reason'
    DatabasePausedReasonMove    = 'partition-move'
    DatabaseStatsFailFields     = @('count24h', 'lastUtc')
    DatabaseStatsFailState      = 'StatisticsRefreshFailed'
    DatabasePausedRunningMinutes = 1455
    TierAdviceEveryHours    = 6
    # framework SEC-LANE-1 (Invardia's contract 2e20fb60, SOFT: a bad value drops this key alone): Update carries ONE more key
    # after its agreed five, runningImages -- one entry per SI component (each job, the web app, the MCP server, the sign-in
    # front, the updater) { component, repo, digest, dotnet, readUtc } (engine\_shared\SI-ImageOnlyRelease.ps1): the images
    # read from ARM (ONE list of the jobs, ONE of the container apps), the digest from the pin or the registry's manifest of
    # the tag, the .NET runtime as the image records it. A read that fails leaves the key out, never the rest of Update.
    # >>> THE SWITCH: UpdateSendRunningImages. $false = the agreed five only.
    UpdateRunningImagesField = 'runningImages'
    UpdateSendRunningImages  = $true
    # SEC-LANE-1 (Invardia's contract: Update.runningImages[].baseDigest, soft; its base watch reads it as "Installed"): each
    # entry carries baseDigest when the shared image update job measured the base of THAT image digest (cfg.InstallState
    # 'ImageBases', written by the updater). >>> THE SWITCH: UpdateSendRunningImageBases. $false = the five keys only.
    UpdateSendRunningImageBases = $true
    # 3.1.94 (framework SHARED-METHOD-1 / HEARTBEAT-FIELDS; Invardia's contract heartbeatstate.ts, each key SOFT): what Invardia's
    # shared image update at this install (the job caj-si-image-update) last did -- EXACTLY Invardia's own six keys, from the
    # job's own state tags (invardia-iu-*, written by the tool itself), each sent only when the job has it and it passes the
    # contract's closed list. Sent after runningImages, before imagePrune. No job = none of them.
    # >>> THE SWITCH: UpdateSendImageUpdate. $false = never sent.
    UpdateImageUpdateFields  = @('imageUpdatePhase', 'imageUpdateResult', 'imageUpdateSequence', 'imageUpdateError', 'imageUpdateTool', 'imageUpdateWarning')
    UpdateSendImageUpdate    = $true
    UpdateImageUpdateJob     = 'caj-si-image-update'
    UpdateImageUpdatePhases  = @('building', 'swapping', 'proving', 'rollingback', 'done')
    UpdateImageUpdateResults = @('applied', 'building', 'waiting', 'nothing-new', 'nothing-to-move', 'rolled-back', 'dropped', 'retry', 'failed', 'auth-failed', 'not-listed')
    # SI #1414 (framework SEC-PATCH-PIPELINE-1 point 6; Invardia's accepted shape 2026-11-26, the same for every product, SOFT,
    # no app names): Update carries ONE more key, the LAST, revisions { single, activeRevisions, apps, readUtc } -- read LIVE
    # from ARM (ONE list of the container apps, ONE revision list per internet-facing app): single = every internet-facing
    # container app is in Single revision mode with its latest revision at 100 % (no label); activeRevisions = the HIGHEST
    # active-revision count on any one of them (1 = good); apps = the apps read. A read that fails leaves the key out (never a
    # made-up value). >>> THE SWITCH: UpdateSendRevisions -- ON (Invardia has the key). $false = left out.
    UpdateRevisionsField = 'revisions'
    # #1722 (Invardia 2026-12-19; its contract heartbeatstate.ts Update.hold = true / false, Update.lastResultReason = plain text of at
    # most 200 characters, each SOFT): are this install's updates held, and by what -- the LAST two keys. The reason starts with one
    # of three fixed beginnings, so Invardia can tell them apart (Get-SIHeartbeatUpdateHold). Not read = left out, never false. The
    # updates switch is NO hold but the customer's own choice: hold false, with its reason.
    # >>> THE SWITCH: UpdateSendHold. $false = never sent.
    UpdateHoldFields     = @('hold', 'lastResultReason')
    UpdateHoldReasons    = @('held by the customer''s block: ', 'updates switched off: ', 'held release: ')
    UpdateSendHold       = $true
    UpdateSendRevisions  = $true
    # #1424 (framework IMAGE-PRUNE CONTRACT point 5; Invardia's core block Update.imagePrune, SOFT: a bad value drops this key
    # alone): the last update's clean-up of old images -- { done, deleted, atUtc, version, repos[<= 20] { repo, before, kept,
    # children, deleted, left, failed } } from cfg.InstallState 'ImagePrune' (written by the updater's clean-up step). Sent
    # after runningImages and before revisions; each value only when known (left out otherwise). No record = left out.
    # >>> THE SWITCH: UpdateSendImagePrune. $false = never sent.
    UpdateImagePruneField   = 'imagePrune'
    UpdateSendImagePrune    = $true
    UpdateImagePruneFields  = @('done', 'deleted', 'atUtc', 'version', 'repos')
    UpdateImagePruneRepoFields = @('repo', 'before', 'kept', 'children', 'deleted', 'left', 'failed')
    MaxImagePruneRepos      = 20
    # framework 8.18 (Invardia's contract, heartbeatstate Update.signal, SOFT; Invardia 2026-11-20: "the SAME existing shape, no
    # new key"): the "Update now" mark this install's updater was STARTED on -- { raisedAt, startedUtc } from cfg.InstallState
    # 'UpdateSignal', which the signal AND the head call (expedite) both write (engine\_shared\SI-UpdateNowSignal.ps1). Sent
    # between the agreed five and runningImages while the mark is younger than UpdateSignalHours and its start is recorded
    # (result starting / started); otherwise left out. >>> THE SWITCH: UpdateSendSignal. $false = never sent.
    UpdateSignalField = 'signal'
    UpdateSendSignal  = $true
    # framework RING-AUTHORITY-1 point 4(d) (Invardia's shared contract heartbeatstate.ts Update.ringSource =
    # soft(oneOf(['record', 'own'])); PIM and EPS send it): where the ring the updater last used came from -- 'record' = the ring
    # Invardia's update service named, 'own' = the install's own ring setting (Invardia not reached / an older service). Read
    # from the compact update state (cfg.InstallState 'UpdateState' key ringSource); sent right after the agreed five, before
    # signal, ONLY when it is one of the two (no value = left out: the updater has not run on 3.1.83 yet).
    # >>> THE SWITCH: UpdateSendRingSource. $false = never sent.
    UpdateRingSourceField  = 'ringSource'
    UpdateRingSourceValues = @('record', 'own')
    UpdateSendRingSource   = $true
    UpdateSignalHours = 24
    # 2026-10-23: an update that waits for a pipeline run longer than this is a warning (it never cancels and never blocks)
    UpdateWaitsWarnHours = 24
    # the update job runs every night: older than this = it stands still (si-upd-0836)
    UpdaterStillWarnHours = 48
    # #1728: ... and one that has still not started this long after the run it waited for ENDED is a warning of its own
    UpdateWaitsEndedMinutes = 30
    # #1735: the newest copy of the settings the daily job took is older than this
    ConfigBackupMaxHours = 48
    # 3.1.107 Backup.what: what the backup holds, in plain words (never a server, account or file name)
    BackupWhat = 'configuration'
    # 2026-10-25: a scheduled collection held back by a pipeline run is said for this long after it (cfg.InstallState 'CollectionHeld')
    CollectionHeldHours = 24
    # #1096: the verification job's pipeline check (cfg.InstallState 'OutsidePipeline') is said while it is at most this old
    OutsidePipelineHours = 30
    # 2026-11-10: the clean-up's progress (cfg.InstallState 'Housekeeping', written by every wake-up of the runner) is read while
    # it is at most this old -- a runner that no longer wakes has its own warning (si-flow-1201)
    HousekeepingRecordHours = 24
    # #1492: the linked-findings check's record (cfg.InstallState 'LinkedFindings', written by every data sync) is read while it is
    # at most max(this, 2 x the newest ended run's length + the time between runs) old (Get-SIHeartbeatLinkedFindingsHours)
    LinkedFindingsRecordHours = 30
}

function Get-SIHeartbeatFieldsContract { $script:SIHeartbeatFields }

function ConvertTo-SIHeartbeatScopedDirectory {
    <# PURE. ScopedDirectory (Invardia 2026-12-05) in EXACTLY the agreed shape and order from the completeness record
       (Get-SIDirectoryScopedCompleteness: complete, groupsNamed, groupsFresh, appState, oldestCompleteUtc, graphLookup) plus
       checkedUtc = -NowUtc. $null when there is no record (the field is left out). #>
    param([AllowNull()]$Value, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($null -eq $Value) { return $null }
    $g = { param($k) if ($Value -is [System.Collections.IDictionary]) { if ($Value.Contains($k)) { $Value[$k] } else { $null } } elseif ($Value.PSObject.Properties[$k]) { $Value.$k } else { $null } }
    $lk = & $g 'graphLookup'
    [pscustomobject][ordered]@{
        complete = [bool](& $g 'complete')
        groupsNamed = [long](& $g 'groupsNamed')
        groupsFresh = [long](& $g 'groupsFresh')
        appState = [string](& $g 'appState')
        oldestCompleteUtc = $(if ("$(& $g 'oldestCompleteUtc')".Trim()) { [string](& $g 'oldestCompleteUtc') } else { $null })
        graphLookup = $(if ($null -eq $lk) { $null } else { [bool]$lk })
        checkedUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    }
}
function Get-SIHeartbeatFieldDropOrder { @($script:SIHeartbeatFields.DropOrder) }

# =====================================================================================================================
#  The switches -- PURE (Resolve-SIUplinkFieldSwitch, SI-HeartbeatJob.ps1)
# =====================================================================================================================
function Resolve-SIUplinkHeartbeatFieldSwitch {
    <# PURE. Does the field -Field go out from this install? SI_Uplink_Send<Field> (setting) > SI_UPLINK_SEND<FIELD> (job
       variable) > auto (the field's ConfirmedRings). -Value / -EnvValue override the reads (tests). #>
    param([Parameter(Mandatory)][string]$Field, [AllowNull()]$Ring, $Value = '__read__', $EnvValue = '__read__', [int[]]$ConfirmedRings, [switch]$RingUnknownOn)
    if ($script:SIHeartbeatFields.Names -cnotcontains $Field) { throw "not a heartbeat field: $Field" }
    $setting = 'SI_Uplink_Send' + $Field
    # #1548: a field every install sends (AlwaysSentFields -- Sizing, owner 2026-12-04 "make sure all solutions report it
    # daily"): on for every ring, also an unknown one; its switch is not read (an 'off' there changes nothing)
    if (@($script:SIHeartbeatFields.AlwaysSentFields) -ccontains $Field) {
        return [pscustomobject]@{ On = $true; Setting = 'always'; Reason = ('{0} is sent by every install (WEBAPP-ONDEMAND-1); {1} is not read' -f $Field, $setting) }
    }
    if ("$Value" -eq '__read__') { $Value = Get-Variable -Name $setting -Scope Global -ValueOnly -ErrorAction SilentlyContinue }
    if ("$EnvValue" -eq '__read__') { $EnvValue = [Environment]::GetEnvironmentVariable($setting.ToUpperInvariant()) }
    if (-not $PSBoundParameters.ContainsKey('ConfirmedRings')) { $ConfirmedRings = @($script:SIHeartbeatFields.ConfirmedRings[$Field]) }
    Resolve-SIUplinkFieldSwitch -Name $setting -Value $Value -EnvValue ([string]$EnvValue) -Ring $Ring -ConfirmedRings $ConfirmedRings -RingUnknownOn:$RingUnknownOn
}

function Resolve-SIUplinkPipelineEtaSwitch {
    <# PURE. Does Pipeline carry the progress and estimated end? SI_Uplink_SendPipelineEta (setting) > SI_UPLINK_SENDPIPELINEETA
       (job variable) > auto = on for every ring (owner 2026-10-17: on by default). Only where Pipeline itself goes out. #>
    param([AllowNull()]$Ring, $Value = '__read__', $EnvValue = '__read__', [int[]]$ConfirmedRings = @($script:SIHeartbeatFields.PipelineEtaRings), [switch]$RingUnknownOn)
    if ("$Value" -eq '__read__') { $Value = Get-Variable -Name 'SI_Uplink_SendPipelineEta' -Scope Global -ValueOnly -ErrorAction SilentlyContinue }
    if ("$EnvValue" -eq '__read__') { $EnvValue = [Environment]::GetEnvironmentVariable('SI_UPLINK_SENDPIPELINEETA') }
    Resolve-SIUplinkFieldSwitch -Name 'SI_Uplink_SendPipelineEta' -Value $Value -EnvValue ([string]$EnvValue) -Ring $Ring -ConfirmedRings $ConfirmedRings -RingUnknownOn:$RingUnknownOn
}

function Resolve-SIHeartbeatStatsRefreshableSwitch {
    <# PURE. 3.1.86 does statsStalePct count only the refreshable statistics (and Database carry statsExcluded)?
       SI_HB_STATS_COUNT_REFRESHABLE (setting) > SI_HB_STATS_COUNT_REFRESHABLE (job variable) > DatabaseStatsRefreshableOn
       (default ON since 3.1.88). '1' / 'true' / 'on' / 'yes' = on; '0' / 'false' / 'off' / 'no' = off;
       anything else = the default. -Value / -EnvValue override the reads (tests). #>
    param($Value = '__read__', $EnvValue = '__read__')
    if ("$Value" -eq '__read__') { $Value = Get-Variable -Name 'SI_HB_STATS_COUNT_REFRESHABLE' -Scope Global -ValueOnly -ErrorAction SilentlyContinue }
    if ("$EnvValue" -eq '__read__') { $EnvValue = [Environment]::GetEnvironmentVariable('SI_HB_STATS_COUNT_REFRESHABLE') }
    foreach ($v in @($Value, $EnvValue)) {
        if ($null -eq $v) { continue }
        if ($v -is [bool]) { return $v }
        $s = "$v".Trim().ToLowerInvariant()
        if ($s -in @('1', 'true', 'on', 'yes')) { return $true }
        if ($s -in @('0', 'false', 'off', 'no')) { return $false }
    }
    [bool]$script:SIHeartbeatFields.DatabaseStatsRefreshableOn
}

function Resolve-SIUplinkPipelineStoppedSwitch {
    <# PURE. #1035: does Pipeline say 'stopped' for a run stopped or cancelled before its end? SI_Uplink_SendPipelineStopped
       (setting) > SI_UPLINK_SENDPIPELINESTOPPED (job variable) > auto = the rings in PipelineStoppedRings -- NONE until
       Invardia agrees the value (then 'idle' is said). #>
    param([AllowNull()]$Ring, $Value = '__read__', $EnvValue = '__read__', [int[]]$ConfirmedRings = @($script:SIHeartbeatFields.PipelineStoppedRings), [switch]$RingUnknownOn)
    if ("$Value" -eq '__read__') { $Value = Get-Variable -Name 'SI_Uplink_SendPipelineStopped' -Scope Global -ValueOnly -ErrorAction SilentlyContinue }
    if ("$EnvValue" -eq '__read__') { $EnvValue = [Environment]::GetEnvironmentVariable('SI_UPLINK_SENDPIPELINESTOPPED') }
    Resolve-SIUplinkFieldSwitch -Name 'SI_Uplink_SendPipelineStopped' -Value $Value -EnvValue ([string]$EnvValue) -Ring $Ring -ConfirmedRings $ConfirmedRings -RingUnknownOn:$RingUnknownOn
}

function Resolve-SIUplinkPipelineQueueSwitch {
    <# PURE. #1753 (HEARTBEAT-QUEUED-REQUESTS-1, HEARTBEAT-FIELDS v18): does Pipeline carry queuedRequests? SI_Uplink_SendPipelineQueue
       (setting) > SI_UPLINK_SENDPIPELINEQUEUE (job variable) > auto = the rings in PipelineQueueRings -- every ring since 3.1.109
       (Invardia: 'queuedRequests live'). A ring that is not known: off, except for an identified caller (-RingUnknownOn,
       #1624 -- the heartbeat). #>
    param([AllowNull()]$Ring, $Value = '__read__', $EnvValue = '__read__', [int[]]$ConfirmedRings = @($script:SIHeartbeatFields.PipelineQueueRings), [switch]$RingUnknownOn)
    if ("$Value" -eq '__read__') { $Value = Get-Variable -Name 'SI_Uplink_SendPipelineQueue' -Scope Global -ValueOnly -ErrorAction SilentlyContinue }
    if ("$EnvValue" -eq '__read__') { $EnvValue = [Environment]::GetEnvironmentVariable('SI_UPLINK_SENDPIPELINEQUEUE') }
    Resolve-SIUplinkFieldSwitch -Name 'SI_Uplink_SendPipelineQueue' -Value $Value -EnvValue ([string]$EnvValue) -Ring $Ring -ConfirmedRings $ConfirmedRings -RingUnknownOn:$RingUnknownOn
}

# =====================================================================================================================
#  Small helpers -- PURE
# =====================================================================================================================
function ConvertTo-SIHeartbeatInt {
    <# PURE. A whole number >= 0 ([long], rounded from a decimal), or $null. #>
    param($Value)
    if ($null -eq $Value -or $Value -is [DBNull] -or "$Value".Trim() -eq '') { return $null }
    $d = 0.0
    if (-not [double]::TryParse("$Value".Trim(), [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return $null }
    if ([double]::IsNaN($d) -or [double]::IsInfinity($d) -or $d -lt 0) { return $null }
    [long][Math]::Round($d, [MidpointRounding]::AwayFromZero)
}

function ConvertTo-SIHeartbeatNumber {
    <# PURE. A number >= 0 with at most 2 decimals ([double]), or $null. #>
    param($Value)
    if ($null -eq $Value -or $Value -is [DBNull] -or "$Value".Trim() -eq '') { return $null }
    $d = 0.0
    if (-not [double]::TryParse("$Value".Trim(), [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return $null }
    if ([double]::IsNaN($d) -or [double]::IsInfinity($d) -or $d -lt 0) { return $null }
    [double][Math]::Round($d, 2)
}

function ConvertTo-SIHeartbeatTime {
    <# PURE. A time as [datetime] UTC, or $null. #>
    param($Value)
    $s = ConvertTo-SIHeartbeatUtc $Value
    if (-not $s) { return $null }
    [datetime]::Parse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)
}

function ConvertTo-SIHeartbeatMinutes {
    <# PURE. Whole minutes between two times (>= 0), or $null when either is missing. #>
    param($From, $To)
    $a = ConvertTo-SIHeartbeatTime $From; $b = ConvertTo-SIHeartbeatTime $To
    if ($null -eq $a -or $null -eq $b -or $b -lt $a) { return $null }
    [long][Math]::Round(($b - $a).TotalMinutes, [MidpointRounding]::AwayFromZero)
}

function ConvertTo-SIHeartbeatJobName {
    <# PURE. A job as its short key (caj-si-identity -> identity): a-z, 0-9 and dashes, at most 60; $null otherwise. #>
    param($Job)
    $k = (("$Job").Trim().ToLowerInvariant()) -replace '^caj-si-', ''
    if ($k -cmatch '^[a-z0-9][a-z0-9-]{0,59}$') { $k } else { $null }
}

function ConvertTo-SIHeartbeatErrorCode {
    <# PURE. An error class of the closed list (SI-ErrorClass.ps1), or $null ('unknown' is not a code). #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    $c = "$Value".Trim().ToLowerInvariant()
    if ($c -and $c -ne 'unknown' -and (Get-SIErrorClasses) -ccontains $c) { $c } else { $null }
}

function Get-SIHeartbeatRowsOf {
    param([object[]]$Rows, [string]$K)
    @(@($Rows) | Where-Object { $null -ne $_ -and [string](Get-SIHeartbeatRowValue $_ 'K') -eq $K })
}

function Get-SIHeartbeatSnowOutputsOn {
    <#
        PURE (#903). The ServiceNow outputs switched on, from the K 'dataout' row (cfg.Setting SI_DataOut_Outputs, its ValueJson:
        a JSON string or array of output ids, comma / semicolon separated). No row = none: both ServiceNow outputs are off by
        default -- the rule of SI-SnowVerify.ps1 Get-SISnowOutputsOn (a test keeps them equal).
    #>
    param([object[]]$Rows)
    $r = @(Get-SIHeartbeatRowsOf $Rows 'dataout')[0]
    $txt = if ($r) { [string](Get-SIHeartbeatRowValue $r 'Txt') } else { '' }
    $vals = @()
    if ($txt.Trim()) { try { $vals = @(ConvertFrom-Json -InputObject $txt -ErrorAction Stop) } catch { $vals = @($txt) } }
    $chosen = @($vals | ForEach-Object { ([string]$_) -split '[,;]' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })
    # owner 2026-11-17: the remediation task outputs are checked too (SI-SnowVerify.ps1)
    , [string[]]@(@('servicenow-ci', 'servicenow-vulnerable-item', 'servicenow-remediation-task', 'servicenow-remediation-task-finding') | Where-Object { $chosen -contains $_ })
}

function New-SIHeartbeatOrdered {
    <# PURE. An object with exactly -Names in order, each from -Values (missing = null). #>
    param([string[]]$Names, [System.Collections.IDictionary]$Values)
    $o = [ordered]@{}
    foreach ($n in $Names) { $o[$n] = $(if ($Values.Contains($n)) { $Values[$n] } else { $null }) }
    [pscustomobject]$o
}

function New-SIHeartbeatKnown {
    <# PURE (#1423). An object with ONLY the KNOWN keys of -Names, in that order: a key whose value is $null (not known) is LEFT
       OUT, never sent as null. #>
    param([string[]]$Names, [System.Collections.IDictionary]$Values)
    $o = [ordered]@{}
    foreach ($n in $Names) { if ($Values.Contains($n) -and $null -ne $Values[$n]) { $o[$n] = $Values[$n] } }
    [pscustomobject]$o
}

function Test-SIHeartbeatVersionText {
    <# PURE. Is -Value a version as Invardia's wire contract takes it (heartbeatstate.ts VERSION: 1-50 of 0-9 A-Z a-z . + -)? #>
    param($Value)
    ($Value -is [string] -and $Value -cmatch '^[0-9A-Za-z.+-]{1,50}$')
}

function ConvertTo-SIHeartbeatRunVersion {
    <# PURE. FLEET-STATUS-1: a run record's Version (cfg.FlowRun.Version -- the version the run STARTED on) as the wire value:
       trimmed, or $null when it is not recorded (an older schema, a run started before the runner recorded it) or is not a
       version. Never the install's current version: a run can outlive an update. #>
    param($Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return $null }
    $v = ([string]$Value).Trim()
    if (Test-SIHeartbeatVersionText $v) { return $v }
    $null
}

function Test-SIHeartbeatRunKilled {
    <# PURE. Was a run KILLED -- its record still Running / Starting, but no beat from its runner for KilledRunMinutes (its
       executions were stopped or crashed and no runner has closed it)? -State / -BeatUtc (cfg.FlowRun.HeartbeatUtc: the
       runner writes it on its very first save and on every save after). No beat recorded = not known -- never judged
       killed (never a guess). Returns the detection time (last beat + KilledRunMinutes, a fixed value: every heartbeat
       after it says the same end) or $null when the run is not killed. #>
    param([AllowNull()][AllowEmptyString()][string]$State, $BeatUtc, [Parameter(Mandatory)][datetime]$NowUtc)
    if ("$State" -notin @('Running', 'Starting')) { return $null }
    $alive = ConvertTo-SIHeartbeatTime $BeatUtc
    if ($null -eq $alive) { return $null }
    $at = $alive.AddMinutes([int]$script:SIHeartbeatFields.KilledRunMinutes)
    $now = if ($NowUtc.Kind -eq [DateTimeKind]::Unspecified) { $NowUtc } else { $NowUtc.ToUniversalTime() }
    if ($now -lt $at) { return $null }
    $at
}

# =====================================================================================================================
#  The schema of every field -- PURE (what Invardia's validator accepts; nothing that fails it is put on the record)
# =====================================================================================================================
function Test-SIHeartbeatField {
    <# PURE. Is -Value EXACTLY the agreed shape of field -Name? '' = good, else what is wrong. #>
    param([Parameter(Mandatory)][string]$Name, $Value)
    $c = $script:SIHeartbeatFields
    $isTime = { param($v) $null -eq $v -or ($v -is [string] -and $v -cmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') }
    $isInt = { param($v) $null -eq $v -or (($v -is [int] -or $v -is [long]) -and $v -ge 0) }
    $isNum = { param($v) $null -eq $v -or (($v -is [int] -or $v -is [long] -or $v -is [double] -or $v -is [decimal]) -and $v -ge 0) }
    $inList = { param($v, $list, [bool]$nullOk) ($nullOk -and $null -eq $v) -or ($v -is [string] -and @($list) -ccontains $v) }
    $exact = { param($o, $names, $what)
        if ($null -eq $o -or $o -is [string] -or $o -is [array] -or $o -is [System.Collections.IDictionary]) { return "$what is not an object" }
        $have = @($o.PSObject.Properties | ForEach-Object { $_.Name })
        if (($have -join ',') -cne (@($names) -join ',')) { return ("{0} has the fields '{1}', agreed '{2}'" -f $what, ($have -join ','), (@($names) -join ',')) }
        '' }
    $array = { param($v, $max, $what) if ($null -eq $v -or -not ($v -is [array])) { return "$what is not an array" }; if (@($v).Count -gt $max) { return ('{0} has {1} entries (at most {2})' -f $what, @($v).Count, $max) }; '' }
    # #1423: ONLY agreed keys, in the agreed order, each at most once, the -Required ones present -- a key that is not known is
    # LEFT OUT, so a key that is there is never null
    $known = { param($o, $names, $what, [string[]]$required = @())
        if ($null -eq $o -or $o -is [string] -or $o -is [array] -or $o -is [System.Collections.IDictionary]) { return "$what is not an object" }
        $have = @($o.PSObject.Properties | ForEach-Object { $_.Name }); $at = -1
        foreach ($h in $have) {
            $i = [array]::IndexOf([string[]]@($names), [string]$h)
            if ($i -lt 0 -or $i -le $at) { return ("{0} has the fields '{1}', agreed (in this order, each only when known) '{2}'" -f $what, ($have -join ','), (@($names) -join ',')) }
            $at = $i
            if ($null -eq $o.$h) { return ("{0}.{1} is null (a value that is not known is left out)" -f $what, $h) }
        }
        foreach ($r in $required) { if ($have -cnotcontains $r) { return ("{0}.{1} is missing" -f $what, $r) } }
        '' }
    switch ($Name) {
        'Pipeline' {
            # the agreed seven -- or the agreed seven followed by EXACTLY the progress / estimated-end keys -- and, either way,
            # housekeepingRowsLeft as the LAST key when it is there
            $withEta = [bool]($Value -and -not ($Value -is [string]) -and $Value.PSObject.Properties['stepsDone'])
            $hkName = [string]$c.PipelineHousekeepingField
            $withHk = [bool]($Value -and -not ($Value -is [string]) -and $Value.PSObject.Properties[$hkName])
            $snName = [string]$c.PipelineStalledField
            $withSt = [bool]($Value -and -not ($Value -is [string]) -and $Value.PSObject.Properties[$snName])
            # #1491 / 3.1.97 (framework HEARTBEAT-FIELDS v15): normalRunMinutes when it is known
            $nrName = [string]$c.PipelineNormalRunField
            $withNr = [bool]($Value -and -not ($Value -is [string]) -and $Value.PSObject.Properties[$nrName])
            # #1753 (HEARTBEAT-QUEUED-REQUESTS-1): queuedRequests after stalledSteps, before housekeepingRowsLeft
            $qrName = [string]$c.PipelineQueueField
            $withQr = [bool]($Value -and -not ($Value -is [string]) -and $Value.PSObject.Properties[$qrName])
            $scName = [string]$c.PipelineScheduleField
            $withSc = [bool]($Value -and -not ($Value -is [string]) -and $Value.PSObject.Properties[$scName])
            $names = @($c.Fields.Pipeline); if ($withEta) { $names += @($c.PipelineEtaFields) }; if ($withNr) { $names += $nrName }; if ($withSc) { $names += $scName }; if ($withSt) { $names += $snName }; if ($withQr) { $names += $qrName }; if ($withHk) { $names += $hkName }
            $w = & $exact $Value $names 'Pipeline'; if ($w) { return $w }
            if ($withQr) {
                $w = & $array $Value.$qrName $c.MaxQueuedRequests 'Pipeline.queuedRequests'; if ($w) { return $w }
                if (-not @($Value.$qrName).Count) { return 'Pipeline.queuedRequests is empty (it is left out when nothing waits)' }
                foreach ($q in @($Value.$qrName)) {
                    $w = & $exact $q $c.QueuedRequestFields 'a Pipeline.queuedRequests entry'; if ($w) { return $w }
                    if (-not ($q.kind -is [string] -and $c.QueuedRequestKinds -ccontains $q.kind)) { return ("Pipeline.queuedRequests.kind '{0}' is not in the list" -f $q.kind) }
                    if ($q.kind -ceq 'pipeline') { if ($null -ne $q.target) { return 'Pipeline.queuedRequests.target is not null for kind pipeline' } }
                    elseif (-not ($q.target -is [string] -and $q.target -cmatch [string]$c.QueuedRequestTarget)) { return ("Pipeline.queuedRequests.target '{0}' is not 1-64 of the agreed characters" -f $q.target) }
                    if (-not ($q.trigger -is [string] -and $c.QueuedRequestTriggers -ccontains $q.trigger)) { return ("Pipeline.queuedRequests.trigger '{0}' is not in the list" -f $q.trigger) }
                    if (-not ($q.requester -is [string] -and $c.QueuedRequestRequesters -ccontains $q.requester)) { return ("Pipeline.queuedRequests.requester '{0}' is not in the list" -f $q.requester) }
                    if ($null -eq $q.queuedUtc -or -not (& $isTime $q.queuedUtc)) { return 'Pipeline.queuedRequests.queuedUtc is not ISO-8601 UTC' }
                }
            }
            if ($withSc) {
                $sc = $Value.$scName
                $w = & $exact $sc @(@('kind') + @(if ($sc -and $sc.PSObject.Properties['everyMinutes']) { 'everyMinutes' })) 'Pipeline.schedule'; if ($w) { return $w }
                if (-not ($sc.kind -is [string] -and @($c.PipelineScheduleKinds) -ccontains $sc.kind)) { return ("Pipeline.schedule.kind '{0}' is not in the list" -f $sc.kind) }
                if ($sc.PSObject.Properties['everyMinutes'] -and -not ($sc.kind -ceq 'interval' -and ($sc.everyMinutes -is [int] -or $sc.everyMinutes -is [long]) -and $sc.everyMinutes -ge 1 -and $sc.everyMinutes -le [int]$c.PipelineScheduleMaxMin)) { return ('Pipeline.schedule.everyMinutes is not a whole number 1..{0} of an interval' -f [int]$c.PipelineScheduleMaxMin) }
            }
            if ($withNr) {
                $nr = $Value.$nrName
                if (-not (($nr -is [int] -or $nr -is [long]) -and $nr -ge 1 -and $nr -le [long]$c.PipelineNormalRunMax)) { return ("Pipeline.{0} is not a whole number 1..{1}" -f $nrName, $c.PipelineNormalRunMax) }
            }
            if ($withHk) {
                $hk = $Value.$hkName
                if (-not (($hk -is [int] -or $hk -is [long]) -and $hk -ge 0)) { return "Pipeline.$hkName is not a whole number >= 0" }
            }
            if ($withSt) {
                $w = & $array $Value.$snName $c.MaxStalledSteps 'Pipeline.stalledSteps'; if ($w) { return $w }
                if (-not @($Value.$snName).Count) { return 'Pipeline.stalledSteps is empty (it is left out when there is none)' }
                foreach ($s in @($Value.$snName)) {
                    $w = & $exact $s $c.StalledStepFields 'a Pipeline.stalledSteps entry'; if ($w) { return $w }
                    if (-not ($s.step -is [string] -and $s.step -cmatch '^[a-z0-9][a-z0-9-]{0,59}$')) { return ("Pipeline.stalledSteps.step '{0}' is not a job key" -f $s.step) }
                    if ($null -eq $s.sinceUtc) { return 'Pipeline.stalledSteps.sinceUtc is missing' }
                    foreach ($t in 'sinceUtc', 'lastProgressUtc') { if (-not (& $isTime $s.$t)) { return "Pipeline.stalledSteps.$t is not ISO-8601 UTC" } }
                }
            }
            # #1035: 'stopped' is only ever built while its own switch is on (see PipelineStoppedState)
            if (-not (& $inList $Value.state (@($c.PipelineStates) + @($c.PipelineStoppedState)) $false)) { return ("Pipeline.state '{0}' is not in the list" -f $Value.state) }
            if ($null -ne $Value.runId -and -not ($Value.runId -is [string] -and $Value.runId -cmatch '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$')) { return 'Pipeline.runId is not an id' }
            if ($null -ne $Value.step -and -not ($Value.step -is [string] -and $Value.step -cmatch '^[a-z0-9][a-z0-9-]{0,59}$')) { return 'Pipeline.step is not a job key' }
            foreach ($t in 'startedUtc', 'stepSinceUtc', 'lastEndedUtc', 'nextStartUtc') { if (-not (& $isTime $Value.$t)) { return "Pipeline.$t is not ISO-8601 UTC" } }
            if ($null -ne $Value.version -and -not (Test-SIHeartbeatVersionText $Value.version)) { return 'Pipeline.version is not a version' }
            if (-not $withEta) { return '' }
            foreach ($n in 'stepsDone', 'stepsTotal', 'queuedRuns') { if (-not (& $isInt $Value.$n)) { return "Pipeline.$n is not a whole number >= 0" } }
            if ($null -ne $Value.stepsDone -and $null -ne $Value.stepsTotal -and $Value.stepsDone -gt $Value.stepsTotal) { return 'Pipeline.stepsDone is more than stepsTotal' }
            if (-not (& $isTime $Value.estimatedEndUtc)) { return 'Pipeline.estimatedEndUtc is not ISO-8601 UTC' }
            if (-not (& $inList $Value.estimateConfidence $c.EtaConfidences $true)) { return ("Pipeline.estimateConfidence '{0}' is not in the list" -f $Value.estimateConfidence) }
            $w = & $array $Value.runningSteps $c.MaxRunningSteps 'Pipeline.runningSteps'; if ($w) { return $w }
            foreach ($s in @($Value.runningSteps)) {
                # #1180: the five, then lastProgressUtc / progress -- each only when it is there, in that order
                $rsNames = @($c.RunningStepFields)
                if ($s -and -not ($s -is [string]) -and -not ($s -is [System.Collections.IDictionary])) { foreach ($on in @($c.RunningStepOptionalFields)) { if ($s.PSObject.Properties[$on]) { $rsNames += $on } } }
                $w = & $exact $s $rsNames 'a Pipeline.runningSteps entry'; if ($w) { return $w }
                if ($s.PSObject.Properties['lastProgressUtc'] -and ($null -eq $s.lastProgressUtc -or -not (& $isTime $s.lastProgressUtc))) { return 'Pipeline.runningSteps.lastProgressUtc is not ISO-8601 UTC (left out when not known)' }
                if ($s.PSObject.Properties['progress'] -and -not ($s.progress -is [string] -and $s.progress -cmatch ('^[{0}]{{1,{1}}}$' -f $c.RunningStepProgressChars, [int]$c.RunningStepProgressMax))) { return ('Pipeline.runningSteps.progress is not 1-{0} of the agreed characters (left out when not known)' -f [int]$c.RunningStepProgressMax) }
                if (-not ($s.step -is [string] -and $s.step -cmatch '^[a-z0-9][a-z0-9-]{0,59}$')) { return ("Pipeline.runningSteps.step '{0}' is not a job key" -f $s.step) }
                foreach ($t in 'sinceUtc', 'endUtc') { if (-not (& $isTime $s.$t)) { return "Pipeline.runningSteps.$t is not ISO-8601 UTC" } }
                if (-not (& $isInt $s.prevMin)) { return 'Pipeline.runningSteps.prevMin is not a whole number >= 0' }
                if (-not (& $inList $s.estimate $c.StepEstimates $false)) { return ("Pipeline.runningSteps.estimate '{0}' is not in the list" -f $s.estimate) }
            }
            $w = & $array $Value.remainingSteps $c.MaxRemainingSteps 'Pipeline.remainingSteps'; if ($w) { return $w }
            foreach ($s in @($Value.remainingSteps)) {
                $w = & $exact $s $c.RemainingStepFields 'a Pipeline.remainingSteps entry'; if ($w) { return $w }
                if (-not ($s.step -is [string] -and $s.step -cmatch '^[a-z0-9][a-z0-9-]{0,59}$')) { return ("Pipeline.remainingSteps.step '{0}' is not a job key" -f $s.step) }
                foreach ($n in 'group', 'estimateMin') { if (-not (& $isInt $s.$n)) { return "Pipeline.remainingSteps.$n is not a whole number >= 0" } }
            }
            return ''
        }
        'Jobs' {
            $w = & $array $Value $c.MaxJobs 'Jobs'; if ($w) { return $w }
            $seen = @{}
            foreach ($j in @($Value)) {
                # 3.1.99: lastResult is not sent for a job without a result (Invardia refuses null there); every other key is always there
                $has = ($null -ne $j -and $j.PSObject.Properties['lastResult'])
                $w = & $exact $j @($c.Fields.Jobs | Where-Object { $has -or $_ -cne 'lastResult' }) 'a Jobs entry'; if ($w) { return $w }
                if ($has -and $null -eq $j.lastResult) { return 'Jobs.lastResult is null (left out when the job has no result)' }
                if (-not ($j.name -is [string] -and $j.name -cmatch '^[a-z0-9][a-z0-9-]{0,59}$')) { return ("Jobs.name '{0}' is not a job key" -f $j.name) }
                if ($seen.ContainsKey($j.name)) { return ("job {0} appears more than once" -f $j.name) }; $seen[$j.name] = 1
                if (-not (& $inList $j.lastResult (@($c.JobResults) + @($(if (Test-SIHeartbeatLicenceNotRunOn) { $c.JobNotRunResult }) | Where-Object { $_ })) $true)) { return ("Jobs.lastResult '{0}' is not in the list" -f $j.lastResult) }
                foreach ($t in 'lastStartUtc', 'lastEndUtc') { if (-not (& $isTime $j.$t)) { return "Jobs.$t is not ISO-8601 UTC" } }
                foreach ($n in 'durationMin', 'prevDurationMin') { if (-not (& $isInt $j.$n)) { return "Jobs.$n is not a whole number >= 0" } }
                foreach ($n in 'cpu', 'memoryGi', 'timeoutHours') { if (-not (& $isNum $j.$n)) { return "Jobs.$n is not a number >= 0" } }
            }
            return ''
        }
        'Sources' {
            $w = & $array $Value $c.MaxSources 'Sources'; if ($w) { return $w }
            $seen = @{}
            foreach ($s in @($Value)) {
                $w = & $exact $s $c.Fields.Sources 'a Sources entry'; if ($w) { return $w }
                if (-not (& $inList $s.source $c.Sources $false)) { return ("Sources.source '{0}' is not in the list" -f $s.source) }
                if ($seen.ContainsKey($s.source)) { return ("source {0} appears more than once" -f $s.source) }; $seen[$s.source] = 1
                if (-not (& $isTime $s.lastGoodUtc)) { return 'Sources.lastGoodUtc is not ISO-8601 UTC' }
                if ($null -ne $s.lastErrorCode -and -not (& $inList $s.lastErrorCode (Get-SIErrorClasses) $false)) { return ("Sources.lastErrorCode '{0}' is not an error class" -f $s.lastErrorCode) }
                foreach ($n in 'retries24h', 'throttled24h', 'lagMin') { if (-not (& $isInt $s.$n)) { return "Sources.$n is not a whole number >= 0" } }
            }
            return ''
        }
        'Database' {
            # the agreed six, then -- #1210 -- the statistics keys present, in their agreed order
            $dbNames = @($c.Fields.Database)
            if ($Value -and -not ($Value -is [string]) -and -not ($Value -is [System.Collections.IDictionary])) { foreach ($sn in @($c.DatabaseStatsFields) + @($c.DatabaseStatsExcludedField) + @($c.DatabaseLoadFields) + @($c.DatabaseTierAdviceField) + @($c.DatabaseHealthFields)) { if ($Value.PSObject.Properties[$sn]) { $dbNames += $sn } } }
            $w = & $exact $Value $dbNames 'Database'; if ($w) { return $w }
            # 3.1.88: statsExcluded = ONE whole number 0..DatabaseStatsExcludedMax (Invardia's contract) -- only with the statistics keys
            if ($Value.PSObject.Properties[$c.DatabaseStatsExcludedField]) {
                if (-not $Value.PSObject.Properties['statsStalePct']) { return 'Database.statsExcluded without statsStalePct' }
                $xz = $Value.($c.DatabaseStatsExcludedField)
                if ($null -eq $xz -or $xz -is [string] -or $xz -is [bool] -or -not (& $isInt $xz)) { return 'Database.statsExcluded is not a whole number >= 0' }
                if ([long]$xz -gt [long]$c.DatabaseStatsExcludedMax) { return ('Database.statsExcluded is over {0}' -f $c.DatabaseStatsExcludedMax) }
            }
            # 3.1.85: the paused index builds and the failed statistics refreshes -- exactly their agreed shapes
            if ($Value.PSObject.Properties['pausedIndexOps']) {
                $pz = $Value.pausedIndexOps
                $pzNames = @($c.DatabasePausedFields); if ($pz.PSObject.Properties[$c.DatabasePausedReasonField]) { $pzNames += [string]$c.DatabasePausedReasonField }
                $w = & $exact $pz $pzNames 'Database.pausedIndexOps'; if ($w) { return $w }
                if ($pz.PSObject.Properties[$c.DatabasePausedReasonField] -and [string]$pz.($c.DatabasePausedReasonField) -cne [string]$c.DatabasePausedReasonMove) { return 'Database.pausedIndexOps.reason is not a known reason' }
                if ($null -eq $pz.count -or -not (& $isInt $pz.count)) { return 'Database.pausedIndexOps.count is not a whole number >= 0' }
                if ([long]$pz.count -eq 0 -and ($null -ne $pz.oldestPausedSinceUtc -or $null -ne $pz.table -or $null -ne $pz.index -or $null -ne $pz.percent)) { return 'Database.pausedIndexOps names a build while its count is 0' }
                if ([long]$pz.count -gt 0 -and ($null -eq $pz.table -or $null -eq $pz.index)) { return 'Database.pausedIndexOps counts a build it does not name' }
                if (-not (& $isTime $pz.oldestPausedSinceUtc)) { return 'Database.pausedIndexOps.oldestPausedSinceUtc is not ISO-8601 UTC' }
                if ($null -ne $pz.table -and -not ($pz.table -is [string] -and $pz.table -cmatch '^[A-Za-z_][A-Za-z0-9_]{0,127}\.[A-Za-z_][A-Za-z0-9_]{0,127}$')) { return 'Database.pausedIndexOps.table is not a table name' }
                if ($null -ne $pz.index -and -not ($pz.index -is [string] -and $pz.index -cmatch '^[A-Za-z_][A-Za-z0-9_]{0,127}$')) { return 'Database.pausedIndexOps.index is not an index name' }
                if ($null -ne $pz.percent -and -not ((& $isNum $pz.percent) -and $pz.percent -le 100)) { return 'Database.pausedIndexOps.percent is not a number 0-100' }
            }
            if ($Value.PSObject.Properties['statsRefreshFailed']) {
                $sz = $Value.statsRefreshFailed
                $w = & $exact $sz $c.DatabaseStatsFailFields 'Database.statsRefreshFailed'; if ($w) { return $w }
                if ($null -eq $sz.count24h -or -not (& $isInt $sz.count24h)) { return 'Database.statsRefreshFailed.count24h is not a whole number >= 0' }
                if (-not (& $isTime $sz.lastUtc)) { return 'Database.statsRefreshFailed.lastUtc is not ISO-8601 UTC' }
            }
            # #1306: the load keys -- each an array of exact entries, never a text
            if ($Value.PSObject.Properties['tables']) {
                $w = & $array $Value.tables $c.DatabaseLoadTables 'Database.tables'; if ($w) { return $w }
                $seenT = @{}
                foreach ($t in @($Value.tables)) {
                    $w = & $exact $t $c.DatabaseLoadTableFields 'a Database.tables entry'; if ($w) { return $w }
                    if (-not ($t.name -is [string] -and $t.name -cmatch '^[A-Za-z_][A-Za-z0-9_]{0,127}\.[A-Za-z_][A-Za-z0-9_]{0,127}$')) { return ("Database.tables.name '{0}' is not a table name" -f $t.name) }
                    if ($seenT.ContainsKey($t.name)) { return ('table {0} appears more than once' -f $t.name) }; $seenT[$t.name] = 1
                    foreach ($n in 'rows', 'reservedMb') { if ($null -eq $t.$n -or -not (& $isInt $t.$n)) { return "Database.tables.$n is not a whole number >= 0" } }
                }
            }
            if ($Value.PSObject.Properties['topQueries24h']) {
                $w = & $array $Value.topQueries24h $c.DatabaseLoadQueries 'Database.topQueries24h'; if ($w) { return $w }
                $seenQ = @{}
                foreach ($q in @($Value.topQueries24h)) {
                    $w = & $exact $q $c.DatabaseLoadQueryFields 'a Database.topQueries24h entry'; if ($w) { return $w }
                    if (-not ($q.queryHash -is [string] -and $q.queryHash -cmatch '^0x[0-9A-F]{16}$')) { return 'Database.topQueries24h.queryHash is not a query hash' }
                    if ($seenQ.ContainsKey($q.queryHash)) { return ('query {0} appears more than once' -f $q.queryHash) }; $seenQ[$q.queryHash] = 1
                    foreach ($n in 'executions', 'durationMs', 'logicalReads') { if ($null -eq $q.$n -or -not (& $isInt $q.$n)) { return "Database.topQueries24h.$n is not a whole number >= 0" } }
                }
            }
            # #1335: the tier recommendation -- exactly its agreed shape (SI-DatabaseTierAdvice.ps1)
            if ($Value.PSObject.Properties[$c.DatabaseTierAdviceField]) {
                if (-not (Get-Command -Name Test-SIDbTierAdvice -ErrorAction SilentlyContinue)) { return 'Database.tierAdvice cannot be checked here' }
                $w = Test-SIDbTierAdvice -Value $Value.($c.DatabaseTierAdviceField); if ($w) { return ('Database.' + $w) }
            }
            if ($Value.PSObject.Properties['statsAsync'] -and -not ($Value.statsAsync -is [bool])) { return 'Database.statsAsync is not true / false' }
            if ($Value.PSObject.Properties['statsStalePct'] -and -not ((& $isNum $Value.statsStalePct) -and $null -ne $Value.statsStalePct -and $Value.statsStalePct -le 100)) { return 'Database.statsStalePct is not a number 0-100' }
            if ($Value.PSObject.Properties['statsRefreshedUtc'] -and -not (& $isTime $Value.statsRefreshedUtc)) { return 'Database.statsRefreshedUtc is not ISO-8601 UTC' }
            if ($null -ne $Value.tier -and -not ($Value.tier -is [string] -and $Value.tier -cmatch '^[A-Za-z][A-Za-z0-9]{0,31}$')) { return 'Database.tier is not a tier name' }
            foreach ($n in 'dtu', 'maxSizeMb', 'usedMb', 'peakLogWritePct1h', 'minutesAtLimit1h') { if (-not (& $isInt $Value.$n)) { return "Database.$n is not a whole number >= 0" } }
            if ($null -ne $Value.peakLogWritePct1h -and $Value.peakLogWritePct1h -gt 100) { return 'Database.peakLogWritePct1h is over 100' }
            if ($null -ne $Value.minutesAtLimit1h -and $Value.minutesAtLimit1h -gt 60) { return 'Database.minutesAtLimit1h is over 60' }
            return ''
        }
        'Update' {
            # the agreed five, then -- 8.18 -- signal when present, then -- SEC-LANE-1 -- runningImages when present (the last key)
            $upNames = @($c.Fields.Update)
            $isObj = [bool]($Value -and -not ($Value -is [string]) -and -not ($Value -is [System.Collections.IDictionary]))
            if ($isObj -and $Value.PSObject.Properties[$c.UpdateRingSourceField]) { $upNames += $c.UpdateRingSourceField }
            if ($isObj -and $Value.PSObject.Properties[$c.UpdateSignalField]) { $upNames += $c.UpdateSignalField }
            if ($isObj -and $Value.PSObject.Properties[$c.UpdateRunningImagesField]) { $upNames += $c.UpdateRunningImagesField }
            if ($isObj) { foreach ($iu in @($c.UpdateImageUpdateFields)) { if ($Value.PSObject.Properties[$iu]) { $upNames += $iu } } }
            if ($isObj -and $Value.PSObject.Properties[$c.UpdateImagePruneField]) { $upNames += $c.UpdateImagePruneField }
            if ($isObj -and $Value.PSObject.Properties[$c.UpdateRevisionsField]) { $upNames += $c.UpdateRevisionsField }
            if ($isObj) { foreach ($hf in @($c.UpdateHoldFields)) { if ($Value.PSObject.Properties[$hf]) { $upNames += $hf } } }
            $w = & $exact $Value $upNames 'Update'; if ($w) { return $w }
            if ($Value.PSObject.Properties['hold'] -and -not ($Value.hold -is [bool])) { return 'Update.hold is not true / false' }
            if ($Value.PSObject.Properties['lastResultReason'] -and -not ($Value.lastResultReason -is [string] -and $Value.lastResultReason -cmatch '^[^\x00-\x1f<>]{1,200}$')) { return 'Update.lastResultReason is not plain text of at most 200 characters' }
            # 3.1.94: what the shared image update did -- Invardia's closed lists and limits, per key
            if ($Value.PSObject.Properties['imageUpdatePhase'] -and -not (& $inList $Value.imageUpdatePhase $c.UpdateImageUpdatePhases $false)) { return ("Update.imageUpdatePhase '{0}' is not in the list" -f $Value.imageUpdatePhase) }
            if ($Value.PSObject.Properties['imageUpdateResult'] -and -not (& $inList $Value.imageUpdateResult $c.UpdateImageUpdateResults $false)) { return ("Update.imageUpdateResult '{0}' is not in the list" -f $Value.imageUpdateResult) }
            if ($Value.PSObject.Properties['imageUpdateSequence'] -and ($null -eq $Value.imageUpdateSequence -or -not (& $isInt $Value.imageUpdateSequence) -or $Value.imageUpdateSequence -gt 2147483647)) { return 'Update.imageUpdateSequence is not a whole number >= 0' }
            foreach ($iu in 'imageUpdateError', 'imageUpdateWarning') { if ($Value.PSObject.Properties[$iu] -and -not ($Value.$iu -is [string] -and $Value.$iu -cmatch '^[^\x00-\x1f<>]{1,200}$')) { return "Update.$iu is not plain text of at most 200 characters" } }
            if ($Value.PSObject.Properties['imageUpdateTool'] -and -not ($Value.imageUpdateTool -is [string] -and $Value.imageUpdateTool -cmatch '^\d+\.\d+\.\d+$')) { return 'Update.imageUpdateTool is not a version' }
            # #1424: imagePrune -- Invardia's shape, each value only when known
            if ($Value.PSObject.Properties[$c.UpdateImagePruneField]) {
                $ip = $Value.($c.UpdateImagePruneField)
                $w = & $known $ip $c.UpdateImagePruneFields 'Update.imagePrune'; if ($w) { return $w }
                if (-not @($ip.PSObject.Properties).Count) { return 'Update.imagePrune is empty (it is left out when nothing is known)' }
                if ($ip.PSObject.Properties['done'] -and -not ($ip.done -is [bool])) { return 'Update.imagePrune.done is not true / false' }
                if ($ip.PSObject.Properties['deleted'] -and -not (& $isInt $ip.deleted)) { return 'Update.imagePrune.deleted is not a whole number >= 0' }
                if ($ip.PSObject.Properties['atUtc'] -and -not (& $isTime $ip.atUtc)) { return 'Update.imagePrune.atUtc is not ISO-8601 UTC' }
                if ($ip.PSObject.Properties['version'] -and -not ($ip.version -is [string] -and $ip.version -cmatch '^[0-9A-Za-z.+-]{1,50}$')) { return 'Update.imagePrune.version is not a version' }
                if ($ip.PSObject.Properties['repos']) {
                    $w = & $array $ip.repos $c.MaxImagePruneRepos 'Update.imagePrune.repos'; if ($w) { return $w }
                    $seenR = @{}
                    foreach ($r in @($ip.repos)) {
                        $w = & $known $r $c.UpdateImagePruneRepoFields 'an Update.imagePrune.repos entry' @('repo'); if ($w) { return $w }
                        if (-not ($r.repo -is [string] -and $r.repo -cmatch '^[a-z0-9][a-z0-9._/-]{0,79}$')) { return ("Update.imagePrune.repos.repo '{0}' is not a repository name" -f $r.repo) }
                        if ($seenR.ContainsKey($r.repo)) { return ('repository {0} appears more than once' -f $r.repo) }; $seenR[$r.repo] = 1
                        foreach ($n in @($c.UpdateImagePruneRepoFields | Select-Object -Skip 1)) { if ($r.PSObject.Properties[$n] -and -not (& $isInt $r.$n)) { return "Update.imagePrune.repos.$n is not a whole number >= 0" } }
                    }
                }
            }
            # SI #1414: revisions -- exactly Invardia's shape { single, activeRevisions, apps, readUtc }
            if ($Value.PSObject.Properties[$c.UpdateRevisionsField]) {
                $rv = $Value.($c.UpdateRevisionsField)
                $w = & $exact $rv @('single', 'activeRevisions', 'apps', 'readUtc') 'Update.revisions'; if ($w) { return $w }
                if (-not ($rv.single -is [bool])) { return 'Update.revisions.single is not true / false' }
                foreach ($n in 'activeRevisions', 'apps') { if ($null -eq $rv.$n -or -not (& $isInt $rv.$n)) { return "Update.revisions.$n is not a whole number >= 0" } }
                if ($null -eq $rv.readUtc -or -not (& $isTime $rv.readUtc)) { return 'Update.revisions.readUtc is not ISO-8601 UTC' }
            }
            if ($Value.PSObject.Properties[$c.UpdateSignalField]) {
                $sg = $Value.($c.UpdateSignalField)
                $w = & $exact $sg @('raisedAt', 'startedUtc') 'Update.signal'; if ($w) { return $w }
                foreach ($t in 'raisedAt', 'startedUtc') { if ($null -eq $sg.$t -or -not (& $isTime $sg.$t)) { return "Update.signal.$t is not ISO-8601 UTC" } }
            }
            if ($Value.PSObject.Properties[$c.UpdateRunningImagesField]) { $w = Test-SIRunningImagesValue -Value $Value.($c.UpdateRunningImagesField); if ($w) { return ('Update.{0}' -f $w) } }
            if ($Value.PSObject.Properties[$c.UpdateRingSourceField] -and -not ($Value.($c.UpdateRingSourceField) -is [string] -and @($c.UpdateRingSourceValues) -ccontains $Value.($c.UpdateRingSourceField))) { return ("Update.ringSource '{0}' is not record / own" -f $Value.($c.UpdateRingSourceField)) }
            foreach ($n in 'installed', 'available') { if ($null -ne $Value.$n -and -not ($Value.$n -is [string] -and $Value.$n -cmatch '^[0-9][0-9A-Za-z.+-]{0,63}$')) { return "Update.$n is not a version" } }
            if (-not (& $inList $Value.lastUpdaterResult $c.UpdateResults $true)) { return ("Update.lastUpdaterResult '{0}' is not in the list" -f $Value.lastUpdaterResult) }
            foreach ($t in 'lastUpdaterRunUtc', 'nextUpdateUtc') { if (-not (& $isTime $Value.$t)) { return "Update.$t is not ISO-8601 UTC" } }
            return ''
        }
        'Mail' {
            # #1568: the agreed six, then sender / mode / drift -- each only when known, in that order
            $mnames = @($c.Fields.Mail)
            if ($Value -and -not ($Value -is [string]) -and -not ($Value -is [System.Collections.IDictionary])) { foreach ($on in @($c.MailOneSenderFields)) { if ($Value.PSObject.Properties[$on]) { $mnames += $on } } }
            $w = & $exact $Value $mnames 'Mail'; if ($w) { return $w }
            if ($Value.PSObject.Properties['sender'] -and -not ($Value.sender -is [string] -and $Value.sender -cmatch $c.MailSenderPattern)) { return 'Mail.sender is not a mail address (left out when not known)' }
            if ($Value.PSObject.Properties['mode'] -and -not (& $inList $Value.mode $c.MailModes $false)) { return ("Mail.mode '{0}' is not in the list" -f $Value.mode) }
            if ($Value.PSObject.Properties['drift'] -and -not ($Value.drift -is [bool])) { return 'Mail.drift is not true / false' }
            # mailJob and restriction are REQUIRED (Invardia drops the whole Mail field when either is null or missing)
            if (-not (& $inList $Value.mailJob (@($c.MailJobStates) + @($(if ($c.MailJobSendUnknown) { $c.MailJobUnknown }) | Where-Object { $_ })) $false)) { return ("Mail.mailJob '{0}' is not in the list (required)" -f $Value.mailJob) }
            if (-not (& $inList $Value.restriction $c.MailRestrictions $false)) { return ("Mail.restriction '{0}' is not in the list (required)" -f $Value.restriction) }
            if ($null -ne $Value.lastErrorCode -and -not (& $inList $Value.lastErrorCode (Get-SIErrorClasses) $false)) { return 'Mail.lastErrorCode is not an error class' }
            foreach ($t in 'lastSentUtc', 'lastFailedUtc') { if (-not (& $isTime $Value.$t)) { return "Mail.$t is not ISO-8601 UTC" } }
            if (-not (& $isInt $Value.queued)) { return 'Mail.queued is not a whole number >= 0' }
            return ''
        }
        'Warnings' {
            $w = & $array $Value $c.MaxWarnings 'Warnings'; if ($w) { return $w }
            $codes = @(Get-SIErrorCatalogue | ForEach-Object { [string]$_.code })
            $seen = @{}
            foreach ($x in @($Value)) {
                $w = & $exact $x $c.Fields.Warnings 'a Warnings entry'; if ($w) { return $w }
                if (-not ($x.code -is [string] -and $x.code -cmatch '^si-[a-z]{2,8}-\d{4}$' -and $codes -ccontains $x.code)) { return ("Warnings.code '{0}' is not a published code" -f $x.code) }
                if ($seen.ContainsKey($x.code)) { return ("code {0} appears more than once" -f $x.code) }; $seen[$x.code] = 1
                if (-not (& $isTime $x.sinceUtc)) { return 'Warnings.sinceUtc is not ISO-8601 UTC' }
            }
            return ''
        }
        'Security' {
            $w = & $exact $Value $c.Fields.Security 'Security'; if ($w) { return $w }
            if (-not (& $isTime $Value.collectionUtc)) { return 'Security.collectionUtc is not ISO-8601 UTC' }
            $w = & $array $Value.domains $c.MaxDomains 'Security.domains'; if ($w) { return $w }
            if (@($Value.domains).Count -eq 0) { return 'Security.domains is empty (no field then)' }
            $seen = @{}
            foreach ($d in @($Value.domains)) {
                $w = & $exact $d $c.Fields.Domain 'a Security domain'; if ($w) { return $w }
                if (-not (& $inList $d.domain $c.Domains $false)) { return ("Security.domain '{0}' is not in the list" -f $d.domain) }
                if ($seen.ContainsKey($d.domain)) { return ("domain {0} appears more than once" -f $d.domain) }; $seen[$d.domain] = 1
                foreach ($n in @($c.Fields.Domain | Select-Object -Skip 1)) { if (-not (& $isInt $d.$n)) { return "Security.$($d.domain).$n is not a whole number >= 0" } }
                # 3.1.121: a domain none of whose reports is complete is SENT, as 0 of n -- never only missing
                if ($null -eq $d.reports -or $d.reports -lt 1 -or $null -eq $d.reportsComplete) { return "Security.$($d.domain) has no report (the domain is left out then)" }
                if ($null -ne $d.reports -and $d.reportsComplete -gt $d.reports) { return "Security.$($d.domain).reportsComplete is more than reports" }
            }
            return ''
        }
        'Published' {
            # nothing published = the field is LEFT OUT (Invardia 1.0.593): null is not a value of it
            if ($null -eq $Value) { return 'Published is null (leave the field out when nothing is published)' }
            $w = & $exact $Value $c.Fields.Published 'Published'; if ($w) { return $w }
            if ($null -eq $Value.collectionId -or -not (& $isInt $Value.collectionId)) { return 'Published.collectionId is not a whole number >= 0' }
            foreach ($n in 'collectionUtc', 'publishedUtc') { if ($null -eq $Value.$n -or -not (& $isTime $Value.$n)) { return "Published.$n is not ISO-8601 UTC" } }
            foreach ($n in 'copiedUtc', 'newestCompleteUtc') { if (-not (& $isTime $Value.$n)) { return "Published.$n is not ISO-8601 UTC or null" } }
            return ''
        }
        'SignIn' {
            # #1567: { layer, version } -- #1654: version NEVER empty: the front's version, Easy Auth's runtime version (a leading '~'
            # stripped), else the literal 'none'
            if ($null -eq $Value) { return 'SignIn is null (left out when the web app could not be read)' }
            $w = & $known $Value $c.Fields.SignIn 'SignIn' @('layer'); if ($w) { return $w }
            if (-not (& $inList $Value.layer $c.SignInLayers $false)) { return ("SignIn.layer '{0}' is not in the list" -f $Value.layer) }
            if (-not $Value.PSObject.Properties['version'] -or -not ($Value.version -is [string]) -or $Value.version -cnotmatch $c.SignInVersionPattern) { return 'SignIn.version is empty or not a version (never empty: a version, else ''none'')' }
            if ([string]$Value.layer -eq 'signin-front' -and $Value.version -cne 'none' -and $Value.version -cnotmatch '^\d{1,4}(\.\d{1,6}){1,3}$') { return 'SignIn.version of the sign-in front is its image version or ''none''' }
            return ''
        }
        'WebApp' {
            # 3.1.86 WEBAPP-HEALTH-SIGNAL-1 (Invardia WEBAPP_STATE_CONTRACT, strict inside): the six keys in order; the three
            # counts whole 0..10000 and required, restarts24h >= restarts1h; lastRestartUtc ISO UTC or null; lastRestartReason
            # from the closed list or null; readUtc ISO UTC, required. Not read = the field is left out, never null.
            if ($null -eq $Value) { return 'WebApp is null (left out when the web app could not be read)' }
            $w = & $exact $Value $c.Fields.WebApp 'WebApp'; if ($w) { return $w }
            foreach ($k in 'restarts1h', 'restarts24h', 'probeFailures1h') { $x = $Value.$k; if ($null -eq $x -or -not (& $isInt $x) -or $x -gt [int]$c.WebAppCountMax) { return ('WebApp.{0} is not a whole number 0..{1}' -f $k, [int]$c.WebAppCountMax) } }
            if ($Value.restarts24h -lt $Value.restarts1h) { return 'WebApp.restarts24h is below restarts1h' }
            if (-not (& $isTime $Value.lastRestartUtc)) { return 'WebApp.lastRestartUtc is not ISO-8601 UTC or null' }
            if (-not (& $inList $Value.lastRestartReason $c.WebAppRestartReasons $true)) { return ("WebApp.lastRestartReason '{0}' is not in the list" -f $Value.lastRestartReason) }
            if ($null -eq $Value.readUtc -or -not (& $isTime $Value.readUtc)) { return 'WebApp.readUtc is not ISO-8601 UTC (required)' }
            return ''
        }
        'LastRun' {
            # #1395 LAST-RUN-1 (Invardia's accepted shape): no finished run = the field is LEFT OUT, never null
            if ($null -eq $Value) { return 'LastRun is null (leave the field out when no run has finished)' }
            # #1423: only the agreed keys, in order, each only when known (steps always: [] when the run has none)
            $w = & $known $Value $c.Fields.LastRun 'LastRun' @('steps'); if ($w) { return $w }
            if ($Value.PSObject.Properties['version'] -and -not (Test-SIHeartbeatVersionText $Value.version)) { return 'LastRun.version is not a version' }
            if ($Value.PSObject.Properties['firstOfModel'] -and -not ($Value.firstOfModel -is [bool])) { return 'LastRun.firstOfModel is not true / false' }
            if ($null -ne $Value.runId -and -not ($Value.runId -is [string] -and $Value.runId -cmatch ('^[A-Za-z0-9._:-]{{1,{0}}}$' -f [int]$c.LastRunIdMax))) { return 'LastRun.runId is not an id' }
            if (-not (& $inList $Value.kind $c.LastRunKinds $true)) { return ("LastRun.kind '{0}' is not in the list" -f $Value.kind) }
            if (-not (& $inList $Value.result $c.LastRunResults $true)) { return ("LastRun.result '{0}' is not in the list" -f $Value.result) }
            foreach ($t in 'startedUtc', 'endedUtc', 'collectionUtc') { if (-not (& $isTime $Value.$t)) { return "LastRun.$t is not ISO-8601 UTC" } }
            if (-not (& $isInt $Value.totalSec)) { return 'LastRun.totalSec is not a whole number >= 0' }
            $rn = '^[a-z0-9][a-z0-9._-]{0,79}$'
            if ($Value.PSObject.Properties['reportsNotComplete']) {
                $x = $Value.reportsNotComplete
                $w = & $exact $x $c.LastRunNotCompleteFields 'LastRun.reportsNotComplete'; if ($w) { return $w }
                foreach ($k in 'total', 'count', 'withoutResult') { if ($null -eq $x.$k -or -not (& $isInt $x.$k)) { return "LastRun.reportsNotComplete.$k is not a whole number >= 0" } }
                if ($x.count -gt $x.total -or $x.withoutResult -gt $x.count) { return 'LastRun.reportsNotComplete counts do not fit each other' }
                $w = & $array $x.names $c.MaxLastRunReportNames 'LastRun.reportsNotComplete.names'; if ($w) { return $w }
                if (@($x.names).Count -gt $x.count) { return 'LastRun.reportsNotComplete has more names than its count' }
                foreach ($k in @($x.names)) { if (-not ($k -is [string] -and $k -cmatch $rn)) { return ("LastRun.reportsNotComplete name '{0}' is not a report name" -f $k) } }
            }
            if ($Value.PSObject.Properties['reportsNotApplicable']) {
                $x = $Value.reportsNotApplicable
                $w = & $exact $x @('count', 'items') 'LastRun.reportsNotApplicable'; if ($w) { return $w }
                if ($null -eq $x.count -or -not (& $isInt $x.count)) { return 'LastRun.reportsNotApplicable.count is not a whole number >= 0' }
                $w = & $array $x.items $c.MaxLastRunReportItems 'LastRun.reportsNotApplicable.items'; if ($w) { return $w }
                if (@($x.items).Count -gt $x.count) { return 'LastRun.reportsNotApplicable has more items than its count' }
                foreach ($k in @($x.items)) {
                    $w = & $exact $k @('name', 'reason') 'a LastRun.reportsNotApplicable item'; if ($w) { return $w }
                    if (-not ($k.name -is [string] -and $k.name -cmatch $rn)) { return ("LastRun.reportsNotApplicable name '{0}' is not a report name" -f $k.name) }
                    if (-not (& $inList $k.reason $c.LastRunNotApplicableReasons $false)) { return ("LastRun.reportsNotApplicable reason '{0}' is not in the list" -f $k.reason) }
                }
            }
            $w = & $array $Value.steps $c.MaxLastRunSteps 'LastRun.steps'; if ($w) { return $w }
            foreach ($s in @($Value.steps)) {
                $w = & $known $s $c.LastRunStepFields 'a LastRun.steps entry' @('step'); if ($w) { return $w }
                if (-not ($s.step -is [string] -and $s.step -cmatch '^[a-z0-9][a-z0-9-]{0,59}$')) { return ("LastRun.steps.step '{0}' is not a job key" -f $s.step) }
                if (-not (& $isTime $s.startedUtc)) { return 'LastRun.steps.startedUtc is not ISO-8601 UTC' }
                if (-not (& $isInt $s.sec)) { return 'LastRun.steps.sec is not a whole number >= 0' }
                if (-not (& $inList $s.result $c.LastRunStepResults $true)) { return ("LastRun.steps.result '{0}' is not in the list" -f $s.result) }
                # 3.1.83: a step's code is an si-* code, its class a cause class id (Invardia drops a bad one alone; SI sends none)
                if ($s.PSObject.Properties['code'] -and -not ($s.code -is [string] -and $s.code -cmatch '^si-[a-z]{2,8}-\d{4}$')) { return ("LastRun.steps.code '{0}' is not an si-* code" -f $s.code) }
                if ($s.PSObject.Properties['class'] -and -not ($s.class -is [string] -and $s.class -cmatch '^[a-z0-9-]{1,40}$')) { return ("LastRun.steps.class '{0}' is not a cause class" -f $s.class) }
            }
            return ''
        }
        'DataOut' {
            # #1043: at most 10 entries, unique by output; output + phase required, every other value soft but of its type
            $w = & $array $Value $c.MaxDataOut 'DataOut'; if ($w) { return $w }
            $seen = @{}
            foreach ($x in @($Value)) {
                # #1237: heldSinceUtc / newestTrustedUtc after the others -- each only when it is there (soft, never null)
                # assigned first: the function answers ONE string[] (', [string[]]'), which @( ) would wrap as one element
                $doNames = Get-SIHeartbeatDataOutFieldNames; $doNames = [string[]]$doNames
                if ($x -and -not ($x -is [string]) -and -not ($x -is [System.Collections.IDictionary])) { foreach ($on in @($c.DataOutTrustFields)) { if ($x.PSObject.Properties[$on]) { $doNames += $on } } }
                if ($x -and $x.PSObject.Properties[[string]$c.DataOutReplacedWeekField]) {
                    $doNames += [string]$c.DataOutReplacedWeekField
                    if ($null -eq $x.([string]$c.DataOutReplacedWeekField) -or -not (& $isInt $x.([string]$c.DataOutReplacedWeekField))) { return ("DataOut.{0} is not a whole number >= 0 (left out when not known)" -f $c.DataOutReplacedWeekField) }
                }
                $w = & $exact $x $doNames 'a DataOut entry'; if ($w) { return $w }
                foreach ($on in @($c.DataOutTrustFields)) { if ($x.PSObject.Properties[$on] -and ($null -eq $x.$on -or -not (& $isTime $x.$on))) { return ("DataOut.{0} is not ISO-8601 UTC (left out when not known)" -f $on) } }
                if ($c.DataOutSendKeptOpen -and -not (& $isInt $x.($c.DataOutKeptOpenField))) { return ("DataOut.{0} is not a whole number >= 0" -f $c.DataOutKeptOpenField) }
                if (-not ($x.output -is [string] -and $x.output -cmatch '^[a-z0-9-]{1,64}$')) { return ("DataOut.output '{0}' is not an output id" -f $x.output) }
                if ($seen.ContainsKey($x.output)) { return ("output {0} appears more than once" -f $x.output) }; $seen[$x.output] = 1
                if (-not (& $inList $x.phase $c.DataOutPhases $false)) { return ("DataOut.phase '{0}' is not in the list" -f $x.phase) }
                if ($null -ne $x.batchId -and -not ($x.batchId -is [string] -and $x.batchId -cmatch '^[A-Za-z0-9._:-]{1,64}$')) { return 'DataOut.batchId is not an id' }
                foreach ($t in 'startedUtc', 'lastProgressUtc', 'lastEndedUtc') { if (-not (& $isTime $x.$t)) { return "DataOut.$t is not ISO-8601 UTC" } }
                foreach ($n in 'rowsPlanned', 'rowsSent', 'rowsHeld') { if (-not (& $isInt $x.$n)) { return "DataOut.$n is not a whole number >= 0" } }
                if (-not (& $isNum $x.rowsPerSec)) { return 'DataOut.rowsPerSec is not a number >= 0' }
                if ($null -ne $x.stalled -and -not ($x.stalled -is [bool])) { return 'DataOut.stalled is not true / false' }
                if (-not (& $inList $x.lastResult $c.DataOutResults $true)) { return ("DataOut.lastResult '{0}' is not in the list" -f $x.lastResult) }
                if ($null -ne $x.lastErrorCode -and -not ($x.lastErrorCode -is [string] -and $x.lastErrorCode -cmatch '^si-[a-z]{2,8}-\d{4}$' -and @(Get-SIErrorCatalogue | ForEach-Object { [string]$_.code }) -ccontains $x.lastErrorCode)) { return ("DataOut.lastErrorCode '{0}' is not a published code" -f $x.lastErrorCode) }
                # 3.1.77 'missing-column' is a listed reason only while DataOutSendMissingColumnReason is on
                $hrList = @($c.DataOutHeldReasons) + @(if ($c.DataOutSendMissingColumnReason) { [string]$c.DataOutMissingColumnReason })
                if (-not (& $inList $x.heldReason $hrList $true)) { return ("DataOut.heldReason '{0}' is not in the list" -f $x.heldReason) }
            }
            return ''
        }
        'Sizing' {
            # #1509 SIZING-1 -- #1548: EXACTLY Invardia's validator (heartbeatstate.ts:91-121): only its keys, in SI's order, each
            # only when known; items <= 20, autoRaises <= 3 newest first (an sql item none), every raise key there; names, sizes,
            # number caps and reasons as Invardia checks them; the whole block at most 12 000 bytes
            $w = & $known $Value $c.Fields.Sizing 'Sizing'; if ($w) { return $w }
            if ($Value.PSObject.Properties['countedUtc'] -and -not (& $isTime $Value.countedUtc)) { return 'Sizing.countedUtc is not ISO-8601 UTC' }
            if ($Value.PSObject.Properties['webAppAlwaysOn'] -and -not ($Value.webAppAlwaysOn -is [bool])) { return 'Sizing.webAppAlwaysOn is not true / false' }
            if ($Value.PSObject.Properties['webAppAlwaysOnSource'] -and -not ($Value.webAppAlwaysOnSource -is [string] -and @($c.WebAppAlwaysOnSources) -ccontains $Value.webAppAlwaysOnSource)) { return ('Sizing.webAppAlwaysOnSource ''{0}'' is not in the list' -f $Value.webAppAlwaysOnSource) }
            if ($Value.PSObject.Properties['webAppIdleHours24h'] -and -not (($Value.webAppIdleHours24h -is [int] -or $Value.webAppIdleHours24h -is [long]) -and [long]$Value.webAppIdleHours24h -ge 0 -and [long]$Value.webAppIdleHours24h -le 24)) { return ('Sizing.webAppIdleHours24h ''{0}'' is not a whole number 0..24' -f $Value.webAppIdleHours24h) }
            $szBytes = [System.Text.Encoding]::UTF8.GetByteCount((ConvertTo-Json -InputObject $Value -Depth 8 -Compress))
            if ($szBytes -gt [int]$c.SizingMaxBytes) { return ('Sizing is {0} bytes (at most {1})' -f $szBytes, [int]$c.SizingMaxBytes) }
            if ($Value.PSObject.Properties['items']) {
                $w = & $array $Value.items $c.MaxSizingItems 'Sizing.items'; if ($w) { return $w }
                foreach ($it in @($Value.items)) {
                    $w = & $known $it $c.Fields.SizingItem 'a Sizing.items entry' @('name', 'kind'); if ($w) { return $w }
                    if (-not ($it.name -is [string] -and $it.name -cmatch $c.SizingNameRe)) { return ("Sizing.items.name '{0}' is not a resource name" -f $it.name) }
                    if (-not (& $inList $it.kind $c.SizingKinds $false)) { return ("Sizing.items.kind '{0}' is not in the list" -f $it.kind) }
                    foreach ($n in @($c.SizingNumMax.Keys)) {
                        if (-not $it.PSObject.Properties[$n]) { continue }
                        if (-not (& $isNum $it.$n) -or [double]::IsNaN([double]$it.$n) -or [double]::IsInfinity([double]$it.$n)) { return "Sizing.items.$n is not a number >= 0" }
                        if ([double]$it.$n -gt [double]$c.SizingNumMax[$n]) { return ("Sizing.items.{0} is above {1}" -f $n, $c.SizingNumMax[$n]) }
                        if ($it.kind -cne 'sql' -and @($c.SizingSqlOnly) -ccontains $n) { return "Sizing.items.$n is for an sql item only" }
                    }
                    if ($it.PSObject.Properties['sku'] -and -not ($it.sku -is [string] -and $it.sku -cmatch $c.SizingSizeRe)) { return 'Sizing.items.sku is not a short size or tier' }
                    if ($it.PSObject.Properties['overridePinned'] -and -not ($it.overridePinned -is [bool])) { return 'Sizing.items.overridePinned is not true / false' }
                    if ($it.PSObject.Properties['minReplicas'] -and -not (($it.minReplicas -is [int] -or $it.minReplicas -is [long]) -and $it.minReplicas -ge 0 -and $it.minReplicas -le [int]$c.SizingMaxReplicas)) { return ('Sizing.items.minReplicas is not a whole number 0 - {0}' -f [int]$c.SizingMaxReplicas) }
                    if ($it.PSObject.Properties['autoRaises']) {
                        $w = & $array $it.autoRaises $(if ($it.kind -ceq 'sql') { 0 } else { $c.MaxSizingRaises }) 'Sizing.items.autoRaises'; if ($w) { return $w }
                        $prev = $null
                        foreach ($ar in @($it.autoRaises)) {
                            $w = & $known $ar $c.Fields.SizingRaise 'a Sizing.items.autoRaises entry' @($c.Fields.SizingRaise); if ($w) { return $w }
                            if (-not (& $isTime $ar.atUtc)) { return 'Sizing.items.autoRaises.atUtc is not ISO-8601 UTC' }
                            foreach ($n in 'from', 'to') { if (-not ($ar.$n -is [string] -and $ar.$n -cmatch $c.SizingSizeRe)) { return "Sizing.items.autoRaises.$n is not a short size ('1/2', 'S2')" } }
                            if (-not (& $inList $ar.reason $c.SizingReasons $false)) { return ("Sizing.items.autoRaises.reason '{0}' is not in the list" -f $ar.reason) }
                            if ($null -ne $prev -and [string]$ar.atUtc -gt $prev) { return 'Sizing.items.autoRaises are not newest first' }; $prev = [string]$ar.atUtc
                        }
                    }
                }
            }
            return ''
        }
        'BuildPool' {
            # framework rule 11g: { tier (string), count (whole number), building (true / false), checkedUtc (ISO string) } -- all
            # four required; an install without an agent pool leaves the field out
            if ($null -eq $Value) { return 'BuildPool is null (leave the field out when the install has no agent pool)' }
            $w = & $exact $Value $c.Fields.BuildPool 'BuildPool'; if ($w) { return $w }
            if (-not (& $inList $Value.tier $c.BuildPoolTiers $false)) { return ("BuildPool.tier '{0}' is not an agent pool tier" -f $Value.tier) }
            if ($null -eq $Value.count -or -not (& $isInt $Value.count)) { return 'BuildPool.count is not a whole number >= 0' }
            if (-not ($Value.building -is [bool])) { return 'BuildPool.building is not true / false' }
            if ($null -eq $Value.checkedUtc -or -not (& $isTime $Value.checkedUtc)) { return 'BuildPool.checkedUtc is not ISO-8601 UTC' }
            return ''
        }
        'UplinkBacklog' {
            # framework 8.4: EXACTLY { pending, oldestUtc, checkedUtc } -- pending a whole number 0..1,000,000 (required),
            # oldestUtc ISO-8601 UTC or null (null exactly when nothing is pending), checkedUtc ISO-8601 UTC (required: Invardia
            # drops the field without it). No "required" or any other key. Not known = the field is left out, never null.
            if ($null -eq $Value) { return 'UplinkBacklog is null (leave the field out when the outbox cannot be read)' }
            $w = & $exact $Value $c.Fields.UplinkBacklog 'UplinkBacklog'; if ($w) { return $w }
            if ($null -eq $Value.pending -or -not (& $isInt $Value.pending) -or $Value.pending -gt $c.UplinkBacklogMax) { return 'UplinkBacklog.pending is not a whole number 0..1000000' }
            if (-not (& $isTime $Value.oldestUtc)) { return 'UplinkBacklog.oldestUtc is not ISO-8601 UTC or null' }
            if ($Value.pending -eq 0 -and $null -ne $Value.oldestUtc) { return 'UplinkBacklog.oldestUtc is set while nothing is pending' }
            if ($Value.pending -gt 0 -and $null -eq $Value.oldestUtc) { return 'UplinkBacklog.oldestUtc is missing while records are pending' }
            if ($null -eq $Value.checkedUtc -or -not (& $isTime $Value.checkedUtc)) { return 'UplinkBacklog.checkedUtc is not ISO-8601 UTC (required)' }
            return ''
        }
        'ResourceGroup' {
            # 3.1.97 (framework HEARTBEAT-FIELDS v14): a string of 1..90 letters, digits, . _ - ( ), not ending in . (Azure's rule)
            if (-not (Test-SIHeartbeatResourceGroupName $Value)) { return 'ResourceGroup is not an Azure resource group name' }
            return ''
        }
        'TrustLayer' {
            # #1639 (framework HEARTBEAT-FIELDS TrustLayer, strict inside -- a bad block drops alone at Invardia): enabled
            # (bool, required); certs [<= 10, unique thumbprint] { subject 1..256, thumbprint 64 lower-case hex, notAfter ISO UTC };
            # notMounted [<= 40, unique, app / job names]; invalidBlocks 0..100; state ok | unreadable; reason 1..200 without a
            # control character; readUtc ISO UTC (required). Off = nothing listed. NEVER the PEM.
            if ($null -eq $Value) { return 'TrustLayer is null (left out when it was not read)' }
            $w = & $known $Value $c.Fields.TrustLayer 'TrustLayer' @('enabled', 'readUtc'); if ($w) { return $w }
            if (-not ($Value.enabled -is [bool])) { return 'TrustLayer.enabled is not true / false' }
            if ($null -eq $Value.readUtc -or -not (& $isTime $Value.readUtc)) { return 'TrustLayer.readUtc is not ISO-8601 UTC (required)' }
            $certs = @(); if ($Value.PSObject.Properties['certs']) { if (-not ($Value.certs -is [array])) { return 'TrustLayer.certs is not an array' }; $certs = @($Value.certs) }
            if ($certs.Count -gt 10) { return ('TrustLayer.certs has {0} entries (at most 10)' -f $certs.Count) }
            $seen = @{}
            foreach ($ct in $certs) {
                $w = & $exact $ct $c.Fields.TrustCert 'a TrustLayer.certs entry'; if ($w) { return $w }
                # the allow-list of HEARTBEAT-FIELDS TrustLayer: Unicode letters, digits and spaces plus . , : ; - _ / ( ) [ ] ' " # @ + = % & * ! ?
                if (-not ($ct.subject -is [string]) -or $ct.subject -cnotmatch '^[\p{L}\p{Nd} .,:;\-_/()\[\]''"#@+=%&*!?]{1,256}$') { return 'TrustLayer.certs.subject is not 1..256 characters of the allowed set' }
                if (-not ($ct.thumbprint -is [string] -and $ct.thumbprint -cmatch '^[0-9a-f]{64}$')) { return 'TrustLayer.certs.thumbprint is not a SHA-256 (64 lower-case hex)' }
                if ($seen.ContainsKey($ct.thumbprint)) { return 'TrustLayer.certs repeats a thumbprint' }; $seen[$ct.thumbprint] = $true
                if ($null -eq $ct.notAfter -or -not (& $isTime $ct.notAfter)) { return 'TrustLayer.certs.notAfter is not ISO-8601 UTC' }
            }
            $nm = @(); if ($Value.PSObject.Properties['notMounted']) { if (-not ($Value.notMounted -is [array])) { return 'TrustLayer.notMounted is not an array' }; $nm = @($Value.notMounted) }
            if ($nm.Count -gt 40) { return ('TrustLayer.notMounted has {0} entries (at most 40)' -f $nm.Count) }
            if (@($nm | Where-Object { -not ($_ -is [string] -and $_ -cmatch $c.TrustLayerNameRe) }).Count) { return 'TrustLayer.notMounted holds a name that is not an app / job name' }
            if (@($nm | Select-Object -Unique).Count -ne $nm.Count) { return 'TrustLayer.notMounted repeats a name' }
            if ($Value.PSObject.Properties['invalidBlocks'] -and (-not (& $isInt $Value.invalidBlocks) -or $Value.invalidBlocks -gt 100)) { return 'TrustLayer.invalidBlocks is not a whole number 0..100' }
            if ($Value.PSObject.Properties['state'] -and -not (& $inList $Value.state @('ok', 'unreadable') $false)) { return ("TrustLayer.state '{0}' is not ok / unreadable" -f $Value.state) }
            if ($Value.PSObject.Properties['reason'] -and -not ($Value.reason -is [string] -and $Value.reason.Length -ge 1 -and $Value.reason.Length -le 200 -and $Value.reason -notmatch '\p{Cc}')) { return 'TrustLayer.reason is not 1..200 plain characters' }
            if (-not $Value.enabled -and ($certs.Count -or $nm.Count -or ($Value.PSObject.Properties['invalidBlocks'] -and [int]$Value.invalidBlocks -gt 0))) { return 'TrustLayer lists certificates, names or invalid blocks while off' }
            return ''
        }
        'ScopedDirectory' {
            # Invardia 2026-12-05: EXACTLY { complete, groupsNamed, groupsFresh, appState, oldestCompleteUtc, graphLookup, checkedUtc } --
            # whether the product's scoped directory read is complete and fresh for every group it names and its own sign-in
            # application. complete true / false; the two counts whole numbers 0..10000 with groupsFresh <= groupsNamed; appState
            # fresh | stale | unknown; oldestCompleteUtc ISO-8601 UTC or null; graphLookup true / false / null (the web app's own
            # lookup is on / off / not recorded); checkedUtc ISO-8601 UTC (required). Not known = the field is left out.
            if ($null -eq $Value) { return 'ScopedDirectory is null (leave the field out when it cannot be read)' }
            $w = & $exact $Value $c.Fields.ScopedDirectory 'ScopedDirectory'; if ($w) { return $w }
            if (-not ($Value.complete -is [bool])) { return 'ScopedDirectory.complete is not true / false' }
            foreach ($k in 'groupsNamed', 'groupsFresh') { $x = $Value.$k; if ($null -eq $x -or -not (& $isInt $x) -or $x -gt 10000) { return ("ScopedDirectory.{0} is not a whole number 0..10000" -f $k) } }
            if ($Value.groupsFresh -gt $Value.groupsNamed) { return 'ScopedDirectory.groupsFresh is more than groupsNamed' }
            if (-not (& $inList $Value.appState @('fresh', 'stale', 'unknown') $false)) { return ("ScopedDirectory.appState '{0}' is not fresh / stale / unknown" -f $Value.appState) }
            if (-not (& $isTime $Value.oldestCompleteUtc)) { return 'ScopedDirectory.oldestCompleteUtc is not ISO-8601 UTC or null' }
            if ($null -ne $Value.graphLookup -and -not ($Value.graphLookup -is [bool])) { return 'ScopedDirectory.graphLookup is not true / false / null' }
            if ($null -eq $Value.checkedUtc -or -not (& $isTime $Value.checkedUtc)) { return 'ScopedDirectory.checkedUtc is not ISO-8601 UTC (required)' }
            if ($Value.complete -and ($Value.groupsFresh -ne $Value.groupsNamed -or $Value.appState -ne 'fresh')) { return 'ScopedDirectory.complete is true while a group or the application is not fresh' }
            return ''
        }
        'Backup' {
            # 3.1.107 (framework HEARTBEAT-FIELDS v17; heartbeatstate.ts BACKUP_STATE_CONTRACT): EXACTLY { lastGoodUtc, lastTriedUtc,
            # result, what } -- the two times ISO-8601 UTC or null, result ok | failed | none (required), what plain words
            # (^[A-Za-z][A-Za-z ,()-]{0,59}$: no dot, slash, @, colon or digit -- a server, an account or a file name does not fit).
            # 'ok' needs a good copy; a good copy is never newer than the last try. Not known = the field is left out.
            if ($null -eq $Value) { return 'Backup is null (left out when the backup''s record was not read)' }
            $w = & $exact $Value $c.Fields.Backup 'Backup'; if ($w) { return $w }
            foreach ($k in 'lastGoodUtc', 'lastTriedUtc') { if (-not (& $isTime $Value.$k)) { return ("Backup.{0} is not ISO-8601 UTC or null" -f $k) } }
            if (-not (& $inList $Value.result @('ok', 'failed', 'none') $false)) { return ("Backup.result '{0}' is not ok / failed / none" -f $Value.result) }
            if (-not ($Value.what -is [string] -and $Value.what -cmatch '^[A-Za-z][A-Za-z ,()-]{0,59}$')) { return 'Backup.what is not plain words (letters, spaces and , ( ) - only, at most 60)' }
            if ($Value.result -eq 'ok' -and $null -eq $Value.lastGoodUtc) { return 'Backup.result is ok without a good copy' }
            if ($Value.result -eq 'none' -and ($null -ne $Value.lastGoodUtc -or $null -ne $Value.lastTriedUtc)) { return 'Backup.result is none while a try is recorded' }
            if ($null -ne $Value.lastGoodUtc -and $null -ne $Value.lastTriedUtc -and [string]::CompareOrdinal([string]$Value.lastGoodUtc, [string]$Value.lastTriedUtc) -gt 0) { return 'Backup.lastGoodUtc is after lastTriedUtc' }
            return ''
        }
        'SettingsChanged' {
            # 3.1.107 (framework HEARTBEAT-FIELDS v17): EXACTLY { count24h (whole 0..1000000, required), lastUtc (ISO-8601 UTC or
            # null) } -- no names and no values
            if ($null -eq $Value) { return 'SettingsChanged is null (left out when the change record was not read)' }
            $w = & $exact $Value $c.Fields.SettingsChanged 'SettingsChanged'; if ($w) { return $w }
            if ($null -eq $Value.count24h -or -not (& $isInt $Value.count24h) -or $Value.count24h -gt 1000000) { return 'SettingsChanged.count24h is not a whole number 0..1000000' }
            if (-not (& $isTime $Value.lastUtc)) { return 'SettingsChanged.lastUtc is not ISO-8601 UTC or null' }
            if ($Value.count24h -gt 0 -and $null -eq $Value.lastUtc) { return 'SettingsChanged.lastUtc is missing while changes are counted' }
            return ''
        }
        'Alerts' {
            # #1757 (framework HEARTBEAT-FIELDS v11; heartbeatstate.ts ALERTS_STATE_CONTRACT): EXACTLY { complete (bool), open
            # [<= 20] { type, object, severity, firstUtc, lastUtc, count, mailed }, level } -- type + object unique, firstUtc <=
            # lastUtc, the block at most AlertsMaxBytes as sent
            if ($null -eq $Value) { return 'Alerts is null (left out when nothing of the list was read)' }
            $w = & $exact $Value $c.Fields.Alerts 'Alerts'; if ($w) { return $w }
            if (-not ($Value.complete -is [bool])) { return 'Alerts.complete is not true / false' }
            if (-not (& $inList $Value.level $c.AlertLevels $false)) { return ("Alerts.level '{0}' is not critical / standard / everything" -f $Value.level) }
            $w = & $array $Value.open $c.AlertsMax 'Alerts.open'; if ($w) { return $w }
            $seen = @{}
            foreach ($x in @($Value.open)) {
                $w = & $exact $x $c.Fields.AlertItem 'an Alerts.open item'; if ($w) { return $w }
                if (-not ($x.type -is [string] -and $x.type -cmatch $c.AlertTypePattern)) { return ("Alerts.open.type '{0}' is not 1..48 of a-z 0-9 . _ -" -f $x.type) }
                if (-not ($x.object -is [string] -and $x.object -cmatch $c.AlertObjectPattern)) { return ("Alerts.open.object of '{0}' is not plain text of the allow-list (1..120)" -f $x.type) }
                if (-not (& $inList $x.severity $c.AlertSeverities $false)) { return ("Alerts.open.severity '{0}' is not critical / warning / info" -f $x.severity) }
                foreach ($k in 'firstUtc', 'lastUtc') { if ($null -eq $x.$k -or -not (& $isTime $x.$k)) { return ("Alerts.open.{0} is not ISO-8601 UTC (required)" -f $k) } }
                if ([string]::CompareOrdinal([string]$x.firstUtc, [string]$x.lastUtc) -gt 0) { return ("Alerts.open firstUtc is after lastUtc ({0})" -f $x.type) }
                if (-not (($x.count -is [int] -or $x.count -is [long]) -and $x.count -ge 1 -and $x.count -le $c.AlertCountMax)) { return 'Alerts.open.count is not a whole number 1..1000000' }
                if (-not ($x.mailed -is [bool])) { return 'Alerts.open.mailed is not true / false' }
                $key = '{0}|{1}' -f $x.type, $x.object
                if ($seen.ContainsKey($key)) { return ("Alerts.open repeats {0}" -f $x.type) }
                $seen[$key] = 1
            }
            $bytes = Get-SIHeartbeatAlertsBytes -Alerts $Value
            if ($bytes -gt [int]$c.AlertsMaxBytes) { return ('Alerts is {0} bytes as sent (at most {1})' -f $bytes, $c.AlertsMaxBytes) }
            return ''
        }
        'JobEnds' {
            # framework JOB-ENDS-1 (heartbeatstate.ts): a list of at most 40, each EXACTLY its ten keys, a job at most once
            $w = & $array $Value $c.JobEndsMax 'JobEnds'; if ($w) { return $w }
            $seen = @{}
            $count = { param($v, $max) ($v -is [int] -or $v -is [long]) -and $v -ge 0 -and $v -le $max }
            foreach ($x in @($Value)) {
                $w = & $exact $x $c.Fields.JobEnds 'a JobEnds item'; if ($w) { return $w }
                if (-not ($x.job -is [string] -and $x.job -cmatch $c.JobEndsJobPattern)) { return 'JobEnds.job is not a fixed job name' }
                if ($seen.ContainsKey($x.job)) { return ('JobEnds repeats {0}' -f $x.job) }
                $seen[$x.job] = 1
                if (-not (& $count $x.badInARow $c.JobEndsCountMax)) { return 'JobEnds.badInARow is not a whole number (required)' }
                foreach ($k in 'runs24h', 'bad24h') { if ($null -ne $x.$k -and -not (& $count $x.$k $c.JobEndsCountMax)) { return ('JobEnds.{0} is not a whole number or null' -f $k) } }
                if ($null -ne $x.memoryPeakPercent -and -not (& $count $x.memoryPeakPercent 100)) { return 'JobEnds.memoryPeakPercent is not a whole number 0..100 or null' }
                if ($null -ne $x.runsPerDay -and -not (& $count $x.runsPerDay $c.JobEndsPerDayMax)) { return 'JobEnds.runsPerDay is not a whole number 0..1440 or null' }
                foreach ($k in 'lastBadUtc', 'lastGoodUtc', 'readUtc') { if (-not (& $isTime $x.$k)) { return ('JobEnds.{0} is not ISO-8601 UTC or null' -f $k) } }
                if ($null -eq $x.readUtc) { return 'JobEnds.readUtc is missing' }
                if (-not (& $inList $x.lastBadReason $c.JobEndsReasons $true)) { return 'JobEnds.lastBadReason is not one of the agreed reasons or null' }
            }
            return ''
        }
        default { return "not a heartbeat field: $Name" }
    }
}

# =====================================================================================================================
#  The reads behind the fields
# =====================================================================================================================
function Get-SIHeartbeatFieldsCfgSql {
    <#
        ONE read of the settings database (every table may be missing on an older schema -- then no rows of it). Rows:
        K (run | step | def | state | mail | queue), Name, S, T1, T2, T3, T4, N1, N2, Txt, Txt2. Index reads only: the newest run
        records by IX_FlowRun_Started, their steps by the primary key (N2 = the step's group: the steps of one group run
        together), cfg.InstallState by its key, the outboxes by IX_*Mail_Pending, the waiting pipeline requests by
        IX_PipelineQueue_State (a count; a database without the table or the right to read it gives no row).
    #>
    $n = [int]$script:SIHeartbeatFields.RunsRead
    $qrRead = [int]$script:SIHeartbeatFields.QueuedRequestsRead
@"
SET NOCOUNT ON;
DECLARE @r TABLE (K NVARCHAR(16) NOT NULL, Name NVARCHAR(128) NULL, S NVARCHAR(32) NULL, T1 DATETIME2(3) NULL, T2 DATETIME2(3) NULL, T3 DATETIME2(3) NULL, T4 DATETIME2(3) NULL, N1 BIGINT NULL, N2 BIGINT NULL, Txt NVARCHAR(MAX) NULL, Txt2 NVARCHAR(128) NULL);
IF OBJECT_ID(N'cfg.FlowRun') IS NOT NULL
BEGIN
    INSERT @r (K, Name, S, T1, T2, T3, T4, Txt, Txt2)
    SELECT TOP ($n) N'run', FlowRunId, State, StartedUtc, EndedUtc, HeartbeatUtc, LastSlotUtc, FromStep, CONVERT(nvarchar(30), SlotUtc, 126) FROM cfg.FlowRun WHERE FlowId = N'daily' ORDER BY StartedUtc DESC;
    -- si-flow-1203: each run's scope (a column an older schema does not have yet -- then no row: every run counts as the pipeline)
    IF COL_LENGTH(N'cfg.FlowRun', N'Scope') IS NOT NULL
        INSERT @r (K, Name, S) EXEC (N'SELECT TOP ($n) N''runscope'', FlowRunId, LEFT(Scope, 32) FROM cfg.FlowRun WHERE FlowId = N''daily'' ORDER BY StartedUtc DESC;');
    -- FLEET-STATUS-1: the version each run STARTED on (cfg.FlowRun.Version -- a column an older schema does not have: then no row)
    IF COL_LENGTH(N'cfg.FlowRun', N'Version') IS NOT NULL
        INSERT @r (K, Name, S) EXEC (N'SELECT TOP ($n) N''runver'', FlowRunId, LEFT(Version, 32) FROM cfg.FlowRun WHERE FlowId = N''daily'' AND Version IS NOT NULL ORDER BY StartedUtc DESC;');
    IF OBJECT_ID(N'cfg.FlowStepRun') IS NOT NULL
        INSERT @r (K, Name, S, T1, T2, N1, N2, Txt, Txt2)
        SELECT N'step', s.Job, s.State, s.StartedUtc, s.EndedUtc, s.StepOrder, s.GroupNo, s.FlowRunId, s.ErrorClass
        FROM cfg.FlowStepRun s JOIN @r r ON r.K = N'run' AND r.Name = s.FlowRunId COLLATE DATABASE_DEFAULT;
    -- si-flow-1204: the running steps of the newest run, each with its newest sign of progress since it started (its own and
    -- its workers' marks in cfg.StepProgress, its phase rows in cfg.StepPhaseTime) and whether the runner found it silent
    IF OBJECT_ID(N'cfg.FlowStepRun') IS NOT NULL
    BEGIN
        DECLARE @topRun nvarchar(64) = (SELECT TOP (1) Name FROM @r WHERE K = N'run' ORDER BY T1 DESC);
        CREATE TABLE #prog (Job nvarchar(64) COLLATE DATABASE_DEFAULT NOT NULL, FlowRunId nvarchar(64) COLLATE DATABASE_DEFAULT NOT NULL, StepOrder int NOT NULL,
                            StartedUtc datetime2(3) NULL, Execution nvarchar(128) COLLATE DATABASE_DEFAULT NULL, Phase datetime2(3) NULL, Mark datetime2(3) NULL, Silent bit NOT NULL DEFAULT 0);
        INSERT #prog (Job, FlowRunId, StepOrder, StartedUtc, Execution)
        SELECT s.Job, s.FlowRunId, s.StepOrder, s.StartedUtc, s.Execution FROM cfg.FlowStepRun s WHERE s.FlowRunId = @topRun AND s.State IN (N'Running', N'Starting');
        IF OBJECT_ID(N'cfg.StepPhaseTime') IS NOT NULL
            UPDATE p SET Phase = (SELECT MAX(x.AtUtc) FROM cfg.StepPhaseTime x WHERE x.Execution = p.Execution AND x.AtUtc >= p.StartedUtc) FROM #prog p;
        IF OBJECT_ID(N'cfg.StepProgress') IS NOT NULL
            UPDATE p SET Mark = (SELECT MAX(x.LastUtc) FROM cfg.StepProgress x WHERE (x.Execution = p.Execution OR x.Job = N'caj-si-' + p.Job OR x.Job LIKE N'caj-si-' + p.Job + N'-%') AND x.LastUtc >= p.StartedUtc) FROM #prog p;
        IF COL_LENGTH(N'cfg.FlowStepRun', N'RetryReason') IS NOT NULL
            EXEC (N'UPDATE p SET Silent = 1 FROM #prog p JOIN cfg.FlowStepRun s ON s.FlowRunId = p.FlowRunId AND s.StepOrder = p.StepOrder WHERE s.RetryReason LIKE N''%has shown no sign of progress for%'';');
        INSERT @r (K, Name, T1, T2, N1, N2, Txt)
        SELECT N'prog', Job, StartedUtc, CASE WHEN Mark IS NULL THEN Phase WHEN Phase IS NULL OR Mark >= Phase THEN Mark ELSE Phase END, StepOrder, CONVERT(bigint, Silent), FlowRunId FROM #prog;
        -- #1180: each running step's OWN progress record (its execution's row of cfg.StepProgress: when it last moved, what
        -- it does, done / total) -- Pipeline.runningSteps[].lastProgressUtc / progress (Invardia 452cb22c)
        IF OBJECT_ID(N'cfg.StepProgress') IS NOT NULL
            INSERT @r (K, Name, T1, N1, N2, Txt)
            SELECT N'sprog', p.Job, x.LastUtc, x.Done, x.Total, LEFT(x.Phase, 200) FROM #prog p JOIN cfg.StepProgress x ON x.Execution = p.Execution WHERE x.LastUtc >= p.StartedUtc;
        -- 3.1.88: a step collected in parts -- the newest record of its queue workers (caj-si-<step>-worker) since the step
        -- started, after the step's own; the newest row per step wins (Get-SIHeartbeatStepProgress), so a worker's count
        -- that moved later than the step's own record gives both the time and the words (Invardia fix request 2026-12-09)
        IF OBJECT_ID(N'cfg.StepProgress') IS NOT NULL
            INSERT @r (K, Name, T1, N1, N2, Txt)
            SELECT N'sprog', p.Job, w.LastUtc, w.Done, w.Total, LEFT(w.Phase, 200) FROM #prog p
            CROSS APPLY (SELECT TOP (1) x.LastUtc, x.Done, x.Total, x.Phase FROM cfg.StepProgress x
                         WHERE x.Job = N'caj-si-' + p.Job + N'-worker' AND x.Execution <> ISNULL(p.Execution, N'') AND x.LastUtc >= p.StartedUtc
                         ORDER BY x.LastUtc DESC) AS w;
        DROP TABLE #prog;
    END
END
IF OBJECT_ID(N'cfg.PipelineQueue') IS NOT NULL
BEGIN
    BEGIN TRY
        INSERT @r (K, Name, N1) SELECT N'queue', N'Queued', COUNT_BIG(*) FROM cfg.PipelineQueue WHERE PipelineId = N'daily' AND State = N'Queued';
        -- #1753 (HEARTBEAT-QUEUED-REQUESTS-1): the oldest waiting requests (IX_PipelineQueue_State), a bounded window -- the entries
        -- that do not pass the agreed values are dropped FIRST, then the five oldest are sent (Get-SIHeartbeatQueuedRequests)
        INSERT @r (K, Name, S, T1, N1, Txt, Txt2)
        SELECT TOP ($qrRead) N'qreq', LEFT(Target, 128), LEFT(Scope, 32), RequestedUtc, Id, LEFT(RequestedBy, 256), LEFT(Trg, 128) FROM cfg.PipelineQueue WHERE PipelineId = N'daily' AND State = N'Queued' ORDER BY Id;
    END TRY
    BEGIN CATCH
        DECLARE @queueUnread INT = ERROR_NUMBER();
    END CATCH
END
IF OBJECT_ID(N'cfg.JobFlow') IS NOT NULL
    INSERT @r (K, Name, Txt) SELECT TOP (1) N'def', Mode, DefinitionJson FROM cfg.JobFlow WHERE FlowId = N'daily';
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
    INSERT @r (K, Name, T1, Txt) SELECT N'state', Name, UpdatedAt, Value FROM cfg.InstallState
    WHERE Name IN (N'UpdateState', N'UpdateSignal', N'ImagePrune', N'ImageUpdateJob', N'SecretHandover', N'RgOwnerTag', N'VaultForeignRoles', N'MailRestriction', N'MailRestrictionAttestation', N'MailLastSent', N'MailLastFailed', N'LinkedFindings', N'CollectionHeld', N'OutsidePipeline', N'Housekeeping', N'StatisticsRefresh', N'StatisticsStaleRead', N'Sizing');
-- SEC-LANE-1: the base of each running image, ONLY as the updater wrote it (Update.runningImages[].baseDigest)
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
    INSERT @r (K, Name, T1, Txt) SELECT N'state', Name, UpdatedAt, Value FROM cfg.InstallState WHERE Name = N'ImageBases' AND UpdatedBy = N'caj-si-updater';
-- d9d532f5: the updater's read-back of the wake queues (si-upd-0811) and its check of the receiver (si-upd-0812) -- kept where
-- the engine may not write (cfg.UpdaterWakeState), only rows the updater wrote
IF OBJECT_ID(N'cfg.UpdaterWakeState') IS NOT NULL
    INSERT @r (K, Name, T1, Txt) SELECT N'state', Name, UpdatedAt, Value FROM cfg.UpdaterWakeState WHERE Name IN (N'UpdaterWakeRights', N'UpdaterWakeDrift') AND UpdatedBy = N'caj-si-updater';
-- ... and the post-roll run's database setup still pending for the installed release (si-upd-0814), and the queue starts off while the
-- engine cannot start the jobs itself (si-upd-0817), and the engine's resource-group job right kept because a per-job right did not
-- read back (si-upd-0821, 'EngineJobGrants'.rgRight) -- the updater's own rows
IF OBJECT_ID(N'cfg.UpdaterWakeState') IS NOT NULL
    INSERT @r (K, Name, T1, Txt) SELECT N'state', N'UpdaterWake.' + Name, UpdatedAt, Value FROM cfg.UpdaterWakeState WHERE Name IN (N'DbJobPostRoll', N'UpdaterRelease', N'UpdaterWakeOff', N'EngineJobGrants') AND UpdatedBy = N'caj-si-updater';
-- B-L3: when the table was made (a record missing a day after that is raised, never silence)
IF OBJECT_ID(N'cfg.UpdaterWakeState') IS NOT NULL
    INSERT @r (K, Name, T1, Txt) SELECT N'state', N'UpdaterWakeTable', o.create_date, N'' FROM sys.objects AS o WHERE o.object_id = OBJECT_ID(N'cfg.UpdaterWakeState');
-- A-M2: the table MISSING in a database this release's schema made is raised too (never silence)
IF OBJECT_ID(N'cfg.UpdaterWakeState') IS NULL AND OBJECT_ID(N'cfg.Setting') IS NOT NULL
    INSERT @r (K, Name, T1, Txt) VALUES (N'state', N'UpdaterWakeTableMissing', SYSUTCDATETIME(), N'');
-- #1637: the updater's check of the support query job (si-upd-0808) -- kept where the engine may not write (cfg.SupportQueryInstall)
IF OBJECT_ID(N'cfg.SupportQueryInstall') IS NOT NULL
    INSERT @r (K, Name, T1, Txt) SELECT N'state', N'SupportQueryDrift', UpdatedAt, DriftJson FROM cfg.SupportQueryInstall WHERE Id = 1 AND DriftJson IS NOT NULL;
-- SUPPORT-CHANGE-SIGNED-1 (si-upd-0820): a Support app is recorded here for more than a day, but the install's own Invardia ids
-- (cfg.SupportQueryInstall, written by the updater's support-query step) are not -- every signed support-session open is refused
-- (the two questions are nested: a database without the table must never reach the statement that names it)
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL AND OBJECT_ID(N'cfg.SupportQueryInstall') IS NULL
    IF EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'SupportApp' AND LEN(LTRIM(RTRIM(Value))) > 0 AND UpdatedAt < DATEADD(DAY, -1, SYSUTCDATETIME()))
    INSERT @r (K, Name, T1, Txt) VALUES (N'state', N'SupportQueryIdsMissing', SYSUTCDATETIME(), N'');
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL AND OBJECT_ID(N'cfg.SupportQueryInstall') IS NOT NULL
    IF EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'SupportApp' AND LEN(LTRIM(RTRIM(Value))) > 0 AND UpdatedAt < DATEADD(DAY, -1, SYSUTCDATETIME()))
   AND NOT EXISTS (SELECT 1 FROM cfg.SupportQueryInstall WHERE Id = 1 AND TRY_CONVERT(uniqueidentifier, InstallId) IS NOT NULL AND TRY_CONVERT(uniqueidentifier, EnvironmentId) IS NOT NULL)
    INSERT @r (K, Name, T1, Txt) VALUES (N'state', N'SupportQueryIdsMissing', SYSUTCDATETIME(), N'');
-- 3.1.100 (si-upd-0820): the updater's registration of the support read identity at Invardia, on every updater run -- its
-- own row (the engine is refused every change of it: cfg.TR_InstallState_UpdaterRows)
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
    INSERT @r (K, Name, T1, Txt) SELECT N'state', N'SupportQueryRegister', UpdatedAt, Value FROM cfg.InstallState WHERE Name = N'SupportQueryRegister' AND UpdatedBy = N'caj-si-updater';
-- 3.1.109 (#1749 b, si-upd-0827): the updater's check of the Invardia Support app's send right on the queue si-support-query --
-- its own row (the engine is refused every change of it: cfg.TR_InstallState_UpdaterRows)
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
    INSERT @r (K, Name, T1, Txt) SELECT N'state', N'SupportQuerySender', UpdatedAt, Value FROM cfg.InstallState WHERE Name = N'SupportQuerySender' AND UpdatedBy = N'caj-si-updater';
-- 3.1.85: the failed statistics refreshes (Database.statsRefreshFailed; SI-DataStatistics.ps1 Save-SIDataStatisticsFailure)
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
    INSERT @r (K, Name, T1, Txt) SELECT N'state', Name, UpdatedAt, Value FROM cfg.InstallState WHERE Name = N'StatisticsRefreshFailed';
-- WEBAPP-ONDEMAND-1 v3 point 9: the Support app's sizing record (Sizing.webAppAlwaysOnSource 'support' when it set the tag)
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
    INSERT @r (K, Name, T1, Txt) SELECT N'state', Name, UpdatedAt, Value FROM cfg.InstallState WHERE Name = N'SizingSupport';
-- 3.1.107 (#1735 item 9, HEARTBEAT-FIELDS v17 Backup + si-data-1408): the backup job's OWN record of its last try and its last
-- good copy (Save-SIConfigBackupState: the job runs as the engine and writes it here). Never the backup table itself -- the engine
-- role may not read it -- so no new database right
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
    INSERT @r (K, Name, T1, Txt) SELECT N'state', Name, UpdatedAt, Value FROM cfg.InstallState WHERE Name = N'ConfigBackupState';
-- 3.1.107 (HEARTBEAT-FIELDS v17 SettingsChanged): how many settings were changed in the last 24 hours and when the last change
-- was -- from the change journal the engine role already reads (one journal row per changed setting); a count only, no names
IF OBJECT_ID(N'cfg.ConfigJournal') IS NOT NULL
    INSERT @r (K, Name, T1, N1)
    SELECT N'setchg', N'SettingsChanged',
           (SELECT MAX(j.CommittedUtc) FROM cfg.ConfigJournal AS j WHERE j.Entity = N'setting'),
           (SELECT COUNT_BIG(*) FROM cfg.ConfigJournal AS j WHERE j.Entity = N'setting' AND j.CommittedUtc >= DATEADD(HOUR, -24, SYSUTCDATETIME()));
-- #1639: the customer CA layer as the updater read it (TrustLayer: the heartbeat's block and si-trust-1801..1804)
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
    INSERT @r (K, Name, T1, Txt) SELECT N'state', Name, UpdatedAt, Value FROM cfg.InstallState WHERE Name = N'TrustLayer';
IF OBJECT_ID(N'cfg.ServiceNowCheck') IS NOT NULL
    INSERT @r (K, Name, T1, Txt, T2)
    SELECT N'snow', c.[Output], c.CheckedAt, c.Outcome,
           (SELECT MIN(x.CheckedAt) FROM cfg.ServiceNowCheck AS x WHERE x.[Output] = c.[Output] AND x.Outcome <> N'ok'
              AND x.CheckId > ISNULL((SELECT MAX(o.CheckId) FROM cfg.ServiceNowCheck AS o WHERE o.[Output] = c.[Output] AND o.Outcome = N'ok'), 0))
    FROM cfg.ServiceNowCheck AS c WHERE c.CheckId = (SELECT MAX(m.CheckId) FROM cfg.ServiceNowCheck AS m WHERE m.[Output] = c.[Output]);
-- #903: which outputs are switched on (SI_DataOut_Outputs) -- a switched-off ServiceNow output never raises si-snow-1301
IF OBJECT_ID(N'cfg.Setting') IS NOT NULL
    INSERT @r (K, Name, Txt) SELECT N'dataout', Name, LEFT(ValueJson, 4000) FROM cfg.Setting WHERE Name = N'SI_DataOut_Outputs' AND Scope = N'solution';
-- #1548 WEBAPP-ONDEMAND-1: the web app's 24 x 7 setting (Sizing.webAppAlwaysOn, read live on every heartbeat)
IF OBJECT_ID(N'cfg.Setting') IS NOT NULL
    INSERT @r (K, Name, Txt) SELECT N'setting', Name, LEFT(ValueJson, 200) FROM cfg.Setting WHERE Name = N'WebAppAlwaysOn' AND Scope = N'solution';
-- #1722: the customer's updates switch and block (Update.hold) -- DATA-SI3-B011: from the database only, never the updater job's variables
IF OBJECT_ID(N'cfg.Setting') IS NOT NULL
    INSERT @r (K, Name, Txt) SELECT N'setting', Name, LEFT(ValueJson, 200) FROM cfg.Setting WHERE Name IN (N'SI_InvardiaUpdate_Enabled', N'SI_Updater_Block') AND Scope = N'solution';
IF OBJECT_ID(N'cfg.ExemptionMail') IS NOT NULL
    INSERT @r (K, Name, T1, N1, Txt, T2)
    SELECT N'mail', N'ExemptionMail', (SELECT MAX(SentAt) FROM cfg.ExemptionMail), (SELECT COUNT_BIG(*) FROM cfg.ExemptionMail WHERE SentAt IS NULL),
           (SELECT TOP (1) LEFT(LastError, 400) FROM cfg.ExemptionMail WHERE SentAt IS NULL AND LastError IS NOT NULL ORDER BY MailId DESC),
           (SELECT TOP (1) QueuedAt FROM cfg.ExemptionMail WHERE SentAt IS NULL AND LastError IS NOT NULL ORDER BY MailId DESC);
IF OBJECT_ID(N'cfg.SignInMail') IS NOT NULL
    INSERT @r (K, Name, T1, N1, Txt, T2)
    SELECT N'mail', N'SignInMail', (SELECT MAX(SentAt) FROM cfg.SignInMail),
           (SELECT COUNT_BIG(*) FROM cfg.SignInMail WHERE SentAt IS NULL AND QueuedAt > DATEADD(DAY, -1, SYSUTCDATETIME())),
           (SELECT TOP (1) LEFT(LastError, 400) FROM cfg.SignInMail WHERE SentAt IS NULL AND LastError IS NOT NULL ORDER BY MailId DESC),
           (SELECT TOP (1) QueuedAt FROM cfg.SignInMail WHERE SentAt IS NULL AND LastError IS NOT NULL ORDER BY MailId DESC);
SELECT K, Name, S, T1, T2, T3, T4, N1, N2, Txt, Txt2 FROM @r;
"@
}

function Get-SIHeartbeatHoldSql {
    <#
        #902: ONE read of the data database for the Warnings: the reports held ON PURPOSE in the newest collection of each
        grain (sidata.RaReportStatus NotComplete with a HoldKind) -- Grain, ReportName, HoldKind, HeldRuns and SinceUtc (the
        first run of the streak: the earliest row after the report's newest row that was NOT held for that kind). A database
        without the columns answers nothing. #1786: and the reports that can't be verified (State Unverified with the mark
        'cut-unverified'). The names stay here: a warning says its code and since when (Get-SIHeartbeatHoldWarnings).
    #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.RaReportStatus') IS NULL OR COL_LENGTH('sidata.RaReportStatus', 'HoldKind') IS NULL
BEGIN
    SELECT CAST(NULL AS NVARCHAR(16)) AS Grain, CAST(NULL AS NVARCHAR(256)) AS ReportName, CAST(NULL AS NVARCHAR(32)) AS HoldKind, CAST(NULL AS INT) AS HeldRuns, CAST(NULL AS DATETIME2(3)) AS SinceUtc WHERE 1 = 0;
    RETURN;
END
DECLARE @h nvarchar(100) = CASE WHEN COL_LENGTH('sidata.RaReportStatus', 'HeldRuns') IS NOT NULL THEN N's.HeldRuns' ELSE N'CAST(NULL AS INT)' END;
DECLARE @sql nvarchar(max) = N'
SELECT s.Grain, s.ReportName, s.HoldKind, ' + @h + N' AS HeldRuns,
       (SELECT MIN(x.CollectionTime) FROM sidata.RaReportStatus x
        WHERE x.Grain = s.Grain AND x.ReportName = s.ReportName
          AND x.CollectionTime > ISNULL((SELECT MAX(y.CollectionTime) FROM sidata.RaReportStatus y
                                         WHERE y.Grain = s.Grain AND y.ReportName = s.ReportName AND (y.HoldKind IS NULL OR y.HoldKind <> s.HoldKind)), ''19000101'')) AS SinceUtc
FROM sidata.RaReportStatus s
JOIN (SELECT Grain, MAX(CollectionTime) AS T FROM sidata.RaReportStatus GROUP BY Grain) n ON n.Grain = s.Grain AND n.T = s.CollectionTime
WHERE (s.State = N''NotComplete'' AND NULLIF(s.HoldKind, N'''') IS NOT NULL) OR (s.State = N''Unverified'' AND s.HoldKind = N''cut-unverified'');';
EXEC sp_executesql @sql;
'@
}

function Get-SIHeartbeatHoldWarnings {
    <# PURE. #902: the Warnings of the reports held on purpose (-HoldRows: Get-SIHeartbeatHoldSql) -- per row its kind's code
       (the escalation code once Test-SIHoldEscalated) and the first run of the streak, @(@{ Code; SinceUtc }); a kind that is
       not in the list says nothing. Get-SIHeartbeatWarnings sends each code ONCE, with the oldest of its dates, and no name
       of a report (they stand on Run health > Reports). #>
    param([AllowNull()][object[]]$HoldRows)
    foreach ($r in @($HoldRows | Where-Object { $null -ne $_ })) {
        $k = [string](Get-SIHeartbeatRowValue $r 'HoldKind')
        if (-not (Test-SIHoldKind -Kind $k) -or -not (Test-SIHoldKindUplink -Kind $k)) { continue }
        $esc = Test-SIHoldEscalated -HeldRuns (Get-SIHeartbeatRowValue $r 'HeldRuns') -Grain ([string](Get-SIHeartbeatRowValue $r 'Grain'))
        [pscustomobject]@{ Code = (Get-SIHoldKindCode -Kind $k -Escalated:$esc); SinceUtc = (Get-SIHeartbeatRowValue $r 'SinceUtc') }
    }
}

function Get-SIHeartbeatSecuritySql {
    <#
        ONE read of the data database for Security: the latest COMPLETE Detailed collection (as SI-TelemetryCounts reads it),
        each report's verdict there (sidata.RaReportStatus, by its primary key) and the DETAILED findings grouped by report --
        the stored 'report' grouping of that collection (sidata.SummaryGroup, #636: the Summary step is optional and off by
        default, so the per-domain counts come from the findings, never from Summary rows). Never sidata.Finding.
        Rows: K (time | status | sum), R, G, S, N1..N4, T -- sum: N1 findings, N2 / N3 rated Critical / High, N4 distinct assets.
        #871: the collection is the NEWEST complete one that HAS its groupings (a run that stopped before the data sync never
        drops the figures -- they go out with their own date, collectionUtc); when that is older than the newest complete
        collection, a row K 'time' G 'Newest' T = the newest one's time (Warnings: si-data-1402 since then).
    #>
@'
SET NOCOUNT ON;
DECLARE @o TABLE (K NVARCHAR(16) NOT NULL, R NVARCHAR(256) NULL, G NVARCHAR(16) NULL, S NVARCHAR(16) NULL, N1 BIGINT NULL, N2 BIGINT NULL, N3 BIGINT NULL, N4 BIGINT NULL, T DATETIME2(3) NULL);
DECLARE @dt DATETIME2(3), @dc INT, @gt DATETIME2(3), @gc INT;
IF OBJECT_ID(N'sidata.Collection') IS NOT NULL
    SELECT TOP (1) @dt = CollectionTime, @dc = CollectionId FROM sidata.Collection WHERE Kind = N'Detailed' AND Status = N'Complete' ORDER BY CollectionTime DESC;
IF @dc IS NOT NULL AND OBJECT_ID(N'sidata.SummaryGroup') IS NOT NULL AND OBJECT_ID(N'sidata.SummaryGroupState') IS NOT NULL
    EXEC sp_executesql N'SELECT TOP (1) @gt = c.CollectionTime, @gc = c.CollectionId FROM sidata.Collection AS c
WHERE c.Kind = N''Detailed'' AND c.Status = N''Complete'' AND EXISTS (SELECT 1 FROM sidata.SummaryGroupState AS s WHERE s.CollectionId = c.CollectionId)
ORDER BY c.CollectionTime DESC;', N'@gt DATETIME2(3) OUTPUT, @gc INT OUTPUT', @gt = @gt OUTPUT, @gc = @gc OUTPUT;
IF @gc IS NOT NULL AND @gc <> @dc
BEGIN
    INSERT @o (K, G, T) VALUES (N'time', N'Newest', @dt);
    SELECT @dt = @gt, @dc = @gc;
END
INSERT @o (K, G, T) VALUES (N'time', N'Detailed', @dt);
IF OBJECT_ID(N'sidata.RaReportStatus') IS NOT NULL AND @dt IS NOT NULL
    INSERT @o (K, R, G, S, N1)
    SELECT N'status', ReportName, Grain, State, StoredRows FROM sidata.RaReportStatus
    WHERE Grain = N'Detailed' AND CollectionTime = @dt;
IF @dc IS NOT NULL AND OBJECT_ID(N'sidata.SummaryGroup') IS NOT NULL AND OBJECT_ID(N'sidata.SummaryGroupState') IS NOT NULL
    INSERT @o (K, R, N1, N2, N3, N4)
    EXEC sp_executesql N'
IF EXISTS (SELECT 1 FROM sidata.SummaryGroupState WHERE CollectionId = @dc)
SELECT N''sum'', g.Key1, g.Findings, g.RatedCriticalFindings, g.RatedHighFindings, g.Assets
FROM sidata.SummaryGroup AS g WHERE g.CollectionId = @dc AND g.GroupingId = ''report'';', N'@dc int', @dc = @dc;
SELECT K, R, G, S, N1, N2, N3, N4, T FROM @o;
'@
}

function Get-SIHeartbeatPublishedCopySql {
    <#
        ONE key read of the DATA database: the run the web app shows (sidata.PublishedRun 'current') -- when it was published,
        when its copies of the merged assets were last refreshed, and whether they are older than it (Stale: CopiedAt NULL or
        before PublishedAt, the rule of sidata.PublishedCopyCatchUp). No row on an older schema or with nothing published.
        Refreshing (2026-10-24): 1 while a refresher writes the copies right now -- the session lock si-published-copy-refresh
        that Invoke-SIPublishedCopyRefresh (and the database's own catch-up) holds for the whole refresh is TESTED only
        (APPLOCK_TEST: nothing is taken, no right is needed); 0 when it is free; NULL when it cannot be tested.
    #>
@'
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.PublishedRun') IS NOT NULL AND COL_LENGTH(N'sidata.PublishedRun', N'CopiedAt') IS NOT NULL AND OBJECT_ID(N'sidata.CiPub') IS NOT NULL
BEGIN
    DECLARE @lk int = NULL, @ms bigint = NULL;
    -- the time the last refresh of the copies took (each copy's own milliseconds, one after the other): si-data-1401 waits for it
    IF OBJECT_ID(N'sidata.PublishedCopy') IS NOT NULL
    BEGIN
        BEGIN TRY EXEC sp_executesql N'SELECT @m = SUM(CONVERT(bigint, Milliseconds)) FROM sidata.PublishedCopy;', N'@m bigint OUTPUT', @m = @ms OUTPUT; END TRY BEGIN CATCH SET @ms = NULL; END CATCH;
    END
    BEGIN TRY SET @lk = APPLOCK_TEST(N'public', N'si-published-copy-refresh', N'Exclusive', N'Session'); END TRY BEGIN CATCH SET @lk = NULL; END CATCH;
    SELECT PublishedAt, CopiedAt, CONVERT(bit, CASE WHEN CopiedAt IS NULL OR CopiedAt < PublishedAt THEN 1 ELSE 0 END) AS Stale,
           CONVERT(bit, CASE WHEN @lk = 0 THEN 1 WHEN @lk = 1 THEN 0 ELSE NULL END) AS Refreshing, @ms AS RefreshMs
    FROM sidata.PublishedRun WHERE Name = N'current' AND DetailedCollectionId IS NOT NULL;
END
'@
}

function Get-SIHeartbeatPublishedSql {
    <#
        ONE key read of the DATA database for Published (2026-10-26, agreed with Invardia): the collection customers SEE (sidata.
        PublishedRun 'current'), when it was published, when its copies were refreshed, and the newest COMPLETE Detailed
        collection -- so a gap between what was collected and what is shown is visible in one record (one install showed a
        16-day-old collection while every collection looked fresh). Always ONE row when read: CollectionId NULL = nothing is
        published yet. Older schema (no PublishedAt): no row.
    #>
@'
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.PublishedRun') IS NOT NULL AND OBJECT_ID(N'sidata.Collection') IS NOT NULL AND COL_LENGTH(N'sidata.PublishedRun', N'PublishedAt') IS NOT NULL
BEGIN
    DECLARE @q nvarchar(max) = N'SELECT p.DetailedCollectionId AS CollectionId, COALESCE(c.CollectionTime, p.DetailedCollectionTime) AS CollectionTime,
       p.PublishedAt, ' + CASE WHEN COL_LENGTH(N'sidata.PublishedRun', N'CopiedAt') IS NOT NULL THEN N'p.CopiedAt' ELSE N'CAST(NULL AS datetime2(3))' END + N' AS CopiedAt,
       (SELECT TOP (1) n.CollectionTime FROM sidata.Collection AS n WHERE n.Kind = N''Detailed'' AND n.Status = N''Complete'' ORDER BY n.CollectionTime DESC) AS NewestComplete
FROM (SELECT 1 AS one) AS x
LEFT JOIN sidata.PublishedRun AS p ON p.Name = N''current'' AND p.DetailedCollectionId IS NOT NULL
LEFT JOIN sidata.Collection AS c ON c.CollectionId = p.DetailedCollectionId;';
    EXEC sp_executesql @q;
END
'@
}

function Get-SIHeartbeatPublished {
    <#
        PURE. Published from the rows of Get-SIHeartbeatPublishedSql: $null = not read (the field is left out: Invardia keeps
        what it had); 'none' = read, nothing is published yet (also left out -- Invardia 1.0.593); else the object { collectionId,
        collectionUtc, publishedUtc, copiedUtc, newestCompleteUtc }.
    #>
    param([AllowNull()][object[]]$Rows)
    if ($null -eq $Rows) { return $null }
    $r = @(@($Rows) | Where-Object { $null -ne $_ }) | Select-Object -First 1
    if ($null -eq $r) { return $null }
    $g = { param($n) $v = Get-SIHeartbeatRowValue $r $n; if ($v -is [System.DBNull]) { $null } else { $v } }
    $id = & $g 'CollectionId'; $pub = & $g 'PublishedAt'
    if ($null -eq $id -or $null -eq $pub) { return 'none' }
    New-SIHeartbeatOrdered -Names $script:SIHeartbeatFields.Fields.Published -Values @{
        collectionId = (ConvertTo-SIHeartbeatInt $id); collectionUtc = (ConvertTo-SIHeartbeatUtc (& $g 'CollectionTime')); publishedUtc = (ConvertTo-SIHeartbeatUtc $pub)
        copiedUtc = (ConvertTo-SIHeartbeatUtc (& $g 'CopiedAt')); newestCompleteUtc = (ConvertTo-SIHeartbeatUtc (& $g 'NewestComplete')) }
}

# =====================================================================================================================
#  #1395 LAST-RUN-1 -- the last FINISHED pipeline run (owner 2026-11-26: "complete last run time" / "also time for each phase
#  and total" / "why dont we have this in telemetry"; Invardia accepted the shape the same day)
# =====================================================================================================================
function Get-SIHeartbeatLastRunSql {
    <#
        ONE read of the settings database: the newest FINISHED run of the WHOLE pipeline (cfg.FlowRun, State one of the runner's
        RunFinished; Scope pipeline or from-step -- a person's run of one stage or one step is never "the last run" (owner:
        "complete last run time"); by IX_FlowRun_Started (FlowId, StartedUtc DESC): the newest few rows, never a scan) and its
        steps (cfg.FlowStepRun by its primary key). Rows: K 'run' (Id, S = State, Trg, FromStep, Scope, T1 / T2 = started /
        ended) then K 'step' (Id, S = State, T1 / T2, N1 = StepOrder, Job, Txt = ErrorClass). A schema without the tables, or
        no finished run yet, answers nothing. Scope is a column an older schema does not have (then every run is the pipeline).
        FLEET-STATUS-1 (Invardia 2026-11-27): a KILLED run counts as finished -- a run still Running / Starting whose runner has
        not beaten (HeartbeatUtc; none recorded = not judged) for KilledRunMinutes (Test-SIHeartbeatRunKilled decides again over the row,
        so the clock is the heartbeat's). The run row also carries T3 = HeartbeatUtc and Ver = the version it STARTED on; every row Err = Error (the step's own words, cfg.FlowStepRun.Error -- 3.1.83, for its code and class)
        (cfg.FlowRun.Version; NULL on a schema without it).
        #1567 (FLEET-STATUS-1 / RUN-HISTORY-1 firstOfModel): one more row K 'model' -- T1 = when the database schema was last
        changed (cfg.InstallState 'SchemaVersion', its JSON 'at': written only when the schema's fingerprint changed), T2 = the
        start of the newest finished whole-pipeline run BEFORE this one (NULL = none). Both by key / IX_FlowRun_Started.
    #>
    $km = [int]$script:SIHeartbeatFields.KilledRunMinutes
@"
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.FlowRun') IS NOT NULL
BEGIN
    DECLARE @id nvarchar(64);
    DECLARE @w nvarchar(max) = N'FlowId = N''daily'' AND (State IN (N''Succeeded'', N''Failed'', N''Stopped'', N''Cancelled'') OR (State IN (N''Running'', N''Starting'') AND HeartbeatUtc < DATEADD(minute, -$km, SYSUTCDATETIME())))';
    IF COL_LENGTH(N'cfg.FlowRun', N'Scope') IS NOT NULL SET @w = @w + N' AND (Scope IS NULL OR Scope IN (N''pipeline'', N''from-step''))';
    DECLARE @p nvarchar(max) = N'SELECT TOP (1) @id = FlowRunId FROM cfg.FlowRun WHERE ' + @w + N' ORDER BY StartedUtc DESC;';
    EXEC sp_executesql @p, N'@id nvarchar(64) OUTPUT', @id = @id OUTPUT;
    IF @id IS NOT NULL
    BEGIN
        DECLARE @at datetime2 = NULL, @prev datetime2 = NULL, @started datetime2 = NULL;
        IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
            SELECT @at = TRY_CONVERT(datetime2, CASE WHEN ISJSON(Value) = 1 THEN JSON_VALUE(Value, N'`$.at') END, 127) FROM cfg.InstallState WHERE Name = N'SchemaVersion';
        SELECT @started = StartedUtc FROM cfg.FlowRun WHERE FlowRunId = @id;
        DECLARE @pp nvarchar(max) = N'SELECT TOP (1) @prev = StartedUtc FROM cfg.FlowRun WHERE ' + @w + N' AND StartedUtc < @started ORDER BY StartedUtc DESC;';
        EXEC sp_executesql @pp, N'@prev datetime2 OUTPUT, @started datetime2', @prev = @prev OUTPUT, @started = @started;
        DECLARE @q nvarchar(max) = N'SELECT N''run'' AS K, r.FlowRunId AS Id, r.State AS S, r.Trg, r.FromStep, '
            + CASE WHEN COL_LENGTH(N'cfg.FlowRun', N'Scope') IS NOT NULL THEN N'r.Scope' ELSE N'CAST(NULL AS nvarchar(16))' END
            + N' AS Scope, r.StartedUtc AS T1, r.EndedUtc AS T2, r.HeartbeatUtc AS T3, CAST(NULL AS int) AS N1, CAST(NULL AS int) AS N2, CAST(NULL AS nvarchar(64)) AS Job, CAST(NULL AS nvarchar(64)) AS Txt, CAST(NULL AS nvarchar(1000)) AS Err, '
            + CASE WHEN COL_LENGTH(N'cfg.FlowRun', N'Version') IS NOT NULL THEN N'r.Version' ELSE N'CAST(NULL AS nvarchar(32))' END + N' AS Ver
FROM cfg.FlowRun AS r WHERE r.FlowRunId = @id';
        IF OBJECT_ID(N'cfg.FlowStepRun') IS NOT NULL
            SET @q = @q + N'
UNION ALL
SELECT N''step'', s.FlowRunId, s.State, NULL, NULL, NULL, s.StartedUtc, s.EndedUtc, NULL, s.StepOrder, '
                + CASE WHEN COL_LENGTH(N'cfg.FlowStepRun', N'Attempts') IS NOT NULL THEN N's.Attempts' ELSE N'CAST(NULL AS int)' END + N', s.Job, s.ErrorClass, s.Error, NULL
FROM cfg.FlowStepRun AS s WHERE s.FlowRunId = @id';
        SET @q = @q + N'
UNION ALL
SELECT N''model'', @id, NULL, NULL, NULL, NULL, @at, @prev, NULL, NULL, NULL, NULL, NULL, NULL, NULL;';
        EXEC sp_executesql @q, N'@id nvarchar(64), @at datetime2, @prev datetime2', @id = @id, @at = @at, @prev = @prev;
    END
END
"@
}

function Get-SIHeartbeatLastRunPublishedSql {
    <#
        ONE key read of the DATA database (PK_PublishedRun): which pipeline run published the collection customers see
        (sidata.PublishedRun 'current': FlowRunId, DetailedCollectionTime). An older schema (no FlowRunId) answers nothing.
    #>
@'
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.PublishedRun') IS NOT NULL AND COL_LENGTH(N'sidata.PublishedRun', N'FlowRunId') IS NOT NULL
    EXEC sp_executesql N'SELECT FlowRunId, DetailedCollectionTime AS CollectionTime FROM sidata.PublishedRun WHERE Name = N''current'';';
'@
}

function Get-SIHeartbeatLastRunReportsSql {
    <#
        3.1.121. ONE read of the DATA database: the reports of the last run and how each ended. Params: FromTime / ToTime = the
        run's start and end (UTC, no zone mark); Resumed '1' = the run was started after its Risk Analysis step, so the result it
        stands on is the newest one before it; Planned = the JSON list of the reports the run was to do (SI-RunPlannedReports.ps1),
        '' = the run left none. Rows: K 'run' (S = '1' when the run's Detailed result is marked in, '0' when it is
        not or there is none, R 'Detailed' = the run began a Detailed collection, G 'Summary' = a Summary result of this run is there) | 'now' (R, G, S = the verdict, Why = only the
        words "not applicable ...", Ever = 1 when an earlier complete result exists) | 'planned' (the run's own list, when its
        result is not marked in) | 'before' (the same without an own list: the reports of the newest result before the run). Small tables by their keys, never sidata.Finding.
    #>
@'
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.RaReportStatus') IS NOT NULL AND OBJECT_ID(N'sidata.Collection') IS NOT NULL
BEGIN
    DECLARE @f datetime2(3) = CONVERT(datetime2(3), @FromTime, 126), @e datetime2(3) = CONVERT(datetime2(3), @ToTime, 126);
    DECLARE @d datetime2(3) = NULL, @in bit = 0, @p datetime2(3) = NULL, @s datetime2(3) = NULL;
    SELECT TOP (1) @p = CollectionTime FROM sidata.Collection
    WHERE Kind = N'Detailed' AND CollectionTime < @f AND (RaCompletedAt IS NOT NULL OR Status = N'Complete') ORDER BY CollectionTime DESC;
    IF @Resumed = N'1' SELECT @d = @p, @in = CASE WHEN @p IS NULL THEN 0 ELSE 1 END;
    ELSE SELECT TOP (1) @d = CollectionTime, @in = CASE WHEN RaCompletedAt IS NOT NULL OR Status = N'Complete' THEN 1 ELSE 0 END
         FROM sidata.Collection WHERE Kind = N'Detailed' AND CollectionTime >= @f AND CollectionTime <= @e ORDER BY CollectionTime DESC;
    IF OBJECT_ID(N'sidata.SummaryLoad') IS NOT NULL AND @Resumed <> N'1'
        EXEC sp_executesql N'SELECT @s = MAX(CollectionTime) FROM sidata.SummaryLoad WHERE CollectionTime >= @f AND CollectionTime <= @e;', N'@f datetime2(3), @e datetime2(3), @s datetime2(3) OUTPUT', @f = @f, @e = @e, @s = @s OUTPUT;
    SELECT N'run' AS K, CAST(CASE WHEN @d IS NULL THEN NULL ELSE N'Detailed' END AS nvarchar(256)) AS R, CASE WHEN @s IS NULL THEN NULL ELSE N'Summary' END AS G, CASE WHEN @in = 1 THEN N'1' ELSE N'0' END AS S, CAST(NULL AS nvarchar(100)) AS Why, CAST(0 AS int) AS Ever
    UNION ALL
    SELECT N'now', r.ReportName, r.Grain, r.State, CASE WHEN r.Reason LIKE N'not applicable in this tenant (%' THEN LEFT(r.Reason, 100) END,
           CASE WHEN r.State IN (N'Complete', N'Unverified') OR EXISTS (SELECT 1 FROM sidata.RaReportStatus AS x WHERE x.Grain = r.Grain AND x.ReportName = r.ReportName AND x.State IN (N'Complete', N'Unverified') AND x.CollectionTime < r.CollectionTime) THEN 1 ELSE 0 END
    FROM sidata.RaReportStatus AS r WHERE (r.Grain = N'Detailed' AND r.CollectionTime = @d) OR (r.Grain = N'Summary' AND r.CollectionTime = @s)
    UNION ALL
    SELECT N'before', r.ReportName, r.Grain, r.State, NULL,
           CASE WHEN EXISTS (SELECT 1 FROM sidata.RaReportStatus AS x WHERE x.Grain = r.Grain AND x.ReportName = r.ReportName AND x.State IN (N'Complete', N'Unverified') AND x.CollectionTime <= @p) THEN 1 ELSE 0 END
    FROM sidata.RaReportStatus AS r WHERE @in = 0 AND @Planned = N'' AND r.Grain = N'Detailed' AND r.CollectionTime = @p
    UNION ALL
    SELECT N'planned', LEFT(j.value, 256), N'Detailed', N'', NULL,
           CASE WHEN EXISTS (SELECT 1 FROM sidata.RaReportStatus AS x WHERE x.Grain = N'Detailed' AND x.ReportName = LEFT(j.value, 256) COLLATE DATABASE_DEFAULT AND x.State IN (N'Complete', N'Unverified') AND x.CollectionTime < @f) THEN 1 ELSE 0 END
    FROM OPENJSON(CASE WHEN @in = 0 AND @Planned <> N'' THEN @Planned ELSE N'[]' END) AS j;
END
'@
}

function Get-SIHeartbeatReportsOffSql {
    <# 3.1.121. The reports switched off in Settings (cfg.ItemOverride) that this release still ships. R = the report. #>
@'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.ItemOverride') IS NOT NULL AND OBJECT_ID(N'cfg.Template') IS NOT NULL
    EXEC sp_executesql N'SELECT SUBSTRING(o.ItemKey, 8, 256) AS R FROM cfg.ItemOverride AS o
WHERE o.Kind = N''rareport'' AND o.State = N''disable'' AND o.ItemKey LIKE N''report/%''
  AND EXISTS (SELECT 1 FROM cfg.Template AS t WHERE t.Kind = o.Kind AND t.ItemKey = o.ItemKey AND t.RetiredAt IS NULL);';
'@
}

function Get-SIHeartbeatReportsKnownSql {
    <# 3.1.121. The reports this install HAS, switched off or not, in a run or not: the live templates and the customer's own (or
       changed) ones. R = the report. NO rows = not known (the reports are not served from this database), never "it has none". #>
@'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.ItemOverride') IS NOT NULL AND OBJECT_ID(N'cfg.Template') IS NOT NULL
    EXEC sp_executesql N'IF EXISTS (SELECT 1 FROM cfg.Template WHERE Kind = N''rareport'' AND ItemKey LIKE N''report/%'' AND RetiredAt IS NULL)
SELECT SUBSTRING(t.ItemKey, 8, 256) AS R FROM cfg.Template AS t WHERE t.Kind = N''rareport'' AND t.ItemKey LIKE N''report/%'' AND t.RetiredAt IS NULL
UNION
SELECT SUBSTRING(o.ItemKey, 8, 256) FROM cfg.ItemOverride AS o WHERE o.Kind = N''rareport'' AND o.ItemKey LIKE N''report/%'' AND o.State = N''override'';';
'@
}

function Get-SIHeartbeatReportsFailedSql {
    <#
        3.1.121. ONE read of the DATA database: every report with a STORED result where it was not complete, in any run still kept.
        R = the report, L = when its last verdict was stored, whatever it said (UTC). Param PlannedRuns = the kept own lists of the
        runs (Get-SIRunPlannedRunsJson): a report a run was to do and for which no completed verdict was written from that run's
        start to the next one's was not complete either -- a run that stopped leaves no verdict of it; a report without any
        verdict: L = the start of the last such run. sidata.RaReportStatus only (one small row per report and run), read once each way.
    #>
@'
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.RaReportStatus') IS NOT NULL
BEGIN
    WITH p AS (
        SELECT j.FromAt, j.Reports, LEAD(j.FromAt) OVER (ORDER BY j.FromAt) AS NextAt
        FROM OPENJSON(@PlannedRuns) WITH (FromAt datetime2(0) '$.at', Reports nvarchar(max) '$.reports' AS JSON) AS j
    )
    , f AS (
        SELECT ReportName AS R, CAST(NULL AS datetime2(0)) AS At FROM sidata.RaReportStatus WHERE State NOT IN (N'Complete', N'Unverified')
        UNION ALL
        SELECT LEFT(n.value, 256) COLLATE DATABASE_DEFAULT, p.FromAt FROM p CROSS APPLY OPENJSON(p.Reports) AS n
        WHERE NOT EXISTS (SELECT 1 FROM sidata.RaReportStatus AS x WHERE x.ReportName = LEFT(n.value, 256) COLLATE DATABASE_DEFAULT
                          AND x.State IN (N'Complete', N'Unverified') AND x.CheckedAt >= p.FromAt AND (p.NextAt IS NULL OR x.CheckedAt < p.NextAt))
    )
    SELECT f.R, COALESCE(MAX(v.L), MAX(f.At)) AS L FROM f
    LEFT JOIN (SELECT ReportName, MAX(CheckedAt) AS L FROM sidata.RaReportStatus GROUP BY ReportName) AS v ON v.ReportName = f.R
    GROUP BY f.R;
END
'@
}

function ConvertTo-SIHeartbeatReportSlug {
    <# PURE. A report's stable wire name: lower case, every other character a hyphen, at most 80. #>
    param([AllowNull()][AllowEmptyString()][string]$Name)
    $k = (("$Name".Trim().ToLowerInvariant()) -replace '[^a-z0-9]+', '-').Trim('-')
    if ($k.Length -gt 80) { $k = $k.Substring(0, 80).TrimEnd('-') }
    $k
}

function Test-SIHeartbeatRunAfterRiskAnalysis {
    <# PURE. Was the run started from a step AFTER its Detailed Risk Analysis (that step is 'before-rerun' in it)? #>
    param([AllowNull()][object[]]$Rows)
    [bool]@(@($Rows) | Where-Object { $null -ne $_ -and [string](Get-SIHeartbeatRowValue $_ 'K') -eq 'step' -and (ConvertTo-SIHeartbeatStepSlug -Job ([string](Get-SIHeartbeatRowValue $_ 'Job'))) -eq 'risk-analysis-detailed' -and [string](Get-SIHeartbeatRowValue $_ 'Txt') -eq 'before-rerun' }).Count
}

function Test-SIHeartbeatRunReachedReports {
    <# PURE. Did the run reach its reports? From what was recorded, never from a report that is not there: $true = its Detailed
       Risk Analysis started (the step's start time, or the collection it began); $false = the step was never started; $null =
       not known (no step record), or the step is switched off in the pipeline. -Rows: Get-SIHeartbeatLastRunReportsSql;
       -RunRows: Get-SIHeartbeatLastRunSql. #>
    param([AllowNull()][object[]]$Rows, [AllowNull()][object[]]$RunRows)
    foreach ($r in @(@($Rows) | Where-Object { $null -ne $_ })) {
        $k = [string](Get-SIHeartbeatRowValue $r 'K')
        if (($k -eq 'run' -and [string](Get-SIHeartbeatRowValue $r 'R') -eq 'Detailed') -or ($k -eq 'now' -and [string](Get-SIHeartbeatRowValue $r 'G') -eq 'Detailed')) { return $true }
    }
    $s = @(@($RunRows) | Where-Object { $null -ne $_ -and [string](Get-SIHeartbeatRowValue $_ 'K') -eq 'step' -and (ConvertTo-SIHeartbeatStepSlug -Job ([string](Get-SIHeartbeatRowValue $_ 'Job'))) -eq 'risk-analysis-detailed' })[0]
    if ($null -eq $s) { return $null }
    if ($null -ne (Get-SIHeartbeatRowValue $s 'T1') -or [string](Get-SIHeartbeatRowValue $s 'Txt') -eq 'before-rerun') { return $true }
    if ([string](Get-SIHeartbeatRowValue $s 'S') -in @('Waiting', 'Skipped', 'Failed', 'Interrupted', 'TimedOut')) { return $false }
    $null
}

function Get-SIHeartbeatRunReports {
    <#
        PURE. 3.1.121: LastRun.reportsNotComplete and .reportsNotApplicable from the rows of Get-SIHeartbeatLastRunReportsSql (-Rows)
        and Get-SIHeartbeatReportsOffSql (-OffRows; $null = not read: then reportsNotApplicable is $null). A report without a
        verdict in the run counts as NOT complete. A run whose result is marked in has a verdict for every one of its reports; one
        that STOPPED AMONG ITS REPORTS is held against the reports it was to do -- total = all of them, count = every one not
        completed, the never started included: its own list ('planned'). Without an own list ('before'): the reports of the result
        before it, less those switched off. That can be WRONG in the first run after a release that added or took out reports, and
        is not there at all in an install's first run (then nothing is sent); an own list is missing only for a run of an earlier
        release or when it could not be stored or read.
        A run that NEVER REACHED its reports (-RunRows, Test-SIHeartbeatRunReachedReports): total 0, count 0, no names. $null for
        both when nothing was read, or it is not known whether the run reached them (a number nobody knows is not sent as 0).
        'removed': a report with a stored result where it was not complete (-FailedRows, Get-SIHeartbeatReportsFailedSql) that this
        install no longer has (-KnownRows, Get-SIHeartbeatReportsKnownSql). Judged on what the install HAS, never on what the run
        did: a run asked for some reports only does not name the others. Not known (either is $null, or -KnownRows is empty) = none
        is named; a name that is missing stays open at Invardia. A name the install still has under the same wire name is not removed.
        It ends LastRunRemovedDays (90) after the report's last stored verdict (L of -FailedRows, against -NowUtc); no time = not named.
        More items than fit: first those that answer an earlier failure for good -- 'removed' and 'switched-off' of a report that was
        once not complete -- then 'no-data-source' / 'no-licence' of such a report, then the others; each part by name.
    #>
    param([AllowNull()][object[]]$Rows, [AllowNull()][object[]]$OffRows, [AllowNull()][object[]]$RunRows,
          [AllowNull()][object[]]$FailedRows, [AllowNull()][object[]]$KnownRows, [datetime]$NowUtc = [datetime]::UtcNow)
    $out = [pscustomobject]@{ NotComplete = $null; NotApplicable = $null }
    $c = $script:SIHeartbeatFields
    $all = @(@($Rows) | Where-Object { $null -ne $_ })
    $g = { param($r, $n) [string](Get-SIHeartbeatRowValue $r $n) }
    $run = @($all | Where-Object { (& $g $_ 'K') -eq 'run' })[0]
    if ($null -eq $run) { return $out }
    $off = @{}; foreach ($o in @(@($OffRows) | Where-Object { $null -ne $_ })) { $n = & $g $o 'R'; if ($n) { $off[$n] = $true } }
    $st = @{}
    foreach ($r in $all) { if ((& $g $r 'K') -eq 'now') { $n = & $g $r 'R'; if ($n) { $st[$n] = @{ State = (& $g $r 'S'); Why = (& $g $r 'Why'); Ever = ((& $g $r 'Ever') -eq '1') } } } }
    $reached = $true
    if ((& $g $run 'S') -ne '1') {
        $reached = Test-SIHeartbeatRunReachedReports -Rows $all -RunRows $RunRows
        if ($reached) { foreach ($r in $all) { if ((& $g $r 'K') -eq 'planned') { $n = & $g $r 'R'; if ($n -and -not $st.ContainsKey($n)) { $st[$n] = @{ State = ''; Why = ''; Ever = ((& $g $r 'Ever') -eq '1') } } } } }
        if ($reached) { foreach ($r in $all) { if ((& $g $r 'K') -eq 'before') { $n = & $g $r 'R'; if ($n -and -not $st.ContainsKey($n) -and -not $off.ContainsKey($n)) { $st[$n] = @{ State = ''; Why = ''; Ever = ((& $g $r 'Ever') -eq '1') } } } } }
    }
    if (-not $st.Count -and $false -ne $reached) { return $out }   # never reached ($false): 0 of 0; $null = not known: nothing
    # Unverified = the run finished the report, the source could not count it: completed by this run
    $nc = @($st.Keys | Where-Object { $st[$_].State -notin @('Complete', 'Unverified') } | Sort-Object)
    # each wire name once ("My Report" and "My-Report" are one there): Invardia refuses a list that names one twice
    $names = @($nc | ForEach-Object { ConvertTo-SIHeartbeatReportSlug $_ } | Where-Object { $_ } | Select-Object -Unique | Select-Object -First ([int]$c.MaxLastRunReportNames))
    $out.NotComplete = [pscustomobject][ordered]@{ total = [long]$st.Count; count = [long]$nc.Count; withoutResult = [long]@($nc | Where-Object { -not $st[$_].Ever }).Count; names = [object[]]$names }
    if ($null -eq $OffRows) { return $out }
    $summary = ((& $g $run 'G') -eq 'Summary')
    $failed = @{}; foreach ($o in @(@($FailedRows) | Where-Object { $null -ne $_ })) { $n = & $g $o 'R'; if ($n) { $failed[$n] = Get-SIHeartbeatRowValue $o 'L' } }
    $gone = @{}
    $from = $NowUtc.AddDays(-[int]$c.LastRunRemovedDays)
    $known = @(@($KnownRows) | Where-Object { $null -ne $_ } | ForEach-Object { & $g $_ 'R' } | Where-Object { $_ })
    if ($known.Count) {
        # by the wire name: a report renamed only in its case or its signs is the same one there
        $have = @{}; foreach ($n in @($known) + @($st.Keys) + @($off.Keys)) { $have[(ConvertTo-SIHeartbeatReportSlug $n)] = $true }
        foreach ($n in @($failed.Keys | Sort-Object)) {
            $last = $failed[$n]
            if ($null -eq $last -or $last -is [DBNull] -or [datetime]$last -le $from) { continue }
            $k = ConvertTo-SIHeartbeatReportSlug $n
            if ($k -and -not $have.ContainsKey($k)) { $have[$k] = $true; $gone[$n] = $true }
        }
    }
    $items = New-Object System.Collections.Generic.List[object]
    $first = New-Object System.Collections.Generic.List[object]; $second = New-Object System.Collections.Generic.List[object]; $rest = New-Object System.Collections.Generic.List[object]
    # each wire name once, as above, and never one that a report with a result in this run has too; the count keeps both
    $used = @{}; $extra = 0
    foreach ($n in $st.Keys) { if ($nc -contains $n -or $st[$n].Why -notmatch '^not applicable in this tenant \((no data source|no licence)\)') { $used[(ConvertTo-SIHeartbeatReportSlug $n)] = $true } }
    foreach ($n in @(@($st.Keys) + @($off.Keys) + @($gone.Keys) | Select-Object -Unique | Sort-Object)) {
        $why = ''
        if ($gone.ContainsKey($n)) { $why = 'removed' }
        elseif ($st.ContainsKey($n)) { if ($nc -notcontains $n -and $st[$n].Why -match '^not applicable in this tenant \((no data source|no licence)\)') { $why = $Matches[1] -replace ' ', '-' } }
        elseif ($summary -or $n -notmatch '_Summary(_|$)') { $why = 'switched-off' }   # the Summary reports count only when their step ran
        $k = ConvertTo-SIHeartbeatReportSlug $n
        if ($why -and $k -and $used.ContainsKey($k)) { $extra++; continue }
        if ($why -and $k) { $used[$k] = $true; $i = [pscustomobject][ordered]@{ name = $k; reason = $why }; $items.Add($i); if (-not $failed.ContainsKey($n)) { $rest.Add($i) } elseif ($why -in 'removed', 'switched-off') { $first.Add($i) } else { $second.Add($i) } }
    }
    # more than fit: only 'removed' and 'switched-off' answer an earlier failure at Invardia, so those of a once failed report first
    $send = $items.ToArray()
    if ($items.Count -gt [int]$c.MaxLastRunReportItems) { $send = @($first.ToArray()) + @($second.ToArray()) + @($rest.ToArray()) }
    $out.NotApplicable = [pscustomobject][ordered]@{ count = [long]($items.Count + $extra); items = [object[]]@($send | Select-Object -First ([int]$c.MaxLastRunReportItems)) }
    $out
}

function Test-SIHeartbeatLastRunWholePipeline {
    <# PURE. Is the run a run of the WHOLE pipeline (Scope pipeline / from-step, or none recorded on an older schema)? A
       person's run of one stage or one step is not -- LastRun never reports it. #>
    param([AllowNull()][AllowEmptyString()][string]$Scope)
    ("$Scope".Trim().ToLowerInvariant()) -in @('', 'pipeline', 'from-step')
}

function ConvertTo-SIHeartbeatLastRunKind {
    <# PURE. How a whole-pipeline run was started, as LastRun.kind: a re-run from a step = resume; the schedule, its catch-up
       or the interval cadence = scheduled; a person's start of the whole pipeline = full; a run of one stage / step = manual
       (never sent: LastRun is the whole pipeline only); anything else = $null. #>
    param([AllowNull()][AllowEmptyString()][string]$Trigger, [AllowNull()][AllowEmptyString()][string]$Scope, [AllowNull()][AllowEmptyString()][string]$FromStep)
    $t = "$Trigger".Trim().ToLowerInvariant(); $sc = "$Scope".Trim().ToLowerInvariant()
    if ($t -eq 'rerun' -or "$FromStep".Trim() -or $sc -eq 'from-step') { return 'resume' }
    if ($t -in @('schedule', 'catch-up', 'interval')) { return 'scheduled' }
    if ($t -eq 'manual') { if ($sc -in @('', 'pipeline')) { return 'full' } else { return 'manual' } }
    $null
}

function Test-SIHeartbeatLastRunStepEndedOnPurpose {
    <# PURE. A step that ended because the run was cancelled (Interrupted, class 'cancelled' -- the cancel paths of
       SI-JobFlow / SI-Pipeline) or stopped from outside the pipeline (Interrupted, class 'stopped'): not a failure. #>
    param([AllowNull()][AllowEmptyString()][string]$State, [AllowNull()][AllowEmptyString()][string]$ErrorClass)
    ("$State" -eq 'Interrupted' -and "$ErrorClass" -in @('cancelled', 'stopped'))
}

function Test-SIHeartbeatLicenceNotRunOn {
    <# Does Jobs[].lastResult say that a paid job did not run because of the licence? The runner's one switch (Test-SIUplinkLicenceNotRunOn,
       SI-JobFlow.ps1): on since Invardia takes the word there. Not loaded = off. LastRun has no switch. #>
    if (Get-Command -Name Test-SIUplinkLicenceNotRunOn -ErrorAction SilentlyContinue) { return [bool](Test-SIUplinkLicenceNotRunOn) }
    $false
}

function ConvertTo-SIHeartbeatLastRunStepResult {
    <# PURE. A step's state in a finished run as LastRun.steps[].result: Success = ok; Interrupted because the run was cancelled
       or stopped from outside (class cancelled / stopped) = cancelled; any other Failed / TimedOut / Interrupted = failed;
       Skipped because the run was cancelled or stopped = cancelled, any other Skipped / Disabled = skipped; a step still
       Waiting = cancelled in a cancelled / stopped run, else skipped; anything else (a step still Running) = $null. #>
    param([AllowNull()][AllowEmptyString()][string]$State, [AllowNull()][AllowEmptyString()][string]$ErrorClass, [AllowNull()][AllowEmptyString()][string]$RunState, [switch]$Killed)
    # FLEET-STATUS-1: in a KILLED run (its runner died, nobody closed it) the step that was going failed with it; one that
    # never started was not run
    if ($Killed) {
        if ("$State" -in @('Running', 'Starting')) { return 'failed' }
        if ("$State" -eq 'Waiting') { return 'skipped' }
    }
    $stopped = ("$RunState" -in @($script:SIHeartbeatFields.PipelineStoppedRunStates))
    # 3.1.122: a paid job that did nothing because of the licence -- 'skipped', which Invardia takes here (no switch)
    if ("$State" -eq 'Success' -and "$ErrorClass" -eq 'licence-not-run') { return 'skipped' }
    if (Test-SIHeartbeatLastRunStepEndedOnPurpose -State $State -ErrorClass $ErrorClass) { return 'cancelled' }
    switch -Exact ("$State") {
        'Success' { return 'ok' }
        { $_ -in @('Failed', 'TimedOut', 'Interrupted') } { return 'failed' }
        'Skipped' { if ("$ErrorClass" -in @('cancelled', 'flow-stopped')) { return 'cancelled' } else { return 'skipped' } }
        'Disabled' { return 'skipped' }
        'Waiting' { if ($stopped) { return 'cancelled' } else { return 'skipped' } }
    }
    $null
}

function ConvertTo-SIHeartbeatLastRunResult {
    <# PURE. The run's end as LastRun.result (Invardia's values for a killed run, FLEET-STATUS-1 2026-11-27: 'cancelled' ONLY
       when the run was cancelled the product's way -- SI_FLOW_CANCEL, the web app's "Cancel this run", the updater -- every
       other early end is 'failed'): Cancelled = cancelled; Stopped (the runner ended it: a step stopped from outside the
       pipeline, i.e. its executions were stopped, or a stop-on-failure step) = failed; -Killed (a run whose runner died and
       that nobody closed, Test-SIHeartbeatRunKilled) = failed; Failed = failed -- or cancelled when EVERY step that failed was
       cancelled by the product (class 'cancelled'); Succeeded = complete -- or partial when a step failed or was held back (a
       Skipped step other than one before a re-run's start or one its classifier skipped); anything else = $null. #>
    param([AllowNull()][AllowEmptyString()][string]$State, [object[]]$StepRows, [switch]$Killed)
    if ($Killed) { return 'failed' }
    $stepsOf = @(@($StepRows | Where-Object { $null -ne $_ }) | ForEach-Object {
        [pscustomobject]@{ State = [string](Get-SIHeartbeatRowValue $_ 'S'); ErrorClass = [string](Get-SIHeartbeatRowValue $_ 'Txt') } })
    switch -Exact ("$State") {
        'Failed' {
            $bad = @($stepsOf | Where-Object { $_.State -in @('Failed', 'TimedOut', 'Interrupted') })
            if ($bad.Count -and -not @($bad | Where-Object { $_.ErrorClass -ne 'cancelled' }).Count) { return 'cancelled' }
            return 'failed'
        }
        'Stopped' { return 'failed' }
        'Cancelled' { return 'cancelled' }
        'Succeeded' {
            foreach ($s in $stepsOf) {
                if ($s.State -in @('Failed', 'TimedOut', 'Interrupted') -and -not (Test-SIHeartbeatLastRunStepEndedOnPurpose -State $s.State -ErrorClass $s.ErrorClass)) { return 'partial' }
                if ($s.State -eq 'Skipped' -and $s.ErrorClass -notin @('before-rerun', 'classifier-skipped')) { return 'partial' }
            }
            return 'complete'
        }
    }
    $null
}

function ConvertTo-SIHeartbeatSeconds {
    <# PURE. Whole seconds between two times (>= 0), or $null when either is missing or the end is before the start. #>
    param($From, $To)
    $a = ConvertTo-SIHeartbeatTime $From; $b = ConvertTo-SIHeartbeatTime $To
    if ($null -eq $a -or $null -eq $b -or $b -lt $a) { return $null }
    [long][Math]::Round(($b - $a).TotalSeconds, [MidpointRounding]::AwayFromZero)
}

function ConvertTo-SIHeartbeatStepSlug {
    <# PURE. A step's job as a LastRun step key: the short job key (caj-si- off), lower case, every other character a dash,
       dashes folded, at most 60 -- a job name that is not a key already is MADE one, never dropped; nothing left = step-<order>. #>
    param([AllowNull()][AllowEmptyString()][string]$Job, [long]$Order = 0)
    $k = (("$Job").Trim().ToLowerInvariant()) -replace '^caj-si-', ''
    $k = ($k -replace '[^a-z0-9-]', '-') -replace '-{2,}', '-'
    $k = $k.Trim('-')
    if ($k.Length -gt 60) { $k = $k.Substring(0, 60).TrimEnd('-') }
    if (-not $k) { $k = 'step-{0}' -f [Math]::Max(0, $Order) }
    $k
}

function Get-SIHeartbeatLastRunFirstOfModel {
    <#
        PURE (#1567, framework RUN-HISTORY-1 / PERF-REGRESS-1 point 1: "firstOfModel: true on the first run on a new data
        model"). -ModelRow = the K 'model' row of Get-SIHeartbeatLastRunSql: T1 = when the database schema last changed
        (cfg.InstallState 'SchemaVersion' at), T2 = the start of the finished whole-pipeline run before this one. TRUE when this
        run started at or after the schema change and the run before it (if any) started before it -- the first run on the new
        model; FALSE when an earlier run already ran on it, or the run started before the change. $null (left out) when the
        schema's time or the run's start is not known (no row, an older schema record without 'at').
    #>
    param($RunStartedUtc, $ModelRow)
    if ($null -eq $ModelRow) { return $null }
    $at = ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $ModelRow 'T1')
    $start = ConvertTo-SIHeartbeatTime $RunStartedUtc
    if ($null -eq $at -or $null -eq $start) { return $null }
    if ($start -lt $at) { return $false }
    $prev = ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $ModelRow 'T2')
    ($null -eq $prev -or $prev -lt $at)
}

function Get-SIHeartbeatLastRun {
    <#
        PURE. LastRun from the rows of Get-SIHeartbeatLastRunSql (-Rows) and Get-SIHeartbeatLastRunPublishedSql
        (-PublishedRows): $null = not read, no finished run, or a run of one stage / step (the field is LEFT OUT -- never a
        made-up value); else { runId, kind, startedUtc, endedUtc, totalSec, result, collectionUtc, steps }.
        steps: in run order (StepOrder), every step, its job as a key (ConvertTo-SIHeartbeatStepSlug). Over MaxLastRunSteps
        (20, Invardia's cap; the standard pipeline has fewer) the first 20 go and the names of the others are put in
        -LeftOut (a [System.Collections.Generic.List[string]]) for the caller to say -- the shape has no room for them.
        A step's startedUtc / sec are its run record's -- except a step the runner started AGAIN (Attempts > 1: its container
        never started, its run limit was raised): the runner restamps its start, the record keeps no earlier one, so both
        are NULL (unknown is honest, the last attempt's time alone is not; 3.1.53 #1405 records the first start). A schema
        without Attempts, or Attempts NULL, keeps the times. Its result and the run's totalSec are never changed by it. collectionUtc = the published collection's time when the run that published it
        IS this run, else null (also when the data database was not read).
    #>
    param([AllowNull()][object[]]$Rows, [AllowNull()][object[]]$PublishedRows, [System.Collections.Generic.List[string]]$LeftOut, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($null -eq $Rows) { return $null }
    $c = $script:SIHeartbeatFields
    $all = @(@($Rows) | Where-Object { $null -ne $_ })
    $run = @($all | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'K') -eq 'run' })[0]
    if ($null -eq $run) { return $null }
    $g = { param($r, $n) Get-SIHeartbeatRowValue $r $n }
    if (-not (Test-SIHeartbeatLastRunWholePipeline -Scope ([string](& $g $run 'Scope')))) { return $null }
    $id = [string](& $g $run 'Id'); $state = [string](& $g $run 'S')
    # FLEET-STATUS-1: a run still Running / Starting is LastRun only when it was KILLED (no beat for KilledRunMinutes): it
    # ended 'failed' at the detection time -- a run that still beats is not finished, never "the last run"
    $killedAt = $null
    if ($state -in @('Running', 'Starting')) {
        $killedAt = Test-SIHeartbeatRunKilled -State $state -BeatUtc (& $g $run 'T3') -NowUtc $NowUtc
        if ($null -eq $killedAt) { return $null }
    }
    $endRaw = if ($null -ne $killedAt) { $killedAt } else { & $g $run 'T2' }
    $steps = @($all | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'K') -eq 'step' } | Sort-Object -Property @{ Expression = { [long](ConvertTo-SIHeartbeatInt (Get-SIHeartbeatRowValue $_ 'N1')) } })
    $coll = $null
    $pub = @(@($PublishedRows) | Where-Object { $null -ne $_ })[0]
    if ($pub -and $id -and [string](& $g $pub 'FlowRunId') -ceq $id) { $coll = ConvertTo-SIHeartbeatUtc (& $g $pub 'CollectionTime') }
    # #1423: a value that is not known is LEFT OUT (never null, never made up) -- New-SIHeartbeatKnown keeps only the known keys
    $o = New-SIHeartbeatKnown -Names $c.Fields.LastRun -Values @{
        runId = $(if ($id -cmatch ('^[A-Za-z0-9._:-]{{1,{0}}}$' -f [int]$c.LastRunIdMax)) { $id } else { $null })
        kind = (ConvertTo-SIHeartbeatLastRunKind -Trigger ([string](& $g $run 'Trg')) -Scope ([string](& $g $run 'Scope')) -FromStep ([string](& $g $run 'FromStep')))
        startedUtc = (ConvertTo-SIHeartbeatUtc (& $g $run 'T1')); endedUtc = (ConvertTo-SIHeartbeatUtc $endRaw)
        totalSec = (ConvertTo-SIHeartbeatSeconds (& $g $run 'T1') $endRaw)
        result = (ConvertTo-SIHeartbeatLastRunResult -State $state -StepRows $steps -Killed:($null -ne $killedAt))
        collectionUtc = $coll; steps = 'x'
        # FLEET-STATUS-1: the version the run STARTED on (its record), left out when not recorded
        version = (ConvertTo-SIHeartbeatRunVersion (& $g $run 'Ver'))
        # #1567 (RUN-HISTORY-1 / PERF-REGRESS-1 point 1): the first run on a new data model, left out when not known
        firstOfModel = (Get-SIHeartbeatLastRunFirstOfModel -RunStartedUtc (& $g $run 'T1') -ModelRow @($all | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'K') -eq 'model' })[0]) }
    $all = New-Object System.Collections.Generic.List[object]
    foreach ($s in $steps) {
        $k = ConvertTo-SIHeartbeatStepSlug -Job ([string](& $g $s 'Job')) -Order ([long](ConvertTo-SIHeartbeatInt (& $g $s 'N1')))
        $att = ConvertTo-SIHeartbeatInt (& $g $s 'N2'); $retried = ($null -ne $att -and $att -gt 1)
        $sr = ConvertTo-SIHeartbeatLastRunStepResult -State ([string](& $g $s 'S')) -ErrorClass ([string](& $g $s 'Txt')) -RunState $state -Killed:($null -ne $killedAt)
        $sc = $null
        if ($sr -eq 'failed' -and (Get-Command -Name Get-SIJobFlowStepCode -ErrorAction SilentlyContinue)) {
            try {
                $sc = Get-SIJobFlowStepCode -Step ([pscustomobject]@{ Job = [string](& $g $s 'Job'); State = [string](& $g $s 'S'); ErrorClass = [string](& $g $s 'Txt'); Error = [string](& $g $s 'Err') }) -LogLines $null
                # LASTRUN-STEP-CODE-1: a bad value drops THAT field only, never the step or LastRun -- a code / class that does not
                # fit Invardia's patterns is left out here (the validator stays the backstop)
                if (-not $sc.Code -or "$($sc.Code)" -cnotmatch '^si-[a-z]{2,8}-\d{4}$' -or "$($sc.Class)" -cnotmatch '^[a-z0-9-]{1,40}$') { $sc = $null }
            } catch { $sc = $null }
        }
        $all.Add((New-SIHeartbeatKnown -Names $c.LastRunStepFields -Values @{
            step = $k
            # #1395 round 2: a step the runner started AGAIN (Attempts > 1) has its start restamped -- the time of its last attempt
            # only would leave hours out: unknown is honest (left out), a partial number is not. Attempts not recorded = kept.
            startedUtc = $(if ($retried) { $null } else { ConvertTo-SIHeartbeatUtc (& $g $s 'T1') }); sec = $(if ($retried) { $null } else { ConvertTo-SIHeartbeatSeconds (& $g $s 'T1') (& $g $s 'T2') })
            result = $sr
            # 3.1.83 (Invardia 1.0.1608): a FAILED step's code and cause class -- the same code its run report gives it
            # (Get-SIJobFlowStepCode over the step's record: its class, its words); no code = neither field (never invented)
            code = $(if ($sc) { $sc.Code } else { $null }); class = $(if ($sc) { $sc.Class } else { $null }) }))
    }
    # #1423: Invardia's cap is 40 steps. Over it the MOST RELEVANT steps go -- a failed step first, then a cancelled one, then
    # the steps that ran (newest first), a skipped step last -- and they are sent in RUN ORDER; the names of the others go to
    # -LeftOut for the caller to say (never dropped silently). The standard pipeline has fewer than 40.
    $keep = @(0..($all.Count - 1))
    if ($all.Count -gt [int]$c.MaxLastRunSteps) {
        $rank = { param($r) switch ("$r") { 'failed' { 0 } 'cancelled' { 1 } 'skipped' { 3 } default { 2 } } }
        $keep = @(0..($all.Count - 1) | Sort-Object -Property @{ Expression = { & $rank $all[$_].result } }, @{ Expression = { $_ }; Descending = $true } |
                  Select-Object -First ([int]$c.MaxLastRunSteps) | Sort-Object)
        if ($null -ne $LeftOut) { for ($i = 0; $i -lt $all.Count; $i++) { if ($keep -notcontains $i) { $LeftOut.Add([string]$all[$i].step) } } }
    }
    $list = New-Object System.Collections.Generic.List[object]
    if ($all.Count) { foreach ($i in $keep) { $list.Add($all[$i]) } }
    # set here, not through New-SIHeartbeatKnown: its $( ) would unroll a one-entry list into the entry itself
    $o.steps = [object[]]$list.ToArray()
    $o
}

function Test-SIHeartbeatLastRunSayCap {
    <# PURE. #1395: the steps LastRun had no room for are said ONCE A DAY -- on the heartbeat of the 00:00-00:29 UTC half
       hour (one full heartbeat per half hour). #>
    param([Parameter(Mandatory)][datetime]$NowUtc)
    $u = if ($NowUtc.Kind -eq [DateTimeKind]::Unspecified) { $NowUtc } else { $NowUtc.ToUniversalTime() }
    ($u.Hour -eq 0 -and $u.Minute -lt 30)
}

function Test-SIHeartbeatCopyStaleTooLong {
    <#
        PURE. si-data-1401 only for a copy that REALLY stays stale (owner 2026-10-29). Every publish leaves the copies of the
        merged assets to be refreshed range by range right after it (#881) -- 14 minutes on a ring 0 install, 2026-10-28, a healthy run
        that raised the warning for those minutes. -CopyRow: the row of Get-SIHeartbeatPublishedCopySql. True only when ALL hold:
          * the copies are older than the shown run (Stale = 1);
          * no refresher is writing them right now (Refreshing is not 1 -- NULL, not testable, counts as not refreshing);
          * the publish is older than twice the last refresh's own time (RefreshMs, sidata.PublishedCopy) plus 10 minutes (two
            wake-ups of the pipeline runner, which catches the copies up) -- without a measured time, 10 minutes.
        A publish time that is not known cannot be measured: the stale copy is said (as before).
    #>
    param($CopyRow, [Parameter(Mandatory)][datetime]$NowUtc)
    if ($null -eq $CopyRow) { return $false }
    $b = { param($x) ($x -eq $true) -or ([string]$x -in @('1', 'True', 'true')) }
    if (-not (& $b (Get-SIHeartbeatRowValue $CopyRow 'Stale'))) { return $false }
    if (& $b (Get-SIHeartbeatRowValue $CopyRow 'Refreshing')) { return $false }
    $pub = ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $CopyRow 'PublishedAt')
    if ($null -eq $pub) { return $true }
    $ms = 0.0; $raw = Get-SIHeartbeatRowValue $CopyRow 'RefreshMs'
    if ($null -ne $raw -and -not ($raw -is [System.DBNull])) { [void][double]::TryParse([string]$raw, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$ms) }
    $graceMin = 10.0 + [Math]::Max(0.0, 2.0 * $ms / 60000.0)
    return (($NowUtc.ToUniversalTime() - $pub).TotalMinutes -gt $graceMin)
}

function Get-SIHeartbeatHousekeepingSql {
    <#
        ONE read of the DATA database for Pipeline.housekeepingRowsLeft: the rows of retired collections still waiting to be
        removed -- the collections the removal still works on, by the retention plan's own rule (HasRows): a MARKED Detailed
        collection (sidata.Collection.RetiredAt) with sidata.Finding rows left, a MARKED Summary load (sidata.SummaryLoad)
        with sidata.SummaryRow rows left. One row: RowsLeft (NULL = the database has no retention mark yet: not known).
        THE COST -- index reads only, never a COUNT over sidata.Finding:
          * sidata.Collection and sidata.SummaryLoad are small (a row per collection);
          * per MARKED collection: the first and the last key of sidata.Finding (CollectionId, FindingId) and of
            sidata.Recommendation (CollectionId, RecommendationRowId) -- four single-row seeks on their clustered keys (an
            explicit TOP (1) ORDER BY each: MIN and MAX together can become a range scan);
          * per MARKED Summary load: one EXISTS seek on sidata.SummaryRow's clustered key (CollectionTime, ...).
        THE ACCURACY:
          * 0 is EXACT: 0 only when no marked collection has a Finding or SummaryRow row left;
          * Finding and Recommendation NEVER READ TOO LOW: the ids are unique, so the key span (last - first + 1) is at least
            the rows left; the removal goes from the lowest key up, so the span shrinks as it works. EXACT when a
            collection's ids are contiguous (one loader at a time -- the usual case), too HIGH with gaps (identity jumps
            after a failover, rolled-back inserts, two collections loading at once); Finding's span is held to the rows the
            collection loaded (sidata.Collection.Rows), which bounds that;
          * the Summary part is an UPPER BOUND: the load's Rows (what was loaded; at least 1 while rows are left), not what is
            left part way -- a Summary load is small and one wake-up usually removes it whole;
          * NOT in the size: IssueContext, RaStage, RaDefenderKey and SummaryAsset -- each collection's rows of those are
            removed BEFORE its Finding / SummaryRow rows, so while any of them are left the value is already > 0.
        Every reference to a column the retention adds is in dynamic SQL (an older schema compiles and answers NULL).
    #>
@'
SET NOCOUNT ON;
DECLARE @d bigint = NULL, @s bigint = NULL;
IF OBJECT_ID(N'sidata.Collection') IS NOT NULL AND OBJECT_ID(N'sidata.Finding') IS NOT NULL AND COL_LENGTH(N'sidata.Collection', N'RetiredAt') IS NOT NULL
BEGIN
    DECLARE @rec nvarchar(max) = CASE WHEN OBJECT_ID(N'sidata.Recommendation') IS NULL THEN N'CAST(NULL AS bigint)'
        ELSE N'(SELECT TOP (1) r.RecommendationRowId FROM sidata.Recommendation AS r WHERE r.CollectionId = c.CollectionId ORDER BY r.RecommendationRowId DESC) - (SELECT TOP (1) r.RecommendationRowId FROM sidata.Recommendation AS r WHERE r.CollectionId = c.CollectionId ORDER BY r.RecommendationRowId ASC) + 1' END;
    DECLARE @q nvarchar(max) = N'SELECT @d = ISNULL(SUM(CASE WHEN c.[Rows] > 0 AND CAST(c.[Rows] AS bigint) < x.F THEN CAST(c.[Rows] AS bigint) ELSE x.F END + ISNULL(x.R, 0)), 0)
FROM sidata.Collection AS c
CROSS APPLY (SELECT (SELECT TOP (1) f.FindingId FROM sidata.Finding AS f WHERE f.CollectionId = c.CollectionId ORDER BY f.FindingId DESC) - (SELECT TOP (1) f.FindingId FROM sidata.Finding AS f WHERE f.CollectionId = c.CollectionId ORDER BY f.FindingId ASC) + 1 AS F, ' + @rec + N' AS R) AS x
WHERE c.Kind = N''Detailed'' AND c.RetiredAt IS NOT NULL AND x.F IS NOT NULL;';
    EXEC sp_executesql @q, N'@d bigint OUTPUT', @d = @d OUTPUT;
END
IF OBJECT_ID(N'sidata.SummaryLoad') IS NOT NULL AND OBJECT_ID(N'sidata.SummaryRow') IS NOT NULL AND COL_LENGTH(N'sidata.SummaryLoad', N'RetiredAt') IS NOT NULL
    EXEC sp_executesql N'SELECT @s = ISNULL(SUM(CASE WHEN l.[Rows] > 0 THEN CAST(l.[Rows] AS bigint) ELSE CAST(1 AS bigint) END), 0)
FROM sidata.SummaryLoad AS l
WHERE l.RetiredAt IS NOT NULL AND EXISTS (SELECT 1 FROM sidata.SummaryRow AS r WHERE r.CollectionTime = l.CollectionTime);', N'@s bigint OUTPUT', @s = @s OUTPUT;
SELECT CASE WHEN @d IS NULL AND @s IS NULL THEN CAST(NULL AS bigint) ELSE ISNULL(@d, 0) + ISNULL(@s, 0) END AS RowsLeft;
'@
}

function Get-SIHeartbeatHousekeepingRowsLeft {
    <# Pipeline.housekeepingRowsLeft through -DataInvoke (Get-SIHeartbeatHousekeepingSql): a [long] >= 0, or $null when it is
       not known (no answer, an older schema, a value that is not a whole number >= 0). Throws when the read fails. #>
    param([Parameter(Mandatory)][scriptblock]$DataInvoke)
    $r = & $DataInvoke (Get-SIHeartbeatHousekeepingSql) @{} 'scalar'
    # a seam may answer rows instead of the scalar: the first row's RowsLeft
    $v = @(@($r) | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
    if ($v -is [System.Collections.IDictionary]) { $v = $v['RowsLeft'] } elseif ($null -ne $v -and $v.PSObject.Properties['RowsLeft']) { $v = $v.RowsLeft }
    if ($null -eq $v -or $v -is [System.DBNull]) { return $null }
    if (-not ($v -is [int] -or $v -is [long] -or $v -is [short] -or $v -is [byte] -or $v -is [decimal])) { return $null }
    if ($v -is [decimal] -and [decimal]::Truncate($v) -ne $v) { return $null }
    if ($v -lt 0 -or $v -gt [long]::MaxValue) { return $null }
    [long]$v
}

function Add-SIPipelineHousekeeping {
    <# PURE. -Pipeline with housekeepingRowsLeft = -RowsLeft as its LAST key (every other key and value as it was). #>
    param([Parameter(Mandatory)]$Pipeline, [Parameter(Mandatory)][long]$RowsLeft)
    $hkName = [string]$script:SIHeartbeatFields.PipelineHousekeepingField
    $o = [ordered]@{}
    foreach ($pr in $Pipeline.PSObject.Properties) { if ($pr.Name -ne $hkName) { $o[$pr.Name] = $pr.Value } }
    $o[$hkName] = $RowsLeft
    [pscustomobject]$o
}

function Get-SIHeartbeatSourcesKql {    <#
        ONE Log Analytics query: run health (SI_RunHealth_CL, the END records of the first shard) -- per engine its newest
        success in 8 days ('good'), every END that was not a success in 24 hours ('fail', at most 200, the first 600
        characters of the message), and the ingestion lag of SI's own run-health rows of the last 6 hours in seconds ('lag').
        #1774 (framework UPLINK-SETUP, unknown = could not check): run health is written when a step starts and ends, so a
        step longer than 6 hours left no row to measure by -- 'lagJob' is the same lag of the install's JOB LOG of the last
        6 hours (the Container Apps console lines: the runner every 5 min, the heartbeat every 15 min, the step itself), from
        ContainerAppConsoleLogs or the classic ContainerAppConsoleLogs_CL, whichever exists. Run health wins
        (Get-SIHeartbeatSources); the job log only when it has no row. The query's caller names both console tables as
        may-be-missing (Get-SIHeartbeatSourcesMayBeMissing), so a workspace without one of them still answers whole.
    #>
@'
let rh = SI_RunHealth_CL | where TimeGenerated > ago(8d) | where tostring(Phase) == 'End' and toint(ShardIndex) == 0
    | where not(tolower(tostring(Engine)) endswith '-recommendations')
    | project T = TimeGenerated, E = tolower(tostring(Engine)), X = tolower(tostring(ExitReason)), M = substring(tostring(ErrorMessage), 0, 600);
let lagSec = toscalar(SI_RunHealth_CL | where TimeGenerated > ago(6h) | summarize avg(datetime_diff('second', ingestion_time(), TimeGenerated)));
let jobLagSec = toscalar(union isfuzzy=true
    (ContainerAppConsoleLogs | where TimeGenerated > ago(6h) | project L = datetime_diff('second', ingestion_time(), TimeGenerated)),
    (ContainerAppConsoleLogs_CL | where TimeGenerated > ago(6h) | project L = datetime_diff('second', ingestion_time(), TimeGenerated)),
    (SI_RunHealth_CL | take 0 | project L = long(0))
    | summarize avg(L));
union
 (rh | where X == 'success' | summarize T = max(T) by E | extend K = 'good', X = '', M = '', N = real(null)),
 (rh | where X != 'success' and T > ago(24h) | top 200 by T desc | extend K = 'fail', N = real(null)),
 (print K = 'lag', N = todouble(lagSec), T = now(), E = '', X = '', M = ''),
 (print K = 'lagJob', N = todouble(jobLagSec), T = now(), E = '', X = '', M = '')
| project K, T, E, X, M, N
'@
}

function Get-SIHeartbeatSourcesMayBeMissing {
    <# #1774: the tables of Get-SIHeartbeatSourcesKql a workspace may not have (their fuzzy-union legs answer nothing, the
       answer is still whole -- Test-SILaAnswerWhole): the job log under its two names. #>
    @('ContainerAppConsoleLogs', 'ContainerAppConsoleLogs_CL')
}

# =====================================================================================================================
#  The fields -- PURE over the rows
# =====================================================================================================================
function ConvertTo-SIHeartbeatJobResult {
    <# PURE. A run-record step state / a Container Apps execution status -> succeeded | failed | stopped | running, or $null. #>
    param([AllowNull()][AllowEmptyString()][string]$State)
    switch -Regex ("$State".Trim()) {
        '^(?i)(success|succeeded)$' { 'succeeded'; break }
        '^(?i)(failed|timedout|degraded)$' { 'failed'; break }
        '^(?i)(interrupted|stopped)$' { 'stopped'; break }
        '^(?i)(running|starting|processing)$' { 'running'; break }
        default { $null }
    }
}

function Get-SIHeartbeatPipelineTiming {
    <#
        PURE. #1823: how the pipeline is started at this install -- @{ Definition; On }. The stored pipeline (cfg.JobFlow, row K
        'def'); none stored = the shipped default, exactly what the runner takes (New-SIDefaultJobFlow: the same start time
        settings), but only when the runner's own job is KNOWN to be on its timer (-ArmJobs, the jobs as ARM lists them). On is
        $false when the pipeline does not start by itself: mode 'schedules', or a runner without a timer. A stored
        definition that does not read = Definition $null (never the default instead of it).
    #>
    param([object[]]$Rows, [AllowNull()][object[]]$ArmJobs)
    $state = ''
    if ($null -ne $ArmJobs) {
        try {
            $trig = @(@($ArmJobs) | Where-Object { $_ -and $_.Name } | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; TriggerType = [string]$_.Trigger; Cron = [string]$_.Cron; RememberedCron = '' } })
            $state = [string](Get-SIFlowRunnerScheduleState -Jobs $trig).State
        } catch { $state = '' }
    }
    $def = @(Get-SIHeartbeatRowsOf $Rows 'def')[0]
    $on = $state -notin @('not-scheduled', 'schedules-mode')
    if ($def) {
        if ([string](Get-SIHeartbeatRowValue $def 'Name') -eq 'schedules') { $on = $false }
        $d = $null; try { $d = ConvertFrom-SIJobFlowJson -Json ([string](Get-SIHeartbeatRowValue $def 'Txt')) } catch { $d = $null }
        return [pscustomobject]@{ Definition = $d; On = $on }
    }
    $d = $null
    if ($state -eq 'scheduled') { try { $d = New-SIDefaultJobFlow -Installed @($ArmJobs | Where-Object { $_ -and $_.Name } | ForEach-Object { [string]$_.Name }) } catch { $d = $null } }
    [pscustomobject]@{ Definition = $d; On = ($on -and $null -ne $d) }
}

function Get-SIHeartbeatPipelineSchedule {
    <# PURE. #1823 (PIPELINE-SCHEDULE-1): Pipeline.schedule { kind[, everyMinutes] } of -Timing (Get-SIHeartbeatPipelineTiming) -- the
       kind EXACTLY (never daily for weekdays / weekly), everyMinutes for an interval only; $null = not known or not started by itself. #>
    param([AllowNull()]$Timing)
    if ($null -eq $Timing -or -not $Timing.On -or $null -eq $Timing.Definition) { return $null }
    $kind = ([string]$Timing.Definition.Cadence).ToLowerInvariant()
    if (@($script:SIHeartbeatFields.PipelineScheduleKinds) -cnotcontains $kind) { return $null }
    $o = [ordered]@{ kind = $kind }
    if ($kind -eq 'interval') {
        $iv = [int]$Timing.Definition.IntervalMinutes; if ($iv -lt 1) { $iv = 1440 }
        if ($iv -gt [int]$script:SIHeartbeatFields.PipelineScheduleMaxMin) { return $null }
        $o['everyMinutes'] = $iv
    }
    [pscustomobject]$o
}

function Add-SIPipelineSchedule {
    <# PURE. #1823: -Pipeline with schedule = -Schedule as its last key so far (every other key as it was). #>
    param([Parameter(Mandatory)]$Pipeline, [Parameter(Mandatory)]$Schedule)
    $n = [string]$script:SIHeartbeatFields.PipelineScheduleField
    $o = [ordered]@{}
    foreach ($pr in $Pipeline.PSObject.Properties) { if ($pr.Name -ne $n) { $o[$pr.Name] = $pr.Value } }
    $o[$n] = $Schedule
    [pscustomobject]$o
}

function Get-SIHeartbeatPipeline {
    <#
        PURE. Pipeline from the cfg rows: state running (the newest run is Running), succeeded / failed (it ended so; a run
        stopped or cancelled before its end is idle -- or 'stopped' with -Stopped, #1035, its own switch, not yet agreed --
        with step / stepSinceUtc = the step it was stopped at), idle (no run recorded); the step running now (by order) and since when; the newest end
        among the runs read; nextStartUtc by the runner's own rule (Get-SIJobFlowDue) when the stored pipeline runs on its
        schedule (mode flow), and while a run is in progress the first scheduled start after now (Get-SIJobFlowNextSlot,
        #1175); null in schedules mode or when it cannot be made. $null when nothing is recorded at all.
        -Eta: the progress and estimated end follow the agreed seven (Get-SIPipelineEta over the newest run's steps, each
        job's duration in the newest succeeded run among those read, and the waiting pipeline requests).
        THE STATE FOLLOWS THE RUN RECORD, AND ONLY IT (live 2026-11-13: a run closed Succeeded at 05:44Z read "running" for
        the next hour, because an update that took the install right after was refreshing the published copies -- the
        refresher's lock, tested here since 2026-10-24, said "running" for a run that had ended, whoever held it). A run
        whose record is Succeeded / Failed / Stopped / Cancelled is never 'running': what holds the install after it (an
        update, the copies of the pages) is said by its own job (Jobs: the updater's newest execution, lastResult 'running').
    #>
    param([object[]]$Rows, [Parameter(Mandatory)][datetime]$NowUtc, [switch]$Eta, [switch]$Stopped,
          # #1823: how the pipeline is started (Get-SIHeartbeatPipelineTiming); not given = from the stored pipeline alone
          [AllowNull()]$Timing)
    $runs = @(Get-SIHeartbeatRowsOf $Rows 'run' | Sort-Object { ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $_ 'T1') } -Descending)
    $def = @(Get-SIHeartbeatRowsOf $Rows 'def')[0]
    if (-not $runs.Count -and -not $def) { return $null }
    $v = @{ state = 'idle' }
    $killedAt = $null
    $top = if ($runs.Count) { $runs[0] } else { $null }
    if ($top) {
        $rid = [string](Get-SIHeartbeatRowValue $top 'Name'); if ($rid -cmatch '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$') { $v.runId = $rid }
        $v.startedUtc = ConvertTo-SIHeartbeatUtc (Get-SIHeartbeatRowValue $top 'T1')
        $topState = [string](Get-SIHeartbeatRowValue $top 'S')
        # FLEET-STATUS-1: the version the run shown STARTED on (its record's Version, K 'runver'); null when not recorded
        $vr = @(Get-SIHeartbeatRowsOf $Rows 'runver' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Name') -ceq $rid })[0]
        if ($vr) { $v.version = ConvertTo-SIHeartbeatRunVersion (Get-SIHeartbeatRowValue $vr 'S') }
        # FLEET-STATUS-1 (Invardia 2026-11-27): a run whose record still says Running but whose runner has not beaten for
        # KilledRunMinutes was KILLED (its executions stopped or crashed, nobody closed it) -- 'failed', ended at the detection
        # time, never 'running' with a stale beat
        $killedAt = Test-SIHeartbeatRunKilled -State $topState -BeatUtc (Get-SIHeartbeatRowValue $top 'T3') -NowUtc $NowUtc
        $wasStopped = ($topState -in @($script:SIHeartbeatFields.PipelineStoppedRunStates)) -or ($null -ne $killedAt)
        switch ($topState) { 'Running' { $v.state = 'running' } 'Succeeded' { $v.state = 'succeeded' } 'Failed' { $v.state = 'failed' } default { $v.state = 'idle' } }
        # FLEET-STATUS-1 (Invardia's values for a run that ended early): 'stopped' ONLY for a run cancelled the product's way
        # (State Cancelled -- SI_FLOW_CANCEL, the web app, the updater), while #1035's switch is on; a run the runner ended
        # Stopped (a step stopped from outside, i.e. its executions were stopped, or a stop-on-failure step) and a killed run
        # are 'failed'
        if ($topState -eq 'Cancelled' -and $Stopped) { $v.state = [string]$script:SIHeartbeatFields.PipelineStoppedState }
        if ($topState -eq 'Stopped' -or $null -ne $killedAt) { $v.state = 'failed' }
        if ($v.state -eq 'running') {
            $steps = @(Get-SIHeartbeatRowsOf $Rows 'step' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Txt') -eq $rid -and [string](Get-SIHeartbeatRowValue $_ 'S') -in @('Running', 'Starting') } |
                       Sort-Object { [int](Get-SIHeartbeatRowValue $_ 'N1') })
            if ($steps.Count) { $v.step = ConvertTo-SIHeartbeatJobName (Get-SIHeartbeatRowValue $steps[0] 'Name'); $v.stepSinceUtc = ConvertTo-SIHeartbeatUtc (Get-SIHeartbeatRowValue $steps[0] 'T1') }
        } elseif ($wasStopped) {
            # #1035 (live 2026-11-01: a cancelled run read "idle, 12/12"): the step the run was stopped at -- the first one
            # closed Interrupted (stopped / cancelled while it ran), else the first one that ended without success
            $mine = @(Get-SIHeartbeatRowsOf $Rows 'step' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Txt') -eq $rid } | Sort-Object { [int](Get-SIHeartbeatRowValue $_ 'N1') })
            $at = @($mine | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'S') -eq 'Interrupted' }) + @($mine | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'S') -in @('Failed', 'TimedOut') })
            # a killed run: the step that was going when its runner died
            if ($null -ne $killedAt) { $at = @($mine | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'S') -in @('Running', 'Starting') }) + $at }
            if ($at.Count) {
                $k = ConvertTo-SIHeartbeatJobName (Get-SIHeartbeatRowValue $at[0] 'Name')
                if ($k) { $v.step = $k; $v.stepSinceUtc = ConvertTo-SIHeartbeatUtc (Get-SIHeartbeatRowValue $at[0] 'T1') }
            }
        }
    }
    $ended = @($runs | Where-Object { $null -ne (ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $_ 'T2')) } | Sort-Object { ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $_ 'T2') } -Descending)
    if ($ended.Count) { $v.lastEndedUtc = ConvertTo-SIHeartbeatUtc (Get-SIHeartbeatRowValue $ended[0] 'T2') }
    # a killed run ended when it was found dead -- its own end, never the previous run's
    if ($null -ne $killedAt) { $v.lastEndedUtc = ConvertTo-SIHeartbeatUtc $killedAt }
    # #1175: the next SCHEDULED start, so Invardia judges a source against its schedule. While a run is going (its record
    # says Running) it is the first slot after now -- the schedule's own time, the same function the runner uses
    # (Get-SIJobFlowNextSlot); a run that has ended (its publish copy may still be written) takes the runner's own rule.
    # A pipeline on its own schedules (mode 'schedules') or a value that cannot be made (no definition, a definition that
    # does not read, an interval cadence while running, a runner that must resume a run that stopped) stays null.
    # #1823: none stored = the shipped default the runner takes; a pipeline without a timer has no next start.
    if ($null -eq $Timing) { $Timing = Get-SIHeartbeatPipelineTiming -Rows $Rows }
    $d = if ($Timing.On) { $Timing.Definition } else { $null }
    $topRunning = $top -and [string](Get-SIHeartbeatRowValue $top 'S') -in @('Running', 'Starting') -and $null -eq $killedAt
    if ($d -and $topRunning) {
        try {
            $nx = Get-SIJobFlowNextSlot -Definition $d -AfterUtc $NowUtc
            if ($nx) { $v.nextStartUtc = ConvertTo-SIHeartbeatUtc $nx }
        } catch { }
    }
    elseif ($d) {
        try {
            $prev = $null
            if ($top) {
                $prev = [pscustomobject]@{ FlowRunId = [string](Get-SIHeartbeatRowValue $top 'Name'); State = [string](Get-SIHeartbeatRowValue $top 'S')
                    StartedUtc = (ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $top 'T1')); EndedUtc = (ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $top 'T2'))
                    HeartbeatUtc = (ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $top 'T3')); LastSlotUtc = (ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $top 'T4'))
                    # the run's own slot (a scheduled / catch-up run): the runner's rule of a covered slot reads it (Get-SIJobFlowCoveredSlot)
                    SlotUtc = (ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $top 'Txt2')) }
            }
            $due = Get-SIJobFlowDue -Definition $d -Previous $prev -NowUtc $NowUtc
            if ($due.Action -eq 'Wait' -and $due.NextUtc) { $v.nextStartUtc = ConvertTo-SIHeartbeatUtc $due.NextUtc }
            # #1491 (SUP-2026-00776/777/778): a start that is OWED and has not begun is said as the time it was owed -- the slot
            # (a scheduled / catch-up start), or for an interval the previous run's end + the interval -- a FIXED time, so a
            # missed run stays visible as a start in the past. Never "now": a value that moves with every heartbeat hid how
            # long a start had been owed and never counted as a start still to come.
            elseif ($due.Action -eq 'Start') {
                $owed = $null
                # #1823: blocked by a run that was still going at its time: that run's end + 3 h, fixed -- the slot itself is
                # already past when a long run ends, and Invardia would call a start missed that is only waiting its turn
                if ($due.Trigger -eq 'catch-up' -and $prev -and $prev.EndedUtc) { $owed = ([datetime]$prev.EndedUtc).ToUniversalTime().AddMinutes([int]$script:SIHeartbeatFields.PipelineOwedAfterRunMinutes) }
                elseif ($due.SlotUtc) { $owed = $due.SlotUtc }
                elseif ([string]$d.Cadence -eq 'interval' -and $prev -and $prev.EndedUtc) {
                    $iv = [int]$d.IntervalMinutes; if ($iv -lt 1) { $iv = 1440 }
                    $owed = ([datetime]$prev.EndedUtc).ToUniversalTime().AddMinutes($iv)
                }
                # (an interval without an earlier run has no known time: left null, never "now")
                if ($null -ne $owed) { $v.nextStartUtc = ConvertTo-SIHeartbeatUtc $owed }
            }
        } catch { }
    }
    # #1491 / 3.1.97 (framework HEARTBEAT-FIELDS v15, live): normalRunMinutes whenever it is known and in 1..PipelineNormalRunMax
    # (a value outside it is never sent: left out = not known)
    $nrMin = Get-SIPipelineNormalRunMinutes -Rows $Rows
    if ($null -ne $nrMin -and ($nrMin -lt 1 -or $nrMin -gt [long]$script:SIHeartbeatFields.PipelineNormalRunMax)) { $nrMin = $null }
    $nrOn = ($null -ne $nrMin)
    if (-not $Eta) {
        $o = New-SIHeartbeatOrdered -Names $script:SIHeartbeatFields.Fields.Pipeline -Values $v
        if ($nrOn -and $null -ne $nrMin) { $o = Add-SIPipelineNormalRun -Pipeline $o -Minutes $nrMin }
        return $o
    }
    # the progress and estimated end -- over the same rows (the runs read, their steps, the queue count)
    $asStep = { param($r) [pscustomobject]@{ FlowRunId = [string](Get-SIHeartbeatRowValue $r 'Txt'); Order = (Get-SIHeartbeatRowValue $r 'N1'); Group = (Get-SIHeartbeatRowValue $r 'N2')
                                             Job = [string](Get-SIHeartbeatRowValue $r 'Name'); State = [string](Get-SIHeartbeatRowValue $r 'S')
                                             StartedUtc = (Get-SIHeartbeatRowValue $r 'T1'); EndedUtc = (Get-SIHeartbeatRowValue $r 'T2') } }
    $allSteps = @(Get-SIHeartbeatRowsOf $Rows 'step' | ForEach-Object { & $asStep $_ })
    $runList = @($runs | ForEach-Object { [pscustomobject]@{ FlowRunId = [string](Get-SIHeartbeatRowValue $_ 'Name'); State = [string](Get-SIHeartbeatRowValue $_ 'S'); StartedUtc = (Get-SIHeartbeatRowValue $_ 'T1') } })
    $topId = if ($top) { [string](Get-SIHeartbeatRowValue $top 'Name') } else { '' }
    # 3.1.122: the seconds of a job that did not run because of the licence are not "how long it took last time"
    $etaSteps = @(Get-SIHeartbeatRowsOf $Rows 'step' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Txt2') -ne 'licence-not-run' } | ForEach-Object { & $asStep $_ })
    $prev = Get-SIPipelinePreviousMinutes -Runs $runList -Steps @($etaSteps) -ExcludeRunId $topId
    $q = @(Get-SIHeartbeatRowsOf $Rows 'queue')[0]
    $e = Get-SIPipelineEta -Steps @($allSteps | Where-Object { $topId -and $_.FlowRunId -eq $topId }) -PreviousMinutes $prev -NowUtc $NowUtc `
            -RunState $(if ($null -ne $killedAt) { 'Stopped' } elseif ($top) { [string](Get-SIHeartbeatRowValue $top 'S') } else { '' }) -Queued $(if ($q) { Get-SIHeartbeatRowValue $q 'N1' } else { $null }) `
            -StepProgress (Get-SIHeartbeatStepProgress -Rows $Rows)
    foreach ($k in $script:SIHeartbeatFields.PipelineEtaFields) { $v[$k] = $e.$k }
    $o = New-SIHeartbeatOrdered -Names (@($script:SIHeartbeatFields.Fields.Pipeline) + @($script:SIHeartbeatFields.PipelineEtaFields)) -Values $v
    # New-SIHeartbeatOrdered reads each value through $( ), which unrolls an array (one entry -> the entry, none -> null):
    # the two arrays are set again as arrays
    $o.runningSteps = [object[]]@($e.runningSteps | Where-Object { $null -ne $_ })
    $o.remainingSteps = [object[]]@($e.remainingSteps | Where-Object { $null -ne $_ })
    if ($nrOn -and $null -ne $nrMin) { $o = Add-SIPipelineNormalRun -Pipeline $o -Minutes $nrMin }
    $o
}

function Resolve-SIHeartbeatPipelineByExecutions {
    <#
        PURE. framework UPDATE-NOW point 8 (live 2026-11-30 at a private install on 3.1.58: a full run started over ARM was
        executing -- the runner and two steps -- while the heartbeat said 'idle', last run 'cancelled'): the run record is not
        the only witness. When -Pipeline (Get-SIHeartbeatPipeline, from cfg.FlowRun) is NOT 'running' but the job executions
        say a run IS going -- an execution of the runner older than a wake-up (-WakeMinutes) AND an execution of a pipeline
        step that started AFTER the newest record's own start / end (a leftover of the run the record names never counts) --
        Pipeline reads 'running' with that step (the earliest such) and since when, startedUtc = the runner's execution start,
        runId null (no record names this run), lastEndedUtc / nextStartUtc / version kept. Otherwise $null (Pipeline as read).
        -RunnerExecutions / -StepExecutions (job key -> executions): the ARM shape.
    #>
    param($Pipeline, [object[]]$RunnerExecutions = @(), [System.Collections.IDictionary]$StepExecutions = @{}, [Parameter(Mandatory)][datetime]$NowUtc, [int]$WakeMinutes = 5)
    if ($Pipeline -and [string]$Pipeline.state -eq 'running') { return $null }
    $live = { param($e) $p = if ($e -and $e.PSObject.Properties['properties']) { $e.properties } else { $e }
              if (-not $p -or [string]$p.status -notin @('Running', 'Processing') -or ($p.PSObject.Properties['endTime'] -and "$($p.endTime)".Trim())) { return $null }
              ConvertTo-SIHeartbeatTime $(if ($p.PSObject.Properties['startTime']) { $p.startTime }) }
    $now = $NowUtc.ToUniversalTime()
    $runner = $null
    foreach ($e in @($RunnerExecutions)) { $t = & $live $e; if ($null -ne $t -and ($now - $t).TotalMinutes -ge $WakeMinutes -and ($null -eq $runner -or $t -lt $runner)) { $runner = $t } }
    if ($null -eq $runner) { return $null }
    $since = $null
    if ($Pipeline) { foreach ($k in 'startedUtc', 'lastEndedUtc') { if ($Pipeline.PSObject.Properties[$k]) { $x = ConvertTo-SIHeartbeatTime $Pipeline.$k; if ($null -ne $x -and ($null -eq $since -or $x -gt $since)) { $since = $x } } } }
    $best = $null
    foreach ($k in @($StepExecutions.Keys)) {
        foreach ($e in @($StepExecutions[$k])) {
            $t = & $live $e
            if ($null -eq $t -or ($null -ne $since -and $t -le $since)) { continue }
            if ($null -eq $best -or $t -lt $best.T) { $best = [pscustomobject]@{ Job = [string]$k; T = $t } }
        }
    }
    if ($null -eq $best) { return $null }
    $keep = { param($n) if ($Pipeline -and $Pipeline.PSObject.Properties[$n]) { $Pipeline.$n } else { $null } }
    New-SIHeartbeatOrdered -Names $script:SIHeartbeatFields.Fields.Pipeline -Values @{ runId = $null; state = 'running'; startedUtc = (ConvertTo-SIHeartbeatUtc $runner)
        step = $best.Job; stepSinceUtc = (ConvertTo-SIHeartbeatUtc $best.T); lastEndedUtc = (& $keep 'lastEndedUtc'); nextStartUtc = (& $keep 'nextStartUtc'); version = (& $keep 'version') }
}

function Get-SIPipelineNormalRunMinutes {
    <#
        PURE. #1491 (Invardia 2026-11-28, framework key Pipeline.normalRunMinutes): how long a normal run of this install takes
        -- the LONGEST successful FULL run among the runs the heartbeat reads (cfg.FlowRun, the newest RunsRead), in whole
        minutes rounded up. A full run: State Succeeded, the whole pipeline (Scope pipeline -- the 'runscope' row; none
        recorded = pipeline), not from a step (FromStep empty), with a start and an end. Measured, never a fixed number: a
        failed, stopped, cancelled, running, one-step or from-step run does not count. $null when no such run was read.
    #>
    param([object[]]$Rows)
    $scope = @{}
    foreach ($s in @(Get-SIHeartbeatRowsOf $Rows 'runscope')) { $scope[[string](Get-SIHeartbeatRowValue $s 'Name')] = [string](Get-SIHeartbeatRowValue $s 'S') }
    $best = $null
    foreach ($r in @(Get-SIHeartbeatRowsOf $Rows 'run')) {
        if ([string](Get-SIHeartbeatRowValue $r 'S') -ne 'Succeeded') { continue }
        if ([string](Get-SIHeartbeatRowValue $r 'Txt')) { continue }
        $rid = [string](Get-SIHeartbeatRowValue $r 'Name')
        if ($scope.ContainsKey($rid) -and $scope[$rid] -and $scope[$rid] -ne 'pipeline') { continue }
        $a = ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $r 'T1'); $b = ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $r 'T2')
        if ($null -eq $a -or $null -eq $b -or $b -lt $a) { continue }
        $m = [long][Math]::Ceiling(($b - $a).TotalMinutes)
        if ($null -eq $best -or $m -gt $best) { $best = $m }
    }
    $best
}

function Add-SIPipelineNormalRun {
    <# PURE. #1491: -Pipeline with normalRunMinutes = -Minutes after the agreed / progress keys (every other key as it was). #>
    param([Parameter(Mandatory)]$Pipeline, [Parameter(Mandatory)][long]$Minutes)
    $nrName = [string]$script:SIHeartbeatFields.PipelineNormalRunField
    $o = [ordered]@{}
    foreach ($pr in $Pipeline.PSObject.Properties) { if ($pr.Name -ne $nrName) { $o[$pr.Name] = $pr.Value } }
    $o[$nrName] = $Minutes
    [pscustomobject]$o
}

# =====================================================================================================================
#  THE PIPELINE'S PROGRESS AND ESTIMATED END -- PURE (owner 2026-10-17: "give completion estimate of all env from last
#  pipeline and show est completion")
# =====================================================================================================================
function Get-SIPipelinePreviousMinutes {
    <#
        PURE. How long each job took the last time it ran well: job key -> whole minutes. -Runs { FlowRunId, State, StartedUtc },
        -Steps { FlowRunId, Job, State, StartedUtc, EndedUtc }; -ExcludeRunId = the run in progress (never its own steps).
        Per job: its successful step in the NEWEST run that succeeded; a job that did not succeed in any succeeded run read
        takes its successful step in the newest other run read (a measured time, from a run that failed elsewhere). A job
        that never succeeded in the runs read has no entry (its estimate is unknown).
    #>
    param([object[]]$Runs = @(), [object[]]$Steps = @(), [AllowEmptyString()][string]$ExcludeRunId = '')
    $out = @{}
    $order = @(@($Runs) | Where-Object { $_ -and [string]$_.FlowRunId -and [string]$_.FlowRunId -ne $ExcludeRunId } |
               Sort-Object @{ Expression = { $(if ([string]$_.State -eq 'Succeeded') { 0 } else { 1 }) } }, @{ Expression = { ConvertTo-SIHeartbeatTime $_.StartedUtc }; Descending = $true })
    foreach ($r in $order) {
        $rid = [string]$r.FlowRunId
        foreach ($s in @(@($Steps) | Where-Object { $_ -and [string]$_.FlowRunId -eq $rid -and [string]$_.State -eq 'Success' })) {
            $k = ConvertTo-SIHeartbeatJobName $s.Job
            if (-not $k -or $out.ContainsKey($k)) { continue }
            $m = ConvertTo-SIHeartbeatMinutes $s.StartedUtc $s.EndedUtc
            if ($null -ne $m) { $out[$k] = [long]$m }
        }
    }
    $out
}

function Get-SIPipelineEta {
    <#
        PURE. The progress and estimated end of ONE run: -Steps = its steps { Order, Group, Job, State, StartedUtc } (the run
        record's shape), -PreviousMinutes = job key -> minutes it took before (Get-SIPipelinePreviousMinutes), -NowUtc,
        -RunState (Running / Succeeded / Failed / ...), -Queued = the pipeline requests waiting after it.
        THE RULES:
          * stepsTotal = every step that is not switched off; stepsDone = those that ended (succeeded, failed, skipped) --
            for a run stopped or cancelled before its end (#1035) only those that ran to their end (succeeded, failed, timed out);
          * the steps of ONE GROUP run together (the runner starts a group's steps at once and waits for all of them before
            the next group: Get-SIJobFlowGroups), so a group takes as long as its LONGEST step; groups run one after another;
          * a running step: its earlier duration minus the time it has run so far -> its end (estimate 'known'); past its
            earlier duration -> 'overdue' and NO time (never a time in the past), counted as ending now; no earlier duration
            -> 'unknown';
          * a waiting step: its earlier duration (estimateMin), or null (unknown);
          * estimatedEndUtc = now + the groups still to run; null when nothing known lies ahead;
            estimateConfidence: 'overdue' (a step runs past its earlier duration -- the end is at least that), 'partial' (a
            step has no earlier duration -- the end is at least that), 'known' (every remaining step has one);
          * a run that is not Running: the counts only (no running / remaining steps, no estimate).
        Returns { stepsDone, stepsTotal, runningSteps[], remainingSteps[], estimatedEndUtc, estimateConfidence, queuedRuns }.
    #>
    # #1180 -StepProgress: job key -> @{ LastUtc; Phase; Done; Total } (each running step's own progress record, Get-SIHeartbeatStepProgress)
    param([object[]]$Steps = @(), [hashtable]$PreviousMinutes = @{}, [Parameter(Mandatory)][datetime]$NowUtc,
          [AllowEmptyString()][string]$RunState = 'Running', $Queued, [hashtable]$StepProgress = @{})
    $c = $script:SIHeartbeatFields
    $now = $NowUtc.ToUniversalTime()
    $now = $now.AddTicks(-($now.Ticks % [TimeSpan]::TicksPerSecond))
    $val = { param($o, $n) if ($null -eq $o) { $null } elseif ($o -is [System.Collections.IDictionary]) { if ($o.Contains($n)) { $o[$n] } } elseif ($o.PSObject.Properties[$n]) { $o.$n } }
    $norm = New-Object System.Collections.Generic.List[object]
    $i = 0
    foreach ($s in @($Steps)) {
        if ($null -eq $s) { continue }
        $i++
        $ord = ConvertTo-SIHeartbeatInt (& $val $s 'Order'); if ($null -eq $ord) { $ord = $i }
        $grp = ConvertTo-SIHeartbeatInt (& $val $s 'Group')
        $norm.Add([pscustomobject]@{ Order = [long]$ord; Group = $grp; Key = (ConvertTo-SIHeartbeatJobName (& $val $s 'Job')); State = ([string](& $val $s 'State')).Trim()
                                     Started = (ConvertTo-SIHeartbeatTime (& $val $s 'StartedUtc')) })
    }
    $active = @($norm | Where-Object { $_.State -ne 'Disabled' })
    $isRunning = { param($x) $x.State -in @('Running', 'Starting') }
    $isWaiting = { param($x) $x.State -eq 'Waiting' }
    $open = @($active | Where-Object { (& $isRunning $_) -or (& $isWaiting $_) })
    $done = [long]($active.Count - $open.Count)
    # #1035 (live 2026-11-01: a run cancelled at step 8 of 12 read 12/12): for a run STOPPED or CANCELLED before its end,
    # done = the steps that really ran to their end (succeeded, failed, timed out) -- never the step it was stopped in
    # (Interrupted) nor the steps it never started (Skipped)
    if ("$RunState".Trim() -in @($c.PipelineStoppedRunStates)) { $done = [long]@($active | Where-Object { $_.State -in @('Success', 'Failed', 'TimedOut') }).Count }
    $out = [ordered]@{ stepsDone = $done; stepsTotal = [long]$active.Count; runningSteps = @(); remainingSteps = @()
                       estimatedEndUtc = $null; estimateConfidence = $null; queuedRuns = (ConvertTo-SIHeartbeatInt $Queued) }
    if ("$RunState".Trim() -ne 'Running' -or -not $open.Count) { return [pscustomobject]$out }

    # the groups still to run, in order (a step without a group is a group of its own)
    $groups = @($open | Group-Object { if ($null -ne $_.Group -and $_.Group -gt 0) { 'g{0}' -f $_.Group } else { 's{0}' -f $_.Order } } |
                Sort-Object { ($_.Group | Measure-Object -Property Order -Minimum).Minimum })
    $running = New-Object System.Collections.Generic.List[object]
    $remaining = New-Object System.Collections.Generic.List[object]
    $cursor = $now; $unknown = $false; $overdue = $false
    foreach ($g in $groups) {
        $longest = 0.0
        foreach ($m in @($g.Group | Sort-Object Order)) {
            $prev = if ($m.Key -and $PreviousMinutes.ContainsKey($m.Key) -and $null -ne $PreviousMinutes[$m.Key]) { [double]$PreviousMinutes[$m.Key] } else { $null }
            if (& $isRunning $m) {
                $est = 'unknown'; $end = $null
                if ($null -eq $prev) { $unknown = $true }
                else {
                    $ran = if ($m.Started) { [Math]::Max(0.0, ($now - $m.Started).TotalMinutes) } else { 0.0 }
                    $left = $prev - $ran
                    if ($left -lt 0) { $overdue = $true; $est = 'overdue' }
                    else { $est = 'known'; $end = ConvertTo-SIHeartbeatUtc ($now.AddMinutes($left)); if ($left -gt $longest) { $longest = $left } }
                }
                if ($m.Key) {
                    $rs = [ordered]@{ step = $m.Key; sinceUtc = (ConvertTo-SIHeartbeatUtc $m.Started); prevMin = $(if ($null -ne $prev) { [long]$prev } else { $null }); endUtc = $end; estimate = $est }
                    # #1180: the step's own progress record -- each key only when known; never a time in the future
                    $sp = if ($StepProgress -and $StepProgress.ContainsKey($m.Key)) { $StepProgress[$m.Key] } else { $null }
                    # a record from before the step started belongs to an earlier run of it: not its own
                    $lp = if ($sp) { ConvertTo-SIHeartbeatTime $sp.LastUtc } else { $null }
                    if ($null -ne $lp -and $m.Started -and $lp.ToUniversalTime() -lt $m.Started.ToUniversalTime().AddSeconds(-1)) { $sp = $null }
                    if ($sp) {
                        # the tick is written by the step's own container and read here by another: a time a little AHEAD of this
                        # clock is that clock difference, not the future -- clamped to now (up to 5 min); further ahead is left out
                        # (2026-11-12: a tick written seconds before the heartbeat lost its time while its words were sent)
                        if ($null -ne $lp) {
                            $ahead = ($lp.ToUniversalTime() - $NowUtc.ToUniversalTime()).TotalMinutes
                            if ($ahead -le 0) { $rs['lastProgressUtc'] = ConvertTo-SIHeartbeatUtc $lp }
                            elseif ($ahead -le 5) { $rs['lastProgressUtc'] = ConvertTo-SIHeartbeatUtc $NowUtc }
                        }
                        $pt = ConvertTo-SIHeartbeatStepProgressText -Phase ([string]$sp.Phase) -Done $sp.Done -Total $sp.Total
                        if ($pt) { $rs['progress'] = $pt }
                    }
                    $running.Add([pscustomobject]$rs)
                }
            } else {
                if ($null -eq $prev) { $unknown = $true } elseif ($prev -gt $longest) { $longest = $prev }
                if ($m.Key) { $remaining.Add([pscustomobject][ordered]@{ step = $m.Key; group = $(if ($null -ne $m.Group) { [long]$m.Group } else { $null }); estimateMin = $(if ($null -ne $prev) { [long]$prev } else { $null }) }) }
            }
        }
        $cursor = $cursor.AddMinutes($longest)
    }
    $out.runningSteps = [object[]]@($running.ToArray() | Select-Object -First ([int]$c.MaxRunningSteps))
    $out.remainingSteps = [object[]]@($remaining.ToArray() | Select-Object -First ([int]$c.MaxRemainingSteps))
    if ($cursor -gt $now) { $out.estimatedEndUtc = ConvertTo-SIHeartbeatUtc $cursor }
    $out.estimateConfidence = $(if ($overdue) { 'overdue' } elseif ($unknown) { 'partial' } else { 'known' })
    [pscustomobject]$out
}

function ConvertTo-SIHeartbeatStepProgressText {
    <#
        PURE. #1180: a running step's progress in words for Pipeline.runningSteps[].progress (Invardia 452cb22c): from its
        progress record's phase -- the counted part after its last ': ' ("the CI build: batch 161 of 266" -> "batch 161 of
        266"); a phase without a count gets done / total added when the record has them; only the agreed characters
        (letters, digits, space and . , : % ( ) / _ -) -- every other one dropped --, spaces folded, at most 80 characters.
        $null when nothing is left (the key is then left out).
    #>
    param([AllowNull()][AllowEmptyString()][string]$Phase, $Done = $null, $Total = $null)
    $c = $script:SIHeartbeatFields
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $num = { param($v) if ($null -eq $v -or $v -is [System.DBNull]) { -1L } else { try { [long]$v } catch { -1L } } }
    $d = & $num $Done; $t = & $num $Total
    $p = ([string]$Phase).Trim()
    $i = $p.LastIndexOf(': ')
    if ($i -ge 0 -and $p.Substring($i + 2) -match '\d') { $p = $p.Substring($i + 2) }
    elseif ($p -notmatch '\d' -and $d -ge 0) {
        $cnt = if ($t -ge 0) { '{0} of {1}' -f $d.ToString('N0', $inv), $t.ToString('N0', $inv) } else { $d.ToString('N0', $inv) }
        $p = ('{0} {1}' -f $p, $cnt).Trim()
    }
    $p = [regex]::Replace($p, ('[^{0}]' -f $c.RunningStepProgressChars), '')
    $p = [regex]::Replace($p, ' {2,}', ' ').Trim()
    if ($p.Length -gt [int]$c.RunningStepProgressMax) { $p = $p.Substring(0, [int]$c.RunningStepProgressMax).Trim() }
    if (-not $p) { return $null }
    $p
}

function Get-SIHeartbeatStepProgress {
    <# PURE. #1180: job key -> @{ LastUtc; Phase; Done; Total } from the cfg rows K 'sprog' (each running step's own progress
       record, Get-SIHeartbeatFieldsCfgSql); the newest one per job. #>
    param([object[]]$Rows)
    $out = @{}
    foreach ($r in @(Get-SIHeartbeatRowsOf $Rows 'sprog')) {
        $k = ConvertTo-SIHeartbeatJobName (Get-SIHeartbeatRowValue $r 'Name'); if (-not $k) { continue }
        $t = ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $r 'T1'); if ($null -eq $t) { continue }
        if ($out.ContainsKey($k) -and $out[$k].LastUtc -ge $t) { continue }
        $out[$k] = @{ LastUtc = $t; Phase = [string](Get-SIHeartbeatRowValue $r 'Txt'); Done = (Get-SIHeartbeatRowValue $r 'N1'); Total = (Get-SIHeartbeatRowValue $r 'N2') }
    }
    $out
}

function Test-SIPipelineHasEta {
    <# PURE. Does a Pipeline value carry the progress / estimated-end keys? #>
    param($Pipeline)
    [bool]($Pipeline -and -not ($Pipeline -is [string]) -and $Pipeline.PSObject.Properties['stepsDone'])
}

function Test-SIPipelineHasExtras {
    <# PURE. Does a Pipeline value carry any key beyond the agreed seven (the progress / estimated end, housekeepingRowsLeft)
       -- or a state not yet agreed (#1035 'stopped')? #>
    param($Pipeline)
    [bool]((Test-SIPipelineHasEta $Pipeline) -or ($Pipeline -and -not ($Pipeline -is [string]) -and ($Pipeline.PSObject.Properties[[string]$script:SIHeartbeatFields.PipelineHousekeepingField] -or $Pipeline.PSObject.Properties[[string]$script:SIHeartbeatFields.PipelineScheduleField] -or $Pipeline.PSObject.Properties[[string]$script:SIHeartbeatFields.PipelineStalledField] -or $Pipeline.PSObject.Properties[[string]$script:SIHeartbeatFields.PipelineQueueField] -or ($Pipeline.PSObject.Properties['state'] -and [string]$Pipeline.state -ceq [string]$script:SIHeartbeatFields.PipelineStoppedState))))
}

function Remove-SIPipelineEta {
    <# PURE. The Pipeline value with only its agreed seven keys (what Invardia took before the estimate and
       housekeepingRowsLeft): a refusal of the newer keys resends Pipeline without ANY of them -- and with state 'idle' for
       a state not yet agreed (#1035 'stopped': the stopped run as it read before). #>
    param($Pipeline)
    if (-not (Test-SIPipelineHasExtras $Pipeline)) { return $Pipeline }
    $v = @{}; foreach ($n in $script:SIHeartbeatFields.Fields.Pipeline) { $v[$n] = $Pipeline.$n }
    if ([string]$v['state'] -ceq [string]$script:SIHeartbeatFields.PipelineStoppedState) { $v['state'] = 'idle' }
    New-SIHeartbeatOrdered -Names $script:SIHeartbeatFields.Fields.Pipeline -Values $v
}

function ConvertFrom-SIHeartbeatArmJob {
    <# PURE. One Container Apps job (ARM) -> @{ Name; Key; Cpu; MemoryGi; TimeoutHours; Cron; Trigger; ReplicaTimeoutSec }.
       #1618: ReplicaTimeoutSec = the run limit in whole seconds as ARM answered it (the setup report's run-limits control,
       framework JOB-RUN-LIMIT: 604 800 exactly -- TimeoutHours is rounded); never on the wire. #>
    param($Job)
    $p = if ($Job -and $Job.PSObject.Properties['properties']) { $Job.properties } else { $null }
    $cfg = if ($p -and $p.PSObject.Properties['configuration']) { $p.configuration } else { $null }
    $res = $null
    try { $res = @($p.template.containers)[0].resources } catch { $res = $null }
    $mem = $null
    if ($res -and $res.PSObject.Properties['memory']) { $m = [regex]::Match([string]$res.memory, '^\s*([0-9]+(\.[0-9]+)?)\s*Gi\s*$'); if ($m.Success) { $mem = ConvertTo-SIHeartbeatNumber $m.Groups[1].Value } }
    $to = $null; $toSec = $null
    if ($cfg -and $cfg.PSObject.Properties['replicaTimeout']) { $sec = ConvertTo-SIHeartbeatNumber $cfg.replicaTimeout; if ($null -ne $sec) { $to = [double][Math]::Round($sec / 3600, 2); $toSec = ConvertTo-SIHeartbeatInt $cfg.replicaTimeout } }
    $cron = ''; try { if ($cfg.scheduleTriggerConfig.cronExpression) { $cron = [string]$cfg.scheduleTriggerConfig.cronExpression } } catch { }
    # #732: when the job was last changed (ARM systemData) -- since when a trigger it has now holds
    $mod = $null; try { if ($Job.PSObject.Properties['systemData'] -and $Job.systemData -and $Job.systemData.PSObject.Properties['lastModifiedAt']) { $mod = $Job.systemData.lastModifiedAt } } catch { }
    # (DATA-SI3-B011: the updater's block and updates switch come from the database settings, never from a job's variables)
    [pscustomobject]@{ Name = [string]$Job.name; Key = (ConvertTo-SIHeartbeatJobName $Job.name); Modified = $mod
        Cpu = $(if ($res -and $res.PSObject.Properties['cpu']) { ConvertTo-SIHeartbeatNumber $res.cpu } else { $null }); MemoryGi = $mem; TimeoutHours = $to
        Cron = $cron; Trigger = $(if ($cfg -and $cfg.PSObject.Properties['triggerType']) { [string]$cfg.triggerType } else { '' }); ReplicaTimeoutSec = $toSec }
}

function Get-SIHeartbeatExecutionSummary {
    <#
        PURE. A job's Container Apps executions -> @{ Start; End; Result; Duration; PrevDuration } of the newest one (by
        startTime) and the duration of the newest FINISHED one before it. A Failed execution without an endTime has no end
        and no duration (never guessed). $null when there is none.
    #>
    param([object[]]$Executions)
    $x = @(@($Executions) | Where-Object { $_ } | ForEach-Object {
        $p = if ($_.PSObject.Properties['properties']) { $_.properties } else { $_ }
        [pscustomobject]@{ Start = (ConvertTo-SIHeartbeatTime $p.startTime); End = $(if ($p.PSObject.Properties['endTime']) { ConvertTo-SIHeartbeatTime $p.endTime } else { $null }); Status = [string]$p.status }
    } | Where-Object { $null -ne $_.Start } | Sort-Object Start -Descending)
    if (-not $x.Count) { return $null }
    $n = $x[0]
    $prev = @($x | Select-Object -Skip 1 | Where-Object { $null -ne $_.End } | Select-Object -First 1)
    [pscustomobject]@{ Start = $n.Start; End = $n.End; Result = (ConvertTo-SIHeartbeatJobResult $n.Status)
        Duration = (ConvertTo-SIHeartbeatMinutes $n.Start $n.End); PrevDuration = $(if ($prev.Count) { ConvertTo-SIHeartbeatMinutes $prev[0].Start $prev[0].End } else { $null }) }
}

function Get-SIHeartbeatJobs {
    <#
        PURE. Jobs: every pipeline step of the runs read (its newest record that started; the duration of its newest finished
        record before that), in the newest run's order; then the jobs that are never a step (-Executions: key -> the
        executions of that job); cpu / memory / run limit from -ArmJobs (ConvertFrom-SIHeartbeatArmJob). At most 30.
    #>
    param([object[]]$Rows, [object[]]$ArmJobs = @(), [System.Collections.IDictionary]$Executions = @{})
    $arm = @{}; foreach ($a in @($ArmJobs)) { if ($a -and $a.Key) { $arm[$a.Key] = $a } }
    $steps = @(Get-SIHeartbeatRowsOf $Rows 'step' | Where-Object { $null -ne (ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $_ 'T1')) })
    $runOrder = @{}; $i = 0
    foreach ($r in @(Get-SIHeartbeatRowsOf $Rows 'run' | Sort-Object { ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $_ 'T1') } -Descending)) { $runOrder[[string](Get-SIHeartbeatRowValue $r 'Name')] = $i++ }
    $byJob = [ordered]@{}
    foreach ($s in @($steps | Sort-Object @{ Expression = { $o = $runOrder[[string](Get-SIHeartbeatRowValue $_ 'Txt')]; if ($null -eq $o) { 999 } else { $o } } }, @{ Expression = { [int](Get-SIHeartbeatRowValue $_ 'N1') } })) {
        $k = ConvertTo-SIHeartbeatJobName (Get-SIHeartbeatRowValue $s 'Name'); if (-not $k) { continue }
        if (-not $byJob.Contains($k)) { $byJob[$k] = New-Object System.Collections.Generic.List[object] }
        $byJob[$k].Add($s)
    }
    $out = New-Object System.Collections.Generic.List[object]
    $mk = { param($k, $start, $end, $res, $dur, $prev)
        $a = $arm[$k]
        $o = New-SIHeartbeatOrdered -Names $script:SIHeartbeatFields.Fields.Jobs -Values @{ name = $k; lastStartUtc = (ConvertTo-SIHeartbeatUtc $start); lastEndUtc = (ConvertTo-SIHeartbeatUtc $end)
            lastResult = $res; durationMin = $dur; prevDurationMin = $prev
            cpu = $(if ($a) { $a.Cpu } else { $null }); memoryGi = $(if ($a) { $a.MemoryGi } else { $null }); timeoutHours = $(if ($a) { $a.TimeoutHours } else { $null }) }
        if ($null -eq $o.lastResult) { $o.PSObject.Properties.Remove('lastResult') }
        $o }
    foreach ($k in @($byJob.Keys)) {
        # .ToArray(): @() around a List[object] throws "Argument types do not match"
        $recs = $byJob[$k].ToArray()
        $n = $recs[0]
        $res = ConvertTo-SIHeartbeatJobResult ([string](Get-SIHeartbeatRowValue $n 'S'))
        if ($null -eq $res -and [string](Get-SIHeartbeatRowValue $n 'S') -eq 'Skipped') { $res = 'stopped' }
        if ($res -eq 'succeeded' -and [string](Get-SIHeartbeatRowValue $n 'Txt2') -eq 'licence-not-run' -and (Test-SIHeartbeatLicenceNotRunOn)) { $res = [string]$script:SIHeartbeatFields.JobNotRunResult }
        $end = $(if ($res -eq 'running') { $null } else { Get-SIHeartbeatRowValue $n 'T2' })
        $prev = @($recs | Select-Object -Skip 1 | Where-Object { $null -ne (ConvertTo-SIHeartbeatMinutes (Get-SIHeartbeatRowValue $_ 'T1') (Get-SIHeartbeatRowValue $_ 'T2')) } | Select-Object -First 1)
        $out.Add((& $mk $k (Get-SIHeartbeatRowValue $n 'T1') $end $res (ConvertTo-SIHeartbeatMinutes (Get-SIHeartbeatRowValue $n 'T1') $end) $(if ($prev.Count) { ConvertTo-SIHeartbeatMinutes (Get-SIHeartbeatRowValue $prev[0] 'T1') (Get-SIHeartbeatRowValue $prev[0] 'T2') } else { $null })))
    }
    foreach ($k in @($Executions.Keys)) {
        if ($byJob.Contains($k) -or -not (ConvertTo-SIHeartbeatJobName $k)) { continue }
        $e = Get-SIHeartbeatExecutionSummary -Executions @($Executions[$k])
        if ($e) { $out.Add((& $mk $k $e.Start $e.End $e.Result $e.Duration $e.PrevDuration)) }
        elseif ($arm.ContainsKey($k)) { $out.Add((& $mk $k $null $null $null $null $null)) }
    }
    # unrolled: callers take @( ... ) (a leading comma would hand them ONE nested array)
    if (-not $out.Count) { return }
    $out.ToArray() | Select-Object -First ([int]$script:SIHeartbeatFields.MaxJobs)
}

function Get-SIHeartbeatSourceOf {
    <# PURE. The source one failure names: by its class (graph-403 -> graph ...), else by its text; nothing when it names none. #>
    param([AllowEmptyString()][string]$Message, [AllowEmptyString()][string]$Class)
    $c = $script:SIHeartbeatFields
    if ($Class -and $c.ClassSources.ContainsKey($Class)) { return [string]$c.ClassSources[$Class] }
    foreach ($s in $c.SourcePatterns.Keys) { if ("$Message" -match $c.SourcePatterns[$s]) { return [string]$s } }
}

function Get-SIHeartbeatSources {
    <#
        PURE. Sources from the run-health rows (Get-SIHeartbeatSourcesKql) -- per source:
          lastGoodUtc    the newest successful run of an engine that reads it (logAnalytics: now, when the query answered)
          lastErrorCode  the error class of the newest failed run in 24 hours that named it (null when none)
          retries24h     the runs in 24 hours that ended without success on it (each is retried by the next run)
          throttled24h   of them, the runs that were throttled (class / exit reason 'throttled')
          lagMin         logAnalytics only: the ingestion lag of SI's run-health rows, else of the job log (#1774); null when neither has a row in 6 h
        -Failed: the query could not be read (its error text) -- then logAnalytics alone, with that error's class.
        A source with nothing known is left out. $null when nothing is left.
    #>
    param([object[]]$Rows, [Parameter(Mandatory)][datetime]$NowUtc, [AllowEmptyString()][string]$Failed)
    $c = $script:SIHeartbeatFields
    $acc = [ordered]@{}; foreach ($s in $c.Sources) { $acc[$s] = @{ good = $null; code = $null; codeAt = $null; retries = 0L; throttled = 0L; lag = $null; seen = $false } }
    if ("$Failed".Trim()) {
        $acc['logAnalytics'].code = ConvertTo-SIHeartbeatErrorCode (Get-SIErrorClass -Message $Failed); $acc['logAnalytics'].seen = $true
    } else {
        $acc['logAnalytics'].good = $NowUtc.ToUniversalTime(); $acc['logAnalytics'].seen = $true
        foreach ($r in @(Get-SIHeartbeatRowsOf $Rows 'good')) {
            $t = ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $r 'T'); if ($null -eq $t) { continue }
            $e = ([string](Get-SIHeartbeatRowValue $r 'E')).ToLowerInvariant()
            foreach ($s in @($c.EngineSources[$e])) { if (-not $s) { continue }; $a = $acc[$s]; $a.seen = $true; if ($s -ne 'logAnalytics' -and ($null -eq $a.good -or $t -gt $a.good)) { $a.good = $t } }
        }
        foreach ($r in @(Get-SIHeartbeatRowsOf $Rows 'fail')) {
            $t = ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $r 'T'); if ($null -eq $t -or ($NowUtc - $t).TotalHours -gt 24) { continue }
            $m = [string](Get-SIHeartbeatRowValue $r 'M'); $x = [string](Get-SIHeartbeatRowValue $r 'X')
            $cls = Get-SIErrorClass -Message $m -ExitReason $x
            foreach ($s in @(Get-SIHeartbeatSourceOf -Message $m -Class $cls)) {
                $a = $acc[$s]; $a['seen'] = $true; $a['retries'] = $a['retries'] + 1
                if ($cls -eq 'throttled' -or $x -eq 'throttled') { $a['throttled'] = $a['throttled'] + 1 }
                if ($null -eq $a.codeAt -or $t -gt $a.codeAt) { $a.codeAt = $t; $a.code = ConvertTo-SIHeartbeatErrorCode $cls }
            }
        }
        # #1774: run health's lag first; else the job log's (a step longer than 6 hours wrote no run-health row); null only
        # when neither has a row of the last 6 hours
        foreach ($kind in 'lag', 'lagJob') {
            $lag = @(Get-SIHeartbeatRowsOf $Rows $kind)[0]
            if ($lag) { $sec = ConvertTo-SIHeartbeatNumber (Get-SIHeartbeatRowValue $lag 'N'); if ($null -ne $sec) { $acc['logAnalytics'].lag = [long][Math]::Round($sec / 60, [MidpointRounding]::AwayFromZero); break } }
        }
    }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($s in $acc.Keys) {
        $a = $acc[$s]; if (-not $a.seen) { continue }
        $out.Add((New-SIHeartbeatOrdered -Names $c.Fields.Sources -Values @{ source = $s; lastGoodUtc = (ConvertTo-SIHeartbeatUtc $a.good); lastErrorCode = $a.code
            retries24h = $(if ("$Failed".Trim()) { $null } else { [long]$a.retries }); throttled24h = $(if ("$Failed".Trim()) { $null } else { [long]$a.throttled }); lagMin = $a.lag
            # the newest failure time rides along for Warnings (removed before the field goes on the record)
        }))
        $out[$out.Count - 1] | Add-Member -NotePropertyName '_failedAt' -NotePropertyValue $a.codeAt
    }
    if (-not $out.Count) { return }
    $out.ToArray() | Select-Object -First ([int]$c.MaxSources)
}

function ConvertTo-SIHeartbeatSourcesWire {
    <# PURE. Sources without the helper property (the agreed fields only), unrolled. #>
    param([object[]]$Sources)
    @($Sources) | Where-Object { $_ } | ForEach-Object { New-SIHeartbeatOrdered -Names $script:SIHeartbeatFields.Fields.Sources -Values @{ source = $_.source; lastGoodUtc = $_.lastGoodUtc; lastErrorCode = $_.lastErrorCode; retries24h = $_.retries24h; throttled24h = $_.throttled24h; lagMin = $_.lagMin } }
}

function Get-SIHeartbeatDatabase {
    <#
        PURE. Database from the ARM database (-Db: sku.tier, sku.capacity) and its metrics of the last hour (-Metrics: an ARM
        metrics answer, one value per minute, Maximum): tier; dtu (the capacity of a DTU tier -- Basic / Standard / Premium --
        null for vCore); the highest log write percent; the minutes at or above 99 % of any limit read.
        #904: -Space @{ sqlUsedMb; sqlMaxMb } (ConvertFrom-SISqlSpaceValue: the data files' used space, the maximum size) ->
        usedMb / maxSizeMb (null when not read). $null when neither -Db nor a size is known.
    #>
    param($Db, $Metrics, [System.Collections.IDictionary]$Space)
    $used = $null; $max = $null
    if ($Space) {
        if ($Space.Contains('sqlUsedMb')) { $used = ConvertTo-SIHeartbeatInt $Space['sqlUsedMb'] }
        if ($Space.Contains('sqlMaxMb')) { $max = ConvertTo-SIHeartbeatInt $Space['sqlMaxMb']; if ($null -ne $max -and $max -le 0) { $max = $null } }
    }
    if ($null -eq $Db -and $null -eq $used -and $null -eq $max) { return $null }
    $tier = $null; $cap = $null
    if ($null -ne $Db) { try { $tier = [string]$Db.sku.tier; $cap = $Db.sku.capacity } catch { } }
    if (-not ($tier -cmatch '^[A-Za-z][A-Za-z0-9]{0,31}$')) { $tier = $null }
    $dtu = if ($tier -in @('Basic', 'Standard', 'Premium')) { ConvertTo-SIHeartbeatInt $cap } else { $null }
    $peak = $null; $atLimit = $null
    if ($Metrics -and $Metrics.PSObject.Properties['value']) {
        $minutes = @{}
        foreach ($m in @($Metrics.value)) {
            $name = ''; try { $name = [string]$m.name.value } catch { }
            foreach ($ts in @($m.timeseries)) { foreach ($d in @($ts.data)) {
                $v = ConvertTo-SIHeartbeatNumber $d.maximum; if ($null -eq $v) { continue }
                if ($name -eq 'log_write_percent' -and ($null -eq $peak -or $v -gt $peak)) { $peak = $v }
                if ($v -ge $script:SIHeartbeatFields.LimitPct) { $minutes[[string]$d.timeStamp] = 1 }
            } }
        }
        $atLimit = [long][Math]::Min(60, $minutes.Count)
    }
    New-SIHeartbeatOrdered -Names $script:SIHeartbeatFields.Fields.Database -Values @{ tier = $tier; dtu = $dtu; maxSizeMb = $max; usedMb = $used
        peakLogWritePct1h = $(if ($null -ne $peak) { [long][Math]::Min(100, [Math]::Round($peak, [MidpointRounding]::AwayFromZero)) } else { $null }); minutesAtLimit1h = $atLimit }
}

function Get-SIHeartbeatDatabaseStatsSql {
    <#
        #1210 ONE read of the database (catalog views only, no table data): one row Async (bit: AUTO_UPDATE_STATISTICS_ASYNC),
        Total (the statistics counted), Stale (of them, the ones whose changes exceed DatabaseStatsStalePct % of their rows +
        DatabaseStatsStaleRows). WHAT IS COUNTED: every statistic of every user table (not shipped by Microsoft, not of a
        hypothetical index) that HAS been computed (sys.dm_db_stats_properties answers with a time) -- of the tables this
        identity may read (the function answers only for a table whose columns the caller may SELECT; the engine's role reads
        every schema SI writes in bulk). A lock that does not come within 5 seconds = the read fails (the keys are left out).
        3.1.86 -Refreshable (SI_HB_STATS_COUNT_REFRESHABLE, default ON since 3.1.88): Total and Stale count only what SI's refresh can
        refresh -- not the statistic of a columnstore index (type 5 / 6), not an auto-created statistic on a column wider than
        900 bytes or of max length (the procedure's own rules, si-data-schema.sql columnstore-skip / wide-skip) -- and two more
        columns say how many were left out: ExColumnstore, ExWide. Without it: the statement of before, byte for byte.
    #>
    param([switch]$Refreshable)
    $c = $script:SIHeartbeatFields
    $pct = [string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0:0.##}', [double]$c.DatabaseStatsStalePct / 100.0)
    $rows = [int]$c.DatabaseStatsStaleRows
    if ($Refreshable) {
@"
SET NOCOUNT ON;
SET LOCK_TIMEOUT 5000;
SELECT CONVERT(bit, (SELECT d.is_auto_update_stats_async_on FROM sys.databases AS d WHERE d.database_id = DB_ID())) AS Async,
       ISNULL(SUM(CASE WHEN x.Ex = 0 THEN CONVERT(bigint, 1) ELSE 0 END), 0) AS Total,
       ISNULL(SUM(CASE WHEN x.Ex = 0 AND ISNULL(sp.modification_counter, 0) > $pct * ISNULL(sp.rows, 0) + $rows THEN CONVERT(bigint, 1) ELSE 0 END), 0) AS Stale,
       ISNULL(SUM(CASE WHEN x.Ex = 1 THEN CONVERT(bigint, 1) ELSE 0 END), 0) AS ExColumnstore,
       ISNULL(SUM(CASE WHEN x.Ex = 2 THEN CONVERT(bigint, 1) ELSE 0 END), 0) AS ExWide
FROM sys.stats AS s
JOIN sys.tables AS t ON t.object_id = s.object_id AND t.is_ms_shipped = 0
LEFT JOIN sys.indexes AS i ON i.object_id = s.object_id AND i.index_id = s.stats_id AND s.auto_created = 0 AND s.user_created = 0
CROSS APPLY sys.dm_db_stats_properties(s.object_id, s.stats_id) AS sp
CROSS APPLY (SELECT CASE WHEN ISNULL(i.type, 0) IN (5, 6) THEN 1
                         WHEN s.auto_created = 1 AND EXISTS (SELECT 1 FROM sys.stats_columns AS sc
                                                             JOIN sys.columns AS c ON c.object_id = sc.object_id AND c.column_id = sc.column_id
                                                             WHERE sc.object_id = s.object_id AND sc.stats_id = s.stats_id
                                                               AND NOT (c.max_length BETWEEN 1 AND 900)) THEN 2
                         ELSE 0 END AS Ex) AS x
WHERE ISNULL(i.is_hypothetical, 0) = 0 AND sp.last_updated IS NOT NULL;
"@
        return
    }
@"
SET NOCOUNT ON;
SET LOCK_TIMEOUT 5000;
SELECT CONVERT(bit, (SELECT d.is_auto_update_stats_async_on FROM sys.databases AS d WHERE d.database_id = DB_ID())) AS Async,
       COUNT_BIG(*) AS Total,
       ISNULL(SUM(CASE WHEN ISNULL(sp.modification_counter, 0) > $pct * ISNULL(sp.rows, 0) + $rows THEN 1 ELSE 0 END), 0) AS Stale
FROM sys.stats AS s
JOIN sys.tables AS t ON t.object_id = s.object_id AND t.is_ms_shipped = 0
LEFT JOIN sys.indexes AS i ON i.object_id = s.object_id AND i.index_id = s.stats_id
CROSS APPLY sys.dm_db_stats_properties(s.object_id, s.stats_id) AS sp
WHERE ISNULL(i.is_hypothetical, 0) = 0 AND sp.last_updated IS NOT NULL;
"@
}

function Test-SIHeartbeatStatStale {
    <# PURE. #1210 the rule of statsStalePct for ONE statistic: its changes exceed DatabaseStatsStalePct % of its rows +
       DatabaseStatsStaleRows (20 % + 500) -- the same rule as Get-SIHeartbeatDatabaseStatsSql. #>
    param([double]$Rows, [double]$Changes)
    $c = $script:SIHeartbeatFields
    $Changes -gt (([double]$c.DatabaseStatsStalePct / 100.0) * $Rows + [double]$c.DatabaseStatsStaleRows)
}

function ConvertFrom-SIHeartbeatDatabaseStats {
    <# PURE. #1210 the row of Get-SIHeartbeatDatabaseStatsSql -> @{ statsAsync [bool]; statsStalePct [double] 0-100, one
       decimal }, or $null when it is not a whole answer (then the keys are left out). No statistic counted = 0 %. #>
    # 3.1.86 -Refreshable: the row of Get-SIHeartbeatDatabaseStatsSql -Refreshable -- its ExColumnstore / ExWide make statsExcluded
    # (a row without them = not a whole answer: $null). Without it: never statsExcluded.
    # 3.1.88 (agreed with Invardia 2026-12-09, option a): statsExcluded = the WHOLE NUMBER ExColumnstore + ExWide; the split by
    # reason is kept under statsExcludedReasons { columnstore, wide } for the heartbeat's LOG -- Add-SIHeartbeatDatabaseStats
    # never puts that key on the wire.
    param([object[]]$Rows, [switch]$Refreshable)
    $r = @(@($Rows) | Where-Object { $null -ne $_ })[0]
    if ($null -eq $r) { return $null }
    $ex = $null; $exWhy = $null
    if ($Refreshable) {
        $xc = ConvertTo-SIHeartbeatInt (Get-SIHeartbeatRowValue $r 'ExColumnstore'); $xw = ConvertTo-SIHeartbeatInt (Get-SIHeartbeatRowValue $r 'ExWide')
        if ($null -eq $xc -or $null -eq $xw) { return $null }
        $ex = [long]($xc + $xw)
        $exWhy = [ordered]@{ columnstore = [long]$xc; wide = [long]$xw }
    }
    $async = Get-SIHeartbeatRowValue $r 'Async'
    if ($null -eq $async -or $async -is [DBNull]) { return $null }
    $a = $null
    if ($async -is [bool]) { $a = $async } elseif ("$async" -in @('1', 'True', 'true')) { $a = $true } elseif ("$async" -in @('0', 'False', 'false')) { $a = $false }
    if ($null -eq $a) { return $null }
    $total = ConvertTo-SIHeartbeatInt (Get-SIHeartbeatRowValue $r 'Total'); $stale = ConvertTo-SIHeartbeatInt (Get-SIHeartbeatRowValue $r 'Stale')
    if ($null -eq $total -or $null -eq $stale -or $stale -gt $total) { return $null }
    $p = if ($total -eq 0) { 0.0 } else { [double][Math]::Round(100.0 * $stale / $total, 1, [MidpointRounding]::AwayFromZero) }
    $o = [ordered]@{ statsAsync = [bool]$a; statsStalePct = [double]$p }
    if ($null -ne $ex) { $o['statsExcluded'] = $ex; $o['statsExcludedReasons'] = $exWhy }
    $o
}

function Format-SIHeartbeatStatsExcludedLine {
    <# PURE. 3.1.88: the ONE log line that says why statistics are left out of the stale share (the reasons never go on the
       wire) -- '' when ConvertFrom-SIHeartbeatDatabaseStats made no statsExcluded. #>
    param([System.Collections.IDictionary]$Stats)
    if ($null -eq $Stats -or -not $Stats.Contains('statsExcluded') -or $null -eq $Stats['statsExcluded']) { return '' }
    $why = if ($Stats.Contains('statsExcludedReasons')) { $Stats['statsExcludedReasons'] } else { $null }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    if ($null -eq $why) { return ('statistics left out of the stale share: {0}' -f ([long]$Stats['statsExcluded']).ToString('N0', $inv)) }
    'statistics left out of the stale share: {0} (columnstore {1}, wide columns {2})' -f ([long]$Stats['statsExcluded']).ToString('N0', $inv), ([long]$why['columnstore']).ToString('N0', $inv), ([long]$why['wide']).ToString('N0', $inv)
}

function Get-SIHeartbeatStatsRefreshedUtc {
    <# PURE. #1210 the last statistics refresh SI recorded after its writes: the K 'state' row 'StatisticsRefresh' of the
       settings read (its UpdatedAt), ISO-8601 UTC; $null when none is recorded yet. #>
    param([object[]]$Rows)
    $r = @(Get-SIHeartbeatRowsOf $Rows 'state' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Name') -eq [string]$script:SIHeartbeatFields.DatabaseStatsState })[0]
    if ($null -eq $r) { return $null }
    $t = ConvertTo-SIHeartbeatUtc (Get-SIHeartbeatRowValue $r 'T1')
    if ($t) { $t } else { $null }
}

function Get-SIHeartbeatStoredStatsRows {
    <# PURE. #1372 the kept answer of the statistics read (cfg.InstallState 'StatisticsStaleRead' in the settings read: Value =
       {"async":0|1,"total":N,"stale":N}, T1 = when it was read) as the row Get-SIHeartbeatDatabaseStatsSql answers -- or $null
       when there is none, it is not whole, it is DatabaseStatsReadEveryHours old or more, or a statistics refresh was recorded
       after it (the share has moved): then the catalog is read again. #>
    # 3.1.86: -Refreshable (SI_HB_STATS_COUNT_REFRESHABLE) -- only a kept answer read the same way is used (a switch that changed =
    # read again); and the share is read again after ANY recorded refresh (DatabaseStatsRefreshStates: the full pass, the data
    # sync's own refresh -- both record 'StatisticsRefresh' since 3.1.86 -- and a refresh that failed part-way)
    param([object[]]$Rows, [Parameter(Mandatory)][datetime]$NowUtc, [switch]$Refreshable)
    $c = $script:SIHeartbeatFields
    $st = @(Get-SIHeartbeatRowsOf $Rows 'state')
    $kept = @($st | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Name') -eq [string]$c.DatabaseStatsReadState })[0]
    if ($null -eq $kept) { return $null }
    $at = ConvertTo-SIHeartbeatUtc (Get-SIHeartbeatRowValue $kept 'T1')
    if (-not $at) { return $null }
    $sty = [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal'
    $atT = ([datetime]::Parse($at, [Globalization.CultureInfo]::InvariantCulture, $sty))
    if (($NowUtc.ToUniversalTime() - $atT).TotalHours -ge [double]$c.DatabaseStatsReadEveryHours) { return $null }
    foreach ($rs in @($st | Where-Object { @($c.DatabaseStatsRefreshStates) -contains [string](Get-SIHeartbeatRowValue $_ 'Name') })) {
        $ref = ConvertTo-SIHeartbeatUtc (Get-SIHeartbeatRowValue $rs 'T1')
        if ($ref) { $refT = [datetime]::Parse($ref, [Globalization.CultureInfo]::InvariantCulture, $sty); if ($refT -ge $atT) { return $null } }
    }
    try { $j = ConvertFrom-Json ([string](Get-SIHeartbeatRowValue $kept 'Txt')) } catch { return $null }
    if ($null -eq $j -or $null -eq $j.async -or $null -eq $j.total -or $null -eq $j.stale) { return $null }
    $keptRef = [bool]($j.PSObject.Properties['refreshable'] -and [int]$j.refreshable -eq 1)
    if ($keptRef -ne [bool]$Refreshable) { return $null }
    if ($Refreshable) {
        if ($null -eq $j.excs -or $null -eq $j.exwide) { return $null }
        return , @([pscustomobject]@{ Async = [bool]([int]$j.async -eq 1); Total = [long]$j.total; Stale = [long]$j.stale; ExColumnstore = [long]$j.excs; ExWide = [long]$j.exwide })
    }
    , @([pscustomobject]@{ Async = [bool]([int]$j.async -eq 1); Total = [long]$j.total; Stale = [long]$j.stale })
}

function Get-SIHeartbeatStatsKeepSql {
    <# #1372 the ONE statement that keeps the statistics read's answer (cfg.InstallState 'StatisticsStaleRead'): @Value = its
       short JSON. A database without the table: nothing. #>
@'
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    IF EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'StatisticsStaleRead')
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By WHERE Name = N'StatisticsStaleRead';
    ELSE
        INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'StatisticsStaleRead', @Value, NULL, @By);
END
'@
}

function ConvertTo-SIHeartbeatStatsKeepValue {
    <# PURE. #1372 the row of Get-SIHeartbeatDatabaseStatsSql -> the kept JSON, or '' when it is not whole. #>
    param([object[]]$Rows)
    $r = @(@($Rows) | Where-Object { $null -ne $_ })[0]
    if ($null -eq $r) { return '' }
    $a = Get-SIHeartbeatRowValue $r 'Async'; $t = ConvertTo-SIHeartbeatInt (Get-SIHeartbeatRowValue $r 'Total'); $s = ConvertTo-SIHeartbeatInt (Get-SIHeartbeatRowValue $r 'Stale')
    if ($null -eq $a -or $a -is [DBNull] -or $null -eq $t -or $null -eq $s) { return '' }
    $ab = if ($a -is [bool]) { $a } else { "$a" -in @('1', 'True', 'true') }
    # 3.1.86: a row read -Refreshable (ExColumnstore / ExWide) is kept with them and marked "refreshable":1
    if ($null -ne (Get-SIHeartbeatRowValue $r 'ExColumnstore')) {
        $xc = ConvertTo-SIHeartbeatInt (Get-SIHeartbeatRowValue $r 'ExColumnstore'); $xw = ConvertTo-SIHeartbeatInt (Get-SIHeartbeatRowValue $r 'ExWide')
        if ($null -eq $xc -or $null -eq $xw) { return '' }
        return [string]::Format([Globalization.CultureInfo]::InvariantCulture, '{{"async":{0},"total":{1},"stale":{2},"refreshable":1,"excs":{3},"exwide":{4}}}', $(if ($ab) { 1 } else { 0 }), $t, $s, $xc, $xw)
    }
    [string]::Format([Globalization.CultureInfo]::InvariantCulture, '{{"async":{0},"total":{1},"stale":{2}}}', $(if ($ab) { 1 } else { 0 }), $t, $s)
}

function Add-SIHeartbeatDatabaseStats {
    <# PURE. #1210 Database with the three statistics keys after its agreed six: -Stats (ConvertFrom-SIHeartbeatDatabaseStats)
       and -RefreshedUtc. -Stats $null = Database as it is (the read failed: no key added). #>
    param([Parameter(Mandatory)]$Database, [System.Collections.IDictionary]$Stats, [AllowNull()][AllowEmptyString()][string]$RefreshedUtc)
    if ($null -eq $Stats) { return $Database }
    $o = [ordered]@{}
    foreach ($n in @($script:SIHeartbeatFields.Fields.Database)) { $o[$n] = $Database.$n }
    $o['statsAsync'] = [bool]$Stats['statsAsync']
    $o['statsStalePct'] = [double]$Stats['statsStalePct']
    $o['statsRefreshedUtc'] = $(if ($RefreshedUtc) { $RefreshedUtc } else { $null })
    # 3.1.86: statsExcluded right after, only when the switch made it (SI_HB_STATS_COUNT_REFRESHABLE); 3.1.88: the whole
    # number only -- statsExcludedReasons is for the log and never sent
    if ($Stats.Contains('statsExcluded') -and $null -ne $Stats['statsExcluded']) { $o[[string]$script:SIHeartbeatFields.DatabaseStatsExcludedField] = [long]$Stats['statsExcluded'] }
    [pscustomobject]$o
}

function Get-SIHeartbeatDatabaseLoadSql {
    <#
        #1306 ONE read of the database's load (ONE result set, a K per row): K 'table' = one of the DatabaseLoadTables largest
        tables of SI's own schemas (DatabaseLoadSchemas -- never a table someone else made) by reserved space (Name, N1 rows, N2 reserved MB -- sys.dm_db_partition_stats); K 'query' = one of the
        DatabaseLoadQueries query hashes with the most logical reads in the last DatabaseLoadHours hours (Hash, N1 executions,
        N2 total duration ms, N3 total logical reads -- Query Store when it is on, else the plan cache of THIS database);
        K 'denied' = a part that could not be read (Name = 'tables' | 'queries', N1 = the SQL error number). The query TEXT is
        never selected (it can carry customer values): only sys.query_store_query.query_hash / sys.dm_exec_query_stats.
        query_hash. A lock that does not come within 5 seconds = that part is denied. Reads only; no product table.
    #>
    $c = $script:SIHeartbeatFields
    $nt = [int]$c.DatabaseLoadTables; $nq = [int]$c.DatabaseLoadQueries; $h = [int]$c.DatabaseLoadHours
    # SI's own schemas only (DatabaseLoadSchemas, constants -- each also refused unless it is a plain lower-case name)
    $schemas = (@($c.DatabaseLoadSchemas) | ForEach-Object {
        if ("$_" -notmatch '^[a-z][a-z0-9_]{0,63}$') { throw "not a schema name: $_" }
        "N'$_'" }) -join ', '
@"
SET NOCOUNT ON;
SET LOCK_TIMEOUT 5000;
DECLARE @r TABLE (K nvarchar(10) NOT NULL, Name nvarchar(300) NULL, Hash varchar(18) NULL, N1 bigint NULL, N2 bigint NULL, N3 bigint NULL);
BEGIN TRY
    INSERT @r (K, Name, N1, N2)
    SELECT TOP ($nt) N'table', s.name + N'.' + t.name,
           SUM(CASE WHEN ps.index_id IN (0, 1) THEN ps.row_count ELSE 0 END),
           SUM(ps.reserved_page_count) * 8 / 1024
    FROM sys.dm_db_partition_stats AS ps
    JOIN sys.tables AS t ON t.object_id = ps.object_id AND t.is_ms_shipped = 0
    JOIN sys.schemas AS s ON s.schema_id = t.schema_id AND s.name IN ($schemas)
    GROUP BY s.name, t.name
    ORDER BY SUM(ps.reserved_page_count) DESC, s.name, t.name;
END TRY
BEGIN CATCH
    INSERT @r (K, Name, N1) VALUES (N'denied', N'tables', ERROR_NUMBER());
END CATCH;
BEGIN TRY
    IF EXISTS (SELECT 1 FROM sys.database_query_store_options WHERE actual_state IN (1, 2))
        INSERT @r (K, Hash, N1, N2, N3)
        SELECT TOP ($nq) N'query', CONVERT(varchar(18), q.query_hash, 1),
               SUM(rs.count_executions),
               CONVERT(bigint, SUM(rs.avg_duration * rs.count_executions) / 1000.0),
               CONVERT(bigint, SUM(rs.avg_logical_io_reads * rs.count_executions))
        FROM sys.query_store_runtime_stats AS rs
        JOIN sys.query_store_runtime_stats_interval AS i ON i.runtime_stats_interval_id = rs.runtime_stats_interval_id
        JOIN sys.query_store_plan AS p ON p.plan_id = rs.plan_id
        JOIN sys.query_store_query AS q ON q.query_id = p.query_id
        WHERE i.end_time > DATEADD(hour, -$h, SYSDATETIMEOFFSET())
        GROUP BY q.query_hash
        ORDER BY SUM(rs.avg_logical_io_reads * rs.count_executions) DESC, q.query_hash;
    ELSE
        INSERT @r (K, Hash, N1, N2, N3)
        SELECT TOP ($nq) N'query', CONVERT(varchar(18), qs.query_hash, 1),
               SUM(qs.execution_count), SUM(qs.total_elapsed_time) / 1000, SUM(qs.total_logical_reads)
        FROM sys.dm_exec_query_stats AS qs
        CROSS APPLY (SELECT CONVERT(int, pa.value) AS DbId FROM sys.dm_exec_plan_attributes(qs.plan_handle) AS pa WHERE pa.attribute = N'dbid') AS d
        WHERE d.DbId = DB_ID() AND qs.last_execution_time > DATEADD(hour, -$h, GETDATE())
        GROUP BY qs.query_hash
        ORDER BY SUM(qs.total_logical_reads) DESC, qs.query_hash;
END TRY
BEGIN CATCH
    INSERT @r (K, Name, N1) VALUES (N'denied', N'queries', ERROR_NUMBER());
END CATCH;
SELECT K, Name, Hash, N1, N2, N3 FROM @r;
"@
}

function ConvertFrom-SIHeartbeatDatabaseLoad {
    <#
        PURE. #1306 the rows of Get-SIHeartbeatDatabaseLoadSql -> @{ Tables (the wire entries, or $null = not read); Queries
        (the same); Denied (the parts not read, 'tables (error 300)' ...) }. An empty part that WAS read is an empty array
        (a database with no plan of the last day says so) -- never mistaken for "not read". A row that is not whole is dropped
        on its own. Only the hash of a query is kept: no column of the read carries text but the table name.
    #>
    param([object[]]$Rows)
    $c = $script:SIHeartbeatFields
    $rows = @(@($Rows) | Where-Object { $null -ne $_ })
    $tables = New-Object System.Collections.Generic.List[object]; $queries = New-Object System.Collections.Generic.List[object]
    $denied = New-Object System.Collections.Generic.List[string]; $seenT = @{}; $seenQ = @{}
    $tablesDenied = $false; $queriesDenied = $false; $whole = $true
    foreach ($r in $rows) {
        $k = [string](Get-SIHeartbeatRowValue $r 'K')
        # a row without a known kind = the answer is not whole: nothing of it is sent (never a part that looks read)
        if ($k -notin @('denied', 'table', 'query')) { $tablesDenied = $true; $queriesDenied = $true; $whole = $false; continue }
        switch ($k) {
            'denied' {
                $part = [string](Get-SIHeartbeatRowValue $r 'Name'); $num = ConvertTo-SIHeartbeatInt (Get-SIHeartbeatRowValue $r 'N1')
                if ($part -eq 'tables') { $tablesDenied = $true } elseif ($part -eq 'queries') { $queriesDenied = $true } else { continue }
                $denied.Add(('{0} (SQL error {1})' -f $part, $(if ($null -ne $num) { $num } else { '?' })))
            }
            'table' {
                $n = [string](Get-SIHeartbeatRowValue $r 'Name')
                $rc = ConvertTo-SIHeartbeatInt (Get-SIHeartbeatRowValue $r 'N1'); $mb = ConvertTo-SIHeartbeatInt (Get-SIHeartbeatRowValue $r 'N2')
                if (-not ($n -cmatch '^[A-Za-z_][A-Za-z0-9_]{0,127}\.[A-Za-z_][A-Za-z0-9_]{0,127}$') -or $null -eq $rc -or $null -eq $mb -or $seenT.ContainsKey($n)) { continue }
                $seenT[$n] = 1
                if ($tables.Count -lt [int]$c.DatabaseLoadTables) { $tables.Add((New-SIHeartbeatOrdered -Names $c.DatabaseLoadTableFields -Values @{ name = $n; rows = $rc; reservedMb = $mb })) }
            }
            'query' {
                $hv = ([string](Get-SIHeartbeatRowValue $r 'Hash')).Trim()
                if ($hv -match '^0[xX][0-9A-Fa-f]{16}$') { $hv = '0x' + $hv.Substring(2).ToUpperInvariant() } else { continue }
                $ex = ConvertTo-SIHeartbeatInt (Get-SIHeartbeatRowValue $r 'N1'); $du = ConvertTo-SIHeartbeatInt (Get-SIHeartbeatRowValue $r 'N2'); $lr = ConvertTo-SIHeartbeatInt (Get-SIHeartbeatRowValue $r 'N3')
                if ($null -eq $ex -or $null -eq $du -or $null -eq $lr -or $seenQ.ContainsKey($hv)) { continue }
                $seenQ[$hv] = 1
                if ($queries.Count -lt [int]$c.DatabaseLoadQueries) { $queries.Add((New-SIHeartbeatOrdered -Names $c.DatabaseLoadQueryFields -Values @{ queryHash = $hv; executions = $ex; durationMs = $du; logicalReads = $lr })) }
            }
        }
    }
    # plain statements (a $( ) around an array would unroll it -- an empty part must stay an empty ARRAY, not $null)
    $out = [pscustomobject]@{ Tables = $null; Queries = $null; Denied = $denied.ToArray(); Whole = $whole }
    if (-not $tablesDenied) { $out.Tables = [object[]]$tables.ToArray() }
    if (-not $queriesDenied) { $out.Queries = [object[]]$queries.ToArray() }
    $out
}

function Add-SIHeartbeatDatabaseLoad {
    <# PURE. #1306 Database with tables / topQueries24h after its keys so far (the six, and the statistics keys when there):
       each only when -Load read it (Tables / Queries not $null). -Load $null = Database as it is. #>
    param([Parameter(Mandatory)]$Database, $Load)
    if ($null -eq $Load -or ($null -eq $Load.Tables -and $null -eq $Load.Queries)) { return $Database }
    $o = [ordered]@{}
    foreach ($p in @($Database.PSObject.Properties)) { if ($p.Name -notin @($script:SIHeartbeatFields.DatabaseLoadFields)) { $o[$p.Name] = $p.Value } }
    if ($null -ne $Load.Tables) { $o['tables'] = [object[]]@($Load.Tables) }
    if ($null -ne $Load.Queries) { $o['topQueries24h'] = [object[]]@($Load.Queries) }
    [pscustomobject]$o
}

function Get-SIHeartbeatPausedIndexSql {
    <# 3.1.85 ONE catalog read of the resumable index builds (ONE result set): T 'schema.table', I the index, S PAUSED / RUNNING,
       P percent done, SinceUtc (UTC: a paused one since its last pause, a running one since it started), Over (1 = a RUNNING build
       never paused, running longer than DatabasePausedRunningMinutes). Where the view does not exist: no rows. Read only.
       (OVER is a reserved word of T-SQL: the column is always written [Over].) #>
    $m = [int]$script:SIHeartbeatFields.DatabasePausedRunningMinutes
@"
SET NOCOUNT ON;
DECLARE @b TABLE (T nvarchar(300) NOT NULL, I nvarchar(300) NOT NULL, S nvarchar(60) NOT NULL, P float NOT NULL, SinceUtc datetime2(0) NULL, [Over] int NOT NULL);
IF OBJECT_ID(N'sys.index_resumable_operations') IS NOT NULL
  INSERT @b (T, I, S, P, SinceUtc, [Over]) EXEC (N'SELECT OBJECT_SCHEMA_NAME(r.object_id) COLLATE DATABASE_DEFAULT + N''.'' + OBJECT_NAME(r.object_id) COLLATE DATABASE_DEFAULT, r.name COLLATE DATABASE_DEFAULT, r.state_desc COLLATE DATABASE_DEFAULT, CONVERT(float, ISNULL(r.percent_complete, 0)), DATEADD(MINUTE, DATEDIFF(MINUTE, SYSDATETIME(), SYSUTCDATETIME()), CASE WHEN r.state_desc = N''PAUSED'' THEN ISNULL(r.last_pause_time, r.start_time) ELSE r.start_time END), CASE WHEN r.state_desc = N''RUNNING'' AND r.last_pause_time IS NULL AND DATEDIFF(MINUTE, r.start_time, SYSDATETIME()) > $m THEN 1 ELSE 0 END FROM sys.index_resumable_operations AS r WHERE OBJECT_SCHEMA_NAME(r.object_id) IS NOT NULL');
-- #1777 the partition move's own rebuild (its marker sidata.PartitionMove '(inplace)'; read only where this identity may read it)
DECLARE @mk nvarchar(1000) = NULL;
IF OBJECT_ID(N'sidata.PartitionMove', N'U') IS NOT NULL AND HAS_PERMS_BY_NAME(N'sidata.PartitionMove', N'OBJECT', N'SELECT') = 1
  SELECT TOP (1) @mk = Note FROM sidata.PartitionMove WHERE TableName = N'(inplace)';
SELECT T, I, S, P, SinceUtc, [Over], CASE WHEN T = N'sidata.Finding' AND I = @mk THEN 1 ELSE 0 END AS Own FROM @b;
"@
}

function ConvertFrom-SIHeartbeatPausedIndex {
    <# PURE. 3.1.85 the rows of Get-SIHeartbeatPausedIndexSql -> Database.pausedIndexOps { count, oldestPausedSinceUtc, table,
       index, percent }: every PAUSED build and every RUNNING one marked Over; the OLDEST (SinceUtc; none known = last) named,
       its percent to one decimal; count 0 = the other four null. #>
    param([object[]]$Rows = @())
    $hits = @(@($Rows) | Where-Object { $null -ne $_ } | Where-Object {
        $s = ([string](Get-SIHeartbeatRowValue $_ 'S')).Trim().ToUpperInvariant()
        $s -eq 'PAUSED' -or ($s -eq 'RUNNING' -and [string](Get-SIHeartbeatRowValue $_ 'Over') -in @('1', 'True', 'true'))
    })
    $o = [ordered]@{ count = [long]$hits.Count; oldestPausedSinceUtc = $null; table = $null; index = $null; percent = $null }
    if ($hits.Count) {
        $first = @($hits | Sort-Object @{ Expression = { $v = Get-SIHeartbeatRowValue $_ 'SinceUtc'; if ($null -eq $v -or $v -is [DBNull]) { [datetime]::MaxValue } else { [datetime]$v } } })[0]
        $o.oldestPausedSinceUtc = ConvertTo-SIHeartbeatUtc (Get-SIHeartbeatRowValue $first 'SinceUtc')
        if (-not $o.oldestPausedSinceUtc) { $o.oldestPausedSinceUtc = $null }
        $t = ([string](Get-SIHeartbeatRowValue $first 'T')).Trim(); $i = ([string](Get-SIHeartbeatRowValue $first 'I')).Trim()
        $o.table = $(if ($t) { $t } else { $null }); $o.index = $(if ($i) { $i } else { $null })
        $p = Get-SIHeartbeatRowValue $first 'P'
        $o.percent = $(if ($null -eq $p -or $p -is [DBNull]) { $null } else { [double][Math]::Round([Math]::Min(100.0, [Math]::Max(0.0, [double]$p)), 1, [MidpointRounding]::AwayFromZero) })
        # #1777 the partition move's own rebuild says so (LAST key); any other build: no reason
        if ([string](Get-SIHeartbeatRowValue $first 'Own') -in @('1', 'True', 'true')) { $o[[string]$script:SIHeartbeatFields.DatabasePausedReasonField] = [string]$script:SIHeartbeatFields.DatabasePausedReasonMove }
    }
    [pscustomobject]$o
}

function Get-SIHeartbeatStatsFailed {
    <# PURE. 3.1.85 Database.statsRefreshFailed { count24h, lastUtc } from the settings read's K 'state' row DatabaseStatsFailState
       (Value = {"at":["<ISO UTC>", ...],"last":"<ISO UTC>"}, SI-DataStatistics.ps1): the failures of the last 24 hours before
       -NowUtc and the newest one ever kept. No row = { 0, null }; a value that is not whole = $null (the key is left out). #>
    param([object[]]$Rows, [Parameter(Mandatory)][datetime]$NowUtc)
    $r = @(Get-SIHeartbeatRowsOf $Rows 'state' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Name') -eq [string]$script:SIHeartbeatFields.DatabaseStatsFailState })[0]
    if ($null -eq $r) { return [pscustomobject][ordered]@{ count24h = [long]0; lastUtc = $null } }
    try { $j = ConvertFrom-Json ([string](Get-SIHeartbeatRowValue $r 'Txt')) } catch { return $null }
    if ($null -eq $j) { return $null }
    $from = $NowUtc.ToUniversalTime().AddHours(-24)
    $sty = [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal'; $inv = [Globalization.CultureInfo]::InvariantCulture
    $n = 0L; $last = $null
    foreach ($a in @($j.at)) {
        $t = [datetime]::MinValue
        if ($a -is [datetime]) { $t = ([datetime]$a).ToUniversalTime() } elseif (-not [datetime]::TryParse([string]$a, $inv, $sty, [ref]$t)) { continue }
        if ($t -ge $from -and $t -le $NowUtc.ToUniversalTime().AddMinutes(5)) { $n++ }
        if ($null -eq $last -or $t -gt $last) { $last = $t }
    }
    if ($j.PSObject.Properties['last'] -and $j.last) {
        $t = [datetime]::MinValue
        if ($j.last -is [datetime]) { $t = ([datetime]$j.last).ToUniversalTime() } elseif (-not [datetime]::TryParse([string]$j.last, $inv, $sty, [ref]$t)) { $t = $null }
        if ($t -and ($null -eq $last -or $t -gt $last)) { $last = $t }
    }
    [pscustomobject][ordered]@{ count24h = [long]$n; lastUtc = $(if ($last) { $last.ToString('yyyy-MM-ddTHH:mm:ssZ', $inv) } else { $null }) }
}

function Add-SIHeartbeatDatabaseHealth {
    <# PURE. 3.1.85 Database with pausedIndexOps / statsRefreshFailed as its LAST keys, each only when given (not $null). #>
    param([Parameter(Mandatory)]$Database, $Paused, $StatsFailed)
    if ($null -eq $Paused -and $null -eq $StatsFailed) { return $Database }
    $o = [ordered]@{}
    foreach ($p in @($Database.PSObject.Properties)) { if ($p.Name -notin @($script:SIHeartbeatFields.DatabaseHealthFields)) { $o[$p.Name] = $p.Value } }
    if ($null -ne $Paused) { $o['pausedIndexOps'] = $Paused }
    if ($null -ne $StatsFailed) { $o['statsRefreshFailed'] = $StatsFailed }
    [pscustomobject]$o
}

function Get-SIHeartbeatUpdate {
    <#
        PURE. Update from the cfg rows (cfg.InstallState 'UpdateState', the compact state the updater writes) and what this
        job knows: installed = the release this job runs (-Installed); available = the version of the updater's last code
        manifest; lastUpdaterRunUtc = its last check; lastUpdaterResult: failed (an error at the install, or the manifest
        was refused / the roll did not reach it), succeeded (the manifest's update is applied), nothing-to-do (current,
        held, deferred, off, and #1493: Invardia answered 5xx / could not be reached -- the next run asks again);
        nextUpdateUtc = the next tick of the updater's timer (-UpdaterCron).
    #>
    param([object[]]$Rows, [AllowEmptyString()][string]$Installed, [AllowEmptyString()][string]$UpdaterCron, [Parameter(Mandatory)][datetime]$NowUtc)
    $v = @{}; $rsrc = ''
    $vre = '^[0-9][0-9A-Za-z.+-]{0,63}$'
    if ("$Installed".Trim() -cmatch $vre) { $v.installed = "$Installed".Trim() }
    $row = @(Get-SIHeartbeatRowsOf $Rows 'state' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Name') -eq 'UpdateState' })[0]
    if ($row) {
        $o = $null; try { $o = [string](Get-SIHeartbeatRowValue $row 'Txt') | ConvertFrom-Json -ErrorAction Stop } catch { $o = $null }
        if ($o) {
            if ($o.PSObject.Properties['ringSource'] -and @($script:SIHeartbeatFields.UpdateRingSourceValues) -ccontains "$($o.ringSource)") { $rsrc = "$($o.ringSource)" }
            if ($o.PSObject.Properties['lastCheckUtc']) { $v.lastUpdaterRunUtc = ConvertTo-SIHeartbeatUtc $o.lastCheckUtc }
            $code = if ($o.PSObject.Properties['code']) { $o.code } else { $null }
            $err = if ($o.PSObject.Properties['error']) { "$($o.error)".Trim() } else { '' }
            if ($code) {
                if ("$($code.version)".Trim() -cmatch $vre) { $v.available = "$($code.version)".Trim() }
                $act = "$($code.action)".Trim().ToLowerInvariant()
                $seq = ConvertTo-SIHeartbeatCount $code.sequence; $app = $code.applied
                $v.lastUpdaterResult = switch ($act) {
                    'update' { if ($null -ne $seq -and $null -ne $app -and [long]$app -ge [long]$seq) { 'succeeded' } else { 'failed' } }
                    # #1493 (Invardia 2026-11-28, closed contract): 'network' = an Invardia 5xx / network error on the manifest --
                    # nothing changed at the install, the next run asks again: nothing-to-do (the reason stays in SI's state)
                    { $_ -in @('current', 'none', 'off', 'hold', 'held', 'deferred', 'waiting', 'network') } { 'nothing-to-do' }
                    { $_ -in @('refused', 'error', 'unauthorized', 'forbidden', 'notfound', 'invalid') } { 'failed' }
                    default { $null }
                }
                # #1735: the release IS installed and only a later step of its update did not finish (code.unfinished): not a failed
                # update -- the reason goes beside it (Get-SIHeartbeatUpdateReason)
                $unfinished = $v.lastUpdaterResult -eq 'succeeded' -and $code.PSObject.Properties['unfinished'] -and "$($code.unfinished)".Trim()
                if ($err -and $v.lastUpdaterResult -ne 'failed' -and -not $unfinished) { $v.lastUpdaterResult = 'failed' }
            } elseif ($err) { $v.lastUpdaterResult = 'failed' }
            # FLEET-STATUS-1 (Invardia 2026-11-27): an update is being installed NOW (the updater's mark, written BEFORE its
            # roll swaps the jobs) -- the result is not known yet: lastUpdaterResult null (Invardia's contract has no "in
            # progress" value), never the previous run's; lastUpdaterRunUtc = when it began. A mark older than
            # UpdateInProgressMaxHours was never cleared: that update died part-way -- failed.
            # the mark is its start time ("updating":"<iso>"); an object { since } is read too
            $upd = if ($o.PSObject.Properties['updating']) { $o.updating } else { $null }
            $since = if ($null -eq $upd) { $null } elseif ($upd -is [string] -or $upd -is [datetime]) { ConvertTo-SIHeartbeatTime $upd } elseif ($upd.PSObject.Properties['since']) { ConvertTo-SIHeartbeatTime $upd.since } else { $null }
            if ($null -ne $since) {
                $v.lastUpdaterRunUtc = ConvertTo-SIHeartbeatUtc $since
                $v.lastUpdaterResult = if (($NowUtc.ToUniversalTime() - $since).TotalHours -lt [double]$script:SIHeartbeatFields.UpdateInProgressMaxHours) { $null } else { 'failed' }
            }
        }
    }
    if ("$UpdaterCron".Trim()) { $v.nextUpdateUtc = ConvertTo-SIHeartbeatUtc (Get-SIHeartbeatCronNext -Cron $UpdaterCron -NowUtc $NowUtc) }
    if (-not $v.Count) { return $null }
    $out = New-SIHeartbeatOrdered -Names $script:SIHeartbeatFields.Fields.Update -Values $v
    # RING-AUTHORITY-1 4(d): ringSource after the agreed five, only when the updater recorded 'record' or 'own'
    if ($rsrc -and $script:SIHeartbeatFields.UpdateSendRingSource) { $out | Add-Member -NotePropertyName $script:SIHeartbeatFields.UpdateRingSourceField -NotePropertyValue $rsrc }
    $out
}

function Get-SIHeartbeatUpdateSignal {
    <#
        PURE. framework 8.18: Update.signal = { raisedAt, startedUtc } -- the "Update now" mark this install's updater was
        started on, from cfg.InstallState 'UpdateSignal' (the signal and the head call write it alike). $null when there is no
        row, it does not parse, no start is recorded (result other than starting / started: not-newer, waiting, start-failed),
        or the mark is older than UpdateSignalHours (or more than 5 minutes ahead of this clock).
    #>
    param([object[]]$Rows, [Parameter(Mandatory)][datetime]$NowUtc)
    $c = $script:SIHeartbeatFields
    $row = @(Get-SIHeartbeatRowsOf $Rows 'state' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Name') -eq 'UpdateSignal' })[0]
    if (-not $row) { return $null }
    $o = $null; try { $o = [string](Get-SIHeartbeatRowValue $row 'Txt') | ConvertFrom-Json -ErrorAction Stop } catch { return $null }
    if (-not $o -or -not $o.PSObject.Properties['raisedAt'] -or -not $o.PSObject.Properties['startedUtc']) { return $null }
    if (-not $o.PSObject.Properties['result'] -or @('starting', 'started') -notcontains [string]$o.result) { return $null }
    $r = ConvertTo-SIHeartbeatUtc $o.raisedAt; $s = ConvertTo-SIHeartbeatUtc $o.startedUtc
    if (-not $r -or -not $s) { return $null }
    $rd = [datetime]::Parse($r, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)
    $now = $NowUtc.ToUniversalTime()
    if ($rd -lt $now.AddHours(-[double]$c.UpdateSignalHours) -or $rd -gt $now.AddMinutes(5)) { return $null }
    [pscustomobject][ordered]@{ raisedAt = $r; startedUtc = $s }
}

function Add-SIHeartbeatUpdateSignal {
    <# PURE. framework 8.18: Update with signal after its agreed five (-Signal: Get-SIHeartbeatUpdateSignal). No signal = Update
       as it is (the key is left out, never sent empty). #>
    param([Parameter(Mandatory)]$Update, $Signal)
    if ($null -eq $Signal) { return $Update }
    $o = [ordered]@{}
    foreach ($n in @($script:SIHeartbeatFields.Fields.Update)) { $o[$n] = $Update.$n }
    if ($Update.PSObject.Properties[$script:SIHeartbeatFields.UpdateRingSourceField]) { $o[$script:SIHeartbeatFields.UpdateRingSourceField] = $Update.($script:SIHeartbeatFields.UpdateRingSourceField) }
    $o[$script:SIHeartbeatFields.UpdateSignalField] = $Signal
    [pscustomobject]$o
}

function Add-SIHeartbeatUpdateRunningImages {
    <# PURE. framework SEC-LANE-1: Update with runningImages after its agreed five -- and after signal when Update carries it
       (-Images: Get-SIRunningImages). No image = Update as it is (the key is left out, never sent empty). #>
    param([Parameter(Mandatory)]$Update, [object[]]$Images = @())
    $imgs = @(@($Images) | Where-Object { $null -ne $_ })
    if (-not $imgs.Count) { return $Update }
    $o = [ordered]@{}
    foreach ($n in @($script:SIHeartbeatFields.Fields.Update)) { $o[$n] = $Update.$n }
    if ($Update.PSObject.Properties[$script:SIHeartbeatFields.UpdateRingSourceField]) { $o[$script:SIHeartbeatFields.UpdateRingSourceField] = $Update.($script:SIHeartbeatFields.UpdateRingSourceField) }
    if ($Update.PSObject.Properties[$script:SIHeartbeatFields.UpdateSignalField]) { $o[$script:SIHeartbeatFields.UpdateSignalField] = $Update.($script:SIHeartbeatFields.UpdateSignalField) }
    $o[$script:SIHeartbeatFields.UpdateRunningImagesField] = [object[]]$imgs
    [pscustomobject]$o
}

function ConvertTo-SIHeartbeatImageUpdate {
    <#
        PURE. 3.1.94: Invardia's six Update keys from the state tags of the job caj-si-image-update (-Job, ARM shape): the phase,
        the last result, the base set's sequence, the error and the warning (plain text, at most 200 characters), and the tool's
        version. A tag that is missing, empty or outside the contract's list is left out -- never replaced. $null = nothing known.
        The warning is put together as the tool's own heartbeat does: an own execution without a start time, a mark it ignored, the
        build pool, and a way back that could not check every resource.
    #>
    param([AllowNull()]$Job)
    $c = $script:SIHeartbeatFields
    $t = if ($Job -and $Job.PSObject.Properties['tags']) { $Job.tags } else { $null }
    if (-not $t) { return $null }
    $tag = { param($n) if ($t.PSObject.Properties[$n]) { ([string]$t.$n).Trim() } else { '' } }
    $txt = { param($v) $s = ([regex]::Replace("$v", '[\x00-\x1f<>]+', ' ') -replace '\s+', ' ').Trim(); if ($s.Length -gt 200) { $s.Substring(0, 200).Trim() } else { $s } }
    $o = [ordered]@{}
    $ph = & $tag 'invardia-iu-phase'; if (@($c.UpdateImageUpdatePhases) -ccontains $ph) { $o.imageUpdatePhase = $ph }
    $rs = & $tag 'invardia-iu-result'; if (@($c.UpdateImageUpdateResults) -ccontains $rs) { $o.imageUpdateResult = $rs }
    $sq = 0; if ([int]::TryParse((& $tag 'invardia-iu-seq'), [ref]$sq) -and $sq -gt 0) { $o.imageUpdateSequence = $sq }
    $er = & $txt (& $tag 'invardia-iu-error'); if ($er) { $o.imageUpdateError = $er }
    $tv = & $tag 'invardia-iu-tool'; if ($tv -cmatch '^\d+\.\d+\.\d+$') { $o.imageUpdateTool = $tv }
    $us = if ($t.PSObject.Properties['invardia-iu-updstale'] -and $t.'invardia-iu-updstale' -is [datetime]) { $t.'invardia-iu-updstale'.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { & $tag 'invardia-iu-updstale' }; if ($us) { $us = 'updater marker stale since {0}, ignored' -f $us }
    $wa = & $txt (@((& $tag 'invardia-iu-warning'), (& $tag 'invardia-iu-stuck'), $us, (& $tag 'invardia-iu-poolwarn'), (& $tag 'invardia-iu-rbwarn'), (& $tag 'invardia-iu-basewarn'), (& $tag 'invardia-iu-prunewarn'), (& $tag 'invardia-iu-selfwarn') | Where-Object { $_ }) -join ' | '); if ($wa) { $o.imageUpdateWarning = $wa }
    if (-not $o.Count) { return $null }
    [pscustomobject]$o
}

function Get-SIHeartbeatImageUpdateNotMade {
    <#
        PURE. The job caj-si-image-update is not at this install yet: why, as Update.imageUpdateWarning -- no phase, no result, no
        ticket. From the updater's record cfg.InstallState 'ImageUpdateJob' { state, why } (SI-UpdaterImageUpdate.ps1), made to fit the
        contract: one line, no control character, no < or >, at most 200 characters. $null = nothing recorded, or not 'not-ready'.
        The caller asks only when the jobs were read and this one is not among them.
    #>
    param([AllowNull()][object[]]$Rows)
    $row = @(Get-SIHeartbeatRowsOf $Rows 'state' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Name') -eq 'ImageUpdateJob' })[0]
    if (-not $row) { return $null }
    $o = $null; try { $o = [string](Get-SIHeartbeatRowValue $row 'Txt') | ConvertFrom-Json -ErrorAction Stop } catch { return $null }
    if ($null -eq $o -or -not $o.PSObject.Properties['state'] -or "$($o.state)" -cne 'not-ready') { return $null }
    $w = if ($o.PSObject.Properties['why']) { "$($o.why)" } else { '' }
    # (what happens next is left out: the name of the right that is still held must fit)
    $w = (($w -replace '^the image update job \S+: ', '') -replace ' -- checked again at the next update$', '') -replace '; the job is made once that right is gone', ''
    $t = ([regex]::Replace(('not at this install yet: {0}' -f $(if ($w.Trim()) { $w } else { 'the reason was not recorded' })), '[\p{C}\p{Zl}\p{Zp}<>]+', ' ') -replace '\s+', ' ').Trim()
    if ($t.Length -gt 200) { $t = $t.Substring(0, 197).Trim() + '...' }
    [pscustomobject]@{ imageUpdateWarning = $t }
}

function Add-SIHeartbeatUpdateImageUpdate {
    <# PURE. 3.1.94: Update with the image-update keys of -Values after runningImages and BEFORE imagePrune and revisions, in the contract's order. #>
    param([Parameter(Mandatory)]$Update, [AllowNull()]$Values)
    if ($null -eq $Values) { return $Update }
    $c = $script:SIHeartbeatFields
    $late = @($c.UpdateImagePruneField, $c.UpdateRevisionsField)
    $o = [ordered]@{}
    foreach ($pp in @($Update.PSObject.Properties)) { if ($pp.Name -notin $late -and $pp.Name -notin @($c.UpdateImageUpdateFields)) { $o[$pp.Name] = $pp.Value } }
    foreach ($n in @($c.UpdateImageUpdateFields)) { if ($Values.PSObject.Properties[$n]) { $o[$n] = $Values.$n } }
    foreach ($n in $late) { if ($Update.PSObject.Properties[$n]) { $o[$n] = $Update.$n } }
    [pscustomobject]$o
}

function Get-SIHeartbeatImagePrune {
    <#
        PURE. #1424: Update.imagePrune from cfg.InstallState 'ImagePrune' -- the record the updater's clean-up step writes
        (container\updater\_shared\SI-UpdaterImagePrune.ps1 ConvertTo-SIUpdaterImagePruneValue): { at, done, deleted, v, left
        { repo: n }, r { repo: [before, kept, children, deleted, left, failed] }, why }. An older record carries only at / done /
        deleted / left (then a repository sends only its left). Returns { done, deleted, atUtc, version, repos[<= 20] { repo,
        before, kept, children, deleted, left, failed } } with ONLY the known values (a negative count = not read back = left
        out); $null when there is no record, it does not parse, or nothing in it is known. Over 20 repositories: the ones with a
        failed delete or images left first. A repository name that is not one is left out.
    #>
    param([object[]]$Rows, [System.Collections.Generic.List[string]]$LeftOut)
    $c = $script:SIHeartbeatFields
    $row = @(Get-SIHeartbeatRowsOf $Rows 'state' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Name') -eq 'ImagePrune' })[0]
    if (-not $row) { return $null }
    $o = $null; try { $o = [string](Get-SIHeartbeatRowValue $row 'Txt') | ConvertFrom-Json -ErrorAction Stop } catch { return $null }
    if ($null -eq $o -or $o -is [string] -or $o -is [array]) { return $null }
    $p = { param($n) if ($o.PSObject.Properties[$n]) { $o.$n } else { $null } }
    $v = @{}
    $done = & $p 'done'; if ($done -is [bool]) { $v.done = $done }
    $v.deleted = ConvertTo-SIHeartbeatInt (& $p 'deleted')
    $v.atUtc = ConvertTo-SIHeartbeatUtc (& $p 'at')
    $ver = "$(& $p 'v')".Trim(); if ($ver -cmatch '^[0-9A-Za-z.+-]{1,50}$') { $v.version = $ver }
    $repos = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    $full = & $p 'r'; $left = & $p 'left'
    $isFull = [bool]($full -and -not ($full -is [string]) -and -not ($full -is [array]))
    $src = if ($isFull) { $full } elseif ($left -and -not ($left -is [string]) -and -not ($left -is [array])) { $left } else { $null }
    if ($null -ne $src) {
        foreach ($pp in @($src.PSObject.Properties)) {
            $name = "$($pp.Name)".Trim().ToLowerInvariant()
            if (-not ($name -cmatch '^[a-z0-9][a-z0-9._/-]{0,79}$') -or $seen.ContainsKey($name)) { continue }
            $seen[$name] = 1
            $vals = @{ repo = $name }
            if ($isFull) {
                $a = @($pp.Value); $i = 0
                foreach ($n in @($c.UpdateImagePruneRepoFields | Select-Object -Skip 1)) { if ($i -lt $a.Count) { $vals[$n] = ConvertTo-SIHeartbeatInt $a[$i] }; $i++ }
            } else { $vals.left = ConvertTo-SIHeartbeatInt $pp.Value }
            $repos.Add((New-SIHeartbeatKnown -Names $c.UpdateImagePruneRepoFields -Values $vals))
        }
    }
    if ($repos.Count -gt [int]$c.MaxImagePruneRepos) {
        $idx = @(0..($repos.Count - 1) | Sort-Object -Property @{ Expression = { $r = $repos[$_]; if ($r.failed -gt 0) { 0 } elseif ($r.left -gt 0) { 1 } else { 2 } } }, @{ Expression = { $_ } } |
                 Select-Object -First ([int]$c.MaxImagePruneRepos) | Sort-Object)
        $kept = New-Object System.Collections.Generic.List[object]; foreach ($i in $idx) { $kept.Add($repos[$i]) }
        if ($null -ne $LeftOut) { for ($i = 0; $i -lt $repos.Count; $i++) { if ($idx -notcontains $i) { $LeftOut.Add([string]$repos[$i].repo) } } }
        $repos = $kept
    }
    if ($repos.Count) { $v.repos = 'x' }
    $out = New-SIHeartbeatKnown -Names $c.UpdateImagePruneFields -Values $v
    if (-not @($out.PSObject.Properties).Count) { return $null }
    # set here: a one-entry list stays an array
    if ($repos.Count) { $out.repos = [object[]]$repos.ToArray() }
    $out
}

function Add-SIHeartbeatUpdateImagePrune {
    <# PURE. #1424: Update with imagePrune after its agreed five, signal and runningImages, and BEFORE revisions (the last key). #>
    param([Parameter(Mandatory)]$Update, [Parameter(Mandatory)]$ImagePrune)
    $c = $script:SIHeartbeatFields
    $o = [ordered]@{}
    foreach ($pp in @($Update.PSObject.Properties)) { if ($pp.Name -notin @($c.UpdateImagePruneField, $c.UpdateRevisionsField)) { $o[$pp.Name] = $pp.Value } }
    $o[$c.UpdateImagePruneField] = $ImagePrune
    if ($Update.PSObject.Properties[$c.UpdateRevisionsField]) { $o[$c.UpdateRevisionsField] = $Update.($c.UpdateRevisionsField) }
    [pscustomobject]$o
}

function ConvertTo-SIHeartbeatRevisions {
    <#
        PURE. SI #1414: Update.revisions from what ARM shows -- -Apps (container apps, ARM shape) and -RevisionsByApp (app name ->
        its revisions, ARM shape) -- over the INTERNET-FACING apps only (ingress external): { single, activeRevisions, apps,
        readUtc }. single = each of them in Single revision mode with all traffic (100 %, no label) on its latest revision (an
        app read without a traffic list sends everything to its latest); activeRevisions = the highest count of active revisions
        on any one of them; apps = how many were read. An app whose revisions are not in -RevisionsByApp THROWS (never a guess).
    #>
    param([object[]]$Apps = @(), [hashtable]$RevisionsByApp = @{}, [Parameter(Mandatory)][datetime]$NowUtc)
    $get = { param($o, [string[]]$path) $x = $o; foreach ($p in $path) { if ($null -eq $x) { return $null }; $pp = $x.PSObject.Properties[$p]; if (-not $pp) { return $null }; $x = $pp.Value }; $x }
    $single = $true; $max = 0; $n = 0
    foreach ($a in @($Apps | Where-Object { $_ })) {
        $ing = & $get $a @('properties', 'configuration', 'ingress')
        if ($null -eq $ing -or "$(& $get $ing @('external'))" -notmatch '^(?i)true$') { continue }
        $name = [string]$a.name
        if (-not $RevisionsByApp.ContainsKey($name)) { throw ('the revisions of {0} were not read' -f $name) }
        $n++
        $active = @(@($RevisionsByApp[$name]) | Where-Object { $_ -and "$(& $get $_ @('properties', 'active'))" -match '^(?i)true$' }).Count
        if ($active -gt $max) { $max = $active }
        $mode = [string](& $get $a @('properties', 'configuration', 'activeRevisionsMode')); if (-not $mode) { $mode = 'Single' }
        $latest = [string](& $get $a @('properties', 'latestRevisionName'))
        $traffic = @(& $get $ing @('traffic') | Where-Object { $null -ne $_ })
        $w = 0; $labels = 0
        if (-not $traffic.Count) { $w = 100 }
        foreach ($t in $traffic) {
            if ("$(& $get $t @('label'))".Trim()) { $labels++ }
            $tn = [string](& $get $t @('revisionName'))
            if ("$(& $get $t @('latestRevision'))" -match '^(?i)true$' -or ($tn -and $tn -eq $latest)) { $w += [int](0 + (& $get $t @('weight'))) }
        }
        if ($mode -ne 'Single' -or $labels -gt 0 -or $w -lt 100) { $single = $false }
    }
    [pscustomobject][ordered]@{ single = [bool]$single; activeRevisions = [int]$max; apps = [int]$n
                                readUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
}

function Get-SIHeartbeatRevisions {
    <# SI #1414: Update.revisions read LIVE through -Arm { param($Path) } for -Scope: ONE list of the container apps, ONE revision
       list per internet-facing app (nextLink followed). Any read that fails THROWS -- the caller leaves the key out. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)]$Scope, [Parameter(Mandatory)][datetime]$NowUtc)
    $c = $script:SIHeartbeatFields
    $rgPath = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/containerApps' -f $Scope.Sub, $Scope.Rg
    $list = {
        param([string]$path)
        $items = New-Object System.Collections.Generic.List[object]; $next = $path; $i = 0
        while ($next -and $i -lt 20) {
            $i++; $page = & $Arm $next
            if ($null -eq $page -or -not $page.PSObject.Properties['value']) { throw ('{0} could not be read' -f ($path -replace '\?.*$', '')) }
            foreach ($x in @($page.value)) { if ($null -ne $x) { $items.Add($x) } }
            $next = if ($page.PSObject.Properties['nextLink'] -and "$($page.nextLink)".Trim()) { [string]$page.nextLink } else { '' }
        }
        $items.ToArray()
    }
    $apps = @(& $list ('{0}?api-version={1}' -f $rgPath, $c.ArmJobsApi))
    $byApp = @{}
    foreach ($a in $apps) {
        if (-not $a -or "$($a.properties.configuration.ingress.external)" -notmatch '^(?i)true$') { continue }
        $byApp[[string]$a.name] = @(& $list ('{0}/{1}/revisions?api-version={2}' -f $rgPath, [string]$a.name, $c.ArmJobsApi))
    }
    ConvertTo-SIHeartbeatRevisions -Apps $apps -RevisionsByApp $byApp -NowUtc $NowUtc
}

function Add-SIHeartbeatUpdateRevisions {
    <# PURE. SI #1414: Update with revisions as its LAST key (after signal and runningImages when Update carries them). #>
    param([Parameter(Mandatory)]$Update, [Parameter(Mandatory)]$Revisions)
    $o = [ordered]@{}
    foreach ($pp in @($Update.PSObject.Properties)) { if ($pp.Name -ne $script:SIHeartbeatFields.UpdateRevisionsField) { $o[$pp.Name] = $pp.Value } }
    $o[$script:SIHeartbeatFields.UpdateRevisionsField] = $Revisions
    [pscustomobject]$o
}

function Get-SIHeartbeatUpdateWait {
    <#
        PURE. #1728: the update that waits for a pipeline run, from the updater's own record (cfg.InstallState 'UpdateState' waits) and
        the run records. $null = no update waits (or it is being installed now). @{ Since; RunId; EndedUtc; Going; Overdue }:
          Going    a run is going now (RunId = that run): the update waits as it should;
          EndedUtc when the newest run that ended since the update began to wait ended (RunId = that run);
          Overdue  the update waited for a run, none is going, and that end is more than UpdateWaitsEndedMinutes ago -- counted from
                   the END of the run, never from when the wait began. A hand-over within a few minutes is never overdue.
    #>
    param([AllowNull()][object[]]$Rows, [Parameter(Mandatory)][datetime]$NowUtc)
    $row = @(Get-SIHeartbeatRowsOf $Rows 'state' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Name') -eq 'UpdateState' })[0]
    $o = $null; if ($row) { try { $o = [string](Get-SIHeartbeatRowValue $row 'Txt') | ConvertFrom-Json -ErrorAction Stop } catch { $o = $null } }
    if (-not $o -or -not $o.PSObject.Properties['waits'] -or -not $o.waits -or -not $o.waits.PSObject.Properties['since']) { return $null }
    if ($o.PSObject.Properties['updating'] -and $o.updating) { return $null }
    $since = ConvertTo-SIHeartbeatTime $o.waits.since
    if ($null -eq $since) { return $null }
    $kind = if ($o.waits.PSObject.Properties['kind']) { "$($o.waits.kind)" } else { '' }
    $w = [pscustomobject]@{ Since = $since; RunId = ''; EndedUtc = $null; Going = $false; Overdue = $false }
    $runs = @(Get-SIHeartbeatRowsOf $Rows 'run')
    $going = @($runs | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'S') -in @('Running', 'Starting') -and $null -eq (Test-SIHeartbeatRunKilled -State ([string](Get-SIHeartbeatRowValue $_ 'S')) -BeatUtc (Get-SIHeartbeatRowValue $_ 'T3') -NowUtc $NowUtc) })
    if ($going.Count) { $w.Going = $true; $w.RunId = [string](Get-SIHeartbeatRowValue $going[0] 'Name'); return $w }
    $ended = @($runs | Where-Object { $e = ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $_ 'T2'); $null -ne $e -and $e -ge $since } | Sort-Object { ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $_ 'T2') } -Descending)
    if ($ended.Count) {
        $w.RunId = [string](Get-SIHeartbeatRowValue $ended[0] 'Name'); $w.EndedUtc = ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $ended[0] 'T2')
        $w.Overdue = $kind -ne 'store' -and ($NowUtc.ToUniversalTime() - $w.EndedUtc).TotalMinutes -gt [double]$script:SIHeartbeatFields.UpdateWaitsEndedMinutes
    }
    $w
}

function Get-SIHeartbeatUpdateReason {
    <#
        PURE. #1728 / #1735: why the last update is not simply done, in plain words for Update.lastResultReason (at most 200
        characters), '' = nothing to say: it waits (since when, for which run; that run has ended and the update has not started),
        or the release is installed and a later step did not finish.
    #>
    param([AllowNull()][object[]]$Rows, [Parameter(Mandatory)][datetime]$NowUtc)
    $f = { param($d) ([datetime]$d).ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) + ' UTC' }
    $t = ''
    $w = Get-SIHeartbeatUpdateWait -Rows $Rows -NowUtc $NowUtc
    if ($w) {
        $run = if ("$($w.RunId)" -cmatch '^[A-Za-z0-9._:-]{1,64}$') { 'pipeline run ' + $w.RunId } else { 'the pipeline run' }
        $t = if ($w.Going) { 'the update waits since {0} for {1}' -f (& $f $w.Since), $run }
             elseif ($w.EndedUtc) { 'the update waits since {0}; {1} ended {2}, the update has not started yet' -f (& $f $w.Since), $run, (& $f $w.EndedUtc) }
             else { 'the update waits since {0} until no pipeline run is going' -f (& $f $w.Since) }
    } else {
        $row = @(Get-SIHeartbeatRowsOf $Rows 'state' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Name') -eq 'UpdateState' })[0]
        $o = $null; if ($row) { try { $o = [string](Get-SIHeartbeatRowValue $row 'Txt') | ConvertFrom-Json -ErrorAction Stop } catch { $o = $null } }
        $u = if ($o -and $o.PSObject.Properties['code'] -and $o.code -and $o.code.PSObject.Properties['unfinished']) { "$($o.code.unfinished)".Trim() } else { '' }
        # ('+unchecked': that run never checked that only the new version answers -- said, never left to look fine)
        if ($u -cmatch '^([a-z][a-z0-9-]{0,31})(\+unchecked)?$') {
            $t = if ($Matches[2]) { 'the release is installed; the step {0} did not finish; it was not checked that only the new version answers -- the next update run checks it' -f $Matches[1] }
                 else { 'the release is installed; the step {0} did not finish and is tried again by the next update' -f $Matches[1] }
        }
    }
    if ($t.Length -gt 200) { $t.Substring(0, 197) + '...' } else { $t }
}

function Get-SIHeartbeatUpdateHold {
    <#
        PURE. #1722: are this install's updates held, and by what? @{ hold; lastResultReason } -- in this order the first that holds:
          * the customer's block (the setting SI_Updater_Block names engine-image: the images come from the customer's own
            pipeline)  -> "held by the customer's block: ..." (no release at all, a security release neither);
          * the last release the updater found is on hold (a manual step, a minimum version, ...) -> "held release: ...";
          * the updates switch is off (the setting SI_InvardiaUpdate_Enabled; not stored = on)
            -> hold FALSE with "updates switched off: ..." (and whether a security release is installed all the same).
        None = hold false, no reason. DATA-SI3-B011: both come from the database settings rows only, never from the updater job's
        variables; -Updater is accepted and not read. No rows (the database was not read) = $null: never a "not held" that was not read.
    #>
    param([AllowNull()][object[]]$Rows, [AllowNull()]$Updater)
    if ($null -eq $Rows) { return $null }
    $b = @($script:SIHeartbeatFields.UpdateHoldReasons)
    $txt = { param($t) $s = ([regex]::Replace("$t", '[\p{C}\p{Zl}\p{Zp}<>]+', ' ') -replace '\s+', ' ' -replace '(?i)\bdied\b', 'ended').Trim(); if ($s.Length -gt 200) { $s.Substring(0, 197).Trim() + '...' } else { $s } }   # (Invardia reads the word "died" in this key in a special way)
    $held = { param($t) [pscustomobject][ordered]@{ hold = $true; lastResultReason = (& $txt $t) } }
    $bset = @(Get-SIHeartbeatRowsOf $Rows 'setting' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Name') -eq 'SI_Updater_Block' })[0]
    $btxt = if ($bset) { [string](Get-SIHeartbeatRowValue $bset 'Txt') } else { '' }
    $bval = $btxt; try { if ($btxt.Trim()) { $bj = $btxt | ConvertFrom-Json -ErrorAction Stop; $bval = (@($bj) | ForEach-Object { "$_" }) -join ',' } } catch { $bval = $btxt }
    $blk = @("$bval" -split '[,\s]+' | ForEach-Object { $_.Trim().Trim('"').Trim() } | Where-Object { $_ })   # components only ('engine-image', space or comma separated)
    if ($blk -contains 'engine-image') { return (& $held ($b[0] + 'engine-image (SI_Updater_Block) -- the images come from the customer''s own pipeline, no release is installed here, a security release neither')) }
    # the updates switch: the Settings page only (not stored = on)
    $set = @(Get-SIHeartbeatRowsOf $Rows 'setting' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Name') -eq 'SI_InvardiaUpdate_Enabled' })[0]
    $v = if ($set) { [string](Get-SIHeartbeatRowValue $set 'Txt') } else { '' }
    $off = $v.Trim().Trim('"').Trim() -match '^(?i)(false|off|no|0)$'
    $passes = (Get-Command -Name Test-SIProSecurityPassesSwitch -ErrorAction SilentlyContinue) -and (Test-SIProSecurityPassesSwitch)
    # nothing is asked or installed while updates are off, so an earlier hold of a release says nothing any more (and is never cleared)
    if ($off -and -not $passes) { return [pscustomobject][ordered]@{ hold = $false; lastResultReason = ($b[1] + 'no release is installed, a security release neither') } }
    $row = @(Get-SIHeartbeatRowsOf $Rows 'state' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Name') -eq 'UpdateState' })[0]
    $o = $null; if ($row) { try { $o = [string](Get-SIHeartbeatRowValue $row 'Txt') | ConvertFrom-Json -ErrorAction Stop } catch { $o = $null } }
    $h = if ($o -and $o.PSObject.Properties['code'] -and $o.code -and $o.code.PSObject.Properties['hold']) { "$($o.code.hold)".Trim() } else { '' }
    # (a block that was taken away since the updater's last run is no hold any more)
    if ($h -and $h -notlike 'BLOCK: *') { return (& $held ($b[2] + ($h -replace '^HELD:\s*', ''))) }
    # #1722 (framework UPDATE-1.6 (g)): said plainly what the install waits for -- only rings 2 and 3 carry the security mark, so an install
    # on ring 0 or 1 waits for nothing
    if ($off) {
        $ringNow = if ($o -and $o.PSObject.Properties['code'] -and $o.code -and $o.code.PSObject.Properties['ring'] -and "$($o.code.ring)" -match '^[0-3]$') { [int]"$($o.code.ring)" } else { -1 }
        $what = if ($ringNow -in 0, 1) { "nothing is installed: on ring $ringNow no release is marked as a security release, and feature releases are not installed until updates are on" }
                else { 'it waits only for a security release from Invardia; feature releases are not installed until updates are on' }
        return [pscustomobject][ordered]@{ hold = $false; lastResultReason = (& $txt ($b[1] + $what)) }
    }
    [pscustomobject][ordered]@{ hold = $false }
}

function Get-SIHeartbeatRunningImages {
    <#
        framework SEC-LANE-1: the images the install runs NOW (engine\_shared\SI-ImageOnlyRelease.ps1): ONE list of the jobs and
        ONE of the container apps of -Scope through -Arm { param($Path) }; each image's digest (its pin, else the registry's
        manifest of its tag) and .NET runtime through -ImageReader (default New-SIRegistryImageReader over this job's REST client --
        a registry that refuses the read leaves digest / dotnet null). Returns the entries, @() when ARM could not be read.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)]$Scope, [Parameter(Mandatory)][datetime]$NowUtc, $ImageReader)
    $c = $script:SIHeartbeatFields
    $rgPath = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App' -f $Scope.Sub, $Scope.Rg
    $jobs = @(Invoke-SIHeartbeatArmList -Arm $Arm -Path ('{0}/jobs?api-version={1}' -f $rgPath, $c.ArmJobsApi))
    $apps = @(); try { $apps = @(Invoke-SIHeartbeatArmList -Arm $Arm -Path ('{0}/containerApps?api-version={1}' -f $rgPath, $c.ArmJobsApi)) } catch { $apps = @() }
    $comp = @(Get-SIRunningImageComponents -Jobs $jobs -Apps $apps)
    if (-not $comp.Count) { return @() }
    if (-not $ImageReader -and (Get-Command -Name Invoke-SIAzRestHttp -ErrorAction SilentlyContinue) -and (Get-Command -Name Get-SIAzureToken -ErrorAction SilentlyContinue)) {
        $ImageReader = New-SIRegistryImageReader -ArmToken { [string](Get-SIAzureToken -Audience Arm) } -Http {
            param([string]$Method, [string]$Uri, [hashtable]$Headers, $Body)
            $h = @{}; $ct = ''
            if ($Headers) { foreach ($k in @($Headers.Keys)) { if ("$k" -ieq 'Content-Type') { $ct = [string]$Headers[$k] } else { $h[[string]$k] = $Headers[$k] } } }
            $r = Invoke-SIAzRestHttp -Method $Method -Uri $Uri -Headers $h -Body $Body -ContentType $ct -TimeoutSec 20
            [pscustomobject]@{ Status = [int]$r.StatusCode; Body = [string]$r.Content; Headers = $r.Headers } }
    }
    @(Get-SIRunningImages -Components $comp -ImageReader $ImageReader -NowUtc $NowUtc)
}

function ConvertTo-SIHeartbeatMailRestriction {
    <# PURE. cfg.InstallState 'MailRestriction' (state) / an attestation -> verified | not-verified | failed, or $null. #>
    param([AllowNull()][AllowEmptyString()][string]$Json, [AllowNull()][AllowEmptyString()][string]$Attestation)
    $st = ''
    if ("$Json".Trim()) { try { $st = [string]($Json | ConvertFrom-Json -ErrorAction Stop).state } catch { $st = '' } }
    switch ($st) {
        { $_ -in @('verified', 'legacy-policy') } { return 'verified' }
        'unverified' { if ("$Attestation".Trim()) { return 'verified' }; return 'not-verified' }
        { $_ -in @('unrestricted', 'not-granted', 'error') } { return 'failed' }
    }
    if ("$Attestation".Trim()) { return 'verified' }
    $null
}

function Get-SIHeartbeatMail {
    <#
        PURE. Mail from the cfg rows: mailJob present / missing (-ArmJobs: the job list; $null = not read -> unknown when
        MailJobSendUnknown is on, else null);
        lastSentUtc = the newest mail handed over by ANY SecurityInsight mail -- cfg.InstallState 'MailLastSent' (written by
        the one transport, Send-SIMail, for every mail: close-loop, Risk Analysis, guard, management summary, exemption,
        ...) or the newest sent mail of the two outboxes, whichever is newer; lastFailedUtc = the newest failed send --
        cfg.InstallState 'MailLastFailed' or the end of a FAILED mail step in the runs read, whichever is newer;
        lastErrorCode = the class of the newest failure (that failed send, or the newest unsent outbox mail's error);
        restriction from cfg.InstallState 'MailRestriction' (+ an Exchange administrator's attestation); queued = mails
        waiting to go out (sign-in mails only for a day -- older ones are never sent). $null when nothing is known.
        #1568: + sender / mode / drift (Get-SIHeartbeatMailOneSender) from -Sender (the one sender) and -ModeSetting (SI_Mail_Mode).
    #>
    param([object[]]$Rows, [AllowNull()][object[]]$ArmJobs, [AllowNull()][AllowEmptyString()][string]$Sender, [AllowNull()][AllowEmptyString()][string]$ModeSetting)
    $c = $script:SIHeartbeatFields
    $v = @{}
    if ($null -ne $ArmJobs) { $v.mailJob = $(if (@($ArmJobs | Where-Object { $_ -and $_.Name -eq $c.MailJob }).Count) { 'present' } else { 'missing' }) }
    $stateRow = { param($n) @(Get-SIHeartbeatRowsOf $Rows 'state' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Name') -eq $n })[0] }
    $state = { param($n) $r = & $stateRow $n; if ($r) { [string](Get-SIHeartbeatRowValue $r 'Txt') } else { '' } }
    # the send record of the one transport: { utc, mode[, error] }; its time = utc, else the row's UpdatedAt
    $record = {
        param($n)
        $r = & $stateRow $n; if (-not $r) { return $null }
        $o = $null; try { $o = [string](Get-SIHeartbeatRowValue $r 'Txt') | ConvertFrom-Json -ErrorAction Stop } catch { $o = $null }
        $t = $null; if ($o -and $o.PSObject.Properties['utc']) { $t = ConvertTo-SIHeartbeatTime $o.utc }
        if ($null -eq $t) { $t = ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $r 'T1') }
        if ($null -eq $t) { return $null }
        [pscustomobject]@{ Time = $t; Error = $(if ($o -and $o.PSObject.Properties['error']) { [string]$o.error } else { '' }) }
    }
    $sentTimes = New-Object System.Collections.Generic.List[datetime]
    # failures: @{ Time; Code; Failed (counts for lastFailedUtc -- an outbox row's time is when it was queued, so it only names the code) }
    $fails = New-Object System.Collections.Generic.List[object]
    $mail = @(Get-SIHeartbeatRowsOf $Rows 'mail')
    if ($mail.Count) {
        foreach ($m in $mail) { $t = ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $m 'T1'); if ($null -ne $t) { $sentTimes.Add($t) } }
        $q = 0L; foreach ($m in $mail) { $n = ConvertTo-SIHeartbeatCount (Get-SIHeartbeatRowValue $m 'N1'); if ($null -ne $n) { $q += $n } }; $v.queued = $q
        foreach ($m in @($mail | Where-Object { "$(Get-SIHeartbeatRowValue $_ 'Txt')".Trim() })) {
            $fails.Add([pscustomobject]@{ Time = (ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $m 'T2')); Failed = $false
                                          Code = (ConvertTo-SIHeartbeatErrorCode (Get-SIErrorClass -Message ([string](Get-SIHeartbeatRowValue $m 'Txt')))) })
        }
    }
    $ls = & $record 'MailLastSent'; if ($ls) { $sentTimes.Add($ls.Time) }
    $lf = & $record 'MailLastFailed'
    if ($lf) { $fails.Add([pscustomobject]@{ Time = $lf.Time; Failed = $true; Code = $(if ($lf.Error.Trim()) { ConvertTo-SIHeartbeatErrorCode (Get-SIErrorClass -Message $lf.Error) } else { $null }) }) }
    foreach ($f in @(Get-SIHeartbeatRowsOf $Rows 'step' | Where-Object { (ConvertTo-SIHeartbeatJobName (Get-SIHeartbeatRowValue $_ 'Name')) -eq 'close-loop-mail' -and (ConvertTo-SIHeartbeatJobResult ([string](Get-SIHeartbeatRowValue $_ 'S'))) -eq 'failed' })) {
        $t = ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $f 'T2'); if ($null -eq $t) { $t = ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $f 'T1') }
        if ($null -ne $t) { $fails.Add([pscustomobject]@{ Time = $t; Failed = $true; Code = (ConvertTo-SIHeartbeatErrorCode ([string](Get-SIHeartbeatRowValue $f 'Txt2'))) }) }
    }
    if ($sentTimes.Count) { $v.lastSentUtc = ConvertTo-SIHeartbeatUtc (@($sentTimes | Sort-Object -Descending)[0]) }
    $failedOnes = @($fails | Where-Object { $_.Failed } | Sort-Object { $_.Time } -Descending)
    if ($failedOnes.Count) { $v.lastFailedUtc = ConvertTo-SIHeartbeatUtc $failedOnes[0].Time }
    # the newest failure that names a class (an outbox row without a time counts as the oldest)
    $coded = @($fails | Where-Object { $_.Code } | Sort-Object { if ($null -eq $_.Time) { [datetime]::MinValue } else { $_.Time } } -Descending)
    if ($coded.Count) { $v.lastErrorCode = $coded[0].Code }
    $rs = ConvertTo-SIHeartbeatMailRestriction -Json (& $state 'MailRestriction') -Attestation (& $state 'MailRestrictionAttestation')
    if ($rs) { $v.restriction = $rs }
    if (-not $v.Count) { return $null }
    # mailJob is REQUIRED too: a list of jobs that could not be read must not take what is known about the mail with it
    if (-not $v.ContainsKey('mailJob') -and $c.MailJobSendUnknown) { $v.mailJob = $c.MailJobUnknown }
    # restriction is REQUIRED by Invardia's validator (verified | not-verified | failed): a null / missing one drops the whole
    # Mail field there (live 2026-10-17: Detail.Dropped = Mail.restriction). Unknown = not verified.
    if (-not $v.ContainsKey('restriction') -or -not "$($v.restriction)".Trim()) { $v.restriction = 'not-verified' }
    $o = New-SIHeartbeatOrdered -Names $c.Fields.Mail -Values $v
    # #1568 (framework ONE-SENDER-1 D): sender / mode / drift after the six, each only when known
    $one = Get-SIHeartbeatMailOneSender -Sender $Sender -ModeSetting $ModeSetting -LastSentJson $(if (& $stateRow 'MailLastSent') { & $state 'MailLastSent' } else { '' }) -RestrictionJson (& $state 'MailRestriction')
    foreach ($k in @($c.MailOneSenderFields)) { if ($one.Contains($k)) { $o | Add-Member -NotePropertyName $k -NotePropertyValue $one[$k] } }
    $o
}

function Get-SIHeartbeatMailOneSender {
    <#
        PURE (#1568, framework ONE-SENDER-1 D + A1; the same three keys PIM sends, PIM-Uplink.ps1). Returns an ordered
        dictionary with the KNOWN ones of:
          sender  the install's ONE sender -- -Sender (SI_Mail_From, the one key; Resolve-SIHeartbeatMailSender), when it is a
                  mail address
          mode    graph (SI_Mail_Mode sharedMailbox) | smtp -- the setting, else the mode the newest send recorded
          drift   true = the newest send (cfg.InstallState 'MailLastSent' .from, recorded by the one transport since 3.1.83) went
                  out from ANOTHER address than the sender, or the send right was last checked on another mailbox
                  (cfg.InstallState 'MailRestriction' .mailbox, graph only); false = what could be compared is the sender;
                  left out when nothing could be compared (no sender, or no record names an address)
        Addresses are compared case-insensitively. Never a recipient, never a user name.
    #>
    param([AllowNull()][AllowEmptyString()][string]$Sender, [AllowNull()][AllowEmptyString()][string]$ModeSetting,
          [AllowNull()][AllowEmptyString()][string]$LastSentJson, [AllowNull()][AllowEmptyString()][string]$RestrictionJson)
    $c = $script:SIHeartbeatFields
    $o = [ordered]@{}
    $s = "$Sender".Trim()
    if ($s -cmatch $c.MailSenderPattern) { $o.sender = $s } else { $s = '' }
    $rec = $null; if ("$LastSentJson".Trim()) { try { $rec = $LastSentJson | ConvertFrom-Json -ErrorAction Stop } catch { $rec = $null } }
    $toMode = { param($m) switch -Regex ("$m".Trim()) { '^(?i)sharedMailbox$|^(?i)graph$' { 'graph' } '^(?i)smtp$' { 'smtp' } default { '' } } }
    $mode = & $toMode $ModeSetting
    if (-not $mode -and $rec -and $rec.PSObject.Properties['mode']) { $mode = & $toMode $rec.mode }
    if ($mode) { $o.mode = $mode }
    if ($s) {
        $seen = New-Object System.Collections.Generic.List[string]
        if ($rec -and $rec.PSObject.Properties['from'] -and "$($rec.from)".Trim()) { $seen.Add("$($rec.from)".Trim()) }
        if ($mode -ne 'smtp' -and "$RestrictionJson".Trim()) {
            try { $r = $RestrictionJson | ConvertFrom-Json -ErrorAction Stop; if ($r.PSObject.Properties['mailbox'] -and "$($r.mailbox)".Trim()) { $seen.Add("$($r.mailbox)".Trim()) } } catch { }
        }
        if ($seen.Count) { $o.drift = [bool](@($seen | Where-Object { $_ -ine $s }).Count) }
    }
    $o
}

function Resolve-SIHeartbeatMailSender {
    <#
        PURE (#1568). The install's one sender as the mail transport resolves it (Get-SIMailSettings, SI-MailTransport.ps1):
        SI_Mail_From, else -- SMTP only -- the legacy SMTPFrom / MailFrom, until the one-time move (ONE-SENDER-1 A) has filled
        SI_Mail_From. 3.1.83 review: never SMTPUser (a sign-in name, often a person's: personal data, not a sender), and
        with -Mode sharedMailbox / graph ONLY SI_Mail_From (the Graph sender is that mailbox; a legacy SMTP From is not it).
        -Globals (tests) else the job's $global: values. '' = none.
    #>
    param([System.Collections.IDictionary]$Globals, [AllowNull()][AllowEmptyString()][string]$Mode = '')
    $names = if ("$Mode".Trim() -match '^(?i)(sharedMailbox|graph)$') { @('SI_Mail_From') } else { @('SI_Mail_From', 'SMTPFrom', 'MailFrom') }
    foreach ($n in $names) {
        $v = if ($Globals) { $Globals[$n] } else { Get-Variable -Name $n -Scope Global -ValueOnly -ErrorAction SilentlyContinue }
        if ("$v".Trim()) { return "$v".Trim() }
    }
    ''
}

function Get-SIHeartbeatLinkedFindingsHours {
    <#
        PURE. #1492 (review B) how old the linked-findings record (cfg.InstallState 'LinkedFindings', written once per data sync)
        may be and still be read -- relative to THIS install's own cadence, so a defect that stays is never let go between two
        records at an install whose runs take a day or more: max(LinkedFindingsRecordHours, 2 x the newest ENDED pipeline run's
        length + the time between the two newest runs' starts), over the cfg rows the heartbeat already read (K 'run': T1 start,
        T2 end). Fewer than one ended run: the floor; one run only: 2 x its length.
    #>
    param([object[]]$Rows)
    $floor = [double]$script:SIHeartbeatFields.LinkedFindingsRecordHours
    $runs = @(Get-SIHeartbeatRowsOf $Rows 'run' | ForEach-Object {
            [pscustomobject]@{ S = (ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $_ 'T1')); E = (ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $_ 'T2')) } } |
              Where-Object { $null -ne $_.S } | Sort-Object S -Descending)
    $ended = @($runs | Where-Object { $null -ne $_.E -and $_.E -ge $_.S })
    if (-not $ended.Count) { return $floor }
    $len = ($ended[0].E - $ended[0].S).TotalHours
    $gap = 0.0
    if ($runs.Count -ge 2) { $gap = [math]::Max(0.0, ($runs[0].S - $runs[1].S).TotalHours) }
    [math]::Max($floor, (2 * $len) + $gap)
}

function Get-SIHeartbeatLongRun {
    <#
        PURE. si-flow-1203 over the cfg rows the heartbeat already read (Get-SIHeartbeatFieldsCfgSql: K 'run' -- Txt = its
        FromStep --, 'runscope' -- S = its Scope, absent on an older schema --, 'step'): Get-SIPipelineLongRun for the
        NEWEST run against the usual lengths of the other runs read. Nothing when the newest run is not Running.
    #>
    param([object[]]$Rows, [Parameter(Mandatory)][datetime]$NowUtc)
    $scopeOf = @{}
    foreach ($x in @(Get-SIHeartbeatRowsOf $Rows 'runscope')) { $scopeOf[[string](Get-SIHeartbeatRowValue $x 'Name')] = [string](Get-SIHeartbeatRowValue $x 'S') }
    $runs = @(Get-SIHeartbeatRowsOf $Rows 'run' | ForEach-Object {
        $id = [string](Get-SIHeartbeatRowValue $_ 'Name')
        [pscustomobject]@{ FlowRunId = $id; State = [string](Get-SIHeartbeatRowValue $_ 'S'); FromStep = [string](Get-SIHeartbeatRowValue $_ 'Txt')
                           Scope = $(if ($scopeOf.ContainsKey($id)) { $scopeOf[$id] } else { '' })
                           StartedUtc = (ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $_ 'T1')); EndedUtc = (ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $_ 'T2')) } } |
              Sort-Object StartedUtc -Descending)
    if (-not $runs.Count -or $runs[0].State -ne 'Running') { return }
    $steps = @(Get-SIHeartbeatRowsOf $Rows 'step' | ForEach-Object {
        [pscustomobject]@{ FlowRunId = [string](Get-SIHeartbeatRowValue $_ 'Txt'); Job = [string](Get-SIHeartbeatRowValue $_ 'Name'); State = [string](Get-SIHeartbeatRowValue $_ 'S')
                           Order = (Get-SIHeartbeatRowValue $_ 'N1'); StartedUtc = (ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $_ 'T1')); EndedUtc = (ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $_ 'T2')) } })
    $top = $runs[0]
    $usual = Get-SIPipelineUsualMinutes -Runs $runs -Steps $steps -ExcludeRunId $top.FlowRunId
    Get-SIPipelineLongRun -Run $top -Steps @($steps | Where-Object { $_.FlowRunId -eq $top.FlowRunId }) -Usual $usual -NowUtc $NowUtc
}

function Get-SIHeartbeatStalledSteps {
    <#
        PURE. si-flow-1204 over the cfg rows the heartbeat already read: the running steps of the NEWEST run (K 'prog': Name =
        the job, T1 = its start, T2 = its newest sign of progress since then -- cfg.StepProgress / cfg.StepPhaseTime --, N1 = its
        order, N2 = 1 when the runner's log check found no sign of progress) against the last run's time of each job (K 'step'
        of the OTHER runs read). Get-SIPipelineStalledSteps (SI-JobFlow.ps1) decides. Nothing when the newest run is not Running.
    #>
    param([object[]]$Rows, [Parameter(Mandatory)][datetime]$NowUtc)
    $runs = @(Get-SIHeartbeatRowsOf $Rows 'run' | Sort-Object { ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $_ 'T1') } -Descending)
    if (-not $runs.Count -or [string](Get-SIHeartbeatRowValue $runs[0] 'S') -ne 'Running') { return }
    $top = [string](Get-SIHeartbeatRowValue $runs[0] 'Name')
    $other = @(Get-SIHeartbeatRowsOf $Rows 'step' | ForEach-Object {
        [pscustomobject]@{ FlowRunId = [string](Get-SIHeartbeatRowValue $_ 'Txt'); Job = [string](Get-SIHeartbeatRowValue $_ 'Name'); State = [string](Get-SIHeartbeatRowValue $_ 'S')
                           StartedUtc = (Get-SIHeartbeatRowValue $_ 'T1'); EndedUtc = (Get-SIHeartbeatRowValue $_ 'T2') } })
    $last = Get-SIPipelineLastStepMinutes -Steps $other -ExcludeRunId $top
    $mine = @(Get-SIHeartbeatRowsOf $Rows 'prog' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Txt') -eq $top } | ForEach-Object {
        $n2 = Get-SIHeartbeatRowValue $_ 'N2'
        [pscustomobject]@{ Job = [string](Get-SIHeartbeatRowValue $_ 'Name'); Order = (Get-SIHeartbeatRowValue $_ 'N1'); State = 'Running'
                           StartedUtc = (Get-SIHeartbeatRowValue $_ 'T1'); LastProgressUtc = (ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $_ 'T2'))
                           Silent = ($null -ne $n2 -and -not ($n2 -is [System.DBNull]) -and [long]$n2 -eq 1) } })
    Get-SIPipelineStalledSteps -Steps $mine -LastMinutes $last -NowUtc $NowUtc
}

function ConvertTo-SIHeartbeatStalledWire {
    <# PURE. Get-SIHeartbeatStalledSteps' entries as Pipeline.stalledSteps: { step, sinceUtc, lastProgressUtc }, at most 12. #>
    param([object[]]$Stalled)
    $c = $script:SIHeartbeatFields
    , [object[]]@(@($Stalled) | Where-Object { $_ } | Select-Object -First ([int]$c.MaxStalledSteps) | ForEach-Object {
        New-SIHeartbeatOrdered -Names $c.StalledStepFields -Values @{ step = (ConvertTo-SIHeartbeatJobName $_.Step); sinceUtc = (ConvertTo-SIHeartbeatUtc $_.SinceUtc); lastProgressUtc = (ConvertTo-SIHeartbeatUtc $_.LastProgressUtc) } })
}

function Add-SIPipelineStalled {
    <# PURE. -Pipeline with stalledSteps (-Steps, the wire entries) after its other keys and before housekeepingRowsLeft. #>
    param([Parameter(Mandatory)]$Pipeline, [Parameter(Mandatory)][object[]]$Steps)
    $c = $script:SIHeartbeatFields
    $hkName = [string]$c.PipelineHousekeepingField; $sn = [string]$c.PipelineStalledField
    $o = [ordered]@{}
    foreach ($pr in $Pipeline.PSObject.Properties) { if ($pr.Name -notin @($hkName, $sn)) { $o[$pr.Name] = $pr.Value } }
    $o[$sn] = [object[]]@($Steps)
    if ($Pipeline.PSObject.Properties[$hkName]) { $o[$hkName] = $Pipeline.$hkName }
    $r = [pscustomobject]$o
    $r.$sn = [object[]]@($Steps)
    $r
}

function Get-SIHeartbeatRequesterClass {
    <# PURE. #1753: WHO asked for a queued request, as a CLASS of HEARTBEAT-QUEUED-REQUESTS-1 -- never the stored text (the web
       app stores the person's sign-in name). -Trigger first: schedule / catch-up / interval = 'schedule'; then the stored
       requester: 'Invardia support ...' = 'support'; update / SecurityInsight update / a caj-si-* job = 'update'; any other text =
       'person'; none = 'unknown'. #>
    param([AllowNull()][AllowEmptyString()][string]$RequestedBy, [AllowNull()][AllowEmptyString()][string]$Trigger)
    $t = "$Trigger".Trim().ToLowerInvariant()
    if ($t -in @('schedule', 'catch-up', 'interval')) { return 'schedule' }
    $b = "$RequestedBy".Trim()
    if (-not $b) { return 'unknown' }
    if ($b -match '^(?i)invardia support\b') { return 'support' }
    if ($b -match '^(?i)(update|securityinsight update|caj-si-[a-z0-9-]+)$') { return 'update' }
    'person'
}

function Get-SIHeartbeatQueuedRequests {
    <# PURE. #1753: the waiting requests (K 'qreq' rows of Get-SIHeartbeatFieldsCfgSql) as Pipeline.queuedRequests entries
       { kind, target, trigger, requester, queuedUtc }: oldest first (the queue's Id), at most MaxQueuedRequests. An entry that
       does not fit the agreed values is left out (never sent half). None = an empty list (the key is then left out). #>
    param([object[]]$Rows)
    $c = $script:SIHeartbeatFields
    $out = New-Object System.Collections.Generic.List[object]
    $rs = @(Get-SIHeartbeatRowsOf $Rows 'qreq' | Sort-Object { [long](ConvertTo-SIHeartbeatInt (Get-SIHeartbeatRowValue $_ 'N1')) })
    foreach ($r in $rs) {
        if ($out.Count -ge [int]$c.MaxQueuedRequests) { break }
        $kind = ([string](Get-SIHeartbeatRowValue $r 'S')).Trim().ToLowerInvariant()
        if ($c.QueuedRequestKinds -cnotcontains $kind) { continue }
        $trg = ([string](Get-SIHeartbeatRowValue $r 'Txt2')).Trim().ToLowerInvariant()
        if ($c.QueuedRequestTriggers -cnotcontains $trg) { continue }
        $target = $null
        if ($kind -ne 'pipeline') {
            # Invardia's own check, exactly (QueuedRequestTarget): outside it or over 64 characters = this entry is dropped alone
            $target = ([string](Get-SIHeartbeatRowValue $r 'Name')).Trim()
            if ($target -cnotmatch [string]$c.QueuedRequestTarget) { continue }
        }
        $at = ConvertTo-SIHeartbeatUtc (Get-SIHeartbeatRowValue $r 'T1')
        if (-not $at) { continue }
        $out.Add((New-SIHeartbeatOrdered -Names $c.QueuedRequestFields -Values @{ kind = $kind; target = $target; trigger = $trg
                    requester = (Get-SIHeartbeatRequesterClass -RequestedBy ([string](Get-SIHeartbeatRowValue $r 'Txt')) -Trigger $trg); queuedUtc = $at }))
    }
    , [object[]]$out.ToArray()
}

function Add-SIPipelineQueuedRequests {
    <# PURE. #1753: -Pipeline with queuedRequests (-Requests, the wire entries) after stalledSteps and before housekeepingRowsLeft. #>
    param([Parameter(Mandatory)]$Pipeline, [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Requests)
    $c = $script:SIHeartbeatFields
    $hkName = [string]$c.PipelineHousekeepingField; $qn = [string]$c.PipelineQueueField
    $o = [ordered]@{}
    foreach ($pr in $Pipeline.PSObject.Properties) { if ($pr.Name -notin @($hkName, $qn)) { $o[$pr.Name] = $pr.Value } }
    $o[$qn] = [object[]]@($Requests)
    if ($Pipeline.PSObject.Properties[$hkName]) { $o[$hkName] = $Pipeline.$hkName }
    $r = [pscustomobject]$o
    $r.$qn = [object[]]@($Requests)
    $r
}

function Test-SIHeartbeatDatabaseNearFull {
    <# PURE. #904: does the database use -Pct (default DatabaseNearFullPct, 85) % or more of its maximum size? -Space
       @{ sqlUsedMb; sqlMaxMb }. $true / $false, or $null when either size is not known. #>
    param([AllowNull()][System.Collections.IDictionary]$Space, [double]$Pct = $script:SIHeartbeatFields.DatabaseNearFullPct)
    if (-not $Space -or -not $Space.Contains('sqlUsedMb') -or -not $Space.Contains('sqlMaxMb')) { return $null }
    $u = ConvertTo-SIHeartbeatInt $Space['sqlUsedMb']; $m = ConvertTo-SIHeartbeatInt $Space['sqlMaxMb']
    if ($null -eq $u -or $null -eq $m -or $m -le 0) { return $null }
    return ([double]$u -ge ([double]$m * $Pct / 100.0))
}

function ConvertTo-SIHeartbeatBackupRecord {
    <# PURE. 3.1.107: the backup job's own record (the cfg.InstallState row 'ConfigBackupState' of the heartbeat's settings read:
       Txt = { lastGoodUtc, lastTriedUtc, result }) as @{ LastGood; LastTried ([datetime] UTC or $null); Result }, or $null when
       there is no row or it does not read. #>
    param($Row)
    if ($null -eq $Row) { return $null }
    $o = $null
    try { $o = [string](Get-SIHeartbeatRowValue $Row 'Txt') | ConvertFrom-Json -ErrorAction Stop } catch { return $null }
    if ($null -eq $o -or -not $o.PSObject.Properties['result'] -or "$($o.result)" -notin @('ok', 'failed')) { return $null }
    $good = if ($o.PSObject.Properties['lastGoodUtc']) { ConvertTo-SIHeartbeatTime $o.lastGoodUtc } else { $null }
    $tried = if ($o.PSObject.Properties['lastTriedUtc']) { ConvertTo-SIHeartbeatTime $o.lastTriedUtc } else { $null }
    if ($null -eq $tried) { return $null }
    [pscustomobject]@{ LastGood = $good; LastTried = $tried; Result = [string]$o.result }
}

function ConvertTo-SIHeartbeatBackup {
    <# PURE. 3.1.107 (framework HEARTBEAT-FIELDS v17 Backup): the field from the backup job's own record -- { lastGoodUtc,
       lastTriedUtc, result ok | failed, what 'configuration' }; $null (left out: "not told") when there is no record yet or it
       does not read. 'none' is never sent: an install without a record may still have copies from before 3.1.107. #>
    param($Row)
    $b = ConvertTo-SIHeartbeatBackupRecord $Row
    if ($null -eq $b) { return $null }
    $res = $b.Result
    if ($res -eq 'ok' -and $null -eq $b.LastGood) { return $null }
    [pscustomobject][ordered]@{
        lastGoodUtc = $(if ($null -ne $b.LastGood) { ConvertTo-SIHeartbeatUtc $b.LastGood } else { $null })
        lastTriedUtc = (ConvertTo-SIHeartbeatUtc $b.LastTried)
        result = $res
        what = [string]$script:SIHeartbeatFields.BackupWhat
    }
}

function ConvertTo-SIHeartbeatSettingsChanged {
    <# PURE. 3.1.107 (framework HEARTBEAT-FIELDS v17 SettingsChanged): { count24h, lastUtc } from the heartbeat's 'setchg' row
       (N1 = the setting changes of the last 24 hours in the change journal, T1 = the newest); $null when the journal was not
       read (no row). No names and no values -- there are none to send. #>
    param($Row)
    if ($null -eq $Row) { return $null }
    $n = ConvertTo-SIHeartbeatInt (Get-SIHeartbeatRowValue $Row 'N1')
    if ($null -eq $n) { $n = 0 }
    if ($n -gt 1000000) { $n = 1000000 }
    $last = ConvertTo-SIHeartbeatUtc (Get-SIHeartbeatRowValue $Row 'T1')
    if ($n -gt 0 -and $null -eq $last) { return $null }
    [pscustomobject][ordered]@{ count24h = [int]$n; lastUtc = $last }
}

function ConvertTo-SIHeartbeatTrustLayer {
    <#
        PURE. #1639: the heartbeat's TrustLayer from the updater's record (cfg.InstallState 'TrustLayer' -- { block, decision,
        private, fallback, checkedUtc }, setup\_shared\SI-CustomerTrust.ps1; the block is what Invardia's helper
        Get-CustomerTrustHeartbeat built, never the PEM), its keys in the agreed order with every time as ISO UTC text (a JSON
        reader may have turned it into a [datetime]). $null when there is no block or it was read more than TrustLayerMaxAgeHours
        ago (Invardia: "read more than 24 h ago = not known" -- never sent as if it were fresh).
    #>
    param($Record, [Parameter(Mandatory)][datetime]$NowUtc)
    $c = $script:SIHeartbeatFields
    if ($null -eq $Record -or -not $Record.PSObject.Properties['block'] -or $null -eq $Record.block) { return $null }
    $b = $Record.block
    $read = ConvertTo-SIHeartbeatTime $(if ($b.PSObject.Properties['readUtc']) { $b.readUtc } else { $null })
    if ($null -eq $read -or ($NowUtc - $read).TotalHours -gt [double]$c.TrustLayerMaxAgeHours -or ($read - $NowUtc).TotalMinutes -gt 10) { return $null }
    $o = [ordered]@{}
    foreach ($k in $c.Fields.TrustLayer) {
        if (-not $b.PSObject.Properties[$k] -or $null -eq $b.$k) { continue }
        switch ($k) {
            'certs' { $o[$k] = [object[]]@(@($b.certs) | Where-Object { $_ } | ForEach-Object { [pscustomobject][ordered]@{ subject = [string]$_.subject; thumbprint = [string]$_.thumbprint; notAfter = (ConvertTo-SIHeartbeatUtc $_.notAfter) } }) }
            'notMounted' { $o[$k] = [object[]]@(@($b.notMounted) | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
            'invalidBlocks' { $o[$k] = [int]$b.invalidBlocks }
            'readUtc' { $o[$k] = ConvertTo-SIHeartbeatUtc $b.readUtc }
            'enabled' { $o[$k] = [bool]$b.enabled }
            default { $o[$k] = [string]$b.$k }
        }
    }
    [pscustomobject]$o
}

function Get-SIHeartbeatTrustWarnings {
    <#
        PURE. #1639 (framework CUSTOMER-TRUST-LAYER-1 point 7): the customer CA certificate's Warnings from the updater's record
        (only a record read within TrustLayerMaxAgeHours -- ConvertTo-SIHeartbeatTrustLayer):
          si-trust-1802  a certificate has expired                          since = its expiry
          si-trust-1801  a certificate expires within 30 days               since = 30 days before its expiry
          si-trust-1803  set but not on every app and job (notMounted)      since = the record's check
          si-trust-1804  cannot be read or used: state 'unreadable', invalid blocks, or an app / job moved to the value route
                         after its Key Vault reference did not resolve (TrustLayerFallbackWarnDays)   since = the check / the move
        Returns @(@{ Code; Since }).
    #>
    param($Record, [Parameter(Mandatory)][datetime]$NowUtc)
    $c = $script:SIHeartbeatFields; $wc = $c.WarningCodes
    $out = New-Object System.Collections.Generic.List[object]
    $b = ConvertTo-SIHeartbeatTrustLayer -Record $Record -NowUtc $NowUtc
    if ($null -eq $b) { return @() }
    $checked = ConvertTo-SIHeartbeatTime $b.readUtc
    $expired = $null; $expiring = $null
    foreach ($ct in @($(if ($b.PSObject.Properties['certs']) { $b.certs } else { @() }))) {
        $na = ConvertTo-SIHeartbeatTime $ct.notAfter; if ($null -eq $na) { continue }
        if ($na -le $NowUtc) { if ($null -eq $expired -or $na -lt $expired) { $expired = $na } }
        elseif (($na - $NowUtc).TotalDays -le 30) { $s = $na.AddDays(-30); if ($null -eq $expiring -or $s -lt $expiring) { $expiring = $s } }
    }
    if ($null -ne $expired) { $out.Add([pscustomobject]@{ Code = $wc.TrustExpired; Since = $expired }) }
    if ($null -ne $expiring) { $out.Add([pscustomobject]@{ Code = $wc.TrustExpiring; Since = $expiring }) }
    if ($b.PSObject.Properties['notMounted'] -and @($b.notMounted).Count) { $out.Add([pscustomobject]@{ Code = $wc.TrustNotMounted; Since = $checked }) }
    $unusable = $null
    if (($b.PSObject.Properties['state'] -and [string]$b.state -eq 'unreadable') -or ($b.PSObject.Properties['invalidBlocks'] -and [int]$b.invalidBlocks -gt 0)) { $unusable = $checked }
    foreach ($f in @($(if ($Record.PSObject.Properties['fallback']) { $Record.fallback } else { @() }))) {
        $fa = ConvertTo-SIHeartbeatTime $(if ($f -and $f.PSObject.Properties['atUtc']) { $f.atUtc } else { $null })
        if ($null -ne $fa -and ($NowUtc - $fa).TotalDays -le [double]$c.TrustLayerFallbackWarnDays -and ($null -eq $unusable -or $fa -lt $unusable)) { $unusable = $fa }
    }
    if ($null -ne $unusable) { $out.Add([pscustomobject]@{ Code = $wc.TrustUnusable; Since = $unusable }) }
    # review B-S4: the since of each warning is when the updater FIRST saw the condition (the record's seen), when it kept one
    $seenMap = @{ ($wc.TrustExpiring) = 'expiring'; ($wc.TrustExpired) = 'expired'; ($wc.TrustNotMounted) = 'notMounted'; ($wc.TrustUnusable) = 'unusable' }
    if ($Record.PSObject.Properties['seen'] -and $null -ne $Record.seen) {
        foreach ($w in $out) {
            $k = $seenMap[$w.Code]
            if ($k -and $Record.seen.PSObject.Properties[$k]) { $first = ConvertTo-SIHeartbeatTime $Record.seen.$k; if ($null -ne $first) { $w.Since = $first } }
        }
    }
    $out.ToArray()   # enumerated: wrap the call in @( )
}

function Get-SIHeartbeatWarnings {
    <#
        PURE. The customer actions SecurityInsight already detects, each as its code from data-model/errors.locked.json and
        since when it holds:
          si-upd-0801   the updater may not use its Key Vault hand-over key (cfg.InstallState 'SecretHandover' missing,
                        checked within 3 days -- the kv-403 grant)
          si-upd-0833   3.1.121: the hand-over key's version in use ends within 90 days, or has ended (cfg.InstallState
                        'SecretHandover' expiresUtc, written by the updater) -- however old the record is: updates that stand still
                        are one of its causes; since = 90 days before the date
          si-upd-0802   the updater may not change the database (its last update failed on its database rights)
          si-upd-0807   #1296: the install's resource group has no owner tag and no owner is recorded on its own resources
                        (cfg.InstallState 'RgOwnerTag' state missing, checked by the nightly update within RgOwnerTagRecordDays;
                        setup\_shared\SI-RgTags.ps1) -- a warning only, never the update's run result; since = when first found
          si-upd-0808   #1637: the support query job (caj-si-support-query) was changed outside SecurityInsight, or one of its
                        recent executions ran with an override (cfg.SupportQueryInstall's DriftJson state changed, checked within 3 days
                        -- the updater's compare, setup\_shared\SI-SupportQuerySetup.ps1); since = when it was first seen
          si-upd-0820   SUPPORT-CHANGE-SIGNED-1: a Support app is recorded for more than a day but the install's own Invardia ids
                        (cfg.SupportQueryInstall) are not -- every signed support-session open is refused until the update records them;
                        3.1.100: also while the updater's last registration of the support read identity at Invardia did not
                        succeed (cfg.InstallState 'SupportQueryRegister' state not-registered, within 3 days; since = its first)
          si-upd-0827   3.1.109 (#1749 b): the customer allows a support read but the Invardia Support app does not hold its send
                        right on the queue si-support-query (cfg.InstallState 'SupportQuerySender', the updater's check, within
                        3 days; since = its first) -- a warning only. 3.1.110 (#1759): also when that right has NOT been KNOWN
                        (error / pending / unknown) on every check for 44 h (the third nightly check in a row); since = the
                        streak's first check
          si-upd-0811   d9d532f5: SECURITY -- the engine identity holds more than "Storage Queue Data Message Sender" on a wake queue
                        (si-wake-*; cfg.UpdaterWakeState 'UpdaterWakeRights' state finding (proven only), the updater's read-back within 3 days,
                        setup\_shared\SI-UpdaterWakeSetup.ps1); since = when first found
          si-upd-0812   d9d532f5: the receiver caj-si-updater-wake differed from the updater's image / command or from what
                        SecurityInsight writes, and was written back (cfg.UpdaterWakeState 'UpdaterWakeDrift' state changed, within 3 days)
          si-upd-0813   #1025b: an application other than SecurityInsight's own identities holds a role that can change the
                        install vault's secrets (cfg.InstallState 'VaultForeignRoles' state found, checked by the update within 3 days;
                        setup\_shared\SI-SecurityBaseline.ps1 Invoke-SIVaultForeignRoleCheck) -- a warning only; since = when first found
          si-upd-0814   3.1.92: the post-roll run's database setup has not run in the installed release's own code yet
                        (cfg.UpdaterWakeState 'DbJobPostRoll' state pending for the version 'UpdaterRelease' records -- the updater
                        retries it on its next run); since = when that release first became pending
          si-upd-0806   2026-10-23: an update has waited more than 24 hours for a pipeline run to end (cfg.InstallState
                        'UpdateState' waits.since, the updater's run gate) -- a warning only; since = when it began to wait
          si-upd-0826   #1728: the run an update waited for ended more than 30 minutes ago, no other run is going, and the update has
                        still not started (Get-SIHeartbeatUpdateWait) -- a warning only; since = when that run ended
          si-upd-0836   the update job has not looked for updates for more than 48 hours (cfg.InstallState 'UpdateState' lastCheckUtc; it
                        did not start, or stopped before it could look), and updates are neither switched off nor blocked here; since = when it last looked
          si-data-1408  #1735: the daily job caj-si-config-backup is there on its timer and its newest copy of the settings is older
                        than 48 hours (3.1.107: the job's own record cfg.InstallState 'ConfigBackupState' lastGoodUtc); since =
                        that copy's time, or when the job was last changed when it never took one. Never from an install without
                        the job, nor before the job wrote its record (a heartbeat warning only: Invardia's ticket is the Backup field's)
          si-flow-1202  2026-10-25: a scheduled collection found a pipeline run going and skipped or waited (cfg.InstallState
                        'CollectionHeld' atUtc within 24 hours, engine/_shared/SI-CollectionRunGate.ps1) -- information only;
                        since = that collection's time
          si-flow-1203  2026-10-26: the newest run is Running and it, or one of its running steps, has run longer than
                        max(2 x usual, usual + 2 h) -- usual = the median of the install's own lengths among the runs read
                        (Get-SIPipelineUsualMinutes, at least 3 measured), else the floor 24 h (run) / 12 h (step)
                        (Get-SIPipelineLongRun, SI-JobFlow.ps1) -- a warning only; since = when the first of them crossed it.
                        The run and step are Pipeline.runId / step; the full words are in the run's log, note and step record
          si-flow-1204  2026-10-29: a running step of the newest run has run longer than max(2 x its last run's time, + 60 min)
                        (6 h when none is known) AND shows no progress for 60 minutes (Get-SIHeartbeatStalledSteps,
                        Get-SIPipelineStalledSteps) -- a warning only; the steps are named in Pipeline.stalledSteps
          si-flow-1205  #1096: the verification job's pipeline check (cfg.InstallState 'OutsidePipeline', checked within 30 h,
                        engine/_shared/SI-OutsidePipeline.ps1) found executions of pipeline step jobs (a collect producer
                        included) that belong to no pipeline run and to no person's start -- a warning only; since = the first
          si-perm-1001 / 1002 / 1003   SecurityInsight's identity is refused by Microsoft Graph / Defender / Azure (the newest
                        failed run in 24 hours on that source was a 401 / 403 and no run of that source succeeded since)
          si-perm-1004  SecurityInsight may not read the security scores (Microsoft Secure Score / Defender exposure score answered
                        401 / 403 in this process -- -ScoreState: Get-SISecurityScoreState, SI-TelemetryCounts.ps1)
          si-mail-1101  the mail send right is not restricted to the shared mailbox (sending is refused until it is)
          si-mail-1102  SecurityInsight may not send as the shared mailbox yet
          si-mail-1103  the restriction is not verified (no test mailbox, no attestation)
          si-flow-1201  #732: the pipeline runner (caj-si-flow) has no timer and no job of the pipeline runs on its own
                        (-ArmJobs: ConvertFrom-SIHeartbeatArmJob; Get-SIFlowRunnerScheduleState 'not-scheduled') -- the
                        pipeline never starts by itself and a queued run waits; since = when the job was last changed
          si-snow-1301  a ServiceNow output's newest check failed (cfg.ServiceNowCheck: the connection, the Import Set table,
                        its columns or its column mapping) -- its push is held; since = its first check that was not ok. Only an
                        output switched on (SI_DataOut_Outputs, K 'dataout'): a switched-off output never raises it (#903)
          si-data-1401  the merged assets' pages (CIs and assets) read a copy OLDER than the run the web app shows (the data
                        database's sidata.PublishedRun 'current': CopiedAt NULL or before PublishedAt -- -CopyRows:
                        Get-SIHeartbeatPublishedCopySql) and no refresher writing them, past twice the last refresh's time + 10
                        minutes (Test-SIHeartbeatCopyStaleTooLong); since = when that run was published. The pipeline runner and the
                        update catch the copies up by themselves; a warning that stays means they could not
          si-data-1402  #871: the newest complete Risk Analysis collection has no groupings yet (its run stopped before the
                        data sync, or the data sync is still running), so the report figures (Counts and Security) are those of
                        the newest collection that has them, dated by Security.collectionUtc -- -SecurityRows: the rows of
                        Get-SIHeartbeatSecuritySql, K 'time' G 'Newest'; since = that newest collection's time
          si-data-1403  #904: the Pro database uses 85 % (DatabaseNearFullPct) or more of its maximum size -- -DatabaseSpace:
                        @{ sqlUsedMb; sqlMaxMb } (the Counts' read, the same as Database usedMb / maxSizeMb); since = now
          si-data-1405  2026-11-10: the clean-up of old data cannot finish before the next scheduled run at the pace the
                        database's load allows (cfg.InstallState 'Housekeeping' behind, its record at most 24 h old --
                        Get-SIDataHousekeepingVerdict, SI-DataSql.ps1); since = when it fell behind. Support (the ticket)
          si-data-1407  #1492: the data sync's linked-findings check found a complete collection not put through the linking
                        rules, or a carried report's linked findings missing (cfg.InstallState 'LinkedFindings' unfolded /
                        carryLost above 0, its record at most max(30 h, 2 x the last run + the run interval) old). The counts stay in that record and in the run's key
                        numbers (Warnings carry the code and since only). Support (the ticket); since = when it was first found
        Only codes that are in the catalogue are returned (-Catalogue: the codes). At most 20.
    #>
    param([object[]]$Rows, [AllowNull()][object[]]$Sources, [Parameter(Mandatory)][datetime]$NowUtc, [string[]]$Catalogue, [AllowNull()][object[]]$ArmJobs,
          [AllowNull()]$ScoreState, [AllowNull()][object[]]$CopyRows, [AllowNull()][object[]]$SecurityRows,
          # #902: the reports held on purpose (Get-SIHeartbeatHoldSql) -- si-ra-0911 / 0912 (0913 / 0914 escalated), since = the
          # first held run; passed only when the hold contract is live for this install (Resolve-SIUplinkHoldFieldsSwitch)
          [AllowNull()][object[]]$HoldRows,
          # #904: the Pro database's used space and maximum size (@{ sqlUsedMb; sqlMaxMb }) -- si-data-1403 at 85 %
          [AllowNull()][System.Collections.IDictionary]$DatabaseSpace,
          # #1757: every code, not only the first 20 (the Alerts block)
          [switch]$All)
    $c = $script:SIHeartbeatFields
    if (-not $PSBoundParameters.ContainsKey('Catalogue')) { $Catalogue = @(Get-SIErrorCatalogue | ForEach-Object { [string]$_.code }) }
    $out = [ordered]@{}
    $add = { param($code, $since) if ($Catalogue -ccontains $code -and -not $out.Contains($code)) { $out[$code] = (ConvertTo-SIHeartbeatUtc $since) } }
    $stateRow = { param($n) @(Get-SIHeartbeatRowsOf $Rows 'state' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Name') -eq $n })[0] }
    $json = { param($r) if (-not $r) { return $null }; try { [string](Get-SIHeartbeatRowValue $r 'Txt') | ConvertFrom-Json -ErrorAction Stop } catch { $null } }
    # #1637: the support query job changed outside SecurityInsight (the updater's compare, cfg.SupportQueryInstall.DriftJson,
    # checked within 3 days); since = when the difference was first seen
    $sqd = & $json (& $stateRow 'SupportQueryDrift')
    if ($sqd -and "$($sqd.state)" -eq 'changed') {
        $sqAt = ConvertTo-SIHeartbeatTime $(if ($sqd.PSObject.Properties['checkedUtc']) { $sqd.checkedUtc } else { $null })
        if ($sqAt -and ($NowUtc - $sqAt).TotalDays -le 3) { & $add $c.WarningCodes.SupportQueryChanged $(if ($sqd.PSObject.Properties['sinceUtc'] -and $sqd.sinceUtc) { $sqd.sinceUtc } else { $sqAt }) }
    }
    # SUPPORT-CHANGE-SIGNED-1: the install's own Invardia ids are not recorded -- every signed support-session open is refused
    if (& $stateRow 'SupportQueryIdsMissing') { & $add $c.WarningCodes.SupportQueryIdsMissing $NowUtc }
    # 3.1.100: the updater's registration of the support read identity at Invardia did not succeed on its last run (no key, no
    # install id, no identity, a refusal, no answer -- cfg.InstallState 'SupportQueryRegister', written on EVERY updater run,
    # checked within 3 days); since = when it first was not registered. The same code, no new wire key
    $sqg = & $json (& $stateRow 'SupportQueryRegister')
    if ($sqg -and "$($sqg.state)" -eq 'not-registered') {
        $sgAt = ConvertTo-SIHeartbeatTime $(if ($sqg.PSObject.Properties['checkedUtc']) { $sqg.checkedUtc } else { $null })
        $sgSince = ConvertTo-SIHeartbeatTime $(if ($sqg.PSObject.Properties['sinceUtc']) { $sqg.sinceUtc } else { $null })
        if ($sgAt -and ($NowUtc - $sgAt).TotalDays -le 3 -and ($NowUtc - $sgAt).TotalHours -ge -1) { & $add $c.WarningCodes.SupportQueryIdsMissing $(if ($sgSince -and $sgSince -le $NowUtc) { $sgSince } else { $sgAt }) }
    }
    # 3.1.109 (#1749 b, framework PRIVATE-SUPPORT-READ-1 v5 point 1): the customer allows a read (level read / troubleshoot /
    # setup) but the Invardia Support app does not hold its send right on the queue si-support-query (the updater's check,
    # cfg.InstallState 'SupportQuerySender', written by the updater only, checked within 3 days); since = when it was first
    # missing (sinceUtc, kept as si-upd-0820's). A warning only -- never a failed update, no ticket
    $sqs = & $json (& $stateRow 'SupportQuerySender')
    if ($sqs -and "$($sqs.level)" -in 'read', 'troubleshoot', 'setup' -and "$($sqs.state)" -ceq 'refused') {
        $ssAt = ConvertTo-SIHeartbeatTime $(if ($sqs.PSObject.Properties['checkedUtc']) { $sqs.checkedUtc } else { $null })
        $ssSince = ConvertTo-SIHeartbeatTime $(if ($sqs.PSObject.Properties['sinceUtc']) { $sqs.sinceUtc } else { $null })
        if ($ssAt -and ($NowUtc - $ssAt).TotalDays -le 3 -and ($NowUtc - $ssAt).TotalHours -ge -1) { & $add $c.WarningCodes.SupportQuerySenderMissing $(if ($ssSince -and $ssSince -le $NowUtc) { $ssSince } else { $ssAt }) }
    }
    # 3.1.110 (#1759): the same right NOT KNOWN on every check (error / pending / unknown -- a read that keeps failing, a grant that
    # never reads back, a step that never reaches the check) for SupportQuerySenderUnknownHours (the third nightly check in a row),
    # at a level that allows a read, the streak checked within 3 days; since = the streak's first check. The same code and item
    if ($sqs -and $sqs.PSObject.Properties['unknownLevel'] -and "$($sqs.unknownLevel)" -in 'read', 'troubleshoot', 'setup') {
        $suAt = ConvertTo-SIHeartbeatTime $(if ($sqs.PSObject.Properties['unknownCheckedUtc']) { $sqs.unknownCheckedUtc } else { $null })
        $suSince = ConvertTo-SIHeartbeatTime $(if ($sqs.PSObject.Properties['unknownSinceUtc']) { $sqs.unknownSinceUtc } else { $null })
        # a KNOWN check newer than the streak's start ends it (the updater never writes that; only a hand-edited row could)
        $suKnownAt = ConvertTo-SIHeartbeatTime $(if ($sqs.PSObject.Properties['checkedUtc']) { $sqs.checkedUtc } else { $null })
        $suEnded = $suKnownAt -and $suSince -and $suKnownAt -gt $suSince
        if (-not $suEnded -and $suAt -and $suSince -and $suSince -le $suAt -and ($suAt - $suSince).TotalHours -ge [double]$c.SupportQuerySenderUnknownHours -and
            ($NowUtc - $suAt).TotalDays -le 3 -and ($NowUtc - $suAt).TotalHours -ge -1) { & $add $c.WarningCodes.SupportQuerySenderMissing $suSince }
    }
    # B-M2 / F2: THIS copy is computed by the engine -- a CONVENIENCE only (it also reports when the customer switched the run
    # report's telemetry off on the job). The authoritative report of si-upd-0811 / 0812 is the
    # updater's own run report to Invardia (container\updater\Start-SIUpdater.ps1 Invoke-SIUpdaterFailureReport), independent of the engine.
    # d9d532f5 (framework RIGHTS-1 7b): the updater's read-back of the wake queues -- the engine holding more than "Storage
    # Queue Data Message Sender" on one is a SECURITY finding (si-upd-0811) -- and of its receiver caj-si-updater-wake
    # differing from the updater's image / command (si-upd-0812); cfg.UpdaterWakeState 'UpdaterWakeRights' / 'UpdaterWakeDrift' (the engine may not write it),
    # checked within 3 days; since = when first found. A record MISSING or OLD is still raised below (B-L3: the check did not run).
    # Only a PROVEN extra right (state 'finding') raises si-upd-0811; a fresh 'not-checked' record (the read-back could not
    # decide, or the trust check declined the queue start -- direct starts, the designed fail-safe) is not a finding
    $wkr = & $json (& $stateRow 'UpdaterWakeRights')
    if ($wkr -and "$($wkr.state)" -eq 'finding') {
        $wkAt = ConvertTo-SIHeartbeatTime $(if ($wkr.PSObject.Properties['checkedUtc']) { $wkr.checkedUtc } else { $null })
        if ($wkAt -and ($NowUtc - $wkAt).TotalDays -le 3) { & $add $c.WarningCodes.WakeRightsFinding $(if ($wkr.PSObject.Properties['sinceUtc'] -and $wkr.sinceUtc -and (ConvertTo-SIHeartbeatTime $wkr.sinceUtc) -and (ConvertTo-SIHeartbeatTime $wkr.sinceUtc) -le $NowUtc) { $wkr.sinceUtc } else { $wkAt }) }
    }
    # B-L3: a record that is MISSING (a day after the table was made), OLDER than 3 days, or dated in the future is raised as
    # "the check could not be completed" (si-upd-0816, no finding and no ticket) -- never silence. 'not-applicable' (no queue start at this install) is fresh like any record.
    if (& $stateRow 'UpdaterWakeTableMissing') { & $add $c.WarningCodes.WakeCheckNotDone $NowUtc }
    $wkTable = & $stateRow 'UpdaterWakeTable'
    $wkTableAt = if ($wkTable) { ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $wkTable 'T1') } else { $null }
    if ($wkTableAt -and ($NowUtc - $wkTableAt).TotalDays -ge 1) {
        # A FRESH 'not-checked' rights record means the check ran and stopped before the receiver (declined or could not
        # decide) -- the receiver's record is then not written, and its age is not raised
        $wkrAt = if ($wkr -and "$($wkr.state)" -eq 'not-checked' -and $wkr.PSObject.Properties['checkedUtc']) { ConvertTo-SIHeartbeatTime $wkr.checkedUtc } else { $null }
        $wkrFreshNc = [bool]($wkrAt -and ($NowUtc - $wkrAt).TotalDays -le 3 -and $wkrAt -le $NowUtc.AddMinutes(10))
        foreach ($wn in 'UpdaterWakeRights', 'UpdaterWakeDrift') {
            if ($wn -eq 'UpdaterWakeDrift' -and $wkrFreshNc) { continue }
            $wo = & $json (& $stateRow $wn)
            $wAt = if ($wo -and $wo.PSObject.Properties['checkedUtc']) { ConvertTo-SIHeartbeatTime $wo.checkedUtc } else { $null }
            if (-not $wAt -or ($NowUtc - $wAt).TotalDays -gt 3 -or $wAt -gt $NowUtc.AddMinutes(10)) { & $add $c.WarningCodes.WakeCheckNotDone $(if ($wAt -and $wAt -le $NowUtc) { $wAt } else { $NowUtc }) }
        }
    }
    $wkd = & $json (& $stateRow 'UpdaterWakeDrift')
    if ($wkd -and "$($wkd.state)" -eq 'changed') {
        $wdAt = ConvertTo-SIHeartbeatTime $(if ($wkd.PSObject.Properties['checkedUtc']) { $wkd.checkedUtc } else { $null })
        if ($wdAt -and ($NowUtc - $wdAt).TotalDays -le 3) { & $add $c.WarningCodes.WakeJobChanged $(if ($wkd.PSObject.Properties['sinceUtc'] -and $wkd.sinceUtc) { $wkd.sinceUtc } else { $wdAt }) }
    }
    # si-upd-0817: the queue starts are off and the engine's old right is gone -- jobs SecurityInsight cannot start; while the updater's record
    # says so (checked within 3 days), since it began
    $wkf = & $json (& $stateRow 'UpdaterWake.UpdaterWakeOff')
    if ($wkf -and "$($wkf.state)" -eq 'off') {
        $wfAt = ConvertTo-SIHeartbeatTime $(if ($wkf.PSObject.Properties['checkedUtc']) { $wkf.checkedUtc } else { $null })
        $wfSince = ConvertTo-SIHeartbeatTime $(if ($wkf.PSObject.Properties['sinceUtc']) { $wkf.sinceUtc } else { $null })
        if ($wfAt -and ($NowUtc - $wfAt).TotalDays -le 3) { & $add $c.WarningCodes.WakeStartsOff $(if ($wfSince -and $wfSince -le $NowUtc) { $wfSince } else { $wfAt }) }
    }
    # framework RIGHTS-1 7b (si-upd-0821): a right of the engine identity on one of its own jobs did not read back -- the updater's
    # record 'EngineJobGrants'.rgRight (checked within 3 days), since it began
    $ejg = & $json (& $stateRow 'UpdaterWake.EngineJobGrants')
    if ($ejg -and $ejg.PSObject.Properties['rgRight'] -and $ejg.rgRight -and "$($ejg.rgRight.code)" -eq $c.WarningCodes.EngineRgRightKept) {
        $egAt = ConvertTo-SIHeartbeatTime $(if ($ejg.PSObject.Properties['checkedUtc']) { $ejg.checkedUtc } else { $null })
        $egSince = ConvertTo-SIHeartbeatTime $(if ($ejg.rgRight.PSObject.Properties['sinceUtc']) { $ejg.rgRight.sinceUtc } else { $null })
        if ($egAt -and ($NowUtc - $egAt).TotalDays -le 3) { & $add $c.WarningCodes.EngineRgRightKept $(if ($egSince -and $egSince -le $NowUtc) { $egSince } else { $egAt }) }
    }
    # 3.1.92: the post-roll run's database setup did not run in the release's own code yet (cfg.UpdaterWakeState
    # 'DbJobPostRoll' state pending -- the updater's own row, the engine may not write it) for the release the updater recorded
    # as installed ('UpdaterRelease'; none recorded = raised, never silence); held until the updater's retry reads back (si-upd-0814);
    # since = when that release first became pending
    $prd = & $json (& $stateRow 'UpdaterWake.DbJobPostRoll')
    if ($prd -and "$($prd.state)" -eq 'pending') {
        $rel = & $json (& $stateRow 'UpdaterWake.UpdaterRelease')
        $relVer = if ($rel -and $rel.PSObject.Properties['version']) { "$($rel.version)".Trim() } else { '' }
        if (-not $relVer -or $relVer -eq "$($prd.version)".Trim()) {
            $prSince = ConvertTo-SIHeartbeatTime $(if ($prd.PSObject.Properties['since'] -and $prd.since) { $prd.since } elseif ($prd.PSObject.Properties['at']) { $prd.at } else { $null })
            & $add $c.WarningCodes.PostRollDbInitPending $(if ($prSince -and $prSince -le $NowUtc) { $prSince } else { $NowUtc })
        }
    }
    # the secure hand-over (kv-403)
    $h = & $stateRow 'SecretHandover'; $ho = & $json $h
    if ($ho -and "$($ho.state)" -eq 'missing') {
        $at = ConvertTo-SIHeartbeatTime $(if ($ho.PSObject.Properties['checkedUtc']) { $ho.checkedUtc } else { $null })
        if ($at -and ($NowUtc - $at).TotalDays -le 3) { & $add $c.WarningCodes.SecretHandover $(if ($ho.PSObject.Properties['sinceUtc'] -and $ho.sinceUtc) { $ho.sinceUtc } else { $at }) }
    }
    # ... and its key's date (si-upd-0833): the updater renews it a year before; here so that it is also said when no update runs
    if ($ho -and $ho.PSObject.Properties['expiresUtc']) {
        $hx = ConvertTo-SIHeartbeatTime $ho.expiresUtc
        if ($null -ne $hx -and ($hx - $NowUtc).TotalDays -le [double]$c.HandoverKeyWarnDays) { & $add $c.WarningCodes.SecretHandoverKeyExpiry $hx.AddDays(-[double]$c.HandoverKeyWarnDays) }
    }
    # #1296: the resource group's owner tag missing (the updater's record, checked within RgOwnerTagRecordDays)
    $rot = & $stateRow 'RgOwnerTag'; $roto = & $json $rot
    if ($roto -and "$($roto.state)" -eq 'missing') {
        $rotAt = ConvertTo-SIHeartbeatTime $(if ($roto.PSObject.Properties['checkedUtc']) { $roto.checkedUtc } else { $null })
        if ($rotAt -and ($NowUtc - $rotAt).TotalDays -le [double]$c.RgOwnerTagRecordDays -and ($NowUtc - $rotAt).TotalHours -ge -1) { & $add $c.WarningCodes.RgOwnerTagMissing $(if ($roto.PSObject.Properties['sinceUtc'] -and $roto.sinceUtc) { $roto.sinceUtc } else { $rotAt }) }
    }
    # #1025b: an application other than SI's own identities can change the install vault's secrets (the updater's record,
    # checked within 3 days) -- a warning only; since = when it was first found
    $vfr = & $stateRow 'VaultForeignRoles'; $vfro = & $json $vfr
    if ($vfro -and "$($vfro.state)" -eq 'found') {
        $vfrAt = ConvertTo-SIHeartbeatTime $(if ($vfro.PSObject.Properties['checkedUtc']) { $vfro.checkedUtc } else { $null })
        if ($vfrAt -and ($NowUtc - $vfrAt).TotalDays -le 3 -and ($NowUtc - $vfrAt).TotalHours -ge -1) { & $add $c.WarningCodes.VaultForeignRoles $(if ($vfro.PSObject.Properties['sinceUtc'] -and $vfro.sinceUtc) { $vfro.sinceUtc } else { $vfrAt }) }
    }
    # the updater's database rights
    $u = & $stateRow 'UpdateState'; $uo = & $json $u
    if ($uo -and $uo.PSObject.Properties['error'] -and "$($uo.error)" -match '(?i)db_ddladmin|db_securityadmin|permission was denied|permission denied in database|CREATE TABLE permission|ALTER permission|not have permission') {
        & $add $c.WarningCodes.UpdaterDatabase $(if ($uo.PSObject.Properties['lastCheckUtc']) { $uo.lastCheckUtc } else { Get-SIHeartbeatRowValue $u 'T1' })
    }
    # the update job stands still: it writes when it looks for updates, and that time is more than two days old: it did not start, or it
    # stopped before it could look (cfg.InstallState 'UpdaterTried' says why). It can't say so itself.
    if ($uo -and $uo.PSObject.Properties['lastCheckUtc']) {
        $ulast = ConvertTo-SIHeartbeatTime $uo.lastCheckUtc
        if ($null -ne $ulast -and ($NowUtc - $ulast).TotalHours -gt [double]$c.UpdaterStillWarnHours) {
            $uh = $null; try { $uh = Get-SIHeartbeatUpdateHold -Rows $Rows } catch { $uh = $null }
            $uwhy = if ($uh -and $uh.PSObject.Properties['lastResultReason']) { "$($uh.lastResultReason)" } else { '' }
            $ur = @($c.UpdateHoldReasons)
            if (-not ($uwhy -and ($uwhy.StartsWith($ur[0]) -or $uwhy.StartsWith($ur[1])))) { & $add $c.WarningCodes.UpdaterStandsStill $ulast }
        }
    }
    # 2026-10-23: the update has waited more than 24 hours for a pipeline run to end (UpdateState waits.since) -- a warning only
    if ($uo -and $uo.PSObject.Properties['waits'] -and $uo.waits -and $uo.waits.PSObject.Properties['since']) {
        $ws = ConvertTo-SIHeartbeatTime $uo.waits.since
        if ($null -ne $ws -and ($NowUtc - $ws).TotalHours -gt [double]$c.UpdateWaitsWarnHours) { & $add $c.WarningCodes.UpdateWaitsLong $ws }
    }
    # #1728: ... or the run it waited for has ended and the update has still not started
    try { $uw = Get-SIHeartbeatUpdateWait -Rows $Rows -NowUtc $NowUtc; if ($uw -and $uw.Overdue) { & $add $c.WarningCodes.UpdateWaitsRunEnded $uw.EndedUtc } } catch { }
    # #1735 / 3.1.107: the daily copy of the settings -- only where the job is there on its timer, and only from the backup job's
    # OWN record (cfg.InstallState 'ConfigBackupState': its last try and last good copy; no record = nothing said). A warning of
    # the heartbeat only: at Invardia the ticket comes from the Backup field (its own condition), never from this code.
    $bj = @(@($ArmJobs) | Where-Object { $_ -and [string]$_.Key -eq 'config-backup' -and [string]$_.Trigger -eq 'Schedule' })[0]
    $brec = ConvertTo-SIHeartbeatBackupRecord (& $stateRow 'ConfigBackupState')
    if ($bj -and $brec) {
        $last = $brec.LastGood
        if ($null -eq $last) { $last = ConvertTo-SIHeartbeatTime $bj.Modified }
        if ($null -ne $last -and ($NowUtc - $last).TotalHours -gt [double]$c.ConfigBackupMaxHours) { & $add $c.WarningCodes.ConfigBackupOld $last }
    }
    # 2026-10-25: a scheduled collection held back by a pipeline run (skipped / waiting / waited / limit) in the last 24 hours
    $ch = & $stateRow 'CollectionHeld'; $cho = & $json $ch
    if ($cho -and $cho.PSObject.Properties['atUtc'] -and "$($cho.action)" -in @('skipped', 'waiting', 'waited', 'limit')) {
        $cat = ConvertTo-SIHeartbeatTime $cho.atUtc
        if ($null -ne $cat -and ($NowUtc - $cat).TotalHours -le [double]$c.CollectionHeldHours -and ($NowUtc - $cat).TotalHours -ge -1) { & $add $c.WarningCodes.CollectionHeld $cat }
    }
    # #1096: the newest pipeline check (verification job, cfg.InstallState 'OutsidePipeline') found executions of pipeline
    # step jobs that belong to no run and to no person's start -- a warning only; since = the first of them
    $op = & $stateRow 'OutsidePipeline'; $opo = & $json $op
    if ($opo -and $opo.PSObject.Properties['count'] -and [int]$opo.count -gt 0 -and $opo.PSObject.Properties['checkedUtc']) {
        $opc = ConvertTo-SIHeartbeatTime $opo.checkedUtc
        if ($null -ne $opc -and ($NowUtc - $opc).TotalHours -le [double]$c.OutsidePipelineHours -and ($NowUtc - $opc).TotalHours -ge -1) { & $add $c.WarningCodes.RanOutsidePipeline $(if ($opo.PSObject.Properties['firstUtc'] -and $opo.firstUtc) { $opo.firstUtc } else { $opc }) }
    }
    # 2026-10-26: the run going on (or one of its steps) has run much longer than usual for this install -- a warning only
    try {
        $lr = @(Get-SIHeartbeatLongRun -Rows $Rows -NowUtc $NowUtc)
        if ($lr.Count) { & $add $c.WarningCodes.RunMuchLonger (@($lr | Sort-Object CrossedUtc)[0].CrossedUtc) }
    } catch { }
    # 2026-10-29: a running step far past its last run's time that shows no progress -- a warning only; the steps are named
    # in Pipeline.stalledSteps
    try {
        $ss = @(Get-SIHeartbeatStalledSteps -Rows $Rows -NowUtc $NowUtc)
        if ($ss.Count) { & $add $c.WarningCodes.StepStalled (@($ss | Sort-Object SinceUtc)[0].SinceUtc) }
    } catch { }
    # 2026-11-10: the clean-up of old data cannot keep up -- it falls short of the next run at the widest the load allows
    $hk = & $stateRow 'Housekeeping'; $hko = & $json $hk
    if ($hko -and $hko.PSObject.Properties['behind'] -and $hko.behind) {
        $hka = ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $hk 'T1')
        if ($null -eq $hka -and $hko.PSObject.Properties['at']) { $hka = ConvertTo-SIHeartbeatTime $hko.at }
        $hkb = ConvertTo-SIHeartbeatTime $hko.behind
        if ($null -ne $hka -and $null -ne $hkb -and ($NowUtc - $hka).TotalHours -le [double]$c.HousekeepingRecordHours -and ($NowUtc - $hka).TotalHours -ge -1) { & $add $c.WarningCodes.HousekeepingBehind $hkb }
    }
    # #1492: the data sync's linked-findings check (cfg.InstallState 'LinkedFindings': unfolded collections, missing carried
    # evidence rows) -- either above 0 in a record at most LinkedFindingsRecordHours old; since = when the check first found it
    $lf = & $stateRow 'LinkedFindings'; $lfo = & $json $lf
    if ($lfo) {
        $lfu = 0L; $lfl = 0L
        try { if ($lfo.PSObject.Properties['unfolded']) { $lfu = [long]$lfo.unfolded }; if ($lfo.PSObject.Properties['carryLost']) { $lfl = [long]$lfo.carryLost } } catch { $lfu = 0L; $lfl = 0L }
        if ($lfu -gt 0 -or $lfl -gt 0) {
            $lfa = ConvertTo-SIHeartbeatTime $(if ($lfo.PSObject.Properties['checkedUtc']) { $lfo.checkedUtc } else { Get-SIHeartbeatRowValue $lf 'T1' })
            $lfh = Get-SIHeartbeatLinkedFindingsHours -Rows $Rows
            if ($null -ne $lfa -and ($NowUtc - $lfa).TotalHours -le $lfh -and ($NowUtc - $lfa).TotalHours -ge -1) {
                & $add $c.WarningCodes.LinkedFindings $(if ($lfo.PSObject.Properties['sinceUtc'] -and $lfo.sinceUtc) { $lfo.sinceUtc } else { $lfa })
            }
        }
    }
    # a source that refuses SecurityInsight's identity
    foreach ($s in @($Sources)) {
        if (-not $s) { continue }
        $code = switch ("$($s.lastErrorCode)") { { $_ -in @('graph-401', 'graph-403') } { $c.WarningCodes.GraphPermission } 'defender-403' { $c.WarningCodes.DefenderPermission } 'arm-403' { $c.WarningCodes.AzurePermission } default { $null } }
        if (-not $code) { continue }
        $failedAt = if ($s.PSObject.Properties['_failedAt']) { $s._failedAt } else { $null }
        $good = ConvertTo-SIHeartbeatTime $s.lastGoodUtc
        if ($null -ne $good -and $null -ne $failedAt -and $good -gt $failedAt) { continue }
        & $add $code $failedAt
    }
    # the security scores (Secure Score / exposure score): a permission not granted yet
    if ($null -ne $ScoreState -and @($ScoreState.Refused | Where-Object { $_ }).Count) {
        & $add $c.WarningCodes.ScoresPermission $(if ($ScoreState.SinceUtc) { $ScoreState.SinceUtc } else { $NowUtc })
    }
    # the mail send right
    $mr = & $stateRow 'MailRestriction'; $mo = & $json $mr
    if ($mo) {
        $since = if ($mo.PSObject.Properties['checkedUtc'] -and $mo.checkedUtc) { $mo.checkedUtc } else { Get-SIHeartbeatRowValue $mr 'T1' }
        $att = & $stateRow 'MailRestrictionAttestation'
        switch ("$($mo.state)") {
            'unrestricted' { & $add $c.WarningCodes.MailUnrestricted $since }
            'not-granted' { & $add $c.WarningCodes.MailNotGranted $since }
            'unverified' { if (-not $att) { & $add $c.WarningCodes.MailNotVerified $since } }
        }
    }
    # a ServiceNow output whose newest check FAILED (cfg.ServiceNowCheck, K 'snow': Txt = the outcome, T2 = not ok since): the
    # push is held until the table, the key or the role is right. A warning outcome is said in the web app only.
    # #903: only an output that is SWITCHED ON (SI_DataOut_Outputs, K 'dataout'; both ServiceNow outputs are off by default) --
    # a switched-off output never raises it, whatever its newest stored check says (owner: no unnecessary alerts)
    $snowOn = Get-SIHeartbeatSnowOutputsOn -Rows $Rows
    foreach ($s in @(Get-SIHeartbeatRowsOf $Rows 'snow' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Txt') -eq 'failed' -and $snowOn -contains [string](Get-SIHeartbeatRowValue $_ 'Name') })) {
        $since = Get-SIHeartbeatRowValue $s 'T2'; if ($null -eq $since) { $since = Get-SIHeartbeatRowValue $s 'T1' }
        & $add $c.WarningCodes.ServiceNowCheckFailed $since
    }
    # #732: the pipeline runner without its timer (the jobs as ARM lists them; not read = nothing said)
    if ($null -ne $ArmJobs -and (Get-Command -Name Get-SIFlowRunnerScheduleState -ErrorAction SilentlyContinue)) {
        try {
            $trig = @(@($ArmJobs) | Where-Object { $_ -and $_.Name } | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; TriggerType = [string]$_.Trigger; Cron = [string]$_.Cron; RememberedCron = '' } })
            $fs = Get-SIFlowRunnerScheduleState -Jobs $trig
            if ($fs.State -eq 'not-scheduled') {
                $fj = @(@($ArmJobs) | Where-Object { $_ -and $_.Key -eq 'flow' })[0]
                $since = if ($fj -and $fj.PSObject.Properties['Modified'] -and $fj.Modified) { $fj.Modified } else { $NowUtc }
                & $add $c.WarningCodes.FlowRunnerNotScheduled $since
            }
        } catch { }
    }
    # the shown run's copies of the merged assets older than it (the data database; not read = nothing said)
    foreach ($cr in @(@($CopyRows) | Where-Object { $_ } | Select-Object -First 1)) {
        if (Test-SIHeartbeatCopyStaleTooLong -CopyRow $cr -NowUtc $NowUtc) { & $add $c.WarningCodes.PublishedCopyStale $(Get-SIHeartbeatRowValue $cr 'PublishedAt') }
    }
    # #871: the report figures are from an earlier collection than the newest complete one (not read = nothing said)
    foreach ($nr in @(Get-SIHeartbeatRowsOf $SecurityRows 'time' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'G') -eq 'Newest' } | Select-Object -First 1)) {
        $t = Get-SIHeartbeatRowValue $nr 'T'
        if ($null -ne $t -and -not ($t -is [DBNull])) { & $add $c.WarningCodes.FiguresFromEarlierCollection $t }
    }
    # #902: a report held on purpose at its last complete result (information), or held too long (escalated) -- the earliest
    # streak of a code first, so its since is the first held run
    foreach ($hw in @(Get-SIHeartbeatHoldWarnings -HoldRows $HoldRows | Sort-Object -Property @{ Expression = { $(if ($null -eq $_.SinceUtc -or $_.SinceUtc -is [DBNull]) { [datetime]::MaxValue } else { [datetime]$_.SinceUtc }) } })) {
        & $add $hw.Code $(if ($null -eq $hw.SinceUtc -or $hw.SinceUtc -is [DBNull]) { $NowUtc } else { $hw.SinceUtc })
    }
    # #904: the database is almost full (not read = nothing said)
    if ((Test-SIHeartbeatDatabaseNearFull -Space $DatabaseSpace) -eq $true) { & $add $c.WarningCodes.DatabaseNearFull $NowUtc }
    # #1639: the customer CA certificate (the updater's record cfg.InstallState 'TrustLayer', read within 24 hours)
    $tlo = & $json (& $stateRow 'TrustLayer')
    if ($tlo) { foreach ($tw in @(Get-SIHeartbeatTrustWarnings -Record $tlo -NowUtc $NowUtc)) { & $add $tw.Code $tw.Since } }
    if (-not $out.Count) { return }
    # #1757: -All = every code (the Alerts block caps on its own and says so in complete); the Warnings field keeps its 20
    $take = if ($All) { $out.Count } else { [int]$c.MaxWarnings }
    @($out.Keys) | Select-Object -First $take | ForEach-Object { New-SIHeartbeatOrdered -Names $c.Fields.Warnings -Values @{ code = $_; sinceUtc = $out[$_] } }
}

function Get-SIHeartbeatAlertsBytes {
    <# PURE. #1757: the Alerts block's size as sent (compact JSON, UTF-8) -- Invardia drops a block over 8000 bytes. #>
    param([Parameter(Mandatory)]$Alerts)
    [System.Text.Encoding]::UTF8.GetByteCount(($Alerts | ConvertTo-Json -Depth 6 -Compress))
}

function ConvertTo-SIHeartbeatAlertObject {
    <# PURE. #1757: a catalogue title as Alerts.open.object -- only the characters of Invardia's allow-list (any other is
       removed), spaces collapsed, at most 120; '' when nothing is left. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $c = $script:SIHeartbeatFields
    $t = [regex]::Replace("$Text", '\s+', ' ')
    $t = [regex]::Replace($t, $c.AlertObjectStrip, '')
    $t = [regex]::Replace($t, '\p{Zs}+', ' ').Trim()
    if ($t.Length -gt [int]$c.AlertObjectMax) { $t = $t.Substring(0, [int]$c.AlertObjectMax).TrimEnd() }
    $t
}

function ConvertTo-SIHeartbeatAlerts {
    <#
        PURE. #1757 (framework HEARTBEAT-FIELDS v11 + ALERT-MAIL-1 point 4): the Alerts block from the open problems SI judged in
        this tick -- -Warnings = Get-SIHeartbeatWarnings -All (every code, { code, sinceUtc }), -Catalogue = the error catalogue
        (Get-SIErrorCatalogue: code, title, priority), -Read = which of the list's sources were read (AlertsSources -> $true).
        One item per code: type = the code, object = its catalogue title (the allow-list only; else the code), severity from
        its priority (P1 critical, P2 / P3 warning, P4 info), firstUtc = since (none: now), lastUtc = now (never before
        firstUtc), count 1 (SI keeps no repeat count), mailed false (SI mails nobody about these). The 20 most severe, then
        newest first. complete = every source read AND nothing cut (count, unknown code, size). level = AlertLevel.
        resolved24h is never sent. Returns the block as an ordered object.
    #>
    param([AllowNull()][object[]]$Warnings, [AllowNull()][object[]]$Catalogue, [Parameter(Mandatory)][datetime]$NowUtc,
          [System.Collections.IDictionary]$Read = @{})
    $c = $script:SIHeartbeatFields
    $complete = $true
    foreach ($s in @($c.AlertsSources)) { if (-not ($Read.Contains($s) -and [bool]$Read[$s])) { $complete = $false } }
    $cat = @{}
    foreach ($e in @($Catalogue)) { if ($e -and $e.PSObject.Properties['code']) { $cat[[string]$e.code] = $e } }
    if (-not $cat.Count) { $complete = $false }
    $now = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    $rank = @{ critical = 0; warning = 1; info = 2 }
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($w in @($Warnings)) {
        if ($null -eq $w) { continue }
        $code = [string]$w.code
        if ($code -cnotmatch $c.AlertTypePattern -or -not $cat.ContainsKey($code)) { $complete = $false; continue }
        $e = $cat[$code]
        $title = if ($e.PSObject.Properties['title']) { [string]$e.title } else { '' }
        $obj = ConvertTo-SIHeartbeatAlertObject $title
        if (-not $obj) { $obj = $code }
        $prio = if ($e.PSObject.Properties['priority']) { [string]$e.priority } else { '' }
        $sev = if ($c.AlertSeverityByPriority.ContainsKey($prio)) { [string]$c.AlertSeverityByPriority[$prio] } else { 'warning' }
        $first = [string]$w.sinceUtc
        if ($first -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') { $first = $now }
        $last = if ([string]::CompareOrdinal($first, $now) -gt 0) { $first } else { $now }
        $items.Add([pscustomobject]@{ Rank = $rank[$sev]; Item = (New-SIHeartbeatOrdered -Names $c.Fields.AlertItem -Values @{
            type = $code; object = $obj; severity = $sev; firstUtc = $first; lastUtc = $last; count = 1; mailed = $false }) })
    }
    $sorted = @($items | Sort-Object -Property @{ Expression = { $_.Rank } }, @{ Expression = { [string]$_.Item.firstUtc }; Descending = $true }, @{ Expression = { [string]$_.Item.type } })
    if ($sorted.Count -gt [int]$c.AlertsMax) { $complete = $false; $sorted = @($sorted | Select-Object -First ([int]$c.AlertsMax)) }
    $open = [System.Collections.Generic.List[object]]::new()
    foreach ($s in $sorted) { $open.Add($s.Item) }
    $mk = { [pscustomobject][ordered]@{ complete = [bool]$complete; open = [object[]]$open.ToArray(); level = [string]$c.AlertLevel } }
    $block = & $mk
    # the size guard: over it, the last (least severe / oldest) item goes until it fits -- and complete says so
    while ($open.Count -and (Get-SIHeartbeatAlertsBytes -Alerts $block) -gt [int]$c.AlertsMaxBytes) {
        $open.RemoveAt($open.Count - 1); $complete = $false; $block = & $mk
    }
    $block
}

function Get-SIHeartbeatDomainOf {
    <# PURE. The security domain of a report (by its family), or $null (Attack paths and anything else). #>
    param([AllowEmptyString()][string]$Report)
    foreach ($d in $script:SIHeartbeatFields.DomainPrefixes.Keys) { foreach ($p in $script:SIHeartbeatFields.DomainPrefixes[$d]) { if ("$Report".StartsWith($p, [StringComparison]::Ordinal)) { return $d } } }
    $null
}

function Get-SIHeartbeatSecurity {
    <#
        PURE. Security from the rows of Get-SIHeartbeatSecuritySql and the heartbeat's Counts (-Counts: the #719 keys of
        SI-TelemetryCounts -- already only from Complete reports). Per domain:
          reports / reportsComplete   the domain's Detailed reports in the latest complete collection / of them Complete
          findings                    the Detailed findings of the domain's reports (#636: one finding = one issue on one asset;
                                      the stored 'report' grouping of the collection)
          findingsCritical / High     of them with the risk rating Critical / High
          impactedAssets              the SUM of each report's distinct assets (an asset in two reports counts twice)
          detailedRows                the rows stored by the domain's Detailed reports
          endpoint: cveDevicePairs / cveDevices / missingCves / recommendations / recommendationPairs = Counts cveDevicePairs /
                    cveDevices (distinct devices) / cves (distinct CVE ids) / recommendations / recommendationDevicePairs
          azure:    recommendations = Counts azureRecommendations
          anything else: null
        A domain with no report at all is left out; one whose reports are all not complete is sent as 0 of n (3.1.121). $null when no domain is left.
    #>
    param([object[]]$Rows, [System.Collections.IDictionary]$Counts = @{})
    $c = $script:SIHeartbeatFields
    $cnt = { param($k) if ($Counts -and $Counts.Contains($k)) { ConvertTo-SIHeartbeatInt $Counts[$k] } else { $null } }
    $times = @(Get-SIHeartbeatRowsOf $Rows 'time')
    $tOf = { param($g) $r = @($times | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'G') -eq $g })[0]; if ($r) { ConvertTo-SIHeartbeatUtc (Get-SIHeartbeatRowValue $r 'T') } else { $null } }
    # #636: the Detailed collection (the Summary step is optional and off by default)
    $collection = & $tOf 'Detailed'
    # #871: a 'Newest' time row = these rows are from an earlier (grouped) collection than the newest complete one
    $older = ($null -ne (& $tOf 'Newest'))
    # a Detailed report's stored rows in THIS collection, only when it is Complete here (the rule of Counts' pair keys)
    $pairOf = { param($rn) $r = @(Get-SIHeartbeatRowsOf $Rows 'status' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'R') -eq $rn -and [string](Get-SIHeartbeatRowValue $_ 'G') -eq 'Detailed' -and [string](Get-SIHeartbeatRowValue $_ 'S') -eq 'Complete' })[0]; if ($r) { ConvertTo-SIHeartbeatInt (Get-SIHeartbeatRowValue $r 'N1') } else { $null } }
    $acc = [ordered]@{}
    foreach ($d in $c.Domains) { $acc[$d] = @{ reports = 0L; complete = 0L; detailed = $null; findings = $null; crit = $null; high = $null; assets = $null } }
    foreach ($r in @(Get-SIHeartbeatRowsOf $Rows 'status')) {
        $d = Get-SIHeartbeatDomainOf ([string](Get-SIHeartbeatRowValue $r 'R')); if (-not $d) { continue }
        $a = $acc[$d]; $a['reports'] = $a['reports'] + 1
        if ([string](Get-SIHeartbeatRowValue $r 'S') -eq 'Complete') { $a['complete'] = $a['complete'] + 1 }
        if ([string](Get-SIHeartbeatRowValue $r 'G') -eq 'Detailed') { $n = ConvertTo-SIHeartbeatCount (Get-SIHeartbeatRowValue $r 'N1'); if ($null -ne $n) { $a.detailed = $(if ($null -eq $a.detailed) { 0L } else { $a.detailed }) + $n } }
    }
    foreach ($r in @(Get-SIHeartbeatRowsOf $Rows 'sum')) {
        $d = Get-SIHeartbeatDomainOf ([string](Get-SIHeartbeatRowValue $r 'R')); if (-not $d) { continue }
        $a = $acc[$d]
        foreach ($p in @(@('findings', 'N1'), @('crit', 'N2'), @('high', 'N3'), @('assets', 'N4'))) {
            $n = ConvertTo-SIHeartbeatCount (Get-SIHeartbeatRowValue $r $p[1]); if ($null -eq $n) { continue }
            $a[$p[0]] = $(if ($null -eq $a[$p[0]]) { 0L } else { $a[$p[0]] }) + $n
        }
    }
    $domains = New-Object System.Collections.Generic.List[object]
    foreach ($d in $acc.Keys) {
        $a = $acc[$d]
        if ($a.reports -lt 1) { continue }   # 3.1.121: a domain with reports and none complete goes as 0 of n
        $v = @{ domain = $d; reports = [long]$a.reports; reportsComplete = [long]$a.complete; findings = $a.findings; findingsCritical = $a.crit; findingsHigh = $a.high
                impactedAssets = $a.assets; detailedRows = $a.detailed }
        if ($d -eq 'endpoint') {
            $v.cveDevicePairs = & $cnt 'cveDevicePairs'; $v.cveDevices = & $cnt 'cveDevices'; $v.missingCves = & $cnt 'cves'
            $v.recommendations = & $cnt 'recommendations'; $v.recommendationPairs = & $cnt 'recommendationDevicePairs'
            # #871: Counts' pair keys are the NEWEST collection's; when these figures are from an earlier one, the pairs are
            # that collection's own stored rows -- one domain never mixes two collections, and collectionUtc dates all of it
            if ($older) { $v.cveDevicePairs = & $pairOf 'Device_Missing_CVEs_Detailed'; $v.recommendationPairs = & $pairOf 'Device_Recommendations_Detailed' }
        } elseif ($d -eq 'azure') { $v.recommendations = & $cnt 'azureRecommendations' }
        $domains.Add((New-SIHeartbeatOrdered -Names $c.Fields.Domain -Values $v))
    }
    if (-not $domains.Count) { return $null }
    New-SIHeartbeatOrdered -Names $c.Fields.Security -Values @{ collectionUtc = $collection; domains = @($domains.ToArray() | Select-Object -First ([int]$c.MaxDomains)) }
}

# =====================================================================================================================
#  DataOut (#1043) -- the progress of every data-out output, as the writer records it (cfg.DataOutBatch) and its runs
#  (cfg.ConnectorRun). ONE read of the settings database per heartbeat, by the tables' own indexes.
# =====================================================================================================================
function Get-SIHeartbeatDataOutSql {
    <#
        Rows: K = batch (the newest live / resync batch of each output: its state, times, counts and the progress columns --
        NULL on a schema without them) | run (the newest run of each data-out connector: its outcome, times and why, and --
        3.1.77 -- HeldSince: the start of the first held run after its newest complete / partial run, NULL when none) |
        trust (#1237: the data sync's record cfg.InstallState 'DataOutTrust' -- Reason = its value, EndedAt = when written).
        A database without a table gives no rows of it.
    #>
    # 3.1.77: the HeldSince subquery only while DataOutSendHeldSince is on (off = the read as before; the column stays, NULL)
    $c = $script:SIHeartbeatFields
    $hsCol = ''; $hsExpr = ''
    if ($c.DataOutSendHeldSince) {
        $hsCol = ', HeldSince'
        $hsExpr = @"
,
           -- 3.1.77 the first held run after the newest complete / partial run (IX_ConnectorRun_Name: ConnectorName, StartedAt)
           (SELECT MIN(h.StartedAt) FROM cfg.ConnectorRun h
             WHERE h.ConnectorName = n.ConnectorName AND h.Outcome IN (N'held', N'source-empty')
               AND h.StartedAt > ISNULL((SELECT MAX(g.StartedAt) FROM cfg.ConnectorRun g
                                          WHERE g.ConnectorName = n.ConnectorName AND g.Outcome IN (N'success', N'partial')), '00010101'))
"@
        $hsExpr = $hsExpr.TrimEnd("`r", "`n")
    }
    (@'
SET NOCOUNT ON; SET LOCK_TIMEOUT 5000;
DECLARE @r TABLE (K NVARCHAR(8) NOT NULL, OutputId NVARCHAR(64) NULL, BatchId NVARCHAR(160) NULL, RunId NVARCHAR(64) NULL, State NVARCHAR(16) NULL,
                  StartedAt DATETIME2(3) NULL, EndedAt DATETIME2(3) NULL, Phase NVARCHAR(16) NULL, RowsPlanned BIGINT NULL, RowsSent BIGINT NULL,
                  RowsHeld BIGINT NULL, KeptOpenRows BIGINT NULL, LastProgressUtc DATETIME2(3) NULL, Reason NVARCHAR(1000) NULL, HeldSince DATETIME2(3) NULL);
-- #1188 the kept-open rows (not seen this run) apart from the held ones; NULL on a schema without the column
DECLARE @ko NVARCHAR(40) = CASE WHEN COL_LENGTH(N'cfg.DataOutBatch', N'KeptOpenRows') IS NULL THEN N'CAST(NULL AS bigint)' ELSE N'b.KeptOpenRows' END;
IF OBJECT_ID(N'cfg.DataOutBatch') IS NOT NULL
BEGIN
    IF COL_LENGTH(N'cfg.DataOutBatch', N'LastProgressUtc') IS NOT NULL
        INSERT @r (K, OutputId, BatchId, RunId, State, StartedAt, EndedAt, Phase, RowsPlanned, RowsSent, RowsHeld, KeptOpenRows, LastProgressUtc, Reason)
        EXEC (N'SELECT N''batch'', b.OutputId, b.BatchId, b.RunId, b.State, b.StartedAt, b.FinishedAt, b.Phase, COALESCE(b.PlannedRows, b.RowsPlanned),
                       COALESCE(b.SentRows, b.RowsSent), COALESCE(b.RowsHeld, b.HeldRows), ' + @ko + N', b.LastProgressUtc, b.Reason
                FROM (SELECT DISTINCT OutputId FROM cfg.DataOutBatch) o
                CROSS APPLY (SELECT TOP (1) * FROM cfg.DataOutBatch x WHERE x.OutputId = o.OutputId AND x.Mode IN (N''live'', N''resync'') ORDER BY x.StartedAt DESC) b;');
    ELSE
        INSERT @r (K, OutputId, BatchId, RunId, State, StartedAt, EndedAt, RowsPlanned, RowsSent, RowsHeld, Reason)
        SELECT N'batch', b.OutputId, b.BatchId, b.RunId, b.State, b.StartedAt, b.FinishedAt, b.PlannedRows, b.SentRows, b.HeldRows, b.Reason
        FROM (SELECT DISTINCT OutputId FROM cfg.DataOutBatch) o
        CROSS APPLY (SELECT TOP (1) * FROM cfg.DataOutBatch x WHERE x.OutputId = o.OutputId AND x.Mode IN (N'live', N'resync') ORDER BY x.StartedAt DESC) b;
END
IF OBJECT_ID(N'cfg.ConnectorRun') IS NOT NULL
    INSERT @r (K, OutputId, RunId, State, StartedAt, EndedAt, Reason__HSCOL__)
    SELECT N'run', SUBSTRING(n.ConnectorName, 10, 64), x.RunId, x.Outcome, x.StartedAt, x.EndedAt, x.HaltReason__HSEXPR__
    FROM (SELECT DISTINCT ConnectorName FROM cfg.ConnectorRun WHERE ConnectorName LIKE N'data-out-%') n
    CROSS APPLY (SELECT TOP (1) r.RunId, r.Outcome, r.StartedAt, r.EndedAt, r.HaltReason FROM cfg.ConnectorRun r
                 WHERE r.ConnectorName = n.ConnectorName ORDER BY r.StartedAt DESC, r.ConnectorRunId DESC) x;
-- #1237 the data sync's record of its newest decision on the collection's trust (one row, its primary key)
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
    INSERT @r (K, EndedAt, Reason) SELECT N'trust', UpdatedAt, LEFT(Value, 1000) FROM cfg.InstallState WHERE Name = N'DataOutTrust';
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
    INSERT @r (K, OutputId, EndedAt, Reason) SELECT N'week', SUBSTRING(Name, 19, 64), UpdatedAt, LEFT(Value, 20) FROM cfg.InstallState
    WHERE Name LIKE N'DataOutClosedWeek.%' AND UpdatedAt >= DATEADD(day, -8, SYSUTCDATETIME());
SELECT K, OutputId, BatchId, RunId, State, HeldSince, StartedAt, EndedAt, Phase, RowsPlanned, RowsSent, RowsHeld, KeptOpenRows, LastProgressUtc, Reason FROM @r;
'@).Replace('__HSCOL__', $hsCol).Replace('__HSEXPR__', $hsExpr)
}

function Get-SIHeartbeatDataOutFieldNames {
    <#
        PURE. #1188 The keys of one DataOut entry: the agreed ones; + the kept-open count (DataOutKeptOpenField) at the end ONLY
        while DataOutSendKeptOpen is on (ON since Invardia's backend accepts the key; off = the fourteen agreed keys only).
    #>
    $c = $script:SIHeartbeatFields
    if ($c.DataOutSendKeptOpen) { return , [string[]]@(@($c.Fields.DataOut) + @([string]$c.DataOutKeptOpenField)) }
    , [string[]]@($c.Fields.DataOut)
}

function Get-SIHeartbeatDataOutHeldReason {
    <# PURE. The closed-list reason of a hold, from its text (the check's summary, the run's why): never free text. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $t = "$Text"
    $c = $script:SIHeartbeatFields
    if ($t -match '(?i)would be cut|longer than the column') { return 'column-too-long' }
    # 3.1.77 (behind DataOutSendMissingColumnReason, off = 'other' as before): "the column X is missing in T: its values would be lost"
    if ($c.DataOutSendMissingColumnReason -and $t -match '(?i)\bthe column \S+ is missing in \S+: its values would be lost') { return [string]$c.DataOutMissingColumnReason }
    if ($t -match '(?i)by label|column mappings?|\bmapping\b') { return 'mapping' }
    if ($t -match '(?i)\b40[13]\b|sign-in|refused the request|api key|credential|\brole\b|password') { return 'auth' }
    if ($t -match '(?i)could not be (reached|found)|not reachable|unreachable|\bDNS\b|\bTLS\b|connection|timed? ?out|no connection') { return 'connection' }
    'other'
}

function Get-SIHeartbeatDataOutTrust {
    <#
        PURE. #1237 The data sync's trust record (a K 'trust' row of Get-SIHeartbeatDataOutSql: Reason = 'held=1;since=..;
        collection=..;trusted=..;at=..', EndedAt = when written) -> @{ Held; HeldSinceUtc; NewestTrustedUtc; AtUtc } (times as
        ISO-8601 UTC texts or $null; AtUtc falls back to when the row was written), or $null (no row / not a record).
    #>
    param([AllowNull()]$Row)
    if ($null -eq $Row) { return $null }
    $txt = Get-SIHeartbeatRowValue $Row 'Reason'; if ($txt -is [DBNull]) { $txt = $null }
    $kv = @{}
    foreach ($p in ("$txt" -split ';')) { $i = $p.IndexOf('='); if ($i -gt 0) { $kv[$p.Substring(0, $i).Trim().ToLowerInvariant()] = $p.Substring($i + 1).Trim() } }
    if (-not $kv.ContainsKey('held')) { return $null }
    $at = ConvertTo-SIHeartbeatUtc $kv['at']
    if (-not $at) { $w = Get-SIHeartbeatRowValue $Row 'EndedAt'; if ($w -isnot [DBNull]) { $at = ConvertTo-SIHeartbeatUtc $w } }
    [pscustomobject]@{ Held = ($kv['held'] -eq '1'); HeldSinceUtc = (ConvertTo-SIHeartbeatUtc $kv['since']); NewestTrustedUtc = (ConvertTo-SIHeartbeatUtc $kv['trusted']); AtUtc = $at }
}

function Get-SIHeartbeatDataOut {
    <#
        PURE. The DataOut entries from -Rows (Get-SIHeartbeatDataOutSql) at -NowUtc: one per output, running first, then the
        newest; at most 10. A batch still 'writing' with no run row of its run that ended after it started is RUNNING (its
        phase, rows, rate; stalled = no progress for 10 minutes); otherwise the output's newest run: idle (complete / partial),
        held (+ heldReason, + si-snow-1301 for a ServiceNow output held by its check) or failed. A switched-off or what-if
        output is left out. Returns ONE array (possibly empty).
        #1237: when the data sync's newest decision HELD data out because the collection is not trusted (K 'trust', while
        DataOutSendTrustHold is on), that hold IS the newest attempt of every output whose last run started before it: phase /
        lastResult 'held', heldReason 'untrusted', started / ended = when it was held, no batch and no row counts (nothing was
        sent), + heldSinceUtc / newestTrustedUtc after the other keys, each only when known. A running send is never changed.
    #>
    param([AllowNull()][object[]]$Rows, [Parameter(Mandatory)][datetime]$NowUtc)
    $c = $script:SIHeartbeatFields
    $v = { param($r, $n) $x = Get-SIHeartbeatRowValue $r $n; if ($x -is [DBNull]) { $null } else { $x } }
    $byOut = [ordered]@{}
    $trust = $null; $week = @{}
    $weekKey = [string]$c.DataOutReplacedWeekField
    foreach ($r in @($Rows | Where-Object { $null -ne $_ })) {
        if ([string](& $v $r 'K') -eq 'trust') { if ($null -eq $trust) { $trust = Get-SIHeartbeatDataOutTrust -Row $r }; continue }
        $o = ([string](& $v $r 'OutputId')).Trim().ToLowerInvariant()
        if (-not ($o -cmatch '^[a-z0-9-]{1,64}$')) { continue }
        if ([string](& $v $r 'K') -eq 'week') { if ([string](& $v $r 'Reason') -cmatch '^\d{1,15}$') { $week[$o] = [long]$Matches[0] }; continue }
        if (-not $byOut.Contains($o)) { $byOut[$o] = @{ Batch = $null; Run = $null } }
        $k = [string](& $v $r 'K')
        if ($k -notin 'batch', 'run') { continue }
        $slot = $(if ($k -eq 'batch') { 'Batch' } else { 'Run' })
        # one per output and kind -- the newest (the read gives one; a second row never replaces a newer one)
        $have = $byOut[$o][$slot]
        if ($have) { $ta = ConvertTo-SIHeartbeatTime (& $v $have 'StartedAt'); $tb = ConvertTo-SIHeartbeatTime (& $v $r 'StartedAt'); if ($null -ne $ta -and ($null -eq $tb -or $tb -le $ta)) { continue } }
        $byOut[$o][$slot] = $r
    }
    $codes = @(); try { $codes = @(Get-SIErrorCatalogue | ForEach-Object { [string]$_.code }) } catch { $codes = @() }
    $int = { param($x) ConvertTo-SIHeartbeatInt $x }
    $rate = { param($rows, $from, $to) $a = ConvertTo-SIHeartbeatTime $from; $b = ConvertTo-SIHeartbeatTime $to; $n = ConvertTo-SIHeartbeatInt $rows
              if ($null -eq $a -or $null -eq $b -or $null -eq $n -or $b -le $a) { return $null }; ConvertTo-SIHeartbeatNumber ($n / ($b - $a).TotalSeconds) }
    $bid = { param($x) $s = [string]$x; if ($s -cmatch '^[A-Za-z0-9._:-]{1,64}$') { $s } else { $null } }
    $entries = New-Object System.Collections.Generic.List[object]
    foreach ($o in $byOut.Keys) {
        $b = $byOut[$o].Batch; $r = $byOut[$o].Run
        $bStart = $(if ($b) { ConvertTo-SIHeartbeatTime (& $v $b 'StartedAt') } else { $null })
        $rEnd = $(if ($r) { ConvertTo-SIHeartbeatTime (& $v $r 'EndedAt') } else { $null })
        $running = ($b -and [string](& $v $b 'State') -eq 'writing' -and -not ($null -ne $rEnd -and $null -ne $bStart -and $rEnd -ge $bStart))
        $e = [ordered]@{}
        if ($running) {
            $ph = [string](& $v $b 'Phase'); if ($c.DataOutRunPhases -cnotcontains $ph) { $ph = 'send' }
            $lp = & $v $b 'LastProgressUtc'
            $since = ConvertTo-SIHeartbeatTime $(if ($null -ne $lp) { $lp } else { & $v $b 'StartedAt' })
            $e = [ordered]@{ output = $o; phase = $ph; batchId = (& $bid (& $v $b 'BatchId')); startedUtc = (ConvertTo-SIHeartbeatUtc (& $v $b 'StartedAt'))
                             rowsPlanned = (& $int (& $v $b 'RowsPlanned')); rowsSent = (& $int (& $v $b 'RowsSent')); rowsHeld = (& $int (& $v $b 'RowsHeld'))
                             rowsPerSec = (& $rate (& $v $b 'RowsSent') (& $v $b 'StartedAt') $lp); lastProgressUtc = (ConvertTo-SIHeartbeatUtc $lp)
                             stalled = [bool]($null -ne $since -and ($NowUtc - $since).TotalMinutes -ge [int]$c.DataOutStallMinutes)
                             lastEndedUtc = $(if ($r) { ConvertTo-SIHeartbeatUtc (& $v $r 'EndedAt') } else { $null }); lastResult = $null; lastErrorCode = $null; heldReason = $null }
            if ($r) { $e.lastResult = switch ([string](& $v $r 'State')) { 'success' { 'complete' } 'partial' { 'partial' } 'held' { 'held' } 'source-empty' { 'held' } 'failed' { 'failed' } default { $null } } }
            # #1188 prepared: the kept-open rows (not seen this run) -- only sent while DataOutSendKeptOpen is on
            $e[[string]$c.DataOutKeptOpenField] = & $int (& $v $b 'KeptOpenRows')
            $sortAt = $(if ($null -ne $since) { $since } else { $NowUtc })
            $names = [string[]](Get-SIHeartbeatDataOutFieldNames)
            if ($week.ContainsKey($o)) { $e[$weekKey] = $week[$o]; $names += $weekKey }
            $entries.Add([pscustomobject]@{ Running = $true; At = $sortAt; Entry = (New-SIHeartbeatOrdered -Names $names -Values $e) })
            continue
        }
        # the newest finished run of the output: its run row, else the batch's own end
        $outcome = $(if ($r) { [string](& $v $r 'State') } elseif ($b) { switch ([string](& $v $b 'State')) { 'complete' { 'success' } 'held' { 'held' } 'failed' { 'failed' } default { '' } } } else { '' })
        $res = switch ($outcome) { 'success' { 'complete' } 'partial' { 'partial' } 'held' { 'held' } 'source-empty' { 'held' } 'failed' { 'failed' } default { $null } }
        if ($null -eq $res) { continue }   # off, what-if, not known: no entry
        $ph = switch ($res) { 'held' { 'held' } 'failed' { 'failed' } default { 'idle' } }
        $same = ($b -and (-not $r -or [string](& $v $b 'RunId') -eq [string](& $v $r 'RunId')))
        $why = @($(if ($r) { [string](& $v $r 'Reason') }), $(if ($same) { [string](& $v $b 'Reason') })) -join ' '
        $hr = $(if ($res -eq 'held') { Get-SIHeartbeatDataOutHeldReason -Text $why } else { $null })
        $code = $null
        if ($res -eq 'held' -and $o -like 'servicenow-*' -and $outcome -eq 'held' -and $hr -ne 'other' -and $codes -ccontains [string]$c.DataOutSnowHeldCode) { $code = [string]$c.DataOutSnowHeldCode }
        $st = $(if ($r) { & $v $r 'StartedAt' } else { & $v $b 'StartedAt' }); $en = $(if ($r) { & $v $r 'EndedAt' } else { & $v $b 'EndedAt' })
        $e = [ordered]@{ output = $o; phase = $ph; batchId = $(if ($same) { & $bid (& $v $b 'BatchId') } else { $null }); startedUtc = (ConvertTo-SIHeartbeatUtc $st)
                         rowsPlanned = $(if ($same) { & $int (& $v $b 'RowsPlanned') } else { $null }); rowsSent = $(if ($same) { & $int (& $v $b 'RowsSent') } else { $null })
                         rowsHeld = $(if ($same) { & $int (& $v $b 'RowsHeld') } else { $null })
                         rowsPerSec = $(if ($same) { & $rate (& $v $b 'RowsSent') (& $v $b 'StartedAt') (& $v $b 'EndedAt') } else { $null })
                         lastProgressUtc = $(if ($same) { ConvertTo-SIHeartbeatUtc (& $v $b 'LastProgressUtc') } else { $null }); stalled = $false
                         lastEndedUtc = (ConvertTo-SIHeartbeatUtc $en); lastResult = $res; lastErrorCode = $code; heldReason = $hr }
        # #1188 prepared: the kept-open rows (not seen this run) -- only sent while DataOutSendKeptOpen is on
        $e[[string]$c.DataOutKeptOpenField] = $(if ($same) { & $int (& $v $b 'KeptOpenRows') } else { $null })
        $at = ConvertTo-SIHeartbeatTime $en; if ($null -eq $at) { $at = ConvertTo-SIHeartbeatTime $st }; if ($null -eq $at) { $at = [datetime]::MinValue }
        $names = Get-SIHeartbeatDataOutFieldNames
        # 3.1.77 (DataOutSendHeldSince, off = as before): a held entry says since when -- the first held run after the output's
        # newest complete / partial run -- a soft key after the others, only when known (never null)
        if ($c.DataOutSendHeldSince -and $res -eq 'held' -and $r) {
            $hs = ConvertTo-SIHeartbeatUtc (& $v $r 'HeldSince')
            if ($hs) { $e[[string]$c.DataOutHeldSinceField] = [string]$hs; $names = @($names) + @([string]$c.DataOutHeldSinceField) }
        }
        # #1237: the data sync held data out AFTER this output's newest run started -- that hold is the output's newest attempt
        $holdAt = $(if ($c.DataOutSendTrustHold -and $trust -and $trust.Held -and $trust.AtUtc) { ConvertTo-SIHeartbeatTime $trust.AtUtc } else { $null })
        $lastStart = ConvertTo-SIHeartbeatTime $st; if ($null -eq $lastStart) { $lastStart = $at }
        if ($null -ne $holdAt -and $holdAt -ge $lastStart) {
            foreach ($k in 'batchId', 'rowsPlanned', 'rowsSent', 'rowsHeld', 'rowsPerSec', 'lastProgressUtc', 'lastErrorCode') { $e[$k] = $null }
            $e.phase = 'held'; $e.lastResult = 'held'; $e.heldReason = [string]$c.DataOutTrustHeldReason; $e.stalled = $false
            $e.startedUtc = [string]$trust.AtUtc; $e.lastEndedUtc = [string]$trust.AtUtc
            $e[[string]$c.DataOutKeptOpenField] = $null
            # the two SOFT keys, after the others, each only when known (never null) -- the trust hold's own heldSinceUtc replaces
            # the run's (3.1.77), never a key twice
            foreach ($k in @($c.DataOutTrustFields)) { if ($e.Contains($k)) { $e.Remove($k) } }
            $names = @(@($names) | Where-Object { @($c.DataOutTrustFields) -notcontains $_ })
            foreach ($k in @($c.DataOutTrustFields)) { if ($trust.$k) { $e[$k] = [string]$trust.$k; $names = @($names) + @([string]$k) } }
            $at = $holdAt
        }
        if ($week.ContainsKey($o)) { $e[$weekKey] = $week[$o]; $names = @($names) + @($weekKey) }
        $entries.Add([pscustomobject]@{ Running = $false; At = $at; Entry = (New-SIHeartbeatOrdered -Names $names -Values $e) })
    }
    , [object[]]@($entries | Sort-Object -Property @{ Expression = { $_.Running }; Descending = $true }, @{ Expression = { $_.At }; Descending = $true } | Select-Object -First ([int]$c.MaxDataOut) | ForEach-Object { $_.Entry })
}

# =====================================================================================================================
#  The size limit -- PURE over the record
# =====================================================================================================================
#  BuildPool (framework rule 11g) -- PURE
# =====================================================================================================================
function Resolve-SIHeartbeatWebAppAlwaysOn {
    <#
        PURE (#1548, WEBAPP-ONDEMAND-1). Does the web app run 24 x 7? -Setting: WebAppAlwaysOn (cfg.Setting's ValueJson, else
        the run's config); -Tag: the app's tag invardia-webapp-alwayson. The setting when it is set, else the tag, else the
        product's default (WebAppAlwaysOnDefault). THE SAME RULE as setup\_shared\SI-JobSizing.ps1 Resolve-SIWebAppAlwaysOn,
        which the updater applies (the engine image does not carry that file; a test keeps the two equal). @{ On; Source }.
    #>
    param([AllowNull()]$Setting, [AllowNull()][AllowEmptyString()][string]$Tag = '')
    $parse = { param($v) $t = "$v".Trim().Trim('"').ToLowerInvariant(); if ($t -in @('true', '1', 'on', 'yes', '$true')) { $true } elseif ($t -in @('false', '0', 'off', 'no', '$false')) { $false } else { $null } }
    $s = & $parse $Setting
    if ($null -ne $s) { return [pscustomobject]@{ On = [bool]$s; Source = 'setting' } }
    $t = & $parse $Tag
    if ($null -ne $t) { return [pscustomobject]@{ On = [bool]$t; Source = 'tag' } }
    [pscustomobject]@{ On = [bool]$script:SIHeartbeatFields.WebAppAlwaysOnDefault; Source = 'default' }
}

function Get-SIHeartbeatWebAppAlwaysOnSource {
    <#
        PURE (WEBAPP-ONDEMAND-1 v3 point 9, HEARTBEAT-FIELDS v9 Sizing.webAppAlwaysOnSource): where the install's 24 x 7 /
        on-demand choice came from -- closed list default | install | settings | support:
          * the setting row WebAppAlwaysOn in cfg.Setting (the Settings page) = settings;
          * the run's config or the updater's job variable (both written at install) = install;
          * the app's tag invardia-webapp-alwayson: written by the install (install) -- or by the Support app's sizing script
            (setup\Set-SISizing.ps1, which records the tag VALUE it wrote and when in cfg.InstallState 'SizingSupport') = support,
            but ONLY while the live tag still holds exactly that value: a tag rewritten since (another value) is the install's;
            a setting or the install's config / job variable always wins over the tag (they are read first);
          * nothing set = default.
        -Resolved: Resolve-SIHeartbeatWebAppAlwaysOn's answer; -SettingFrom: settings | install (which candidate gave the value);
        -Tag: the app's live tag value.
    #>
    param($Resolved, [AllowEmptyString()][string]$SettingFrom = '', [object[]]$Rows = @(), [AllowNull()][AllowEmptyString()][string]$Tag = '')
    if (-not $Resolved) { return $null }
    switch ([string]$Resolved.Source) {
        'setting' { if ($SettingFrom -in @('settings', 'install')) { return $SettingFrom }; return 'settings' }
        'tag' {
            $sup = @(Get-SIHeartbeatRowsOf $Rows 'state' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Name') -eq 'SizingSupport' })[0]
            $wrote = $null
            if ($sup) { try { $j = [string](Get-SIHeartbeatRowValue $sup 'Txt') | ConvertFrom-Json -ErrorAction Stop; if ($j.PSObject.Properties['webAppAlwaysOn'] -and $j.webAppAlwaysOn) { $wrote = "$($j.webAppAlwaysOn.value)".Trim() } } catch { $wrote = $null } }
            if ($wrote -and "$Tag".Trim() -and $wrote -ieq "$Tag".Trim()) { return 'support' }
            return 'install'
        }
        default { return 'default' }
    }
}

function Get-SIHeartbeatWebAppIdleHours {
    <#
        PURE (WEBAPP-ONDEMAND-1 v3 point 9, HEARTBEAT-FIELDS v9 Sizing.webAppIdleHours24h): the idle reading the updater kept in
        its 'Sizing' record (setup\_shared\SI-SizingRule.ps1 Get-SIWebAppIdleRecord), or $null = LEFT OUT. The omission rules
        win over the repeat: no reading kept (a failed read, the first 24 h after an install or a change) = out; a reading 26 h
        old or older = out; a reading not at least 24 h after the choice took effect, or taken for another choice than the one
        the app runs now (a change since the read) = out; a value that is not a whole number 0..24 = out. Otherwise the last
        reading, repeated on every heartbeat. Never a 0 for anything but a reading of 0.
    #>
    param($State, [AllowNull()]$AlwaysOn = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not $State) { return $null }
    $p = { param($n) if ($State.PSObject.Properties[$n]) { $State.$n } else { $null } }
    # a time as stored (ISO text; PowerShell 7's ConvertFrom-Json may already have made it a DateTime) -> UTC, or $null
    $toUtc = { param($v) if ($null -eq $v) { return $null }; if ($v -is [datetime]) { if ($v.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($v, [DateTimeKind]::Utc) }; return $v.ToUniversalTime() }; $d = [datetime]::MinValue; if ([datetime]::TryParse("$v", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$d)) { $d } else { $null } }
    $h = & $p 'webAppIdleHours24h'
    if ($null -eq $h -or "$h" -notmatch '^\d+$' -or [int]$h -gt 24) { return $null }
    $read = & $toUtc (& $p 'webAppIdleReadUtc')
    if (-not $read) { return $null }
    $now = $NowUtc.ToUniversalTime()
    if ($read -gt $now.AddMinutes(5) -or ($now - $read).TotalHours -ge 26) { return $null }
    $since = & $toUtc (& $p 'webAppChoiceSinceUtc')
    if ($since -and ($read - $since).TotalHours -lt 24) { return $null }
    $recOn = & $p 'webAppAlwaysOn'
    if ($null -ne $AlwaysOn -and $recOn -is [bool] -and [bool]$recOn -ne [bool]$AlwaysOn) { return $null }
    [int]$h
}

function ConvertTo-SIHeartbeatSizingItem {
    <#
        PURE (#1548). ONE Sizing.items entry exactly as Invardia's validator takes it (heartbeatstate.ts:106-114, :121), from a
        record item -Item (setup\_shared\SI-SizingRule.ps1 New-SISizingItem) -- or $null when it cannot be one (no valid name or
        kind). Every other key only when it passes: numbers >= 0 and under their caps (SizingNumMax), the sql load keys on an
        sql item only, sku a short size or tier, autoRaises at most 3 newest first with all four keys (any other reason sent as
        'other'; an sql item none), minReplicas a whole number 0-30, overridePinned true / false. 'alwaysOn' is never sent (not
        an item key at Invardia: WEBAPP-ONDEMAND-1 point 4 reports the choice only as Sizing.webAppAlwaysOn).
    #>
    param($Item)
    $c = $script:SIHeartbeatFields
    if ($null -eq $Item -or $Item -is [string] -or $Item -is [array]) { return $null }
    $p = { param($n) if ($Item.PSObject.Properties[$n]) { $Item.$n } else { $null } }
    $name = "$(& $p 'name')".Trim(); $kind = "$(& $p 'kind')".Trim()
    if ($name -cnotmatch $c.SizingNameRe -or @($c.SizingKinds) -cnotcontains $kind) { return $null }
    $num = { param($v, $max) if ($null -eq $v -or $v -is [bool]) { return $null }; $d = 0.0; if ([double]::TryParse("$v", [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$d) -and -not [double]::IsNaN($d) -and -not [double]::IsInfinity($d) -and $d -ge 0) { $r = [Math]::Round($d, 2); if ($r -le [double]$max) { $r } else { $null } } else { $null } }
    $size = { param($v) $t = "$v".Trim(); if ($t -cmatch $c.SizingSizeRe) { $t } else { $null } }
    $v = [ordered]@{ name = $name; kind = $kind }
    foreach ($n in @($c.Fields.SizingItem)) {
        if ($n -in 'name', 'kind', 'sku', 'autoRaises', 'minReplicas', 'overridePinned') {
            if ($n -eq 'sku') { $s = & $size (& $p 'sku'); if ($s) { $v.sku = $s } }
            elseif ($n -eq 'autoRaises' -and $kind -cne 'sql') {
                $ars = New-Object System.Collections.Generic.List[object]
                foreach ($a in @(@(& $p 'autoRaises') | Where-Object { $_ -and -not ($_ -is [string]) } | Sort-Object { [string](ConvertTo-SIHeartbeatUtc $_.atUtc) } -Descending)) {
                    if ($ars.Count -ge [int]$c.MaxSizingRaises) { break }
                    # every key is required at Invardia (:111): an entry missing one is left out, never sent half
                    $at = ConvertTo-SIHeartbeatUtc $a.atUtc; $f = & $size $a.from; $t = & $size $a.to
                    if (-not $at -or -not $f -or -not $t) { continue }
                    $r = "$($a.reason)".Trim()
                    $ars.Add([pscustomobject][ordered]@{ atUtc = $at; from = $f; to = $t; reason = $(if (@($c.SizingReasons) -ccontains $r) { $r } else { 'other' }) })
                }
                if ($ars.Count) { $v.autoRaises = [object[]]$ars.ToArray() }
            }
            elseif ($n -eq 'minReplicas') {
                $mr = & $p 'minReplicas'
                if ($null -ne $mr -and -not ($mr -is [bool])) { $mi = ConvertTo-SIHeartbeatInt $mr; if ($null -ne $mi -and $mi -le [int]$c.SizingMaxReplicas) { $v.minReplicas = [int]$mi } }
            }
            elseif ($n -eq 'overridePinned') { $op = & $p 'overridePinned'; if ($op -is [bool]) { $v.overridePinned = $op } }
            continue
        }
        if ($kind -cne 'sql' -and @($c.SizingSqlOnly) -ccontains $n) { continue }
        $x = & $num (& $p $n) $c.SizingNumMax[$n]; if ($null -ne $x) { $v[$n] = $x }
    }
    [pscustomobject]$v
}

function Get-SIHeartbeatWebAppLive {
    <#
        PURE (#1548). The web app's LIVE values from its ARM record -App (as a containerApps GET / list returns it): @{ Name;
        ReservedCpu; ReservedMemGi; MinReplicas; Tag } -- MinReplicas = template.scale.minReplicas (not set = 0, the platform's
        default), the size of its FIRST container (the web container), Tag = its invardia-webapp-alwayson. $null = no record.
    #>
    param($App)
    if ($null -eq $App -or $App -is [string]) { return $null }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $get = { param($o, [string[]]$path) foreach ($k in $path) { if ($null -eq $o -or -not ($o.PSObject.Properties[$k])) { return $null }; $o = $o.$k }; $o }
    $mr = 0; $m = & $get $App @('properties', 'template', 'scale', 'minReplicas'); if ($null -ne $m) { $mi = ConvertTo-SIHeartbeatInt $m; if ($null -ne $mi) { $mr = [int]$mi } }
    $c0 = @(@(& $get $App @('properties', 'template', 'containers')) | Where-Object { $_ })[0]
    $cpu = $null; $mem = $null
    if ($c0 -and $c0.PSObject.Properties['resources'] -and $c0.resources) {
        $d = 0.0; if ([double]::TryParse("$($c0.resources.cpu)", [Globalization.NumberStyles]::Float, $inv, [ref]$d)) { $cpu = $d }
        $ms = "$($c0.resources.memory)".Trim()
        if ($ms -match '^(\d+(\.\d+)?)\s*Gi$') { $mem = [double]::Parse($Matches[1], $inv) } elseif ($ms -match '^(\d+(\.\d+)?)\s*Mi$') { $mem = [double]::Parse($Matches[1], $inv) / 1024 }
    }
    $tag = ''; $tg = & $get $App @('tags'); if ($tg -and $tg.PSObject.Properties[$script:SIHeartbeatFields.WebAppAlwaysOnTag]) { $tag = [string]$tg.($script:SIHeartbeatFields.WebAppAlwaysOnTag) }
    [pscustomobject]@{ Name = [string]$App.name; ReservedCpu = $cpu; ReservedMemGi = $mem; MinReplicas = $mr; Tag = $tag }
}

function Get-SIHeartbeatWebAppNames {
    <#
        #1548 review 1. Every name the install's web app may have, in order, no duplicates (case-insensitive): the install's own
        (Get-SIInstallNameCandidates -Role web: the install record $global:SI_InstallNames, the updater's variable, today's
        name -- when SI-InstallNames.ps1 is loaded), then WebAppMoreNames (ca-si-web: the name after the move; ca-si-management).
    #>
    $out = New-Object System.Collections.Generic.List[string]
    $cands = @()
    if (Get-Command -Name Get-SIInstallNameCandidates -ErrorAction SilentlyContinue) { try { $cands = @(Get-SIInstallNameCandidates -Role web) } catch { $cands = @() } }
    foreach ($n in @($cands) + @($script:SIHeartbeatFields.WebAppMoreNames)) {
        $t = "$n".Trim()
        if ($t -and -not @($out | Where-Object { $_ -ieq $t }).Count) { $out.Add($t) }
    }
    $out.ToArray()
}

function Get-SIHeartbeatSignIn {
    <#
        PURE (#1567, framework HEARTBEAT-FIELDS SignIn, 12.11g CR7 -- the SAME rule PIM (PIM-BuiltinAuth.ps1 Get-PimSignInLayer)
        and EPS (EPS-Uplink.ps1 Get-EpsUplinkSignInLayer) use): the web app's sign-in layer, read from the RUNNING app, never a
        config file. -WebApp = its ARM record (a containerApps list item); -AuthConfig = its authConfigs/current answer ($null =
        none); -AuthRead = that read was answered (200, or 404 = never configured).
          a container named signin-front                 -> { layer signin-front, version = its image tag up to the first '-'
                                                             (signin-front:1.2.1-src-<hash> -> 1.2.1; not a version = left out) }
          else authConfigs/current platform.enabled true -> { layer easyauth }
          else, the auth read answered                   -> { layer none }   (an OPEN web app is reported, never left out)
        $null (the field is LEFT OUT) = no web app record, or the auth read did not answer.
        #1654 (Invardia 2026-12-10, INSTALLS-SIGNIN-READ-1): version is NEVER empty -- the front's version as above; with
        Easy Auth the platform's authentication version (authConfigs/current properties.platform.runtimeVersion, the same
        read; a leading '~' stripped: '~1' -> '1'); a value that is then not a version, an unreadable one, the layer 'none' and
        a front tag that is not a version = the literal 'none' (Get-SIHeartbeatSignInVersion).
    #>
    param($WebApp, $AuthConfig, [bool]$AuthRead)
    if ($null -eq $WebApp -or $WebApp -is [string]) { return $null }
    $none = [string]$script:SIHeartbeatFields.SignInVersionNone
    $cs = @()
    try { $cs = @($WebApp.properties.template.containers | Where-Object { $_ }) } catch { $cs = @() }
    $front = @($cs | Where-Object { [string]$_.name -ieq [string]$script:SIHeartbeatFields.SignInFrontContainer })[0]
    if ($front) {
        $o = [ordered]@{ layer = 'signin-front'; version = $none }
        $img = [string]$front.image
        $tag = if ($img -match ':([^:/@]+)$') { $Matches[1] } else { '' }
        $ver = ($tag -split '-', 2)[0]
        if ($ver -cmatch '^\d{1,4}(\.\d{1,6}){1,3}$') { $o.version = $ver }
        return [pscustomobject]$o
    }
    $en = $false
    try { if ($AuthConfig -and $AuthConfig.properties -and $AuthConfig.properties.platform) { $en = ($AuthConfig.properties.platform.enabled -eq $true) } } catch { $en = $false }
    if ($en) {
        $rv = $null
        try { $rv = $AuthConfig.properties.platform.runtimeVersion } catch { $rv = $null }
        return [pscustomobject][ordered]@{ layer = 'easyauth'; version = (Get-SIHeartbeatSignInVersion -Value $rv) }
    }
    if ($AuthRead) { return [pscustomobject][ordered]@{ layer = 'none'; version = $none } }
    $null
}

function Get-SIHeartbeatSignInVersion {
    <# PURE (#1654). Easy Auth's runtime version as SignIn.version: ONE leading '~' stripped, then the value when it matches
       Invardia's version shape (^[0-9A-Za-z.+-]{1,50}$), else the literal 'none' -- never empty. #>
    param($Value)
    $v = if ($Value -is [string]) { $Value.Trim() } else { '' }
    if ($v.StartsWith('~')) { $v = $v.Substring(1) }
    if ($v -cmatch [string]$script:SIHeartbeatFields.SignInVersionPattern) { return $v }
    [string]$script:SIHeartbeatFields.SignInVersionNone
}

function Find-SIHeartbeatWebApp {
    <# PURE (#1548). The web app among -Apps (a containerApps list): the first of -Names (in order) that an app carries; $null = none. #>
    param([object[]]$Apps = @(), [string[]]$Names = @())
    foreach ($n in @($Names)) {
        $a = @(@($Apps) | Where-Object { $_ -and [string]$_.name -ieq $n })[0]
        if ($a) { return $a }
    }
    $null
}

function Get-SIHeartbeatWebAppKql {
    <#
        PURE (3.1.86, WEBAPP-HEALTH-SIGNAL-1). The ONE Log Analytics query behind the WebApp block: the Container Apps system
        log of the web app -App (its replicas are named '<app>--<revision>-...') over the last WebAppLookbackHours (48 h: a
        replica's first start inside the 24 h counted is never taken for a restart -- its scheduling is in the lookback).
        Rows (K, T, Replica, Reason, Log, N):
          e   the replica / container events (AssigningReplica, ContainerStarted, ContainerTerminated, ContainerCrashing),
              newest WebAppMaxEvents, the log text cut at 300
          p   the failed health probes (ProbeFailed) of each replica per 5 minutes, the last 24 h (the reason of a restart)
          p1  the failed health probes of the last hour (one row, 0 when none)
          w   the events of the WHOLE environment in the last 24 h (one row): 0 = the system log does not reach the
              workspace, so no event of the web app does not mean "no restart" -- the block is left out
        $null for a name that is not an app name (never put into the query).
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$App, [Parameter(Mandatory)][datetime]$NowUtc)
    $c = $script:SIHeartbeatFields
    if ($App -cnotmatch $c.WebAppNameRe) { return $null }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $u = $NowUtc.ToUniversalTime()
    $f = { param([datetime]$d) $d.ToString('yyyy-MM-ddTHH:mm:ssZ', $inv) }
    $tbl = [string]$c.WebAppLogTable
    ("let t1 = datetime({0}); let t24 = datetime({1}); let tL = datetime({2}); let h1 = datetime({3}); " -f (& $f $u), (& $f $u.AddHours(-24)), (& $f $u.AddHours(-[int]$c.WebAppLookbackHours)), (& $f $u.AddHours(-1))) +
    ("let ev = {0} | where TimeGenerated between (tL .. t1) | where ReplicaName startswith '{1}--'; " -f $tbl, $App) +
    "union " +
    ("(ev | where Reason in ('AssigningReplica', 'ContainerStarted', 'ContainerTerminated', 'ContainerCrashing') | top {0} by TimeGenerated desc " -f [int]$c.WebAppMaxEvents) +
    "| project K = 'e', T = TimeGenerated, Replica = ReplicaName, Reason, Log = substring(Log, 0, 300), N = long(null)), " +
    "(ev | where Reason == 'ProbeFailed' and TimeGenerated >= t24 | summarize N = count() by Replica = ReplicaName, T = bin(TimeGenerated, 5m) | extend K = 'p', Reason = '', Log = ''), " +
    "(ev | where Reason == 'ProbeFailed' and TimeGenerated >= h1 | summarize N = count() | extend K = 'p1', T = t1, Replica = '', Reason = '', Log = ''), " +
    ("({0} | where TimeGenerated between (t24 .. t1) | summarize N = count() | extend K = 'w', T = t1, Replica = '', Reason = '', Log = '')" -f $tbl)
}

function ConvertFrom-SIHeartbeatWebAppRows {
    <#
        PURE (3.1.86, WEBAPP-HEALTH-SIGNAL-1). The WebApp block from the rows of Get-SIHeartbeatWebAppKql, read at -NowUtc:
          a RESTART = a container that starts AGAIN inside its replica: a ContainerStarted of a replica that already started
                      the same container (the same start text) in the lookback, or of a replica whose scheduling is older
                      than the lookback. A replica's FIRST start (scale out, a new revision) is not a restart -- so SI never
                      names a restart 'deploy' or 'scale'.
          restarts1h / restarts24h  the restarts of the last hour / 24 h (at most WebAppCountMax)
          probeFailures1h           the failed health probes of the last hour (the p1 row)
          lastRestartUtc            the newest restart of the 24 h (null: none)
          lastRestartReason         oom (its container ended OOMKilled) | probe-failed (it ended on a probe, or the replica
                                    failed a probe within WebAppProbeNearMinutes before) | crash (it ended / crashed) | unknown
          readUtc                   -NowUtc
        THROWS when the answer is not whole -- no 'w' or 'p1' row, or no event of the environment at all in 24 h (its system
        log does not reach the workspace): the caller leaves the block out and says so, never zeros that are not known.
    #>
    param([object[]]$Rows = @(), [Parameter(Mandatory)][datetime]$NowUtc)
    $c = $script:SIHeartbeatFields
    $now = $NowUtc.ToUniversalTime()
    $rows = @(@($Rows) | Where-Object { $null -ne $_ })
    $one = { param($k) @($rows | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'K') -ceq $k })[0] }
    $w = & $one 'w'; $p1 = & $one 'p1'
    if ($null -eq $w -or $null -eq $p1) { throw 'the system log answer is not whole' }
    $wn = ConvertTo-SIHeartbeatInt (Get-SIHeartbeatRowValue $w 'N')
    if ($null -eq $wn -or $wn -le 0) { throw ('the Container Apps system log has no event in 24 h ({0} does not reach the workspace)' -f $c.WebAppLogTable) }
    $probes1h = ConvertTo-SIHeartbeatInt (Get-SIHeartbeatRowValue $p1 'N'); if ($null -eq $probes1h) { throw 'the failed probe count is not a number' }
    $ev = @($rows | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'K') -ceq 'e' } | ForEach-Object {
            $t = ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $_ 'T')
            if ($null -ne $t) { [pscustomobject]@{ T = $t; Replica = [string](Get-SIHeartbeatRowValue $_ 'Replica'); Reason = [string](Get-SIHeartbeatRowValue $_ 'Reason'); Log = [string](Get-SIHeartbeatRowValue $_ 'Log') } }
          } | Sort-Object -Property T)
    $pb = @($rows | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'K') -ceq 'p' } | ForEach-Object {
            $t = ConvertTo-SIHeartbeatTime (Get-SIHeartbeatRowValue $_ 'T')
            if ($null -ne $t) { [pscustomobject]@{ T = $t; Replica = [string](Get-SIHeartbeatRowValue $_ 'Replica') } } })
    $assigned = @{}; $started = @{}
    $restarts = New-Object System.Collections.Generic.List[object]
    foreach ($e in $ev) {
        if (-not $e.Replica) { continue }
        switch ($e.Reason) {
            'AssigningReplica' { $assigned[$e.Replica] = $true }
            'ContainerStarted' {
                $key = $e.Replica + '|' + $e.Log
                $prev = $(if ($started.ContainsKey($key)) { $started[$key] } else { $null })
                if ($null -ne $prev -or -not $assigned.ContainsKey($e.Replica)) { $restarts.Add([pscustomobject]@{ T = $e.T; Replica = $e.Replica; Since = $prev }) }
                $started[$key] = $e.T
            }
        }
    }
    $d24 = $now.AddHours(-24); $d1 = $now.AddHours(-1)
    $in24 = @($restarts | Where-Object { $_.T -ge $d24 -and $_.T -le $now })
    $n24 = @($in24).Count; $n1 = @($in24 | Where-Object { $_.T -ge $d1 }).Count
    $max = [int]$c.WebAppCountMax
    $lastUtc = $null; $reason = $null
    if ($n24) {
        $last = @($in24 | Sort-Object -Property T)[-1]
        $lastUtc = ConvertTo-SIHeartbeatUtc $last.T
        $from = if ($null -ne $last.Since) { $last.Since } else { $last.T.AddMinutes(-[int]$c.WebAppProbeNearMinutes) }
        $before = @($ev | Where-Object { $_.Replica -eq $last.Replica -and $_.T -ge $from -and $_.T -le $last.T -and $_.Reason -in @('ContainerTerminated', 'ContainerCrashing') })
        $near = $last.T.AddMinutes(-[int]$c.WebAppProbeNearMinutes - 5)
        $probed = @($pb | Where-Object { $_.Replica -eq $last.Replica -and $_.T -ge $near -and $_.T -le $last.T }).Count -gt 0
        $reason = if (@($before | Where-Object { $_.Log -match '(?i)OOMKilled|out of memory' }).Count) { 'oom' }
                  elseif ($probed -or @($before | Where-Object { $_.Log -match '(?i)probe' }).Count) { 'probe-failed' }
                  elseif ($before.Count) { 'crash' }
                  else { 'unknown' }
    }
    New-SIHeartbeatOrdered -Names $c.Fields.WebApp -Values ([ordered]@{
        restarts1h = [long][Math]::Min($n1, $max); restarts24h = [long][Math]::Min($n24, $max); probeFailures1h = [long][Math]::Min([long]$probes1h, $max)
        lastRestartUtc = $lastUtc; lastRestartReason = $reason; readUtc = (ConvertTo-SIHeartbeatUtc $now) })
}

function Resolve-SIHeartbeatSizingLiveRead {
    <# PURE (#1548). Is the web app's live read on? Two routes: the setting $global:SI_Uplink_SizingLiveRead and the job
       variable SI_UPLINK_SIZINGLIVEREAD (DATA-SI3-B004: no copied SI_CFG_ value any more). An 'off' (off / false / no / 0 /
       disabled, or $false) from ANY of them wins (review 3: an emergency switch must never be overridden by another route);
       anything else (also not set) = on. Not a cfg.Setting value (not in the settings catalog). -Value (the config) /
       -EnvValue (one value or a list: the job variables) override the reads (tests). #>
    param($Value = '__read__', $EnvValue = '__read__')
    $name = [string]$script:SIHeartbeatFields.SizingLiveReadSetting
    if ("$Value" -eq '__read__') { $Value = Get-Variable -Name $name -Scope Global -ValueOnly -ErrorAction SilentlyContinue }
    if ("$EnvValue" -eq '__read__') { $EnvValue = @([Environment]::GetEnvironmentVariable($name.ToUpperInvariant())) }
    foreach ($v in @(@($Value) + @($EnvValue))) {
        if ($null -eq $v) { continue }
        if ($v -is [bool]) { if (-not $v) { return $false }; continue }
        if ("$v".Trim().Trim('$').ToLowerInvariant() -in @('off', 'false', 'no', '0', 'disabled')) { return $false }
    }
    $true
}

function Test-SIHeartbeatHttpNotFound {
    <# PURE (3.1.83 review). $true only for an HTTP 404 of the resource itself (Invoke-SIAzRestRequest's "HTTP Status: 404"),
       never a 404 whose code names a missing subscription / resource group / parent, never a "not found" word alone. #>
    param([AllowEmptyString()][string]$Message)
    [bool]("$Message" -match '(?i)\bHTTP Status: 404\b' -and "$Message" -notmatch '(?i)\b(Subscription|ResourceGroup|ParentResource)NotFound\b')
}

function New-SIHeartbeatSizingReader {
    <#
        #1548 review 1/2. The Sizing block's ARM reader: { param($Path) } -> the parsed page, through ONE short call --
        Invoke-SIAzRestRequest -MaxAttempts 1 (a transient answer throws at once: no Retry-After wait, no retry)
        -TimeoutSec SizingArmTimeoutSec. $null when Invoke-SIAzRestRequest is not loaded: the caller then SKIPS the live read
        (review 3: never the long default reader) and says so.
        3.1.83 review: the SignIn reads use it too (the same list page); -AllowNotFound = the reader of the web app's
        authConfigs/current, where a 404 = $null (a sign-in setting the web app never had). No GetNewClosure (a closure's
        module cannot see the functions the job dot-sourced).
    #>
    param([switch]$AllowNotFound)
    if (-not (Get-Command -Name Invoke-SIAzRestRequest -ErrorAction SilentlyContinue)) { return $null }
    if ($AllowNotFound) {
        return {
            param($P)
            $u = if ("$P" -match '^https://') { [string]$P } else { 'https://management.azure.com' + $P }
            $r = Invoke-SIAzRestRequest -Method GET -Uri $u -AllowNotFound -MaxAttempts 1 -TimeoutSec ([int]$script:SIHeartbeatFields.SizingArmTimeoutSec) -What 'the web app''s sign-in setting (SignIn)'
            if (-not $r -or [string]::IsNullOrWhiteSpace([string]$r.Content)) { return $null }
            $r.Content | ConvertFrom-Json
        }
    }
    {
        param($P)
        $u = if ("$P" -match '^https://') { [string]$P } else { 'https://management.azure.com' + $P }
        $r = Invoke-SIAzRestRequest -Method GET -Uri $u -MaxAttempts 1 -TimeoutSec ([int]$script:SIHeartbeatFields.SizingArmTimeoutSec) -What 'the container apps list (Sizing)'
        if (-not $r -or [string]::IsNullOrWhiteSpace([string]$r.Content)) { return $null }
        $r.Content | ConvertFrom-Json
    }
}

function Get-SIHeartbeatSizing {
    <#
        PURE. #1509 SIZING-1 -- #1548: the Sizing block EXACTLY as Invardia's validator takes it (heartbeatstate.ts:91-121):
        { countedUtc, webAppAlwaysOn, items[<= 20] } at most SizingSendBytes, from
          * -Rows: cfg.InstallState 'Sizing' (the record the updater's sizing step and the 15-minute guard write,
            setup\_shared\SI-SizingRule.ps1 ConvertTo-SISizingStateJson) -- each item through ConvertTo-SIHeartbeatSizingItem;
          * -WebApp: the web app's ARM record read LIVE on this heartbeat (Get-SIHeartbeatWebAppLive): its item (named
            WebAppItemName, ca-si-management, whatever the app is called) goes FIRST with the live reserved size and minReplicas
            (the record's peaks and raises kept), and webAppAlwaysOn = Resolve-SIHeartbeatWebAppAlwaysOn of the setting and the
            app's tag. The setting as the updater reads it (Get-SIUpdateSetting): the K 'setting' row WebAppAlwaysOn, else
            -ConfigSetting (the run's config), else -EnvSetting (SI_UPDATER_WEBAPP_ALWAYSON); an empty value ('', '"', null)
            falls through to the next. Without a live read (-WebApp $null: not read, read off, or no web app) the record's web
            minReplicas and webAppAlwaysOn are LEFT OUT -- never a value from a record that may be days old.
          * -WebAppNames: every name the web app may have (Get-SIHeartbeatWebAppNames); a record app item under ANY of them (or
            under ca-si-management) is the web app's -- sent ONCE, as ca-si-management (the one of the live app's name first),
            never as a second app item with a stale minReplicas.
        countedUtc = the record's (when its reserved / peak values were counted), else -NowUtc. The items are RANKED (the web
        app, the SQL databases, the other apps, then the jobs) before Invardia's 20-item cut and the SizingSendBytes trim, which
        take from the end -- the jobs first; the count cut goes to -LeftOut. $null when there is nothing to send.
    #>
    param([object[]]$Rows, $WebApp = $null, [string]$WebAppName = '', [string[]]$WebAppNames = @(), [AllowNull()]$ConfigSetting = $null,
          [AllowNull()]$EnvSetting = $null, [datetime]$NowUtc = [datetime]::UtcNow,
          # #1548 review 2: how many items the cut left out (Invardia's 20 items / the byte limit), for the "leaves out" line
          [System.Collections.Generic.List[string]]$LeftOut = $null)
    $c = $script:SIHeartbeatFields
    $o = $null
    $row = @(Get-SIHeartbeatRowsOf $Rows 'state' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Name') -eq [string]$c.SizingState })[0]
    if ($row) {
        try { $o = [string](Get-SIHeartbeatRowValue $row 'Txt') | ConvertFrom-Json -ErrorAction Stop } catch { $o = $null }
        if ($null -eq $o -or $o -is [string] -or $o -is [array] -or -not $o.PSObject.Properties['items']) { $o = $null }
    }
    $live = Get-SIHeartbeatWebAppLive -App $WebApp
    $webNames = @(@($(if ($live -and $live.Name) { $live.Name }), $WebAppName) + @($WebAppNames) + @([string]$c.WebAppItemName) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() })
    $items = New-Object System.Collections.Generic.List[object]
    $web = $null; $webRank = [int]::MaxValue
    if ($o) {
        foreach ($i in @($o.items)) {
            $x = ConvertTo-SIHeartbeatSizingItem -Item $i
            if ($null -eq $x) { continue }
            # every record item of the web app (under any of its names) is ONE item: the one whose name comes first wins
            $rank = -1; for ($k = 0; $k -lt $webNames.Count; $k++) { if ($webNames[$k] -ieq [string]$x.name) { $rank = $k; break } }
            if ($x.kind -ceq 'app' -and $rank -ge 0) {
                if ($rank -lt $webRank) { $web = $x; $webRank = $rank }
                continue
            }
            $items.Add($x)
        }
    }
    $wao = $null; $waoSource = $null; $waoIdle = $null
    if ($live) {
        # the web app, LIVE: its reserved size and minimum replicas now; its 24 x 7 choice as the updater decides it
        $rec = [ordered]@{}
        if ($web) { foreach ($pp in @($web.PSObject.Properties)) { $rec[$pp.Name] = $pp.Value } }
        # the item's name is the one Invardia's daily check matches on (WebAppItemName), whatever the app is called here
        $rec.name = [string]$c.WebAppItemName; $rec.kind = 'app'
        if ($null -ne $live.ReservedCpu) { $rec.reservedCpu = $live.ReservedCpu } elseif ($rec.Contains('reservedCpu')) { $rec.Remove('reservedCpu') }
        if ($null -ne $live.ReservedMemGi) { $rec.reservedMemGi = $live.ReservedMemGi } elseif ($rec.Contains('reservedMemGi')) { $rec.Remove('reservedMemGi') }
        $rec.minReplicas = [int]$live.MinReplicas
        $web = ConvertTo-SIHeartbeatSizingItem -Item ([pscustomobject]$rec)
        $set = @(Get-SIHeartbeatRowsOf $Rows 'setting' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Name') -eq [string]$c.WebAppAlwaysOnSetting })[0]
        # the updater's order (Get-SIUpdateSetting): the Pro database's setting, the config, the job variable -- an empty one
        # ('', '""', null) is not set and falls through
        $isSet = { param($v) $t = "$v".Trim().Trim('"').Trim(); [bool]($t -and $t -ne 'null') }
        $sv = $null; $svFrom = ''
        $cands = @(@('settings', $(if ($set) { Get-SIHeartbeatRowValue $set 'Txt' })), @('install', $ConfigSetting), @('install', $EnvSetting))
        foreach ($cand in $cands) { if (& $isSet $cand[1]) { $sv = $cand[1]; $svFrom = [string]$cand[0]; break } }
        $waoRes = Resolve-SIHeartbeatWebAppAlwaysOn -Setting $sv -Tag $live.Tag
        $wao = [bool]$waoRes.On
        # WEBAPP-ONDEMAND-1 v3 point 9: where the choice came from (Get-SIHeartbeatWebAppAlwaysOnSource)
        $waoSource = Get-SIHeartbeatWebAppAlwaysOnSource -Resolved $waoRes -SettingFrom $svFrom -Rows $Rows -Tag $live.Tag
        $waoIdle = Get-SIHeartbeatWebAppIdleHours -State $o -AlwaysOn $wao -NowUtc $NowUtc
    } elseif ($web) {
        # no live read: the record's web minReplicas may be stale -- left out
        if ($web.PSObject.Properties['minReplicas']) { $web.PSObject.Properties.Remove('minReplicas') }
        $web.name = [string]$c.WebAppItemName
    }
    # #1548 review 2: RANKED before any cut -- the web app, the SQL databases, the other apps (MCP), then the jobs (the
    # updater records the jobs FIRST, so cutting from the end of its order dropped every SQL item and the MCP app); a cut
    # (Invardia's 20 items, the byte limit below) only ever takes jobs from the end, and is counted in -LeftOut
    $rankOf = { param($x) switch ([string]$x.kind) { 'sql' { 1 } 'app' { 2 } default { 3 } } }
    $ranked = New-Object System.Collections.Generic.List[object]
    if ($web) { $ranked.Add($web) }
    foreach ($r in 1, 2, 3) { foreach ($x in $items) { if ((& $rankOf $x) -eq $r) { $ranked.Add($x) } } }
    $items = $ranked
    $cut = 0
    while ($items.Count -gt [int]$c.MaxSizingItems) { $items.RemoveAt($items.Count - 1); $cut++ }
    if (-not $items.Count -and $null -eq $wao) { return $null }
    $cu = if ($o) { ConvertTo-SIHeartbeatUtc $o.countedUtc } else { $null }
    if (-not $cu) { $cu = ConvertTo-SIHeartbeatUtc $NowUtc }
    $build = {
        $out = [ordered]@{ countedUtc = $cu }
        if ($null -ne $wao) { $out.webAppAlwaysOn = $wao }
        if ($null -ne $wao -and $waoSource) { $out.webAppAlwaysOnSource = [string]$waoSource }
        if ($null -ne $wao -and $null -ne $waoIdle) { $out.webAppIdleHours24h = [int]$waoIdle }
        $out.items = [object[]]$items.ToArray()
        [pscustomobject]$out
    }
    $s = & $build
    # Invardia drops a block over SIZING_MAX_BYTES as a whole (:93, :545): the last items go first, the web app's stays
    while ($items.Count -gt 1 -and [System.Text.Encoding]::UTF8.GetByteCount((ConvertTo-Json -InputObject $s -Depth 8 -Compress)) -gt [int]$c.SizingSendBytes) {
        $items.RemoveAt($items.Count - 1); $cut++; $s = & $build
    }
    if ($cut -and $null -ne $LeftOut) { $LeftOut.Add(([string]$cut)) }
    $s
}

function Get-SIHeartbeatBuildPool {
    <#
        PURE. BuildPool from a private install's agent pool -Pool (as ARM returns it) and its registry's newest runs -Runs:
        { tier (string), count (int), building (any run Queued / Started / Running), checkedUtc (-NowUtc) }. $null = no pool
        (the field is left out: only an install that has an agent pool sends it), or a pool whose tier / count cannot be read.
    #>
    param($Pool, [object[]]$Runs = @(), [Parameter(Mandatory)][datetime]$NowUtc)
    if ($null -eq $Pool) { return $null }
    $c = $script:SIHeartbeatFields
    $props = if ($Pool.PSObject.Properties['properties']) { $Pool.properties } else { $null }
    if ($null -eq $props) { return $null }
    $tier = [string]$props.tier
    $cnt = ConvertTo-SIHeartbeatInt $props.count
    if (-not $tier -or $null -eq $cnt) { return $null }
    $building = $false
    foreach ($r in @($Runs)) {
        if ($null -eq $r) { continue }
        $st = ''
        if ($r.PSObject.Properties['properties'] -and $r.properties -and $r.properties.PSObject.Properties['status']) { $st = [string]$r.properties.status }
        elseif ($r.PSObject.Properties['status']) { $st = [string]$r.status }
        if (@($c.BuildPoolActiveRuns) -contains $st) { $building = $true; break }
    }
    New-SIHeartbeatOrdered -Names $c.Fields.BuildPool -Values ([ordered]@{ tier = $tier; count = [int]$cnt; building = [bool]$building; checkedUtc = (ConvertTo-SIHeartbeatUtc $NowUtc) })
}

# =====================================================================================================================
function Get-SIHeartbeatRecordBytes {
    param([Parameter(Mandatory)]$Record)
    [System.Text.Encoding]::UTF8.GetByteCount(($Record | ConvertTo-Json -Depth 10 -Compress))
}

function Limit-SIHeartbeatRecordSize {
    <#
        PURE (in place). An identified heartbeat at most -MaxBytes (48 KB, Invardia's limit for an identified heartbeat):
        while over it, the optional fields are dropped in the fixed order of Get-SIHeartbeatFieldDropOrder. Returns
        @{ Record; Dropped; Bytes }.
    #>
    param([Parameter(Mandatory)]$Record, [int]$MaxBytes = $script:SIHeartbeatFields.MaxBytes)
    $dropped = New-Object System.Collections.Generic.List[string]
    $bytes = Get-SIHeartbeatRecordBytes $Record
    foreach ($n in $script:SIHeartbeatFields.DropOrder) {
        if ($bytes -le $MaxBytes) { break }
        if ($Record.PSObject.Properties[$n]) { $Record.PSObject.Properties.Remove($n); $dropped.Add($n); $bytes = Get-SIHeartbeatRecordBytes $Record }
    }
    [pscustomobject]@{ Record = $Record; Dropped = $dropped.ToArray(); Bytes = $bytes }
}

# =====================================================================================================================
#  The readers (seams) and the one call the tick makes
# =====================================================================================================================
function Test-SIHeartbeatResourceGroupName {
    <# PURE. 3.1.97 (framework HEARTBEAT-FIELDS v14): is -Value an Azure resource group name -- a string of 1..90 letters, digits,
       . _ - ( ), not ending in . -- as Invardia's validator takes it? #>
    param($Value)
    [bool]($Value -is [string] -and $Value -cmatch '^[\p{L}\p{Nd}._\-()]{1,90}$' -and -not $Value.EndsWith('.'))
}

function Invoke-SIHeartbeatArmList {
    <# A list from ARM through -Arm { param($Path) } (GET), following nextLink up to -Pages pages. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$Path, [int]$Pages = 5)
    $items = New-Object System.Collections.Generic.List[object]
    $next = $Path; $i = 0
    while ($next -and $i -lt $Pages) {
        $i++
        $page = & $Arm $next
        if ($null -eq $page) { break }
        foreach ($v in @($page.value)) { if ($null -ne $v) { $items.Add($v) } }
        $next = if ($page.PSObject.Properties['nextLink']) { [string]$page.nextLink } else { '' }
    }
    # unrolled: callers take @( ... )
    $items.ToArray()
}

function New-SIHeartbeatFields {
    <#
        THE ONE CALL of the tick: the eight fields of THIS heartbeat (an ordered dictionary name -> value, possibly empty) --
        only the fields whose switch is on for -Ring (-Switch: @{ <Field> = $true/$false } overrides it, tests), each read
        and built in its own try, each checked against the agreed schema (Test-SIHeartbeatField) and left out when it does
        not pass. NEVER throws. The seams (a test session reads nothing without them):
          -CfgRows / -CfgInvoke        the rows of Get-SIHeartbeatFieldsCfgSql / { param($Sql, $Params, $Mode) } (the Pro database)
          -SecurityRows / -DataInvoke  the rows of Get-SIHeartbeatSecuritySql / the data database
          -Arm                         { param($Path) } -> an ARM GET answer (default Invoke-SIArm as the job's identity)
          -SourceRows / -RunQuery      the rows of Get-SIHeartbeatSourcesKql / { param($Kql) } (default Invoke-SITelemetryLaQuery)
          -Counts                      the heartbeat's Counts (Security reuses the #719 keys)
          -Installed                   the release this job runs (default Get-SITelemetryReleaseVersion)
          -ScoreState                  the security scores' permission state (default Get-SISecurityScoreState, set by the Counts)
          -Log                         { param($Line) } for the one line per process about a field that could not be read
    #>
    param([AllowNull()]$Ring, [Parameter(Mandatory)][datetime]$NowUtc, [hashtable]$Switch = @{},
          [object[]]$CfgRows, [scriptblock]$CfgInvoke, [object[]]$SecurityRows, [scriptblock]$DataInvoke,
          [scriptblock]$Arm, [object[]]$SourceRows, [scriptblock]$RunQuery, [System.Collections.IDictionary]$Counts = @{},
          [AllowEmptyString()][string]$Installed, [scriptblock]$Log, [AllowNull()]$ScoreState, [object[]]$CopyRows,
          # #902: the held reports' rows (Get-SIHeartbeatHoldSql; the test seam -- default: read through -DataInvoke)
          [object[]]$HoldRows,
          # #904: the Pro database's used space / maximum size @{ sqlUsedMb; sqlMaxMb } (the test seam -- default: the Counts'
          # sqlUsedMb / sqlMaxMb, else ONE cheap read, Get-SISqlSpaceCounts; never in a test session)
          [System.Collections.IDictionary]$DatabaseSpace,
          # #1043: the rows of Get-SIHeartbeatDataOutSql (the test seam -- default: read through -CfgInvoke, once per tick)
          [object[]]$DataOutRows,
          # framework 8.4: the outbox's backlog row { Pending; OldestUtc } (Get-SIUplinkOutboxBacklogSql; the test seam --
          # default: read through -CfgInvoke, never in a test session)
          [object[]]$UplinkBacklogRows,
          # #1210: the row of Get-SIHeartbeatDatabaseStatsSql (the test seam -- default: ONE read through -DataInvoke, the
          # database SI writes its data to and refreshes the statistics of; never in a test session)
          [object[]]$DatabaseStatsRows,
          # #1306: the rows of Get-SIHeartbeatDatabaseLoadSql (the test seam -- default: ONE read through -DataInvoke, only
          # while DatabaseSendLoad is on; never in a test session)
          [object[]]$DatabaseLoadRows,
          # 3.1.85: the rows of Get-SIHeartbeatPausedIndexSql (the test seam -- default: ONE catalog read through -DataInvoke,
          # only while DatabaseSendHealth is on; never in a test session)
          [object[]]$DatabasePausedRows,
          # framework SEC-LANE-1: the Update.runningImages entries (the test seam -- default: Get-SIHeartbeatRunningImages,
          # never in a test session)
          [object[]]$RunningImages,
          # #1395: the rows of Get-SIHeartbeatLastRunSql / Get-SIHeartbeatLastRunPublishedSql (the test seams -- default: ONE
          # read through -CfgInvoke and ONE key read through -DataInvoke, only while LastRun's switch is on; never in a test session)
          [object[]]$LastRunRows, [object[]]$LastRunPublishedRows,
          # 3.1.121: the rows of Get-SIHeartbeatLastRunReportsSql / Get-SIHeartbeatReportsOffSql (the same rule)
          [object[]]$LastRunReportRows, [object[]]$LastRunOffRows,
          # the rows of Get-SIHeartbeatReportsFailedSql / Get-SIHeartbeatReportsKnownSql (the same rule)
          [object[]]$LastRunFailedRows, [object[]]$LastRunKnownRows,
          # SI #1414: the Update.revisions value (the test seam -- default: Get-SIHeartbeatRevisions, never in a test session)
          $Revisions,
          # #1548: the web app's ARM record for Sizing (the test seam -- default: ONE list of the install's container apps
          # through -Arm, the web app picked by its name; never in a test session; $null = no web app)
          $SizingWebApp,
          # #1548 review 2 (tests only): Update.revisions read through the given -Arm in a test session too -- proves the
          # Sizing block reuses the containerApps page that read takes (one list per tick)
          [switch]$ReadRevisionsInTest,
          # ScopedDirectory (Invardia 2026-12-05): the scoped directory read's completeness (the test seam -- default:
          # Get-SIDirectoryScopedCompleteness through -CfgInvoke and -DataInvoke, read only; never in a test session)
          $ScopedDirectory,
          # #1568 (ONE-SENDER-1 D): the install's one sender and SI_Mail_Mode (the test seams -- default: the job's settings)
          [AllowNull()][AllowEmptyString()][string]$MailSender = '__read__', [AllowNull()][AllowEmptyString()][string]$MailMode = '__read__',
          # #1567 SignIn: the web app's ARM record, its authConfigs/current answer and whether that read answered (the test
          # seams -- default: the containerApps page this tick read + ONE authConfigs GET through -Arm; never in a test session)
          $SignInWebApp, $SignInAuth, [bool]$SignInAuthRead,
          # #1618 (3.1.86, the daily setup report): a dictionary the caller hands in; THIS function fills it with what it read
          # anyway -- CfgRead ('ok' | 'failed' | '' = no Pro database tried), CfgRows, ArmJobs (ConvertFrom-SIHeartbeatArmJob of
          # the ONE job list; $null = not read). Never a new read; never on the wire.
          [System.Collections.IDictionary]$Facts,
          # 3.1.86 WEBAPP-HEALTH-SIGNAL-1: the web app's ARM record ($null = no web app: the block is left out) and the system
          # log query { param($Kql) } -> rows (the test seams -- default: the containerApps page this tick read + ONE query
          # through Invoke-SITelemetryLaQuery; a test session reads only through them)
          $WebAppHealthApp, [scriptblock]$WebAppHealthQuery,
          # framework JOB-ENDS-1: the system log query { param($Kql) } -> rows (the test seam -- default: ONE query through
          # Invoke-SITelemetryLaQuery, only when a bad run does not tell itself why it ended); the runs come through -Arm
          [scriptblock]$JobEndsQuery)
    $out = [ordered]@{}
    $problems = New-Object System.Collections.Generic.List[string]
    try {
        $c = $script:SIHeartbeatFields
        $on = @{}
        foreach ($n in $c.Names) { $on[$n] = $(if ($Switch.ContainsKey($n)) { [bool]$Switch[$n] } else { (Resolve-SIUplinkHeartbeatFieldSwitch -Field $n -Ring $Ring -RingUnknownOn).On }) }
        if (-not @($on.Values | Where-Object { $_ }).Count) { return $out }
        $testSession = [bool](Get-Module -Name Pester)
        $want = { param([string[]]$names) [bool](@($names | Where-Object { $on[$_] }).Count) }

        # the settings database: Pipeline, Jobs, Update, Mail, Warnings
        $cfgRead = $(if ($null -ne $CfgRows) { 'ok' } else { '' })
        if ($null -eq $CfgRows -and $CfgInvoke -and (& $want @('Pipeline', 'Jobs', 'Update', 'Mail', 'Warnings', 'Sizing', 'TrustLayer', 'Backup', 'SettingsChanged', 'Alerts'))) {
            try { $CfgRows = @(& $CfgInvoke (Get-SIHeartbeatFieldsCfgSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [pscustomobject]$_ } else { $_ } }); $cfgRead = 'ok' }
            catch { $CfgRows = $null; $cfgRead = 'failed'; $problems.Add(('the settings database could not be read ({0})' -f $_.Exception.Message)) }
        }
        if ($null -ne $Facts) { $Facts['CfgRead'] = $cfgRead; $Facts['CfgRows'] = $CfgRows }
        # ARM: ONE list of the install's jobs (+ the executions of the jobs that are never a step), the database + its metrics
        $armJobs = $null; $execs = @{}
        # #1548: a caller's own -Arm (a test, a seam) is used for the Sizing read too; without one the Sizing read is SHORT
        $armBound = $PSBoundParameters.ContainsKey('Arm') -and $null -ne $Arm
        if (-not $Arm -and -not $testSession -and (Get-Command -Name Invoke-SIArm -ErrorAction SilentlyContinue)) { $Arm = { param($Path) Invoke-SIArm -Method GET -Path $Path } }
        # #1548 review 1: ONE containerApps list per tick -- the pages Update.runningImages / Update.revisions read are kept and
        # the Sizing block reuses them (a page of any other path is never kept). No GetNewClosure: a closure's module cannot see
        # the functions the job dot-sourced; $hbArmCache / $hbArmInner resolve by scope (every caller runs inside this function)
        $hbArmCache = @{}
        $hbArmInner = $Arm
        $armApps = if ($Arm) { { param($Path) if ("$Path" -match '/providers/Microsoft\.App/containerApps\?') { if ($hbArmCache.ContainsKey($Path)) { return $hbArmCache[$Path] }; $v = & $hbArmInner $Path; $hbArmCache[$Path] = $v; return $v }; & $hbArmInner $Path } } else { $null }
        # the same for the runs of a job: Jobs reads some, JobEnds takes those pages again
        $armExecs = if ($Arm) { { param($Path) if ("$Path" -notmatch '/executions\?') { return (& $hbArmInner $Path) }; if (-not $hbArmCache.ContainsKey($Path)) { $hbArmCache[$Path] = (& $hbArmInner $Path) }; $hbArmCache[$Path] } } else { $null }
        $scope = Get-SIHeartbeatArmScope
        if ($Arm -and $scope.Sub -and $scope.Rg -and ((& $want @('Jobs', 'Update', 'Mail', 'Warnings', 'JobEnds')) -or $on['Alerts'])) {
            try {
                $base = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs' -f $scope.Sub, $scope.Rg
                $armJobs = @(Invoke-SIHeartbeatArmList -Arm $Arm -Path ('{0}?api-version={1}' -f $base, $c.ArmJobsApi) | ForEach-Object { ConvertFrom-SIHeartbeatArmJob $_ } | Where-Object { $_.Key })
                if ($on['Jobs']) {
                    $map = $null; try { $map = Get-SIJobFlowMap } catch { $map = $null }
                    foreach ($j in @($armJobs)) {
                        # the runner itself (flow, every 5 minutes) is the Pipeline field -- its executions are never read
                        # #1618 (framework JOB-RUN-LIMIT timer exception): a timer job keeps a short run limit and must still
                        # report a stopped run -- caj-si-image-check is no job of the map, so its executions are read here too
                        $timer = ($j.Key -in @($c.TimerJobKeys))
                        if (-not $timer -and ($j.Key -eq 'flow' -or -not $map -or -not $map.Jobs.Contains($j.Key) -or -not $map.Jobs[$j.Key].NeverInFlow)) { continue }
                        try { $execs[$j.Key] = @(Invoke-SIHeartbeatArmList -Arm $armExecs -Path ('{0}/{1}/executions?api-version={2}' -f $base, $j.Name, $c.ArmJobsApi) -Pages $c.ExecutionPages) } catch { $execs[$j.Key] = @() }
                    }
                }
            } catch { $armJobs = $null; $problems.Add(('the job list could not be read ({0})' -f $_.Exception.Message)) }
        }
        if ($null -ne $Facts) { $Facts['ArmJobs'] = $armJobs }
        # run health: ONE Log Analytics query (Sources, and the source refusals among the Warnings)
        $srcFailed = ''
        if ($null -eq $SourceRows -and (& $want @('Sources', 'Warnings', 'Alerts'))) {
            if (-not $RunQuery -and -not $testSession -and (Get-Command -Name Invoke-SITelemetryLaQuery -ErrorAction SilentlyContinue)) { $RunQuery = { param($Kql) Invoke-SITelemetryLaQuery -Query $Kql -MayBeMissing (Get-SIHeartbeatSourcesMayBeMissing) } }
            if ($RunQuery) {
                try { $SourceRows = & $RunQuery (Get-SIHeartbeatSourcesKql); if ($null -ne $SourceRows) { $SourceRows = @($SourceRows) } }
                catch { $SourceRows = @(); $srcFailed = [string]$_.Exception.Message; if (-not $srcFailed) { $srcFailed = 'the query failed' } }
            }
        }
        $sources = $null
        if ($null -ne $SourceRows -or $srcFailed) { try { $sources = @(Get-SIHeartbeatSources -Rows @($SourceRows) -NowUtc $NowUtc -Failed $srcFailed); if (-not $sources.Count) { $sources = $null } } catch { $sources = $null } }

        # #904: how full the Pro database is -- the Counts' read when they carry it (never read twice), else one cheap read
        $space = $null
        if ($PSBoundParameters.ContainsKey('DatabaseSpace')) { $space = $DatabaseSpace }
        elseif ($Counts -and ($Counts.Contains('sqlUsedMb') -or $Counts.Contains('sqlMaxMb'))) {
            $space = @{}; foreach ($k in 'sqlUsedMb', 'sqlMaxMb') { if ($Counts.Contains($k)) { $space[$k] = $Counts[$k] } }
        }
        elseif (-not $testSession -and (& $want @('Database', 'Warnings', 'Alerts')) -and (Get-Command -Name Get-SISqlSpaceCounts -ErrorAction SilentlyContinue)) {
            try { $space = Get-SISqlSpaceCounts; if ($space -and -not $space.Count) { $space = $null } } catch { $space = $null }
        }
        $hasInstalled = $PSBoundParameters.ContainsKey('Installed')
        $hasRunningImages = $PSBoundParameters.ContainsKey('RunningImages')
        $hasRevisions = $PSBoundParameters.ContainsKey('Revisions')
        $hasSizingWebApp = $PSBoundParameters.ContainsKey('SizingWebApp')
        # #1567: the SignIn seam, read here (a builder's own $PSBoundParameters is the scriptblock's, never this function's)
        $hasSignInWebApp = $PSBoundParameters.ContainsKey('SignInWebApp')
        # 3.1.86: the WebApp seams, read here for the same reason
        $hasWebAppHealthApp = $PSBoundParameters.ContainsKey('WebAppHealthApp')
        # the security scores' permission state, as the Counts read left it (si-perm-1004)
        # #1757: whether the scores were read at all (a state of none refused is $null, so $null alone says nothing): a caller's
        # own -ScoreState, or this process's score read left its record ($global:SI_SecurityScoreState, set on every read)
        $scoreRead = [bool]($PSBoundParameters.ContainsKey('ScoreState') -or $null -ne $global:SI_SecurityScoreState)
        if (-not $PSBoundParameters.ContainsKey('ScoreState') -and (Get-Command -Name Get-SISecurityScoreState -ErrorAction SilentlyContinue)) {
            try { $ScoreState = Get-SISecurityScoreState } catch { $ScoreState = $null }
        }
        # #871: the Security rows, read at most once per tick and shared by Warnings and Security (a child scope cannot set a local)
        $tick = @{ SecurityRows = $SecurityRows; CopyRows = $CopyRows; CopyRead = ($null -ne $CopyRows) }
        # the shown run's publish and its copies (the data database, one key read), read at most once per tick, for Warnings
        # (si-data-1401) only -- never Pipeline, whose state follows the run record alone; a read that fails says nothing
        $readCopy = {
            if (-not $tick.CopyRead) {
                $tick.CopyRead = $true
                if ($DataInvoke) { try { $tick.CopyRows = @(& $DataInvoke (Get-SIHeartbeatPublishedCopySql) @{} 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [pscustomobject]$_ } else { $_ } }) } catch { $tick.CopyRows = $null } }
            }
            # as ONE array (an empty read is still a read), or $null when there was none
            if ($null -eq $tick.CopyRows) { return $null }
            , @($tick.CopyRows)
        }
        # #902: the reports held on purpose -- only once the hold contract is live for this install (REMOVE-ME switch: Invardia
        # takes a Warnings code only from the catalogue it has); a read that fails says nothing. #1757: read at most once per
        # tick (Warnings and Alerts share it); $tick.HoldOn says whether the hold check is part of the list at all
        $tick.HoldRead = $false; $tick.HoldRows = $null
        $tick.HoldOn = $(if ($Switch.ContainsKey('HoldFields')) { [bool]$Switch['HoldFields'] } else { try { [bool](Resolve-SIUplinkHoldFieldsSwitch -Ring $Ring -RingUnknownOn).On } catch { $false } })
        $readHolds = {
            if (-not $tick.HoldRead) {
                $tick.HoldRead = $true
                if ($tick.HoldOn) {
                    if ($null -ne $HoldRows) { $tick.HoldRows = $HoldRows }
                    elseif ($DataInvoke) { try { $tick.HoldRows = @(& $DataInvoke (Get-SIHeartbeatHoldSql) @{} 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [pscustomobject]$_ } else { $_ } }) } catch { $tick.HoldRows = $null } }
                }
            }
            if ($null -eq $tick.HoldRows) { return $null }
            , @($tick.HoldRows)
        }
        # #871: the Security rows for Warnings (and #1757 Alerts) -- tried at most once per tick; $null = not read
        $tick.SecTried = $false
        $readSec = {
            if ($null -eq $tick.SecurityRows -and $DataInvoke -and -not $tick.SecTried) {
                $tick.SecTried = $true
                try { $tick.SecurityRows = @(& $DataInvoke (Get-SIHeartbeatSecuritySql) @{} 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [pscustomobject]$_ } else { $_ } }) } catch { $tick.SecurityRows = $null }
            }
            if ($null -eq $tick.SecurityRows) { return $null }
            , @($tick.SecurityRows)
        }
        # Database's agreed six: the database from ARM + its metrics, and the size (#904)
        $dbCore = {
                # #904: the size is sent also when ARM is not read (usedMb / maxSizeMb; the rest null)
                if (-not $Arm -or -not $scope.Sub -or -not $scope.Rg) { return (Get-SIHeartbeatDatabase -Db $null -Space $space) }
                $srv = ("$($global:SI_ProSqlServer)".Trim() -split '\.')[0]; $db = "$($global:SI_ProSqlDatabase)".Trim()
                if (-not $srv -or -not $db) { return (Get-SIHeartbeatDatabase -Db $null -Space $space) }
                $id = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.Sql/servers/{2}/databases/{3}' -f $scope.Sub, $scope.Rg, $srv, $db
                $d = & $Arm ('{0}?api-version={1}' -f $id, $c.ArmSqlApi)
                if ($null -eq $d) { return (Get-SIHeartbeatDatabase -Db $null -Space $space) }
                $tier = ''; try { $tier = [string]$d.sku.tier } catch { }
                $names = if ($tier -in @('Basic', 'Standard', 'Premium')) { 'log_write_percent,dtu_consumption_percent' } else { 'log_write_percent,cpu_percent' }
                # #1335 the database as ARM answered it, for the tier recommendation below
                $tick.DbArm = $d; $tick.DbId = $id
                $m = $null
                try { $m = & $Arm ('{0}/providers/Microsoft.Insights/metrics?api-version={1}&metricnames={2}&timespan=PT1H&interval=PT1M&aggregation=Maximum' -f $id, $c.ArmMetricsApi, $names) } catch { $m = $null }
                Get-SIHeartbeatDatabase -Db $d -Metrics $m -Space $space }
        # Database's six + #1210's statistics keys (the load keys of #1306 follow in the Database build below)
        $dbStats = {
                $dbv = & $dbCore
                # #1210 (SQL-STATS-PROOF): the three statistics keys after the agreed six -- ONE read of the database; a read
                # that fails (or a value that does not pass) leaves the three out and is said once, never the rest of Database
                if ($null -eq $dbv -or -not $c.DatabaseSendStats) { return $dbv }
                try {
                    # 3.1.86: SI_HB_STATS_COUNT_REFRESHABLE (default ON since 3.1.88) -- only the refreshable statistics counted + statsExcluded
                    $refOn = $false
                    try { $refOn = $(if ($Switch.ContainsKey('StatsCountRefreshable')) { [bool]$Switch['StatsCountRefreshable'] } else { [bool](Resolve-SIHeartbeatStatsRefreshableSwitch) }) } catch { $refOn = $false }
                    $sr = $DatabaseStatsRows; $srFresh = ($null -ne $sr)
                    # #1372: the kept answer while no refresh came after it and it is younger than DatabaseStatsReadEveryHours
                    if ($null -eq $sr -and $null -ne $CfgRows) { $sr = Get-SIHeartbeatStoredStatsRows -Rows @($CfgRows) -NowUtc $NowUtc -Refreshable:$refOn }
                    if ($null -eq $sr -and -not $testSession -and $DataInvoke) {
                        $srFresh = $true
                        $sr = @(& $DataInvoke (Get-SIHeartbeatDatabaseStatsSql -Refreshable:$refOn) @{} 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
                        # kept for the next heartbeats (best effort: a write that fails only means the next one reads again)
                        $kv = ConvertTo-SIHeartbeatStatsKeepValue -Rows @($sr)
                        if ($kv -and $CfgInvoke) { try { $null = & $CfgInvoke (Get-SIHeartbeatStatsKeepSql) ([ordered]@{ Value = $kv; By = 'caj-si-heartbeat' }) 'nonquery' } catch { } }
                    }
                    if ($null -eq $sr) { return $dbv }
                    # the refresh time comes from the settings read: not read = not known -- the three are left out (a null
                    # statsRefreshedUtc would read as "never refreshed")
                    if ($null -eq $CfgRows) { $problems.Add('the settings database was not read -- Database goes without the statistics'); return $dbv }
                    $st = ConvertFrom-SIHeartbeatDatabaseStats -Rows @($sr) -Refreshable:$refOn
                    if ($null -eq $st) { $problems.Add('the database''s statistics were not answered whole -- Database goes without them'); return $dbv }
                    # 3.1.88: why statistics are left out of the stale share -- the LOG only, once per catalog read (never on the
                    # wire; a kept read says nothing new)
                    if ($srFresh) {
                        $xl = Format-SIHeartbeatStatsExcludedLine -Stats $st
                        if ($xl) { try { if ($Log) { & $Log (' [INFO] ' + $xl) } else { Write-Host (' [INFO] ' + $xl) } } catch { } }
                    }
                    $dx = Add-SIHeartbeatDatabaseStats -Database $dbv -Stats $st -RefreshedUtc (Get-SIHeartbeatStatsRefreshedUtc -Rows @($CfgRows))
                    $why = Test-SIHeartbeatField -Name 'Database' -Value $dx
                    if ($why) { $problems.Add(('the database''s statistics were left out: {0}' -f $why)); return $dbv }
                    return $dx
                } catch { $problems.Add(('the database''s statistics could not be read ({0}) -- Database goes without them' -f $_.Exception.Message)); return $dbv }
        }
        # #1335 Database's last key: the tier recommendation (behind DatabaseSendTierAdvice; every TierAdviceEveryHours hours) --
        # ONE metrics read of the last 24 hours, in its own try: a problem never costs the rest of Database
        $dbAdvice = {
            param($dbv)
            if ($null -eq $dbv -or -not $c.DatabaseSendTierAdvice -or -not $Arm -or $null -eq $tick.DbArm) { return $dbv }
            if (([int]$NowUtc.Hour % [Math]::Max(1, [int]$c.TierAdviceEveryHours)) -ne 0) { return $dbv }
            try {
                if (-not (Get-Command -Name Get-SIDatabaseTierAdvice -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-DatabaseTierAdvice.ps1')) }
                $mt = & $Arm (Get-SIDbTierAdviceMetricsPath -Id ([string]$tick.DbId) -Api $c.ArmMetricsApi)
                $largest = $null; if ($dbv.PSObject.Properties['tables'] -and @($dbv.tables).Count) { $largest = (@($dbv.tables | ForEach-Object { [long]$_.rows }) | Measure-Object -Maximum).Maximum }
                $sk = $tick.DbArm.sku
                $adv = Get-SIDatabaseTierAdvice -Minutes (ConvertFrom-SIDbTierMetrics -Metrics $mt) -ServiceObjective ([string]$sk.name) -Edition ([string]$sk.tier) -Capacity $sk.capacity -LargestTableRows $largest
                if ($null -eq $adv) { return $dbv }
                $o = [ordered]@{}; foreach ($p in @($dbv.PSObject.Properties)) { if ($p.Name -ne $c.DatabaseTierAdviceField) { $o[$p.Name] = $p.Value } }
                $o[$c.DatabaseTierAdviceField] = $adv
                $dx = [pscustomobject]$o
                $why = Test-SIHeartbeatField -Name 'Database' -Value $dx
                if ($why) { $problems.Add(('the database tier recommendation was left out: {0}' -f $why)); return $dbv }
                return $dx
            } catch { $problems.Add(('the database tier recommendation could not be made ({0}) -- Database goes without it' -f $_.Exception.Message)); return $dbv }
        }
        # 3.1.85 Database's two LAST keys (behind DatabaseSendHealth): pausedIndexOps -- ONE catalog read through -DataInvoke (the
        # heartbeat's own identity, no new right) -- and statsRefreshFailed -- from the settings read. Each in its own try: a read
        # that fails leaves THAT key out with one line; never the rest of Database, never a failed heartbeat
        $dbHealth = {
            param($dbv)
            if ($null -eq $dbv -or -not $c.DatabaseSendHealth) { return $dbv }
            $pz = $null; $sf = $null
            try {
                $pr = $DatabasePausedRows
                if ($null -eq $pr -and -not $testSession -and $DataInvoke) { $pr = @(& $DataInvoke (Get-SIHeartbeatPausedIndexSql) @{} 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) }
                if ($null -ne $pr) { $pz = ConvertFrom-SIHeartbeatPausedIndex -Rows @($pr) }
            } catch { $pz = $null; $problems.Add(('the paused index builds could not be read ({0}) -- Database goes without pausedIndexOps' -f $_.Exception.Message)) }
            try {
                # (a test session sends it only when the settings rows handed in carry the record -- as every other read there)
                $sfHas = $null -ne $CfgRows -and @(Get-SIHeartbeatRowsOf @($CfgRows) 'state' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Name') -eq [string]$c.DatabaseStatsFailState }).Count -gt 0
                if ($null -ne $CfgRows -and (-not $testSession -or $sfHas)) {
                    $sf = Get-SIHeartbeatStatsFailed -Rows @($CfgRows) -NowUtc $NowUtc
                    if ($null -eq $sf) { $problems.Add('the failed statistics refreshes were not recorded whole -- Database goes without statsRefreshFailed') }
                }
            } catch { $sf = $null; $problems.Add(('the failed statistics refreshes could not be read ({0}) -- Database goes without statsRefreshFailed' -f $_.Exception.Message)) }
            if ($null -eq $pz -and $null -eq $sf) { return $dbv }
            $dx = Add-SIHeartbeatDatabaseHealth -Database $dbv -Paused $pz -StatsFailed $sf
            $why = Test-SIHeartbeatField -Name 'Database' -Value $dx
            if (-not $why) { return $dx }
            # one of the two does not pass: the other alone, else Database as it was
            foreach ($one in @(@{ P = $pz; S = $null }, @{ P = $null; S = $sf })) {
                if ($null -eq $one.P -and $null -eq $one.S) { continue }
                $d1 = Add-SIHeartbeatDatabaseHealth -Database $dbv -Paused $one.P -StatsFailed $one.S
                if (-not (Test-SIHeartbeatField -Name 'Database' -Value $d1)) { $problems.Add(('a database health key was left out: {0}' -f $why)); return $d1 }
            }
            $problems.Add(('the database health keys were left out: {0}' -f $why)); return $dbv
        }
        $build = [ordered]@{
            Pipeline = {
                if ($null -eq $CfgRows) { return $null }
                # the progress and estimated end ride along only where their own switch says so (default: every ring);
                # built in their own try -- a problem there never costs the agreed seven
                $etaOn = $(if ($Switch.ContainsKey('PipelineEta')) { [bool]$Switch['PipelineEta'] } else { (Resolve-SIUplinkPipelineEtaSwitch -Ring $Ring -RingUnknownOn).On })
                # #1035: 'stopped' for a run stopped / cancelled before its end -- its own switch, off until Invardia agrees
                $stoppedOn = $false
                try { $stoppedOn = $(if ($Switch.ContainsKey('PipelineStopped')) { [bool]$Switch['PipelineStopped'] } else { [bool](Resolve-SIUplinkPipelineStoppedSwitch -Ring $Ring -RingUnknownOn).On }) } catch { $stoppedOn = $false }
                $timing = Get-SIHeartbeatPipelineTiming -Rows $CfgRows -ArmJobs $armJobs
                $pv = $null
                if ($etaOn) {
                    try {
                        $pe = Get-SIHeartbeatPipeline -Rows $CfgRows -NowUtc $NowUtc -Eta -Stopped:$stoppedOn -Timing $timing
                        $why = Test-SIHeartbeatField -Name 'Pipeline' -Value $pe
                        if (-not $why) { $pv = $pe }
                        else { $problems.Add(('the pipeline estimate was left out: {0}' -f $why)) }
                    } catch { $problems.Add(('the pipeline estimate could not be made ({0})' -f $_.Exception.Message)) }
                }
                if ($null -eq $pv) { $pv = Get-SIHeartbeatPipeline -Rows $CfgRows -NowUtc $NowUtc -Stopped:$stoppedOn -Timing $timing }
                # framework UPDATE-NOW point 8: what RUNS, however the run was started (a person's start, an ARM start with
                # SI_FLOW_FORCE, a forced update's full run) -- the record says not running but the runner and a step execute
                # (a run the record does not name): 'running'. ONE read of the runner's executions, the steps' only then. In its
                # own try: a read that fails leaves Pipeline as the record says.
                if ($null -ne $pv -and [string]$pv.state -ne 'running' -and $Arm -and $scope.Sub -and $scope.Rg -and $null -ne $armJobs) {
                    try {
                        $fbase = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs' -f $scope.Sub, $scope.Rg
                        $fj = @($armJobs | Where-Object { $_.Key -eq 'flow' })[0]
                        if ($fj) {
                            $rx = @(Invoke-SIHeartbeatArmList -Arm $Arm -Path ('{0}/{1}/executions?api-version={2}' -f $fbase, $fj.Name, $c.ArmJobsApi) -Pages 1)
                            if (@($rx | Where-Object { $_ -and [string]$_.properties.status -in @('Running', 'Processing') }).Count) {
                                $fmap = $null; try { $fmap = Get-SIJobFlowMap } catch { $fmap = $null }
                                $sx = @{}
                                foreach ($j in @($armJobs | Where-Object { $_.Key -and $_.Key -ne 'flow' -and $fmap -and $fmap.Jobs.Contains($_.Key) -and -not $fmap.Jobs[$_.Key].NeverInFlow })) {
                                    try { $sx[$j.Key] = @(Invoke-SIHeartbeatArmList -Arm $Arm -Path ('{0}/{1}/executions?api-version={2}' -f $fbase, $j.Name, $c.ArmJobsApi) -Pages 1) } catch { }
                                }
                                $px = Resolve-SIHeartbeatPipelineByExecutions -Pipeline $pv -RunnerExecutions $rx -StepExecutions $sx -NowUtc $NowUtc
                                if ($null -ne $px) {
                                    $why = Test-SIHeartbeatField -Name 'Pipeline' -Value $px
                                    if (-not $why) { $pv = $px; $problems.Add(('the pipeline runs ({0} since {1}) although no run record names it -- Pipeline says running from the job executions' -f $px.step, $px.stepSinceUtc)) }
                                    else { $problems.Add(('the running pipeline read from the job executions was left out: {0}' -f $why)) }
                                }
                            }
                        }
                    } catch { $problems.Add(('whether the pipeline runs was not read from the job executions ({0}) -- Pipeline as its record says' -f $_.Exception.Message)) }
                }
                # #1823 (PIPELINE-SCHEDULE-1): when the next full run starts -- in its own try, never the rest of Pipeline
                if ($null -ne $pv) {
                    try {
                        $sch = Get-SIHeartbeatPipelineSchedule -Timing $timing
                        if ($null -ne $sch) {
                            $px = Add-SIPipelineSchedule -Pipeline $pv -Schedule $sch
                            $why = Test-SIHeartbeatField -Name 'Pipeline' -Value $px
                            if (-not $why) { $pv = $px } else { $problems.Add(('the pipeline schedule was left out: {0}' -f $why)) }
                        }
                    } catch { $problems.Add(('the pipeline schedule could not be told ({0})' -f $_.Exception.Message)) }
                }
                # the running steps far past their last run's time with no progress (si-flow-1204), named -- in their own try:
                # a problem there never costs the rest of Pipeline; none = the key is left out
                # (a killed run reads 'failed': its steps are not stalled, they ended with it)
                if ($null -ne $pv -and [string]$pv.state -eq 'running') {
                    try {
                        $stw = ConvertTo-SIHeartbeatStalledWire -Stalled @(Get-SIHeartbeatStalledSteps -Rows $CfgRows -NowUtc $NowUtc)
                        if (@($stw).Count) {
                            $px = Add-SIPipelineStalled -Pipeline $pv -Steps $stw
                            $why = Test-SIHeartbeatField -Name 'Pipeline' -Value $px
                            if (-not $why) { $pv = $px } else { $problems.Add(('the stalled steps were left out: {0}' -f $why)) }
                        }
                    } catch { $problems.Add(('the stalled steps could not be told ({0})' -f $_.Exception.Message)) }
                }
                # #1753 (HEARTBEAT-QUEUED-REQUESTS-1): what waits in the run queue -- ONLY while its own switch is on (no ring until
                # Invardia writes 'queuedRequests live'); in its own try: nothing waits / a problem = the key is left out, never the
                # rest of Pipeline
                if ($null -ne $pv) {
                    $queueOn = $false
                    try { $queueOn = $(if ($Switch.ContainsKey('PipelineQueue')) { [bool]$Switch['PipelineQueue'] } else { [bool](Resolve-SIUplinkPipelineQueueSwitch -Ring $Ring -RingUnknownOn).On }) } catch { $queueOn = $false }
                    if ($queueOn) {
                        try {
                            $qrw = Get-SIHeartbeatQueuedRequests -Rows $CfgRows
                            if (@($qrw).Count) {
                                $px = Add-SIPipelineQueuedRequests -Pipeline $pv -Requests $qrw
                                $why = Test-SIHeartbeatField -Name 'Pipeline' -Value $px
                                if (-not $why) { $pv = $px } else { $problems.Add(('the waiting requests were left out: {0}' -f $why)) }
                            }
                        } catch { $problems.Add(('the waiting requests could not be told ({0})' -f $_.Exception.Message)) }
                    }
                }
                # the rows of retired collections still waiting to be removed (the data database, index reads only), in its
                # own try: unknown or not right = the key is left out, never the rest of Pipeline
                if ($null -ne $pv -and $DataInvoke) {
                    try {
                        $hk = Get-SIHeartbeatHousekeepingRowsLeft -DataInvoke $DataInvoke
                        if ($null -ne $hk) {
                            $px = Add-SIPipelineHousekeeping -Pipeline $pv -RowsLeft $hk
                            $why = Test-SIHeartbeatField -Name 'Pipeline' -Value $px
                            if (-not $why) { $pv = $px } else { $problems.Add(('the housekeeping count was left out: {0}' -f $why)) }
                        }
                    } catch { $problems.Add(('the housekeeping count could not be read ({0})' -f $_.Exception.Message)) }
                }
                $pv }
            Jobs     = { if ($null -ne $CfgRows -or $null -ne $armJobs) { Get-SIHeartbeatJobs -Rows @($CfgRows) -ArmJobs @($armJobs) -Executions $execs } }
            Sources  = { if ($null -ne $sources) { ConvertTo-SIHeartbeatSourcesWire -Sources @($sources) } }
            # 3.1.85: Database's two LAST keys (pausedIndexOps, statsRefreshFailed) after everything else ($dbHealth)
            Database = { & $dbHealth (& {
                $dbs = & $dbStats
                $dbs0 = $dbs
                # #1306: the load keys (tables, topQueries24h) after the others -- ONE read of the database, each part left
                # out on its own when it is not read (a missing right, a lock), said once; never the rest of Database
                if ($null -eq $dbs -or -not $c.DatabaseSendLoad) { return (& $dbAdvice $dbs) }
                try {
                    $lr = $DatabaseLoadRows
                    if ($null -eq $lr -and -not $testSession -and $DataInvoke) { $lr = @(& $DataInvoke (Get-SIHeartbeatDatabaseLoadSql) @{} 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) }
                    if ($null -eq $lr) { return (& $dbAdvice $dbs) }
                    $ld = ConvertFrom-SIHeartbeatDatabaseLoad -Rows @($lr)
                    if (-not $ld.Whole) { $problems.Add('the database''s load could not be read (the answer was not whole) -- Database goes without it'); return $dbs }
                    if (@($ld.Denied).Count) { $problems.Add(('the database''s load was read in part -- not read: {0} (the heartbeat''s identity needs VIEW DATABASE PERFORMANCE STATE); Database goes without that part' -f (@($ld.Denied) -join ', '))) }
                    $dx = Add-SIHeartbeatDatabaseLoad -Database $dbs -Load $ld
                    $why = Test-SIHeartbeatField -Name 'Database' -Value $dx
                    if ($why) { $problems.Add(('the database''s load was left out: {0}' -f $why)); return (& $dbAdvice $dbs) }
                    return (& $dbAdvice $dx)
                } catch { $problems.Add(('the database''s load could not be read ({0}) -- Database goes without it' -f $_.Exception.Message)); return (& $dbAdvice $dbs0) }
            }) }
            Update   = {
                $inst = if ($hasInstalled) { $Installed } elseif (Get-Command -Name Get-SITelemetryReleaseVersion -ErrorAction SilentlyContinue) { Get-SITelemetryReleaseVersion } else { '' }
                $cron = ''; if ($null -ne $armJobs) { $u = @($armJobs | Where-Object { $_.Key -eq 'updater' })[0]; if ($u) { $cron = $u.Cron } }
                $uv = Get-SIHeartbeatUpdate -Rows @($CfgRows) -Installed $inst -UpdaterCron $cron -NowUtc $NowUtc
                # framework 8.18: the "Update now" mark the updater was started on (signal, after the agreed five) -- in its own
                # try: a value that does not pass leaves the key out, never the rest of Update
                if ($null -ne $uv -and $c.UpdateSendSignal) {
                    try {
                        $sg = Get-SIHeartbeatUpdateSignal -Rows @($CfgRows) -NowUtc $NowUtc
                        if ($null -ne $sg) {
                            $us = Add-SIHeartbeatUpdateSignal -Update $uv -Signal $sg
                            $why = Test-SIHeartbeatField -Name 'Update' -Value $us
                            if (-not $why) { $uv = $us } else { $problems.Add(('the update-now signal was left out: {0}' -f $why)) }
                        }
                    } catch { $problems.Add(('the update-now signal could not be read ({0}) -- Update goes without it' -f $_.Exception.Message)) }
                }
                # framework SEC-LANE-1: the images the install RUNS (runningImages, after the agreed five) -- in its own try:
                # a read or a value that does not pass leaves the key out, never the rest of Update
                if ($null -ne $uv -and $c.UpdateSendRunningImages) {
                    try {
                        $ri = if ($hasRunningImages) { $RunningImages }
                              elseif (-not $testSession -and $Arm -and $scope.Sub -and $scope.Rg) { @(Get-SIHeartbeatRunningImages -Arm $armApps -Scope $scope -NowUtc $NowUtc) }
                              else { $null }
                        if ($null -ne $ri -and @($ri).Count) {
                            # SEC-LANE-1: + baseDigest, the base the shared image update job measured for each image digest (the
                            # updater's record cfg.InstallState 'ImageBases'). No record = sent without it, never a guess
                            if ($c.UpdateSendRunningImageBases -and $null -ne $CfgRows) {
                                $ibRow = @(Get-SIHeartbeatRowsOf @($CfgRows) 'state' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Name') -eq 'ImageBases' })[0]
                                if ($ibRow) { $ri = @(Add-SIRunningImageBases -Images @($ri) -Bases (ConvertFrom-SIImageBasesRecord -Text ([string](Get-SIHeartbeatRowValue $ibRow 'Txt')))) }
                            }
                            $ux = Add-SIHeartbeatUpdateRunningImages -Update $uv -Images @($ri)
                            $why = Test-SIHeartbeatField -Name 'Update' -Value $ux
                            if (-not $why) { $uv = $ux } else { $problems.Add(('the running images were left out: {0}' -f $why)) }
                        }
                    } catch { $problems.Add(('the running images could not be read ({0}) -- Update goes without them' -f $_.Exception.Message)) }
                }
                # 3.1.94: what Invardia's shared image update last did here (its own state on its job, ONE read) -- in its own try:
                # no job, a read or a value that does not pass leaves the keys out, never the rest of Update
                if ($null -ne $uv -and $c.UpdateSendImageUpdate -and -not $testSession -and $Arm -and $scope.Sub -and $scope.Rg -and @($armJobs | Where-Object { $_.Key -eq 'image-update' }).Count) {
                    try {
                        $iuv = ConvertTo-SIHeartbeatImageUpdate -Job (& $Arm ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs/{2}?api-version={3}' -f $scope.Sub, $scope.Rg, $c.UpdateImageUpdateJob, $c.ArmJobsApi))
                        if ($null -ne $iuv) {
                            $uy = Add-SIHeartbeatUpdateImageUpdate -Update $uv -Values $iuv
                            $why = Test-SIHeartbeatField -Name 'Update' -Value $uy
                            if (-not $why) { $uv = $uy } else { $problems.Add(('the security image update''s state was left out: {0}' -f $why)) }
                        }
                    } catch { $problems.Add(('the security image update''s state could not be read ({0}) -- Update goes without it' -f $_.Exception.Message)) }
                }
                # the job is not at this install yet (the job list was read, it is not in it): why, from the updater's own record
                if ($null -ne $uv -and $c.UpdateSendImageUpdate -and $null -ne $CfgRows -and $null -ne $armJobs -and -not @($armJobs | Where-Object { $_.Key -eq 'image-update' }).Count) {
                    try {
                        $iun = Get-SIHeartbeatImageUpdateNotMade -Rows @($CfgRows)
                        if ($null -ne $iun) {
                            $uz = Add-SIHeartbeatUpdateImageUpdate -Update $uv -Values $iun
                            $why = Test-SIHeartbeatField -Name 'Update' -Value $uz
                            if (-not $why) { $uv = $uz } else { $problems.Add(('why the security image update is not here yet was left out: {0}' -f $why)) }
                        }
                    } catch { $problems.Add(('why the security image update is not here yet could not be read ({0}) -- Update goes without it' -f $_.Exception.Message)) }
                }
                # #1424: the last update's clean-up of old images (imagePrune, before revisions) -- from the settings read already
                # made (cfg.InstallState 'ImagePrune'); in its own try: no record or a value that does not pass leaves the key out
                if ($null -ne $uv -and $c.UpdateSendImagePrune -and $null -ne $CfgRows) {
                    try {
                        $ipLeft = New-Object System.Collections.Generic.List[string]
                        $ipv = Get-SIHeartbeatImagePrune -Rows @($CfgRows) -LeftOut $ipLeft
                        if ($ipLeft.Count) { $problems.Add(('the image clean-up result has room for {0} repositories -- not in it: {1}' -f [int]$c.MaxImagePruneRepos, ($ipLeft -join ', '))) }
                        if ($null -ne $ipv) {
                            $ui = Add-SIHeartbeatUpdateImagePrune -Update $uv -ImagePrune $ipv
                            $why = Test-SIHeartbeatField -Name 'Update' -Value $ui
                            if (-not $why) { $uv = $ui } else { $problems.Add(('the image clean-up result was left out: {0}' -f $why)) }
                        }
                    } catch { $problems.Add(('the image clean-up result could not be read ({0}) -- Update goes without it' -f $_.Exception.Message)) }
                }
                # SI #1414: whether only the newest revision answers (revisions, the LAST key) -- in its own try: a read or a
                # value that does not pass leaves the key out, never the rest of Update
                if ($null -ne $uv -and $c.UpdateSendRevisions) {
                    try {
                        $rvs = if ($hasRevisions) { $Revisions }
                               elseif ((-not $testSession -or $ReadRevisionsInTest) -and $Arm -and $scope.Sub -and $scope.Rg) { Get-SIHeartbeatRevisions -Arm $armApps -Scope $scope -NowUtc $NowUtc }
                               else { $null }
                        if ($null -ne $rvs) {
                            $ur = Add-SIHeartbeatUpdateRevisions -Update $uv -Revisions $rvs
                            $why = Test-SIHeartbeatField -Name 'Update' -Value $ur
                            if (-not $why) { $uv = $ur } else { $problems.Add(('the revisions were left out: {0}' -f $why)) }
                        }
                    } catch { $problems.Add(('the revisions could not be read ({0}) -- Update goes without them' -f $_.Exception.Message)) }
                }
                # #1728 / #1735: why the update is not done (it waits, or a later step did not finish) -- in Update.lastResultReason, unless
                # a hold or a switched-off update says why there (below)
                $updWhy = ''
                if ($null -ne $uv -and $c.UpdateSendHold -and $null -ne $CfgRows) { try { $updWhy = Get-SIHeartbeatUpdateReason -Rows @($CfgRows) -NowUtc $NowUtc } catch { $problems.Add(('why the update is not done could not be told ({0}) -- Update goes without it' -f $_.Exception.Message)) } }
                # #1722: are the updates held here, and by what (the LAST keys) -- from the two reads already made, in its own try
                if ($null -ne $uv -and $c.UpdateSendHold -and $null -ne $CfgRows) {
                    try {
                        $hd = Get-SIHeartbeatUpdateHold -Rows @($CfgRows)
                        if ($null -ne $hd) {
                            if ($hd.PSObject.Properties['lastResultReason']) { $updWhy = '' }
                            $uh = [ordered]@{}; foreach ($pp in @($uv.PSObject.Properties) + @($hd.PSObject.Properties)) { $uh[$pp.Name] = $pp.Value }; $uh = [pscustomobject]$uh
                            $why = Test-SIHeartbeatField -Name 'Update' -Value $uh
                            if (-not $why) { $uv = $uh } else { $problems.Add(('whether the updates are held was left out: {0}' -f $why)) }
                        }
                    } catch { $problems.Add(('whether the updates are held could not be told ({0}) -- Update goes without it' -f $_.Exception.Message)) }
                }
                if ($updWhy) {
                    $ux = [ordered]@{}; foreach ($pp in @($uv.PSObject.Properties)) { $ux[$pp.Name] = $pp.Value }; $ux['lastResultReason'] = $updWhy; $ux = [pscustomobject]$ux
                    $why = Test-SIHeartbeatField -Name 'Update' -Value $ux
                    if (-not $why) { $uv = $ux } else { $problems.Add(('why the update is not done was left out: {0}' -f $why)) }
                }
                $uv }
            Mail     = {
                if ($null -eq $CfgRows -and $null -eq $armJobs) { return }
                $mm = if ("$MailMode" -ne '__read__') { $MailMode } else { [string](Get-Variable -Name 'SI_Mail_Mode' -Scope Global -ValueOnly -ErrorAction SilentlyContinue) }
                $ms = if ("$MailSender" -ne '__read__') { $MailSender } else { Resolve-SIHeartbeatMailSender -Mode $mm }
                Get-SIHeartbeatMail -Rows @($CfgRows) -ArmJobs $armJobs -Sender $ms -ModeSetting $mm }
            Warnings = {
                # the shown run's copies (the data database, one key read); a read that fails says nothing
                $CopyRows = & $readCopy
                # #871: the Security read (made once per tick, shared with Security) says whether the figures are from an earlier collection
                $secRows = & $readSec
                # #902: the reports held on purpose (read once per tick, $readHolds); a read that fails says nothing
                $holdRows = & $readHolds
                # read = ONE array, also when it is empty: "Warnings: []" is how a cleared warning clears at Invardia (a field
                # not sent is KEPT there, the uplink contract) -- 2026-10-26, si-data-1401 stayed raised after its copy caught up
                if ($null -ne $CfgRows -or $null -ne $sources -or $null -ne $armJobs -or $null -ne $ScoreState -or $null -ne $CopyRows -or $null -ne $secRows -or $null -ne $holdRows -or $null -ne $space) { , [object[]]@(Get-SIHeartbeatWarnings -Rows @($CfgRows) -Sources $sources -NowUtc $NowUtc -ArmJobs $armJobs -ScoreState $ScoreState -CopyRows $CopyRows -SecurityRows $secRows -HoldRows $holdRows -DatabaseSpace $space) } }
            Security = {
                if ($null -eq $tick.SecurityRows -and $DataInvoke) { $tick.SecurityRows = @(& $DataInvoke (Get-SIHeartbeatSecuritySql) @{} 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [pscustomobject]$_ } else { $_ } }) }
                if ($null -ne $tick.SecurityRows) { Get-SIHeartbeatSecurity -Rows $tick.SecurityRows -Counts $Counts } }
            # 2026-10-26: what customers SEE (the published collection) next to the newest complete one; a read that fails says nothing
            Published = {
                if (-not $DataInvoke) { return }
                $pr = $null
                try { $pr = @(& $DataInvoke (Get-SIHeartbeatPublishedSql) @{} 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [pscustomobject]$_ } else { $_ } }) } catch { $pr = $null }
                Get-SIHeartbeatPublished -Rows $pr }
            # #1395 LAST-RUN-1: the last FINISHED pipeline run (ONE read of the settings database + ONE key read of the data
            # database for the collection it published); no finished run or a read that fails = left out, never made up
            LastRun = {
                $lr = $LastRunRows; $lp = $LastRunPublishedRows
                if ($null -eq $lr) {
                    # a test session reads them only from -LastRunRows (the other suites' database fakes never see this read)
                    if (-not $CfgInvoke -or $testSession) { return }
                    $lr = @(& $CfgInvoke (Get-SIHeartbeatLastRunSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [pscustomobject]$_ } else { $_ } })
                }
                if (-not @($lr).Count) { return }
                if ($null -eq $lp -and $DataInvoke -and -not $testSession) {
                    # the collection it published: not readable = null (the rest of LastRun is still true)
                    try { $lp = @(& $DataInvoke (Get-SIHeartbeatLastRunPublishedSql) @{} 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [pscustomobject]$_ } else { $_ } }) }
                    catch { $lp = $null; $problems.Add(('the collection of the last run could not be read ({0}) -- LastRun goes without it' -f $_.Exception.Message)) }
                }
                $left = New-Object System.Collections.Generic.List[string]
                $lv = Get-SIHeartbeatLastRun -Rows @($lr) -PublishedRows $lp -LeftOut $left -NowUtc $NowUtc
                # 3.1.121: which reports the run did not complete, and which do not run here -- a read that fails leaves them out and says so
                $rr = $LastRunReportRows; $ro = $LastRunOffRows; $planned = ''; $rf = $LastRunFailedRows; $rk = $LastRunKnownRows; $plannedRuns = '[]'
                if ($lv -and -not $testSession -and $lv.PSObject.Properties['startedUtc'] -and $lv.PSObject.Properties['endedUtc']) {
                    $asRow = { param($x) if ($x -is [System.Collections.IDictionary]) { [pscustomobject]$x } else { $x } }
                    if ($null -eq $rr -and $CfgInvoke) {
                        # the run's own list of reports; not readable = '' (the reports of the result before it are used)
                        try {
                            $plannedValue = [string](@(& $CfgInvoke (Get-SIRunPlannedReadSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { & $asRow $_ })[0].Value)
                            $planned = Get-SIRunPlannedReports -Value $plannedValue -FromUtc $lv.startedUtc -ToUtc $lv.endedUtc
                            $plannedRuns = Get-SIRunPlannedRunsJson -Value $plannedValue -ToUtc $lv.endedUtc
                        } catch { $planned = ''; $plannedRuns = '[]' }
                    }
                    if ($null -eq $rr -and $DataInvoke) {
                        try { $rr = @(& $DataInvoke (Get-SIHeartbeatLastRunReportsSql) @{ FromTime = $lv.startedUtc.TrimEnd('Z'); ToTime = $lv.endedUtc.TrimEnd('Z'); Resumed = $(if (Test-SIHeartbeatRunAfterRiskAnalysis -Rows @($lr)) { '1' } else { '0' }); Planned = "$planned" } 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { & $asRow $_ }) }
                        catch { $rr = $null; $problems.Add(('the reports of the last run could not be read ({0}) -- LastRun goes without them' -f $_.Exception.Message)) }
                    }
                    if ($null -eq $ro -and $CfgInvoke) {
                        try { $ro = @(& $CfgInvoke (Get-SIHeartbeatReportsOffSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { & $asRow $_ }) }
                        catch { $ro = $null; $problems.Add(('the reports that are switched off could not be read ({0}) -- LastRun goes without them' -f $_.Exception.Message)) }
                    }
                    # a removed report: what this install has, next to every stored result that was not complete; one not read = none is named
                    if ($null -eq $rk -and $CfgInvoke) {
                        try { $rk = @(& $CfgInvoke (Get-SIHeartbeatReportsKnownSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { & $asRow $_ }) }
                        catch { $rk = $null; $problems.Add(('the reports this install has could not be read ({0}) -- LastRun names no removed report' -f $_.Exception.Message)) }
                    }
                    if ($null -eq $rf -and $DataInvoke) {
                        try { $rf = @(& $DataInvoke (Get-SIHeartbeatReportsFailedSql) @{ PlannedRuns = "$plannedRuns" } 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { & $asRow $_ }) }
                        catch { $rf = $null; $problems.Add(('the reports of earlier runs could not be read ({0}) -- LastRun names no removed report' -f $_.Exception.Message)) }
                    }
                }
                if ($lv) {
                    $rep = Get-SIHeartbeatRunReports -Rows $rr -OffRows $ro -RunRows @($lr) -FailedRows $rf -KnownRows $rk -NowUtc $NowUtc
                    if ($rep.NotComplete) { $lv | Add-Member -NotePropertyName reportsNotComplete -NotePropertyValue $rep.NotComplete }
                    if ($rep.NotApplicable) { $lv | Add-Member -NotePropertyName reportsNotApplicable -NotePropertyValue $rep.NotApplicable }
                }
                # over Invardia's cap of 40 steps (#1423): the most relevant 40 go, the others are named once a day (never dropped silently)
                # its OWN line, once per UTC day (the 00:00 half hour; once per process within it) -- never folded into the
                # shared problems line, which is said once per process and may already be taken
                if ($left.Count -and (Test-SIHeartbeatLastRunSayCap -NowUtc $NowUtc)) {
                    $day = $NowUtc.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
                    if ("$global:SI_HeartbeatLastRunCapSaid" -ne $day) {
                        $global:SI_HeartbeatLastRunCapSaid = $day
                        $capLine = (' [INFO] The Invardia support link''s LastRun has room for {0} steps -- not in it: {1}' -f [int]$c.MaxLastRunSteps, ($left -join ', '))
                        if ($capLine.Length -gt 600) { $capLine = $capLine.Substring(0, 597) + '...' }
                        try { if ($Log) { & $Log $capLine } else { Write-Host $capLine } } catch { }
                    }
                }
                $lv }
            # #1043: the data-out outputs' progress (cfg.DataOutBatch + cfg.ConnectorRun, ONE read); a read that fails says nothing
            DataOut = {
                $dr = $DataOutRows
                if ($null -eq $dr) {
                    # a test session reads them only from -DataOutRows (the other suites' database fakes never see this read)
                    if (-not $CfgInvoke -or $testSession) { return }
                    $dr = @(& $CfgInvoke (Get-SIHeartbeatDataOutSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [pscustomobject]$_ } else { $_ } })
                }
                , [object[]]@(Get-SIHeartbeatDataOut -Rows @($dr) -NowUtc $NowUtc) }
            # framework rule 11g: the private install's image build pool -- the install's registry, its agent pool, its newest
            # runs (three ARM reads, only while the field's switch is on); no registry / no pool = the field is left out
            BuildPool = {
                if (-not $Arm -or -not $scope.Sub -or -not $scope.Rg) { return }
                $rgPath = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.ContainerRegistry/registries' -f $scope.Sub, $scope.Rg
                foreach ($reg in @(Invoke-SIHeartbeatArmList -Arm $Arm -Path ('{0}?api-version={1}' -f $rgPath, $c.ArmAcrApi) -Pages 1)) {
                    $rid = [string]$reg.id; if (-not $rid) { continue }
                    $pool = @(Invoke-SIHeartbeatArmList -Arm $Arm -Path ('{0}/agentPools?api-version={1}' -f $rid, $c.ArmAcrTasksApi) -Pages 1)[0]
                    if ($null -eq $pool) { continue }
                    # runs that cannot be read: "building" is not known -- the field is left out, never a guess
                    $runs = @(Invoke-SIHeartbeatArmList -Arm $Arm -Path ('{0}/runs?api-version={1}&$top=10' -f $rid, $c.ArmAcrTasksApi) -Pages 1)
                    return (Get-SIHeartbeatBuildPool -Pool $pool -Runs $runs -NowUtc $NowUtc)
                }
            }
            # framework 8.4: the run reports kept unsent (cfg.UplinkOutbox) -- ONE small read of the Pro database; no database /
            # no table yet / not readable = the field is left out. Caught up = pending 0, oldestUtc null (sent, never dropped).
            # ScopedDirectory (Invardia 2026-12-05, every product; ON on every ring since #1624): whether the scoped
            # directory read is complete and fresh -- read only, through the Pro database (the groups named) and the data database
            # (the reads). Not known = left out.
            ScopedDirectory = {
                $sd = $ScopedDirectory
                if ($null -eq $sd) {
                    if (-not $CfgInvoke -or -not $DataInvoke -or $testSession) { return }
                    if (-not (Get-Command -Name Get-SIDirectoryScopedCompleteness -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, '..', 'asset-profiling', 'shared', 'SI-DirectoryScoped.ps1')) }
                    $sd = Get-SIDirectoryScopedCompleteness -ProInvoke $CfgInvoke -DataInvoke $DataInvoke -ProMode 'reader' -DataMode 'rows'
                }
                ConvertTo-SIHeartbeatScopedDirectory -Value $sd -NowUtc $NowUtc
            }
            UplinkBacklog = {
                $br = $UplinkBacklogRows
                if ($null -eq $br) {
                    if (-not $CfgInvoke -or $testSession) { return }
                    $br = @(& $CfgInvoke (Get-SIUplinkOutboxBacklogSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
                }
                $b0 = @(@($br) | ForEach-Object { $_ } | Where-Object { $null -ne $_ })[0]
                if ($null -eq $b0) { return }
                ConvertTo-SIUplinkBacklog -Row $b0 -NowUtc $NowUtc
            }
            # #1509 SIZING-1: reserved vs 7-day peak per app / job / SQL and each auto-raise -- from the settings read already made
            # (cfg.InstallState 'Sizing', written by the updater). #1548: the WEB APP read live on every heartbeat -- ONE list of
            # the install's container apps (the page Update read this tick is reused), the web app found by every name it may
            # have (Get-SIHeartbeatWebAppNames: the install record, ca-si-web, ca-si-management): its size, minReplicas and the
            # 24 x 7 choice. The read is SHORT (one attempt, SizingArmTimeoutSec, no Retry-After wait) unless the caller gave its
            # own -Arm; SI_UPLINK_SIZINGLIVEREAD / SI_CFG_SI_Uplink_SizingLiveRead / the config's $global:SI_Uplink_SizingLiveRead 'off' skips it. Not read / no web app = the record's web minReplicas and
            # webAppAlwaysOn are left out, said in the one problems line of the process; the block itself still goes.
            Sizing = {
                $names = @(Get-SIHeartbeatWebAppNames)
                $wa = $null
                if ($hasSizingWebApp) { $wa = $SizingWebApp }
                elseif (-not (Resolve-SIHeartbeatSizingLiveRead)) { $problems.Add(('the web app''s live read is off ({0}) -- Sizing goes without its live minReplicas / webAppAlwaysOn' -f $c.SizingLiveReadSetting)) }
                elseif ($scope.Sub -and $scope.Rg -and ($armBound -or -not $testSession)) {
                    $path = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/containerApps?api-version={2}' -f $scope.Sub, $scope.Rg, $c.ArmJobsApi
                    # the reader: the caller's -Arm, else ONE short call (a hung ARM must never hold the heartbeat for minutes)
                    $short = if (-not $armBound) { New-SIHeartbeatSizingReader } else { $null }
                    # review 3: no short reader (Invoke-SIAzRestRequest not loaded) = NO live read, said -- never the long default
                    # reader; a page this tick already read (Update) is still used
                    $reader = if ($short) { $short } elseif ($armBound) { $Arm } else { $null }
                    if (-not $reader -and -not $hbArmCache.ContainsKey($path)) { $problems.Add('the short reader for the web app is not loaded -- Sizing goes without its live minReplicas / webAppAlwaysOn') }
                    else { try {
                        $apps = New-Object System.Collections.Generic.List[object]
                        $next = $path; $pg = 0; $answered = $false
                        while ($next -and $pg -lt [int]$c.SizingArmPages) {
                            $pg++
                            $page = if ($hbArmCache.ContainsKey($next)) { $hbArmCache[$next] } elseif ($reader) { $v = & $reader $next; $hbArmCache[$next] = $v; $v } else { $null }
                            if ($null -eq $page) { break }
                            $answered = $true
                            foreach ($a in @($page.value)) { if ($null -ne $a) { $apps.Add($a) } }
                            $next = if ($page.PSObject.Properties['nextLink'] -and "$($page.nextLink)".Trim()) { [string]$page.nextLink } else { '' }
                        }
                        if (-not $answered) { $problems.Add('the container apps list answered nothing -- Sizing goes without the web app''s live minReplicas / webAppAlwaysOn') }
                        else {
                            $wa = Find-SIHeartbeatWebApp -Apps $apps.ToArray() -Names $names
                            if ($null -eq $wa) { $problems.Add(('no web app named {0} -- Sizing goes without its live minReplicas / webAppAlwaysOn' -f ($names -join ' / '))) }
                        }
                    } catch { $wa = $null; $problems.Add(('the web app could not be read ({0}) -- Sizing goes without its live minReplicas / webAppAlwaysOn' -f $_.Exception.Message)) } }
                }
                $cfgSet = Get-Variable -Name $c.WebAppAlwaysOnSetting -Scope Global -ValueOnly -ErrorAction SilentlyContinue
                $envSet = [Environment]::GetEnvironmentVariable([string]$c.WebAppAlwaysOnEnv)
                $szLeft = New-Object System.Collections.Generic.List[string]
                $sz = Get-SIHeartbeatSizing -Rows @($CfgRows) -WebApp $wa -WebAppNames $names -ConfigSetting $cfgSet -EnvSetting $envSet -NowUtc $NowUtc -LeftOut $szLeft
                if ($szLeft.Count) { $problems.Add(('Sizing has room for {0} items within {1} bytes -- {2} item(s) not in it, the jobs last in the order first (the web app, the databases and the other apps go before any job)' -f [int]$c.MaxSizingItems, [int]$c.SizingSendBytes, $szLeft[0])) }
                $sz }
            # #1567 SignIn (framework HEARTBEAT-FIELDS, 12.11g CR7): the web app's sign-in layer from the RUNNING app -- the
            # containerApps page this tick already read (Update / Sizing; else ONE list), the web app by its names; only without
            # a signin-front container ONE authConfigs/current GET (404 = never configured = read). Not read = left out.
            SignIn = {
                $wa = $null; $auth = $null; $authRead = $false
                # 3.1.83 review: the SHORT reader (New-SIHeartbeatSizingReader: one attempt, 20 s), never the long default
                # $Arm; the authConfigs read with -AllowNotFound (404 = $null = never configured). A caller's own -Arm
                # (a test, a seam) is used as it is: there only an HTTP 404 (never "SubscriptionNotFound" and the like) counts.
                $siReader = if ($armBound) { $Arm } else { New-SIHeartbeatSizingReader }
                $siAuthReader = if ($armBound) { $Arm } else { New-SIHeartbeatSizingReader -AllowNotFound }
                if ($hasSignInWebApp) { $wa = $SignInWebApp; $auth = $SignInAuth; $authRead = $SignInAuthRead }
                elseif (-not ($siReader -and $siAuthReader) -and $scope.Sub -and $scope.Rg -and ($armBound -or -not $testSession)) {
                    # round 2: no short reader (the REST client is not loaded) = no read, SAID -- never the long default reader
                    $problems.Add('the short reader for the web app is not loaded -- SignIn is left out')
                }
                elseif ($siReader -and $siAuthReader -and $scope.Sub -and $scope.Rg -and ($armBound -or -not $testSession)) {
                    $path = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/containerApps?api-version={2}' -f $scope.Sub, $scope.Rg, $c.ArmJobsApi
                    $apps = New-Object System.Collections.Generic.List[object]
                    $next = $path; $pg = 0
                    while ($next -and $pg -lt [int]$c.SizingArmPages) {
                        $pg++
                        $page = if ($hbArmCache.ContainsKey($next)) { $hbArmCache[$next] } else { $v = & $siReader $next; $hbArmCache[$next] = $v; $v }
                        if ($null -eq $page) { break }
                        foreach ($a in @($page.value)) { if ($null -ne $a) { $apps.Add($a) } }
                        $next = if ($page.PSObject.Properties['nextLink'] -and "$($page.nextLink)".Trim()) { [string]$page.nextLink } else { '' }
                    }
                    $wa = Find-SIHeartbeatWebApp -Apps $apps.ToArray() -Names @(Get-SIHeartbeatWebAppNames)
                    if ($wa -and -not @(@($wa.properties.template.containers) | Where-Object { $_ -and [string]$_.name -ieq [string]$c.SignInFrontContainer }).Count) {
                        try { $auth = & $siAuthReader ('{0}/authConfigs/current?api-version={1}' -f [string]$wa.id, $c.ArmAuthConfigApi); $authRead = $true }
                        catch { if (Test-SIHeartbeatHttpNotFound -Message "$($_.Exception.Message)") { $authRead = $true } else { $problems.Add(('the web app''s sign-in setting could not be read ({0}) -- SignIn is left out' -f $_.Exception.Message)) } }
                    }
                }
                Get-SIHeartbeatSignIn -WebApp $wa -AuthConfig $auth -AuthRead $authRead }
            # 3.1.86 WEBAPP-HEALTH-SIGNAL-1 (framework HEARTBEAT-FIELDS WebApp): the web app's restarts and failed health probes
            # -- the web app found on the containerApps page this tick already read (Update / Sizing / SignIn; else ONE short
            # list), then ONE query of its Container Apps system log in the install's own workspace (the identity's existing
            # Log Analytics read, as Sources): no new right. No web app (engine only) = left out; a read that fails = left
            # out, said in the one "leaves out" line -- never a failed heartbeat, never zeros that are not known.
            WebApp = {
                $wa = $null; $listed = $false
                if ($hasWebAppHealthApp) { $wa = $WebAppHealthApp; $listed = $true }
                elseif ($testSession -and -not $WebAppHealthQuery) { return }
                elseif ($scope.Sub -and $scope.Rg) {
                    $waReader = if ($armBound) { $Arm } else { New-SIHeartbeatSizingReader }
                    $path = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/containerApps?api-version={2}' -f $scope.Sub, $scope.Rg, $c.ArmJobsApi
                    try {
                        $apps = New-Object System.Collections.Generic.List[object]
                        $next = $path; $pg = 0
                        while ($next -and $pg -lt [int]$c.SizingArmPages) {
                            $pg++
                            $page = if ($hbArmCache.ContainsKey($next)) { $hbArmCache[$next] } elseif ($waReader) { $v = & $waReader $next; $hbArmCache[$next] = $v; $v } else { $null }
                            if ($null -eq $page) { break }
                            $listed = $true
                            foreach ($a in @($page.value)) { if ($null -ne $a) { $apps.Add($a) } }
                            $next = if ($page.PSObject.Properties['nextLink'] -and "$($page.nextLink)".Trim()) { [string]$page.nextLink } else { '' }
                        }
                        if ($listed) { $wa = Find-SIHeartbeatWebApp -Apps $apps.ToArray() -Names @(Get-SIHeartbeatWebAppNames) }
                    } catch { $problems.Add(('the container apps list could not be read ({0}) -- WebApp is left out' -f $_.Exception.Message)); return }
                }
                if (-not $listed) { $problems.Add('the container apps list was not read -- WebApp is left out'); return }
                # engine only (no web app at this install): no block
                if ($null -eq $wa -or $wa -is [string]) { return }
                $q = if ($WebAppHealthQuery) { $WebAppHealthQuery } elseif (-not $testSession -and (Get-Command -Name Invoke-SITelemetryLaQuery -ErrorAction SilentlyContinue)) { { param($Kql) Invoke-SITelemetryLaQuery -Query $Kql } } else { $null }
                if (-not $q) { $problems.Add('the web app''s system log reader is not loaded -- WebApp is left out'); return }
                try {
                    $kql = Get-SIHeartbeatWebAppKql -App ([string]$wa.name) -NowUtc $NowUtc
                    if (-not $kql) { $problems.Add(('the web app''s name {0} is not an app name -- WebApp is left out' -f [string]$wa.name)); return }
                    $wr = & $q $kql
                    if ($null -eq $wr) { $problems.Add('the web app''s system log was not answered (no workspace) -- WebApp is left out'); return }
                    return (ConvertFrom-SIHeartbeatWebAppRows -Rows @($wr) -NowUtc $NowUtc)
                } catch { $problems.Add(('the web app''s restarts could not be read ({0}) -- WebApp is left out' -f $_.Exception.Message)); return }
            }
            # #1639 (framework CUSTOMER-TRUST-LAYER-1 + HEARTBEAT-FIELDS TrustLayer): the customer CA layer as the updater read it
            # (cfg.InstallState 'TrustLayer', this tick's ONE settings read) -- never the PEM; not read / older than 24 h = left out
            # 3.1.97 (framework HEARTBEAT-FIELDS v14 / ENDPOINTS 8.9): the install's own resource group -- the scope this tick
            # reads ARM in (Get-SIHeartbeatArmScope); not known = left out
            ResourceGroup = {
                $rgName = [string]$scope.Rg
                if (-not $rgName) { return }
                $rgName
            }
            TrustLayer = {
                if ($null -eq $CfgRows) { return }
                $tr = @(Get-SIHeartbeatRowsOf @($CfgRows) 'state' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Name') -eq 'TrustLayer' })[0]
                if (-not $tr) { return }
                $tro = $null; try { $tro = [string](Get-SIHeartbeatRowValue $tr 'Txt') | ConvertFrom-Json -ErrorAction Stop } catch { $tro = $null }
                if ($null -eq $tro) { $problems.Add('the customer CA record could not be read -- TrustLayer is left out'); return }
                ConvertTo-SIHeartbeatTrustLayer -Record $tro -NowUtc $NowUtc
            }
            # 3.1.107 (framework HEARTBEAT-FIELDS v17): the backup job's own record (cfg.InstallState 'ConfigBackupState', this
            # tick's ONE settings read) -- no record yet = left out ("not told"), never a made-up "no backup"
            Backup = {
                if ($null -eq $CfgRows) { return }
                ConvertTo-SIHeartbeatBackup -Row @(Get-SIHeartbeatRowsOf @($CfgRows) 'state' | Where-Object { [string](Get-SIHeartbeatRowValue $_ 'Name') -eq 'ConfigBackupState' })[0]
            }
            # 3.1.107: the count of changed settings in the last 24 hours and the last change (the change journal, same read)
            SettingsChanged = {
                if ($null -eq $CfgRows) { return }
                ConvertTo-SIHeartbeatSettingsChanged -Row @(Get-SIHeartbeatRowsOf @($CfgRows) 'setchg')[0]
            }
            # #1757 (framework HEARTBEAT-FIELDS v11 + ALERT-MAIL-1 point 4): the open problems of THIS tick's reads (the Warnings
            # codes, every one), complete only when every source of the list was read -- no new read (the tick's own, shared)
            Alerts = {
                $copy = & $readCopy
                $sec = & $readSec
                $hold = & $readHolds
                if ($null -eq $CfgRows -and $null -eq $sources -and $null -eq $armJobs -and $null -eq $ScoreState -and $null -eq $copy -and $null -eq $sec -and $null -eq $hold -and $null -eq $space) { return }
                $cat = @(Get-SIErrorCatalogue)
                $read = @{
                    settings  = ($cfgRead -eq 'ok' -and $null -ne $CfgRows)
                    jobs      = ($null -ne $armJobs)
                    sources   = ($null -ne $SourceRows -and -not $srcFailed)
                    scores    = $scoreRead
                    copies    = ($null -ne $copy)
                    security  = ($null -ne $sec)
                    holds     = ([bool]$tick.HoldOn -and $null -ne $hold)
                    space     = ($null -ne $space)
                    catalogue = ($cat.Count -gt 0)
                }
                $all = @(Get-SIHeartbeatWarnings -Rows @($CfgRows) -Sources $sources -NowUtc $NowUtc -ArmJobs $armJobs -ScoreState $ScoreState -CopyRows $copy -SecurityRows $sec -HoldRows $hold -DatabaseSpace $space -All)
                ConvertTo-SIHeartbeatAlerts -Warnings $all -Catalogue $cat -NowUtc $NowUtc -Read $read
            }
            # framework JOB-ENDS-1: how the install's jobs ended (SI-JobEnds.ps1), from the ONE job list of this tick + one SHORT
            # read per job (one attempt, no wait: the heartbeat never waits for it). Nothing read = left out.
            JobEnds = {
                if ($null -eq $armJobs) { return }
                $hbEndsInner = $(if ($armBound) { $hbArmInner } elseif (-not $testSession) { New-SIHeartbeatSizingReader } else { $null })
                if (-not $hbEndsInner) { $problems.Add('the reader of the jobs'' runs is not loaded -- JobEnds is left out'); return }
                $endsArm = { param($Path) if ("$Path" -match '/executions\?' -and $hbArmCache.ContainsKey($Path)) { return $hbArmCache[$Path] }; & $hbEndsInner $Path }
                $endsQuery = if ($JobEndsQuery) { $JobEndsQuery } elseif (-not $testSession -and (Get-Command -Name Invoke-SITelemetryLaQuery -ErrorAction SilentlyContinue)) { { param($Kql) Invoke-SITelemetryLaQuery -Query $Kql } } else { $null }
                $endsMap = $null; try { $endsMap = Get-SIJobFlowMap } catch { $endsMap = $null }
                $ends = Get-SIHeartbeatJobEndsLive -ArmJobs $armJobs -MapKeys @($(if ($endsMap) { $endsMap.Jobs.Keys })) -Base $base -Arm $endsArm -Query $endsQuery -NowUtc $NowUtc
                if ($ends.NotRead) { $problems.Add(('how {0} job(s) ended was not read{1} -- left out of JobEnds' -f $ends.NotRead, $(if ($ends.Throttled) { ' (Azure asked for fewer calls)' } else { '' }))) }
                , [object[]]@($ends.Items)
            }
        }
        foreach ($n in $c.Names) {
            if (-not $on[$n]) { continue }
            try {
                $v = & $build[$n]
                if ($null -eq $v) { continue }
                # Published read and nothing published yet: LEFT OUT (Invardia 1.0.593: "leave the field out when nothing is published")
                if ($n -eq 'Published' -and $v -is [string] -and $v -ceq 'none') { continue }
                # an array field comes back as ONE array (the builders return it with a leading comma)
                # an empty Jobs / Sources says nothing; an empty Warnings that WAS read is sent as [] (none now)
                # #1043: an empty DataOut that WAS read is sent as [] too (no outputs: Invardia replaces the list)
                if ($n -in @('Jobs', 'Sources', 'Warnings', 'DataOut', 'JobEnds')) { $v = @($v | ForEach-Object { $_ }) ; if (-not $v.Count -and $n -notin @('Warnings', 'DataOut')) { continue }; $v = [object[]]$v }
                $why = Test-SIHeartbeatField -Name $n -Value $v
                if ($why) { $problems.Add(('{0} was left out: {1}' -f $n, $why)); continue }
                $out[$n] = $v
            } catch { $problems.Add(('{0} could not be read ({1})' -f $n, $_.Exception.Message)) }
        }
    } catch { $problems.Add(('the fields could not be read ({0})' -f $_.Exception.Message)) }
    if ($problems.Count -and -not $global:SI_HeartbeatFieldProblemsSaid) {
        $global:SI_HeartbeatFieldProblemsSaid = $true
        $line = ' [INFO] The Invardia support link leaves out what could not be read: ' + (($problems | ForEach-Object { "$_" -replace '\s+', ' ' }) -join '; ')
        if ($line.Length -gt 600) { $line = $line.Substring(0, 597) + '...' }
        try { if ($Log) { & $Log $line } else { Write-Host $line } } catch { }
    }
    $out
}
