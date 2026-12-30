#Requires -Version 7.2
<#
.SYNOPSIS
    Invardia's SHARED image-update job, tool release "invardia-image-update" (framework SHARED-METHOD-1 pick 1,
    IMAGE-NO-VERSION-1). ONE product-neutral script every product runs at EACH install (ring 0
    included) on the install's own 15-min schedule, replacing each product's image-patch job. See DESIGN-NOTE.md.

.DESCRIPTION
    THE PRODUCT SUPPLIES DATA + HOOKS, NOTHING ELSE. Its image map (invardia-image-map.json - given to the job by the
    product's deploy, and shipped in its release archive) names: the job name and identity the product already has, the
    pinned tool version, where the map and the code sit in its archive (zip-of-zips), each image's Dockerfile + context and
    the resources that run it, the updater, the auth-aware health check per web component, the run limits it ENFORCES, the
    untagged-prune option and the product's old tag names. Hooks: the ARCHIVE hook (an override of Invardia's install-key
    download - the job never knows a licence) and an optional STEP hook (called on every phase with the sequence + set id).
    No product name in this script, no PowerShell module: REST / ARM / .NET only. No resource-group listing; no ring call,
    no Community register. The product's heartbeat still sends Get-IuHeartbeat; since 1.2.0 the job ALSO reports itself.

    STATE: the job's OWN tags (invardia-iu-*; never a digest in a tag). No tag written on a product resource. Every write to
    a job or app is a minimal PATCH (the template image + its env IU_IMAGE_DIGEST + enforced run limits only) - NEVER a PUT
    built from a GET, which would wipe its secrets. The rollback anchors <repo>:iuprev-<resource> and the prune are ACR RUNS (a one-line build; an
    acr purge task) - never a registry data-plane delete or importImage.

    Every run (ONE AT A TIME - 0.2.19: a run that finds an EARLIER execution of its own job still running exits "waiting" and
    writes nothing; a process hard stop ends a hung one) does the NEXT step, recorded first, so a crash resumes:
      0. SELF        the map pins another tool version: said in the heartbeat warning.
      1. RESUME      phase building (poll the recorded ACR runs), swapping, proving or rollingback is finished first.
      2. BASE SET    signed for product + channel + stage, verified with the key BAKED INTO this tool. LOUD (non-zero exit +
                     the heartbeat error): 401 / 403, a bad signature, a wrong keyId, a set older than 72 h, an install
                     whose code the set does not list. 204 = a quiet nothing-to-do.
      3. PLAN        the map's resources read by name, GROUPED by (map entry, code version): ONE image -> MANY resources.
                     The archive (flat or nested, {version} names) SHA-256 checked against the set. Per group ALL its FROM
                     pins move together, NEWER-ONLY and never across a .NET major.minor; osRefresh rebuilds the same digests.
                     Each code version built takes its signed VENDOR part when Invardia serves one to this install
                     (VENDOR-ONLY-PART-1, 0.2.16): verified with the baked key + its SHA-256 and size, unpacked as vendor/ in
                     the build context; none served (404) = built as before; not signed yet / not verified = nothing built.
      4. WAIT        only while the product's updater is MID-ROLL (its own phase marker).
      5. BUILD       ONE ACR build per group + its anchor runs; the run ids recorded before any wait; a short bounded wait,
                     then the next run polls; never a second build while one is recorded. The rebuilt image keeps the
                     OCI label org.opencontainers.image.revision of the image it replaces, read from that image's own
                     config (0.2.18, HEARTBEAT-FIELDS v10); missing or not 7..40 lower-case hex = no label.
      6. SWAP        code version + what runs re-read (changed = the finished build DROPPED), the updater re-checked; per
                     resource the minimal PATCH dry-run checked, api-version 2025-01-01, read back. Running executions keep
                     their image. The same write sets env IU_IMAGE_DIGEST = the digest put on (0.2.17, UPDATE-NOTICE-1 v3),
                     read back with the image.
      7. PROVE       PER IMAGE GROUP: its jobs - an execution started after the swap completed a step, no failure, within
                     proofMaxMinutes (25, cap 120); its web components - Single revision mode, the new revision at 100 %,
                     the old one not serving, plus the product's health check (0.2.19: the REAL status code - a .NET
                     HttpClient with redirects off, 15 s; a 302 to a sign-in is a 302, never 0; no answer = the reason).
      8. ROLLBACK    AUTOMATIC on the first failed step after a swap: every resource of the sequence back on its anchor.
                     0.2.19: the FIRST failure reason is stored and kept by the run that finishes the rollback. A
                     TEMPORARY platform failure (an ACR build Error / Timeout or one that could not start, 429 / 5xx,
                     network / DNS / TLS / timeout; 0.2.20: a health check's no answer only when the old image was silent too) counts a try: three, then the set is
                     tried again at the check after next (1.0.0: a short backoff, never an hour); at 6 per (set, code) (two cycles) the pair is FAILED for good with the first
                     reason. Permanent at once: an ACR build that ended Failed, a wrong status code, a 3xx to a host the
                     map does not allow (healthyRedirectHosts, default the Microsoft sign-in + the app's own) or to an
                     error page, a job failing its own check. Staff clear one pair with -ResetFailed <seq>:<code>
                     (audited: a log line + invardia-iu-reset). NEW RIGHTS: Microsoft.App/jobs/executions/read on its
                     OWN job; Microsoft.ContainerRegistry/registries/runs/listLogSasUrl/action (a Failed build's log).
      9. DONE        IMAGE-PRUNE (the ONE pruner of the registry), the step hook, the state.
    1.2.10 (2026-12-29; 1.2.5 with one repair, for SecurityInsight 3.1.132; it has NOTHING of 1.2.6 to 1.2.9): the two calls that get the registry's token
    have a time limit of 30 s. They had none, so a registry that takes the call and never answers held the run until the job's own limit.
    1.2.5 (2026-12-19; no person in the loop): (a) a build that ended Failed is tried three times per set and image group (25, then 50 min
    apart), then failed for good with its step; a download in the build that failed on the network is temporary. (b) A job's FIRST failed
    run on the new image is no proof: its second one is (or none in 30 h); failed once and then completed = fine. An unhealthy web
    component rolls back as before. (c) Only the image group that failed is marked ("<set>:<component>~<code>"), the others are planned
    again. (d) Invardia's retry { sequence, number 1..3 } only clears the failed marks of this set, once per new number, at most three
    times. (e) The set read and the archive download are asked again within a minute (429 / 5xx / network). (f)
    IU_REPORT_HOOK: the product's script reads the customer's report setting at every run; only the answer "on" sends. (g) The code archive
    is never in memory: the plan unpacks only the Dockerfiles, a build is streamed from the zip to a file and up. (h) Out of memory in this job
    is its own reason, tried again, never counted and never a failed mark.
    1.2.4 (2026-12-19; two changes, and from their reviews the put-back rule and the kept rollback anchor for such a job): (a) a job that is the ONLY resource of its image entry is moved again when its own last write failed
    or met the updater mid-roll: the next run, then at the check after next while it keeps failing, with the image already built and
    proven for this set and code (found by its build tag <code>-iu<set>, checked against the recorded digest) - built again only when
    that is gone. "broken" and "back" stay out; a job that shares its entry is moved as in 1.2.3. A "failed" record goes, with its
    warning, once the job runs what it should after all (alone: a base the set names; shared: its group's image). A put-back of a job
    alone in its entry is told by the digest in its record ("back") - before, it was built, moved and put back again and again - and its
    rollback anchor iuprev-<job> is kept for as long as it runs an image it gave itself. (b) a random start: a normal run waits 0-60 s
    before anything is called (IU_START_JITTER_SEC: 0 = none, at most 120), so the installs' calls are spread.
    1.2.3 (2026-12-19; four fixes): (a) a failed run on the new image is not counted when the SAME job completed a run on it
    before (after the swap; kept per job in its group's build run tag) - a failure of any other job, or before the job's first
    completed run, rolls back as before; web apps are judged as before. (b) invardia-iu-self names the digest the job gave itself
    (12 hex): the CATCH-UP says "back" only when that is the image its group runs. The self-check is unchanged: a code release
    between the job's own swap and its next execution can still give "back" until the next set. (c) "the proof of the new image cannot be read" goes on the
    first good read. (d) two more optional tags (missing, updwait) for the 50-tag limit.
    1.2.2 (2026-12-18; two findings of a product's review): (a) IU_REPORT - an install whose customer has switched the reports to
    Invardia OFF sends no status report either: the product's updater sets the env IU_REPORT on this job from the customer's own
    setting. ONLY 'on' sends; off, NOT SET and any other value send nothing (one line says so) - nothing is sent before the
    product has said yes, also right after an update done by product code that does not know the switch. The image update itself
    goes on as before. (b) the self-check after a product updater's put-back: the released image written WITH its IU_IMAGE_DIGEST
    was read as this job's own swap ("ok"), and one put on after a swap whose execution never started cleared the record - the
    catch-up then moved the job onto the same broken image again; so did a put-back after the new image had passed its check and
    failed later. Now an image that is not the one the other resources of its group run is "back" - moved again only with a newer
    set. (c) every JSON body goes out as UTF-8 bytes with charset=utf-8
    (framework MAIL-UTF8-1).
    1.2.1 (2026-12-18; PACKAGE-CLEAN): text only - no customer, company or environment name in the tool's comments, tests or
    design note (products vendor the folder byte for byte and their package checks refuse such names). Behaviour unchanged.
    1.2.0 (2026-12-18; framework IMAGE-STATUS-15MIN-1 - owner: "security updates status must be every 15 min across all
    solutions" / "if it is immediately when updated then take that"; IMAGE-JOB-OWN-IMAGE-1 point 4 "the job reports to Invardia
    itself"): the job posts its OWN status to Invardia - POST /api/updates/<product>/image-job/report with the install key it
    already sends (X-Invardia-Install-Key, the same Key Vault binding; the same one host) - IMMEDIATELY at every change of its
    state (phase, result, sequence, error, a swapped component; the image list with it when it swapped or finished) and at the
    END OF EVERY RUN (every 15 minutes: also nothing new, waiting, stepped aside), independent of the product's heartbeat. ON by
    default, nothing to set. BEST EFFORT: a failed post is a log line, never a failed run, and the next post carries the whole
    state again (there is no queue). No new right, no new setting, no new secret.
    1.1.1 (2026-12-18; IU-NO-RUN-WAITS-1 - an SI install rolled a set back because a proof run had not finished in 25 min):
    no rollback for lack of a run. A group with no execution on its new image, or only one still running, waits with the swap
    kept (the next run reads it again); no run for 24 h = accepted with an imageUpdateWarning; still running 24 h = red.
    1.1.0 (2026-12-18; IMAGE-JOB-SELF-SWAP-1, owner "no gaps" - a Microsoft rebuild moved 8 of 9 resources at an install and
    left this job on the old image): the image map MAY name THIS job (job.name) as a resource of the image entry whose image it
    runs. It is built with its group and swapped LAST - after every other resource of the sequence was swapped AND proven -
    by the same minimal template PATCH (its OWN run limits kept, IU_IMAGE_DIGEST set): the RUNNING execution is never
    cancelled and finishes on the image it started with; the NEXT execution runs the new one and CHECKS ITSELF first (the tool's
    files against VERSION / SHA256SUMS.txt; exit 5 and nothing else done when it fails: it ROLLS ITSELF BACK to its anchor
    <repo>:iuprev-<job> by digest, and when it cannot, the product's updater, which pins the released image, puts it back). The
    job is taken by NAME only (never by a namePattern). A failed own swap is a WARNING (invardia-iu-selfwarn), never a rollback
    of anything else: the rest stays done. A job that lags behind its group (its own swap failed, a crash between proof and
    swap) follows the group once the group runs the set's base. Right after its own swap its record (invardia-iu-self) is
    rewritten from a LIVE read of its new base (repository + Microsoft's build time, never a digest); the heartbeat's
    runningImages ALWAYS reports the job itself, also when the map does not name it.
    1.0.0 (2026-12-16; the first 1.x release - owner: "pls update the version to v1.x as people are nerveous when they see this
    version as a prerelease"): NO HOLD (IMAGE-TOOL-NO-HOLD-1, framework SEC-NO-LIMITS-1 "there are no accepted limits to security
    updates"): three temporary failures in a row and code the set does not list are tried again at the check after next
    ($script:IuBackoffMinutes) - never 1 h; a set dropped 4 times waits 25 min doubling per drop (at most 2 h - retry pacing);
    a no-answer pair at its cap is held until what runs, the set or the code changes (no timed swap / rollback loop); a pair is
    failed for good only after 6 temporary failures AND 3 h since the set's first; a code failure stays held; every wait is
    named in imageUpdateError. The 72 h refusal of an old signed set stays. Untagged prune stays HELD until the referrer proof
    ($script:IuUntaggedPruneProven); the clean-up's result goes to the heartbeat as Update.imagePrune and a skipped clean-up is
    tried again at the next run. What ACTUALLY runs decides: the measured base wins over a stale product value; an image-side
    unknown base, provably older than the set's, is rebuilt as behind once per set (then blocked); a set-side problem blocks.
    0.2.22 (2026-12-15): a component built from a folder of its own no longer stops the whole run when Invardia serves
    a vendor part: it is built without the part; only a Dockerfile that names vendor/ outside its context is still refused.
    (SI) the clean-up asks the product's updater before it reads and before each purge run, and reads what is in use again:
    mid-roll, changed or not readable = nothing (more) deleted.
    0.2.21 (PIM A1 / A2 / A4 / A5 + the final 0.2.20 review): the ACR agent pool scaled 0 -> 2 -> 0 around the runs ONLY
    under an existing role covering agentPools/write (never a new grant; else a warning); a namePattern takes many tagged
    resources; pruneKeepEnv keeps an image named in a setting; archive.mount per channel; a forced rollback takes every
    resource on a set build back and re-reads the set; a re-read right before every PATCH; a control app decides a third
    no-answer; apps without a health check are woken too; the swap fingerprint before|after each write; -ResetFailed words.
    An updater mid-roll marker older than 6 h (its own time, else the first sighting) is STALE: ignored, with a warning.
    0.2.20 (IMAGE-UPDATE-0220-1): a web component's ACTIVE revision must be Healthy + Running, not only answer its health
    check (a scaled-to-zero one is woken by one GET); before the FIRST swap each web component's check is asked on the OLD
    image - after the swap NO answer (timeout, DNS, refused, TLS) is the IMAGE's failure when the old one answered (red at
    the 3rd such check in a row, after a 5-min grace as Healthy), else the path's (temporary); an app may carry its OWN
    health check (resources[].health, ok required); the product updater's phase marker is re-read right before EVERY
    resource write (mid-roll = nothing written, "waiting"; the proof clock starts after the last swap write; a redeploy or a
    code change during a paused swap = dropped; a rollback waits at most 60 min; a 2-h wait is a warning); an own execution "Running" with no start
    time is aged out by the creation time its scheduled name carries + the job's replica timeout (named in the heartbeat warning); -ResetFailed
    <seq>:<code> keeps the set's shared "*" count (only <seq>:* clears it) and runs ONLY in a MANUAL execution (its own
    -ResetFailed argument, the job's template without one). IMAGE-JOB-OWN-IMAGE-1 point 7: every run probes the public package
    ghcr.io/knudsenmorten/invardia-image-update at most hourly (a manifest on ghcr.io AND its config blob through
    pkg-containers.githubusercontent.com) and records ghcrReachable true / false / null (not published yet, or not judged).
    Exit 0 = done / nothing new / waiting; 2 = Invardia refused the sign-in; 3 = the set refused or the install not listed;
    4 = rolled back, dropped or will retry; 5 = this job's own new image failed its self-check (1.1.0); 124 = the hard stop;
    1 = unexpected failure.
    -Library: define the functions only (the tests replace the $script:Iu* seams; no network in tests).
    -ResetFailed '<seq>:<code>' (0.2.19, STAFF ONLY): clears ONE (set, code) pair marked failed for good so the next run plans it
    again - a manual execution of the job with this argument; audited (a log line + the tag invardia-iu-reset); nothing else.
#>
[CmdletBinding()]
param([switch]$Library, [string]$ResetFailed = '')
$ErrorActionPreference = 'Stop'

$script:IuVersion = '1.2.10'         # products pin one version (map tool.version); keep in step with ./VERSION
$script:IuApi = '2025-01-01'              # Container Apps reads AND writes (ACA-WRITE-API-1)
$script:IuAcrTasksApi = '2019-06-01-preview'
$script:IuAcrApi = '2023-07-01'
$script:IuMapSchema = 'invardia.image-map/1'
$script:IuSetSchema = 'invardia.base-set/1'
# VENDOR-ONLY-PART-1 (0.2.16): the signed vendor manifest Invardia serves its own installs (core vendorpart.ts)
$script:IuVendorSchema = 'vendor-part/1'
$script:IuVendorPrefix = "invardia-vendor-part/1`n"
$script:IuVendorFields = @('schema', 'product', 'part', 'version', 'archive', 'sha256', 'size', 'publishedAt')
$script:IuVendorMaxBytes = 100MB          # the vendor zip: at most Invardia's own upload cap (core RELEASE_MAX_BYTES)
$script:IuVendorMaxUnpacked = 512MB       # all its files together, unpacked
$script:IuVendorFiles = [System.Collections.Generic.List[string]]::new()   # downloaded this run; deleted when the run ends
$script:IuDigestRx = '^sha256:[0-9a-f]{64}\z'
# UPDATE-NOTICE-1 v3 (0.2.17): every image write sets this env to the digest it puts on, so a product's page can read it
$script:IuDigestEnv = 'IU_IMAGE_DIGEST'
# HEARTBEAT-FIELDS v10 (0.2.18): the OCI source-commit label a product's own build sets; a rebuild keeps the running image's
$script:IuRevisionLabel = 'org.opencontainers.image.revision'
$script:IuRevisionRx = '^[0-9a-f]{7,40}\z'
$script:IuHttpMaxBytes = 4MB              # a manifest / config read above this = a failed read (0.2.15)
# the install key's Key Vault secret URI (IU_INSTALL_KEY_SECRET): an Azure Key Vault host, a secret name, an optional version
$script:IuKvSecretRx = '^https://[a-z0-9-]{3,24}\.vault\.azure\.net/secrets/[A-Za-z0-9-]{1,127}(/[0-9a-f]{32})?\z'
$script:IuFromRx = '(?m)^(?<lead>[ \t]*FROM[ \t]+(?:--platform=\S+[ \t]+)?)mcr\.microsoft\.com/(?<repo>[a-z0-9][a-z0-9._/-]*):(?<tag>[A-Za-z0-9._-]+)@(?<digest>sha256:[0-9a-f]{64})'
$script:IuBuildDone = @('Succeeded', 'Failed', 'Canceled', 'Cancelled', 'Error', 'Timeout')
$script:IuProofDefault = 25; $script:IuProofCap = 120
$script:IuSetMaxAgeHours = 72             # Invardia re-issues an unchanged set every 24 h (core baseset.ts BASE_SET_MAX_AGE_HOURS)
$script:IuStages = @('ring0', 'ring1', 'ring2', 'ring3')
# untagged-manifest prune (map pruneUntagged) is HELD until the ring-0 referrer proof is recorded (IMAGE-TOOL-PRUNE-REFERRERS-1;
# 1.0.0 review H2) - a constant of this tool, turned on only by a new tool release
$script:IuUntaggedPruneProven = $false
# THE BASE-SET KEY IS BAKED INTO THE SIGNED TOOL (never an env var): Invardia's update-signing key, read once from the public
# GET https://invardia.com/api/updates/keys (2026-12-09, RSA 4096). A key rotation = a new release of this tool.
$script:IuBaseSetKeyId = 'https://kv-invardia-gml64wkoe7np.vault.azure.net/keys/invardia-updates'
$script:IuBaseSetKeyPem = @'
-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAtLDrlMq1et3H3vIomcjokhFXfkkyaYVT
2F+BByLGk8Pa7lrN7xd+53AbJ3keqv0ZZSQG/V0rKFxbt5b0m7YTNKbBUXvsgLLFQQbouDu+Am+8
blzNBjIyDKoQKYKYaYfCbL3Tjdil7RD5pFNV6Qt3wW54jzhPEmyArr2xRjVUOg2WYQe9CpD/pd6+
ww9dFlGQwtT/VJvLs0xcXsJkitfxe5tJ7PV8BUKoDpXJQNl6j2M6iqILxAujBxFB3/fGHEfooDJG
Wu1jkqp2mW2yXots/3ZtKUlnAmwANQNAsVWAxLq+8bLy6b3VTIvMMWw9JyZubBhU8OriW3OBKK6O
2k5CV/+O5b0zf/TaQSr64Mq2VPtKkzY1weiFRlwDzEfq+aiLzr+HWx1tB43QEISNoBkrdhC+G9wj
CQRgWSoINWbnL++2HOnwdivT9GRaJ38Mng9gqPdrPFfrv6t2ZIn6g5X9GOz/ua1Fi0WyfRJ1ICzz
QgiivB0bBdlUtxfV89b0TXwIT9JynV7VYS9uv5H56IXpcuDaWzIueq6bVlWqk6p+cEMviDKMdaME
3JW/Q+qNBCF1Q+cCAGl269KtFWQt2aLU2f50JkwW8h5slY1I05PXbJaX26n+Zu9pdrq+us3la8D1
v/V9ehsR2s6Xj4cKZRZAURd5ut42R8h7EIe7K17KeZECAwEAAQ==
-----END PUBLIC KEY-----
'@
# the heartbeat's closed vocabularies (Invardia core heartbeatstate.ts): a phase / result outside them is never sent
$script:IuHbMaxImages = 40                # Update.runningImages: at most 40 entries (the product's own first)
$script:IuHbPhases = @('building', 'swapping', 'proving', 'rollingback', 'done')
$script:IuHbResults = @('applied', 'building', 'waiting', 'nothing-new', 'nothing-to-move', 'rolled-back', 'dropped', 'retry', 'failed', 'auth-failed', 'not-listed')
$script:IuTag = @{
    Component = 'invardia-image'; Code = 'invardia-code-version'                            # set by the product (setup + updater)
    UpdaterPhase = 'invardia-updater-phase'; UpdaterPending = 'invardia-updater-pending'     # set by the product's updater
    ProofStep = 'invardia-proof-step'                                                       # set by the product's proof job
    Seq = 'invardia-iu-seq'; Phase = 'invardia-iu-phase'; At = 'invardia-iu-at'; Proof = 'invardia-iu-proof'; Failed = 'invardia-iu-failed'
    Tries = 'invardia-iu-tries'; Tool = 'invardia-iu-tool'; Os = 'invardia-iu-os'; Error = 'invardia-iu-error'; Run = 'invardia-iu-run-'
    Result = 'invardia-iu-result'; Warning = 'invardia-iu-warning'; PlanTries = 'invardia-iu-plantries'; Open = 'invardia-iu-open'; OsDone = 'invardia-iu-osdone'; OsDone2 = 'invardia-iu-osdone2'; OsDone3 = 'invardia-iu-osdone3'; NlAt = 'invardia-iu-nlat'; Missing = 'invardia-iu-missing'
    RbWhy = 'invardia-iu-rbwhy'; Reset = 'invardia-iu-reset'                                # 0.2.19: the first rollback reason; the staff reset audit
    Temp = 'invardia-iu-temp'; TempWhy = 'invardia-iu-tempwhy'                              # 0.2.19: temporary failures per (set, code) + the first reason
    PreSwap = 'invardia-iu-preswap'; Stuck = 'invardia-iu-stuck'; Ghcr = 'invardia-iu-ghcr'  # 0.2.20: the old revision answered; a start-less execution aged out; ghcrReachable
    UpdWait = 'invardia-iu-updwait'; RbWait = 'invardia-iu-rbwait'; SwapFp = 'invardia-iu-swapfp'  # 0.2.20: updater wait seen since; rollback paused since; a paused swap's state
    UpdStale = 'invardia-iu-updstale'; UpdVal = 'invardia-iu-updval'; UpdSeen = 'invardia-iu-updseen'; HangState = 'invardia-iu-hang'; Pool = 'invardia-iu-pool'; PoolWarn = 'invardia-iu-poolwarn'                           # 0.2.21: the agent pool this job scaled up; a pool it may not scale
    ClosedFp = 'invardia-iu-closedfp'; FailedPast = 'invardia-iu-failedpast'                   # 0.2.21 round 7 (14): what ran when the set closed; failed pairs whose code does not run now
    Before = 'invardia-iu-before'; Drops = 'invardia-iu-drops'; NoAns = 'invardia-iu-noans'     # 0.2.21 round 8: facts before the swap; drops of a set; no-answer failures per code
    RbWarn = 'invardia-iu-rbwarn'                                                            # 0.2.21 round 7 (1): a rollback that could not list the resource group
    Prune = 'invardia-iu-prune'                                                              # 1.0.0: the last clean-up's result (Update.imagePrune)
    Behind = 'invardia-iu-behind'; BehindPlan = 'invardia-iu-behindplan'                  # 1.0.0 (review H1): groups rebuilt as behind on a set (proven / planned)
    NoAnsFp = 'invardia-iu-noansfp'                                                          # 1.0.0 (review): what ran when a no-answer pair was held
    TempAt = 'invardia-iu-tempat'                                                            # 1.0.0 (review): the first temporary failure of a set
    SwapAt = 'invardia-iu-swapat'                                                            # 1.0.0 (review): when this job's last APPLIED swap was (Update.imagePrune.swapUtc)
    PruneRetry = 'invardia-iu-pruneretry'; PruneWarn = 'invardia-iu-prunewarn'               # 1.0.0 (review): a clean-up that keeps failing - its tries + reason
    BaseWarn = 'invardia-iu-basewarn'                                                        # 1.0.0: groups rebuilt because the base they run cannot be told
    Self = 'invardia-iu-self'; SelfWarn = 'invardia-iu-selfwarn'                              # 1.1.0: this job's own swap "<seq>|<state>|<time>"; its warning
}
# 1.1.0 (IMAGE-JOB-SELF-SWAP-1): the states of invardia-iu-self - swapped (written, the next execution checks itself), ok (it did),
# failed (the write failed: a warning), broken (the new image failed its self-check), back (put back after broken); 1.2.4: waiting
# (ONLY for a job alone in its image entry: the updater was mid-roll at its write - moved as soon as it is idle)
$script:IuSelfStates = @('swapped', 'ok', 'failed', 'broken', 'back', 'waiting')
$script:IuSelfHold = $false                # 1.2.4: this run could not read the job's own built image: left out of this run's plan (no new build)
# 1.2.4: the random start of a normal run (Get-IuStartJitter): the default and the most IU_START_JITTER_SEC may say, in seconds
$script:IuJitterDefaultSec = 60; $script:IuJitterMaxSec = 120
$script:IuSelfOut = $false                 # 1.1.0: this job's own entry is left out of the plan (its swap failed / broke on this set)
$script:IuSelfDir = $PSScriptRoot          # 1.1.0: where this tool's own files are (the self-check reads VERSION / SHA256SUMS.txt)
# 0.2.20 (IMAGE-UPDATE-0220-1 (1)): a web component's ACTIVE revision must be Healthy and Running before its health check counts
$script:IuRevisionHealthy = @('Healthy')
$script:IuRevisionRunning = @('Running', 'RunningAtMaxScale')
# 0.2.20 (IMAGE-JOB-OWN-IMAGE-1 point 7): the package an install will pull its image-update job from (anonymous, public) - the
# ghcrReachable probe reads ONLY this repository: its tag list, one manifest and one blob (the config) through GitHub's redirect
$script:IuGhcrHost = 'ghcr.io'
$script:IuGhcrRepo = 'knudsenmorten/invardia-image-update'
$script:IuGhcrBlobHost = 'pkg-containers.githubusercontent.com'
$script:IuGhcrTimeoutSec = 15
$script:IuGhcrEveryMinutes = 60          # review B L8: the probe runs at most hourly
$script:IuDropCap = 4                      # round 8 (6): a set dropped this often waits the backoff before each new try
# 1.0.0 (IMAGE-TOOL-NO-HOLD-1, SEC-NO-LIMITS-1): THE ONLY WAIT between tries - a dropped set from the cap on, a no-answer pair at
# its cap, the third temporary failure in a row and code the set does not list are tried again at the check AFTER NEXT (the
# 15-minute schedule: a run less than this long after the last try waits; the one after it goes). Never an hour, never 24 h.
$script:IuBackoffMinutes = 25
$script:IuUnreadWarnMinutes = 120          # round 8 (5): a proof that cannot be read this long after the swap = imageUpdateError
$script:IuUnreadHead = 'the proof of the new image cannot be read: '   # 1.2.3: that error's first and last words - cleared on the first good read
$script:IuUnreadTail = ' UTC, not rolled back, read again every run)'
$script:IuOneFailHours = 30                # 1.2.5: a job failed ONCE on the new image and has not run again this long after = red (a daily job's second run comes before it)
$script:IuManyFailHours = 2                # 1.2.5 (review A): ... and when two or more jobs of the group failed once and none completed a run
$script:IuBuildTries = 3                   # 1.2.5: an image build that ended Failed is tried this often per (set, group), then failed for good
$script:IuAgainWaits = @(10, 30)           # 1.2.5: the set read and the archive download are asked again after these seconds (429 / 5xx / network)
$script:IuReportHookSec = 30               # 1.2.5: the product's report hook must answer within this
$script:IuNoRunCeilingHours = 24          # 1.1.1 (IU-NO-RUN-WAITS-1): no proof run this long after the swap = accepted, said (never a rollback)
$script:IuTempCap = 6                      # 0.2.19: at most 2 cycles of 3 temporary failures per (set, code), then failed for good
$script:IuRolledBackText = 'rolled back to the previous image'   # CONTRACT: how imageUpdateError of EVERY rollback begins (products and Invardia's server compare it)
$script:IuMemoryReason = 'OUT OF MEMORY in the image-update job itself (not the image)'   # 1.2.5: the fixed start of imageUpdateError
$script:IuTempMinHours = 3                 # 1.0.0 (review): ... and only once the set's first temporary failure is this old
# 1.0.0 (review): a set dropped $script:IuDropCap times and more waits 25 min, doubling per drop, at most this long, before a new try
$script:IuDropWaitMaxMinutes = 120
$script:IuDefaultRedirectHosts = @('login.microsoftonline.com')   # 0.2.19: a healthy 3xx goes here or to the app's own host
$script:IuHealthTimeoutSec = 15            # the health check's own limit (0.2.19)
$script:IuUpdaterWarnMinutes = 120       # 0.2.20 (review B M4): the product updater mid-roll this long = a heartbeat warning
$script:IuHealthGraceMinutes = 5          # 0.2.20 (review B M6): no-answers count only after the new revision is Healthy this long
$script:IuRollbackWaitMinutes = 60       # 0.2.20 (review A M1): a rollback held by the product updater this long = reported FAILED
$script:IuAcrPoolApi = '2019-06-01-preview'   # 0.2.21 (PIM A1): the registry's agent pools
$script:IuPoolBuildCount = 2             # 0.2.21: the agent pool size while this job builds (0 again after)
$script:IuPoolAction = 'Microsoft.ContainerRegistry/registries/agentPools/write'
$script:IuWakeWaitSec = 30                # 0.2.21 (final review N3): the wait after waking a scaled-to-zero app
$script:IuMaxTags = 50                   # round 5 (3): Azure's tag limit per resource
# dropped in this order, only when the job is over the limit: warnings, reports and probes - never what the update itself goes by. Two
# decide something small: without 'ghcr' the package probe runs again, without 'prune' an unfinished clean-up is not run again until
# the next applied set - so 'prune' goes last of all. 1.2.3: 'missing' (retired, read by nothing) first; 'updwait' (the clock of the
# "updater has been mid-roll" warning: while the job stays over the limit that warning can stay away) last but one
$script:IuOptionalTags = @('invardia-iu-missing', 'invardia-iu-ghcr', 'invardia-iu-stuck', 'invardia-iu-poolwarn', 'invardia-iu-updstale', 'invardia-iu-warning', 'invardia-iu-reset', 'invardia-iu-updval', 'invardia-iu-rbwarn', 'invardia-iu-basewarn', 'invardia-iu-prunewarn', 'invardia-iu-selfwarn', 'invardia-iu-updwait', 'invardia-iu-prune')
$script:IuHangCap = 3                      # 0.2.20: checks in a row with no answer from the NEW image only (the old answered) = red
$script:IuHealthSeen = @{}                 # the last health reason logged per app (a line only when it changes)
$script:IuMarkerStaleMinutes = 360      # 0.2.21: an updater mid-roll marker older than 6 h is stale (ignored, warned)
$script:IuUpdaterSeen = $false; $script:IuMarkerStaleSince = $null; $script:IuUpdWaitSince = $null; $script:IuUpdSeenPrev = @{}; $script:IuUpdSeenNow = @{}; $script:IuUpdSeenRaw = ''; $script:IuPoolLoweredThisRun = $false
$script:IuUpdSeenRead = [System.Collections.Generic.HashSet[string]]::new()   # round 7 (3): the updater resources whose marker this run read
$script:IuUpdaterWaited = $false            # 0.2.20: this run waited for the product updater (Invoke-IuRun records it)
$script:IuAgedOut = [System.Collections.Generic.List[object]]::new()   # 0.2.20: own executions with no start time aged out (Get-IuEarlierRun)
$script:IuOverlapGraceMinutes = 2         # own execution name unknown: another run started this long before now = an earlier run
$script:IuCfg = $null
$script:IuMistagged = [System.Collections.Generic.List[object]]::new()   # Get-IuComponents: resources tagged for another entry
$script:IuPatternTaken = [System.Collections.Generic.List[object]]::new()   # 0.2.21 delta F2: the names a namePattern took (kind + name)
$script:IuIdsChecked = $false     # Initialize-IuConfig sets it once the ARM ids passed their checks
$script:IuInvardiaUrl = 'https://invardia.com'   # the ONLY host the install key is sent to (IU_INVARDIA_URL may only repeat it)
$script:IuAllowOtherInvardiaUrl = $false         # set only by this tool's own tests
$script:IuLines = [System.Collections.Generic.List[string]]::new()
$script:IuPruneResult = $null              # 1.0.0: the last Invoke-IuPrune's result (Format-IuPruneTag -> invardia-iu-prune)
# 1.2.0 (IMAGE-STATUS-15MIN-1): the job's OWN status report to Invardia (Send-IuReport) - at every change and at the end of every run
$script:IuReportSchema = 'invardia.image-job-report/1'
$script:IuReportOn = $false                 # 1.2.2: on only when the product says so (IU_REPORT = on, Initialize-IuConfig)
$script:IuInRun = $false                    # set by Invoke-IuEntry for a real run: only a run reports (never -Library, never -ResetFailed)
$script:IuRunSet = $null                    # the signed set this run verified (Get-IuBaseSet): the base of each image in a report
$script:IuReportKey = ''                    # the install key, read once per process for the reports (never logged)
$script:IuReportLast = ''                   # the state the last change report carried (a change report only when it differs)
$script:IuReportTimeoutSec = 20             # a report never holds a run longer than this

# =====================================================================================================================
#  PURE: the inputs
# =====================================================================================================================
function ConvertFrom-IuImageMap {
    <# PURE. The product's image map (JSON) -> the map, or THROWS. Closed schema; no commands; resources named, never searched. #>
    param([Parameter(Mandatory)][string]$Json)
    $m = $Json | ConvertFrom-Json -AsHashtable
    $top = 'schema', 'product', 'job', 'tool', 'archive', 'components', 'proofJob', 'proofJobMayStart', 'proofMaxMinutes', 'updaterComponent', 'runLimits', 'pruneUntagged', 'pruneLocked', 'legacyTags', 'healthyRedirectHosts', 'pruneKeepEnv'
    $extra = @($m.Keys | Where-Object { $_ -notin $top }); if ($extra.Count) { throw "image map: unknown field(s) $($extra -join ', ')" }
    if ("$($m.schema)" -ne $script:IuMapSchema) { throw "image map: schema '$($m.schema)' is not $($script:IuMapSchema)" }
    if ("$($m.product)" -notmatch '^[a-z0-9-]{2,40}$') { throw 'image map: product missing or malformed' }
    $name = '^[a-z0-9][a-z0-9-]{0,62}$'
    if ("$($m.job.name)" -notmatch $name -or "$($m.job.identity)" -notmatch '^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$') { throw 'image map: job.name and job.identity (the product''s own) are required' }
    if ("$($m.tool.version)" -notmatch '^\d+\.\d+\.\d+$') { throw 'image map: tool.version (the pinned invardia-image-update version) is required' }
    $path = { param($p) "$p" -and "$p" -notmatch '(^[/\\])|(\.\.)|(^[A-Za-z]:)' -and "$p" -match '^[A-Za-z0-9._/-]{1,200}$' }
    if ($m.archive) {
        foreach ($k in @($m.archive.Keys)) { if ($k -notin 'name', 'inner', 'root', 'mount') { throw "image map: archive.$k unknown" } }
        # 0.2.21 (PIM A5): archive.mount { pro / community: '<path>' } - the folder the archive's files sit under for that
        # CHANNEL (e.g. a Community zip that is the product's tree at its root while the Dockerfile copies SOLUTIONS/<product>)
        if ($m.archive.ContainsKey('mount')) {
            if (-not ($m.archive.mount -is [System.Collections.IDictionary])) { throw 'image map: archive.mount must name a path per channel (pro / community)' }
            foreach ($ch in @($m.archive.mount.Keys)) {
                if ($ch -notin 'pro', 'community') { throw "image map: archive.mount.$ch is not a channel (pro / community)" }
                if (-not (& $path "$($m.archive.mount[$ch])") -or "$($m.archive.mount[$ch])" -match '\{') { throw "image map: archive.mount.$ch must be a relative path" }
            }
        }
        # name / inner may carry {version}: the archive's file name, and the inner zip of a nested archive
        foreach ($k in 'name', 'inner', 'root') { if ($m.archive.ContainsKey($k) -and -not (& $path ("$($m.archive[$k])" -replace '\{version\}', '1.0.0'))) { throw "image map: archive.$k must be a relative path (with {version})" } }
    }
    $comps = @($m.components); if (-not $comps.Count) { throw 'image map: no components' }
    $names = @{}; $res = @{}
    foreach ($c in $comps) {
        $ce = @($c.Keys | Where-Object { $_ -notin 'component', 'kind', 'dockerfile', 'context', 'health', 'resources', 'wakeSeconds', 'repository' }); if ($ce.Count) { throw "image map: component field(s) $($ce -join ', ') unknown" }
        if ("$($c.component)" -notmatch '^[a-z0-9-]{1,40}$') { throw "image map: component name '$($c.component)' malformed" }
        if ($names.ContainsKey("$($c.component)")) { throw "image map: component '$($c.component)' twice" }
        if ("$($c.kind)" -notin 'job', 'app', 'mixed') { throw "image map: $($c.component) kind '$($c.kind)' is not job / app / mixed" }
        if (-not (& $path $c.dockerfile) -or -not (& $path $c.context)) { throw "image map: $($c.component) dockerfile / context must be a relative path inside the archive" }
        # 0.2.21 (SI): how long a control app of this component is woken and polled before it counts as silent (default 30)
        if ($c.ContainsKey('wakeSeconds')) { $ws = 0; if (-not [int]::TryParse("$($c.wakeSeconds)", [ref]$ws) -or $ws -lt 1 -or $ws -gt 300 -or "$($c.wakeSeconds)" -notmatch '^\d+\z') { throw "image map: $($c.component) wakeSeconds must be a whole number 1-300" } }
        if ($c.health) {
            if ("$($c.health.path)" -notmatch '^/[A-Za-z0-9._/-]{0,100}\z') { throw "image map: $($c.component) health.path malformed" }
            # 0.2.20 (review B L8): health.ok is REQUIRED - the healthy codes are the product's statement, never a default
            if (-not @($c.health.ok | Where-Object { $null -ne $_ -and "$_" -ne '' }).Count) { throw "image map: $($c.component) health.ok must list HTTP codes (required)" }
            foreach ($s in @($c.health.ok)) { if ("$s" -notmatch '^[1-5]\d\d\z') { throw "image map: $($c.component) health.ok must list HTTP codes" } }
        }
        $rs = @($c.resources); if (-not $rs.Count) { throw "image map: $($c.component) names no resources" }
        $proofs = 0
        foreach ($r in $rs) {
            # 0.2.21 (2026-12-15): `proof` (optional, true / false) - THE job a proofJobMayStart run starts for this
            # image group; only on a job named by name, at most one per component (= per image group)
            if ($r -is [System.Collections.IDictionary] -and $r.Contains('proof')) {
                if ($r.proof -isnot [bool]) { throw "image map: $($c.component) proof must be true or false" }
                if ($r.Contains('namePattern')) { throw "image map: $($c.component) namePattern '$($r.namePattern)' cannot be the proof resource (name it)" }
                if ("$($r.kind)" -ne 'job') { throw "image map: $($c.component) resource '$($r.name)' is the proof resource but is not a job" }
                if ($r.proof) { $proofs++ }
                if ($proofs -gt 1) { throw "image map: $($c.component) marks more than one proof resource (at most one per image group)" }
            }
            # 0.2.21 (PIM A2, MSP per-tenant jobs): a resource entry may name MANY resources by a namePattern (a .NET regex,
            # matched whole) - each match must ALSO carry this component's invardia-image tag (never guessed)
            if ($r -is [System.Collections.IDictionary] -and $r.Contains('namePattern')) {
                if ($r.Contains('name')) { throw "image map: $($c.component) a resource entry has name AND namePattern" }
                $np = "$($r.namePattern)"
                if ($np.Length -lt 1 -or $np.Length -gt 200 -or $np -match '[\x00-\x1f]') { throw "image map: $($c.component) namePattern malformed" }
                # review A L5: no inline options ((?i) ...), compiled with a match timeout
                if ($np -match '\(\?[A-Za-z-]+[:)]') { throw "image map: $($c.component) namePattern '$np' uses inline options - refused" }
                try { [void](New-IuNameRegex $np) } catch { throw "image map: $($c.component) namePattern '$np' is not a regular expression" }
                if ("$($r.kind)" -notin 'job', 'app') { throw "image map: $($c.component) namePattern '$np' kind must be job / app" }
                if ($r.Contains('health') -and "$($r.kind)" -ne 'app') { throw "image map: $($c.component) namePattern '$np' has a health check but is not an app" }
                if ($res.ContainsKey("pattern:$np")) { throw "image map: namePattern '$np' twice" }; $res["pattern:$np"] = 1
            } elseif ("$($r.name)" -notmatch $name -or "$($r.kind)" -notin 'job', 'app') { throw "image map: $($c.component) resource '$($r.name)' malformed" }
            elseif ($res.ContainsKey("$($r.name)")) { throw "image map: resource '$($r.name)' twice" } else { $res["$($r.name)"] = 1 }
            # 1.1.0 (IMAGE-JOB-SELF-SWAP-1): the map may name THIS job (job.name) under the image entry it runs - a job, swapped
            # last; never the proof job (a proof run would start the image update itself)
            if (-not ($r -is [System.Collections.IDictionary] -and $r.Contains('namePattern')) -and "$($r.name)" -eq "$($m.job.name)") {
                if ("$($r.kind)" -ne 'job') { throw "image map: $($c.component) names the image-update job '$($r.name)' but not as a job" }
                if ($r -is [System.Collections.IDictionary] -and $r.Contains('proof') -and $r.proof -eq $true) { throw "image map: the image-update job '$($r.name)' cannot be the proof job of $($c.component)" }
            }
            # 0.2.20 (SI: ca-si-management + its MCP app): a web RESOURCE may carry its OWN health check { path, ok } - it wins over
            # the component's for that app (every web component / app is checked on its own; any number of them)
            if ($r.ContainsKey('health')) {
                if ("$($r.kind)" -ne 'app') { throw "image map: $($c.component) resource '$($r.name)' has a health check but is not an app" }
                if (-not ($r.health -is [System.Collections.IDictionary]) -or @($r.health.Keys | Where-Object { $_ -notin 'path', 'ok' }).Count) { throw "image map: $($c.component) resource '$($r.name)' health takes path and ok only" }
                if ("$($r.health.path)" -notmatch '^/[A-Za-z0-9._/-]{0,100}\z') { throw "image map: $($c.component) resource '$($r.name)' health.path malformed" }
                if (-not @($r.health.ok | Where-Object { $null -ne $_ -and "$_" -ne '' }).Count) { throw "image map: $($c.component) resource '$($r.name)' health.ok must list HTTP codes (required)" }
                foreach ($s in @($r.health.ok)) { if ("$s" -notmatch '^[1-5]\d\d\z') { throw "image map: $($c.component) resource '$($r.name)' health.ok must list HTTP codes" } }
            }
        }
        # round 4 (7): `repository` (optional) - the component's image repository in the install's registry; REQUIRED when every
        # resource entry is a namePattern (a pattern match must run exactly that repository)
        if ($c.ContainsKey('repository') -and "$($c.repository)" -cnotmatch '^[a-z0-9][a-z0-9._/-]{0,79}\z') { throw "image map: $($c.component) repository malformed" }
        if (-not @($rs | Where-Object { -not ($_ -is [System.Collections.IDictionary] -and $_.Contains('namePattern')) }).Count -and -not "$($c.repository)") { throw "image map: $($c.component) names its resources only by namePattern - it must name its repository" }
        $names["$($c.component)"] = @($rs | ForEach-Object { "$($_.kind)" })
    }
    # (the proof is PER IMAGE GROUP since 0.2.2; proofJob is optional and still checked, but since 0.2.21 it picks nothing: a
    # proofJobMayStart run starts only the job a resource entry marks `proof: true`)
    if ($m.ContainsKey('proofJob') -and $names["$($m.proofJob)"] -notcontains 'job') { throw "image map: proofJob '$($m.proofJob)' has no job resource" }
    # round 7 (12): the job may be started, but none is named = nothing would ever be started - the map is refused
    if ($m.ContainsKey('proofJobMayStart') -and $m.proofJobMayStart -eq $true -and -not @($comps | ForEach-Object { @($_.resources) } | Where-Object { $_ -is [System.Collections.IDictionary] -and $_.Contains('proof') -and $_['proof'] -eq $true }).Count) { throw 'image map: proofJobMayStart is true but no job resource is marked "proof": true - mark the job to start, or set proofJobMayStart to false' }
    if ($m.ContainsKey('updaterComponent') -and $names["$($m.updaterComponent)"] -notcontains 'job') { throw "image map: updaterComponent '$($m.updaterComponent)' has no job resource" }
    # review A M1 (0.2.21): the updater's marker is read BY NAME right before every write - its component names its resources
    if ($m.ContainsKey('updaterComponent')) {
        $uc = @(@($m.components) | Where-Object { "$($_.component)" -eq "$($m.updaterComponent)" })[0]
        # (round 5 fit F1, PIM's one-component layout: updater + Manager + per-tenant jobs on one image) namePattern entries are
        # allowed there; the marker is read on the NAMED resources only, so the component must name at least one job by `name`
        if ($uc -and -not @(@($uc.resources) | Where-Object { -not ($_ -is [System.Collections.IDictionary] -and $_.Contains('namePattern')) -and "$($_.kind)" -eq 'job' }).Count) { throw "image map: updaterComponent '$($m.updaterComponent)' names no job by name (its updater's marker is read by name before every write)" }
    }
    if ($m.ContainsKey('proofMaxMinutes')) { $n = 0; if (-not [int]::TryParse("$($m.proofMaxMinutes)", [ref]$n) -or $n -lt 1) { throw 'image map: proofMaxMinutes must be a whole number of minutes' } }
    if ($m.runLimits) {
        foreach ($k in @($m.runLimits.Keys)) {
            if ($k -notin 'replicaTimeout', 'replicaRetryLimit') { throw "image map: runLimits.$k unknown (replicaTimeout, replicaRetryLimit)" }
            $n = 0; if (-not [int]::TryParse("$($m.runLimits[$k])", [ref]$n) -or $n -lt 0) { throw "image map: runLimits.$k must be a whole number" }
        }
    }
    # 0.2.19: the hosts a healthy 3xx of a health check may point at (besides the app's own); none = the Microsoft sign-in host (IuDefaultRedirectHosts)
    if ($m.ContainsKey('healthyRedirectHosts')) {
        $hs = @($m.healthyRedirectHosts)
        if (-not $hs.Count -or $hs.Count -gt 10) { throw 'image map: healthyRedirectHosts must list 1 to 10 host names' }
        foreach ($x in $hs) { if ("$x" -notmatch '^(?=.{1,253}\z)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\z') { throw "image map: healthyRedirectHosts '$x' is not a host name" } }
    }
    # 0.2.21 (PIM A4): environment variable NAMES whose plain values (on any job / app of the install) name images the prune keeps
    # (e.g. PIM's PIM_UPDATE_LAST_GOOD fallback image)
    if ($m.ContainsKey('pruneKeepEnv')) {
        $ke = @($m.pruneKeepEnv)
        if (-not $ke.Count -or $ke.Count -gt 10) { throw 'image map: pruneKeepEnv must list 1 to 10 environment variable names' }
        foreach ($x in $ke) { if ("$x" -cnotmatch '^[A-Za-z_][A-Za-z0-9_]{0,127}\z') { throw "image map: pruneKeepEnv '$x' is not an environment variable name" } }
    }
    if ($m.ContainsKey('pruneUntagged') -and $m.pruneUntagged -isnot [bool]) { throw 'image map: pruneUntagged must be true or false' }
    if ($m.ContainsKey('pruneLocked') -and $m.pruneLocked -isnot [bool]) { throw 'image map: pruneLocked must be true or false' }
    if ($m.legacyTags) { foreach ($k in $m.legacyTags.Keys) { if ($k -notin 'component', 'code', 'updaterPhase', 'updaterPending', 'proofStep') { throw "image map: legacyTags.$k unknown" } } }
    [pscustomobject]$m
}

function Test-IuAdoption {
    <# PURE. THE ADOPTION CHECK (0.2.10) - a product runs it before it adopts the job (and Invardia's release gate can): every
       final-stage Microsoft repo:tag in the product's image map (each component's Dockerfile, followed through stage
       aliases) must be listed FOR THAT PRODUCT in framework/base-images.json - else Invardia signs no base for it, and every
       install fails "cannot be judged" every 15 min. -Dockerfiles: map path -> text. -> @{ Ok; Missing[]; Problems[] } #>
    param([Parameter(Mandatory)]$Map, [Parameter(Mandatory)][hashtable]$Dockerfiles, [Parameter(Mandatory)][string]$BaseImagesJson)
    $bi = $BaseImagesJson | ConvertFrom-Json
    $product = "$($Map.product)"
    $listed = @(@($bi.images) | Where-Object { @($_.products) -contains $product } | ForEach-Object { "$($_.repo):$($_.tag)".ToLowerInvariant() })
    $missing = [System.Collections.Generic.List[string]]::new(); $problems = [System.Collections.Generic.List[string]]::new()
    foreach ($c in @($Map.components)) {
        $df = "$($Dockerfiles["$($c.dockerfile)"])"
        if (-not $df) { $problems.Add("$($c.component): $($c.dockerfile) not given"); continue }
        $froms = @([regex]::Matches($df, '(?im)^[ \t]*FROM[ \t]+(?:--platform=\S+[ \t]+)?(\S+)(?:[ \t]+AS[ \t]+([A-Za-z0-9._-]+))?[ \t]*\r?$') | ForEach-Object { [pscustomobject]@{ Ref = $_.Groups[1].Value; Alias = $_.Groups[2].Value.ToLowerInvariant() } })
        if (-not $froms.Count) { $problems.Add("$($c.component): no FROM"); continue }
        $ref = $froms[-1].Ref
        for ($i = 0; $i -lt 10; $i++) { $st = @($froms | Where-Object { $_.Alias -and $_.Alias -eq $ref.ToLowerInvariant() }); if (-not $st.Count) { break }; $ref = $st[-1].Ref }
        $m = [regex]::Match($ref, '^(mcr\.microsoft\.com/[a-z0-9][a-z0-9._/-]*):([A-Za-z0-9._-]+)@sha256:[0-9a-f]{64}\z')
        if (-not $m.Success) { $problems.Add("$($c.component): its final stage is not a Microsoft image pinned by digest"); continue }
        $rt = "$($m.Groups[1].Value):$($m.Groups[2].Value)".ToLowerInvariant()
        if ($listed -notcontains $rt -and -not $missing.Contains($rt)) { $missing.Add($rt) }
    }
    [pscustomobject]@{ Ok = (-not $missing.Count -and -not $problems.Count); Missing = @($missing); Problems = @($problems) }
}

function Get-IuProofMinutes {
    <# PURE. proofMaxMinutes: default 25, never above 120. #>
    param($Map)
    $n = 0; if ($Map -and "$($Map.proofMaxMinutes)" -and [int]::TryParse("$($Map.proofMaxMinutes)", [ref]$n) -and $n -ge 1) { [math]::Min($n, $script:IuProofCap) } else { $script:IuProofDefault }
}

function Get-IuTagValue {
    <# PURE. A resource tag by its new name, else (compatibility, until the product's heartbeat reads the new ones) the
       product's old name from the map's legacyTags. #>
    param([hashtable]$Tags, [Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)][string]$NewName)
    if ("$($Tags[$NewName])") { return "$($Tags[$NewName])" }
    $old = if ($script:IuCfg -and $script:IuCfg.Map -and $script:IuCfg.Map.legacyTags) { "$($script:IuCfg.Map.legacyTags[$Key])" } else { '' }
    if ($old) { "$($Tags[$old])" } else { '' }
}

function Test-IuBaseSet {
    <# PURE. The (signature-verified) base set for -Product / -Channel / -Stage, fresh -> @{ Ok; Why }. Closed schema. #>
    param([Parameter(Mandatory)]$Set, [Parameter(Mandatory)][string]$Product, [Parameter(Mandatory)][string]$Channel, [Parameter(Mandatory)][string]$Stage, [datetime]$NowUtc = [datetime]::UtcNow, [int]$MaxAgeHours = $script:IuSetMaxAgeHours)
    $no = { param($w) [pscustomobject]@{ Ok = $false; Why = $w } }
    $extra = @($Set.Keys | Where-Object { $_ -notin 'schema', 'kind', 'product', 'channel', 'stage', 'sequence', 'issuedAt', 'osRefresh', 'bases', 'versions' }); if ($extra.Count) { return & $no "unknown field(s) $($extra -join ', ')" }
    if ("$($Set.schema)" -ne $script:IuSetSchema -or "$($Set.kind)" -ne 'base-set') { return & $no 'not a base set' }
    if ("$($Set.product)" -ne $Product -or "$($Set.channel)" -ne $Channel -or "$($Set.stage)" -ne $Stage) { return & $no ("a set for {0}/{1}/{2}, not {3}/{4}/{5}" -f $Set.product, $Set.channel, $Set.stage, $Product, $Channel, $Stage) }
    $seq = 0L; if (-not [long]::TryParse("$($Set.sequence)", [ref]$seq) -or $seq -lt 1) { return & $no 'sequence malformed' }
    $at = ConvertTo-IuUtc $Set.issuedAt
    if (-not $at) { return & $no 'issuedAt missing' }
    if (($NowUtc - $at).TotalHours -gt $MaxAgeHours) { return & $no ("stale: issued {0:u}, more than {1} h ago" -f $at, $MaxAgeHours) }
    if (($at - $NowUtc).TotalMinutes -gt 10) { return & $no 'issuedAt lies in the future' }
    $os = 0; if ("$($Set.osRefresh)" -and -not [int]::TryParse("$($Set.osRefresh)", [ref]$os)) { return & $no 'osRefresh malformed' }
    foreach ($b in @($Set.bases)) {
        if (@($b.Keys | Where-Object { $_ -notin 'repo', 'tag', 'digest', 'supersedes' }).Count) { return & $no 'a base carries an unknown field' }
        if ("$($b.repo)" -notmatch '^[a-z0-9][a-z0-9._/-]*$' -or "$($b.tag)" -notmatch '^[A-Za-z0-9._-]+$') { return & $no "base '$($b.repo):$($b.tag)' malformed (no registry in a set)" }
        if ("$($b.digest)" -cnotmatch $script:IuDigestRx) { return & $no "base $($b.repo):$($b.tag) digest malformed" }
        foreach ($s in @($b.supersedes)) { if ("$s" -cnotmatch $script:IuDigestRx) { return & $no "base $($b.repo):$($b.tag) supersedes a malformed digest" } }
        if (@($b.supersedes) -contains "$($b.digest)") { return & $no "base $($b.repo):$($b.tag) supersedes its own digest" }
    }
    foreach ($v in @($Set.versions)) { if ("$($v.version)" -notmatch '^\d+\.\d+\.\d+(\.\d+)?$' -or "$($v.sha256)" -notmatch '^[0-9a-f]{64}$') { return & $no 'a listed version is malformed' } }
    [pscustomobject]@{ Ok = $true; Why = '' }
}

function Test-IuKeyId {
    <# PURE. The answer's keyId is the baked key (the key itself, or one of its versions). #>
    param([AllowEmptyString()][string]$KeyId, [string]$Baked = $script:IuBaseSetKeyId)
    $KeyId -and ($KeyId -eq $Baked -or $KeyId.StartsWith("$Baked/"))
}

function Assert-IuSignedBytes {
    <# PURE (crypto). THE ONE signature check of this tool (the base set, and since 0.2.16 the vendor part): RS256 (PKCS#1 v1.5,
       SHA-256) over the exact -Bytes with -PublicKeyPem (the BAKED key); -Signature base64 or base64url. THROWS when it does
       not verify: "<What> signature does not verify with the baked key". #>
    param([Parameter(Mandatory)][byte[]]$Bytes, [AllowEmptyString()][string]$Signature, [Parameter(Mandatory)][string]$What, [Parameter(Mandatory)][string]$PublicKeyPem)
    $s = "$Signature".Replace('-', '+').Replace('_', '/'); $s += '=' * ((4 - $s.Length % 4) % 4)
    $rsa = [System.Security.Cryptography.RSA]::Create()
    try {
        $rsa.ImportFromPem($PublicKeyPem)
        if (-not $rsa.VerifyData($Bytes, [Convert]::FromBase64String($s), [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)) { throw "$What signature does not verify with the baked key" }
    } finally { $rsa.Dispose() }
}

function ConvertFrom-IuBaseSetEnvelope {
    <# PURE (crypto). { setB64, signature (base64url RS256) } -> the set, or THROWS. Only the BAKED key is trusted. #>
    param([Parameter(Mandatory)]$Envelope, [AllowEmptyString()][string]$PublicKeyPem = $script:IuBaseSetKeyPem)
    if (-not $PublicKeyPem) { throw 'this tool carries no base-set key - every set is refused' }
    if (-not (Test-IuKeyId "$($Envelope.keyId)")) { throw "the base set is signed with key '$($Envelope.keyId)', not the key this tool carries" }
    $bytes = [Convert]::FromBase64String("$($Envelope.setB64)")
    Assert-IuSignedBytes -Bytes $bytes -Signature "$($Envelope.signature)" -What 'the base set' -PublicKeyPem $PublicKeyPem
    $set = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json -AsHashtable
    if ($null -ne $Envelope.sequence -and "$($Envelope.sequence)" -ne "$($set.sequence)") { throw 'the answer''s sequence is not the signed set''s' }
    $set
}

function ConvertFrom-IuVendorEnvelope {
    <# PURE (crypto). VENDOR-ONLY-PART-1 (0.2.16): Invardia's 200 answer to the vendor pull { manifestB64, signature, keyId,
       downloadUrl } -> @{ Sha256; Size; Archive; DownloadUrl }, or THROWS. The SAME trust as the base set: the keyId is the
       baked key and the signature verifies over the exact signed bytes (Assert-IuSignedBytes). Only the SIGNED bytes are read:
       the line 'invardia-vendor-part/1', then the vendor-part/1 JSON with exactly
       its closed field list, part 'vendor', THIS -Product and THIS -Version, a SHA-256 and a size. The download link is
       Invardia's own vendor route of this product + version (-InvardiaUrl). #>
    param([Parameter(Mandatory)]$Envelope, [Parameter(Mandatory)][string]$Product, [Parameter(Mandatory)][string]$Version,
          [Parameter(Mandatory)][string]$InvardiaUrl, [AllowEmptyString()][string]$PublicKeyPem = $script:IuBaseSetKeyPem)
    if (-not $PublicKeyPem) { throw 'this tool carries no update key - every vendor part is refused' }
    if (-not (Test-IuKeyId "$($Envelope.keyId)")) { throw 'the vendor part is not signed with the key this tool carries' }
    $bytes = try { [Convert]::FromBase64String("$($Envelope.manifestB64)") } catch { throw 'the signed vendor manifest cannot be read' }
    if (-not $bytes.Length) { throw 'the answer carries no signed vendor manifest' }
    Assert-IuSignedBytes -Bytes $bytes -Signature "$($Envelope.signature)" -What 'the vendor part' -PublicKeyPem $PublicKeyPem
    $text = try { [Text.UTF8Encoding]::new($false, $true).GetString($bytes) } catch { throw 'the signed vendor manifest is not UTF-8' }
    if (-not $text.StartsWith($script:IuVendorPrefix, [StringComparison]::Ordinal)) { throw 'the signed bytes are not a vendor part manifest' }
    $m = try { $text.Substring($script:IuVendorPrefix.Length) | ConvertFrom-Json -AsHashtable } catch { $null }
    if ($m -isnot [System.Collections.IDictionary]) { throw 'the signed vendor manifest is not one JSON object' }
    $keys = @($m.Keys)
    if ($keys.Count -ne $script:IuVendorFields.Count -or @($keys | Where-Object { $script:IuVendorFields -cnotcontains $_ }).Count) { throw 'the signed vendor manifest does not carry the vendor-part/1 fields' }
    if ("$($m.schema)" -cne $script:IuVendorSchema -or "$($m.part)" -cne 'vendor') { throw 'the signed manifest is not vendor-part/1' }
    if ("$($m.product)" -cne $Product) { throw 'the vendor part is for another product' }
    if ("$($m.version)" -cne $Version) { throw 'the vendor part is for another version' }
    if ("$($m.sha256)" -cnotmatch '^[0-9a-f]{64}\z') { throw 'the signed vendor manifest carries no SHA-256' }
    $size = 0L; if (-not [long]::TryParse("$($m.size)", [ref]$size) -or $size -lt 1) { throw 'the signed vendor manifest carries no size' }
    $url = "$($Envelope.downloadUrl)"
    $want = "$($InvardiaUrl.TrimEnd('/'))/api/updates/$Product/vendor/$([uri]::EscapeDataString($Version))/archive?t="
    if (-not $url.StartsWith($want, [StringComparison]::Ordinal) -or $url.Length -eq $want.Length -or $url -match '[\s#]') { throw 'the vendor part download link is not Invardia''s vendor route' }
    [pscustomobject]@{ Sha256 = "$($m.sha256)"; Size = $size; Archive = "$($m.archive)"; DownloadUrl = $url }
}

function Get-IuVendorZipProblem {
    <# PURE (reads the zip). Every entry of the vendor zip is a plain relative path (no drive, no leading slash, no '..' part,
       no control character), no two entries share a name (also not by case), and the files declare at most
       $script:IuVendorMaxUnpacked bytes together. -> '' = fine, else the problem. #>
    param([Parameter(Mandatory)][string]$Path)
    $z = try { [IO.Compression.ZipFile]::OpenRead($Path) } catch { if (Test-IuMemoryText "$($_.Exception.Message)") { throw }; return 'the vendor zip cannot be opened' }
    try {
        $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); $total = 0L
        foreach ($e in $z.Entries) {
            $n = "$($e.FullName)".Replace('\', '/')
            if (-not $n -or $n.StartsWith('/') -or $n -match '^[A-Za-z]:' -or $n -match '[\u0000-\u001f\u007f]' -or @($n -split '/' | Where-Object { $_ -eq '..' }).Count) { return 'the vendor zip has an entry outside its folder' }
            if ($n.EndsWith('/')) { continue }
            if (-not $seen.Add($n)) { return 'the vendor zip has two entries with the same name' }
            $total += [long]$e.Length
            if ($total -gt $script:IuVendorMaxUnpacked) { return "the vendor zip unpacks to more than $($script:IuVendorMaxUnpacked) bytes" }
        }
    } finally { $z.Dispose() }
    ''
}

function Read-IuVendorEntries {
    <# The names of the vendor zip's files, every file READ THROUGH with a running byte count - more than $script:IuVendorMaxUnpacked bytes
       together THROWS (whatever the entries declare). 1.2.5: nothing is kept in memory. Directory entries are skipped. Run
       Get-IuVendorZipProblem first. #>
    param([Parameter(Mandatory)][string]$Path)
    $total = 0L; $buf = [byte[]]::new(81920)
    $z = [IO.Compression.ZipFile]::OpenRead($Path)
    try {
        foreach ($e in $z.Entries) {
            $n = "$($e.FullName)".Replace('\', '/'); if ($n.EndsWith('/')) { continue }
            $s = $e.Open()
            try {
                while (($k = $s.Read($buf, 0, $buf.Length)) -gt 0) {
                    $total += $k
                    if ($total -gt $script:IuVendorMaxUnpacked) { throw "the vendor zip unpacks to more than $($script:IuVendorMaxUnpacked) bytes" }
                }
            } finally { $s.Dispose() }
            $n
        }
    } finally { $z.Dispose() }
}

function Test-IuNotFoundAnswer {
    <# PURE. Invardia's vendor route's own "no vendor part" answer: the body is exactly { "error": "notFound" } - any other 404
       (a front without the route, a proxy page) is not it. #>
    param($Body)
    if ($null -eq $Body) { return $false }
    if ($Body -is [System.Collections.IDictionary]) { $ks = @($Body.Keys); return $ks.Count -eq 1 -and "$($ks[0])" -ceq 'error' -and $Body[$ks[0]] -is [string] -and $Body[$ks[0]] -ceq 'notFound' }
    if ($Body -isnot [System.Management.Automation.PSCustomObject]) { return $false }
    $ps = @($Body.PSObject.Properties)
    $ps.Count -eq 1 -and $ps[0].Name -ceq 'error' -and $ps[0].Value -is [string] -and $ps[0].Value -ceq 'notFound'
}

# =====================================================================================================================
#  PURE: the Dockerfile
# =====================================================================================================================
function Get-IuDockerfileFroms {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    @([regex]::Matches($Text, $script:IuFromRx) | ForEach-Object { [pscustomobject]@{ Repo = $_.Groups['repo'].Value; Tag = $_.Groups['tag'].Value; Digest = $_.Groups['digest'].Value } })
}

function Test-IuRebuildSafe {
    <# PURE. Every FROM / COPY --from image is a stage of the same file or digest-pinned. -> the problems. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    $stages = @([regex]::Matches($Text, '(?im)^[ \t]*FROM[ \t]+.+?[ \t]+AS[ \t]+([A-Za-z0-9._-]+)[ \t]*\r?$') | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() })
    $refs = @([regex]::Matches($Text, '(?im)^[ \t]*FROM[ \t]+(?:--platform=\S+[ \t]+)?(\S+)') | ForEach-Object { $_.Groups[1].Value }) +
            @([regex]::Matches($Text, '(?im)--from=(\S+)') | ForEach-Object { $_.Groups[1].Value })
    @(foreach ($r in $refs) {
        if ($r.ToLowerInvariant() -in $stages -or $r -match '^\d+$' -or $r -eq 'scratch') { continue }
        if ($r -notmatch '@sha256:[0-9a-f]{64}$') { "image '$r' is not digest-pinned" }
    })
}

function ConvertTo-IuUtc($Value) {
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    try { [datetime]::Parse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal') } catch { $null }
}

function Get-IuMajorMinor([string]$Version) { if ($Version -match '^(\d+)\.(\d+)') { "$($Matches[1]).$($Matches[2])" } else { '' } }

function Get-IuMoves {
    <# NEWER-ONLY (from EPS). A pinned mcr FROM moves to the set's digest ONLY when the set supersedes the pin AND Microsoft
       built the new image LATER AND the .NET major.minor stays the same (an image update never crosses it). Equal / older /
       another .NET = refused; an unknown pin is kept; no build time = THROW. -> @{ Moves; Refused; Kept } #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Dockerfile, [Parameter(Mandatory)]$Set, [Parameter(Mandatory)][scriptblock]$Registry)
    $moves = [System.Collections.Generic.List[object]]::new(); $refused = [System.Collections.Generic.List[string]]::new(); $kept = [System.Collections.Generic.List[string]]::new()
    foreach ($f in @(Get-IuDockerfileFroms $Dockerfile | Sort-Object Repo, Tag, Digest -Unique)) {
        $b = @(@($Set.bases) | Where-Object { "$($_.repo)" -eq $f.Repo -and "$($_.tag)" -eq $f.Tag })[0]
        if (-not $b -or "$($b.digest)" -eq $f.Digest) { continue }
        if (@($b.supersedes) -notcontains $f.Digest) { $kept.Add("$($f.Repo):$($f.Tag) pin $($f.Digest.Substring(7, 12)) is not superseded by the set - kept"); continue }
        $new = & $Registry $f.Repo "$($b.digest)"; $old = & $Registry $f.Repo $f.Digest
        $tn = ConvertTo-IuUtc $new.Created; $to = ConvertTo-IuUtc $old.Created
        if (-not $tn -or -not $to) { throw "no build time from Microsoft for $($f.Repo):$($f.Tag) - nothing is moved on a guess" }
        if ($tn -le $to) { $refused.Add(("{0}:{1} {2} (built {3:u}) is not newer than the pinned {4} (built {5:u}) - refused" -f $f.Repo, $f.Tag, "$($b.digest)".Substring(7, 12), $tn, $f.Digest.Substring(7, 12), $to)); continue }
        $mn = Get-IuMajorMinor "$($new.Version)"; $mo = Get-IuMajorMinor "$($old.Version)"
        if (($mn -or $mo) -and $mn -ne $mo) { $refused.Add(("{0}:{1} would cross .NET {2} -> {3} - refused (only a code release changes it)" -f $f.Repo, $f.Tag, $(if ($mo) { $mo } else { '?' }), $(if ($mn) { $mn } else { '?' }))); continue }
        $moves.Add([pscustomobject]@{ Repo = $f.Repo; Tag = $f.Tag; From = $f.Digest; To = "$($b.digest)"; Created = $tn; Version = "$($new.Version)" })
    }
    [pscustomobject]@{ Moves = @($moves); Refused = @($refused); Kept = @($kept) }
}

function Update-IuDockerfile {
    <# PURE. ALL pins of -Moves moved together; every other byte kept. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [AllowEmptyCollection()][object[]]$Moves = @())
    [regex]::Replace($Text, $script:IuFromRx, {
            param($m)
            $mv = @($Moves | Where-Object { $_.Repo -eq $m.Groups['repo'].Value -and $_.Tag -eq $m.Groups['tag'].Value -and $_.From -eq $m.Groups['digest'].Value })[0]
            if ($mv) { '{0}mcr.microsoft.com/{1}:{2}@{3}' -f $m.Groups['lead'].Value, $mv.Repo, $mv.Tag, $mv.To } else { $m.Value }
        })
}

function Test-IuOnlyDigestsChanged {
    <# PURE. -New differs from -Old ONLY in the digest of mcr FROM lines. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Old, [Parameter(Mandatory)][AllowEmptyString()][string]$New)
    $a = $Old -split "`n"; $b = $New -split "`n"
    if ($a.Count -ne $b.Count) { return [pscustomobject]@{ Ok = $false; Why = 'the line count changed' } }
    for ($i = 0; $i -lt $a.Count; $i++) {
        if ($a[$i] -ceq $b[$i]) { continue }
        $x = [regex]::Match($a[$i], $script:IuFromRx); $y = [regex]::Match($b[$i], $script:IuFromRx)
        $same = $x.Success -and $y.Success -and $x.Groups['lead'].Value -ceq $y.Groups['lead'].Value -and $x.Groups['repo'].Value -ceq $y.Groups['repo'].Value -and $x.Groups['tag'].Value -ceq $y.Groups['tag'].Value -and
            $a[$i].Substring($x.Index + $x.Length) -ceq $b[$i].Substring($y.Index + $y.Length)
        if (-not $same) { return [pscustomobject]@{ Ok = $false; Why = "line $($i + 1) changed beyond a base digest" } }
    }
    [pscustomobject]@{ Ok = $true; Why = '' }
}

# =====================================================================================================================
#  PURE: images, the swap, the proof, the prune, the language
# =====================================================================================================================
function ConvertFrom-IuImageRef {
    <# PURE. 'login/repo:tag' | 'login/repo@sha256:..' -> @{ Login; Repo; Tag; Digest } #>
    param([AllowEmptyString()][string]$Image)
    $d = ''; $i = "$Image".Trim()
    if ($i -match '^(.+)@(sha256:[0-9a-f]{64})$') { $i = $Matches[1]; $d = $Matches[2] }
    $slash = $i.IndexOf('/'); $login = if ($slash -gt 0 -and $i.Substring(0, $slash) -match '[.:]') { $i.Substring(0, $slash) } else { '' }
    $rest = if ($login) { $i.Substring($slash + 1) } else { $i }
    $t = ''; $c = $rest.LastIndexOf(':'); if ($c -gt $rest.LastIndexOf('/')) { $t = $rest.Substring($c + 1); $rest = $rest.Substring(0, $c) }
    [pscustomobject]@{ Login = $login.ToLowerInvariant(); Repo = $rest; Tag = $t; Digest = $d }
}

function Test-IuImageRefPlain {
    <# PURE. A plain registry image reference: login/repo with a tag and / or a digest - no whitespace, no newline. #>
    param([AllowEmptyString()][string]$Image)
    $Image -cmatch '^[a-z0-9.-]{1,253}(:[0-9]{1,5})?/[a-z0-9._/-]{1,200}(:[A-Za-z0-9._-]{1,128})?(@sha256:[0-9a-f]{64})?\z' -and $Image -match '(:[A-Za-z0-9._-]{1,128}|@sha256:[0-9a-f]{64})\z'
}

function Select-IuContainerIndex {
    param([Parameter(Mandatory)]$Resource, [Parameter(Mandatory)][string]$Component)
    $cs = @($Resource.properties.template.containers)
    for ($i = 0; $i -lt $cs.Count; $i++) { if ("$($cs[$i].name)" -eq $Component) { return $i } }
    if ($cs.Count -eq 1) { return 0 }
    throw "$($Resource.name): $($cs.Count) containers and none named '$Component'"
}

function Set-IuDigestEnv {
    <# PURE. UPDATE-NOTICE-1 v3 (0.2.17): the container's env list with IU_IMAGE_DIGEST = -Digest - an entry already there is
       replaced IN PLACE (a duplicate dropped), else it is appended. Every other entry stays exactly as read, in order (a
       secretRef stays a secretRef). #>
    param([Parameter(Mandatory)]$Container, [Parameter(Mandatory)][string]$Digest)
    $out = [System.Collections.Generic.List[object]]::new(); $done = $false
    foreach ($e in @($Container['env'] | Where-Object { $null -ne $_ })) {
        if ("$($e['name'])" -ceq $script:IuDigestEnv) { if (-not $done) { $out.Add([ordered]@{ name = $script:IuDigestEnv; value = $Digest }); $done = $true }; continue }
        $out.Add($e)
    }
    if (-not $done) { $out.Add([ordered]@{ name = $script:IuDigestEnv; value = $Digest }) }
    $Container['env'] = @($out)
}

function Get-IuRevisionLabel {
    <# PURE. HEARTBEAT-FIELDS v10 (0.2.18): the label org.opencontainers.image.revision of an image CONFIG (its config.Labels,
       the name matched exactly) -> the value, or '' when it is missing, not a string, or not 7..40 lower-case hex - never an
       invented one. #>
    param($Config)
    $has = { param($o, $n) $o -and $o.PSObject.Properties[$n] }
    if (-not (& $has $Config 'config') -or -not (& $has $Config.config 'Labels') -or -not $Config.config.Labels) { return '' }
    $p = @($Config.config.Labels.PSObject.Properties | Where-Object { $_.Name -ceq $script:IuRevisionLabel })
    if ($p.Count -ne 1 -or $p[0].Value -isnot [string]) { return '' }
    if ($p[0].Value -cmatch $script:IuRevisionRx) { $p[0].Value } else { '' }
}

function Select-IuRevision {
    <# PURE (0.2.18). The revisions read from the images a group runs now -> the ONE value they all carry, else '' (none
       read, one missing or invalid, or two different ones: no label, never a pick). #>
    param([AllowNull()][AllowEmptyCollection()][AllowEmptyString()][string[]]$Values)
    $v = @(@($Values) | ForEach-Object { "$_" } | Select-Object -Unique)
    if ($v.Count -ne 1 -or $v[0] -cnotmatch $script:IuRevisionRx) { return '' }
    $v[0]
}

function Add-IuRevisionLabel {
    <# PURE (0.2.18). The staged Dockerfile + ONE line at its end - LABEL org.opencontainers.image.revision="<revision>" - so
       the final stage (the image built) carries it; a LABEL the product's Dockerfile sets earlier (e.g. from a build arg the
       job does not pass) is overridden by it. -Revision missing or not 7..40 lower-case hex, or a Dockerfile whose last
       INSTRUCTION line (trailing blank and # comment lines skipped) ends in a line continuation (\ or `) = the text
       UNCHANGED (no label). #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Dockerfile, [AllowEmptyString()][string]$Revision)
    if ("$Revision" -cnotmatch $script:IuRevisionRx) { return $Dockerfile }
    $last = @($Dockerfile -split '\r?\n' | Where-Object { $_.Trim() -and -not $_.TrimStart().StartsWith('#') })
    if (-not $last.Count -or $last[-1] -match '[\\`][ \t]*$') { return $Dockerfile }
    $sep = if ($Dockerfile.EndsWith("`n")) { '' } else { "`n" }
    "$Dockerfile$sep" + "LABEL $($script:IuRevisionLabel)=`"$Revision`"`n"
}

function New-IuSwapBody {
    <# PURE. THE PATCH BODY (never a PUT built from a GET - a GET returns no secret values, so a PUT would wipe the job's
       secrets): properties.template with ONLY one container's image changed - plus, with -Digest (0.2.17), that
       container's env IU_IMAGE_DIGEST = the digest of that image, in the same write - the template carries no secret - and,
       ONLY for a job whose map ENFORCES run limits (-RunLimits), properties.configuration with exactly those fields. No
       other configuration key (no secrets, no registries, no identity), no tag. #>
    param([Parameter(Mandatory)]$Resource, [Parameter(Mandatory)][int]$Index, [Parameter(Mandatory)][string]$Image, [hashtable]$RunLimits = @{}, [string]$Digest = '')
    $t = $Resource.properties.template | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
    $t.containers[$Index].image = $Image
    if ($Digest) { Set-IuDigestEnv -Container $t.containers[$Index] -Digest $Digest }
    $t.Remove('revisionSuffix')
    $props = [ordered]@{ template = $t }
    if ($RunLimits.Count) { $rl = [ordered]@{}; foreach ($k in @($RunLimits.Keys | Sort-Object)) { $rl[$k] = [int]$RunLimits[$k] }; $props.configuration = $rl }
    @{ properties = $props }
}

function Test-IuSwapBodyImageOnly {
    <# PURE. THE DRY RUN of every write: only the one container's image may differ (and with -Digest its env
       IU_IMAGE_DIGEST, which must then be exactly one plain value = -Digest; every other env entry as read, in order); a
       configuration may carry ONLY the run-limit fields the map enforces, each with the map's value - never a secret or any
       other configuration key. #>
    param([Parameter(Mandatory)]$Resource, [Parameter(Mandatory)]$Body, [Parameter(Mandatory)][int]$Index, [hashtable]$RunLimits = @{}, [string]$Digest = '')
    if (@($Body.Keys | Where-Object { $_ -ne 'properties' }).Count -or @($Body.properties.Keys | Where-Object { $_ -notin 'template', 'configuration' }).Count) { return [pscustomobject]@{ Ok = $false; Why = 'the body carries more than the template' } }
    if ($Body.properties.Contains('configuration')) {
        if (-not $RunLimits.Count) { return [pscustomobject]@{ Ok = $false; Why = 'the body carries a configuration the map does not enforce' } }
        $ks = @($Body.properties.configuration.Keys)
        if ((@($ks | Sort-Object) -join ',') -ne (@($RunLimits.Keys | Sort-Object) -join ',')) { return [pscustomobject]@{ Ok = $false; Why = 'the configuration carries other fields than the enforced run limits' } }
        foreach ($k in $ks) { if ([int]$Body.properties.configuration[$k] -ne [int]$RunLimits[$k]) { return [pscustomobject]@{ Ok = $false; Why = "the run limit '$k' is not the map's value" } } }
    }
    $before = $Resource.properties.template | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
    $after = $Body.properties.template | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
    $before.Remove('revisionSuffix'); $before.containers[$Index].image = 'X'; $after.containers[$Index].image = 'X'
    if ($Digest) {
        $de = @($after.containers[$Index]['env'] | Where-Object { $null -ne $_ -and "$($_['name'])" -ceq $script:IuDigestEnv })
        if ($de.Count -ne 1 -or (@($de[0].Keys | Sort-Object) -join ',') -ne 'name,value' -or "$($de[0]['value'])" -cne $Digest) { return [pscustomobject]@{ Ok = $false; Why = "the body does not carry $($script:IuDigestEnv) = the new digest" } }
        foreach ($c in @($before.containers[$Index], $after.containers[$Index])) { $c['env'] = @($c['env'] | Where-Object { $null -ne $_ -and "$($_['name'])" -cne $script:IuDigestEnv }) }
    }
    if (($before | ConvertTo-Json -Depth 30 -Compress) -cne ($after | ConvertTo-Json -Depth 30 -Compress)) { return [pscustomobject]@{ Ok = $false; Why = 'the template differs beyond the image' } }
    [pscustomobject]@{ Ok = $true; Why = '' }
}

function Get-IuProofVerdict {
    <#
        PURE. THE PROOF (Invardia): PROVEN = an execution that STARTED AFTER -SwappedUtc on the new image reached its first
        completed step (Succeeded, or -StepDone names it) with no failure, and every web component is healthy. RED = an
        execution on the new image Failed / Degraded, or -MaxMinutes passed with only executions on the new image that ended
        with no step (or a web component still unhealthy) - 1.1.1: no execution / only running ones = NORUN / PENDING below,
        never red for lack of time. A long run that completed a step is proven - never rolled back for being long. Else WAIT.
        Round 7 (4) / round 8 (1): a job in -FailedBefore (its last finished run on EXACTLY the image it ran just before this
        swap had failed - recorded then, Get-IuBeforeFacts) says nothing about the new image: its failure is not counted as red
        (and is no proof either) - its name is in NotCounted (the caller logs it). Not recorded = the failure counts.
        1.1.1 (IU-NO-RUN-WAITS-1, 2026-12-18; at an SI install set 75 was rolled back because its updater group's proof run had not
        finished within 25 min - nothing failed): past -MaxMinutes with NO EVIDENCE the image is never blamed for lack of time -
          NORUN    no execution on the new image at all since the swap (a Succeeded one that started before the swap's clock
                   is ignored; one that started after it on ANOTHER image is evidence - red, review 2): the swap is kept, the
                   next run reads it again; from
                   -CeilingHours after the swap = UNPROVEN (accepted, said as a warning - never a rollback);
          PENDING  an execution on the new image is still Running / Processing (no failure, no step yet): kept, read again; a
                   hang is ended by the job's own replica timeout as Failed (= red); still running -CeilingHours after
                   ITS OWN start (the swap, when it has none) = red;
        1.2.3, PER JOB: a failure is not counted (Late) when the SAME job COMPLETED (Succeeded) a run on the new image that started after the
        swap and ended before that failure did - read now, or by an earlier run of this set (-DoneBefore, whose run counts as the proof
        too); a run that only finished its first step is no completed run. Done = the jobs to remember.
        1.2.5, the job's FIRST failed run is no proof of a bad image (a throttled call, a customer's own data - and Azure's API says only
        "Failed", never why): RED needs a SECOND failed run of the SAME job on the new image. Failed once, then completed = not counted.
        Failed once and nothing after it = ONCE: the group is not proven whatever its other jobs did, the swap is kept, the next run
        reads it again; $script:IuOneFailHours after that failure with no other ended run = red (evidence against it, none for it) -
        $script:IuManyFailHours when two or more jobs failed so and no job of the group completed a run (an image that breaks every job).
        A run still going holds this back only while it is younger than -CeilingHours (its own start, else the swap).
          red      as before for everything else (an execution on the new image that ended with no step: Stopped, or failed
                   as before the swap) - worded "no execution on the new image completed a step", never the 1.1.0 text.
    #>
    param([hashtable]$Executions = @{}, [hashtable]$NewImages = @{}, [string[]]$StepDone = @(), [datetime]$SwappedUtc, [datetime]$NowUtc, [int]$MaxMinutes = 25, [bool]$AppsHealthy = $true, [string]$AppsWhy = '', [AllowEmptyCollection()][string[]]$FailedBefore = @(), [int]$CeilingHours = $script:IuNoRunCeilingHours, [AllowEmptyCollection()][string[]]$DoneBefore = @())
    $once = [System.Collections.Generic.List[object]]::new(); $lateRuns = [System.Collections.Generic.List[object]]::new(); $done = [System.Collections.Generic.List[string]]::new()
    $endOf = { param($e) $x = ConvertTo-IuUtc $e.properties.endTime; if ($x) { $x } else { ConvertTo-IuUtc $e.properties.startTime } }
    $failed = [System.Collections.Generic.List[string]]::new(); $proven = ''; $notCounted = [System.Collections.Generic.List[string]]::new(); $busyJobs = @{}; $onNewN = 0; $otherN = 0; $pending = [System.Collections.Generic.List[string]]::new(); $pendFrom = $null
    $onNew = { param($e, $new) $i = "$(@($e.properties.template.containers | Where-Object { $_ })[0].image)"; $s = ConvertTo-IuUtc $e.properties.startTime
        [bool]$(if ($i) { $i -eq $new } else { $s -and $s -ge $SwappedUtc }) }
    foreach ($j in $NewImages.Keys) {
        # 1.2.3: when this job first completed a run on the new image (started after the swap); none = $null
        $was = $DoneBefore -contains $j; $failed0 = $failed.Count; $mineF = [System.Collections.Generic.List[object]]::new()
        $okAt = @(foreach ($e in @($Executions[$j] | Where-Object { $_ -and "$($_.properties.status)" -eq 'Succeeded' })) { $s0 = ConvertTo-IuUtc $e.properties.startTime; if ($s0 -and $s0 -ge $SwappedUtc -and (& $onNew $e $NewImages[$j])) { & $endOf $e } }) | Sort-Object | Select-Object -First 1
        foreach ($e in @($Executions[$j] | Where-Object { $_ })) {
            $st = ConvertTo-IuUtc $e.properties.startTime
            # review 2 (1.1.1): an execution that started after the swap but is not read as the new image (another first
            # container, another image text) is never "no evidence" - counted, so the group is judged as in 1.1.0 (red past the window)
            if (-not (& $onNew $e $NewImages[$j])) { if ($st -and $st -ge $SwappedUtc) { $otherN++ }; continue }
            # review 2: a SUCCEEDED run that started before this swap's clock (an earlier swap of the same image) says nothing
            # about this swap - no evidence; any other ended run (Failed, Degraded, Stopped) counts as before (review 3: a job
            # swapped early in a multi-resource swap may run before the clock starts)
            if ($st -and $st -lt $SwappedUtc -and "$($e.properties.status)" -eq 'Succeeded') { continue }
            $onNewN++
            if ("$($e.properties.status)" -in 'Running', 'Processing', 'Unknown' -and $StepDone -notcontains "$($e.name)") {
                $pending.Add("$j execution $($e.name)")
                # review (1.1.1): the hang ceiling counts from the execution's OWN start (never before the swap; none = the swap)
                $ps = if ($st -and $st -gt $SwappedUtc) { $st } else { $SwappedUtc }; if (-not $pendFrom -or $ps -lt $pendFrom) { $pendFrom = $ps }
                if (($NowUtc - $ps).TotalHours -lt $CeilingHours) { $busyJobs[$j] = $true } }
            if ("$($e.properties.status)" -in 'Failed', 'Degraded') {
                if ($FailedBefore -contains $j) { if (-not $notCounted.Contains($j)) { $notCounted.Add($j) } }
                else {
                    $fa = & $endOf $e; $txt = "$j execution $($e.name) $($e.properties.status) on the new image"
                    if ($was -or ($okAt -and $fa -and $fa -gt $okAt)) { $lateRuns.Add([pscustomobject]@{ Job = $j; Why = $txt; First = $false }) } else { $mineF.Add([pscustomobject]@{ Why = $txt; At = $fa }) }
                }
                continue }
            if ($st -and $st -ge $SwappedUtc -and ("$($e.properties.status)" -eq 'Succeeded' -or $StepDone -contains "$($e.name)") -and -not $proven) { $proven = "$j execution $($e.name)" }
        }
        if ($mineF.Count -ge 2) { foreach ($x in $mineF) { $failed.Add($x.Why) } }
        elseif ($mineF.Count -and $okAt) { $lateRuns.Add([pscustomobject]@{ Job = $j; Why = $mineF[0].Why; First = $true }) }
        elseif ($mineF.Count) { $once.Add([pscustomobject]@{ Job = $j; Why = $mineF[0].Why; At = $(if ($mineF[0].At -and $mineF[0].At -gt $SwappedUtc) { $mineF[0].At } else { $SwappedUtc }); Busy = [bool]$busyJobs[$j] }) }
        if (($was -or $okAt) -and $failed.Count -eq $failed0) { $done.Add($j); if (-not $proven) { $proven = "$j (it completed a run on this image)" } }
    }
    $out = { param($s, $w) [pscustomobject]@{ State = $s; Why = $w; NotCounted = @($notCounted); Late = @($lateRuns); Done = @($done); Once = @($once | Where-Object { -not $_.Busy } | ForEach-Object Job) } }
    if ($failed.Count) { return (& $out 'red' ($failed -join '; ')) }
    # 1.2.5: one failed run and nothing after it - never green, red only once that job had time for another run (one still going decides)
    if ($once.Count) {
        $o1 = @($once | Sort-Object Busy, At)[0]; $oh = ($NowUtc - $o1.At).TotalHours
        # (review A) an image that breaks EVERY job: each failed once, none completed, none is running - not 30 h
        if ($once.Count -ge 2 -and -not $done.Count -and -not @($once | Where-Object Busy).Count -and $oh -ge $script:IuManyFailHours) { return (& $out 'red' "$(@($once | ForEach-Object Why) -join '; ') - $($once.Count) jobs failed on it and none has completed a run in the $([int][math]::Floor($oh)) h since") }
        if ($oh -ge $script:IuOneFailHours -and -not $o1.Busy) { return (& $out 'red' "$($o1.Why) and has not completed a run in the $([int][math]::Floor($oh)) h since") }
        if (($NowUtc - $SwappedUtc).TotalMinutes -ge $MaxMinutes) { return (& $out 'once' "$($o1.Why) - one failed run is no proof of a bad image, its next run decides; the swap is kept") }
        return (& $out 'wait' '')
    }
    if ($proven -and $AppsHealthy) { return (& $out 'green' $proven) }
    if (($NowUtc - $SwappedUtc).TotalMinutes -ge $MaxMinutes) {
        if ($proven) { return (& $out 'red' "a web component is not healthy after $MaxMinutes min: $AppsWhy") }
        $hours = ($NowUtc - $SwappedUtc).TotalHours; $late = $hours -ge $CeilingHours
        # 1.1.1: no evidence = never red for lack of time (NORUN / PENDING above); only every execution on the new image counts here
        if ($otherN -and -not $onNewN) { return (& $out 'red' "no execution on the new image completed a step within $MaxMinutes min ($otherN started after the swap not on the new image)") }
        if (-not $onNewN) {
            if ($late) { return (& $out 'unproven' "no proof run for $([int][math]::Floor($hours)) h - the image stays; the product's map should name a job that runs regularly") }
            return (& $out 'norun' "no execution on the new image since the swap ($([int]($NowUtc - $SwappedUtc).TotalMinutes) min) - nothing failed, the swap is kept")
        }
        if ($pending.Count -eq $onNewN) {
            $ran = ($NowUtc - $pendFrom).TotalHours
            if ($ran -ge $CeilingHours) { return (& $out 'red' "$($pending[0]) has run $([int][math]::Floor($ran)) h on the new image without completing a step") }
            return (& $out 'pending' "$($pending[0]) is still running on the new image - nothing failed, the swap is kept")
        }
        return (& $out 'red' "no execution on the new image completed a step within $MaxMinutes min ($($onNewN - $pending.Count) ended without one)")
    }
    & $out 'wait' ''
}

function Get-IuPrunePlan {
    <#
        PURE. IMAGE-PRUNE for ONE repository: a digest is KEPT when a kept reference names it (by digest or tag), it has
        referrers (-Referred: signatures, attestations), or any of its tags is younger than -MinAgeHours. Every other TAG is
        deleted (a locked one unlocked first). Manifests themselves are never deleted (no untagged manifest, no referrer).
    #>
    param([Parameter(Mandatory)][string]$Repo, [AllowEmptyCollection()][object[]]$Tags = @(), [AllowEmptyCollection()][string[]]$Keep = @(), [datetime]$NowUtc, [int]$MinAgeHours = 24, [AllowEmptyCollection()][string[]]$Referred = @())
    $refs = @($Keep | ForEach-Object { ConvertFrom-IuImageRef $_ } | Where-Object { $_.Repo -eq $Repo })
    $keepD = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($r in $refs) { if ($r.Digest) { [void]$keepD.Add($r.Digest) } }
    foreach ($d in $Referred) { if ($d) { [void]$keepD.Add($d) } }
    foreach ($t in $Tags) {
        $c = ConvertTo-IuUtc $t.createdTime; $young = $c -and ($NowUtc - $c).TotalHours -lt $MinAgeHours
        if ($young -or @($refs | Where-Object { $_.Tag -and $_.Tag -eq "$($t.name)" }).Count) { [void]$keepD.Add("$($t.digest)") }
    }
    $del = @($Tags | Where-Object { -not $keepD.Contains("$($_.digest)") } | ForEach-Object {
            $ca = $_.changeableAttributes
            [pscustomobject]@{ Tag = "$($_.name)"; Digest = "$($_.digest)"; Locked = [bool]($ca -and ($ca.deleteEnabled -eq $false -or $ca.writeEnabled -eq $false)) } })
    [pscustomobject]@{ Keep = @($Tags | Where-Object { $keepD.Contains("$($_.digest)") } | ForEach-Object { "$($_.name)" }); Delete = $del; Digests = @($del.Digest | Select-Object -Unique) }
}

function Select-IuImageBase {
    <# PURE. The candidate whose DIFF IDS (config rootfs.diff_ids: the UNCOMPRESSED layer ids) are the LONGEST prefix of
       -ImageDiffIds (the final stage's base), or $null. Diff ids, never the compressed layer digests (0.2.15): a classic Docker
       / ACR build push re-compresses the base layers, so their digests differ from Microsoft's even on the right base, while
       the uncompressed content - and so the diff ids - stay the same. Empties are NEVER dropped before comparing: an image
       list with an empty / null entry matches nothing, a candidate with one is never chosen (the callers refuse both first). #>
    param([AllowEmptyCollection()][AllowNull()][object[]]$ImageDiffIds = @(), [AllowEmptyCollection()][object[]]$Candidates = @())
    $img = Get-IuIdList $ImageDiffIds
    if ($img.State -ne 'ok') { return $null }
    $best = $null; $bestN = 0
    foreach ($c in $Candidates) {
        $l = Get-IuIdList $c.DiffIds; if ($l.State -ne 'ok' -or $l.Ids.Count -gt $img.Ids.Count) { continue }
        $ok = $true; for ($i = 0; $i -lt $l.Ids.Count; $i++) { if ($l.Ids[$i] -cne $img.Ids[$i]) { $ok = $false; break } }
        if ($ok -and $l.Ids.Count -gt $bestN) { $best = $c; $bestN = $l.Ids.Count }
    }
    $best
}

function Get-IuIdList {
    <# PURE. A diff-id list as read -> @{ Ids (strings, in order, NOTHING dropped); State = 'ok' | 'none' (no list / an empty
       list) | 'empty' (an empty or null ENTRY - cannot be judged, 0.2.15) }. #>
    param([AllowNull()][AllowEmptyCollection()]$List)
    if ($null -eq $List) { return [pscustomobject]@{ Ids = @(); State = 'none' } }
    $a = @(foreach ($x in @($List)) { if ($null -eq $x) { '' } else { "$x" } })
    $state = if (-not $a.Count) { 'none' } elseif (@($a | Where-Object { -not $_.Trim() }).Count) { 'empty' } else { 'ok' }
    [pscustomobject]@{ Ids = $a; State = $state }
}

function Get-IuSha256Digest {
    <# PURE. 'sha256:<hex>' of -Bytes. #>
    param([AllowEmptyCollection()][byte[]]$Bytes = @())
    'sha256:' + [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$Bytes)).ToLowerInvariant()
}

function Assert-IuDigestBytes {
    <# PURE. THROWS (= a failed read, never a judgement) unless -Bytes are within the size cap and hash to -Digest, the digest
       they were requested by (an index entry, a config reference, a set digest). #>
    param([AllowEmptyCollection()][byte[]]$Bytes = @(), [string]$Digest, [Parameter(Mandatory)][string]$What)
    if ("$Digest" -notmatch $script:IuDigestRx) { throw "$What was not requested by a digest - refused" }
    if ($Bytes.Length -gt $script:IuHttpMaxBytes) { throw "$What is larger than $($script:IuHttpMaxBytes) bytes - refused" }
    if ((Get-IuSha256Digest $Bytes) -cne "$Digest") { throw "$What does not match its digest - refused" }
}

function Select-IuAmd64Entry {
    <# PURE. The ONE linux/amd64 entry of an index's manifests -> @{ Digest; Why } - none or MORE than one = Why (cannot be
       judged, fail-closed, 0.2.15), never a guessed platform. #>
    param([AllowEmptyCollection()][object[]]$Manifests = @())
    $e = @($Manifests | Where-Object { $_ -and $_.PSObject.Properties['platform'] -and $_.platform -and "$($_.platform.os)" -eq 'linux' -and "$($_.platform.architecture)" -eq 'amd64' })
    if ($e.Count -gt 1) { return [pscustomobject]@{ Digest = ''; Why = 'is a multi-platform image with more than one linux/amd64 entry' } }
    $d = if ($e.Count) { "$($e[0].digest)" } else { '' }
    if ($d -notmatch $script:IuDigestRx) { return [pscustomobject]@{ Digest = ''; Why = 'is a multi-platform image with no linux/amd64 entry' } }
    [pscustomobject]@{ Digest = $d; Why = '' }
}

function New-IuSecurityLine {
    <# PURE. SEC-LANGUAGE-1: Microsoft's image, version and release time - never a product version. #>
    param([AllowEmptyCollection()][object[]]$Moves = @())
    (@($Moves | Sort-Object Repo, Tag, To -Unique | ForEach-Object {
                'Microsoft {0}:{1}{2}, released by Microsoft {3} UTC' -f $_.Repo, $_.Tag, $(if ("$($_.Version)") { " (.NET $($_.Version))" } else { '' }), ([datetime]$_.Created).ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)
            }) -join '; ')
}

function Assert-IuSecurityText {
    <# PURE. THROWS when -Text names a four-part number (the retired <base>.N) or any -CodeVersions. #>
    param([AllowEmptyString()][string]$Text, [string[]]$CodeVersions = @())
    if ($Text -match '(?<![\d.])\d+\.\d+\.\d+\.\d+(?![\d.])') { throw "the security text names a four-part version: '$($Matches[0])' (SEC-LANGUAGE-1)" }
    foreach ($v in @($CodeVersions | Where-Object { $_ })) { if ($Text -match ('(?<![\d.]){0}(?![\d.])' -f [regex]::Escape($v))) { throw "the security text names the product version $v (SEC-LANGUAGE-1)" } }
    $Text
}

function Join-IuFailed {
    <# PURE. The invardia-iu-failed tag value: ONLY the current sequence's "<seq>:<code>" pairs (an older set's pairs can never
       matter again), unique, within the 256-character tag limit. A pair that does not fit is NEVER dropped silently: the
       value then carries "<seq>:*" - every code of this set counts as failed (0.2.9). 1.2.5: the used retry number of Invardia
       ("<seq>:~r<n>", only in invardia-iu-failedpast) always stays, first. #>
    param([AllowEmptyString()][string]$Existing = '', [AllowEmptyCollection()][string[]]$Add = @(), [Parameter(Mandatory)][long]$Seq)
    $all = @(@("$Existing" -split ',') + @($Add) | Where-Object { $_ -and $_ -like "$($Seq):*" } | Select-Object -Unique)
    $star = "$($Seq):*"
    $mk = @($all | Where-Object { $_ -match '^\d+:~r[1-3]\z' } | Sort-Object | Select-Object -Last 1); $all = @($mk) + @($all | Where-Object { $_ -notmatch '^\d+:~r[1-3]\z' })
    if ($all -contains $star) { return (@($mk) + $star) -join ',' }
    $v = $all -join ','
    if ($v.Length -le 250) { return $v }
    # does not fit: whole pairs that fit next to the "<seq>:*" marker, then the marker
    $out = [System.Collections.Generic.List[string]]::new(); $len = $star.Length
    foreach ($p in $all) { if ($len + $p.Length + 1 -gt 250) { break }; $out.Add($p); $len += $p.Length + 1 }
    $out.Add($star)
    $out -join ','
}
function Get-IuLiveFailed {
    <# PURE. This set's failed pairs whose code an install resource STILL runs ("<seq>:*" = every code) - a failed code that
       was replaced by a new code version no longer counts (0.2.11). 1.2.5: "<seq>:<component>~<code>" = that one image group. #>
    param([AllowEmptyString()][string]$Failed = '', [long]$Seq, [AllowEmptyCollection()][object[]]$Components = @())
    $codes = @($Components | ForEach-Object { "$($_.CodeVersion)" } | Where-Object { $_ } | Select-Object -Unique)
    $codes = @($codes) + @($Components | ForEach-Object { Get-IuFailedMark $_.Component $_.CodeVersion } | Select-Object -Unique)
    @("$Failed" -split ',' | Where-Object { $_ -like "$($Seq):*" } | Where-Object { $_ -eq "$($Seq):*" -or $codes -contains $_.Substring("$Seq".Length + 1) })
}
function Get-IuRetryUsed {
    <# PURE (1.2.5). The highest retry number of Invardia this install already used on set -Seq (0 = none): "<seq>:~r<n>" in
       invardia-iu-failedpast - no tag of its own; it goes with the set. #>
    param([AllowEmptyString()][string]$Value, [long]$Seq)
    $n = 0; foreach ($p in @("$Value" -split ',')) { if ($p -match '^(\d{1,18}):~r([1-3])\z' -and [long]$Matches[1] -eq $Seq) { $n = [math]::Max($n, [int]$Matches[2]) } }
    $n
}
function Read-IuRetry {
    <# PURE (1.2.5). Invardia's `retry` in the answer to the base-set read: an object of exactly
       { sequence, number }, whole numbers, sequence = the served set's, number 1..3 -> @{ Number; Why }. No field = 0 and no reason; anything
       else = 0 with the reason (one log line), never an error. It only clears the failed marks of this set, at most
       three times (Invoke-IuRunCore): no image, no version and no proof rule depends on it. #>
    param($Answer, [long]$Seq)
    $get = { param($o, $k) if ($o -is [System.Collections.IDictionary]) { $o[$k] } elseif ($o -and $o.PSObject.Properties[$k]) { $o.$k } else { $null } }
    $no = { param($w) [pscustomobject]@{ Number = 0; Why = $w } }
    $r = & $get $Answer 'retry'
    if ($null -eq $r) { return (& $no '') }
    $keys = @(if ($r -is [System.Collections.IDictionary]) { $r.Keys } elseif ($r -is [System.Management.Automation.PSCustomObject]) { $r.PSObject.Properties.Name })
    if ((@($keys | Sort-Object) -join ',') -cne 'number,sequence') { return (& $no 'it is not an object of sequence and number') }
    $sq = & $get $r 'sequence'; $n = & $get $r 'number'
    foreach ($x in $sq, $n) { if ($x -isnot [int] -and $x -isnot [long]) { return (& $no 'its sequence and number are not whole numbers') } }
    if ([long]$sq -ne $Seq) { return (& $no "it is for set $sq, not for the served set $Seq") }
    if ($n -lt 1 -or $n -gt 3) { return (& $no 'its number is not 1, 2 or 3') }
    [pscustomobject]@{ Number = [int]$n; Why = '' }
}
function Get-IuFailedMark([string]$Component, [string]$Code) { <# PURE (1.2.5). One image group in a failed pair: "<component>~<code>". #> if ($Component) { "$Component~$Code" } else { $Code } }
function Get-IuBuildKey([string]$Component, [string]$Code) { <# PURE (1.2.5). The key of a group's Failed builds in invardia-iu-temp ("b~" + 6 hex: never a code version). #> "b~$(Get-IuGroupHash (Get-IuFailedMark $Component $Code))" }

function Test-IuFailedPair { param([AllowEmptyString()][string]$List, [long]$Sequence, [string]$Version, [string]$Component = '') $l = @("$List" -split ',' | Where-Object { $_ }); ($l -contains "$($Sequence):$Version") -or ($Component -and $l -contains "$($Sequence):$(Get-IuFailedMark $Component $Version)") -or ($l -contains "$($Sequence):*") }
function Get-IuGroupKey([string]$Component, [string]$Code) { "$Component-$Code" }
function Get-IuOsDone {
    <# The groups whose OS refresh <os> was applied: 6-hex group hashes, fixed width, in up to THREE tags of 40 each
       (invardia-iu-osdone, -osdone2, -osdone3: "<os>:<hash><hash>...") = 120 groups. Another os value = none. #>
    param([hashtable]$Tags = @{}, [int]$Os)
    @(foreach ($n in $script:IuTag.OsDone, $script:IuTag.OsDone2, $script:IuTag.OsDone3) {
        $v = "$($Tags[$n])"
        # (0.2.9 wrote "<os>:<hash>,<hash>" - read too, so an install mid-refresh is never refreshed twice on upgrade)
        if ($v -match '^(\d+):([0-9a-f,]*)\z' -and [int]$Matches[1] -eq $Os) { $h = $Matches[2] -replace ',', ''; for ($i = 0; $i + 6 -le $h.Length; $i += 6) { $h.Substring($i, 6) } }
    })
}
function Set-IuOsDone {
    <# -> the three tag values for <os> and the hashes (40 per tag, 120 at most; past that a group is refreshed again - a
       line says so); an empty part = $null (the tag removed). #>
    param([int]$Os, [AllowEmptyCollection()][string[]]$Hashes = @())
    $hs = @($Hashes | Where-Object { $_ -match '^[0-9a-f]{6}\z' } | Select-Object -Unique)
    if ($hs.Count -gt 120) { Write-IuLine "the OS-refresh list holds 120 groups - $($hs.Count - 120) more will be refreshed again" }
    $out = [ordered]@{}; $names = @($script:IuTag.OsDone, $script:IuTag.OsDone2, $script:IuTag.OsDone3)
    for ($p = 0; $p -lt 3; $p++) { $part = @($hs | Select-Object -Skip ($p * 40) -First 40); $out[$names[$p]] = $(if ($part.Count) { "$($Os):$($part -join '')" } else { $null }) }
    $out
}
function Get-IuCompSignature {
    <# PURE. What the resources are: name | image | code version of each (sorted) + the mistagged count - two equal
       signatures = nothing changed between two reads (0.2.14). Round 7 (14): recorded when a set closes (invardia-iu-closedfp). #>
    param([AllowEmptyCollection()][object[]]$Components = @(), [int]$Mistagged = 0)
    $s = (@($Components | ForEach-Object { "$($_.Name)|$($_.Image)|$($_.CodeVersion)" } | Sort-Object) -join "`n") + "`n#$Mistagged"
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($s))).Substring(0, 16).ToLowerInvariant()
}
function Get-IuGroupHash([string]$Key) { [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Key))).Substring(0, 6).ToLowerInvariant() }

function Get-IuDoneJobs {
    <# PURE (1.2.3). The jobs of -Jobs an earlier read of set -Seq saw COMPLETE a run on the new image: the 7th field of the group's
       build run tag, "ok:<seq>:<hash>,<hash>", each a 6-hex hash of group key (component + code version) + image by digest + job - so
       it never counts for another set, code version, image or job; malformed = none. Needed because Azure keeps only the 100 most
       recent executions of a job: the completed run may be gone from the list while the set still waits (up to 24 h). #>
    param([AllowEmptyString()][string]$Mark, [long]$Seq, [string]$Key, [string]$Image, [AllowEmptyCollection()][string[]]$Jobs = @())
    if ("$Mark" -cnotmatch '^ok:(\d{1,18}):([0-9a-f]{6}(?:,[0-9a-f]{6})*)\z' -or [long]$Matches[1] -ne $Seq) { return }
    $hs = @($Matches[2] -split ',')
    @($Jobs | Where-Object { $hs -contains (Get-IuGroupHash "$Key=$Image=$_") })
}

function Add-IuDoneMark {
    <# PURE (1.2.3). A build run tag value with the 7th field for -Jobs (Get-IuDoneJobs), within 250 characters: a job that does not fit
       (about 28 per group do) is left out = judged by the executions Azure still lists. '' = not a run tag of six fields. #>
    param([AllowEmptyString()][string]$Tag, [long]$Seq, [string]$Key, [string]$Image, [AllowEmptyCollection()][string[]]$Jobs = @())
    $f = @("$Tag" -split '\|' | Select-Object -First 6); if ($f.Count -ne 6 -or -not $Jobs.Count) { return '' }
    $v = "$($f -join '|')|ok:$($Seq):"; $sep = ''
    foreach ($h in @($Jobs | ForEach-Object { Get-IuGroupHash "$Key=$Image=$_" } | Select-Object -Unique)) { if ("$v$sep$h".Length -gt 250) { break }; $v = "$v$sep$h"; $sep = ',' }
    if ($sep) { $v } else { '' }
}

function Get-IuTries {
    <# PURE. The temporary-failure tries of set -Seq so far (invardia-iu-tries "<seq>:<n>"; the 0.2.10 form "<n>" counts for the
       CURRENT set; another set's value or a malformed / huge one = 0). Never throws. #>
    param([hashtable]$Tags = @{}, [long]$Seq)
    $tv = "$($Tags[$script:IuTag.Tries])"; $ts = 0L; $tn = 0
    if ($tv -match '^(\d{1,18}):(\d{1,9})\z') { if ([long]::TryParse($Matches[1], [ref]$ts) -and $ts -eq $Seq) { [void][int]::TryParse($Matches[2], [ref]$tn); return $tn } }
    elseif ($tv -match '^(\d{1,9})\z') { [void][int]::TryParse($Matches[1], [ref]$tn); return $tn }
    0
}

function Get-IuTempCounts {
    <# PURE (0.2.19). The temporary failures of set -Seq per code version so far (invardia-iu-temp "<seq>|<code>=<n>,...";
       "<seq>|*=<n>" = the value did not fit, n counts for every code). Another set's value or a malformed one = none. #>
    param([hashtable]$Tags = @{}, [long]$Seq)
    $h = [ordered]@{}
    if ("$($Tags[$script:IuTag.Temp])" -match '^(\d{1,18})\|(.*)\z' -and [long]$Matches[1] -eq $Seq) {
        foreach ($p in ($Matches[2] -split ',')) { if ($p -match '^([^,|=\s]{1,64})=(\d{1,4})\z') { $h[$Matches[1]] = [int]$Matches[2] } }
    }
    $h
}
function Get-IuTempCount { param($Counts, [string]$Code) [math]::Max([int]$Counts[$Code], [int]$Counts['*']) }
function Format-IuTempCounts {
    <# PURE (0.2.19). -> the invardia-iu-temp value ($null = none); past 250 characters ONE "<seq>|*=<highest>" (never dropped). #>
    param($Counts, [long]$Seq)
    $keys = @($Counts.Keys); if (-not $keys.Count) { return $null }
    $v = "$Seq|" + (@($keys | ForEach-Object { "$_=$($Counts[$_])" }) -join ',')
    if ($v.Length -le 250) { return $v }
    "$Seq|*=$((@($keys | ForEach-Object { [int]$Counts[$_] }) | Measure-Object -Maximum).Maximum)"
}

function Add-IuDrop {
    <# Round 8 (6). One more DROP of set -Seq (the resources changed under it) counted into -Set, the tags about to be written:
       invardia-iu-drops "<seq>:<n>:<time>"; from $script:IuDropCap on it is said in imageUpdateError (1.0.0: the next try is at
       the check after next - the backoff, never a day). #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Set, [hashtable]$Tags = @{}, [Parameter(Mandatory)][long]$Seq)
    $n = 1; if ("$($Tags[$script:IuTag.Drops])" -match '^(\d{1,18}):(\d{1,6}):' -and [long]$Matches[1] -eq $Seq) { $n = [int]$Matches[2] + 1 }
    $Set[$script:IuTag.Drops] = "$($Seq):$($n):$((& $script:IuNow).ToString('o'))"
    if ($n -ge $script:IuDropCap -and -not (Test-IuReasonKept -Tags $Tags -Seq $Seq)) { $Set[$script:IuTag.Error] = "the image update was dropped $n times on this base set: the resources changed while it built or swapped - tried again after a wait that doubles per drop (at most 2 h), at once with a newer set" }
}

function Get-IuDropWaitMinutes {
    <# PURE (1.0.0, review). From $script:IuDropCap drops on: 25 min, doubling per further drop, at most $script:IuDropWaitMaxMinutes
       (retry pacing while what runs keeps changing under the build - not a wait for a security update). #>
    param([int]$Drops)
    if ($Drops -lt $script:IuDropCap) { return 0 }
    [int][math]::Min($script:IuDropWaitMaxMinutes, $script:IuBackoffMinutes * [math]::Pow(2, [math]::Min(10, $Drops - $script:IuDropCap)))
}
function Get-IuPlanWaitMinutes {
    <# PURE (1.2.5). The wait behind invardia-iu-plantries "<seq>:<n>:<time>": n = 3 the short backoff (25 min), doubling from there, at
       most 2 h - only Failed builds count past 3 (Step-IuBuilds). #>
    param([int]$N)
    if ($N -lt 3) { return 0 }
    [int][math]::Min(120, $script:IuBackoffMinutes * [math]::Pow(2, [math]::Min(10, $N - 3)))
}
function Test-IuBackoff {
    <# PURE (1.0.0, IMAGE-TOOL-NO-HOLD-1). Does a run at -NowUtc still wait the short backoff after the last try at -At? True only
       from (At - 1 min) to (At + $script:IuBackoffMinutes): the run right after the try waits, the check after it goes. No time,
       or a time more than a minute in the FUTURE = no wait (a bad clock never holds a security update). #>
    param($At, [Parameter(Mandatory)][datetime]$NowUtc)
    if ($At -isnot [datetime]) { return $false }
    $d = ($NowUtc - $At).TotalMinutes
    $d -ge -1 -and $d -lt $script:IuBackoffMinutes
}

function Get-IuNoAnswer {
    <# PURE (round 8 (7)). The failures of set -Seq that were ONLY "no answer" with no control app that answered, per code
       (invardia-iu-noans "<seq>|<yyyyMMddTHHmm>|<code>=<n>,..."; "*" = every code) -> @{ Counts; At }. #>
    param([hashtable]$Tags = @{}, [long]$Seq)
    $o = [pscustomobject]@{ Counts = [ordered]@{}; At = $null }
    if ("$($Tags[$script:IuTag.NoAns])" -match '^(\d{1,18})\|(\d{8}T\d{4})\|(.+)\z' -and [long]$Matches[1] -eq $Seq) {
        $rest = $Matches[3]; $dt = [datetime]::MinValue
        if ([datetime]::TryParseExact($Matches[2], 'yyyyMMddTHHmm', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$dt)) { $o.At = [datetime]::SpecifyKind($dt, [DateTimeKind]::Utc) }
        $o.Counts = Get-IuTempCounts -Tags @{ $script:IuTag.Temp = "$Seq|$rest" } -Seq $Seq
    }
    $o
}
function Format-IuNoAnswer {
    <# PURE (round 8 (7)). -> the invardia-iu-noans value ($null = none), without the codes -Without (proven). #>
    param($Counts, [long]$Seq, [datetime]$NowUtc, [AllowEmptyCollection()][string[]]$Without = @())
    $keys = @($Counts.Keys | Where-Object { $Without -notcontains $_ }); if (-not $keys.Count) { return $null }
    $h = "$Seq|$($NowUtc.ToString('yyyyMMddTHHmm', [Globalization.CultureInfo]::InvariantCulture))|"
    $v = $h + (@($keys | ForEach-Object { "$_=$($Counts[$_])" }) -join ',')
    if ($v.Length -le 250) { $v } else { "$h*=$((@($keys | ForEach-Object { [int]$Counts[$_] }) | Measure-Object -Maximum).Maximum)" }
}

function New-IuTransientTry {
    <# PURE over its inputs (0.2.19). ONE more TEMPORARY failure on set -Seq for the code versions -Codes (an ACR build Error /
       Timeout, a build that could not start, a platform failure during the swap / proof): the tags to write.
       Tries 1 and 2 = "<seq>:<n>" (the next run tries again). The THIRD = the planning step's own rule: invardia-iu-plantries
       "<seq>:3:<time>" (1.0.0: the run within the short backoff is FAILED with the error kept, the check after next tries the
       set again - never an hour).
       THE TOTAL CAP (review A F1/F2, B 1): every temporary failure also counts per (set, code) in invardia-iu-temp; at
       $script:IuTempCap (6 = two cycles of 3, builds included) that pair is marked FAILED for good with the FIRST reason kept
       (invardia-iu-tempwhy) - a staff -ResetFailed or a newer set; never an endless build or swap / rollback loop.
       -> @{ Tags (Error included); GaveUp; Capped; N; First } #>
    param([hashtable]$Tags = @{}, [Parameter(Mandatory)][long]$Seq, [AllowEmptyCollection()][string[]]$Codes = @(), [Parameter(Mandatory)][string]$What,
        [AllowEmptyString()][string]$Why = '', [AllowEmptyString()][string]$Failed = '', [Parameter(Mandatory)][datetime]$NowUtc, [switch]$NoAnswer, [switch]$AfterSwap)
    $codes = @($Codes | Where-Object { "$_" } | Select-Object -Unique); if (-not $codes.Count) { $codes = @('*') }
    if ($NoAnswer) {
        # round 8 (7, SI): ONLY "no answer", and no app that was not swapped answered = nobody can say it is the image: counted on
        # its own and NEVER failed for good - from the cap on the pair is HELD until what runs, the set or the code changes (Get-IuHeldCodes; 1.0.0: no timer)
        $na = (Get-IuNoAnswer -Tags $Tags -Seq $Seq).Counts
        foreach ($cd in $codes) { $na[$cd] = (Get-IuTempCount $na $cd) + 1 }
        $t = @{ $script:IuTag.NoAns = (Format-IuNoAnswer -Counts $na -Seq $Seq -NowUtc $NowUtc) }
        $n = (Get-IuTries -Tags $Tags -Seq $Seq) + 1
        $held = [bool]@($codes | Where-Object { (Get-IuTempCount $na $_) -ge $script:IuTempCap }).Count
        $t[$script:IuTag.Tries] = $(if ($held -or $n -ge 3) { $null } else { "$($Seq):$n" })
        $t[$script:IuTag.PlanTries] = $(if ($held -or $n -lt 3) { $null } else { "$($Seq):$($n):$($NowUtc.ToString('o'))" })
        $sfx = if ($held) { $script:IuHeldText } elseif ($n -ge 3) { " (temporary: try $n of 3 - tried again at the check after next)" } else { " (temporary: try $n of 3 - tried again)" }
        $t[$script:IuTag.Error] = ConvertTo-IuReasonText -Text "$What$(if ($Why) { ": $Why" })" -Suffix $sfx
        return [pscustomobject]@{ GaveUp = ($n -ge 3 -and -not $held); Capped = $false; Held = $held; N = $n; First = ''; Tags = $t }
    }
    # 1.2.5 (review A): AFTER a swap (-AfterSwap: a rollback) it counts like every temporary failure - else it builds, swaps and rolls back without end
    if ($AfterSwap -and (Test-IuMemoryText "$What $Why")) { $Why = $script:IuMemoryReason }   # (a rollback's text always BEGINS with $script:IuRolledBackText: readers compare the beginning)
    elseif (Test-IuMemoryText "$What $Why") {
        # 1.2.5: this job itself ran out of memory before anything was swapped: tried again (two next runs, then the check after next), NEVER counted, so never failed for good
        $n = (Get-IuTries -Tags $Tags -Seq $Seq) + 1; $up = $n -ge 3
        return [pscustomobject]@{ GaveUp = $up; Capped = $false; N = $n; First = ''; Tags = @{
                $script:IuTag.Tries = $(if ($up) { $null } else { "$($Seq):$n" }); $script:IuTag.PlanTries = $(if ($up) { "$($Seq):$($n):$($NowUtc.ToString('o'))" } else { $null })
                $script:IuTag.Error = (ConvertTo-IuReasonText -Text "$($script:IuMemoryReason): $(if (Test-IuMemoryText $What) { 'the run stopped' } else { $What })" -Suffix " (try $n of 3 - tried again$(if ($up) { ' at the check after next' }))") } }
    }
    $counts = Get-IuTempCounts -Tags $Tags -Seq $Seq
    foreach ($cd in $codes) { $counts[$cd] = (Get-IuTempCount $counts $cd) + 1 }
    $kept = "$($Tags[$script:IuTag.TempWhy])"
    $first = if ($kept -match '^(\d{1,18})\|(.+)\z' -and [long]$Matches[1] -eq $Seq) { $Matches[2] } else { ConvertTo-IuReasonText "$What$(if ($Why) { ": $Why" })" }
    $t = @{ $script:IuTag.Temp = (Format-IuTempCounts $counts $Seq); $script:IuTag.TempWhy = "$Seq|$first" }
    # 1.0.0 (review): failed for good only after $script:IuTempCap tries AND at least $script:IuTempMinHours since the set's FIRST
    # temporary failure (invardia-iu-tempat) - a short Azure outage never ends a security set
    $firstAt = $null; if ("$($Tags[$script:IuTag.TempAt])" -match '^(\d{1,18})\|(.+)\z' -and [long]$Matches[1] -eq $Seq) { $firstAt = ConvertTo-IuUtc $Matches[2] }
    if (-not $firstAt -or $firstAt -gt $NowUtc) { $firstAt = $NowUtc; $t[$script:IuTag.TempAt] = "$Seq|$($NowUtc.ToString('o'))" }
    $longEnough = ($NowUtc - $firstAt).TotalHours -ge $script:IuTempMinHours
    $hit = @($codes | Where-Object { $longEnough -and (Get-IuTempCount $counts $_) -ge $script:IuTempCap })
    $n = (Get-IuTries -Tags $Tags -Seq $Seq) + 1
    if ($hit.Count) {
        $t[$script:IuTag.Tries] = $null; $t[$script:IuTag.PlanTries] = $null
        $t[$script:IuTag.Failed] = Join-IuFailed -Existing $Failed -Add @($hit | ForEach-Object { "$($Seq):$_" }) -Seq $Seq
        $t[$script:IuTag.Error] = ConvertTo-IuReasonText -Text $first -Suffix " (failed for good: $($script:IuTempCap) temporary failures on this base set - a staff reset, a newer set or Invardia's retry)"
        return [pscustomobject]@{ GaveUp = $false; Capped = $true; N = $n; First = $first; Tags = $t }
    }
    if ($n -ge 3) {
        $t[$script:IuTag.Tries] = $null; $t[$script:IuTag.PlanTries] = "$($Seq):$($n):$($NowUtc.ToString('o'))"
        $t[$script:IuTag.Error] = ConvertTo-IuReasonText -Text "$What$(if ($Why) { ": $Why" })" -Suffix " (temporary: try $n of 3 - tried again at the check after next)"
        return [pscustomobject]@{ GaveUp = $true; Capped = $false; N = $n; First = $first; Tags = $t }
    }
    $t[$script:IuTag.Tries] = "$($Seq):$n"
    $t[$script:IuTag.Error] = ConvertTo-IuReasonText -Text "$What$(if ($Why) { ": $Why" })" -Suffix " (temporary: try $n of 3 - tried again)"
    [pscustomobject]@{ GaveUp = $false; Capped = $false; N = $n; First = $first; Tags = $t }
}

function Set-IuTryTags {
    <# 1.2.5. The tags of one more temporary failure (New-IuTransientTry) into -Set; its error text not over the reason of a group that is
       failed for good on this set (Test-IuReasonKept). #>
    param([Parameter(Mandatory)][hashtable]$Set, [Parameter(Mandatory)]$Try, [hashtable]$Tags = @{}, [long]$Seq)
    foreach ($k in $Try.Tags.Keys) { if ($k -eq $script:IuTag.Error -and -not $Try.Capped -and (Test-IuReasonKept -Tags $Tags -Seq $Seq)) { continue }; $Set[$k] = $Try.Tags[$k] }
}
function Get-IuSetHashes {
    <# PURE (1.0.0). "<seq>|<hash>,<hash>" -> the hashes of set -Seq (another set's or a malformed value = none). #>
    param([AllowEmptyString()][string]$Value, [long]$Seq)
    if ("$Value" -match '^(\d{1,18})\|([0-9a-f,]{0,240})\z' -and [long]$Matches[1] -eq $Seq) { @($Matches[2] -split ',' | Where-Object { $_ -match '^[0-9a-f]{6}$' } | Select-Object -Unique) }
}
function Format-IuSetHashes {
    <# PURE (1.0.0). -> "<seq>|<hash>,..." ($null = none); at most 30 hashes (the 256-character tag limit). #>
    param([long]$Seq, [AllowEmptyCollection()][string[]]$Hashes = @())
    $h = @($Hashes | Where-Object { $_ -match '^[0-9a-f]{6}$' } | Select-Object -Unique | Select-Object -First 30)
    if (-not $h.Count) { return $null }
    "$Seq|$($h -join ',')"
}
$script:IuHeldText = ' (held: no answer, and no other app could tell why - tried again when what runs, the set or the code changes)'
function Get-IuHeldCodes {
    <# PURE (round 8 (7); 1.0.0 review: no timer). The codes of -Components with at least $script:IuTempCap no-answer failures on set
       -Seq. Whether they are HELD this run is the caller's: held while what runs is what ran when they were held
       (invardia-iu-noansfp) - a new set, a new code or a change of what runs tries again; never a timed swap / rollback loop. #>
    param([hashtable]$Tags = @{}, [long]$Seq, [AllowEmptyCollection()][object[]]$Components = @())
    $na = Get-IuNoAnswer -Tags $Tags -Seq $Seq
    @($Components | ForEach-Object { "$($_.CodeVersion)" } | Where-Object { $_ } | Select-Object -Unique | Where-Object { (Get-IuTempCount $na.Counts $_) -ge $script:IuTempCap })
}
function Test-IuMemoryText {
    <# PURE (1.2.5). Is this failure text .NET's own "out of memory" IN THIS JOB? Says nothing about the image: temporary, never counted toward
       the total cap, reported as its own reason ($script:IuMemoryReason). #>
    param([AllowEmptyString()][string]$Text)
    "$Text" -match 'OutOfMemoryException|Insufficient memory to continue'
}
function Test-IuTransientError {
    <# PURE (0.2.19). Is -Exception (or one it wraps) a TEMPORARY platform failure? ARM / a registry answered 429 or 5xx, the
       network or DNS failed, a call timed out, or the thrower marked it Transient. A check's own verdict (a thrown string, a
       wrong status code, a job that failed its step) and anything marked Permanent is NOT. -> bool #>
    param($Exception)
    for ($e = $Exception; $e; $e = $e.InnerException) {
        if ($e.Data -and $e.Data['Permanent']) { return $false }
        if (($e.Data -and $e.Data['Transient']) -or $e -is [System.OutOfMemoryException]) { return $true }
        $s = 0; if ($e.Data -and $e.Data['Status'] -and [int]::TryParse("$($e.Data['Status'])", [ref]$s) -and ($s -eq 429 -or $s -ge 500)) { return $true }
        if ($e -is [System.Net.Http.HttpRequestException] -or $e -is [System.Net.Sockets.SocketException] -or $e -is [System.TimeoutException] -or
            $e -is [System.OperationCanceledException] -or $e -is [System.IO.IOException] -or $e -is [System.Security.Authentication.AuthenticationException]) { return $true }
    }
    $false
}

function ConvertTo-IuReasonText {
    <# PURE (0.2.19). A failure reason as a tag / heartbeat text: no digest (a tag never carries one), Format-IuHbText. -Suffix
       ALWAYS survives the 200-character cap (review B 4): the reason is cut, never the suffix. #>
    param([AllowEmptyString()][string]$Text, [AllowEmptyString()][string]$Suffix = '')
    $clean = { param($x) Format-IuHbText ("$x" -replace 'sha256:[0-9A-Fa-f]*', 'a digest') }
    if (-not $Suffix) { return (& $clean $Text) }
    $sx = & $clean $Suffix; if ($Suffix.StartsWith(' ')) { $sx = " $sx" }
    $room = 200 - $sx.Length
    $tx = & $clean $Text
    if ($tx.Length -gt $room) { $tx = $tx.Substring(0, [math]::Max(0, $room - 1)) + '~' }
    "$tx$sx"
}

# =====================================================================================================================
#  the archive (zip-of-zips; the map says where)
# =====================================================================================================================
function Open-IuArchive {
    <# 1.2.5. The archive's files under -Root: name (relative to -Root) -> its OPEN zip entry, nothing unpacked yet (a build streams them one by
       one into the packed context). NESTED (the map's archive.inner, a pattern with {version}, names an inner zip that is there - it goes to a
       temporary file that deletes itself, never into memory) or FLAT (no inner, or the outer zip holds the code itself). Root may carry
       {version} too. .NET only. 0.2.21 (PIM A5): -Mount (the map's archive.mount for the install's channel) is put IN FRONT of every name - a
       Community zip that holds the product's tree at its root reads as the tree its Dockerfile copies.
       -Under = only the names that start with it, -Match = only the names this regex matches (both as the caller sees them: root off, mount on).
       Plain values on purpose: a script block handed in here would read THIS function's $prefix, not its caller's.
       -> @{ Files; Close } - the caller disposes every item of Close, in order. #>
    param([Parameter(Mandatory)][string]$Path, [string]$Inner = '', [string]$Root = '', [string]$Version = '', [string]$Mount = '', [string]$Under = '', [string]$Match = '')
    $Inner = Resolve-IuArchivePattern $Inner $Version; $Root = Resolve-IuArchivePattern $Root $Version
    $out = [ordered]@{}; $close = [System.Collections.Generic.List[object]]::new()
    try {
        $zip = [IO.Compression.ZipFile]::OpenRead($Path); $close.Insert(0, $zip)
        if ($Inner) {
            $e = @($zip.Entries | Where-Object { $_.FullName.Replace('\', '/') -eq $Inner })[0]
            if ($e) {
                $fs = New-IuTempStream; $close.Insert(0, $fs)
                $s = $e.Open(); try { $s.CopyTo($fs) } finally { $s.Dispose() }; $fs.Position = 0
                $zip = [IO.Compression.ZipArchive]::new($fs, [IO.Compression.ZipArchiveMode]::Read, $true); $close.Insert(0, $zip)
            }
            # no such inner zip: a FLAT archive (the code is in the outer zip itself)
        }
        $prefix = if ($Root) { $Root.TrimEnd('/') + '/' } else { '' }
        foreach ($en in $zip.Entries) {
            $n = $en.FullName.Replace('\', '/'); if ($n.EndsWith('/') -or -not $n.StartsWith($prefix)) { continue }
            $as = "$(if ($Mount) { $Mount.Trim('/') + '/' })$($n.Substring($prefix.Length))"
            if (($Under -and -not $as.StartsWith($Under, [StringComparison]::Ordinal)) -or ($Match -and $as -notmatch $Match)) { continue }
            $out[$as] = $en
        }
    } catch { foreach ($x in $close) { $x.Dispose() }; throw }
    @{ Files = $out; Close = $close }
}
function New-IuTempStream {
    <# 1.2.5. A temporary file that is gone when the stream is closed (also when the process ends). #>
    [IO.FileStream]::new((Join-Path ([IO.Path]::GetTempPath()) "iu-tmp-$([guid]::NewGuid().ToString('N'))"), [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 81920, [IO.FileOptions]::DeleteOnClose)
}
function Get-IuArchiveEntries {
    <# The archive's files (Open-IuArchive) unpacked into memory: name -> bytes. 1.2.5: only for the few small files the plan reads (-Match). #>
    param([Parameter(Mandatory)][string]$Path, [string]$Inner = '', [string]$Root = '', [string]$Version = '', [string]$Mount = '', [string]$Under = '', [string]$Match = '')
    $out = [ordered]@{}
    $a = Open-IuArchive @PSBoundParameters
    try { foreach ($n in @($a.Files.Keys)) { $b = [IO.MemoryStream]::new(); $s = $a.Files[$n].Open(); try { $s.CopyTo($b) } finally { $s.Dispose() }; $out[$n] = $b.ToArray() } } finally { foreach ($x in $a.Close) { $x.Dispose() } }
    $out
}

function New-IuNameRegex {
    <# PURE (0.2.21, review A L5). A map namePattern as a regex matched WHOLE, culture-invariant, with a 2 s match timeout. #>
    param([Parameter(Mandatory)][string]$Pattern)
    [regex]::new("^(?:$Pattern)\z", [Text.RegularExpressions.RegexOptions]::CultureInvariant, [TimeSpan]::FromSeconds(2))
}

function Get-IuArchiveMount {
    <# 0.2.21 (PIM A5): the map's archive.mount for the install's channel ('' = none). #>
    $a = $script:IuCfg.Map.archive
    if (-not $a -or -not ($a -is [System.Collections.IDictionary]) -or -not $a.Contains('mount') -or -not $a['mount']) { return '' }
    $m = $a['mount']; $ch = "$($script:IuCfg.Channel)"
    if ($m -is [System.Collections.IDictionary] -and $m.Contains($ch)) { "$($m[$ch])".Trim('/') } else { '' }
}

function Resolve-IuArchivePattern {
    <# PURE. A map archive pattern with {version} -> the name for -Version. #>
    param([AllowEmptyString()][string]$Pattern, [AllowEmptyString()][string]$Version)
    if (-not $Pattern) { return '' }
    $Pattern.Replace('{version}', $Version)
}

# =====================================================================================================================
#  the calls (each through a seam)
# =====================================================================================================================
function Write-IuLine([string]$Text) {
    $l = '[{0}] {1}' -f (& $script:IuNow).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture), $Text
    $script:IuLines.Add($l); Write-Host $l
}

$script:IuStepCtx = @{ Sequence = 0L; SetId = '' }
function Set-IuStepContext {
    <# The sequence + set id every step-hook call carries. The set id names the signed set: <product>/<channel>/<stage>/<sequence>. #>
    param([long]$Sequence)
    $c = $script:IuCfg
    $script:IuStepCtx = @{ Sequence = $Sequence; SetId = $(if ($Sequence -gt 0) { "$($c.Product)/$($c.Channel)/$($c.Stage)/$Sequence" } else { '' }) }
}
function Invoke-IuStepHook {
    <# The product's per-step hook, called on EVERY phase: started, detected, nothing, built, swapped, proven, done,
       rolledback, dropped - with the step, a detail, the sequence and the set id (e.g. a product records its own
       security-release rows). A failing hook never fails the job. #>
    param([Parameter(Mandatory)][string]$Step, [string]$Detail = '')
    try { & $script:IuStepHook $Step $Detail $script:IuStepCtx.Sequence $script:IuStepCtx.SetId } catch { Write-IuLine "the product's step hook failed on '$Step' ($((("$($_.Exception.Message)") -split "`n")[0])) - the job goes on" }
}

function Invoke-IuArmRaw([string]$Method, [string]$Uri, $Body = $null) {
    # round 7 (8): a READ that meets a short platform failure (429 / 5xx / network) is asked again twice (after 2 s, then 5 s) -
    # only a GET, never a write (a write is never sent twice)
    $r = $null
    foreach ($wait in 2, 5, 0) {
        try { $r = & $script:IuArm $Method $Uri $Body } catch { if ($Method -ne 'GET' -or -not $wait -or -not (Test-IuTransientError $_.Exception)) { throw }; & $script:IuSleep $wait; continue }
        if ($Method -ne 'GET' -or -not $wait -or ([int]$r.Status -ne 429 -and [int]$r.Status -lt 500)) { break }
        & $script:IuSleep $wait
    }
    if ([int]$r.Status -ge 300) { $e = [Exception]::new("ARM $Method $(($Uri -split '\?')[0] -replace '^https://management\.azure\.com', '') answered HTTP $($r.Status)"); $e.Data['Status'] = [int]$r.Status; throw $e }
    $r
}
function Invoke-IuArmCall([string]$Method, [string]$Uri, $Body = $null) { (Invoke-IuArmRaw $Method $Uri $Body).Body }

function Get-IuArmList {
    <# Every page of an ARM list (nextLink); 200 pages = a fault, never an endless loop. #>
    param([Parameter(Mandatory)][string]$Uri)
    $all = [System.Collections.Generic.List[object]]::new(); $u = $Uri
    for ($n = 0; $u; $n++) {
        if ($n -ge 200) { throw "ARM list $Uri still has a nextLink after 200 pages" }
        $b = Invoke-IuArmCall GET $u
        foreach ($x in @($b.value | Where-Object { $_ })) { $all.Add($x) }
        $u = if ($b -is [System.Collections.IDictionary]) { "$($b['nextLink'])" } elseif ($b.PSObject.Properties['nextLink']) { "$($b.nextLink)" } else { '' }
        # the ARM token only ever goes to ARM: a nextLink to any other host is refused (0.2.8)
        if ($u -and -not $u.StartsWith('https://management.azure.com/', [StringComparison]::Ordinal)) { throw 'an ARM list answered a nextLink outside https://management.azure.com/ - refused' }
    }
    @($all)
}

function Get-IuRgUri { "https://management.azure.com/subscriptions/$($script:IuCfg.Subscription)/resourceGroups/$($script:IuCfg.ResourceGroup)/providers/Microsoft.App" }
function Get-IuKind([string]$MapKind) { if ($MapKind -eq 'app') { 'containerApps' } else { 'jobs' } }
function Get-IuResourceUri([string]$Kind, [string]$Name) { "$(Get-IuRgUri)/$Kind/$Name" }
function Get-IuResource([string]$Kind, [string]$Name) { Invoke-IuArmCall GET "$(Get-IuResourceUri $Kind $Name)?api-version=$($script:IuApi)" }
function Get-IuExecutions([string]$Job) { Get-IuArmList "$(Get-IuResourceUri 'jobs' $Job)/executions?api-version=$($script:IuApi)" }
function Get-IuRegistryId { "/subscriptions/$($script:IuCfg.Subscription)/resourceGroups/$($script:IuCfg.ResourceGroup)/providers/Microsoft.ContainerRegistry/registries/$($script:IuCfg.Registry)" }
function Get-IuLoginServer {
    if (-not $script:IuLogin) {
        $r = Invoke-IuArmCall GET "https://management.azure.com$(Get-IuRegistryId)?api-version=$($script:IuAcrApi)"; $l = "$($r.properties.loginServer)".ToLowerInvariant()
        # never an empty / malformed login server (A2, 0.2.7): every image check compares with it
        if ($l -cnotmatch '^[a-z0-9][a-z0-9.-]{1,252}\z') { throw 'the registry answered no login server' }
        $script:IuLogin = $l
    }
    $script:IuLogin
}
function ConvertTo-IuTags($Resource) { $t = @{}; if ($Resource.tags) { foreach ($p in $Resource.tags.PSObject.Properties) { $t[$p.Name] = "$($p.Value)" } }; $t }

function Get-IuComponents {
    <# The map's resources, each READ BY NAME: one row per resource. A resource that does not exist (yet) is skipped with a
       line; one whose own tag names another map entry is skipped (never guessed). 0.2.21 (PIM A2): an entry with a
       namePattern takes EVERY job / app of the install's resource group (one paged list per kind, read only when such an entry
       exists) whose name matches the pattern WHOLE and whose invardia-image tag names this component - an untagged match is
       never taken (a line says so); a resource already named by name is taken once. #>
    param([switch]$IncludeSelf)
    $map = $script:IuCfg.Map
    $script:IuMistagged = [System.Collections.Generic.List[object]]::new()
    $script:IuPatternTaken = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $lists = @{}
    $listOf = { param($kind) if (-not $lists.ContainsKey($kind)) { $lists[$kind] = @(Get-IuArmList "$(Get-IuRgUri)/$($kind)?api-version=$($script:IuApi)") }; $lists[$kind] }
    $row = { param($e, $rs, $kind, $r)
        $t = ConvertTo-IuTags $r
        $i = Select-IuContainerIndex -Resource $r -Component "$($e.component)"
        [pscustomobject]@{ Component = "$($e.component)"; Kind = $kind; Name = "$($r.name)"; Index = $i; Resource = $r
            Image = "$($r.properties.template.containers[$i].image)"; CodeVersion = (Get-IuTagValue -Tags $t -Key 'code' -NewName $script:IuTag.Code); Tags = $t
            Health = $(if ($rs -is [System.Collections.IDictionary] -and $rs.Contains('health') -and $rs['health']) { $rs['health'] } else { $null })   # 0.2.20: the app's own health check
            Proof = ($rs -is [System.Collections.IDictionary] -and $rs.Contains('proof') -and $rs['proof'] -eq $true) } }   # 0.2.21: the group's proof job
    # by NAME first (a named resource wins over a pattern that also matches it)
    $named = @(foreach ($e in @($map.components)) {
        foreach ($rs in @($e.resources)) {
            if ($rs -is [System.Collections.IDictionary] -and $rs.Contains('namePattern')) { continue }
            $kind = Get-IuKind "$($rs.kind)"
            $r = try { Get-IuResource $kind "$($rs.name)" } catch { if ($_.Exception.Data['Status'] -eq 404) { Write-IuLine "$($rs.name) does not exist (yet) - not updated"; continue }; throw }
            [void]$seen.Add("$($r.name)")
            $t = ConvertTo-IuTags $r
            $tagged = Get-IuTagValue -Tags $t -Key 'component' -NewName $script:IuTag.Component
            # tagged for ANOTHER image entry: never guessed - and never silent (0.2.11): the run blocks it (the set stays open)
            if ($tagged -and $tagged -ne "$($e.component)") { Write-IuLine "$($rs.name) is tagged for another image entry - not updated"; $script:IuMistagged.Add([pscustomobject]@{ Component = "$($e.component)"; Name = "$($rs.name)" }); continue }
            & $row $e $rs $kind $r
        }
    })
    $patterned = @(foreach ($e in @($map.components)) {
        foreach ($rs in @($e.resources | Where-Object { $_ -is [System.Collections.IDictionary] -and $_.Contains('namePattern') })) {
            $kind = Get-IuKind "$($rs.kind)"
            $rx = New-IuNameRegex "$($rs.namePattern)"
            # delta F6: a match counts only when it covers the WHOLE name (index 0, length = the name's); delta F1: a match that
            # times out on a resource TAGGED for this component is blocked like a mistagged one (never silent)
            $hits = @(& $listOf $kind | Where-Object {
                    # round 4 (1): the resource is held BEFORE the try - inside the catch $_ is the error, never the resource
                    $res = $_; $nm = "$($res.name)"; $ok = $false
                    try { $mm = & $script:IuNameMatch $rx $nm; $ok = $mm.Success -and $mm.Index -eq 0 -and $mm.Length -eq $nm.Length }
                    catch {
                        Write-IuLine "namePattern '$($rs.namePattern)': the match timed out on $nm - not taken"
                        if ((Get-IuTagValue -Tags (ConvertTo-IuTags $res) -Key 'component' -NewName $script:IuTag.Component) -eq "$($e.component)") {
                            $script:IuMistagged.Add([pscustomobject]@{ Component = "$($e.component)"; Name = $nm; Kind = $kind; Why = "$nm (namePattern '$($rs.namePattern)' timed out on it)" }) }
                    }
                    $ok } | Sort-Object { "$($_.name)" })
            # review A L6 / round 4 (7): a match must run an image of this component's repository in the install's own registry -
            # the map's `repository` of the component when it names one, else the one its NAMED resources run; a component with
            # only namePattern entries must name its `repository` (the map refuses it otherwise) - never just any repository
            $repos = if ("$($e.repository)") { @("$($e.repository)") } else { @($named | Where-Object { $_.Component -eq "$($e.component)" } | ForEach-Object { (ConvertFrom-IuImageRef $_.Image).Repo } | Select-Object -Unique) }
            if (-not $hits.Count) { Write-IuLine "namePattern '$($rs.namePattern)' ($($e.component)) matches no $kind" }
            foreach ($h in $hits) {
                $n = "$($h.name)"
                if ($n -cnotmatch '^[a-z][a-z0-9-]{0,30}[a-z0-9]\z' -or $n -eq $script:IuCfg.SelfJob) { continue }   # never a malformed name in a URI, never this job
                if ($seen.Contains($n)) { continue }
                $tagged = Get-IuTagValue -Tags (ConvertTo-IuTags $h) -Key 'component' -NewName $script:IuTag.Component
                if ($tagged -ne "$($e.component)") { Write-IuLine "$n matches namePattern '$($rs.namePattern)' but is not tagged for $($e.component) - not updated"; continue }
                [void]$seen.Add($n)
                # delta F2: every name the pattern took is remembered (kind + name) - a forced rollback reads them again by name
                $script:IuPatternTaken.Add([pscustomobject]@{ Kind = $kind; Name = $n })
                # read BY NAME (the list is only how it was found): what is swapped is always a fresh read
                $r = try { Get-IuResource $kind $n } catch { if ($_.Exception.Data['Status'] -eq 404) { continue }; throw }
                $one = & $row $e $rs $kind $r
                $one | Add-Member -NotePropertyName ByPattern -NotePropertyValue $true -Force   # (round 5 fit F1: never the updater's marker)
                $ir = ConvertFrom-IuImageRef $one.Image
                $login = try { Get-IuLoginServer } catch { '' }
                if (-not $login -or $ir.Login -ne $login -or -not $repos.Count -or $ir.Repo -notin $repos) {
                    # delta F1: skipped AND recorded like a mistagged one - its group is blocked (the set stays open) and the
                    # heartbeat says it; never silent (0.2.11)
                    Write-IuLine "$n matches namePattern '$($rs.namePattern)' but runs an image outside $($e.component)'s repository in the install's registry - skipped"
                    $script:IuMistagged.Add([pscustomobject]@{ Component = "$($e.component)"; Name = $n; Kind = $kind; Why = "$n (namePattern) runs an image outside $($e.component)'s repository" }); continue }
                $one
            }
        }
    })
    $all = @(@($named) + @($patterned))
    # 1.1.0 (IMAGE-JOB-SELF-SWAP-1): THIS job, when the map names it, is a row of its image entry marked Self - never swapped with
    # the sequence, swapped LAST after the proof (Invoke-IuSelfSwap). It needs a code version: its own tag, else the ONE code
    # version the other resources of its entry run, else the one every other resource runs; none to tell = left out (said).
    # Left out too while its own swap failed / broke on the current set ($script:IuSelfOut), unless -IncludeSelf.
    $self = @($all | Where-Object { "$($_.Name)" -eq "$($script:IuCfg.SelfJob)" })
    if (-not $self.Count) { return $all }
    $rest = @($all | Where-Object { "$($_.Name)" -ne "$($script:IuCfg.SelfJob)" })
    $me = $self[0]
    $me | Add-Member -NotePropertyName Self -NotePropertyValue $true -Force
    if ($script:IuSelfOut -and -not $IncludeSelf) { return $rest }
    # never a reason to block its entry: the job must run the repository the other resources of its entry run
    $sibRepos = @($rest | Where-Object { $_.Component -eq $me.Component } | ForEach-Object { (ConvertFrom-IuImageRef "$($_.Image)").Repo } | Select-Object -Unique)
    if ($sibRepos.Count -and $sibRepos -notcontains (ConvertFrom-IuImageRef "$($me.Image)").Repo) { Write-IuLine "$($me.Name) (this job itself) runs another repository than the other resources of $($me.Component) - its own image is not updated (the image map names it under the wrong entry)"; return $rest }
    if (-not "$($me.CodeVersion)") {
        $sib = @($rest | Where-Object { $_.Component -eq $me.Component -and "$($_.CodeVersion)" } | ForEach-Object { "$($_.CodeVersion)" } | Select-Object -Unique)
        if ($sib.Count -ne 1) { $sib = @($rest | Where-Object { "$($_.CodeVersion)" } | ForEach-Object { "$($_.CodeVersion)" } | Select-Object -Unique) }
        if ($sib.Count -ne 1) { Write-IuLine "$($me.Name) (this job itself) carries no code version tag and none can be told from the others - its own image is not updated"; return $rest }
        $me.CodeVersion = $sib[0]
    }
    @($rest + @($me))
}

function Test-IuMapNamesSelf {
    <# 1.1.0. Does the deployed image map name THIS job (job.name / IU_SELF_JOB) as a resource of an image entry? #>
    [bool]@(@($script:IuCfg.Map.components) | ForEach-Object { @($_.resources) } | Where-Object { -not ($_ -is [System.Collections.IDictionary] -and $_.Contains('namePattern')) -and "$($_.name)" -eq "$($script:IuCfg.SelfJob)" }).Count
}

function Get-IuSelfContainerIndex($Resource) {
    <# PURE (1.1.0). The container of THIS job that runs the tool: the one whose env carries IU_SELF_JOB or IU_IMAGE_MAP, else 0. #>
    $cs = @($Resource.properties.template.containers)
    for ($i = 0; $i -lt $cs.Count; $i++) { if (@($cs[$i].env | Where-Object { $_ -and "$($_.name)" -in 'IU_SELF_JOB', 'IU_IMAGE_MAP' }).Count) { return $i } }
    0
}

function Test-IuSelfRow($Row) {
    <# PURE (1.1.0). Is -Row this job's own entry (Get-IuComponents marks it)? #>
    [bool]($Row -and $Row.PSObject.Properties['Self'] -and $Row.Self)
}

function ConvertFrom-IuSelfTag {
    <# PURE (1.1.0). invardia-iu-self "<seq>|<state>|<time>" -> @{ Seq; State; At; Digest } or $null (none / malformed). 1.2.3: Digest =
       the first 12 hex of the digest the job gave itself ('' = a record of an older version, or not known). #>
    param([AllowEmptyString()][string]$Value)
    # (1.1.0) optional, after a swap: "|<base repo>|<Microsoft's build time of that base>" from the live read right after the write;
    # (1.2.3) then "|<12 hex of the digest>" (both fields before it may be empty)
    # (1.2.4) then "|<tries>" - only on "failed" / "waiting" of a job alone in its entry; there the digest is the image it was to get
    if ("$Value" -notmatch '^(\d{1,18})\|([a-z]+)\|([^|]+)(?:\|([a-z0-9._/-]{0,80})\|([0-9TZ:.-]{0,30})(?:\|([0-9a-f]{12})(?:\|(\d{1,4}))?)?)?\z' -or $Matches[2] -notin $script:IuSelfStates) { return $null }
    [pscustomobject]@{ Seq = [long]$Matches[1]; State = $Matches[2]; At = (ConvertTo-IuUtc $Matches[3]); BaseRepo = "$($Matches[4])"; BaseBuilt = (ConvertTo-IuUtc "$($Matches[5])"); Digest = "$($Matches[6])"; Tries = $(if ("$($Matches[7])") { [int]$Matches[7] } else { 0 }) }
}

function Get-IuSelfDigestMark([string]$Digest) {
    <# PURE (1.2.3). The first 12 hex of a digest - what invardia-iu-self carries of it (a tag never holds a digest); '' = no digest. #>
    if ($Digest -cmatch $script:IuDigestRx) { $Digest.Substring(7, 12) } else { '' }
}

function Test-IuSelfOut {
    <# PURE (1.1.0). Is this job's own entry left out of the plan for set -Seq? Only while its own swap FAILED, its new image
       BROKE its self-check, or it was put BACK after that - on THAT set (a new set tries again).
       1.2.4, -Own (the job is alone in its entry: no other resource brings it along later): "failed" is not out - the next run tries
       again; from the second failure on it waits the tool's short backoff (Test-IuBackoff: the check after next). #>
    param([AllowEmptyString()][string]$Value, [long]$Seq, [switch]$Own, [datetime]$NowUtc = [datetime]::UtcNow)
    $s = ConvertFrom-IuSelfTag $Value
    if ($Own -and $s -and $s.Seq -eq $Seq -and $s.State -eq 'failed') { return ($s.Tries -ge 2 -and (Test-IuBackoff -At $s.At -NowUtc $NowUtc)) }
    [bool]($s -and $s.Seq -eq $Seq -and $s.State -in 'failed', 'broken', 'back')
}

function Test-IuSelfOwnEntry {
    <# 1.2.4. Is THIS job the ONLY resource of its image entry in the deployed map (no other name, no namePattern)? #>
    foreach ($e in @($script:IuCfg.Map.components)) {
        $rs = @($e.resources); $mine = @($rs | Where-Object { -not ($_ -is [System.Collections.IDictionary] -and $_.Contains('namePattern')) -and "$($_.name)" -eq "$($script:IuCfg.SelfJob)" })
        if ($mine.Count) { return ($rs.Count -eq 1) }
    }
    $false
}

function Test-IuSelfAnchorKept {
    <# PURE (1.2.4). Must the rollback anchor iuprev-<job> of THIS job (alone in its entry) stay past the 24 h? Yes while its move is still
       owed ("failed" / "waiting"), or it runs the image it gave itself ("swapped" / "ok" / "broken" whose digest is the one it runs; no
       digest in the record = cannot be told = kept), and for a record that does not read. No once it runs a released image: no record,
       "back", or another image than its record names. #>
    param([AllowEmptyString()][string]$Value, [AllowEmptyString()][string]$Image)
    if (-not "$Value") { return $false }
    $s = ConvertFrom-IuSelfTag $Value
    if (-not $s -or $s.State -in 'failed', 'waiting') { return $true }
    if ($s.State -eq 'back') { return $false }
    (-not $s.Digest) -or (Get-IuSelfDigestMark (ConvertFrom-IuImageRef $Image).Digest) -ceq $s.Digest
}

function Get-IuSelfBuiltImage {
    <# 1.2.4. The image this set already BUILT for this job's own code - and proved, as far as anything could be: its record "failed" /
       "waiting" is only ever written after every other resource of the sequence was proven. Found by the tag its build gave it,
       <repo>:<code>-iu<set>, in the repository the job runs, and used BY DIGEST only when that digest is the recorded one (-Mark) - a
       tag moved meanwhile is never taken. (For a "swapped" / "ok" record: is the image it gave itself still the one THIS code was built to -
       then running another one means it was put back.) -> @{ Image; Hold }: Image '' = not there any more (the plan builds it again); Hold =
       the registry could not be read now (nothing this run: neither moved nor built). #>
    param([Parameter(Mandatory)]$Row, [Parameter(Mandatory)][long]$Seq, [AllowEmptyString()][string]$Mark)
    $ref = ConvertFrom-IuImageRef "$($Row.Image)"; $tag = "$($Row.CodeVersion)-iu$Seq"; $login = Get-IuLoginServer
    $none = [pscustomobject]@{ Image = ''; Hold = $false }
    if (-not $Mark -or -not $ref.Repo -or $ref.Login -ne $login -or $tag -cnotmatch '^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}\z') { return $none }
    $info = try { & $script:IuImageInfo "$login/$($ref.Repo):$tag" } catch {
        if ("$($_.Exception.Message)" -match 'HTTP 404\b') { return $none }
        return [pscustomobject]@{ Image = ''; Hold = $true } }
    if (-not $info -or (Get-IuSelfDigestMark "$($info.Digest)") -cne $Mark) { return $none }
    [pscustomobject]@{ Image = "$login/$($ref.Repo)@$($info.Digest)"; Hold = $false }
}

function Get-IuOwnRunLimits {
    <# PURE (1.1.0). This job's OWN run limits as its definition holds them now (replicaTimeout, replicaRetryLimit) - its template
       PATCH carries them unchanged (a job template PATCH without them resets them), never the map's product run limits. #>
    param($Resource)
    $rl = @{}
    foreach ($k in 'replicaTimeout', 'replicaRetryLimit') {
        $v = $Resource.properties.configuration.$k; $n = 0
        if ($null -ne $v -and [int]::TryParse("$v", [ref]$n) -and $n -ge 0) { $rl[$k] = $n }
    }
    $rl
}

function Test-IuSelfFiles {
    <# 1.1.0 (IMAGE-JOB-SELF-SWAP-1). THE SELF-CHECK of a new image of this job: its own files where it runs from - the tool
       script is there; VERSION (when shipped) names this version; every file SHA256SUMS.txt (when shipped) lists for the script
       or VERSION, or that is present, has its SHA-256. -> @{ Ok; Why } #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Dir)
    $no = { param($w) [pscustomobject]@{ Ok = $false; Why = $w } }
    if (-not $Dir -or -not (Test-Path -LiteralPath (Join-Path $Dir 'Invoke-SharedImageUpdate.ps1'))) { return (& $no 'the tool script is not where it runs from') }
    $vf = Join-Path $Dir 'VERSION'
    if (Test-Path -LiteralPath $vf) { $v = (Get-Content -LiteralPath $vf -Raw).Trim(); if ($v -ne $script:IuVersion) { return (& $no "its VERSION file says $v, the tool is $($script:IuVersion)") } }
    $sf = Join-Path $Dir 'SHA256SUMS.txt'
    if (Test-Path -LiteralPath $sf) {
        foreach ($l in @(Get-Content -LiteralPath $sf | Where-Object { "$_".Trim() })) {
            if ("$l".Trim() -notmatch '^([0-9a-fA-F]{64})\s+\*?([A-Za-z0-9._-]{1,100})\z') { return (& $no 'its SHA256SUMS.txt has a malformed line') }
            $h = $Matches[1].ToLowerInvariant(); $n = $Matches[2]; $p = Join-Path $Dir $n
            if (-not (Test-Path -LiteralPath $p)) { if ($n -in 'Invoke-SharedImageUpdate.ps1', 'VERSION') { return (& $no "$n is missing") }; continue }
            $got = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($p))).ToLowerInvariant()
            if ($got -ne $h) { return (& $no "$n does not match its SHA-256") }
        }
    }
    [pscustomobject]@{ Ok = $true; Why = '' }
}
function Get-IuRollbackRowsByName {
    <# Round 7 (1). The identity may not LIST the resource group (403): what a rollback checks is then read BY NAME - every
       resource the map names, plus every resource an anchor was made for (-AnchorNames: it was part of this set; its kind is
       tried both ways) -> @{ Kind; Resource }. A read that fails THROWS, except "not there" (and, for a name only an anchor
       gives, "not allowed" - Azure answers that for a name of the other kind). #>
    param([AllowEmptyCollection()][string[]]$AnchorNames = @())
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($rs in @(@($script:IuCfg.Map.components) | ForEach-Object { @($_.resources) } | Where-Object { -not ($_ -is [System.Collections.IDictionary] -and $_.Contains('namePattern')) })) {
        [void]$seen.Add("$($rs.name)"); $kind = Get-IuKind "$($rs.kind)"
        $r = try { Get-IuResource $kind "$($rs.name)" } catch { if ($_.Exception.Data['Status'] -eq 404) { continue }; throw }
        [pscustomobject]@{ Kind = $kind; Resource = $r }
    }
    foreach ($n in @($AnchorNames | Where-Object { $_ -cmatch '^[a-z][a-z0-9-]{0,30}[a-z0-9]\z' -and -not $seen.Contains($_) })) {
        foreach ($kind in 'jobs', 'containerApps') {
            $r = try { Get-IuResource $kind $n } catch { if ($_.Exception.Data['Status'] -in 403, 404) { continue }; throw }
            [pscustomobject]@{ Kind = $kind; Resource = $r }
        }
    }
}

function Read-IuState {
    $r = Get-IuResource 'jobs' $script:IuCfg.SelfJob; $t = ConvertTo-IuTags $r
    $seq = 0L; [void][long]::TryParse("$($t[$script:IuTag.Seq])", [ref]$seq)
    # a run tag: <runId>|<code>|<component>|<osRefresh>|<build|anchor>|<group fingerprint>[|<jobs that completed a run>] (1.2.3: Get-IuDoneJobs)
    $runs = @(foreach ($k in $t.Keys) { if ($k.StartsWith($script:IuTag.Run)) { $p = "$($t[$k])" -split '\|'; [pscustomobject]@{ Key = $k.Substring($script:IuTag.Run.Length); RunId = $p[0]; Code = "$($p[1])"; Component = "$($p[2])"; Os = "$($p[3])"; Kind = $(if ("$($p[4])") { "$($p[4])" } else { 'build' }); Fp = "$($p[5])"; Mark = "$($p[6])" } } })
    # every run id read back from a tag is re-checked (A2, 0.2.7): it goes into an ARM URI
    foreach ($x in $runs) { if ("$($x.RunId)" -cnotmatch '^[A-Za-z0-9-]{1,64}\z') { throw "a recorded run id ($($x.Key)) is malformed - nothing is read with it" } }
    $os = 0; [void][int]::TryParse("$($t[$script:IuTag.Os])", [ref]$os)
    [pscustomobject]@{ Seq = $seq; Phase = "$($t[$script:IuTag.Phase])"; At = (ConvertTo-IuUtc $t[$script:IuTag.At]); Proof = "$($t[$script:IuTag.Proof])"
        Failed = "$($t[$script:IuTag.Failed])"; Os = $os; Runs = @($runs | Sort-Object Key); Tags = $t; Resource = $r }
}

function Test-IuReasonKept {
    <# PURE (1.2.5, review B). Does imageUpdateError say why an image group of set -Seq is FAILED for good? Then a later error (a plan that could
       not be read, out of memory, a refused set, the hard stop) is only logged: it never takes that reason's place. -Seq 0 = the set on record. #>
    param([hashtable]$Tags = @{}, [long]$Seq = 0)
    if (-not $Seq) { [void][long]::TryParse("$($Tags[$script:IuTag.Seq])", [ref]$Seq) }
    [bool]("$($Tags[$script:IuTag.Error])" -and @("$($Tags[$script:IuTag.Failed])" -split ',' | Where-Object { $_ -like "$($Seq):*" }).Count)
}
function Write-IuState {
    <# The job's own invardia-iu-* tags (every other tag kept; only tags are sent). A digest never goes into a tag. #>
    param([Parameter(Mandatory)][hashtable]$Set)
    $r = Get-IuResource 'jobs' $script:IuCfg.SelfJob; $t = ConvertTo-IuTags $r
    foreach ($k in @($Set.Keys)) {
        if ($null -eq $Set[$k]) { $t.Remove($k); continue }
        if ("$($Set[$k])" -match 'sha256:') { throw "a digest never goes into a tag ($k)" }
        $t[$k] = "$($Set[$k])"
    }
    $t[$script:IuTag.Tool] = $script:IuVersion
    # round 5 (3): Azure takes at most 50 tags on a resource - a write over it would fail the same way every run. The
    # OPTIONAL tags (warnings, probes and the last clean-up's report - never state: 1.0.0's tempat, behind, behindplan, noansfp,
    # swapat and pruneretry are state and never dropped) not written by this very call go first; still over = the write is not
    # made, imageUpdateError says "too many tags on the job" (written if it fits) and the call THROWS - never a silent 400 loop
    if ($t.Count -gt $script:IuMaxTags) {
        foreach ($k in $script:IuOptionalTags) { if ($t.Count -le $script:IuMaxTags) { break }; if ($t.ContainsKey($k) -and -not $Set.ContainsKey($k)) { $t.Remove($k) } }
    }
    if ($t.Count -gt $script:IuMaxTags) {
        $m = "too many tags on the job ($($t.Count), Azure takes $($script:IuMaxTags)) - the image update cannot record its state; remove tags not written by it"
        Write-IuLine "FAILED: $m"
        $e0 = ConvertTo-IuTags $r
        foreach ($k in $script:IuOptionalTags) { $e0.Remove($k) }
        $e0[$script:IuTag.Error] = $m; $e0[$script:IuTag.Result] = 'failed'
        if ($e0.Count -le $script:IuMaxTags) { try { [void](Invoke-IuArmCall PATCH "$(Get-IuResourceUri 'jobs' $script:IuCfg.SelfJob)?api-version=$($script:IuApi)" @{ tags = $e0 }) } catch { } }
        throw $m
    }
    [void](Invoke-IuArmCall PATCH "$(Get-IuResourceUri 'jobs' $script:IuCfg.SelfJob)?api-version=$($script:IuApi)" @{ tags = $t })
    # 1.2.0 (IMAGE-STATUS-15MIN-1, owner "if it is immediately when updated then take that"): a change of the state = a report NOW
    # (best effort - never throws, never fails this write)
    if ($script:IuReportOn -and $script:IuInRun) { [void](Send-IuChangeReport -Tags $t) }
}
function Clear-IuRunState { param($State) $h = @{}; foreach ($r in $State.Runs) { $h["$($script:IuTag.Run)$($r.Key)"] = $null }; $h }

function Set-IuResourceImage {
    <# The SWAP / ROLLBACK of one resource: re-read (must still run -Expect, else THROW), the minimal PATCH body (template
       image + its env IU_IMAGE_DIGEST = the image's digest (0.2.17) + the map's enforced run limits for a job) dry-run
       checked, PATCH at 2025-01-01 (NEVER a PUT), read back Succeeded on -Image with IU_IMAGE_DIGEST and the enforced run
       limits (a read-back miss of either = a failed write). -Image is always by digest (never a tag). Never touches an
       execution. #>
    param([Parameter(Mandatory)]$C, [Parameter(Mandatory)][string]$Image, [Parameter(Mandatory)][string]$Expect, [switch]$IgnoreUpdater, [hashtable]$RunLimits = $null)
    $rl = @{}; if ($C.Kind -eq 'jobs' -and $script:IuCfg.Map.runLimits -and -not ($C.PSObject.Properties['Mapped'] -and -not $C.Mapped)) { foreach ($k in $script:IuCfg.Map.runLimits.Keys) { $rl[$k] = [int]$script:IuCfg.Map.runLimits[$k] } }
    # 1.1.0: THIS job's own swap carries its OWN run limits as they are (-RunLimits), never the map's product limits
    if ($null -ne $RunLimits) { $rl = $RunLimits }
    $dg = (ConvertFrom-IuImageRef $Image).Digest
    if ($dg -cnotmatch $script:IuDigestRx) { throw "$($C.Name): the new image is not named by its digest - nothing written" }
    $r = Get-IuResource $C.Kind $C.Name
    $now = "$($r.properties.template.containers[$C.Index].image)"
    # (round 7 (6): somebody else changed the resource - marked Changed: the swap is DROPPED, never the image's failure)
    $changed = { param($m) $e = [Exception]::new($m); $e.Data['Changed'] = $true; $e }
    if ($now -ne $Expect) { throw (& $changed "$($C.Name) changed meanwhile - nothing written") }
    $body = New-IuSwapBody -Resource $r -Index $C.Index -Image $Image -RunLimits $rl -Digest $dg
    $dry = Test-IuSwapBodyImageOnly -Resource $r -Body $body -Index $C.Index -RunLimits $rl -Digest $dg
    if (-not $dry.Ok) { throw "$($C.Name): the dry run of the swap refused the body ($($dry.Why)) - nothing written" }
    # 0.2.20 (EPS internal, a collision with the product's updater): the updater's phase marker is read AGAIN right before
    # EVERY resource write - mid-roll = THROWS marked UpdaterBusy, nothing written (the run ends "waiting", no failure)
    # (-IgnoreUpdater: ONLY a rollback that has waited $script:IuRollbackWaitMinutes - review A M1 / B M4)
    if (-not $IgnoreUpdater) { Assert-IuUpdaterIdle -Before "the write of $($C.Name)" }
    # 0.2.21 (final review N1): never a template PATCH from a stale GET - re-read right before the write: any change of
    # the template since the body was built = nothing written
    $r2 = Get-IuResource $C.Kind $C.Name
    if (($r2.properties.template | ConvertTo-Json -Depth 40 -Compress) -cne ($r.properties.template | ConvertTo-Json -Depth 40 -Compress)) { throw (& $changed "$($C.Name) changed meanwhile (re-read right before the write) - nothing written") }
    [void](Invoke-IuArmCall PATCH "$(Get-IuResourceUri $C.Kind $C.Name)?api-version=$($script:IuApi)" $body)
    for ($i = 0; $i -lt 36; $i++) {
        $b = Get-IuResource $C.Kind $C.Name; $st = "$($b.properties.provisioningState)"
        if ($st -eq 'Failed') { throw "$($C.Name) provisioning Failed on the new image" }
        if ("$($b.properties.template.containers[$C.Index].image)" -eq $Image -and $st -eq 'Succeeded') {
            $lost = @(foreach ($k in $rl.Keys) { if ("$($b.properties.configuration.$k)" -ne "$($rl[$k])") { $k } })
            if ($lost.Count) { throw "$($C.Name) runs the new image, but its run limit(s) $($lost -join ', ') did not read back" }
            $de = @($b.properties.template.containers[$C.Index].env | Where-Object { $_ -and "$($_.name)" -ceq $script:IuDigestEnv })
            if ($de.Count -ne 1 -or "$($de[0].value)" -cne $dg) { throw "$($C.Name) runs the new image, but $($script:IuDigestEnv) did not read back" }
            return
        }
        & $script:IuSleep 5
    }
    throw "$($C.Name) does not read back Succeeded on the new image"
}

function Set-IuSelfImage {
    <# The job's OWN image (the self-update's write, once Invardia's signed tool release exists): the same minimal PATCH - the
       template image only, no configuration - so the job's secrets (the install key bound as a job secret) survive. #>
    param([Parameter(Mandatory)][string]$Image)
    $r = Get-IuResource 'jobs' $script:IuCfg.SelfJob
    $c = [pscustomobject]@{ Kind = 'jobs'; Name = $script:IuCfg.SelfJob; Index = 0 }
    $body = New-IuSwapBody -Resource $r -Index 0 -Image $Image
    if (-not (Test-IuSwapBodyImageOnly -Resource $r -Body $body -Index 0).Ok) { throw 'the self-update body is not image-only' }
    Assert-IuUpdaterIdle -Before 'the self-update write'   # 0.2.20: the same re-read before every resource write
    [void](Invoke-IuArmCall PATCH "$(Get-IuResourceUri 'jobs' $c.Name)?api-version=$($script:IuApi)" $body)
}

function Invoke-IuSelfSwap {
    <# 1.1.0 (IMAGE-JOB-SELF-SWAP-1, owner 2026-12-18 "no gaps"). THIS job onto -Image - called ONLY after every other resource of
       the sequence was swapped AND proven (Step-IuProof), or when the job lags behind its proven group (Invoke-IuSelfCatchUp).
       The same minimal template PATCH as every swap (Set-IuResourceImage: dry run, the updater re-read, read back, IU_IMAGE_DIGEST)
       with the job's OWN run limits kept. It never touches an execution: THIS execution finishes on the image it started with; the
       NEXT one runs -Image and checks itself first (Invoke-IuSelfCheck). A failure is a WARNING (invardia-iu-selfwarn) - never a
       rollback of anything, never a failed run: the rest stays done. -> 'swapped' | 'same' | 'waiting' | 'failed' #>
    param([Parameter(Mandatory)]$Row, [Parameter(Mandatory)][string]$Image, [long]$Seq = 0, $Set = $null)
    if ("$($Row.Image)" -eq $Image) { return 'same' }
    # 1.2.4: a job ALONE in its image entry has no other resource to follow later: its record also says which image it was to get and
    # how often the write failed on this set, so a later run moves it onto that same image (Invoke-IuSelfCatchUp)
    $own = Test-IuSelfOwnEntry
    $ownRec = { param($st, $add)
        $o = try { ConvertFrom-IuSelfTag "$((Read-IuState).Tags[$script:IuTag.Self])" } catch { $null }
        $n = $(if ($o -and $o.Seq -eq $Seq -and $o.State -in 'failed', 'waiting') { $o.Tries } else { 0 }) + $add
        "$($Seq)|$st|$((& $script:IuNow).ToString('o'))|||$(Get-IuSelfDigestMark (ConvertFrom-IuImageRef $Image).Digest)|$([math]::Min(9999, $n))" }
    try {
        $rl = Get-IuOwnRunLimits (Get-IuResource 'jobs' $Row.Name)
        Set-IuResourceImage -C $Row -Image $Image -Expect "$($Row.Image)" -RunLimits $rl
    } catch {
        if (Test-IuUpdaterBusy $_.Exception) {
            Write-IuLine "$($Row.Name) (this job itself) not moved yet: the product updater is mid-roll - a later run moves it"
            # 1.2.2: an older record of this set ("ok" from before a code release) is not about THIS image - it goes, so the catch-up
            # moves the job later instead of taking it for one the product put back
            # (1.2.4: alone in its entry = "waiting", with the image it was to get)
            try { Write-IuState @{ $script:IuTag.Self = $(if ($own) { & $ownRec 'waiting' 0 } else { $null }) } } catch { }
            return 'waiting'
        }
        $m = (("$($_.Exception.Message)") -split "`n")[0]
        Write-IuLine "WARNING: $($Row.Name) (this job itself) could not be moved to the new image ($m) - every other resource stays on it; tried again"
        try { Write-IuState @{ $script:IuTag.Self = $(if ($own) { & $ownRec 'failed' 1 } else { "$($Seq)|failed|$((& $script:IuNow).ToString('o'))" }); $script:IuTag.SelfWarn = (ConvertTo-IuReasonText -Text "its own image was not moved: $m" -Suffix ' - the other resources are on the new image') } } catch { }
        return 'failed'
    }
    $Row.Image = $Image
    Write-IuLine "$($Row.Name) (this job itself) swapped LAST to the new Microsoft image (read back) - its NEXT execution runs it; this execution is not cancelled and finishes on its own image"
    # PIM 2026-12-18: the record is rewritten from a LIVE read of what the job runs now (its base by diff ids, Get-IuRunningImages)
    # at once - telemetry never waits for a later read. No digest in a tag: the base's repository and Microsoft's build time.
    Write-IuState @{ $script:IuTag.Self = (Get-IuSelfRecord -Seq $Seq -State 'swapped' -Set $Set -Digest (ConvertFrom-IuImageRef $Image).Digest); $script:IuTag.SelfWarn = $null }
    'swapped'
}

function Get-IuSelfRecord {
    <# 1.1.0. invardia-iu-self "<seq>|<state>|<now>" + "|<base repo>|<Microsoft's build time of it>" from a LIVE read of this job's
       running image (Get-IuRunningImages: the base by diff ids) against -Set; a read that does not tell the base = the short form.
       1.2.3: + "|<12 hex of -Digest>", the image the job gave itself (the base fields empty when not known). #>
    param([long]$Seq, [Parameter(Mandatory)][string]$State, $Set = $null, [string]$Digest = '')
    $rec = "$($Seq)|$State|$((& $script:IuNow).ToString('o'))"; $base = ''
    if ($Set) { try {
        $e = @(Get-IuRunningImages -Set $Set | Where-Object { "$($_.component)" -eq "$($script:IuCfg.SelfJob)".ToLowerInvariant() })[0]
        if ($e -and $e.Contains('baseDigest')) {
            $c = @(@((Get-IuBaseCandidates -Set $Set).List) | Where-Object { "$($_.Digest)" -eq "$($e['baseDigest'])" })[0]
            $repo = ("$($e['baseRepo'])" -replace '^mcr\.microsoft\.com/', '')
            $built = if ($c -and $c.Created) { $c.Created.ToUniversalTime().ToString('yyyy-MM-ddTHH:mmZ', [Globalization.CultureInfo]::InvariantCulture) } else { '' }
            if ($repo -cmatch '^[a-z0-9._/-]{1,80}\z') { $base = "|$repo|$built" }
        }
    } catch { } }
    $dm = Get-IuSelfDigestMark $Digest
    if ($dm) { "$rec$(if ($base) { $base } else { '||' })|$dm" } else { "$rec$base" }
}

function Invoke-IuSelfRollback {
    <# 1.1.0 (PIM 2026-12-18: "and can roll it back"). THIS job back on the image it ran before its own swap: the rollback anchor
       <repo>:iuprev-<job> its entry's build made (a tag younger than a day, which the clean-up keeps), resolved to its DIGEST
       first and written BY DIGEST - the same minimal template PATCH, its own run limits. -> $true (put back) / $false (no anchor).
       A failed write THROWS (the caller says it; the product's updater then puts it back). #>
    param([Parameter(Mandatory)]$Resource)
    $i = Get-IuSelfContainerIndex $Resource
    $now = "$(@($Resource.properties.template.containers)[$i].image)"
    $ref = ConvertFrom-IuImageRef $now
    $login = Get-IuLoginServer
    if (-not $ref.Repo -or $ref.Login -ne $login) { return $false }
    $info = try { & $script:IuImageInfo "$login/$($ref.Repo):iuprev-$($script:IuCfg.SelfJob)" } catch { $null }
    $dg = if ($info) { "$($info.Digest)" } else { '' }
    if ($dg -cnotmatch $script:IuDigestRx -or $dg -eq "$($ref.Digest)") { return $false }
    $row = [pscustomobject]@{ Kind = 'jobs'; Name = "$($script:IuCfg.SelfJob)"; Index = $i; Image = $now }
    Set-IuResourceImage -C $row -Image "$login/$($ref.Repo)@$dg" -Expect $now -RunLimits (Get-IuOwnRunLimits $Resource)
    $true
}

function Invoke-IuSelfCatchUp {
    <# 1.1.0. THIS job lags behind its own image entry (its own swap failed, a crash between the proof and its swap, an install that
       adopted the self-swap after its group moved): every OTHER resource of its (entry, code version) runs ONE image of the install's
       registry, by digest, in the job's own repository, on a Microsoft base the signed set names NOW, while the job runs an older
       (or unknown) base - then it follows them (Invoke-IuSelfSwap). 1.2.4: ALONE in its entry it has nobody to follow: after a "failed"
       or "waiting" write of this set it is moved onto the image that set built for it (Get-IuSelfBuiltImage). Only at idle (no sequence in flight), never after its new image
       broke its self-check on this set. Best effort: never fails the run. #>
    param([Parameter(Mandatory)]$Set, [long]$Seq = 0, [hashtable]$Tags = @{})
    $s = ConvertFrom-IuSelfTag "$($Tags[$script:IuTag.Self])"
    # (1.2.4: alone in its entry, "broken" with its digest is judged below: put back, or a code release)
    if ($s -and $s.Seq -eq $Seq -and $s.State -in 'broken', 'back' -and -not ($s.State -eq 'broken' -and $s.Digest -and (Test-IuSelfOwnEntry))) { return }
    try {
        $comps = @(Get-IuComponents -IncludeSelf)
        $me = @($comps | Where-Object { Test-IuSelfRow $_ })[0]; if (-not $me) { return }
        $key = Get-IuGroupKey $me.Component $me.CodeVersion
        $sib = @($comps | Where-Object { -not (Test-IuSelfRow $_) -and (Get-IuGroupKey $_.Component $_.CodeVersion) -eq $key })
        $own = -not $sib.Count -and (Test-IuSelfOwnEntry)
        # 1.2.4: the job runs what it should after all (e.g. a code release gave it an image on the new base): a "failed"
        # (or "waiting") record goes, with the warning that belongs to it - never "broken" / "back", never another warning
        $over = { $w = @{ $script:IuTag.Self = $null }; if ("$($Tags[$script:IuTag.SelfWarn])".StartsWith('its own image was not moved', [StringComparison]::Ordinal)) { $w[$script:IuTag.SelfWarn] = $null }
            Write-IuLine "$($me.Name) (this job itself) runs the image it should for this set - its earlier failed move is over"; Write-IuState $w }
        $cache = @{}
        if ($own) {
            # 1.2.4: PUT BACK, alone: it swapped itself on this set ("swapped" / "ok" / "broken"), that image is still the one built for the code it runs
            # (a code release has another tag), and it runs another one: "back" - else it would be built, moved and put back for ever
            if ($s -and $s.State -in 'swapped', 'ok', 'broken' -and $s.Seq -eq $Seq -and $s.Digest -and (Get-IuSelfDigestMark (ConvertFrom-IuImageRef "$($me.Image)").Digest) -cne $s.Digest) {
                $t = Get-IuSelfBuiltImage -Row $me -Seq $Seq -Mark $s.Digest
                if (-not $t.Hold -and -not $t.Image) { Write-IuLine "$($me.Name) (this job itself) was re-pointed by the product (a code release) - its record is over"; Write-IuState @{ $script:IuTag.Self = $null }; return }
                $script:IuSelfHold = $true   # neither moved nor built in this run, whatever happens below
                $waited = $script:IuUpdaterWaited; $mid = Test-IuUpdaterMidRoll -Components $comps; $script:IuUpdaterWaited = $waited
                if ($t.Hold -or $mid) { Write-IuLine "$($me.Name) (this job itself) runs another image than it gave itself; whether it was put back cannot be told now ($(if ($mid) { 'the product updater is mid-roll' } else { 'the registry could not be read' })) - the next run looks again"; return }
                Write-IuLine 'this job was put back by the product after its own swap on this set - its own image is moved again only with a newer set'
                Write-IuState @{ $script:IuTag.Self = "$($Seq)|back|$((& $script:IuNow).ToString('o'))"; $script:IuTag.SelfWarn = (ConvertTo-IuReasonText 'its own new image was put back by the product - it runs the released image; moved again with the next set') }
                return
            }
            if (-not $s -or $s.State -notin 'failed', 'waiting') { return }
            $t = if ($s.Seq -eq $Seq) { Get-IuSelfBuiltImage -Row $me -Seq $Seq -Mark $s.Digest } else { [pscustomobject]@{ Image = ''; Hold = $false } }
            if ($t.Hold) { $script:IuSelfHold = $true; Write-IuLine "$($me.Name) (this job itself): the image built for it could not be read - the next run tries again"; return }
            # nothing built for it waits: on a base the set names NOW (read by its layers; not read / not known = the record stays) it is current
            if (-not $t.Image) {
                $cb = Get-IuRunningBase -Image "$($me.Image)" -Set $Set -Cache $cache
                if ($cb.Base -and @(@($Set.bases) | ForEach-Object { "$($_.digest)" }) -contains "$($cb.Base.Digest)") { & $over; return }
            }
            if ($s.Seq -ne $Seq) { return }
            if (Test-IuSelfOut -Value "$($Tags[$script:IuTag.Self])" -Seq $Seq -Own -NowUtc (& $script:IuNow)) { Write-IuLine "$($me.Name) (this job itself) could not be moved $($s.Tries) times on this set - tried again at the check after next"; return }
            if (-not $t.Image) { Write-IuLine "$($me.Name) (this job itself): the image built for it on this set is not there any more - it is planned again"; return }
            # the failed write did land after all (e.g. only its read-back failed): recorded as its own swap - the next execution checks itself
            if ($t.Image -eq "$($me.Image)") { if ("$($me.Resource.properties.provisioningState)" -eq 'Succeeded') { Write-IuState @{ $script:IuTag.Self = (Get-IuSelfRecord -Seq $Seq -State 'swapped' -Set $Set -Digest (ConvertFrom-IuImageRef $t.Image).Digest); $script:IuTag.SelfWarn = $null } }; return }
            $imgs = @($t.Image)
        } else {
            if (-not $sib.Count) { return }
            $imgs = @($sib | ForEach-Object { "$($_.Image)" } | Select-Object -Unique)
        }
        if ($imgs.Count -ne 1) { return }
        if ($imgs[0] -eq "$($me.Image)") {
            if ($s -and $s.State -eq 'failed') { & $over; return }   # 1.2.4: it runs its group's image
            # 1.2.2: the job runs its group's image again (a code release): a warning about an earlier put-back is over
            if ("$($Tags[$script:IuTag.SelfWarn])" -and $s -and $s.State -eq 'back') { Write-IuState @{ $script:IuTag.SelfWarn = $null } }
            return
        }
        $to = ConvertFrom-IuImageRef $imgs[0]; $from = ConvertFrom-IuImageRef "$($me.Image)"
        if ("$($to.Digest)" -cnotmatch $script:IuDigestRx -or -not (Test-IuImageRefPlain $imgs[0]) -or $to.Login -ne (Get-IuLoginServer) -or $to.Repo -ne $from.Repo) { return }
        $sb = Get-IuRunningBase -Image $imgs[0] -Set $Set -Cache $cache
        if ($own -and $sb.Transient) { $script:IuSelfHold = $true; return }
        if (-not $sb.Base -or @(@($Set.bases) | ForEach-Object { "$($_.digest)" }) -notcontains "$($sb.Base.Digest)") { return }
        $mb = Get-IuRunningBase -Image "$($me.Image)" -Set $Set -Cache $cache
        if ($mb.Base) {
            # (1.2.4: alone in its entry, the same base is no reason to stop: the image built for it may be the set's OS refresh)
            if ((-not $own -and $mb.Base.Digest -eq $sb.Base.Digest) -or $mb.Base.Repo -ne $sb.Base.Repo) { return }
            if ($mb.Base.Digest -ne $sb.Base.Digest -and $mb.Base.Created -and $sb.Base.Created -and $mb.Base.Created -ge $sb.Base.Created) { return }   # never older
        } elseif ($mb.Transient) { return }
        # 1.2.2 (review A): on THIS set the job already had that image (its own swap; "ok" = it even passed its self-check) and runs
        # another one now: the product put the released image back, e.g. after runs that failed later. Never onto the same image again
        if ($s -and $s.Seq -eq $Seq -and $s.State -in 'swapped', 'ok') {
            # the product's updater is mid-roll: the group is moving, the job may only be first - no verdict now
            $waited = $script:IuUpdaterWaited; $mid = Test-IuUpdaterMidRoll -Components $comps; $script:IuUpdaterWaited = $waited
            if ($mid) { return }
            # 1.2.3: "that image" is the one the record names. The group runs ANOTHER one now (a code release on the same set) = the job never
            # had it, nothing was put back: it follows. A record without a digest (1.2.2) cannot tell: judged as before, never a loop
            if (-not $s.Digest -or $s.Digest -ceq (Get-IuSelfDigestMark $to.Digest)) {
                Write-IuLine 'this job was put back by the product after its own swap on this set - its own image is moved again only with a newer set'
                Write-IuState @{ $script:IuTag.Self = "$($Seq)|back|$((& $script:IuNow).ToString('o'))"; $script:IuTag.SelfWarn = (ConvertTo-IuReasonText 'its own new image was put back by the product - it runs the released image; moved again with the next set') }
                return
            }
        }
        Write-IuLine $(if ($own) { "$($me.Name) (this job itself) was not moved on this set yet ($($s.State)) - moved now onto the image already built for it (no new build)" } else { "$($me.Name) (this job itself) runs an older Microsoft base than the other resources of $($me.Component) - it follows them" })
        $moved = Invoke-IuSelfSwap -Row $me -Image $imgs[0] -Seq $Seq -Set $Set
        if ($own -and $moved -ne 'swapped') { $script:IuSelfHold = $true }   # 1.2.4: its built image waits for the next try - never a new build in this run
    } catch { if (Test-IuSelfOwnEntry) { $script:IuSelfHold = $true }; Write-IuLine "WARNING: whether this job itself lags behind could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run reads it again" }
}

function Get-IuSelfGroupDigest {
    <# 1.2.2. The digest the OTHER resources of this job's (entry, code version) run - when they all run one image by digest; ''
       = not known (no other resource, several images, no digest): then the self-check judges as before. $null = no answer now (a
       failed read, or the product's updater is mid-roll and the group is moving): the self-check gives no verdict this run. #>
    $keepM = $script:IuMistagged; $keepP = $script:IuPatternTaken   # the run's own reads of the map stay as they are
    try {
        $comps = @(Get-IuComponents -IncludeSelf)
        $u = "$($script:IuCfg.Map.updaterComponent)"; $waited = $script:IuUpdaterWaited
        $mid = $u -and (Test-IuUpdaterMidRoll -Components $comps); $script:IuUpdaterWaited = $waited   # the run's own wait record stays its own
        if ($mid) { return $null }
        $me = @($comps | Where-Object { Test-IuSelfRow $_ })[0]; if (-not $me) { return '' }
        $key = Get-IuGroupKey $me.Component $me.CodeVersion
        $imgs = @($comps | Where-Object { -not (Test-IuSelfRow $_) -and (Get-IuGroupKey $_.Component $_.CodeVersion) -eq $key } | ForEach-Object { "$($_.Image)" } | Select-Object -Unique)
        if ($imgs.Count -ne 1) { return '' }
        $d = "$((ConvertFrom-IuImageRef $imgs[0]).Digest)"
        if ($d -cmatch $script:IuDigestRx) { $d } else { '' }
    } catch { $null } finally { $script:IuMistagged = $keepM; $script:IuPatternTaken = $keepP }
}

function Invoke-IuSelfCheck {
    <# 1.1.0. THE FIRST THING a run does after its own job was swapped (invardia-iu-self swapped / broken): is THIS execution on
       the image the job gave itself (IU_IMAGE_DIGEST of this execution = the digest the job's template runs AND names in its own
       IU_IMAGE_DIGEST)? Then Test-IuSelfFiles: ok = "<seq>|ok"; not ok = "<seq>|broken", the run does NOTHING else (exit 5,
       imageUpdateError) - the product's updater, which pins the released image, puts the job back. The template no longer the
       job's own write (put back / re-pointed) = "<seq>|back" after a broken one, else the record is cleared. An execution that
       started before the swap (the template is still the job's own write, this execution is not on it) = no verdict yet.
       -> $null (go on) or the run's result. #>
    param([Parameter(Mandatory)]$State)
    $s = ConvertFrom-IuSelfTag "$($State.Tags[$script:IuTag.Self])"
    $mine = "$(& $script:IuSelfDigest)".Trim()
    # 1.2.4: a "failed" write that landed all the same: this execution runs the very image that record names = it checks itself too
    $landed = $s -and $s.State -eq 'failed' -and $s.Digest -and (Get-IuSelfDigestMark $mine) -ceq $s.Digest
    if (-not $s -or ($s.State -notin 'swapped', 'broken' -and -not $landed)) { return $null }
    $now = (& $script:IuNow).ToString('o')
    $own = Test-IuSelfOwnEntry
    $ours = @(foreach ($c in @($State.Resource.properties.template.containers | Where-Object { $_ })) {
            $d = (ConvertFrom-IuImageRef "$($c.image)").Digest
            $e = @($c.env | Where-Object { $_ -and "$($_.name)" -ceq $script:IuDigestEnv })
            if ($d -and $e.Count -eq 1 -and "$($e[0].value)" -ceq $d) { $d } })
    # 1.2.4: ALONE in its entry there is no group to compare with: the record's digest says whether the job still runs its own write. Another
    # image (also after "broken") = Invoke-IuSelfCatchUp tells a put-back from a code release, in this same run
    if ($own -and $s.Digest -and (Get-IuSelfDigestMark (ConvertFrom-IuImageRef "$(@($State.Resource.properties.template.containers)[(Get-IuSelfContainerIndex $State.Resource)].image)").Digest) -cne $s.Digest) {
        Write-IuLine 'this job runs another image than it gave itself - put back or a code release, judged next'; return $null
    }
    if (-not $ours.Count) {
        if ($s.State -eq 'broken') { Write-IuLine 'this job was put back after its new image failed its self-check - its own image is moved again only with a newer set'; Write-IuState @{ $script:IuTag.Self = "$($s.Seq)|back|$now"; $script:IuTag.SelfWarn = (ConvertTo-IuReasonText 'its own new image failed its self-check and was put back - moved again with the next set') } }
        elseif ($null -eq ($grp = Get-IuSelfGroupDigest)) { Write-IuLine 'this job runs another image than it gave itself, and what the rest of its group runs cannot be told now - the next run looks again' }
        elseif ($grp -and $grp -cne "$((ConvertFrom-IuImageRef "$(@($State.Resource.properties.template.containers)[(Get-IuSelfContainerIndex $State.Resource)].image)").Digest)") {
            # 1.2.2: still "swapped" (its new image never got to check itself) while the other resources of its group run ANOTHER image
            # by digest: the product put the released image back - clearing the record would let the catch-up move it onto the same one
            Write-IuLine 'this job was put back by the product before its new image checked itself - its own image is moved again only with a newer set'
            Write-IuState @{ $script:IuTag.Self = "$($s.Seq)|back|$now"; $script:IuTag.SelfWarn = (ConvertTo-IuReasonText 'its own new image was put back by the product before it checked itself - moved again with the next set') }
        }
        else { Write-IuLine 'this job no longer runs the image it gave itself (re-pointed by the product) - nothing to check'; Write-IuState @{ $script:IuTag.Self = $null } }
        return $null
    }
    if (-not $mine -or $ours -notcontains $mine) { Write-IuLine 'this execution started before the job moved its own image - the next one checks itself'; return $null }
    $chk = Test-IuSelfFiles -Dir $script:IuSelfDir
    if ($chk.Ok) {
        # 1.2.2: a product's updater that puts the RELEASED image back writes IU_IMAGE_DIGEST with it, so it looks
        # like the job's own write. The job's own swap always gives it the image its group runs: another one = it was put back
        $grp = Get-IuSelfGroupDigest
        if ($null -eq $grp) { Write-IuLine 'this job passed its self-check, but what the rest of its group runs cannot be told now - the next run records it'; return $null }
        if ($grp -and $grp -cne $mine) {
            Write-IuLine 'this job does not run the image it gave itself but one put on by the product (with its digest) - its own image is moved again only with a newer set'
            Write-IuState @{ $script:IuTag.Self = "$($s.Seq)|back|$now"; $script:IuTag.SelfWarn = (ConvertTo-IuReasonText 'its own new image was put back by the product - it runs the released image; moved again with the next set') }
            return $null
        }
        Write-IuLine 'this job runs the new image it gave itself and passed its self-check'
        # 1.2.3: the digest stays in the record: this execution's own when its group runs it too, else the one of the job's own swap
        # (not compared with the group = it may be an image the product put on)
        $dm = if ($grp -and $grp -ceq $mine) { Get-IuSelfDigestMark $mine } else { $s.Digest }
        $w = @{ $script:IuTag.Self = "$($s.Seq)|ok|$now$(if ($dm) { "|||$dm" })"; $script:IuTag.SelfWarn = $null }
        if ($s.State -eq 'broken') { $w[$script:IuTag.Error] = $null }   # its own earlier "failed its self-check" goes
        Write-IuState $w
        return $null
    }
    $m = "this job's own new image failed its self-check ($($chk.Why))"
    # (PIM 2026-12-18) the job ROLLS ITSELF BACK first: its anchor iuprev-<job>, by digest (Invoke-IuSelfRollback); no anchor or a
    # failed write = the product's updater, which pins the released image, puts it back. Either way this run does nothing else.
    $back = try { Invoke-IuSelfRollback -Resource $State.Resource } catch { Write-IuLine "this job could not put itself back ($((("$($_.Exception.Message)") -split "`n")[0]))"; $false }
    if ($back) {
        Write-IuLine "FAILED: $m - it put itself back on the image it ran before (by digest, read back); nothing else done"
        Write-IuState @{ $script:IuTag.Self = "$($s.Seq)|back|$now"; $script:IuTag.SelfWarn = (ConvertTo-IuReasonText 'its own new image failed its self-check - it put itself back on its previous image; moved again with the next set'); $script:IuTag.Error = (ConvertTo-IuReasonText -Text $m -Suffix ' - put back on its previous image') }
        return [pscustomobject]@{ Exit = 5; Result = 'failed' }
    }
    Write-IuLine "FAILED: $m - nothing done; the product's updater puts the job back on its released image"
    Write-IuState @{ $script:IuTag.Self = "$($s.Seq)|broken|$now$(if ($own -and $s.Digest) { "|||$($s.Digest)" })"; $script:IuTag.Error = (ConvertTo-IuReasonText -Text $m -Suffix ' - the product updater puts it back') }
    [pscustomobject]@{ Exit = 5; Result = 'failed' }
}

function Get-IuGroupFingerprint {
    <# PURE. A short fingerprint of what a group's resources run (name=image, sorted) - to see, before the first swap, that
       nothing was redeployed since the anchors were made. 12 hex, not an image digest. #>
    param([AllowEmptyCollection()][object[]]$Resources = @())
    # 1.1.0: this job's own entry is not part of it (it is swapped after the proof, never in the sequence's swap)
    $s = (@($Resources | Where-Object { -not (Test-IuSelfRow $_) } | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Image)" }) -join "`n")
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($s))).Substring(0, 12).ToLowerInvariant()
}

function Get-IuBuildRun {
    <# A recorded ACR run -> @{ Status; Digest; Repo }. A run that cannot be read THROWS (the next run reads it again). #>
    param([Parameter(Mandatory)][string]$RunId)
    if ($RunId -cnotmatch '^[A-Za-z0-9-]{1,64}\z') { throw 'a recorded run id is malformed' }
    $r = Invoke-IuArmCall GET "https://management.azure.com$(Get-IuRegistryId)/runs/$($RunId)?api-version=$($script:IuAcrTasksApi)"
    $p = if ($r.PSObject.Properties['properties']) { $r.properties } else { $r }
    $all = @($p.outputImages | Where-Object { $_ })
    $o = $all[0]
    [pscustomobject]@{ Status = "$($p.status)"; Digest = "$($o.digest)"; Repo = "$($o.repository)"
        Outputs = @($all | ForEach-Object { [pscustomobject]@{ Repo = "$($_.repository)"; Tag = "$($_.tag)"; Digest = "$($_.digest)"; Login = "$($_.registry)".ToLowerInvariant() } }) }
}

function Test-IuPullError {
    <# PURE (round 3, F4). Does an ACR run's LOG show that pulling a base image failed on the registry / network side (429 /
       toomanyrequests, a 5xx, a timeout, a reset, DNS)? Then a "Failed" build is TEMPORARY. Only when the log also names a
       pull / manifest / registry step - a compile error, a failing RUN step or "pull access denied" / "not found" (a wrong
       image) stay PERMANENT. An empty / unread log = no (permanent, as before). #>
    param([AllowEmptyString()][string]$Log)
    if (-not "$Log".Trim()) { return $false }
    $pull = '(?i)(pull|pulling|manifest|registry|mcr\.microsoft\.com|\bFROM\b|resolve source metadata)'
    $platform = '(?i)(toomanyrequests|too many requests|\b429\b|\b50[0234]\b|internal server error|bad gateway|service unavailable|gateway time-?out|tls handshake timeout|i/o timeout|context deadline exceeded|connection reset by peer|connection refused|no such host|temporary failure in name resolution|unexpected eof|net/http: request canceled)'
    $all = @("$Log" -split "`r?`n")
    # round 4 (hardening): ONLY the failing step's lines - from the last "Step n/m :" header on - or, in a log without step
    # headers, only the FROM / pull lines; never a line anywhere in the whole log
    $last = -1; for ($i = 0; $i -lt $all.Count; $i++) { if ($all[$i] -match '^\s*Step \d+/\d+ :') { $last = $i } }
    $cand = if ($last -ge 0) { @($all[$last..($all.Count - 1)]) } else { @($all | Where-Object { $_ -match '(?i)\bFROM\b|\bpull(ing|ed)?\b|resolve source metadata' }) }
    [bool]@($cand | Where-Object { $_ -match $platform -and $_ -match $pull }).Count
}

function Test-IuBuildNetError {
    <# PURE (1.2.5). Does the FAILING step of an ACR run's log show that a download inside the build failed on the network or the other
       side (apt, NuGet, npm / pip, curl: DNS, TLS, a reset, a timeout, 429 / 5xx)? Then the build is TEMPORARY. Only in the words those
       tools use for it - a bare "503" or a compile error is not it. An empty / unread log = no. #>
    param([AllowEmptyString()][string]$Log)
    if (-not "$Log".Trim()) { return $false }
    $all = @("$Log" -split "`r?`n"); $last = -1; for ($i = 0; $i -lt $all.Count; $i++) { if ($all[$i] -match '^\s*Step \d+/\d+ :') { $last = $i } }
    if ($last -lt 0) { return $false }
    $rx = '(?i)(temporary failure (resolving|in name resolution)|could not resolve (host|''|")|name or service not known|no such host|network is unreachable|could not connect to|unable to connect to|connection (timed out|reset by peer|refused)|i/o timeout|tls handshake timeout|ssl connection could not be established|gnutls_handshake|hash sum mismatch|failed to fetch .*(\b429\b|\b50[0234]\b|timed out|timeout)|\bNU1301\b|unable to load the service index|response status code does not indicate success: (429|50[0234])|the http request to .* has timed out|requested url returned error: (429|50[0234])|\b(ETIMEDOUT|ECONNRESET|EAI_AGAIN)\b|toomanyrequests|too many requests)'
    [bool]@($all[$last..($all.Count - 1)] | Where-Object { $_ -match $rx }).Count
}

function Get-IuFailedStep {
    <# PURE (1.2.5). The failing step of an ACR run's log ("Step 5/9 : RUN dotnet publish ..."), at most 80 characters; '' = not told. #>
    param([AllowEmptyString()][string]$Log)
    $s = @("$Log" -split "`r?`n" | Where-Object { $_ -match '^\s*Step \d+/\d+ :' } | Select-Object -Last 1)
    if (-not $s.Count) { return '' }
    $t = (Hide-IuRegistry $s[0]).Trim(); if ($t.Length -gt 80) { $t.Substring(0, 79) + '~' } else { $t }
}

function Get-IuBuildLog {
    <# The log of ONE ACR run (round 3, F4): listLogSasUrl (ARM POST) -> a read-only SAS link to the log blob, then ONE anonymous
       GET of it - only an https link on *.blob.core.windows.net, no token, no key ever sent there. STREAMED (Read-IuTail): only the last 256 KB are ever held.
       Any failure -> '' (the build is then judged as before). Right: Microsoft.ContainerRegistry/registries/runs/listLogSasUrl/action. #>
    param([Parameter(Mandatory)][string]$RunId)
    try {
        if ($RunId -cnotmatch '^[A-Za-z0-9-]{1,64}\z') { return '' }
        $r = Invoke-IuArmCall POST "https://management.azure.com$(Get-IuRegistryId)/runs/$RunId/listLogSasUrl?api-version=$($script:IuAcrTasksApi)" $null
        $link = "$($r.logLink)"
        if ($link -cnotmatch '^https://[a-z0-9]{3,24}\.blob\.core\.windows\.net/') { return '' }
        $t = "$(& $script:IuBuildLogHttp $link)"
        if ($t.Length -gt 262144) { $t = $t.Substring($t.Length - 262144) }
        $t
    } catch { '' }
}

function Read-IuTail {
    <# ONE anonymous GET of -Url (no header, no token, redirects off) STREAMED: only the LAST -MaxBytes are ever held (a
       sliding window; round 4 - the log is never loaded whole) -> that text (UTF-8), '' on any failure / non-2xx. At most
       -MaxRead bytes are read at all, then the read stops. Never throws. #>
    param([Parameter(Mandatory)][string]$Url, [int]$MaxBytes = 262144, [long]$MaxRead = 512MB, [int]$TimeoutSec = 60)
    $h = [System.Net.Http.SocketsHttpHandler]::new(); $h.AllowAutoRedirect = $false; $h.UseCookies = $false
    $cl = [System.Net.Http.HttpClient]::new($h, $true); $cl.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)
    $rs = $null; $s = $null
    try {
        $rs = $cl.GetAsync($Url, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        if (-not $rs.IsSuccessStatusCode) { return '' }
        $s = $rs.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
        $win = [byte[]]::new($MaxBytes); $len = 0; $buf = [byte[]]::new(65536); $read = 0L
        while (($n = $s.Read($buf, 0, $buf.Length)) -gt 0) {
            $read += $n; if ($read -gt $MaxRead) { break }
            if ($n -ge $MaxBytes) { [Array]::Copy($buf, $n - $MaxBytes, $win, 0, $MaxBytes); $len = $MaxBytes; continue }
            $over = $len + $n - $MaxBytes
            if ($over -gt 0) { [Array]::Copy($win, $over, $win, 0, $len - $over); $len -= $over }
            [Array]::Copy($buf, 0, $win, $len, $n); $len += $n
        }
        [Text.Encoding]::UTF8.GetString($win, 0, $len)
    } catch { '' } finally { if ($s) { $s.Dispose() }; if ($rs) { $rs.Dispose() }; $cl.Dispose() }
}

function Get-IuAnchorImages {
    <# THE ROLLBACK TARGETS, BY DIGEST (never the mutable :iuprev tag): resource name -> login/repo@digest, read from the
       recorded anchor ACR runs' own output (immutable run records; a digest never goes into a tag). Only Succeeded anchor runs
       count. A run that cannot be read THROWS (nothing is decided on a partial read). #>
    param([Parameter(Mandatory)]$State)
    $h = @{}; $login = Get-IuLoginServer
    foreach ($r in @($State.Runs | Where-Object Kind -eq 'anchor')) {
        $b = Get-IuBuildRun $r.RunId
        if ($b.Status -ne 'Succeeded') { continue }
        foreach ($o in @($b.Outputs)) {
            if ($o.Login -and $o.Login -ne $login) { continue }
            if ($o.Digest -cnotmatch $script:IuDigestRx -or $o.Repo -notmatch '^[a-z0-9][a-z0-9._/-]{0,200}$') { continue }
            $m = [regex]::Match("$($o.Tag)", '^iuprev-([A-Za-z0-9._-]{1,120})$'); if (-not $m.Success) { continue }
            $h[$m.Groups[1].Value] = "$login/$($o.Repo)@$($o.Digest)"
        }
    }
    $h
}

function Invoke-IuAgain {
    <# 1.2.5. ONE read of Invardia (-Call -> @{ Status }) asked again inside the run when it answers 429 / 5xx or the network fails: after
       10 s, then 30 s, and never once a minute has passed since the first try. The last answer (or exception) is the caller's. #>
    param([Parameter(Mandatory)][scriptblock]$Call, [Parameter(Mandatory)][string]$What)
    # (-Call reads its caller's variables through THIS scope: every name here starts with "again", so none can hide one of the caller's)
    $againFrom = & $script:IuNow
    for ($againN = 0; ; $againN++) {
        $againR = $null; $againErr = $null
        try { $againR = & $Call } catch { $againErr = $_; if (-not (Test-IuTransientError $_.Exception)) { throw } }
        if (-not $againErr -and [int]$againR.Status -ne 429 -and [int]$againR.Status -lt 500) { return $againR }
        if ($againN -ge $script:IuAgainWaits.Count -or ((& $script:IuNow) - $againFrom).TotalSeconds + $script:IuAgainWaits[$againN] -ge 60) { if ($againErr) { throw $againErr }; return $againR }
        Write-IuLine "$What $(if ($againErr) { 'could not be reached' } else { "answered HTTP $([int]$againR.Status)" }) - asked again in $($script:IuAgainWaits[$againN]) s"
        & $script:IuSleep $script:IuAgainWaits[$againN]
    }
}
function Get-IuBaseSet {
    <# The signed set: GET /api/updates/<product>/base-set?channel&stage with the install key (the manifest / head path).
       -> @{ Ok; Set; Why; Auth; None }. 401 (bad key) / 403 (ring, installKeyBound) = Auth: LOUD. 204 = None: nothing signed
       yet, quiet. #>
    $c = $script:IuCfg
    $k = Get-IuInstallKey
    if (-not $k.Ok) { return [pscustomobject]@{ Ok = $false; Auth = $true; None = $false; Why = $k.Why } }
    $r = Invoke-IuAgain -What 'the base set read' -Call { & $script:IuInvardia GET "/api/updates/$($c.Product)/base-set?channel=$($c.Channel)&stage=$($c.Stage)" $null $k.Key }
    if ([int]$r.Status -in 401, 403) {
        $err = "$(if ($r.Body -and $r.Body.PSObject.Properties['error']) { $r.Body.error })" -replace '[^A-Za-z0-9 -]', ''
        return [pscustomobject]@{ Ok = $false; Auth = $true; None = $false; Why = "Invardia refused the base set (HTTP $($r.Status)$(if ($err) { " $err" }))" } }
    if ([int]$r.Status -eq 204) { return [pscustomobject]@{ Ok = $false; Auth = $false; None = $true; Why = 'Invardia has signed no base set for this ring yet' } }
    if ([int]$r.Status -ne 200) { return [pscustomobject]@{ Ok = $false; Auth = $false; None = $false; Why = "the base set answered HTTP $($r.Status)" } }
    # a bad signature, a wrong keyId, a stale or malformed set = Refused: LOUD (exit 3 + the heartbeat error), never 'waiting'
    $set = try { & $script:IuVerifySet $r.Body } catch { return [pscustomobject]@{ Ok = $false; Auth = $false; Refused = $true; Why = "the base set is refused: $((("$($_.Exception.Message)") -split "`n")[0])" } }
    $t = Test-IuBaseSet -Set $set -Product $c.Product -Channel $c.Channel -Stage $c.Stage -NowUtc (& $script:IuNow)
    if (-not $t.Ok) { return [pscustomobject]@{ Ok = $false; Auth = $false; Refused = $true; Why = "the base set is refused: $($t.Why)" } }
    $script:IuRunSet = $set   # 1.2.0: the base of each image in the job's own report
    $rt = Read-IuRetry -Answer $r.Body -Seq ([long]$set.sequence)   # 1.2.5: it only clears the failed marks of this set
    if ($rt.Why) { Write-IuLine "Invardia's retry is ignored: $($rt.Why)" }
    [pscustomobject]@{ Ok = $true; Auth = $false; Refused = $false; Set = $set; Why = ''; Retry = $rt.Number }
}

function Test-IuInstallKeyBinding {
    <# PURE over the job's own definition (an ARM GET: names + keyVaultUrl, never a value). IU_INSTALL_KEY must be bound to
       a secretRef whose secret is a Key Vault REFERENCE (keyVaultUrl = an Azure Key Vault secret URI). -> @{ Ok; Why } #>
    param([Parameter(Mandatory)]$Job)
    $envs = @(foreach ($ct in @($Job.properties.template.containers | Where-Object { $_ })) { @($ct.env | Where-Object { $_ -and "$($_.name)" -eq 'IU_INSTALL_KEY' }) })
    if ($envs.Count -ne 1) { return [pscustomobject]@{ Ok = $false; Why = 'it is not set exactly once in the job definition' } }
    $ref = "$($envs[0].secretRef)"
    if (-not $ref) { return [pscustomobject]@{ Ok = $false; Why = 'it is a plain value, not a secretRef' } }
    $sec = @($Job.properties.configuration.secrets | Where-Object { $_ -and "$($_.name)" -eq $ref })
    if ($sec.Count -ne 1) { return [pscustomobject]@{ Ok = $false; Why = 'its secretRef names no secret of the job' } }
    $kv = if ($sec[0].PSObject.Properties['keyVaultUrl']) { "$($sec[0].keyVaultUrl)" } elseif ($sec[0] -is [System.Collections.IDictionary]) { "$($sec[0]['keyVaultUrl'])" } else { '' }
    if ($kv -notmatch $script:IuKvSecretRx) { return [pscustomobject]@{ Ok = $false; Why = 'its secret is not a Key Vault reference' } }
    [pscustomobject]@{ Ok = $true; Why = '' }
}

function Get-IuInstallKey {
    <# The install key Invardia's calls carry: the environment variable IU_INSTALL_KEY (bound by the product to a Container Apps
       secretRef of its existing secret) WINS; else the Key Vault secret URI IU_INSTALL_KEY_SECRET; neither = Ok false (the
       caller fails LOUD). -> @{ Ok; Key; Source; Why } - the key itself never goes into a line, a tag or an error. #>
    $c = $script:IuCfg
    if ("$($c.InstallKey)") {
        # ONLY through a Key Vault REFERENCE: the job's own definition must bind IU_INSTALL_KEY to a secretRef whose secret is a
        # keyVaultUrl (a plain-value job secret, or a plain env value, is refused - the key is never stored on the job)
        $b = try { Test-IuInstallKeyBinding -Job (Get-IuResource 'jobs' $c.SelfJob) } catch { [pscustomobject]@{ Ok = $false; Why = 'the job''s own definition could not be read' } }
        if (-not $b.Ok) { return [pscustomobject]@{ Ok = $false; Key = ''; Source = 'env'; Why = "IU_INSTALL_KEY refused: $($b.Why)" } }
        return [pscustomobject]@{ Ok = $true; Key = "$($c.InstallKey)"; Source = 'env'; Why = '' }
    }
    if ("$($c.InstallKeySecret)") {
        # ONLY an Azure Key Vault secret URI: a vault token is never sent to any other host (the URI itself is never logged)
        if ("$($c.InstallKeySecret)" -notmatch $script:IuKvSecretRx) { return [pscustomobject]@{ Ok = $false; Key = ''; Source = 'keyvault'; Why = 'IU_INSTALL_KEY_SECRET is not an Azure Key Vault secret URI (https://VAULT.vault.azure.net/secrets/NAME)' } }
        $v = try { & $script:IuKeyVaultGet "$($c.InstallKeySecret)" } catch { return [pscustomobject]@{ Ok = $false; Key = ''; Source = 'keyvault'; Why = 'the install key could not be read from Key Vault' } }
        if ("$v") { return [pscustomobject]@{ Ok = $true; Key = "$v"; Source = 'keyvault'; Why = '' } }
        return [pscustomobject]@{ Ok = $false; Key = ''; Source = 'keyvault'; Why = 'the install key in Key Vault is empty' }
    }
    [pscustomobject]@{ Ok = $false; Key = ''; Source = ''; Why = 'no install key: neither IU_INSTALL_KEY nor IU_INSTALL_KEY_SECRET is set' }
}

function Save-IuArchive {
    <# THE DEFAULT ARCHIVE STEP: GET /api/updates/<product>/<kind>/<version>/archive with X-Invardia-Install-Key - Pro (kind
       code): Invardia checks the licence on its side, the job never holds one; Community (kind community): the public zip,
       checked by Invardia against its registered SHA-256. 401 / 403 = an AUTH exception (the run fails LOUD: exit 2 + the
       heartbeat error); 429 = wait Retry-After (at most 60 s, 3 tries), then the next run; the answer's x-content-sha256 must
       be the file's (the caller checks it against the signed set too). #>
    param([Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][string]$OutFile)
    $k = Get-IuInstallKey
    if (-not $k.Ok) { $e = [Exception]::new($k.Why); $e.Data['Auth'] = $true; throw $e }
    $kind = if ($script:IuCfg.Channel -eq 'community') { 'community' } else { 'code' }
    $uri = "$($script:IuCfg.InvardiaUrl)/api/updates/$($script:IuCfg.Product)/$kind/$([uri]::EscapeDataString($Version))/archive"
    for ($try = 1; ; $try++) {
        # 1.2.5: a 5xx or a network failure is asked again inside the run; a 429 keeps its own wait below (Retry-After)
        $r = Invoke-IuAgain -What 'the archive download' -Call { $a = & $script:IuArchiveHttp $uri @{ 'X-Invardia-Install-Key' = $k.Key } $OutFile; if ([int]$a.Status -eq 429) { @{ Status = 399; Real = $a } } else { $a } }
        if ([int]$r.Status -eq 399) { $r = $r.Real }
        $st = [int]$r.Status
        $h = { param($n) if ($r.Headers) { $v = $r.Headers[$n]; if ($null -eq $v) { foreach ($x in @($r.Headers.Keys)) { if ("$x" -ieq $n) { $v = $r.Headers[$x] } } }; "$(@($v)[0])".Trim() } else { '' } }
        if ($st -eq 200) {
            $want = (& $h 'x-content-sha256').ToLowerInvariant()
            $got = (Get-FileHash -LiteralPath $OutFile -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($want -and $want -ne $got) { throw 'the downloaded archive does not match the SHA-256 Invardia sent with it - nothing built' }
            return
        }
        if ($st -in 401, 403) { $e = [Exception]::new("Invardia refused the archive download (HTTP $st)"); $e.Data['Auth'] = $true; throw $e }
        if ($st -eq 429 -and $try -lt 3) {
            $ra = & $h 'Retry-After'; $sec = 0
            if (-not [int]::TryParse($ra, [ref]$sec)) { $d = ConvertTo-IuUtc $ra; $sec = if ($d) { [int][math]::Ceiling(($d - (& $script:IuNow)).TotalSeconds) } else { 30 } }
            $sec = [math]::Max(1, [math]::Min(60, $sec))
            Write-IuLine "the archive download is rate-limited - waiting $sec s"
            & $script:IuSleep $sec
            continue
        }
        if ($st -eq 429) { throw 'the archive download is still rate-limited - the next run tries again' }
        throw "the archive download answered HTTP $st"
    }
}

function Get-IuVendorPart {
    <# VENDOR-ONLY-PART-1 (0.2.16, SHARED-IU-VENDOR-PART-1): the signed VENDOR part of the code -Version, so an image this job
       rebuilds keeps the vendor/ folder Invardia hands its own installs. POST /api/updates/<product>/vendor {version} with the
       install key. -> @{ State = 'none' } = 404: Invardia serves no vendor part to this install (every customer install, and a
       version without one) - the image is built exactly as before; @{ State = 'ok'; Path; Files } = VERIFIED: the signed
       manifest (ConvertFrom-IuVendorEnvelope: the baked key), the zip's SHA-256 and size against it, every entry a plain path.
       Anything else THROWS - nothing is built or swapped for that code:
         401 / 403              AUTH (exit 2 + the heartbeat error), as the archive download;
         503 (notSignedYet ...) TRANSIENT - "retry", the next run (15 min) asks again;
         404 that is not the route's own { "error": "notFound" }, any other answer, a failed download: TRANSIENT;
         422, a signed size above $script:IuVendorMaxBytes: PERMANENT;
         served but does not verify / cannot be read: PERMANENT (exit 3, that (set, code) not tried again; a stored version is
         immutable, so asking again cannot change it).
       A Community install is never served one: not asked. #>
    param([Parameter(Mandatory)][string]$Version)
    $c = $script:IuCfg
    $none = [pscustomobject]@{ State = 'none'; Path = ''; Files = 0 }
    if ($c.Channel -eq 'community') { return $none }
    $k = Get-IuInstallKey
    if (-not $k.Ok) { $e = [Exception]::new($k.Why); $e.Data['Auth'] = $true; throw $e }
    $r = & $script:IuInvardia POST "/api/updates/$($c.Product)/vendor" @{ version = $Version } $k.Key
    $st = [int]$r.Status
    # 404 = none ONLY as the route's own answer { "error": "notFound" }; any other 404 (a front without the route) = retry
    if ($st -eq 404) { if (Test-IuNotFoundAnswer $r.Body) { return $none }; throw 'the vendor part request answered HTTP 404 without Invardia''s answer - nothing built; the next run asks again' }
    if ($st -in 401, 403) { $e = [Exception]::new("Invardia refused the vendor part request (HTTP $st)"); $e.Data['Auth'] = $true; throw $e }
    if ($st -eq 422) { Stop-IuPermanent "Invardia refused the vendor part request of $Version (HTTP 422) - nothing built, nothing swapped" $Version }
    if ($st -eq 503) {
        $err = "$(if ($r.Body -and $r.Body.PSObject.Properties['error']) { $r.Body.error })" -replace '[^A-Za-z0-9 -]', ''
        if ($err -eq 'notSignedYet') { throw "the vendor part of $Version is not signed yet (HTTP 503 notSignedYet) - nothing built; the next run asks again" }
        throw "the vendor part request answered HTTP 503$(if ($err) { " $err" }) - nothing built; the next run asks again"
    }
    if ($st -ne 200) { throw "the vendor part request answered HTTP $st - nothing built" }
    $v = try { ConvertFrom-IuVendorEnvelope -Envelope $r.Body -Product $c.Product -Version $Version -InvardiaUrl $c.InvardiaUrl } catch { Stop-IuPermanent "the vendor part of $Version is refused ($((("$($_.Exception.Message)") -split "`n")[0])) - nothing built, nothing swapped" $Version }
    if ($v.Size -gt $script:IuVendorMaxBytes) { Stop-IuPermanent "the vendor part of $Version is larger than $($script:IuVendorMaxBytes) bytes - nothing built, nothing swapped" $Version }
    $f = Join-Path ([IO.Path]::GetTempPath()) "iu-$([guid]::NewGuid().ToString('N').Substring(0, 8))-vendor-$Version.zip"
    $script:IuVendorFiles.Add($f)   # deleted when the run ends (Invoke-IuRun), whatever happens
    # the 15-minute download link carries its own token: no install key on it, no redirect followed, at most the signed size read
    $d = try { & $script:IuVendorHttp $v.DownloadUrl $f $v.Size } catch { throw "the vendor part download failed ($((("$($_.Exception.Message)") -split "`n")[0] -replace '\?t=\S+', '?t=***')) - nothing built" }
    $ds = [int]$d.Status
    if ($ds -ne 200) { throw "the vendor part download answered HTTP $ds - nothing built" }
    if (-not (Test-Path -LiteralPath $f)) { Stop-IuPermanent "the vendor part of $Version cannot be read (no file arrived) - nothing built, nothing swapped" $Version }
    $got = (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant()
    $len = (Get-Item -LiteralPath $f).Length
    if ($got -ne $v.Sha256 -or $len -ne $v.Size) { Stop-IuPermanent "the vendor part of $Version does not match the SHA-256 and size its signed manifest names - nothing built, nothing swapped" $Version }
    $p = Get-IuVendorZipProblem -Path $f
    if ($p) { Stop-IuPermanent "the vendor part of $Version cannot be read ($p) - nothing built, nothing swapped" $Version }
    $n = try { @(Read-IuVendorEntries -Path $f).Count } catch { Stop-IuPermanent "the vendor part of $Version cannot be read ($((("$($_.Exception.Message)") -split "`n")[0])) - nothing built, nothing swapped" $Version }
    [pscustomobject]@{ State = 'ok'; Path = $f; Files = $n; Sha256 = $v.Sha256; Size = $v.Size }
}

function Hide-IuRegistry {
    <# PURE over the job's own settings (1.2.5). A text without the install's registry: its host (any *.azurecr.io / .cn / .us) and its name. #>
    param([AllowEmptyString()][string]$Text)
    $t = "$Text" -replace '(?i)\b[a-z0-9]{5,50}(\.[a-z0-9-]+)*\.azurecr\.(io|cn|us)\b', 'the registry'
    $n = "$($script:IuCfg.Registry)"; if ($n.Length -ge 5) { $t = $t -replace "(?i)\b$([regex]::Escape($n))\b", 'the registry' }
    $t
}
function Format-IuHbText {
    <# PURE. A heartbeat text field as Invardia accepts it: no control character / newline, no markup (< >), at most 200 chars; 1.2.5: never the
       install's registry (Hide-IuRegistry). #>
    param([AllowEmptyString()][string]$Text)
    $t = ((Hide-IuRegistry $Text) -replace '[\u0000-\u001f\u007f]+', ' ' -replace '[<>]', '' -replace '\s{2,}', ' ').Trim()
    if ($t.Length -gt 200) { $t = $t.Substring(0, 199) + '~' }
    $t
}

function Assert-IuUpdaterIdle {
    <# 0.2.20 (EPS internal 2026-12-14: the shared job and the product's updater wrote the same resources): READS the product
       updater's resources (the map's updaterComponent, by name) AGAIN - never a cached tag - and THROWS an exception marked
       Data['UpdaterBusy'] when its phase marker (invardia-updater-phase) says anything but idle / done / empty. Called right
       before EVERY resource write (swap, rollback, self-move); the run then writes nothing more and ends "waiting" (exit 0,
       never a failure, never a rollback write) - the next run goes on from the recorded phase. No updater in the map = nothing. #>
    param([string]$Before = 'a write')
    $u = "$($script:IuCfg.Map.updaterComponent)"; if (-not $u) { return }
    $e = @(@($script:IuCfg.Map.components) | Where-Object { "$($_.component)" -eq $u })[0]; if (-not $e) { return }
    foreach ($rs in @($e.resources | Where-Object { -not ($_ -is [System.Collections.IDictionary] -and $_.Contains('namePattern')) })) {   # the NAMED ones (round 5 fit F1)
        $r = try { Get-IuResource (Get-IuKind "$($rs.kind)") "$($rs.name)" } catch { if ($_.Exception.Data['Status'] -eq 404) { continue }; throw }
        $ph = "$(Get-IuTagValue -Tags (ConvertTo-IuTags $r) -Key 'updaterPhase' -NewName $script:IuTag.UpdaterPhase)".Trim()
        $ms = Get-IuMarkerState -Value $ph -Name "$($rs.name)"
        if ($ms.Busy) {
            $x = [Exception]::new("the product updater ($($rs.name)) is mid-roll (phase '$ph') - nothing written before $Before; the next run goes on")
            $x.Data['UpdaterBusy'] = $true; throw $x
        }
    }
}
function Test-IuUpdaterBusy {
    <# PURE (0.2.20). Is -Exception (or one it wraps) Assert-IuUpdaterIdle's "the updater is mid-roll"? #>
    param($Exception)
    for ($e = $Exception; $e; $e = $e.InnerException) { if ($e.Data -and $e.Data['UpdaterBusy']) { return $true } }
    $false
}

function Test-IuUpdaterMidRoll {
    <# Wait ONLY while the product's updater is mid-roll: its own phase marker says anything but idle / done / empty. #>
    param([object[]]$Components)
    $u = "$($script:IuCfg.Map.updaterComponent)"; if (-not $u) { return $false }
    $busy = [bool]@($Components | Where-Object { $_.Component -eq $u -and -not ($_.PSObject.Properties['ByPattern'] -and $_.ByPattern) -and (Get-IuMarkerState -Value "$(Get-IuTagValue -Tags $_.Tags -Key 'updaterPhase' -NewName $script:IuTag.UpdaterPhase)" -Name "$($_.Name)").Busy }).Count
    if ($busy) { $script:IuUpdaterWaited = $true }   # 0.2.20: recorded by Invoke-IuRun (invardia-iu-updwait)
    $busy
}

function ConvertFrom-IuUpdSeen {
    <# PURE (0.2.21 delta F7). invardia-iu-updseen "<name>|<hash>|<time>;..." -> @{ name = @{ Hash; Since } } (a malformed part is
       left out). #>
    param([AllowEmptyString()][string]$Value)
    $h = @{}
    foreach ($p in @("$Value" -split ';' | Where-Object { $_ })) {
        if ($p -match '^([a-z0-9][a-z0-9-]{0,62})\|([0-9a-f]{6})\|(.+)\z') { $at = ConvertTo-IuUtc $Matches[3]; if ($at) { $h[$Matches[1]] = [pscustomobject]@{ Hash = $Matches[2]; Since = $at } } }
    }
    $h
}
function Format-IuUpdSeen {
    <# PURE (0.2.21 delta F7). @{ name = @{ Hash; Since } } -> the tag value (sorted by name, within 250 characters; $null = none). #>
    param([hashtable]$Seen = @{})
    $parts = @(foreach ($k in @($Seen.Keys | Sort-Object)) { if ("$k" -match '^[a-z0-9][a-z0-9-]{0,62}\z' -and $Seen[$k].Since) { "$k|$($Seen[$k].Hash)|$($Seen[$k].Since.ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture))Z" } })
    $v = ''
    foreach ($p in $parts) { $n = if ($v) { "$v;$p" } else { $p }; if ($n.Length -gt 250) { break }; $v = $n }
    if ($v) { $v } else { $null }
}

function Get-IuMarkerState {
    <# 0.2.21 (owner rule: a security image never waits forever for a crashed code update): the product updater's phase marker
       -Value ("<phase>" or "<phase>|<the time it was set>") -> @{ Busy; Stale; Since }. idle / done / empty = not busy. A
       mid-roll marker older than $script:IuMarkerStaleMinutes - its own set time, else the FIRST time this tool saw the updater
       mid-roll (invardia-iu-updseen) - is STALE: not busy (the write goes ahead), a line once per run, and the heartbeat
       warning "updater marker stale since <time>, ignored" (invardia-iu-updstale). Within that time it waits as before. #>
    param([AllowEmptyString()][string]$Value, [string]$Name = 'the updater')
    $parts = "$Value" -split '\|', 2
    $phase = "$($parts[0])".Trim()
    # delta F7: the first-sighting clock is kept PER UPDATER RESOURCE (invardia-iu-updseen "<name>|<value hash>|<time>;...")
    [void]$script:IuUpdSeenRead.Add($Name)
    if ($phase -in '', 'idle', 'done') { [void]$script:IuUpdSeenNow.Remove($Name); [void]$script:IuUpdSeenPrev.Remove($Name); return [pscustomobject]@{ Busy = $false; Stale = $false; Since = $null } }
    $script:IuUpdaterSeen = $true
    # review A M3: the clock belongs to ONE marker value of that resource (a 6-hex hash) - a new value starts it again
    $vh = Get-IuGroupHash "$Value"
    $prev = $script:IuUpdSeenPrev[$Name]
    $first = if ($prev -and $prev.Hash -eq $vh -and $prev.Since) { $prev.Since } else { & $script:IuNow }
    $script:IuUpdSeenNow[$Name] = [pscustomobject]@{ Hash = $vh; Since = $first }
    # round 7 (3): ONLY an ISO 8601 time is a time - "rolling|2.1.133" (a version) parses as a date in the year 133 and would
    # make a live roll stale at once; anything else = no time, aged from the first sighting
    $since = if ($parts.Count -gt 1 -and "$($parts[1])".Trim() -cmatch '^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d{1,9})?)?(Z|[+-]\d\d:?\d\d)?\z') { ConvertTo-IuUtc "$($parts[1])".Trim() } else { $null }
    # review A M3 / B B4: a set time more than 10 min in the FUTURE is no time at all - aged from the first sighting
    if ($since -and $since -gt (& $script:IuNow).AddMinutes(10)) { $since = $null }
    if (-not $since) { $since = $first }
    if ($since -and ((& $script:IuNow) - $since).TotalMinutes -ge $script:IuMarkerStaleMinutes) {
        if (-not $script:IuMarkerStaleSince) { Write-IuLine "the updater marker of $Name ('$phase') is STALE (since $($since.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)) UTC, over $([int]($script:IuMarkerStaleMinutes / 60)) h) - ignored, the image update goes ahead" }
        $script:IuMarkerStaleSince = $since
        return [pscustomobject]@{ Busy = $false; Stale = $true; Since = $since }
    }
    [pscustomobject]@{ Busy = $true; Stale = $false; Since = $since }
}

# =====================================================================================================================
#  the steps
# =====================================================================================================================
function Get-IuBaseCandidates {
    <# The set's Microsoft bases (each digest and what it supersedes) with their diff ids + build time -> @{ List; ReadFailed }.
       A read that works is cached in -Cache; a read that FAILS is never cached (the next group reads it again) and is
       reported to THIS caller only (ReadFailed) - one group's failed read never decides another group (0.2.9). #>
    param($Set, [hashtable]$Cache = @{})
    $failed = $false
    $list = @(foreach ($b in @(if ($Set) { $Set.bases })) {
        foreach ($d in @(@("$($b.digest)") + @($b.supersedes) | Where-Object { $_ } | Select-Object -Unique)) {
            $k = "$($b.repo)@$d"
            if (-not $Cache[$k]) {
                $c = try { $i = & $script:IuRegistry "$($b.repo)" "$d"; [pscustomobject]@{ Repo = "$($b.repo)"; Digest = "$d"; DiffIds = $i.DiffIds; Why = "$($i.Why)"; Created = (ConvertTo-IuUtc $i.Created) } } catch { $failed = $true; $null }
                if ($c) { $Cache[$k] = $c }
            }
            if ($Cache[$k]) { $Cache[$k] }
        }
    })
    [pscustomobject]@{ List = $list; ReadFailed = $failed }
}

function Stop-IuPermanent {
    <# THROWS an INTEGRITY / PERMANENT plan error (archive SHA-256, an archive map for another product, a Dockerfile that is not
       rebuild-safe or changed beyond digests, no build time from Microsoft): the run ends FAILED (exit 3 + imageUpdateError) and
       the (set, code) pair is not tried again - never a silent "retry". -Code = the code version it concerns. #>
    param([Parameter(Mandatory)][string]$Message, [string]$Code = '')
    if (Test-IuMemoryText $Message) { throw $Message }   # 1.2.5: this job ran out of memory while it checked - never the code's or the image's fault
    $e = [Exception]::new($Message); $e.Data['Permanent'] = $true; $e.Data['Code'] = $Code
    throw $e
}

function Get-IuStagedFinalBase {
    <# The Microsoft base of the staged Dockerfile's FINAL stage: the last FROM, followed through stage aliases (at most 10)
       to an mcr.microsoft.com FROM pinned by digest -> @{ Base = @{ Repo; Digest; Created }; Transient; Why } - Base $null
       when it cannot be told: Transient = a registry read failed (try again), else undecidable (Why says why). Never throws. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Dockerfile, [hashtable]$Cache = @{})
    $no = { param($why, $tr) [pscustomobject]@{ Base = $null; Transient = [bool]$tr; Why = $why } }
    $froms = @([regex]::Matches($Dockerfile, '(?im)^[ \t]*FROM[ \t]+(?:--platform=\S+[ \t]+)?(\S+)(?:[ \t]+AS[ \t]+([A-Za-z0-9._-]+))?[ \t]*\r?$') | ForEach-Object { [pscustomobject]@{ Ref = $_.Groups[1].Value; Alias = $_.Groups[2].Value.ToLowerInvariant() } })
    if (-not $froms.Count) { return (& $no 'its Dockerfile has no FROM' $false) }
    $ref = $froms[-1].Ref
    for ($i = 0; $i -lt 10; $i++) {
        $st = @($froms | Where-Object { $_.Alias -and $_.Alias -eq $ref.ToLowerInvariant() })
        if (-not $st.Count) { break }
        $ref = $st[-1].Ref
    }
    $m = [regex]::Match($ref, '^mcr\.microsoft\.com/([a-z0-9][a-z0-9._/-]*):[A-Za-z0-9._-]+@(sha256:[0-9a-f]{64})\z')
    if (-not $m.Success) { return (& $no 'its final stage is not a Microsoft image pinned by digest' $false) }
    $repo = $m.Groups[1].Value; $dg = $m.Groups[2].Value; $k = "$repo@$dg"; $tag = ([regex]::Match($ref, '^mcr\.microsoft\.com/[^:]+:([A-Za-z0-9._-]+)@')).Groups[1].Value
    if (-not $Cache.ContainsKey($k) -or -not $Cache[$k]) {
        $i2 = try { & $script:IuRegistry $repo $dg } catch { return (& $no "Microsoft's registry did not answer for $repo" $true) }
        $Cache[$k] = [pscustomobject]@{ Repo = $repo; Digest = $dg; DiffIds = $i2.DiffIds; Why = "$($i2.Why)"; Created = (ConvertTo-IuUtc $i2.Created) }
    }
    [pscustomobject]@{ Base = $Cache[$k]; Tag = $tag; Transient = $false; Why = '' }
}

function Get-IuRunningBase {
    <# The Microsoft base the RUNNING -Image sits on (its final stage: the candidate whose config rootfs.diff_ids are the
       longest prefix of the image's diff ids - 0.2.15: diff ids, never the compressed layer digests a build push changes)
       -> @{ Base = @{ Repo; Digest; Created }; Transient; Why }. Base $null when it cannot be told: Transient = a read failed
       (the install's registry or Microsoft's - try again); else UNDECIDABLE with the reason: no layer ids to compare (an
       empty image, or a multi-platform index with no linux/amd64 entry), Microsoft's bases gave no layer ids, or a base the
       set does not name (e.g. older than everything it supersedes). Fail-closed: unknown = no image change. Never throws. #>
    param([Parameter(Mandatory)][string]$Image, $Set, [hashtable]$Cache = @{})
    # 1.0.0 (review H1 / M1): Side = 'image' (the RUNNING image cannot be matched) or 'set' (the set's own Microsoft bases cannot be
    # used - never a reason to rebuild); Created = the running image's own build time when it was read ($null = not known)
    $no = { param($why, $tr, $side, $cr) [pscustomobject]@{ Base = $null; Transient = [bool]$tr; Why = $why; Side = $side; Created = $cr } }
    $info = try { & $script:IuImageInfo $Image } catch { return (& $no 'the image it runs could not be read' $true 'image' $null) }
    $icr = $null
    if ($info) { $c0 = if ($info -is [System.Collections.IDictionary]) { $info['Created'] } elseif ($info.PSObject.Properties['Created']) { $info.Created } else { $null }; $icr = ConvertTo-IuUtc $c0 }
    $why = Get-IuImageProblem $info
    if ($why) { return (& $no $why $false 'image' $icr) }
    $cs = Get-IuBaseCandidates -Set $Set -Cache $Cache
    # (0.2.15) EVERY candidate must be read and usable BEFORE any judgement: a missing one could be the longer, true base and
    # a shorter one (runtime under aspnet) would then be named - a guess. A failed read = retry; an unusable one = blocked.
    if ($cs.ReadFailed) { return (& $no 'a Microsoft base could not be read' $true 'set' $icr) }
    $bad = Get-IuCandidateProblem @($cs.List)
    if ($bad) { return (& $no $bad $false 'set' $icr) }
    $b = Select-IuImageBase -ImageDiffIds @((Get-IuIdList $info.DiffIds).Ids) -Candidates @($cs.List)
    if ($b) { return [pscustomobject]@{ Base = $b; Transient = $false; Why = ''; Side = ''; Created = $icr } }
    & $no 'it runs a Microsoft base the set does not name (older than everything it supersedes?)' $false 'image' $icr
}

function Get-IuImageProblem {
    <# PURE. Why the running image's diff ids cannot be judged ('' = they can): no image, its own reason (an index with no /
       more than one linux/amd64 entry), no list, or an empty entry in it (0.2.15: never dropped). #>
    param($Info)
    if (-not $Info) { return 'the image it runs gives no layer ids to compare with a Microsoft base' }
    $w = if ($Info -is [System.Collections.IDictionary]) { "$($Info['Why'])" } elseif ($Info.PSObject.Properties['Why']) { "$($Info.Why)" } else { '' }
    if ($w) { return "the image it runs $w, so its base cannot be compared" }
    $ids = if ($Info -is [System.Collections.IDictionary]) { $Info['DiffIds'] } elseif ($Info.PSObject.Properties['DiffIds']) { $Info.DiffIds } else { $null }
    switch ((Get-IuIdList $ids).State) {
        'none' { return 'the image it runs gives no layer ids to compare with a Microsoft base' }
        'empty' { return 'the image it runs has an empty layer id, so its base cannot be compared' }
    }
    ''
}

function Get-IuCandidateProblem {
    <# PURE. Why the set's Microsoft bases cannot be used for a judgement ('' = every one can): one with its own reason (an
       index with no / more than one linux/amd64 entry), one with no layer ids, or one with an empty layer id. Fail-closed:
       ONE unusable candidate blocks the judgement (it could be the true, longer base). #>
    param([AllowEmptyCollection()][object[]]$Candidates = @())
    foreach ($c in $Candidates) {
        # 1.0.0 (found by the review tests): never 'sha256:' in the text - it goes into imageUpdateError, and a digest never goes
        # into a tag (Write-IuState threw, the run ended as an unexpected failure)
        $hx = "$($c.Digest)" -replace '^sha256:', ''; $n = "$($c.Repo)@$($hx.Substring(0, [Math]::Min(12, $hx.Length)))"
        if ($c.PSObject.Properties['Why'] -and "$($c.Why)") { return "Microsoft's base image $n $($c.Why)" }
        switch ((Get-IuIdList $c.DiffIds).State) {
            'none' { return "Microsoft's base images gave no layer ids to compare ($n)" }
            'empty' { return "Microsoft's base image $n has an empty layer id" }
        }
    }
    ''
}

function Get-IuPlan {
    <# PLAN: the resources GROUPED by (map entry, code version) - ONE image, MANY resources; per group ALL its FROM pins move
       together (or the same digests again on an osRefresh). The archive through the product hook, its SHA-256 checked
       against the set. -> @{ Groups; Lines; NotListed } #>
    param([Parameter(Mandatory)]$Set, [Parameter(Mandatory)][object[]]$Components, [string]$FailedList = '', [int]$AppliedOs = 0, [AllowEmptyCollection()][string[]]$OsDone = @(), [AllowEmptyCollection()][string[]]$BehindDone = @())
    $unknown = [System.Collections.Generic.List[string]]::new(); $unknownKeys = [System.Collections.Generic.List[string]]::new()
    $groups = [System.Collections.Generic.List[object]]::new(); $lines = [System.Collections.Generic.List[string]]::new(); $notListed = [System.Collections.Generic.List[string]]::new(); $failedBefore = [System.Collections.Generic.List[string]]::new(); $blocked = [System.Collections.Generic.List[object]]::new()
    $archives = @{}; $osWanted = 0; [void][int]::TryParse("$($Set.osRefresh)", [ref]$osWanted); $baseCache = @{}
    foreach ($g in @($Components | Group-Object { Get-IuGroupKey $_.Component $_.CodeVersion } | Sort-Object Name)) {
        $first = $g.Group[0]; $code = $first.CodeVersion
        $v = @(@($Set.versions) | Where-Object { "$($_.version)" -eq $code })[0]
        if (-not $v) { foreach ($x in $g.Group) { $notListed.Add($x.Name) }; continue }
        if (Test-IuFailedPair -List $FailedList -Sequence ([long]$Set.sequence) -Version $code -Component $first.Component) { $lines.Add("$($first.Component): this base set failed on its code before - not tried again"); $failedBefore.Add($first.Component); continue }
        if (-not $archives.ContainsKey($code)) {
            $a = & $script:IuArchive $code
            if ("$($a.Sha256)" -ne "$($v.sha256)") { Stop-IuPermanent "$($first.Component): the code archive does not match the SHA-256 the signed set names - nothing built, nothing swapped" $code }
            # the archive's own map (that code version's paths) when it carries one, else the deployed map
            $am = if ($a.Files['invardia-image-map.json']) { try { ConvertFrom-IuImageMap -Json "$($a.Files['invardia-image-map.json'])" } catch { Stop-IuPermanent "the archive's image map is refused ($((("$($_.Exception.Message)") -split "`n")[0]))" $code } } else { $script:IuCfg.Map }
            if ($am.product -ne $script:IuCfg.Product) { Stop-IuPermanent "the archive's image map is for another product" $code }
            $archives[$code] = @{ Archive = $a; Map = $am }
        }
        $ar = $archives[$code]
        # EVERY group is judged (0.2.9): a group that cannot be judged goes on the BLOCKED list with its reason - never a
        # silent skip - so the set stays open and the run names it. "Nothing to move" ONLY after the running base was read and
        # is the same as, or newer than, what the set names.
        $block = { param($why, $tr) $blocked.Add([pscustomobject]@{ Component = $first.Component; Why = $why; Transient = [bool]$tr }); $lines.Add("$($first.Component): not built - $why") }
        $me = @(@($ar.Map.components) | Where-Object { "$($_.component)" -eq $first.Component })[0]
        if (-not $me) { & $block 'the image map of its code has no such entry' $false; continue }
        $repos = @($g.Group | ForEach-Object { (ConvertFrom-IuImageRef $_.Image).Repo } | Select-Object -Unique)
        if ($repos.Count -ne 1) { & $block "its resources run $($repos.Count) different repositories" $false; continue }
        # BEFORE any build: every resource of the group runs an image of the install's OWN registry, by a plain reference
        $outside = @($g.Group | Where-Object { (ConvertFrom-IuImageRef $_.Image).Login -ne (Get-IuLoginServer) -or -not (Test-IuImageRefPlain $_.Image) })
        if ($outside.Count) { & $block "$($outside.Count) resource(s) run an image outside the install's registry (or not a plain reference)" $false; continue }
        # round 7 (9): a health check set on an app ITSELF that has no ingress can never be asked - the map is refused for it
        # (only the live resource shows it, so here, before anything is built); an inherited one is simply not used
        $noIngress = @($g.Group | Where-Object { $_.Kind -eq 'containerApps' -and $_.Health -and -not (Test-IuHasIngress $_.Resource) })
        if ($noIngress.Count) { & $block "the image map gives $($noIngress[0].Name) a health check of its own, but that app has no ingress" $false; continue }
        $df = "$($ar.Archive.Files[$me.dockerfile])"
        if (-not $df) { Stop-IuPermanent "$($first.Component): $($me.dockerfile) is not in the archive" $code }
        $unsafe = @(Test-IuRebuildSafe $df); if ($unsafe.Count) { Stop-IuPermanent "$($first.Component): not rebuild-safe ($($unsafe -join '; '))" $code }
        $mv = try { Get-IuMoves -Dockerfile $df -Set $Set -Registry $script:IuRegistry } catch { if ("$($_.Exception.Message)" -match '^no build time') { Stop-IuPermanent "$($first.Component): $((("$($_.Exception.Message)") -split "`n")[0])" $code }; throw }
        foreach ($x in @($mv.Refused) + @($mv.Kept)) { $lines.Add("$($first.Component): $x") }
        # the OS refresh is recorded PER GROUP (0.2.9); a group on the done-list whose resources run MORE than one image (a
        # resource that joined it later) is refreshed again (0.2.12). Whether it is USED is decided below, once the final
        # stage is known (0.2.13: a builder-only move never cancels it)
        $osOwed = $osWanted -gt $AppliedOs -and -not (($OsDone -contains (Get-IuGroupHash $g.Name)) -and @($g.Group | ForEach-Object Image | Select-Object -Unique).Count -eq 1)
        $new = Update-IuDockerfile -Text $df -Moves $mv.Moves
        $chk = Test-IuOnlyDigestsChanged -Old $df -New $new; if (-not $chk.Ok) { Stop-IuPermanent "$($first.Component): the staged Dockerfile differs beyond the base digests ($($chk.Why))" $code }
        # the RUNNING base of EVERY distinct image the group runs (0.2.9) - a failed read is transient, anything else that
        # cannot be told is undecidable
        $rbs = [System.Collections.Generic.List[object]]::new(); $stop = $null; $unk = [System.Collections.Generic.List[object]]::new()
        foreach ($img in @($g.Group | ForEach-Object Image | Select-Object -Unique)) {
            $rr = Get-IuRunningBase -Image $img -Set $Set -Cache $baseCache
            if (-not $rr.Base) {
                if ($rr.Transient) { $stop = $rr; break }
                # 1.0.0: a running base that cannot be told is NEVER current - judged below
                $unk.Add($rr); continue
            }
            $rbs.Add($rr.Base)
        }
        if ($stop) { & $block $stop.Why $stop.Transient; continue }
        $unknownWhy = if ($unk.Count) { "$($unk[0].Why)" } else { '' }
        $ss = Get-IuStagedFinalBase -Dockerfile $new -Cache $baseCache
        if (-not $ss.Base) { & $block $(if ($unknownWhy) { $unknownWhy } else { $ss.Why }) $ss.Transient; continue }
        $sb = $ss.Base
        $tb = @(@($Set.bases) | Where-Object { "$($_.repo)" -eq $sb.Repo -and "$($_.tag)" -eq $ss.Tag })[0]
        $laggard = $false
        if ($unk.Count) {
            # 1.0.0: the base of an image a resource ACTUALLY runs cannot be told = treated as BEHIND, never as current - rebuilt
            # (no cache) on the set's own base, said (plan.Unknown -> the heartbeat warning). ONLY when ALL of these hold, else the
            # group stays BLOCKED with its reason (review H1 / M1):
            #   (a) the reason is the IMAGE's (no layer ids, no single linux/amd64 entry, a base the set does not name) - never a
            #       problem of the SET's own Microsoft bases (that would make every group of every install rebuild);
            #   (b) the staged final stage is exactly the set's digest for its tag;
            #   (c) every such image is provably OLDER than the set's base (its own build time before Microsoft's) - never onto
            #       an older base than it may run (never older);
            #   (d) this group was not already rebuilt as behind on this set (-BehindDone): still unknown after the tool's own
            #       rebuild = blocked, never a second rebuild of the same set (no loop).
            $setSide = @($unk | Where-Object { $_.Side -eq 'set' })
            if ($setSide.Count) { & $block "$($setSide[0].Why)" $false; continue }
            if (-not ($tb -and $sb.Digest -eq "$($tb.digest)")) { & $block $unknownWhy $false; continue }
            if ($BehindDone -contains (Get-IuGroupHash $g.Name)) { & $block "$unknownWhy - still not told after this job rebuilt it on this base set (not rebuilt again)" $false; continue }
            $cs = Get-IuBaseCandidates -Set $Set -Cache $baseCache
            $tc = @(@($cs.List) | Where-Object { $_.Repo -eq "$($tb.repo)" -and $_.Digest -eq "$($tb.digest)" })[0]
            if (-not $tc -or -not $tc.Created) { & $block "$unknownWhy - and no build time from Microsoft for $($sb.Repo) to prove it older" ([bool]$cs.ReadFailed); continue }
            $notOlder = @($unk | Where-Object { -not $_.Created -or $_.Created -ge $tc.Created })
            if ($notOlder.Count) { & $block "$unknownWhy - not provably older than the set's $($sb.Repo) (the image's build time is $(if ($notOlder[0].Created) { 'not before it' } else { 'not known' })), so never rebuilt onto it" $false; continue }
            $lines.Add("$($first.Component): the Microsoft base of an image it runs cannot be told ($unknownWhy) - built before the set's $($sb.Repo), treated as behind: rebuilt on it (no cache)")
            $unknown.Add("$($first.Component) ($unknownWhy)"); $unknownKeys.Add((Get-IuGroupHash $g.Name))
            # (review: the OS done-list) a rebuild on the set's base also gives an OS refresh the set owes
            $groups.Add([pscustomobject]@{ Key = $g.Name; Component = $first.Component; Code = $code; Repo = $repos[0]; Resources = @($g.Group | Sort-Object Name); Entry = $me
                Moves = @($mv.Moves); Dockerfile = $new; ArchivePath = "$($ar.Archive.Path)"; OsRefresh = [bool]$osOwed; FinalMoved = [bool]@($mv.Moves | Where-Object { "$($_.Repo)" -eq $sb.Repo -and "$($_.Tag)" -eq $ss.Tag -and "$($_.To)" -eq $sb.Digest }).Count; Fresh = $true; TakesVendor = $false; VendorPath = ''; VendorSha256 = ''; VendorSize = 0L })
            continue
        }
        if (@($rbs | ForEach-Object Digest | Select-Object -Unique).Count -ne 1) {
            # resources on DIFFERENT Microsoft bases (0.2.13): when one of them IS the set's own final-stage digest, every
            # other one is OLDER than it, and the staged Dockerfile builds on that digest, the group is rebuilt (no cache) so
            # the laggards get it - e.g. a resource whose mistag was fixed after a move. Anything else stays blocked.
            $cs = Get-IuBaseCandidates -Set $Set -Cache $baseCache
            $tc = if ($tb) { @(@($cs.List) | Where-Object { $_.Repo -eq "$($tb.repo)" -and $_.Digest -eq "$($tb.digest)" })[0] } else { $null }
            $ok = $tb -and $tc -and $tc.Created -and $sb.Digest -eq "$($tb.digest)" -and @($rbs | Where-Object { $_.Digest -eq "$($tb.digest)" }).Count -and
                -not @($rbs | Where-Object { $_.Repo -ne $sb.Repo -or ($_.Digest -ne "$($tb.digest)" -and (-not $_.Created -or $_.Created -ge $tc.Created)) }).Count
            if (-not $ok) { & $block 'its resources run different Microsoft bases' $false; continue }
            $lines.Add("$($first.Component): some of its resources run an older Microsoft $($sb.Repo) than the set's - rebuilt for them (no cache)")
            $laggard = $true
        }
        $rb = $rbs[0]
        if (-not $laggard -and $rb.Repo -ne $sb.Repo) { & $block "it runs Microsoft $($rb.Repo), its Dockerfile builds on $($sb.Repo)" $false; continue }
        # the FINAL stage decides (0.2.10 - 0.2.13): $finalMoved = the final stage itself moves to the set's digest (repo AND
        # tag). When it does not (nothing staged, only a builder stage moves, the final pin's move refused - crossing .NET,
        # not newer - or Kept), the group is ALWAYS judged first against what the SET names for its final stage. The OS
        # refresh is owed only when the final stage does not move, and used ONLY when the staged final digest IS the set's own.
        $finalMoved = [bool]@($mv.Moves | Where-Object { "$($_.Repo)" -eq $sb.Repo -and "$($_.Tag)" -eq $ss.Tag -and "$($_.To)" -eq $sb.Digest }).Count
        $os = (-not $finalMoved) -and $osOwed
        if ($laggard) { }
        elseif (-not $finalMoved) {
            if (-not $tb) { & $block "the set names no Microsoft base for its final stage ($($sb.Repo):$($ss.Tag))" $false; continue }
            $onSet = $sb.Digest -eq "$($tb.digest)"
            if (-not $onSet) { $os = $false }
            if ($rb.Digest -eq "$($tb.digest)") {
                if (-not ($os -and $onSet)) { $lines.Add("$($first.Component): already runs the Microsoft $($sb.Repo) the set names - nothing to move"); continue }
                # the OS refresh of the set's own base, which it already runs: rebuilt on the same digest
            } else {
                $cs = Get-IuBaseCandidates -Set $Set -Cache $baseCache
                $tc = @(@($cs.List) | Where-Object { $_.Repo -eq "$($tb.repo)" -and $_.Digest -eq "$($tb.digest)" })[0]
                if (-not $tc) { & $block "Microsoft's $($sb.Repo) the set names could not be read" ([bool]$cs.ReadFailed); continue }
                if (-not $rb.Created -or -not $tc.Created) { & $block "no build time from Microsoft for $($sb.Repo)" $false; continue }
                if ($rb.Created -ge $tc.Created) {
                    # a NEWER running base than the set's: never older - not built, not counted as OS-refreshed
                    $lines.Add(("{0}: it runs Microsoft {1} built {2:u}, not older than the set's - nothing to move" -f $first.Component, $rb.Repo, $rb.Created)); continue
                }
                if (-not $onSet) {
                    $why = if (@($mv.Refused).Count) { "it runs an older Microsoft $($sb.Repo) than the set's, and the set's is refused for it ($(@($mv.Refused)[0]))" } elseif (@($mv.Kept).Count) { "it runs an older Microsoft $($sb.Repo) than the set's, and its Dockerfile pins a digest the set neither names nor supersedes" } else { "it runs an older Microsoft $($sb.Repo) than the set's, and nothing of its Dockerfile moves" }
                    & $block $why $false; continue
                }
                # it runs an OLDER base while its Dockerfile already pins the set's: rebuilt as it is (an OS refresh: no cache)
                $lines.Add("$($first.Component): runs an older Microsoft $($sb.Repo) than its Dockerfile pins (the set's) - rebuilt"); $laggard = $true
            }
        } else {
            # the final stage MOVES to the set's digest: never older than what runs
            if ($rb.Digest -eq $sb.Digest) {
                # it already runs it (moved by an earlier set): an OS refresh OWED is still done - a no-cache rebuild on that
                # digest (0.2.14), else nothing to move
                if (-not $osOwed) { $lines.Add("$($first.Component): already runs the Microsoft $($sb.Repo) the set names - nothing to move"); continue }
                $lines.Add("$($first.Component): already runs the Microsoft $($sb.Repo) the set names - rebuilt for the OS refresh (no cache)"); $os = $true
            } elseif (-not $rb.Created -or -not $sb.Created) {
                & $block "no build time from Microsoft for $($sb.Repo)" $false; continue
            } elseif ($rb.Created -ge $sb.Created) {
                $lines.Add(("{0}: it runs Microsoft {1} built {2:u}, not older than the {3} it would be built on - refused (never older)" -f $first.Component, $rb.Repo, $rb.Created, $sb.Repo)); continue
            }
        }
        $groups.Add([pscustomobject]@{ Key = $g.Name; Component = $first.Component; Code = $code; Repo = $repos[0]; Resources = @($g.Group | Sort-Object Name); Entry = $me
            Moves = @($mv.Moves); Dockerfile = $new; ArchivePath = "$($ar.Archive.Path)"; OsRefresh = [bool]$os; FinalMoved = [bool]$finalMoved; Fresh = [bool]$laggard; TakesVendor = $false; VendorPath = ''; VendorSha256 = ''; VendorSize = 0L })
    }
    # VENDOR-ONLY-PART-1 (0.2.16): every code version that is BUILT gets its signed vendor part when Invardia serves one to this
    # install (asked only for what is built, once per code); 404 = built as before. A part that cannot be had or does not verify
    # THROWS (Get-IuVendorPart) - the whole plan stops, so no image of this run is built without the vendor/ it must carry.
    # vendor/ sits at the product's source root (the map's archive root): a component built from that root (context '.') carries
    # it. 0.2.22: a component built from a folder of its own can never hold vendor/ - not in the product's own build either - so it
    # is built without the part; refused, nothing built, when its Dockerfile names vendor/ at its root (it would miss it).
    $vendor = @{}
    foreach ($gr in $groups) { if (-not $vendor.ContainsKey($gr.Code)) { $vendor[$gr.Code] = & $script:IuVendorPart $gr.Code } }
    foreach ($gr in $groups) {
        if ($vendor[$gr.Code].State -ne 'ok') { continue }
        if ("$($gr.Entry.context)".TrimEnd('/') -eq '.') { $gr.TakesVendor = $true; continue }
        # a context that holds the folder the archive sits under (archive.mount) would carry vendor/ in the product's own build
        $mt = Get-IuArchiveMount; $cx = "$($gr.Entry.context)".Trim('/')
        if (($mt -and "$mt/".StartsWith("$cx/", [StringComparison]::Ordinal)) -or (Test-IuDockerfileNamesVendor "$($gr.Dockerfile)")) { Stop-IuPermanent "vendor/ is outside the build context of $($gr.Component) - nothing built, nothing swapped" $gr.Code }
        $lines.Add("$($gr.Component): built from its own folder ($($gr.Entry.context)) - the vendor part is not for it")
    }
    foreach ($code in @($vendor.Keys | Sort-Object)) { if ($vendor[$code].State -eq 'ok' -and @($groups | Where-Object { $_.Code -eq $code -and $_.TakesVendor }).Count) { $lines.Add("$($code): the signed vendor part verified ($($vendor[$code].Files) file(s)) - built into vendor/") } }
    foreach ($gr in $groups) {
        if ($gr.TakesVendor) { $gr.VendorPath = "$($vendor[$gr.Code].Path)"; $gr.VendorSha256 = "$($vendor[$gr.Code].Sha256)"; $gr.VendorSize = [long]$vendor[$gr.Code].Size }
    }
    [pscustomobject]@{ Groups = @($groups); Lines = @($lines); NotListed = @($notListed); FailedBefore = @($failedBefore); Blocked = @($blocked); Unknown = @($unknown); UnknownKeys = @($unknownKeys) }
}

function Get-IuSequenceImages {
    <# group key -> login/repo@digest of its finished build (read from the ACR runs). A run that cannot be read THROWS - a
       group never silently drops out of a swap, a proof or a rollback. A run that is not Succeeded with a digest is left out
       (the callers compare the count with the recorded builds). #>
    param($State)
    $h = @{}
    foreach ($r in @($State.Runs | Where-Object Kind -eq 'build')) {
        $b = Get-IuBuildRun $r.RunId
        $reg = "$(@($b.Outputs)[0].Login)"
        # the run's OWN output registry must be the install's (a run that pushed elsewhere is no usable build)
        if ($b.Status -eq 'Succeeded' -and $b.Digest -cmatch $script:IuDigestRx -and (-not $reg -or $reg -eq (Get-IuLoginServer))) { $h[$r.Key] = "$(Get-IuLoginServer)/$($b.Repo)@$($b.Digest)" }
    }
    $h
}

function Invoke-IuRollback {
    <# AUTOMATIC ROLLBACK of the WHOLE sequence: every resource on one of its new images back on its anchor, each on its own,
       each read back. Redeployed meanwhile = left. Not all back = THROW (phase stays rollingback; the next run finishes it).
       0.2.19: the FIRST reason is stored with the phase (invardia-iu-rbwhy "<T|P>:<reason>") - a run that FINISHES a rollback an
       earlier run left reuses it (and its class), never its own "finishing a rollback ...". -Transient (a temporary platform
       failure): no (set, code) pair is marked failed - a try is counted (New-IuTransientTry) and the set stays OPEN.
       -Dropped (0.2.20, review B M3: the product's updater changed or redeployed the resources while a swap was paused): no
       pair failed, NO try counted - the set stays OPEN and the result is "dropped" (the next run plans it again).
       0.2.20 (review A M1 / B M4): while the product's updater is mid-roll the rollback waits (nothing written, the first
       pause recorded in invardia-iu-rbwait) - but never longer than $script:IuRollbackWaitMinutes: then it goes ahead for
       the resources that still run this set's image (each re-read right before its write). #>
    # 1.2.5: -Group "<component>~<code>" = the ONE image group that failed: only it is marked failed, the others of the sequence go back
    # too but are planned again by the next run. None known = every group of the sequence. Kept with the reason for a resumed rollback
    param([Parameter(Mandatory)][long]$Seq, [Parameter(Mandatory)][string]$Why, [switch]$Transient, [switch]$Dropped, [switch]$NoAnswer, [AllowEmptyString()][string]$Group = '')
    $st0 = Read-IuState
    $kept = "$($st0.Tags[$script:IuTag.RbWhy])"
    if ($st0.Phase -eq 'rollingback' -and $kept -match '^([TPDN])(?:\[([^\]|]{1,110})\])?:(.+)\z') {
        $Transient = ($Matches[1] -in 'T', 'N'); $NoAnswer = ($Matches[1] -eq 'N'); $Dropped = ($Matches[1] -eq 'D'); $Why = $Matches[3]; $Group = "$($Matches[2])"
        Write-IuLine "finishing the rollback an earlier run left (its reason: $Why)"
    } else {
        if ($Group.Length -gt 110) { $Group = '' }
        $rw = "$(if ($Dropped) { 'D' } elseif ($Transient -and $NoAnswer) { 'N' } elseif ($Transient) { 'T' } else { 'P' })$(if ($Group) { "[$Group]" }):$(ConvertTo-IuReasonText $Why)"
        Write-IuState @{ $script:IuTag.Phase = 'rollingback'; $script:IuTag.RbWhy = $rw.Substring(0, [math]::Min(250, $rw.Length)) }
    }
    $st = Read-IuState
    $since = ConvertTo-IuUtc "$($st.Tags[$script:IuTag.RbWait])"
    $force = $since -and ((& $script:IuNow) - $since).TotalMinutes -ge $script:IuRollbackWaitMinutes
    if ($force) { Write-IuLine "the rollback has waited $([int]((& $script:IuNow) - $since).TotalMinutes) min for the product updater - it goes ahead now for the resources that still run this set's image" }
    # every recorded build is accounted for: a run read that fails THROWS (the phase stays rollingback, the next run retries) -
    # a group never silently drops out. A build that is not usable (no digest, another registry) was never swapped onto
    # anything: a swap only ever writes these same images (computed the same way from the immutable run records).
    $imgs = Get-IuSequenceImages $st
    $known = @($st.Runs | Where-Object { $_.Kind -eq 'build' -and $imgs.ContainsKey($_.Key) })
    $anchors = Get-IuAnchorImages $st
    $out = [System.Collections.Generic.List[string]]::new(); $bad = 0
    $setImgs = @($imgs.Values | Where-Object { $_ })
    # round 7 (1b): a resource without an anchor of its own goes back to the anchor of another resource on the SAME set image
    # (its group's anchor runs); none at all = it is given up ($lost: named in imageUpdateError) - never a rollback for ever
    $lost = [System.Collections.Generic.List[string]]::new()
    $targetOf = { param($c)
        if ($anchors.ContainsKey($c.Name)) { return $anchors[$c.Name] }
        $ks = @($imgs.Keys | Where-Object { $imgs[$_] -eq $c.Image })
        $sib = Get-IuAnchorImages ([pscustomobject]@{ Runs = @($st.Runs | Where-Object { $r = $_; $r.Kind -eq 'anchor' -and @($ks | Where-Object { $r.Key -cmatch "^anchor-$([regex]::Escape($_))-\d+\z" }).Count }) })
        if ($sib.Count) { $sib[@($sib.Keys | Sort-Object)[0]] } else { '' } }
    # (round 7 (1a): a map with a namePattern lists the resource group too - not allowed = the sweep below reads by name)
    $mapped = try { @(Get-IuComponents) } catch { if ([int]$_.Exception.Data['Status'] -ne 403) { throw }; @() }
    foreach ($c in @($mapped | Where-Object { $_ })) {
        if (Test-IuSelfRow $c) { continue }   # 1.1.0: THIS job is never part of a sequence's swap, so never of its rollback
        $key = Get-IuGroupKey $c.Component $c.CodeVersion
        # final review N1: a FORCED rollback (it waited for the updater) takes back EVERY resource still on ANY build of this set,
        # whatever its code tag says now
        if ($force) { if ($setImgs -notcontains $c.Image) { continue } }
        elseif (-not ($known | Where-Object Key -eq $key) -or $c.Image -ne $imgs[$key]) { continue }
        try {
            # back BY DIGEST: the anchor run's own output, never the mutable <repo>:iuprev-<resource> tag
            $to = & $targetOf $c
            if (-not $to) { $lost.Add($c.Name); $out.Add("$($c.Name) NOT rolled back: no anchor digest was recorded for its image"); continue }
            Set-IuResourceImage -C $c -Image $to -Expect $c.Image -IgnoreUpdater:$force
            $out.Add("$($c.Name) back on its previous image (by digest, read back)")
        } catch {
            # 0.2.20: the product updater went mid-roll - no further write this run; the phase stays rollingback (its first
            # reason kept) and the next run finishes the rollback
            if (Test-IuUpdaterBusy $_.Exception) {
                Write-IuLine "ROLLBACK paused ($Why): $(if ($out.Count) { "$($out -join '; '); " })$((("$($_.Exception.Message)") -split "`n")[0])"
                # review A M1 / B M4: the first pause is recorded (invardia-iu-rbwait); after $script:IuRollbackWaitMinutes
                # the rollback goes ahead regardless (above) - it is never held indefinitely
                if (-not $since) { try { Write-IuState @{ $script:IuTag.RbWait = (& $script:IuNow).ToString('o') } } catch { } }
                throw
            }
            $bad++; $out.Add("$($c.Name) NOT rolled back: $((("$($_.Exception.Message)") -split "`n")[0])") }
    }
    # round 5 (1): EVERY rollback (normal and forced) SWEEPS the install's resource group - every job and app of it, mapped or
    # not (re-tagged, renamed, no longer matched by a namePattern) - for a resource still running ANY image of this set (a
    # by-digest reference unique to this base set) and takes it back to its anchor (round 7 (1b): else its group's)
    # round 7 (1a): the identity may not LIST the group (403, e.g. roles on single resources only) = the resources the map names
    # are read by name instead and the heartbeat warning says so; any other failure still THROWS
    $done = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($x in $out) { [void]$done.Add(($x -split ' ')[0]) }
    $sweep = @{ Denied = $false }
    # round 8 (2): a resource of the map = named in it, or swapped by this sequence (it has an anchor). Any other one gets no run
    # limits of the map, and only such a one is given up when this identity may not write it
    $inMap = @(@($script:IuCfg.Map.components) | ForEach-Object { @($_.resources) } | ForEach-Object { "$($_.name)" } | Where-Object { $_ }) + @($anchors.Keys)
    $onSet = {
        $rows = try { @(foreach ($kind in 'jobs', 'containerApps') { foreach ($r in @(Get-IuArmList "$(Get-IuRgUri)/$($kind)?api-version=$($script:IuApi)")) { [pscustomobject]@{ Kind = $kind; Resource = $r } } }) }
                catch { if ([int]$_.Exception.Data['Status'] -ne 403) { throw }; $sweep.Denied = $true; @(Get-IuRollbackRowsByName -AnchorNames @($anchors.Keys)) }
        @(foreach ($x in @($rows | Where-Object { $_ })) {
                $r = $x.Resource
                $n = "$($r.name)"; if ($n -cnotmatch '^[a-z][a-z0-9-]{0,30}[a-z0-9]\z' -or $n -eq $script:IuCfg.SelfJob) { continue }
                $cs = @($r.properties.template.containers)
                for ($i = 0; $i -lt $cs.Count; $i++) { if ($cs[$i] -and $setImgs -contains "$($cs[$i].image)") { [pscustomobject]@{ Kind = $x.Kind; Name = $n; Index = $i; Image = "$($cs[$i].image)"; Resource = $r; Mapped = ($inMap -contains $n) }; break } }
            }) }
    # (the comma keeps an EMPTY sweep a list - nothing on the set is "none left", never "could not be listed")
    $swept = try { , @(& $onSet) } catch { $null }
    if ($null -eq $swept) { throw 'rollback incomplete: the resource group could not be listed to find every resource still on this set - the next run tries again' }
    foreach ($c in @($swept | Where-Object { -not $done.Contains($_.Name) })) {
        try {
            $to = & $targetOf $c
            if (-not $to) { $lost.Add($c.Name); $out.Add("$($c.Name) NOT rolled back (found by the sweep): no anchor digest was recorded for its image"); continue }
            Set-IuResourceImage -C $c -Image $to -Expect $c.Image -IgnoreUpdater:$force
            $out.Add("$($c.Name) back on its previous image (found by the sweep of the resource group)")
        } catch {
            if (Test-IuUpdaterBusy $_.Exception) { if (-not $since) { try { Write-IuState @{ $script:IuTag.RbWait = (& $script:IuNow).ToString('o') } } catch { } }; throw }
            # (round 7 (1b): a resource outside the map this identity may not write can never be taken back by it - given up, said)
            if (-not $c.Mapped -and [int]$_.Exception.Data['Status'] -eq 403) { $lost.Add($c.Name); $out.Add("$($c.Name) NOT rolled back (found by the sweep): this identity may not write it"); continue }
            $bad++; $out.Add("$($c.Name) NOT rolled back (found by the sweep): $((("$($_.Exception.Message)") -split "`n")[0])")
        }
    }
    Write-IuLine "ROLLBACK ($Why): $(if ($out.Count) { $out -join '; ' } else { 'nothing was on the new image' })"
    # the whole group read AGAIN: a resource still on a build of this set is SAID (imageUpdateError) and the rollback stays
    # open (the next run tries again)
    $again = try { , @(& $onSet) } catch { $null }
    $left = if ($null -eq $again) { @('the resource group could not be read again') } else { @($again | ForEach-Object Name | Where-Object { $lost -notcontains $_ }) }
    if ($bad -or $left.Count) {
        $m = "after the rollback $(@($left).Count) resource(s) still run a build of base set $($Seq): $(@($left | Select-Object -First 5) -join ', ')"
        Write-IuLine "FAILED: $m"; try { Write-IuState @{ $script:IuTag.Error = (ConvertTo-IuReasonText -Text $m -Suffix ' - the rollback is tried again') } } catch { }
        throw "rollback incomplete: $m"
    }
    $s = Clear-IuRunState $st; $s[$script:IuTag.Phase] = 'done'; $s[$script:IuTag.Result] = 'rolled-back'; $s[$script:IuTag.Proof] = $null; $s[$script:IuTag.RbWhy] = $null; $s[$script:IuTag.PreSwap] = $null; $s[$script:IuTag.Before] = $null; $s[$script:IuTag.RbWait] = $null; $s[$script:IuTag.SwapFp] = $null; $s[$script:IuTag.HangState] = $null
    $s[$script:IuTag.RbWarn] = $null
    if ($sweep.Denied) {
        $w = 'rollback: the identity may not list the resource group - only the resources the image map names were checked, others were not'
        Write-IuLine "WARNING: $w"; $s[$script:IuTag.RbWarn] = ConvertTo-IuReasonText $w
    }
    # round 7 (1b): a resource that could not be taken back = the pair is FAILED and the resource named, whatever the cause was
    if ($lost.Count) { $Transient = $false; $Dropped = $false }
    if ($Dropped) {
        # 0.2.20 (review B M3): the updater changed / redeployed the resources during a paused swap - not the image's fault and
        # not a platform failure: no pair failed, no try counted; the set stays OPEN, the result is "dropped"
        $s[$script:IuTag.Result] = 'dropped'; $s[$script:IuTag.Open] = "$Seq"; Add-IuDrop -Set $s -Tags $st.Tags -Seq $Seq
        Write-IuLine 'dropped: the resources changed while the swap was paused or the proof waited - no (set, code) pair is marked failed, the next run plans the set again'
    } elseif ($Transient) {
        # TEMPORARY (0.2.19): the set stays OPEN and is planned again (three tries, then at the check after next) - until the total cap per
        # (set, code), which marks the pair failed with the FIRST reason kept
        $t = New-IuTransientTry -Tags $st.Tags -Seq $Seq -Codes @($st.Runs | ForEach-Object { "$($_.Code)" }) -What $script:IuRolledBackText -Why $Why -Failed "$($st.Failed)" -NowUtc (& $script:IuNow) -NoAnswer:$NoAnswer -AfterSwap
        Set-IuTryTags -Set $s -Try $t -Tags $st.Tags -Seq $Seq
        if (-not $t.Capped) { $s[$script:IuTag.Open] = "$Seq" }
        Write-IuLine $(if ($t.PSObject.Properties['Held'] -and $t.Held) { "no answer for the $($script:IuTempCap)th time or more on this base set, and no other app could tell why - the pair is HELD: tried again at the check after next, or at once on a new set or code" } elseif ($t.Capped) { "a temporary failure again: $($script:IuTempCap) on this base set - the pair is FAILED for good (first reason: $($t.First))" } else { "a temporary failure (try $($t.N)): no (set, code) pair is marked failed - $(if ($t.GaveUp) { 'the set is tried again at the check after next' } else { 'the next run plans the set again' })" })
    } else {
        $s[$script:IuTag.Failed] = Join-IuFailed -Existing "$($st.Failed)" -Add @($(if ($Group) { $Group } else { $st.Runs | ForEach-Object { Get-IuFailedMark $_.Component $_.Code } }) | ForEach-Object { "$($Seq):$_" }) -Seq $Seq
        # the heartbeat says it (0.2.10): the set stays failed for these codes until a new set comes (or a staff -ResetFailed)
        $sfx = if ($lost.Count) { " - NOT taken back (no previous image recorded, or no right): $(@($lost | Select-Object -First 3) -join ', ')$(if ($lost.Count -gt 3) { " +$($lost.Count - 3) more" })" } else { '' }
        $s[$script:IuTag.Error] = ConvertTo-IuReasonText -Text "$($script:IuRolledBackText) - $Why" -Suffix $sfx
    }
    Write-IuState $s
    Invoke-IuStepHook 'rolledback' $Why
}

function Invoke-IuSwapAll {
    <# SWAP every group with a finished build. First: the code version re-read (changed = the build DROPPED, nothing swapped)
       and the updater re-checked (mid-roll = wait). Then every resource of every group (anchor, swap). The FIRST failure =
       ROLLBACK of everything. -> 'swapped' | 'dropped' | 'waiting' | 'rolled-back' #>
    param([Parameter(Mandatory)]$State)
    $imgs = Get-IuSequenceImages $State
    $comps = @(Get-IuComponents)
    $login = Get-IuLoginServer
    $builds = @($State.Runs | Where-Object Kind -eq 'build')
    # the code changed meanwhile = no resource runs that (component, code) group any more (0.2.10: judged PER GROUP - another
    # group of the same component on other code, e.g. one not listed, never drops this build; a resource that left the
    # group is caught by the fingerprint below)
    $stale = @(foreach ($r in $builds) { if (-not @($comps | Where-Object { (Get-IuGroupKey $_.Component $_.CodeVersion) -eq $r.Key }).Count) { $r } })
    # a VERIFIED build only: its output must be in the install's OWN registry, in the very repository its group runs, by
    # digest, and the group itself runs one registry (the install's) - never another registry, repository or a tag
    $foreign = @(foreach ($k in @($imgs.Keys)) {
            $grp = @($comps | Where-Object { (Get-IuGroupKey $_.Component $_.CodeVersion) -eq $k } | ForEach-Object { ConvertFrom-IuImageRef $_.Image })
            $want = @($grp | ForEach-Object Repo | Select-Object -Unique)
            $logins = @($grp | ForEach-Object Login | Select-Object -Unique)
            $got = ConvertFrom-IuImageRef $imgs[$k]
            if (-not $want.Count -or $got.Repo -notin $want -or $got.Digest -cnotmatch $script:IuDigestRx -or $got.Login -ne $login -or $logins.Count -ne 1 -or $logins[0] -ne $login) { $k } })
    # every resource to be swapped needs its rollback anchor (a Succeeded anchor run's digest) BEFORE it is swapped
    $anchors = Get-IuAnchorImages $State
    # (1.1.0: this job's own entry is not swapped here - after the proof, Invoke-IuSelfSwap)
    $noAnchor = @(foreach ($c in $comps) { $k = Get-IuGroupKey $c.Component $c.CodeVersion; if (-not (Test-IuSelfRow $c) -and $imgs.ContainsKey($k) -and $c.Image -ne $imgs[$k] -and -not $anchors.ContainsKey($c.Name)) { $c.Name } })
    # before the FIRST swap: what the group runs must still be what the anchors were made of (a redeploy meanwhile = drop).
    # 0.2.20 (review B M2): a RESUMED swap checks it EVERY time too - against what the sequence ran after its LAST recorded
    # write (invardia-iu-swapfp, written with the phase and after each resource's swap)
    $seqComps = { param($list) @($list | Where-Object { $imgs.ContainsKey((Get-IuGroupKey $_.Component $_.CodeVersion)) }) }
    $moved = if ($State.Phase -ne 'swapping') { @(foreach ($r in $builds) { if ($r.Fp -and (Get-IuGroupFingerprint @($comps | Where-Object { (Get-IuGroupKey $_.Component $_.CodeVersion) -eq $r.Key })) -ne $r.Fp) { $r } }) }
             else {
                 $rec = "$($State.Tags[$script:IuTag.SwapFp])"
                 # final review N4: "<seq>|<before>|<after>" - recorded BEFORE each write, so a crash between the record and
                 # the PATCH (state = before) or after it (state = after) both match; anything else is a change by someone else
                 $nowFp = Get-IuGroupFingerprint (& $seqComps $comps)
                 if ($rec -match '^(\d{1,18})\|([0-9a-f]{12})(\|([0-9a-f]{12}))?\z' -and [long]$Matches[1] -eq [long]$State.Seq -and $nowFp -ne $Matches[2] -and $nowFp -ne "$($Matches[4])") { @([pscustomobject]@{ Component = 'the resources of this sequence' }) } else { @() }
             }
    if (-not $builds.Count -or $stale.Count -or $moved.Count -or $foreign.Count -or $noAnchor.Count -or $imgs.Count -ne $builds.Count) {
        $why = if ($stale.Count) { "the code changed meanwhile on $(@($stale.Component) -join ', ')" } elseif ($foreign.Count) { 'a finished build is not in the repository its resources run' } elseif ($noAnchor.Count) { "no rollback anchor for $(@($noAnchor | Select-Object -First 5) -join ', ')" } elseif ($moved.Count) { "$(@($moved.Component) -join ', ') was redeployed while it built" } else { 'a recorded build is not usable' }
        # a RESUMED swap may have swapped some resources already: never leave it half done - roll every one back. 0.2.20
        # (review B M3): the code changed / a redeploy while the swap was paused is the updater's doing, never the image's:
        # DROPPED (no pair failed, no try counted, the set open)
        if ($State.Phase -eq 'swapping') {
            Invoke-IuRollback -Seq $State.Seq -Why "the resumed swap cannot finish: $why" -Dropped:($stale.Count -or $moved.Count)
            return $(if ($stale.Count -or $moved.Count) { 'dropped' } else { 'rolled-back' })
        }
        Write-IuLine "$why - the finished build is dropped, nothing swapped"
        $s = Clear-IuRunState $State; $s[$script:IuTag.Phase] = ''; $s[$script:IuTag.Seq] = "$($State.Seq - 1)"; Add-IuDrop -Set $s -Tags $State.Tags -Seq ([long]$State.Seq)
        Write-IuState $s
        Invoke-IuStepHook 'dropped' 'the code changed before the swap'
        return 'dropped'
    }
    if (Test-IuUpdaterMidRoll -Components $comps) { Write-IuLine 'the product updater is mid-roll - the swap waits for the next run'; return 'waiting' }
    # 0.2.20 (review B H1): the proof clock (invardia-iu-at) starts when the LAST swap write completed (below) - never while a
    # swap waits for the updater; a fresh swap clears it, a resumed one keeps it unset until it completes
    $sw = @{ $script:IuTag.Phase = 'swapping' }
    if ($State.Phase -ne 'swapping') {
        $f0 = Get-IuGroupFingerprint (& $seqComps $comps); $sw[$script:IuTag.At] = $null; $sw[$script:IuTag.SwapFp] = "$($State.Seq)|$f0|$f0"
    }
    # 0.2.20 (IMAGE-UPDATE-0220-1 (2)): BEFORE the first swap, each web component's health check on its OLD image - recorded
    # with the phase, so the proof can tell "only the new image hangs" (permanent) from "nothing answers" (the platform)
    if ($State.Phase -ne 'swapping') {
        $toSwap = @($comps | Where-Object { $k = Get-IuGroupKey $_.Component $_.CodeVersion; $_.Kind -eq 'containerApps' -and $imgs.ContainsKey($k) -and $_.Image -ne $imgs[$k] })
        # round 8 (1, 3): read BEFORE the apps are asked (the question itself wakes a sleeping one)
        $sw[$script:IuTag.Before] = Format-IuPreSwap -Seq ([long]$State.Seq) -Answered @(Get-IuBeforeFacts -Rows @($comps | Where-Object { $k = Get-IuGroupKey $_.Component $_.CodeVersion; -not (Test-IuSelfRow $_) -and $imgs.ContainsKey($k) -and $_.Image -ne $imgs[$k] }))
        $sw[$script:IuTag.PreSwap] = Format-IuPreSwap -Seq ([long]$State.Seq) -Answered @(Get-IuPreSwapAnswers -Apps $toSwap)
    }
    Write-IuState $sw
    try {
        foreach ($c in $comps) {
            $key = Get-IuGroupKey $c.Component $c.CodeVersion
            if (-not $imgs.ContainsKey($key) -or $c.Image -eq $imgs[$key]) { continue }   # not in this sequence, or already swapped (resume)
            # 1.1.0 (IMAGE-JOB-SELF-SWAP-1): THIS job is never swapped with the sequence - LAST, after the proof (Step-IuProof)
            if (Test-IuSelfRow $c) { continue }
            # (its anchor <repo>:iuprev-<resource> was made by an ACR run next to the build, before any swap)
            & $script:IuBeforeSwap $c
            # final review N4: the fingerprint BEFORE and AFTER this write recorded BEFORE the PATCH (a resumed swap accepts both)
            $was = $c.Image; $fBefore = Get-IuGroupFingerprint (& $seqComps $comps)
            $c.Image = $imgs[$key]; $fAfter = Get-IuGroupFingerprint (& $seqComps $comps); $c.Image = $was
            Write-IuState @{ $script:IuTag.SwapFp = "$($State.Seq)|$fBefore|$fAfter" }
            Set-IuResourceImage -C $c -Image $imgs[$key] -Expect $c.Image
            Write-IuLine "$($c.Name) swapped to the new Microsoft image (read back); running executions keep their image"
            $c.Image = $imgs[$key]
        }
    } catch {
        # 0.2.20: the product updater went mid-roll between two writes - nothing more is written (no rollback either): the
        # phase stays swapping and the next run resumes (or, if the updater changed the code, rolls the resumed swap back)
        if (Test-IuUpdaterBusy $_.Exception) { throw }
        # 0.2.19: a platform failure (429 / 5xx, network, DNS, a timeout) is TEMPORARY - never a pair failed for good
        # round 7 (6): somebody else changed a resource just before its write = DROPPED (no pair failed, the next run plans again)
        $dropped = [bool]$_.Exception.Data['Changed']
        Invoke-IuRollback -Seq $State.Seq -Why "the swap failed: $((("$($_.Exception.Message)") -split "`n")[0])" -Transient:(Test-IuTransientError $_.Exception) -Dropped:$dropped -Group $(if ($c) { Get-IuFailedMark $c.Component $c.CodeVersion } else { '' })
        return $(if ($dropped) { 'dropped' } else { 'rolled-back' })
    }
    # 0.2.20 (review B H1): the proof clock starts NOW - after the last swap write
    Write-IuState @{ $script:IuTag.At = (& $script:IuNow).ToString('o'); $script:IuTag.SwapFp = $null }
    Invoke-IuStepHook 'swapped' ''
    'swapped'
}

function Step-IuBuilds {
    <# Poll the recorded builds (a bounded wait in this run). -> 'running' | 'done' | 'failed' #>
    param([Parameter(Mandatory)]$State)
    $deadline = (& $script:IuNow).AddMinutes($script:IuCfg.BuildWaitMinutes)
    $raised = $false
    while ($true) {
        $runs = @(foreach ($r in $State.Runs) { [pscustomobject]@{ Run = $r; Status = "$((Get-IuBuildRun $r.RunId).Status)" } })
        # review B B3 (0.2.21): a RESUMED run whose runs are still queued raises the pool again if it is back at 0 (only from 0)
        if (-not $raised -and @($runs | Where-Object { $_.Status -notin $script:IuBuildDone }).Count) { $raised = $true; Invoke-IuPoolUp }
        $st = @($runs.Status)
        if (@($st | Where-Object { $_ -notin $script:IuBuildDone }).Count -eq 0) { break }
        if ((& $script:IuNow) -ge $deadline) { Write-IuLine 'the image build is still running - the next run reads it again'; return 'running' }
        & $script:IuSleep 30
    }
    $bad = @($runs | Where-Object { $_.Status -ne 'Succeeded' })
    # 0.2.21 fit review F2: a run that ended Canceled / Failed while the agent pool reads 0, or a count this job did not set (the
    # product's own pool handling - e.g. EPS's finally setting 0 under our running build), is TEMPORARY: never a pair failed for
    # good; the next run raises the pool again and builds again under the normal cap. Judged BEFORE this job lowers the pool.
    # (round 4 (5): only when THIS run did not lower the pool itself)
    if ($script:IuCfg.AgentPool -and -not $script:IuPoolLoweredThisRun -and @($bad | Where-Object { $_.Status -in 'Failed', 'Canceled', 'Cancelled' }).Count) {
        $pc = Get-IuPoolCount
        $recSet = 0; $recPool = ("$($State.Tags[$script:IuTag.Pool])" -split '\|'); if ($recPool.Count -ge 2) { [void][int]::TryParse("$($recPool[1])", [ref]$recSet) }
        if ($null -ne $pc -and ($pc -eq 0 -or ($recSet -gt 0 -and $pc -ne $recSet))) {
            foreach ($b in @($bad | Where-Object { $_.Status -in 'Failed', 'Canceled', 'Cancelled' })) { $b | Add-Member -NotePropertyName PoolLost -NotePropertyValue $true -Force }
            Write-IuLine "the build ended $(@($bad.Status | Select-Object -Unique) -join ' / ') while agent pool $($script:IuCfg.AgentPool) reads $pc (not what this job set) - the pool was taken away under it: a temporary failure"
        }
    }
    # 0.2.21 (PIM A1): every build / anchor run of the sequence has ended - the pool this job scaled up goes back to 0
    Invoke-IuPoolDown
    if ($bad.Count) {
        $seq = [long]$State.Seq
        $s = Clear-IuRunState $State
        # 0.2.19 (review B 1): an ACR run that ended FAILED (or was cancelled) = the build itself failed - PERMANENT for its code;
        # only Error / Timeout (the platform, an image pull) is TEMPORARY. Either way, nothing is swapped.
        # round 3 (F4): a "Failed" run whose LOG shows a base-image pull error (429 / 5xx / the registry, the network) is
        # TEMPORARY; any other Failed run (or an unreadable log) stays permanent
        foreach ($b in @($bad | Where-Object { $_.Status -eq 'Failed' })) {
            $log = try { "$(& $script:IuBuildLog $b.Run.RunId)" } catch { '' }
            $b | Add-Member -NotePropertyName Step -NotePropertyValue (Get-IuFailedStep $log) -Force
            # 1.2.5: so is a download inside the build (apt, NuGet ...) that failed on DNS, TLS, a timeout or 429 / 5xx
            if (-not (Test-IuPullError $log) -and (Test-IuBuildNetError $log)) { $b | Add-Member -NotePropertyName PullError -NotePropertyValue $true -Force; Write-IuLine "the build of $($b.Run.Component) ended Failed on a download in the build (its log: $($b.Step)) - a temporary failure" }
            elseif (Test-IuPullError $log) { $b | Add-Member -NotePropertyName PullError -NotePropertyValue $true -Force; Write-IuLine "the build of $($b.Run.Component) ended Failed on a base-image pull error (its log) - a temporary failure" }
        }
        $perm = @($bad | Where-Object { $_.Status -notin 'Error', 'Timeout' -and -not ($_.PSObject.Properties['PullError'] -and $_.PullError) -and -not ($_.PSObject.Properties['PoolLost'] -and $_.PoolLost) })
        if ($perm.Count) {
            # 1.2.5: any other build that ended FAILED is tried again in a later run: $script:IuBuildTries tries per (set, image group), the wait
            # growing (25, 50 min - Get-IuPlanWaitMinutes), then that group is failed for good. Cancelled (a person) = for good at once
            $tc = Get-IuTempCounts -Tags $State.Tags -Seq $seq; $final = [System.Collections.Generic.List[object]]::new(); $most = 0
            foreach ($g in @($perm | Group-Object { Get-IuFailedMark $_.Run.Component $_.Run.Code })) {
                $x = $g.Group[0]
                if (@($g.Group | Where-Object Status -ne 'Failed').Count) { foreach ($y in $g.Group) { $final.Add($y) }; continue }
                $bk = Get-IuBuildKey $x.Run.Component $x.Run.Code; $tc[$bk] = (Get-IuTempCount $tc $bk) + 1; $most = [math]::Max($most, $tc[$bk])
                if ($tc[$bk] -ge $script:IuBuildTries) { foreach ($y in $g.Group) { $final.Add($y) } }
            }
            $s[$script:IuTag.Temp] = Format-IuTempCounts $tc $seq
            $step = "$(@($perm | Where-Object { $_.PSObject.Properties['Step'] -and $_.Step } | ForEach-Object Step)[0])"
            if (-not $final.Count) {
                $pn = 2 + $most; $pw = Get-IuPlanWaitMinutes $pn
                $why = "the image build of $(@($perm.Run.Component | Select-Object -Unique) -join ', ') ended Failed$(if ($step) { " at $step" })"
                $s[$script:IuTag.Phase] = 'done'; $s[$script:IuTag.Seq] = "$seq"; $s[$script:IuTag.Open] = "$seq"; $s[$script:IuTag.Tries] = $null
                $s[$script:IuTag.PlanTries] = "$($seq):$($pn):$((& $script:IuNow).ToString('o'))"
                if (-not (Test-IuReasonKept -Tags $State.Tags -Seq $seq)) { $s[$script:IuTag.Error] = ConvertTo-IuReasonText -Text $why -Suffix " (try $most of $($script:IuBuildTries) - tried again in $pw min)" }
                Write-IuState $s
                Write-IuLine "$why - nothing swapped; try $most of $($script:IuBuildTries), built again in $pw min"
                return 'failed'
            }
            $perm = @($final)
            $why = "the image build of $(@($perm.Run.Component | Select-Object -Unique) -join ', ') ended $($perm[0].Status)$(if ($perm[0].Status -eq 'Failed') { " $($script:IuBuildTries) times" })$(if ($step) { " at $step" })"
            $s[$script:IuTag.Phase] = 'done'; $s[$script:IuTag.Seq] = "$seq"; $s[$script:IuTag.Open] = "$seq"; $s[$script:IuTag.Result] = 'failed'; $s[$script:IuTag.Tries] = $null
            $s[$script:IuTag.Failed] = Join-IuFailed -Existing "$($State.Failed)" -Add @($perm | ForEach-Object { "$($seq):$(Get-IuFailedMark $_.Run.Component $_.Run.Code)" }) -Seq $seq
            $s[$script:IuTag.Error] = ConvertTo-IuReasonText -Text $why -Suffix ' - not tried again on this base set (a staff reset, a newer set or Invardia''s retry)'
            Write-IuState $s
            Write-IuLine "$why - nothing swapped; that image group is FAILED for good on this set"
            return 'gaveup'
        }
        # TEMPORARY: the tries count PER SET ("<seq>:<n>", 0.2.11; the 0.2.10 form "<n>" counts for the CURRENT set) - the third
        # waits the short backoff (the planning step's rule; 1.0.0: never 1 h), the total cap per (set, code) ends it for good
        $t = New-IuTransientTry -Tags $State.Tags -Seq $seq -Codes @($bad | ForEach-Object { "$($_.Run.Code)" }) -What "the image build ended $($bad[0].Status)" -Failed "$($State.Failed)" -NowUtc (& $script:IuNow)
        Set-IuTryTags -Set $s -Try $t -Tags $State.Tags -Seq $seq
        if ($t.Capped -or $t.GaveUp) {
            # review B 3: a give-up keeps Seq at the set with phase done (as 0.2.18); the set stays OPEN so it is planned again
            # after the backoff (a capped pair is reported by the failed-before check)
            $s[$script:IuTag.Phase] = 'done'; $s[$script:IuTag.Seq] = "$seq"; $s[$script:IuTag.Open] = "$seq"; $s[$script:IuTag.Result] = $(if ($t.Capped) { 'failed' } else { 'retry' })
        } else { $s[$script:IuTag.Phase] = ''; $s[$script:IuTag.Seq] = "$($seq - 1)" }
        Write-IuState $s
        Write-IuLine "the image build ended $($bad[0].Status) - nothing swapped ($(if ($t.Capped) { "a temporary failure $($script:IuTempCap) times on this base set: FAILED for good" } elseif ($t.GaveUp) { 'third try: a temporary failure - this base set is tried again at the check after next' } else { 'the next run builds again' }))"
        return $(if ($t.Capped) { 'gaveup' } else { 'failed' })   # 1.2.5: 'failed' = built again by itself (recorded "retry"), 'gaveup' = for good
    }
    Invoke-IuStepHook 'built' ''
    'done'
}

function Get-IuKeepRefs {
    <# IMAGE-PRUNE's keep: every image the map's resources and this job reference (templates, RUNNING executions, ACTIVE
       revisions), the updater's PENDING self-update image, and (-Anchors) the rollback anchors. A read that fails THROWS. #>
    param([switch]$Anchors)
    $refs = [System.Collections.Generic.List[string]]::new(); $login = Get-IuLoginServer
    $rows = @(Get-IuComponents) + @([pscustomobject]@{ Kind = 'jobs'; Name = $script:IuCfg.SelfJob; Resource = (Get-IuResource 'jobs' $script:IuCfg.SelfJob); Tags = @{}; Component = '' })
    foreach ($x in $rows) {
        $r = $x.Resource; $t = ConvertTo-IuTags $r
        foreach ($c in @($r.properties.template.containers | Where-Object { $_ })) { $refs.Add("$($c.image)"); if ($Anchors -and $x.Component) { $refs.Add("$login/$((ConvertFrom-IuImageRef $c.image).Repo):iuprev-$($x.Name)") } }
        $pend = Get-IuTagValue -Tags $t -Key 'updaterPending' -NewName $script:IuTag.UpdaterPending; if ($pend) { $refs.Add($pend) }
        # 1.2.4: this job alone in its entry: its rollback anchor is kept for as long as it runs an image it gave itself (Test-IuSelfAnchorKept),
        # and the image built for it while its own move is still owed - both past the 24 h
        if ("$($x.Name)" -eq "$($script:IuCfg.SelfJob)" -and -not $x.Component -and (Test-IuSelfOwnEntry)) {
            $mine = "$(@($r.properties.template.containers)[(Get-IuSelfContainerIndex $r)].image)"; $repo = "$login/$((ConvertFrom-IuImageRef $mine).Repo)"; $sv = "$($t[$script:IuTag.Self])"
            if (Test-IuSelfAnchorKept -Value $sv -Image $mine) { $refs.Add("$($repo):iuprev-$($x.Name)") }
            $o = ConvertFrom-IuSelfTag $sv
            # (its code version as everywhere: its own tag, else the one the others run - Get-IuComponents)
            if ($o -and $o.State -in 'failed', 'waiting') { $refs.Add("$($repo):$(@(Get-IuComponents -IncludeSelf | Where-Object { Test-IuSelfRow $_ })[0].CodeVersion)-iu$($o.Seq)") }
        }
    }
    # ANY job or app of the install's resource group, mapped or not (the PRUNE's only listing - a read, paged): its template
    # (containers + init containers), every execution NOT finished (Running, Processing, any state not Succeeded / Failed /
    # Stopped - an unknown state is kept), every ACTIVE revision of an app. A failed read THROWS (= nothing is deleted).
    # 0.2.21 (PIM A4): an image NAMED in one of the map's pruneKeepEnv variables (a plain value on any container of any job /
    # app of the group - e.g. PIM's PIM_UPDATE_LAST_GOOD fallback) is kept too. Round 7 (10): a secret reference, or a value that
    # is no plain image reference, cannot be read = THROWS (nothing is pruned this run); an empty value names nothing
    $keepEnv = @($script:IuCfg.Map.pruneKeepEnv | Where-Object { $_ } | ForEach-Object { "$_" })
    $add = { param($tpl) foreach ($c in @($tpl.containers | Where-Object { $_ }) + @($tpl.initContainers | Where-Object { $_ })) {
            $refs.Add("$($c.image)")
            foreach ($ev in @($c.env | Where-Object { $_ -and $keepEnv -ccontains "$($_.name)" })) {
                $kv = "$($ev.value)".Trim()
                if ("$($ev.secretRef)") { throw "$($ev.name) is a secret reference - the image it keeps cannot be read" }
                if ($kv) { if (-not (Test-IuImageRefPlain $kv)) { throw "$($ev.name) does not hold a plain image reference - the image it keeps cannot be told" }; $refs.Add($kv) }
            } } }
    foreach ($kind in 'jobs', 'containerApps') {
        foreach ($r in @(Get-IuArmList "$(Get-IuRgUri)/$($kind)?api-version=$($script:IuApi)")) {
            & $add $r.properties.template
            # a name outside the Container Apps rule is never put into a URI: its template is kept (above), its executions /
            # revisions are not read - the prune goes on (0.2.8: it never throws on one)
            $n = "$($r.name)"; if ($n -cnotmatch '^[a-z][a-z0-9-]{0,30}[a-z0-9]\z') { Write-IuLine 'prune: a listed resource with a malformed name - its template kept, its executions not read'; continue }
            if ($kind -eq 'jobs') { foreach ($e in @(Get-IuExecutions $n | Where-Object { "$($_.properties.status)" -notin 'Succeeded', 'Failed', 'Stopped' })) { & $add $e.properties.template } }
            else { foreach ($v in @(Get-IuArmList "$(Get-IuResourceUri 'containerApps' $n)/revisions?api-version=$($script:IuApi)" | Where-Object { $_.properties.active })) { & $add $v.properties.template } }
        }
    }
    @($refs | Where-Object { $_ } | Sort-Object -Unique)
}

function Get-IuRegistryTags {
    <# Every tag of -Repo (registry data plane, paged through the Link header). #>
    param([Parameter(Mandatory)][string]$Repo)
    $all = [System.Collections.Generic.List[object]]::new(); $p = "/acr/v1/$Repo/_tags?n=100"
    for ($n = 0; $p; $n++) {
        if ($n -ge 200) { throw "the tag list of $Repo never ends" }
        $r = & $script:IuAcr GET $p $null
        if ([int]$r.Status -ne 200) { throw "the tag list of $Repo answered HTTP $($r.Status)" }
        foreach ($t in @($r.Body.tags | Where-Object { $_ })) { $all.Add($t) }
        $link = if ($r.Headers) { "$(@($r.Headers['Link'])[0])" } else { '' }
        $p = if ($link -match '<([^>]+)>;\s*rel="next"') { $Matches[1] } else { '' }
    }
    @($all)
}

function Invoke-IuPrune {
    <# IMAGE-PRUNE (the ONE pruner of this registry), after the proof passed: TAGS, only in the repositories the job builds.
       Kept: what runs (Get-IuKeepRefs), < 24 h, and every manifest with REFERRERS. Untagged manifests go only when the map says
       pruneUntagged (1.0.0: no tool constant holds that back any more - acr purge --untagged). EVERY read happens first (what runs, every tag list, every referrer list) - ANY failed read = nothing is
       deleted anywhere. A locked tag is unlocked, then deleted; a line per repository before and after, a read-back. Never throws.
       0.2.22 (SI): the product's updater is asked BEFORE what is in use is read and again right before each purge run: mid-roll, or
       its state not readable = nothing (more) is deleted - a product may restore by TAG, and its roll must find that tag. #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Repos)
    $why = { param($e) (("$($e.Exception.Message)") -split "`n")[0] }
    # 1.0.0 (framework IMAGE-PRUNE CONTRACT point 5): the result for Update.imagePrune - not done until every repository's purge
    # ended Succeeded and its read-back holds none of the tags it deleted; a skip = done false, nothing deleted
    $res = [pscustomobject]@{ Done = $false; Deleted = 0; At = (& $script:IuNow); Repos = [System.Collections.Generic.List[object]]::new(); Why = '' }
    $script:IuPruneResult = $res
    try { Assert-IuUpdaterIdle -Before 'the clean-up' } catch { $res.Why = $(if (Test-IuUpdaterBusy $_.Exception) { 'the product updater is mid-roll' } else { & $why $_ }); Write-IuLine "prune skipped ($(if (Test-IuUpdaterBusy $_.Exception) { 'the product updater is mid-roll' } else { & $why $_ })) - nothing deleted; old tags wait for the next clean-up"; return }
    try { $keep = @(Get-IuKeepRefs) } catch { $res.Why = "what runs could not be read ($(& $why $_))"; Write-IuLine "prune skipped: what runs could not be read ($(& $why $_)) - nothing deleted"; return }
    $plans = [ordered]@{}
    try {
        foreach ($repo in @($Repos | Select-Object -Unique)) {
            $tags = Get-IuRegistryTags $repo
            $pre = Get-IuPrunePlan -Repo $repo -Tags $tags -Keep $keep -NowUtc (& $script:IuNow)
            $referred = @(foreach ($dg in @($pre.Delete.Digest | Select-Object -Unique)) {
                    $r = & $script:IuAcr GET "/v2/$repo/referrers/$dg" $null
                    if ([int]$r.Status -ne 200) { throw "the referrers of a $repo image could not be read (HTTP $($r.Status))" }
                    if (@($r.Body.manifests | Where-Object { $_ }).Count) { $dg } })
            $plans[$repo] = @{ Tags = $tags; Plan = (Get-IuPrunePlan -Repo $repo -Tags $tags -Keep $keep -NowUtc (& $script:IuNow) -Referred $referred); Referred = $referred.Count }
        }
    } catch { $res.Why = "a read failed ($(& $why $_))"; Write-IuLine "prune skipped: a read failed ($(& $why $_)) - nothing deleted"; return }
    # IMAGE-PRUNE: untagged manifests only with the map's pruneUntagged AND the code flag $script:IuUntaggedPruneProven, which is
    # turned on (a new tool release) only once the ring-0 proof of what acr purge --untagged does with attached manifests is
    # recorded (IMAGE-TOOL-PRUNE-REFERRERS-1; 1.0.0 review H2). Even then: never in a repository where an image in use is named
    # by its DIGEST only (no tag points to it - acr purge cannot spare it), and only manifests older than 1 day.
    $untagged = $script:IuCfg.Map.pruneUntagged -eq $true
    if ($untagged -and -not $script:IuUntaggedPruneProven) { Write-IuLine 'untagged manifests are kept: their clean-up waits for the recorded referrer proof (IMAGE-TOOL-PRUNE-REFERRERS-1)'; $untagged = $false }
    $stop = $false; $allOk = $true
    foreach ($repo in $plans.Keys) {
        if ($stop) { $allOk = $false; break }
        $row = [ordered]@{ repo = "$repo"; before = @($plans[$repo].Tags).Count; kept = @($plans[$repo].Plan.Keep).Count; deleted = 0; left = @($plans[$repo].Tags).Count; failed = 0 }
        $res.Repos.Add($row)
        try {
            $tags = $plans[$repo].Tags; $plan = $plans[$repo].Plan
            # a LOCKED tag (someone locked it on purpose) is never deleted unless the map opts in (pruneLocked: true; A5, 0.2.7)
            if ($script:IuCfg.Map.pruneLocked -ne $true -and @($plan.Delete | Where-Object Locked).Count) {
                $lk = @($plan.Delete | Where-Object Locked)
                Write-IuLine "$($repo): $($lk.Count) locked tag(s) kept (the map does not opt in to pruneLocked)"
                $plan = [pscustomobject]@{ Keep = @(@($plan.Keep) + @($lk.Tag)); Delete = @($plan.Delete | Where-Object { -not $_.Locked }); Digests = @($plan.Delete | Where-Object { -not $_.Locked } | ForEach-Object Digest | Select-Object -Unique) }
            }
            $row.kept = @(@($plan.Keep) | Select-Object -Unique).Count
            # (review H2) a digest in use that no tag of this repository points to: --untagged would delete it - not for this repository
            $repoUntagged = $untagged
            if ($repoUntagged) {
                $tagDigests = @($tags | ForEach-Object { "$($_.digest)" })
                $bare = @($keep | ForEach-Object { ConvertFrom-IuImageRef $_ } | Where-Object { $_.Repo -eq $repo -and $_.Digest -and $tagDigests -notcontains $_.Digest })
                if ($bare.Count) { Write-IuLine "$($repo): $($bare.Count) image(s) in use are named by digest only - untagged manifests are kept here"; $repoUntagged = $false }
            }
            Write-IuLine ("{0}: {1} tags, {2} kept ({3} with referrers), {4} to delete{5}" -f $repo, $tags.Count, $plan.Keep.Count, $plans[$repo].Referred, $plan.Delete.Count, $(if ($repoUntagged) { ', untagged manifests too (the map says so)' } else { '' }))
            if (-not $plan.Delete.Count -and -not $repoUntagged) { continue }
            # THE DELETE IS AN ACR RUN (acr purge in the registry's own task), never a data-plane delete: exactly these tags
            # (--include-locked unlocks a locked one first), untagged manifests only when the map enables it
            $req = [pscustomobject]@{ Repo = $repo; Tags = @($plan.Delete.Tag); Untagged = $repoUntagged; IncludeLocked = [bool]@($plan.Delete | Where-Object Locked).Count }
            if (-not $req.Tags.Count -and -not $repoUntagged) { continue }
            Invoke-IuPoolUp    # 0.2.21 (PIM A1): the purge is an ACR run too
            # 0.2.22: the updater asked again, and what is in use read again (a whole roll may have passed since): busy, changed or
            # unreadable = no purge, and none after it
            $stop = $true; Assert-IuUpdaterIdle -Before "the clean-up of $repo"
            if (@(Get-IuKeepRefs | Where-Object { $keep -cnotcontains $_ }).Count) { throw 'what is in use changed since it was read' }   # (a run that ended is no reason)
            $stop = $false
            $runId = & $script:IuPurgeStart $req
            $deadline = (& $script:IuNow).AddMinutes($script:IuCfg.BuildWaitMinutes); $st = ''
            while ($true) { $st = (Get-IuBuildRun "$runId").Status; if ($st -in $script:IuBuildDone -or (& $script:IuNow) -ge $deadline) { break }; & $script:IuSleep 15 }
            $left = @(Get-IuRegistryTags $repo)
            $missing = @($plan.Keep | Where-Object { @($left.name) -notcontains $_ })
            $asked = @($req.Tags | Where-Object { "$_" }); $still = @($asked | Where-Object { @($left.name) -contains $_ })
            $row.left = $left.Count; $row.deleted = $asked.Count - $still.Count; $row.failed = $still.Count; $res.Deleted += $row.deleted
            if ($st -ne 'Succeeded' -or $still.Count) { $allOk = $false; if (-not $res.Why) { $res.Why = $(if ($st -ne 'Succeeded') { "the purge run of $repo ended $(if ($st) { $st } else { 'without a status' })" } else { "$($still.Count) tag(s) of $repo still there after the purge" }) } }
            Write-IuLine ("{0}: the purge run ended {1}; {2} deleted, {3} left, {4} unlocked{5}" -f $repo, $(if ($st) { $st } else { 'without a status' }), $row.deleted, $left.Count, @($plan.Delete | Where-Object Locked).Count, $(if ($missing.Count) { "; WARNING: kept tag(s) missing in the read-back: $($missing -join ', ')" } else { '' }))
        } catch { $allOk = $false; if (-not $res.Why) { $res.Why = "the clean-up of $repo stopped: $((( "$($_.Exception.Message)") -split "`n")[0])" }; Write-IuLine "prune of $repo stopped: $((("$($_.Exception.Message)") -split "`n")[0]) - the rest is kept" }
    }
    $res.Done = $allOk
    Invoke-IuPoolDown
}

function Get-IuPruneRetryState {
    <# PURE (1.0.0, review). The clean-up's own tries after it did not finish (invardia-iu-pruneretry "<n>|<time>"), the wait before
       the next one (25 min, doubling per try, at most 2 h - a clean-up, never a security update) and whether a run at -NowUtc may
       try. No record = may try. #>
    param([hashtable]$Tags = @{}, [Parameter(Mandatory)][datetime]$NowUtc)
    $n = 0; $at = $null
    if ("$($Tags[$script:IuTag.PruneRetry])" -match '^(\d{1,4})\|(.+)\z') { $n = [int]$Matches[1]; $at = ConvertTo-IuUtc $Matches[2] }
    $wait = if ($n -lt 1) { 0 } else { [int][math]::Min(120, $script:IuBackoffMinutes * [math]::Pow(2, [math]::Min(10, $n - 1))) }
    $due = $n -lt 1 -or -not $at -or $at -gt $NowUtc.AddMinutes(1) -or ($NowUtc - $at).TotalMinutes -ge $wait
    [pscustomobject]@{ Tries = $n; WaitMinutes = $wait; Due = [bool]$due }
}

function Get-IuPruneOutcomeTags {
    <# PURE (1.0.0, review). The tags after a clean-up: done = the retry record and its warning cleared; not done = one more try
       counted, the reason named in the heartbeat warning with when it is tried again. #>
    param($Result, [hashtable]$Tags = @{}, [Parameter(Mandatory)][datetime]$NowUtc)
    if (-not $Result) { return @{} }
    if ($Result.Done) { return @{ $script:IuTag.PruneRetry = $null; $script:IuTag.PruneWarn = $null } }
    $n = (Get-IuPruneRetryState -Tags $Tags -NowUtc $NowUtc).Tries + 1
    $wait = [int][math]::Min(120, $script:IuBackoffMinutes * [math]::Pow(2, [math]::Min(10, $n - 1)))
    $why = if ("$($Result.Why)") { "$($Result.Why)" } else { 'it did not finish' }
    @{ $script:IuTag.PruneRetry = "$n|$($NowUtc.ToString('o'))"; $script:IuTag.PruneWarn = (Format-IuHbText "the image clean-up did not finish ($why) - try $n, tried again in $wait min") }
}

function Invoke-IuPruneRetry {
    <# 1.0.0 (review): the last clean-up (invardia-iu-prune) did not finish (done 0) - it runs again on a run with nothing new, over
       the repositories the mapped resources run, once its wait is over (Get-IuPruneRetryState: 25 min doubling, at most 2 h), and its
       result replaces the record; a failure again is named in the heartbeat warning. Never throws (a failure is a line). #>
    param([hashtable]$Tags = @{})
    $pv = ConvertFrom-IuPruneTag "$($Tags[$script:IuTag.Prune])"
    if (-not $pv -or $pv.done) { return }
    $now = & $script:IuNow
    $rs = Get-IuPruneRetryState -Tags $Tags -NowUtc $now
    if (-not $rs.Due) { Write-IuLine "the last clean-up did not finish - tried again $($rs.WaitMinutes) min after try $($rs.Tries)"; return }
    try {
        $repos = @(Get-IuComponents | ForEach-Object { (ConvertFrom-IuImageRef $_.Image).Repo } | Where-Object { $_ } | Select-Object -Unique)
        if (-not $repos.Count) { return }
        Write-IuLine 'the last clean-up did not finish - it runs again now'
        $script:IuPruneResult = $null
        Invoke-IuPrune -Repos $repos
        $pt = Format-IuPruneTag $script:IuPruneResult
        $w = Get-IuPruneOutcomeTags -Result $script:IuPruneResult -Tags $Tags -NowUtc $now
        if ($pt) { $w[$script:IuTag.Prune] = $pt }
        if ($w.Count) { Write-IuState $w }
    } catch { Write-IuLine "the clean-up could not run again ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run tries" }
}
function Format-IuPruneTag {
    <# PURE (1.0.0). The clean-up's result (Invoke-IuPrune's $script:IuPruneResult) -> the invardia-iu-prune value
       "<yyyyMMddTHHmm>|<done 1|0>|<deleted>|<repo>=<before>:<kept>:<deleted>:<left>:<failed>;..." within Azure's 256-character
       tag limit: repositories that do not fit are left out (the totals stay whole); $null = no result. #>
    param($Result)
    if (-not $Result -or $Result.At -isnot [datetime]) { return $null }
    $at = if ($Result.At.Kind -eq [DateTimeKind]::Local) { $Result.At.ToUniversalTime() } else { $Result.At }
    $v = "$($at.ToString('yyyyMMddTHHmm', [Globalization.CultureInfo]::InvariantCulture))|$(if ($Result.Done) { 1 } else { 0 })|$([int]$Result.Deleted)|"
    $parts = [System.Collections.Generic.List[string]]::new()
    foreach ($r in @($Result.Repos | Where-Object { $_ })) {
        if ("$($r.repo)" -cnotmatch '^[a-z0-9][a-z0-9._/-]{0,79}\z') { continue }
        $p = "$($r.repo)=$([int]$r.before):$([int]$r.kept):$([int]$r.deleted):$([int]$r.left):$([int]$r.failed)"
        if (($v + ((@($parts) + @($p)) -join ';')).Length -gt 256) { break }
        $parts.Add($p)
    }
    $v + (@($parts) -join ';')
}

function ConvertFrom-IuPruneTag {
    <# PURE (1.0.0). The invardia-iu-prune value -> Invardia's Update.imagePrune (framework IMAGE-PRUNE CONTRACT point 5, core
       heartbeatstate.ts): { done, deleted, atUtc, repos[] { repo, before, kept, deleted, left, failed } } - at most 20
       repositories; children and version are left out (the tool does not know them). Malformed = $null, never a guess. #>
    param([AllowEmptyString()][string]$Value)
    if ("$Value" -notmatch '^(\d{8}T\d{4})\|([01])\|(\d{1,9})\|(.*)\z') { return $null }
    $dt = [datetime]::MinValue
    if (-not [datetime]::TryParseExact($Matches[1], 'yyyyMMddTHHmm', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$dt)) { return $null }
    $o = [ordered]@{ done = ($Matches[2] -eq '1'); deleted = [int]$Matches[3]; atUtc = $dt.ToString('yyyy-MM-ddTHH:mm:00Z', [Globalization.CultureInfo]::InvariantCulture) }
    $repos = [System.Collections.Generic.List[object]]::new()
    foreach ($p in @($Matches[4] -split ';' | Where-Object { $_ })) {
        if ($p -cnotmatch '^([a-z0-9][a-z0-9._/-]{0,79})=(\d{1,9}):(\d{1,9}):(\d{1,9}):(\d{1,9}):(\d{1,9})\z') { return $null }
        $g = @($Matches[1], [int]$Matches[2], [int]$Matches[3], [int]$Matches[4], [int]$Matches[5], [int]$Matches[6])
        if ($repos.Count -ge 20 -or @($repos | Where-Object { $_.repo -ceq $g[0] }).Count) { continue }
        $repos.Add([ordered]@{ repo = $g[0]; before = $g[1]; kept = $g[2]; deleted = $g[3]; left = $g[4]; failed = $g[5] })
    }
    $o.repos = @($repos)
    $o
}

function New-IuPurgeYaml {
    <# PURE. The ACR task of ONE purge: acr purge with an EXACT filter of the tags to delete (each escaped), --ago 0d, and
       --untagged / --include-locked only when asked. Tags that are not plain are refused. #>
    param([Parameter(Mandatory)]$Req)
    foreach ($t in @($Req.Tags)) { if ("$t" -notmatch '^[A-Za-z0-9._-]{1,128}$') { throw "tag '$t' is not a plain tag" } }
    if ("$($Req.Repo)" -notmatch '^[a-z0-9][a-z0-9._/-]{0,200}$') { throw 'the repository name is not plain' }
    $rx = if (@($Req.Tags).Count) { '^(' + (@($Req.Tags | ForEach-Object { [regex]::Escape("$_") }) -join '|') + ')$' } else { '^$' }
    $opts = "--filter '$($Req.Repo):$rx' --ago 0d$(if ($Req.IncludeLocked) { ' --include-locked' })"
    $y = "version: v1.1.0`nsteps:`n  - cmd: acr purge $opts`n    disableWorkingDirectoryOverride: true`n    timeout: 3600`n"
    # (1.0.0 review H2) untagged manifests in a step of their own: no tag matched, only manifests older than 1 day (a clean-up age)
    if ($Req.Untagged) { $y += "  - cmd: acr purge --filter '$($Req.Repo):^$' --untagged --ago 1d`n    disableWorkingDirectoryOverride: true`n    timeout: 3600`n" }
    $y
}

function Test-IuActionPermitted {
    <# PURE (0.2.21, PIM A1). Does a Microsoft.Authorization/permissions answer (the caller's OWN effective permissions at a
       scope: [{ actions[], notActions[] }]) allow -Action? An entry allows it when one of its actions matches (wildcards *,
       case-insensitive) and none of its notActions does. #>
    param([AllowEmptyCollection()][object[]]$Permissions = @(), [Parameter(Mandatory)][string]$Action)
    $like = { param($pat, $a) $a -like "$pat" }
    foreach ($p in @($Permissions | Where-Object { $_ })) {
        $yes = @(@($p.actions) | Where-Object { $_ -and (& $like "$_" $Action) }).Count
        $no = @(@($p.notActions) | Where-Object { $_ -and (& $like "$_" $Action) }).Count
        if ($yes -and -not $no) { return $true }
    }
    $false
}

function Get-IuPoolUri {
    param([string]$Pool = "$($script:IuCfg.AgentPool)")
    if ("$Pool" -cnotmatch '^[A-Za-z0-9-]{3,50}\z') { throw 'the agent pool name is malformed - nothing is asked' }
    "https://management.azure.com$(Get-IuRegistryId)/agentPools/$($Pool)?api-version=$($script:IuAcrPoolApi)"
}

function Get-IuPoolCount {
    <# The agent pool's node count -> [int], or $null when the pool or its count cannot be read (review A L8: then nothing is
       touched). #>
    param([string]$Pool = "$($script:IuCfg.AgentPool)")
    $p = try { Invoke-IuArmCall GET (Get-IuPoolUri -Pool $Pool) } catch { return $null }
    $n = 0
    if ($p -and $p.properties -and [int]::TryParse("$($p.properties.count)", [ref]$n)) { return $n }
    $null
}

function Get-IuPoolActiveRuns {
    <# review B B1 (0.2.21): the ACR runs of the install's registry that are Queued / Running / Started on the agent pool (a run
       that names no pool is counted too - fail safe) -> their ids, or $null when the list cannot be read. Delta F4: the list
       is asked FILTERED on those states (and filtered again here). #>
    param([string]$Pool = "$($script:IuCfg.AgentPool)")
    $flt = [uri]::EscapeDataString("Status eq 'Queued' or Status eq 'Running' or Status eq 'Started'")
    $all = try { @(Get-IuArmList "https://management.azure.com$(Get-IuRegistryId)/runs?api-version=$($script:IuAcrTasksApi)&`$filter=$flt&`$top=100") } catch { return $null }
    # (the comma keeps an EMPTY list a list - an empty answer is "none active", never "not readable")
    , @($all | Where-Object {
            $p = if ($_.PSObject.Properties['properties']) { $_.properties } else { $_ }
            "$($p.status)" -in 'Queued', 'Running', 'Started' -and (-not "$($p.agentPoolName)" -or "$($p.agentPoolName)" -ieq "$Pool") } |
        ForEach-Object { $p = if ($_.PSObject.Properties['properties']) { $_.properties } else { $_ }; "$($p.runId)" })
}
function Invoke-IuPoolUp {
    <# 0.2.21 (PIM A1: a private install's ACR agent pool idles at 0, and a run on a pool at 0 never starts): before this job
       queues an ACR run on the map's agent pool (IU_ACR_AGENT_POOL), and while its runs are still queued (a resumed run - review
       B B3), a pool at EXACTLY 0 is scaled to $script:IuPoolBuildCount - ONLY when the job's identity ALREADY holds a role
       covering Microsoft.ContainerRegistry/registries/agentPools/write on the registry (its OWN effective permissions;
       Contributor / Owner on the install's resource group covers it): NEVER a new grant. Not covered = no scaling and the
       heartbeat warning "pool at 0, scale-up not permitted". A pool above 0 is the product's (review B B1: SHARED with its
       own builds) - never touched; a count that cannot be read - never touched (review A L8). The scale-up is recorded
       (invardia-iu-pool "<pool>|<count>|<time>") BEFORE the write; read back. Never throws. #>
    $pool = "$($script:IuCfg.AgentPool)"; if (-not $pool) { return }
    try {
        # round 4 (4): a record naming ANOTHER pool is never overwritten - that pool is lowered first (behind the same checks);
        # still up = no new scale-up now, the heartbeat warning says why
        $old = ("$((Read-IuState).Tags[$script:IuTag.Pool])" -split '\|')[0]
        if ($old -and $old -ne $pool) {
            Invoke-IuPoolDown
            if ("$((Read-IuState).Tags[$script:IuTag.Pool])") {
                $w = "agent pool $pool not raised: the pool this job raised before ($old) is not back down yet"
                Write-IuLine "WARNING: $w"; Write-IuState @{ $script:IuTag.PoolWarn = (ConvertTo-IuReasonText $w) }; return
            }
        }
        $n = Get-IuPoolCount
        if ($null -eq $n) { Write-IuLine "agent pool $($pool): its count could not be read - not touched"; return }
        if ($n -ne 0) { if ("$((Read-IuState).Tags[$script:IuTag.PoolWarn])") { Write-IuState @{ $script:IuTag.PoolWarn = $null } }; return }
        $perm = @(try { @((Invoke-IuArmCall GET "https://management.azure.com$(Get-IuRegistryId)/providers/Microsoft.Authorization/permissions?api-version=2022-04-01").value) } catch { $null })
        if (-not (Test-IuActionPermitted -Permissions $perm -Action $script:IuPoolAction)) {
            $w = "agent pool $pool at 0, scale-up not permitted: the job's identity has no existing role covering $($script:IuPoolAction) - ACR runs wait for the pool"
            Write-IuLine "WARNING: $w"; Write-IuState @{ $script:IuTag.PoolWarn = (ConvertTo-IuReasonText $w) }; return
        }
        Write-IuState @{ $script:IuTag.Pool = "$pool|$($script:IuPoolBuildCount)|$((& $script:IuNow).ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture))Z"; $script:IuTag.PoolWarn = $null }
        [void](Invoke-IuArmCall PATCH (Get-IuPoolUri) @{ properties = @{ count = $script:IuPoolBuildCount } })
        $script:IuPoolLoweredThisRun = $false   # round 7 (5): up again - a pool at 0 from here on was taken away by somebody else
        $deadline = (& $script:IuNow).AddMinutes(10)
        while ($true) {
            $q = Invoke-IuArmCall GET (Get-IuPoolUri)
            if ([int]"$($q.properties.count)" -eq $script:IuPoolBuildCount -and "$($q.properties.provisioningState)" -eq 'Succeeded') { Write-IuLine "agent pool $pool scaled 0 -> $($script:IuPoolBuildCount) (read back)"; return }
            if ((& $script:IuNow) -ge $deadline) { Write-IuLine "WARNING: agent pool $pool does not read back at $($script:IuPoolBuildCount) yet ($($q.properties.provisioningState)) - the runs are queued anyway"; return }
            & $script:IuSleep 20
        }
    } catch { Write-IuLine "WARNING: agent pool $pool could not be scaled up ($((("$($_.Exception.Message)") -split "`n")[0])) - the runs are queued anyway" }
}

function Invoke-IuPoolDown {
    <# 0.2.21 (PIM A1; reviews A M4 / L7 / L8, B B1, delta F3 / F5): the agent pool THIS job raised (invardia-iu-pool) back to
       0 - after the last ACR run of a step, after a failure, at the start of a run with nothing in flight - ONLY when its count
       is STILL exactly what this job set (else the product changed it: the pool is left and the record dropped) AND no run on
       it is Queued or Running (the product's own builds, or this job's purge still running: left, the next run tries again).
       A count or a run list that cannot be read = not touched. The pool is the RECORDED one (checked again) even when the map's
       pool name changed since (F5). After the write the runs are listed AGAIN: one that appeared in between = the pool goes
       back up and the record is kept (F3). Read back; the record is cleared once it reads 0. Never throws. #>
    try {
        $st = Read-IuState
        $rec = "$($st.Tags[$script:IuTag.Pool])"; if (-not $rec) { return }
        $parts = $rec -split '\|'
        $pool = "$($parts[0])"; $set = 0; [void][int]::TryParse("$($parts[1])", [ref]$set)
        if ($pool -cnotmatch '^[A-Za-z0-9-]{3,50}\z' -or $set -lt 1) { Write-IuLine 'the recorded agent pool is malformed - the record is dropped, nothing touched'; Write-IuState @{ $script:IuTag.Pool = $null }; return }
        if ($pool -ne "$($script:IuCfg.AgentPool)") { Write-IuLine "the map now names agent pool '$($script:IuCfg.AgentPool)'; the pool this job raised ($pool) is lowered behind the same checks" }
        # fit review F12: a scale-down that keeps being put off is SAID - from 3 h after the scale-up, the heartbeat warning
        $upAt = ConvertTo-IuUtc "$($parts[2])"
        $later = { param($why) Write-IuLine "agent pool $($pool): $why - not scaled down now (the next run tries again)"
            if ($upAt -and ((& $script:IuNow) - $upAt).TotalMinutes -ge 180) {
                $w = ConvertTo-IuReasonText "agent pool $pool raised by this job at $($upAt.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)) UTC is still up: $why"
                if ("$($st.Tags[$script:IuTag.PoolWarn])" -ne $w) { Write-IuState @{ $script:IuTag.PoolWarn = $w } } } }
        $n = Get-IuPoolCount -Pool $pool
        if ($null -eq $n) { & $later 'its count could not be read'; return }
        if ($n -eq 0) { Write-IuState @{ $script:IuTag.Pool = $null }; return }
        if ($n -ne $set) { Write-IuLine "agent pool $pool is at $n, not the $set this job set - the product changed it: left as it is"; Write-IuState @{ $script:IuTag.Pool = $null }; return }
        $act = Get-IuPoolActiveRuns -Pool $pool
        if ($null -eq $act) { & $later "the registry's runs could not be read"; return }
        if (@($act).Count) { & $later "$(@($act).Count) run(s) still queued / running on it ($(@($act | Select-Object -First 3) -join ', '))"; return }
        $script:IuPoolLoweredThisRun = $true   # round 4 (5): a build ending under a pool THIS run lowered stays judged as it ended
        [void](Invoke-IuArmCall PATCH (Get-IuPoolUri -Pool $pool) @{ properties = @{ count = 0 } })
        # delta F3: a run queued between the list and the write would never start on a pool at 0 - list again
        $again = Get-IuPoolActiveRuns -Pool $pool
        if ($null -eq $again -or @($again).Count) {
            [void](Invoke-IuArmCall PATCH (Get-IuPoolUri -Pool $pool) @{ properties = @{ count = $set } })
            $script:IuPoolLoweredThisRun = $false   # round 7 (5)
            Write-IuLine "agent pool $($pool): $(if ($null -eq $again) { 'the runs could not be listed again' } else { "a run appeared on it ($(@($again | Select-Object -First 3) -join ', '))" }) right after the scale-down - raised back to $set, the record kept"
            return
        }
        $deadline = (& $script:IuNow).AddMinutes(5)
        while ($true) {
            $q = Get-IuPoolCount -Pool $pool
            if ($q -eq 0) { Write-IuState @{ $script:IuTag.Pool = $null; $script:IuTag.PoolWarn = $null }; Write-IuLine "agent pool $pool scaled back to 0 (read back)"; return }
            if ((& $script:IuNow) -ge $deadline) { Write-IuLine "WARNING: agent pool $pool does not read back at 0 yet - the next run scales it down again"; return }
            & $script:IuSleep 20
        }
    } catch { Write-IuLine "WARNING: the agent pool could not be scaled back down ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run tries again" }
}
function Test-IuPoolRecordOld {
    <# review A M4 (0.2.21): the scale-up this job recorded is older than the build wait + a build's own timeout (an unreadable
       build run can hold a run in phase building) - then the pool may be scaled down in ANY phase (still only as above). #>
    param([hashtable]$Tags = @{})
    $p = "$($Tags[$script:IuTag.Pool])" -split '\|'
    if ($p.Count -lt 3) { return $false }
    $at = ConvertTo-IuUtc "$($p[2])"
    $at -and ((& $script:IuNow) - $at).TotalMinutes -ge ($script:IuCfg.BuildWaitMinutes + 90 + 10)
}
function Invoke-IuAcrTaskRun {
    <# ONE encoded ACR task run in the install's own registry (scheduleRun EncodedTaskRunRequest). Does NOT wait. -> run id #>
    param([Parameter(Mandatory)][string]$Yaml)
    $body = [ordered]@{ type = 'EncodedTaskRunRequest'; encodedTaskContent = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Yaml)); platform = [ordered]@{ os = 'Linux'; architecture = 'amd64' }; timeout = 3600 }
    if ($script:IuCfg.AgentPool) { $body.agentPoolName = $script:IuCfg.AgentPool }
    $run = Invoke-IuArmCall POST "https://management.azure.com$(Get-IuRegistryId)/scheduleRun?api-version=$($script:IuAcrTasksApi)" $body
    $id = if ($run.PSObject.Properties['runId']) { "$($run.runId)" } elseif ($run.properties) { "$($run.properties.runId)" } else { '' }
    if (-not $id) { throw 'scheduleRun answered no run id' }
    $id
}

function Test-IuHealthy {
    <# The product's AUTH-AWARE health check of a web component (map health { path, ok }): e.g. a built-in sign-in that
       answers 302 / 401 by design is healthy. #>
    param([Parameter(Mandatory)]$C, $Entry)
    $res = Get-IuResource 'containerApps' $C.Name
    if ("$($res.properties.runningStatus)" -match '(?i)degraded|failed') { return [pscustomobject]@{ Ok = $false; Why = "$($C.Name) $($res.properties.runningStatus)" } }
    $hc = Get-IuHealthSpec -C $C -Entry $Entry -Resource $res
    if (-not $hc) { return [pscustomobject]@{ Ok = $true; Why = '' } }
    $ok = @(@($hc.ok) | ForEach-Object { [int]$_ }); if (-not $ok.Count) { $ok = @(200) }
    # 0.2.19: the seam answers @{ Code; Why; NoAnswer } (Invoke-IuHealthProbe) - a bare number is read as the code
    $p = & $script:IuHealth ("https://{0}{1}" -f $res.properties.configuration.ingress.fqdn, $hc.path)
    $hasCode = $p -and $p -isnot [ValueType] -and $p -isnot [string] -and $p.PSObject.Properties['Code']
    $code = if ($hasCode) { [int]$p.Code } else { [int]$p }
    # review A F4: only the probe's own "no answer" (network, DNS, timeout, TLS) is temporary - a bare 0 or any other failure is not
    $noAnswer = $hasCode -and $p.PSObject.Properties['NoAnswer'] -and [bool]$p.NoAnswer
    $why = if ($code -gt 0) { "$($C.Name) health HTTP $code" } elseif ($noAnswer) { "$($C.Name) health: no answer ($("$($p.Why)"))" } else { "$($C.Name) health: failed ($(if ($hasCode -and "$($p.Why)") { "$($p.Why)" } else { 'no status code' }))" }
    $good = $code -in $ok
    # review A F3: a 3xx is healthy ONLY toward an allowed host (the map's healthyRedirectHosts, else the Microsoft sign-in host;
    # and the app's own) and never to an error page - a redirect to /Error or a foreign host is NOT healthy
    if ($good -and $code -ge 300 -and $code -le 399) {
        $allowed = @(@(if ($script:IuCfg.Map.healthyRedirectHosts) { @($script:IuCfg.Map.healthyRedirectHosts) } else { $script:IuDefaultRedirectHosts }) + @("$($res.properties.configuration.ingress.fqdn)") | Where-Object { "$_" })
        $loc = if ($hasCode -and $p.PSObject.Properties['Location']) { "$($p.Location)" } else { '' }
        $bad = Get-IuRedirectProblem -Location $loc -AppHost "$($res.properties.configuration.ingress.fqdn)" -Allowed $allowed
        if ($bad) { $good = $false; $why = "$($C.Name) health HTTP $code $bad" }
    }
    # the reason is LOGGED on a failure - once per app while it stays the same (the proof polls every minute)
    if (-not $good -and "$($script:IuHealthSeen[$C.Name])" -ne $why) { Write-IuLine "health check: $why (healthy: $($ok -join ', '))" }
    $script:IuHealthSeen[$C.Name] = $(if ($good) { '' } else { $why })
    # 0.2.20: NoAnswer (a timeout, a refused / reset connection, DNS, a TLS error) is told apart from a wrong code (a 502
    # included = the image's failure). Whether NO answer is the image's (permanent) or the path's (temporary) is the PROOF's
    # call: permanent only when the OLD image answered the pre-swap probe (Step-IuProof)
    [pscustomobject]@{ Ok = $good; Why = $why; Code = $code; NoAnswer = ((-not $good) -and $noAnswer); Transient = ((-not $good) -and $noAnswer) }
}

function Test-IuHasIngress($Resource) { <# PURE. #> [bool]($Resource -and $Resource.properties.configuration.ingress) }

function Get-IuHealthSpec {
    <# PURE (0.2.20). The health check { path, ok } of ONE web resource: its own (the map's resources[].health - e.g. SI's
       management app and its MCP app, each checked on its own) else its component's; $null = none. Round 7 (9): an app WITHOUT
       ingress (-Resource, as read; e.g. an engine app that shares the web app's component) has none - its revision judges it. #>
    param([Parameter(Mandatory)]$C, $Entry, $Resource = $null)
    if ($null -ne $Resource -and -not (Test-IuHasIngress $Resource)) { return $null }
    if ($C.PSObject.Properties['Health'] -and $C.Health) { return $C.Health }
    if ($Entry -and $Entry.health) { return $Entry.health }
    $null
}

function Get-IuRedirectProblem {
    <# PURE (0.2.19, review A F3). Why a health check's 3xx is NOT healthy ('' = it is): no Location; a Location that cannot be
       read; an absolute one to a host not in -Allowed (exact, case-insensitive) or not https (http only to the app's own host);
       any one - relative included - to an error page (a path segment error / errors / exception / oops / unavailable). The
       text names the host and path only (never a query). #>
    param([AllowEmptyString()][string]$Location, [AllowEmptyString()][string]$AppHost, [AllowEmptyCollection()][string[]]$Allowed = @())
    # round 4: a backslash or ANY control character (a tab included) anywhere = cannot be read = not healthy,
    # judged BEFORE the join
    if ("$Location" -match '[\\\x00-\x1f\x7f]') { return 'to a Location that cannot be read (a backslash or a control character)' }
    $loc = "$Location".Trim()
    if (-not $loc) { return 'with no Location' }
    # RESOLVED against https://<app host>/ FIRST (round 3, review F1): on Linux a bare "/.auth/login/aad" parses as an ABSOLUTE
    # file:/// URI, so a relative Location is never judged on its own - "/x" and "x" = the app's own host, "//host/x" = that
    # host over https, "<scheme>:..." = absolute as written
    $u = $null; $base = $null
    if (-not [uri]::TryCreate("https://$AppHost/", [UriKind]::Absolute, [ref]$base)) { return 'to a Location that cannot be read (the app has no host)' }
    # (the text is joined to the base by hand, then parsed as ABSOLUTE - never [uri] guessing "relative or absolute", whose
    # answer differs between Windows and Linux)
    $abs = if ($loc.StartsWith('//')) { "https:$loc" } elseif ($loc -match '^[A-Za-z][A-Za-z0-9+.-]*:') { $loc } elseif ($loc.StartsWith('/')) { "https://$($base.Authority)$loc" } else { "https://$($base.Authority)/$loc" }
    $okParse = [uri]::TryCreate($abs, [UriKind]::Absolute, [ref]$u)
    if (-not $okParse -or -not $u -or -not $u.IsAbsoluteUri) { return 'to a Location that cannot be read' }
    $hostName = "$($u.Host)".ToLowerInvariant(); $path = $u.AbsolutePath
    $ok = @(@($Allowed) + @("$AppHost") | Where-Object { "$_" } | ForEach-Object { "$_".ToLowerInvariant() })
    if ($u.Scheme -notin 'https', 'http' -or ($u.Scheme -eq 'http' -and $hostName -ne "$AppHost".ToLowerInvariant())) { return "to $($u.Scheme)://$hostName (not https)" }
    if (-not $hostName -or $ok -notcontains $hostName) { return "to another host ($hostName) - not an allowed sign-in host" }
    if ($path -match '(?i)(^|/)(error|errors|exception|oops|unavailable)(/|\.|$)') { return "to an error page ($hostName$($path.Substring(0, [math]::Min(60, $path.Length))))" }
    ''
}

function Get-IuProbeFailure {
    <# PURE (0.2.19). A health GET that threw, from the exception chain -> @{ Why; NoAnswer }. NO ANSWER (temporary) = ONLY
       network, DNS, timeout and TLS (review A F4): a socket error, a timeout, a TLS failure, the connection closed / reset (an
       I/O error), an HTTP error of the name / connection / TLS kind. Anything else (an invalid answer, a bug) is NOT. #>
    param($Exception, [int]$TimeoutSec = $script:IuHealthTimeoutSec)
    $na = { param($w) [pscustomobject]@{ Why = $w; NoAnswer = $true } }
    $msg = ''; $type = ''
    for ($e = $Exception; $e; $e = $e.InnerException) {
        if ($e -is [System.Net.Sockets.SocketException]) {
            switch ("$($e.SocketErrorCode)") {
                { $_ -in 'HostNotFound', 'NoData', 'TryAgain' } { return (& $na 'DNS: the host name did not resolve') }
                'ConnectionRefused' { return (& $na 'the connection was refused') }
                'TimedOut' { return (& $na "no answer within $TimeoutSec s (timeout)") }
                default { return (& $na "network: $($e.SocketErrorCode)") }
            }
        }
        if ($e -is [System.OperationCanceledException] -or $e -is [System.TimeoutException]) { return (& $na "no answer within $TimeoutSec s (timeout)") }
        if ($e -is [System.Security.Authentication.AuthenticationException]) { return (& $na 'the TLS handshake failed') }
        if ($e -is [System.Net.Http.HttpRequestException] -and "$($e.HttpRequestError)" -in 'NameResolutionError', 'ConnectionError', 'SecureConnectionError', 'ResponseEnded', 'ProxyTunnelError') {
            return (& $na $(if ("$($e.HttpRequestError)" -eq 'NameResolutionError') { 'DNS: the host name did not resolve' } else { "network: $($e.HttpRequestError)" })) }
        if ($e -is [System.IO.IOException]) { return (& $na "network: the connection closed ($((("$($e.Message)") -split "`n")[0]))") }
        if ("$($e.Message)") { $msg = (("$($e.Message)") -split "`n")[0]; $type = $e.GetType().Name }
    }
    [pscustomobject]@{ Why = "the check failed ($type`: $msg)"; NoAnswer = $false }
}

function Invoke-IuHealthProbe {
    <# THE HEALTH CHECK (0.2.19): ONE GET of -Url that NEVER follows a redirect and NEVER throws -> @{ Code; Why; NoAnswer; Location }.
       Code = the REAL HTTP status (a 302 to the sign-in is 302); Code 0 = NO answer (NoAnswer, Why: DNS, refused, timeout, TLS,
       network) - or a URL that cannot be asked (NoAnswer false). A .NET HttpClient (AllowAutoRedirect off, -TimeoutSec), never a
       PowerShell web cmdlet: under $ErrorActionPreference = 'Stop', Invoke-WebRequest -MaximumRedirection 0 turned the 302 into
       an error and the check into 0 (0.2.18, EPS internal 2026-12-14: a healthy app "health HTTP 0", rolled back). #>
    param([Parameter(Mandatory)][string]$Url, [int]$TimeoutSec = $script:IuHealthTimeoutSec)
    $u = $null
    if (-not [uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$u) -or $u.Scheme -notin 'https', 'http' -or -not $u.Host) { return [pscustomobject]@{ Code = 0; Why = 'the health URL is malformed'; NoAnswer = $false } }
    $h = [System.Net.Http.SocketsHttpHandler]::new()
    $h.AllowAutoRedirect = $false; $h.UseCookies = $false; $h.ConnectTimeout = [TimeSpan]::FromSeconds($TimeoutSec)
    $cl = [System.Net.Http.HttpClient]::new($h, $true)
    $cl.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)
    try {
        $rq = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $u)
        $rs = $cl.SendAsync($rq, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        try { $code = [int]$rs.StatusCode; $loc = if ($rs.Headers.Location) { $rs.Headers.Location.OriginalString } else { '' } } finally { $rs.Dispose() }
        [pscustomobject]@{ Code = $code; Why = "HTTP $code"; NoAnswer = $false; Location = $loc }
    } catch {
        $f = Get-IuProbeFailure -Exception $_.Exception -TimeoutSec $TimeoutSec
        [pscustomobject]@{ Code = 0; Why = $f.Why; NoAnswer = $f.NoAnswer; Location = '' }
    } finally { $cl.Dispose() }
}

function Test-IuGhcrReachable {
    <# 0.2.20 (IMAGE-JOB-OWN-IMAGE-1 point 7, the egress probe): can this install PULL Invardia's own public image? A REAL pull
       path, anonymous (nothing is sent but the request for the image; no credential): GitHub's anonymous pull token for the
       ONE repository, its tag list (a tag of THIS tool version first, else the newest), ONE manifest read on ghcr.io (an
       index: its one linux/amd64 entry; each digest checked) AND its config blob, which ghcr.io hands out by a redirect to
       pkg-containers.githubusercontent.com (followed ONCE, https, that host only, NO header; the blob's digest checked).
       -> @{ Reachable; Why }:
         $true  = BOTH hosts answered (TLS verified by .NET, every digest right);
         $false = a host could not be reached (network, DNS, timeout, TLS - e.g. TLS inspection) or answered wrong content
                  (a digest mismatch, a redirect to another host or not https, the blob host refused);
         $null  = NOT JUDGED: the package is not published (yet) or not public (401 / 403 / 404 - NEVER false), GitHub answered
                  429 / 5xx, or anything unexpected. Never throws. #>
    $repo = $script:IuGhcrRepo; $gh = $script:IuGhcrHost; $blobHost = $script:IuGhcrBlobHost
    $out = { param($v, $w) [pscustomobject]@{ Reachable = $v; Why = $w } }
    $notYet = { param($what, $s) & $out $null "the package $gh/$repo is not published yet or not public ($what answered HTTP $s)" }
    $notJudged = { param($what, $s) & $out $null "not judged this run: $what answered HTTP $s" }
    $at = $gh
    try {
        # (GitHub's anonymous PULL scope for the one public repository - no registry token of the install is involved)
        $t = & $script:IuGhcrHttp "https://$gh/token?scope=$([uri]::EscapeDataString('repository:' + $script:IuGhcrRepo + ':pull'))&service=$gh" @{}
        if ([int]$t.Status -in 401, 403, 404) { return (& $notYet 'the pull token' $t.Status) }
        if ([int]$t.Status -ne 200) { return (& $notJudged "$gh (the pull token)" $t.Status) }
        $tok = "$(([Text.Encoding]::UTF8.GetString([byte[]]$t.Bytes) | ConvertFrom-Json).token)"
        if ($tok -notmatch '^[A-Za-z0-9._~+/=-]{1,4096}\z') { return (& $out $null "not judged this run: $gh answered no pull token") }
        $auth = @{ Authorization = "Bearer $tok" }
        $l = & $script:IuGhcrHttp "https://$gh/v2/$repo/tags/list?n=100" ($auth + @{ Accept = 'application/json' })
        if ([int]$l.Status -in 401, 403, 404) { return (& $notYet 'its tag list' $l.Status) }
        if ([int]$l.Status -ne 200) { return (& $notJudged "$gh (its tag list)" $l.Status) }
        $lj = [Text.Encoding]::UTF8.GetString([byte[]]$l.Bytes) | ConvertFrom-Json
        $tags = @(if ($lj -and $lj.PSObject.Properties['tags']) { @($lj.tags) | Where-Object { "$_" -cmatch '^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}\z' } | ForEach-Object { "$_" } })
        if (-not $tags.Count) { return (& $out $null "the package $gh/$repo has no tag yet (not published)") }
        $tag = @($tags | Where-Object { $_.StartsWith("$($script:IuVersion)-", [StringComparison]::Ordinal) } | Sort-Object)[-1]
        if (-not $tag) { $tag = @($tags | Sort-Object)[-1] }
        $read = { param($ref)
            $m = & $script:IuGhcrHttp "https://$gh/v2/$repo/manifests/$ref" ($auth + @{ Accept = $script:IuManifestAccept })
            [pscustomobject]@{ Status = [int]$m.Status; Bytes = [byte[]]$m.Bytes; Digest = $(if ([int]$m.Status -eq 200) { Get-IuSha256Digest ([byte[]]$m.Bytes) } else { '' }); Named = "$($m.ContentDigest)" } }
        $m = & $read $tag
        if ($m.Status -in 401, 403, 404) { return (& $notYet "the manifest of :$tag" $m.Status) }
        if ($m.Status -ne 200) { return (& $notJudged "$gh (the manifest of :$tag)" $m.Status) }
        if ($m.Named -and $m.Named.ToLowerInvariant() -cne $m.Digest) { return (& $out $false "$gh served a manifest of :$tag that does not match the digest it names (content changed on the way)") }
        $mj = [Text.Encoding]::UTF8.GetString($m.Bytes) | ConvertFrom-Json
        if ($mj.PSObject.Properties['manifests'] -and $mj.manifests) {
            $e = Select-IuAmd64Entry -Manifests @($mj.manifests)
            if ($e.Why) { return (& $out $null "not judged this run: the image :$tag - $($e.Why)") }
            $m = & $read $e.Digest
            if ($m.Status -ne 200) { return (& $notJudged "$gh (the linux/amd64 manifest)" $m.Status) }
            if ($m.Digest -cne "$($e.Digest)") { return (& $out $false "$gh served a linux/amd64 manifest that does not match its digest (content changed on the way)") }
            $mj = [Text.Encoding]::UTF8.GetString($m.Bytes) | ConvertFrom-Json
        }
        $cd = if ($mj.PSObject.Properties['config'] -and $mj.config -and $mj.config.PSObject.Properties['digest']) { "$($mj.config.digest)" } else { '' }
        if ($cd -cnotmatch $script:IuDigestRx) { return (& $out $null "not judged this run: the manifest of :$tag names no config blob") }
        $b = & $script:IuGhcrHttp "https://$gh/v2/$repo/blobs/$cd" $auth
        if ([int]$b.Status -in 401, 403, 404) { return (& $notYet 'its config blob' $b.Status) }
        if ([int]$b.Status -notin 301, 302, 303, 307, 308) {
            if ([int]$b.Status -eq 200) { return (& $out $null "not judged this run: $gh served the blob itself - $blobHost was not asked") }
            return (& $notJudged "$gh (the config blob)" $b.Status)
        }
        $u = $null
        if (-not [uri]::TryCreate("$($b.Location)", [UriKind]::Absolute, [ref]$u) -or $u.Scheme -ne 'https' -or $u.Port -ne 443 -or "$($u.Host)".ToLowerInvariant() -ne $blobHost) {
            return (& $out $false "$gh redirected the blob to $(if ($u) { "$($u.Scheme)://$($u.Authority)" } else { 'a place that cannot be read' }), not https://$blobHost") }
        $at = $blobHost
        $r = & $script:IuGhcrHttp $u.AbsoluteUri @{}
        if ([int]$r.Status -eq 429 -or [int]$r.Status -ge 500) { return (& $notJudged $blobHost $r.Status) }
        if ([int]$r.Status -ne 200) { return (& $out $false "$blobHost answered HTTP $($r.Status) for the blob") }
        if ((Get-IuSha256Digest ([byte[]]$r.Bytes)) -cne $cd) { return (& $out $false "$blobHost served a blob that does not match its digest (content changed on the way)") }
        & $out $true "the manifest of :$tag on $gh and its config blob through $blobHost (digests checked)"
    } catch {
        $f = Get-IuProbeFailure -Exception $_.Exception -TimeoutSec $script:IuGhcrTimeoutSec
        if ($f.NoAnswer) { return (& $out $false "$($at): $($f.Why)") }
        & $out $null "not judged this run: $at - $($f.Why)"
    }
}

function Format-IuGhcrTag {
    <# PURE (0.2.20). The probe's answer as the job's tag invardia-iu-ghcr: "<true|false|null>|<checked UTC, minutes>|<why>"
       (ConvertTo-IuReasonText: no digest, at most 200 characters). #>
    param($Probe, [datetime]$NowUtc = [datetime]::UtcNow)
    $v = if ($Probe.Reachable -eq $true) { 'true' } elseif ($Probe.Reachable -eq $false) { 'false' } else { 'null' }
    ConvertTo-IuReasonText -Text "$v|$($NowUtc.ToString('yyyy-MM-ddTHH:mm', [Globalization.CultureInfo]::InvariantCulture))Z|$($Probe.Why)"
}

function Get-IuGhcrState {
    <# PURE (0.2.20). The recorded ghcrReachable from the job's tags -> @{ ghcrReachable = $true | $false | $null; ghcrReason;
       checkedUtc } or $null when the job has not probed yet. #>
    param([hashtable]$Tags = @{})
    $v = "$($Tags[$script:IuTag.Ghcr])"
    if ($v -notmatch '^(true|false|null)\|(\d{4}-\d\d-\d\dT\d\d:\d\dZ)\|(.*)\z') { return $null }
    $k = $Matches[1]; $at = $Matches[2]; $why = $Matches[3]
    [pscustomobject]@{ ghcrReachable = $(if ($k -eq 'true') { $true } elseif ($k -eq 'false') { $false } else { $null }); ghcrReason = $why; checkedUtc = (ConvertTo-IuUtc $at) }
}

function Update-IuGhcrState {
    <# 0.2.20: probes (Test-IuGhcrReachable, the seam $script:IuGhcrProbe) at most every $script:IuGhcrEveryMinutes (review B
       L8 - the recorded answer stands in between), logs the answer and records it with its time on the job
       (invardia-iu-ghcr). Best effort: never fails the run. #>
    param([hashtable]$Tags = @{})
    try {
        $g = Get-IuGhcrState -Tags $Tags
        $age = if ($g -and $g.checkedUtc) { ((& $script:IuNow) - $g.checkedUtc).TotalMinutes } else { -1 }
        if ($age -ge 0 -and $age -lt $script:IuGhcrEveryMinutes) { return }
        $p = try { & $script:IuGhcrProbe } catch { [pscustomobject]@{ Reachable = $null; Why = "not judged this run: the probe failed ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
        Write-IuLine "ghcrReachable: $(if ($p.Reachable -eq $true) { 'true' } elseif ($p.Reachable -eq $false) { 'false' } else { 'null' }) - $($p.Why)"
        $v = Format-IuGhcrTag -Probe $p -NowUtc (& $script:IuNow)
        Write-IuState @{ $script:IuTag.Ghcr = $v }; $Tags[$script:IuTag.Ghcr] = $v
    } catch { Write-IuLine "ghcrReachable could not be recorded ($((("$($_.Exception.Message)") -split "`n")[0]))" }
}
function Get-IuControlAnswer {
    <# 0.2.21 (final review N2; fit review F6; SI's cases; round 4 (2)): does something NOT swapped answer? Up to THREE web apps of
       the map whose image is NOT a build of this set (-SetImages; by name) are CONTROLS: each is asked (its health URL, else
       its ingress /) and, silent, WOKEN - asked again every 10 s up to its component's wakeSeconds (default 30, at most 300).
       No control is STARTED after the controls' wakeSeconds together (at most 5 min); one that is started is polled for its OWN
       full wakeSeconds (round 7 (2): never cut short by the pass's own clock), unless the run's budget (-RunDeadline) less 10 min
       ends first - then it is UNKNOWN (never a stall into the hard stop).
       -> $true = a control answered (any status); $false = a control that keeps replicas (minReplicas >= 1), polled its full
       wakeSeconds, stayed silent and none answered = the path to the apps is down; $null = nothing to judge: no control (every
       web app was swapped), or every silent control is unknown (scales to zero, or the run's time ran out). Only $true makes the
       silence the image's own failure (round 7 (2)). Never throws. #>
    param([AllowEmptyCollection()][object[]]$Components = @(), [AllowEmptyCollection()][string[]]$SetImages = @(), $RunDeadline = $null)
    $cands = @($Components | Where-Object { $_ -and $_.Kind -eq 'containerApps' -and $SetImages -notcontains "$($_.Image)" -and "$($_.Resource.properties.configuration.ingress.fqdn)" } | Sort-Object Name | Select-Object -First 3)
    if (-not $cands.Count) { Write-IuLine 'control: every web app was swapped - nothing that was not swapped to ask'; return $null }
    $wakeOf = { param($a) $en = @(@($script:IuCfg.Map.components) | Where-Object { "$($_.component)" -eq $a.Component })[0]; if ($en -and $en.ContainsKey('wakeSeconds')) { [int]$en.wakeSeconds } else { 30 } }
    $start = & $script:IuNow
    $sum = 0; foreach ($a in $cands) { $sum += (& $wakeOf $a) }
    $passEnd = $start.AddSeconds([math]::Min($sum, 300))
    $runEnd = if ($RunDeadline -is [datetime]) { $RunDeadline.AddMinutes(-10) } else { [datetime]::MaxValue }
    if ($runEnd -lt $passEnd) { $passEnd = $runEnd }
    $silent = 0
    foreach ($a in $cands) {
        try {
            if ((& $script:IuNow) -ge $passEnd) { Write-IuLine "control: $($a.Name) not asked - the control pass ran out of time (unknown)"; continue }
            $entry = @(@($script:IuCfg.Map.components) | Where-Object { "$($_.component)" -eq $a.Component })[0]
            $hc = Get-IuHealthSpec -C $a -Entry $entry
            $url = "https://{0}{1}" -f "$($a.Resource.properties.configuration.ingress.fqdn)", $(if ($hc) { "$($hc.path)" } else { '/' })
            $wake = & $wakeOf $a
            $own = (& $script:IuNow).AddSeconds($wake)
            $until = if ($own -le $runEnd) { $own } else { $runEnd }
            $answered = $false
            while ($true) {
                $p = & $script:IuHealth $url
                $code = if ($p -and $p -isnot [ValueType] -and $p -isnot [string] -and $p.PSObject.Properties['Code']) { [int]$p.Code } else { [int]$p }
                if ($code -gt 0) { $answered = $true; break }
                if ((& $script:IuNow) -ge $until) { break }
                & $script:IuSleep 10
            }
            if ($answered) { Write-IuLine "control: $($a.Name) (not swapped) answered HTTP $code"; return $true }
            $minRep = 0; [void][int]::TryParse("$($a.Resource.properties.template.scale.minReplicas)", [ref]$minRep)
            if ($until -lt $own) { Write-IuLine "control: $($a.Name) (not swapped) gave no answer before the control pass ran out - unknown, not counted" }
            elseif ($minRep -ge 1) { $silent++; Write-IuLine "control: $($a.Name) (not swapped, minReplicas $minRep) gave no answer within $wake s" }
            else { Write-IuLine "control: $($a.Name) (not swapped) scales to zero and gave no answer within $wake s - unknown, not counted" }
        } catch { }
    }
    if ($silent) { Write-IuLine "control: no app that was not swapped answers ($(@($cands.Name) -join ', '))"; return $false }
    $null
}

function Format-IuHangState {
    <# PURE (0.2.21 round 4 (2)). The proof's per-app counters, kept across runs: "<seq>|<app hash>:<no-answers in a row>:<healthy
       since, yyyyMMddTHHmmssZ or ->,..." (within 250 characters; $null = none). #>
    param([long]$Seq, [hashtable]$Hang = @{}, [hashtable]$Since = @{})
    $names = @(@($Hang.Keys) + @($Since.Keys) | Select-Object -Unique | Sort-Object)
    if (-not $names.Count) { return $null }
    $v = "$Seq|"; $first = $true
    foreach ($n in $names) {
        $s = if ($Since.ContainsKey($n) -and $Since[$n]) { $Since[$n].ToString('yyyyMMddTHHmmss', [Globalization.CultureInfo]::InvariantCulture) + 'Z' } else { '-' }
        $p = "$(Get-IuGroupHash $n):$([int]$Hang[$n]):$s"
        $x = if ($first) { "$v$p" } else { "$v,$p" }; if ($x.Length -gt 250) { break }; $v = $x; $first = $false
    }
    $v
}

function ConvertFrom-IuHangState {
    <# PURE (0.2.21 round 4 (2)). invardia-iu-hang for set -Seq and the apps -Names -> @{ Hang = @{ name = n }; Since = @{ name = time } }. #>
    param([AllowEmptyString()][string]$Value, [long]$Seq, [AllowEmptyCollection()][string[]]$Names = @())
    $out = @{ Hang = @{}; Since = @{} }
    if ("$Value" -notmatch '^(\d{1,18})\|(.*)\z' -or [long]$Matches[1] -ne $Seq) { return $out }
    $byHash = @{}; foreach ($n in $Names) { $byHash[(Get-IuGroupHash $n)] = $n }
    foreach ($p in @($Matches[2] -split ',')) {
        if ($p -match '^([0-9a-f]{6}):(\d{1,4}):(-|\d{8}T\d{6}Z)\z' -and $byHash.ContainsKey($Matches[1])) {
            $n = $byHash[$Matches[1]]; $out.Hang[$n] = [int]$Matches[2]
            # round 5 (2): a time that does not parse = no time (never an exception)
            $dt = [datetime]::MinValue
            if ($Matches[3] -ne '-' -and [datetime]::TryParseExact($Matches[3].TrimEnd('Z'), 'yyyyMMddTHHmmss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$dt)) { $out.Since[$n] = [datetime]::SpecifyKind($dt, [DateTimeKind]::Utc) }
        }
    }
    $out
}
function Get-IuPreSwapAnswers {
    <# 0.2.20 (IMAGE-UPDATE-0220-1 (2)): the PRE-SWAP probe - each web component of -Apps with a health check in the map is asked
       on the image it runs NOW (the old revision), through the same health check seam. -> the names of the apps that ANSWERED
       (any HTTP status; no answer / a failed check = not listed). Round 8 (8): an app that may scale to zero (minReplicas 0) and
       gives no answer may only be ASLEEP - the question wakes it, and it is asked again every 10 s for its component's
       wakeSeconds, at least 2 min (all apps in turn, so at most 5 min together); an app that keeps a replica is asked once.
       Never throws, never blocks the swap. #>
    param([AllowEmptyCollection()][object[]]$Apps = @())
    $ask = [System.Collections.Generic.List[object]]::new(); $start = & $script:IuNow
    foreach ($a in @($Apps | Where-Object { $_ })) {
        $entry = @(@($script:IuCfg.Map.components) | Where-Object { "$($_.component)" -eq $a.Component })[0]
        $hc = Get-IuHealthSpec -C $a -Entry $entry
        $fqdn = "$($a.Resource.properties.configuration.ingress.fqdn)"
        if (-not $hc -or -not $fqdn) { continue }
        $min = 0; [void][int]::TryParse("$($a.Resource.properties.template.scale.minReplicas)", [ref]$min)
        $wake = if ($min -ge 1) { 0 } elseif ($entry -and $entry.ContainsKey('wakeSeconds')) { [math]::Max(120, [int]$entry.wakeSeconds) } else { 120 }
        $ask.Add([pscustomobject]@{ Name = "$($a.Name)"; Url = ("https://{0}{1}" -f $fqdn, $hc.path); Until = $start.AddSeconds($wake) })
    }
    while ($ask.Count) {
        foreach ($x in @($ask)) {
            try {
                $p = & $script:IuHealth $x.Url
                $code = if ($p -and $p -isnot [ValueType] -and $p -isnot [string] -and $p.PSObject.Properties['Code']) { [int]$p.Code } else { [int]$p }
                if ($code -gt 0) { Write-IuLine "before the swap: $($x.Name) answered HTTP $code on its previous image"; "$($x.Name)"; [void]$ask.Remove($x) }
                elseif ((& $script:IuNow) -ge $x.Until) { Write-IuLine "before the swap: $($x.Name) gave no answer on its previous image either ($(if ($p.PSObject.Properties['Why']) { "$($p.Why)" } else { 'no status code' }))"; [void]$ask.Remove($x) }
            } catch { Write-IuLine "before the swap: the check of $($x.Name) failed ($((("$($_.Exception.Message)") -split "`n")[0])) - not counted"; [void]$ask.Remove($x) }
        }
        if ($ask.Count) { & $script:IuSleep 10 }
    }
}

function Format-IuPreSwap {
    <# PURE (0.2.20). The invardia-iu-preswap value: "<seq>|<hash>,<hash>" (Get-IuGroupHash of each app name that answered on
       its old image; never a name or digest), within 250 characters (an app that does not fit is left out = treated as "did
       not answer", the safe side: its hang stays temporary). $null = none answered. #>
    param([long]$Seq, [AllowEmptyCollection()][string[]]$Answered = @())
    $hs = @($Answered | Where-Object { $_ } | ForEach-Object { Get-IuGroupHash "$_" } | Select-Object -Unique)
    if (-not $hs.Count) { return $null }
    $v = "$Seq|"; $first = $true
    foreach ($h in $hs) { $n = if ($first) { "$v$h" } else { "$v,$h" }; if ($n.Length -gt 250) { break }; $v = $n; $first = $false }
    $v
}

function Get-IuBeforeFacts {
    <# Round 8 (1, 3): what was true JUST BEFORE this sequence's first swap (invardia-iu-before, hashed like invardia-iu-preswap):
       "failed:<job>" = the job's last finished run on EXACTLY the image it runs now failed; "ran:<app>" = an app without ingress
       had a replica running (or that could not be read). A job that cannot be read is not listed (its failure counts). Never throws. #>
    param([AllowEmptyCollection()][object[]]$Rows = @())
    foreach ($c in @($Rows | Where-Object { $_ -and $_.Kind -eq 'containerApps' -and -not (Test-IuHasIngress $_.Resource) })) {
        $ran = try { [bool]@(Get-IuArmList "$(Get-IuResourceUri 'containerApps' $c.Name)/revisions?api-version=$($script:IuApi)" | Where-Object { $_.properties.active -and [int]$_.properties.replicas -gt 0 }).Count } catch { $true }
        if ($ran) { "ran:$($c.Name)" }
    }
    foreach ($c in @($Rows | Where-Object { $_ -and $_.Kind -eq 'jobs' })) {
        $last = try { @(Get-IuExecutions $c.Name | Where-Object { "$($_.properties.status)" -in 'Succeeded', 'Failed', 'Degraded' -and "$(@($_.properties.template.containers)[$c.Index].image)" -eq $c.Image } |
                    Sort-Object { $t = ConvertTo-IuUtc $_.properties.endTime; if ($t) { $t } else { ConvertTo-IuUtc $_.properties.startTime } })[-1] } catch { $null }
        if ($last -and "$($last.properties.status)" -in 'Failed', 'Degraded') { "failed:$($c.Name)" }
    }
}

function Test-IuAnsweredBeforeSwap {
    <# PURE (0.2.20). Did -App answer its health check on its OLD image before the swap of set -Seq (invardia-iu-preswap)?
       Round 8: -Key invardia-iu-before reads a fact of Get-IuBeforeFacts the same way. #>
    param([hashtable]$Tags = @{}, [long]$Seq, [Parameter(Mandatory)][string]$App, [string]$Key = $script:IuTag.PreSwap)
    $v = "$($Tags[$Key])"
    if ($v -notmatch '^(\d{1,18})\|([0-9a-f,]*)\z' -or [long]$Matches[1] -ne $Seq) { return $false }
    @($Matches[2] -split ',') -contains (Get-IuGroupHash $App)
}

function Test-IuRevisionProof {
    <# A web component's REVISION check (an auth-protected health URL alone is no proof): Single revision mode, exactly ONE
       active revision, it runs -Image and takes 100 % of the traffic - the old one serves nothing - and (0.2.20) the platform
       reports it healthState Healthy + runningState Running. -> @{ Ok; Why } #>
    param([Parameter(Mandatory)]$C, [Parameter(Mandatory)][string]$Image)
    $a = Get-IuResource 'containerApps' $C.Name
    if ("$($a.properties.configuration.activeRevisionsMode)" -ne 'Single') { return [pscustomobject]@{ Ok = $false; Why = "$($C.Name) is not in Single revision mode" } }
    $act = @(Get-IuArmList "$(Get-IuResourceUri 'containerApps' $C.Name)/revisions?api-version=$($script:IuApi)" | Where-Object { $_.properties.active })
    if ($act.Count -ne 1) { return [pscustomobject]@{ Ok = $false; Why = "$($C.Name) has $($act.Count) active revisions (an old one still serves)" } }
    if ("$(@($act[0].properties.template.containers)[$C.Index].image)" -ne $Image) { return [pscustomobject]@{ Ok = $false; Why = "$($C.Name)'s active revision does not run the new image yet" } }
    # round 7 (9): an app without ingress serves no traffic - its one active revision is judged by its state alone
    $ingress = Test-IuHasIngress $a
    if ($ingress -and [int]$act[0].properties.trafficWeight -ne 100) { return [pscustomobject]@{ Ok = $false; Why = "$($C.Name)'s new revision takes $([int]$act[0].properties.trafficWeight) % of the traffic" } }
    # 0.2.20 (IMAGE-UPDATE-0220-1 (1)): a 302 from the built-in sign-in proves only the sign-in layer - the platform must ALSO
    # report the active revision Healthy and Running (a missing state = not proven, fail closed)
    $hs = "$($act[0].properties.healthState)"; $rs = "$($act[0].properties.runningState)"
    if ($hs -notin $script:IuRevisionHealthy -or $rs -notin $script:IuRevisionRunning) {
        # (StateOnly: everything else passed - a scaled-to-zero revision may only need the first request to wake it; review B M6)
        $rep = -1; [void][int]::TryParse("$($act[0].properties.replicas)", [ref]$rep)
        # round 7 (9): PARKED - no ingress (nothing can wake it) and minReplicas 0, no replica running: a provisioned revision is
        # all the platform can say; a state that names a failure or a start still going is never "parked"
        $min = 0; [void][int]::TryParse("$($a.properties.template.scale.minReplicas)", [ref]$min)
        if (-not $ingress -and $min -eq 0 -and $rep -eq 0 -and "$($act[0].properties.provisioningState)" -eq 'Provisioned' -and $hs -ne 'Unhealthy' -and
            $rs -notin 'Failed', 'Degraded', 'ActivationFailed', 'Activating', 'Processing') { return [pscustomobject]@{ Ok = $true; Why = ''; Parked = $true } }
        return [pscustomobject]@{ Ok = $false; Why = "$($C.Name)'s new revision is not Healthy and Running (health $(if ($hs) { $hs } else { 'not reported' }), running $(if ($rs) { $rs } else { 'not reported' }))"; StateOnly = $true; Replicas = $rep } }
    [pscustomobject]@{ Ok = $true; Why = '' }
}

function Get-IuGroupProof {
    <# PURE over its inputs. THE PROOF OF ONE IMAGE GROUP: its jobs (an execution started after the swap completed a step with
       no failure - Get-IuProofVerdict) AND its web components (revision + health) - each group needs its own green.
       1.2.3: -DoneBefore / Late / Done = per job, as Get-IuProofVerdict says; the web components are judged as ever. #>
    param([hashtable]$Executions = @{}, [hashtable]$NewImages = @{}, [string[]]$StepDone = @(), [datetime]$SwappedUtc, [datetime]$NowUtc, [int]$MaxMinutes = 25, [bool]$HasJobs, [bool]$AppsOk = $true, [string]$AppsWhy = '', [bool]$AppsTransient = $false, [AllowEmptyCollection()][string[]]$FailedBefore = @(), [AllowEmptyCollection()][string[]]$DoneBefore = @())
    $j = if ($HasJobs) { Get-IuProofVerdict -Executions $Executions -NewImages $NewImages -StepDone $StepDone -SwappedUtc $SwappedUtc -NowUtc $NowUtc -MaxMinutes $MaxMinutes -FailedBefore $FailedBefore -DoneBefore $DoneBefore } else { [pscustomobject]@{ State = 'green'; Why = 'no job'; NotCounted = @(); Late = @(); Done = @() } }
    $nc = @($j.NotCounted); $late = @($j.Late); $done = @($j.Done)
    if ($j.State -eq 'red') { return [pscustomobject]@{ State = 'red'; Why = $j.Why; Transient = $false; NotCounted = $nc } }
    if ($j.State -eq 'green' -and $AppsOk) { return [pscustomobject]@{ State = 'green'; Why = $j.Why; Transient = $false; NotCounted = $nc; Late = $late; Done = $done } }
    # 1.1.1 (IU-NO-RUN-WAITS-1): jobs with NO evidence (norun / pending / unproven) and healthy web components = that state (the
    # swap kept); a web component that is not healthy past the window is judged below exactly as before (never hidden by it)
    if ($j.State -in 'norun', 'pending', 'unproven', 'once' -and $AppsOk) { return [pscustomobject]@{ State = $j.State; Why = $j.Why; Transient = $false; NotCounted = $nc; Late = $late; Done = $done; Once = @($j.Once) } }
    # 0.2.19: red ONLY because a web component's health check got NO answer (its jobs green) = a TEMPORARY failure
    if (($NowUtc - $SwappedUtc).TotalMinutes -ge $MaxMinutes) { return [pscustomobject]@{ State = 'red'; Why = $(if (-not $AppsOk) { "after $MaxMinutes min: $AppsWhy" } else { $j.Why }); Transient = ((-not $AppsOk) -and $AppsTransient -and $j.State -in 'green', 'norun', 'pending', 'unproven', 'once'); NotCounted = $nc } }
    [pscustomobject]@{ State = 'wait'; Why = ''; Transient = $false; NotCounted = $nc; Late = $late; Done = $done; Once = @($j.Once) }
}

function Step-IuProof {
    <# PROVE PER IMAGE GROUP (one run may wait, within its budget): every group green = prune + done; any group red / any
       error = ROLLBACK of everything. Natural executions only, unless the map allows the job to start one job per group. #>
    param([Parameter(Mandatory)]$State)
    $c = $script:IuCfg; $map = $c.Map
    $max = Get-IuProofMinutes $map
    try {
        $imgs = Get-IuSequenceImages $State
        $comps = @(Get-IuComponents)
        $mine = @($comps | Where-Object { -not (Test-IuSelfRow $_) -and $imgs.ContainsKey((Get-IuGroupKey $_.Component $_.CodeVersion)) -and $_.Image -eq $imgs[(Get-IuGroupKey $_.Component $_.CodeVersion)] })
        $groups = @($mine | Group-Object { Get-IuGroupKey $_.Component $_.CodeVersion } | Sort-Object Name)
        # NEVER proven with a group unaccounted for: every recorded build has its image, and every image has resources on it
        $nb = @($State.Runs | Where-Object Kind -eq 'build').Count
        # 1.1.0: a group whose ONLY resource is this job itself has nothing to prove here - it is moved last and its NEXT execution
        # proves it (Invoke-IuSelfCheck; the product's updater puts it back when it cannot start)
        $selfOnly = @($imgs.Keys | Where-Object { $k = $_; $gr = @($comps | Where-Object { (Get-IuGroupKey $_.Component $_.CodeVersion) -eq $k }); $gr.Count -and -not @($gr | Where-Object { -not (Test-IuSelfRow $_) }).Count -and -not @($groups | Where-Object Name -eq $k).Count })
        if (-not $nb -or $imgs.Count -ne $nb -or ($groups.Count + $selfOnly.Count) -ne $nb) {
            $e = [Exception]::new("$($nb - $groups.Count - $selfOnly.Count) of $nb image group(s) cannot be proven (no image, or no resource runs it)")
            # review (1.1.1): every build HAS its image, but no resource runs one any more - the product's updater moved them while
            # the proof waited (now up to 24 h): DROPPED (no pair failed, the set open, planned again), never the image's fault
            # review 2: ONLY when the code moved - no resource of the group's (component, code) is left at all (the product's
            # updater rolled new code over it). A resource still on that code but on another image (put back, redeployed) stays
            # PERMANENT as in 1.1.0 - a self-heal of a broken image is never a drop
            $gone = @($imgs.Keys | Where-Object { $k = $_; -not @($groups | Where-Object Name -eq $k).Count -and $selfOnly -notcontains $k })
            if ($nb -and $imgs.Count -eq $nb -and $gone.Count -and -not @($gone | Where-Object { $k = $_; @($comps | Where-Object { (Get-IuGroupKey $_.Component $_.CodeVersion) -eq $k }).Count }).Count) { $e.Data['Dropped'] = $true }
            throw $e
        }
        if ($map.proofJobMayStart -eq $true -and -not $State.Proof) {
            # 0.2.21 (2026-12-15): ONLY the job the map marks `proof: true` in the group is started - never a name-sorted
            # pick; a group with no proof job starts nothing and is judged by a natural execution (as without proofJobMayStart)
            $started = @(foreach ($g in $groups) {
                    $j = @($g.Group | Where-Object { $_.Kind -eq 'jobs' -and $_.PSObject.Properties['Proof'] -and $_.Proof -eq $true })[0]
                    if (-not $j) { Write-IuLine "$($g.Name): no proof job in the map - nothing started, a natural execution proves it"; continue }
                    if ($j) { $s = Invoke-IuArmCall POST "$(Get-IuResourceUri 'jobs' $j.Name)/start?api-version=$($script:IuApi)" @{}; if (-not "$($s.name)") { throw 'a job start answered no execution name' }; "$($s.name)" } })
            if ($started.Count) { Write-IuState @{ $script:IuTag.Proof = ($started -join ',').Substring(0, [math]::Min(250, ($started -join ',').Length)) } }
        }
        $deadline = (& $script:IuNow).AddMinutes($c.RunBudgetMinutes)
        # 0.2.20: per app, the checks in a row where only the new image gave no answer, and when its new revision first passed
        # (review B M6) - round 4 (2): KEPT across runs (invardia-iu-hang), so an outage between runs never resets them
        $hs0 = ConvertFrom-IuHangState -Value "$($State.Tags[$script:IuTag.HangState])" -Seq ([long]$State.Seq) -Names @($mine | Where-Object Kind -eq 'containerApps' | ForEach-Object Name)
        $hang = $hs0.Hang; $healthySince = $hs0.Since; $woken = @{}; $noted = @{}; $restarted = @{}; $idle = @{}; $unproven = @{}; $noEvidence = @{}
        # 1.2.3: per group, the jobs an earlier run of this set saw complete a run on this very image (kept in its build run tag)
        $doneJobs = @{}
        foreach ($g in $groups) { $doneJobs[$g.Name] = @(Get-IuDoneJobs -Mark "$(@($State.Runs | Where-Object { $_.Kind -eq 'build' -and $_.Key -eq $g.Name })[0].Mark)" -Seq ([long]$State.Seq) -Key $g.Name -Image $imgs[$g.Name] -Jobs @($g.Group | Where-Object Kind -eq 'jobs' | ForEach-Object { "$($_.Name)" })) }
        # round 7 (7): the counters are a help for the NEXT run - a failed write of them is logged, never a rollback
        $hangTag = @{ Saved = "$($State.Tags[$script:IuTag.HangState])" }
        $saveHang = {
            $hv = Format-IuHangState -Seq ([long]$State.Seq) -Hang $hang -Since $healthySince
            if ("$hv" -ne "$($hangTag.Saved)") { try { Write-IuState @{ $script:IuTag.HangState = $hv }; $hangTag.Saved = "$hv" } catch { Write-IuLine "the proof's no-answer counters could not be recorded ($((("$($_.Exception.Message)") -split "`n")[0])) - the proof goes on" } } }
        while ($true) {
            $now = & $script:IuNow; $states = @()
            $ctlCache = $null   # round 4 (2): the controls are asked at most ONCE per proof loop
            foreach ($g in $groups) {
                $img = $imgs[$g.Name]; $ex = @{}; $newImg = @{}; $steps = [System.Collections.Generic.List[string]]::new()
                foreach ($m in @($g.Group | Where-Object Kind -eq 'jobs')) {
                    $ex[$m.Name] = @(Get-IuExecutions $m.Name); $newImg[$m.Name] = $img
                    $ft = ConvertTo-IuTags (Get-IuResource 'jobs' $m.Name)
                    foreach ($e in $ex[$m.Name]) { if (& $script:IuStepDone ([pscustomobject]@{ Name = $m.Name; Tags = $ft }) $e) { $steps.Add("$($e.name)") } }
                }
                $appsOk = $true; $why = ''; $appsTransient = $true; $appsNoAns = $true; $parked = [System.Collections.Generic.List[string]]::new()
                foreach ($a in @($g.Group | Where-Object Kind -eq 'containerApps')) {
                    $rv = Test-IuRevisionProof -C $a -Image $img
                    # 0.2.20 (review B M6): a SCALED-TO-ZERO revision (0 replicas, everything else right) is woken ONCE by a GET of
                    # its health URL before the Healthy gate is judged again - the answer is not judged here
                    # [TO CONFIRM live: how a scaled-to-zero revision reports healthState / runningState]
                    if (-not $rv.Ok -and $rv.PSObject.Properties['StateOnly'] -and $rv.StateOnly -and [int]$rv.Replicas -eq 0 -and -not $woken[$a.Name]) {
                        $woken[$a.Name] = $true
                        $hc = Get-IuHealthSpec -C $a -Entry @(@($map.components) | Where-Object { "$($_.component)" -eq $a.Component })[0]
                        # final review N3: an app WITHOUT a health check is woken too - through its ingress (GET /); then
                        # $script:IuWakeWaitSec before the gate is judged again
                        $fq = "$((Get-IuResource 'containerApps' $a.Name).properties.configuration.ingress.fqdn)"
                        if ($fq) {
                            $wp = if ($hc) { "$($hc.path)" } else { '/' }
                            try { [void](& $script:IuHealth ("https://{0}{1}" -f $fq, $wp)) } catch { }
                            Write-IuLine "$($a.Name): its new revision has 0 replicas - one GET of $(if ($hc) { 'its health URL' } else { 'its ingress' }) to wake it (not judged), then $($script:IuWakeWaitSec) s"
                        } else { Write-IuLine "$($a.Name): its new revision has 0 replicas and no ingress to wake it - its revision is read again" }
                        & $script:IuSleep $script:IuWakeWaitSec
                        $rv = Test-IuRevisionProof -C $a -Image $img
                    }
                    if ($rv.Ok -and $rv.PSObject.Properties['Parked']) { $parked.Add($a.Name) }
                    if ($rv.Ok) { $woken.Remove($a.Name) }   # round 7 (13): it may scale to zero again while another group is proven - woken again then
                    if ($rv.Ok -and -not $healthySince.ContainsKey($a.Name)) { $healthySince[$a.Name] = & $script:IuNow }
                    $h = if ($rv.Ok) { Test-IuHealthy -C $a -Entry @(@($map.components) | Where-Object { "$($_.component)" -eq $a.Component })[0] } else { $rv }
                    $tr = $h.PSObject.Properties['Transient'] -and [bool]$h.Transient
                    # 0.2.20 (IMAGE-UPDATE-0220-1 (2); review A L3): NO answer from the new image (its revision Healthy + Running,
                    # the check asked every minute) is the IMAGE's failure - PERMANENT, red at the $script:IuHangCap-th such check
                    # in a row (no temporary cycles, no waiting out the window) - ONLY when the OLD image answered the pre-swap
                    # probe (the path to the app is proven). The old one silent too = the path is down: TEMPORARY as in 0.2.19
                    # (counted, the set open, the total cap). A wrong status code (a 502 included) is permanent either way.
                    # (review B M6: no-answers count only once the new revision has been Healthy for $script:IuHealthGraceMinutes)
                    $graceOver = $healthySince.ContainsKey($a.Name) -and ((& $script:IuNow) - $healthySince[$a.Name]).TotalMinutes -ge $script:IuHealthGraceMinutes
                    if (-not $h.Ok -and $h.PSObject.Properties['NoAnswer'] -and [bool]$h.NoAnswer -and (Test-IuAnsweredBeforeSwap -Tags $State.Tags -Seq ([long]$State.Seq) -App $a.Name) -and -not $graceOver) {
                        $h = [pscustomobject]@{ Ok = $false; Why = "$($h.Why) - only the new image (within its first $($script:IuHealthGraceMinutes) min as Healthy)"; Transient = $true; NoAnswer = $true }; $tr = $true   # round 8 (4): the window may end here - no control was asked
                    } elseif (-not $h.Ok -and $h.PSObject.Properties['NoAnswer'] -and [bool]$h.NoAnswer -and (Test-IuAnsweredBeforeSwap -Tags $State.Tags -Seq ([long]$State.Seq) -App $a.Name)) {
                        $hang[$a.Name] = [int]$hang[$a.Name] + 1
                        $hw = "$($h.Why) - only the new image hangs (the previous one answered before the swap)"
                        if ($hang[$a.Name] -ge $script:IuHangCap) {
                            # final review N2: before the third counts, something NOT swapped is asked (another app of the
                            # install) - silent too = the path to the apps is down now: TEMPORARY, never the image's fault
                            # round 5 fit F2: under 10 min of this run's proof budget left = no time to ask the control - the run ends
                            # "waiting" (the count kept) and the next run asks it; the image is never blamed for lack of time
                            if ($null -eq $ctlCache -and ($deadline - (& $script:IuNow)).TotalMinutes -lt 10) {
                                & $saveHang
                                Write-IuLine "$($a.Name): a third no-answer, but under 10 min of this run's proof budget is left - the control app is asked by the next run"
                                return [pscustomobject]@{ Exit = 0; Result = 'waiting' }
                            }
                            if ($null -eq $ctlCache) { $ctlCache = @{ V = (& $script:IuControl @($comps) @($imgs.Values) $deadline) } }
                            $ctl = $ctlCache.V
                            # round 7 (2): ONLY an answering control proves it is the image. No control, or an unknown one = it cannot
                            # be told = TEMPORARY too; an image that really hangs ends at the total cap ($script:IuTempCap)
                            if ($ctl -eq $true) { $e = [Exception]::new("$($g.Group[0].Component): $hw ($($hang[$a.Name]) checks in a row; an app that was not swapped answers)"); $e.Data['Permanent'] = $true; $e.Data['Group'] = (Get-IuFailedMark $g.Group[0].Component $g.Group[0].CodeVersion); throw $e }
                            $hw = "$($h.Why) - $(if ($ctl -eq $false) { 'an app that was not swapped gives no answer either (the path)' } else { 'no app that was not swapped could tell whether it is the image' })"
                            $h = [pscustomobject]@{ Ok = $false; Why = $hw; Transient = $true; NoAnswer = $true }; $tr = $true
                        } else { $h = [pscustomobject]@{ Ok = $false; Why = $hw; Transient = $true; NoAnswer = $true }; $tr = $true }   # round 8 (4): only an answering control makes it permanent
                    } elseif ($h.Ok) { $hang[$a.Name] = 0 }
                    # (0.2.19) the apps' failure is temporary only when EVERY failing app got no answer at all
                    if (-not $h.Ok) { $appsOk = $false; $why = $h.Why; $appsTransient = $appsTransient -and $tr; $appsNoAns = $appsNoAns -and $h.PSObject.Properties['NoAnswer'] -and [bool]$h.NoAnswer }
                }
                # round 8 (3): a group whose ONLY proof is parked apps was never exercised on the new image: accepted only when none of
                # them ran before the swap either (said: the log + the heartbeat warning); else it waits, then a TEMPORARY failure
                $idle.Remove($g.Name); $unproven.Remove($g.Name); $noEvidence.Remove($g.Name)
                if ($appsOk -and -not $newImg.Count -and $parked.Count -and $parked.Count -eq @($g.Group).Count) {
                    $was = @($parked | Where-Object { Test-IuAnsweredBeforeSwap -Tags $State.Tags -Seq ([long]$State.Seq) -App "ran:$_" -Key $script:IuTag.Before })
                    if ($was.Count) { $appsOk = $false; $appsNoAns = $false; $why = "$($was[0]) ran before the swap and has no replica on the new image yet - not exercised" }
                    else { $idle[$g.Name] = "$($g.Group[0].Component)" }
                }
                $before = @($newImg.Keys | Where-Object { Test-IuAnsweredBeforeSwap -Tags $State.Tags -Seq ([long]$State.Seq) -App "failed:$_" -Key $script:IuTag.Before })
                $v = Get-IuGroupProof -Executions $ex -NewImages $newImg -StepDone @($steps) -SwappedUtc $State.At -NowUtc $now -MaxMinutes $max -HasJobs ([bool]$newImg.Count) -AppsOk $appsOk -AppsWhy $why -AppsTransient ([bool]$appsTransient) -FailedBefore $before -DoneBefore @($doneJobs[$g.Name])
                foreach ($nj in @($v.NotCounted | Where-Object { $_ -and -not $noted[$_] })) { $noted[$nj] = $true; Write-IuLine "$($nj) failed on the new image, but its last finished run on the image it ran before the swap failed too - not counted against the image, and no proof either" }
                if ($v.State -eq 'red') { $e = [Exception]::new("$($g.Group[0].Component): $($v.Why)"); $e.Data['Group'] = (Get-IuFailedMark $g.Group[0].Component $g.Group[0].CodeVersion); if ($v.Transient) { $e.Data['Transient'] = $true; if ($appsNoAns) { $e.Data['NoAnswer'] = $true } }; throw $e }
                # 1.2.5 (review A): proofJobMayStart - the proof job failed ONCE (a short error, a kill): started one more time, so its second run
                # decides now and not at its next schedule. "One more" is told by its runs on the new image: more than one there = never again
                foreach ($pj in @($g.Group | Where-Object { $map.proofJobMayStart -eq $true -and $_.PSObject.Properties['Proof'] -and $_.Proof -eq $true -and @($v.Once) -contains "$($_.Name)" -and -not $restarted["$($_.Name)"] })) {
                    $since = @($ex[$pj.Name] | Where-Object { $_ -and "$(@($_.properties.template.containers | Where-Object { $_ })[0].image)" -eq $img -and (-not $State.At -or -not (ConvertTo-IuUtc $_.properties.startTime) -or (ConvertTo-IuUtc $_.properties.startTime) -ge $State.At) })
                    if ($since.Count -gt 1) { continue }
                    try {
                        $s2 = Invoke-IuArmCall POST "$(Get-IuResourceUri 'jobs' $pj.Name)/start?api-version=$($script:IuApi)" @{}; $restarted["$($pj.Name)"] = $true
                        Write-IuLine "$($pj.Name) failed once on the new image - started one more time ($($s2.name)): its second run decides"
                    } catch { Write-IuLine "$($pj.Name) could not be started a second time ($((("$($_.Exception.Message)") -split "`n")[0])) - tried again" }
                }
                if ($v.State -eq 'once' -and @($g.Group | Where-Object { $restarted["$($_.Name)"] }).Count) { $v.State = 'wait' }   # its second run was started in this run: waited for here, within the run's budget
                foreach ($lf in @($v.Late | Where-Object { $_ -and -not $noted["late|$($_.Job)"] })) { $noted["late|$($lf.Job)"] = $true; Write-IuLine $(if ($lf.First) { "$($lf.Job) failed once on the new image and then completed a run on it - not counted against the image: $($lf.Why)" } else { "$($lf.Job) completed a run on the new image before - its later failure is not counted against the image: $($lf.Why)" }) }
                # 1.2.3: a job that completed a run on this image is remembered for the next runs, in the group's own build run tag (no tag
                # more; it goes with the sequence). A failed write is a line - this run still knows it
                $fresh = @($v.Done | Where-Object { $_ -and $doneJobs[$g.Name] -notcontains $_ })
                if ($fresh.Count) {
                    $doneJobs[$g.Name] = @(@($doneJobs[$g.Name]) + $fresh | Where-Object { $_ }); $rk = "$($script:IuTag.Run)$($g.Name)"
                    $rv = Add-IuDoneMark -Tag "$($State.Tags[$rk])" -Seq ([long]$State.Seq) -Key $g.Name -Image $img -Jobs $doneJobs[$g.Name]
                    if ($rv -and $rv -cne "$($State.Tags[$rk])") { try { Write-IuState @{ $rk = $rv }; $State.Tags[$rk] = $rv } catch { Write-IuLine "the completed run of $($fresh -join ', ') could not be recorded ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run reads the executions again" } }
                }
                # 1.1.1 (IU-NO-RUN-WAITS-1): no evidence = never red for lack of time - waiting (the swap kept) or, past the ceiling
                # with no run at all, accepted with a warning
                if ($v.State -eq 'unproven') { $unproven[$g.Name] = "$($g.Group[0].Component)" }
                if ($v.State -in 'norun', 'pending', 'once') { $noEvidence[$g.Name] = "$($g.Group[0].Component): $($v.Why)" }
                $states += $v.State
            }
            # round 4 (2): the counters kept for the next run (written only when they changed)
            & $saveHang
            # 1.2.3: the whole proof was read: the error of an earlier run that could not read it goes - exactly that text, read again
            # right before the write (never another error)
            $unread = { param($x) ("$x".StartsWith($script:IuUnreadHead, [StringComparison]::Ordinal) -and "$x".EndsWith($script:IuUnreadTail, [StringComparison]::Ordinal)) -or "$x".StartsWith($script:IuMemoryReason, [StringComparison]::Ordinal) }
            if (& $unread $State.Tags[$script:IuTag.Error]) {
                try { if (& $unread (Read-IuState).Tags[$script:IuTag.Error]) { Write-IuState @{ $script:IuTag.Error = $null } }; $State.Tags.Remove($script:IuTag.Error) }
                catch { Write-IuLine "the old read error could not be cleared ($((("$($_.Exception.Message)") -split "`n")[0])) - tried again" }
            }
            if (@($states | Where-Object { $_ -notin 'green', 'unproven' }).Count -eq 0) { Write-IuLine "proven: every image group ($($groups.Count)) completed a step on its new image$(if ($unproven.Count) { " - $($unproven.Count) of them accepted with no proof run (see the warning)" })"; break }
            # 1.1.1: every group left has NO evidence yet (no run on the new image, or one still running) - nothing to wait for in
            # this run: it ends "waiting", the phase stays proving with the swap kept, the next run (15 min) reads it again
            if (@($states | Where-Object { $_ -notin 'green', 'unproven', 'norun', 'pending', 'once' }).Count -eq 0) {
                foreach ($w in @($noEvidence.Values | Sort-Object)) { Write-IuLine "proof waiting - $w; the next run reads it again" }
                # review (1.1.1): a wait this long is SAID (imageUpdateWarning, hourly at most) - never silent until the ceiling
                $waited = if ($State.At) { (& $script:IuNow) - $State.At } else { [timespan]::Zero }
                if ($waited.TotalMinutes -ge $script:IuUnreadWarnMinutes) {
                    $wt = ConvertTo-IuReasonText -Text "no proof yet: $(@($noEvidence.Values | Sort-Object)[0] -replace ' \(\d+ min\)', '')" -Suffix " (swapped $([int][math]::Floor($waited.TotalHours)) h ago; the image stays, $(if ($states -contains 'once') { 'the next run of that job decides' } else { 'no rollback for lack of a run' }))"
                    if ("$($State.Tags[$script:IuTag.RbWarn])" -ne $wt) { try { Write-IuState @{ $script:IuTag.RbWarn = $wt } } catch { Write-IuLine "the waiting warning could not be recorded ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
                }
                return [pscustomobject]@{ Exit = 0; Result = 'waiting' }
            }
            if ((& $script:IuNow) -ge $deadline) { Write-IuLine 'proof waiting - the next run reads it again'; return [pscustomobject]@{ Exit = 0; Result = 'waiting' } }
            & $script:IuSleep 60
        }
    } catch {
        # round 7 (8): the PROOF could not be read (ARM 429 / 5xx / network, after the retries of Invoke-IuArmRaw) - that says
        # nothing about the new image: nothing is rolled back, the phase stays proving, the next run reads it again
        # (a verdict of the proof itself carries Data Transient / Permanent or neither a status nor a network error)
        if (-not $_.Exception.Data['Transient'] -and (Test-IuTransientError $_.Exception)) {
            Write-IuLine "the proof could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - nothing rolled back, the next run reads it again"
            if (Test-IuMemoryText "$($_.Exception.Message)") { if (-not (Test-IuReasonKept -Tags $State.Tags -Seq ([long]$State.Seq))) { try { Write-IuState @{ $script:IuTag.Error = "$($script:IuMemoryReason): the proof was not read - the new image stays, read again by the next run" } } catch { } } }   # 1.2.5: said at once
            # round 8 (5): this long after the swap it is SAID (still no rollback, the phase is kept)
            elseif ($State.At -and ((& $script:IuNow) - $State.At).TotalMinutes -ge $script:IuUnreadWarnMinutes) {
                $et = ConvertTo-IuReasonText -Text "$($script:IuUnreadHead)$((("$($_.Exception.Message)") -split "`n")[0])" -Suffix " (swapped $($State.At.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture))$($script:IuUnreadTail)"
                if ("$($State.Tags[$script:IuTag.Error])" -ne $et) { try { Write-IuState @{ $script:IuTag.Error = $et } } catch { } }
            }
            return [pscustomobject]@{ Exit = 0; Result = 'waiting' }
        }
        # 0.2.19: a health check with NO answer = TEMPORARY; a wrong status code or a job failing its own check stays permanent
        Invoke-IuRollback -Seq $State.Seq -Why "the proof failed: $((("$($_.Exception.Message)") -split "`n")[0])" -Transient:(Test-IuTransientError $_.Exception) -NoAnswer:([bool]$_.Exception.Data['NoAnswer']) -Dropped:([bool]$_.Exception.Data['Dropped']) -Group "$($_.Exception.Data['Group'])"
        return [pscustomobject]@{ Exit = 4; Result = $(if ([bool]$_.Exception.Data['Dropped']) { 'dropped' } else { 'rolled-back' }) }
    }
    Invoke-IuStepHook 'proven' ''
    # 1.1.0 (IMAGE-JOB-SELF-SWAP-1, owner 2026-12-18 "no gaps"): THIS job LAST - every other resource of the sequence is swapped
    # and proven now. A template PATCH only: this execution is never cancelled and finishes on its own image; the NEXT one runs the
    # new image and checks itself first. A failure is a warning - nothing of the above is undone. (Before the prune: the clean-up
    # then keeps the job's new image as in use, and its old one while this execution runs it.)
    $selfRepos = @()
    foreach ($me in @($comps | Where-Object { Test-IuSelfRow $_ })) {
        $k = Get-IuGroupKey $me.Component $me.CodeVersion
        if (-not $imgs.ContainsKey($k)) { continue }
        # 1.2.4: alone in its entry and, on this set, put back / broken, or in the backoff after a failed write (a run that died before
        # "done"): its own write is left out here, the rest is finished
        if ((Test-IuSelfOwnEntry) -and (Test-IuSelfOut -Value "$($State.Tags[$script:IuTag.Self])" -Seq ([long]$State.Seq) -Own -NowUtc (& $script:IuNow))) { Write-IuLine "$($me.Name) (this job itself) is not moved now - see its record on this set"; continue }
        # the signed set again, for the live read of the job's new base its record is rewritten from (none = the short record)
        $selfSet = try { $b0 = Get-IuBaseSet; if ($b0.Ok) { $b0.Set } else { $null } } catch { $null }
        if ((Invoke-IuSelfSwap -Row $me -Image $imgs[$k] -Seq ([long]$State.Seq) -Set $selfSet) -eq 'swapped') { $selfRepos += (ConvertFrom-IuImageRef $imgs[$k]).Repo }
    }
    # DONE: the ONE prune of this registry (after the proof: the anchors may go), then the state
    $script:IuPruneResult = $null
    Invoke-IuPrune -Repos @(@($mine | ForEach-Object { (ConvertFrom-IuImageRef $_.Image).Repo }) + @($selfRepos))
    $pruneTag = Format-IuPruneTag $script:IuPruneResult   # 1.0.0: Update.imagePrune for the product's heartbeat (Get-IuHeartbeat)
    $os = @($State.Runs | ForEach-Object { $n = 0; [void][int]::TryParse("$($_.Os)", [ref]$n); $n } | Measure-Object -Maximum).Maximum
    $s = Clear-IuRunState $State; $s[$script:IuTag.Phase] = 'done'; $s[$script:IuTag.Proof] = $null; $s[$script:IuTag.Tries] = $null; $s[$script:IuTag.PreSwap] = $null; $s[$script:IuTag.Before] = $null; $s[$script:IuTag.HangState] = $null; $s[$script:IuTag.Drops] = $null
    if ($pruneTag) {
        $s[$script:IuTag.Prune] = $pruneTag
        # 1.0.0 (review): the APPLIED swap this clean-up follows (Update.imagePrune.swapUtc - what Control status judges it by)
        $s[$script:IuTag.SwapAt] = $(if ($State.At) { $State.At.ToUniversalTime().ToString('o') } else { (& $script:IuNow).ToString('o') })
        $po = Get-IuPruneOutcomeTags -Result $script:IuPruneResult -Tags @{} -NowUtc (& $script:IuNow); foreach ($k in $po.Keys) { $s[$k] = $po[$k] }
    }
    # 1.0.0 (review H1): the groups this sequence rebuilt as behind are recorded for the set - still unknown later = blocked
    $bpl = @(Get-IuSetHashes -Value "$($State.Tags[$script:IuTag.BehindPlan])" -Seq ([long]$State.Seq))
    if ($bpl.Count) { $s[$script:IuTag.Behind] = Format-IuSetHashes -Seq ([long]$State.Seq) -Hashes (@(Get-IuSetHashes -Value "$($State.Tags[$script:IuTag.Behind])" -Seq ([long]$State.Seq)) + $bpl); $s[$script:IuTag.BehindPlan] = $null }
    $idleText =if ($idle.Count) { "not exercised: $(@($idle.Values | Sort-Object -Unique | Select-Object -First 5) -join ', ') - every app of it is parked (0 replicas), the new image is provisioned but has not run yet" } else { '' }
    # 1.1.1 (IU-NO-RUN-WAITS-1): a group with no proof run for $script:IuNoRunCeilingHours h was accepted - said in imageUpdateWarning
    if ($unproven.Count) { $idleText = (@("no proof run of $(@($unproven.Values | Sort-Object -Unique | Select-Object -First 5) -join ', ') for $($script:IuNoRunCeilingHours) h - the image stays; the product's map should name a job that runs regularly", $idleText) | Where-Object { $_ }) -join ' | ' }
    if ($idleText) { Write-IuLine "WARNING: $idleText" }
    $s[$script:IuTag.RbWarn] = $(if ($idleText) { ConvertTo-IuReasonText $idleText } else { $null })
    $na = Get-IuNoAnswer -Tags $State.Tags -Seq ([long]$State.Seq)   # round 8 (7): another code's count and time are kept
    $s[$script:IuTag.NoAns] = Format-IuNoAnswer -Counts $na.Counts -Seq ([long]$State.Seq) -NowUtc $(if ($na.At) { $na.At } else { & $script:IuNow }) -Without @($State.Runs | Where-Object Kind -eq 'build' | ForEach-Object { "$($_.Code)" })
    # round 3 (F6): proven = ONLY the proven groups' codes start their temporary count again (another code's count is kept;
    # the shared overflow count "*" is kept - it cannot be split)
    $tc = Get-IuTempCounts -Tags $State.Tags -Seq ([long]$State.Seq)
    if ($tc.Count) {
        foreach ($cd in @($State.Runs | Where-Object Kind -eq 'build' | ForEach-Object { "$($_.Code)"; Get-IuBuildKey "$($_.Component)" "$($_.Code)" } | Select-Object -Unique)) { $tc.Remove($cd) }
        $s[$script:IuTag.Temp] = Format-IuTempCounts $tc ([long]$State.Seq)
        if (-not $tc.Count) { $s[$script:IuTag.TempWhy] = $null; $s[$script:IuTag.TempAt] = $null }   # 1.0.0 review: a later outage gets its own 3 h
    }
    if ($os -gt 0) {
        # the OS refresh is recorded PER GROUP, only for the groups ACTUALLY refreshed (their run carries the os value) - a
        # skipped group (e.g. a newer running base) is never counted (0.2.10). 0.2.11: THIS run's groups first, then the
        # earlier ones that STILL exist (a group of an old code version is dropped - the list never fills up); once every
        # existing group is refreshed, the install-wide value advances and the list is cleared
        $existing = @($comps | ForEach-Object { Get-IuGroupHash (Get-IuGroupKey $_.Component $_.CodeVersion) } | Select-Object -Unique)
        $now = @($State.Runs | Where-Object { $_.Kind -eq 'build' -and "$($_.Os)" -eq "$os" } | ForEach-Object { Get-IuGroupHash $_.Key })
        $hs = @(@($now) + @(Get-IuOsDone -Tags $State.Tags -Os $os | Where-Object { $existing -contains $_ }) | Select-Object -Unique)
        # (0.2.13) the install-wide value is NEVER advanced here: the set stays open after every proof, and only the
        # nothing-to-move close - which judges every group - advances it
        $od = Set-IuOsDone -Os $os -Hashes $hs
        foreach ($k in $od.Keys) { $s[$k] = $od[$k] }
    }
    # THE CLOSE INVARIANT (0.2.13): a proof NEVER closes a set - it always leaves it OPEN, so the ONLY way a set closes is
    # the nothing-to-move path of the next run, which judges EVERY group again (a resource moved to new code or a new
    # resource that appeared during the proof window is then planned). A proof that applied everything is followed by ONE
    # cheap confirming run.
    $s[$script:IuTag.Open] = "$($State.Seq)"
    Write-IuState $s
    $line = 'proven and done'
    try { $bs = Get-IuBaseSet; if ($bs.Ok) { $line += ': ' + (New-IuSecurityLine @(foreach ($b in @($bs.Set.bases)) { $i = & $script:IuRegistry "$($b.repo)" "$($b.digest)"; [pscustomobject]@{ Repo = "$($b.repo)"; Tag = "$($b.tag)"; To = "$($b.digest)"; Created = (ConvertTo-IuUtc $i.Created); Version = "$($i.Version)" } })) } } catch { }
    Write-IuLine (Assert-IuSecurityText -Text $line -CodeVersions @($comps.CodeVersion))
    Invoke-IuStepHook 'done' ''
    # other groups were applied, but a group of THIS set failed for good (a permanent error): the run is FAILED (exit 3) in
    # this run too (0.2.11) - never a green "applied" with a failed pair
    # ANY failed pair of this set left (0.2.12): the run is FAILED - never a green "applied". A failed code that no resource
    # runs any more is cleared by the NEXT run's plan, which then judges the new code in that same run (never here: the
    # updater may have moved it during the build / proof, and that new code was never judged)
    if (@("$($State.Failed)" -split ',' | Where-Object { $_ -like "$($State.Seq):*" }).Count) { Write-IuLine 'FAILED: other image groups were applied, but a group of this set failed'; return [pscustomobject]@{ Exit = 3; Result = 'failed' } }
    [pscustomobject]@{ Exit = 0; Result = 'applied' }
}

function Get-IuEarlierRun {
    <# ONE RUN AT A TIME (0.2.19): the schedule starts the job every 15 min and a proof (up to proofMaxMinutes, 120 at most) or a
       build wait can outlast that. The run reads its OWN job's executions: an EARLIER one still Running / Processing -> its name
       (this run must exit "waiting" and write nothing), else ''. Earlier = started before this execution (its name from
       CONTAINER_APP_JOB_EXECUTION_NAME, the seam $script:IuSelfExecution; the same start: the lower name). This execution not
       listed yet = every other running one is earlier. Its name unknown = another running one that started at least
       $script:IuOverlapGraceMinutes before now. One running longer than the hard stop + 10 min is not counted (the process
       ended itself; Azure may still show it). FAIL SAFE (review A F6): a running one WITHOUT a start time counts as earlier -
       0.2.20: unless its CREATION time (Get-IuExecutionCreated) is past the hard stop + 10 min: then it is not counted and is
       listed in $script:IuAgedOut (the run names it in the heartbeat warning).
       A read that fails - 403 (the job's identity needs Microsoft.App/jobs/executions/read on its OWN job, review B 2) or an
       EMPTY list while this very run is running - THROWS (the caller records it, never a silent retry). #>
    $c = $script:IuCfg; $now = & $script:IuNow
    $script:IuAgedOut = [System.Collections.Generic.List[object]]::new()
    $mine = "$(& $script:IuSelfExecution)".Trim()
    $all = @(Get-IuExecutions $c.SelfJob)
    # an EMPTY list (round 3, F7): the first sighting is never a verdict - read again once after 30 s; empty TWICE in a row =
    # THROWS marked Empty (the caller says it); a list on the second read = go on with it
    if (-not $all.Count) {
        Write-IuLine "the list of its own executions came back empty - read again in 30 s"
        & $script:IuSleep 30
        $all = @(Get-IuExecutions $c.SelfJob)
        if (-not $all.Count) { $e = [Exception]::new('the list of its own executions came back EMPTY twice in a row although this run is one of them'); $e.Data['Empty'] = $true; throw $e }
    }
    $me = if ($mine) { @($all | Where-Object { "$($_.name)" -eq $mine })[0] } else { $null }
    $myStart = if ($me) { ConvertTo-IuUtc $me.properties.startTime } else { $null }
    $stale = $c.HardStopMinutes + 10
    # 0.2.20 (review A L2): a start-less one is aged against the hard stop + 10 min + the job's OWN replicaTimeout (a long
    # pending execution may still start and run that long) - read only when there is one; an unreadable job = never aged
    $pending = @($all | Where-Object { "$($_.properties.status)" -in 'Running', 'Processing' -and "$($_.name)" -ne $mine -and -not (ConvertTo-IuUtc $_.properties.startTime) })
    $noStartLimit = if ($pending.Count) { Get-IuNoStartAgeLimit } else { -1 }
    $other = @($all | Where-Object { "$($_.properties.status)" -in 'Running', 'Processing' -and "$($_.name)" -ne $mine } | ForEach-Object {
            $s = ConvertTo-IuUtc $_.properties.startTime
            if (-not $s) {
                # 0.2.20 (IMAGE-UPDATE-0220-1 (3)): NO start time - aged out by its CREATION time (the scheduled time its name
                # carries); past the limit above it is not counted and is named (the heartbeat warning). No creation time
                # either (a manual execution) = still counted as earlier (fail safe, review A F6)
                $cr = Get-IuExecutionCreated -Name "$($_.name)" -Job $c.SelfJob -NowUtc $now
                if ($cr -and $noStartLimit -gt 0 -and ($now - $cr).TotalMinutes -ge $noStartLimit) { $script:IuAgedOut.Add([pscustomobject]@{ Name = "$($_.name)"; Created = $cr }); return }
            }
            if (-not $s -or ($now - $s).TotalMinutes -lt $stale) { [pscustomobject]@{ Name = "$($_.name)"; Start = $s } } })
    foreach ($x in $script:IuAgedOut) { Write-IuLine "$($x.Name) shows Running with NO start time, created $($x.Created.ToString('o')) - past the hard stop + 10 min + the job's replica timeout ($noStartLimit min), not counted" }
    $earlier = @($other | Where-Object {
            if (-not $_.Start) { $true }
            elseif (-not $mine) { ($now - $_.Start).TotalMinutes -ge $script:IuOverlapGraceMinutes }
            elseif (-not $myStart) { $true }
            else { $_.Start -lt $myStart -or ($_.Start -eq $myStart -and [string]::CompareOrdinal($_.Name, $mine) -lt 0) } })
    if ($earlier.Count) { "$($earlier[0].Name)" } else { '' }
}

function Get-IuNoStartAgeLimit {
    <# 0.2.20 (review A L2): the age in minutes past which an own execution with NO start time is not counted - the hard stop
       + 10 min + the job's OWN configuration.replicaTimeout (seconds, rounded up). The job cannot be read = -1 (never aged). #>
    $c = $script:IuCfg
    $rt = 0
    try { $j = Get-IuResource 'jobs' $c.SelfJob; if (-not [int]::TryParse("$($j.properties.configuration.replicaTimeout)", [ref]$rt) -or $rt -lt 0) { $rt = 0 } } catch { return -1 }
    [int]($c.HardStopMinutes + 10 + [math]::Ceiling($rt / 60.0))
}
function Get-IuExecutionCreated {
    <# PURE (0.2.20). The creation time of one of its own executions, from its NAME: Container Apps names a SCHEDULED execution
       "<job>-<scheduled time in minutes since 1970-01-01 UTC>" (the Kubernetes CronJob rule; the executions list carries no
       creation time - REST 2025-01-01: status, startTime, endTime, template only). A manual / event execution ("<job>-<random>")
       has none -> $null. A value outside 2020 .. now + 1 day = $null (never a guess). #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Job, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not $Name.StartsWith("$Job-", [StringComparison]::Ordinal)) { return $null }
    $sfx = $Name.Substring($Job.Length + 1)
    if ($sfx -notmatch '^\d{7,10}\z') { return $null }
    $t = [datetime]::SpecifyKind([datetime]'1970-01-01', [DateTimeKind]::Utc).AddMinutes([double]$sfx)
    if ($t.Year -lt 2020 -or $t -gt $NowUtc.AddDays(1)) { return $null }
    $t
}

function Get-IuExecutionTrigger {
    <# 0.2.20 (IMAGE-UPDATE-0220-1 (e)): how THIS execution was started -> @{ Type = 'Manual' | 'Schedule' | 'Unknown'; Why }.
       A job execution carries no trigger type (REST 2025-01-01), so MANUAL is proven, never assumed: this execution is
       listed by its own name, its name is not a scheduled one (Get-IuExecutionCreated), its OWN container command / args
       carry -ResetFailed, and the JOB's template carries none. Anything else is not Manual. #>
    $c = $script:IuCfg
    $mine = "$(& $script:IuSelfExecution)".Trim()
    if (-not $mine) { return [pscustomobject]@{ Type = 'Unknown'; Why = 'this execution''s name is not known (CONTAINER_APP_JOB_EXECUTION_NAME)' } }
    $me = @(Get-IuExecutions $c.SelfJob | Where-Object { "$($_.name)" -eq $mine })[0]
    if (-not $me) { return [pscustomobject]@{ Type = 'Unknown'; Why = "this execution ($mine) is not listed" } }
    if (Get-IuExecutionCreated -Name $mine -Job $c.SelfJob -NowUtc (& $script:IuNow)) { return [pscustomobject]@{ Type = 'Schedule'; Why = "$mine is a scheduled execution" } }
    $words = { param($t) @(foreach ($k in @($t.containers) + @($t.initContainers)) { if ($k) { @($k.command) + @($k.args) | Where-Object { $_ } | ForEach-Object { "$_" } } }) }
    # review A L4 / final review N6: -ResetFailed and ONLY its real abbreviations (any prefix PowerShell accepts: -R, -Re ...
    # -ResetF ..., optionally -Name:value) - per WORD, never a substring of another word (-Run, -Remote are not it)
    # (review A L9: every form of the parameter PowerShell accepts is read)
    $resetWord = '(?i)^[-\u2013\u2014\u2015]R(e(s(e(t(F(a(i(l(e(d)?)?)?)?)?)?)?)?)?)?(:.*)?\z'
    # review A L4: no template may set CONTAINER_APP_JOB_EXECUTION_NAME itself - only Azure does
    $setsName = { param($t) @(foreach ($k in @($t.containers) + @($t.initContainers)) { if ($k) { @($k.env) | Where-Object { $_ -and "$($_.name)" -ieq 'CONTAINER_APP_JOB_EXECUTION_NAME' } } }).Count -gt 0 }
    if (& $setsName $me.properties.template) { return [pscustomobject]@{ Type = 'Unknown'; Why = "$mine sets CONTAINER_APP_JOB_EXECUTION_NAME itself - refused" } }
    $hasReset = { param($list) [bool]@(@($list) | ForEach-Object { "$_" -split '\s+' } | ForEach-Object { "$_".TrimEnd(';') } | Where-Object { $_ -match $resetWord }).Count }
    if (-not (& $hasReset @(& $words $me.properties.template))) { return [pscustomobject]@{ Type = 'Unknown'; Why = "$mine was not started with its own -ResetFailed argument" } }
    $job = Get-IuResource 'jobs' $c.SelfJob
    if (& $setsName $job.properties.template) { return [pscustomobject]@{ Type = 'Unknown'; Why = 'the job''s own template sets CONTAINER_APP_JOB_EXECUTION_NAME - remove it' } }
    if (& $hasReset @(& $words $job.properties.template)) { return [pscustomobject]@{ Type = 'Schedule'; Why = 'the job''s own template carries -ResetFailed or an abbreviation of it - every scheduled run would reset; remove it from the job''s template' } }
    [pscustomobject]@{ Type = 'Manual'; Why = '' }
}

function Test-IuOwnJob {
    <# The job runs as the product's OWN job (the map's job.name) - never a new one. THROWS otherwise. #>
    $c = $script:IuCfg
    if ($c.SelfJob -ne "$($c.Map.job.name)") { throw "this job must run as the product's job '$($c.Map.job.name)', not '$($c.SelfJob)'" }
}

function Invoke-IuResetFailed {
    <# STAFF RESET (0.2.19) of ONE (set, code) pair marked failed for good ("<seq>:<code>" - the code exactly as the tool wrote
       it, any version text without , | = or a space; or "<seq>:*" when the list carries the overflow marker): the pair leaves
       invardia-iu-failed, and ONLY that pair's own state is cleared (review A F5): its temporary count (0.2.20: the set's
       shared "*" count is kept - only "<seq>:*" clears it), and that SET's tries / backoff - another set's are kept; the
       heartbeat error is left (the next run clears or replaces it). The set is OPENED so the next run plans it again.
       Audited: a log line + invardia-iu-reset "<pair>|<time>|<execution>". Refused (THROWS, nothing written) while an earlier
       run is still running, when the job is not the product's own, when this execution is not a MANUAL one (0.2.20,
       Get-IuExecutionTrigger), or a run is mid-step. A pair that is not marked = a line, nothing written. #>
    param([Parameter(Mandatory)][string]$Pair)
    if ($Pair -notmatch '^(\d{1,18}):(\*|[^,|=\s]{1,64})\z') { throw "-ResetFailed takes ONE '<sequence>:<code version>' pair (e.g. 49:2.1.133), or '<sequence>:*'" }
    $seq = [long]$Matches[1]; $code = $Matches[2]
    $busy = Get-IuEarlierRun
    if ($busy) { throw "an earlier run ($busy) is still running - nothing reset; run the reset again when it ends" }
    Test-IuOwnJob
    # 0.2.20 (IMAGE-UPDATE-0220-1 (e)): ONLY a MANUAL execution resets - never a scheduled run (Get-IuExecutionTrigger)
    $tr = Get-IuExecutionTrigger
    if ($tr.Type -ne 'Manual') { throw "-ResetFailed runs only in a MANUAL execution of the job (this one: $($tr.Type) - $($tr.Why)) - nothing reset" }
    $st = Read-IuState
    if ($st.Phase -notin '', 'done') { throw "a run is mid-step (phase $($st.Phase)) - nothing reset; run the reset again when it is done" }
    $list = @("$($st.Failed)" -split ',' | Where-Object { $_ })
    $who = "$(& $script:IuSelfExecution)".Trim(); if (-not $who) { $who = 'unknown execution' }
    $pastList = @("$($st.Tags[$script:IuTag.FailedPast])" -split ',' | Where-Object { $_ })   # round 7 (14)
    if ($list -notcontains $Pair -and $pastList -notcontains $Pair) {
        $hint = if ($list -contains "$($seq):*") { " - this set carries '$($seq):*' (every code counted failed): reset '$($seq):*'" } else { '' }
        Write-IuLine "STAFF RESET by $($who): $Pair is not marked failed (marked: '$($st.Failed)')$hint - nothing changed"
        return [pscustomobject]@{ Exit = 0; Result = 'nothing-reset' }
    }
    $left = @($list | Where-Object { $_ -ne $Pair })
    $s = @{ $script:IuTag.Failed = $(if ($left.Count) { $left -join ',' } else { $null })
        $script:IuTag.Reset = "$Pair|$((& $script:IuNow).ToString('o'))|$who" }
    if ($pastList -contains $Pair) { $pl = @($pastList | Where-Object { $_ -ne $Pair }); $s[$script:IuTag.FailedPast] = $(if ($pl.Count) { $pl -join ',' } else { $null }) }
    # only THIS set's tries and backoff (another set's are kept)
    if ("$($st.Tags[$script:IuTag.Tries])" -match '^(\d{1,18}):' -and [long]$Matches[1] -eq $seq) { $s[$script:IuTag.Tries] = $null }
    if ("$($st.Tags[$script:IuTag.PlanTries])" -match '^(\d{1,18}):' -and [long]$Matches[1] -eq $seq) { $s[$script:IuTag.PlanTries] = $null }
    # only THIS pair's temporary count ('*' = every code of the set)
    $counts = Get-IuTempCounts -Tags $st.Tags -Seq $seq
    if ($counts.Count) {
        # 0.2.20 (IMAGE-UPDATE-0220-1 (d)): a specific code clears ITS count only - the set's shared overflow count "*" (every
        # code's) is kept; ONLY '<seq>:*' clears it (round 3's F5 cleared it with any pair: one code's reset reopened them all)
        # 1.2.5: the pair's Failed builds go too (one group; a bare code = every entry of the map on it)
        if ($code -eq '*') { $counts.Clear() } else {
            $counts.Remove($code)
            if ($code -match '^([^~]+)~(.+)\z') { $counts.Remove((Get-IuBuildKey $Matches[1] $Matches[2])) } else { foreach ($e in @($script:IuCfg.Map.components)) { $counts.Remove((Get-IuBuildKey "$($e.component)" $code)) } }
        }
        $s[$script:IuTag.Temp] = Format-IuTempCounts $counts $seq
        if (-not $counts.Count) { $s[$script:IuTag.TempWhy] = $null; $s[$script:IuTag.TempAt] = $null }
    }
    if ($seq -eq $st.Seq) { $s[$script:IuTag.Open] = "$seq" }
    Write-IuState $s
    Write-IuLine "STAFF RESET by $($who): the failed pair $Pair is cleared (still marked: '$($left -join ',')') - the next run plans base set $seq again"
    [pscustomobject]@{ Exit = 0; Result = 'reset' }
}

function Invoke-IuRun {
    <# ONE execution, its outcome recorded on the job (invardia-iu-result) for the product's heartbeat - a failure always
       counts. -> @{ Exit; Result }. A run that found an earlier one still running (NoWrite) records nothing at all. #>
    $script:IuUpdaterWaited = $false; $script:IuUpdaterSeen = $false; $script:IuMarkerStaleSince = $null; $script:IuPoolLoweredThisRun = $false
    # 0.2.21 (delta F7): per updater resource, the marker value and when this tool first saw it (the stale-marker clock when
    # the marker carries no time)
    $st0 = try { Read-IuState } catch { $null }
    $script:IuUpdSeenRaw = if ($st0) { "$($st0.Tags[$script:IuTag.UpdSeen])" } else { '' }
    $script:IuUpdSeenPrev = ConvertFrom-IuUpdSeen $script:IuUpdSeenRaw
    # round 7 (3): only what THIS run sees mid-roll stays (one not read by the run itself is read at its end, below)
    $script:IuUpdSeenNow = @{}; $script:IuUpdSeenRead.Clear()
    try { $r = Invoke-IuRunCore }
    catch {
        # 0.2.20: the product updater went mid-roll right before a resource write - nothing was written: WAITING, never a failure
        if (Test-IuUpdaterBusy $_.Exception) { $script:IuUpdaterWaited = $true; Write-IuLine "$((("$($_.Exception.Message)") -split "`n")[0]) - this run waits"; $r = [pscustomobject]@{ Exit = 0; Result = 'waiting' } }
        else {
            try { Write-IuState @{ $script:IuTag.Result = $(if (Test-IuTransientError $_.Exception) { 'retry' } else { 'failed' }) } } catch { }   # 1.2.5: the next run goes on by itself
            # 0.2.21 (PIM A1): a failure with no ACR run in flight scales the pool this job raised back down
            try { if ((Read-IuState).Phase -ne 'building') { Invoke-IuPoolDown } } catch { }
            throw
        }
    } finally {
        # the vendor zips this run downloaded (VENDOR-ONLY-PART-1): gone when the run ends, success or failure (the builds were
        # uploaded within the run; a later run downloads again)
        foreach ($f in @($script:IuVendorFiles)) { try { Remove-Item -LiteralPath $f -Force -ErrorAction Stop } catch { } }
        $script:IuVendorFiles.Clear()
    }
    if ($r.PSObject.Properties['NoWrite'] -and $r.NoWrite) { return $r }
    $hb = if ($r.Result -in $script:IuHbResults) { $r.Result } else { 'failed' }
    # 0.2.20 (review B M4): a wait for the product's updater records WHEN it was first seen (invardia-iu-updwait); the
    # heartbeat warns from $script:IuUpdaterWarnMinutes on; a run not held by the updater clears it
    $rec = @{ $script:IuTag.Result = $hb }
    try {
        $was = "$((Read-IuState).Tags[$script:IuTag.UpdWait])"
        # (0.2.21: a marker seen mid-roll - waited for or ignored as stale - keeps its first sighting; only a run that saw none clears it)
        if ($script:IuUpdaterWaited -or $script:IuUpdaterSeen) { if (-not $was) { $rec[$script:IuTag.UpdWait] = (& $script:IuNow).ToString('o') } }
        elseif ($was) { $rec[$script:IuTag.UpdWait] = $null }
        # delta F7: the per-resource first sightings (only what this run saw changes; a resource read idle leaves the list)
        # round 7 (3): a sighting kept from an earlier run whose marker THIS run did not read (e.g. "nothing new") is read now: the
        # same value still there = kept; idle, another value, unreadable or no longer in the map = dropped. Else an old "rolling"
        # would lend its age to the next roll, days later, and a live roll would count as stale at once
        foreach ($n in @($script:IuUpdSeenPrev.Keys | Where-Object { -not $script:IuUpdSeenRead.Contains($_) })) {
            $urs = @(@($script:IuCfg.Map.components) | Where-Object { "$($_.component)" -eq "$($script:IuCfg.Map.updaterComponent)" } | ForEach-Object { @($_.resources) } | Where-Object { "$($_.name)" -eq $n })[0]
            $val = if ($urs) { try { "$(Get-IuTagValue -Tags (ConvertTo-IuTags (Get-IuResource (Get-IuKind "$($urs.kind)") $n)) -Key 'updaterPhase' -NewName $script:IuTag.UpdaterPhase)".Trim() } catch { '' } } else { '' }
            if ($val -and (Get-IuGroupHash $val) -eq $script:IuUpdSeenPrev[$n].Hash) { $script:IuUpdSeenNow[$n] = $script:IuUpdSeenPrev[$n] }
        }
        $nowSeen = Format-IuUpdSeen $script:IuUpdSeenNow
        if ("$nowSeen" -ne "$($script:IuUpdSeenRaw)") { $rec[$script:IuTag.UpdSeen] = $(if ($nowSeen) { $nowSeen } else { $null }) }
        if ("$((Read-IuState).Tags[$script:IuTag.UpdVal])") { $rec[$script:IuTag.UpdVal] = $null }   # (the round-2 form, replaced)
        $wasStale = "$((Read-IuState).Tags[$script:IuTag.UpdStale])"
        if ($script:IuMarkerStaleSince) { $rec[$script:IuTag.UpdStale] = $script:IuMarkerStaleSince.ToString('o') } elseif ($wasStale) { $rec[$script:IuTag.UpdStale] = $null }
    } catch { }
    try { Write-IuState $rec } catch { Write-IuLine "the outcome could not be recorded on the job ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    $r
}

function Invoke-IuRunCore {
    $c = $script:IuCfg
    # ONE AT A TIME (0.2.19), FIRST (review A F7: nothing is written while another run is going - not even a failed name check):
    # an earlier execution still running = this one exits "waiting" and writes NOTHING (no tag, no hook). Its executions cannot
    # be read (no executions/read right on its own job, an empty list) = FAILED and SAID (review B 2): the heartbeat shows it.
    $busy = try { Get-IuEarlierRun } catch {
        $ex = $_.Exception
        $m = "the image update cannot read its own executions ($((("$($ex.Message)") -split "`n")[0]))"
        $need = ' - its identity needs Microsoft.App/jobs/executions/read on its own job'
        # round 3 (F2): ONLY a 403 (the right is missing) or an empty list seen twice in a row is WRITTEN - any other failure
        # (429 / 5xx / network, a 404 ...) is logged only: another run may be going, and its tags are never rewritten
        $said = ([int]$ex.Data['Status'] -eq 403) -or [bool]$ex.Data['Empty']
        if (-not $said) { Write-IuLine "$m - nothing done, nothing written; the next run reads again"; return [pscustomobject]@{ Exit = 4; Result = 'retry'; NoWrite = $true } }
        Write-IuLine "FAILED: $m$need - nothing done"
        # the needed right always survives the 200-character cap (the reason is cut, never the hint)
        try { Write-IuState @{ $script:IuTag.Error = (ConvertTo-IuReasonText -Text $m -Suffix $need) } } catch { }
        return [pscustomobject]@{ Exit = 3; Result = 'failed' }
    }
    if ($busy) { Write-IuLine "an earlier run ($busy) is still running - this run waits for the next schedule (nothing written)"; return [pscustomobject]@{ Exit = 0; Result = 'waiting'; NoWrite = $true } }
    # identity / name: the product's own (never a new one)
    Test-IuOwnJob
    $st = Read-IuState
    # 1.1.0 (IMAGE-JOB-SELF-SWAP-1): the first run on the job's OWN new image checks itself before anything else - broken = this
    # run does nothing more (exit 5); the product's updater puts the job back on its released image
    if ($st.Tags[$script:IuTag.Self]) {
        $sc = Invoke-IuSelfCheck -State $st
        if ($sc) { return $sc }
        $st = Read-IuState
    }
    $script:IuSelfHold = $false
    # (1.2.4: alone in its entry it is never left out while a sequence is in flight - its group would be missing from the proof and the
    # proven groups rolled back; Step-IuProof leaves its own write out instead)
    $script:IuSelfOut = -not ($st.Phase -notin '', 'done' -and (Test-IuSelfOwnEntry)) -and (Test-IuSelfOut -Value "$($st.Tags[$script:IuTag.Self])" -Seq $st.Seq -Own:(Test-IuSelfOwnEntry) -NowUtc (& $script:IuNow))
    # 0.2.20 (IMAGE-UPDATE-0220-1 (3)): an own execution "Running" with NO start time that was aged out by its creation time is
    # NAMED (invardia-iu-stuck -> the heartbeat warning) - and the name goes again once none is left
    $stuck = if ($script:IuAgedOut.Count) {
        $names = @($script:IuAgedOut | Select-Object -First 3 | ForEach-Object { "$($_.Name) (created $($_.Created.ToString('yyyy-MM-ddTHH:mm', [Globalization.CultureInfo]::InvariantCulture))Z)" }) -join ', '
        ConvertTo-IuReasonText -Text "own execution(s) shown Running with no start time: $names" -Suffix ' - past the hard stop, not counted' } else { $null }
    if ("$stuck" -ne "$($st.Tags[$script:IuTag.Stuck])") { Write-IuState @{ $script:IuTag.Stuck = $stuck }; if ($stuck) { $st.Tags[$script:IuTag.Stuck] = $stuck } else { $st.Tags.Remove($script:IuTag.Stuck) } }
    # 0.2.20 (IMAGE-JOB-OWN-IMAGE-1 point 7): can this install pull Invardia's own public image? (best effort, never fails the run)
    Update-IuGhcrState -Tags $st.Tags
    # 0.2.21 (PIM A1): a pool this job scaled up and could not scale down last time - again now (no ACR run is in flight)
    if ("$($st.Tags[$script:IuTag.Pool])" -and ($st.Phase -in '', 'done' -or (Test-IuPoolRecordOld -Tags $st.Tags))) { Invoke-IuPoolDown }
    Set-IuStepContext -Sequence $st.Seq
    Invoke-IuStepHook 'started' "phase '$($st.Phase)'"
    # 0. the map names the tool version: another one is said in the heartbeat warning
    if ("$($c.Map.tool.version)" -ne $script:IuVersion) {
        & $script:IuSelfUpdate "$($c.Map.tool.version)"
        $warn = "the product pins tool $($c.Map.tool.version), this is $($script:IuVersion): self-update waits for Invardia's signed tool release"
        Write-IuLine "WARNING: $warn"
        if ($st.Tags[$script:IuTag.Warning] -ne $warn) { Write-IuState @{ $script:IuTag.Warning = $warn } }
    } elseif ($st.Tags[$script:IuTag.Warning]) { Write-IuState @{ $script:IuTag.Warning = $null } }
    # 1. RESUME a half-done step first
    switch ($st.Phase) {
        'rollingback' { Invoke-IuRollback -Seq $st.Seq -Why 'finishing a rollback an earlier run left'; return [pscustomobject]@{ Exit = 4; Result = 'rolled-back' } }
        'proving' { return Step-IuProof -State $st }
        { $_ -in 'building', 'swapping' } {
            $b = Step-IuBuilds -State $st
            if ($b -eq 'running') { return [pscustomobject]@{ Exit = 0; Result = 'building' } }
            if ($b -in 'failed', 'gaveup') { return [pscustomobject]@{ Exit = 4; Result = $(if ($b -eq 'gaveup') { 'failed' } else { 'retry' }) } }
            $w = Invoke-IuSwapAll -State (Read-IuState)
            if ($w -eq 'waiting') { return [pscustomobject]@{ Exit = 0; Result = 'waiting' } }
            if ($w -ne 'swapped') { return [pscustomobject]@{ Exit = 4; Result = $w } }
            Write-IuState @{ $script:IuTag.Phase = 'proving' }
            return Step-IuProof -State (Read-IuState)
        }
    }
    # 2. the base set - a refused sign-in is LOUD (exit 2 + the heartbeat field), never "nothing to do"
    $bs = Get-IuBaseSet
    if ($bs.Auth) { Write-IuLine "FAILED: $($bs.Why)"; Write-IuState @{ $script:IuTag.Error = $bs.Why }; return [pscustomobject]@{ Exit = 2; Result = 'auth-failed' } }
    # a bad signature, a wrong keyId, a stale or malformed set: LOUD (exit 3 + the heartbeat error), never 'waiting'
    if ($bs.Refused) { Write-IuLine "FAILED: $($bs.Why)"; if (-not (Test-IuReasonKept -Tags $st.Tags)) { Write-IuState @{ $script:IuTag.Error = $bs.Why.Substring(0, [math]::Min(200, $bs.Why.Length)) } }; return [pscustomobject]@{ Exit = 3; Result = 'failed' } }
    if (-not $bs.Ok) { Write-IuLine "nothing to do: $($bs.Why)"; Invoke-IuStepHook 'nothing' $bs.Why; return [pscustomobject]@{ Exit = 0; Result = $(if ($bs.None) { 'nothing-new' } else { 'waiting' }) } }
    $set = $bs.Set; $seq = [long]$set.sequence
    Set-IuStepContext -Sequence $seq
    # 1.1.0 (IMAGE-JOB-SELF-SWAP-1): no sequence in flight - THIS job follows its image entry when it lags behind it (its own swap
    # failed or never came); then its entry is left out of THIS set's plan only while its own swap failed / broke on this set (1.2.4:
    # alone in its entry, "failed" leaves it out only for the short backoff - Test-IuSelfOut -Own - or while its image cannot be read)
    if ($st.Phase -in '', 'done' -and (Test-IuMapNamesSelf)) {
        Invoke-IuSelfCatchUp -Set $set -Seq $seq -Tags $st.Tags
        $st = Read-IuState
    }
    $script:IuSelfOut = $script:IuSelfHold -or (Test-IuSelfOut -Value "$($st.Tags[$script:IuTag.Self])" -Seq $seq -Own:(Test-IuSelfOwnEntry) -NowUtc (& $script:IuNow))
    # TRANSIENT CAP (0.2.8): the THIRD transient failure on this set made that run FAILED; a run within the short backoff
    # reports it again (the error kept), the check after next tries the set again - an outage never kills a security set
    # (1.0.0, IMAGE-TOOL-NO-HOLD-1 / SEC-NO-LIMITS-1: the backoff, never 1 h)
    # 1.2.5 (review B H1): a set that is tried again BY ITSELF is recorded "retry", never "failed" (Invardia counts "failed" on a set's
    # sequence as a bad image and holds it for the next rings); "failed" = a group of this set is failed for good. The exit code stays 3
    $again = if (@("$($st.Failed)" -split ',' | Where-Object { $_ -like "$($seq):*" }).Count) { 'failed' } else { 'retry' }
    $pt = "$($st.Tags[$script:IuTag.PlanTries])"
    if ($pt -match '^(\d+):(\d+):(.+)\z' -and [long]$Matches[1] -eq $seq -and [int]$Matches[2] -ge 3) {
        $at = ConvertTo-IuUtc $Matches[3]
        $pw = Get-IuPlanWaitMinutes ([int]$pt.Split(':')[1]); $pa = if ($at) { ((& $script:IuNow) - $at).TotalMinutes } else { -1 }
        if ($pa -ge 0 -and $pa -lt $pw -and @((Get-IuTempCounts -Tags $st.Tags -Seq $seq).Keys | Where-Object { $_ -like 'b~*' }).Count) { Write-IuLine "waiting: an image build of this base set failed - built again $pw min after the last try"; return [pscustomobject]@{ Exit = 3; Result = $again } }
        if ($pa -ge 0 -and $pa -lt $pw) { Write-IuLine 'waiting: this base set failed 3 times in a row on a temporary error - tried again at the check after next'; return [pscustomobject]@{ Exit = 3; Result = $again } }
        Write-IuState @{ $script:IuTag.PlanTries = $null }; $st.Tags.Remove($script:IuTag.PlanTries)
    }
    # round 8 (6): a set dropped $script:IuDropCap times (what runs kept changing under it) waits the short backoff before each
    # new try (1.0.0: never 24 h; the count is named in imageUpdateError)
    if ("$($st.Tags[$script:IuTag.Drops])" -match '^(\d{1,18}):(\d{1,6}):(.+)\z' -and [long]$Matches[1] -eq $seq -and [int]$Matches[2] -ge $script:IuDropCap) {
        $dn = $Matches[2]; $da = ConvertTo-IuUtc $Matches[3]
        $dw = Get-IuDropWaitMinutes -Drops ([int]$dn)
        if ($da -and ((& $script:IuNow) - $da).TotalMinutes -ge 0 -and ((& $script:IuNow) - $da).TotalMinutes -lt $dw) { Write-IuLine "FAILED: this base set was dropped $dn times (the resources kept changing) - tried again $dw min after the last drop"; return [pscustomobject]@{ Exit = 3; Result = $again } }
    }
    $failedNow = @("$($st.Failed)" -split ',' | Where-Object { $_ -like "$($seq):*" })
    # 1.2.5: RETRY FROM INVARDIA (Read-IuRetry), at most three times per set: a number above the one used here on this set clears the failed marks of this
    # set ONCE - the used number is recorded in the same write. Only here, after every wait above, and nothing else is touched: no
    # wait, no held pair, no record of the job's own image, no count of tries (so a group that fails again is marked again at once), no
    # image, version or proof rule. Nothing marked = nothing done, the number not used
    if ($failedNow.Count -and $bs.PSObject.Properties['Retry'] -and $bs.Retry -gt (Get-IuRetryUsed -Value "$($st.Tags[$script:IuTag.FailedPast])" -Seq $seq)) {
        Write-IuLine "Invardia asks for another try of base set $seq (retry $($bs.Retry) of 3) - the failed marks of this set are cleared once: $($failedNow -join ', ')"
        Write-IuState @{ $script:IuTag.Failed = $null; $script:IuTag.FailedPast = "$($seq):~r$($bs.Retry)"; $script:IuTag.Open = "$seq" }
        $st = Read-IuState; $failedNow = @()
    }
    # a set is DONE only when nothing of it is left open (0.2.8): an OPEN set (a group blocked last time) is planned again
    $open = "$($st.Tags[$script:IuTag.Open])" -eq "$seq"
    # code the set does not list (0.2.11): the set stays open, but it is re-planned (archives downloaded again) at the check
    # after next while that is all that is left (1.0.0: the short backoff, never hourly) - the run in between reports it again
    # from the state (its error KEPT)
    if ($open -and -not $failedNow.Count -and "$($st.Tags[$script:IuTag.NlAt])" -match '^(\d+):(.+)\z' -and [long]$Matches[1] -eq $seq) {
        $at = ConvertTo-IuUtc $Matches[2]
        # a timestamp in the FUTURE never suppresses planning (0.2.12)
        $age = if ($at) { ((& $script:IuNow) - $at).TotalMinutes } else { -1 }
        if ($age -ge 0 -and $age -lt $script:IuBackoffMinutes) { Write-IuLine 'FAILED: code the signed set does not list still runs - planned again at the check after next'; return [pscustomobject]@{ Exit = 3; Result = 'not-listed' } }
    }
    # the heartbeat error of an earlier run is cleared once the set reads again - unless a (set, code) pair of THIS set failed
    # for good (that error stays until a new set comes)
    # (round 8 (7): nor while a pair of this OPEN set is held - the plan below decides)
    $hadHold = $open -and (Get-IuNoAnswer -Tags $st.Tags -Seq $seq).Counts.Count
    if ($st.Tags[$script:IuTag.Error] -and -not $failedNow.Count -and -not $hadHold) { Write-IuState @{ $script:IuTag.Error = $null } }
    # never "nothing new" while this set has FAILED pairs (a rollback, a give-up, a permanent error): it is planned again so
    # the failed-before check reports it (exit 3, its error kept) - 0.2.10
    # round 7 (14, 11; before it 0.2.14 for missing names only): a CLOSED set is judged again when what runs is not what ran when
    # it closed - name, image and code version of every mapped resource, namePattern matches included (Get-IuCompSignature): a code
    # release rolled later on an OLDER Microsoft image, a resource or tenant job that appeared. No record (a state of 0.2.19 /
    # 0.2.20) = judged once, then recorded at the close. While the product's updater is mid-roll the judgement waits.
    if ($seq -eq $st.Seq -and $st.Phase -eq 'done' -and -not $open -and -not $failedNow.Count) {
        $runs = try { @(Get-IuComponents) } catch {
            if (-not (Test-IuTransientError $_.Exception)) { throw }
            Write-IuLine "what runs could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run compares it with the closed set"; return [pscustomobject]@{ Exit = 4; Result = 'retry' } }
        if ((Get-IuCompSignature -Components $runs -Mistagged $script:IuMistagged.Count) -ne "$($st.Tags[$script:IuTag.ClosedFp])") {
            if (Test-IuUpdaterMidRoll -Components $runs) { Write-IuLine 'what runs changed since the set was closed, and the product updater is mid-roll - the next run judges the set again'; return [pscustomobject]@{ Exit = 0; Result = 'waiting' } }
            Write-IuLine 'what runs is not what ran when the set was closed (or that was never recorded) - the set is judged again'
            Write-IuState @{ $script:IuTag.Open = "$seq" }; $open = $true
        }
    }
    if ($seq -lt $st.Seq -or ($seq -eq $st.Seq -and $st.Phase -eq 'done' -and -not $open -and -not $failedNow.Count)) {
        Write-IuLine 'nothing new'
        Invoke-IuPruneRetry -Tags $st.Tags   # 1.0.0 (review): a clean-up that was skipped / not done is tried again now, not at the next set
        Invoke-IuStepHook 'nothing' 'nothing new'; return [pscustomobject]@{ Exit = 0; Result = 'nothing-new' } }
    Invoke-IuStepHook 'detected' "base set $seq"
    # a TRANSIENT failure: retry (exit 4); the third on this set = FAILED for this run with the error, retried at the check
    # after next (1.0.0: the short backoff, never 1 h).
    # Never a (set, code) pair marked failed, never the set closed.
    $transient = { param($m)
        $mem = Test-IuMemoryText $m; if ($mem) { Clear-IuMemory; $m = "$($script:IuMemoryReason): the plan stopped" }   # 1.2.5: its own reason, said at the first try
        $n = 0; $p = "$($st.Tags[$script:IuTag.PlanTries])"; if ($p -match '^(\d+):(\d+)(:.*)?\z' -and [long]$Matches[1] -eq $seq) { $n = [int]$Matches[2] }; $n++
        if ($n -ge 3) {
            $why = if ($mem) { ConvertTo-IuReasonText -Text $m -Suffix " (try $n of 3 - tried again at the check after next)" } else { "the plan failed $n times on this base set ($m) - tried again at the check after next" }
            $pe = @{ $script:IuTag.PlanTries = "$($seq):$($n):$((& $script:IuNow).ToString('o'))" }; if (-not (Test-IuReasonKept -Tags $st.Tags -Seq $seq)) { $pe[$script:IuTag.Error] = Format-IuHbText $why }
            Write-IuLine "FAILED: $why"; Write-IuState $pe
            return [pscustomobject]@{ Exit = 3; Result = $again }
        }
        $ps = @{ $script:IuTag.PlanTries = "$($seq):$n" }; if ($mem -and -not (Test-IuReasonKept -Tags $st.Tags -Seq $seq)) { $ps[$script:IuTag.Error] = ConvertTo-IuReasonText -Text $m -Suffix " (try $n of 3 - tried again)" }
        Write-IuState $ps
        Write-IuLine "will retry: $m"; [pscustomobject]@{ Exit = 4; Result = 'retry' } }
    # 3. plan (reads only)
    $comps = @(Get-IuComponents)
    $mistaggedPlanned = $script:IuMistagged.Count
    # round 7 (14): a code that failed on this set, was replaced and runs AGAIN is still failed - its pair comes back, never retried
    $past = "$($st.Tags[$script:IuTag.FailedPast])"
    $back = @(Get-IuLiveFailed -Failed $past -Seq $seq -Components $comps)
    if ($back.Count) {
        $st.Failed = Join-IuFailed -Existing "$($st.Failed)" -Add $back -Seq $seq; $failedNow = @("$($st.Failed)" -split ',')
        $past = @("$past" -split ',' | Where-Object { $_ -and $back -notcontains $_ }) -join ','
        Write-IuLine 'code that failed on this base set before runs again - not tried again on it'
        Write-IuState @{ $script:IuTag.Failed = $st.Failed; $script:IuTag.FailedPast = $(if ($past) { $past } else { $null })
            $script:IuTag.Error = 'code that failed on this base set before runs again - not tried again on it (a staff reset, a newer set or Invardia''s retry)' }
    }
    # a failed code no resource runs any more (replaced by a new code version in this set): its pairs + error are cleared (the
    # pairs are remembered in invardia-iu-failedpast, above)
    if ($failedNow.Count -and -not @(Get-IuLiveFailed -Failed "$($st.Failed)" -Seq $seq -Components $comps).Count) {
        Write-IuLine 'the code that failed on this set no longer runs - its failure is cleared'
        $past = Join-IuFailed -Existing $past -Add $failedNow -Seq $seq
        Write-IuState @{ $script:IuTag.Failed = $null; $script:IuTag.Error = $null; $script:IuTag.FailedPast = $past }; $st.Failed = ''; $failedNow = @()
    }
    # the groups whose OS refresh was already applied while this set is open: "<os>:<hash>,<hash>" (0.2.9)
    $osWantedNow = 0; [void][int]::TryParse("$($set.osRefresh)", [ref]$osWantedNow)
    $osDone = @(Get-IuOsDone -Tags $st.Tags -Os $osWantedNow)
    # round 8 (7): a held code is left out of the plan like a failed one - within the short backoff after its last try (1.0.0:
    # never 24 h); other codes go on
    $held = @(Get-IuHeldCodes -Tags $st.Tags -Seq $seq -Components $comps)
    if ($held.Count) {
        # 1.0.0 (review): held while what runs is what ran when it was held; a change of what runs tries ONE more time
        $fpNow = Get-IuCompSignature -Components $comps -Mistagged $script:IuMistagged.Count
        $rec = "$($st.Tags[$script:IuTag.NoAnsFp])"
        if (-not ($rec -match '^(\d{1,18})\|(.+)\z' -and [long]$Matches[1] -eq $seq)) { Write-IuState @{ $script:IuTag.NoAnsFp = "$seq|$fpNow" } }
        elseif ($Matches[2] -ne $fpNow) { Write-IuLine 'what runs changed since the no-answer pair was held - it is tried again'; Write-IuState @{ $script:IuTag.NoAnsFp = $null }; $held = @() }
    } elseif ($st.Tags[$script:IuTag.NoAnsFp]) { Write-IuState @{ $script:IuTag.NoAnsFp = $null } }
    if ($hadHold -and -not $failedNow.Count) {
        $want = if (-not $held.Count) { $null } elseif ("$($st.Tags[$script:IuTag.Error])" -like '*(held: no answer*') { "$($st.Tags[$script:IuTag.Error])" } else { ConvertTo-IuReasonText -Text 'the new image gives no answer' -Suffix $script:IuHeldText }
        if ("$want" -ne "$($st.Tags[$script:IuTag.Error])") { Write-IuState @{ $script:IuTag.Error = $want } }
        if ($held.Count) { Write-IuLine "HELD: $want" }
    }
    $skip = @(@("$($st.Failed)") + @($held | ForEach-Object { "$($seq):$_" }) | Where-Object { $_ }) -join ','
    $behindDone = @(Get-IuSetHashes -Value "$($st.Tags[$script:IuTag.Behind])" -Seq $seq)   # 1.0.0 (review H1): rebuilt as behind on this set, proven
    try { $plan = Get-IuPlan -Set $set -Components $comps -FailedList $skip -AppliedOs $st.Os -OsDone $osDone -BehindDone $behindDone }
    catch {
        $ex = $_.Exception; $m = (("$($ex.Message)") -split "`n")[0]
        # Invardia refused the install's archive download (401 / 403, no install key): LOUD, never a silent retry
        if ($ex.Data['Auth']) { Write-IuLine "FAILED: $m"; Write-IuState @{ $script:IuTag.Error = (Format-IuHbText $m) }; return [pscustomobject]@{ Exit = 2; Result = 'auth-failed' } }
        # INTEGRITY / PERMANENT (archive SHA-256, a map for another product, not rebuild-safe, changed beyond digests, no build
        # time): FAILED at once with the error - never "retry" forever; that (set, code) is not tried again on this set
        if ($ex.Data['Permanent']) {
            $codes = @(if ("$($ex.Data['Code'])") { "$($ex.Data['Code'])" } else { @($comps.CodeVersion | Where-Object { $_ } | Select-Object -Unique) })
            $f = Join-IuFailed -Existing "$($st.Failed)" -Add @($codes | ForEach-Object { "$($seq):$_" }) -Seq $seq
            Write-IuLine "FAILED: $m"; Write-IuState @{ $script:IuTag.Error = (Format-IuHbText $m); $script:IuTag.Failed = $f; $script:IuTag.PlanTries = $null }
            return [pscustomobject]@{ Exit = 3; Result = 'failed' }
        }
        # TRANSIENT (429, 5xx, network, any other read)
        return (& $transient "the plan stopped ($m)")
    }
    foreach ($l in $plan.Lines) { Write-IuLine $l }
    # 1.0.0 (2026-12-16): a running base that cannot be told is rebuilt as behind - and SAID in the heartbeat warning
    $bw = if (@($plan.Unknown).Count) { Format-IuHbText "base not known, rebuilt as behind: $(@($plan.Unknown | Select-Object -First 3) -join '; ')$(if (@($plan.Unknown).Count -gt 3) { " +$(@($plan.Unknown).Count - 3) more" })" } else { $null }
    if ("$bw" -ne "$($st.Tags[$script:IuTag.BaseWarn])") { Write-IuState @{ $script:IuTag.BaseWarn = $bw } }
    $bp = Format-IuSetHashes -Seq $seq -Hashes @($plan.UnknownKeys)
    if ("$bp" -ne "$($st.Tags[$script:IuTag.BehindPlan])") { Write-IuState @{ $script:IuTag.BehindPlan = $bp } }
    if ($script:IuMistagged.Count) { $plan.Blocked = @(@($plan.Blocked) + @($script:IuMistagged | ForEach-Object { [pscustomobject]@{ Component = $_.Component; Why = $(if ($_.PSObject.Properties['Why'] -and "$($_.Why)") { "$($_.Why)" } else { "$($_.Name) is tagged for another image entry" }); Transient = $false } })) }
    $undecidable = @($plan.Blocked | Where-Object { -not $_.Transient })
    $readFailed = @($plan.Blocked | Where-Object { $_.Transient })
    # a (set, code) pair that failed for good before: LOUD every run (exit 3, its error kept) until a new set comes
    if ($plan.FailedBefore.Count -and -not $plan.Groups.Count -and -not $plan.Blocked.Count) { Write-IuLine "FAILED: $($plan.FailedBefore.Count) image group(s) failed on this base set before"; return [pscustomobject]@{ Exit = 3; Result = 'failed' } }
    if (-not $readFailed.Count -and $st.Tags[$script:IuTag.PlanTries]) { Write-IuState @{ $script:IuTag.PlanTries = $null } }
    # the heartbeat error of THIS run: code the set does not list, and every group whose base cannot be told (component +
    # reason). A permanent error kept from this set is never overwritten.
    $nl = if ($plan.NotListed.Count) { "$($plan.NotListed.Count) resource(s) run code the signed set does not list: $(@($plan.NotListed | Select-Object -First 5) -join ', ')" } else { '' }
    # "cannot be judged: <first group> (<its reason>) +N more" - every blocked group counted, never cut off; within 200 chars
    $ud = ''
    if ($undecidable.Count) {
        $more = if ($undecidable.Count -gt 1) { " +$($undecidable.Count - 1) more" } else { '' }
        $head = "cannot be judged: $($undecidable[0].Component) ("
        $room = 200 - $head.Length - 1 - $more.Length
        $why = "$($undecidable[0].Why)"; if ($why.Length -gt $room) { $why = $why.Substring(0, [math]::Max(0, $room - 1)) + '~' }
        $ud = "$head$why)$more"
        foreach ($u in $undecidable) { Write-IuLine "cannot be judged: $($u.Component) ($($u.Why))" }
    }
    $errs = @(@($nl, $ud) | Where-Object { $_ })
    if ($errs.Count) {
        foreach ($e in $errs) { Write-IuLine "FAILED: $e" }
        if (-not $failedNow.Count) { Write-IuState @{ $script:IuTag.Error = (Format-IuHbText ($errs -join ' | ')) } }
    }
    # 4. wait only while the updater is mid-roll
    if (Test-IuUpdaterMidRoll -Components $comps) { Write-IuLine 'the product updater is mid-roll - the next run tries'; return [pscustomobject]@{ Exit = 0; Result = 'waiting' } }
    if (-not $plan.Groups.Count) {
        # a BLOCKED group keeps the set OPEN: never Phase = done / Seq for it (0.2.8)
        if ($undecidable.Count) { return [pscustomobject]@{ Exit = 3; Result = 'failed' } }
        if ($readFailed.Count) { return (& $transient "the base of $(@($readFailed.Component) -join ', ') could not be read ($($readFailed[0].Why))") }
        # code the signed set does not list was never judged: the set is NOT closed (0.2.10) - every run reports it
        if ($nl) { Write-IuState @{ $script:IuTag.Open = "$seq"; $script:IuTag.NlAt = "$($seq):$((& $script:IuNow).ToString('o'))" }; return [pscustomobject]@{ Exit = 3; Result = 'not-listed' } }
        # EVERY group judged and nothing left to build: the ONLY "nothing to move" close. The OS refresh is per group
        # (invardia-iu-osdone) and is never advanced here for a group that was not refreshed (0.2.10).
        $close = @{ $script:IuTag.Seq = "$seq"; $script:IuTag.Phase = 'done'; $script:IuTag.Open = $null; $script:IuTag.NlAt = $null }
        # every existing group refreshed for the OS refresh this set asks for: the install-wide value advances (0.2.11)
        if ($osWantedNow -gt $st.Os) {
            $ex = @($comps | ForEach-Object { Get-IuGroupHash (Get-IuGroupKey $_.Component $_.CodeVersion) } | Select-Object -Unique)
            if (-not $script:IuMistagged.Count -and $ex.Count -and @($ex | Where-Object { $osDone -notcontains $_ }).Count -eq 0) { $close[$script:IuTag.Os] = "$osWantedNow"; $od = Set-IuOsDone -Os $osWantedNow -Hashes @(); foreach ($k in $od.Keys) { $close[$k] = $od[$k] } }
        }
        # 0.2.14: the plan took minutes (archives, registry reads). Just before closing, the resources are read
        # AGAIN and the updater re-checked: any difference in name, image, code version or the mistagged count = the set
        # stays OPEN ("waiting") and the next run judges what is there now
        $sigPlanned = Get-IuCompSignature -Components $comps -Mistagged $mistaggedPlanned
        $comps2 = @(Get-IuComponents)
        if ((Get-IuCompSignature -Components $comps2 -Mistagged $script:IuMistagged.Count) -ne $sigPlanned -or (Test-IuUpdaterMidRoll -Components $comps2)) {
            Write-IuLine 'the resources changed while the set was judged - it stays open, the next run judges them'
            Write-IuState @{ $script:IuTag.Open = "$seq" }
            return [pscustomobject]@{ Exit = 0; Result = 'waiting' }
        }
        # what runs now is recorded: the set is judged again once it changes (round 7 (14); it replaces 0.2.14's invardia-iu-missing)
        $close[$script:IuTag.ClosedFp] = $sigPlanned; $close[$script:IuTag.Missing] = $null
        $close[$script:IuTag.BaseWarn] = $null   # 1.0.0 (review): the base warning goes when the set closes
        if (-not @($past -split ',' | Where-Object { $_ -like "$($seq):*" }).Count) { $close[$script:IuTag.FailedPast] = $null }   # another set's
        Write-IuState $close
        Write-IuLine 'already on the newest Microsoft images the set names'
        Invoke-IuStepHook 'nothing' 'nothing to move'
        return [pscustomobject]@{ Exit = 0; Result = 'nothing-to-move' }
    }
    # 5. build: ONE per group; the run id recorded before any wait. A blocked group keeps the set OPEN after this sequence is
    # done (the next run plans it again; the groups already moved then run the set's base and are left as they are).
    $s = @{ $script:IuTag.Seq = "$seq"; $script:IuTag.Phase = 'building'; $script:IuTag.Proof = $null; $script:IuTag.At = $null; $script:IuTag.Open = $(if ($plan.Blocked.Count -or $plan.NotListed.Count) { "$seq" } else { $null }); $script:IuTag.NlAt = $null }
    foreach ($k in @($st.Tags.Keys | Where-Object { $_.StartsWith($script:IuTag.Run) })) { $s[$k] = $null }
    $osWanted = 0; [void][int]::TryParse("$($set.osRefresh)", [ref]$osWanted)
    # 0.2.21 (PIM A1): the agent pool up before the first ACR run (only under an existing covering role)
    Invoke-IuPoolUp
    foreach ($g in $plan.Groups) {
        $ctx = "$($g.Entry.context)".TrimEnd('/')
        $rel = if ($ctx -eq '.') { "$($g.Entry.dockerfile)" } elseif ("$($g.Entry.dockerfile)".StartsWith("$ctx/")) { "$($g.Entry.dockerfile)".Substring($ctx.Length + 1) } else { '.iu-build/Dockerfile' }
        $req = [pscustomobject]@{ Repo = $g.Repo; Tag = "$($g.Code)-iu$seq"; Context = $ctx; DockerfilePath = $rel; ArchiveDockerfile = "$($g.Entry.dockerfile)"; Dockerfile = $g.Dockerfile
            ArchivePath = $g.ArchivePath; Inner = "$($c.Map.archive.inner)"; Root = "$($c.Map.archive.root)"; Mount = (Get-IuArchiveMount); Version = $g.Code; NoCache = ($g.OsRefresh -or $g.FinalMoved -or $g.Fresh); Component = $g.Component; VendorPath = "$($g.VendorPath)"; VendorSha256 = "$($g.VendorSha256)"; VendorSize = [long]$g.VendorSize; Revision = '' }
        $fp = Get-IuGroupFingerprint $g.Resources
        # a build / anchor that could not START is TEMPORARY (0.2.19): it counts a try and toward the total cap per (set, code)
        $retry = { param($what, $e)
            $m = (("$($e.Exception.Message)") -split "`n")[0]
            $t = New-IuTransientTry -Tags $st.Tags -Seq $seq -Codes @("$($g.Code)") -What "the $what of $($g.Component) could not start" -Why $m -Failed "$($st.Failed)" -NowUtc (& $script:IuNow)
            Set-IuTryTags -Set $s -Try $t -Tags $st.Tags -Seq $seq
            if ($t.Capped -or $t.GaveUp) {
                foreach ($k in @($s.Keys | Where-Object { $_.StartsWith($script:IuTag.Run) })) { $s[$k] = $null }
                $s[$script:IuTag.Phase] = 'done'; $s[$script:IuTag.Seq] = "$seq"; $s[$script:IuTag.Open] = "$seq"
                Invoke-IuPoolDown   # 0.2.21
                Write-IuLine "FAILED: the $what of $($g.Component) could not start ($m) - $(if ($t.Capped) { "$($script:IuTempCap) temporary failures on this base set: FAILED for good" } else { 'third try: tried again at the check after next' }) - nothing swapped"
                Write-IuState $s
                return [pscustomobject]@{ Exit = 3; Result = $(if ($t.Capped) { 'failed' } else { $again }) }
            }
            Invoke-IuPoolDown   # 0.2.21: nothing runs on it now
            Write-IuLine "will retry: the $what of $($g.Component) could not start ($m) - nothing swapped (try $($t.N) of 3)"
            $s[$script:IuTag.Phase] = ''; $s[$script:IuTag.Seq] = "$($seq - 1)"; Write-IuState $s; [pscustomobject]@{ Exit = 4; Result = 'retry' } }
        # THE ROLLBACK ANCHORS FIRST, by ACR RUNS (never importImage): one run per image the group runs now, tagging it
        # <repo>:iuprev-<resource> for every resource that runs it - recorded BEFORE the build, polled with it, and the swap
        # needs each resource's anchor DIGEST (read from the run, never the tag)
        $n = 0
        $revs = [System.Collections.Generic.List[string]]::new()   # 0.2.18: the revision label of each image the group runs now
        foreach ($src in @($g.Resources | Group-Object Image)) {
            $n++
            $ref = ConvertFrom-IuImageRef $src.Name
            if ($ref.Login -ne (Get-IuLoginServer) -or -not (Test-IuImageRefPlain $src.Name)) { throw "$($g.Component) runs an image outside the install's registry - it is not updated" }
            # the anchor is built FROM the running image's DIGEST (A6, 0.2.7): a tag is resolved first, so a tag moved meanwhile
            # can never become the rollback target
            $from = $src.Name
            $ii = $null
            if (-not $ref.Digest) {
                $ii = try { & $script:IuImageInfo $src.Name } catch { $null }
                $dg = if ($ii) { "$($ii.Digest)" } else { '' }
                if ($dg -cnotmatch $script:IuDigestRx) { return (& $retry 'rollback anchor' ([pscustomobject]@{ Exception = [Exception]::new('the running image could not be resolved to its digest') })) }
                $from = "$(Get-IuLoginServer)/$($ref.Repo)@$dg"
            }
            # HEARTBEAT-FIELDS v10 (0.2.18): the running image's own config (the read above, or one by its digest) gives the
            # revision label the rebuild keeps; a failed read = none (never a guess, never a stop)
            if (-not $ii) { $ii = try { & $script:IuImageInfo $src.Name } catch { $null } }
            $revs.Add($(if ($ii -and "$($ii.Revision)" -cmatch $script:IuRevisionRx) { "$($ii.Revision)" } else { '' }))
            $arun = try { & $script:IuAnchorStart ([pscustomobject]@{ Repo = $ref.Repo; Source = $from; Tags = @($src.Group | ForEach-Object { "$($ref.Repo):iuprev-$($_.Name)" }) }) } catch { return (& $retry 'rollback anchor' $_) }
            if ("$arun" -notmatch '^[A-Za-z0-9-]{1,64}\z') { throw "the anchor run of $($g.Component) answered no run id" }
            $s["$($script:IuTag.Run)anchor-$($g.Key)-$n"] = "$arun|$($g.Code)|$($g.Component)|$(if ($g.OsRefresh) { $osWanted } else { 0 })|anchor|$fp"
            Write-IuState $s
        }
        $req.Revision = Select-IuRevision @($revs)
        if ($req.Revision) { Write-IuLine "$($g.Component): the rebuilt image keeps the source revision label $($req.Revision)" }
        else { Write-IuLine "$($g.Component): no source revision label kept (missing / differs / not read)" }
        $run = try { & $script:IuBuildStart $req } catch { return (& $retry 'build' $_) }
        if ("$run" -notmatch '^[A-Za-z0-9-]{1,64}\z') { throw "the build of $($g.Component) answered no run id" }
        # the OS value is recorded for a group refreshed - an OS refresh, or a final-stage MOVE (a fresh build on the set's base
        # carries its newest OS packages; 0.2.12) - so the install-wide value can advance for an install whose groups move
        $s["$($script:IuTag.Run)$($g.Key)"] = "$run|$($g.Code)|$($g.Component)|$(if (($g.OsRefresh -or $g.FinalMoved -or $g.Fresh) -and $osWanted -gt $st.Os) { $osWanted } else { 0 })|build|$fp"
        Write-IuState $s
    }
    $what = if (@($plan.Groups.Moves).Count) { New-IuSecurityLine @($plan.Groups.Moves) } else { 'the same Microsoft images with the newest OS packages' }
    Write-IuLine (Assert-IuSecurityText -Text "building on $what" -CodeVersions @($comps.CodeVersion))
    $b = Step-IuBuilds -State (Read-IuState)
    if ($b -eq 'running') { return [pscustomobject]@{ Exit = 0; Result = 'building' } }
    if ($b -in 'failed', 'gaveup') { return [pscustomobject]@{ Exit = 4; Result = $(if ($b -eq 'gaveup') { 'failed' } else { 'retry' }) } }
    # 6. swap
    $w = Invoke-IuSwapAll -State (Read-IuState)
    if ($w -eq 'waiting') { return [pscustomobject]@{ Exit = 0; Result = 'waiting' } }
    if ($w -ne 'swapped') { return [pscustomobject]@{ Exit = 4; Result = $w } }
    # 7. prove (8. rollback / 9. done inside)
    Write-IuState @{ $script:IuTag.Phase = 'proving' }
    Step-IuProof -State (Read-IuState)
}

# =====================================================================================================================
#  for the product's heartbeat (no route of its own): Update.runningImages gains baseRepo + baseDigest
# =====================================================================================================================
function Get-IuRunningImages {
    <# ONE entry PER RESOURCE (Invardia's heartbeat schema, closed): { component = the job / app name (unique), repo (registry-
       relative), digest (the image's own), baseRepo, baseDigest } - the base is the set digest whose diff ids are the longest
       prefix of the image's diff ids (Select-IuImageBase). A value that is not known is left out (never a guess); there is NO 'image' key (it would
       make Invardia drop the whole list). #>
    param($Set)
    # (0.2.15) a failed or unusable Microsoft read leaves EVERY baseDigest out - never a guess from a shorter base
    $cands = @(try { $cs = Get-IuBaseCandidates -Set $Set; if (-not $cs.ReadFailed -and -not (Get-IuCandidateProblem @($cs.List))) { $cs.List } } catch { })
    # (1.1.0: THIS job is ALWAYS reported - its own entry when the map names it, else read by its name (IU_SELF_JOB) - so the
    # heartbeat shows the job's own base whatever the product's map says; a failed read of it leaves only that entry out)
    $rows = @(Get-IuComponents -IncludeSelf)
    if (-not @($rows | Where-Object { "$($_.Name)" -eq "$($script:IuCfg.SelfJob)" }).Count) {
        try { $sr = Get-IuResource 'jobs' $script:IuCfg.SelfJob; $rows += [pscustomobject]@{ Name = "$($script:IuCfg.SelfJob)"; Image = "$(@($sr.properties.template.containers)[(Get-IuSelfContainerIndex $sr)].image)" } } catch { }
    }
    @(foreach ($c in $rows | Sort-Object Name -Unique) {
        $ref = ConvertFrom-IuImageRef $c.Image
        $info = $null; try { $info = & $script:IuImageInfo $c.Image } catch { }
        $dg = if ($ref.Digest) { $ref.Digest } elseif ($info -and "$($info.Digest)" -match $script:IuDigestRx) { "$($info.Digest)" } else { '' }
        $base = $null; if ($info -and $cands.Count -and -not (Get-IuImageProblem $info)) { try { $base = Select-IuImageBase -ImageDiffIds @((Get-IuIdList $info.DiffIds).Ids) -Candidates $cands } catch { } }
        $e = [ordered]@{ component = $c.Name.ToLowerInvariant() }
        if ($ref.Repo -match '^[a-z0-9][a-z0-9._/-]{0,79}$') { $e.repo = $ref.Repo }
        if ($dg) { $e.digest = $dg }
        if ($base) { $e.baseRepo = "mcr.microsoft.com/$($base.Repo)"; $e.baseDigest = $base.Digest }
        $e
    })
}

function Merge-IuRunningImages {
    <# PURE. The product's OWN Update.runningImages entries are kept as they are (commit, dotnet, readUtc ... stay); this job
       sets baseRepo + baseDigest on the entry of the same component (case-insensitive), else on the entry with the same
       repo + digest. A resource the product does not report is appended as this job sees it. Never replaces an entry.
       1.0.0 (2026-12-16: a product's own record said dotnet/sdk 90e7fd8e for jobs this job had rebuilt on 8e275ae1, so
       Invardia read them as behind): the base this job MEASURED from the image that actually runs (its diff ids) WINS over a
       different value the product sent - the product's record can be stale; the product's value stays only where this job
       could not measure one. Each overwrite is said in a line. #>
    param([AllowEmptyCollection()][object[]]$Existing = @(), [AllowEmptyCollection()][object[]]$Ours = @(), [AllowEmptyCollection()][string[]]$SetDigests = @())
    $out = [System.Collections.Generic.List[object]]::new(); $used = [System.Collections.Generic.HashSet[int]]::new()
    $get = { param($x, $k) if ($x -is [System.Collections.IDictionary]) { if ($x.Contains($k)) { "$($x[$k])" } else { '' } } elseif ($x.PSObject.Properties[$k]) { "$($x.$k)" } else { '' } }
    foreach ($e in @($Existing | Where-Object { $_ })) {
        $copy = [ordered]@{}
        if ($e -is [System.Collections.IDictionary]) { foreach ($k in $e.Keys) { $copy[$k] = $e[$k] } } else { foreach ($p in $e.PSObject.Properties) { $copy[$p.Name] = $p.Value } }
        $match = -1
        for ($i = 0; $i -lt $Ours.Count; $i++) { if (-not $used.Contains($i) -and (& $get $Ours[$i] 'component') -and (& $get $Ours[$i] 'component') -ieq (& $get $e 'component')) { $match = $i; break } }
        if ($match -lt 0) { for ($i = 0; $i -lt $Ours.Count; $i++) { if (-not $used.Contains($i) -and (& $get $e 'digest') -and (& $get $Ours[$i] 'digest') -eq (& $get $e 'digest') -and (& $get $Ours[$i] 'repo') -eq (& $get $e 'repo')) { $match = $i; break } } }
        if ($match -ge 0) {
            [void]$used.Add($match)
            $ob = & $get $Ours[$match] 'baseDigest'
            if ($ob) {
                $pb = if ($copy.Contains('baseDigest')) { "$($copy['baseDigest'])" } else { '' }
                # review: a product value is replaced only when it is of the SAME Microsoft repository as the measured one, or is no
                # digest of the set at all - a different repository the set names (e.g. the product reports its final aspnet base) stays
                $pr = if ($copy.Contains('baseRepo')) { "$($copy['baseRepo'])" } else { '' }
                # (review 2 (8)) the repositories compared normalised: no registry host, no :tag / @digest, lower case
                $norm = { param($r) (("$r".Trim().ToLowerInvariant() -replace '^mcr\.microsoft\.com/', '') -replace '@.*$', '') -replace ':[^/]*$', '' }
                # (final review) an EMPTY product repository counts as the same repository - the measured value wins
                if ($pb -and $pb -ne $ob -and (& $norm $pr) -and (& $norm $pr) -ne (& $norm (& $get $Ours[$match] 'baseRepo')) -and $SetDigests -contains $pb) { $out.Add($copy); continue }
                if ($pb -and $pb -ne $ob) { Write-IuLine "runningImages: $(& $get $e 'component') - the product reported base $($pb.Substring(0, [Math]::Min(19, $pb.Length))), the image it runs is on $($ob.Substring(0, [Math]::Min(19, $ob.Length))) (measured) - the measured base is sent" }
                foreach ($k in 'baseRepo', 'baseDigest') { $v = & $get $Ours[$match] $k; if ($v) { $copy[$k] = $v } }
            }
        }
        $out.Add($copy)
    }
    for ($i = 0; $i -lt $Ours.Count; $i++) { if (-not $used.Contains($i)) { $out.Add($Ours[$i]) } }
    @($out)
}

function Select-IuImagePrune {
    <# PURE (1.0.0). -Ours (ConvertFrom-IuPruneTag) unless the product's -Existing Update.imagePrune is as new or newer (its atUtc;
       an Existing without a readable atUtc never hides ours). -> ours or $null (= the product's own is sent as it is). #>
    param($Ours, $Existing)
    if (-not $Ours) { return $null }
    if ($null -eq $Existing) { return $Ours }
    $ea = if ($Existing -is [System.Collections.IDictionary]) { $Existing['atUtc'] } elseif ($Existing.PSObject.Properties['atUtc']) { $Existing.atUtc } else { $null }
    $e = ConvertTo-IuUtc $ea; $o = ConvertTo-IuUtc $Ours.atUtc
    if ($e -and $o -and $e -ge $o) { return $null }
    $Ours
}

function Get-IuHeartbeat {
    <# What the product's heartbeat sends for the image update (Invardia's field names): runningImages, imageUpdatePhase,
       imageUpdateResult, imageUpdateSequence, imageUpdateError (a refused sign-in: a loud field, never silence) and
       imageUpdateTool. A value outside Invardia's vocabulary is left out.
       -Existing: the product's OWN Update.runningImages entries - MERGED (never replaced; Merge-IuRunningImages).
       -Set: the signed base set the product's heartbeat read with the same install key (Get-IuBaseSet); without one the
       entries come without the base fields - never an empty list.
       1.0.0: imagePrune = the last clean-up of this job (framework IMAGE-PRUNE CONTRACT point 5; the product sends it as
       Update.imagePrune). -ExistingPrune: the product's OWN Update.imagePrune (its updater's clean-up) - when its atUtc is as new
       or newer, ours is left out (the product's stays; never two clean-ups mixed). #>
    param($Set, [AllowEmptyCollection()][object[]]$Existing = @(), [switch]$WithGhcr, $ExistingPrune = $null)
    # B1 (0.2.7): the product's heartbeat may run under its own strict mode - this function reads optional fields by design
    Set-StrictMode -Off
    # the job's own state: a failed read leaves the state fields out, never fails the product's heartbeat
    $st = try { Read-IuState } catch { $null }
    # a failed read never drops the product's own entries (they are sent as they are)
    $ours = try { @(Get-IuRunningImages -Set $Set) } catch { @() }
    # B2: at most 40 entries - the product's OWN entries first (Merge keeps them first), then the ones this job adds
    $setDigests = @(if ($Set) { foreach ($b in @($Set.bases)) { "$($b.digest)"; @($b.supersedes) | ForEach-Object { "$_" } } })
    $all = @(Merge-IuRunningImages -Existing $Existing -Ours $ours -SetDigests $setDigests)
    $list = @($all | Select-Object -First $script:IuHbMaxImages)
    if ($all.Count -gt $list.Count) { Write-IuLine "runningImages: $($all.Count - $list.Count) of the $($all.Count) entries left out ($($script:IuHbMaxImages) at most, the product's own first)" }
    $h = [ordered]@{}
    # B3: an empty list is left out (never "runningImages": [])
    if ($list.Count) { $h.runningImages = $list }
    if ($st) {
        if ($st.Phase -in $script:IuHbPhases) { $h.imageUpdatePhase = $st.Phase }
        $res = "$($st.Tags[$script:IuTag.Result])"; if ($res -in $script:IuHbResults) { $h.imageUpdateResult = $res }
        if ($st.Seq -gt 0) { $h.imageUpdateSequence = [int]$st.Seq }
        $err = Format-IuHbText "$($st.Tags[$script:IuTag.Error])"; if ($err) { $h.imageUpdateError = $err }
        # the map names another tool version: said as a warning (Invardia accepts
        # Update.imageUpdateWarning: at most 200 characters, no markup, no newline)
        # 0.2.20: an own execution aged out (Running with no start time) is NAMED here too
        # 0.2.20 (review B M4): the product's updater mid-roll for $script:IuUpdaterWarnMinutes or more = a warning
        $uw = ConvertTo-IuUtc "$($st.Tags[$script:IuTag.UpdWait])"
        $uwText = if ($uw -and ((& $script:IuNow) - $uw).TotalMinutes -ge $script:IuUpdaterWarnMinutes) { "the product updater has been mid-roll since $($uw.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)) UTC - the image update waits for it" } else { '' }
        $us = ConvertTo-IuUtc "$($st.Tags[$script:IuTag.UpdStale])"
        if ($us) { $uwText = "updater marker stale since $($us.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)) UTC, ignored" }
        $warn = Format-IuHbText ((@("$($st.Tags[$script:IuTag.Warning])", "$($st.Tags[$script:IuTag.Stuck])", $uwText, "$($st.Tags[$script:IuTag.PoolWarn])", "$($st.Tags[$script:IuTag.RbWarn])", "$($st.Tags[$script:IuTag.BaseWarn])", "$($st.Tags[$script:IuTag.PruneWarn])", "$($st.Tags[$script:IuTag.SelfWarn])") | Where-Object { $_ }) -join ' | ')
        if ($warn) { $h.imageUpdateWarning = $warn }
        # 0.2.20 (IMAGE-JOB-OWN-IMAGE-1 point 7): ghcrReachable (+ its reason) ONLY when the caller asks (-WithGhcr): Invardia's
        # heartbeat does not carry the field yet - its report route will (DESIGN ch 10); until then Get-IuGhcrState reads it
        if ($WithGhcr) { $g = Get-IuGhcrState -Tags $st.Tags; if ($g) { $h.ghcrReachable = $g.ghcrReachable; if ($g.ghcrReason) { $h.ghcrReason = $g.ghcrReason } } }
        $ip = ConvertFrom-IuPruneTag "$($st.Tags[$script:IuTag.Prune])"
        $sw = ConvertTo-IuUtc "$($st.Tags[$script:IuTag.SwapAt])"
        if ($ip -and $sw) { $ip.swapUtc = $sw.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
        $pr = Select-IuImagePrune -Ours $ip -Existing $ExistingPrune
        if ($pr) { $h.imagePrune = $pr }
    }
    $h.imageUpdateTool = $script:IuVersion
    $h
}

# =====================================================================================================================
#  1.2.0 THE JOB'S OWN REPORT (framework IMAGE-STATUS-15MIN-1; IMAGE-JOB-OWN-IMAGE-1 point 4 "the job reports to Invardia itself")
# =====================================================================================================================
function New-IuReportBody {
    <# PURE. Invardia's wire (core imagejobreport.ts, schema invardia.image-job-report/1, closed) from the job's own tags: the
       phase, result, sequence, error and warning in the heartbeat's own words and vocabularies, the tool, channel and stage,
       ghcrReachable, and - when given - the image list (Get-IuRunningImages: component, repo, digest, baseRepo, baseDigest; at
       most $script:IuHbMaxImages). A value outside the vocabularies is left out. -> an ordered hashtable #>
    param([Parameter(Mandatory)][hashtable]$Tags, [Parameter(Mandatory)][ValidateSet('change', 'run')][string]$Reason, $Images = $null)
    $c = $script:IuCfg
    $b = [ordered]@{ schema = $script:IuReportSchema; reason = $Reason; tool = $script:IuVersion
        sentUtc = (& $script:IuNow).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    if ("$($c.Channel)" -in 'pro', 'community') { $b.channel = "$($c.Channel)" }
    if ("$($c.Stage)" -in $script:IuStages) { $b.stage = "$($c.Stage)" }
    $ph = "$($Tags[$script:IuTag.Phase])"; if ($ph -in $script:IuHbPhases) { $b.phase = $ph }
    $res = "$($Tags[$script:IuTag.Result])"; if ($res -in $script:IuHbResults) { $b.result = $res }
    $seq = 0L; if ([long]::TryParse("$($Tags[$script:IuTag.Seq])", [ref]$seq) -and $seq -gt 0 -and $seq -le [int]::MaxValue) { $b.sequence = [int]$seq }
    $err = Format-IuHbText "$($Tags[$script:IuTag.Error])"; if ($err) { $b.error = $err }
    $warn = Format-IuHbText ((@("$($Tags[$script:IuTag.Warning])", "$($Tags[$script:IuTag.Stuck])", "$($Tags[$script:IuTag.PoolWarn])", "$($Tags[$script:IuTag.RbWarn])", "$($Tags[$script:IuTag.BaseWarn])", "$($Tags[$script:IuTag.PruneWarn])", "$($Tags[$script:IuTag.SelfWarn])") | Where-Object { $_ }) -join ' | ')
    if ($warn) { $b.warning = $warn }
    $g = try { Get-IuGhcrState -Tags $Tags } catch { $null }
    if ($g -and $null -ne $g.ghcrReachable) { $b.ghcrReachable = [bool]$g.ghcrReachable; if ($g.ghcrReason) { $r2 = Format-IuHbText "$($g.ghcrReason)"; if ($r2) { $b.ghcrReason = $r2 } } }
    if ($null -ne $Images) { $b.runningImages = @(@($Images) | Where-Object { $_ } | Select-Object -First $script:IuHbMaxImages) }
    $b
}

function Get-IuReportFingerprint {
    <# PURE. What a change report is about: phase, result, sequence, error, the last swap and this job's own swap - a change
       report goes only when one of them moved since the last one sent. #>
    param([Parameter(Mandatory)][hashtable]$Tags)
    # joined by U+001F (never in a tag value the tool writes), so a '|' in an error never shifts the fields
    (@($script:IuTag.Phase, $script:IuTag.Result, $script:IuTag.Seq, $script:IuTag.Error, $script:IuTag.SwapAt, $script:IuTag.Self) | ForEach-Object { "$($Tags[$_])" }) -join "`u{1f}"
}

function Send-IuReport {
    <# THE JOB'S OWN STATUS TO INVARDIA: POST /api/updates/<product>/image-job/report with the install key (Get-IuInstallKey:
       the same Key Vault binding as the base-set read, read once per process; only to Invardia's one host). -Tags: the job's
       tags as just written (else read). -WithImages: the image list goes with it (a swap, a finished set, the end of a run).
       BEST EFFORT: never throws; a failed post is ONE log line and the next post carries the whole state again. -> $true / $false #>
    param([Parameter(Mandatory)][ValidateSet('change', 'run')][string]$Reason, $Tags = $null, [switch]$WithImages)
    try {
        $c = $script:IuCfg
        if (-not $c -or -not $script:IuIdsChecked) { return $false }
        if ($null -eq $Tags) { $Tags = (Read-IuState).Tags }
        $imgs = $null
        if ($WithImages) {
            # the run's own reads of the map (Get-IuComponents' mistagged / pattern lists) stay exactly as the run left them
            $keepM = $script:IuMistagged; $keepP = $script:IuPatternTaken
            try { $imgs = try { @(Get-IuRunningImages -Set $script:IuRunSet) } catch { $null } } finally { $script:IuMistagged = $keepM; $script:IuPatternTaken = $keepP }
        }
        $body = New-IuReportBody -Tags $Tags -Reason $Reason -Images $imgs
        if (-not $script:IuReportKey) {
            $k = Get-IuInstallKey
            if (-not $k.Ok) { Write-IuLine "the status report was not sent: $($k.Why)"; return $false }
            $script:IuReportKey = $k.Key
        }
        $r = & $script:IuReportPost "/api/updates/$($c.Product)/image-job/report" $body $script:IuReportKey
        $st = [int]$r.Status
        if ($st -eq 200) { if ($Reason -eq 'change') { $script:IuReportLast = Get-IuReportFingerprint -Tags $Tags }; return $true }
        if ($st -eq 401) { $script:IuReportKey = '' }   # read the key again for the next one (a rotated key)
        Write-IuLine "the status report was not taken (HTTP $st) - the next one carries the whole state again"
        $false
    } catch {
        Write-IuLine "the status report was not sent ($((("$($_.Exception.Message)") -split "`n")[0])) - the next one carries the whole state again"
        $false
    }
}

function Send-IuChangeReport {
    <# A change report when the state moved since the last one (Get-IuReportFingerprint); the image list goes with it when a
       component was swapped (invardia-iu-swapat / this job's own swap moved) or the set is finished (phase done). Never throws. #>
    param([Parameter(Mandatory)][hashtable]$Tags)
    try {
        $fp = Get-IuReportFingerprint -Tags $Tags
        if ($fp -eq $script:IuReportLast) { return $false }
        $prev = "$($script:IuReportLast)" -split "`u{1f}"
        $swapped = ($prev.Count -ge 6) -and (("$($Tags[$script:IuTag.SwapAt])" -ne "$($prev[4])") -or ("$($Tags[$script:IuTag.Self])" -ne "$($prev[5])"))
        $done = "$($Tags[$script:IuTag.Phase])" -eq 'done' -and "$($Tags[$script:IuTag.Result])" -in 'applied', 'nothing-new', 'nothing-to-move'
        Send-IuReport -Reason 'change' -Tags $Tags -WithImages:($swapped -or $done)
    } catch { $false }
}

# =====================================================================================================================
#  the BUILD (ACR Tasks in the install's own registry) - the shape of the products' proven ACR build path
# =====================================================================================================================
function Test-IuDockerfileNamesVendor {
    <# PURE. 0.2.22: does a Dockerfile instruction (never a comment) name vendor/ at the ROOT of its context (or above it)? Any
       case, a line continuation and the JSON form included. A folder of the component's own that is only called vendor
       (wwwroot/vendor) is not it. #>
    param([string]$Dockerfile)
    foreach ($l in @($Dockerfile -split '\r?\n')) { if ($l -notmatch '^\s*#' -and $l -match '(?i)(^|[\s"''\[,=])/?(\.{1,2}/)*vendor($|[\s"''/\],*\\])') { return $true } }
    $false
}

function Clear-IuMemory {
    <# 1.2.5. The unpacked archive and the packed context of a build are garbage once it is queued: handed back NOW, before the next build and
       the swap - a small job (0.5 GiB) is killed at the limit. Never throws. #>
    try { [Runtime.GCSettings]::LargeObjectHeapCompactionMode = [Runtime.GCLargeObjectHeapCompactionMode]::CompactOnce; [GC]::Collect(); [GC]::WaitForPendingFinalizers(); [GC]::Collect() } catch { }
}
function New-IuBuildContext {
    <# The build context: every archive file under the map's root + the group's context, the archive's Dockerfile replaced by
       the staged one (only its FROM digests moved - plus, from 0.2.18, the one revision LABEL line below), packed as .tar.gz
       (System.Formats.Tar). 1.2.5: STREAMED from the zip into a temporary file, one file at a time - never the whole archive in memory (an
       install's job of 1 GiB ran out of memory here). -> the path of the packed file; the caller deletes it.
       VENDOR-ONLY-PART-1 (0.2.16): with -Req.VendorPath (a vendor part Get-IuVendorPart verified) its files are vendor/<name>
       under the map's root (the product's source root) - replacing any vendor/ the code archive carries, as the product's own
       updater unpacks it - so a context that holds vendor/ carries it into the image.
       HEARTBEAT-FIELDS v10 (0.2.18): with -Req.Revision (the label read from the running image's own config) the staged
       Dockerfile in the context ends with LABEL org.opencontainers.image.revision="<it>" (Add-IuRevisionLabel). #>
    param([Parameter(Mandatory)]$Req)
    $prefix = if ($Req.Context -eq '.') { '' } else { "$($Req.Context)/" }
    $a = Open-IuArchive -Path $Req.ArchivePath -Inner "$($Req.Inner)" -Root "$($Req.Root)" -Version "$($Req.Version)" -Mount "$(if ($Req.PSObject.Properties['Mount']) { $Req.Mount })" -Under $prefix
    try {
        $files = $a.Files
        if ("$($Req.VendorPath)") {
            $vp = "$($Req.VendorPath)"
            if ("$($Req.Context)".TrimEnd('/') -ne '.') { throw 'vendor/ is outside the build context - nothing built' }
            # checked AGAIN right before it is unpacked: the SHA-256 and size its signed manifest names, then the entries
            if (-not (Test-Path -LiteralPath $vp) -or (Get-FileHash -LiteralPath $vp -Algorithm SHA256).Hash.ToLowerInvariant() -cne "$($Req.VendorSha256)" -or (Get-Item -LiteralPath $vp).Length -ne [long]$Req.VendorSize) { throw 'the vendor part no longer matches its signed SHA-256 and size - nothing built' }
            if (Get-IuVendorZipProblem -Path $vp) { throw 'the vendor part is not readable at build time - nothing built' }
            $old = @($files.Keys | Where-Object { $_ -like 'vendor/*' })     # case-insensitive: vendor/ and Vendor/
            foreach ($n in $old) { $files.Remove($n) }
            if ($old.Count) { Write-IuLine "WARNING: the code archive of $($Req.Version) carries $($old.Count) file(s) under vendor/ - replaced by the signed vendor part" }
            [void](Read-IuVendorEntries -Path $vp)   # the byte count, before anything of it is packed
            $vz = [IO.Compression.ZipFile]::OpenRead($vp); $a.Close.Insert(0, $vz)
            foreach ($e in $vz.Entries) { $n = "$($e.FullName)".Replace('\', '/'); if (-not $n.EndsWith('/')) { $files["vendor/$n"] = $e } }
        }
        $ctx = [ordered]@{}
        foreach ($n in @($files.Keys | Sort-Object)) { if ($n.StartsWith($prefix) -and $n -ne $Req.ArchiveDockerfile) { $ctx[$n.Substring($prefix.Length)] = $files[$n] } }
        # 0.2.18: the staged Dockerfile + the running image's revision label (Add-IuRevisionLabel; none / invalid = unchanged)
        $df = if ($Req.PSObject.Properties['Revision']) { Add-IuRevisionLabel -Dockerfile "$($Req.Dockerfile)" -Revision "$($Req.Revision)" } else { "$($Req.Dockerfile)" }
        # 1.2.5: nothing but the Dockerfile to send, though it copies from the context = this job's own fault or a wrong map, never the image's
        if (-not $ctx.Count -and $df -match '(?im)^\s*(COPY|ADD)\s+(?!--from=)') { $e = [Exception]::new("the build context of $($Req.ArchiveDockerfile) is empty (archive root '$($Req.Root)', context '$($Req.Context)') - nothing built"); throw $e }
        $ctx[$Req.DockerfilePath] = [Text.Encoding]::UTF8.GetBytes($df)
        New-IuTarGz -Files $ctx
    } finally { foreach ($x in $a.Close) { $x.Dispose() } }
}

function New-IuTarGz {
    <# name -> bytes or an open zip entry, packed as .tar.gz into a temporary file (System.Formats.Tar; fixed times, mode 0644 - a stable
       archive). 1.2.5: one file at a time (above 4 MB through a temporary file) and the packed file on disk, nothing of it kept in memory.
       -> its path; the caller deletes it. #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Files)
    if (-not ('System.Formats.Tar.TarWriter' -as [type])) { throw 'this PowerShell has no System.Formats.Tar (PowerShell 7.4+ needed)' }
    $path = Join-Path ([IO.Path]::GetTempPath()) "iu-ctx-$([guid]::NewGuid().ToString('N')).tar.gz"
    $out = $gz = $tw = $null; $ok = $false; $buf = [IO.MemoryStream]::new()
    try {
        $out = [IO.File]::Create($path)
        $gz = [IO.Compression.GZipStream]::new($out, [IO.Compression.CompressionLevel]::Optimal, $true)
        $tw = [System.Formats.Tar.TarWriter]::new($gz, [System.Formats.Tar.TarEntryFormat]::Pax, $true)
        foreach ($n in @($Files.Keys)) {
            $v = $Files[$n]; $d = $null
            try {
                if ($v -is [IO.Compression.ZipArchiveEntry]) {
                    $d = if ($v.Length -gt 4MB) { New-IuTempStream } else { $buf.SetLength(0); $buf }   # one buffer, used again for every small file
                    $s = $v.Open(); try { $s.CopyTo($d) } finally { $s.Dispose() }; $d.Position = 0
                } else { $d = [IO.MemoryStream]::new([byte[]]$v) }
                $e = [System.Formats.Tar.PaxTarEntry]::new([System.Formats.Tar.TarEntryType]::RegularFile, $n); $e.Mode = [IO.UnixFileMode]420
                $e.ModificationTime = [DateTimeOffset]::FromUnixTimeSeconds(1577836800); $e.DataStream = $d; $tw.WriteEntry($e)
            } finally { if ($d -and -not [object]::ReferenceEquals($d, $buf)) { $d.Dispose() } }
        }
        $ok = $true
    } finally {
        foreach ($x in $tw, $gz, $out, $buf) { if ($x) { $x.Dispose() } }
        if (-not $ok) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
    }
    $path
}

function Invoke-IuAcrAnchorStart {
    <# THE ROLLBACK ANCHOR as an ACR RUN (never importImage): a one-line build FROM the image the resources run now, pushed as
       <repo>:iuprev-<resource> for each of them. Does NOT wait. -> run id #>
    param([Parameter(Mandatory)]$Req)
    if (-not (Test-IuImageRefPlain "$($Req.Source)")) { throw 'the anchor source is not a plain image reference (whitespace / newline refused)' }
    foreach ($t in @($Req.Tags)) { if ("$t" -cnotmatch '^[a-z0-9][a-z0-9._/-]{0,200}:iuprev-[A-Za-z0-9._-]{1,120}\z') { throw 'an anchor tag is not plain' } }
    $ctx = [ordered]@{ 'Dockerfile' =[Text.Encoding]::UTF8.GetBytes("FROM $($Req.Source)`n") }
    Invoke-IuAcrDockerRun -File (New-IuTarGz -Files $ctx) -DockerfilePath 'Dockerfile' -ImageNames @($Req.Tags) -NoCache $false
}

function Invoke-IuAcrBuildStart {
    <# ONE build queued in the install's own registry (noCache on an osRefresh). Does NOT wait. -> run id #>
    param([Parameter(Mandatory)]$Req)
    Invoke-IuAcrDockerRun -File (New-IuBuildContext -Req $Req) -DockerfilePath $Req.DockerfilePath -ImageNames @("$($Req.Repo):$($Req.Tag)") -NoCache ([bool]$Req.NoCache)
}

function Invoke-IuAcrDockerRun {
    <# The context uploaded (listBuildSourceUploadUrl + a PUT to its SAS, no bearer), then scheduleRun (DockerBuildRequest,
       Linux/amd64, push on). 1.2.5: -File = the packed context on disk, streamed up and deleted here in every case. -> run id #>
    param([Parameter(Mandatory)][string]$File, [Parameter(Mandatory)][string]$DockerfilePath, [Parameter(Mandatory)][string[]]$ImageNames, [bool]$NoCache)
    try {
        $regId = Get-IuRegistryId
        $slot = Invoke-IuArmCall POST "https://management.azure.com$regId/listBuildSourceUploadUrl?api-version=$($script:IuAcrTasksApi)" @{}
        if (-not "$($slot.uploadUrl)") { throw 'the registry gave no upload URL' }
        $up = & $script:IuBlobPut "$($slot.uploadUrl)" $File
    } finally { Remove-Item -LiteralPath $File -Force -ErrorAction SilentlyContinue }
    if ([int]$up -lt 200 -or [int]$up -ge 300) { throw "the build context upload answered HTTP $up" }
    $body = [ordered]@{ type = 'DockerBuildRequest'; isPushEnabled = $true; noCache = $NoCache; dockerFilePath = $DockerfilePath; imageNames = @($ImageNames)
        sourceLocation = "$($slot.relativePath)"; platform = [ordered]@{ os = 'Linux'; architecture = 'amd64' }; timeout = 5400 }
    if ($script:IuCfg.AgentPool) { $body.agentPoolName = $script:IuCfg.AgentPool }
    $run = Invoke-IuArmCall POST "https://management.azure.com$regId/scheduleRun?api-version=$($script:IuAcrTasksApi)" $body
    $id = if ($run.PSObject.Properties['runId']) { "$($run.runId)" } elseif ($run.properties) { "$($run.properties.runId)" } else { '' }
    if (-not $id) { throw 'scheduleRun answered no run id' }
    $id
}

# =====================================================================================================================
#  the live seams (managed identity = the product's identity named in the map; REST only) - replaced in the tests
# =====================================================================================================================
function Get-IuMiToken([string]$Resource) {
    <# THE ONLY token call of this tool: a managed-identity token for IU_CLIENT_ID (the identity the product names - its
       updater / image-patch identity), NEVER another identity attached to the job and never a call without client_id. #>
    $cid = "$($script:IuCfg.ClientId)".Trim()
    if ($cid -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { throw 'IU_CLIENT_ID (the identity the product names) is not set - no token is asked without it' }
    $u = "$($env:IDENTITY_ENDPOINT)?resource=$([uri]::EscapeDataString($Resource))&api-version=2019-08-01&client_id=$cid"
    (& $script:IuTokenHttp $u @{ 'X-IDENTITY-HEADER' = "$env:IDENTITY_HEADER" }).access_token
}
$script:IuTokenHttp = { param($Uri, $Headers) Invoke-RestMethod -Uri $Uri -Headers $Headers -TimeoutSec 30 }
function Invoke-IuRest([string]$Method, [string]$Uri, $Body, [hashtable]$Headers = @{}) {
    # never follows a redirect (A1, 0.2.7): a header carrying the install key or a bearer token never leaves for another host
    $p = @{ Method = $Method; Uri = $Uri; Headers = $Headers; SkipHttpErrorCheck = $true; TimeoutSec = 120; MaximumRedirection = 0 }
    if ($Body -is [byte[]]) { $p.Body = $Body } elseif ($null -ne $Body) { $p.Body = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 40 -Compress)); $p.ContentType = 'application/json; charset=utf-8' }
    $r = Invoke-WebRequest @p
    $t = if ($r.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($r.Content) } else { "$($r.Content)" }
    @{ Status = [int]$r.StatusCode; Headers = $r.Headers; Body = $(try { if ($t.Trim()) { $t | ConvertFrom-Json } } catch { $t }) }
}
$script:IuNow = { [datetime]::UtcNow }
$script:IuSleep = { param($Seconds) Start-Sleep -Seconds $Seconds }
$script:IuRandom = { param($Max) Get-Random -Minimum 0 -Maximum ([int]$Max + 1) }   # 1.2.4: a whole number 0..Max
$script:IuBeforeSwap = { param($C) }   # a test seam only
$script:IuArm = { param($Method, $Uri, $Body) Invoke-IuRest $Method $Uri $Body @{ Authorization = "Bearer $(Get-IuMiToken 'https://management.azure.com/')" } }
$script:IuKeyVaultGet = {
    # a Key Vault secret by its URI (IU_INSTALL_KEY_SECRET), read with the job's identity -> the value
    param($Uri)
    if ("$Uri" -notmatch $script:IuKvSecretRx) { throw 'not an Azure Key Vault secret URI - no vault token is sent' }
    $v = Invoke-RestMethod -Uri "$($Uri)?api-version=7.4" -Headers @{ Authorization = "Bearer $(Get-IuMiToken 'https://vault.azure.net')" } -TimeoutSec 30 -MaximumRedirection 0
    "$($v.value)"
}
# Invardia's calls carry the install key in X-Invardia-Install-Key (confirmed by Invardia; the header the manifest / head calls use)
$script:IuInvardia = { param($Method, $Path, $Body, $Key) Invoke-IuRest $Method "$($script:IuCfg.InvardiaUrl)$Path" $Body @{ 'X-Invardia-Install-Key' = $Key } }
# 1.2.0: the job's own report (a seam) - ONE POST to Invardia's one host (IU_INVARDIA_URL, checked at start), the install key in
# the same header, never a redirect, at most $script:IuReportTimeoutSec -> @{ Status }
$script:IuReportPost = { param($Path, $Body, $Key)
    $r = Invoke-WebRequest -Method POST -Uri "$($script:IuCfg.InvardiaUrl)$Path" -Headers @{ 'X-Invardia-Install-Key' = $Key } -Body ([Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 10 -Compress))) `
        -ContentType 'application/json; charset=utf-8' -SkipHttpErrorCheck -MaximumRedirection 0 -TimeoutSec $script:IuReportTimeoutSec
    @{ Status = [int]$r.StatusCode } }
$script:IuVerifySet = { param($Envelope) ConvertFrom-IuBaseSetEnvelope -Envelope $Envelope }
# the map names another tool version: one line, nothing is downloaded, built or re-pointed. The product's release brings a new
# tool; Set-IuSelfImage is kept for Invardia's own tool release (the template image only - the job's secrets survive).
$script:IuSelfUpdate = { param($Version) Write-IuLine "self-update to the pinned tool is not possible yet: Invardia's signed tool release does not exist" }
$script:IuStepHook = { param($Step, $Detail, $Sequence, $SetId) if ($script:IuCfg.StepHook -and (Test-Path -LiteralPath $script:IuCfg.StepHook)) { & $script:IuCfg.StepHook -Step $Step -Detail $Detail -Sequence $Sequence -SetId $SetId | Out-Null } }
# the build-source SAS upload (a blob, not ARM): the FILE streamed up (1.2.5), never a redirect, no bearer
$script:IuBlobPut = { param($Url, $File) [int](Invoke-WebRequest -Method PUT -Uri $Url -InFile $File -Headers @{ 'x-ms-blob-type' = 'BlockBlob' } -SkipHttpErrorCheck -TimeoutSec 120 -MaximumRedirection 0).StatusCode }
$script:IuBuildStart = { param($Req) try { Invoke-IuAcrBuildStart -Req $Req } finally { Clear-IuMemory } }
$script:IuAnchorStart = { param($Req) Invoke-IuAcrAnchorStart -Req $Req }
$script:IuPurgeStart = { param($Req) Invoke-IuAcrTaskRun -Yaml (New-IuPurgeYaml $Req) }
$script:IuStepDone = { param($JobRow, $Execution) (Get-IuTagValue -Tags $JobRow.Tags -Key 'proofStep' -NewName $script:IuTag.ProofStep) -eq "$($Execution.name)" }
# the health check (0.2.19): the REAL status code, never a redirect followed, never a throw (Invoke-IuHealthProbe)
$script:IuHealth = { param($Url) Invoke-IuHealthProbe -Url $Url }
# this execution's own name (Container Apps sets it in every job execution) - one run at a time (Get-IuEarlierRun)
$script:IuSelfExecution = { "$env:CONTAINER_APP_JOB_EXECUTION_NAME" }
# 1.1.0: the digest THIS execution's template gave it (IU_IMAGE_DIGEST, written with every image write of this tool) - the
# self-check of the job's own new image (Invoke-IuSelfCheck)
$script:IuSelfDigest = { "$env:IU_IMAGE_DIGEST" }
# an ACR run's log (round 3, F4): the run id -> its text ('' = not read); the blob GET is anonymous (the SAS link only)
$script:IuBuildLog = { param($RunId) Get-IuBuildLog -RunId $RunId }
$script:IuBuildLogHttp = { param($Url) Read-IuTail -Url $Url -MaxBytes 262144 }   # streamed: only the last 256 KB are held (round 4)
# anonymous mcr, one GET (a seam): the URL -> the answer's RAW BYTES (a failed read THROWS; https only, every answer is
# checked against its digest by the caller; at most $script:IuHttpMaxBytes buffered, more = a failed read)
$script:IuMcrHttp = {
    param($Uri, $Accept)
    $h = [System.Net.Http.HttpClientHandler]::new()
    $c = [System.Net.Http.HttpClient]::new($h); $c.Timeout = [TimeSpan]::FromSeconds(60); $c.MaxResponseContentBufferSize = $script:IuHttpMaxBytes
    try {
        $q = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $Uri)
        [void]$q.Headers.TryAddWithoutValidation('Accept', [string]$Accept)
        $a = $c.SendAsync($q).GetAwaiter().GetResult()
        if (-not $a.IsSuccessStatusCode) { throw "Microsoft's registry answered HTTP $([int]$a.StatusCode)" }
        , [byte[]]$a.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
    } finally { $c.Dispose() }
}
$script:IuRegistry = {
    # anonymous mcr: the DIGEST's linux/amd64 image -> build time, Microsoft's .NET version, layer digests (compressed, for
    # information), DIFF IDS (config rootfs.diff_ids, uncompressed - what the running base is judged by, 0.2.15) and Why.
    # DIGEST-BOUND (0.2.15): the manifest / index read by -Ref, the linux/amd64 child read by its index entry and the config
    # read by the manifest's reference must each hash to that digest - a mismatch, an over-size answer or a failed read
    # THROWS (= a failed read, no change). An index with no or MORE THAN ONE linux/amd64 entry -> Why (cannot be judged).
    param($Repo, $Ref)
    $acc = 'application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'
    $get = { param($p, $d, $a, $what) $b = [byte[]](& $script:IuMcrHttp "https://mcr.microsoft.com/v2/$Repo/$p" $a); Assert-IuDigestBytes -Bytes $b -Digest $d -What $what; [Text.Encoding]::UTF8.GetString($b) }
    $m = (& $get "manifests/$Ref" $Ref $acc "Microsoft's $Repo manifest") | ConvertFrom-Json
    if ($m.PSObject.Properties['manifests'] -and $m.manifests) {
        $e = Select-IuAmd64Entry -Manifests @($m.manifests)
        if ($e.Why) { return @{ Digest = $Ref; Created = ''; Version = ''; Layers = @(); DiffIds = @(); Why = $e.Why } }
        $m = (& $get "manifests/$($e.Digest)" $e.Digest 'application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' "Microsoft's $Repo linux/amd64 manifest") | ConvertFrom-Json
    }
    $cd = if ($m.PSObject.Properties['config'] -and $m.config -and $m.config.PSObject.Properties['digest']) { "$($m.config.digest)" } else { '' }
    $cfg = (& $get "blobs/$cd" $cd 'application/json' "Microsoft's $Repo image config") | ConvertFrom-Json
    $ids = if ($cfg.PSObject.Properties['rootfs'] -and $cfg.rootfs -and $cfg.rootfs.PSObject.Properties['diff_ids'] -and $null -ne $cfg.rootfs.diff_ids) { @(foreach ($x in @($cfg.rootfs.diff_ids)) { if ($null -eq $x) { '' } else { "$x" } }) } else { $null }
    @{ Digest = $Ref; Created = "$($cfg.created)"; Version = "$(@(@($cfg.config.Env | Where-Object { $_ -match '^(DOTNET|ASPNET)_VERSION=' }) -replace '^[A-Z]+_VERSION=', '')[0])"
        Layers = @(if ($m.PSObject.Properties['layers']) { @($m.layers) | ForEach-Object { "$($_.digest)" } }); DiffIds = $ids; Why = '' }
}
function Get-IuAcrRepo([string]$Path) {
    <# PURE. The repository a registry data-plane path reads (tag list, manifest, referrers) -> its name, or '' (never a guess). #>
    if ($Path -match '^/(?:acr/v1|v2)/([a-z0-9][a-z0-9._/-]*?)/(?:_tags|_manifests|manifests|referrers)(?:[/?]|$)') { $Matches[1] } else { '' }
}
$script:IuManifestAccept = 'application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json'
function Get-IuAcrAccept([string]$Path) {
    <# PURE. The Accept header a registry data-plane read needs: a manifest read the OCI + Docker v2 manifest (and index)
       media types, a referrers read the OCI image index, a tag list JSON. #>
    if ($Path -match '^/v2/[^?]+/manifests/') { return $script:IuManifestAccept }
    if ($Path -match '^/v2/[^?]+/referrers/') { return 'application/vnd.oci.image.index.v1+json' }
    'application/json'
}
$script:IuAcrTokens = @{}
$script:IuAcrTokenTimeoutSec = 30   # 1.2.10: a small answer; no answer = a network failure, tried again
# the registry token exchange (a seam): the identity's ARM token -> a READ-ONLY registry token for ONE repository
$script:IuAcrToken = {
    param($Login, $Repo)
    $form = 'application/x-www-form-urlencoded'
    $ex = Invoke-RestMethod -Method POST -TimeoutSec $script:IuAcrTokenTimeoutSec -MaximumRedirection 0 -Uri "https://$Login/oauth2/exchange" -ContentType $form -Body "grant_type=access_token&service=$Login&access_token=$(Get-IuMiToken 'https://management.azure.com/')"
    $tk = Invoke-RestMethod -Method POST -TimeoutSec $script:IuAcrTokenTimeoutSec -MaximumRedirection 0 -Uri "https://$Login/oauth2/token" -ContentType $form -Body "grant_type=refresh_token&service=$Login&scope=$([uri]::EscapeDataString("repository:$($Repo):pull,metadata_read"))&refresh_token=$($ex.refresh_token)"
    "$($tk.access_token)"
}
$script:IuAcrHttp = { param($Method, $Uri, $Body, $Headers) Invoke-IuRest $Method $Uri $Body $Headers }
$script:IuAcr = {
    # the install's registry data plane: a READ-ONLY registry token per repository (pull + metadata_read: the prune deletes
    # only through an acr purge RUN, never on the data plane), the Accept header the read needs
    param($Method, $Path, $Body)
    $login = Get-IuLoginServer
    $repo = Get-IuAcrRepo $Path
    if (-not $repo) { throw 'a registry path with no repository - no token is asked' }
    if (-not $script:IuAcrTokens[$repo]) { $script:IuAcrTokens[$repo] = & $script:IuAcrToken $login $repo }
    & $script:IuAcrHttp $Method "https://$login$Path" $Body @{ Authorization = "Bearer $($script:IuAcrTokens[$repo])"; Accept = (Get-IuAcrAccept $Path) }
}
# one GET on the install's registry (or the storage it redirects a blob to) WITHOUT following a redirect (a seam), at most
# $script:IuHttpMaxBytes buffered (more = it throws, a failed read) -> @{ Status; Location; Bytes; ContentDigest }
$script:IuBlobHttp = {
    param($Uri, $Headers)
    $h = [System.Net.Http.HttpClientHandler]::new(); $h.AllowAutoRedirect = $false
    $c = [System.Net.Http.HttpClient]::new($h); $c.Timeout = [TimeSpan]::FromSeconds(60); $c.MaxResponseContentBufferSize = $script:IuHttpMaxBytes
    try {
        $q = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $Uri)
        foreach ($k in @($Headers.Keys)) { [void]$q.Headers.TryAddWithoutValidation([string]$k, [string]$Headers[$k]) }
        $a = $c.SendAsync($q).GetAwaiter().GetResult()
        $v = $null; $cdg = if ($a.Headers.TryGetValues('Docker-Content-Digest', [ref]$v)) { "$(@($v)[0])" } else { '' }
        @{ Status = [int]$a.StatusCode; Location = "$(if ($a.Headers.Location) { $a.Headers.Location.AbsoluteUri })"; Bytes = $a.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult(); ContentDigest = $cdg }
    } finally { $c.Dispose() }
}
# 0.2.20 (IMAGE-JOB-OWN-IMAGE-1 point 7): ONE anonymous GET for the ghcrReachable probe (a seam) - TLS verified (the .NET
# default), NO redirect followed (the probe follows GitHub's blob redirect itself, without a header), $script:IuGhcrTimeoutSec,
# at most $script:IuHttpMaxBytes buffered (more = it throws) -> @{ Status; Location; Bytes; ContentDigest }. A network, DNS,
# timeout or TLS failure THROWS (the probe reads it as "cannot reach").
$script:IuGhcrHttp = {
    param($Uri, $Headers)
    $h = [System.Net.Http.SocketsHttpHandler]::new(); $h.AllowAutoRedirect = $false; $h.UseCookies = $false; $h.ConnectTimeout = [TimeSpan]::FromSeconds($script:IuGhcrTimeoutSec)
    $c = [System.Net.Http.HttpClient]::new($h, $true); $c.Timeout = [TimeSpan]::FromSeconds($script:IuGhcrTimeoutSec); $c.MaxResponseContentBufferSize = $script:IuHttpMaxBytes
    try {
        $q = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, [uri]$Uri)
        foreach ($k in @($Headers.Keys)) { [void]$q.Headers.TryAddWithoutValidation([string]$k, [string]$Headers[$k]) }
        $a = $c.SendAsync($q).GetAwaiter().GetResult()
        $v = $null; $cdg = if ($a.Headers.TryGetValues('Docker-Content-Digest', [ref]$v)) { "$(@($v)[0])" } else { '' }
        @{ Status = [int]$a.StatusCode; Location = "$(if ($a.Headers.Location) { $a.Headers.Location.OriginalString })"; Bytes = $a.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult(); ContentDigest = $cdg }
    } finally { $c.Dispose() }
}
$script:IuGhcrProbe = { Test-IuGhcrReachable }
# 0.2.21 (round 4): a namePattern match (a seam - the tests make it time out)
$script:IuNameMatch = { param($Rx, $Name) $Rx.Match($Name) }
# 0.2.21 (final review N2): the control probe - does something NOT swapped answer? (a seam)
$script:IuControl = { param($Comps, $SetImages, $RunDeadline) Get-IuControlAnswer -Components $Comps -SetImages $SetImages -RunDeadline $RunDeadline }
function Get-IuAcrToken([string]$Repo) {
    # the read-only registry token for ONE repository (cached per repository)
    if (-not $script:IuAcrTokens[$Repo]) { $script:IuAcrTokens[$Repo] = & $script:IuAcrToken (Get-IuLoginServer) $Repo }
    $script:IuAcrTokens[$Repo]
}
$script:IuAcrBlob = {
    # the install's registry: ONE blob (an image config) -> its text, its SHA-256 checked against -Digest (Assert-IuDigestBytes,
    # the size cap too). The registry's own read-only token goes ONLY to the registry: a redirect (ACR hands blobs out from
    # storage by a signed URL) is followed once, over https, with NO header at all.
    param($Repo, $Digest)
    if ("$Digest" -notmatch $script:IuDigestRx) { throw 'not a blob digest - nothing is read' }
    $r = & $script:IuBlobHttp "https://$(Get-IuLoginServer)/v2/$Repo/blobs/$Digest" @{ Authorization = "Bearer $(Get-IuAcrToken $Repo)" }
    if ([int]$r.Status -in 301, 302, 303, 307, 308) {
        if ("$($r.Location)" -notmatch '^https://') { throw "a blob of $Repo redirected to a non-https place - refused" }
        $r = & $script:IuBlobHttp "$($r.Location)" @{}
    }
    if ([int]$r.Status -ne 200) { throw "a blob of $Repo answered HTTP $($r.Status)" }
    Assert-IuDigestBytes -Bytes ([byte[]]$r.Bytes) -Digest $Digest -What "a blob of $Repo"
    [Text.Encoding]::UTF8.GetString([byte[]]$r.Bytes)
}
$script:IuAcrManifest = {
    # the install's registry: ONE manifest by tag or digest, RAW (0.2.15: so it can be hashed) -> @{ Digest; Bytes }. By
    # digest: the bytes must hash to it. By tag: the digest IS the bytes' hash, and the registry's Docker-Content-Digest (when
    # sent) must equal it. A redirect, another status, an over-size answer or a mismatch THROWS (a failed read).
    param($Repo, $Ref)
    $r = & $script:IuBlobHttp "https://$(Get-IuLoginServer)/v2/$Repo/manifests/$Ref" @{ Authorization = "Bearer $(Get-IuAcrToken $Repo)"; Accept = $script:IuManifestAccept }
    if ([int]$r.Status -ne 200) { throw "the manifest of $Repo answered HTTP $($r.Status)" }
    $b = [byte[]]$r.Bytes
    $dg = if ("$Ref" -match $script:IuDigestRx) { "$Ref" } else { Get-IuSha256Digest $b }
    Assert-IuDigestBytes -Bytes $b -Digest $dg -What "the manifest of $Repo"
    if ("$($r.ContentDigest)" -and "$($r.ContentDigest)".ToLowerInvariant() -cne $dg) { throw "the manifest of $Repo does not match the digest the registry names - refused" }
    @{ Digest = $dg; Bytes = $b }
}
$script:IuImageInfo = {
    # the install's own image -> its digest, layer digests (compressed, for information), Revision (its config's OCI label
    # org.opencontainers.image.revision when valid, else '' - 0.2.18), DIFF IDS (its config's
    # rootfs.diff_ids - what the running base is judged by, 0.2.15: a build push re-compresses the base layers, so only the
    # uncompressed ids match Microsoft's) and Why. DIGEST-BOUND: the manifest read raw and hashed ($script:IuAcrManifest), an
    # index's linux/amd64 child hashed against its index entry, the config against the manifest's reference. A multi-platform
    # INDEX: its ONE linux/amd64 entry is read; none or more than one -> Why (cannot be judged, fail-closed). Empty diff-id
    # entries are KEPT (the caller refuses them). A failed read / mismatch / over-size THROWS.
    param($Image)
    $ref = ConvertFrom-IuImageRef $Image
    $top = & $script:IuAcrManifest $ref.Repo $(if ($ref.Digest) { $ref.Digest } else { $ref.Tag })
    $m = [Text.Encoding]::UTF8.GetString([byte[]]$top.Bytes) | ConvertFrom-Json
    $has = { param($o, $n) $o -and $o.PSObject.Properties[$n] }
    if ((& $has $m 'manifests') -and $m.manifests) {   # strict-mode safe: a product heartbeat may run under it
        $e = Select-IuAmd64Entry -Manifests @($m.manifests)
        if ($e.Why) { return @{ Digest = $top.Digest; Layers = @(); DiffIds = @(); Why = $e.Why } }
        $child = & $script:IuAcrManifest $ref.Repo $e.Digest
        $m = [Text.Encoding]::UTF8.GetString([byte[]]$child.Bytes) | ConvertFrom-Json
    }
    $ld = @(if (& $has $m 'layers') { @($m.layers) | ForEach-Object { if (& $has $_ 'digest') { "$($_.digest)" } else { '' } } })
    $cd = if ((& $has $m 'config') -and (& $has $m.config 'digest')) { "$($m.config.digest)" } else { '' }
    if ($cd -notmatch $script:IuDigestRx) { return @{ Digest = $top.Digest; Layers = $ld; DiffIds = $null; Why = '' } }
    $cfg = (& $script:IuAcrBlob $ref.Repo $cd) | ConvertFrom-Json
    $ids = if ((& $has $cfg 'rootfs') -and (& $has $cfg.rootfs 'diff_ids') -and $null -ne $cfg.rootfs.diff_ids) { @(foreach ($x in @($cfg.rootfs.diff_ids)) { if ($null -eq $x) { '' } else { "$x" } }) } else { $null }
    # 0.2.18: the same config's OCI revision label ('' = none / invalid) - the ONLY source of the label a rebuild keeps
    # 1.0.0 (review M1): the image's own build time - an unknown base is rebuilt only when the image is provably OLDER than the set's
    @{ Digest = $top.Digest; Layers = $ld; DiffIds = $ids; Why = ''; Revision = (Get-IuRevisionLabel $cfg); Created = $(if (& $has $cfg 'created') { "$($cfg.created)" } else { '' }) }
}
$script:IuArchiveHttp = {
    # one GET of the archive into -OutFile -> @{ Status; Headers }. 1.2.5: streamed to the file (-PassThru kept the whole zip in memory twice)
    param($Uri, $Headers, $OutFile)
    $iuSt = 0; $iuHd = $null
    Invoke-RestMethod -Uri $Uri -Headers $Headers -OutFile $OutFile -StatusCodeVariable iuSt -ResponseHeadersVariable iuHd -SkipHttpErrorCheck -TimeoutSec 600 -MaximumRedirection 0   # the install key never follows a redirect
    @{ Status = [int]$iuSt; Headers = $iuHd }
}
$script:IuArchiveDownload = { param($Version, $OutFile) Save-IuArchive -Version $Version -OutFile $OutFile }
# the signed vendor part of a code version (VENDOR-ONLY-PART-1, 0.2.16) - over $script:IuInvardia + $script:IuArchiveHttp
$script:IuVendorPart = { param($Version) Get-IuVendorPart -Version $Version }
# one GET of the vendor zip into -OutFile (a seam): no header, NO redirect followed, at most -MaxBytes read (more = it throws)
# -> @{ Status }
$script:IuVendorHttp = {
    param($Uri, $OutFile, $MaxBytes)
    $h = [System.Net.Http.HttpClientHandler]::new(); $h.AllowAutoRedirect = $false
    $c = [System.Net.Http.HttpClient]::new($h); $c.Timeout = [TimeSpan]::FromSeconds(300); $c.MaxResponseContentBufferSize = [math]::Max(1, [long]$MaxBytes)
    try {
        $a = $c.GetAsync([uri]$Uri).GetAwaiter().GetResult()
        if ([int]$a.StatusCode -eq 200) { [IO.File]::WriteAllBytes($OutFile, $a.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()) }
        @{ Status = [int]$a.StatusCode }
    } finally { $c.Dispose() }
}
$script:IuArchive = {
    # The code archive of -Version: the PRODUCT HOOK (IU_ARCHIVE_HOOK) when the product sets one (an override - e.g. a
    # Community install's public zip), else Invardia's install-key download. The job never knows a licence; it takes the
    # SHA-256 of what arrived (the caller checks it against the signed set) and reads the map + Dockerfiles where the map says
    # (archive.name / inner / root, {version}; flat or nested).
    param($Version)
    $f = Join-Path ([IO.Path]::GetTempPath()) "iu-$([guid]::NewGuid().ToString('N').Substring(0, 8))-$(if ($script:IuCfg.Map.archive.name) { Resolve-IuArchivePattern "$($script:IuCfg.Map.archive.name)" $Version | Split-Path -Leaf } else { "$Version.zip" })"
    if ($script:IuCfg.ArchiveHook) {
        if (-not (Test-Path -LiteralPath $script:IuCfg.ArchiveHook)) { throw 'the archive hook (IU_ARCHIVE_HOOK) is not there' }
        & $script:IuCfg.ArchiveHook -Version $Version -Channel $script:IuCfg.Channel -OutFile $f | Out-Null
    } else { & $script:IuArchiveDownload $Version $f }
    $sha = (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant()
    # 0.2.21 (review B B2): the archive's own map is found by its name BEFORE the channel's mount; the Dockerfiles get the mount
    # in front (the map's dockerfile paths name the mounted tree)
    $e = Get-IuArchiveEntries -Path $f -Inner "$($script:IuCfg.Map.archive.inner)" -Root "$($script:IuCfg.Map.archive.root)" -Version $Version -Match '^invardia-image-map\.json$|(^|/)(Dockerfile[^/]*|[^/]+\.dockerfile)$'   # 1.2.5: only what the plan reads
    $mnt = Get-IuArchiveMount; $pre = if ($mnt) { "$mnt/" } else { '' }
    $files = @{}; foreach ($n in $e.Keys) {
        if ($n -eq 'invardia-image-map.json') { $files[$n] = [Text.Encoding]::UTF8.GetString($e[$n]) }
        elseif ($n -match '(^|/)(Dockerfile[^/]*|[^/]+\.dockerfile)$') { $files["$pre$n"] = [Text.Encoding]::UTF8.GetString($e[$n]) } }
    @{ Path = $f; Sha256 = $sha; Files = $files }
}

function Initialize-IuConfig {
    <# The job's environment, set by the PRODUCT's deploy: the deployed image map (IU_IMAGE_MAP, base64 JSON) and the install's
       ids. The base-set key is not here - it is baked into this signed tool. #>
    # 1.2.2: the customer's own switch, read FIRST. Only 'on' sends: off, not set (the product has not said yes yet) and any
    # other value send nothing - a typo or a missing value never sends against the customer's choice
    $rep = "$env:IU_REPORT".Trim()
    $script:IuReportOn = $rep -eq 'on'
    # 1.2.5: IU_REPORT_HOOK (the product's own script) reads the customer's setting at EVERY run (Read-IuReportHook, at the run's start) and
    # then decides alone - until it said on, nothing is sent, whatever IU_REPORT says
    if ("$env:IU_REPORT_HOOK".Trim()) { $script:IuReportOn = $false }
    elseif (-not $rep) { Write-IuLine 'IU_REPORT is not set - no status report is sent to Invardia until the product sets it on' }
    elseif ($rep -notin 'on', 'off') { Write-IuLine 'IU_REPORT is neither on nor off - no status report is sent to Invardia' }
    $mapJson = if ("$env:IU_IMAGE_MAP") { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("$env:IU_IMAGE_MAP")) } else { throw 'IU_IMAGE_MAP is not set' }
    $script:IuCfg = [pscustomobject]@{
        Map = (ConvertFrom-IuImageMap -Json $mapJson); Product = ''; Channel = $(if ($env:IU_CHANNEL) { $env:IU_CHANNEL } else { 'pro' }); Stage = "$env:IU_STAGE"
        Subscription = "$env:IU_SUBSCRIPTION"; ResourceGroup = "$env:IU_RESOURCE_GROUP"; SelfJob = "$env:IU_SELF_JOB"; ClientId = "$env:IU_CLIENT_ID"
        Registry = "$env:IU_REGISTRY"; AgentPool = "$env:IU_ACR_AGENT_POOL"; ArchiveHook = "$env:IU_ARCHIVE_HOOK"; StepHook = "$env:IU_STEP_HOOK"; ReportHook = "$env:IU_REPORT_HOOK".Trim()
        InstallKey = "$env:IU_INSTALL_KEY"; InstallKeySecret = "$env:IU_INSTALL_KEY_SECRET"; InvardiaUrl = $(if ($env:IU_INVARDIA_URL) { $env:IU_INVARDIA_URL } else { 'https://invardia.com' })
        RunBudgetMinutes = 40; BuildWaitMinutes = 10; HardStopMinutes = $(if ("$env:IU_HARD_STOP_MINUTES" -match '^\d+$') { [int]$env:IU_HARD_STOP_MINUTES } else { 55 })
    }
    $script:IuCfg.Product = "$($script:IuCfg.Map.product)"
    # (no install key is checked LOUDLY by the run itself: exit 2 + the heartbeat error, never a silent start failure; the
    # archive comes from Invardia's install-key download unless the product sets the hook IU_ARCHIVE_HOOK)
    $envName = @{ Stage = 'IU_STAGE'; Subscription = 'IU_SUBSCRIPTION'; ResourceGroup = 'IU_RESOURCE_GROUP'; SelfJob = 'IU_SELF_JOB'; Registry = 'IU_REGISTRY'; ClientId = 'IU_CLIENT_ID' }
    # IU_CLIENT_ID is required: the ONLY identity this tool ever asks a token for (the product's updater identity)
    foreach ($k in $envName.Keys) { if (-not "$($script:IuCfg.$k)") { throw "$($envName[$k]) is not set" } }
    # the ids that go into ARM URIs, checked BEFORE any use (A3, 0.2.7); the value itself is never echoed
    if ($script:IuCfg.Subscription -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z') { throw 'IU_SUBSCRIPTION is not a subscription id (a GUID)' }
    if ($script:IuCfg.ResourceGroup -notmatch '^[A-Za-z0-9._()-]{0,89}[A-Za-z0-9_()-]\z') { throw 'IU_RESOURCE_GROUP is not a resource group name' }
    if ($script:IuCfg.Registry -notmatch '^[A-Za-z0-9]{5,50}\z') { throw 'IU_REGISTRY is not a container registry name' }
    if ($script:IuCfg.SelfJob -cnotmatch '^[a-z][a-z0-9-]{0,30}[a-z0-9]\z') { throw 'IU_SELF_JOB is not a Container Apps job name' }
    # review A M2 (0.2.21): the agent pool name goes into an ARM URI too
    if ($script:IuCfg.AgentPool -and $script:IuCfg.AgentPool -cnotmatch '^[A-Za-z0-9-]{3,50}\z') { throw 'IU_ACR_AGENT_POOL is not an agent pool name' }
    $script:IuIdsChecked = $true   # only now may an id go into a URI (the best-effort failure write checks this)
    if ($script:IuCfg.Stage -notin $script:IuStages) { throw "IU_STAGE must be one of $($script:IuStages -join ', ') (the install's ring)" }
    if ($script:IuCfg.Channel -notin 'pro', 'community') { throw 'IU_CHANNEL must be pro or community' }
    if ($script:IuCfg.HardStopMinutes -le $script:IuCfg.RunBudgetMinutes) { throw 'IU_HARD_STOP_MINUTES must be above the run budget (40)' }
    # the install key only ever goes to Invardia: IU_INVARDIA_URL is https://invardia.com, anything else
    # is refused
    if ($script:IuCfg.InvardiaUrl.TrimEnd('/') -cne $script:IuInvardiaUrl -and -not $script:IuAllowOtherInvardiaUrl) { throw "IU_INVARDIA_URL must be $($script:IuInvardiaUrl)" }
    $script:IuCfg.InvardiaUrl = $script:IuCfg.InvardiaUrl.TrimEnd('/')
}

function Start-IuHardStop {
    <# THE PROCESS HARD STOP: whatever hangs (a call without an answer, a stuck read), the process ends itself with exit code
       124 after -Minutes - .NET only (a timer on the thread pool calling Environment.Exit, no PowerShell runspace needed).
       Above the run's own budget, so a normal run never meets it. -> the timer (Dispose = disarm). #>
    param([Parameter(Mandatory)][int]$Minutes, [int]$ExitCode = 124, $FailPatch = $null)
    if (-not ('InvardiaIuHardStop2' -as [type])) {
        Add-Type -TypeDefinition @'
public static class InvardiaIuHardStop2 {
    // at the stop: BEST EFFORT one ARM tag merge (result = failed) within 15 s, then the process ends - whatever hangs
    public static System.Threading.Timer Arm(int ms, int code, string uri, string token, string body) {
        return new System.Threading.Timer(_ => {
            try {
                if (!string.IsNullOrEmpty(uri) && !string.IsNullOrEmpty(token)) {
                    using (var c = new System.Net.Http.HttpClient()) {
                        c.Timeout = System.TimeSpan.FromSeconds(15);
                        var m = new System.Net.Http.HttpRequestMessage(new System.Net.Http.HttpMethod("PATCH"), uri);
                        m.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
                        m.Content = new System.Net.Http.StringContent(body, System.Text.Encoding.UTF8, "application/json");
                        c.SendAsync(m).Wait(15000);
                    }
                }
            } catch { }
            System.Environment.Exit(code);
        }, null, ms, System.Threading.Timeout.Infinite);
    }
}
'@
    }
    $u = ''; $t = ''; $b = ''; if ($FailPatch) { $u = "$($FailPatch.Uri)"; $t = "$($FailPatch.Token)"; $b = "$($FailPatch.Body)" }
    [InvardiaIuHardStop2]::Arm([int]([math]::Min([int]::MaxValue, $Minutes * 60000)), $ExitCode, $u, $t, $b)
}

function New-IuFailPatch {
    <# PURE. The hard stop's best-effort write: an ARM tag MERGE on the job itself (Microsoft.Resources/tags/default,
       operation Merge - only these two tags change) saying result = retry (1.2.5: the next run goes on where this one was). -> @{ Uri; Body } #>
    param([Parameter(Mandatory)][string]$Why, [hashtable]$Tags = @{})
    $c = $script:IuCfg
    $ft = if (Test-IuReasonKept -Tags $Tags) { @{ $script:IuTag.Result = 'failed' } } else { @{ $script:IuTag.Result = 'retry'; $script:IuTag.Error = (Format-IuHbText $Why) } }
    @{ Uri = "https://management.azure.com/subscriptions/$($c.Subscription)/resourceGroups/$($c.ResourceGroup)/providers/Microsoft.App/jobs/$($c.SelfJob)/providers/Microsoft.Resources/tags/default?api-version=2021-04-01"
        Body = (@{ operation = 'Merge'; properties = @{ tags = $ft } } | ConvertTo-Json -Depth 5 -Compress) }
}

function Write-IuFailedBestEffort {
    <# An init failure / any failure outside Invoke-IuRun: result = failed on the job, best effort (never throws). #>
    param([string]$Why, [string]$Result = 'failed')
    if (Test-IuMemoryText $Why) { $Why = "$($script:IuMemoryReason): the run stopped (tried again by the next run)"; $Result = 'retry' }   # 1.2.5
    try { if ($script:IuCfg -and $script:IuIdsChecked) {
            if (Test-IuReasonKept -Tags $(try { (Read-IuState).Tags } catch { @{} })) { Write-IuState @{ $script:IuTag.Result = 'failed' } }   # a group's own reason stays
            else { Write-IuState @{ $script:IuTag.Result = $Result; $script:IuTag.Error = (Format-IuHbText $Why) } } } } catch { }
}

function Read-IuReportHook {
    <# 1.2.5. THE CUSTOMER'S OWN SWITCH, read at this run: the product's script -Path (IU_REPORT_HOOK) is run with no arguments and must
       answer exactly ONE value, the word on. -> $true only then. off, nothing, anything else, more than one value, an error, a missing
       script or no answer within $script:IuReportHookSec = $false: nothing is sent in this run. Never throws, never stops the update. #>
    param([Parameter(Mandatory)][string]$Path)
    $ps = $null
    try {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { Write-IuLine 'the report hook (IU_REPORT_HOOK) is not there - no status report in this run'; return $false }
        $ps = [powershell]::Create(); [void]$ps.AddCommand((Resolve-Path -LiteralPath $Path).ProviderPath)
        $h = $ps.BeginInvoke()
        if (-not $h.AsyncWaitHandle.WaitOne([int]($script:IuReportHookSec * 1000))) { [void]$ps.BeginStop($null, $null); $ps = $null; Write-IuLine "the report hook gave no answer within $($script:IuReportHookSec) s - no status report in this run"; return $false }
        $o = @($ps.EndInvoke($h) | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
        if ($ps.HadErrors) { Write-IuLine 'the customer''s report setting could not be read (the report hook failed) - no status report in this run'; return $false }
        if ($o.Count -eq 1 -and $o[0] -eq 'on') { return $true }
        Write-IuLine $(if ($o.Count -eq 1 -and $o[0] -eq 'off') { 'the customer has switched the reports off - no status report in this run' } else { 'the report hook answered neither on nor off - no status report in this run' })
        $false
    } catch { Write-IuLine 'the customer''s report setting could not be read (the report hook failed) - no status report in this run'; $false } finally { if ($ps) { $ps.Dispose() } }
}

function Get-IuStartJitter {
    <# 1.2.4. How many seconds a normal run waits at its start: a random whole number from 0 to -Setting (IU_START_JITTER_SEC; 0 = no
       wait, at most $script:IuJitterMaxSec); not set or anything else = $script:IuJitterDefaultSec. #>
    param([AllowEmptyString()][string]$Setting = '')
    $max = $script:IuJitterDefaultSec
    if ("$Setting".Trim() -match '^\d{1,3}\z' -and [int]"$Setting".Trim() -le $script:IuJitterMaxSec) { $max = [int]"$Setting".Trim() }
    if ($max -le 0) { return 0 }
    [math]::Min($max, [math]::Max(0, [int](& $script:IuRandom $max)))
}

$script:IuInit = { Initialize-IuConfig }   # the environment read (a test seam)
function Invoke-IuEntry {
    <# THE SCRIPT'S ENTRY (0.2.19: a function, so the tests run it) -> the exit code. -ResetFailed (STAFF): a manual execution
       runs ONLY the reset - a refusal writes nothing (never result = failed for a staff typo). Otherwise one run, under the
       process hard stop. #>
    param([AllowEmptyString()][string]$ResetFailed = '')
    if ($ResetFailed) {
        try {
            & $script:IuInit
            Write-IuLine "Invardia shared image update $($script:IuVersion): STAFF RESET of '$ResetFailed' asked"
            return [int](Invoke-IuResetFailed -Pair $ResetFailed).Exit
        } catch { Write-IuLine "STAFF RESET REFUSED: $((("$($_.Exception.Message)") -split "`n")[0])"; return 1 }
    }
    try {
        & $script:IuInit
        # 1.2.4: THE RANDOM START spreads the installs' calls. HERE, before anything is called (no token, no ARM, no
        # Invardia): (1) the check for an earlier run and every state read come after it, so nothing read before the wait is used after
        # it; two runs are ordered by the start times Azure recorded, which a wait does not change; (2) the swap clock and every proof
        # time are taken later, from the clock, and only OTHER jobs' executions are judged by them; (3) the hard stop and the proof's
        # budget are shortened by the wait (rounded up to a minute), so the process ends no later than before - the job's replica
        # timeout and the "hard stop + 10 min" rule hold - and the time between budget and hard stop stays the same. Never
        # for -Library (it returns before this) or -ResetFailed (above)
        $wait = Get-IuStartJitter -Setting "$env:IU_START_JITTER_SEC"; $waitMin = [int][math]::Ceiling($wait / 60.0)
        if ($wait -gt 0) { Write-IuLine "random start: this run waits $wait s before its first call"; & $script:IuSleep $wait; $script:IuCfg.RunBudgetMinutes -= $waitMin }
        $fp = $null
        try { $fp = New-IuFailPatch -Why 'the run hit the hard stop' -Tags $(try { (Read-IuState).Tags } catch { @{} }); $fp.Token = Get-IuMiToken 'https://management.azure.com/' } catch { $fp = $null }
        $script:IuStop = Start-IuHardStop -Minutes ($script:IuCfg.HardStopMinutes - $waitMin) -FailPatch $fp
        Write-IuLine "Invardia shared image update $($script:IuVersion) ($($script:IuCfg.Channel), $($script:IuCfg.Stage))"
        $script:IuInRun = $true
        if ($script:IuCfg.PSObject.Properties['ReportHook'] -and $script:IuCfg.ReportHook) { $script:IuReportOn = Read-IuReportHook -Path $script:IuCfg.ReportHook }   # 1.2.5
        # the state this run starts from: a change report goes only when the run moves it (never one for a state Invardia has)
        if ($script:IuReportOn) { try { $script:IuReportLast = Get-IuReportFingerprint -Tags (Read-IuState).Tags } catch { $script:IuReportLast = '' } }
        $r = Invoke-IuRun
        Write-IuLine "result: $($r.Result)"
        # 1.2.0 (IMAGE-STATUS-15MIN-1): the END-OF-RUN report - every run, every 15 minutes (also nothing new / waiting); a run that
        # stepped aside for an earlier one (NoWrite) sends its state without reading the images (the other run is working on them)
        if ($script:IuReportOn) { [void](Send-IuReport -Reason 'run' -WithImages:(-not ($r.PSObject.Properties['NoWrite'] -and $r.NoWrite))) }
        return [int]$r.Exit
    } catch {
        $m = (("$($_.Exception.Message)") -split "`n")[0]
        Write-IuLine "FAILED: $m"
        Write-IuFailedBestEffort -Why $m -Result $(if (Test-IuTransientError $_.Exception) { 'retry' } else { 'failed' })
        if ($script:IuReportOn -and $script:IuInRun) { [void](Send-IuReport -Reason 'run') }   # the failure is reported too (best effort)
        return 1
    } finally { $script:IuInRun = $false; $script:IuReportKey = '' }
}

if ($Library) { return }
# A-L6 (0.2.6): no Set-StrictMode here: optional map / set fields are read as absent properties by design.
exit ([int]@(Invoke-IuEntry -ResetFailed $ResetFailed)[-1])
