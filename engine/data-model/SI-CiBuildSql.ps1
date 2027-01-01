#Requires -Version 5.1
<#
    THE CI BUILD IN SQL (#477 steps 2-4, V3-DATA-MODEL 2.20 -- operator 2026-10-09: "we dont support la for correlation,
    sql only", "la is slow"; #501 "performance and cost must be optimed"). The SQL the CI build runs and the items it
    writes -- every statement set-based, one per batch:

      grouping      connected components over sidata.RecordIdentifier, IN SQL: label propagation (every record starts
                    with its own key as its label; each round a record takes the smallest label of the records it shares
                    an identifier with) until nothing changes -> sidata.CiGroupMember (record -> group, batch number).
                    Ordinal (binary) comparison, so the smallest label is the same on every host.
      feeds         per provider + record type: the newest collection and whether it was complete (link states)
      batch         one batch's records (~2,000 CIs): the record JSON + the COLUMNS that change every run (collection time,
                    complete, source last seen -- the JSON may be older when the content did not change)
      ledger        only the batch's identifiers and the ids they point at (the identity ledger may be another database)
                    and the batch's ledger changes in ONE statement (not one per identifier)
      CIs           sidata.Ci / sidata.CiLink / sidata.CiDaily and the records' CiId -- a CI whose CONTENT did not change
                    (hash) is not rewritten; only its last seen is kept current
      SI_CI_CL      the correlated data in Log Analytics for Risk Analysis's Kusto (operator: "we need correlated data in
                    kusto right in la") -- TWO row kinds in the one table (si_row_kind; cheaper than a second table: no
                    new table or rule, the same ingestion, and a slim row is a few columns): a SLIM 'seen' row for EVERY
                    CI every build (id, collection time, content hash, last seen in the source) -- the set of CIs is the
                    newest build's seen rows; a FULL row (only the columns Risk Analysis reads) when the CI's posted
                    content changed, plus a full refresh of every CI when the last one is older than -FullPostDays.
                    Readers (RA-CiContext) take the set from the newest seen rows and each CI's properties from its
                    latest full row within SI_ActiveStaleDays (default 30) -- a device off for a week keeps its
                    properties. The column contract: V3-DATA-MODEL 2.21 (ConvertTo-SICiPostRow).

    Free code (both editions: SQL is required in every v3 install, #477 / #480). It never reads Log Analytics.
    PowerShell 5.1: no ?. / ??, no ternary.
#>

if (-not (Get-Command -Name Get-SIContentHash -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-RecordSql.ps1') }
# #406 the asset lifecycle's settings and day thresholds (Get-SICiTimeThresholds)
if (-not (Get-Command -Name Get-SICiLifecycleSettings -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-CiLifecycle.ps1') }
# #1100 the one-time CI cut-off (hidden; cfg.InstallState 'CiCutoff')
if (-not (Get-Command -Name Get-SICiCutoffRetireSql -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-CiCutoff.ps1') }

# #534 THE BUILD VERSION -- part of the build fingerprint. Bump it ONLY when a change alters what a CI looks like (every CI is
# then rebuilt once); a release that does not is incremental. SICiBuildLogicHash is the logic it was set for
# (Get-SICiBuildLogicHash): the guard test fails when the logic changes without a decision -- bump the version, or, when CIs
# come out the same, re-baseline the hash.
# Version 3 (finding fields) also covers the risk factor model v2 CI changes merged beside it (factor impacts / shortName /
# state on each CI factor, the break-glass classification): both ship in the same release, so ONE rebuild covers both --
# the hash is re-baselined to the merged logic, the version stays 3. The same holds for the classification fix that ships
# with them (a row's list of values is read item by item): one rebuild, version 3.
# Version 4 (2026-10-11): the operator's tier tag is a CI rule claim (asserted, low priority) -- a device tagged tier 2
# that nothing observed claims now gets tier 2 instead of the default 3, so every CI is rebuilt once.
# Version 5 (2026-10-11, #579): every CI explains its tier in one sentence (si_tier_explanation), the claims carry what
# matched, a tag-decided tier says so (si_tier_set_by = tag), a claim's mechanism is the evidence that matched, and the rule
# files' bare tier tag patterns are gone (a PAW was a "Domain Controller") -- every CI is rebuilt once.
# Version 6 (2026-10-11): Azure child resources roll up into their parent CI -- the parent lists them (si_child_resources,
# si_vm_extensions, ...) and links their ids; only the listed Azure types are CIs. (Version 5 is taken by the tier
# explanation, built beside this.)
# Version 7 (2026-10-11): rich context from every source -- a CI carries what Entra, Azure, Intune, Defender, the public IP scan
# and the CMDB know about it (names next to ids, owners, backup, access, risk, sign-ins, hardening ...) and the business
# service's support and assignment groups, so every CI is rebuilt once.
# Version 8 (2026-10-13, #642): an identity ledger id that, by proof, holds several objects (e.g. 11 same-named service
# principals) is split -- each object its own CI, the one the id was minted from keeps it; ids several groups still share are
# built as ONE CI from all their records (never the first group kept); a cloud resource's last seen is the time its source
# listed it. Every CI is rebuilt once -- that rebuild is what repairs the wrong merges an install already has.
# Version 8 (2026-10-13, #643): asset tagging is OFF unless the customer setting SI_AssetTagging_Enabled is a real true --
# then every asset-tagging CI rule is not_used and the tags those rules name are taken off a CI even when a provider brings
# them back; on, a rule runs only when its AutoExcludeRules switch is TRUE (no file / no switch = off). The exclusion tags
# nobody chose come off the CIs, so every CI is rebuilt once.
# Version 9 (2026-10-15, #690 (48)): an identity takes the tier of the highest privilege it holds today -- new identity tier
# rules from the privilege tier catalog (Entra roles permanent and eligible, Azure RBAC at its scope, application permissions,
# critical AD groups), and a condition reads an object value (an Azure role assignment) by its properties. An identity's
# si_tier, its claims and its tier explanation change, so every CI is rebuilt once.
# Version 10 (2026-10-19, #406 / V3-DATA-MODEL 2.5.5): the CI lifecycle is the designed one -- a device its source still lists
# but has not seen within the seen window is not seen, a CI is retired after its category's grace period (default 30 days,
# SI_Pro_AssetRetire_GraceDays_*) or at once when every link is gone, a collection scope change freezes, and every CI carries
# si_lifecycle_since / si_lifecycle_reason / si_not_seen_days. Lifecycles and the stale-record field resolution change, so
# every CI is rebuilt once and the changed CIs' full rows are posted to SI_CI_CL by that build.
# The same version 10 (2026-10-19, #772): every CI carries its OS family (si_os_family: Windows, Linux, macOS, iOS, Android,
# Network OS, Other, Unknown -- the classification's new asset target over the OS name / platform and the device category),
# posted to SI_CI_CL and stored in sidata.Ci.OsFamily. Both changes ship together, so ONE bump (9 -> 10) rebuilds every CI once.
# Version 11 (2026-11-02, #1052): an Active Directory computer account is never a device CI of its own -- a record an earlier
# build took in as an Exposure Graph device (AD ids, no device id) is a GONE link, so its CI is retired at once with that
# reason; an AD computer account's link is never its provider's primary link; and (Get-SICiMergedRetireSql) a CI whose records
# now build another CI is retired at once, naming the survivor (one hard id, one active CI). CIs come out different, so every
# CI is rebuilt once -- which is also what retires the old duplicates on the first build after the update.
# Version 12 (2026-11-02, #1054): a source's placeholder name (data-model list placeholder_device_names, e.g. Defender's
# "dummydevicename") never names a machine CI -- the name comes from another linked source, else a generated
# 'unnamed-device-<short id>' (si_field_sources.si_asset_name.from = generated) that the correlation check flags. CI names
# change, so every CI is rebuilt once.
# Version 13 (2026-11-03): an Azure CI carries the tags it inherits from its resource group / subscription, each with where
# it came from (si_tags_inherited; the resource group's tag wins over the subscription's, the resource's own tag over both),
# and every CI with tags carries them all in one list (si_tags_all: own first, then inherited) -- CIs change, so every CI is
# rebuilt once on the first build after the update.
# Version 14 (2026-11-05, owner: "ci object must be the stable id"): (1) a CI id that was merged away is never used again --
# a record whose identifier the ledger still names under a merged id resolves to the end of the merge chain (the ledger's
# superseded table, sidata.AssetIdHistory CI->CI merges, a retired CI's si_merged_into) and EVERY anchor of the old id is
# re-pointed to the survivor; (2) Exposure Graph ages out -- an Exposure Graph link never decides a CI another source links,
# and an Exposure Graph-only CI gets the seen window on its node's own observation time; (3) a machine CI no record names gets
# a generated name. CIs come out different, so every CI is rebuilt once -- that rebuild moves the records of a resurrected
# twin to its survivor, and the merged-retire pass after it retires the twin (one-time repair; it also gives every merged
# twin its plain-words reason and the id history its CI->CI merge event).
# Version 15 (2026-11-09): a user Entra ID lists as deleted is a GONE link, so its CI is retired at once (asset deleted in Entra ID),
# unless another source still sees it or a live Active Directory account is linked. The same version: the customer's correlation
# decisions (never-merge, force-merge, pin-id) reach the CI build, so the map and the CIs agree, and a split CI's moved findings are
# never read as fixed. Both ship in one release, so ONE bump (14 -> 15) rebuilds every CI once. CIs come out different.
# Version 16 (2026-12-29): a list with exactly one item keeps the form of a list on the CI:
# CIs come out different, so every CI is rebuilt once.
$script:SICiBuildVersion = 16
# The three context lanes merged on si-v3 (2026-10-11): the logic hash is set once for the combined code.
# 2026-10-12: the build's last write fills the columns the CI views read (Pro) -- no CI comes out different, so the hash is
# re-baselined and the version stays 7. (Same day: a failure of that step is said at INFO, never as a warning of the build.)
# 2026-10-13: a long list (a device's installed software) is matched once per rule pattern, the patterns are built once,
# and a batch that takes long says which CI it is working on -- the same CIs come out, so the hash is re-baselined and the
# version stays 7. (It also covers the identity ledger's long identifiers and the batch lines of 2026-10-12, and the time
# limit of one CI's rules: a CI the limit stops is kept out until it is fully evaluated -- nothing of it is written or
# sent, what it had stays, and the next run builds it with every rule -- so a CI that is written is the same as before.)
# 2026-10-13 (#642 + #643, version 8): the identity ledger's wrong merges, one CI per shared id, a cloud CI's last seen; asset tagging off by default.
# 2026-10-15 (#666, Risk Analysis per-row speed): SI-Classification.ps1's finding-row path (ConvertTo-SIFindingClassificationItem,
# Set-SIRaRowDimensions -- Risk Analysis only) got faster; the CI side (New-SIClassificationIndex, Get-SIClassificationValue,
# Set-SICiSqlIaasLinks) only builds its lists with ::new() instead of New-Object -- no CI comes out different, so the hash is
# re-baselined and the version stays 8.
# 2026-10-16 (#690 (48), version 9): the identity privilege tier rules + an object value matched by its properties.
# 2026-10-17 (#739, correlation speed): the same CIs with less work per CI -- no pipelines in the per-CI steps, a text compared
# in place, a classification row / factor leaf / conditions-list entry whose field the CI does not carry decided without
# evaluating it, the factor catalog read once per set, the identity ledger's keys made once per resolve, the threads' shared objects prepared on one thread, a build clock for
# tests. Proven CI for CI against the released build (tests\pester\SIv3-CiBuildSpeed.Tests.ps1 + the offline measurement on the
# test VM) -- no CI comes out different, so the hash is re-baselined and the version stays 9.
# 2026-10-18 (#496, rc11): an install with no business service at all is said in one plain INFO line (Get-SICiNoServiceText) --
# a log line only, no CI comes out different, so the hash is re-baselined and the version stays 9.
# 2026-10-18 (rc12): one CI too large for a Log Analytics post is sent to SI_CI_CL cut to fit (Limit-SICiPostRowSize) instead
# of failing its batch -- the CI itself (SQL) does not change, so the hash is re-baselined and the version stays 9.
# 2026-10-18 (#500, rc12): the ledger type CloudNativeResourceId (mdc_native_resource_id, a resource in AWS / GCP) -- only the new
# multicloud records carry it, no existing CI comes out different, so the hash is re-baselined and the version stays 9.
# 2026-10-19 (rc12 gate): the new CI fields of #497 / #499 / #500 are posted to SI_CI_CL (the end-of-support list database
# only) -- the SI_CI_CL column contract changes (every CI's full row is posted once), the CI itself (SQL) does not, so the
# hash is re-baselined and the version stays 9.
# 2026-10-19 (version 10, rc14 -- two changes merged into ONE version bump 9 -> 10): (#406) the designed CI lifecycle
# (SI-CiLifecycle.ps1 joins the build logic) -- CIs come out different; (#772 subci) the OS family (si_os_family) -- a new
# asset target of the classification, posted to SI_CI_CL; SI-Classification.ps1 also gains the finding side (the ServiceNow
# sub-CI reads the component; a dimension's default is the fallback; a finding row's own OS family; the patch cycle's facts and
# the Microsoft update release dates by KB, finding rows only). The hash is re-baselined over the merged code.
# 2026-10-20 (rc14 gate): si_banner_first_seen is posted to SI_CI_CL (it was database only, so the reports read it empty) -- the
# column contract changes (rc14 posts every CI's full row once anyway), the CI itself (SQL) does not: re-baselined, version 10.
# Same day: SI-Classification.ps1 writes a finding row's si_cve_published in the invariant culture (a da-DK install wrote
# "T00.00.00Z") -- finding rows only, no CI comes out different: re-baselined, version 10.
# 2026-10-23 (#891 part 3):SI-CiBuildRun.ps1 reads SecurityInsight's own CMDB cache through the CMDB
# cache's page reader (Read-SICmdbTablePages: the shared storage helper's retry, every page to the end) instead of its own
# copy of the same loop, and the whole-index fallback refuses a cache read that could not finish. The staged path (every
# updated database) already read every page and threw on a failed page: the same items, the same CIs. Only a FAILED read
# changes (a named build issue instead of a short CMDB) -- no CI built from a cache that was read comes out different, so
# the hash is re-baselined and the version stays 10.
# 2026-10-23: SI-CiBuildRun.ps1 hands the CI workbook to the data-out writer as a cursor of the build's CIs (it passed
# -ReadPages, which the writer no longer had, so the workbook was never written) -- the workbook only, no CI comes out
# different: re-baselined, version 10.
# 2026-10-23 (the release merge): the CI build's two readers log through closures (a logger handed on could call itself:
# call depth overflow) -- logging only, no CI comes out different: re-baselined, version 10.
# 2026-11-02 (#1052, version 11; #1056: the install's identity choice, both OFF by default; #1053: a person's "same machine"
# decision as one more edge of the grouping -- with no choice on and no decision stored, no CI comes out different):
# re-baselined together when all three were merged for the next release.
# 2026-11-02 (#1057: retire at once on a source's PROOF of deletion, three switches all OFF by default; #1054, version 12:
# the placeholder name resolution of the CI's name) -- re-baselined together when both were merged for the next release.
# 2026-11-03 (version 13): the inherited Azure tags and every tag in one list (si_tags_inherited / si_tags_all), and a tag
# list read as 'name = value' text (SI-Conditions.ps1) -- re-baselined with the version bump.
# 2026-11-04 (#1100, the one-time CI cut-off; SI-CiCutoff.ps1 joins the build logic): hidden and OFF unless a cut-off row
# is set (cfg.InstallState 'CiCutoff') -- without one, no CI comes out different: re-baselined, version 13.
# 2026-11-05 (version 14): the stable CI id (merged-away ids, every anchor re-pointed, the merged-retire pass's history repair
# and plain-words reason), Exposure Graph ageing out, the generated name of a nameless machine CI -- re-baselined with the bump.
# 2026-11-06 (#1135): the identity ledger's statements go through the shared statement retry (New-SICiLedgerSqlInvoke) --
# the same statements and rows, no CI comes out different: re-baselined, version 14.
# 2026-11-09 (a CI with two Defender device records): SI_CI_CL's linked objects carry each link's state -- the CI document
# is the same (it always held the state); the post contract value moves instead, so every full row is posted once:
# re-baselined, version 14.
# 2026-11-09 (version 15, one bump for both): a user Entra ID lists as deleted retires at once; the customer's correlation
# decisions reach the CI build (force-merge an edge of the grouping, never-merge a re-split of only the groups it names, pin-id in
# the identity ledger) and a split CI is recorded. With no decision every statement and the fingerprint are as before: re-baselined.
# 2026-11-11 (PROGRESS-TICK-1): the end-of-build marks run one key range per call from PowerShell (Invoke-SICiMarkBuilt) --
# the same statement per range, the same marks and rows (proven against the one batch on SQL Server): re-baselined, version 15.
# 2026-11-11 (MARK-BUILT-COST): every range keyed on its own bounds (OPTION (RECOMPILE)), and a record its finished batch
# already marked in this build is counted, not written or read again -- the same marks and rows (proven against the one batch
# on SQL Server, after kept batches too): re-baselined, version 15.
# 2026-11-12 (any privileged logon counts): the rule kind privilegedLogonTier reads si_privileged_logon_tier (database only).
# A CI comes out different only when its device record carries the new logon value -- that record changed, so the
# incremental build rebuilds exactly that CI; every other CI is the same: re-baselined, version 15.
# 2026-11-16 (where each software copy is + per-server software exceptions): a software rule with path / install-kind conditions
# (none shipped) and a per-server exception that leaves one software out of one rule on one CI. With no exception in force and
# no conditioned rule every CI is byte-identical (proven against the release before, SIv3-SoftwareException): re-baselined, version 15.
# 2026-11-17 (the software-evidence CI fields named database only): a list of the post contract's left-out fields only --
# nothing the build reads; every CI is the same: re-baselined, version 15.
# 2026-11-17 (a failed read of the per-server software exceptions stops the build before it starts -- the stored CIs keep their
# last good tier): no CI that is built comes out different; every CI is the same: re-baselined, version 15.
# 2026-11-17 (owner): a failed read of the manual CI overrides or the per-server exceptions applies their LAST GOOD read (kept
# after every good read) and the build goes on -- every CI comes out as with a good read: re-baselined, version 15.
# 2026-11-25 (#1389): per-CI `Get-Command` guards became `Test-Path function:` (the same answer for a function, 0.08 ms
# instead of 8 ms) -- nothing the build decides changed; every CI is the same: re-baselined, version unchanged.
# 2026-11-28 (#1489): the build's phases are also written as rows of cfg.StepPhaseTime ('finish' split, the mark pass on its
# own) -- measurement only, the same statements and CIs (SIv3-PhaseTimers): re-baselined, version unchanged. The review
# follow-up hands the build's log to the peak writer (its one line when the Azure metrics cannot be read): re-baselined again.
# 2026-12-07 (owner: no extra run time at the large installs): an asset proven deleted is not held active by a Defender for
# Cloud mirror or a sighting from before the deletion. Only a CI with a deletion proof can come out different, and exactly
# those are re-decided: the deletion-proof step makes every proven record due ONCE per install (Invoke-SIDeletionProofRedecide,
# marker 'DeletionProofRedecideMirrors' in sidata.CiBuildState), and a proof recorded later makes its record due itself. Every
# other CI is the same, so no full rebuild -- re-baselined, version 15 (as the 2026-11-12 logon-tier change).
# 2026-12-07: the build counts the accounts whose last sign-in is unknown and logs one line (Add-SICiUnknownSignInCount) --
# no CI changes: re-baselined, version unchanged. Both 2026-12-07 changes together: re-baselined at the 3.1.84 release merge.
# 2026-12-12 (PUB-6): SI-CiGraph loads the same Pro service model file through the seam (engine/_shared/SI-ProParts.ps1) --
# no CI changes: re-baselined, version unchanged.
# 2026-12-28: the batches are read and built ahead in up to three lanes (SI-CiBuildLanes.ps1, now one of the hashed files), one
# writer in batch order -- every CI is the same with one lane and with three (SIv3-CiBuildLanes): re-baselined, version unchanged.
# 2026-12-28: the two statements that name a merged CI's survivor also set UpdatedAt (the mark by which the pages' copy takes a
# CI's document) -- no CI comes out different: re-baselined, version unchanged.
# 2026-12-29: the asset-tagging rules load the YAML reader themselves, and a switch that can't be read leaves its rule unused (the build
# in the container had the reader already, so no CI comes out different there): re-baselined, version unchanged. The baseline also takes in
# the changes of the same day to what retires and which relations end, which had not renewed it.
# 2026-12-29 (the join of 3.1.132): a record of which the id is too long is stored under a fingerprint of it, also where a retiring CI
# looks for its records (such a record never became a CI before, so no CI that is there comes out different); and the rule for a domain
# controller by its name does not count on a clock or a switch -- the rules are part of the build fingerprint, so its CIs are built again
# without a new version: re-baselined, version unchanged.
# 2026-12-29 (the same join): a CMDB or a list of services that could not be read whole leaves every CI the values it had -- with a good
# read every CI comes out as before: re-baselined, version unchanged.
# 2026-12-29 (never on incomplete data): what retires a CI and what ends a relation wait for a whole read of the sources. Both are
# judged over EVERY CI at the end of each build (Get-SICiRetireSql, the relation step), never per rebuilt CI, and a CI that is built
# from the same records comes out the same; a CI retired before is not taken back. So no full rebuild: re-baselined, version 15.
# 2026-12-29 (the same join): a service model or an own rule file with a mistake in it leaves the last good one in use -- with files that can
# be read every CI comes out as before: re-baselined, version unchanged.
# 2026-12-29 (the same join, group 1): an asset without a tier says in its explanation when only its name looks like a domain controller; a
# tag that a resource sets itself wins from the inherited one (settled when the record is stored, so a changed record builds its CI again);
# roles that could not be read keep what was known. No tier or type comes out different from the same records: re-baselined, version unchanged.
# 2026-12-29 (the same join, group 2): a yes or no that no source gave is named as not known beside the risk, and the sources that say no to a
# yes are kept beside it. No risk factor, score, tier or type comes out different from the same records; an asset that does not change shows the
# new explanation when it is built next: re-baselined, version unchanged.
# 2026-12-29 (the same join, group 2): an Entra role or an application permission that the tier lists do not name gives tier 2. This is a rule, and the
# rules are part of the build fingerprint: the CIs are built again without a new version. Re-baselined, version unchanged.
# 2026-12-29 (3.1.132): the end of a run also retires the last assets of a source that is proven empty (Get-SICiRetireSql)
# what a build writes for an asset is the same: the version stays 15
# 2026-12-30: a field that the catalog calls one object (shape) keeps that form. Version 16 is not released yet and rebuilds every CI: version unchanged.
# 2026-12-30: the ids of the management groups go to SI_CI_CL too, only for the CIs that have them. The CI itself is the same: version unchanged.
# 2026-12-30: a role or permission that is not known gets a claim of its own, and a row with a new column goes exactly once more. Version 16 is not released yet and rebuilds every CI: version unchanged.
# 2026-12-30: an app whose permissions gave no answer goes to SI_CI_CL with a mark of its own, only while that is so. The CI itself is the same: version unchanged.
# 2026-12-30 (3.1.135): the mark that an exposure was not read goes to SI_CI_CL, also from a list of one; a list with one item stays a list. Version 16 rebuilds every CI at a customer: version unchanged.
$script:SICiBuildLogicHash = 'becf74aa768d750b3c45b81744a01710b3062315a11fbc11906800d50b86808d'
# a CI's fields that change without the CI changing (left out of its content hash)
# (#406 si_not_seen_days: the days since a not seen / retired CI was last seen -- it grows every day by itself)
$script:SICiVolatileFields = @('si_collection_time', 'si_run_id', 'si_days_inactive', 'si_ci_action', 'si_last_seen', 'si_field_sources', 'si_not_seen_days')
# the SI_CI_CL column contract (V3-DATA-MODEL 2.21, Risk Analysis on CIs): a FULL row carries exactly these besides the
# columns every row carries (si_ci_id, si_row_kind, si_collection_time, si_content_hash, si_last_seen) -- nothing else
# (#501: no raw documents)
$script:SICiPostFields = @('si_ci_id', 'si_class', 'si_asset_name', 'si_tier', 'si_tier_set_by', 'si_tier_reason', 'si_risk_factors',
    # #579 the tier in one sentence (who decided, what else claimed and why it lost) and the claims it is built from (slim:
    # ConvertTo-SICiPostRow keeps only the claims on the tier, without the evidence detail the sidata.Ci document holds)
    'si_tier_explanation', 'si_tier_claims',
    'si_criticality_factor', 'si_criticality_source', 'si_cmdb_id', 'si_cmdb_name', 'si_cmdb_criticality', 'si_cmdb_data_sensitivity',
    'si_link_mde', 'si_link_entra', 'si_link_azure', 'si_link_eg', 'si_link_ad', 'si_link_intune', 'si_linked_objects',
    # #546 the identity's origin (it decides the field authority of password age and sign-in) and the fields the build
    # could not decide (unknown is never a finding)
    'si_identity_origin', 'si_unknown_fields',
    # #505 -- every SI field a Risk Analysis report reads about its ASSET (the reports read SI_CI_CL, never the profile
    # tables): the list is engine/risk-analysis/_shared/RA-CiKql.ps1 $script:RACiAssetFields; SIv3-RaReadsCi.Tests.ps1
    # fails when one of those is missing here
    'si_asset_type', 'si_display_name', 'si_link_shodan', 'si_tags', 'si_hostname', 'si_hostnames', 'si_ip_address',
    'si_identity_type', 'si_upn', 'si_account_enabled', 'si_is_external', 'si_external_user_state', 'si_mfa_registered', 'si_created',
    'si_last_sign_in', 'si_password_last_changed', 'si_leave_date', 'si_onprem_synced', 'si_org_department', 'si_country',
    'si_employee_type', 'si_entra_roles_permanent', 'si_entra_roles_eligible', 'si_privilege_tier_permanent', 'si_privilege_tier_eligible',
    'si_azure_role_assignments', 'si_app_permissions', 'si_group_memberships', 'si_ad_critical_groups', 'si_custom_security_attributes',
    'si_is_break_glass', 'si_sp_type', 'si_app_id', 'si_publisher_name', 'si_publisher_verified', 'si_app_owner_org_id',
    'si_is_multitenant_app', 'si_is_third_party_multitenant', 'si_is_orphan_sp', 'si_credential_expiry_days',
    'si_high_risk_permission_grant', 'si_owner', 'si_mdi_risk_state', 'si_mdi_blast_radius', 'si_is_sensitive_account',
    'si_has_leaked_credentials', 'si_is_compromised_recently', 'si_machine_risk', 'si_ms_criticality', 'si_internet_exposed',
    'si_open_ports', 'si_open_port_count', 'si_vulns', 'si_max_cvss', 'si_isp', 'si_org_name', 'si_os_platform', 'si_os_version',
    'si_exposure_level', 'si_is_excluded', 'si_excluded_reason', 'si_is_shadow_admin', 'si_is_service_account', 'si_password_never_expires',
    'si_passwordless_only', 'si_mdi_investigation_priority_pct',
    # #496 what the CI inherits from the business services that own it (a CI no service owns carries si_service_orphan)
    'si_service_keys', 'si_service_owner', 'si_service_criticality', 'si_service_data_sensitivity', 'si_service_environment', 'si_service_orphan',
    # #561 / #562 the one classification mechanism: the refined asset type (and the sources' own), the subtype, the components
    'si_asset_type_source', 'si_asset_subtype', 'si_components', 'si_sql_iaas',
    # #772 the OS family (Windows, Linux, macOS, iOS, Android, Network OS, Other, Unknown) -- the same classification
    'si_os_family',
    # the Azure facts of an Azure CI (type, subscription, resource group, region) -- the Azure CIs had them empty in SI_CI_CL
    # although the CI carried them -- and the virtual machine's extensions (Azure child resources roll up into their parent)
    'si_azure_resource_type', 'si_azure_subscription_id', 'si_azure_resource_group', 'si_azure_location', 'si_vm_extensions',
    # rich context (Azure / Intune / public IP / CMDB lane): the context every report row takes from its CI (RA-CiContext.ps1,
    # Add-RACiContext) -- names next to ids, who owns and supports it, where it runs, and the facts a person prioritises on
    'si_azure_subscription_name', 'si_azure_tenant_id', 'si_azure_tenant_name', 'si_management_group_id', 'si_management_group_name',
    'si_management_group_path', 'si_environment', 'si_cost_center', 'si_app_name', 'si_cmdb_owner', 'si_cmdb_environment',
    'si_cmdb_support_group', 'si_cmdb_support_group_id', 'si_service_department', 'si_service_support_group', 'si_service_support_group_id',
    'si_service_assignment_group', 'si_service_assignment_group_id', 'si_backup_protected', 'si_pending_critical_patches',
    'si_defender_plan_tier', 'si_mde_extension', 'si_attached_resource_id', 'si_attached_resource_name', 'si_is_encrypted',
    'si_primary_user_upn', 'si_intune_last_sync',
    # a device's OPEN alerts (count, highest severity, the newest one's title + id + time) and whether Intune says it is
    # Autopilot enrolled
    'si_open_alerts', 'si_open_alerts_highest_severity', 'si_open_alert_title', 'si_open_alert_id', 'si_open_alert_time', 'si_autopilot_enrolled',
    # rich context, identity (one block): what Entra, Identity Protection, Conditional Access, Privileged Identity Management,
    # access reviews and Defender for Identity know about the identity -- ids AND names -- and a device's registered owner
    'si_manager_upn', 'si_manager_id', 'si_manager_name', 'si_sponsors', 'si_owners', 'si_owner_upns', 'si_owner_ids',
    'si_last_interactive_sign_in', 'si_last_non_interactive_sign_in', 'si_last_app_sign_in', 'si_last_delegated_sign_in',
    'si_mfa_strength', 'si_mfa_default_method', 'si_ca_mfa_enforced', 'si_ca_policy_count', 'si_ca_mfa_policies', 'si_ca_excluded_policies',
    # the user's sign-in methods in full (the per-user read, filled in the background, with its read date) and the tenant-wide
    # registration report's facts (every user, every collection)
    'si_auth_methods', 'si_auth_method_types', 'si_has_password', 'si_auth_methods_read', 'si_auth_methods_changed',
    'si_passwordless_capable', 'si_mfa_capable', 'si_sspr_registered', 'si_sspr_capable', 'si_sspr_enabled',
    'si_preferred_mfa_method', 'si_system_preferred_mfa_methods',
    'si_entra_risk_level', 'si_entra_risk_state', 'si_entra_risk_detail', 'si_entra_risk_updated', 'si_risk_detections_30d', 'si_risk_detection_types_30d',
    'si_entra_role_scopes', 'si_role_paths', 'si_pim_activation_requires', 'si_controls_privileged_objects',
    'si_last_access_review', 'si_last_access_review_date', 'si_not_licensed',
    'si_delegated_permissions', 'si_consent_type', 'si_consented_user_count', 'si_delegated_grants', 'si_requested_vs_granted_perms',
    'si_has_client_secret', 'si_has_federated_credential', 'si_federated_credentials', 'si_credentials', 'si_credential_fix',
    'si_attached_resource', 'si_managed_identity_kind', 'si_publisher_domain', 'si_app_notes',
    'si_mdi_tags', 'si_is_honeytoken', 'si_onprem_last_logon', 'si_cleartext_ldap', 'si_ntlm_logons', 'si_ms_criticality_reason',
    'si_primary_user', 'si_primary_user_id', 'si_primary_user_name', 'si_registered_owners',
    # the level inside Tier 0 (a Tier 0 role held on an administrative unit or one object only = level 2), and the facts
    # the break-glass classification is decided on, with the rule that matched in plain words
    'si_privilege_tier_level', 'si_privilege_tier_level_text', 'si_ca_excluded_from_all', 'si_break_glass_attribute', 'si_break_glass_reason',
    # THE CI'S OWN FACTS a person filters and reads in Kusto (owner 2026-10-12: the CI columns must be rich): the device's
    # operating system, addresses, onboarding and hardening, the identity's mail / title / methods, the Azure resource's
    # network and access settings, the public IP's network, and what the build itself decided (lifecycle, first seen, link
    # count, purpose, category, coverage gaps, the CMDB match). The CI carried every one of them in the database; the table
    # had the columns and no row ever filled them.
    'si_os_name', 'si_os_build', 'si_os_architecture', 'si_ip_addresses', 'si_mac_addresses', 'si_fqdn', 'si_logged_on_users', 'si_onboarding_status',
    'si_sensor_health', 'si_join_type', 'si_device_category', 'si_tpm_enabled', 'si_machine_groups', 'si_rdp_enabled', 'si_rdp_nla_required',
    'si_smb1_enabled', 'si_managed_by', 'si_mail', 'si_job_title', 'si_admin_count', 'si_mfa_methods', 'si_frequent_user_tier',
    'si_public_network_access', 'si_https_only', 'si_min_tls_version', 'si_local_auth_enabled', 'si_anonymous_access', 'si_network_default_action',
    'si_ddos_protection', 'si_azure_parent_tags', 'si_bound_resource_id', 'si_cloud_provider', 'si_public_ip', 'si_asn', 'si_geo_country',
    'si_first_seen', 'si_lifecycle', 'si_category', 'si_purpose', 'si_coverage_gaps', 'si_link_count', 'si_is_customer_facing', 'si_cmdb_match_rule',
    'si_cmdb_match_confidence', 'si_cmdb_source', 'si_cmdb_service', 'si_cmdb_criticality_level', 'si_device_value', 'si_internet_exposed_reason',
    'si_on_public_network', 'si_alerts_30d', 'si_last_alert_title', 'si_last_admin_logon',
    # the Azure tags a resource inherits from its resource group / subscription (each with where it came from), and every
    # tag in one list (own first, then inherited) -- beside si_tags / si_azure_parent_tags, so a Kusto reader has them too
    'si_tags_inherited', 'si_tags_all',
    # rc12 (#497 / #499 / #500): a multicloud resource's type, region, account and connector (Defender for Cloud), the AD
    # account's OU placement, and a device's software inventory counts (the end-of-support LIST itself is database only)
    'si_cloud_resource_type', 'si_cloud_region', 'si_cloud_account_id', 'si_cloud_connector', 'si_ad_distinguished_name',
    'si_software_count', 'si_software_eos_count',
    # rc14 (#636): a public IP's first Shodan banner -- the source first-seen of its findings; every report row reads it from
    # SI_CI_CL (RA-CiContext.ps1), so it is posted (it was database only, and every row read it empty)
    'si_banner_first_seen')
# POSTED ONLY WHERE THE CI HAS A VALUE: such a field is in the full row of the CIs that have it and in no other row, and it is not
# part of the column contract below. So adding one posts only those CIs again, never every person, app and device. A new column
# takes Azure a while to store: the rows sent until then are marked as sent too early (Get-SICiPostHeldMark), and one build after
# that time sends them exactly once more (Get-SICiPostHold). The management groups above a subscription: a role on one of them reaches the resource (Risk Analysis). An app
# whose permissions gave no answer: Risk Analysis keeps it in as not known. A machine of which it could not be read whether it is open to
# the internet: only that mark goes (ConvertTo-SICiPostRow), the detail itself stays in the database
$script:SICiPostWhereKnownFields = @('si_management_group_id_path', 'si_permissions_not_read', 'si_internet_exposed_detail')
# EVERY CI FIELD OF THE FIELD CATALOG IS ACCOUNTED FOR (tests/pester/SIv3-CiPostContract.Tests.ps1): it is posted
# ($script:SICiPostFields, $script:SICiPostWhereKnownFields), or it is one of the two lists below -- so a field added to the catalog cannot silently be a
# column that no row fills.
#   NEVER in a full row: a value that changes every build without the CI changing (the full row would be posted every
#   build), or that every row already carries (collection time, last seen), or the per-field provenance document.
$script:SICiPostNever = @('si_collection_time', 'si_last_seen', 'si_run_id', 'si_ci_action', 'si_days_inactive', 'si_field_sources', 'si_not_seen_days')
#   DATABASE ONLY: detail the web app, the exports and the connectors read from the CI in the database (sidata.Ci) -- the
#   lists (installed software, child resources, certificates ...), the ids behind a posted name, and the summaries. A Log
#   Analytics table holds 500 columns at most; move a field up into the posted list when a report or a person needs it there.
#   (si_internet_exposed_detail: its content stays here; only its mark 'not read' is posted, see above)
$script:SICiPostDatabaseOnly = @(
    # #406 the lifecycle's evidence (since when, and why) -- the web app's CI page; si_lifecycle itself is posted
    'si_lifecycle_since', 'si_lifecycle_reason',
    'si_owner_ci_id', 'si_user_ci_ids', 'si_services', 'si_service_count', 'si_service_criticality_level', 'si_link_mdi', 'si_link_cmdb',
    'si_link_servicenow', 'si_eg_query_rules', 'si_serial_number', 'si_device_subtype', 'si_installed_software', 'si_device_roles', 'si_is_compliant',
    'si_av_status', 'si_av_mode', 'si_edr_mode', 'si_sensor_version', 'si_os_distribution', 'si_os_version_info', 'si_internet_exposed_detail',
    'si_connectivity_type', 'si_hardening', 'si_hardening_note', 'si_bios_version', 'si_cpu', 'si_hardware_model', 'si_networks',
    'si_default_gateways', 'si_adapter_addresses', 'si_high_alerts_30d', 'si_last_alert_severity', 'si_last_alert_category', 'si_last_alert_time',
    'si_admin_logons_30d', 'si_admin_logon_accounts', 'si_is_production', 'si_handles_sensitive_data', 'si_data_classification_labels',
    'si_internet_exposure_reasons', 'si_internet_exposure_cidrs', 'si_waf_enabled', 'si_nsg_open_rdp', 'si_nsg_open_ssh', 'si_child_resources',
    'si_disks', 'si_network_interfaces', 'si_public_ip_addresses', 'si_subnets', 'si_sql_databases', 'si_sql_firewall_rules', 'si_ai_deployments',
    'si_encryption_at_host', 'si_vm_security_type', 'si_secure_boot', 'si_vtpm_enabled', 'si_patch_mode',
    'si_power_state', 'si_vm_size', 'si_soft_delete_enabled', 'si_purge_protection', 'si_rbac_authorization', 'si_entra_only_auth',
    'si_cross_tenant_replication', 'si_sftp_enabled', 'si_local_users_enabled', 'si_private_endpoint_count', 'si_arc_status',
    'si_arc_last_status_change', 'si_arc_agent_version', 'si_ama_extension', 'si_disk_encryption', 'si_backup_last_status', 'si_backup_last_time',
    'si_backup_vault_id', 'si_backup_vault_name', 'si_backup_policy_id', 'si_backup_policy_name', 'si_privileged_access',
    'si_privileged_access_count', 'si_policy_noncompliant_count', 'si_policy_noncompliant_top', 'si_last_change_time', 'si_last_changed_by',
    'si_last_changed_by_name', 'si_last_change_type', 'si_change_count_14d', 'si_pending_security_patches', 'si_reboot_pending',
    'si_patch_assessed_at', 'si_defender_plan', 'si_defender_plan_sub_plan', 'si_defender_cspm_tier', 'si_attached_resource_type',
    'si_diagnostic_settings_enabled', 'si_diagnostic_settings', 'si_primary_user_mail', 'si_device_owner_type', 'si_compliance_grace_expiry',
    'si_is_jailbroken', 'si_device_manufacturer', 'si_device_model', 'si_enrollment_type', 'si_partner_threat_state', 'si_intune_category',
    'si_intune_status', 'si_noncompliant_policies', 'si_update_rings', 'si_exposed_services', 'si_http_titles', 'si_http_servers',
    'si_tls_certificates', 'si_tls_cert_expired', 'si_tls_self_signed', 'si_tls_earliest_expiry', 'si_tls_legacy_versions', 'si_shodan_tags',
    'si_exposed_os', 'si_domains', 'si_exposed_cloud_provider', 'si_exposed_cloud_region', 'si_exposed_cloud_service',
    'si_banner_last_seen', 'si_cmdb_owner_id', 'si_cmdb_assignment_group', 'si_cmdb_assignment_group_id', 'si_cmdb_assigned_to',
    'si_cmdb_assigned_to_id', 'si_cmdb_location', 'si_cmdb_location_id', 'si_cmdb_install_status', 'si_cmdb_operational_status', 'si_cmdb_updated',
    'si_cmdb_last_discovered', 'si_cmdb_cost_center', 'si_cmdb_cost_center_id', 'si_cmdb_company', 'si_cmdb_company_id', 'si_service_assigned_to',
    'si_service_assigned_to_id', 'si_service_location', 'si_service_location_id', 'si_service_cost_center', 'si_service_cost_center_id',
    'si_service_company', 'si_service_company_id', 'si_service_operational_status', 'si_service_owner_id', 'si_sam_account_name', 'si_ad_domain',
    'si_employee_id', 'si_extension_attributes', 'si_rule_proposals', 'si_overrides', 'si_department', 'si_responsibility_source', 'si_cmdb_class',
    'si_cmdb_owner_department', 'si_ci_risk_score', 'si_ci_weighted_risk_score', 'si_open_findings', 'si_findings_by_severity', 'si_classified_by',
    'si_sql_vm_resource_id', 'si_vuln_count', 'si_vuln_critical_count',
    'si_vuln_high_count', 'si_vuln_medium_count', 'si_vuln_low_count', 'si_vuln_exploitable_count', 'si_vuln_highest_cvss',
    'si_vulnerable_software_count', 'si_vuln_newest_published', 'si_vuln_oldest_published', 'si_vuln_top', 'si_vuln_summary_status',
    'si_config_assessed_count', 'si_config_noncompliant_count', 'si_config_highest_impact', 'si_config_assessed_at',
    'si_config_noncompliant_categories', 'si_config_top', 'si_config_summary_status', 'si_mdc_assessed_count', 'si_mdc_unhealthy_count',
    'si_mdc_high_count', 'si_mdc_medium_count', 'si_mdc_low_count', 'si_mdc_oldest_unhealthy', 'si_mdc_newest_change', 'si_mdc_top',
    # rc12 (#499): the software past (or near) end of support -- a list like si_installed_software (its count is posted)
    'si_software_eos',
    # the software evidence of the device (where each copy is, how it is present, the application a bundled copy belongs
    # to) and the software detections evaluated against it -- lists like si_installed_software, unbounded (every path),
    # read from the CI in the database by the web app, the exports and the CI rules; the paths in full (owner 2026-11-17)
    'si_software_evidence_paths', 'si_software_install_kind', 'si_software_bundled_by', 'si_software_rule_hits',
    # the lowest tier of an account that logged on to the device (a tier input: the tier it gives is posted in si_tier and
    # explained in si_tier_reason); database only so adding it does not post every CI's full row again
    'si_privileged_logon_tier')
# the fields each linked object carries in SI_CI_CL si_linked_objects. `state` (active / frozen / not_seen / gone, the
# link's own state from the CI build): Risk Analysis's link block (RA-CiKql.ps1) takes a key whose record is not seen or
# gone OUT OF SCOPE when the CI has a current record of the same provider -- a rebuilt server's old Defender record never
# keeps a vulnerability open that the current record no longer has. A row without state (posted before) reads as today.
$script:SICiPostLinkedFields = @('provider', 'id', 'state')

function Get-SICiPostContractHash {
    <# PURE. The SI_CI_CL column contract as one value (SHA-256 of the post fields, and of the fields each linked object
       carries): a release that changes either makes the next build post every CI's full row (SI-CiBuildRun.ps1, state
       'PostContract'). The linked-object part is added only when it is more than { provider, id } -- the contract value of
       a release before it is unchanged. #>
    $text = @($script:SICiPostFields) -join ','
    $lf = @($script:SICiPostLinkedFields)
    if (($lf -join ',') -ne 'provider,id') { $text += '|si_linked_objects=' + ($lf -join ',') }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { (([System.BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($text)))) -replace '-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Test-SICiPostGainedColumns {
    <# True when THIS process added columns to SI_CI_CL (the ingest's run cache: a table whose new columns it checked) --
       the rows posted while Azure starts storing a new column lose its values. Never throws. Columns that only the CIs with a
       value carry ($script:SICiPostWhereKnownFields) don't count: those CIs are sent again by themselves (Get-SICiPostHold). #>
    param([string]$Table = 'SI_CI')
    try {
        if (-not (Get-Command -Name Get-SILogIngestRunCache -ErrorAction SilentlyContinue)) { return $false }
        $rc = Get-SILogIngestRunCache
        if ($null -eq $rc -or -not ($rc.ConfirmedTables -is [hashtable])) { return $false }
        $tk = ($Table -replace '_CL$', '').ToLowerInvariant()
        if (-not $rc.ConfirmedTables.ContainsKey($tk)) { return $false }
        $names = @(if ($rc.GainedColumns -is [hashtable]) { $rc.GainedColumns[$tk] | Where-Object { $_ } })
        return ($names.Count -eq 0 -or @($names | Where-Object { $script:SICiPostWhereKnownFields -notcontains $_ }).Count -gt 0)
    } catch { return $false }
}

# how long rows with a new column stay unmarked after the first one was sent (Azure takes up to about 45 minutes to store it)
$script:SICiPostHoldMinutes = 60

function Get-SICiPostHold {
    <#
        PURE. A batch's rows for SI_CI_CL -> whether Azure may still be starting to store a field of $script:SICiPostWhereKnownFields
        (Hold): then the rows with such a field are marked as sent too early (Get-SICiPostHeldMark), not as posted.
        -State: the build state value 'PostWhereKnown' ('<the fields sent so far>|<when the last of them was sent for the first time>'),
        so it holds for a build that carries on after a stopped one too. A field that was not sent before starts the time again. Such a row is sent again by the first build after the hold, and by none before it
        (Select-SICiPostRows -Hold); no build starts for it.
        Returns @{ State (the value to store before the rows go; '' = nothing to store); Hold; CiIds (the CIs with such a field) }.
    #>
    param([AllowEmptyCollection()][object[]]$Rows = @(), [AllowEmptyString()][AllowNull()][string]$State = '', [datetime]$Now = [datetime]::UtcNow)
    $ids = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); $has = @{}
    foreach ($x in $Rows) { if ($null -eq $x) { continue }; foreach ($f in $script:SICiPostWhereKnownFields) { if ($x.PSObject.Properties[$f]) { [void]$ids.Add([string]$x.si_ci_id); $has[$f] = $true } } }
    $r = [pscustomobject]@{ State = ''; Hold = $false; CiIds = $ids }
    $was = ([string]$State) -split '\|', 2
    $since = $null; if ($was.Count -eq 2) { $since = ConvertTo-SIUtcOrNull $was[1] }
    $sent = @(if ($null -ne $since) { $was[0] -split ',' }); $new = @($has.Keys | Where-Object { $sent -notcontains $_ })
    if ($null -eq $since -and $ids.Count -eq 0) { return $r }
    if ($new.Count) { $since = $Now.ToUniversalTime(); $r.State = '{0}|{1}' -f (@($script:SICiPostWhereKnownFields | Where-Object { $has[$_] -or $sent -contains $_ }) -join ','), $since.ToString('o') }
    $r.Hold = ($Now.ToUniversalTime() - $since).TotalMinutes -lt $script:SICiPostHoldMinutes
    $r
}

function Get-SICiGroupingStepSql {
    <#
        The grouping, as SEPARATE statements that each commit (customer H 2026-10-09, Azure SQL Basic, ~100,000 records: the
        one-statement grouping ran 453 s and answered nothing). Labels live in sidata.CiGroupMember (record -> label), the
        identifiers two or more current records share in sidata.CiGroupEdge -- the only identifiers that can join records,
        so a record that shares none (most identities) is never touched by a round.
          prepare   the current records (lookback, a strong identifier, not a CMDB record): records gone are removed, the
                    others get their own key back as label, new ones are added -- on a stable tenant this writes little
          edges     the shared identifiers of the current records (the index on IdType + IdValue) -- and (#1053) every
                    "same machine" decision a person made that is in force (sidata.CiSuspectDecision, verdict same): its
                    records share one more identifier, SiMergeDecision|<decision id>, so the rounds below MERGE them the
                    way any shared identifier does. Removing the decision removes the edge: the records group apart again
                    (and Get-SICiSplitDecisionSql gives the other side its own id back)
          round     ONE round of propagation: each record takes the smallest label over the shared identifiers it has --
                    answers the records relabelled; repeated by Invoke-SICiGrouping until 0
          batches   the batch number of every group, ~-BatchCis CIs a batch, in ordinal group order
          stats     Records, Groups, Largest, Batches, Unkeyable
        Labels compare in a binary collation: the smallest label is the same on every host.
        #1100 -CutoffUtc (the one-time CI cut-off in force, SI-CiCutoff.ps1; $null = none): the look-back's lower bound
        is MAX(now - LookbackDays, cut-off) for the records of a feed collected again since the cut-off -- its older records
        are not current; stats answers CutIgnored, how many records of the look-back that left out.
    #>
    param([Parameter(Mandatory)][ValidateSet('prepare', 'edges', 'round', 'batches', 'stats')][string]$Step, [int]$LookbackDays = 30, [int]$BatchCis = 2000,
          [AllowNull()]$CutoffUtc = $null)
    $since = "DECLARE @since DATETIME2(3) = DATEADD(day, -$LookbackDays, SYSUTCDATETIME());"
    $cutKeep = ''; $cutIgnored = 'CAST(0 AS INT)'
    if ($null -ne $CutoffUtc) {
        $since = $since + "`r`n" + (Get-SICiCutoffFeedSql -CutoffUtc $CutoffUtc)
        $cutKeep = Get-SICiCutoffKeepClause -CutoffUtc $CutoffUtc -Alias 'r'
        $cutIgnored = "(SELECT COUNT(*) FROM sidata.CiRecord r WHERE r.CollectionTime >= @since AND r.CollectionTime < @cut AND ISNULL(r.RecordType, N'') <> N'cmdb_ci' AND EXISTS (SELECT 1 FROM @cutFeeds cf WHERE cf.Provider = r.Provider AND cf.RecordType = ISNULL(r.RecordType, N'')))"
    }
    $current = "r.CollectionTime >= @since AND ISNULL(r.RecordType, N'') <> N'cmdb_ci' AND EXISTS (SELECT 1 FROM sidata.RecordIdentifier ri WHERE ri.RecordKey = r.RecordKey)$cutKeep"
    switch ($Step) {
        'prepare' {
            @"
SET NOCOUNT ON;
$since
DELETE m FROM sidata.CiGroupMember m WHERE NOT EXISTS (SELECT 1 FROM sidata.CiRecord r WHERE r.RecordKey = m.RecordKey AND $current);
DECLARE @gone INT = @@ROWCOUNT;
UPDATE sidata.CiGroupMember SET GroupKey = RecordKey WHERE GroupKey COLLATE Latin1_General_BIN2 <> RecordKey COLLATE Latin1_General_BIN2;
DECLARE @reset INT = @@ROWCOUNT;
INSERT sidata.CiGroupMember (RecordKey, GroupKey, BatchNo)
SELECT r.RecordKey, r.RecordKey, 0 FROM sidata.CiRecord r WHERE $current AND NOT EXISTS (SELECT 1 FROM sidata.CiGroupMember m WHERE m.RecordKey = r.RecordKey);
DECLARE @new INT = @@ROWCOUNT;
SELECT (SELECT COUNT(*) FROM sidata.CiGroupMember) AS Records, @gone AS Gone, @reset AS Reset, @new AS New;
"@
        }
        'edges' {
            @'
SET NOCOUNT ON;
DELETE FROM sidata.CiGroupEdge;
INSERT sidata.CiGroupEdge (RecordKey, IdType, IdValue)
SELECT ri.RecordKey, ri.IdType, ri.IdValue
FROM sidata.RecordIdentifier ri
JOIN (SELECT ri2.IdType, ri2.IdValue FROM sidata.RecordIdentifier ri2 JOIN sidata.CiGroupMember m ON m.RecordKey = ri2.RecordKey
      GROUP BY ri2.IdType, ri2.IdValue HAVING COUNT(*) > 1) s ON s.IdType = ri.IdType AND s.IdValue = ri.IdValue
WHERE EXISTS (SELECT 1 FROM sidata.CiGroupMember m WHERE m.RecordKey = ri.RecordKey);
DECLARE @edges INT = @@ROWCOUNT;
IF OBJECT_ID(N'sidata.CiSuspectDecision') IS NOT NULL AND OBJECT_ID(N'sidata.CiSuspectDecisionRecord') IS NOT NULL
BEGIN
    INSERT sidata.CiGroupEdge (RecordKey, IdType, IdValue)
    SELECT DISTINCT x.RecordKey, N'SiMergeDecision', CONVERT(NVARCHAR(20), x.DecisionId)
    FROM sidata.CiSuspectDecisionRecord x
    JOIN sidata.CiSuspectDecision d ON d.DecisionId = x.DecisionId AND d.Verdict = N'same' AND d.Removed = 0
    WHERE x.RecordKey <> N'' AND EXISTS (SELECT 1 FROM sidata.CiGroupMember m WHERE m.RecordKey = x.RecordKey)
      AND NOT EXISTS (SELECT 1 FROM sidata.CiGroupEdge e WHERE e.RecordKey = x.RecordKey AND e.IdType = N'SiMergeDecision' AND e.IdValue = CONVERT(NVARCHAR(20), x.DecisionId));
    SET @edges = @edges + @@ROWCOUNT;
END
SELECT @edges AS Edges, (SELECT COUNT(DISTINCT RecordKey) FROM sidata.CiGroupEdge) AS Linked;
'@
        }
        'round' {
            @'
SET NOCOUNT ON;
WITH il AS (SELECT e.IdType, e.IdValue, MIN(m.GroupKey COLLATE Latin1_General_BIN2) AS Label
            FROM sidata.CiGroupEdge e JOIN sidata.CiGroupMember m ON m.RecordKey = e.RecordKey GROUP BY e.IdType, e.IdValue),
     rl AS (SELECT e.RecordKey, MIN(il.Label) AS Label
            FROM sidata.CiGroupEdge e JOIN il ON il.IdType = e.IdType AND il.IdValue = e.IdValue GROUP BY e.RecordKey)
UPDATE m SET GroupKey = rl.Label FROM sidata.CiGroupMember m JOIN rl ON rl.RecordKey = m.RecordKey
WHERE rl.Label < m.GroupKey COLLATE Latin1_General_BIN2;
SELECT @@ROWCOUNT AS Changed;
'@
        }
        'batches' {
            # IDENTITIES BEFORE DEVICES (owner 2026-10-10): the groups of only identity records take the first batches, every
            # other group the batches after them -- an identity CI is written before the device / resource CIs that link to it
            # (their owner, their users) are built, so the link resolves in the same run (Set-SICiIdentityLinks)
            @"
SET NOCOUNT ON;
WITH g AS (SELECT m.GroupKey COLLATE Latin1_General_BIN2 AS GroupKey, MAX(CASE WHEN ISNULL(r.Class, N'') = N'identity' THEN 0 ELSE 1 END) AS Kind
           FROM sidata.CiGroupMember m JOIN sidata.CiRecord r ON r.RecordKey = m.RecordKey GROUP BY m.GroupKey COLLATE Latin1_General_BIN2),
     n AS (SELECT CAST(CEILING(SUM(CASE WHEN Kind = 0 THEN 1.0 ELSE 0.0 END) / $BatchCis) AS INT) AS IdBatches FROM g),
     gb AS (SELECT g.GroupKey, ((ROW_NUMBER() OVER (PARTITION BY g.Kind ORDER BY g.GroupKey) - 1) / $BatchCis) + 1 + CASE WHEN g.Kind = 1 THEN ISNULL((SELECT IdBatches FROM n), 0) ELSE 0 END AS BatchNo FROM g)
UPDATE m SET BatchNo = gb.BatchNo FROM sidata.CiGroupMember m JOIN gb ON gb.GroupKey = m.GroupKey COLLATE Latin1_General_BIN2
WHERE m.BatchNo <> gb.BatchNo;
SELECT @@ROWCOUNT AS Changed, ISNULL((SELECT MAX(BatchNo) FROM sidata.CiGroupMember), 0) AS Batches;
"@
        }
        'stats' {
            @"
SET NOCOUNT ON;
$since
SELECT (SELECT COUNT(*) FROM sidata.CiGroupMember) AS Records,
       (SELECT COUNT(DISTINCT GroupKey COLLATE Latin1_General_BIN2) FROM sidata.CiGroupMember) AS Groups,
       ISNULL((SELECT MAX(c) FROM (SELECT COUNT(*) AS c FROM sidata.CiGroupMember GROUP BY GroupKey COLLATE Latin1_General_BIN2) x), 0) AS Largest,
       ISNULL((SELECT MAX(BatchNo) FROM sidata.CiGroupMember), 0) AS Batches,
       (SELECT COUNT(*) FROM sidata.CiRecord r WHERE r.CollectionTime >= @since AND ISNULL(r.RecordType, N'') <> N'cmdb_ci'
            AND NOT EXISTS (SELECT 1 FROM sidata.RecordIdentifier ri WHERE ri.RecordKey = r.RecordKey)$cutKeep) AS Unkeyable,
       $cutIgnored AS CutIgnored;
"@
        }
    }
}

function Get-SICiSplitDecisionSql {
    <#
        #1053 SPLIT AGAIN. A "same machine" decision that a person removed (sidata.CiSuspectDecision verdict same, Removed = 1)
        took its edge out of the grouping, so its records group apart again -- but the identity ledger still points every
        identifier of them at the ONE CI they were merged into (SplitFromCiId), and would build them as one CI again. This
        answers, per such decision, the identifiers of the records of every side whose CI at the time of the decision was NOT
        the one they were merged into: IdType, IdValue, FromCiId. Remove-SICiSplitLedgerKeys takes exactly those keys out of
        the ledger the build reads -- only while they still point at FromCiId -- so that side gets its own id (minted from its
        own identifiers, as it was before the merge) and the ledger write-back points them there. A database without the
        tables answers no row.
    #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.CiSuspectDecision') IS NULL OR OBJECT_ID(N'sidata.CiSuspectDecisionRecord') IS NULL
    SELECT CAST(NULL AS NVARCHAR(40)) AS IdType, CAST(NULL AS NVARCHAR(400)) AS IdValue, CAST(NULL AS NVARCHAR(64)) AS FromCiId WHERE 1 = 0;
ELSE
    SELECT DISTINCT ri.IdType, ri.IdValue, d.SplitFromCiId AS FromCiId
    FROM sidata.CiSuspectDecision d
    JOIN sidata.CiSuspectDecisionRecord x ON x.DecisionId = d.DecisionId AND x.RecordKey <> N'' AND x.CiId <> d.SplitFromCiId
    JOIN sidata.RecordIdentifier ri ON ri.RecordKey = x.RecordKey
    WHERE d.Verdict = N'same' AND d.Removed = 1 AND d.SplitFromCiId IS NOT NULL;
'@
}

function Get-SICiSupersededSql {
    <#
        THE MERGED-AWAY CI IDS the data database knows (owner 2026-11-05: "ci object must be the stable id") -- OldId, NewId,
        At, Kind (merge | split): sidata.AssetIdHistory's 'merge' events from one CI to ANOTHER CI (both ids are in sidata.Ci;
        an older row from a CI id to a Defender device id is not a CI merge and is left out), and every retired CI that
        names si_merged_into. Kind 'split': a "same machine" decision a person removed (#1053) -- that pair is NOT a merge
        any more, and the build drops it from the map (also when the identity ledger's superseded table holds it).
        A database without a table answers the rest.
    #>
    @'
SET NOCOUNT ON;
DECLARE @r TABLE (OldId NVARCHAR(400), NewId NVARCHAR(400), At DATETIME2(3), Kind NVARCHAR(8));
IF OBJECT_ID(N'sidata.AssetIdHistory') IS NOT NULL
    INSERT @r SELECT h.PreviousId, h.CurrentId, h.DetectedAt, N'merge' FROM sidata.AssetIdHistory h
    WHERE h.EventType = N'merge' AND h.PreviousId <> h.CurrentId
      AND EXISTS (SELECT 1 FROM sidata.Ci a WHERE a.CiId = h.PreviousId) AND EXISTS (SELECT 1 FROM sidata.Ci b WHERE b.CiId = h.CurrentId);
INSERT @r SELECT c.CiId, JSON_VALUE(c.DocJson, '$.si_merged_into'), c.UpdatedAt, N'merge' FROM sidata.Ci c
WHERE c.Lifecycle = N'retired' AND ISJSON(c.DocJson) = 1 AND NULLIF(JSON_VALUE(c.DocJson, '$.si_merged_into'), N'') IS NOT NULL;
IF OBJECT_ID(N'sidata.CiSuspectDecision') IS NOT NULL AND OBJECT_ID(N'sidata.CiSuspectDecisionRecord') IS NOT NULL
    INSERT @r SELECT DISTINCT x.CiId, d.SplitFromCiId, NULL, N'split' FROM sidata.CiSuspectDecision d
    JOIN sidata.CiSuspectDecisionRecord x ON x.DecisionId = d.DecisionId AND x.CiId IS NOT NULL AND x.CiId <> d.SplitFromCiId
    WHERE d.Verdict = N'same' AND d.Removed = 1 AND d.SplitFromCiId IS NOT NULL;
-- a CI split by a correlation decision is not a merge either (the row goes when the two are merged again)
IF OBJECT_ID(N'sidata.CiSplit') IS NOT NULL
    INSERT @r SELECT FromCiId, ToCiId, NULL, N'split' FROM sidata.CiSplit;
SELECT OldId, NewId, At, Kind FROM @r WHERE OldId IS NOT NULL AND NewId IS NOT NULL;
'@
}

function ConvertTo-SICiSupersededRows {
    <#
        PURE. The merged-away ids for ConvertTo-SISupersededMap: -DataRows (Get-SICiSupersededSql) and -LedgerRows (the
        identity ledger's si.ObjectIdentitySuperseded: OldId, NewId, SupersededAt) -> [{ OldId; NewId; At }], WITHOUT any
        pair a person split again (Kind 'split', either direction).
    #>
    param([AllowEmptyCollection()][object[]]$DataRows = @(), [AllowEmptyCollection()][object[]]$LedgerRows = @())
    $split = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($r in @($DataRows)) { if ($r -and [string](Get-SIItemValue $r 'Kind') -eq 'split') { [void]$split.Add(([string](Get-SIItemValue $r 'OldId')) + '>' + ([string](Get-SIItemValue $r 'NewId'))) } }
    $out = New-Object System.Collections.Generic.List[object]
    $add = {
        param($o, $n, $t)
        if (-not $o -or -not $n) { return }
        if ($split.Contains($o + '>' + $n) -or $split.Contains($n + '>' + $o)) { return }
        $out.Add([pscustomobject]@{ OldId = $o; NewId = $n; At = $t })
    }
    foreach ($r in @($DataRows)) { if ($r -and [string](Get-SIItemValue $r 'Kind') -ne 'split') { & $add ([string](Get-SIItemValue $r 'OldId')) ([string](Get-SIItemValue $r 'NewId')) (Get-SIItemValue $r 'At') } }
    foreach ($r in @($LedgerRows)) { if ($r) { & $add ([string](Get-SIItemValue $r 'OldId')) ([string](Get-SIItemValue $r 'NewId')) (Get-SIItemValue $r 'SupersededAt') } }
    , $out.ToArray()
}

function ConvertTo-SICiSplitLedgerKeys {
    <# PURE. The split rows (Get-SICiSplitDecisionSql) -> ledger key ("type|value", Get-SILedgerKey) -> the CI id it must no longer point at. #>
    param([AllowEmptyCollection()][object[]]$Rows = @())
    $out = @{}
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $t = [string](Get-SIItemValue $r 'IdType'); $v = [string](Get-SIItemValue $r 'IdValue'); $from = [string](Get-SIItemValue $r 'FromCiId')
        if (-not $t -or -not $v -or -not $from) { continue }
        $out[(Get-SILedgerKey -Type $t -Value $v)] = $from
        # a long value is held in the ledger's table in its short form (ConvertTo-SILedgerStoredValue): that key too
        if (Test-Path -Path 'function:ConvertTo-SILedgerStoredValue') {
            $sv = ConvertTo-SILedgerStoredValue -Value $v.ToLowerInvariant()
            if ($sv -and $sv -ne $v.ToLowerInvariant()) { $out[(Get-SILedgerKey -Type $t -Value $sv)] = $from }
        }
    }
    $out
}

function Remove-SICiSplitLedgerKeys {
    <#
        #1053 The ledger the build reads (-Ledger: "type|value" -> @{ CorrelationId; ... }) WITHOUT the keys of a split side
        (-Split, ConvertTo-SICiSplitLedgerKeys) that still point at the CI they were merged into. Changes -Ledger in place
        (it is this batch's copy, or the blob ledger the write-back merges into) and answers how many keys it took out. A key
        that already points elsewhere -- the split took effect, or a real shared identifier joined them since -- is left.
    #>
    param([hashtable]$Ledger, [hashtable]$Split)
    if ($null -eq $Ledger -or $null -eq $Split -or $Split.Count -eq 0) { return 0 }
    $n = 0
    foreach ($k in @($Split.Keys)) {
        if (-not $Ledger.ContainsKey($k)) { continue }
        $e = $Ledger[$k]
        $cid = [string](Get-SIItemValue $e 'CorrelationId')
        if ($cid -and $cid -eq [string]$Split[$k]) { [void]$Ledger.Remove($k); $n++ }
    }
    $n
}

function Get-SICiDecisionAnchorRows {
    <# PURE. Decision anchor keys ('mdedeviceid|m1') -> @{ k; t (the identifier type as sidata.RecordIdentifier holds it); v }. #>
    param([AllowEmptyCollection()][string[]]$Keys = @())
    $types = @{}; foreach ($t in @(@((Get-SICiLedgerTypeMap).Values) + 'PublicIpAddress')) { $types[([string]$t).ToLowerInvariant()] = [string]$t }
    foreach ($k in @($Keys)) {
        $cut = ([string]$k).IndexOf('|'); if ($cut -lt 1) { continue }
        $low = ([string]$k).Substring(0, $cut); $type = $low; if ($types.ContainsKey($low)) { $type = $types[$low] }
        [ordered]@{ k = [string]$k; t = $type; v = ([string]$k).Substring($cut + 1) }
    }
}

function Get-SICiForceEdgeSql {
    <# A force-merge decision as one more shared identifier: every current record that carries one of its anchors (@a: [{ n; t; v }]) shares SiForceDecision|<n>, so the rounds join them the way any shared identifier does. Answers per decision how many records carry it. Run only when a force-merge exists. #>
    @'
SET NOCOUNT ON;
INSERT sidata.CiGroupEdge (RecordKey, IdType, IdValue)
SELECT DISTINCT ri.RecordKey, N'SiForceDecision', CONVERT(NVARCHAR(20), j.n)
FROM OPENJSON(@a) WITH (n INT, t NVARCHAR(40), v NVARCHAR(400)) j
JOIN sidata.RecordIdentifier ri ON ri.IdType = j.t AND ri.IdValue = j.v
JOIN sidata.CiGroupMember m ON m.RecordKey = ri.RecordKey
WHERE NOT EXISTS (SELECT 1 FROM sidata.CiGroupEdge e WHERE e.RecordKey = ri.RecordKey AND e.IdType = N'SiForceDecision' AND e.IdValue = CONVERT(NVARCHAR(20), j.n));
SELECT e.IdValue AS N, COUNT(*) AS Records FROM sidata.CiGroupEdge e WHERE e.IdType = N'SiForceDecision' GROUP BY e.IdValue;
'@
}

function Get-SICiDecisionGroupRowsSql {
    <# The members and identifiers of ONLY the groups that hold a forbidden anchor (@a: [{ k; t; v }]) -- with the decision edges, which join records without a shared identifier. Run only when a never-merge exists. #>
    @'
SET NOCOUNT ON;
;WITH g AS (SELECT DISTINCT m.GroupKey COLLATE Latin1_General_BIN2 AS GroupKey
            FROM OPENJSON(@a) WITH (t NVARCHAR(40), v NVARCHAR(400)) j
            JOIN sidata.RecordIdentifier ri ON ri.IdType = j.t AND ri.IdValue = j.v
            JOIN sidata.CiGroupMember m ON m.RecordKey = ri.RecordKey)
SELECT m.GroupKey, ri.RecordKey, ri.IdType, ri.IdValue
FROM g JOIN sidata.CiGroupMember m ON m.GroupKey COLLATE Latin1_General_BIN2 = g.GroupKey
JOIN sidata.RecordIdentifier ri ON ri.RecordKey = m.RecordKey
UNION ALL
SELECT m.GroupKey, e.RecordKey, e.IdType, e.IdValue
FROM g JOIN sidata.CiGroupMember m ON m.GroupKey COLLATE Latin1_General_BIN2 = g.GroupKey
JOIN sidata.CiGroupEdge e ON e.RecordKey = m.RecordKey AND e.IdType IN (N'SiMergeDecision', N'SiForceDecision');
'@
}

function Get-SICiDecisionAnchorFoundSql {
    <# Which of the anchors (@a: [{ k; t; v }]) a current record carries: k. Run only when a pin-id exists. #>
    @'
SET NOCOUNT ON;
SELECT DISTINCT j.k FROM OPENJSON(@a) WITH (k NVARCHAR(500), t NVARCHAR(40), v NVARCHAR(400)) j
JOIN sidata.RecordIdentifier ri ON ri.IdType = j.t AND ri.IdValue = j.v
JOIN sidata.CiGroupMember m ON m.RecordKey = ri.RecordKey;
'@
}

function Get-SICiGroupMoveSql {
    <# The records a never-merge moved to a group of their own (@j: [{ r; g }]). The batch number stays: both halves are built in one batch, so the identity ledger decides them together. #>
    @'
SET NOCOUNT ON;
UPDATE m SET GroupKey = x.g FROM sidata.CiGroupMember m JOIN OPENJSON(@j) WITH (r NVARCHAR(450), g NVARCHAR(450)) x ON x.r = m.RecordKey /* one-statement-ok: only the records of the groups a decision names */;
SELECT @@ROWCOUNT AS Changed;
'@
}

function Get-SICiSplitWriteSql {
    <# The splits of one batch (@s: [{ f; t; k }]: records moved off CI f onto CI t) recorded, and the rows of two CIs merged again (@m: [{ o; n }]) removed. Written = -1: the database is not updated yet. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.CiSplit') IS NULL BEGIN SELECT -1 AS Written; RETURN; END
DELETE c FROM sidata.CiSplit c JOIN OPENJSON(@m) WITH (o NVARCHAR(64), n NVARCHAR(64)) x ON (c.FromCiId = x.o AND c.ToCiId = x.n) OR (c.FromCiId = x.n AND c.ToCiId = x.o) /* one-statement-ok: only the pairs of this batch */;
DELETE c FROM sidata.CiSplit c JOIN OPENJSON(@s) WITH (f NVARCHAR(64), t NVARCHAR(64)) x ON c.FromCiId = x.f AND c.ToCiId = x.t /* one-statement-ok: only the pairs of this batch */;
INSERT sidata.CiSplit (FromCiId, ToCiId, SplitAt, Source)
SELECT x.f, x.t, SYSUTCDATETIME(), MAX(LEFT(x.k, 32)) FROM OPENJSON(@s) WITH (f NVARCHAR(64), t NVARCHAR(64), k NVARCHAR(64)) x WHERE x.f IS NOT NULL AND x.t IS NOT NULL GROUP BY x.f, x.t;
SELECT @@ROWCOUNT AS Written;
'@
}

function Invoke-SICiGrouping {
    <#
        Groups the records of the lookback into CIs in SQL -> sidata.CiGroupMember, step by step (Get-SICiGroupingStepSql):
        every step is its own statement and commits, and every step and round is logged with its rows and seconds -- a
        slow database shows WHERE the time goes. Answers ONE object: Records, Groups, Largest, Batches, Unkeyable, Rounds.
        NO CLOCK AND NO ROUND LIMIT (owner 2026-10-22: "i accept no limits" / "remove those stupid breaks"): a round only
        ever LOWERS a label (WHERE rl.Label < m.GroupKey), so every round that changes a row is progress and the rounds always
        end -- a long chain of shared identifiers at 50 M records takes more rounds, never a failed build. Each round is
        logged, so a slow database shows where the time goes. -MaxRounds stays only as an explicit test seam (0 = none,
        the default); -BudgetSeconds is accepted and ignored, for callers that still pass it.
    #>
    param([Parameter(Mandatory)][scriptblock]$Sql, [int]$LookbackDays = 30, [int]$BatchCis = 2000, [int]$MaxRounds = 0,
          [int]$BudgetSeconds = 0, [scriptblock]$Log,
          # #1100 the one-time CI cut-off in force ($null = none): Get-SICiGroupingStepSql -CutoffUtc
          [AllowNull()]$CutoffUtc = $null,
          # the customer's correlation decisions (Get-SICorrelationDecisionPlan); none or empty = every statement exactly as before
          [AllowNull()]$DecisionPlan = $null)
    if (-not $Log) { $Log = { param($l, $m) } }
    $hasDecisions = ($null -ne $DecisionPlan -and -not $DecisionPlan.IsEmpty)
    $forceCounts = @{}; $decisionSplit = $null; $pinFound = @{}
    $all = [System.Diagnostics.Stopwatch]::StartNew(); $sw = [System.Diagnostics.Stopwatch]::new()
    $step = {
        param($name)
        $sw.Restart()
        $global:SISqlLastRead = $null
        $got = @(& $Sql (Get-SICiGroupingStepSql -Step $name -LookbackDays $LookbackDays -BatchCis $BatchCis -CutoffUtc $CutoffUtc) @{} 'rows')
        $row = $got | Select-Object -First 1
        if ($null -eq $row) { throw ("the grouping step '{0}' answered no result ({1})" -f $name, (Get-SISqlLastReadText -Answered $got.Count)) }
        $row
    }
    $p = & $step 'prepare'
    & $Log 'INFO' ("CIs: grouping -- {0} current record(s) ({1} new, {2} relabelled, {3} gone) in {4:N1} s" -f (Get-SIItemValue $p 'Records'), (Get-SIItemValue $p 'New'), (Get-SIItemValue $p 'Reset'), (Get-SIItemValue $p 'Gone'), $sw.Elapsed.TotalSeconds)
    $e = & $step 'edges'
    & $Log 'INFO' ("CIs: grouping -- {0} shared identifier row(s) link {1} record(s) in {2:N1} s" -f (Get-SIItemValue $e 'Edges'), (Get-SIItemValue $e 'Linked'), $sw.Elapsed.TotalSeconds)
    if ($hasDecisions -and @($DecisionPlan.Force).Count -gt 0) {
        $fa = New-Object System.Collections.Generic.List[object]
        for ($fi = 0; $fi -lt @($DecisionPlan.Force).Count; $fi++) { foreach ($ar in @(Get-SICiDecisionAnchorRows -Keys ([string[]]@(@($DecisionPlan.Force)[$fi].AnchorKeys)))) { $fa.Add([ordered]@{ n = $fi; t = $ar.t; v = $ar.v }) } }
        foreach ($fr in @(& $Sql (Get-SICiForceEdgeSql) @{ a = (ConvertTo-SIJsonArray $fa.ToArray()) } 'rows')) { if ($null -ne $fr) { $forceCounts[[int](Get-SIItemValue $fr 'N')] = [int](Get-SIItemValue $fr 'Records') } }
    }
    $rounds = 0
    while ($true) {
        if ($MaxRounds -gt 0 -and $rounds -ge $MaxRounds) { throw ('the CI grouping did not settle within {0} rounds -- a chain of shared identifiers longer than the round limit' -f $MaxRounds) }
        $rounds++
        $r = & $step 'round'
        $changed = [int](Get-SIItemValue $r 'Changed')
        & $Log 'INFO' ("CIs: grouping round {0} -- {1} record(s) relabelled in {2:N1} s" -f $rounds, $changed, $sw.Elapsed.TotalSeconds)
        if ($changed -eq 0) { break }
    }
    $b = & $step 'batches'
    & $Log 'INFO' ("CIs: grouping -- {0} batch(es), {1} record(s) moved batch in {2:N1} s" -f (Get-SIItemValue $b 'Batches'), (Get-SIItemValue $b 'Changed'), $sw.Elapsed.TotalSeconds)
    # never-merge: AFTER the batches, so both halves of a group stay in one batch and the identity ledger decides them together
    if ($hasDecisions -and @($DecisionPlan.Forbid.Keys).Count -gt 0) {
        $an = ConvertTo-SIJsonArray @(Get-SICiDecisionAnchorRows -Keys ([string[]]@($DecisionPlan.Forbid.Keys)))
        $decisionSplit = Get-SICiDecisionSplit -Rows @(& $Sql (Get-SICiDecisionGroupRowsSql) @{ a = $an } 'rows') -Plan $DecisionPlan
        if (@($decisionSplit.Moves).Count -gt 0) { $null = & $Sql (Get-SICiGroupMoveSql) @{ j = (ConvertTo-SIJsonArray @($decisionSplit.Moves)) } 'rows' }
    }
    if ($hasDecisions -and @($DecisionPlan.Pinned.Keys).Count -gt 0) {
        $pa = ConvertTo-SIJsonArray @(Get-SICiDecisionAnchorRows -Keys ([string[]]@($DecisionPlan.Pinned.Keys)))
        foreach ($pr in @(& $Sql (Get-SICiDecisionAnchorFoundSql) @{ a = $pa } 'rows')) { if ($null -ne $pr) { $pinFound[[string](Get-SIItemValue $pr 'k')] = $true } }
    }
    $s = & $step 'stats'
    $dAmb = $null; $dRef = @(); if ($null -ne $decisionSplit) { $dAmb = $decisionSplit.Ambiguous; $dRef = @($decisionSplit.Refused) }
    [pscustomobject]@{ Records = [int](Get-SIItemValue $s 'Records'); Groups = [int](Get-SIItemValue $s 'Groups'); Largest = [int](Get-SIItemValue $s 'Largest')
        Batches = [int](Get-SIItemValue $s 'Batches'); Unkeyable = [int](Get-SIItemValue $s 'Unkeyable'); Rounds = $rounds; Seconds = [Math]::Round($all.Elapsed.TotalSeconds, 1)
        CutIgnored = [int](Get-SIItemValue $s 'CutIgnored'); DecisionAmbiguous = $dAmb; DecisionRefused = $dRef; ForceCounts = $forceCounts; PinFound = $pinFound }
}

function Get-SICiFeedLatestSql {
    <# Per feed (provider + record type) within the lookback: the newest collection time and whether it was complete. #>
    param([int]$LookbackDays = 8)
    @"
SET NOCOUNT ON;
DECLARE @since DATETIME2(3) = DATEADD(day, -$LookbackDays, SYSUTCDATETIME());
WITH f AS (SELECT Provider, ISNULL(RecordType, N'') AS RecordType, MAX(CollectionTime) AS Latest FROM sidata.CiRecord
           WHERE CollectionTime >= @since GROUP BY Provider, ISNULL(RecordType, N''))
SELECT f.Provider, f.RecordType, f.Latest, MIN(CAST(ISNULL(r.Complete, 1) AS INT)) AS Complete
FROM f JOIN sidata.CiRecord r ON r.Provider = f.Provider AND ISNULL(r.RecordType, N'') = f.RecordType AND r.CollectionTime = f.Latest
GROUP BY f.Provider, f.RecordType, f.Latest;
"@
}

function Get-SICiBatchSql {
    <#
        One batch's records: the group, the record key, the per-run columns and the record JSON. @b = the batch number.
        #515: with them, in the SAME read, the CI each record belonged to after the last build and that CI's stored content
        hash (PrevCiId, PrevHash) -- the build then sends the whole document only for a CI whose content changed, and the
        record -> CI link only where it moved (a stable daily run sends neither).
        #534: @only = '1' reads only the members of the batch's DIRTY groups (Get-SICiDirtySql marked them); '0' reads the
        whole batch (a full build). Dirty says, per record, whether its group was dirty -- the full reconcile counts a CI
        that changed although its group was clean.
    #>
    @'
SET NOCOUNT ON;
SELECT m.GroupKey, r.RecordKey, r.CollectionTime, r.Complete, r.SourceLastSeen, r.DocJson,
       r.CiId AS PrevCiId, CONVERT(VARCHAR(64), c.ContentHash, 2) AS PrevHash, m.Dirty,
       c.Lifecycle AS PrevLifecycle,
       CASE WHEN ISJSON(c.DocJson) = 1 THEN JSON_VALUE(c.DocJson, '$.si_lifecycle_since') END AS PrevLifecycleSince,
       CASE WHEN ISJSON(c.DocJson) = 1 THEN JSON_VALUE(c.DocJson, '$.si_lifecycle_reason') END AS PrevLifecycleReason
FROM sidata.CiGroupMember m JOIN sidata.CiRecord r ON r.RecordKey = m.RecordKey
LEFT JOIN sidata.Ci c ON c.CiId = r.CiId
WHERE m.BatchNo = CAST(@b AS INT) AND (ISNULL(@only, N'0') <> N'1' OR m.Dirty = 1);
'@
}

function Get-SICiBatchStored {
    <#
        PURE. #515 A batch's rows -> what the last build left: Hash (CiId -> its stored content hash, hex) and RecordCi
        (record key -> the CI it belongs to). A record never built has neither. #406 Lifecycle (CiId -> @{ Lifecycle; Since;
        Reason }): what the CI's lifecycle was -- the CI build keeps "since" while the state holds, and says "reactivated".
    #>
    param([AllowEmptyCollection()][object[]]$Rows = @())
    $hash = @{}; $recCi = @{}; $life = @{}
    foreach ($row in $Rows) {
        if ($null -eq $row) { continue }
        $ci = [string](Get-SIItemValue $row 'PrevCiId')
        if (-not $ci) { continue }
        $recCi[[string](Get-SIItemValue $row 'RecordKey')] = $ci
        $h = [string](Get-SIItemValue $row 'PrevHash')
        if ($h) { $hash[$ci] = $h }
        $pl = [string](Get-SIItemValue $row 'PrevLifecycle')
        if ($pl -and -not $life.ContainsKey($ci)) {
            $life[$ci] = [pscustomobject]@{ Lifecycle = $pl; Since = (ConvertTo-SIUtcOrNull (Get-SIItemValue $row 'PrevLifecycleSince')); Reason = [string](Get-SIItemValue $row 'PrevLifecycleReason') }
        }
    }
    [pscustomobject]@{ Hash = $hash; RecordCi = $recCi; Lifecycle = $life }
}

function ConvertTo-SICiFeedLatest {
    <# PURE. The feed rows -> the hashtable Get-SIFeedLatest builds ('provider|type' -> @{ Time; Complete }). #>
    param([AllowEmptyCollection()][object[]]$Rows = @())
    $h = @{}
    foreach ($r in $Rows) {
        if ($null -eq $r) { continue }
        $t = Get-SIItemValue $r 'Latest'
        if ($t -is [datetime]) { $t = [datetime]::SpecifyKind($t, [DateTimeKind]::Utc) } else { $t = ConvertTo-SIUtcOrNull $t }
        $h[('{0}|{1}' -f (Get-SIItemValue $r 'Provider'), (Get-SIItemValue $r 'RecordType'))] = [pscustomobject]@{ Time = $t; Complete = ([int](Get-SIItemValue $r 'Complete') -ne 0) }
    }
    $h
}

function ConvertTo-SICiBatchGroups {
    <#
        PURE. One batch's rows -> the groups Get-SICiGroups would build for them: members in ORDINAL record-key order, each
        with its record (the stored JSON, typed by the catalog; collection time, completeness and source last seen from
        the columns) and its strong identifiers. Groups in ordinal group-key order.
    #>
    param([AllowEmptyCollection()][object[]]$Rows = @(), [Parameter(Mandatory)][hashtable]$Types, [hashtable]$TypeMap = (Get-SICiLedgerTypeMap))
    $byGroup = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)   # group keys are record keys: case matters
    foreach ($row in $Rows) {
        if ($null -eq $row) { continue }
        $gk = [string](Get-SIItemValue $row 'GroupKey')
        if (-not $byGroup.ContainsKey($gk)) { $byGroup[$gk] = New-Object System.Collections.Generic.List[object] }
        $byGroup[$gk].Add($row)
    }
    $gkeys = @($byGroup.Keys); [Array]::Sort($gkeys, [StringComparer]::Ordinal)
    $groups = New-Object System.Collections.Generic.List[object]
    $nRec = 0
    foreach ($gk in $gkeys) {
        $grp = $byGroup[$gk].ToArray()
        # typed arrays FIRST: [Array]::Sort on a cast would sort a copy and leave these unsorted
        [string[]]$keys = @($grp | ForEach-Object { [string](Get-SIItemValue $_ 'RecordKey') }); [int[]]$idx = @(0..($grp.Count - 1))
        [Array]::Sort($keys, $idx, [StringComparer]::Ordinal)
        $members = New-Object System.Collections.Generic.List[object]
        foreach ($i in $idx) {
            $row = $grp[$i]
            $rec = ConvertFrom-SICiStoredRecord -Row $row -Types $Types
            if ($null -eq $rec) { continue }
            $ids = Get-SIRecordIdentifiers -Record $rec -TypeMap $TypeMap
            $members.Add([pscustomobject]@{ Identifiers = $ids.ToArray(); Record = $rec; Node = ('rec:' + [string](Get-SIItemValue $row 'RecordKey')) })
            $nRec++
        }
        if ($members.Count -gt 0) { $groups.Add([pscustomobject]@{ Members = $members.ToArray() }) }
    }
    [pscustomobject]@{ Groups = $groups.ToArray(); Records = $nRec }
}

function ConvertFrom-SICiStoredRecord {
    <# PURE. A stored record row (DocJson + the per-run columns) -> the record as the CI build reads it. #>
    param([Parameter(Mandatory)]$Row, [Parameter(Mandatory)][hashtable]$Types)
    $json = [string](Get-SIItemValue $Row 'DocJson')
    if (-not $json) { return $null }
    $doc = $json | ConvertFrom-Json
    $rec = ConvertFrom-SILogRecordRow -Row $doc -Types $Types
    $utc = { param($v) if ($null -eq $v) { $null } elseif ($v -is [datetime]) { [datetime]::SpecifyKind($v, [DateTimeKind]::Utc) } else { ConvertTo-SIUtcOrNull $v } }
    $ct = & $utc (Get-SIItemValue $Row 'CollectionTime'); if ($ct) { $rec | Add-Member -NotePropertyName 'si_collection_time' -NotePropertyValue $ct -Force }
    $c = Get-SIItemValue $Row 'Complete'; if ($null -ne $c) { $rec | Add-Member -NotePropertyName 'si_collection_complete' -NotePropertyValue ([bool]$c) -Force }
    $sl = & $utc (Get-SIItemValue $Row 'SourceLastSeen')
    if ($sl) { $rec | Add-Member -NotePropertyName 'si_source_last_seen' -NotePropertyValue $sl -Force }
    $rk = [string](Get-SIItemValue $Row 'RecordKey')
    if ($rk) {
        # stored under a fingerprint (Get-SIRecordStoredKey): the whole key goes along, the CI's link shows the real id
        $whole = [string](Get-SIItemValue $rec 'si_record_key')
        if ($whole -and $rk -match '^[^:]*:sha256:[0-9a-f]{64}$' -and $whole -ne $rk) { $rec | Add-Member -NotePropertyName 'si_record_key_whole' -NotePropertyValue $whole -Force }
        $rec | Add-Member -NotePropertyName 'si_record_key' -NotePropertyValue $rk -Force
    }
    $rec
}

function ConvertTo-SICiPostRow {
    <# PURE. A CI document -> the SI_CI_CL full row Risk Analysis reads (the column contract only, $script:SICiPostFields: no
       run id and nothing else that changes every build; the lifecycle IS posted -- it changes only when the CI's linked
       objects do; linked objects as { provider, id, state } ($script:SICiPostLinkedFields -- the state only where the link
       has one), risk factors as { id, axis, impact, stage }). #>
    param([Parameter(Mandatory)]$Ci)
    $r = [ordered]@{}
    foreach ($f in $script:SICiPostFields) {
        if (-not $Ci.Contains($f)) { continue }
        $v = $Ci[$f]
        # (loops, not pipelines: this runs for every CI of the build)
        if ($f -eq 'si_linked_objects') {
            # the link's state rides along (Risk Analysis takes a stale record's key out of scope, RA-CiKql.ps1); none = left out
            $v = @(foreach ($x in @($v)) { if (-not $x) { continue }
                    $o = [ordered]@{ provider = $x.provider; id = $x.id }
                    $st = [string](Get-SIItemValue $x 'state'); if ($st) { $o['state'] = $st }
                    $o })
        }
        elseif ($f -eq 'si_risk_factors') {
            # each factor's providers ('by', #464) ride along; the full evidence stays in the sidata.Ci document
            $v = @(foreach ($x in @($v)) { if (-not $x) { continue }
                    # #559: shortName / side / state ride along; axis + stage stay for the reports' CI blocks (si_rf_p / si_rf_c)
                    $o = [ordered]@{ id = $x.id; shortName = (Get-SIItemValue $x 'shortName'); side = (Get-SIItemValue $x 'side'); axis = $x.axis; impact = $x.impact; state = (Get-SIItemValue $x 'state'); stage = $x.stage }
                    $by = Get-SIItemValue $x 'by'; if ($null -ne $by -and @($by).Count -gt 0) { $o['by'] = @($by) }
                    $o })
        }
        elseif ($f -eq 'si_tier' -and $null -ne $v -and "$v" -ne '') { $v = [int]$v }
        elseif ($f -eq 'si_tier_claims') {
            $v = @(foreach ($x in @($v)) { if (-not ($null -ne $x -and $null -ne (Get-SIItemValue $x 'tier') -and "$(Get-SIItemValue $x 'tier')" -ne '')) { continue }
                    [ordered]@{ rule = (Get-SIItemValue $x 'rule'); label = (Get-SIItemValue $x 'label'); kind = (Get-SIItemValue $x 'kind'); tier = [int](Get-SIItemValue $x 'tier')
                        admissible = [bool](Get-SIItemValue $x 'admissible'); winner = [bool](Get-SIItemValue $x 'winner'); reason = (Get-SIItemValue $x 'reason')
                        matched = @(foreach ($mm in @(Get-SIItemValue $x 'matched')) { if ($mm) { [string]$mm } }) } })
        }
        $r[$f] = ConvertTo-SILogValue $v
    }
    # only where the CI has a value: a CI without one keeps the row, and so the hash, it had
    foreach ($f in $script:SICiPostWhereKnownFields) {
        if (-not $Ci.Contains($f) -or [string]::IsNullOrWhiteSpace([string]@($Ci[$f])[0])) { continue }   # (the first item: a list of one object is empty as text)
        if ($f -eq 'si_internet_exposed_detail') {
            # only that it was not read; the addresses and ports stay in the database. One object, or a list of one
            $d = @($Ci[$f])[0]
            if ([string](Get-SIItemValue $d 'NotRead') -eq 'True' -and [string]$Ci['si_internet_exposed'] -ne 'True') { $r[$f] = [ordered]@{ NotRead = $true } }
            continue
        }
        $r[$f] = ConvertTo-SILogValue $Ci[$f]
    }
    # #464: the catalog's per-CI factor columns -- si_rf_<id> (true / false) and si_rf_count -- when the CI build set them
    foreach ($k in @($Ci.Keys)) { if ([string]$k -like 'si_rf_*') { $r[[string]$k] = ConvertTo-SILogValue $Ci[$k] } }
    $r['si_collection_time'] = ConvertTo-SILogValue $Ci['si_collection_time']
    $r['si_last_seen'] = ConvertTo-SILogValue $Ci['si_last_seen']
    [pscustomobject]$r
}

function ConvertTo-SICiSqlItems {
    <#
        PURE. A batch's CI documents -> the sidata.Ci items (grid columns, the whole document, its content hash), the
        sidata.CiLink items, the record -> CI map and the SI_CI_CL rows with their posted-content hash.
        #515 -Stored (Get-SICiBatchStored: what the last build left): a CI whose content hash equals its stored one goes as a
        SLIM item (id, last seen, collection time, hash -- no document, no grid columns, no links: the database keeps them and
        only moves its last seen), and a record -> CI link that did not move is not sent. Unchanged = how many went slim.
        Without -Stored every CI goes whole (the first build, a resend).
    #>
    param([AllowEmptyCollection()][object[]]$Cis = @(), $Stored)
    $storedHash = if ($Stored -and $Stored.Hash) { $Stored.Hash } else { @{} }
    $storedRec = if ($Stored -and $Stored.RecordCi) { $Stored.RecordCi } else { @{} }
    $unchanged = 0
    $iso = { param($v) $x = $v; if ($x -isnot [datetime]) { $x = ConvertTo-SIUtcOrNull $x }; if ($x) { $x.ToUniversalTime().ToString('o') } else { $null } }
    $ciItems = New-Object System.Collections.Generic.List[object]
    $links = New-Object System.Collections.Generic.List[object]
    $map = New-Object System.Collections.Generic.List[object]
    $post = New-Object System.Collections.Generic.List[object]
    # one item per CI id: two groups that resolve to one id (a ledger collision) would break the batch's write -- the
    # first is kept and the others are counted (Duplicates), never written twice
    $ids = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); $dup = New-Object System.Collections.Generic.List[string]
    foreach ($c in $Cis) {
        if ($null -eq $c) { continue }
        $id = [string]$c['si_ci_id']; if (-not $id) { continue }
        if (-not $ids.Add($id)) { $dup.Add($id); continue }
        $rf = @(foreach ($x in @($c['si_risk_factors'])) { if ($x -and $x.impact -gt 0) { [string]$x.id } })
        $tier = $c['si_tier']; $ie = $c['si_internet_exposed']
        $hashIn = [ordered]@{}
        foreach ($k in $c.Keys) {
            if ($script:SICiVolatileFields -contains $k) { continue }
            if ($k -eq 'si_linked_objects') { $hashIn[$k] = @(foreach ($x in @($c[$k])) { if ($x) { [ordered]@{ provider = $x.provider; type = $x.type; id = $x.id; record_key = $x.record_key; primary = [bool]$x.primary; state = $x.state } } }); continue }
            $hashIn[$k] = $c[$k]
        }
        $hash = Get-SIContentHash -Item $hashIn
        # the SI_CI_CL full row and its posted-content hash, first: the CI item carries that hash too (#534 PostRowHash -- a CI
        # whose last full row did not reach SI_CI_CL is rebuilt by the next incremental build)
        $pr = ConvertTo-SICiPostRow -Ci $c
        $ph = Get-SIContentHash -Item $pr -Exclude @('si_collection_time', 'si_last_seen')
        $was = [string]$storedHash[$id]
        if ($was -and $was.ToUpperInvariant() -eq $hash.ToUpperInvariant()) {
            # #515 the content did not change: no document is serialised or sent, no link rows
            $unchanged++
            $ciItems.Add([ordered]@{ CiId = $id; LastSeen = (& $iso $c['si_last_seen']); CollectionTime = (& $iso $c['si_collection_time']); Hash = $hash; DocJson = $null; PostHash = $ph })
            foreach ($l in @($c['si_linked_objects'])) {
                if ($null -eq $l -or -not $l.id -or -not $l.record_key) { continue }
                if ([string]$storedRec[[string]$l.record_key] -ne $id) { $map.Add([ordered]@{ RecordKey = [string]$l.record_key; CiId = $id }) }
            }
        } else {
        $ciItems.Add([ordered]@{
                CiId = $id; Class = [string]$c['si_class']; Name = [string]$c['si_asset_name']; AssetType = [string]$c['si_asset_type']
                Tier = $(if ($null -ne $tier -and "$tier" -ne '') { [int]$tier } else { $null }); TierSetBy = [string]$c['si_tier_set_by']
                TierReason = [string]$c['si_tier_reason']; Lifecycle = [string]$c['si_lifecycle']
                InternetExposed = $(if ($null -eq $ie) { $null } elseif ((ConvertTo-SIBoolOrNull $ie) -eq $true) { 1 } elseif ((ConvertTo-SIBoolOrNull $ie) -eq $false) { 0 } else { $null })
                CmdbId = [string]$c['si_cmdb_id']; CmdbName = [string]$c['si_cmdb_name']; CmdbCriticality = [string]$c['si_cmdb_criticality']
                CriticalityFactor = $c['si_criticality_factor']; RiskFactors = ($rf -join ';'); LinkCount = $c['si_link_count']
                LastSeen = (& $iso $c['si_last_seen']); CollectionTime = (& $iso $c['si_collection_time'])
                Hash = $hash; PostHash = $ph
                DocJson = (ConvertTo-Json -InputObject $c -Compress -Depth 12)
            })
        foreach ($l in @($c['si_linked_objects'])) {
            if ($null -eq $l -or -not $l.id) { continue }
            # the column holds 450 characters: a longer id is its record's fingerprint, never the first 450 of it (two ids can share those)
            $nid = [string]$l.id; if ($nid.Length -gt 450 -and $l.record_key) { $nid = ([string]$l.record_key).Substring(([string]$l.record_key).IndexOf(':') + 1) }
            $links.Add([ordered]@{ CiId = $id; Provider = [string]$l.provider; RecordType = [string]$l.type; NativeId = $nid; IsPrimary = $(if ($l.primary -eq $true) { 1 } else { 0 }); State = [string]$l.state; LastSeen = (& $iso $l.last_seen) })
            if ($l.record_key -and [string]$storedRec[[string]$l.record_key] -ne $id) { $map.Add([ordered]@{ RecordKey = [string]$l.record_key; CiId = $id }) }
        }
        }
        $pr | Add-Member -NotePropertyName 'si_row_kind' -NotePropertyValue 'full'
        $pr | Add-Member -NotePropertyName 'si_content_hash' -NotePropertyValue $ph
        # the SLIM row every CI gets every build (operator: "a device can be off for 1 week, how do we find its latest data if
        # you filter per day"): today's set of CIs = today's seen rows; a CI's properties = its latest FULL row
        $seen = [pscustomobject][ordered]@{ si_ci_id = $id; si_row_kind = 'seen'; si_collection_time = $pr.si_collection_time; si_content_hash = $ph
            si_last_seen = $pr.si_last_seen }
        $post.Add([pscustomobject]@{ CiId = $id; Row = $pr; Seen = $seen; Hash = $ph })
    }
    [pscustomobject]@{ Cis = $ciItems.ToArray(); Links = $links.ToArray(); Map = $map.ToArray(); Post = $post.ToArray(); Duplicates = $dup.ToArray(); Unchanged = $unchanged }
}

function Get-SICiWriteSql {
    <#
        One batch of CIs -> sidata.Ci / CiLink / CiDaily and the records' CiId, ONE transaction. A CI whose content hash did
        not change is not rewritten (only its last seen, when that moved). The finding totals (RiskScore, weighted score,
        open findings) are the data sync's -- never overwritten here. Answers: Cis, Changed, Links, Records, Daily, and
        the CIs' PostedHash (hex) for the SI_CI_CL decision.
        @j = CI items, @l = links, @m = record -> CI, @p = the CIs the PREVIOUS batch posted to SI_CI_CL ([{ CiId; Hash }]).
        #515 ONE round trip per batch: the previous batch's posted marks ride in this statement (Get-SICiMarkPostedSql runs
        once, after the last batch). A SLIM item (no DocJson -- the build saw an unchanged hash) is never written; when the
        database finds such a CI changed after all (its stored hash moved since the batch was read), it is answered as
        'resend' and the build sends it whole.
    #>
    @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
IF @p IS NOT NULL AND @p <> N'' AND @p <> N'[]'
    UPDATE t SET PostedHash = CONVERT(VARBINARY(32), x.Hash, 2), PostedAt = SYSUTCDATETIME()
    FROM sidata.Ci t JOIN OPENJSON(@p) WITH (CiId NVARCHAR(64), Hash VARCHAR(64)) x ON x.CiId = t.CiId;
DECLARE @c TABLE (CiId NVARCHAR(64) PRIMARY KEY, Class NVARCHAR(16), Name NVARCHAR(400), AssetType NVARCHAR(128), Tier INT, TierSetBy NVARCHAR(16), TierReason NVARCHAR(MAX),
    Lifecycle NVARCHAR(16), InternetExposed BIT, CmdbId NVARCHAR(256), CmdbName NVARCHAR(400), CmdbCriticality NVARCHAR(64), CriticalityFactor FLOAT, RiskFactors NVARCHAR(MAX),
    LinkCount INT, LastSeen DATETIME2(3), CollectionTime DATETIME2(3), Hash VARBINARY(32), DocJson NVARCHAR(MAX), PostHash VARBINARY(32));
INSERT @c SELECT CiId, Class, Name, AssetType, Tier, TierSetBy, TierReason, Lifecycle, InternetExposed, CmdbId, CmdbName, CmdbCriticality, CriticalityFactor, RiskFactors,
    LinkCount, TRY_CONVERT(DATETIME2(3), LastSeen, 127), ISNULL(TRY_CONVERT(DATETIME2(3), CollectionTime, 127), SYSUTCDATETIME()), CONVERT(VARBINARY(32), Hash, 2), DocJson, CONVERT(VARBINARY(32), PostHash, 2)
FROM OPENJSON(@j) WITH (CiId NVARCHAR(64), Class NVARCHAR(16), Name NVARCHAR(400), AssetType NVARCHAR(128), Tier INT, TierSetBy NVARCHAR(16), TierReason NVARCHAR(MAX),
    Lifecycle NVARCHAR(16), InternetExposed BIT, CmdbId NVARCHAR(256), CmdbName NVARCHAR(400), CmdbCriticality NVARCHAR(64), CriticalityFactor FLOAT, RiskFactors NVARCHAR(MAX),
    LinkCount INT, LastSeen NVARCHAR(64), CollectionTime NVARCHAR(64), Hash VARCHAR(64), DocJson NVARCHAR(MAX), PostHash VARCHAR(64))
WHERE CiId IS NOT NULL;
DECLARE @chg TABLE (CiId NVARCHAR(64) PRIMARY KEY);
INSERT @chg SELECT c.CiId FROM @c c LEFT JOIN sidata.Ci t ON t.CiId = c.CiId WHERE t.CiId IS NULL OR t.ContentHash IS NULL OR t.ContentHash <> c.Hash;
DECLARE @miss TABLE (CiId NVARCHAR(64) PRIMARY KEY);
INSERT @miss SELECT c.CiId FROM @c c JOIN @chg x ON x.CiId = c.CiId WHERE c.DocJson IS NULL;
DELETE x FROM @chg x WHERE x.CiId IN (SELECT CiId FROM @miss);
DECLARE @nLinks INT = 0, @nRec INT = 0, @nDaily INT = 0, @nSeen INT = 0;
BEGIN TRANSACTION;
-- #464 HISTORY PER CI (V3-DATA-MODEL 2.8.3): before a changed CI is rewritten, what changed on it -- the tracked fields,
-- the links added / removed, a new CI. Only CIs whose content changed are compared; a database without sidata.CiChange
-- (not updated yet) skips this, it never fails the build.
IF OBJECT_ID('sidata.CiChange') IS NOT NULL
BEGIN
    INSERT sidata.CiChange (CiId, Field, OldValue, NewValue, Source, Reason, RunId)
    SELECT c.CiId, v.Field, LEFT(v.OldV, 1000), LEFT(v.NewV, 1000), LEFT(v.Src, 64), LEFT(v.Rsn, 512), LEFT(JSON_VALUE(c.DocJson, '$.si_run_id'), 64)
    FROM @c c JOIN @chg x ON x.CiId = c.CiId JOIN sidata.Ci t ON t.CiId = c.CiId
    CROSS APPLY (VALUES
        (N'si_tier', CONVERT(NVARCHAR(1000), t.Tier), CONVERT(NVARCHAR(1000), CASE WHEN c.Tier BETWEEN 0 AND 255 THEN c.Tier END), CONVERT(NVARCHAR(64), c.TierSetBy), LEFT(c.TierReason, 512)),
        (N'si_tier_set_by', t.TierSetBy, c.TierSetBy, c.TierSetBy, NULL),
        -- #406 every lifecycle transition with its evidence (the CI's si_lifecycle_reason: since when, and why)
        (N'si_lifecycle', t.Lifecycle, c.Lifecycle, N'lifecycle', LEFT(JSON_VALUE(c.DocJson, '$.si_lifecycle_reason'), 512)),
        (N'si_internet_exposed', CONVERT(NVARCHAR(1000), t.InternetExposed), CONVERT(NVARCHAR(1000), c.InternetExposed), JSON_VALUE(c.DocJson, '$.si_field_sources.si_internet_exposed.provider'), NULL),
        (N'si_risk_factors', LEFT(t.RiskFactors, 1000), LEFT(c.RiskFactors, 1000), N'risk-factors', NULL),
        (N'si_cmdb_id', t.CmdbId, c.CmdbId, JSON_VALUE(c.DocJson, '$.si_cmdb_source'), NULL),
        (N'si_cmdb_name', t.CmdbName, c.CmdbName, JSON_VALUE(c.DocJson, '$.si_cmdb_source'), NULL),
        (N'si_cmdb_criticality', t.CmdbCriticality, c.CmdbCriticality, JSON_VALUE(c.DocJson, '$.si_cmdb_source'), NULL),
        (N'si_cmdb_data_sensitivity', JSON_VALUE(t.DocJson, '$.si_cmdb_data_sensitivity'), JSON_VALUE(c.DocJson, '$.si_cmdb_data_sensitivity'), JSON_VALUE(c.DocJson, '$.si_cmdb_source'), NULL),
        (N'si_cmdb_owner', JSON_VALUE(t.DocJson, '$.si_cmdb_owner'), JSON_VALUE(c.DocJson, '$.si_cmdb_owner'), JSON_VALUE(c.DocJson, '$.si_cmdb_source'), NULL),
        (N'si_cmdb_owner_department', JSON_VALUE(t.DocJson, '$.si_cmdb_owner_department'), JSON_VALUE(c.DocJson, '$.si_cmdb_owner_department'), JSON_VALUE(c.DocJson, '$.si_cmdb_source'), NULL),
        (N'si_cmdb_service', JSON_VALUE(t.DocJson, '$.si_cmdb_service'), JSON_VALUE(c.DocJson, '$.si_cmdb_service'), JSON_VALUE(c.DocJson, '$.si_cmdb_source'), NULL),
        (N'si_cmdb_environment', JSON_VALUE(t.DocJson, '$.si_cmdb_environment'), JSON_VALUE(c.DocJson, '$.si_cmdb_environment'), JSON_VALUE(c.DocJson, '$.si_cmdb_source'), NULL),
        -- #495 owner, service ownership and exposure: who owns the CI, which services, what it inherits from them
        (N'si_owner', JSON_VALUE(t.DocJson, '$.si_owner'), JSON_VALUE(c.DocJson, '$.si_owner'), JSON_VALUE(c.DocJson, '$.si_field_sources.si_owner.provider'), NULL),
        (N'si_owner_ci_id', JSON_VALUE(t.DocJson, '$.si_owner_ci_id'), JSON_VALUE(c.DocJson, '$.si_owner_ci_id'), N'ci_build', NULL),
        (N'si_exposure_level', JSON_VALUE(t.DocJson, '$.si_exposure_level'), JSON_VALUE(c.DocJson, '$.si_exposure_level'), JSON_VALUE(c.DocJson, '$.si_field_sources.si_exposure_level.provider'), NULL),
        (N'si_service_keys', JSON_QUERY(t.DocJson, '$.si_service_keys'), JSON_QUERY(c.DocJson, '$.si_service_keys'), N'services', NULL),
        (N'si_service_owner', JSON_VALUE(t.DocJson, '$.si_service_owner'), JSON_VALUE(c.DocJson, '$.si_service_owner'), N'services', NULL),
        (N'si_service_criticality', JSON_VALUE(t.DocJson, '$.si_service_criticality'), JSON_VALUE(c.DocJson, '$.si_service_criticality'), N'services', NULL),
        (N'si_service_data_sensitivity', JSON_VALUE(t.DocJson, '$.si_service_data_sensitivity'), JSON_VALUE(c.DocJson, '$.si_service_data_sensitivity'), N'services', NULL),
        (N'si_service_environment', JSON_VALUE(t.DocJson, '$.si_service_environment'), JSON_VALUE(c.DocJson, '$.si_service_environment'), N'services', NULL)
    ) v(Field, OldV, NewV, Src, Rsn)
    WHERE ISNULL(v.OldV, N'') <> ISNULL(v.NewV, N'');
    -- #495 software: one row per package installed or removed (si_installed_software), on a CI that existed before.
    -- (a CI stored before 3.1.134 can have its one package as a text and not as a list: that text is a package it had)
    INSERT sidata.CiChange (CiId, Field, OldValue, NewValue, Source, Reason, RunId)
    SELECT c.CiId, N'software', LEFT(o.v, 1000), NULL, N'software', N'removed', LEFT(JSON_VALUE(c.DocJson, '$.si_run_id'), 64)
    FROM @c c JOIN @chg x ON x.CiId = c.CiId JOIN sidata.Ci t ON t.CiId = c.CiId
    CROSS APPLY (SELECT DISTINCT j.v FROM (SELECT value COLLATE Latin1_General_BIN2 AS v FROM OPENJSON(t.DocJson, '$.si_installed_software')
        UNION ALL SELECT JSON_VALUE(t.DocJson, '$.si_installed_software') COLLATE Latin1_General_BIN2) j WHERE j.v IS NOT NULL) o
    WHERE NOT EXISTS (SELECT 1 FROM OPENJSON(c.DocJson, '$.si_installed_software') n WHERE n.value = o.v);
    INSERT sidata.CiChange (CiId, Field, OldValue, NewValue, Source, Reason, RunId)
    SELECT c.CiId, N'software', NULL, LEFT(o.v, 1000), N'software', N'installed', LEFT(JSON_VALUE(c.DocJson, '$.si_run_id'), 64)
    FROM @c c JOIN @chg x ON x.CiId = c.CiId JOIN sidata.Ci t ON t.CiId = c.CiId
    CROSS APPLY (SELECT DISTINCT j.value AS v FROM OPENJSON(c.DocJson, '$.si_installed_software') j WHERE j.value IS NOT NULL) o
    WHERE NOT EXISTS (SELECT 1 FROM OPENJSON(t.DocJson, '$.si_installed_software') n WHERE n.value = o.v)
      AND ISNULL(JSON_VALUE(t.DocJson, '$.si_installed_software'), N'') COLLATE Latin1_General_BIN2 <> o.v;
    INSERT sidata.CiChange (CiId, Field, OldValue, NewValue, Source, Reason, RunId)
    SELECT c.CiId, N'ci', NULL, N'created', N'ledger', NULL, LEFT(JSON_VALUE(c.DocJson, '$.si_run_id'), 64)
    FROM @c c JOIN @chg x ON x.CiId = c.CiId WHERE NOT EXISTS (SELECT 1 FROM sidata.Ci t WHERE t.CiId = c.CiId);
    DECLARE @nl TABLE (CiId NVARCHAR(64), Provider NVARCHAR(32), NativeId NVARCHAR(450));
    INSERT @nl SELECT x.CiId, x.Provider, LEFT(x.NativeId, 450) FROM OPENJSON(@l) WITH (CiId NVARCHAR(64), Provider NVARCHAR(32), NativeId NVARCHAR(MAX)) x
    WHERE x.CiId IN (SELECT CiId FROM @chg);
    INSERT sidata.CiChange (CiId, Field, OldValue, NewValue, Source, Reason, RunId)
    SELECT l.CiId, N'link', LEFT(l.Provider + N':' + l.NativeId, 1000), NULL, l.Provider, N'removed', LEFT(JSON_VALUE(c.DocJson, '$.si_run_id'), 64)
    FROM sidata.CiLink l JOIN @c c ON c.CiId = l.CiId
    WHERE l.CiId IN (SELECT CiId FROM @chg) AND NOT EXISTS (SELECT 1 FROM @nl n WHERE n.CiId = l.CiId AND n.Provider = l.Provider AND n.NativeId = l.NativeId);
    INSERT sidata.CiChange (CiId, Field, OldValue, NewValue, Source, Reason, RunId)
    SELECT n.CiId, N'link', NULL, LEFT(n.Provider + N':' + n.NativeId, 1000), n.Provider, N'added', LEFT(JSON_VALUE(c.DocJson, '$.si_run_id'), 64)
    FROM @nl n JOIN @c c ON c.CiId = n.CiId
    WHERE EXISTS (SELECT 1 FROM sidata.Ci t WHERE t.CiId = n.CiId)
      AND NOT EXISTS (SELECT 1 FROM sidata.CiLink l WHERE l.CiId = n.CiId AND l.Provider = n.Provider AND l.NativeId = n.NativeId);
END
MERGE sidata.Ci AS t USING (SELECT c.* FROM @c c JOIN @chg x ON x.CiId = c.CiId) AS s ON t.CiId = s.CiId
WHEN MATCHED THEN UPDATE SET Class = s.Class, Name = s.Name, AssetType = s.AssetType, Tier = CASE WHEN s.Tier BETWEEN 0 AND 255 THEN s.Tier END, TierSetBy = s.TierSetBy,
     TierReason = LEFT(s.TierReason, 512), Lifecycle = s.Lifecycle, InternetExposed = s.InternetExposed, CmdbId = s.CmdbId, CmdbName = s.CmdbName, CmdbCriticality = s.CmdbCriticality,
     CriticalityFactor = s.CriticalityFactor, RiskFactors = LEFT(s.RiskFactors, 1000), LinkCount = s.LinkCount, LastSeen = s.LastSeen, CollectionTime = s.CollectionTime,
     ContentHash = s.Hash, DocJson = s.DocJson, PostRowHash = s.PostHash, UpdatedAt = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (CiId, Class, Name, AssetType, Tier, TierSetBy, TierReason, Lifecycle, InternetExposed, CmdbId, CmdbName, CmdbCriticality, CriticalityFactor,
     RiskFactors, LinkCount, OpenFindings, LastSeen, CollectionTime, ContentHash, DocJson, PostRowHash)
     VALUES (s.CiId, s.Class, s.Name, s.AssetType, CASE WHEN s.Tier BETWEEN 0 AND 255 THEN s.Tier END, s.TierSetBy, LEFT(s.TierReason, 512), s.Lifecycle, s.InternetExposed, s.CmdbId,
     s.CmdbName, s.CmdbCriticality, s.CriticalityFactor, LEFT(s.RiskFactors, 1000), s.LinkCount, 0, s.LastSeen, s.CollectionTime, s.Hash, s.DocJson, s.PostHash);
UPDATE t SET LastSeen = c.LastSeen FROM sidata.Ci t JOIN @c c ON c.CiId = t.CiId
WHERE c.CiId NOT IN (SELECT CiId FROM @chg) AND c.CiId NOT IN (SELECT CiId FROM @miss) AND ISNULL(t.LastSeen, '19000101') <> ISNULL(c.LastSeen, '19000101');
SET @nSeen = @@ROWCOUNT;
-- #534 the posted-content hash of an unchanged CI (a CI written before it existed gets it here; not counted as a write)
UPDATE t SET PostRowHash = c.PostHash FROM sidata.Ci t JOIN @c c ON c.CiId = t.CiId
WHERE c.CiId NOT IN (SELECT CiId FROM @chg) AND c.CiId NOT IN (SELECT CiId FROM @miss) AND c.PostHash IS NOT NULL AND (t.PostRowHash IS NULL OR t.PostRowHash <> c.PostHash);
DELETE l FROM sidata.CiLink AS l WHERE l.CiId IN (SELECT CiId FROM @chg);
INSERT sidata.CiLink (CiId, Provider, RecordType, NativeId, IsPrimary, State, LastSeen)
SELECT x.CiId, x.Provider, x.RecordType, LEFT(x.NativeId, 450), ISNULL(x.IsPrimary, 0), x.State, TRY_CONVERT(DATETIME2(3), x.LastSeen, 127)
FROM OPENJSON(@l) WITH (CiId NVARCHAR(64), Provider NVARCHAR(32), RecordType NVARCHAR(32), NativeId NVARCHAR(MAX), IsPrimary BIT, State NVARCHAR(16), LastSeen NVARCHAR(64)) x
WHERE x.CiId IN (SELECT CiId FROM @chg);
SET @nLinks = @@ROWCOUNT;
UPDATE r SET CiId = x.CiId FROM sidata.CiRecord r JOIN OPENJSON(@m) WITH (RecordKey NVARCHAR(450), CiId NVARCHAR(64)) x ON x.RecordKey = r.RecordKey
WHERE ISNULL(r.CiId, N'') <> x.CiId;
SET @nRec = @@ROWCOUNT;
MERGE sidata.CiDaily AS d USING (SELECT CONVERT(date, SYSUTCDATETIME()) AS [Day], t.CiId, t.Tier, t.RiskScore, t.WeightedRiskScore, t.OpenFindings FROM sidata.Ci t
                                 WHERE t.CiId IN (SELECT CiId FROM @c)) AS s
ON d.[Day] = s.[Day] AND d.CiId = s.CiId
WHEN MATCHED AND (ISNULL(d.Tier, 255) <> ISNULL(s.Tier, 255)) THEN UPDATE SET Tier = s.Tier
WHEN NOT MATCHED THEN INSERT ([Day], CiId, Tier, RiskScore, WeightedRiskScore, OpenFindings) VALUES (s.[Day], s.CiId, s.Tier, s.RiskScore, s.WeightedRiskScore, s.OpenFindings);
SET @nDaily = @@ROWCOUNT;
COMMIT TRANSACTION;
SELECT N'summary' AS Kind, CAST(NULL AS NVARCHAR(64)) AS CiId, CAST(NULL AS VARCHAR(64)) AS PostedHash, (SELECT COUNT(*) FROM @c) AS Cis, (SELECT COUNT(*) FROM @chg) AS Changed, @nSeen AS LastSeenOnly,
       @nLinks AS Links, @nRec AS Records, @nDaily AS Daily
UNION ALL
SELECT N'posted', t.CiId, CONVERT(VARCHAR(64), t.PostedHash, 2), NULL, NULL, NULL, NULL, NULL, NULL FROM sidata.Ci t WHERE t.CiId IN (SELECT CiId FROM @c) AND t.CiId NOT IN (SELECT CiId FROM @miss)
UNION ALL
SELECT N'resend', x.CiId, NULL, NULL, NULL, NULL, NULL, NULL, NULL FROM @miss x;
'@
}

function Get-SICiMarkPostedSql {
    <# The CIs posted to SI_CI_CL: their posted hash and time (@p = [{ CiId; Hash }]). #>
    @'
SET NOCOUNT ON;
UPDATE t SET PostedHash = CONVERT(VARBINARY(32), x.Hash, 2), PostedAt = SYSUTCDATETIME()
FROM sidata.Ci t JOIN OPENJSON(@p) WITH (CiId NVARCHAR(64), Hash VARCHAR(64)) x ON x.CiId = t.CiId;
SELECT @@ROWCOUNT;
'@
}

function Get-SICiStateSql {
    <# Read (@set empty) or write (@set = value) one build-state value (@name). #>
    @'
SET NOCOUNT ON;
IF @set IS NOT NULL AND @set <> N''
    MERGE sidata.CiBuildState AS t USING (SELECT @name AS Name, @set AS Value) AS s ON t.Name = s.Name
    WHEN MATCHED THEN UPDATE SET Value = s.Value, UpdatedAt = SYSUTCDATETIME()
    WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (s.Name, s.Value);
SELECT Value FROM sidata.CiBuildState WHERE Name = @name;
'@
}

function Get-SICiPostHeldMark {
    <# PURE. What is stored as the posted hash of a row that was sent while Azure may not have stored its new column yet: its hash
       without the last byte. So it is not the row's hash (it goes once more), and it still says WHICH content was sent. #>
    param([Parameter(Mandatory)][string]$Hash)
    $Hash.Substring(0, $Hash.Length - 2)
}

function Select-SICiPostRows {
    <#
        PURE. Which CIs of a batch go to SI_CI_CL: every one when -Full, else only those whose posted-content hash differs
        from the one stored (never posted = differs). -Hold (Get-SICiPostHold): what was sent with the new column a short while
        ago (Get-SICiPostHeldMark) waits until that is over, unless its content changed. Returns the post items to send.
    #>
    param([AllowEmptyCollection()][object[]]$Post = @(), [hashtable]$PostedHash = @{}, [switch]$Full, [switch]$Hold)
    foreach ($p in $Post) {
        if ($null -eq $p) { continue }
        if ($Full) { $p; continue }
        $h = $PostedHash[[string]$p.CiId]
        if ($Hold -and $h -and [string]$h -eq (Get-SICiPostHeldMark -Hash ([string]$p.Hash))) { continue }
        if (-not $h -or ([string]$h).ToUpperInvariant() -ne ([string]$p.Hash).ToUpperInvariant()) { $p }
    }
}

$script:SICiPostKeepWhole = @('si_ci_id', 'si_class', 'si_asset_name', 'si_tier', 'si_tier_set_by', 'si_row_kind', 'si_collection_time',
    'si_last_seen', 'si_content_hash', 'si_cmdb_id', 'si_cmdb_name', 'si_identity_origin', 'si_collection_complete', 'si_truncated')

function Measure-SICiPostRowBytes {
    <# PURE. The bytes one SI_CI_CL row takes in a Log Ingestion post: its JSON, gzip-compressed when -Compressed (as the
       post measures it). #>
    param([Parameter(Mandatory)]$Row, [bool]$Compressed = $false)
    $b = [System.Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Row -Compress -Depth 100))
    if (-not $Compressed) { return [long]$b.Length }
    $ms = New-Object System.IO.MemoryStream
    try {
        $gz = New-Object System.IO.Compression.GZipStream($ms, [System.IO.Compression.CompressionMode]::Compress, $true)
        try { $gz.Write($b, 0, $b.Length) } finally { $gz.Dispose() }
        return [long]$ms.Length
    } finally { $ms.Dispose() }
}

function Limit-SICiPostRowSize {
    <#
        PURE. One SI_CI_CL row made to fit ONE Log Ingestion post (-MaxBytes, the API's limit, at the post's fill level).
        A row that fits is returned as it is. A row that does not (a CI with tens of thousands of linked objects or risk
        factors -- support 2026-10-18: one CI of 2,001,077 bytes failed its whole batch on every build) is cut where it
        is largest, measured again after every cut: the largest list keeps its first half, the largest text its first
        half, until the row fits. The CI's identity, class, name, tier, keys and row bookkeeping ($script:SICiPostKeepWhole)
        are never cut. si_truncated names each field cut and how much of it was kept. The SQL copy of the CI is not
        touched -- it keeps the whole CI. Returns @{ Row; Trimmed; Fits; OriginalBytes; Bytes; Fields }.
    #>
    param([Parameter(Mandatory)]$Row, [long]$MaxBytes = 1MB, [double]$Fill = 0.95, [bool]$Compressed = $false)
    $budget = [long][Math]::Floor($MaxBytes * $Fill) - 2
    # uncompressed first (cheap); gzip only for a row whose plain JSON is over the limit while the post compresses
    $orig = Measure-SICiPostRowBytes -Row $Row -Compressed $false
    if ($orig -gt $budget -and $Compressed) { $orig = Measure-SICiPostRowBytes -Row $Row -Compressed $true }
    if ($orig -le $budget) { return [pscustomobject]@{ Row = $Row; Trimmed = $false; Fits = $true; OriginalBytes = $orig; Bytes = $orig; Fields = @() } }
    $r = [ordered]@{}
    if ($Row -is [System.Collections.IDictionary]) { foreach ($k in @($Row.Keys)) { $r[[string]$k] = $Row[$k] } }
    else { foreach ($p in $Row.PSObject.Properties) { $r[$p.Name] = $p.Value } }
    $origLen = @{}; $kind = @{}
    $size = $orig
    while ($size -gt $budget) {
        $best = $null; $bestLen = -1L
        foreach ($k in @($r.Keys)) {
            if ($script:SICiPostKeepWhole -contains $k) { continue }
            $v = $r[$k]; if ($null -eq $v) { continue }
            $isList = ($v -is [System.Collections.IList] -and -not ($v -is [string]))
            if ($isList -and $v.Count -eq 0) { continue }
            if ($v -is [string] -and $v.Length -le 64) { continue }
            if (-not $isList -and -not ($v -is [string]) -and ($v -is [ValueType])) { continue }
            $len = [long]([System.Text.Encoding]::UTF8.GetByteCount((ConvertTo-Json -InputObject $v -Compress -Depth 100)))
            if ($len -gt $bestLen) { $best = $k; $bestLen = $len }
        }
        if ($null -eq $best) { break }
        $v = $r[$best]
        if ($v -is [System.Collections.IList] -and -not ($v -is [string])) {
            if (-not $origLen.ContainsKey($best)) { $origLen[$best] = $v.Count; $kind[$best] = 'items' }
            $n = [int][Math]::Floor($v.Count / 2)
            if ($n -gt 0) { $cut = New-Object object[] $n; for ($i = 0; $i -lt $n; $i++) { $cut[$i] = $v[$i] }; $r[$best] = $cut }
            else { $r[$best] = $null }
        } elseif ($v -is [string]) {
            if (-not $origLen.ContainsKey($best)) { $origLen[$best] = $v.Length; $kind[$best] = 'characters' }
            $r[$best] = $v.Substring(0, [int][Math]::Floor($v.Length / 2))
        } else {
            if (-not $origLen.ContainsKey($best)) { $origLen[$best] = 0; $kind[$best] = 'removed' }
            $r[$best] = $null
        }
        $size = Measure-SICiPostRowBytes -Row ([pscustomobject]$r) -Compressed $Compressed
    }
    $fields = @(foreach ($k in @($origLen.Keys | Sort-Object)) {
        $now = $r[$k]
        $kept = if ($null -eq $now) { 0 } elseif ($kind[$k] -eq 'items') { @($now).Count } elseif ($kind[$k] -eq 'characters') { ([string]$now).Length } else { 0 }
        if ($kind[$k] -eq 'removed') { '{0} (left out)' -f $k } else { '{0} ({1} of {2} {3} kept)' -f $k, $kept, $origLen[$k], $kind[$k] }
    })
    $r['si_truncated'] = ('cut to fit the {0}-byte limit of one Log Analytics post ({1} bytes before): {2}' -f $MaxBytes, $orig, ($fields -join '; '))
    $final = Measure-SICiPostRowBytes -Row ([pscustomobject]$r) -Compressed $Compressed
    [pscustomobject]@{ Row = [pscustomobject]$r; Trimmed = $true; Fits = ($final -le $budget + 2); OriginalBytes = $orig; Bytes = $final; Fields = $fields }
}

function Test-SICiFullPostDue {
    <# PURE. A full SI_CI_CL snapshot is due when none was ever posted or the last one is older than -Days. #>
    param([AllowNull()]$Last, [datetime]$Now = [datetime]::UtcNow, [int]$Days = 7)
    if ($null -eq $Last -or "$Last" -eq '') { return $true }
    $t = ConvertTo-SIUtcOrNull $Last
    if ($null -eq $t) { return $true }
    return (($Now - $t).TotalDays -ge $Days)
}

# =====================================================================================================================
# #534 THE INCREMENTAL CI BUILD -- only the groups whose input changed are read and built; a FULL RECONCILE rebuilds
# every group weekly (SI_CiBuild_FullReconcileDays), at once when what the build is made of changes (its fingerprint),
# after a build that failed or was partial, and when forced. Owner 2026-10-10: "can we improve the speed of ci corelation
# by validating on hash values or similar ... and then a weekly full reconsile process".
#
#   A GROUP IS DIRTY when one of its records
#     * is new, changed (its content hash differs from BuiltHash, the hash it had when its group was last built) or moved
#       group, or a record LEFT the group (moved to another group, or gone from the lookback);
#     * changed its link state (active / not seen / frozen -- its feed's newest collection moved past it);
#     * crossed a time threshold since its last build: its time signature (which of the build's day thresholds its dates
#       are within -- field freshness, the trust list's evidence age, every date condition of the rules and the model --
#       and its place in its group by last seen) differs from BuiltTimeSig. Computed in SQL from the stored dates, so time
#       never needs a rebuild of everything;
#   or when one of its identifiers' identity-ledger anchors (or the CI id they point at) changed since the last build,
#   a manual override of its CI was set, removed or expired since the last build, or its CI's newest full row did not
#   reach SI_CI_CL (PostRowHash <> PostedHash).
#   The finding lifecycle (SI-DataCiLifecycle.ps1) is reconciled per data-sync run from Risk Analysis's findings and the
#   CI's stored lifecycle -- independent of the CI build -- so open findings never make a group dirty.
#
#   RULE 4: a group that is not rebuilt keeps its CI exactly (only its collection time moves, and today's trend row is
#   written); nothing is resolved, retired or closed because it was skipped.
# =====================================================================================================================

function Get-SICiTimeThresholds {
    <#
        PURE. Every day threshold a CI's content can cross with time alone, as @{ Field; Seconds } -- Field '' = the record's
        last seen in its source (si_source_last_seen), else a date field of the record:
          * field freshness: every catalog staleDays (default 30) -- a candidate is fresh while its source saw it within them
          * the trust list's maxAgeDays -- a rule's evidence older than it is not admissible
          * every date condition (older_than_days / newer_than_days) of the rules and the model's templates, on its field
          * si_days_inactive compared with a number -> si_last_seen at that number of days and the day after (it is floored)
        Sorted by field, then seconds (ordinal) -- the order the time signature is computed in. Part of the build fingerprint.
    #>
    param($Model, [AllowEmptyCollection()][object[]]$Rules = @(),
          # #406 the lifecycle settings (Get-SICiLifecycleSettings): the seen windows and every category's grace period are day
          # thresholds on the source's last seen -- a CI crossing one (active -> not seen -> retired) is rebuilt; not given =
          # the settings in force
          $Lifecycle)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $out = New-Object System.Collections.Generic.List[object]
    $add = {
        param($Field, $Days)
        $d = ConvertTo-SINumberOrNull $Days
        if ($null -eq $d -or $d -lt 0) { return }
        $f = ([string]$Field).Trim().ToLowerInvariant()
        if ($f -eq 'si_source_last_seen') { $f = '' }
        if ($f -and $f -notmatch '^[a-z0-9_]{1,64}$') { return }
        $s = [long][Math]::Min([double]2000000000, [Math]::Round([double]$d * 86400))   # (doubles: a day count of a large setting never overflows)
        if ($seen.Add(('{0}|{1}' -f $f, $s))) { $out.Add([pscustomobject]@{ Field = $f; Seconds = $s }) }
    }
    & $add '' 30
    if ($null -eq $Lifecycle) { $Lifecycle = Get-SICiLifecycleSettings }
    foreach ($ld in @(Get-SICiSeenThresholdDays -Settings $Lifecycle)) { & $add '' $ld }
    if ($Model) {
        foreach ($f in @($Model['field-catalog'].fields)) {
            if ($null -eq $f -or $null -eq $f.resolution) { continue }
            $sd = Get-SIItemValue $f.resolution 'staleDays'
            if ($null -ne $sd) { & $add '' $sd }
        }
        foreach ($e in @(Get-SIItemValue $Model['trust'] 'order')) { if ($null -ne $e -and $null -ne (Get-SIItemValue $e 'maxAgeDays')) { & $add '' (Get-SIItemValue $e 'maxAgeDays') } }
    }
    # every leaf condition { field; op; value } in the rules and the model's rule-bearing templates
    $stack = New-Object System.Collections.Generic.Stack[object]
    foreach ($r in @($Rules)) { if ($null -ne $r) { $stack.Push(@($r, 0)) } }
    if ($Model) { foreach ($n in 'risk-factors', 'criticality-mapping', 'coverage-checks', 'trust') { if ($null -ne $Model[$n]) { $stack.Push(@($Model[$n], 0)) } } }
    # an object reached twice (a shared reference) is walked once
    $refEq = 'System.Collections.Generic.ReferenceEqualityComparer' -as [type]
    $visited = $null; if ($refEq) { $visited = New-Object 'System.Collections.Generic.HashSet[object]' ($refEq::Instance) }
    while ($stack.Count -gt 0) {
        $top = $stack.Pop(); $node = $top[0]; $depth = [int]$top[1]
        if ($null -eq $node -or $depth -gt 40) { continue }
        if ($node -is [string] -or $node -is [ValueType]) { continue }
        if ($null -ne $visited -and -not $visited.Add($node)) { continue }
        $isMap = ($node -is [System.Collections.IDictionary]) -or ($node -is [System.Management.Automation.PSCustomObject])
        if ($isMap) {
            $op = [string](Get-SIItemValue $node 'op'); $field = [string](Get-SIItemValue $node 'field')
            if ($op -and $field) {
                if ($op -in 'older_than_days', 'newer_than_days') { & $add $field (Get-SIItemValue $node 'value') }
                elseif ($field -eq 'si_days_inactive' -and $op -in 'gt', 'gte', 'lt', 'lte', 'eq', 'ne') {
                    $v = ConvertTo-SINumberOrNull (Get-SIItemValue $node 'value')
                    if ($null -ne $v) { & $add 'si_last_seen' $v; & $add 'si_last_seen' ($v + 1) }
                }
            }
            $vals = if ($node -is [System.Collections.IDictionary]) { @($node.Values) } else { @($node.PSObject.Properties | ForEach-Object { $_.Value }) }
            foreach ($v in $vals) { if ($null -ne $v -and -not ($v -is [string]) -and -not ($v -is [ValueType])) { $stack.Push(@($v, ($depth + 1))) } }
        } elseif ($node -is [System.Collections.IEnumerable]) {
            foreach ($v in $node) { if ($null -ne $v -and -not ($v -is [string]) -and -not ($v -is [ValueType])) { $stack.Push(@($v, ($depth + 1))) } }
        }
    }
    $arr = $out.ToArray()
    if ($arr.Count -eq 0) { return @() }
    [string[]]$keys = @($arr | ForEach-Object { '{0}|{1:D12}' -f $_.Field, $_.Seconds }); [int[]]$ix = @(0..($arr.Count - 1))
    [Array]::Sort($keys, $ix, [StringComparer]::Ordinal)
    @(foreach ($i in $ix) { $arr[$i] })
}

function Get-SICiThresholdSql {
    <#
        PURE. The SQL pieces the day thresholds need (Get-SICiTimeThresholds): Fields (the record date fields read from the
        record's JSON, [a-z0-9_] only), Apply (the OPENJSON over r.DocJson that reads them, '' when none) and per threshold
        its source expression and seconds. -SeenOnly: only the thresholds on the source's last seen (a column -- no JSON).
    #>
    param([AllowEmptyCollection()][object[]]$Thresholds = @(), [switch]$SeenOnly)
    $fields = New-Object System.Collections.Generic.List[string]
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($t in @($Thresholds)) {
        if ($null -eq $t) { continue }
        $f = [string]$t.Field; $s = [long]$t.Seconds
        if ($SeenOnly -and $f) { continue }
        if ($f -and $f -notmatch '^[a-z0-9_]{1,64}$') { continue }
        if ($f -and $f -ne 'si_collection_time' -and -not $fields.Contains($f)) { $fields.Add($f) }
        $src = if (-not $f) { 'r.SourceLastSeen' } elseif ($f -eq 'si_collection_time') { 'r.CollectionTime' } else { ("CAST(SWITCHOFFSET(TRY_CONVERT(DATETIMEOFFSET(7), j.f{0}), '+00:00') AS DATETIME2(3))" -f $fields.IndexOf($f)) }
        $items.Add([pscustomobject]@{ Src = $src; Seconds = $s })
    }
    $apply = ''
    if ($fields.Count -gt 0) {
        $cols = @(for ($i = 0; $i -lt $fields.Count; $i++) { "f$i NVARCHAR(64) '$.""$($fields[$i])""'" })
        $apply = "OUTER APPLY OPENJSON(CASE WHEN ISJSON(r.DocJson) = 1 THEN r.DocJson END) WITH (" + ($cols -join ', ') + ") j"
    }
    [pscustomobject]@{ Fields = $fields.ToArray(); Apply = $apply; Items = $items.ToArray() }
}

function Get-SICiDirtySql {
    <#
        #534 ONE statement, after the grouping: computes every current record's inputs from its COLUMNS only (content hash,
        link state, last-seen signature -> CiGroupMember.Cur*; no record JSON is read), marks the DIRTY groups
        (CiGroupMember.Dirty) and answers why and where.
        TIME: a record is due when its NextDueAt (the earliest moment one of its day thresholds flips, stored when its group
        was built -- Get-SICiMarkBuiltSql) has passed, or its last-seen signature (which of the last-seen thresholds its
        source's last seen is within, and its place in its group by last seen) changed since that build. The date fields in
        the record's JSON change only with its content (its hash) or with time (NextDueAt): no per-run scan of every record.
        @nowText = the build's time (ISO), @sinceText = the last build's start (ISO; empty = none), @lk = the identity-ledger
        anchors changed since then ([{ t; v }]), @lc = the CI ids they point at ([ "id" ]), @ck = the owning CMDB's lookup
        keys and their content hashes NOW ([{ k; h }], Get-SICiCmdbKeyHashes) and @ckOn = '1' to compare them with the last
        build's (sidata.CiCmdbKey). -Thresholds: Get-SICiTimeThresholds.
        Answers a 'summary' row (Groups, DirtyGroups and the reasons: records New / Changed / Moved / Gone / State /
        TimeDue, groups Ledger / Overrides / PostPending / Cmdb / IdentityRefs / NotRebuilt) and one 'batch' row per batch.
        @carry = '1': this build CARRIES ON a rebuild of every CI that was stopped (Test-SICiCarryOn). A group with a record
        that build did not finish -- its BuiltAt is older than that build's start (@sinceText), or it has none -- is dirty;
        every other group is as that build left it (or as this statement finds it changed since, by the rules above).
        -CmdbStaged (#639): the CMDB keys and hashes NOW are read from sidata.CiBuildStage (Kind 'ck', staged in chunks by
        Write-SICiStageRows) instead of @ck -- never one parameter holding every key of a tenant-sized CMDB.
    #>
    param([int]$LookbackDays = 30, [AllowEmptyCollection()][object[]]$Thresholds = @(), [switch]$CmdbStaged)
    if ($CmdbStaged) {
        $ckNowSql = '    -- #639 the keys and hashes NOW, staged in chunks (sidata.CiBuildStage) -- compared in SQL'
        $ckSource = "(SELECT K, H FROM sidata.CiBuildStage WHERE Kind = N'ck')"
    } else {
        $ckNowSql = @'
    DECLARE @ckNow TABLE (K NVARCHAR(450) NOT NULL PRIMARY KEY, H VARCHAR(64) NULL);
    INSERT @ckNow SELECT LEFT(x.k, 450), MAX(LEFT(x.h, 64)) FROM OPENJSON(@ck) WITH (k NVARCHAR(450), h VARCHAR(64)) x WHERE x.k IS NOT NULL GROUP BY LEFT(x.k, 450);
'@
        $ckSource = '@ckNow'
    }
    $ts = Get-SICiThresholdSql -Thresholds $Thresholds -SeenOnly
    $bits = @(foreach ($i in $ts.Items) { "CASE WHEN {0} IS NULL THEN 'x' WHEN DATEADD(second, {1}, {0}) >= @now THEN '1' ELSE '0' END" -f $i.Src, $i.Seconds })
    $sig = if ($bits.Count -gt 0) { '(' + ($bits -join ' + ') + ')' } else { "''" }
    @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @now DATETIME2(3) = ISNULL(TRY_CONVERT(DATETIME2(3), NULLIF(@nowText, N''), 127), SYSUTCDATETIME());
DECLARE @since DATETIME2(3) = TRY_CONVERT(DATETIME2(3), NULLIF(@sinceText, N''), 127);
DECLARE @lb DATETIME2(3) = DATEADD(day, -$LookbackDays, SYSUTCDATETIME());
-- 1. what every current record is NOW, from its columns: its content hash, its link state against its feed's newest
--    collection (as Get-SIRecordLinkState decides it), its last-seen signature
WITH f AS (SELECT Provider, ISNULL(RecordType, N'') AS RecordType, MAX(CollectionTime) AS Latest FROM sidata.CiRecord
           WHERE CollectionTime >= @lb GROUP BY Provider, ISNULL(RecordType, N'')),
     fl AS (SELECT f.Provider, f.RecordType, f.Latest, MIN(CAST(ISNULL(r.Complete, 1) AS INT)) AS Complete
            FROM f JOIN sidata.CiRecord r ON r.Provider = f.Provider AND ISNULL(r.RecordType, N'') = f.RecordType AND r.CollectionTime = f.Latest
            GROUP BY f.Provider, f.RecordType, f.Latest),
     cur AS (SELECT m.RecordKey, r.ContentHash AS H,
                    CASE WHEN fl.Latest IS NULL OR r.CollectionTime >= fl.Latest THEN 'a' WHEN fl.Complete = 1 THEN 'n' ELSE 'f' END AS St,
                    HASHBYTES('SHA2_256', CAST($sig + '|' + CAST(DENSE_RANK() OVER (PARTITION BY m.GroupKey COLLATE Latin1_General_BIN2 ORDER BY r.SourceLastSeen DESC) AS VARCHAR(12)) AS VARCHAR(4000))) AS Sig
             FROM sidata.CiGroupMember m JOIN sidata.CiRecord r ON r.RecordKey = m.RecordKey
             LEFT JOIN fl ON fl.Provider = r.Provider AND fl.RecordType = ISNULL(r.RecordType, N''))
UPDATE m SET CurHash = cur.H, CurState = cur.St, CurTimeSig = cur.Sig, Dirty = 0
FROM sidata.CiGroupMember m JOIN cur ON cur.RecordKey = m.RecordKey;
-- 2. why a record makes its group dirty (counted per record, for the run log)
DECLARE @nNew INT, @nChanged INT, @nMoved INT, @nState INT, @nTime INT, @nGone INT, @nLedger INT = 0, @nOverride INT = 0, @nPost INT = 0, @nCmdb INT = 0;
SELECT @nNew = ISNULL(SUM(CASE WHEN r.BuiltGroupKey IS NULL THEN 1 ELSE 0 END), 0),
       @nChanged = ISNULL(SUM(CASE WHEN r.BuiltGroupKey IS NOT NULL AND (r.BuiltHash IS NULL OR m.CurHash IS NULL OR r.BuiltHash <> m.CurHash) THEN 1 ELSE 0 END), 0),
       @nMoved = ISNULL(SUM(CASE WHEN r.BuiltGroupKey IS NOT NULL AND r.BuiltGroupKey COLLATE Latin1_General_BIN2 <> m.GroupKey COLLATE Latin1_General_BIN2 THEN 1 ELSE 0 END), 0),
       @nState = ISNULL(SUM(CASE WHEN r.BuiltGroupKey IS NOT NULL AND ISNULL(r.BuiltState, '') <> ISNULL(m.CurState, '') THEN 1 ELSE 0 END), 0),
       @nTime = ISNULL(SUM(CASE WHEN r.BuiltGroupKey IS NOT NULL AND (r.NextDueAt <= @now OR r.BuiltTimeSig IS NULL OR m.CurTimeSig IS NULL OR r.BuiltTimeSig <> m.CurTimeSig) THEN 1 ELSE 0 END), 0)
FROM sidata.CiGroupMember m JOIN sidata.CiRecord r ON r.RecordKey = m.RecordKey;
SET @nGone = (SELECT COUNT(*) FROM sidata.CiRecord r WHERE r.BuiltGroupKey IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sidata.CiGroupMember m WHERE m.RecordKey = r.RecordKey));
DECLARE @g TABLE (GroupKey NVARCHAR(450) COLLATE Latin1_General_BIN2 NOT NULL PRIMARY KEY);
INSERT @g SELECT DISTINCT m.GroupKey COLLATE Latin1_General_BIN2 FROM sidata.CiGroupMember m JOIN sidata.CiRecord r ON r.RecordKey = m.RecordKey
WHERE r.BuiltGroupKey IS NULL OR r.BuiltHash IS NULL OR m.CurHash IS NULL OR r.BuiltHash <> m.CurHash
   OR r.BuiltGroupKey COLLATE Latin1_General_BIN2 <> m.GroupKey COLLATE Latin1_General_BIN2
   OR ISNULL(r.BuiltState, '') <> ISNULL(m.CurState, '')
   OR r.NextDueAt <= @now
   OR r.BuiltTimeSig IS NULL OR m.CurTimeSig IS NULL OR r.BuiltTimeSig <> m.CurTimeSig;
-- a group a record LEFT (to another group, or out of the lookback): the records that stay in it are dirty too
DECLARE @left TABLE (GroupKey NVARCHAR(450) COLLATE Latin1_General_BIN2 NOT NULL PRIMARY KEY);
INSERT @left SELECT DISTINCT r.BuiltGroupKey COLLATE Latin1_General_BIN2 FROM sidata.CiRecord r LEFT JOIN sidata.CiGroupMember m ON m.RecordKey = r.RecordKey
WHERE r.BuiltGroupKey IS NOT NULL AND (m.RecordKey IS NULL OR r.BuiltGroupKey COLLATE Latin1_General_BIN2 <> m.GroupKey COLLATE Latin1_General_BIN2);
INSERT @g SELECT DISTINCT m.GroupKey COLLATE Latin1_General_BIN2 FROM sidata.CiGroupMember m JOIN sidata.CiRecord r ON r.RecordKey = m.RecordKey
JOIN @left l ON l.GroupKey = r.BuiltGroupKey COLLATE Latin1_General_BIN2
WHERE NOT EXISTS (SELECT 1 FROM @g x WHERE x.GroupKey = m.GroupKey COLLATE Latin1_General_BIN2);
-- 3. the identity ledger: anchors changed since the last build, and the CI ids they point at
IF @lk IS NOT NULL AND @lk <> N'' AND @lk <> N'[]'
BEGIN
    INSERT @g SELECT DISTINCT m.GroupKey COLLATE Latin1_General_BIN2 FROM sidata.CiGroupMember m
    JOIN sidata.RecordIdentifier ri ON ri.RecordKey = m.RecordKey
    JOIN (SELECT DISTINCT LEFT(x.t, 40) AS t, LEFT(x.v, 400) AS v FROM OPENJSON(@lk) WITH (t NVARCHAR(64), v NVARCHAR(450)) x WHERE x.t IS NOT NULL AND x.v IS NOT NULL) k
      ON k.t = ri.IdType AND ri.IdValue = (CASE WHEN LEN(k.v) > 128 THEN N'sha256:' + LOWER(CONVERT(NVARCHAR(64), HASHBYTES('SHA2_256', CAST(LOWER(LTRIM(RTRIM(k.v))) AS NVARCHAR(4000))), 2)) ELSE LOWER(LTRIM(RTRIM(k.v))) END)
    WHERE NOT EXISTS (SELECT 1 FROM @g x WHERE x.GroupKey = m.GroupKey COLLATE Latin1_General_BIN2);
    SET @nLedger = @nLedger + @@ROWCOUNT;
END
IF @lc IS NOT NULL AND @lc <> N'' AND @lc <> N'[]'
BEGIN
    INSERT @g SELECT DISTINCT m.GroupKey COLLATE Latin1_General_BIN2 FROM sidata.CiGroupMember m JOIN sidata.CiRecord r ON r.RecordKey = m.RecordKey
    JOIN (SELECT DISTINCT LEFT(x.value, 64) AS CiId FROM OPENJSON(@lc) x WHERE x.value IS NOT NULL) c ON c.CiId = r.CiId
    WHERE NOT EXISTS (SELECT 1 FROM @g x WHERE x.GroupKey = m.GroupKey COLLATE Latin1_General_BIN2);
    SET @nLedger = @nLedger + @@ROWCOUNT;
END
-- 4. manual overrides set, removed or expired since the last build (a database without the table has none)
DECLARE @oc TABLE (CiId NVARCHAR(64));
IF @since IS NOT NULL AND OBJECT_ID('sidata.CiOverride') IS NOT NULL
    INSERT @oc EXEC sp_executesql N'SELECT DISTINCT CiId FROM sidata.CiOverride WHERE SetAt >= @s OR RemovedAt >= @s OR (ExpiresAt > @s AND ExpiresAt <= @n)',
        N'@s DATETIME2(3), @n DATETIME2(3)', @s = @since, @n = @now;
-- 4b. per-server software exceptions set or removed since the last build (#1219; a database without the table has none)
IF @since IS NOT NULL AND OBJECT_ID('sidata.CiSoftwareException') IS NOT NULL
    INSERT @oc EXEC sp_executesql N'SELECT DISTINCT CiId FROM sidata.CiSoftwareException WHERE SetAt >= @s OR RemovedAt >= @s',
        N'@s DATETIME2(3)', @s = @since;
INSERT @g SELECT DISTINCT m.GroupKey COLLATE Latin1_General_BIN2 FROM sidata.CiGroupMember m JOIN sidata.CiRecord r ON r.RecordKey = m.RecordKey
JOIN @oc o ON o.CiId = r.CiId
WHERE NOT EXISTS (SELECT 1 FROM @g x WHERE x.GroupKey = m.GroupKey COLLATE Latin1_General_BIN2);
SET @nOverride = @@ROWCOUNT;
-- 5. a CI whose newest full row did not reach SI_CI_CL
INSERT @g SELECT DISTINCT m.GroupKey COLLATE Latin1_General_BIN2 FROM sidata.CiGroupMember m JOIN sidata.CiRecord r ON r.RecordKey = m.RecordKey
JOIN sidata.Ci c ON c.CiId = r.CiId
WHERE c.PostRowHash IS NOT NULL AND (c.PostedHash IS NULL OR c.PostedHash <> c.PostRowHash)
  AND NOT EXISTS (SELECT 1 FROM @g x WHERE x.GroupKey = m.GroupKey COLLATE Latin1_General_BIN2);
SET @nPost = @@ROWCOUNT;
-- 6. the owning CMDB: a lookup key (a service id, an Azure resource id, an Entra object id, an FQDN) whose CMDB item is new,
--    changed (in the fields that reach a CI) or gone since the last build dirties ONLY the groups whose CI looked it up
--    (sidata.CiCmdbUse, written when the group was built)
IF @ckOn = N'1'
BEGIN
$ckNowSql
    DECLARE @ckChanged TABLE (K NVARCHAR(450) NOT NULL PRIMARY KEY);
    INSERT @ckChanged SELECT ISNULL(c.K, s.RefKey) FROM $ckSource c FULL OUTER JOIN sidata.CiCmdbKey s ON s.RefKey = c.K
    WHERE c.K IS NULL OR s.RefKey IS NULL OR ISNULL(s.Hash, '') <> ISNULL(c.H, '');
    INSERT @g SELECT DISTINCT m.GroupKey COLLATE Latin1_General_BIN2 FROM sidata.CiCmdbUse f JOIN @ckChanged k ON k.K = f.RefKey
    JOIN sidata.CiGroupMember m ON m.RecordKey = f.RecordKey
    WHERE NOT EXISTS (SELECT 1 FROM @g x WHERE x.GroupKey = m.GroupKey COLLATE Latin1_General_BIN2);
    SET @nCmdb = @@ROWCOUNT;
END
-- 6b. a rebuild of every CI that was stopped carries on (@carry = '1'): a group with a record the stopped build did not
--     finish (not built since that build started, or never) is built now. Before step 7, so a device that names an
--     identity still to be rebuilt is built after it.
DECLARE @nCarry INT = 0;
IF @carry = N'1' AND @since IS NOT NULL
BEGIN
    INSERT @g SELECT DISTINCT m.GroupKey COLLATE Latin1_General_BIN2 FROM sidata.CiGroupMember m JOIN sidata.CiRecord r ON r.RecordKey = m.RecordKey
    WHERE (r.BuiltAt IS NULL OR r.BuiltAt < @since)
      AND NOT EXISTS (SELECT 1 FROM @g x WHERE x.GroupKey = m.GroupKey COLLATE Latin1_General_BIN2);
    SET @nCarry = @@ROWCOUNT;
END
-- 7. identities before devices: a device / resource whose owner or user (sidata.CiIdentityRef, written when its group was
--    built) is an identity of a DIRTY identity group, or of an identity record gone from the look-back, is dirty too -- an
--    identity that arrives or changes after its device re-links the device in the same run
DECLARE @nIdentity INT = 0;
DECLARE @ik TABLE (K NVARCHAR(400) NOT NULL PRIMARY KEY);
DECLARE @ir TABLE (RecordKey NVARCHAR(450) NOT NULL PRIMARY KEY);
INSERT @ir SELECT r.RecordKey FROM sidata.CiRecord r JOIN sidata.CiGroupMember m ON m.RecordKey = r.RecordKey JOIN @g g ON g.GroupKey = m.GroupKey COLLATE Latin1_General_BIN2
WHERE r.Class = N'identity'
UNION
SELECT r.RecordKey FROM sidata.CiRecord r WHERE r.Class = N'identity' AND r.BuiltGroupKey IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sidata.CiGroupMember m WHERE m.RecordKey = r.RecordKey);
INSERT @ik SELECT DISTINCT LEFT(LOWER(x.K), 400) FROM (
    SELECT ri.IdValue AS K FROM sidata.RecordIdentifier ri JOIN @ir i ON i.RecordKey = ri.RecordKey WHERE ri.IdType IN (N'AadObjectId', N'SecurityIdentifier')
    UNION ALL
    SELECT JSON_VALUE(r.DocJson, '$.si_upn') FROM sidata.CiRecord r JOIN @ir i ON i.RecordKey = r.RecordKey WHERE ISJSON(r.DocJson) = 1
) x WHERE x.K IS NOT NULL AND x.K <> N'';
IF EXISTS (SELECT 1 FROM @ik)
BEGIN
    INSERT @g SELECT DISTINCT m.GroupKey COLLATE Latin1_General_BIN2 FROM sidata.CiIdentityRef f JOIN @ik k ON k.K = f.RefValue
    JOIN sidata.CiGroupMember m ON m.RecordKey = f.RecordKey
    WHERE NOT EXISTS (SELECT 1 FROM @g x WHERE x.GroupKey = m.GroupKey COLLATE Latin1_General_BIN2);
    SET @nIdentity = @@ROWCOUNT;
END
UPDATE m SET Dirty = 1 FROM sidata.CiGroupMember m JOIN @g g ON g.GroupKey = m.GroupKey COLLATE Latin1_General_BIN2;
SELECT N'summary' AS Kind, CAST(NULL AS INT) AS BatchNo, (SELECT COUNT(DISTINCT GroupKey COLLATE Latin1_General_BIN2) FROM sidata.CiGroupMember) AS Groups,
       (SELECT COUNT(*) FROM @g) AS DirtyGroups, @nNew AS New, @nChanged AS Changed, @nMoved AS Moved, @nGone AS Gone, @nState AS State, @nTime AS TimeDue,
       @nLedger AS Ledger, @nOverride AS Overrides, @nPost AS PostPending, @nIdentity AS IdentityRefs, @nCmdb AS Cmdb, @nCarry AS NotRebuilt
UNION ALL
SELECT N'batch', m.BatchNo, COUNT(DISTINCT m.GroupKey COLLATE Latin1_General_BIN2), COUNT(DISTINCT CASE WHEN m.Dirty = 1 THEN m.GroupKey COLLATE Latin1_General_BIN2 END),
       NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
FROM sidata.CiGroupMember m GROUP BY m.BatchNo;
"@
}

function Get-SICiMarkBuiltSql {
    <#
        #534 after a build that finished: what every record of a BUILT group was (BuiltHash / BuiltGroupKey / BuiltState /
        BuiltTimeSig = this build's Cur*) and its NextDueAt -- the earliest moment after this build at which one of its day
        thresholds (-Thresholds, Get-SICiTimeThresholds: its source's last seen and the date fields of its JSON) flips; only
        the records being built are read here. @all = '1' marks every current record (a full build). A record whose group's
        CI was not written (no CiId) stays unmarked -- it is built again. Without -Batch: ONE KEY RANGE of those marks
        (@nowAt, @all, @h, @after, @isFirst, @take; answers Hi, Marked, Ms, Walked) -- Invoke-SICiMarkBuilt runs the ranges,
        then clears the built marks of records gone from the lookback (Get-SICiMarkBuiltClearSql) and answers Marked, Cleared.
        -Batch: the same marks for ONE batch (@b), written when that batch is finished -- a rebuild of every CI that is
        stopped later is carried on from there by the next build (Test-SICiCarryOn). With them, in the same transaction,
        the batch's posted marks (@p = [{ CiId; Hash }], the CIs whose full row reached SI_CI_CL -- else they ride in the
        next batch's write): a kept batch leaves nothing open. Nothing is cleared.
        @h = [ "record key" ] (both forms; '[]' = none): the records of the CIs the rules' time limit stopped in this build
        (SI-CiBuildRun.ps1, Get-SICiHeld). Nothing of such a CI was written, so the posted mark cannot bring it back: its
        records lose the hash they were built from (and BuiltAt) here, in the same transaction, AFTER the marks -- the next
        build finds the group changed (step 2 of Get-SICiDirtySql; step 6b when it carries on) and builds it again.
    #>
    param([AllowEmptyCollection()][object[]]$Thresholds = @(), [switch]$Batch)
    $ts = Get-SICiThresholdSql -Thresholds $Thresholds
    $vals = @(foreach ($i in $ts.Items) { "(CASE WHEN {0} IS NOT NULL AND DATEADD(second, {1}, {0}) > @now THEN DATEADD(second, {1}, {0}) END)" -f $i.Src, $i.Seconds })
    $due = if ($vals.Count -gt 0) { 'CROSS APPLY (SELECT MIN(v.x) AS Due FROM (VALUES ' + ($vals -join ', ') + ') v(x)) d' } else { 'CROSS APPLY (SELECT CAST(NULL AS DATETIME2(3)) AS Due) d' }
    if ($Batch) {
        return @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @now DATETIME2(3) = ISNULL(TRY_CONVERT(DATETIME2(3), NULLIF(@nowText, N''), 127), SYSUTCDATETIME());
DECLARE @marked INT;
BEGIN TRANSACTION;
IF @p IS NOT NULL AND @p <> N'' AND @p <> N'[]'
    UPDATE t SET PostedHash = CONVERT(VARBINARY(32), x.Hash, 2), PostedAt = SYSUTCDATETIME()
    FROM sidata.Ci t JOIN OPENJSON(@p) WITH (CiId NVARCHAR(64), Hash VARCHAR(64)) x ON x.CiId = t.CiId;
UPDATE r SET BuiltHash = m.CurHash, BuiltGroupKey = m.GroupKey, BuiltState = m.CurState, BuiltTimeSig = m.CurTimeSig, BuiltAt = @now, NextDueAt = d.Due
FROM sidata.CiRecord r JOIN sidata.CiGroupMember m ON m.RecordKey = r.RecordKey
$($ts.Apply)
$due
WHERE (m.Dirty = 1 OR @all = N'1') AND r.CiId IS NOT NULL AND m.BatchNo = CAST(@b AS INT);
SET @marked = @@ROWCOUNT;
-- KEEP IT OUT UNTIL FULLY EVALUATED: the records of a CI the rules' time limit stopped in this build (@h = [ "record key" ])
-- do not count as built -- without the hash they were built from, the next build finds their group changed and builds it
-- again with every rule; without BuiltAt, a build that carries on a stopped rebuild takes it up too
IF @h IS NOT NULL AND @h <> N'' AND @h <> N'[]'
    UPDATE r SET BuiltHash = NULL, BuiltAt = NULL
    FROM sidata.CiRecord r JOIN OPENJSON(@h) WITH (RecordKey NVARCHAR(450) '$') x ON x.RecordKey = r.RecordKey;
COMMIT TRANSACTION;
SELECT @marked AS Marked, 0 AS Cleared;
"@
    }
    # #881 + PROGRESS-TICK-1 (Invardia 2026-11-11: a large install sat 6.4 h in ONE silent batch here): ONE KEY RANGE of the
    # end-of-build marks. The ranges are run from PowerShell, one call each (Invoke-SICiMarkBuilt), so every range can say how
    # far the pass is; each range is the statement the T-SQL loop ran, in its own short transaction, and answers its upper key,
    # the records it marked, its time (the next range's size) and the members it walked.
    # KEEP IT OUT UNTIL FULLY EVALUATED: the records of a CI the rules' time limit stopped in this build (@h = [ "record key" ])
    # are never marked in any range (so a build stopped between two ranges cannot leave one counted as built), and lose the hash
    # they were built from (and BuiltAt) after the last range (Get-SICiMarkBuiltHeldSql) -- the next build finds their group
    # changed and builds it again with every rule
    # MARK-BUILT-COST (live 2026-11-11: a large install sat 9 h+ in this pass, one core, after all its batches were done):
    #   * KEYED: every statement of a range is compiled with the range's own bounds (OPTION (RECOMPILE)). The bounds are
    #     variables of the batch; compiled once without their values, '(@first = 1 OR key > @lo) AND key <= @hi' read the keys
    #     from the FIRST key up to @hi in every range -- each range read more of the records (their documents in-row) than the
    #     one before, the adaptive size shrank the ranges, and the pass grew with the square of the records.
    #   * EACH DOCUMENT AT MOST ONCE PER BUILD: a record its finished batch already marked in this build (Get-SICiMarkBuiltSql
    #     -Batch: BuiltAt = this build's moment, Built* = this build's Cur*) carries exactly what this range would write -- the
    #     same moment, the same thresholds, its document unchanged by the build -- and is counted, not written again; only the
    #     others are written, and only their documents are read for NextDueAt. A full build whose batches were kept (the
    #     usual case) therefore reads no document here at all.
    @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @now DATETIME2(3) = CONVERT(DATETIME2(3), @nowAt, 126);
DECLARE @lo NVARCHAR(450) = @after, @hi NVARCHAR(450) = NULL, @first BIT = CONVERT(BIT, @isFirst), @n BIGINT = CONVERT(BIGINT, @take), @walked BIGINT = 0, @t0 DATETIME2(3), @ms BIGINT, @marked INT = 0, @kept INT = 0;
SELECT @hi = MAX(k.RecordKey), @walked = COUNT_BIG(*) FROM (SELECT TOP (@n) g.RecordKey FROM sidata.CiGroupMember g WHERE (@first = 1 OR g.RecordKey > @lo) ORDER BY g.RecordKey) k
OPTION (RECOMPILE);
IF @hi IS NULL
BEGIN
    SELECT CAST(NULL AS NVARCHAR(450)) AS Hi, 0 AS Marked, CAST(0 AS BIGINT) AS Ms, CAST(0 AS BIGINT) AS Walked;
    RETURN;
END
DECLARE @held TABLE (RecordKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
IF @h IS NOT NULL AND @h <> N'' AND @h <> N'[]'
    INSERT @held (RecordKey) SELECT DISTINCT x.RecordKey FROM OPENJSON(@h) WITH (RecordKey NVARCHAR(450) '$') x WHERE x.RecordKey IS NOT NULL;
-- the range's records to mark, from their columns only (no document is read); Done = 1: its batch marked it in this build
DECLARE @mk TABLE (RecordKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY, Done BIT NOT NULL);
SET @t0 = SYSUTCDATETIME();
BEGIN TRANSACTION;
INSERT @mk (RecordKey, Done)
SELECT m.RecordKey,
       CASE WHEN r.BuiltAt = @now AND r.BuiltHash = m.CurHash AND r.BuiltTimeSig = m.CurTimeSig
                 AND r.BuiltGroupKey COLLATE Latin1_General_BIN2 = m.GroupKey COLLATE Latin1_General_BIN2
                 AND r.BuiltState COLLATE Latin1_General_BIN2 = m.CurState COLLATE Latin1_General_BIN2 THEN 1 ELSE 0 END
FROM sidata.CiGroupMember m JOIN sidata.CiRecord r ON r.RecordKey = m.RecordKey
WHERE (m.Dirty = 1 OR @all = N'1') AND r.CiId IS NOT NULL AND (@first = 1 OR m.RecordKey > @lo) AND m.RecordKey <= @hi
  AND NOT EXISTS (SELECT 1 FROM @held hk WHERE hk.RecordKey = r.RecordKey)
OPTION (RECOMPILE);
SET @kept = (SELECT COUNT(*) FROM @mk WHERE Done = 1);
UPDATE r SET BuiltHash = m.CurHash, BuiltGroupKey = m.GroupKey, BuiltState = m.CurState, BuiltTimeSig = m.CurTimeSig, BuiltAt = @now, NextDueAt = d.Due
FROM @mk k JOIN sidata.CiRecord r ON r.RecordKey = k.RecordKey JOIN sidata.CiGroupMember m ON m.RecordKey = r.RecordKey
$($ts.Apply)
$due
WHERE k.Done = 0 /* one-statement-ok: only this key range's records (@mk), the ones not marked by their batch */
OPTION (RECOMPILE);
SET @marked = @kept + @@ROWCOUNT;
COMMIT TRANSACTION;
SET @ms = DATEDIFF_BIG(MILLISECOND, @t0, SYSUTCDATETIME());
SELECT @hi AS Hi, @marked AS Marked, @ms AS Ms, @walked AS Walked;
"@
}

function Get-SICiMarkBuiltStartSql {
    <# PURE. The end-of-build marks' moment, resolved ONCE for every range (@nowText, else the database's own now -- as the
       one batch did), and -- @count = '1', for the progress words only -- the members and records the two passes walk. #>
    @'
SET NOCOUNT ON;
DECLARE @members BIGINT = NULL, @records BIGINT = NULL;
IF @count = N'1'
    SELECT @members = (SELECT COUNT_BIG(*) FROM sidata.CiGroupMember), @records = (SELECT COUNT_BIG(*) FROM sidata.CiRecord);
SELECT CONVERT(NVARCHAR(30), ISNULL(TRY_CONVERT(DATETIME2(3), NULLIF(@nowText, N''), 127), SYSUTCDATETIME()), 126) AS NowAt, @members AS Members, @records AS Records;
'@
}

function Get-SICiMarkBuiltHeldSql {
    <# PURE. After the last range: the records of the CIs kept out until they are fully evaluated (@h) lose the hash they were
       built from and BuiltAt -- the next build finds their group changed. #>
    @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @held TABLE (RecordKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
IF @h IS NOT NULL AND @h <> N'' AND @h <> N'[]'
    INSERT @held (RecordKey) SELECT DISTINCT x.RecordKey FROM OPENJSON(@h) WITH (RecordKey NVARCHAR(450) '$') x WHERE x.RecordKey IS NOT NULL;
UPDATE r SET BuiltHash = NULL, BuiltAt = NULL FROM sidata.CiRecord r JOIN @held x ON x.RecordKey = r.RecordKey;
'@
}

function Get-SICiMarkBuiltClearSql {
    <# PURE. ONE key range of the records (as Get-SICiMarkBuiltSql): the built marks of records gone from the lookback are
       cleared. Answers Hi, Cleared, Ms, Walked. Keyed like the marks (OPTION (RECOMPILE): the range's own bounds, never a
       read of the records from the first key in every range -- MARK-BUILT-COST). #>
    @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @lo NVARCHAR(450) = @after, @hi NVARCHAR(450) = NULL, @first BIT = CONVERT(BIT, @isFirst), @n BIGINT = CONVERT(BIGINT, @take), @walked BIGINT = 0, @t0 DATETIME2(3), @ms BIGINT, @cleared INT = 0;
SELECT @hi = MAX(k.RecordKey), @walked = COUNT_BIG(*) FROM (SELECT TOP (@n) r.RecordKey FROM sidata.CiRecord r WHERE (@first = 1 OR r.RecordKey > @lo) ORDER BY r.RecordKey) k
OPTION (RECOMPILE);
IF @hi IS NULL
BEGIN
    SELECT CAST(NULL AS NVARCHAR(450)) AS Hi, 0 AS Cleared, CAST(0 AS BIGINT) AS Ms, CAST(0 AS BIGINT) AS Walked;
    RETURN;
END
SET @t0 = SYSUTCDATETIME();
UPDATE r SET BuiltHash = NULL, BuiltGroupKey = NULL, BuiltState = NULL, BuiltTimeSig = NULL, NextDueAt = NULL
FROM sidata.CiRecord r
WHERE (@first = 1 OR r.RecordKey > @lo) AND r.RecordKey <= @hi
  AND r.BuiltGroupKey IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sidata.CiGroupMember m WHERE m.RecordKey = r.RecordKey)
OPTION (RECOMPILE);
SET @cleared = @@ROWCOUNT;
SET @ms = DATEDIFF_BIG(MILLISECOND, @t0, SYSUTCDATETIME());
SELECT @hi AS Hi, @cleared AS Cleared, @ms AS Ms, @walked AS Walked;
'@
}

function Get-SICiMarkBuiltNextRange {
    <#
        PURE. #881 the next key range's size from the measured time of the one before -- the rule the T-SQL loop applied, with
        its integer arithmetic: double when the range took no time, else the size that takes about -TargetMs (2 s), at most
        double; never under 1 or over 2,147,483,647.
    #>
    param([long]$Current, [long]$Ms, [long]$TargetMs = 2000)
    if ($Ms -le 0) { $n = 2 * $Current }
    else {
        $want = [long][Math]::Floor(([decimal]$Current * [decimal]$TargetMs) / [decimal]$Ms)
        $n = if ($want -gt 2 * $Current) { 2 * $Current } else { $want }
    }
    if ($n -lt 1) { $n = 1L }
    if ($n -gt 2147483647) { $n = 2147483647L }
    [long]$n
}

function Invoke-SICiMarkBuilt {
    <#
        #534 / #881 THE END-OF-BUILD MARKS, a key range per call (PROGRESS-TICK-1, Invardia 2026-11-11: the pass was ONE batch
        with a T-SQL loop and said nothing for 6.4 h at a large install -- a loop inside one statement cannot tick). The same
        work as that batch, range by range: the moment resolved once (Get-SICiMarkBuiltStartSql); the marks over the key ranges
        of sidata.CiGroupMember (Get-SICiMarkBuiltSql -- the same statement, the same first size 10,000 and the same adaptive
        size, Get-SICiMarkBuiltNextRange; each range its own transaction; the held records (@h) never marked); the held
        records' hashes taken off after the last range (Get-SICiMarkBuiltHeldSql); then the built marks of records gone from
        the lookback cleared over the key ranges of sidata.CiRecord (Get-SICiMarkBuiltClearSql). -Params: @{ nowText; all; h }
        as the batch took them. -Sql: the build's seam (sql, params, 'rows' | 'nonquery'). -Progress: a progress ticker
        (SI-StepPhase.ps1) or $null -- after every range it is told the members (then the records) walked of all ("mark built
        140,000 of 310,000", then "clear built ..."), at most every few minutes. Answers ONE row @{ Marked; Cleared } -- the
        row the batch answered. A database error ends the call with that error, as the batch did (the ranges before it stay
        committed, as before); a database that answers no row ends the pass there (a record left unmarked is built again).
    #>
    param([Parameter(Mandatory)][scriptblock]$Sql, [AllowEmptyCollection()][object[]]$Thresholds = @(), [hashtable]$Params = @{}, $Progress = $null, [long]$FirstRange = 10000)
    $val = { param($o, [string]$n) if ($null -eq $o) { $null } elseif ($o -is [System.Collections.IDictionary]) { $o[$n] } else { $o.$n } }
    $num = { param($v) if ($null -eq $v -or $v -is [System.DBNull]) { -1L } else { [long]$v } }
    $h = [string]$Params['h']
    $tick = ($null -ne $Progress) -and [bool](Get-Command -Name Step-SIStepProgressTicker -ErrorAction SilentlyContinue)
    $st = @(& $Sql (Get-SICiMarkBuiltStartSql) @{ nowText = [string]$Params['nowText']; count = $(if ($tick) { '1' } else { '0' }) } 'rows')
    $nowAt = if ($st.Count) { [string](& $val $st[0] 'NowAt') } else { '' }
    if ([string]::IsNullOrWhiteSpace($nowAt)) {
        # (a database that answered no start row: the moment the build passed, as the batch read it)
        $d = [datetime]::UtcNow; $pt = [datetime]::MinValue
        if ([datetime]::TryParse([string]$Params['nowText'], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$pt)) { $d = $pt }
        $nowAt = $d.ToString('yyyy-MM-ddTHH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture)
    }
    $walk = {
        param([string]$Text, [hashtable]$More, [string]$CountName)
        $lo = ''; $first = $true; $n = [long][Math]::Max(1L, $FirstRange); $sum = 0L; $walked = 0L; $ranges = 0
        while ($true) {
            $p = @{ after = $lo; isFirst = $(if ($first) { '1' } else { '0' }); take = $n.ToString([Globalization.CultureInfo]::InvariantCulture) }
            foreach ($k in $More.Keys) { $p[$k] = $More[$k] }
            $r = @(& $Sql $Text $p 'rows')
            # every range answers one row (its upper key, or none when the keys are done); no row = nothing more to walk --
            # the safe direction: a record left unmarked is built again by the next build
            if ($r.Count -eq 0) { break }
            $hi = & $val $r[0] 'Hi'
            if ($null -eq $hi -or $hi -is [System.DBNull]) { break }
            $sum += [long](& $num (& $val $r[0] $CountName)); $walked += [long](& $num (& $val $r[0] 'Walked')); $ranges++
            if ($tick) { $null = Step-SIStepProgressTicker -Ticker $Progress -Done $walked }
            $lo = [string]$hi; $first = $false
            $n = Get-SICiMarkBuiltNextRange -Current $n -Ms ([long](& $num (& $val $r[0] 'Ms')))
        }
        [pscustomobject]@{ Sum = $sum; Ranges = $ranges; Walked = $walked }
    }
    if ($tick) { Set-SIStepProgressTickerPhase -Ticker $Progress -Unit 'mark built' -Total (& $num (& $val $st[0] 'Members')) }
    $m = & $walk (Get-SICiMarkBuiltSql -Thresholds $Thresholds) @{ nowAt = $nowAt; all = [string]$Params['all']; h = $h } 'Marked'
    if ($h.Trim() -and $h.Trim() -ne '[]') { $null = & $Sql (Get-SICiMarkBuiltHeldSql) @{ h = $h } 'nonquery' }
    if ($tick) { Set-SIStepProgressTickerPhase -Ticker $Progress -Unit 'clear built' -Total (& $num (& $val $st[0] 'Records')) }
    $c = & $walk (Get-SICiMarkBuiltClearSql) @{} 'Cleared'
    [pscustomobject]@{ Marked = [int]$m.Sum; Cleared = [int]$c.Sum; MarkRanges = $m.Ranges; ClearRanges = $c.Ranges }
}

function Get-SICiMarkBatchBuiltSql {
    <# ONE finished batch's built marks and posted marks (Get-SICiMarkBuiltSql -Batch): @nowText, @all, @b, @p, @h. #>
    param([AllowEmptyCollection()][object[]]$Thresholds = @())
    Get-SICiMarkBuiltSql -Thresholds $Thresholds -Batch
}

# =====================================================================================================================
# A REBUILD OF EVERY CI THAT IS STOPPED CARRIES ON. A build that rebuilds every CI (what the CIs are built from changed,
# the weekly reconcile, the weekly SI_CI_CL refresh) can take longer than the job may run on a large tenant; the platform
# then stops it. The CIs it wrote are in the database, but the records' built marks and the build's fingerprint were
# written only at the END -- so the next build knew nothing of them and rebuilt every CI again, and was stopped again.
#
#   * EVERY FINISHED BATCH IS KEPT: when a batch of a full build is written (CIs, links, refs, graph) and its rows are
#     posted, its records get their built marks at once (Get-SICiMarkBuiltSql -Batch), with BuiltAt = that build's start.
#   * THE BUILD SAYS WHAT IT IS BUILDING WITH: sidata.CiBuildState CarryOnFingerprint (the build fingerprint),
#     CarryOnPostContract (the SI_CI_CL columns), CarryOnFullPost (every full row is posted) -- written when it starts.
#   * THE NEXT BUILD CARRIES ON (Test-SICiCarryOn) when the last one did not finish and all of that is the same now: the
#     groups not built since the stopped build started are dirty (Get-SICiDirtySql step 6b) besides the groups whose
#     input changed since; every other group is skipped as in an incremental build (rule 4). The groups it keeps are
#     stamped with its own start (Get-SICiCarryOnKeepSql), so a build that is stopped again leaves the same picture.
#   A batch whose rows did not reach SI_CI_CL, or that was posted while Azure was adding columns to SI_CI_CL, is not
#   kept: it is built again. Anything else -- another fingerprint, a forced build, a failed build -- starts from the top.
# =====================================================================================================================

function Test-SICiCarryOn {
    <#
        PURE. Whether this build carries on the rebuild of every CI a stopped build started, instead of starting again.
        Yes when this build is full, the last build did not finish (LastBuildStatus 'running': it was stopped, not failed),
        it said what it built with (CarryOnFingerprint) and that is what this build builds with (-Fingerprint), the SI_CI_CL
        columns are the same (-PostContract), a full row of every CI is not asked for now unless the stopped build posted
        them too (-FullPost / CarryOnFullPost), its start is known (LastBuildStart) and nobody forced a full build (-Force).
        Returns @{ CarryOn; Stopped (the last build was a stopped rebuild); Why (when Stopped and not carried on) }.
    #>
    param([hashtable]$State = @{}, [string]$Fingerprint = '', [string]$PostContract = '', [bool]$FullBuild = $true, [bool]$FullPost = $false, [switch]$Force)
    $no = { param($stopped, $why) [pscustomobject]@{ CarryOn = $false; Stopped = [bool]$stopped; Why = [string]$why } }
    if ($null -eq $State) { $State = @{} }
    $was = [string]$State['CarryOnFingerprint']
    if (([string]$State['LastBuildStatus']).Trim().ToLowerInvariant() -ne 'running' -or -not $was) { return (& $no $false '') }
    if (-not $FullBuild) { return (& $no $true '') }
    if ($Force) { return (& $no $true 'a full build was asked for') }
    if (-not $Fingerprint -or $was -ne $Fingerprint) { return (& $no $true 'what the CIs are built from changed since') }
    if ([string]$State['CarryOnPostContract'] -ne $PostContract) { return (& $no $true 'the columns of SI_CI_CL changed since') }
    if ($FullPost -and [string]$State['CarryOnFullPost'] -ne '1') { return (& $no $true 'every CI''s full row is posted to SI_CI_CL now') }
    if ($null -eq (ConvertTo-SIUtcOrNull $State['LastBuildStart'])) { return (& $no $true 'its start time is not recorded') }
    [pscustomobject]@{ CarryOn = $true; Stopped = $true; Why = '' }
}

function Get-SICiCarryOnKeepSql {
    <#
        A build that carries on (Test-SICiCarryOn), after its dirty statement: the records of the groups it KEEPS (clean:
        rebuilt by the stopped build and unchanged since) get this build's start as their BuiltAt (@nowText). If this build
        is stopped too, the next one tells by BuiltAt alone what is done -- kept or built in this build -- and what is not:
        a group this build found dirty and did not reach keeps its older BuiltAt. Answers Records.
    #>
    @'
SET NOCOUNT ON;
DECLARE @now DATETIME2(3) = ISNULL(TRY_CONVERT(DATETIME2(3), NULLIF(@nowText, N''), 127), SYSUTCDATETIME());
UPDATE r SET BuiltAt = @now FROM sidata.CiRecord r JOIN sidata.CiGroupMember m ON m.RecordKey = r.RecordKey WHERE m.Dirty = 0;
SELECT @@ROWCOUNT AS Records;
'@
}

function Format-SICiCarryOnLine {
    <# PURE. The run-log line of a build that carries on: how much the stopped build left done, how much is built now. #>
    param([int]$Groups = 0, [int]$ToBuild = 0, [int]$NotRebuilt = 0, [AllowNull()][string]$Since)
    $kept = [Math]::Max(0, $Groups - $ToBuild)
    $t = ConvertTo-SIUtcOrNull $Since
    $when = ''; if ($t) { $when = (' (the rebuild started {0} UTC)' -f $t.ToString('yyyy-MM-dd HH:mm', [System.Globalization.CultureInfo]::InvariantCulture)) }
    'CIs: the previous build was stopped before it finished -- this build carries on{0}: {1:N0} of {2:N0} CI group(s) are already rebuilt and are kept, {3:N0} are built now ({4:N0} of them only because the stopped build did not reach them).' -f $when, $kept, $Groups, $ToBuild, [Math]::Min($NotRebuilt, $ToBuild)
}

function Get-SICiSeenSql {
    <#
        #534 the CIs of the CLEAN groups (not built this run), in ONE set-based statement: their collection time moves to
        this build's (@nowText) and today's trend row (sidata.CiDaily) is written -- nothing else of the CI changes (rule 4:
        a skipped CI keeps its content, links, lifecycle and findings exactly; its last seen is its records' newest, which did
        not change, or the group would be dirty). Answers a 'summary' row (Touched, Daily) and one 'seen' row per clean CI
        (CiId, PostHash, LastSeen) -- the slim SI_CI_CL 'seen' row it gets every build (#515).
        -Stage (#639): the clean CIs go to sidata.CiBuildStage (Kind 'seen', emptied first by the build) and only the
        'summary' row is answered -- the seen rows are read from there a page at a time (Get-SICiSeenPageSql), never every
        clean CI of a tenant in one answer.
    #>
    param([switch]$Stage)
    if ($Stage) {
        return @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @now DATETIME2(3) = ISNULL(TRY_CONVERT(DATETIME2(3), NULLIF(@nowText, N''), 127), SYSUTCDATETIME());
INSERT sidata.CiBuildStage (Kind, K)
SELECT N'seen', x.CiId FROM (
    SELECT r.CiId FROM sidata.CiGroupMember m JOIN sidata.CiRecord r ON r.RecordKey = m.RecordKey WHERE m.Dirty = 0 AND r.CiId IS NOT NULL
    EXCEPT SELECT r.CiId FROM sidata.CiGroupMember m JOIN sidata.CiRecord r ON r.RecordKey = m.RecordKey WHERE m.Dirty = 1 AND r.CiId IS NOT NULL) x
WHERE NOT EXISTS (SELECT 1 FROM sidata.CiBuildStage s WHERE s.Kind = N'seen' AND s.K = x.CiId);
DECLARE @touched INT = 0, @daily INT = 0;
-- #881 IN KEY RANGES of the staged CI ids (the stage's own key), each its own short transaction -- every clean CI of the
-- tenant in ONE transaction filled the log at the largest tenants. A range's size follows the measured time of the one
-- before (about two seconds each, at most double). A build that stops part-way is not finished: the next build stages the
-- clean CIs again and moves the rest (a CI's collection time only moves forward; the trend row is per day and CI).
DECLARE @lo NVARCHAR(450) = N'', @hi NVARCHAR(450), @first BIT = 1, @n BIGINT = 10000, @t0 DATETIME2(3), @ms BIGINT;
WHILE 1 = 1
BEGIN
    SET @hi = NULL;
    SELECT @hi = MAX(k.K) FROM (SELECT TOP (@n) s.K FROM sidata.CiBuildStage s WHERE s.Kind = N'seen' AND (@first = 1 OR s.K > @lo) ORDER BY s.K) k;
    IF @hi IS NULL BREAK;
    SET @t0 = SYSUTCDATETIME();
    BEGIN TRANSACTION;
    UPDATE t SET CollectionTime = @now FROM sidata.Ci t JOIN sidata.CiBuildStage c ON c.Kind = N'seen' AND c.K = t.CiId
    WHERE (@first = 1 OR c.K > @lo) AND c.K <= @hi AND (t.CollectionTime IS NULL OR t.CollectionTime <> @now);
    SET @touched += @@ROWCOUNT;
    MERGE sidata.CiDaily AS d USING (SELECT CONVERT(date, SYSUTCDATETIME()) AS [Day], t.CiId, t.Tier, t.RiskScore, t.WeightedRiskScore, t.OpenFindings FROM sidata.Ci t
                                     JOIN sidata.CiBuildStage c ON c.Kind = N'seen' AND c.K = t.CiId WHERE (@first = 1 OR c.K > @lo) AND c.K <= @hi) AS s
    ON d.[Day] = s.[Day] AND d.CiId = s.CiId
    WHEN MATCHED AND (ISNULL(d.Tier, 255) <> ISNULL(s.Tier, 255)) THEN UPDATE SET Tier = s.Tier
    WHEN NOT MATCHED THEN INSERT ([Day], CiId, Tier, RiskScore, WeightedRiskScore, OpenFindings) VALUES (s.[Day], s.CiId, s.Tier, s.RiskScore, s.WeightedRiskScore, s.OpenFindings);
    SET @daily += @@ROWCOUNT;
    COMMIT TRANSACTION;
    SELECT @first = 0, @lo = @hi, @ms = DATEDIFF_BIG(MILLISECOND, @t0, SYSUTCDATETIME());
    SET @n = CASE WHEN @ms <= 0 THEN 2 * @n WHEN @n * 2000 / @ms > 2 * @n THEN 2 * @n ELSE @n * 2000 / @ms END;
    IF @n < 1 SET @n = 1;
    IF @n > 2147483647 SET @n = 2147483647;
END
SELECT N'summary' AS Kind, @touched AS Touched, @daily AS Daily, (SELECT COUNT(*) FROM sidata.CiBuildStage s JOIN sidata.Ci t ON t.CiId = s.K WHERE s.Kind = N'seen') AS Seen;
'@
    }
    @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @now DATETIME2(3) = ISNULL(TRY_CONVERT(DATETIME2(3), NULLIF(@nowText, N''), 127), SYSUTCDATETIME());
DECLARE @c TABLE (CiId NVARCHAR(64) NOT NULL PRIMARY KEY);
INSERT @c SELECT r.CiId FROM sidata.CiGroupMember m JOIN sidata.CiRecord r ON r.RecordKey = m.RecordKey WHERE m.Dirty = 0 AND r.CiId IS NOT NULL
EXCEPT SELECT r.CiId FROM sidata.CiGroupMember m JOIN sidata.CiRecord r ON r.RecordKey = m.RecordKey WHERE m.Dirty = 1 AND r.CiId IS NOT NULL;
DECLARE @touched INT = 0, @daily INT = 0;
BEGIN TRANSACTION;
UPDATE t SET CollectionTime = @now FROM sidata.Ci t JOIN @c c ON c.CiId = t.CiId WHERE t.CollectionTime IS NULL OR t.CollectionTime <> @now;
SET @touched = @@ROWCOUNT;
MERGE sidata.CiDaily AS d USING (SELECT CONVERT(date, SYSUTCDATETIME()) AS [Day], t.CiId, t.Tier, t.RiskScore, t.WeightedRiskScore, t.OpenFindings FROM sidata.Ci t
                                 JOIN @c c ON c.CiId = t.CiId) AS s
ON d.[Day] = s.[Day] AND d.CiId = s.CiId
WHEN MATCHED AND (ISNULL(d.Tier, 255) <> ISNULL(s.Tier, 255)) THEN UPDATE SET Tier = s.Tier
WHEN NOT MATCHED THEN INSERT ([Day], CiId, Tier, RiskScore, WeightedRiskScore, OpenFindings) VALUES (s.[Day], s.CiId, s.Tier, s.RiskScore, s.WeightedRiskScore, s.OpenFindings);
SET @daily = @@ROWCOUNT;
COMMIT TRANSACTION;
SELECT N'summary' AS Kind, CAST(NULL AS NVARCHAR(64)) AS CiId, CAST(NULL AS VARCHAR(64)) AS PostHash, CAST(NULL AS DATETIME2(3)) AS LastSeen, @touched AS Touched, @daily AS Daily
UNION ALL
SELECT N'seen', t.CiId, CONVERT(VARCHAR(64), ISNULL(t.PostRowHash, t.PostedHash), 2), t.LastSeen, NULL, NULL FROM sidata.Ci t JOIN @c c ON c.CiId = t.CiId;
'@
}

function Get-SICiRetireDays {
    <# The CI retire brake (owner 2026-10-11): a CI nothing records any more is retired only once it has been unseen this many
       days -- SI_Cmdb_RetireAfterDays, default 7, never under 1. #>
    param($Value = $global:SI_Cmdb_RetireAfterDays)
    $n = 0
    if ($null -ne $Value -and [int]::TryParse(([string]$Value).Trim(), [ref]$n) -and $n -ge 1) { return $n }
    return 7
}

function Get-SICiRetireGraceDays {
    <# The grace period per CI class (the longest of the retire categories a CI of that class can have, Get-SICiRetireCategory):
       a CI is never retired before the period the customer set for it, however short the look-back is. #>
    param($Settings)
    if ($null -eq $Settings) {
        if (-not (Get-Command -Name Get-SICiLifecycleSettings -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-CiLifecycle.ps1') }
        $Settings = Get-SICiLifecycleSettings
    }
    $max = { param([string[]]$Cats) $m = 0; foreach ($c in $Cats) { $v = if ($Settings.Days.Contains($c)) { [int]$Settings.Days[$c] } else { [int]$Settings.DefaultDays }; if ($v -gt $m) { $m = $v } }; $m }
    @{ device = (& $max @('client-pc', 'server', 'azure-vm')); identity = (& $max @('user', 'service-principal', 'other'))
       cloud_resource = (& $max @('azure-resource', 'azure-vm', 'other')); other = [int]$Settings.DefaultDays }
}

function Get-SICiSourcesOff {
    <# The sources that are switched off in the collection scope (shipped + the customer's overrides): they hold no asset back.
       A scope that cannot be read: none is known to be off. #>
    param($Document)
    try {
        if ($null -eq $Document) {
            if (-not (Get-Command -Name Get-SIDataModelTemplate -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-DataModelTemplates.ps1') }
            $Document = (Get-SIDataModelTemplate -Name 'collection-scope' -OverlayRoot $global:SI_DataModelOverlayRoot).Document
        }
        $provs = Get-SIItemValue $Document 'providers'
        if ($null -eq $provs) { return }
        $names = if ($provs -is [System.Collections.IDictionary]) { @($provs.Keys) } else { @($provs.PSObject.Properties | ForEach-Object { $_.Name }) }
        foreach ($n in $names) {
            $e = Get-SIItemValue (Get-SIItemValue $provs $n) 'enabled'
            if ($null -ne $e -and ([string]$e).Trim() -match '^(?i)(false|0|off|no)$') { ([string]$n).ToLowerInvariant() }
        }
    } catch { }
}

function Format-SICiRetireHeldText {
    <# PURE. The assets kept because a source was not read whole since it last recorded them, in words, with the sources. #>
    param([int]$Held, [AllowEmptyString()][AllowNull()][string]$Sources)
    if ($Held -le 0) { return '' }
    $names = foreach ($s in @(([string]$Sources).Split(';') | Where-Object { $_ })) {
        $p = $s.Split('|'); $rt = if ($p.Count -gt 1) { $p[1] } else { '' }
        $n = Get-SIRecordFeedPlainName -Provider $p[0] -RecordType $rt
        if ($p.Count -gt 2 -and $p[2]) { '{0} (last read whole on {1})' -f $n, $p[2] } else { '{0} (no whole read on record)' -f $n }
    }
    '{0} asset(s) no source lists any more are kept and NOT retired: it is not known whether they are gone, because these sources were not read whole since they last listed them: {1}. They are judged again when the source is read whole. If a source is no longer in use, switch it off in the collection scope' -f $Held, (@($names) -join ', ')
}

function Get-SICiMergedRetireSql {
    <#
        #1052 ONE HARD ID, ONE ACTIVE CI (owner 2026-11-02). AFTER A BUILD THAT FINISHED, before the retire brake
        (Get-SICiRetireSql): a CI that is not retired, that NO current record builds any more (no record of the grouping --
        sidata.CiGroupMember -- points to it), and one of whose linked records (sidata.CiLink: provider + native id = the
        record's key) is a CURRENT record of ANOTHER CI that is not retired, was MERGED into that CI: the identity ledger
        moved its records (and with them its Defender / Azure / Entra / Intune ids and its Exposure Graph nodes) to the
        survivor, and only its old row was left -- active, with the same hard ids as the survivor, sent to the CMDB as a
        second CI (the pilot, 2026-11-02: a Defender device's CI and its merged twin; an Azure VM whose Exposure Graph node
        id changed). It is retired AT ONCE, never deleted: Lifecycle and the document say 'retired', the reason names the
        survivor, its content hash is cleared, the change is recorded (sidata.CiChange). The CMDB then gets its retired row
        (the data-out action table: a retired CI is closed -- owner 2026-11-02: the ServiceNow re-key, u_si_replaces through
        sidata.AssetIdHistory, is a later item). A CI whose records went to two or more CIs names the first (ordinal) and
        counts the others.
        ITS FINDINGS GO TO THE SURVIVOR IN THE SAME TRANSACTION (owner 2026-11-02, the pilot's vmvdpool13img2: the twin held
        2,559 open findings, the survivor 4 -- a merge is not a fix, and no finding may belong to no CI): its stored findings
        (sidata.CiFinding) and their lifecycle rows (sidata.CiFindingState) move to the survivor -- a finding the survivor
        already has stays once, on the survivor --, the survivor's totals (RiskScore, WeightedRiskScore, OpenFindings: open,
        not exempted, as the data sync counts them) are recomputed and the twin's set to none, and the twin's document says
        si_merged_into, which the data sync's finding writer follows (Get-SIDataWriteCiFindingSql) so a finding collection
        made before the merge lands on the survivor too; a CI an earlier merge pointed at the twin is re-pointed.
        Answers Retired, IntoSeveral (of them, CIs whose records went to more than one CI), FindingsMoved, StatesMoved and SharedLive: hard ids
        (any provider but the CMDB's) still linked to two or more active CIs AFTER this -- both with current records (an
        operator never-merge, a proven wrong-merge split): reported, never acted on here.
    #>
    @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @r TABLE (CiId NVARCHAR(64) NOT NULL PRIMARY KEY, OldLifecycle NVARCHAR(16) NULL, IntoCiId NVARCHAR(64) NOT NULL, Provider NVARCHAR(32) NULL, NativeId NVARCHAR(450) NULL, Targets INT NOT NULL);
WITH cand AS (
    SELECT c.CiId, c.Lifecycle FROM sidata.Ci c
    WHERE ISNULL(c.Lifecycle, N'') <> N'retired'
      AND NOT EXISTS (SELECT 1 FROM sidata.CiGroupMember m JOIN sidata.CiRecord r ON r.RecordKey = m.RecordKey WHERE r.CiId = c.CiId)),
mv AS (
    SELECT x.CiId, x.Lifecycle, r.CiId AS IntoCiId, l.Provider, l.NativeId
    FROM cand x
    JOIN sidata.CiLink l ON l.CiId = x.CiId AND l.RecordType <> N'child_resource'
    -- a record whose id is too long is stored under the fingerprint of it (SI-RecordSql.ps1 Get-SIRecordStoredKey)
    CROSS APPLY (VALUES (l.Provider + N':' + l.NativeId),
                        (CASE WHEN LEN(l.NativeId) > 128 THEN l.Provider + N':sha256:' + LOWER(CONVERT(NVARCHAR(64), HASHBYTES('SHA2_256', CAST(LOWER(LTRIM(RTRIM(l.NativeId))) AS NVARCHAR(4000))), 2)) END)) rk (K)
    JOIN sidata.CiRecord r ON r.RecordKey = rk.K
    JOIN sidata.Ci d ON d.CiId = r.CiId AND ISNULL(d.Lifecycle, N'') <> N'retired'
    WHERE r.CiId IS NOT NULL AND r.CiId <> x.CiId
      AND EXISTS (SELECT 1 FROM sidata.CiGroupMember m WHERE m.RecordKey = r.RecordKey)),
pick AS (
    SELECT CiId, Lifecycle, IntoCiId, Provider, NativeId,
           ROW_NUMBER() OVER (PARTITION BY CiId ORDER BY IntoCiId COLLATE Latin1_General_BIN2, Provider COLLATE Latin1_General_BIN2, NativeId COLLATE Latin1_General_BIN2) AS rn
    FROM mv)
INSERT @r (CiId, OldLifecycle, IntoCiId, Provider, NativeId, Targets)
SELECT p.CiId, p.Lifecycle, p.IntoCiId, p.Provider, p.NativeId,
       (SELECT COUNT(DISTINCT m2.IntoCiId) FROM mv m2 WHERE m2.CiId = p.CiId)
FROM pick p WHERE p.rn = 1;
-- THE HISTORY SAYS IT WAS MERGED (owner 2026-11-05, the one-time repair): a CI no current record builds that
-- sidata.AssetIdHistory records as merged into ANOTHER CI (a CI->CI 'merge', both ids CIs) that is active and built by a
-- current record, is retired as merged into it -- also when no linked record of it leads there any more. The newest event
-- decides (ties: the ordinally lowest survivor); a pair a person split again (#1053) is left out.
DECLARE @sp TABLE (A NVARCHAR(64) NOT NULL, B NVARCHAR(64) NOT NULL);
IF OBJECT_ID('sidata.CiSuspectDecision') IS NOT NULL AND OBJECT_ID('sidata.CiSuspectDecisionRecord') IS NOT NULL
    INSERT @sp (A, B) SELECT DISTINCT sx.CiId, sd.SplitFromCiId FROM sidata.CiSuspectDecision sd
    JOIN sidata.CiSuspectDecisionRecord sx ON sx.DecisionId = sd.DecisionId
    WHERE sd.Verdict = N'same' AND sd.Removed = 1 AND sd.SplitFromCiId IS NOT NULL AND sx.CiId IS NOT NULL;
IF OBJECT_ID('sidata.AssetIdHistory') IS NOT NULL
    INSERT @r (CiId, OldLifecycle, IntoCiId, Provider, NativeId, Targets)
    SELECT z.CiId, z.Lifecycle, z.IntoCiId, N'history', z.PreviousId, 1 FROM (
        SELECT c.CiId, c.Lifecycle, h.CurrentId AS IntoCiId, h.PreviousId,
               ROW_NUMBER() OVER (PARTITION BY c.CiId ORDER BY h.DetectedAt DESC, h.CurrentId COLLATE Latin1_General_BIN2) AS rn
        FROM sidata.Ci c
        JOIN sidata.AssetIdHistory h ON h.PreviousId = c.CiId AND h.EventType = N'merge' AND h.CurrentId <> c.CiId
        JOIN sidata.Ci d ON d.CiId = h.CurrentId AND ISNULL(d.Lifecycle, N'') <> N'retired'
        WHERE ISNULL(c.Lifecycle, N'') <> N'retired'
          AND NOT EXISTS (SELECT 1 FROM sidata.CiGroupMember m JOIN sidata.CiRecord r ON r.RecordKey = m.RecordKey WHERE r.CiId = c.CiId)
          AND EXISTS (SELECT 1 FROM sidata.CiGroupMember m JOIN sidata.CiRecord r ON r.RecordKey = m.RecordKey WHERE r.CiId = d.CiId)
          AND NOT EXISTS (SELECT 1 FROM @r q WHERE q.CiId = c.CiId)
          AND NOT EXISTS (SELECT 1 FROM @sp p WHERE (p.A = c.CiId AND p.B = h.CurrentId) OR (p.A = h.CurrentId AND p.B = c.CiId))
    ) z WHERE z.rn = 1;
-- the survivor's name, for the reason the CMDB reads
DECLARE @n TABLE (CiId NVARCHAR(64) NOT NULL PRIMARY KEY, IntoName NVARCHAR(400) NULL);
INSERT @n SELECT x.CiId, NULLIF(JSON_VALUE(s.DocJson, '$.si_asset_name'), N'') FROM @r x LEFT JOIN sidata.Ci s ON s.CiId = x.IntoCiId AND ISJSON(s.DocJson) = 1;
BEGIN TRANSACTION;
IF OBJECT_ID('sidata.CiChange') IS NOT NULL
    INSERT sidata.CiChange (CiId, Field, OldValue, NewValue, Source, Reason, RunId)
    SELECT x.CiId, N'si_lifecycle', x.OldLifecycle, N'retired', N'ci_build',
           LEFT(N'merged into CI ' + x.IntoCiId + CASE WHEN x.Provider = N'history' THEN N': the id history records the merge'
                ELSE N': its ' + ISNULL(x.Provider, N'') + N' record ' + ISNULL(x.NativeId, N'') + N' builds that CI now' END, 512),
           LEFT(@run, 64)
    FROM @r x;
-- THE REASON IN PLAIN WORDS (owner 2026-11-05: "the servicenow team knows what to do with it and can close it")
UPDATE c SET Lifecycle = N'retired', ContentHash = NULL, UpdatedAt = SYSUTCDATETIME(),
       DocJson = CASE WHEN ISJSON(c.DocJson) = 1 THEN JSON_MODIFY(JSON_MODIFY(JSON_MODIFY(c.DocJson, '$.si_lifecycle', N'retired'),
                      '$.si_lifecycle_since', CONVERT(NVARCHAR(30), SYSUTCDATETIME(), 127) + N'Z'),
                      '$.si_lifecycle_reason', LEFT(N'merged into ' + x.IntoCiId + ISNULL(N' (' + n.IntoName + N')', N'')
                          + N' -- the same machine; use that CI', 1000))
                 ELSE c.DocJson END
FROM sidata.Ci c JOIN @r x ON x.CiId = c.CiId LEFT JOIN @n n ON n.CiId = x.CiId /* one-statement-ok: only the merged twins of this build (@r) and their survivors */;
-- THE ID HISTORY NAMES THE REPLACEMENT: one CI->CI 'merge' event per twin (PreviousId the twin, CurrentId the survivor), so
-- the CMDB export's survivor row carries u_si_replaces = the twin
IF OBJECT_ID('sidata.AssetIdHistory') IS NOT NULL
    INSERT sidata.AssetIdHistory (AssetKey, EventType, PreviousId, CurrentId, ViaType, ViaValue, DetectedAt, LoadId)
    SELECT x.IntoCiId, N'merge', x.CiId, x.IntoCiId, LEFT(ISNULL(x.Provider, N'ci_build'), 64), LEFT(x.NativeId, 256), SYSUTCDATETIME(), 0
    FROM @r x WHERE NOT EXISTS (SELECT 1 FROM sidata.AssetIdHistory t WHERE t.AssetKey = x.IntoCiId AND t.EventType = N'merge' AND t.PreviousId = x.CiId);
-- the survivor is named on the twin, and a CI an earlier merge pointed at the twin now points at the survivor
-- (UpdatedAt moves with EVERY write of DocJson: it is the mark by which the pages' copy takes the document)
UPDATE c SET DocJson = JSON_MODIFY(c.DocJson, '$.si_merged_into', x.IntoCiId), UpdatedAt = SYSUTCDATETIME()
FROM sidata.Ci c JOIN @r x ON x.CiId = c.CiId WHERE ISJSON(c.DocJson) = 1 /* one-statement-ok: only the merged twins of this build (@r) and their survivors */;
IF EXISTS (SELECT 1 FROM @r)
    UPDATE o SET DocJson = JSON_MODIFY(o.DocJson, '$.si_merged_into', x.IntoCiId), UpdatedAt = SYSUTCDATETIME()
    FROM sidata.Ci o JOIN @r x ON JSON_VALUE(o.DocJson, '$.si_merged_into') = x.CiId
    WHERE ISNULL(o.Lifecycle, N'') = N'retired' AND ISJSON(o.DocJson) = 1 /* one-statement-ok: only the merged twins of this build (@r) and their survivors */;
-- EVERY MERGED TWIN SAYS IT IN PLAIN WORDS, also one an earlier build retired (owner 2026-11-05: merged twins went to the
-- CMDB as retired with no reason): a retired CI that names si_merged_into carries the reason "merged into <id> (<name>) --
-- the same machine; use that CI", and the id history has its 'merge' event (u_si_replaces on the survivor). Only the rows
-- that differ are touched, so after the first build nothing is rewritten.
DECLARE @tw TABLE (CiId NVARCHAR(64) NOT NULL PRIMARY KEY, IntoCiId NVARCHAR(64) NOT NULL, Reason NVARCHAR(1000) NOT NULL);
INSERT @tw SELECT o.CiId, z.IntoCiId, LEFT(N'merged into ' + z.IntoCiId + ISNULL(N' (' + NULLIF(JSON_VALUE(s.DocJson, '$.si_asset_name'), N'') + N')', N'') + N' -- the same machine; use that CI', 1000)
FROM sidata.Ci o CROSS APPLY (SELECT CAST(JSON_VALUE(o.DocJson, '$.si_merged_into') AS NVARCHAR(64)) AS IntoCiId) z
LEFT JOIN sidata.Ci s ON s.CiId = z.IntoCiId AND ISJSON(s.DocJson) = 1
WHERE o.Lifecycle = N'retired' AND ISJSON(o.DocJson) = 1 AND NULLIF(z.IntoCiId, N'') IS NOT NULL;
UPDATE o SET DocJson = JSON_MODIFY(o.DocJson, '$.si_lifecycle_reason', t.Reason), UpdatedAt = SYSUTCDATETIME()
FROM sidata.Ci o JOIN @tw t ON t.CiId = o.CiId
WHERE ISNULL(JSON_VALUE(o.DocJson, '$.si_lifecycle_reason'), N'') <> t.Reason /* one-statement-ok: only the retired merged twins whose reason differs */;
IF OBJECT_ID('sidata.AssetIdHistory') IS NOT NULL
    INSERT sidata.AssetIdHistory (AssetKey, EventType, PreviousId, CurrentId, ViaType, ViaValue, DetectedAt, LoadId)
    SELECT t.IntoCiId, N'merge', t.CiId, t.IntoCiId, N'ci_build', NULL, SYSUTCDATETIME(), 0
    FROM @tw t WHERE NOT EXISTS (SELECT 1 FROM sidata.AssetIdHistory h WHERE h.AssetKey = t.IntoCiId AND h.EventType = N'merge' AND h.PreviousId = t.CiId);
-- THE FINDINGS FOLLOW: the twin's stored findings and their lifecycle rows move to the survivor (one row per finding)
DECLARE @fm INT = 0, @sm INT = 0;
IF OBJECT_ID('sidata.CiFinding') IS NOT NULL
BEGIN
    -- RUN-WEIGHT-1 (3.1.66): a moved row loses its stored content hash (it named the old CI), so the next swap works it out
    -- from the row again -- no weekly full swap is needed to set it right
    DECLARE @cfj NVARCHAR(MAX) = (SELECT CiId, IntoCiId FROM @r FOR JSON PATH);
    DECLARE @cfSql NVARCHAR(MAX) = N'UPDATE f SET CiId = x.IntoCiId' + CASE WHEN COL_LENGTH(N'sidata.CiFinding', N'ContentHash') IS NOT NULL THEN N', ContentHash = NULL' ELSE N'' END + N'
    FROM sidata.CiFinding f JOIN OPENJSON(@j) WITH (CiId NVARCHAR(64), IntoCiId NVARCHAR(64)) x ON f.CiId = x.CiId
    WHERE NOT EXISTS (SELECT 1 FROM sidata.CiFinding s WHERE s.CiId = x.IntoCiId AND s.FindingKey = f.FindingKey) /* one-statement-ok: only the merged twins of this build (@r) and their survivors */;
    SET @n = @@ROWCOUNT;';
    EXEC sys.sp_executesql @cfSql, N'@j NVARCHAR(MAX), @n INT OUTPUT', @j = @cfj, @n = @fm OUTPUT;
END;
IF OBJECT_ID('sidata.CiFindingState') IS NOT NULL
BEGIN
    -- #1334 the lifecycle's change marks: every row this moves or changes is noted (OUTPUT), marked below where the database has the mark
    DECLARE @lcm TABLE (OwnerKey NVARCHAR(450) NOT NULL, FindingKey NVARCHAR(256) NOT NULL, OldOwner NVARCHAR(450) NULL, OldCi NVARCHAR(64) NULL);
    UPDATE st SET OwnerKey = x.IntoCiId, CiId = x.IntoCiId
    OUTPUT inserted.OwnerKey, inserted.FindingKey, deleted.OwnerKey, deleted.CiId INTO @lcm (OwnerKey, FindingKey, OldOwner, OldCi)
    FROM sidata.CiFindingState st JOIN @r x ON st.OwnerKey = x.CiId
    WHERE NOT EXISTS (SELECT 1 FROM sidata.CiFindingState s WHERE s.OwnerKey = x.IntoCiId AND s.FindingKey = st.FindingKey) /* one-statement-ok: only the merged twins of this build (@r) and their survivors */;
    SET @sm = @@ROWCOUNT;
    -- a finding both had: the survivor's lifecycle row keeps the EARLIER first detection
    UPDATE s SET FirstDetected = st.FirstDetected
    OUTPUT inserted.OwnerKey, inserted.FindingKey, NULL, NULL INTO @lcm (OwnerKey, FindingKey, OldOwner, OldCi)
    FROM sidata.CiFindingState s JOIN @r x ON s.OwnerKey = x.IntoCiId
    JOIN sidata.CiFindingState st ON st.OwnerKey = x.CiId AND st.FindingKey = s.FindingKey
    WHERE st.FirstDetected < s.FirstDetected /* one-statement-ok: only the merged twins of this build (@r) and their survivors */;
    -- the marks: the moved and changed rows get ChangedAt, the keys they left go to the tombstones (a database without the
    -- mark yet: nothing -- the statement text never names the column, so it compiles there)
    IF EXISTS (SELECT 1 FROM @lcm) AND COL_LENGTH('sidata.CiFindingState', 'ChangedAt') IS NOT NULL AND OBJECT_ID('sidata.CiFindingStateGone') IS NOT NULL
    BEGIN
        -- (the noted rows go to the marks as JSON: no temporary table, nothing created or removed by this statement)
        DECLARE @lcmj NVARCHAR(MAX) = (SELECT OwnerKey AS o, FindingKey AS k, OldOwner AS oo, OldCi AS oc FROM @lcm FOR JSON PATH);
        EXEC sp_executesql N'UPDATE s SET ChangedAt = SYSUTCDATETIME() FROM sidata.CiFindingState AS s JOIN (SELECT DISTINCT o, k FROM OPENJSON(@j) WITH (o NVARCHAR(450), k NVARCHAR(256))) AS m ON m.o = s.OwnerKey AND m.k = s.FindingKey /* one-statement-ok: only the rows this merge moved or changed (@lcm) */;
               INSERT sidata.CiFindingStateGone (OwnerKey, FindingKey, CiId) SELECT x.oo, x.k, x.oc FROM OPENJSON(@j) WITH (k NVARCHAR(256), oo NVARCHAR(450), oc NVARCHAR(64)) AS x WHERE x.oo IS NOT NULL;', N'@j NVARCHAR(MAX)', @j = @lcmj;
    END
END;
-- the totals as the data sync counts them (open, not exempted; a retired CI has none), for the CIs this touched
IF OBJECT_ID('sidata.CiFinding') IS NOT NULL AND EXISTS (SELECT 1 FROM @r)
BEGIN
    DECLARE @tot TABLE (CiId NVARCHAR(64) PRIMARY KEY, Score FLOAT, Weighted FLOAT, Cnt INT);
    DECLARE @hasState BIT = CASE WHEN OBJECT_ID('sidata.CiFindingState') IS NULL THEN 0 ELSE 1 END;
    -- a frozen finding (its asset disabled and left out by a setting: Excluded) is not counted open, as the data sync counts it
    INSERT @tot SELECT f.CiId, SUM(ISNULL(f.RiskScore, 0)), SUM(ISNULL(f.WeightedRiskScore, 0)), SUM(CASE WHEN fz.Frozen IS NULL THEN 1 ELSE 0 END)
    FROM sidata.CiFinding f
    OUTER APPLY (SELECT TOP (1) 1 AS Closed FROM sidata.CiFindingState s WHERE @hasState = 1 AND s.OwnerKey = f.CiId AND s.FindingKey = f.FindingKey AND s.State = N'closed') cl
    OUTER APPLY (SELECT TOP (1) 1 AS Frozen FROM sidata.CiFindingState z WHERE @hasState = 1 AND z.OwnerKey = f.CiId AND z.FindingKey = f.FindingKey AND z.Excluded = 1) fz
    WHERE f.CiId IN (SELECT IntoCiId FROM @r) AND ISNULL(f.ExemptionId, N'') = N'' AND cl.Closed IS NULL
    GROUP BY f.CiId /* one-statement-ok: only the merged twins of this build (@r) and their survivors */;
    UPDATE c SET RiskScore = t.Score, WeightedRiskScore = t.Weighted, OpenFindings = ISNULL(t.Cnt, 0)
    FROM sidata.Ci c LEFT JOIN @tot t ON t.CiId = c.CiId
    WHERE c.CiId IN (SELECT IntoCiId FROM @r) /* one-statement-ok: only the merged twins of this build (@r) and their survivors */;
    UPDATE c SET RiskScore = 0, WeightedRiskScore = 0, OpenFindings = 0
    FROM sidata.Ci c JOIN @r x ON x.CiId = c.CiId /* one-statement-ok: only the merged twins of this build (@r) and their survivors */;
END;
COMMIT TRANSACTION;
SELECT (SELECT COUNT(*) FROM @r) AS Retired, (SELECT COUNT(*) FROM @r WHERE Targets > 1) AS IntoSeveral, @fm AS FindingsMoved, @sm AS StatesMoved,
       (SELECT COUNT(*) FROM (SELECT l.Provider, l.NativeId FROM sidata.CiLink l JOIN sidata.Ci c ON c.CiId = l.CiId AND ISNULL(c.Lifecycle, N'') <> N'retired'
                              WHERE l.RecordType <> N'child_resource' AND l.Provider NOT IN (N'cmdb', N'servicenow')
                              GROUP BY l.Provider, l.NativeId HAVING COUNT(DISTINCT l.CiId) > 1) z) AS SharedLive,
       ISNULL(STUFF((SELECT TOP (5) N', ' + l.Provider + N':' + l.NativeId + N' (' + MIN(l.CiId) + N', ' + MAX(l.CiId) + N')'
                     FROM sidata.CiLink l JOIN sidata.Ci c ON c.CiId = l.CiId AND ISNULL(c.Lifecycle, N'') <> N'retired'
                     WHERE l.RecordType <> N'child_resource' AND l.Provider NOT IN (N'cmdb', N'servicenow')
                     GROUP BY l.Provider, l.NativeId HAVING COUNT(DISTINCT l.CiId) > 1
                     ORDER BY l.Provider, l.NativeId FOR XML PATH('')), 1, 2, N''), N'') AS SharedNames;
"@
}

function Get-SICiRetireSql {
    <#
        AFTER A BUILD THAT FINISHED: the CIs that NO current record builds any more are RETIRED -- never deleted (owner
        2026-10-11). A CI is current while one of the records the grouping holds (sidata.CiGroupMember: the records of the
        lookback with a strong identifier) points to it. A CI none of them points to -- its records aged out of the lookback
        (an asset gone; an Azure child resource, now a part of its parent; an Azure type that is not a CI type), or it has no
        record at all (an orphan of an earlier build, last seen never) -- is retired once its last seen is older than
        -FloorDays (Get-SICiRetireDays). A CI the collection scope or a disabled account leaves out still has its records in
        the grouping and is never retired by this. Retired: sidata.Ci Lifecycle and the document's si_lifecycle say
        'retired', its content hash is cleared (a CI that is recorded again is rewritten whole, active), and the change is
        recorded (sidata.CiChange).
        NEVER BECAUSE WE COULD NOT LOOK (owner 2026-12-29): a CI whose records aged out of the lookback is retired only when
        every source that recorded it was read WHOLE after it last recorded it, and within the lookback -- a source that was not read, not read whole
        or that brought nothing keeps the CI as it is and is named (HeldSources). A source that HAS nothing left is proven by the collection:
        its own count said none twice in a row, or a SuperAdmin accepted it on Guards (cfg.InstallState 'SourceRows:<engine>', emptyAt,
        SI-SourceStreak.ps1), after it last recorded the CI and within the lookback. Not known or not readable there = not proven. Left out of that question: the CMDB (it does
        not see assets), Exposure Graph while another source recorded the CI (it mirrors them), and a source the customer
        switched off in the collection scope (-SourcesOff). Such a CI also waits for its own grace period (-GraceDays per
        class), and a CI whose records now build another CI is left to the merge (Get-SICiMergedRetireSql), also when that failed.
        Answers Retired, Orphans (of them, CIs that had no record at all), Held, HeldSources ('provider|type|last read whole').
    #>
    param([int]$FloorDays = 7, [int]$LookbackDays = 0, [hashtable]$GraceDays, [AllowNull()][string[]]$SourcesOff)
    if ($FloorDays -lt 1) { $FloorDays = 1 }
    if ($LookbackDays -le 0) { $LookbackDays = 30; if ($global:SI_ActiveStaleDays -and [int]$global:SI_ActiveStaleDays -gt 0) { $LookbackDays = [int]$global:SI_ActiveStaleDays } }
    if ($null -eq $GraceDays) { $GraceDays = Get-SICiRetireGraceDays }
    if ($null -eq $SourcesOff) { $SourcesOff = @(Get-SICiSourcesOff) }
    $off = @(@($SourcesOff | ForEach-Object { ([string]$_).Trim().ToLowerInvariant() } | Where-Object { $_ -match '^[a-z0-9_-]+$' } | Sort-Object -Unique) + @('cmdb', 'servicenow') | ForEach-Object { "N'$_'" }) -join ', '
    $graceSql = 'CASE c.Class'
    foreach ($k in @($GraceDays.Keys | Where-Object { [string]$_ -match '^[a-z_]+$' -and [string]$_ -ne 'other' } | Sort-Object)) { $graceSql += (" WHEN N'{0}' THEN {1}" -f $k, [int]$GraceDays[$k]) }
    $graceSql += (' ELSE {0} END' -f [int]$GraceDays['other'])
    @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @floor DATETIME2(3) = DATEADD(day, -$FloorDays, SYSUTCDATETIME());
DECLARE @since DATETIME2(3) = DATEADD(day, -$LookbackDays, SYSUTCDATETIME());
DECLARE @held INT = 0, @heldSources NVARCHAR(2000) = N'';
DECLARE @r TABLE (CiId NVARCHAR(64) NOT NULL PRIMARY KEY, OldLifecycle NVARCHAR(16) NULL, LastSeen DATETIME2(3) NULL, Orphan BIT NOT NULL);
INSERT @r (CiId, OldLifecycle, LastSeen, Orphan)
SELECT c.CiId, c.Lifecycle, c.LastSeen,
       CASE WHEN EXISTS (SELECT 1 FROM sidata.CiRecord r0 WHERE r0.CiId = c.CiId) THEN 0 ELSE 1 END
FROM sidata.Ci c
WHERE ISNULL(c.Lifecycle, N'') <> N'retired'
  AND (c.LastSeen IS NULL OR c.LastSeen < @floor)
  AND NOT EXISTS (SELECT 1 FROM sidata.CiGroupMember m JOIN sidata.CiRecord r ON r.RecordKey = m.RecordKey WHERE r.CiId = c.CiId)
  -- its records build another CI now: that is a merge, tried again by the next build
  -- (a record whose id is too long is stored under the fingerprint of it, SI-RecordSql.ps1 Get-SIRecordStoredKey: both forms)
  AND NOT EXISTS (SELECT 1 FROM sidata.CiLink l
                  CROSS APPLY (VALUES (l.Provider + N':' + l.NativeId),
                                      (CASE WHEN LEN(l.NativeId) > 128 THEN l.Provider + N':sha256:' + LOWER(CONVERT(NVARCHAR(64), HASHBYTES('SHA2_256', CAST(LOWER(LTRIM(RTRIM(l.NativeId))) AS NVARCHAR(4000))), 2)) END)) rk (K)
                  JOIN sidata.CiRecord r2 ON r2.RecordKey = rk.K
                  JOIN sidata.Ci d ON d.CiId = r2.CiId AND ISNULL(d.Lifecycle, N'') <> N'retired'
                  WHERE l.CiId = c.CiId AND l.RecordType <> N'child_resource' AND r2.CiId <> c.CiId
                    AND EXISTS (SELECT 1 FROM sidata.CiGroupMember m2 WHERE m2.RecordKey = r2.RecordKey))
  -- its own grace period, when its records aged out of the lookback
  AND NOT (c.LastSeen >= DATEADD(day, -($graceSql), SYSUTCDATETIME())
           AND EXISTS (SELECT 1 FROM sidata.CiRecord ra WHERE ra.CiId = c.CiId AND ra.CollectionTime < @since));
IF EXISTS (SELECT 1 FROM @r WHERE Orphan = 0)
BEGIN
    -- the sources that recorded these CIs and have not since: per CI and source, when it last recorded the CI
    DECLARE @q TABLE (CiId NVARCHAR(64) NOT NULL, Provider NVARCHAR(32) NOT NULL, RecordType NVARCHAR(64) NOT NULL, At DATETIME2(3) NOT NULL);
    INSERT @q (CiId, Provider, RecordType, At)
    SELECT r0.CiId, r0.Provider, ISNULL(r0.RecordType, N''), MAX(r0.CollectionTime)
    FROM @r x JOIN sidata.CiRecord r0 ON r0.CiId = x.CiId
    WHERE r0.CollectionTime < @since AND r0.Provider NOT IN ($off)
    GROUP BY r0.CiId, r0.Provider, ISNULL(r0.RecordType, N'');
    DELETE q FROM @q q WHERE q.Provider = N'eg' AND EXISTS (SELECT 1 FROM @q o WHERE o.CiId = q.CiId AND o.Provider <> N'eg');
    -- the newest time each of those sources was read whole: every record of that collection says complete, or it is registered good
    DECLARE @w TABLE (Provider NVARCHAR(32) NOT NULL, RecordType NVARCHAR(64) NOT NULL, WholeAt DATETIME2(3) NOT NULL);
    INSERT @w (Provider, RecordType, WholeAt)
    SELECT r.Provider, ISNULL(r.RecordType, N''), r.CollectionTime FROM sidata.CiRecord r
    WHERE r.Provider IN (SELECT Provider FROM @q)
    GROUP BY r.Provider, ISNULL(r.RecordType, N''), r.CollectionTime HAVING MIN(CAST(ISNULL(r.Complete, 0) AS INT)) = 1;
    IF OBJECT_ID('sidata.RecordCollection') IS NOT NULL
    BEGIN
        -- a record moves to the time it is recorded again, so what is left of a held night can say "complete" later: from the first
        -- registered collection of a source on, only the register says which of them was read whole
        DELETE w FROM @w w WHERE EXISTS (SELECT 1 FROM sidata.RecordCollection rc WHERE rc.Provider = w.Provider AND rc.RecordType = w.RecordType AND rc.CollectionTime <= w.WholeAt);
        INSERT @w (Provider, RecordType, WholeAt)
        SELECT rc.Provider, rc.RecordType, MAX(rc.CollectionTime) FROM sidata.RecordCollection rc
        WHERE rc.State = N'good' AND rc.Records > 0 AND rc.Provider IN (SELECT Provider FROM @q)
        GROUP BY rc.Provider, rc.RecordType;
    END
    -- (Azure is one read for all its record types: a type that has no asset left is proven by the read of the others)
    DELETE q FROM @q q WHERE EXISTS (SELECT 1 FROM @w w WHERE w.Provider = q.Provider AND (w.RecordType = q.RecordType OR w.Provider = N'azure') AND w.WholeAt > q.At AND w.WholeAt >= @since);
    -- a source that has nothing left writes no record and no register row: the collection keeps when that was last PROVEN. A feed that
    -- more than one source writes is only empty when each of them is. Feeds not named here have no such proof and stay held
    IF OBJECT_ID('cfg.InstallState') IS NOT NULL AND EXISTS (SELECT 1 FROM @q)
    BEGIN
        DECLARE @e TABLE (Engine NVARCHAR(64) NOT NULL, Source NVARCHAR(64) NOT NULL, EmptyAt DATETIME2(3) NULL);
        INSERT @e (Engine, Source, EmptyAt)
        SELECT SUBSTRING(s.Name, 12, 64), LEFT(j.[key], 64), TRY_CONVERT(DATETIME2(3), CASE WHEN JSON_VALUE(o.V, '$.rows') = N'0' THEN NULLIF(JSON_VALUE(o.V, '$.emptyAt'), N'') END, 127)
        FROM (SELECT Name, CASE WHEN ISJSON(Value) = 1 THEN Value ELSE N'{}' END AS V FROM cfg.InstallState WHERE Name LIKE N'SourceRows:%') s CROSS APPLY OPENJSON(s.V) j
        CROSS APPLY (SELECT CASE WHEN j.[type] = 5 THEN j.[value] ELSE N'{}' END AS V) o;
        DECLARE @m TABLE (Engine NVARCHAR(64) NOT NULL, Source NVARCHAR(64) NOT NULL, Provider NVARCHAR(32) NOT NULL, RecordType NVARCHAR(64) NOT NULL);
        INSERT @m (Engine, Source, Provider, RecordType) VALUES
            (N'endpoint', N'MDE', N'mde', N'device'), (N'endpoint', N'Entra', N'entra', N'device'), (N'identity', N'EntraUsers', N'entra', N'user'),
            (N'identity', N'EntraServicePrincipals', N'entra', N'service_principal'), (N'azure', N'AzureResources', N'azure', N'*'),
            (N'endpoint', N'ExposureGraph', N'eg', N'device'), (N'endpoint', N'EndpointEG', N'eg', N'device'), (N'azure', N'ExposureGraph', N'eg', N'azure_resource'), (N'publicip', N'Shodan', N'shodan', N'public_ip');
        DELETE q FROM @q q
        WHERE EXISTS (SELECT 1 FROM @m m WHERE m.Provider = q.Provider AND m.RecordType IN (q.RecordType, N'*'))
          AND NOT EXISTS (SELECT 1 FROM @m m WHERE m.Provider = q.Provider AND m.RecordType IN (q.RecordType, N'*')
                          AND NOT EXISTS (SELECT 1 FROM @e e WHERE e.Engine = m.Engine AND e.Source = m.Source AND e.EmptyAt > q.At AND e.EmptyAt >= @since));
    END
    DELETE x FROM @r x WHERE x.CiId IN (SELECT CiId FROM @q);
    SET @held = @@ROWCOUNT;
    SET @heldSources = ISNULL(LEFT(STUFF((SELECT N';' + s.Provider + N'|' + s.RecordType + N'|' + ISNULL((SELECT CONVERT(NVARCHAR(10), MAX(w.WholeAt), 23) FROM @w w WHERE w.Provider = s.Provider AND w.RecordType = s.RecordType), N'')
        FROM (SELECT DISTINCT Provider, RecordType FROM @q) s ORDER BY s.Provider, s.RecordType FOR XML PATH('')), 1, 1, N''), 2000), N'');
END;
BEGIN TRANSACTION;
IF OBJECT_ID('sidata.CiChange') IS NOT NULL
    INSERT sidata.CiChange (CiId, Field, OldValue, NewValue, Source, Reason, RunId)
    SELECT x.CiId, N'si_lifecycle', x.OldLifecycle, N'retired', N'ci_build',
           CASE WHEN x.LastSeen IS NULL OR x.LastSeen < '19010101' THEN N'no source records it' ELSE LEFT(N'not seen since ' + CONVERT(NVARCHAR(10), x.LastSeen, 23), 512) END,
           LEFT(@run, 64)
    FROM @r x;
UPDATE c SET Lifecycle = N'retired', ContentHash = NULL, UpdatedAt = SYSUTCDATETIME(),
       DocJson = CASE WHEN ISJSON(c.DocJson) = 1 THEN JSON_MODIFY(JSON_MODIFY(JSON_MODIFY(c.DocJson, '$.si_lifecycle', N'retired'),
                      '$.si_lifecycle_since', CONVERT(NVARCHAR(30), SYSUTCDATETIME(), 127) + N'Z'),
                      '$.si_lifecycle_reason', CASE WHEN x.LastSeen IS NULL OR x.LastSeen < '19010101' THEN N'retired: no source records it any more'
                                                    ELSE N'retired: no source records it any more (not seen since ' + CONVERT(NVARCHAR(10), x.LastSeen, 23) + N')' END)
                 ELSE c.DocJson END
FROM sidata.Ci c JOIN @r x ON x.CiId = c.CiId;
COMMIT TRANSACTION;
SELECT (SELECT COUNT(*) FROM @r) AS Retired, (SELECT COUNT(*) FROM @r WHERE Orphan = 1) AS Orphans, @held AS Held, @heldSources AS HeldSources;
"@
}

function Get-SICiCleanDocSql {
    <#
        #534 the stored documents of one batch's CLEAN CIs (@b) -- only when the build must hand every CI on (Risk Analysis
        building the CIs in its own run, the CI workbook): a skipped CI is read back as the last build wrote it.
    #>
    @'
SET NOCOUNT ON;
SELECT t.CiId, t.DocJson FROM sidata.Ci t
WHERE t.DocJson IS NOT NULL
  AND t.CiId IN (SELECT r.CiId FROM sidata.CiGroupMember m JOIN sidata.CiRecord r ON r.RecordKey = m.RecordKey WHERE m.BatchNo = CAST(@b AS INT) AND m.Dirty = 0 AND r.CiId IS NOT NULL)
  AND NOT EXISTS (SELECT 1 FROM sidata.CiRecord r2 JOIN sidata.CiGroupMember m2 ON m2.RecordKey = r2.RecordKey WHERE r2.CiId = t.CiId AND m2.Dirty = 1);
'@
}

function Get-SICiLedgerChangedSql {
    <#
        #534 on the IDENTITY LEDGER's connection (it may be another database): the anchors written AFTER the last build
        started (@sinceText, ISO) -- a new or re-pointed anchor sets LastSeen -- and the ids superseded since then (old and
        new). Kind anchor | id. The last build's OWN writes carry its start time exactly (the ledger keeps whole seconds:
        @since is rounded the way the column rounds it) and are left out: they are what that build already built.
    #>
    @'
SET NOCOUNT ON;
DECLARE @since DATETIME2(0) = CAST(TRY_CONVERT(DATETIME2(3), NULLIF(@sinceText, N''), 127) AS DATETIME2(0));
IF @since IS NULL
    SELECT CAST(NULL AS NVARCHAR(16)) AS Kind, CAST(NULL AS NVARCHAR(64)) AS T, CAST(NULL AS NVARCHAR(450)) AS V, CAST(NULL AS NVARCHAR(64)) AS C WHERE 1 = 0;
ELSE
    SELECT N'anchor' AS Kind, o.IdentifierType AS T, o.IdentifierValue AS V, o.SI_CorrelationId AS C FROM si.ObjectIdentity o WHERE o.LastSeen > @since
    UNION ALL SELECT N'id', NULL, NULL, s.OldId FROM si.ObjectIdentitySuperseded s WHERE s.SupersededAt > @since
    UNION ALL SELECT N'id', NULL, NULL, s.NewId FROM si.ObjectIdentitySuperseded s WHERE s.SupersededAt > @since;
'@
}

function ConvertTo-SICiLedgerChanges {
    <#
        PURE. The changed-ledger rows (Get-SICiLedgerChangedSql, or a blob ledger's entries first seen since the last build)
        -> @{ Keys = [ { t; v } ] (identifier type + lower-cased value); CiIds = [ id ] }.
    #>
    param([AllowEmptyCollection()][object[]]$Rows = @())
    $k = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $c = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $keys = New-Object System.Collections.Generic.List[object]
    foreach ($r in $Rows) {
        if ($null -eq $r) { continue }
        $t = [string](Get-SIItemValue $r 'T'); $v = ([string](Get-SIItemValue $r 'V')).ToLowerInvariant(); $id = [string](Get-SIItemValue $r 'C')
        if ($t -and $v -and $k.Add("$t|$v")) { $keys.Add([ordered]@{ t = $t; v = $v }) }
        if ($id) { [void]$c.Add($id) }
    }
    [pscustomobject]@{ Keys = $keys.ToArray(); CiIds = [string[]]@($c) }
}

function Get-SICiStateAllSql {
    <# #534 every build-state value in one read: Name, Value (the CarryOn* values: what a build that rebuilds every CI is
       building with -- Test-SICiCarryOn). #>
    @'
SET NOCOUNT ON;
SELECT Name, Value FROM sidata.CiBuildState WHERE Name IN (N'LastFullPost', N'LastFullBuild', N'BuildFingerprint', N'LastBuildStatus', N'LastBuildStart', N'PostContract',
    N'CarryOnFingerprint', N'CarryOnPostContract', N'CarryOnFullPost', N'CarryOnSince', N'PostWhereKnown');
'@
}

function Get-SICiStateSetSql {
    <# #534 several build-state values in one statement: @j = [{ n; v }]. #>
    @'
SET NOCOUNT ON;
MERGE sidata.CiBuildState AS t USING (SELECT LEFT(x.n, 64) AS Name, LEFT(x.v, 400) AS Value FROM OPENJSON(@j) WITH (n NVARCHAR(128), v NVARCHAR(MAX)) x WHERE x.n IS NOT NULL) AS s
ON t.Name = s.Name
WHEN MATCHED THEN UPDATE SET Value = s.Value, UpdatedAt = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (s.Name, s.Value);
SELECT @@ROWCOUNT AS Written;
'@
}

function ConvertTo-SICiCanonicalText {
    <#
        PURE. Any value as one deterministic text: dictionary keys and object properties in ORDINAL order, datetimes as UTC
        ISO, numbers invariant. The same content gives the same text in every process (a .NET hashtable's own order
        differs per process) -- the build fingerprint hashes it. -Skip: property names left out (cache bookkeeping).
    #>
    param($Value, [string[]]$Skip = @())
    $sb = New-Object System.Text.StringBuilder
    $stack = New-Object System.Collections.Generic.Stack[object]
    $stack.Push(@('v', $Value, 0))
    while ($stack.Count -gt 0) {
        $e = $stack.Pop()
        if ($e[0] -eq 't') { [void]$sb.Append([string]$e[1]); continue }
        $v = $e[1]; $d = [int]$e[2]
        if ($d -gt 40) { [void]$sb.Append('~'); continue }
        if ($null -eq $v) { [void]$sb.Append('null'); continue }
        if ($v -is [string]) { [void]$sb.Append('"').Append($v.Replace('\', '\\').Replace('"', '\"')).Append('"'); continue }
        if ($v -is [bool]) { [void]$sb.Append($(if ($v) { 'true' } else { 'false' })); continue }
        if ($v -is [datetime]) { [void]$sb.Append($v.ToUniversalTime().ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)); continue }
        if ($v -is [datetimeoffset]) { [void]$sb.Append($v.UtcDateTime.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)); continue }
        if ($v -is [ValueType]) { [void]$sb.Append([Convert]::ToString($v, [System.Globalization.CultureInfo]::InvariantCulture)); continue }
        if ($v -is [scriptblock] -or $v -is [regex]) { [void]$sb.Append('"').Append($v.ToString()).Append('"'); continue }
        $names = $null; $vals = $null
        if ($v -is [System.Collections.IDictionary]) {
            $names = [string[]]@($v.Keys | ForEach-Object { [string]$_ })
            $vals = @{}; foreach ($k in $v.Keys) { $vals[[string]$k] = $v[$k] }
        } elseif ($v -is [System.Management.Automation.PSCustomObject]) {
            $names = [string[]]@($v.PSObject.Properties | ForEach-Object { $_.Name })
            $vals = @{}; foreach ($p in $v.PSObject.Properties) { $vals[$p.Name] = $p.Value }
        }
        if ($null -ne $names) {
            [Array]::Sort($names, [StringComparer]::Ordinal)
            $keep = @($names | Where-Object { $Skip -notcontains $_ })
            # pushed in reverse: the stack pops them in order
            $stack.Push(@('t', '}'))
            for ($i = $keep.Count - 1; $i -ge 0; $i--) {
                $n = [string]$keep[$i]
                $stack.Push(@('v', $vals[$n], ($d + 1)))
                $stack.Push(@('t', ('"' + $n + '":')))
                if ($i -gt 0) { $stack.Push(@('t', ',')) }
            }
            $stack.Push(@('t', '{'))
            continue
        }
        if ($v -is [System.Collections.IEnumerable]) {
            $items = @($v)
            $stack.Push(@('t', ']'))
            for ($i = $items.Count - 1; $i -ge 0; $i--) {
                $stack.Push(@('v', $items[$i], ($d + 1)))
                if ($i -gt 0) { $stack.Push(@('t', ',')) }
            }
            $stack.Push(@('t', '['))
            continue
        }
        [void]$sb.Append('"').Append([string]$v).Append('"')
    }
    $sb.ToString()
}

function Get-SICiBuildLogicFiles {
    <# PURE. The scripts a CI is made by (relative to engine\data-model) -- what Get-SICiBuildLogicHash hashes, in order. #>
    @('SI-CiBuild.ps1', 'SI-CiBuildRun.ps1', 'SI-CiBuildLanes.ps1', 'SI-CiBuildSql.ps1', 'SI-CiEnrich.ps1', 'SI-CiRules.ps1', 'SI-FieldResolution.ps1', 'SI-Conditions.ps1', 'SI-CiGraph.ps1', 'identity\SI-ObjectIdentity.ps1', 'SI-Classification.ps1', 'SI-CiLifecycle.ps1', 'SI-CiCutoff.ps1')
}

function Get-SICiBuildLogicHash {
    <#
        The CI build's LOGIC as one SHA-256: the code tokens (comments left out, line endings irrelevant) of the scripts a CI is
        made by -- SI-CiBuild*.ps1, the enrichment, the rules, field resolution, conditions, identity. The two version lines
        ($script:SICiBuildVersion / $script:SICiBuildLogicHash) are left out. NOT part of the build fingerprint (a release
        never rebuilds every CI by itself): the guard test compares it with $script:SICiBuildLogicHash, so a change to the
        logic makes the developer decide -- bump $script:SICiBuildVersion when CIs come out different, else re-baseline.
    #>
    param([string]$Root = $PSScriptRoot)
    $files = Get-SICiBuildLogicFiles
    $sb = New-Object System.Text.StringBuilder
    foreach ($f in $files) {
        # the label keeps its '\' (the same hash everywhere); the file is read by the OS's separator (Linux reads 'identity/...')
        $p = [IO.Path]::Combine($Root, $f.Replace('\', [string][IO.Path]::DirectorySeparatorChar))
        [void]$sb.Append('#file ').Append($f).Append("`n")
        if (-not [IO.File]::Exists($p)) { [void]$sb.Append("missing`n"); continue }
        $text = [regex]::Replace([IO.File]::ReadAllText($p), '(?m)^\s*\$script:SICiBuild(Version|LogicHash)\s*=.*$', '')
        $tokens = $null; $errs = $null
        $null = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tokens, [ref]$errs)
        foreach ($t in $tokens) {
            if ($t.Kind -eq [System.Management.Automation.Language.TokenKind]::Comment -or $t.Kind -eq [System.Management.Automation.Language.TokenKind]::NewLine -or $t.Kind -eq [System.Management.Automation.Language.TokenKind]::EndOfInput) { continue }
            [void]$sb.Append($t.Text.Replace("`r`n", "`n")).Append(' ')
        }
        [void]$sb.Append("`n")
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { ([System.BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($sb.ToString()))) -replace '-', '').ToLowerInvariant() } finally { $sha.Dispose() }
}

function Get-SICiBuildFingerprint {
    <#
        PURE. #534 a fingerprint of everything a CI is made of besides its records and the owning CMDB's items -- the data model
        (field catalog, mappings, risk factors, lists, trust, the criticality / sensitivity mapping, coverage), the CI rules,
        the CMDB OWNER (SIWeb_CmdbSource), the internet-exposed ranges setting, the lookback, the time thresholds and the
        build VERSION ($script:SICiBuildVersion -- bumped only when a change alters what a CI looks like; a release that does
        not is incremental). The CMDB's items are NOT in it: a changed, new or gone CMDB item dirties only the groups that use
        it (Get-SICiDirtySql step 6). Same fingerprint = a CI built now from the same records and CMDB items is the same CI.
        Like the privilege tier classifier's input fingerprint (#528). Returns 'sha256:<hex>'.
    #>
    param($Model, [AllowEmptyCollection()][object[]]$Rules = @(), [string]$CmdbOwner = '', [AllowEmptyCollection()][object[]]$Thresholds = @(),
          [int]$LookbackDays = 30, [int]$BuildVersion = $script:SICiBuildVersion, [string]$ExposedRanges = '',
          # 60.5.0d the collection scope per provider (Get-SICiCollectionScope): a scope change rebuilds every CI once, so every
          # record a provider last listed before the change is frozen at once
          [string]$CollectionScope = '',
          # the hash of the customer's correlation decisions (Get-SICiDecisionHash); '' = none, and the fingerprint is exactly as without them
          [string]$DecisionsHash = '')
    $parts = New-Object System.Collections.Generic.List[string]
    $parts.Add('buildVersion=' + $BuildVersion); $parts.Add('owner=' + $CmdbOwner); $parts.Add('lookback=' + $LookbackDays); $parts.Add('ranges=' + $ExposedRanges)
    if ($CollectionScope) { $parts.Add('scope=' + $CollectionScope) }
    if ($DecisionsHash) { $parts.Add('decisions=' + $DecisionsHash) }
    $parts.Add('thresholds=' + (@($Thresholds | Where-Object { $_ } | ForEach-Object { '{0}:{1}' -f $_.Field, $_.Seconds }) -join ','))
    if ($Model) {
        [string[]]$names = @($Model.Keys | ForEach-Object { [string]$_ }); [Array]::Sort($names, [StringComparer]::Ordinal)
        foreach ($n in $names) {
            if ($n -in 'Root', 'States') { continue }
            $parts.Add(('model.{0}={1}' -f $n, (ConvertTo-SICiCanonicalText $Model[$n])))
        }
    }
    $parts.Add('rules=' + (ConvertTo-SICiCanonicalText @($Rules)))
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { 'sha256:' + ([System.BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes(($parts -join "`n")))) -replace '-', '').ToLowerInvariant() } finally { $sha.Dispose() }
}

# ---------------------------------------------------------------------------------------------------------------------
# THE OWNING CMDB PER CI (#534 follow-up, owner 2026-10-10: the CMDB out of the fingerprint). A CI looks the owning CMDB up
# by its CMDB id (a rule sets it), its Azure resource id, its Entra object id and its FQDN (Set-SICiCmdb). Every lookup key a
# built CI used is kept per record (sidata.CiCmdbUse); the content hash of the CMDB item behind every key of the index is
# kept per build (sidata.CiCmdbKey). A key whose item is new, changed (in the fields that reach a CI) or gone since the last
# build dirties only the groups that used it.
# ---------------------------------------------------------------------------------------------------------------------

# the fields of a CMDB item that reach a CI (Set-SICiCmdb's names, both the CMDB cache's and an external owner's records)
$script:SICiCmdbReachFields = @('id', 'RowKey', 'si_cmdb_id', 'cmdb_record_id', 'servicenow_sys_id', 'si_cmdb_name', 'name', 'cmdbName', 'si_cmdb_class', 'class', 'Class', 'sys_class_name',
    'si_cmdb_criticality', 'criticality', 'Criticality', 'si_cmdb_data_sensitivity', 'dataSensitivity', 'DataSensitivity', 'si_cmdb_environment', 'environment', 'Environment',
    'si_cmdb_owner', 'owner', 'Owner', 'OwnerMail', 'si_cmdb_owner_department', 'department', 'Department', 'si_cmdb_service', 'service', 'serviceName',
    'si_cmdb_support_group', 'supportGroup', 'SupportGroup', 'support_group')

function Get-SICiCmdbKey {
    <# PURE. One CMDB lookup key: '<kind>|<value>' in lower case (svc | arm | entra | fqdn); a key too long to index is hashed. #>
    param([Parameter(Mandatory)][string]$Kind, [AllowNull()][AllowEmptyString()][string]$Value)
    $v = ([string]$Value).Trim().ToLowerInvariant()
    if (-not $v) { return '' }
    $k = $Kind + '|' + $v
    if ($k.Length -le 400) { return $k }   # with a 450-character record key the pair stays inside 1,700 bytes
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ($Kind + '|sha:' + (([System.BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($v))) -replace '-', '').ToLowerInvariant())) } finally { $sha.Dispose() }
}

function Get-SICiCmdbItemHash {
    <# PURE. The content hash (32 hex) of the fields of a CMDB item that reach a CI -- a column nothing reads changes nothing. #>
    param($Item)
    if ($null -eq $Item) { return '' }
    $o = [ordered]@{}
    foreach ($f in $script:SICiCmdbReachFields) { $v = Get-SIItemValue $Item $f; if (-not (Test-SIValueEmpty $v)) { $o[$f] = [string]$v } }
    (Get-SIContentHash -Item $o).Substring(0, 32)
}

function Get-SICiCmdbKeyHashes {
    <#
        PURE. The owning CMDB's index (New-SICiCmdbIndex / New-SICiCmdbIndexFromRecords) -> every lookup key with the hash of
        the item behind it: [{ k; h }] in ordinal key order (the @ck of Get-SICiDirtySql / Get-SICiCmdbKeySaveSql).
    #>
    param([hashtable]$Index)
    $out = New-Object 'System.Collections.Generic.SortedDictionary[string,string]' ([StringComparer]::Ordinal)
    if ($null -eq $Index) { return @() }
    foreach ($pair in @(@('Services', 'svc'), @('ByArm', 'arm'), @('ByEntra', 'entra'), @('ByFqdn', 'fqdn'))) {
        $map = $Index[$pair[0]]
        if ($null -eq $map) { continue }
        foreach ($k in @($map.Keys)) {
            $key = Get-SICiCmdbKey -Kind $pair[1] -Value ([string]$k)
            if ($key) { $out[$key] = Get-SICiCmdbItemHash -Item $map[$k] }
        }
    }
    @(foreach ($e in $out.GetEnumerator()) { [ordered]@{ k = $e.Key; h = $e.Value } })
}

function Get-SICiCmdbRefKeys {
    <#
        PURE. The CMDB lookup keys a built CI used (Set-SICiCmdb): its CMDB id, its Azure resource id link, its Entra object id
        link and its FQDN -- whether an item was found or not (a CMDB item that appears later for the key dirties the CI).
    #>
    param([Parameter(Mandatory)]$Ci)
    $keys = New-Object System.Collections.Generic.List[string]
    foreach ($pair in @(@('si_cmdb_id', 'svc'), @('si_link_azure', 'arm'), @('si_link_entra', 'entra'), @('si_fqdn', 'fqdn'))) {
        foreach ($v in @(Get-SIItemValue $Ci $pair[0])) {
            if ($null -eq $v -or -not ($v -is [string] -or $v -is [ValueType])) { continue }
            $k = Get-SICiCmdbKey -Kind $pair[1] -Value ([string]$v)
            if ($k -and -not $keys.Contains($k)) { $keys.Add($k) }
        }
    }
    # #496 the business-service keys the CI used (its CMDB page links, the service model rules, each service it is in)
    if (Test-Path -Path 'function:Get-SICiServiceRefKeys') {
        foreach ($k in (Get-SICiServiceRefKeys -Ci $Ci)) { if ($k -and -not $keys.Contains($k)) { $keys.Add($k) } }
    }
    $keys.ToArray()
}

function Get-SICiCmdbRefs {
    <# PURE. A batch's CI documents -> the CMDB refs of their records: Refs [{ RecordKey; RefKey }], RecordKeys (replaced). #>
    param([AllowEmptyCollection()][object[]]$Docs = @())
    $refs = New-Object System.Collections.Generic.List[object]
    $rks = New-Object System.Collections.Generic.List[string]
    foreach ($d in $Docs) {
        if ($null -eq $d) { continue }
        $rk = @(@($d['si_linked_objects']) | Where-Object { $null -ne $_ -and $_.record_key } | ForEach-Object { [string]$_.record_key })
        foreach ($r in $rk) { $rks.Add($r) }
        foreach ($k in (Get-SICiCmdbRefKeys -Ci $d)) { foreach ($r in $rk) { $refs.Add([ordered]@{ RecordKey = $r; RefKey = $k }) } }
    }
    [pscustomobject]@{ Refs = $refs.ToArray(); RecordKeys = $rks.ToArray() }
}

function Get-SICiCmdbRefWriteSql {
    <# The CMDB lookup keys one batch's records used: @rk = their record keys (replaced), @r = [{ RecordKey; RefKey }]. #>
    @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
BEGIN TRANSACTION;
DELETE f FROM sidata.CiCmdbUse f JOIN (SELECT DISTINCT LEFT(x.value, 450) AS RecordKey FROM OPENJSON(@rk) x) k ON k.RecordKey = f.RecordKey;
INSERT sidata.CiCmdbUse (RecordKey, RefKey)
SELECT DISTINCT LEFT(x.RecordKey, 450), LEFT(x.RefKey, 400) FROM OPENJSON(@r) WITH (RecordKey NVARCHAR(450), RefKey NVARCHAR(400)) x
WHERE x.RecordKey IS NOT NULL AND x.RefKey IS NOT NULL AND x.RefKey <> N'';
COMMIT TRANSACTION;
SELECT @@ROWCOUNT AS Written;
'@
}

# what of the owning CMDB's item a CI stores (Set-SICiCmdb) -- read back when the CMDB can not be read whole
$script:SICiCmdbKeptFields = @('si_cmdb_name', 'si_cmdb_class', 'si_cmdb_criticality', 'si_cmdb_data_sensitivity', 'si_cmdb_environment', 'si_cmdb_owner', 'si_cmdb_owner_department', 'si_cmdb_service', 'si_cmdb_support_group')

function Get-SICiCmdbKeptSql {
    <# The CMDB values the last build stored on a batch's CIs (@ids = [ "CiId" ]), of the CMDB that owns them now (@owner):
       CiId, si_cmdb_id, si_cmdb_match_rule and $script:SICiCmdbKeptFields. A CI without a CMDB item answers no row. #>
    $cols = @(foreach ($f in @('si_cmdb_id', 'si_cmdb_match_rule') + $script:SICiCmdbKeptFields) { "JSON_VALUE(t.DocJson, '$.{0}') AS {0}" -f $f }) -join ', '
    @"
SET NOCOUNT ON;
SELECT t.CiId, $cols FROM sidata.Ci t
JOIN (SELECT DISTINCT LEFT(x.value, 64) AS CiId FROM OPENJSON(@ids) x WHERE x.value IS NOT NULL) k ON k.CiId = t.CiId
WHERE CASE WHEN ISJSON(t.DocJson) = 1 THEN JSON_VALUE(t.DocJson, '$.si_cmdb_source') END = @owner;
"@
}

function Get-SICiCmdbKeyStaleSql {
    <# A batch built while the owning CMDB could not be read whole: the CMDB keys its CIs used (@r = [{ RecordKey; RefKey }])
       lose their stored hash, so the next whole read finds them changed and builds those CIs again (Get-SICiDirtySql). The
       business services' keys (bsvc...) are not the CMDB's and stay. #>
    @'
SET NOCOUNT ON;
UPDATE s SET Hash = '' FROM sidata.CiCmdbKey s
JOIN (SELECT DISTINCT LEFT(x.RefKey, 400) AS RefKey FROM OPENJSON(@r) WITH (RefKey NVARCHAR(400)) x
      WHERE x.RefKey LIKE N'svc|%' OR x.RefKey LIKE N'arm|%' OR x.RefKey LIKE N'entra|%' OR x.RefKey LIKE N'fqdn|%') k ON k.RefKey = s.RefKey
WHERE ISNULL(s.Hash, '') <> '';
SELECT @@ROWCOUNT AS Stale;
'@
}

function Get-SICiCmdbLastReadSql {
    <# What the last whole read of the owning CMDB left: HadItems (1 = its keys are stored), EmptyRead ('1' = the read before this
       one was whole and empty, and was not taken yet). #>
    @'
SET NOCOUNT ON;
SELECT CASE WHEN EXISTS (SELECT 1 FROM sidata.CiCmdbKey k WHERE k.RefKey LIKE N'svc|%' OR k.RefKey LIKE N'arm|%' OR k.RefKey LIKE N'entra|%' OR k.RefKey LIKE N'fqdn|%') THEN 1 ELSE 0 END AS HadItems,
       (SELECT s.Value FROM sidata.CiBuildState s WHERE s.Name = N'CmdbEmptyRead') AS EmptyRead;
'@
}

function Get-SICiServiceKeyCarrySql {
    <# The business services could not be read in this build: their keys go into the build's stage as the last whole read stored
       them, so none of them counts as gone or changed, and none is lost when the keys are saved. #>
    @'
SET NOCOUNT ON;
INSERT sidata.CiBuildStage (Kind, K, H)
SELECT N'ck', s.RefKey, s.Hash FROM sidata.CiCmdbKey s
WHERE s.RefKey LIKE N'bsvc%' AND NOT EXISTS (SELECT 1 FROM sidata.CiBuildStage c WHERE c.Kind = N'ck' AND c.K = s.RefKey);
SELECT @@ROWCOUNT AS Carried;
'@
}

function Get-SICiServiceKeyStaleSql {
    <# A batch built while the business services could not be read (@r = [{ RecordKey; RefKey }]): the service keys its CIs used
       lose their hash, in the stage and in what is stored, so the next whole read builds those CIs again. #>
    @'
SET NOCOUNT ON;
DECLARE @k TABLE (K NVARCHAR(400) NOT NULL PRIMARY KEY);
INSERT @k SELECT DISTINCT LEFT(x.RefKey, 400) FROM OPENJSON(@r) WITH (RefKey NVARCHAR(400)) x WHERE x.RefKey LIKE N'bsvc%';
UPDATE c SET H = '' FROM sidata.CiBuildStage c JOIN @k k ON k.K = c.K WHERE c.Kind = N'ck' AND ISNULL(c.H, '') <> '';
UPDATE s SET Hash = '' FROM sidata.CiCmdbKey s JOIN @k k ON k.K = s.RefKey WHERE ISNULL(s.Hash, '') <> '';
SELECT @@ROWCOUNT AS Stale;
'@
}

function Get-SICiCmdbKeySaveSql {
    <# After a build that finished: the owning CMDB's lookup keys and item hashes as this build saw them (@ck = [{ k; h }]).
       -FromStage (#639): read from sidata.CiBuildStage (Kind 'ck', staged in chunks) instead of @ck. #>
    param([switch]$FromStage)
    if ($FromStage) {
        return @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
BEGIN TRANSACTION;
DELETE s FROM sidata.CiCmdbKey s WHERE NOT EXISTS (SELECT 1 FROM sidata.CiBuildStage c WHERE c.Kind = N'ck' AND c.K = s.RefKey);
UPDATE s SET Hash = c.H FROM sidata.CiCmdbKey s JOIN sidata.CiBuildStage c ON c.Kind = N'ck' AND c.K = s.RefKey WHERE ISNULL(s.Hash, '') <> ISNULL(c.H, '');
INSERT sidata.CiCmdbKey (RefKey, Hash) SELECT c.K, c.H FROM sidata.CiBuildStage c WHERE c.Kind = N'ck' AND NOT EXISTS (SELECT 1 FROM sidata.CiCmdbKey s WHERE s.RefKey = c.K);
COMMIT TRANSACTION;
SELECT (SELECT COUNT(*) FROM sidata.CiCmdbKey) AS Keys;
'@
    }
    @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @ckNow TABLE (K NVARCHAR(450) NOT NULL PRIMARY KEY, H VARCHAR(64) NULL);
INSERT @ckNow SELECT LEFT(x.k, 450), MAX(LEFT(x.h, 64)) FROM OPENJSON(@ck) WITH (k NVARCHAR(450), h VARCHAR(64)) x WHERE x.k IS NOT NULL GROUP BY LEFT(x.k, 450);
BEGIN TRANSACTION;
DELETE s FROM sidata.CiCmdbKey s WHERE NOT EXISTS (SELECT 1 FROM @ckNow c WHERE c.K = s.RefKey);
UPDATE s SET Hash = c.H FROM sidata.CiCmdbKey s JOIN @ckNow c ON c.K = s.RefKey WHERE ISNULL(s.Hash, '') <> ISNULL(c.H, '');
INSERT sidata.CiCmdbKey (RefKey, Hash) SELECT c.K, c.H FROM @ckNow c WHERE NOT EXISTS (SELECT 1 FROM sidata.CiCmdbKey s WHERE s.RefKey = c.K);
COMMIT TRANSACTION;
SELECT (SELECT COUNT(*) FROM sidata.CiCmdbKey) AS Keys;
'@
}

function Get-SICiFullReconcileDays {
    <# The setting SI_CiBuild_FullReconcileDays: a whole number 0-365 (0 = a full build every run); anything else = 7. #>
    param($Value = $global:SI_CiBuild_FullReconcileDays)
    if ($null -eq $Value -or "$Value" -eq '') { return 7 }
    $n = 0
    if ([int]::TryParse(([string]$Value).Trim(), [ref]$n) -and $n -ge 0 -and $n -le 365) { return $n }
    return 7
}

function Get-SICiFullReconcileDecision {
    <#
        PURE. #534 whether this build is FULL (every group) or INCREMENTAL (dirty groups only), and why. Full when:
          * forced (-Force: the -FullReconcile switch, for support), or SI_CiBuild_FullReconcileDays = 0
          * no full build was recorded, or the last is -Days or more old (weekly by default)
          * the build fingerprint differs from the one the last build stored (data model, rules, mappings, CMDB, code ...)
          * the previous build failed, was partial (some SI_CI_CL rows not posted) or did not finish
          * the weekly full SI_CI_CL refresh is due (-FullPostDue): every CI's full row is posted, so every CI is built
        -State: @{ LastFullBuild; BuildFingerprint; LastBuildStatus } (Get-SICiStateAllSql). Returns @{ Full; Reasons;
        FingerprintChanged }.
    #>
    param([hashtable]$State = @{}, [string]$Fingerprint = '', [datetime]$Now = [datetime]::UtcNow, [int]$Days = 7, [switch]$Force, [switch]$FullPostDue)
    $why = New-Object System.Collections.Generic.List[string]
    $fpChanged = $false
    if ($Force) { $why.Add('forced') }
    if ($Days -le 0) { $why.Add('a full build every run (SI_CiBuild_FullReconcileDays = 0)') }
    $last = ConvertTo-SIUtcOrNull $State['LastFullBuild']
    if ($null -eq $last) { $why.Add('no full build recorded yet') }
    elseif ($Days -gt 0 -and ($Now - $last).TotalDays -ge $Days) { $why.Add(('the last full build is {0:N1} day(s) old (a full reconcile every {1} day(s))' -f ($Now - $last).TotalDays, $Days)) }
    $was = [string]$State['BuildFingerprint']
    if ($was -and $Fingerprint -and $was -ne $Fingerprint) { $fpChanged = $true; $why.Add('what the CIs are built from changed (data model, mappings, risk factors, rules, CMDB or the build itself)') }
    elseif (-not $was -and $null -ne $last) { $fpChanged = $true; $why.Add('no build fingerprint recorded yet') }
    $st = ([string]$State['LastBuildStatus']).Trim().ToLowerInvariant()
    if ($st -eq 'running') { $why.Add('the previous build did not finish') }
    elseif ($st -eq 'failed') { $why.Add('the previous build failed') }
    elseif ($st -eq 'partial') { $why.Add('the previous build was partial (some rows did not reach SI_CI_CL)') }
    if ($FullPostDue) { $why.Add('the weekly full SI_CI_CL refresh is due') }
    [pscustomobject]@{ Full = ($why.Count -gt 0); Reasons = $why.ToArray(); FingerprintChanged = $fpChanged }
}

function Get-SICiReconcileMismatch {
    <#
        PURE. #534 on a FULL build: the CIs whose content differed from what the incremental builds had stored although their
        group was NOT dirty -- what the incremental build would have kept wrong. -Items: ConvertTo-SICiSqlItems's Cis (an
        item with a DocJson went whole: its hash differed from the stored one); -Docs: the batch's CI documents (their linked
        record keys); -DirtyRecords: the record keys of dirty groups (a HashSet); -Stored: Get-SICiBatchStored (a CI without
        a stored hash is new, never a mismatch). Returns the CI ids.
    #>
    param([AllowEmptyCollection()][object[]]$Items = @(), [AllowEmptyCollection()][object[]]$Docs = @(), $DirtyRecords, $Stored)
    $whole = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($i in $Items) { if ($null -ne $i -and $null -ne $i['DocJson']) { [void]$whole.Add([string]$i['CiId']) } }
    if ($whole.Count -eq 0) { return @() }
    $hash = @{}; if ($Stored -and $Stored.Hash) { $hash = $Stored.Hash }
    @(foreach ($d in $Docs) {
        if ($null -eq $d) { continue }
        $id = [string]$d['si_ci_id']
        if (-not $whole.Contains($id) -or -not $hash[$id]) { continue }
        $dirty = $false
        foreach ($l in @($d['si_linked_objects'])) { if ($null -ne $l -and $l.record_key -and $null -ne $DirtyRecords -and $DirtyRecords.Contains([string]$l.record_key)) { $dirty = $true; break } }
        if (-not $dirty) { $id }
    })
}

function Format-SICiBuildModeLine {
    <#
        PURE. #534 the ONE run-log line about the build's mode: incremental or full, groups built / skipped, why a full ran,
        what made the groups dirty, and the CI work the skip saved (seconds, from this run's time per built group).
    #>
    param([bool]$Full, [string[]]$Reasons = @(), [int]$Groups = 0, [int]$Built = 0, $Dirty, [double]$WorkSeconds = 0)
    $skipped = [Math]::Max(0, $Groups - $Built)
    if ($Full) {
        return ('CIs: FULL build -- {0:N0} of {1:N0} group(s) built; why: {2}' -f $Built, $Groups, $(if (@($Reasons).Count) { @($Reasons) -join '; ' } else { 'requested' }))
    }
    $saved = ''
    if ($Built -gt 0 -and $skipped -gt 0 -and $WorkSeconds -gt 0) { $saved = (' -- about {0:N0} s of CI work skipped' -f ($WorkSeconds / $Built * $skipped)) }
    $d = ''
    if ($Dirty) {
        $d = ('; dirty because of: {0} new, {1} changed, {2} moved and {3} gone record(s), {4} link state(s), {5} time threshold(s) crossed or last-seen order(s) changed; {6} group(s) by the identity ledger, {7} by a manual override, {8} with a full row not yet in SI_CI_CL, {9} by a changed owner or user identity, {10} by a changed CMDB item' -f `
            [int](Get-SIItemValue $Dirty 'New'), [int](Get-SIItemValue $Dirty 'Changed'), [int](Get-SIItemValue $Dirty 'Moved'), [int](Get-SIItemValue $Dirty 'Gone'),
            [int](Get-SIItemValue $Dirty 'State'), [int](Get-SIItemValue $Dirty 'TimeDue'), [int](Get-SIItemValue $Dirty 'Ledger'), [int](Get-SIItemValue $Dirty 'Overrides'), [int](Get-SIItemValue $Dirty 'PostPending'), [int](Get-SIItemValue $Dirty 'IdentityRefs'), [int](Get-SIItemValue $Dirty 'Cmdb'))
    }
    'CIs: incremental build -- {0:N0} of {1:N0} group(s) built, {2:N0} skipped (unchanged since their last build){3}{4}' -f $Built, $Groups, $skipped, $d, $saved
}

# =====================================================================================================================
# IDENTITIES BEFORE DEVICES (owner 2026-10-10: "identities before devices in the CI build"). The grouping numbers the
# batches so that every group of only identity records (users, service principals, managed identities) comes first; their
# CIs are written before any device / resource CI is built. A device / resource CI then links, in the same run, to the
# identity CIs its owner (si_owner) and its users (si_logged_on_users) name -- si_owner_ci_id, si_user_ci_ids. The values it
# named are kept per record (sidata.CiIdentityRef): an identity group that becomes dirty -- it arrives, changes or goes --
# makes the device groups that name it dirty too (Get-SICiDirtySql step 6).
# =====================================================================================================================

function Get-SICiIdentityRefKeys {
    <#
        PURE. The owner / user values a CI names, lower case: si_owner (a UPN, an object id), and every user of
        si_logged_on_users (a text, or an object's sid / upn / name / id). Owner = the owner's values; Users = the users'.
    #>
    param([Parameter(Mandatory)]$Ci)
    $norm = { param($v) $s = ([string]$v).Trim().ToLowerInvariant(); if ($s.Length -gt 400) { $s = $s.Substring(0, 400) }; $s }
    $owner = New-Object System.Collections.Generic.List[string]
    foreach ($v in @(Get-SIItemValue $Ci 'si_owner')) { if ($null -ne $v -and ($v -is [string] -or $v -is [ValueType])) { $s = & $norm $v; if ($s -and -not $owner.Contains($s)) { $owner.Add($s) } } }
    $users = New-Object System.Collections.Generic.List[string]
    $userSeen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($u in @(Get-SIItemValue $Ci 'si_logged_on_users')) {
        if ($null -eq $u) { continue }
        $vals = if ($u -is [string]) { @($u) } else { @('sid', 'upn', 'userPrincipalName', 'name', 'id', 'accountName' | ForEach-Object { Get-SIItemValue $u $_ }) }
        foreach ($v in $vals) { if ($null -ne $v -and $v -is [string]) { $s = & $norm $v; if ($s -and $userSeen.Add($s)) { $users.Add($s) } } }
    }
    [pscustomobject]@{ Owner = $owner.ToArray(); Users = $users.ToArray() }
}

function ConvertTo-SICiIdentityIndex {
    <# PURE. (K, CiId) rows -> value (lower case) -> identity CI id; a value two CIs carry takes the ordinally smallest id. #>
    param([AllowEmptyCollection()][object[]]$Rows = @(), [hashtable]$Into)
    $idx = $Into
    if ($null -eq $idx) { $idx = New-Object System.Collections.Hashtable ([StringComparer]::OrdinalIgnoreCase) }
    foreach ($r in $Rows) {
        if ($null -eq $r) { continue }
        $k = ([string](Get-SIItemValue $r 'K')).Trim().ToLowerInvariant(); $c = [string](Get-SIItemValue $r 'CiId')
        if (-not $k -or -not $c) { continue }
        if (-not $idx.ContainsKey($k) -or [string]::CompareOrdinal($c, [string]$idx[$k]) -lt 0) { $idx[$k] = $c }
    }
    $idx
}

function Get-SICiIdentityDocKeys {
    <# PURE. An identity CI document's values a device can name: its Entra object id, its SID, its UPN -> (K, CiId) rows. #>
    param([AllowEmptyCollection()][object[]]$Docs = @())
    foreach ($d in $Docs) {
        if ($null -eq $d -or [string]$d['si_class'] -ne 'identity') { continue }
        $id = [string]$d['si_ci_id']; if (-not $id) { continue }
        foreach ($f in 'entra_object_id', 'ad_sid', 'si_upn') { foreach ($v in @($d[$f])) { if ($null -ne $v -and "$v" -ne '') { [pscustomobject]@{ K = [string]$v; CiId = $id } } } }
    }
}

function Set-SICiIdentityLinks {
    <#
        PURE. Every device / resource CI of -Docs gets its links to identity CIs from -Index (ConvertTo-SICiIdentityIndex):
        si_owner_ci_id (the first owner value that is an identity CI) and si_user_ci_ids (the users' identity CIs, sorted);
        a link it no longer has is removed. Answers Refs ([{ RecordKey; RefValue }] -- every value each record of a linking
        CI named) and RecordKeys (the records of the device / resource CIs: their refs are replaced) and Linked (CIs with a link).
    #>
    param([AllowEmptyCollection()][object[]]$Docs = @(), [hashtable]$Index = @{})
    $refs = New-Object System.Collections.Generic.List[object]
    $keys = New-Object System.Collections.Generic.List[string]
    $linked = 0
    foreach ($d in $Docs) {
        if ($null -eq $d -or [string]$d['si_class'] -eq 'identity') { continue }
        $rk = @(@($d['si_linked_objects']) | Where-Object { $null -ne $_ -and $_.record_key } | ForEach-Object { [string]$_.record_key })
        foreach ($k in $rk) { $keys.Add($k) }
        $named = Get-SICiIdentityRefKeys -Ci $d
        $owner = $null
        foreach ($v in $named.Owner) { if ($Index.ContainsKey($v)) { $owner = [string]$Index[$v]; break } }
        $users = New-Object 'System.Collections.Generic.SortedSet[string]' ([StringComparer]::Ordinal)
        foreach ($v in $named.Users) { if ($Index.ContainsKey($v)) { [void]$users.Add([string]$Index[$v]) } }
        if ($d.Contains('si_owner_ci_id')) { $d.Remove('si_owner_ci_id') }
        if ($d.Contains('si_user_ci_ids')) { $d.Remove('si_user_ci_ids') }
        if ($owner) { $d['si_owner_ci_id'] = $owner }
        if ($users.Count -gt 0) { $d['si_user_ci_ids'] = [string[]]@($users) }
        if ($owner -or $users.Count -gt 0) { $linked++ }
        # every value once, in order (a set: a host that thousands of users logged on to names thousands of values)
        $once = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        foreach ($v in @(@($named.Owner) + @($named.Users))) { if ($once.Add([string]$v)) { foreach ($k in $rk) { $refs.Add([ordered]@{ RecordKey = $k; RefValue = $v }) } } }
    }
    [pscustomobject]@{ Refs = $refs.ToArray(); RecordKeys = $keys.ToArray(); Linked = $linked }
}

function Get-SICiIdentityIndexSql {
    <#
        The identity CIs of this run's groups, by the values a device names: Entra object id and SID (the record identifiers)
        and UPN -> (K, CiId). Read once per build, when the first device / resource batch needs it -- after every identity
        batch of the run is written.
    #>
    @'
SET NOCOUNT ON;
SELECT LOWER(ri.IdValue) AS K, r.CiId FROM sidata.RecordIdentifier ri JOIN sidata.CiRecord r ON r.RecordKey = ri.RecordKey
JOIN sidata.CiGroupMember m ON m.RecordKey = r.RecordKey
WHERE r.Class = N'identity' AND r.CiId IS NOT NULL AND ri.IdType IN (N'AadObjectId', N'SecurityIdentifier')
UNION ALL
SELECT LOWER(JSON_VALUE(r.DocJson, '$.si_upn')), r.CiId FROM sidata.CiRecord r JOIN sidata.CiGroupMember m ON m.RecordKey = r.RecordKey
WHERE r.Class = N'identity' AND r.CiId IS NOT NULL AND ISJSON(r.DocJson) = 1 AND JSON_VALUE(r.DocJson, '$.si_upn') IS NOT NULL;
'@
}

function Get-SICiIdentityRefWriteSql {
    <# The owner / user values of one batch's device / resource records: @rk = their record keys (replaced), @r = [{ RecordKey; RefValue }]. #>
    @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
BEGIN TRANSACTION;
DELETE f FROM sidata.CiIdentityRef f JOIN (SELECT DISTINCT LEFT(x.value, 450) AS RecordKey FROM OPENJSON(@rk) x) k ON k.RecordKey = f.RecordKey;
INSERT sidata.CiIdentityRef (RecordKey, RefValue)
SELECT DISTINCT LEFT(x.RecordKey, 450), LEFT(x.RefValue, 400) FROM OPENJSON(@r) WITH (RecordKey NVARCHAR(450), RefValue NVARCHAR(400)) x
WHERE x.RecordKey IS NOT NULL AND x.RefValue IS NOT NULL AND x.RefValue <> N'';
COMMIT TRANSACTION;
SELECT @@ROWCOUNT AS Written;
'@
}

# =====================================================================================================================
# #639 THE CI BUILD AT MILLIONS OF ASSETS (2026-10-21, owner: "memory issues must not be a problem in any step. env must
# work in millions of assets env"). What the build used to hold for the WHOLE tenant at once -- every clean CI's seen row,
# the identity index, the owning CMDB's index with every item parsed, every CMDB key hash in one parameter -- is staged in
# SQL in chunks (sidata.CiBuildStage) and read back per page or per batch. Memory = one batch / one page at any size.
#   Kind 'ck'    the owning CMDB's and the business services' lookup keys (K) with the hash of what is behind each (H);
#                V = the CMDB item's fields a CI reads (Set-SICiCmdb) as JSON, for the per-batch lookup
#   Kind 'seen'  the CIs of the clean groups (Get-SICiSeenSql -Stage), read a page at a time (Get-SICiSeenPageSql)
#   Kind 'idk'   the identity CIs by the values a device names (Get-SICiIdentityStageSql), looked up per batch
# A database the updater has not updated yet (no sidata.CiBuildStage) keeps the whole-set path of before, and says so.
# =====================================================================================================================

function Get-SICiStageCheckSql {
    <# Is the build's stage there (an updated database)? Answers HasStage 1 / 0. #>
    "SET NOCOUNT ON; SELECT CASE WHEN OBJECT_ID(N'sidata.CiBuildStage') IS NULL THEN 0 ELSE 1 END AS HasStage;"
}

function Get-SICiStageClearSql {
    <# One step of emptying one kind of the build's stage (@kind, @n rows per statement): answers Deleted. Repeated by
       Clear-SICiStage until nothing is left -- never one statement over millions of rows. #>
    @'
SET NOCOUNT ON;
DELETE TOP (CONVERT(INT, @n)) FROM sidata.CiBuildStage WHERE Kind = @kind;
SELECT @@ROWCOUNT AS Deleted;
'@
}

function Clear-SICiStage {
    <# Empties one kind of the build's stage in steps. -Sql: the build's seam. Answers the rows removed. #>
    param([Parameter(Mandatory)][scriptblock]$Sql, [Parameter(Mandatory)][string]$Kind, [int]$Step = 50000)
    $n = 0L
    while ($true) {
        $r = @(& $Sql (Get-SICiStageClearSql) @{ kind = $Kind; n = [string]$Step } 'rows') | Select-Object -First 1
        $d = 0; if ($r) { $d = [int](Get-SIItemValue $r 'Deleted') }
        $n += $d
        if ($d -lt $Step) { break }
    }
    $n
}

function Get-SICiStageWriteSql {
    <# One chunk of stage rows (@kind; @j = [{ k; h; v }], one row per key -- the writer keeps the last of a key): a key
       already staged takes the chunk's hash and value (the last item of a key wins, as the in-memory index did). #>
    @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
MERGE sidata.CiBuildStage AS t
USING (SELECT @kind AS Kind, LEFT(x.k, 450) AS K, LEFT(x.h, 64) AS H, x.v AS V
       FROM OPENJSON(@j) WITH (k NVARCHAR(450), h VARCHAR(64), v NVARCHAR(MAX)) x WHERE x.k IS NOT NULL AND x.k <> N'') AS s
ON t.Kind = s.Kind AND t.K = s.K
WHEN MATCHED THEN UPDATE SET H = s.H, V = s.V
WHEN NOT MATCHED THEN INSERT (Kind, K, H, V) VALUES (s.Kind, s.K, s.H, s.V);
SELECT @@ROWCOUNT AS Written;
'@
}

function Get-SICiStageChunkBytes {
    <# The text size of one staging statement's rows: SI_CiBuild_StageChunkKB (default 2048 KB). It paces the round trips;
       it never limits how many rows are staged. #>
    $kb = 0
    if ($global:SI_CiBuild_StageChunkKB -and [int]::TryParse(([string]$global:SI_CiBuild_StageChunkKB).Trim(), [ref]$kb) -and $kb -gt 0) { return ($kb * 1024) }
    return (2048 * 1024)
}

function New-SICiStageWriter {
    <#
        A writer of stage rows in chunks: .Add(k, h, v) keeps the row (a key added twice keeps the last), and when the rows
        held reach the chunk size (Get-SICiStageChunkBytes) they are written in one statement and let go. .Flush() writes
        the rest. Memory = one chunk. Rows / Statements / MaxHeld count what it did.
    #>
    param([Parameter(Mandatory)][scriptblock]$Sql, [Parameter(Mandatory)][string]$Kind, [int]$ChunkBytes = 0)
    if ($ChunkBytes -le 0) { $ChunkBytes = Get-SICiStageChunkBytes }
    $w = [pscustomobject]@{ Kind = $Kind; Rows = 0L; Statements = 0; Bytes = 0L; MaxHeld = 0
        Held = (New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)); ChunkBytes = $ChunkBytes; Sql = $Sql }
    $w | Add-Member -MemberType ScriptMethod -Name Flush -Value {
        if ($this.Held.Count -eq 0) { return }
        if ($this.Held.Count -gt $this.MaxHeld) { $this.MaxHeld = $this.Held.Count }
        $items = New-Object System.Collections.Generic.List[object]
        foreach ($e in $this.Held.Values) { $items.Add($e) }
        $null = & $this.Sql (Get-SICiStageWriteSql) @{ kind = $this.Kind; j = (ConvertTo-SIJsonArray $items.ToArray() -Depth 3) } 'rows'
        $this.Rows += $this.Held.Count; $this.Statements++
        $this.Held.Clear(); $this.Bytes = 0L
    }
    $w | Add-Member -MemberType ScriptMethod -Name Add -Value {
        param([string]$K, [string]$H, [string]$V)
        if (-not $K) { return }
        $this.Held[$K] = [ordered]@{ k = $K; h = $H; v = $V }
        $this.Bytes += $K.Length + 8 + $(if ($H) { $H.Length } else { 0 }) + $(if ($V) { $V.Length } else { 0 })
        if ($this.Bytes -ge $this.ChunkBytes) { $this.Flush() }
    }
    $w
}

function Get-SICiSeenPageSql {
    <# One page of the clean CIs' slim 'seen' rows (#639): the stage's 'seen' keys after @after, in key order, @n of them. #>
    @'
SET NOCOUNT ON;
SELECT TOP (CONVERT(INT, @n)) s.K AS CiId, CONVERT(VARCHAR(64), ISNULL(t.PostRowHash, t.PostedHash), 2) AS PostHash, t.LastSeen
FROM sidata.CiBuildStage s JOIN sidata.Ci t ON t.CiId = s.K
WHERE s.Kind = N'seen' AND s.K > @after
ORDER BY s.K;
'@
}

function Get-SICiOwnerCmdbRecordPageSql {
    <# #463 / #639 one page of the owning EXTERNAL CMDB's records (provider = @p, type cmdb_ci): after @after, in record key
       order, @n of them -- the same records Get-SICiOwnerCmdbRecordSql reads, never all of them in one answer. #>
    @'
SET NOCOUNT ON;
SELECT TOP (CONVERT(INT, @n)) r.RecordKey, r.DocJson FROM sidata.CiRecord r
WHERE r.Provider = @p AND r.RecordType = N'cmdb_ci' AND r.DocJson IS NOT NULL AND r.RecordKey > @after
ORDER BY r.RecordKey;
'@
}

function Get-SICiCmdbStageLookupSql {
    <# #639 the staged CMDB items of one batch's lookup keys (@k = [ "key" ]): K, V (the item's fields a CI reads). #>
    @'
SET NOCOUNT ON;
SELECT s.K, s.V FROM sidata.CiBuildStage s
JOIN (SELECT DISTINCT LEFT(x.value, 450) AS K FROM OPENJSON(@k) x WHERE x.value IS NOT NULL AND x.value <> N'') k ON k.K = s.K
WHERE s.Kind = N'ck' AND s.V IS NOT NULL;
'@
}

function ConvertTo-SICiCmdbStageItem {
    <#
        PURE. One CMDB item (a CMDB cache service / CI, or an external owner's cmdb_ci record) -> the stage rows of its lookup
        keys: [{ K; H; V }] where V = { m = the index it belongs to (Services | ByArm | ByEntra | ByFqdn); v = the value as
        the in-memory index keyed it (lower case); i = the item's fields a CI reads }. -Kind: 'service' (a CMDB cache
        service: Services by its id), 'ci' (a CMDB cache CI: ByArm / ByEntra / ByFqdn), 'record' (an external owner's
        record: all four, as New-SICiCmdbIndexFromRecords keys it). H = Get-SICiCmdbItemHash of the ITEM (the hash the
        in-memory path computed), so an unchanged item never looks changed.
    #>
    param($Item, [Parameter(Mandatory)][ValidateSet('service', 'ci', 'record')][string]$Kind)
    if ($null -eq $Item) { return }
    $fields = [ordered]@{}
    foreach ($f in $script:SICiCmdbReachFields) { $v = Get-SIItemValue $Item $f; if (-not (Test-SIValueEmpty $v)) { $fields[$f] = [string]$v } }
    $h = Get-SICiCmdbItemHash -Item $Item
    $emit = {
        param([string]$Map, [string]$KeyKind, [string]$Raw)
        $k = Get-SICiCmdbKey -Kind $KeyKind -Value $Raw
        if (-not $k) { return }
        [pscustomobject]@{ K = $k; H = $h; V = (ConvertTo-Json -InputObject ([ordered]@{ m = $Map; v = $Raw.ToLowerInvariant(); i = $fields }) -Compress -Depth 4) }
    }
    switch ($Kind) {
        'service' {
            $id = [string](Get-SIItemValue $Item 'id'); if (-not $id) { $id = [string](Get-SIItemValue $Item 'RowKey') }
            if ($id) { & $emit 'Services' 'svc' $id }
        }
        'ci' {
            $a = [string](Get-SIItemValue $Item 'azure_resource_id'); if ($a) { & $emit 'ByArm' 'arm' $a }
            $e = [string](Get-SIItemValue $Item 'entra_object_id'); if ($e) { & $emit 'ByEntra' 'entra' $e }
            $f = [string](Get-SIItemValue $Item 'fqdn'); if ($f) { & $emit 'ByFqdn' 'fqdn' $f }
        }
        'record' {
            $id = [string](Get-SIItemValue $Item 'si_cmdb_id'); if (-not $id) { $id = [string](Get-SIItemValue $Item 'cmdb_record_id') }; if (-not $id) { $id = [string](Get-SIItemValue $Item 'servicenow_sys_id') }
            if ($id) { & $emit 'Services' 'svc' $id }
            foreach ($a in (Get-SIValueList (Get-SIItemValue $Item 'azure_resource_id'))) { if ($a) { & $emit 'ByArm' 'arm' ([string]$a) } }
            foreach ($e in (Get-SIValueList (Get-SIItemValue $Item 'entra_object_id'))) { if ($e) { & $emit 'ByEntra' 'entra' ([string]$e) } }
            $f = [string](Get-SIItemValue $Item 'si_fqdn'); if ($f) { & $emit 'ByFqdn' 'fqdn' $f }
        }
    }
}

function Get-SICiCmdbLookupKeys {
    <#
        PURE. The CMDB lookup keys one batch's CIs can use (Set-SICiCmdb): each CI's CMDB id, Azure resource id link, Entra
        object id link and FQDN -- as the documents hold them before the rules -- plus -ExtraIds (the CMDB ids the rules and
        the manual overrides can set, Get-SICiRuleCmdbIds). Answers the keys (Get-SICiCmdbKey), each once.
    #>
    param([AllowEmptyCollection()][object[]]$Docs = @(), [AllowEmptyCollection()][string[]]$ExtraIds = @())
    $keys = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $add = {
        param($kind, $v)
        if ($null -eq $v) { return }
        foreach ($x in @($v)) { if ($null -ne $x -and ($x -is [string] -or $x -is [ValueType])) { $k = Get-SICiCmdbKey -Kind $kind -Value ([string]$x); if ($k) { [void]$keys.Add($k) } } }
        # (Set-SICiCmdb reads the value as one text)
        $s = [string]$v; if ($s) { $k = Get-SICiCmdbKey -Kind $kind -Value $s; if ($k) { [void]$keys.Add($k) } }
    }
    foreach ($d in $Docs) {
        if ($null -eq $d) { continue }
        & $add 'svc' (Get-SIItemValue $d 'si_cmdb_id')
        & $add 'arm' (Get-SIItemValue $d 'si_link_azure')
        & $add 'entra' (Get-SIItemValue $d 'si_link_entra')
        & $add 'fqdn' (Get-SIItemValue $d 'si_fqdn')
    }
    foreach ($x in @($ExtraIds)) { if ($x) { $k = Get-SICiCmdbKey -Kind 'svc' -Value ([string]$x); if ($k) { [void]$keys.Add($k) } } }
    $out = New-Object 'string[]' $keys.Count; $keys.CopyTo($out); $out
}

function Get-SICiRuleCmdbIds {
    <# PURE. The CMDB ids the CI rules and the manual overrides can set (a rule's set.si_cmdb_id, an override of si_cmdb_id)
       -- looked up with every batch, since they are set after a CI's own values are known. Each once. #>
    param([AllowEmptyCollection()][object[]]$Rules = @(), [hashtable]$Overrides)
    $ids = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($r in @($Rules)) {
        if ($null -eq $r) { continue }
        $s = Get-SIItemValue $r 'set'
        if ($null -eq $s) { continue }
        $v = Get-SIItemValue $s 'si_cmdb_id'
        foreach ($x in @($v)) { if ($null -ne $x -and "$x" -ne '') { [void]$ids.Add([string]$x) } }
    }
    if ($Overrides) {
        foreach ($k in @($Overrides.Keys)) { foreach ($o in @($Overrides[$k])) { if ($o -and [string]$o.field -eq 'si_cmdb_id' -and "$($o.value)" -ne '') { [void]$ids.Add([string]$o.value) } } }
    }
    $out = New-Object 'string[]' $ids.Count; $ids.CopyTo($out); $out
}

function ConvertTo-SICiCmdbBatchIndex {
    <# PURE. Staged rows (K, V) -> the index shape New-SICiCmdbIndex answers (Services / ByArm / ByEntra / ByFqdn), only the
       batch's items; Count = -Total (the size of the whole owning CMDB, so Set-SICiCmdb never takes it for "no CMDB"). #>
    param([AllowEmptyCollection()][object[]]$Rows = @(), [long]$Total = 0)
    $ix = @{ Services = @{}; ByArm = @{}; ByEntra = @{}; ByFqdn = @{}; Count = 0 }
    foreach ($r in $Rows) {
        if ($null -eq $r) { continue }
        $js = [string](Get-SIItemValue $r 'V'); if (-not $js) { continue }
        $o = $null; try { $o = ConvertFrom-Json -InputObject $js } catch { continue }
        if ($null -eq $o -or -not $o.m -or $null -eq $o.v) { continue }
        $item = [ordered]@{}
        if ($o.i) { foreach ($p in $o.i.PSObject.Properties) { $item[$p.Name] = [string]$p.Value } }
        $map = $ix[[string]$o.m]; if ($null -eq $map) { continue }
        $map[[string]$o.v] = [pscustomobject]$item
    }
    $n = $ix.Services.Count + $ix.ByArm.Count + $ix.ByEntra.Count + $ix.ByFqdn.Count
    $ix['Count'] = [Math]::Max([long]$n, $Total)
    $ix
}

function Get-SICiIdentityStageSql {
    <#
        #639 the identity CIs of this run's groups by the values a device names (as Get-SICiIdentityIndexSql reads them) go to
        the build's stage ONCE (Kind 'idk': K = the value, lower case; V = the ordinally smallest CI id that carries it --
        ConvertTo-SICiIdentityIndex's rule), set-based in SQL. Each batch then looks up only the values its CIs name
        (Get-SICiIdentityLookupSql). Answers Staged.
        Safe to run twice: it empties its own kind first, so a statement the SQL helper runs again after a dropped
        connection (SQL error 4083: the first attempt may already have written rows) gives the same stage, never a
        duplicate key.
    #>
    @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
DELETE FROM sidata.CiBuildStage WHERE Kind = N'idk';
INSERT sidata.CiBuildStage (Kind, K, V)
SELECT N'idk', x.K, MIN(x.CiId COLLATE Latin1_General_BIN2) FROM (
    SELECT LEFT(LOWER(LTRIM(RTRIM(ri.IdValue))), 450) AS K, r.CiId FROM sidata.RecordIdentifier ri JOIN sidata.CiRecord r ON r.RecordKey = ri.RecordKey
    JOIN sidata.CiGroupMember m ON m.RecordKey = r.RecordKey
    WHERE r.Class = N'identity' AND r.CiId IS NOT NULL AND ri.IdType IN (N'AadObjectId', N'SecurityIdentifier')
    UNION ALL
    SELECT LEFT(LOWER(LTRIM(RTRIM(JSON_VALUE(r.DocJson, '$.si_upn')))), 450), r.CiId FROM sidata.CiRecord r JOIN sidata.CiGroupMember m ON m.RecordKey = r.RecordKey
    WHERE r.Class = N'identity' AND r.CiId IS NOT NULL AND ISJSON(r.DocJson) = 1 AND JSON_VALUE(r.DocJson, '$.si_upn') IS NOT NULL) x
WHERE x.K IS NOT NULL AND x.K <> N''
GROUP BY x.K;
SELECT @@ROWCOUNT AS Staged;
'@
}

function Get-SICiIdentityLookupSql {
    <# #639 the identity CIs of one batch's owner / user values (@k = [ "value" ], lower case): (K, CiId) from the stage. #>
    @'
SET NOCOUNT ON;
SELECT s.K, s.V AS CiId FROM sidata.CiBuildStage s
JOIN (SELECT DISTINCT LEFT(x.value, 450) AS K FROM OPENJSON(@k) x WHERE x.value IS NOT NULL AND x.value <> N'') k ON k.K = s.K
WHERE s.Kind = N'idk';
'@
}

function Get-SICiIdentityBatchKeys {
    <# PURE. The owner / user values one batch's device / resource CIs name (Get-SICiIdentityRefKeys), each once. #>
    param([AllowEmptyCollection()][object[]]$Docs = @())
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($d in $Docs) {
        if ($null -eq $d -or [string]$d['si_class'] -eq 'identity') { continue }
        $n = Get-SICiIdentityRefKeys -Ci $d
        foreach ($v in @(@($n.Owner) + @($n.Users))) { if ($v) { [void]$set.Add([string]$v) } }
    }
    $out = New-Object 'string[]' $set.Count; $set.CopyTo($out); $out
}

function Get-SICiWorkbookPageSql {
    <# #639 one page of the CIs of THIS build for the CI workbook (every CI the build wrote, kept or saw: its collection time
       is the build's, @nowText): after @after, in id order, @n of them -- the workbook is read a page at a time, no cap. #>
    @'
SET NOCOUNT ON;
DECLARE @now DATETIME2(3) = TRY_CONVERT(DATETIME2(3), NULLIF(@nowText, N''), 127);
SELECT TOP (CONVERT(INT, @n)) t.CiId, t.DocJson FROM sidata.Ci t
WHERE t.DocJson IS NOT NULL AND t.CiId > @after AND t.CollectionTime = @now
ORDER BY t.CiId;
'@
}
