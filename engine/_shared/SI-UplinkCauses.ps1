#Requires -Version 5.1
<#
    SecurityInsight -- REPORT-FAILURE CAUSES, CAPABILITIES AND LICENCES IN THE UPLINK (#709; framework DOCS/REQUIREMENTS.md
    8.16 UPLINK-CAUSES, the contract -- this file is SecurityInsight's own probe, catalogue and mapping).

    WHAT IT BUILDS (pure builders; the sender, SI-TelemetrySend.ps1, puts them on the records):
      run record  `Reports` -- at most 20 items, the most severe first, ONLY for reports that failed, were not applicable or
                  deviated. Every item carries Report (an id, never a title), Code (si-<area>-<nnnn>, from
                  data-model/errors.locked.json), CauseClass (the closed list), MissingName / MissingLicence / Bucket,
                  FixedIn + Action (from the catalogue), the context numbers (RunMs, Rows, LastGoodRunMs, LastGoodRows,
                  SourceCount, Buckets, Retries {429, 502, 504}, QueryHash, QueryChanged, Region, StartedUtc) and -- on an
                  IDENTIFIED record only -- Detail: the engine's first error line, through SecurityInsight's secret scrub, at
                  most 500 characters. A value that is not known is null, never guessed.
      heartbeat   `Capabilities` (the closed keys, booleans -- a key that could not be measured is LEFT OUT, never sent as
                  false by guess), `CiColumns` (the optional SI_CI_CL columns present, at most 40 ids) and `Licences` (the
                  tenant's SKU part numbers from Graph subscribedSkus -- only when the run's identity may read them; no
                  permission is ever added for it).

    THE RULES:
      * A Reports problem never costs the run record: ConvertTo-SIUplinkReports never throws (an item it cannot map gets
        the generic code of its class; an item it cannot build at all is left out; nothing at all = no Reports), and the
        sender sends the record again WITHOUT the optional fields when Invardia refuses it (Send-SITelemetryRecordWithFallback).
      * Code and CauseClass are ALWAYS on an item (Invardia refuses the whole record, 422, for an item without them).
      * Detail never carries a secret: SecurityInsight's own scrub (ConvertTo-SITelemetryErrorText) and the framework's
        (ConvertTo-AitUplinkRedacted), then any long token-shaped run is cut; a Detail that still looks like a secret is
        dropped (Invardia refuses the whole record for one).
      * Ids: lower case, letters, digits and dashes, at most 60 (`Identity_SPN_OwnerMismatch` -> `identity-spn-ownermismatch`,
        `si_cmdb_id` -> `si-cmdb-id`).

    PS 5.1 and 7. Nothing here touches the network except the probe readers (Get-SICapabilityProbe's defaults), which a
    test session never calls.
#>

function Get-SIUplinkCausesState {
    <# The value of $script:SIUplinkCauses, made on first use in the scope that reads it: a function loaded by an outer script and called from an engine's script finds it set (the lists never depend on the caller's scope). #>
    if ($null -eq $script:SIUplinkCauses) { $script:SIUplinkCauses = @{
    CauseClasses   = @('no-data-source', 'missing-column', 'query-defect', 'platform-timeout', 'too-large', 'count-more', 'count-less',
                       'settings-unreachable', 'permission', 'missing-licence', 'held-last-good', 'held-too-long',
                       # 3.1.88 (framework 8.16 UPLINK-CAUSES): the list is the rule's closed list -- out of memory is NOT a class
                       # of its own there ("too-large (incl. out of memory)"): it is too-large with MissingName 'memory'
                       # (MemoryMissingName), its own code kept (si-ra-0303 / si-flow-1209 / si-flow-1217), the engine's
                       # own error line in the item's Detail
                       # #1462 (Invardia 2026-11-28): the catch-all si-ra-0900 -- Invardia splits a cause of this class by report
                       # and text (reportCauseSignature, as PIM's pim-gen-0001), so one unknown failure never reopens another's
                       'unclassified',
                       # framework UPDATE-NOW point 7 + 8.16 (Invardia 2026-11-30): the run a forced update cancelled (si-flow-1207)
                       'force-cancelled',
                       # 3.1.83 (Invardia 2026-12-05): Azure's platform failed or did not answer (a step's container never
                       # started after the retries, si-flow-1210; a run's platform failure, si-flow-1213) -- Invardia's
                       # NOT_A_DEFECT_CLASSES lists it: never a fix request (an item of class platform-timeout would be one)
                       'platform-5xx',
                       # 3.1.83 review round 2: a setting of the install that is missing or not valid (si-flow-1219) -- the
                       # customer's configuration; Invardia's NOT_A_DEFECT_CLASSES lists it: never a fix request
                       'customer-config',
                       # #1743 (1), framework UPLINK-CAUSES (Invardia 2026-12-19, KNOWN_CAUSE_CLASSES): a step's job ran until its own run
                       # limit (si-flow-1220, the customer's) and a run that ended without a reason from Azure (si-flow-1224, the product's)
                       'job-time-limit', 'ended-unknown')
    Actions    = @('none', 'fixed-in', 'support', 'customer')
    # most severe first: a run that could not read its settings, rows that are missing, SecurityInsight's own defects, a
    # permission, the platform; then what does not apply (licence, data source) and last a count that was only higher
    # #711: out of memory is SecurityInsight's own defect (the run held more than it needed) -- ranked with the query defects
    # #902: a hold held too long ranks with the missing rows (count-less), a hold that is information only comes last
    # (3.1.88: out of memory is class too-large with MissingName 'memory' and keeps rank 3 -- MemorySeverity, Get-SIUplinkCauseSeverity)
    Severity       = @{ 'settings-unreachable' = 1; 'count-less' = 2; 'held-too-long' = 2; 'query-defect' = 4; 'unclassified' = 4; 'permission' = 5; 'platform-timeout' = 6
                        'too-large' = 7; 'missing-column' = 8; 'missing-licence' = 9; 'no-data-source' = 10; 'count-more' = 11; 'held-last-good' = 12
                        # UPDATE-NOW point 7: a run a forced update cancelled -- information (the owner's order), ranked last
                        'force-cancelled' = 13
                        # 3.1.83: Azure's platform, ranked with the platform's timeouts
                        'platform-5xx' = 6
                        # 3.1.83: the customer's configuration, ranked with a missing permission
                        'customer-config' = 5
                        # #1743 (1): a run that ended without a reason ranks with SI's own defects; a job's own time limit with the platform
                        'ended-unknown' = 4; 'job-time-limit' = 6 }
    # 3.1.88: out of memory = class too-large + this MissingName (framework 8.16: "too-large (incl. out of memory)")
    MemoryMissingName = 'memory'
    MemorySeverity    = 3
    # (review of 3.1.88, B6) the out-of-memory CODES: an item built from one of them (a run's or a step's, not only a report's)
    # carries MissingName 'memory' too -- else a run out of memory ranked 7 (too-large) instead of 3
    MemoryCodes       = @('si-ra-0303', 'si-flow-1209', 'si-flow-1217')
    MaxReports     = 20
    DetailMax      = 500
    IdMax          = 60
    CodePattern    = '^si-[a-z]{2,8}-\d{4}$'
    DocsBase       = 'https://invardia.com/docs/si/errors/'
    CapabilityKeys = @('defenderXdr', 'defenderVulnMgmt', 'mdi', 'intune', 'entraP2Pim', 'cmdb', 'sentinel', 'dataLake', 'runNow')   # runNow: set by the sender, not by the probe (SI-TelemetrySend.ps1)
    MaxCiColumns   = 40
    MaxLicences    = 40
    # the SI_CI_CL columns that exist only where their source does (a CMDB, ServiceNow) -- the CMDB-less install lesson
    OptionalCiColumnPattern = '^si_(cmdb|servicenow|snow)_[a-z0-9_]+$'
    # service plans that say what a report needs (Graph subscribedSkus servicePlans[].servicePlanName)
    PlanCapabilities = @{ 'INTUNE_A' = 'intune'; 'AAD_PREMIUM_P2' = 'entraP2Pim'; 'TVM_PREMIUM_1' = 'defenderVulnMgmt' }
    # the generic code of each class: an unknown failure gets it until it is given its own (framework 8.16)
    GenericCodes   = @{ 'no-data-source' = 'si-ra-0901'; 'missing-column' = 'si-ra-0902'; 'query-defect' = 'si-ra-0903'; 'platform-timeout' = 'si-ra-0904'
                        'too-large' = 'si-ra-0905'; 'count-more' = 'si-ra-0906'; 'count-less' = 'si-ra-0907'; 'settings-unreachable' = 'si-ra-0908'
                        'permission' = 'si-ra-0909'; 'missing-licence' = 'si-ra-0910'
                        # #902: a hold's code always comes from the hold list (data-model/hold-kinds.locked.json); these are only
                        # the classes' generic codes for the catalogue's rule "every class has one"
                        'held-last-good' = 'si-ra-0911'; 'held-too-long' = 'si-ra-0913'
                        # #1462: a failure nothing recognises -- its only code is the catch-all
                        'unclassified' = 'si-ra-0900'
                        # UPDATE-NOW point 7: the run a forced update cancelled
                        'force-cancelled' = 'si-flow-1207'
                        # 3.1.83: a step's container Azure never started (the class's first code)
                        'platform-5xx' = 'si-flow-1210'
                        # 3.1.83: a setting of the install missing or not valid
                        'customer-config' = 'si-flow-1219'
                        # #1743 (1): a step's job ran until its own run limit; a pipeline run that ended without a reason from Azure
                        'job-time-limit' = 'si-flow-1220'; 'ended-unknown' = 'si-flow-1224' }
    # a failure whose cause is not recognised at all (the support worker escalates these for a human)
    UnknownCode    = 'si-ra-0900'
    # =================================================================================================================
    # 3.1.83 (framework 8.16, Invardia confirmed 2026-12-05: "an unknown failure gets the generic code of its CauseClass until
    # it is given its own") -- PATH G: a failed or partial RUN (an engine's own, or the pipeline's for a failed step) whose
    # ErrorClass is KNOWN but which carries no code (no FailureCode, no run-fault code, no report item) gets the generic RUN
    # code of the class's CauseClass. The report generics (GenericCodes, si-ra-09xx) speak of "one report", so a run has
    # its own. ErrorClass -> @{ CauseClass; Code }. Left out on purpose (no item, as before): throttled (normal, never a
    # failure -- Invardia's NEVER_ALERT), guard-refused (a refusal by design), licence-invalid (SecurityInsight's own
    # licence: the heartbeat's LicenceState carries it), ai-error (its causes differ: a setting, a filter, the service),
    # graph-401 (a token Graph did not take -- not a missing permission, and not the customer's to fix), platform-timeout
    # (review round 2: a timeout stays a fix request, as the report's si-ra-0904 -- the platform-5xx code 1213 would make it
    # none; a step stopped at its job's own run limit has its own code, si-flow-1220), report-incomplete / upstream-partial /
    # column-not-ready / force-cancelled / step-unclassified / too-large / platform-evicted (they carry their own codes),
    # unknown (not path g).
    # table-missing is split by the table: one of SecurityInsight's OWN tables (SI_*_CL, OwnTablePattern) is si-flow-1221
    # (missing-column, a fix request); any other (a Microsoft source table) si-flow-1214 (no-data-source).
    # Every code here is marked "generic": true in the catalogue (Invardia splits a generic code's fix request and fleet
    # item by job + step + normalised text).
    RunGenericCodes = @{
        'graph-403' = @{ CauseClass = 'permission'; Code = 'si-flow-1211' }
        'defender-403' = @{ CauseClass = 'permission'; Code = 'si-flow-1211' }; 'arm-403' = @{ CauseClass = 'permission'; Code = 'si-flow-1211' }
        'kv-403' = @{ CauseClass = 'permission'; Code = 'si-flow-1211' }; 'storage-403' = @{ CauseClass = 'permission'; Code = 'si-flow-1211' }
        'grant-missing' = @{ CauseClass = 'permission'; Code = 'si-flow-1211' }
        'sql-login' = @{ CauseClass = 'settings-unreachable'; Code = 'si-flow-1212' }
        # review round 2: the customer's configuration (FixKind customer-config), never support's settings code
        'settings-error' = @{ CauseClass = 'customer-config'; Code = 'si-flow-1219' }; 'config-missing' = @{ CauseClass = 'customer-config'; Code = 'si-flow-1219' }
        # the platform's family: class platform-5xx on the item (never a fix request at Invardia)
        'platform-5xx' = @{ CauseClass = 'platform-5xx'; Code = 'si-flow-1213' }
        'mi-unavailable' = @{ CauseClass = 'platform-5xx'; Code = 'si-flow-1213' }; 'transient-sql' = @{ CauseClass = 'platform-5xx'; Code = 'si-flow-1213' }
        'table-missing' = @{ CauseClass = 'no-data-source'; Code = 'si-flow-1214' }
        'kql-query-defect' = @{ CauseClass = 'query-defect'; Code = 'si-flow-1215' }
        'ingest-4xx' = @{ CauseClass = 'count-less'; Code = 'si-flow-1216' }; 'ingest-short-count' = @{ CauseClass = 'count-less'; Code = 'si-flow-1216' }
        # 3.1.88: out of memory is class too-large on the item (framework 8.16 has no class of its own for it); its code stays
        'out-of-memory' = @{ CauseClass = 'too-large'; Code = 'si-flow-1217' }
        'database-full' = @{ CauseClass = 'too-large'; Code = 'si-flow-1218' }
    }
    # table-missing for one of SecurityInsight's OWN tables: a fix request, never "the tenant has no such source"
    OwnTableGeneric = @{ CauseClass = 'missing-column'; Code = 'si-flow-1221' }
    OwnTablePattern = '\bSI_[A-Za-z0-9_]+_CL\b'
    # R1 (Invardia ruling 2026-12-05): the generic RUN codes must not reach Invardia before its splitting of generic codes
    # (job + step + normalised text, branch fix/fleet-key-unclassified) is live. ONE switch. #1624 (owner 2026-12-08 "health
    # telemetry must be on acrosss all solutions"): Invardia's splitting is on its main (b0e00461a: a code marked generic: true
    # splits its fix request by report / job + step + normalised text) and its data/errors/securityinsight.json marks
    # si-flow-1211..1219 and 1221 generic -- ON. $false (the ONE place) = no generic item is sent; nothing else changes.
    SendRunGenericCodes = $true
    # R2: a discovery source that did not complete (si-col-0507, held-last-good) escalates to si-col-0508 (held-too-long,
    # a fix request) once it has not completed this many collections of the engine in a row -- the report holds' number
    # (hold-kinds.locked.json escalateAfterDetailedRuns, read through Get-SIHoldKinds; this is the fallback)
    SourceHoldCode          = 'si-col-0507'
    SourceHoldEscalatedCode = 'si-col-0508'
    # =================================================================================================================
    # #902 THE HOLD CONTRACT WITH INVARDIA (framework 8.16 on main) -- every name of it is HERE, so a rename is one edit.
    #   a report held ON PURPOSE (it keeps its last complete result, nothing of it closes) is an item of class
    #   HoldClassInfo (information only at Invardia: no alert, no fix request); the same report held
    #   escalateAfterDetailedRuns Detailed runs in a row is an item of class HoldClassEscalated (a normal failure at Invardia:
    #   run alert, fix request, ticket). Both carry the HoldFields: Held (true), KeptAgeHours (whole hours from the kept
    #   result's collection time to this run's; null = none), HeldRuns (runs of this grain in a row, this one included).
    HoldClassInfo      = 'held-last-good'
    HoldClassEscalated = 'held-too-long'
    HoldFieldHeld      = 'Held'
    HoldFieldAge       = 'KeptAgeHours'
    HoldFieldRuns      = 'HeldRuns'
    # REMOVE-ME (#902): Invardia's validator refuses an unknown item field (422 on Reports.Held) until its version is live.
    # Until then the two classes and the three fields are NOT sent: an information hold is left OUT of Reports[], an
    # escalated hold goes as a normal failure -- its escalation code, class HoldOffEscalatedClass, without the fields.
    # Switch: setting SI_Uplink_SendHoldFields (job variable SI_UPLINK_SENDHOLDFIELDS): on / off / a ring list / auto =
    # the rings in HoldFieldsRings -- confirmed for NO ring yet. When Invardia's version is live on every ring: send always,
    # drop the switch, HoldFieldsRings and HoldOffEscalatedClass.
    HoldFieldsSwitch      = 'SI_Uplink_SendHoldFields'
    # Invardia's validator takes them since 1.0.592 (716b371, 2026-10-26): RING 0 FIRST (internal), the other rings once
    # Invardia has checked internal's first held item on its environment page
    # Invardia 2026-11-20: the held classes with Held / KeptAgeHours / HeldRuns in Reports[] are accepted -- every ring
    HoldFieldsRings       = @(0, 1, 2, 3)
    HoldOffEscalatedClass = 'count-less'
} }
    , $script:SIUplinkCauses
}
$script:SIUplinkCauses = $null; $null = Get-SIUplinkCausesState

# #902: the one list of hold kinds (the code of each hold)
if (-not (Get-Command -Name Get-SIHoldKindCode -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-HoldKinds.ps1')) }

function Get-SIUplinkCausesContract { (Get-SIUplinkCausesState) }

function Resolve-SIUplinkHoldFieldsSwitch {
    <#
        PURE (with -Value / -EnvValue). REMOVE-ME (#902): do the hold classes and fields go out from this install?
        SI_Uplink_SendHoldFields (setting) > SI_UPLINK_SENDHOLDFIELDS (job variable) > auto (the rings in HoldFieldsRings --
        none yet). on / true / yes = on; off / false / no = off; a ring list ("0", "0,1") = on for those rings. -Ring not
        known = off unless 'on'. @{ On; Setting; Reason } (the same rule as Resolve-SIUplinkFieldSwitch).
    #>
    param([AllowNull()]$Ring, $Value = '__read__', $EnvValue = '__read__', [int[]]$ConfirmedRings = @((Get-SIUplinkCausesState).HoldFieldsRings),
          # #1624: an IDENTIFIED caller -- every ring confirmed = on also when the ring is not known (Resolve-SIUplinkFieldSwitch)
          [switch]$RingUnknownOn)
    $name = [string](Get-SIUplinkCausesState).HoldFieldsSwitch
    if ("$Value" -eq '__read__') { $Value = Get-Variable -Name $name -Scope Global -ValueOnly -ErrorAction SilentlyContinue }
    if ("$EnvValue" -eq '__read__') { $EnvValue = [Environment]::GetEnvironmentVariable($name.ToUpperInvariant()) }
    $rn = -1
    if ($null -ne $Ring -and "$Ring".Trim() -ne '') { if (-not [int]::TryParse("$Ring", [ref]$rn)) { $rn = -1 } }
    $set = ''
    foreach ($v in @($Value, $EnvValue)) {
        if ($null -eq $v) { continue }
        if ($v -is [bool]) { $set = $(if ($v) { 'on' } else { 'off' }); break }
        $s = ([string]$v).Trim().Trim('$').ToLowerInvariant()
        if (-not $s) { continue }
        $set = $s; break
    }
    if ($set -in @('on', 'true', 'yes', 'enabled')) { return [pscustomobject]@{ On = $true; Setting = 'on'; Reason = "$name is on" } }
    if ($set -in @('off', 'false', 'no', 'disabled')) { return [pscustomobject]@{ On = $false; Setting = 'off'; Reason = "$name is off" } }
    if ($set -match '^(ring\s*)?[0-3](\s*[,;]\s*(ring\s*)?[0-3])*$') {
        $rings = @([regex]::Matches($set, '[0-3]') | ForEach-Object { [int]$_.Value })
        return [pscustomobject]@{ On = ($rn -ge 0 -and $rings -contains $rn); Setting = 'rings'; Reason = ("$name is on for ring(s) {0}" -f ($rings -join ', ')) }
    }
    $every = $true; foreach ($r0 in 0, 1, 2, 3) { if (@($ConfirmedRings) -notcontains $r0) { $every = $false } }
    if ($rn -lt 0 -and $RingUnknownOn -and $every) { return [pscustomobject]@{ On = $true; Setting = 'auto'; Reason = 'every ring takes the hold fields (the ring is not known)' } }
    $on = ($rn -ge 0 -and @($ConfirmedRings) -contains $rn)
    [pscustomobject]@{ On = $on; Setting = 'auto'; Reason = $(if ($on) { "ring $rn takes the hold fields" } else { 'the hold fields wait until Invardia has confirmed them' }) }
}

function Get-SIUplinkCauseSeverity {
    <# PURE. 3.1.88: the sort rank of a cause (1 = most severe). Out of memory (too-large + MissingName 'memory') keeps the
       rank it had as a class of its own (with SecurityInsight's own defects); every other cause ranks by its class. #>
    param([AllowNull()][AllowEmptyString()][string]$CauseClass, [AllowNull()][AllowEmptyString()][string]$MissingName)
    $st = Get-SIUplinkCausesState
    if ("$CauseClass" -eq 'too-large' -and "$MissingName" -eq [string]$st.MemoryMissingName) { return [int]$st.MemorySeverity }
    [int]$st.Severity["$CauseClass"]
}

function Get-SIUplinkFactValue {
    <# PURE. One value of a report fact (a hashtable or an object); $null when it has none. #>
    param([AllowNull()]$Fact, [string]$Name)
    if ($null -eq $Fact) { return $null }
    if ($Fact -is [System.Collections.IDictionary]) { if ($Fact.Contains($Name)) { return $Fact[$Name] } else { return $null } }
    if ($Fact.PSObject.Properties[$Name]) { return $Fact.$Name }
    $null
}

function Test-SIUplinkFactHeld {
    <# PURE. #902: is the fact a report held ON PURPOSE (a HoldKind of the list)? 'escalated' when it is held too long, 'info'
       when it is information only, '' when it is not a hold (every other fact -- mapped exactly as before). #>
    param([AllowNull()]$Fact)
    $k = [string](Get-SIUplinkFactValue $Fact 'HoldKind')
    if (-not $k -or -not (Test-SIHoldKind -Kind $k)) { return '' }
    if ([bool](Get-SIUplinkFactValue $Fact 'Escalated')) { return 'escalated' }
    'info'
}

function Add-SIReportCauseHoldFacts {
    <#
        PURE. #902: the run's report facts with each held report's hold added (-Held: Split-RAReportFailures .Held -- Report,
        Kind, Names, HeldRuns, KeptResultAt, Escalated): HoldKind, HoldNames, HeldRuns, Escalated, KeptResultUtc and
        KeptAgeHours (whole hours from the kept result to -RunUtc, this run's collection time; $null when either is not
        known). A fact of a report that is not held is returned as it is. Never throws.
    #>
    param([AllowNull()][object[]]$Facts, [AllowNull()][object[]]$Held, $RunUtc)
    $out = New-Object System.Collections.Generic.List[object]
    try {
        $byName = @{}
        foreach ($h in @($Held | Where-Object { $_ -and [string]$_.Report })) { $byName[[string]$h.Report] = $h }
        foreach ($f in @($Facts | Where-Object { $null -ne $_ })) {
            $r = [string](Get-SIUplinkFactValue $f 'Report')
            $h = $byName[$r]
            if ($null -ne $h -and $f -isnot [System.Collections.IDictionary]) {
                $kept = $null; if ($h.KeptResultAt) { try { $kept = ([datetime]$h.KeptResultAt).ToUniversalTime() } catch { $kept = $null } }
                $age = $null
                if ($null -ne $kept -and $null -ne $RunUtc) { try { $hrs = ([datetime]$RunUtc).ToUniversalTime() - $kept; if ($hrs.TotalHours -ge 0) { $age = [long][Math]::Floor($hrs.TotalHours) } } catch { $age = $null } }
                foreach ($kv in @(@('HoldKind', [string]$h.Kind), @('HoldNames', [string[]]@($h.Names | Where-Object { $_ })), @('HeldRuns', [int]$(if ($h.HeldRuns) { $h.HeldRuns } else { 1 })),
                                  @('Escalated', [bool]$h.Escalated), @('KeptResultUtc', $kept), @('KeptAgeHours', $age))) {
                    Add-Member -InputObject $f -NotePropertyName $kv[0] -NotePropertyValue $kv[1] -Force
                }
            }
            $out.Add($f)
        }
    } catch { return @($Facts) }
    $out.ToArray()
}

function Write-SIUplinkDiag {
    param([string]$Line)
    try { if (Get-Command -Name Write-Diag -ErrorAction SilentlyContinue) { Write-Diag $Line } else { Write-Verbose $Line } } catch { }
}

function ConvertTo-SIUplinkId {
    <# PURE. An id for the uplink: lower case, a-z 0-9 and dashes, no leading / trailing / double dash, at most 60. '' = none. #>
    param([AllowNull()][AllowEmptyString()][string]$Value, [int]$Max = 60)
    $v = ("$Value".Trim().ToLowerInvariant() -replace '[^a-z0-9]+', '-').Trim('-')
    if ($v.Length -gt $Max) { $v = $v.Substring(0, $Max).TrimEnd('-') }
    $v
}

function Get-SIErrorCatalogue {
    <# The error catalogue (data-model/errors.locked.json), read once per process. -Path is the test seam. @() when it cannot
       be read -- every mapping then falls back to the generic codes, which are known here too. #>
    param([string]$Path)
    if (-not $Path -and $null -ne $script:SIErrorCatalogueCache) { return $script:SIErrorCatalogueCache }
    $p = $Path
    if (-not $p) { $p = [System.IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'data-model', 'errors.locked.json') }
    $out = @()
    try { $out = @([System.IO.File]::ReadAllText($p).TrimStart([char]0xFEFF) | ConvertFrom-Json -ErrorAction Stop) } catch { $out = @() }
    if (-not $Path) { $script:SIErrorCatalogueCache = $out }
    # emitted item by item (a ', $out' would reach a caller's @() as ONE nested array)
    $out
}

function Get-SIErrorCodeUrl {
    <# PURE. The public page of an error code: https://invardia.com/docs/si/errors/<code>/ -- '' for a value that is not a code. #>
    param([AllowNull()][AllowEmptyString()][string]$Code)
    $c = "$Code".Trim().ToLowerInvariant()
    if ($c -notmatch (Get-SIUplinkCausesState).CodePattern) { return '' }
    (Get-SIUplinkCausesState).DocsBase + $c + '/'
}

function Get-SIReportCause {
    <#
        PURE. The cause of ONE report that failed, did not apply or deviated, from what the engine knows: -State (Failed |
        NotComplete | NotApplicable | Deviated) and -Text (the engine's own reason / error). Returns @{ CauseClass;
        MissingName } -- CauseClass is ALWAYS a value of the closed list; MissingName the missing table / column / keyword as an
        id, else ''. Recognised = Known $true; a text no rule recognises = Known $false (the caller gives it si-ra-0900).
    #>
    param([AllowEmptyString()][AllowNull()][string]$State, [AllowEmptyString()][AllowNull()][string]$Text)
    $t = [string]$Text
    $r = { param($c, $n, $k = $true) [pscustomobject]@{ CauseClass = $c; MissingName = (ConvertTo-SIUplinkId $n); Known = [bool]$k } }
    # ---- the settings database ------------------------------------------------------------------------------------------
    if ($t -match '(?i)SQL error 40\b|error: 40 -|settings database (cannot|could not) be reached|could not reach (its|the) (own )?settings database|settings database is not reachable') { return (& $r 'settings-unreachable' '') }
    # ---- a read no number of parts makes fit (RA-LaPartedRead.ps1): before the other rules, its text quotes the service's ----
    if ($t -match '(?i)is more than Log Analytics can answer') { return (& $r 'too-large' 'log-analytics-answer') }
    # ---- #711: the process ran out of memory (before the other rules: its text can carry any other words) ------------------
    # 3.1.88: class too-large with MissingName 'memory' (framework 8.16's closed list); its code stays si-ra-0303
    if ($t -match '(?i)OutOfMemoryException|\bOOMKilled\b|\bout of memory\b|\bsi-ra-0303\b') { return (& $r 'too-large' ([string](Get-SIUplinkCausesState).MemoryMissingName)) }
    # ---- #1557: a query slice refused as too large whose lookups did not get smaller over two splits (Format-RAFixedLookupLoss
    # names si-ra-0302): before the count rules, its text sits inside the lost-slice reason ("... could not be read (...)") ------
    if ($t -match '(?i)\bsi-ra-0302\b') { return (& $r 'too-large' 'query-body') }
    # ---- a data source / licence this tenant does not have ---------------------------------------------------------------
    if ($t -match "(?i)Failed to resolve (?:table or column )?expression named '(DeviceTvm[A-Za-z]+)'") { return (& $r 'missing-licence' $Matches[1]) }
    if ($t -match '(?i)Account is not provisioned|advanced hunting is not provisioned') { return (& $r 'no-data-source' 'defender-xdr') }
    if ($t -match "(?i)Failed to resolve (?:table or column )?expression named '(SI_[A-Za-z0-9_]+_CL)'") { return (& $r 'no-data-source' $Matches[1]) }
    if ($t -match "(?i)Failed to resolve (?:table or column )?expression named '((?:Device|Identity|Email|Cloud|Alert|Url|Exposure|Aad|Behavior)[A-Za-z]+)'") { return (& $r 'no-data-source' $Matches[1]) }
    # ---- a column that is not there (an optional CI column at an install without its source) -----------------------------
    if ($t -match "(?i)Failed to resolve scalar expression named '([^']+)'") { return (& $r 'missing-column' $Matches[1]) }
    if ($t -match "(?i)Failed to resolve (?:table or column )?expression named '([^']+)'") { return (& $r 'missing-column' $Matches[1]) }
    if ("$State" -eq 'NotApplicable') { return (& $r 'no-data-source' '') }
    # ---- the count against the source --------------------------------------------------------------------------------------
    if ($t -match '(?i)more than the source''s count') { return (& $r 'count-more' '') }
    if ($t -match '(?i)the source holds (\d+) row\(s\)[^|]*retrieved (\d+)') {
        if ([long]$Matches[2] -gt [long]$Matches[1]) { return (& $r 'count-more' '') }
        # 3.1.122: as many rows, but not equal to the whole answer (RA-LaPartedRead.ps1 Complete-RALaReportParts names what differs
        # after "but"): the class stays, the code is its own (si-ra-0921) -- no row is missing, so si-ra-0907's words are untrue here
        if ([long]$Matches[2] -eq [long]$Matches[1] -and $t -match '(?i)the source holds \d+ row\(s\)[^|]*retrieved \d+, but ') { return (& $r 'count-less' 'same-count') }
        return (& $r 'count-less' '')
    }
    if ($t -match '(?i)neither stored nor accounted for|far fewer findings|fewer (rows|findings) than|lost (a )?bucket|could not be read \(a query that timed out') { return (& $r 'count-less' '') }
    # ---- too large ------------------------------------------------------------------------------------------------------
    if ($t -match '(?i)413 Request Entity Too Large|Query body (EXCEEDED|is being tuned)|request body .*too large') { return (& $r 'too-large' 'query-body') }
    if ($t -match '(?i)502 Bad Gateway|exceeded the allowed (result size|limits)|its row limit|OutOfMemory|out of memory|too large') { return (& $r 'too-large' '') }
    # ---- SecurityInsight's own query -------------------------------------------------------------------------------------
    if ($t -match '(?i)\bSYN0002\b') { return (& $r 'query-defect' 'syn0002') }
    # ---- everything else through the run classifier ----------------------------------------------------------------------
    $cls = 'unknown'
    try { if (Get-Command -Name Get-SIErrorClass -ErrorAction SilentlyContinue) { $cls = Get-SIErrorClass -Message $t } } catch { $cls = 'unknown' }
    switch -Regex ($cls) {
        '^(graph-401|graph-403|defender-403|arm-403|kv-403|storage-403)$' { return (& $r 'permission' '') }
        '^licence-invalid$' { return (& $r 'missing-licence' '') }
        '^(sql-login|settings-error)$' { return (& $r 'settings-unreachable' '') }
        '^table-missing$' { return (& $r 'no-data-source' '') }
        '^kql-query-defect$' { return (& $r 'query-defect' '') }
        # 3.0.30: a temporary Azure SQL answer that outlasted the statement's own retry (SI-SqlRetry.ps1) is the platform's
        '^(platform-timeout|platform-5xx|throttled|mi-unavailable|transient-sql)$' { return (& $r 'platform-timeout' '') }
        # 3.0.30: a FULL database is its own cause -- the closed class too-large with MissingName 'database', code si-data-1404
        # (the catalogue's "The database is full", the same code the data sync sends; Resolve-SIReportCauseCode). Before, it fell
        # through to the unknown si-ra-0900 and support was asked to find a cause that was already known.
        '^database-full$' { return (& $r 'too-large' 'database') }
        '^ingest-' { return (& $r 'count-less' '') }
    }
    # #1462: a report not run because a lookup it needs could not be read (New-RALookupUnavailableError) -- its own code
    # (si-ra-0918). LAST on purpose: a reason inside it that a rule above knows (a timeout, a refusal, out of memory, a full
    # database) keeps its own cause; only the rest lands here. On 3.1.54 every install sent the Defender recommendation
    # snapshot check's "is not recognized" as the unknown si-ra-0900, which reopened another report's cause at Invardia.
    if ($t -match '(?i)a lookup (this report|it) needs could not be read') { return (& $r 'query-defect' 'lookup') }
    # 3.1.122: read in parts, and the source gave no count to check them with (a reason a rule above knows keeps its own cause)
    if (Test-SIReportNotCounted $t) { return (& $r 'platform-timeout' '') }
    # not recognised: a product defect until it is given its own code (framework 8.16: a failure without a cause is a defect).
    # #1462: class unclassified, so Invardia keeps each report's unknown failure apart instead of one cause for every report
    & $r 'unclassified' '' $false
}

function Resolve-SIReportCauseCode {
    <#
        PURE. The stable code of a cause: the catalogue's own code when one fits (si-ra-0101 DeviceTvm* absent, si-ra-0102 a
        missing optional CI column, si-ra-0103 a KQL reserved word, si-ra-0201 more rows than the count, si-ra-0302 the report
        query too large, si-ra-0303 Risk Analysis out of memory (its generic code), si-set-0401 the settings database, si-data-1404 the
        database is full -- too-large with MissingName 'database', si-ra-0918 a lookup the report needs could not be read --
        query-defect with MissingName 'lookup', si-ra-0921 as many rows as the source but not the same ones -- count-less with
        MissingName 'same-count'), else the GENERIC code of its class, else -- a cause nothing
        recognised -- si-ra-0900. NEVER throws, never returns ''.
    #>
    param([Parameter(Mandatory)]$Cause)
    try {
        $cc = [string]$Cause.CauseClass; $mn = [string]$Cause.MissingName
        if ($Cause.PSObject.Properties['Known'] -and -not $Cause.Known) { return (Get-SIUplinkCausesState).UnknownCode }
        switch ($cc) {
            'missing-licence'      { if ($mn -like 'devicetvm*') { return 'si-ra-0101' } }
            'no-data-source'       { if ($mn -like 'devicetvm*') { return 'si-ra-0101' } }
            'missing-column'       { if ($mn -match ('^' + ((Get-SIUplinkCausesState).OptionalCiColumnPattern.Trim('^', '$') -replace '_', '-') + '$')) { return 'si-ra-0102' } }
            'query-defect'         { if ($mn -eq 'syn0002') { return 'si-ra-0103' }; if ($mn -eq 'lookup') { return 'si-ra-0918' } }
            'count-more'           { return 'si-ra-0201' }
            'count-less'           { if ($mn -eq 'same-count') { return 'si-ra-0921' } }
            'too-large'            { if ($mn -eq 'query-body' -or $mn -eq 'log-analytics-answer') { return 'si-ra-0302' }; if ($mn -eq 'database') { return 'si-data-1404' }
                                     # #711 / 3.1.88: Risk Analysis out of memory keeps its own code
                                     if ($mn -eq [string](Get-SIUplinkCausesState).MemoryMissingName) { return 'si-ra-0303' } }
            'settings-unreachable' { return 'si-set-0401' }
        }
        $g = (Get-SIUplinkCausesState).GenericCodes[$cc]
        if ($g) { return $g }
    } catch { }
    (Get-SIUplinkCausesState).UnknownCode
}

function Get-SIRunFaultRules {
    <#
        PURE. 2026-11-20 (Invardia run-monitor alignment gaps; framework 8.16: "every product warning needs a stable code and a
        known error class"): the catalogue code of each run fault SecurityInsight words ITSELF and that reached Invardia
        without one (a step's own warning / failure, outside a Risk Analysis report). Ordered: the first rule that matches
        the run's text gives the code. Each Pattern is a regex; a pattern of SI's own sentences comes from
        Get-SIOwnWarningPatternsState (SI-ErrorClass.ps1), the one place they are recognised. A run whose code is already
        known (RunContext.FailureCode) never uses these.
    #>
    $p = $null
    if (Get-Command -Name Get-SIOwnWarningPatternsState -ErrorAction SilentlyContinue) { $p = Get-SIOwnWarningPatternsState }
    $rules = New-Object System.Collections.Generic.List[object]
    # 3.1.83: mail switched on but not set up -- the run stopped at its mail pre-flight (Invoke-RiskAnalysis.ps1)
    $rules.Add([pscustomobject]@{ Key = 'mail-preflight'; Code = 'si-mail-1105'; Pattern = '(?i)\b(MAIL|SMTP) PRE-FLIGHT FAILED\b' })
    # the settings database could not be read (the Pro settings layer stops the run) -- the catalogue's si-set-0401
    $rules.Add([pscustomobject]@{ Key = 'settings-unreadable'; Code = 'si-set-0401'; Pattern = '(?i)SecurityInsight Pro: the settings database .*could not be read' })
    # Azure SQL refused the run's sign-in because its access token had expired during the run
    $rules.Add([pscustomobject]@{ Key = 'sql-token-expired'; Code = 'si-data-1406'; Pattern = '(?i)Login failed for user[^|]*Token is expired' })
    if ($p) {
        # one asset alone is more than one answer holds: before the next rule, whose words the same refusal can carry
        $rules.Add([pscustomobject]@{ Key = 'la-one-asset'; Code = 'si-la-1702'; Pattern = [string]$p.OneAssetTooLarge })
        # 3.1.97: Log Analytics refused an answer for its size and the read was not one in parts -- before the next rule: the
        # same refusal carries the service's words for a failure on its own side
        $rules.Add([pscustomobject]@{ Key = 'la-answer-too-large'; Code = 'si-la-1703'; Pattern = [string]$p.LaAnswerTooLarge })
        # 3.1.97: Azure stopped a step's container while it ran (the pipeline's own sentence)
        $rules.Add([pscustomobject]@{ Key = 'step-evicted'; Code = 'si-flow-1223'; Pattern = [string]$p.StepEvicted })
        # Log Analytics failed on its own side (PartialError / EngineError)
        $rules.Add([pscustomobject]@{ Key = 'la-server-side'; Code = 'si-la-1701'; Pattern = [string]$p.LogAnalyticsServerSide })
        # Log Analytics had not finished taking a column change made in the same run
        $rules.Add([pscustomobject]@{ Key = 'column-not-ready'; Code = 'si-col-0506'; Pattern = [string]$p.ColumnNotReady })
        # built on a profile run that itself ended 'success-partial' (Risk Analysis) / a partial snapshot (CMDB sync)
        $rules.Add([pscustomobject]@{ Key = 'upstream-profile-partial'; Code = 'si-ra-0915'; Pattern = [string]$p.UpstreamProfile })
        $rules.Add([pscustomobject]@{ Key = 'upstream-snapshot-partial'; Code = 'si-cmdb-0703'; Pattern = [string]$p.UpstreamSnapshot })
        # the ticket step has no connector to write to: its own code, never the general one for a missing setting (si-flow-1219)
        $rules.Add([pscustomobject]@{ Key = 'no-ticket-list'; Code = 'si-cmdb-0704'; Pattern = [string]$p.NoTicketList })
        # Azure refused the asset table for longer than the run waits
        $rules.Add([pscustomobject]@{ Key = 'table-refused'; Code = 'si-la-1704'; Pattern = [string]$p.TableRefused })
        # findings held for one run because their asset got another CI key
        $rules.Add([pscustomobject]@{ Key = 'key-moved'; Code = 'si-cmdb-0705'; Pattern = [string]$p.KeyMoved })
    }
    # 3.1.83 (Invardia task, live text): a discovery source of a collection did not complete -- the engine's Discover line
    # "INCOMPLETE -- discovery source '<X>' did not complete (<reason>)", or "... was not read whole (<reason>)" (Invoke-Discover.ps1). LAST (review round 2): a
    # specific code its reason carries (si-set-0401, si-data-1406 ...) stays the run's first code; this one is an item
    # beside it (Get-SIRunFaultCodes). Not the out-of-memory stop, which names its own code (si-col-0501) in the same words.
    $rules.Add([pscustomobject]@{ Key = 'discovery-source-incomplete'; Code = 'si-col-0507'; Pattern = "(?i)\bdiscovery source '[^']+' (?:did not complete|was not read whole) \((?!si-col-0501\b)" })
    $rules.ToArray()
}

function Get-SIRunFaultCodes {
    <# PURE. 3.1.83 review round 2: EVERY catalogue code the run-fault rules give a run's text, in rule order (the first is
       the run's code, Resolve-SIRunFaultCode), each once. @() when no rule knows it. Never throws. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $out = New-Object System.Collections.Generic.List[string]
    try {
        $t = [string]$Text
        if (-not $t.Trim()) { return @() }
        foreach ($r in @(Get-SIRunFaultRules)) { if ($r.Pattern -and $t -match $r.Pattern -and -not $out.Contains([string]$r.Code)) { $out.Add([string]$r.Code) } }
    } catch { }
    # unrolled: a caller wraps the answer in @( ) (one code stays an array there)
    $out.ToArray()
}

function Resolve-SIRunFaultCode {
    <# PURE. The catalogue code of a run's own fault text (Get-SIRunFaultRules, first match), '' when no rule knows it.
       Never throws. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    try {
        $t = [string]$Text
        if (-not $t.Trim()) { return '' }
        foreach ($r in @(Get-SIRunFaultRules)) { if ($r.Pattern -and $t -match $r.Pattern) { return [string]$r.Code } }
    } catch { }
    ''
}

function Get-SIRunGenericCode {
    <# PURE. 3.1.83 path g (framework 8.16): the generic RUN code of a known ErrorClass (RunGenericCodes), '' for a class
       that has none (left out on purpose, see RunGenericCodes) or no class. table-missing naming one of SecurityInsight's
       own tables (-Text, OwnTablePattern) is si-flow-1221, any other si-flow-1214. Never throws. The SENDING is behind
       Test-SIRunGenericCodesOn. #>
    param([AllowNull()][AllowEmptyString()][string]$ErrorClass, [AllowNull()][AllowEmptyString()][string]$Text = '')
    try {
        $c = "$ErrorClass".Trim().ToLowerInvariant()
        $st = Get-SIUplinkCausesState
        if ($c -eq 'table-missing' -and "$Text" -match [string]$st.OwnTablePattern) { return [string]$st.OwnTableGeneric.Code }
        if ($c -and $st.RunGenericCodes.ContainsKey($c)) { return [string]$st.RunGenericCodes[$c].Code }
    } catch { }
    ''
}

function Test-SIRunGenericCodesOn {
    <# R1 (Invardia 2026-12-05): are the generic run codes sent? The ONE switch, SendRunGenericCodes -- off until Invardia
       confirms its splitting of generic codes is live. #>
    try { return [bool](Get-SIUplinkCausesState).SendRunGenericCodes } catch { return $false }
}

function Get-SISourceHoldCode {
    <# PURE. R2: the code of a discovery source that did not complete, by how many collections in a row it did not
       (-HeldRuns; this one included): si-col-0507 (held-last-good) while it is occasional, si-col-0508 (held-too-long, a fix
       request) from the hold list's escalateAfterDetailedRuns (3) runs on. A count not known = 1. #>
    param([AllowNull()]$HeldRuns)
    $st = Get-SIUplinkCausesState
    $n = 0; if ($null -eq $HeldRuns -or -not [int]::TryParse("$HeldRuns", [ref]$n) -or $n -lt 1) { $n = 1 }
    $limit = 3
    try { if (Get-Command -Name Get-SIHoldKinds -ErrorAction SilentlyContinue) { $limit = [int](Get-SIHoldKinds).EscalateAfterDetailedRuns } } catch { $limit = 3 }
    if ($limit -lt 1) { $limit = 3 }
    if ($n -ge $limit) { return [string]$st.SourceHoldEscalatedCode }
    [string]$st.SourceHoldCode
}

function ConvertTo-SIUplinkDetail {
    <#
        PURE. The bounded free text of one item (framework 8.16 Detail): the FIRST line of the engine's error, through
        SecurityInsight's secret scrub (ConvertTo-SITelemetryErrorText) and the framework's (ConvertTo-AitUplinkRedacted),
        every long token-shaped run cut, at most 500 characters. $null when there is no text, or when what is left still
        looks like a secret (Invardia refuses the whole record for one -- the record matters more than the Detail).
    #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    try {
        $line = @("$Text" -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ }) | Select-Object -First 1
        if (-not $line) { return $null }
        if (Get-Command -Name ConvertTo-SITelemetryErrorText -ErrorAction SilentlyContinue) { $line = ConvertTo-SITelemetryErrorText $line }
        if (Get-Command -Name ConvertTo-AitUplinkRedacted -ErrorAction SilentlyContinue) { $line = ConvertTo-AitUplinkRedacted -Text $line }
        # connection strings and SAS-style keys the two scrubs do not name
        $line = [regex]::Replace($line, '(?i)\b(Server|Data Source|User ID|Uid|Initial Catalog)\s*=\s*[^;]+;', '$1=[redacted];')
        $line = [regex]::Replace($line, '(?i)\b(token|key|credential|secret)\s*[=:]\s*\S+', '$1=[redacted]')
        # a long run of token characters with letters AND digits (a key, a token, a hash) is cut whatever it is
        $line = [regex]::Replace($line, '[A-Za-z0-9+/_=\-]{32,}', { param($m) if ($m.Value -match '[A-Za-z]' -and $m.Value -match '\d') { '[redacted]' } else { $m.Value } })
        if ($line.Length -gt (Get-SIUplinkCausesState).DetailMax) { $line = $line.Substring(0, (Get-SIUplinkCausesState).DetailMax) }
        if (Test-SIUplinkLooksSecret $line) { return $null }
        return $line
    } catch { return $null }
}

function Test-SIUplinkLooksSecret {
    <# PURE. Does a text still look like it carries a secret (the shapes Invardia's check refuses)? #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $t = "$Text"
    if (-not $t) { return $false }
    if ($t -match 'eyJ[A-Za-z0-9_-]{8,}\.') { return $true }
    if ($t -match '-----BEGIN ') { return $true }
    if ($t -match '(?i)\b(password|pwd|client_secret|accountkey|sharedaccesskey|apikey|api_key)\s*[=:]\s*(?!\[redacted\])\S') { return $true }
    if ($t -match '(?i)[?&]sig=(?!\[redacted\])') { return $true }
    if ($t -match 'inv-[A-Za-z0-9_-]{20,}') { return $true }
    $false
}

function Compare-SIUplinkVersion {
    <# PURE. -1 / 0 / 1 for two dotted versions (each part a whole number -- 3.0.0.202610151821 has a part too large for
       [version]); $null when either cannot be read. Only the leading dotted digits count ('3.0.0.2026...+abc' reads). #>
    param([AllowNull()][AllowEmptyString()][string]$A, [AllowNull()][AllowEmptyString()][string]$B)
    $pa = if ("$A" -match '^\s*(\d+(?:\.\d+)*)') { @($Matches[1] -split '\.') } else { return $null }
    $pb = if ("$B" -match '^\s*(\d+(?:\.\d+)*)') { @($Matches[1] -split '\.') } else { return $null }
    $n = [Math]::Max($pa.Count, $pb.Count)
    for ($i = 0; $i -lt $n; $i++) {
        $x = if ($i -lt $pa.Count) { [decimal]$pa[$i] } else { [decimal]0 }
        $y = if ($i -lt $pb.Count) { [decimal]$pb[$i] } else { [decimal]0 }
        if ($x -lt $y) { return -1 }
        if ($x -gt $y) { return 1 }
    }
    0
}

function Get-SIUplinkCatalogueAction {
    <# PURE. Action + FixedIn of a code for THIS version: the catalogue's; a 'fixed-in' whose fix this version already has
       (the cause came back) is 'support' with no FixedIn -- never a promise the release already broke. #>
    param([AllowNull()]$Entry, [AllowEmptyString()][string]$Version)
    $act = 'support'; $fix = $null
    if ($Entry) {
        $a = "$($Entry.action)".Trim().ToLowerInvariant(); if ((Get-SIUplinkCausesState).Actions -contains $a) { $act = $a }
        if ("$($Entry.fixedIn)".Trim()) { $fix = "$($Entry.fixedIn)".Trim() }
    }
    if ($act -eq 'fixed-in') {
        $cmp = Compare-SIUplinkVersion -A $Version -B $fix
        if (-not $fix -or ($null -ne $cmp -and $cmp -ge 0)) { $act = 'support'; $fix = $null }
    } elseif ($act -ne 'none') { $fix = $null }   # 'none' keeps the version since which the report is simply not applicable
    [pscustomobject]@{ Action = $act; FixedIn = $fix }
}

function ConvertTo-SIUplinkNumber {
    param([AllowNull()]$Value)
    if ($null -eq $Value -or "$Value".Trim() -eq '') { return $null }
    $d = 0.0
    if (-not [double]::TryParse("$Value", [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return $null }
    if ($d -lt 0 -or [double]::IsNaN($d) -or [double]::IsInfinity($d)) { return $null }
    [long][Math]::Floor($d)
}

function ConvertTo-SIUplinkReports {
    <#
        PURE. The run record's `Reports` from the run's report facts (-Facts: what Risk Analysis put on its run context as
        ReportCauses -- Report, State, Why, StartedUtc, RunMs, Rows, SourceCount, Buckets, QueryHash, Retries, LastGoodRows,
        LastGoodRunMs, LastGoodQueryHash, Bucket). -Identified adds Detail (anonymous: no text ever leaves). -Version decides
        Action / FixedIn; -Region the install's Azure region; -Catalogue the error catalogue (default the shipped one).
        At most 20 items, the most severe first. NEVER throws: an item that cannot be built is left out, nothing = @().
        #902: a fact of a report held ON PURPOSE (HoldKind of the list, Add-SIReportCauseHoldFacts) is never mapped by its
        text: its code is the hold list's (the escalation code once Escalated). With -HoldFields (the hold contract is live
        for this install, Resolve-SIUplinkHoldFieldsSwitch) it is class held-last-good / held-too-long with Held, KeptAgeHours
        and HeldRuns; without it an information hold is left OUT and an escalated hold goes as a normal failure (its code,
        class count-less, no hold fields). An information hold sorts after every real failure. Every other fact: as before.
    #>
    param([AllowNull()][object[]]$Facts, [switch]$Identified, [AllowEmptyString()][string]$Version, [AllowEmptyString()][string]$Region,
          [AllowNull()][object[]]$Catalogue, [switch]$HoldFields)
    $items = New-Object System.Collections.Generic.List[object]
    try {
        if ($null -eq $Facts -or @($Facts).Count -eq 0) { return @() }
        $cat = if ($PSBoundParameters.ContainsKey('Catalogue')) { @($Catalogue) } else { @(Get-SIErrorCatalogue) }
        $byCode = @{}; foreach ($e in $cat) { if ($e -and "$($e.code)".Trim()) { $byCode["$($e.code)".Trim().ToLowerInvariant()] = $e } }
        $reg = ConvertTo-SIUplinkId $Region
        $seen = @{}
        foreach ($f in @($Facts)) {
            try {
                if ($null -eq $f) { continue }
                $get = { param($n) if ($f -is [System.Collections.IDictionary]) { if ($f.Contains($n)) { $f[$n] } else { $null } } elseif ($f.PSObject.Properties[$n]) { $f.$n } else { $null } }
                $rid = ConvertTo-SIUplinkId ([string](& $get 'Report'))
                if (-not $rid -or $seen.ContainsKey($rid)) { continue }
                $state = [string](& $get 'State'); $why = [string](& $get 'Why')
                $hold = Test-SIUplinkFactHeld -Fact $f
                $cause = $null
                if ($hold) {
                    # #902: a report held ON PURPOSE -- its code from the hold list, never from its text (never si-ra-0900)
                    if ($hold -eq 'info' -and -not $HoldFields) { continue }   # information only: left out until Invardia takes the class
                    $hn = @(& $get 'HoldNames' | Where-Object { "$_".Trim() })
                    $hc = $(if ($hold -eq 'escalated') { $(if ($HoldFields) { [string](Get-SIUplinkCausesState).HoldClassEscalated } else { [string](Get-SIUplinkCausesState).HoldOffEscalatedClass }) } else { [string](Get-SIUplinkCausesState).HoldClassInfo })
                    $cause = [pscustomobject]@{ CauseClass = $hc; MissingName = $(if ($hn.Count) { ConvertTo-SIUplinkId ([string]$hn[0]) } else { '' }); Known = $true }
                    $code = Get-SIHoldKindCode -Kind ([string](& $get 'HoldKind')) -Escalated:($hold -eq 'escalated')
                } else {
                try { $cause = Get-SIReportCause -State $state -Text $why } catch { $cause = $null }
                if ($null -eq $cause -or (Get-SIUplinkCausesState).CauseClasses -notcontains [string]$cause.CauseClass) { $cause = [pscustomobject]@{ CauseClass = 'unclassified'; MissingName = ''; Known = $false } }
                # a COMPLETE report with more rows than the source counted (nothing is missing) is not a report problem at
                # all: it is never put in Reports -- Invardia made even an Action = none item a fix request (telemetry
                # si-ra-0201). It stays visible as a note (Get-SIUplinkReportNotes: the run's own log and run record).
                if ($state -eq 'Complete' -and [string]$cause.CauseClass -eq 'count-more') { continue }
                $code = Resolve-SIReportCauseCode -Cause $cause
                }
                if ($code -notmatch (Get-SIUplinkCausesState).CodePattern) { $code = (Get-SIUplinkCausesState).UnknownCode }
                $act = Get-SIUplinkCatalogueAction -Entry $byCode[$code] -Version $Version
                $qh =ConvertTo-SIUplinkId ([string](& $get 'QueryHash')) -Max 16
                $lgq = ConvertTo-SIUplinkId ([string](& $get 'LastGoodQueryHash')) -Max 16
                $ret = & $get 'Retries'
                $rv = [ordered]@{ '429' = 0L; '502' = 0L; '504' = 0L }
                if ($ret) { foreach ($k in @('429', '502', '504')) { $x = $null; if ($ret -is [System.Collections.IDictionary]) { if ($ret.Contains($k)) { $x = $ret[$k] } } elseif ($ret.PSObject.Properties[$k]) { $x = $ret.$k }; $n = ConvertTo-SIUplinkNumber $x; if ($null -ne $n) { $rv[$k] = $n } } }
                $st = & $get 'StartedUtc'; $stText = $null
                if ($st) { try { $stText = ([datetime]$st).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture) } catch { $stText = $null } }
                $bk = ConvertTo-SIUplinkId ([string](& $get 'Bucket'))
                $it = [ordered]@{
                    Report         = $rid
                    Code           = $code
                    CauseClass     = [string]$cause.CauseClass
                    MissingName    = $(if ($cause.MissingName) { [string]$cause.MissingName } else { $null })
                    MissingLicence = $null
                    Bucket         = $(if ($bk) { $bk } else { $null })
                    FixedIn        = $act.FixedIn
                    Action         = $act.Action
                    RunMs          = (ConvertTo-SIUplinkNumber (& $get 'RunMs'))
                    Rows           = (ConvertTo-SIUplinkNumber (& $get 'Rows'))
                    LastGoodRunMs  = (ConvertTo-SIUplinkNumber (& $get 'LastGoodRunMs'))
                    LastGoodRows   = (ConvertTo-SIUplinkNumber (& $get 'LastGoodRows'))
                    SourceCount    = (ConvertTo-SIUplinkNumber (& $get 'SourceCount'))
                    Buckets        = (ConvertTo-SIUplinkNumber (& $get 'Buckets'))
                    Retries        = [pscustomobject]$rv
                    QueryHash      = $(if ($qh) { $qh } else { $null })
                    QueryChanged   = $(if ($qh -and $lgq) { [bool]($qh -ne $lgq) } else { $null })
                    Region         = $(if ($reg) { $reg } else { $null })
                    StartedUtc     = $stText
                }
                if ($hold -and $HoldFields) {
                    # #902: the hold contract's three fields (names in $script:SIUplinkCauses, one place)
                    $it[[string](Get-SIUplinkCausesState).HoldFieldHeld] = $true
                    $it[[string](Get-SIUplinkCausesState).HoldFieldAge] = (ConvertTo-SIUplinkNumber (& $get 'KeptAgeHours'))
                    $hr = ConvertTo-SIUplinkNumber (& $get 'HeldRuns'); if ($null -eq $hr -or $hr -lt 1) { $hr = 1L }
                    $it[[string](Get-SIUplinkCausesState).HoldFieldRuns] = $hr
                }
                # #709: the cause in plain words FIRST ("<report>, <step>: <why>."), then the engine's own first error line
                if ($Identified) {
                    # SQL's own error number goes in front of the engine's line, so the 500-character cut never takes it
                    $rawLine = ConvertTo-SIUplinkDetail $why; $sqlN = [string](& $get 'SqlNumbers')
                    if ($sqlN -match '^-?\d+(,-?\d+)*$') { $rawLine = ('SQL {0}: {1}' -f $sqlN, $rawLine).TrimEnd(' ', ':') }
                    if ($hold) { $it.Detail = Join-SIUplinkCauseDetail -Sentence (Get-SIHoldCauseSentence -Fact $f) -Raw '' } else { $it.Detail = Join-SIUplinkCauseDetail -Sentence (Get-SIReportCauseSentence -Fact $f -Cause $cause) -Raw $rawLine }
                }
                $seen[$rid] = $true
                # #902: an information hold sorts after every real failure (it never pushes a real item out of the 20)
                $failed = [int]($state -in @('Failed', 'NotComplete')); if ($hold -eq 'info') { $failed = 0 }
                $items.Add([pscustomobject]@{ Sev = (Get-SIUplinkCauseSeverity -CauseClass ([string]$cause.CauseClass) -MissingName ([string]$cause.MissingName)); Failed = $failed; Item = [pscustomobject]$it })
            } catch { continue }
        }
        # most severe first (a failure before a not-applicable report), then the report id -- the same order every run
        $sorted = @($items | Sort-Object -Property @{ Expression = { $_.Failed }; Descending = $true }, @{ Expression = { $_.Sev } }, @{ Expression = { $_.Item.Report } })
        $out = @($sorted | Select-Object -First (Get-SIUplinkCausesState).MaxReports | ForEach-Object { $_.Item })
        return $out
    } catch { return @() }
}

function ConvertTo-SIUplinkFailureItem {
    <#
        PURE. SUP-2026-00198 (2026-10-19): ONE Reports[] item for a failure OUTSIDE a Risk Analysis report -- the updater's
        roll / restore -- whose catalogue code the caller KNOWS (-Code, e.g. si-upd-0803). The item has the shape of a report
        item (ConvertTo-SIUplinkReports): Report = '<job>-<step>' (an id, e.g. updater-roll), Code, CauseClass and
        FixedIn / Action from the catalogue entry, the context numbers null (not known, never guessed), Detail (-Text,
        scrubbed, at most 500) on an IDENTIFIED record only. @() for a code that is not in the catalogue -- an item never
        carries a code Invardia cannot look up. NEVER throws.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Code, [AllowEmptyString()][string]$Job = 'updater', [AllowEmptyString()][string]$Step = '',
          [AllowEmptyString()][string]$Text = '', [switch]$Identified, [AllowEmptyString()][string]$Version, [AllowEmptyString()][string]$Region,
          [AllowNull()][object[]]$Catalogue)
    try {
        $c = "$Code".Trim().ToLowerInvariant()
        if ($c -notmatch (Get-SIUplinkCausesState).CodePattern) { return @() }
        $cat = if ($PSBoundParameters.ContainsKey('Catalogue')) { @($Catalogue) } else { @(Get-SIErrorCatalogue) }
        $e = @($cat | Where-Object { $_ -and "$($_.code)".Trim().ToLowerInvariant() -eq $c })[0]
        if (-not $e -or (Get-SIUplinkCausesState).CauseClasses -notcontains [string]$e.causeClass) { return @() }
        $act = Get-SIUplinkCatalogueAction -Entry $e -Version $Version
        $rid = ConvertTo-SIUplinkId ((@("$Job".Trim(), "$Step".Trim()) | Where-Object { $_ }) -join '-')
        if (-not $rid) { $rid = 'updater' }
        $reg = ConvertTo-SIUplinkId $Region
        $it = [ordered]@{
            # (B6) an out-of-memory code of class too-large: MissingName 'memory' (framework 8.16: "too-large (incl. out of memory)")
            Report = $rid; Code = $c; CauseClass = [string]$e.causeClass
            MissingName = $(if ([string]$e.causeClass -eq 'too-large' -and @((Get-SIUplinkCausesState).MemoryCodes) -contains $c) { [string](Get-SIUplinkCausesState).MemoryMissingName } else { $null })
            MissingLicence = $null; Bucket = $null
            FixedIn = $act.FixedIn; Action = $act.Action; RunMs = $null; Rows = $null; LastGoodRunMs = $null; LastGoodRows = $null
            SourceCount = $null; Buckets = $null; Retries = [pscustomobject][ordered]@{ '429' = 0L; '502' = 0L; '504' = 0L }
            QueryHash = $null; QueryChanged = $null; Region = $(if ($reg) { $reg } else { $null }); StartedUtc = $null
        }
        if ($Identified) { $d = ConvertTo-SIUplinkDetail $Text; if ($d) { $it.Detail = $d } }
        [pscustomobject]$it
    } catch { @() }
}

function Get-SIReportCauseFacts {
    <#
        PURE. The facts of every report of a Risk Analysis run that FAILED, is NOT COMPLETE, did NOT APPLY or DEVIATED (more
        rows than the source's count) -- what ConvertTo-SIUplinkReports maps. From what the run already keeps:
          -Notes       report -> @{ StartedUtc; EndedUtc; State (NotApplicable | Complete | NotComplete | Unverified); Why; Rows;
                       SourceCount; Buckets; QueryHash }   (Risk Analysis' $script:RAReportNotes)
          -Failures    @{ Report; Why } -- Add-RAReportFailure's list
          -Incomplete  @{ Report; Why } -- the row-count guard's reports
          -Done        report -> the verdict (Complete | NotComplete | Unverified)
          -Retries     report -> @{ '429'; '502'; '504' } (Add-SIReportRetryAnswer)
          -LastGood    report -> @{ Rows; QueryHash } (the report's last complete run, Read-RAStreamLastGood)
        Returns a list of objects; a report that ran clean is not in it. Never throws.
    #>
    param([System.Collections.IDictionary]$Notes, [AllowNull()][object[]]$Failures, [AllowNull()][object[]]$Incomplete,
          [System.Collections.IDictionary]$Done, [System.Collections.IDictionary]$Retries, [System.Collections.IDictionary]$LastGood)
    $out = New-Object System.Collections.Generic.List[object]
    try {
        $why = { param($list, $n) @(@($list) | Where-Object { $_ -and [string]$_.Report -eq $n } | ForEach-Object { [string]$_.Why }) | Select-Object -First 1 }
        $names = New-Object System.Collections.Generic.List[string]
        foreach ($n in @(@($Failures) + @($Incomplete) | Where-Object { $_ } | ForEach-Object { [string]$_.Report })) { if ($n -and -not $names.Contains($n)) { $names.Add($n) } }
        if ($Notes) { foreach ($n in @($Notes.Keys)) { if (-not $names.Contains([string]$n)) { $names.Add([string]$n) } } }
        foreach ($n in $names) {
            $note = if ($Notes -and $Notes.Contains($n)) { $Notes[$n] } else { $null }
            $nv = { param($k) if ($null -eq $note) { $null } elseif ($note -is [System.Collections.IDictionary]) { if ($note.Contains($k)) { $note[$k] } else { $null } } elseif ($note.PSObject.Properties[$k]) { $note.$k } else { $null } }
            $state = ''; $text = ''
            $fw = & $why $Failures $n; $iw = & $why $Incomplete $n
            $verdict = if ($Done -and $Done.Contains($n)) { [string]$Done[$n] } else { '' }
            if ($fw) { $state = $(if ($verdict -eq 'NotComplete' -and $fw -match '^not complete: ') { 'NotComplete' } else { 'Failed' }); $text = $fw }
            elseif ($iw) { $state = 'NotComplete'; $text = $iw }
            elseif ([string](& $nv 'State') -eq 'NotApplicable') { $state = 'NotApplicable'; $text = [string](& $nv 'Why') }
            # #814: more rows than the source's count on a COMPLETE report keeps its verdict -- nothing is missing, so it is a
            # note (Get-SIUplinkReportNotes), never a report item. Labelled Deviated for every report, a Complete Summary's
            # count-more reached Invardia as si-ra-0201 with Action = support (fix request e394f927, rc13 and later).
            elseif ([string](& $nv 'Why') -match '(?i)more than the source''s count') {
                $state = $(if ([string](& $nv 'State') -eq 'Complete' -or $verdict -eq 'Complete') { 'Complete' } else { 'Deviated' }); $text = [string](& $nv 'Why')
            }
            else { continue }
            $runMs = $null
            try { $s = & $nv 'StartedUtc'; $e = & $nv 'EndedUtc'; if ($s -and $e) { $runMs = [long][Math]::Max(0, (([datetime]$e) - ([datetime]$s)).TotalMilliseconds) } } catch { $runMs = $null }
            $lg = if ($LastGood -and $LastGood.Contains($n)) { $LastGood[$n] } else { $null }
            $out.Add([pscustomobject]@{
                Report = $n; State = $state; Why = $text; StartedUtc = (& $nv 'StartedUtc'); RunMs = $runMs
                Rows = (& $nv 'Rows'); SourceCount = (& $nv 'SourceCount'); Buckets = (& $nv 'Buckets'); QueryHash = [string](& $nv 'QueryHash')
                SqlNumbers = [string](& $nv 'SqlNumbers')
                Retries = $(if ($Retries -and $Retries.Contains($n)) { $Retries[$n] } else { $null })
                LastGoodRows = $(if ($lg) { $lg.Rows } else { $null }); LastGoodRunMs = $null
                LastGoodQueryHash = $(if ($lg) { [string]$lg.QueryHash } else { '' })
            })
        }
    } catch { }
    $out.ToArray()
}

# =====================================================================================================================
#  #709 -- THE CAUSE IN PLAIN WORDS: which report, which step, and why
# =====================================================================================================================
# A class ("kql-query-defect", "report-incomplete") took a session reading logs to explain. Each failed / not complete /
# not applicable report gets ONE short sentence built from what the engine already wrote (the reason Risk Analysis keeps in
# sidata.RaReportStatus, the error of a failed query, the retries it counted): "<report>, <step>: <why>". The numbers in
# it are the report's own (rows, sizes, retries) -- never a secret, never a ticket number. It travels on the fields
# Invardia already takes: the item's Detail (identified installs; first, before the engine's own first error line) and the
# run record's ErrorMessage of a run with reports that are not complete (identified). Anonymous installs send no text.

function Test-SIReportNotCounted {
    <# PURE. 3.1.122: a report read in parts whose whole the source did not count (RA-LaPartedRead.ps1 Complete-RALaReportParts): it was not
       checked, no row is known to be missing -- never worded as missing rows. #>
    param([AllowEmptyString()][AllowNull()][string]$Text)
    ([string]$Text -match '(?i)could not be shown to be whole: the source(?: did not count it|''s count came back without a number)')
}

function Get-SIReportCauseStep {
    <# PURE. The step of the report the text is about, in plain words. #>
    param([AllowEmptyString()][AllowNull()][string]$State, [AllowEmptyString()][AllowNull()][string]$Text, [AllowEmptyString()][AllowNull()][string]$CauseClass,
          [AllowEmptyString()][AllowNull()][string]$MissingName = '')
    $t = [string]$Text
    if ($CauseClass -eq 'settings-unreachable') { return 'reading its settings' }
    if (Test-SIReportNotCounted $t) { return 'checking its rows against the source' }
    # 3.1.88: out of memory is too-large + MissingName 'memory'
    if ($CauseClass -eq 'too-large' -and $MissingName -eq [string](Get-SIUplinkCausesState).MemoryMissingName) { return 'holding its rows in memory' }
    if ($t -match '(?i)^\s*its query could not be sent') { return 'sending its query to Microsoft Defender' }
    if ($t -match '(?i)lookup (this report needs|it needs) could not be read|^\s*it was not run: a lookup') { return 'reading a lookup it needs' }
    if ($t -match '(?i)^\s*it was not run|it is not in this run|not in this worker''s template') { return 'starting the report' }
    if ($t -match '(?i)could not collect it from its worker') { return 'collecting it from its worker' }
    if ($t -match '(?i)^\s*its result could not be read') { return 'reading its result' }
    if ($t -match '(?i)neither stored nor accounted for|\bstored \d+') { return 'storing its rows' }
    if ($t -match '(?i)quer(y|ies) slice\(s\)|slice\(s\) of the report could not be read|bucket\(s\) could not be read') { return 'reading the parts of its query' }
    if ($t -match '(?i)the source holds \d+ row\(s\)|more than the source''s count|count the report''s rows') { return 'checking its rows against the source' }
    if ($CauseClass -in @('count-less', 'count-more')) { return 'checking its rows against the source' }
    if ($t -match '(?i)^\s*its query failed') { return 'running its query' }
    if ("$State" -eq 'NotApplicable' -or $CauseClass -in @('no-data-source', 'missing-licence')) { return 'checking its data source' }
    # #1462: the catch-all (unclassified, was query-defect) keeps the step it always had
    if ($CauseClass -in @('platform-timeout', 'too-large', 'query-defect', 'unclassified', 'missing-column', 'permission')) { return 'running its query' }
    'running the report'
}

function Get-SIReportCauseWhy {
    <# PURE. Why, in plain words, from the cause and the engine's own text (its numbers kept). Never '' -- a text no rule
       reads says that the cause was not recognised. #>
    param([AllowEmptyString()][AllowNull()][string]$State, [AllowEmptyString()][AllowNull()][string]$Text, $Cause, $Retries)
    $t = [string]$Text
    $cc = if ($Cause) { [string]$Cause.CauseClass } else { '' }
    $mn = if ($Cause) { [string]$Cause.MissingName } else { '' }
    $rv = @{ '429' = 0L; '502' = 0L; '504' = 0L }
    if ($Retries) { foreach ($k in @('429', '502', '504')) { $x = $null; if ($Retries -is [System.Collections.IDictionary]) { if ($Retries.Contains($k)) { $x = $Retries[$k] } } elseif ($Retries.PSObject.Properties[$k]) { $x = $Retries.$k }; $n = ConvertTo-SIUplinkNumber $x; if ($null -ne $n) { $rv[$k] = $n } } }
    $times = { param($n) if ([long]$n -eq 1) { 'once' } else { '{0} times' -f $n } }
    # ---- too large: the lookup that has to travel whole, against what one Defender query carries ----------------------------
    if ($t -match '(?i)the lookups? (?<names>.+?) (is|are) needed whole in every part of the query') {
        $first = [regex]::Match($Matches['names'], '(?<n>[A-Za-z_][A-Za-z0-9_]*) \((?<r>[\d,\.]+) rows, (?<s>[\d\.]+ (MB|KB|bytes))\)')
        $cap = [regex]::Match($t, '(?i)can carry \((?<c>[\d\.]+ (MB|KB|bytes))\)')
        $qs = [regex]::Match($t, '(?i)that is (?<q>[\d\.]+ (MB|KB|bytes)) in every part')
        $s = if ($first.Success) { 'the lookup {0} is {1}' -f $first.Groups['n'].Value, $first.Groups['s'].Value } else { 'a lookup has to travel whole in every part of the query' }
        if ($qs.Success) { $s += (' (the query {0} in every part)' -f $qs.Groups['q'].Value) }
        if ($cap.Success) { $s += (', over the {0} one Microsoft Defender query can carry -- more parts cannot make it fit' -f $cap.Groups['c'].Value) }
        else { $s += ', more than one Microsoft Defender query can carry' }
        return $s
    }
    if ($t -match '(?i)lookup (this report needs|it needs) could not be read') {
        $why = [regex]::Match($t, '(?i)could not be read(?: from Log Analytics)?\s*(\([^)]*\))?\s*--\s*(?<w>[^|]{1,160})')
        if ($why.Success) { $w = ConvertTo-SIUplinkDetail ($why.Groups['w'].Value.Trim().TrimEnd('.')); if ($w) { return ('a lookup it needs could not be read -- {0}' -f $w) } }
        return 'a lookup it needs could not be read'
    }
    if (Test-SIReportNotCounted $t) { return 'it was read in parts, and the source could not count the report, so it could not be checked -- no row is known to be missing' }
    # ---- the count against the source / storage (the reasons Risk Analysis keeps in sidata.RaReportStatus) ----------------
    $m = [regex]::Match($t, '(?i)the source holds (?<e>\d+) row\(s\)[^|]*?retrieved (?<r>\d+)')
    # 3.1.121: as many rows, but not equal to the whole answer (RA-LaPartedRead.ps1 Complete-RALaReportParts) -- the numbers alone would say nothing
    if ($m.Success -and $t -match '(?i)but they are not the same rows') { return ('the run retrieved {0} rows, as many as the source holds, but not the same rows' -f $m.Groups['r'].Value) }
    if ($m.Success -and $t -match '(?i)of the source''s have a tier') { return ('the run retrieved {0} rows, as many as the source holds, but not with the same tiers' -f $m.Groups['r'].Value) }
    if ($m.Success -and $t -match '(?i)but the source''s count \d+ issue') { return ('the run retrieved {0} rows, as many as the source holds, but not with the same number of issues' -f $m.Groups['r'].Value) }
    if ($m.Success) { return ('the source holds {0} rows, the run retrieved {1}' -f $m.Groups['e'].Value, $m.Groups['r'].Value) }
    $m = [regex]::Match($t, '(?i)retrieved (?<r>\d+) row\(s\), more than the source''s count of (?<e>\d+)')
    if ($m.Success) { return ('the run retrieved {0} rows, more than the source''s count of {1} -- nothing is missing' -f $m.Groups['r'].Value, $m.Groups['e'].Value) }
    $m = [regex]::Match($t, '(?i)retrieved (?<r>\d+) row\(s\) and stored (?<s>\d+): (?<l>\d+) row\(s\)')
    if ($m.Success) { return ('{0} rows were retrieved and {1} stored -- {2} are neither stored nor accounted for' -f $m.Groups['r'].Value, $m.Groups['s'].Value, $m.Groups['l'].Value) }
    $m = [regex]::Match($t, '(?i)(?<n>\d+) query slice\(s\) of the report could not be read')
    if ($m.Success) { return ('{0} part(s) of its query could not be read -- their rows are unknown, not resolved' -f $m.Groups['n'].Value) }
    if ($t -match '(?i)far fewer findings') { return 'it returned far fewer findings than its last run' }
    if ($t -match '(?i)could not collect it from its worker') { return 'its worker did not hand its result back' }
    if ($t -match '(?i)it is not in this run|not in this worker''s template') { return 'it is not in this run' }
    switch ($cc) {
        'settings-unreachable' { return 'the settings database could not be reached' }
        'permission'           { return 'the run''s identity was refused access -- a permission is missing' }
        'missing-licence'      {
            if ($mn -like 'devicetvm*') { return ('the tenant has no Defender vulnerability management (the table {0} is not there)' -f $mn) }
            return 'a licence this report needs is not in the tenant'
        }
        'no-data-source'       {
            if ($mn -eq 'defender-xdr') { return 'advanced hunting (Microsoft Defender XDR) is not set up in this tenant' }
            if ($mn) { return ('the data source {0} is not in this tenant' -f $mn) }
            return 'the data source it reads is not in this tenant'
        }
        'missing-column'       { if ($mn) { return ('the column {0} is not there -- its source is not set up at this install' -f $mn) }; return 'a column it reads is not there' }
        'platform-timeout'     {
            $parts = @()
            if ($rv['504'] -gt 0) { $parts += ('Microsoft Defender timed out {0}' -f (& $times $rv['504'])) }
            if ($rv['429'] -gt 0) { $parts += ('it was throttled {0}' -f (& $times $rv['429'])) }
            if ($rv['502'] -gt 0) { $parts += ('the gateway refused it {0}' -f (& $times $rv['502'])) }
            if ($parts.Count) { return ($parts -join ', ') }
            return 'the platform did not answer in time'
        }
        'too-large'            {
            if ($mn -eq [string](Get-SIUplinkCausesState).MemoryMissingName) { return 'Risk Analysis ran out of memory' }
            if ($mn -eq 'query-body') { return 'the query is larger than Microsoft Defender accepts' }
            if ($rv['502'] -gt 0) { return ('the answer was too large for one Microsoft Defender query (refused {0})' -f (& $times $rv['502'])) }
            return 'the answer was too large for one query'
        }
        'query-defect'         {
            $at = [regex]::Match($t, "(?i)could not be parsed at '(?<tok>[^']{1,40})' on line \[(?<l>\d+),\s*(?<c>\d+)\]")
            if ($at.Success) { return ('the query has a syntax error at ''{0}'' (line {1}, position {2})' -f $at.Groups['tok'].Value, $at.Groups['l'].Value, $at.Groups['c'].Value) }
            if ($mn -eq 'syn0002' -or $t -match '(?i)\bSYN0002\b|syntax error') { return 'the query has a syntax error' }
            if ($Cause -and $Cause.PSObject.Properties['Known'] -and -not $Cause.Known) { return 'the cause was not recognised -- the log of the run has the error' }
            return 'the query failed'
        }
    }
    if ($cc -eq 'count-less' -and $mn -eq 'same-count') { return 'it has as many rows as the source, but not the same ones' }
    if ($cc -eq 'count-less') { return 'fewer rows were stored than the source holds' }
    if ($cc -eq 'count-more') { return 'more rows than the source counts -- nothing is missing' }
    if ("$State" -eq 'NotApplicable') { return 'it does not apply at this install' }
    'the cause was not recognised -- the log of the run has the error'
}

function Get-SIReportCauseSentence {
    <#
        PURE. "<report>, <step>: <why>." -- one short sentence a person can act on, from a report fact (Report, State, Why,
        Retries). -Cause: Get-SIReportCause's answer when the caller has it. At most 300 characters. Never throws ('' only for
        a fact with no report).
    #>
    param([AllowNull()]$Fact, $Cause)
    try {
        if ($null -eq $Fact) { return '' }
        $get = { param($n) if ($Fact -is [System.Collections.IDictionary]) { if ($Fact.Contains($n)) { $Fact[$n] } else { $null } } elseif ($Fact.PSObject.Properties[$n]) { $Fact.$n } else { $null } }
        # the report's uplink id (the one Reports[] already carries) -- never its display name (#641: no report name leaves
        # the install)
        $rep = ConvertTo-SIUplinkId ([string](& $get 'Report'))
        if (-not $rep) { return '' }
        $state = [string](& $get 'State'); $text = [string](& $get 'Why')
        # the reason Risk Analysis kept starts "not complete: <reason>" -- the reason is what explains it
        $plain = ($text -replace '(?i)^\s*not complete:\s*', '')
        if ($null -eq $Cause) { try { $Cause = Get-SIReportCause -State $state -Text $text } catch { $Cause = $null } }
        $cc = if ($Cause) { [string]$Cause.CauseClass } else { '' }
        $step = Get-SIReportCauseStep -State $state -Text $plain -CauseClass $cc -MissingName $(if ($Cause) { [string]$Cause.MissingName } else { '' })
        $why = Get-SIReportCauseWhy -State $state -Text $plain -Cause $Cause -Retries (& $get 'Retries')
        $s = ('{0}, {1}: {2}.' -f $rep, $step, $why) -replace '\.\.$', '.'
        if ($s.Length -gt 300) { $s = $s.Substring(0, 297).TrimEnd() + '...' }
        # built from SecurityInsight's own words, the report's numbers and names -- still never sent when it looks like a secret
        if (Test-SIUplinkLooksSecret $s) { return '' }
        return $s
    } catch { return '' }
}

function Join-SIUplinkCauseDetail {
    <# PURE. An item's Detail: the plain sentence, then " | " and the engine's own first error line (already scrubbed), at
       most 500 characters; $null when there is neither.
       3.1.121: an apostrophe INSIDE a word (the report's) is left out. Invardia takes a text between two apostrophes as a value
       and leaves it out of a fix request's signature; a single one therefore hid the whole rest of the text, so two different
       faults of a report became one request. A quoted name ('of') keeps its marks. #>
    param([AllowNull()][AllowEmptyString()][string]$Sentence, [AllowNull()][AllowEmptyString()][string]$Raw)
    $s = "$Sentence".Trim(); $r = "$Raw".Trim()
    $d = if ($s -and $r) { '{0} | {1}' -f $s, $r } elseif ($s) { $s } elseif ($r) { $r } else { '' }
    if (-not $d) { return $null }
    $d = [regex]::Replace($d, "(?<=[A-Za-z0-9])'(?=[A-Za-z])", '')
    if ($d.Length -gt (Get-SIUplinkCausesState).DetailMax) { $d = $d.Substring(0, (Get-SIUplinkCausesState).DetailMax) }
    $d
}

function Get-SIUplinkReportNotes {
    <#
        PURE. The reports of a run that are COMPLETE but returned more rows than the source counted -- information, never a
        failure (ConvertTo-SIUplinkReports leaves them out). Each @{ Report; Rows; SourceCount; Note }. Never throws.
    #>
    param([AllowNull()][object[]]$Facts)
    try {
        foreach ($f in @($Facts | Where-Object { $_ })) {
            $get = { param($n) if ($f -is [System.Collections.IDictionary]) { if ($f.Contains($n)) { $f[$n] } else { $null } } elseif ($f.PSObject.Properties[$n]) { $f.$n } else { $null } }
            $st = [string](& $get 'State'); if ($st -ne 'Complete') { continue }
            $c = $null; try { $c = Get-SIReportCause -State $st -Text ([string](& $get 'Why')) } catch { $c = $null }
            if (-not $c -or [string]$c.CauseClass -ne 'count-more') { continue }
            [pscustomobject][ordered]@{ Report = [string](& $get 'Report'); Rows = (ConvertTo-SIUplinkNumber (& $get 'Rows')); SourceCount = (ConvertTo-SIUplinkNumber (& $get 'SourceCount'))
                                        Note = 'complete -- more rows than the source counted, nothing is missing (no action)' }
        }
    } catch { }
}

function Get-SIHoldCauseSentence {
    <# PURE. #902: a report held ON PURPOSE in plain words -- "<report>, held at its last complete result for <n> run(s) in a
       row: <why>." At most 300 characters; '' when it would look like a secret or the fact has no report. #>
    param([AllowNull()]$Fact)
    try {
        $rid = ConvertTo-SIUplinkId ([string](Get-SIUplinkFactValue $Fact 'Report'))
        if (-not $rid) { return '' }
        $n = ConvertTo-SIUplinkNumber (Get-SIUplinkFactValue $Fact 'HeldRuns'); if ($null -eq $n -or $n -lt 1) { $n = 1L }
        $why = (([string](Get-SIUplinkFactValue $Fact 'Why')) -replace '(?i)^\s*not complete:\s*', '').Trim().TrimEnd('.')
        $s = ('{0}, held at its last complete result for {1} run(s) in a row: {2}.' -f $rid, $n, $why)
        if ($s.Length -gt 300) { $s = $s.Substring(0, 297).TrimEnd() + '...' }
        if (Test-SIUplinkLooksSecret $s) { return '' }
        $s
    } catch { '' }
}

function Select-SIReportCauseFirst {
    <# PURE. The FIRST CAUSE of a run -- ONE source of truth (review B S1): the FIRST item of the run's own Reports[]
       (ConvertTo-SIUplinkReports: most severe first, the unclassified fallback, the report id as the tie-break), when that
       report FAILED or is NOT COMPLETE. @{ F (its fact); C (its cause, Get-SIReportCause, may be $null); H ($true for an
       escalated hold); Item (the Reports[] item: Code, Report) }, $null when there is none. -HoldFields as the record is
       built (an information hold never comes first: it sorts after every failure). The headline (Get-SIReportCauseHeadline)
       and its code (Get-SIReportCauseHeadCode, #1664) read it, so they always name the item Reports[0] carries. #>
    param([AllowNull()][object[]]$Facts, [switch]$HoldFields)
    $items = @(ConvertTo-SIUplinkReports -Facts $Facts -Version '' -HoldFields:$HoldFields)
    if (-not $items.Count) { return $null }
    $first = $items[0]
    # the fact ConvertTo-SIUplinkReports USED for that item: the first one with the report's id that it did not pass over (an
    # information hold without -HoldFields, or a complete report with more rows than counted, never makes an item)
    foreach ($f in @($Facts | Where-Object { $_ })) {
        $rid = ConvertTo-SIUplinkId ([string]$(if ($f -is [System.Collections.IDictionary]) { $f['Report'] } else { $f.Report }))
        if ($rid -ne [string]$first.Report) { continue }
        $st = [string]$(if ($f -is [System.Collections.IDictionary]) { $f['State'] } else { $f.State })
        $wt = [string]$(if ($f -is [System.Collections.IDictionary]) { $f['Why'] } else { $f.Why })
        $hold = Test-SIUplinkFactHeld -Fact $f
        if ($hold -eq 'info' -and -not $HoldFields) { continue }
        $c = $null; if (-not $hold) { try { $c = Get-SIReportCause -State $st -Text $wt } catch { $c = $null } }
        if (-not $hold -and $st -eq 'Complete' -and $c -and [string]$c.CauseClass -eq 'count-more') { continue }
        # that item is the first cause only when its report failed or is not complete (an information hold never is)
        if ($st -notin @('Failed', 'NotComplete') -or $hold -eq 'info') { return $null }
        return @{ F = $f; C = $c; H = ($hold -eq 'escalated'); Item = $first }
    }
    $null
}

function Get-SIReportCauseHeadline {
    <# PURE. The sentence of the run's first cause (Select-SIReportCauseFirst: the report Reports[0] carries, when it failed or
       is not complete), for the run record's message. '' when there is none. #>
    param([AllowNull()][object[]]$Facts, [switch]$HoldFields)
    try {
        $best = Select-SIReportCauseFirst -Facts $Facts -HoldFields:$HoldFields
        if ($null -eq $best) { return '' }
        if ($best.H) { return (Get-SIHoldCauseSentence -Fact $best.F) }
        Get-SIReportCauseSentence -Fact $best.F -Cause $best.C
    } catch { '' }
}

function Get-SIReportCauseHeadCode {
    <# PURE (#1664, framework 8.16 "every product warning needs a stable code"). The code of the run's first cause: EXACTLY the
       Code of the run's Reports[0] item (Select-SIReportCauseFirst) -- '' when there is no first cause. Never throws. #>
    param([AllowNull()][object[]]$Facts, [switch]$HoldFields)
    try {
        $best = Select-SIReportCauseFirst -Facts $Facts -HoldFields:$HoldFields
        if ($null -eq $best) { return '' }
        [string]$best.Item.Code
    } catch { '' }
}
function Get-SIReportStatusReasonsSql {
    <# The reasons Risk Analysis kept for the reports of ONE collection and grain that are NOT COMPLETE (sidata.RaReportStatus). #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.RaReportStatus') IS NULL BEGIN SELECT CAST(NULL AS NVARCHAR(256)) AS ReportName, CAST(NULL AS NVARCHAR(2000)) AS Reason WHERE 1 = 0; RETURN; END
DECLARE @t datetime2(3) = CONVERT(datetime2(3), @CollectionTime, 126);
SELECT ReportName, Reason FROM sidata.RaReportStatus WHERE CollectionTime = @t AND Grain = @Grain AND State = N'NotComplete' AND NULLIF(Reason, N'') IS NOT NULL;
'@
}

function Add-SIReportCauseStoredReasons {
    <#
        PURE. The run's report facts, completed with the NotComplete reasons kept in sidata.RaReportStatus (-Stored: rows of
        ReportName + Reason): a fact without a reason takes the stored one; a report the database holds as NOT COMPLETE that
        has no fact in this process (a queue worker's report) is added as NotComplete with its reason. Never throws.
    #>
    param([AllowNull()][object[]]$Facts, [AllowNull()][object[]]$Stored)
    $out = New-Object System.Collections.Generic.List[object]
    try {
        $byName = @{}
        foreach ($r in @($Stored | Where-Object { $_ })) {
            $n = [string]$(if ($r -is [System.Collections.IDictionary]) { $r['ReportName'] } else { $r.ReportName }); $w = [string]$(if ($r -is [System.Collections.IDictionary]) { $r['Reason'] } else { $r.Reason })
            if ($n -and $w -and -not $byName.ContainsKey($n)) { $byName[$n] = $w }
        }
        $seen = @{}
        foreach ($f in @($Facts | Where-Object { $_ })) {
            $n = [string]$f.Report; $seen[$n] = $true
            if (-not "$($f.Why)".Trim() -and $byName.ContainsKey($n)) { $f.Why = $byName[$n]; if (-not "$($f.State)".Trim()) { $f.State = 'NotComplete' } }
            $out.Add($f)
        }
        foreach ($n in @($byName.Keys | Sort-Object)) {
            if ($seen.ContainsKey($n)) { continue }
            $out.Add([pscustomobject]@{ Report = $n; State = 'NotComplete'; Why = $byName[$n]; StartedUtc = $null; RunMs = $null; Rows = $null; SourceCount = $null; Buckets = $null
                                        QueryHash = ''; Retries = $null; LastGoodRows = $null; LastGoodRunMs = $null; LastGoodQueryHash = '' })
        }
    } catch { return @($Facts) }
    $out.ToArray()
}

function Add-SIReportRetryAnswer {
    <# Counts one platform answer (429 / 502 / 504) for the report that is running ($global:SI_UplinkCurrentReport) --
       Risk Analysis' hunting call reports each failed attempt here. Never throws. #>
    param([AllowNull()][AllowEmptyString()][string]$Message, [string]$Report = [string]$global:SI_UplinkCurrentReport)
    try {
        if (-not "$Report".Trim() -or -not "$Message".Trim()) { return }
        $k = if ($Message -match '(?i)\b429\b|Too ?Many ?Requests|throttl') { '429' } elseif ($Message -match '(?i)\b502\b|Bad Gateway') { '502' } elseif ($Message -match '(?i)\b504\b|Gateway Time-?out|TaskCanceledException|A task was canceled|timed? ?out') { '504' } else { '' }
        if (-not $k) { return }
        if ($null -eq $global:SI_UplinkRetryAnswers -or $global:SI_UplinkRetryAnswers -isnot [hashtable]) { $global:SI_UplinkRetryAnswers = @{} }
        if (-not $global:SI_UplinkRetryAnswers.ContainsKey($Report)) { $global:SI_UplinkRetryAnswers[$Report] = @{ '429' = 0L; '502' = 0L; '504' = 0L } }
        $global:SI_UplinkRetryAnswers[$Report][$k] = [long]$global:SI_UplinkRetryAnswers[$Report][$k] + 1
    } catch { }
}

function Get-SIUplinkRegion {
    <# The install's Azure region: SI_Location (the setting), else the job's SI_LOCATION. '' = not known. #>
    param([scriptblock]$GetEnv)
    if (-not $GetEnv) { $GetEnv = { param($n) [Environment]::GetEnvironmentVariable($n) } }
    foreach ($v in @([string]$global:SI_Location, [string](& $GetEnv 'SI_LOCATION'))) { if ("$v".Trim()) { return (ConvertTo-SIUplinkId $v) } }
    ''
}

function Limit-SIUplinkRecordSize {
    <#
        The uplink's body limit is 16 KB. A record whose Reports make it larger is cut down -- never refused, never dropped:
        the Details are shortened to 200 characters, then left out, then the least severe items are left out (the list is
        already most severe first). Works on the record in place and returns it. Never throws.
    #>
    param([Parameter(Mandatory)]$Record, [int]$MaxBytes = 15000)
    try {
        if (-not $Record.PSObject.Properties['Reports']) { return $Record }
        $size = { [System.Text.Encoding]::UTF8.GetByteCount(($Record | ConvertTo-Json -Depth 8 -Compress)) }
        if ((& $size) -le $MaxBytes) { return $Record }
        foreach ($i in @($Record.Reports)) { if ($i.PSObject.Properties['Detail'] -and "$($i.Detail)".Length -gt 200) { $i.Detail = "$($i.Detail)".Substring(0, 200) } }
        if ((& $size) -le $MaxBytes) { return $Record }
        foreach ($i in @($Record.Reports)) { if ($i.PSObject.Properties['Detail']) { $i.PSObject.Properties.Remove('Detail') } }
        $list = New-Object System.Collections.Generic.List[object]; foreach ($i in @($Record.Reports)) { $list.Add($i) }
        while ($list.Count -gt 0 -and (& $size) -gt $MaxBytes) { $list.RemoveAt($list.Count - 1); $Record.Reports = @($list.ToArray()) }
        if ($list.Count -eq 0) { $Record.PSObject.Properties.Remove('Reports') }
    } catch { try { $Record.PSObject.Properties.Remove('Reports') } catch { } }
    $Record
}

# =====================================================================================================================
#  The capability probe (heartbeat): Capabilities, CiColumns, Licences
# =====================================================================================================================
function Get-SICapabilityProbeLaQuery {
    <# The ONE Log Analytics query of the probe: the CI table's columns, and whether Sentinel has incidents or alerts. #>
    @'
union isfuzzy=true
 (SI_CI_CL | getschema | project Kind = "col", Name = tolower(ColumnName)),
 (SecurityIncident | where TimeGenerated > ago(90d) | take 1 | project Kind = "sentinel", Name = ""),
 (SecurityAlert | where TimeGenerated > ago(90d) | take 1 | project Kind = "sentinel", Name = ""),
 (print Kind = "ok", Name = "")
| distinct Kind, Name
'@
}

function Get-SICapabilityProbeLaMayBeMissing {
    <# The tables of the probe's Log Analytics query a workspace may not have (2026-10-23: in a workspace without Sentinel
       the whole answer was refused as cut, so the status report left out the Sentinel, CMDB and CI-column details). #>
    @('SecurityIncident', 'SecurityAlert')
}

function Get-SICapabilityProbeHuntingQuery {
    <# The ONE advanced hunting query of the probe: Defender XDR, Defender vulnerability management, Defender for Identity,
       and whether SecurityInsight's own table is visible there (Sentinel data lake mirroring). #>
    @'
union isfuzzy=true
 (DeviceInfo | take 1 | project T = "xdr"),
 (DeviceTvmSoftwareVulnerabilities | take 1 | project T = "tvm"),
 (IdentityDirectoryEvents | take 1 | project T = "mdi"),
 (SI_CI_CL | take 1 | project T = "lake")
| distinct T
'@
}

function ConvertFrom-SICapabilityProbe {
    <#
        PURE. The probe's answers as the heartbeat's three fields. -LaRows (the LA query's rows, $null = not read), -HuntRows
        (the hunting query's rows, $null = not read), -HuntNotProvisioned (no Defender XDR at all), -Skus (Graph
        subscribedSkus .value, $null = not read). A key whose answer was not read is LEFT OUT.
        Returns @{ Capabilities (ordered); CiColumns (ids); Licences (ids) }.
    #>
    param([AllowNull()][object[]]$LaRows, [AllowNull()][object[]]$HuntRows, [switch]$HuntNotProvisioned, [AllowNull()][object[]]$Skus, [switch]$SkusRead)
    $cap = [ordered]@{}
    $ci = New-Object System.Collections.Generic.List[string]
    $lic = New-Object System.Collections.Generic.List[string]
    if ($null -ne $LaRows) {
        $okRow = @($LaRows | Where-Object { $_ -and [string]$_.Kind -eq 'ok' }).Count -gt 0
        if ($okRow) {
            $cols = @($LaRows | Where-Object { $_ -and [string]$_.Kind -eq 'col' } | ForEach-Object { ([string]$_.Name).ToLowerInvariant() })
            if ($cols.Count) {
                $opt = @($cols | Where-Object { $_ -match (Get-SIUplinkCausesState).OptionalCiColumnPattern } | Sort-Object -Unique)
                foreach ($c in ($opt | Select-Object -First (Get-SIUplinkCausesState).MaxCiColumns)) { $id = ConvertTo-SIUplinkId $c; if ($id) { $ci.Add($id) } }
                $cap['cmdb'] = [bool](@($opt | Where-Object { $_ -like 'si_cmdb_*' }).Count -gt 0)
            }
            $cap['sentinel'] = [bool](@($LaRows | Where-Object { $_ -and [string]$_.Kind -eq 'sentinel' }).Count -gt 0)
        }
    }
    if ($HuntNotProvisioned) { $cap['defenderXdr'] = $false; $cap['defenderVulnMgmt'] = $false; $cap['mdi'] = $false }
    elseif ($null -ne $HuntRows) {
        $ts = @($HuntRows | Where-Object { $_ } | ForEach-Object { [string]$_.T })
        $cap['defenderXdr'] = [bool]($ts -contains 'xdr'); $cap['defenderVulnMgmt'] = [bool]($ts -contains 'tvm'); $cap['mdi'] = [bool]($ts -contains 'mdi')
        $cap['dataLake'] = [bool]($ts -contains 'lake')
    }
    if ($SkusRead -and $null -ne $Skus) {
        $plans = @{}
        foreach ($s in @($Skus)) {
            if ($null -eq $s) { continue }
            $status = [string]$s.capabilityStatus
            if ($status -and $status -notin @('Enabled', 'Warning')) { continue }
            $id = ConvertTo-SIUplinkId ([string]$s.skuPartNumber)
            if ($id -and -not $lic.Contains($id) -and $lic.Count -lt (Get-SIUplinkCausesState).MaxLicences) { $lic.Add($id) }
            foreach ($p in @($s.servicePlans)) { if ($p -and [string]$p.servicePlanName) { $plans[[string]$p.servicePlanName] = $true } }
        }
        foreach ($pn in @((Get-SIUplinkCausesState).PlanCapabilities.Keys)) {
            $k = (Get-SIUplinkCausesState).PlanCapabilities[$pn]
            if ($k -eq 'defenderVulnMgmt') { continue }   # measured from the data itself (DeviceTvm*), the licence only adds to it
            $cap[$k] = [bool]($plans.ContainsKey($pn) -or ($cap.Contains($k) -and $cap[$k]))
        }
    }
    # the closed keys only, in the agreed order
    $closed = [ordered]@{}; foreach ($k in (Get-SIUplinkCausesState).CapabilityKeys) { if ($cap.Contains($k)) { $closed[$k] = [bool]$cap[$k] } }
    [pscustomobject]@{ Capabilities = $closed; CiColumns = @($ci.ToArray()); Licences = @($lic.ToArray()) }
}

function Get-SICapabilityProbe {
    <#
        THE PROBE, once per process ($global:SI_CapabilityProbe): one Log Analytics query, one advanced hunting query and --
        only when the run's identity may read them -- Graph subscribedSkus. -RunQuery { param($Kql) rows }, -RunHunting
        { param($Kql) rows }, -GraphGet { param($Uri) response } are the seams (defaults: SI-TelemetryCounts.ps1's readers and
        SI-GraphRest.ps1). A test session never reads anything without a seam. Licences that cannot be read (no permission,
        no Graph sign-in) are left out and said in ONE Write-Diag line; no permission is ever added for them. Never throws.
    #>
    param([scriptblock]$RunQuery, [scriptblock]$RunHunting, [scriptblock]$GraphGet, [switch]$Refresh)
    if (-not $Refresh -and -not ($RunQuery -or $RunHunting -or $GraphGet) -and $null -ne $global:SI_CapabilityProbe) { return $global:SI_CapabilityProbe }
    $test = [bool](Get-Module -Name Pester)
    $la = $null; $hunt = $null; $notProv = $false; $skus = $null; $skusRead = $false
    try {
        if (-not $RunQuery -and -not $test -and (Get-Command -Name Invoke-SITelemetryLaQuery -ErrorAction SilentlyContinue)) { $RunQuery = { param($Kql) Invoke-SITelemetryLaQuery -Query $Kql -MayBeMissing @(Get-SICapabilityProbeLaMayBeMissing) } }
        if ($RunQuery) { try { $la = & $RunQuery (Get-SICapabilityProbeLaQuery); if ($null -ne $la) { $la = @($la) } } catch { $la = $null; Write-SIUplinkDiag ("capability probe: the workspace could not be read ({0})" -f $_.Exception.Message) } }
    } catch { $la = $null }
    try {
        if (-not $RunHunting -and -not $test -and (Get-Command -Name Invoke-SITelemetryHuntingQuery -ErrorAction SilentlyContinue)) { $RunHunting = { param($Kql) Invoke-SITelemetryHuntingQuery -Query $Kql } }
        if ($RunHunting) {
            try { $hunt = @(& $RunHunting (Get-SICapabilityProbeHuntingQuery)) }
            catch {
                $hunt = $null
                if ("$($_.Exception.Message)" -match 'Account is not provisioned') { $notProv = $true }
                else { Write-SIUplinkDiag ("capability probe: advanced hunting could not be read ({0})" -f $_.Exception.Message) }
            }
        }
    } catch { $hunt = $null }
    try {
        if (-not $GraphGet -and -not $test -and (Get-Command -Name Get-SIGraphToken -ErrorAction SilentlyContinue) -and (Get-Command -Name Invoke-SIGraphRest -ErrorAction SilentlyContinue)) {
            $GraphGet = { param($Uri) $tok = Get-SIGraphToken -Resource Graph; Invoke-SIGraphRest -Uri $Uri -Token $tok -TimeoutSec 30 -MaxAttempts 1 }
        }
        if ($GraphGet) {
            # Directory.Read.All (config\permissions.locked.json, collection identity) covers GET /subscribedSkus; an identity
            # that was not granted it answers 403 -- then there are no Licences, said once, and nothing is granted
            try { $resp = & $GraphGet '/subscribedSkus?$select=skuPartNumber,capabilityStatus,servicePlans'; $skus = @(if ($resp -and $resp.PSObject.Properties['value']) { $resp.value } else { $resp }); $skusRead = $true }
            catch { $skus = $null; Write-SIUplinkDiag ("capability probe: no Licences in the status report -- the tenant's licences (Graph subscribedSkus) could not be read with this identity ({0}); it needs Directory.Read.All, which SecurityInsight's permission list already names -- nothing is granted here" -f $_.Exception.Message) }
        } else { Write-SIUplinkDiag 'capability probe: no Licences in the status report -- no Microsoft Graph sign-in is loaded in this job' }
    } catch { $skus = $null; $skusRead = $false }
    $p = $null
    try { $p = ConvertFrom-SICapabilityProbe -LaRows $la -HuntRows $hunt -HuntNotProvisioned:$notProv -Skus $skus -SkusRead:$skusRead } catch { $p = [pscustomobject]@{ Capabilities = [ordered]@{}; CiColumns = @(); Licences = @() } }
    if (-not ($PSBoundParameters.ContainsKey('RunQuery') -or $PSBoundParameters.ContainsKey('RunHunting') -or $PSBoundParameters.ContainsKey('GraphGet'))) { $global:SI_CapabilityProbe = $p }
    $p
}

# =====================================================================================================================
#  Customer mails: the reference codes of a failure, each linked to its page
# =====================================================================================================================
function Get-SIUplinkMailCodes {
    <# PURE. The distinct codes of a run's report facts (ConvertTo-SIUplinkReports' mapping), in its order, at most 20. #>
    param([AllowNull()][object[]]$Facts)
    try { @(@(ConvertTo-SIUplinkReports -Facts $Facts) | ForEach-Object { [string]$_.Code } | Select-Object -Unique) } catch { @() }
}

function ConvertTo-SIErrorCodeMailHtml {
    <# PURE. One paragraph for a failure mail: 'Reference: <code> (linked to its page), ...' -- '' when there is none. #>
    param([AllowNull()][string[]]$Codes)
    $links = @(@($Codes) | Where-Object { Get-SIErrorCodeUrl $_ } | Select-Object -Unique | ForEach-Object {
        $u = Get-SIErrorCodeUrl $_
        '<a href="{0}" style="color:#0969da;">{1}</a>' -f [System.Net.WebUtility]::HtmlEncode($u), [System.Net.WebUtility]::HtmlEncode(([string]$_).ToLowerInvariant())
    })
    if (-not $links.Count) { return '' }
    '<p style="margin:0 0 10px 0;">Reference: {0} &mdash; each code''s page says what it means and what to do.</p>' -f ($links -join ', ')
}
