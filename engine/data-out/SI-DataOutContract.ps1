#Requires -Version 5.1
<#
    SecurityInsight -- THE DATA-OUT CONTRACT (#914, owner 2026-10-27: "performance is not critical, but data trust is
    critical"). ONE contract for every data-out target: the ServiceNow push (the data-out connector, the only one), the
    hand-off database and the two SQL connectors. docs/DESIGN.md "One trusted contract for every data-out target".

      * every run sends the FULL current scoped state of an output, every row with u_action (new / update / close /
        reopen / held / out_of_scope), u_row_hash and u_si_batch_id;
      * ONE stable key per record (the CI key; the CI key + the finding for a vulnerable item);
      * the output scope applied when sending (#274: the 'cmdb-servicenow' asset scope for the CIs, the 'vuln-servicenow'
        finding scope for the vulnerable items) -- a record that leaves the scope gets one out_of_scope row, a vulnerable
        item never closes as fixed by a scope (#217 rule 4);
      * one set of state and close-reason values (the value maps servicenow_ci_state, open_closed, servicenow_close_reason);
      * the clear marker u_si_cleared, re-keying (u_si_replaces), the order rule (a vulnerable item's CI is delivered first),
        the contract version, the resync and the test batch.

    PURE except Read-* / Write-* (they go through the seams they are given). PowerShell 7; parses on 5.1. No modules.
    NO Set-StrictMode here -- it leaks into the caller's scope.
#>

# =====================================================================================================================
#  THE CONTRACT'S VERSION. Rule: ADD ONLY. Renaming or removing a column, or changing what a value means, needs a new
#  version (and the old one is kept for the targets that read it).
# =====================================================================================================================
# the tag text a ServiceNow column gets (ConvertTo-SITagListText) -- the condition helpers, loaded once
if (-not (Get-Command -Name ConvertTo-SITagListText -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'data-model', 'SI-Conditions.ps1')) }
$script:SIDataOutContractVersion = '1'
$script:SIDataOutContractActions = @('new', 'update', 'close', 'reopen', 'held', 'out_of_scope')
$script:SIDataOutContractModes = @('live', 'resync', 'test')
# the classes a record can be in (what SecurityInsight says the target has after a row is imported)
$script:SIDataOutContractClasses = @('none', 'live', 'closed', 'out_of_scope', 'gone')
# the hash a row's state gets when its batch did not complete (#912 convention: a value no row has)
$script:SIDataOutUndelivered = ('0' * 64)
# the outputs the contract governs, their grain, their scope destination, their state column and the tokens of the
# envelope columns (system tokens of the output map: filled by the writer, never part of u_row_hash)
$script:SIDataOutContractOutputs = [ordered]@{
    'servicenow-ci'              = @{ Grain = 'ci'; Scope = 'cmdb-servicenow'; Object = 'ci' }
    'servicenow-vulnerable-item' = @{ Grain = 'ci_finding'; Scope = 'vuln-servicenow'; Object = 'vulnerable_item' }
}
$script:SIDataOutEnvelopeTokens = [ordered]@{
    '$action' = 'u_action'; '$batch_id' = 'u_si_batch_id'; '$cleared' = 'u_si_cleared'; '$reason' = 'u_si_reason'; '$replaces' = 'u_si_replaces'
}
# THE CLEARABLE COLUMNS per output: an empty value in one of these, on a row that carries SecurityInsight's whole current
# record (every action but held), is listed in u_si_cleared -- the target clears it. Any other empty column is unknown.
$script:SIDataOutClearable = @{
    'servicenow-ci'              = @('u_fqdn', 'u_dns_domain', 'u_serial_number', 'u_mac_address', 'u_object_id', 'u_azure_resource_id', 'u_aad_device_id',
                                     'u_mde_device_id', 'u_entra_object_id', 'u_tier', 'u_tier_reason', 'u_criticality', 'u_exposed_internet', 'u_data_sensitivity',
                                     'u_si_asset_subtype')
    'servicenow-vulnerable-item' = @('u_cmdb_ci', 'u_severity', 'u_closed_at', 'u_close_reason', 'u_title', 'u_si_component', 'u_si_servicenow_subci', 'u_si_os_family',
                                     'u_si_patch_cycle')
    # the remediation task outputs (#1277, review 3.1.30): the values a task or a link can LOSE run to run -- a reopened task's
    # close reason and close time first (ServiceNow must clear them; the Import Set API cannot tell empty from not sent). The
    # SQL hand-off views list the same columns, in this order (sql\si-data-schema.sql).
    # #1367 the task's context for a ticket: appended, in the views' order (a value a task can lose is cleared in ServiceNow)
    'servicenow-remediation-task'         = @('u_cmdb_ci', 'u_application_paths', 'u_severity', 'u_risk_score', 'u_tier', 'u_owner', 'u_department', 'u_close_reason', 'u_closed_at',
                                              'u_application_version', 'u_detected_paths', 'u_recommended_update', 'u_remediation', 'u_cve_ids', 'u_risk_rating', 'u_weighted_risk',
                                              'u_security_domain', 'u_exploit_available', 'u_end_of_support', 'u_end_of_support_date', 'u_due_date', 'u_first_detected',
                                              'u_within_accepted_lifecycle', 'u_asset_type', 'u_os', 'u_ip_address', 'u_environment', 'u_internet_exposed', 'u_also_reported_by',
                                              'u_si_more_info', 'u_si_software_lists_complete')
    'servicenow-remediation-task-finding' = @('u_title', 'u_severity', 'u_product_version',
                                              'u_cvss', 'u_risk_score', 'u_risk_rating', 'u_weighted_risk', 'u_exploit_available', 'u_first_detected', 'u_due_date', 'u_si_more_info')
}
# the fixed columns of a vulnerable item an out_of_scope row carries (the hand-off database's values, #279 decision 3)
$script:SIDataOutOutOfScopeState = 'Closed'
$script:SIDataOutOutOfScopeReason = 'Out of scope'

function Get-SIDataOutContractVersion { <# PURE. The contract version every batch carries (u_si_contract_version). #> $script:SIDataOutContractVersion }
function Get-SIDataOutContractActions { <# PURE. The u_action values, in the documented order. #> , @($script:SIDataOutContractActions) }
function Get-SIDataOutContractModes { <# PURE. The u_si_mode values. #> , @($script:SIDataOutContractModes) }
function Get-SIDataOutUndeliveredHash { <# PURE. The row hash of a state row whose batch did not complete. #> $script:SIDataOutUndelivered }

function Test-SIDataOutContractOutput {
    <# PURE. Is the output governed by the contract (the two ServiceNow outputs)? #>
    param([string]$Output)
    $script:SIDataOutContractOutputs.Contains([string]$Output)
}

function Get-SIDataOutContractSpec {
    <# PURE. The contract's facts of one output: @{ Grain; Scope; Object } ($null for an output outside the contract). #>
    param([string]$Output)
    if (-not $script:SIDataOutContractOutputs.Contains([string]$Output)) { return $null }
    [pscustomobject]$script:SIDataOutContractOutputs[[string]$Output]
}

function Get-SIDataOutEnvelopeTokens { <# PURE. System token -> the envelope column it fills. #> $script:SIDataOutEnvelopeTokens }

function Get-SIDataOutClearableColumns {
    <# PURE. The columns of an output whose empty value is a clear (u_si_cleared). #>
    param([Parameter(Mandatory)][string]$Output)
    if ($script:SIDataOutClearable.ContainsKey($Output)) { return , @($script:SIDataOutClearable[$Output]) }
    , @()
}

function Get-SIDataOutContractColumns {
    <#
        PURE. The contract columns of an output's map, in order (the envelope + the row hash + the source run): every one of
        them must be in the map AND in every schema definition (the parity test holds them to it).
    #>
    param([Parameter(Mandatory)][string]$Output)
    $base = @('u_row_hash', 'u_source_run')
    , @($base + @($script:SIDataOutEnvelopeTokens.Values))
}

# =====================================================================================================================
#  THE ACTION OF ONE RECORD
# =====================================================================================================================

function Get-SIDataOutRecordClass {
    <#
        PURE. What a record IS now, for the action table: 'live' (a CI that is active or not-seen; an open finding),
        'counting' (an open finding whose absence is being counted -- u_absent_runs > 0), 'closed' (a retired CI, a closed
        finding). -Item: the data-out item (si_lifecycle / si_finding_state, absent_runs).
    #>
    param([Parameter(Mandatory)][ValidateSet('ci', 'ci_finding')][string]$Grain, $Item)
    if ($Grain -eq 'ci') {
        $lc = ([string](Get-SIItemValue $Item 'si_lifecycle')).Trim().ToLowerInvariant()
        if ($lc -eq 'retired') { return 'closed' }
        return 'live'
    }
    $st = ([string](Get-SIItemValue $Item 'si_finding_state')).Trim().ToLowerInvariant()
    if ($st -eq 'closed') { return 'closed' }
    $ar = 0; [void][int]::TryParse([string](Get-SIItemValue $Item 'absent_runs'), [ref]$ar)
    if ($ar -gt 0) { return 'counting' }
    'live'
}

function Get-SIDataOutContractAction {
    <#
    .SYNOPSIS  PURE. THE ACTION TABLE (docs/DESIGN.md #914 section 3): what one record's row says, from what the record is
               NOW and the BASE -- what the target last received in a COMPLETE batch.
    .PARAMETER Now   live | counting | closed | out_of_scope | held | gone
    .PARAMETER Base  none | live | closed | out_of_scope | gone
    .PARAMETER Resync  a full resync: every base is treated as none for live / counting / closed records
    .OUTPUTS   @{ Action ('' = no row); Send (bool); Class (the class the target has after the row is imported) }
    #>
    param([Parameter(Mandatory)][ValidateSet('live', 'counting', 'closed', 'out_of_scope', 'held', 'gone')][string]$Now,
          [ValidateSet('none', 'live', 'closed', 'out_of_scope', 'gone')][string]$Base = 'none', [switch]$Resync)
    $b = $Base
    if ($Resync -and $Now -in 'live', 'counting', 'closed') { $b = 'none' }
    $r = { param($a, $c) [pscustomobject]@{ Action = $a; Send = [bool]$a; Class = $c } }
    switch ($Now) {
        'live' {
            switch ($b) { 'none' { return (& $r 'new' 'live') } 'live' { return (& $r 'update' 'live') } default { return (& $r 'reopen' 'live') } }
        }
        'counting' {
            # an open finding whose absence is counted: SecurityInsight neither confirms nor closes it -- held, never closed
            switch ($b) { 'none' { return (& $r 'new' 'live') } 'live' { return (& $r 'held' 'live') } default { return (& $r 'reopen' 'live') } }
        }
        'closed' { return (& $r 'close' 'closed') }
        'out_of_scope' {
            # once, from an open / active record; a record the target never had, or has closed, gets no row (#217 rule 4:
            # a scope never opens or closes anything as fixed)
            if ($b -eq 'live') { return (& $r 'out_of_scope' 'out_of_scope') }
            return (& $r '' $b)
        }
        'held' {
            # disabled, a report that could not complete, a CI not delivered yet: the target keeps what it has
            if ($b -in 'live', 'closed') { return (& $r 'held' $b) }
            return (& $r '' $b)
        }
        'gone' {
            # not in SecurityInsight's data any more: one held row (the target keeps the record as it is), then no row
            if ($b -in 'live', 'closed') { return (& $r 'held' 'gone') }
            return (& $r '' $b)
        }
    }
}

function Get-SIDataOutStateMeta {
    <#
        PURE. What a state row (cfg.DataOutItem: RowHash + RowJson) says for the action table: @{ Present; Delivered; Base
        (the class the target has: delivered = the row's own class, else the base it was sent over); Cells (the row as
        sent, column -> text, the meta left out) }. A row written before #914 (no meta) reads as delivered 'live', or
        'closed' when its state says so.
    #>
    param($Prev, [string]$Grain = 'ci')
    if ($null -eq $Prev) { return [pscustomobject]@{ Present = $false; Delivered = $false; Base = 'none'; Cells = [ordered]@{}; Class = 'none'; Tries = 0; Arrived = $false } }
    $hash = [string](Get-SIItemValue $Prev 'Hash')
    $json = [string](Get-SIItemValue $Prev 'Json')
    $cells = [ordered]@{}; $meta = @{}
    if ($json) {
        try {
            $o = $json | ConvertFrom-Json
            foreach ($p in $o.PSObject.Properties) { if ($p.Name.StartsWith('__')) { $meta[$p.Name] = [string]$p.Value } else { $cells[$p.Name] = [string]$p.Value } }
        } catch { }
    }
    $delivered = ($hash -and $hash -ne $script:SIDataOutUndelivered)
    $cls = [string]$meta['__c']
    if (-not $cls) {
        # before #914: the row as sent says what the target has
        $cls = 'live'
        $sv = ''
        foreach ($n in 'u_state', 'u_si_state') { if ($cells.Contains($n) -and $cells[$n]) { $sv = ([string]$cells[$n]).ToLowerInvariant(); break } }
        if ($sv -in 'closed', 'retired') { $cls = 'closed' }
    }
    $base = $cls
    if (-not $delivered) { $base = [string]$meta['__base']; if (-not $base) { $base = 'none' } }
    if ($script:SIDataOutContractClasses -notcontains $base) { $base = 'none' }
    $tries = 0; [void][int]::TryParse([string]$meta['__w'], [ref]$tries)
    [pscustomobject]@{ Present = $true; Delivered = [bool]$delivered; Base = $base; Cells = $cells; Class = $cls; Tries = $tries; Arrived = ([bool]$delivered -and $cls -eq 'closed' -and [string]$meta['__d'] -eq '1') }
}

function ConvertTo-SIDataOutStateJson {
    <# PURE. The row as sent + its meta (__c the class after import, __base the class it was sent over, __a the action, __w how many times it went on a doubt that has a limit) as the state row's JSON. #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Cells, [Parameter(Mandatory)][string]$Class, [string]$Base = 'none', [string]$Action = '', [int]$Tries = 0)
    $h = [ordered]@{}
    foreach ($k in $Cells.Keys) { if (-not ([string]$k).StartsWith('__')) { $h[[string]$k] = [string]$Cells[$k] } }
    $h['__c'] = $Class; $h['__base'] = $Base; $h['__a'] = $Action; if ($Tries -gt 0) { $h['__w'] = [string]$Tries }
    ConvertTo-Json -InputObject $h -Compress
}

# =====================================================================================================================
#  THE SCOPE (#274), applied when sending -- the same rule the web app's preview counts with
# =====================================================================================================================

function ConvertTo-SIDataOutAssetKind {
    <# PURE. An item's class -> the asset kind of the CMDB asset scope (endpoint, identity, azure, publicip). #>
    param([string]$Class)
    switch (([string]$Class).Trim().ToLowerInvariant()) {
        'device' { 'endpoint' } 'identity' { 'identity' } 'cloud_resource' { 'azure' } 'public_ip' { 'publicip' } default { '' }
    }
}

function Test-SIDataOutInScope {
    <#
        PURE. Does one item pass its output's scope? -Scope: Get-SIOutputScope's result ($null = everything passes).
        A CI: Test-SIOutputScopeAsset (its tier, its kind from si_class). A finding: Test-SIOutputScopeFinding (severity,
        tier, security domain, the report, and the filters on its si_* fields). Blank values pass, as everywhere.
    #>
    param([Parameter(Mandatory)][ValidateSet('ci', 'ci_finding')][string]$Grain, $Item, $Scope)
    if ($null -eq $Scope) { return $true }
    if ($Grain -eq 'ci') {
        # #1055 and the CI rules (include / exclude) on the CI's asset type, OS family and class
        return (Test-SIOutputScopeAsset -Scope $Scope -Tier (Get-SIItemValue $Item 'si_tier') -Kind (ConvertTo-SIDataOutAssetKind ([string](Get-SIItemValue $Item 'si_class'))) `
            -Fields (Get-SIDataOutCiRuleFields -Item $Item))
    }
    $fields = @{}
    foreach ($f in @($Scope.Filters)) { if ($f) { $fields[$f.Field] = Get-SIItemValue $Item $f.Field } }
    $reports = @(Get-SIOutputScopeNames (Get-SIItemValue $Item 'si_report_name'))
    Test-SIOutputScopeFinding -Scope $Scope -Severity ([string](Get-SIItemValue $Item 'si_severity')) -Tier (Get-SIItemValue $Item 'si_tier') `
        -Domain ([string](Get-SIItemValue $Item 'si_security_domain')) -Reports $reports -Fields $fields
}

function Get-SIDataOutCiRuleFields {
    <#
        PURE. #1055 The CI's values for the CI rules (si_asset_type, si_os_family, si_class) of an item. A CI item: its own.
        A vulnerable item (-OfCi): its CI's -- the CI columns the findings page reads (ci_asset_type, ci_os_family, ci_class,
        from sidata.Ci), each falling back to the finding's own value -- so a vulnerable item is judged by the same values as
        its CI.
    #>
    param($Item, [switch]$OfCi)
    $h = @{}
    foreach ($f in @(Get-SIOutputScopeCiRuleFields)) {
        $v = $null
        if ($OfCi) { $v = Get-SIItemValue $Item ('ci_' + $f.Substring(3)) }
        if ($null -eq $v -or "$v".Trim() -eq '') { $v = Get-SIItemValue $Item $f }
        $h[$f] = $v
    }
    $h
}

function Test-SIDataOutCiOfItemInScope {
    <#
        PURE. #1055 Does a VULNERABLE ITEM's CI pass the CI output's scope (-CiScope: 'cmdb-servicenow')? Its tier, its kind
        and the CI rules, all from its CI's values. Out = the item is out of scope too (never held "CI not delivered" for a
        CI the scope never sends).
    #>
    param($Item, $CiScope)
    if ($null -eq $CiScope) { return $true }
    $tier = Get-SIItemValue $Item 'ci_tier'; if ($null -eq $tier -or "$tier".Trim() -eq '') { $tier = Get-SIItemValue $Item 'si_tier' }
    $cls = [string](Get-SIItemValue $Item 'ci_class'); if (-not $cls.Trim()) { $cls = [string](Get-SIItemValue $Item 'si_class') }
    Test-SIOutputScopeAsset -Scope $CiScope -Tier $tier -Kind (ConvertTo-SIDataOutAssetKind $cls) -Fields (Get-SIDataOutCiRuleFields -Item $Item -OfCi)
}

# =====================================================================================================================
#  ONE ROW OF THE CONTRACT
# =====================================================================================================================

function Get-SIDataOutClearedList {
    <# PURE. The clear marker of one row: the clearable columns of -Output that are empty in -Cells, comma separated. #>
    param([Parameter(Mandatory)][string]$Output, [Parameter(Mandatory)][System.Collections.IDictionary]$Cells)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($c in (Get-SIDataOutClearableColumns -Output $Output)) {
        if (-not $Cells.Contains($c)) { continue }
        $v = $Cells[$c]
        if ($null -eq $v -or [string]::IsNullOrWhiteSpace([string]$v)) { $out.Add($c) }
    }
    $out -join ','
}

function Set-SIDataOutEnvelope {
    <#
        PURE (into -Row). The envelope of one row: u_action, u_si_batch_id, u_si_reason, u_si_replaces and the clear marker
        (on every action but held -- a held row is not SecurityInsight's current record, so nothing is cleared). An
        out_of_scope row of a vulnerable item is closed as 'Out of scope', never as fixed. -Row: an ordered dictionary (the
        mapped row, column -> value). Returns the row.
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Row, [Parameter(Mandatory)][string]$Output, [Parameter(Mandatory)][string]$Action,
          [string]$BatchId = '', [string]$Reason = '', [string]$Replaces = '')
    if ($script:SIDataOutContractActions -notcontains $Action) { throw ("'{0}' is not a u_action ({1})" -f $Action, ($script:SIDataOutContractActions -join ', ')) }
    if ($Action -eq 'out_of_scope' -and $Output -eq 'servicenow-vulnerable-item') {
        $Row['u_state'] = $script:SIDataOutOutOfScopeState
        $Row['u_close_reason'] = $script:SIDataOutOutOfScopeReason
        if (-not $Reason) { $Reason = 'the output scope leaves the finding out -- closed as out of scope, not as fixed' }
    }
    if ($Action -eq 'out_of_scope' -and -not $Reason) { $Reason = 'the output scope leaves the record out -- SecurityInsight sends no more rows for it while it is out of scope' }
    $Row['u_action'] = $Action
    $Row['u_si_batch_id'] = $BatchId
    $Row['u_si_reason'] = $Reason
    $Row['u_si_replaces'] = $Replaces
    $Row['u_si_cleared'] = $(if ($Action -eq 'held') { '' } else { Get-SIDataOutClearedList -Output $Output -Cells $Row })
    $Row
}

# =====================================================================================================================
#  THE CI'S STATE IN WORDS (owner 2026-11-05: "make sure that the records sent to ci shows the state so the servicenow team
#  knows what to do with it and can close it" / "retired cis must go to servicenow" / "never delete or stop sending")
# =====================================================================================================================
$script:SIDataOutCiGoneReason = 'retired: not in SecurityInsight''s data any more -- close it'
$script:SIDataOutCiStateColumn = 'u_si_state'

function Get-SIDataOutCiStateReason {
    <#
        PURE. The u_si_reason of a CI row: the CI's own lifecycle reason (si_lifecycle_reason -- "merged into <id> (<name>)
        -- the same machine; use that CI", "retired: not seen since <date> ...", "retired at once: deleted in <source> ...",
        "retired at once: every linked object is gone ...", "not seen since <date> -- retired on <date> unless it is seen
        again ..."). An ACTIVE CI has none (''). A retired / not seen CI that carries no reason says its state in words,
        never an empty reason.
    #>
    param($Item)
    $lc = ([string](Get-SIItemValue $Item 'si_lifecycle')).Trim().ToLowerInvariant()
    if (-not $lc -or $lc -eq 'active') { return '' }
    $r = ([string](Get-SIItemValue $Item 'si_lifecycle_reason')).Trim()
    if ($r) { return $r }
    if ($lc -eq 'retired') {
        $into = ([string](Get-SIItemValue $Item 'si_merged_into')).Trim()
        if ($into) { return ('merged into {0} -- the same machine; use that CI' -f $into) }
        return 'retired: no source records it any more -- close it'
    }
    if ($lc -in 'not_seen', 'not-seen') { return 'not seen: no source has seen it within the seen window -- retired after its grace period unless it is seen again' }
    ''
}

function Add-SIDataOutReasonToHash {
    <#
        PURE. The u_row_hash of a CI row that carries a state reason: the content hash with the reason folded in, so a row
        whose REASON changed (a retired CI first sent without one; merged into another CI) is a changed row for a target
        that skips an unchanged hash -- sent once more, then unchanged again. No reason: the hash as it is (an active CI's
        hash never changes because of this).
    #>
    param([AllowEmptyString()][string]$Hash = '', [AllowEmptyString()][string]$Reason = '')
    if (-not $Reason) { return $Hash }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Hash + '|u_si_reason=' + $Reason))) -replace '-', '').ToLowerInvariant() } finally { $sha.Dispose() }
}

function Get-SIDataOutRowHashText {
    <# PURE. The u_row_hash of a row: SHA-256 over its content columns (the envelope, the hash and the run columns are not content). #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Row, [AllowEmptyCollection()][string[]]$Exclude = @())
    $skip = @('u_row_hash', 'u_source_run', 'u_run_time', 'u_changed_at') + @($script:SIDataOutEnvelopeTokens.Values) + @($Exclude)
    $parts = foreach ($k in $Row.Keys) {
        if ($skip -contains [string]$k) { continue }
        $v = $Row[$k]
        '{0}={1}' -f $k, $(if ($null -eq $v) { '' } elseif ($v -is [datetime]) { $v.ToUniversalTime().ToString('o') } else { [string]$v })
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($parts -join '|')))) -replace '-', '').ToLowerInvariant() } finally { $sha.Dispose() }
}

# =====================================================================================================================
#  THE COUNTS PER ACTION (the staging status end row, cfg.DataOutBatch)
# =====================================================================================================================

function New-SIDataOutActionCounts {
    <# PURE. An empty count per action (ordered). #>
    $h = [ordered]@{}; foreach ($a in $script:SIDataOutContractActions) { $h[$a] = 0L }; $h
}

function Add-SIDataOutActionCount {
    <# PURE (into -Counts). One more row of -Action (a u_action, or the count 'kept_open' -- Get-SIDataOutCountKind). #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Counts, [Parameter(Mandatory)][string]$Action, [long]$By = 1)
    if (-not $Counts.Contains($Action)) { $Counts[$Action] = 0L }
    $Counts[$Action] = [long]$Counts[$Action] + $By
}

# #1188 (owner 2026-11-11 "a is fine" / "go") "KEPT OPEN -- NOT SEEN THIS RUN" IS NOT "HELD". A finding sent before that is
# absent from this run's collection (still counting its complete runs without it, or no longer in SecurityInsight's data at
# all) IS SENT -- with u_action 'held', the reason saying the target keeps the record. The word made a batch of them read as
# rows held back. SecurityInsight therefore COUNTS such a row as 'kept_open' -- its own count everywhere SecurityInsight
# itself shows it (the progress and end lines, cfg.DataOutBatch.KeptOpenRows) -- and keeps 'held' for the real holds only (no
# CI key, CI not delivered yet, a disabled / not-completed source's record, a column too short, a whole batch held).
# THE WIRE DOES NOT CHANGE: the row still says u_action 'held' with the same reason and hash, and the staging status end row's
# u_si_held_rows still counts every 'held' row (Get-SIDataOutWireCounts) -- a wire change is a contract version step agreed
# with the customer's ServiceNow owner.
$script:SIDataOutKeptOpenCount = 'kept_open'
$script:SIDataOutKeptOpenText = 'kept open -- not seen this run'

function Get-SIDataOutKeptOpenText { <# PURE. The words SecurityInsight shows for the kept-open count (#1188). #> $script:SIDataOutKeptOpenText }

function Get-SIDataOutCountKind {
    <#
        PURE. #1188 The count one row goes into: 'kept_open' for a row whose u_action is 'held' BECAUSE the record is not in this
        run (-Now counting: an open finding whose absence is counted; -Now gone: no longer in SecurityInsight's data); else its
        u_action. The row itself is unchanged.
    #>
    param([AllowEmptyString()][string]$Now, [AllowEmptyString()][string]$Action)
    if ($Action -eq 'held' -and $Now -in 'counting', 'gone') { return $script:SIDataOutKeptOpenCount }
    $Action
}

function Get-SIDataOutWireCounts {
    <#
        PURE. #1188 The counts as the WIRE says them (the staging status end row, u_si_*_rows): a kept-open row IS a u_action
        'held' row on the wire, so 'kept_open' is added into 'held' and left out -- the end row is byte-identical to before.
    #>
    param($Counts)
    if ($null -eq $Counts) { return $null }
    $w = [ordered]@{}
    foreach ($k in @($Counts.Keys)) { if ([string]$k -ne $script:SIDataOutKeptOpenCount) { $w[$k] = $Counts[$k] } }
    if ($Counts.Contains($script:SIDataOutKeptOpenCount) -and [long]$Counts[$script:SIDataOutKeptOpenCount] -ne 0) {
        $w['held'] = $(if ($w.Contains('held')) { [long]$w['held'] } else { 0L }) + [long]$Counts[$script:SIDataOutKeptOpenCount]
    }
    $w
}

# =====================================================================================================================
#  THE REQUESTS: a full resync or a test batch (SI_DataOut_ServiceNowRequest = '<resync|test>:<token>')
# =====================================================================================================================

function ConvertFrom-SIDataOutRequest {
    <# PURE. The request setting -> @{ Kind (resync|test|''); Token; Problem }. Empty = no request. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    $v = ([string]$Value).Trim()
    if (-not $v) { return [pscustomobject]@{ Kind = ''; Token = ''; Problem = '' } }
    $m = [regex]::Match($v, '^(?i)(resync|test):([A-Za-z0-9._-]{1,80})$')
    if (-not $m.Success) { return [pscustomobject]@{ Kind = ''; Token = ''; Problem = ("SI_DataOut_ServiceNowRequest '{0}' is not '<resync|test>:<token>' -- ignored" -f $v) } }
    [pscustomobject]@{ Kind = $m.Groups[1].Value.ToLowerInvariant(); Token = $m.Groups[2].Value; Problem = '' }
}

function Get-SIDataOutRequestDoneSql {
    <# Whether a request token was already carried out (a complete batch of the output that recorded it). #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('cfg.DataOutBatch') IS NULL SELECT CAST(0 AS int) AS Done;
ELSE SELECT CASE WHEN EXISTS (SELECT 1 FROM cfg.DataOutBatch WHERE OutputId = @OutputId AND RequestToken = @Token AND State IN (N'complete')) THEN 1 ELSE 0 END AS Done;
'@
}

# =====================================================================================================================
#  THE SECURITYINSIGHT-SIDE RUN RECORD OF EACH BATCH (cfg.DataOutBatch, sql/si-pro-settings.sql)
# =====================================================================================================================

function Get-SIDataOutBatchWriteSql {
    <# One batch record, upserted by its id (the same id the staging status table carries). #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('cfg.DataOutBatch') IS NULL RETURN;
MERGE cfg.DataOutBatch AS t
USING (SELECT @BatchId AS BatchId) AS s ON t.BatchId = s.BatchId
WHEN MATCHED THEN UPDATE SET State = @State, FinishedAt = CASE WHEN @State = N'writing' THEN NULL ELSE SYSUTCDATETIME() END,
     PlannedRows = @PlannedRows, SentRows = @SentRows, FailedRows = @FailedRows, NewRows = @NewRows, UpdateRows = @UpdateRows, CloseRows = @CloseRows,
     ReopenRows = @ReopenRows, HeldRows = @HeldRows, OutOfScopeRows = @OutOfScopeRows, ImportSetIds = NULLIF(@ImportSetIds, N''), Reason = LEFT(NULLIF(@Reason, N''), 1000)
WHEN NOT MATCHED THEN INSERT (BatchId, OutputId, Connector, RunId, State, Mode, ContractVersion, TargetTable, StartedAt, RequestToken)
     VALUES (@BatchId, @OutputId, NULLIF(@Connector, N''), @RunId, @State, @Mode, @ContractVersion, NULLIF(@TargetTable, N''), SYSUTCDATETIME(), NULLIF(@RequestToken, N''));
-- #1188 the kept-open rows (sent as u_action held because not seen this run) apart from HeldRows (the real holds); a
-- database without the column (an older schema) skips it
IF COL_LENGTH('cfg.DataOutBatch', 'KeptOpenRows') IS NOT NULL AND @State <> N'writing'
    EXEC sys.sp_executesql N'UPDATE cfg.DataOutBatch SET KeptOpenRows = @k WHERE BatchId = @b;', N'@k bigint, @b nvarchar(160)', @k = @KeptOpenRows, @b = @BatchId;
'@
}

function Get-SIDataOutOpenBatchSql {
    <# The batches of an output still 'writing' that are not this run's -- a batch that never ended (#914 c). #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('cfg.DataOutBatch') IS NULL SELECT CAST(NULL AS nvarchar(160)) AS BatchId, CAST(NULL AS nvarchar(64)) AS RunId, CAST(NULL AS datetime2(3)) AS StartedAt, CAST(NULL AS nvarchar(16)) AS Mode, CAST(NULL AS nvarchar(80)) AS TargetTable WHERE 1 = 0;
ELSE SELECT BatchId, RunId, StartedAt, Mode, TargetTable FROM cfg.DataOutBatch WHERE OutputId = @OutputId AND State = N'writing' AND BatchId <> @BatchId ORDER BY StartedAt;
'@
}

function Get-SIDataOutEndStaleBatchSql {
    <# Ends one stale writing batch as failed, with the reason. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('cfg.DataOutBatch') IS NULL RETURN;
UPDATE cfg.DataOutBatch SET State = N'failed', FinishedAt = SYSUTCDATETIME(), Reason = LEFT(@Reason, 1000) WHERE BatchId = @BatchId AND State = N'writing';
'@
}

function Get-SIDataOutFeedbackDueSql {
    <# The newest complete live / resync batch of an output whose import result is not read yet (or was still pending), at most 3 days old. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('cfg.DataOutBatch') IS NULL SELECT CAST(NULL AS nvarchar(160)) AS BatchId, CAST(NULL AS nvarchar(max)) AS ImportSetIds, CAST(NULL AS bigint) AS SentRows WHERE 1 = 0;
ELSE SELECT TOP (1) BatchId, ImportSetIds, SentRows FROM cfg.DataOutBatch
     WHERE OutputId = @OutputId AND State = N'complete' AND Mode IN (N'live', N'resync') AND BatchId <> @BatchId
       AND (FeedbackAt IS NULL OR ISNULL(ImportPending, 0) > 0) AND FinishedAt > DATEADD(day, -3, SYSUTCDATETIME())
     ORDER BY FinishedAt DESC;
'@
}

function Get-SIDataOutFeedbackWriteSql {
    <# The import result of one batch, as SecurityInsight read it back. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('cfg.DataOutBatch') IS NULL RETURN;
UPDATE cfg.DataOutBatch SET FeedbackAt = SYSUTCDATETIME(), ImportInserted = @Inserted, ImportUpdated = @Updated, ImportIgnored = @Ignored, ImportSkipped = @Skipped,
       ImportErrors = @Errors, ImportPending = @Pending, FeedbackNote = LEFT(NULLIF(@Note, N''), 400)
WHERE BatchId = @BatchId;
'@
}

function New-SIDataOutBatchParams {
    <# PURE. The parameters of Get-SIDataOutBatchWriteSql for one batch. #>
    param([Parameter(Mandatory)][string]$BatchId, [Parameter(Mandatory)][string]$OutputId, [Parameter(Mandatory)][string]$RunId,
          [Parameter(Mandatory)][ValidateSet('writing', 'complete', 'failed', 'held')][string]$State, [string]$Mode = 'live', [string]$Connector = '', [string]$TargetTable = '',
          [string]$RequestToken = '', $Counts, [long]$Planned = 0, [long]$Sent = 0, [long]$Failed = 0, [AllowEmptyCollection()][object[]]$ImportSets = @(), [string]$Reason = '')
    $c = $Counts; if ($null -eq $c) { $c = New-SIDataOutActionCounts }
    $g = { param($n) if ($c.Contains($n)) { [long]$c[$n] } else { 0L } }
    [ordered]@{
        BatchId = $BatchId; OutputId = $OutputId; RunId = $RunId; State = $State; Mode = $Mode; ContractVersion = $script:SIDataOutContractVersion
        Connector = $Connector; TargetTable = $TargetTable; RequestToken = $RequestToken
        PlannedRows = $Planned; SentRows = $Sent; FailedRows = $Failed
        NewRows = (& $g 'new'); UpdateRows = (& $g 'update'); CloseRows = (& $g 'close'); ReopenRows = (& $g 'reopen'); HeldRows = (& $g 'held'); OutOfScopeRows = (& $g 'out_of_scope')
        # #1188 HeldRows = the real holds only; the kept-open rows (sent as u_action held, not seen this run) on their own
        KeptOpenRows = (& $g $script:SIDataOutKeptOpenCount)
        ImportSetIds = ((@($ImportSets) | Where-Object { $_ } | ForEach-Object { [string]$_ } | Select-Object -Unique) -join ','); Reason = $Reason
    }
}

# =====================================================================================================================
#  RE-KEYING (#914 f): sidata.AssetIdHistory's rekey / merge rows -- the previous key of a CI that has a new one
# =====================================================================================================================

function Get-SIDataOutReplacesSql {
    <#
        For a page of CI keys (@KeyList, a JSON array): the previous key each replaces (rekey / merge), newest first.
        Only a previous key that is a CI (sidata.Ci) -- an older 'merge' row from a Defender device id to a CI is no CI the
        CMDB ever received, and u_si_replaces must name the CI the CMDB should reconcile (owner 2026-11-05).
    #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.AssetIdHistory') IS NULL SELECT CAST(NULL AS nvarchar(400)) AS CurrentId, CAST(NULL AS nvarchar(400)) AS PreviousId WHERE 1 = 0;
ELSE IF OBJECT_ID('sidata.Ci') IS NULL
     SELECT h.CurrentId, h.PreviousId FROM sidata.AssetIdHistory AS h
     JOIN OPENJSON(@KeyList) WITH (k nvarchar(400) '$') AS p ON p.k = h.CurrentId
     WHERE h.EventType IN (N'rekey', N'merge') AND h.PreviousId <> h.CurrentId
     ORDER BY h.DetectedAt DESC;
ELSE SELECT h.CurrentId, h.PreviousId FROM sidata.AssetIdHistory AS h
     JOIN OPENJSON(@KeyList) WITH (k nvarchar(400) '$') AS p ON p.k = h.CurrentId
     WHERE h.EventType IN (N'rekey', N'merge') AND h.PreviousId <> h.CurrentId
       AND EXISTS (SELECT 1 FROM sidata.Ci AS c WHERE c.CiId = h.PreviousId)
     ORDER BY h.DetectedAt DESC;
'@
}

function ConvertTo-SIDataOutReplacesMap {
    <# PURE. Rows (CurrentId, PreviousId) -> current key -> previous key (the newest event per key wins). #>
    param([AllowEmptyCollection()][object[]]$Rows = @())
    $m = @{}
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $cur = [string](Get-SIItemValue $r 'CurrentId'); $prev = [string](Get-SIItemValue $r 'PreviousId')
        if ($cur -and $prev -and -not $m.ContainsKey($cur)) { $m[$cur] = $prev }
    }
    $m
}

# =====================================================================================================================
#  A FINDING WHOSE CI WAS REPLACED (#914 f): its old key is closed at the target, naming the new entry
# =====================================================================================================================
$script:SIDataOutReplacedState = 'Closed'
$script:SIDataOutReplacedCloseReason = 'Duplicate'   # the value the SQL vulnerability target gives the same case (a re-key's twin)
$script:SIDataOutReplacedTries = 5   # so many runs a doubt that may never end is repeated: a close nobody can check, a finding no record knows

function Get-SIDataOutReplacedCiSql {
    <#
        READ-ONLY, the data database. Every CI that became another one (sidata.AssetIdHistory, rekey / merge; the
        previous id is a CI -- the new one need not be in sidata.Ci: what may be closed on it is decided per finding):
        PreviousId, CurrentId, DetectedAt, Back. Back = 1: the previous id is in use as a CI of its own -- a current record
        builds it, or it is not retired and was seen after the event. A pair a person split again is no replacement.
    #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.AssetIdHistory') IS NULL OR OBJECT_ID('sidata.Ci') IS NULL
    SELECT CAST(NULL AS nvarchar(400)) AS PreviousId, CAST(NULL AS nvarchar(400)) AS CurrentId, CAST(NULL AS datetime2(3)) AS DetectedAt, 0 AS Back WHERE 1 = 0;
ELSE BEGIN
    DECLARE @back TABLE (CiId NVARCHAR(64) NOT NULL PRIMARY KEY);
    DECLARE @split TABLE (A NVARCHAR(64) NOT NULL, B NVARCHAR(64) NOT NULL);
    IF OBJECT_ID('sidata.CiGroupMember') IS NOT NULL AND OBJECT_ID('sidata.CiRecord') IS NOT NULL
        INSERT @back SELECT DISTINCT r.CiId FROM sidata.CiGroupMember AS m JOIN sidata.CiRecord AS r ON r.RecordKey = m.RecordKey
        WHERE r.CiId IS NOT NULL AND EXISTS (SELECT 1 FROM sidata.AssetIdHistory AS h WHERE h.PreviousId = r.CiId AND h.EventType IN (N'rekey', N'merge'));
    IF OBJECT_ID('sidata.CiSuspectDecision') IS NOT NULL AND OBJECT_ID('sidata.CiSuspectDecisionRecord') IS NOT NULL
        INSERT @split SELECT DISTINCT x.CiId, d.SplitFromCiId FROM sidata.CiSuspectDecision AS d
        JOIN sidata.CiSuspectDecisionRecord AS x ON x.DecisionId = d.DecisionId
        WHERE d.Verdict = N'same' AND d.Removed = 1 AND d.SplitFromCiId IS NOT NULL AND x.CiId IS NOT NULL;
    IF OBJECT_ID('sidata.CiSplit') IS NOT NULL
        INSERT @split SELECT FromCiId, ToCiId FROM sidata.CiSplit WHERE FromCiId IS NOT NULL AND ToCiId IS NOT NULL;
    SELECT h.PreviousId, h.CurrentId, h.DetectedAt,
           CASE WHEN EXISTS (SELECT 1 FROM @back AS b WHERE b.CiId = h.PreviousId) OR (ISNULL(c.Lifecycle, N'') <> N'retired' AND c.LastSeen > h.DetectedAt) THEN 1 ELSE 0 END AS Back
    FROM sidata.AssetIdHistory AS h JOIN sidata.Ci AS c ON c.CiId = h.PreviousId
    WHERE h.EventType IN (N'rekey', N'merge') AND h.PreviousId <> h.CurrentId
      AND NOT EXISTS (SELECT 1 FROM @split AS s WHERE (s.A = h.PreviousId AND s.B = h.CurrentId) OR (s.A = h.CurrentId AND s.B = h.PreviousId));
END;
'@
}

function ConvertTo-SIDataOutReplacedMap {
    <#
        PURE. Rows (Get-SIDataOutReplacedCiSql) -> every replaced CI id -> the CI it is NOW, a chain followed to its end
        (a -> b -> c: a and b both answer c). The newest event of an id counts (equal times: the ordinally lowest new id).
        An id that is in use again is not replaced: Back, or an event as new or newer in which another id became it.
    #>
    # -Paths is filled with every id on the way, the old one and the last one included (a row of our own can stand on any of them)
    param([AllowEmptyCollection()][object[]]$Rows = @(), [System.Collections.IDictionary]$Paths = $null)
    $cmp = [StringComparer]::OrdinalIgnoreCase
    $next = New-Object 'System.Collections.Generic.Dictionary[string,string]' $cmp
    $at = New-Object 'System.Collections.Generic.Dictionary[string,datetime]' $cmp
    $came = New-Object 'System.Collections.Generic.Dictionary[string,datetime]' $cmp
    $back = New-Object 'System.Collections.Generic.HashSet[string]' $cmp
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $o = [string](Get-SIItemValue $r 'PreviousId'); $n = [string](Get-SIItemValue $r 'CurrentId')
        if (-not $o -or -not $n -or $o -ieq $n) { continue }
        $t = Get-SIItemValue $r 'DetectedAt'; if ($t -isnot [datetime]) { $t = [datetime]::MinValue }
        if ([string](Get-SIItemValue $r 'Back') -in '1', 'True') { [void]$back.Add($o) }
        if (-not $came.ContainsKey($n) -or $t -gt $came[$n]) { $came[$n] = $t }
        if (-not $next.ContainsKey($o) -or $t -gt $at[$o] -or ($t -eq $at[$o] -and [string]::CompareOrdinal($n, $next[$o]) -lt 0)) { $next[$o] = $n; $at[$o] = $t }
    }
    foreach ($o in @($next.Keys)) { if ($back.Contains($o) -or ($came.ContainsKey($o) -and $came[$o] -ge $at[$o])) { [void]$next.Remove($o) } }
    $map = New-Object 'System.Collections.Generic.Dictionary[string,string]' $cmp
    foreach ($o in @($next.Keys)) {
        $path = New-Object 'System.Collections.Generic.HashSet[string]' $cmp; $c = $o
        while ($next.ContainsKey($c) -and $path.Add($c)) { $c = $next[$c] }
        if (-not $next.ContainsKey($c) -and $null -ne $Paths) { $Paths[$o] = [string[]]@(@($path) + $c) }
        if (-not $next.ContainsKey($c)) { $map[$o] = $c }   # a circle has no end: none of its ids is known to be replaced
    }
    , $map
}

function Get-SIDataOutReplacedOpenSql {
    <#
        READ-ONLY, the settings database. How many findings the target has open (@OutputId) stand on one of the CIs of @KeyList
        (a JSON array): one range of the table's own key per CI (what starts with '<ci>|'; LIKE, because the order of the signs
        depends on the database's collation), never the whole output.
    #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('cfg.DataOutItem') IS NULL SELECT CONVERT(bigint, 0) AS N;
ELSE SELECT COUNT_BIG(*) AS N FROM (SELECT DISTINCT REPLACE(REPLACE(REPLACE(k, N'[', N'[[]'), N'%', N'[%]'), N'_', N'[_]') + N'|%' AS Starts FROM OPENJSON(@KeyList) WITH (k nvarchar(400) '$')) AS p
    INNER LOOP JOIN cfg.DataOutItem AS d WITH (FORCESEEK (PK_DataOutItem (OutputId, ItemKey))) ON d.OutputId = @OutputId AND d.ItemKey LIKE p.Starts
    CROSS APPLY (SELECT CASE WHEN ISJSON(d.RowJson) = 1 THEN d.RowJson ELSE N'{}' END AS J) AS j
    CROSS APPLY (SELECT CASE WHEN d.RowHash = REPLICATE('0', 64) THEN ISNULL(JSON_VALUE(j.J, '$.__base'), N'none')
                             ELSE ISNULL(JSON_VALUE(j.J, '$.__c'), CASE WHEN JSON_VALUE(j.J, '$.u_state') = N'Closed' THEN N'closed' ELSE N'live' END) END AS Has) AS h
    WHERE h.Has IN (N'live', N'gone');
'@
}

function Get-SIDataOutOpenKeysSql {
    <#
        READ-ONLY, the settings database. The findings the target has open (@OutputId; the same rule as
        Get-SIDataOutReplacedOpenSql), a page at a time by key (@Take after @After), and what each was told as last (Has: live,
        or gone = no longer in our data).
    #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('cfg.DataOutItem') IS NOT NULL
SELECT TOP (CONVERT(int, @Take)) d.ItemKey, h.Has FROM cfg.DataOutItem AS d
    CROSS APPLY (SELECT CASE WHEN ISJSON(d.RowJson) = 1 THEN d.RowJson ELSE N'{}' END AS J) AS j
    CROSS APPLY (SELECT CASE WHEN d.RowHash = REPLICATE('0', 64) THEN ISNULL(JSON_VALUE(j.J, '$.__base'), N'none')
                             ELSE ISNULL(JSON_VALUE(j.J, '$.__c'), CASE WHEN JSON_VALUE(j.J, '$.u_state') = N'Closed' THEN N'closed' ELSE N'live' END) END AS Has) AS h
WHERE d.OutputId = @OutputId AND d.ItemKey > @After AND h.Has IN (N'live', N'gone')
ORDER BY d.ItemKey;
'@
}

$script:SIDataOutReplacedNotArrived = @"
(SELECT DISTINCT k, REPLACE(REPLACE(REPLACE(k, N'[', N'[[]'), N'%', N'[%]'), N'_', N'[_]') + N'|%' AS Starts FROM OPENJSON(@KeyList) WITH (k nvarchar(400) '`$')) AS p
    INNER LOOP JOIN cfg.DataOutItem AS d WITH (FORCESEEK (PK_DataOutItem (OutputId, ItemKey))) ON d.OutputId = @OutputId AND d.ItemKey LIKE p.Starts
WHERE d.RowHash = REPLICATE('0', 64) OR ISNULL(JSON_VALUE(CASE WHEN ISJSON(d.RowJson) = 1 THEN d.RowJson ELSE N'{}' END, '`$.__d'), N'') <> N'1';
"@

function Get-SIDataOutReplacedWaitingSql {
    <# READ-ONLY, the settings database. The CIs of @KeyList (a JSON array) with a finding that was sent (@OutputId) and is not known to have arrived as closed for a replaced entry: CiId. #>
    "SET NOCOUNT ON;`nIF OBJECT_ID('cfg.DataOutItem') IS NOT NULL`nSELECT DISTINCT p.k AS CiId FROM " + $script:SIDataOutReplacedNotArrived
}

function Get-SIDataOutReplacedRowsSql {
    <# READ-ONLY, the settings database. The state rows of those findings (Get-SIDataOutReplacedWaitingSql), as Get-SIDataOutStatePageSql gives them. #>
    "SET NOCOUNT ON;`nIF OBJECT_ID('cfg.DataOutItem') IS NOT NULL`nSELECT d.ItemKey, d.RowHash, d.RowJson FROM " + $script:SIDataOutReplacedNotArrived
}

# what the record says of a finding that ended at the target because another entry replaced its own (c = cfg.ConnectorChange: a
# finding's key holds a '|', the reason of such a close starts with 'replaced by', and one that ended because the new entry is
# outside the scope is 'out of scope' and starts with 'the entry has a new id'), and of a sending that arrived whole and was no
# test (b = cfg.DataOutBatch)
$script:SIDataOutReplacedEnded = @{
    Row   = "CHARINDEX(N'|', c.ObjectKey) > 1`n  AND ((c.Action = N'closed' AND c.Reason LIKE N'replaced by %') OR (c.Action = N'out of scope' AND c.Reason LIKE N'the entry has a new id,%'))"
    Batch = "b.OutputId = @OutputId AND b.State = N'complete' AND ISNULL(b.Mode, N'') <> N'test'"
}

function Get-SIDataOutReplacedWeekSql {
    <#
        READ-ONLY, the settings database. How many findings were closed because another entry replaced theirs in the complete
        batches of the last 7 days, from the item change log together with the batches (SIDataOutReplacedEnded).
    #>
    @"
SET NOCOUNT ON;
IF OBJECT_ID('cfg.ConnectorChange') IS NULL OR OBJECT_ID('cfg.DataOutBatch') IS NULL SELECT CONVERT(bigint, 0) AS N;
ELSE SELECT COUNT_BIG(*) AS N FROM cfg.ConnectorChange AS c
WHERE c.ChangedAt >= DATEADD(day, -7, SYSUTCDATETIME()) AND c.ConnectorName = @Connector AND $($script:SIDataOutReplacedEnded.Row)
  AND EXISTS (SELECT 1 FROM cfg.DataOutBatch AS b WHERE b.RunId = c.RunId AND $($script:SIDataOutReplacedEnded.Batch));
"@
}

function Get-SIDataOutReplacedEverSql {
    <#
        READ-ONLY, the settings database. The newest run on record (RunId; no row = none) whose complete sending of this output
        closed a finding because another entry replaced its own (SIDataOutReplacedEnded; the change log keeps its rows 90 days
        unless a setting says otherwise). It asks whether there is one, not how many: the sendings newest first, only those that
        closed something, and of each the rows of its own run by the index on the run.
    #>
    @"
SET NOCOUNT ON;
IF OBJECT_ID('cfg.ConnectorChange') IS NOT NULL AND OBJECT_ID('cfg.DataOutBatch') IS NOT NULL
SELECT TOP (1) b.RunId FROM cfg.DataOutBatch AS b INNER LOOP JOIN cfg.ConnectorChange AS c ON c.ConnectorName = @Connector AND c.RunId = b.RunId
WHERE $($script:SIDataOutReplacedEnded.Batch) AND (b.CloseRows > 0 OR b.OutOfScopeRows > 0)
  AND $($script:SIDataOutReplacedEnded.Row)
ORDER BY b.StartedAt DESC;
"@
}

function Get-SIDataOutScopeOutSql {
    <#
        PURE. The findings a scope leaves out for certain, as conditions on the findings page (f = sidata.CiFinding, c =
        sidata.Ci): @{ Out (each one true = left out); Params }. Only a value that is known and is not on the list counts;
        what can not be told here is not left out, and Test-SIDataOutInScope / Test-SIDataOutCiOfItemInScope decide on it.
        -CiScope: the scope of the machines, for the finding's machine.
    #>
    param($Scope, $CiScope)
    $p = @{}; $out = New-Object System.Collections.Generic.List[string]
    $in = { param($values) $n = 'scope{0}' -f $p.Count; $p[$n] = (ConvertTo-Json -InputObject ([string[]]@($values)) -Compress); "(SELECT LOWER(v) FROM OPENJSON(@$n) WITH (v nvarchar(400) '`$'))" }
    $known = { param($x) "NULLIF(LTRIM($x), N'') IS NOT NULL AND LEFT(LTRIM($x), 1) <> N'['" }
    $other = { param($x, $values) "($(& $known $x) AND LOWER(LTRIM(RTRIM($x))) NOT IN $(& $in $values))" }
    # without a machine it is never sent
    $out.Add("NULLIF(f.CiId, N'') IS NULL AND NULLIF(JSON_VALUE(f.DocJson, '`$.si_ci_id'), N'') IS NULL")
    if ($null -ne $Scope) {
        if (@($Scope.Severities).Count) {
            $also = @{ veryhigh = 'critical'; medium = 'moderate'; informational = 'info', 'information' }
            $sev = @(foreach ($s in @($Scope.Severities)) { $s; if ($also.ContainsKey([string]$s)) { $also[[string]$s] } })
            $out.Add((& $other "REPLACE(REPLACE(REPLACE(f.Severity, N' ', N''), N'-', N''), N'_', N'')" $sev))
        }
        if (@($Scope.Tiers).Count) { $out.Add("f.Tier IS NOT NULL AND CONVERT(nvarchar(10), f.Tier) NOT IN $(& $in $Scope.Tiers)") }
        if (@($Scope.Domains).Count) { $out.Add((& $other 'f.SecurityDomain' $Scope.Domains)) }
        if ($Scope.ReportFilter) { $out.Add((& $other "JSON_VALUE(f.DocJson, '`$.si_report_name')" @($Scope.Reports))) }
        foreach ($f in @($Scope.Filters)) {
            if (-not $f -or [string]$f.Field -notmatch '^[A-Za-z0-9_]+$') { continue }
            $x = "JSON_VALUE(f.DocJson, '`$.$($f.Field)')"
            $out.Add((& $other $x $f.Values))
            # a finding without a value does not pass a filter; a field the row's own columns can fill is decided on the item
            if ($script:SIDataOutRowFields -notcontains ([string]$f.Field).ToLowerInvariant()) { $out.Add("NULLIF(LTRIM($x), N'') IS NULL AND JSON_QUERY(f.DocJson, '`$.$($f.Field)') IS NULL") }
        }
    }
    if ($null -ne $CiScope) {
        if (@($CiScope.Tiers).Count) { $out.Add("COALESCE(c.Tier, f.Tier) IS NOT NULL AND CONVERT(nvarchar(10), COALESCE(c.Tier, f.Tier)) NOT IN $(& $in $CiScope.Tiers)") }
        if (@($CiScope.AssetKinds).Count) { $out.Add("CASE LOWER(LTRIM(RTRIM(c.Class))) WHEN N'device' THEN N'endpoint' WHEN N'identity' THEN N'identity' WHEN N'cloud_resource' THEN N'azure' WHEN N'public_ip' THEN N'publicip' END NOT IN $(& $in $CiScope.AssetKinds)") }
        $col = @{ si_asset_type = 'c.AssetType'; si_os_family = "JSON_VALUE(c.DocJson, '`$.si_os_family')"; si_class = 'c.Class' }
        $rule = { param($r, [bool]$match) @(foreach ($f in @($r.Fields)) {
            $x = $col[[string]$f.Field]
            if (-not $x) { '1 = 0' } elseif ($match) { "($(& $known $x) AND LOWER(LTRIM(RTRIM($x))) IN $(& $in $f.Values))" } else { & $other $x $f.Values } }) }
        $must = @($CiScope.CiInclude | Where-Object { $_ })
        if (@($must | Where-Object { -not @($_.Fields).Count }).Count) { $must = @() }   # a rule without a field: decided on the item
        if ($must.Count) { $out.Add((@(foreach ($r in $must) { '(' + (@(& $rule $r $false) -join ' OR ') + ')' }) -join ' AND ')) }
        foreach ($r in @($CiScope.CiExclude | Where-Object { $_ -and @($_.Fields).Count })) { $out.Add((@(& $rule $r $true) -join ' AND ')) }
    }
    @{ Out = $out.ToArray(); Params = $p }
}

function Get-SIDataOutHoldMarkSql {
    <# READ-ONLY, the settings database. One mark of the stop (cfg.InstallState @Mark): since when this output is held and what was told last, or that the first time of replaced entries is behind it. No row, or an empty value = no. #>
    "IF OBJECT_ID('cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = @Mark;"
}

function Get-SIDataOutHoldMarkSetSql {
    <# The settings database: @Value for @Mark ('' = not held any more). #>
    @'
IF OBJECT_ID('cfg.InstallState') IS NULL RETURN;
UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'data out' WHERE Name = @Mark;
IF @@ROWCOUNT = 0 INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (@Mark, @Value, N'data out');
'@
}

function Get-SIDataOutOpensText {
    <# PURE. How many findings go as new or are opened again, in words: the number, the least when the count did not come to its end (About), or that it is not known. #>
    param([Parameter(Mandatory)][hashtable]$Change)
    if ($Change.About -and [long]$Change.Opens -eq 0) { return 'an unknown number' }
    $(if ($Change.About) { 'at least ' } else { '' }) + ([long]$Change.Opens).ToString('N0', [Globalization.CultureInfo]::InvariantCulture)
}

function Get-SIDataOutLargeChangeText {
    <#
        PURE. The numbers of a held sending in plain words, for the log, the run and the Guards page's record. -Why: the
        check could not be done; then there are no numbers and nothing to let go.
    #>
    param([hashtable]$Change, [string]$Why = '')
    $n = { param($v) ([long]$v).ToString('N0', [Globalization.CultureInfo]::InvariantCulture) }
    $t = 'held before the first row: '
    if ($Why) { $t += ('{0}. The next run asks again' -f $Why.Trim().TrimEnd('.')) }
    else {
        $t += ('{0} finding(s) would be closed in ServiceNow under their old entry; the limit is {1}. {2} are open there now. As new or opened again it would send {3}; there is no limit for those.' -f (& $n $Change.Closes), (& $n $Change.Limit), (& $n $Change.Open), (Get-SIDataOutOpensText -Change $Change))
        if ($Change.First) { $t += ' This is the first time that entries are closed because another one replaced them, so it waits for a person whatever the numbers are.' }
        if ($Change.Half) { $t += ' It would close more than half of what is open there.' }
        $t += $(if ($Change.Reported) { ' Ask Invardia before you let it go: a SuperAdmin does that' } else { ' A SuperAdmin of this installation looks at the numbers and lets it go' })
        $t += (' in the web app, Operations > Guards (safety checks); it then goes up to {0} closed. The web app can also be installed later' -f (& $n $Change.ClosesUpTo))
    }
    if ($Change.Since) { $t += ('. Held since {0} UTC' -f $Change.Since) }
    $t + '. Until then ServiceNow keeps what it has; nothing is lost. Machines and tasks go on as usual; the links between tasks and findings wait with the findings.'
}

function Get-SIDataOutReplacedDoneSql {
    <#
        The settings database: the old keys of @KeyList (a JSON array) were seen to arrive as closed because another entry
        replaced them (__d in the state row, read as Arrived by Get-SIDataOutStateMeta): they get no second close.
    #>
    @'
SET NOCOUNT ON;
UPDATE d SET RowJson = JSON_MODIFY(d.RowJson, '$.__d', '1')
FROM cfg.DataOutItem AS d JOIN (SELECT DISTINCT k FROM OPENJSON(@KeyList) WITH (k nvarchar(380) '$')) AS p ON p.k = d.ItemKey
WHERE d.OutputId = @OutputId AND ISJSON(d.RowJson) = 1;
'@
}

function Get-SIDataOutReplacedLedgerSql {
    <#
        READ-ONLY, the data database. What SecurityInsight's own ledger (sidata.CiFindingState) says about the findings of
        @KeyList (a JSON array of { i, c, k }: a number, the CI, the finding): per number that has a row, IsOpen = 1 when one
        of them is not closed -- open or reopened, in however many runs it was missing. No row = the ledger does not know it.
    #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.CiFindingState') IS NULL SELECT CAST(NULL AS int) AS Nr, 0 AS IsOpen WHERE 1 = 0;
ELSE BEGIN
    DECLARE @p TABLE (i INT NOT NULL, c NVARCHAR(450) NOT NULL, k NVARCHAR(256) NOT NULL);
    INSERT @p SELECT j.i, j.c, CONVERT(NVARCHAR(256), j.k) FROM OPENJSON(@KeyList) WITH (i INT, c NVARCHAR(450), k NVARCHAR(800)) AS j WHERE j.c IS NOT NULL AND j.k IS NOT NULL;
    SELECT x.i AS Nr, MAX(x.IsOpen) AS IsOpen FROM (
        SELECT p.i, CASE WHEN s.State = N'closed' THEN 0 ELSE 1 END AS IsOpen FROM @p AS p JOIN sidata.CiFindingState AS s ON s.OwnerKey = p.c AND s.FindingKey = p.k
        UNION ALL
        -- a finding kept under its asset, on this CI
        SELECT p.i, CASE WHEN s.State = N'closed' THEN 0 ELSE 1 END FROM @p AS p JOIN sidata.CiFindingState AS s ON s.CiId = p.c AND s.FindingKey = p.k AND s.OwnerKey <> p.c
    ) AS x GROUP BY x.i OPTION (RECOMPILE);
END;
'@
}

function Get-SIDataOutEarlierStartSql {
    <#
        READ-ONLY, the settings database. Were the findings of the item change log taken in for this output already (Done,
        cfg.InstallState @Mark = 'done'), from when the log has rows (FirstAt, $null = none; one seek in
        IX_ConnectorChange_ChangedAt), and how far an earlier run came with what it had found (Progress: ConvertTo-SIDataOutEarlierProgress).
    #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('cfg.InstallState') IS NULL OR OBJECT_ID('cfg.ConnectorChange') IS NULL OR OBJECT_ID('cfg.DataOutBatch') IS NULL OR OBJECT_ID('cfg.DataOutItem') IS NULL
    THROW 51570, 'the record of what was sent is not in this database yet', 1;
IF EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = @Mark AND Value = N'done') SELECT 1 AS Done, CAST(NULL AS datetime2(3)) AS FirstAt, CAST(NULL AS nvarchar(max)) AS Progress;
ELSE SELECT 0 AS Done, (SELECT MIN(ChangedAt) FROM cfg.ConnectorChange) AS FirstAt, (SELECT Value FROM cfg.InstallState WHERE Name = @Mark) AS Progress;
'@
}

function Get-SIDataOutEarlierPageSql {
    <#
        READ-ONLY, the settings database. ONE STRETCH OF TIME (@From up to @To) of the item change log, a range of
        IX_ConnectorChange_ChangedAt, which holds every column read here (no look-up in the table): per finding of this
        connector on one of the CIs of @KeyList the newest entry (ChangeId, 0 = none) that it was sent (Sent), sent in a run
        whose batch is on record (OnRecord), sent to @Target in a batch that ended complete (Arrived), and closed or taken
        out of scope (Ended; not in a batch on record that did not end complete: the target never got that one).
    #>
    @'
SET NOCOUNT ON;
SELECT c.ObjectKey AS ItemKey, MAX(c.ObjectName) AS Name,
       MAX(CASE WHEN s.IsSent = 1 THEN c.ChangeId ELSE 0 END) AS Sent,
       MAX(CASE WHEN s.IsSent = 1 AND b.RunId IS NOT NULL THEN c.ChangeId ELSE 0 END) AS OnRecord,
       MAX(CASE WHEN s.IsSent = 1 AND b.Whole = 1 AND c.TargetTable = @Target THEN c.ChangeId ELSE 0 END) AS Arrived,
       MAX(CASE WHEN c.Action IN (N'closed', N'out of scope') AND (b.RunId IS NULL OR b.Whole = 1) THEN c.ChangeId ELSE 0 END) AS Ended
FROM cfg.ConnectorChange AS c
CROSS APPLY (SELECT CASE WHEN c.Action IN (N'written', N'reopened', N'updated') THEN 1 ELSE 0 END AS IsSent) AS s
JOIN (SELECT DISTINCT k FROM OPENJSON(@KeyList) WITH (k nvarchar(400) '$')) AS p ON p.k = LEFT(c.ObjectKey, CHARINDEX(N'|', c.ObjectKey + N'|') - 1)
LEFT JOIN (SELECT RunId, MAX(CASE WHEN State = N'complete' THEN 1 ELSE 0 END) AS Whole FROM cfg.DataOutBatch
           WHERE OutputId = @OutputId AND ISNULL(Mode, N'') <> N'test' GROUP BY RunId) AS b ON b.RunId = c.RunId
WHERE c.ChangedAt >= CONVERT(datetime2(3), @From, 126) AND c.ChangedAt < CONVERT(datetime2(3), @To, 126)
  AND c.ConnectorName = @Connector AND CHARINDEX(N'|', c.ObjectKey) > 1
GROUP BY c.ObjectKey;
'@
}

function Get-SIDataOutEarlierMarkSql {
    <#
        The settings database: the findings of the item change log were taken in for this output (cfg.InstallState @Mark, @Value =
        'done'), or how far the reading came (@Value = ConvertTo-SIDataOutEarlierProgress). What is done stays done.
    #>
    @'
UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'data out' WHERE Name = @Mark AND Value <> N'done';
IF @@ROWCOUNT = 0 AND NOT EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = @Mark)
    INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (@Mark, @Value, N'data out');
'@
}

function ConvertTo-SIDataOutEarlierProgress {
    <# PURE. How far the reading of the item change log came (-Next, a UTC time), from when it started, for which table and connector, and what it found so far, as text: a line per finding. #>
    param([Parameter(Mandatory)][datetime]$Next, [string]$Since = '', [string]$Target = '', [string]$Connector = '', [Parameter(Mandatory)][System.Collections.IDictionary]$Found)
    $l = New-Object System.Collections.Generic.List[string]
    $l.Add(("v1`t{0}`t{1}`t{2}`t{3}" -f $Next.ToString('yyyy-MM-ddTHH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture), $Since, [uri]::EscapeDataString($Target), [uri]::EscapeDataString($Connector)))
    foreach ($k in $Found.Keys) { $e = $Found[$k]; $l.Add(("{0}`t{1}`t{2}`t{3}`t{4}`t{5}" -f [uri]::EscapeDataString([string]$k), [uri]::EscapeDataString([string]$e.Name), $e.Sent, $e.OnRecord, $e.Arrived, $e.Ended)) }
    $l -join "`n"
}

function ConvertFrom-SIDataOutEarlierProgress {
    <# PURE. ConvertTo-SIDataOutEarlierProgress read back: @{ Next; Since; Found }, or $null when the text is not whole or was read for another table or connector (then the reading starts again). #>
    param([string]$Text, [string]$Target = '', [string]$Connector = '')
    if (-not $Text) { return $null }
    $rows = $Text -split "`n"; $h = $rows[0] -split "`t"; $at = [datetime]::MinValue
    if ($h.Count -ne 5 -or $h[0] -ne 'v1' -or [uri]::UnescapeDataString($h[3]) -ne $Target -or [uri]::UnescapeDataString($h[4]) -ne $Connector -or -not [datetime]::TryParseExact($h[1], 'yyyy-MM-ddTHH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$at)) { return $null }
    $f = @{}
    for ($i = 1; $i -lt $rows.Count; $i++) {
        $c = $rows[$i] -split "`t"; if ($c.Count -ne 6) { return $null }
        $f[[uri]::UnescapeDataString($c[0])] = @{ Name = [uri]::UnescapeDataString($c[1]); Sent = [long]$c[2]; OnRecord = [long]$c[3]; Arrived = [long]$c[4]; Ended = [long]$c[5] }
    }
    @{ Next = $at; Since = $h[2]; Found = $f }
}

# =====================================================================================================================
#  THE IMPORT RESULT READ BACK (#914 b): ServiceNow's own result for the rows of one batch
# =====================================================================================================================

function Get-SISnowImportFeedbackPath {
    <# PURE. The aggregate request for the import set rows of -ImportSets (sys_ids from insertMultiple, or ISET numbers). #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][string[]]$ImportSets)
    $ids = @($ImportSets | Where-Object { $_ } | ForEach-Object { ([string]$_).Trim() } | Select-Object -Unique)
    $sys = @($ids | Where-Object { $_ -match '^[0-9a-fA-F]{32}$' })
    $num = @($ids | Where-Object { $_ -notmatch '^[0-9a-fA-F]{32}$' })
    $q = New-Object System.Collections.Generic.List[string]
    if ($sys.Count) { $q.Add('sys_import_setIN' + ($sys -join ',')) }
    if ($num.Count) { $q.Add('sys_import_set.numberIN' + ($num -join ',')) }
    if ($q.Count -eq 0) { return '' }
    '/api/now/stats/sys_import_set_row?sysparm_count=true&sysparm_group_by=sys_import_state&sysparm_query={0}' -f [uri]::EscapeDataString(($q -join '^NQ'))
}

function ConvertFrom-SISnowImportStats {
    <#
        PURE. The aggregate answer -> @{ Inserted; Updated; Ignored; Skipped; Errors; Pending; Other; Total }. A state the
        contract does not name is counted in Other (and in Total).
    #>
    param($Content)
    $c = [ordered]@{ Inserted = 0L; Updated = 0L; Ignored = 0L; Skipped = 0L; Errors = 0L; Pending = 0L; Other = 0L; Total = 0L }
    $res = @(); if ($Content -and $Content.PSObject.Properties['result']) { $res = @($Content.result) }
    foreach ($g in $res) {
        if ($null -eq $g) { continue }
        $n = 0L
        if ($g.PSObject.Properties['stats'] -and $g.stats -and $g.stats.PSObject.Properties['count']) { [void][long]::TryParse([string]$g.stats.count, [ref]$n) }
        $state = ''
        if ($g.PSObject.Properties['groupby_fields']) { foreach ($f in @($g.groupby_fields)) { if ($f -and [string]$f.field -eq 'sys_import_state') { $state = ([string]$f.value).ToLowerInvariant() } } }
        switch ($state) {
            'inserted' { $c.Inserted += $n } 'updated' { $c.Updated += $n } 'ignored' { $c.Ignored += $n } 'skipped' { $c.Skipped += $n }
            'error' { $c.Errors += $n } 'pending' { $c.Pending += $n } default { $c.Other += $n }
        }
        $c.Total += $n
    }
    [pscustomobject]$c
}

function Read-SISnowImportFeedback {
    <#
        ONE read-back of a batch's import result (Invoke-SISnowRequest; never throws): @{ Ok; Counts; Note }. The error rows
        that the standard IRE pattern reports as handled ('Row transform ignored by onBefore script' / 'Target record not
        found', #912 live note 2026-10-06) are not errors: up to 50 error rows are read and those are moved to Ignored. Not
        readable (no right on sys_import_set_row) = Ok false, Note says so -- a warning, never a failure.
    #>
    param([Parameter(Mandatory)]$Connection, [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$ImportSets, [scriptblock]$Sleeper)
    $path = Get-SISnowImportFeedbackPath -ImportSets $ImportSets
    if (-not $path) { return [pscustomobject]@{ Ok = $false; Counts = $null; Note = 'the batch names no import set -- nothing to read back' } }
    try {
        $r = Invoke-SISnowRequest -Connection $Connection -Method GET -Path $path -Sleeper $Sleeper
        if (-not $r.Ok) {
            $why = if ([int]$r.Status -in 401, 403) { 'the integration user may not read sys_import_set_row (the import result) -- give it read access to see the import result per batch' } else { [string]$r.Error }
            return [pscustomobject]@{ Ok = $false; Counts = $null; Note = $why }
        }
        $counts = ConvertFrom-SISnowImportStats -Content $r.Content
        if ($counts.Errors -gt 0) {
            $ids = @($ImportSets | Where-Object { $_ -match '^[0-9a-fA-F]{32}$' })
            if ($ids.Count) {
                $q = '/api/now/table/sys_import_set_row?sysparm_limit=50&sysparm_fields=sys_import_state,sys_import_state_comment&sysparm_query={0}' -f [uri]::EscapeDataString(('sys_import_setIN{0}^sys_import_state=error' -f ($ids -join ',')))
                $er = Invoke-SISnowRequest -Connection $Connection -Method GET -Path $q -Sleeper $Sleeper
                if ($er.Ok -and $er.Content -and $er.Content.PSObject.Properties['result']) {
                    $handled = @(@($er.Content.result) | Where-Object { $_ -and ([string]$_.sys_import_state_comment -match 'Row transform ignored|^Target record not found') }).Count
                    if ($handled -gt 0) { $counts.Errors -= $handled; $counts.Ignored += $handled }
                }
            }
        }
        [pscustomobject]@{ Ok = $true; Counts = $counts; Note = '' }
    } catch { [pscustomobject]@{ Ok = $false; Counts = $null; Note = $_.Exception.Message } }
}

function ConvertTo-SIDataOutTagText {
    <# PURE. A value that is a list of tag entries -- or that list kept as JSON text by the CI document -- as its ONE tag
       text (ConvertTo-SITagListText: 'name = value; ...', an inherited tag with ' (resource group)' / ' (subscription)');
       $null for every other value. #>
    param($Value)
    if ($null -eq $Value -or $Value -is [ValueType]) { return $null }
    if ($Value -is [string]) {
        $s = $Value.TrimStart()
        if (-not $s.StartsWith('[') -or $s.IndexOf('"name"', [StringComparison]::OrdinalIgnoreCase) -lt 0) { return $null }
        $parsed = $null
        try { $parsed = ConvertFrom-Json -InputObject $s } catch { return $null }
        if ($null -eq $parsed) { return $null }
        return (ConvertTo-SITagListText @($parsed))
    }
    # ONE tag: a list of one entry reaches here as the entry itself (a PowerShell function hands a one-item list back
    # unrolled) -- it is a tag list of one
    if ($Value -is [System.Collections.IDictionary] -or $Value -is [System.Management.Automation.PSCustomObject]) { return (ConvertTo-SITagEntryText $Value) }
    if (-not ($Value -is [System.Collections.IEnumerable])) { return $null }
    return (ConvertTo-SITagListText $Value)
}

function ConvertTo-SIDataOutWireValue {
    <#
        PURE. ONE DATE FORMAT for every column of every row (#914 decision 9): a date and time -- a [datetime], or text in ISO
        8601 -- is sent as UTC 'yyyy-MM-dd HH:mm:ss' (the format ServiceNow's import reads into a glide_date_time, the same as
        the staging status rows). ONE TAG TEXT (owner 2026-11-03: the tags go to a ServiceNow CI column): a list of tag
        entries ({ name, value }, an inherited one with its scope -- si_tags, si_tags_all, si_tags_inherited) is sent as the
        text 'name = value; ...' with ' (resource group)' / ' (subscription)' on an inherited tag (ConvertTo-SITagListText),
        never as JSON -- also when the CI document kept the list as JSON text. Every other value is returned as it is.
    #>
    param($Value)
    $tt = ConvertTo-SIDataOutTagText $Value
    if ($null -ne $tt) { return $tt }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) }
    if ($Value -is [string] -and $Value -match '^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:\d\d)?$') {
        $d = [datetime]::MinValue
        if ([datetime]::TryParse($Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) {
            return $d.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
        }
    }
    $Value
}