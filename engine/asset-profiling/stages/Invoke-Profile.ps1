#Requires -Version 5.1
<#
    Invoke-Profile.ps1

    PROFILE stage (ARCHITECTURE.md § 4). Runs AFTER Stage Classify --
    overlays AssetProfileBy* YAML rule matches onto the per-asset Verdict
    block produced by Classify. always-on (opt-in flag dropped).
    There is one rule engine; the legacy hardcoded catalog matches in
    Classify continue to produce per-source verdict columns, while Profile
    feeds the SIRules flat column and contributes to the final tier MIN.

    Three-pass execution per ARCHITECTURE.md § 9:
      1. COMPILE    -- load rules via Get-SIRuleSet
      2. BULK FETCH -- Build-SIRuleIndexes (one external call per kind)
      3. PER-ASSET  -- Invoke-SIRuleEval (O(1) index lookups)

    For each asset, ALL matched rules are collected (not first-match-wins) so
    SIRules is a complete audit trail. Verdict updates:
      Verdict.SI_RuleMatches = @($matchedRule, ...)   -- ordered, full detail
      Verdict.SI_RuleTier    = MIN(rule.set.tier across matches) | $null
      Verdict.SI_Tier        = MIN(Verdict.SI_Tier, Verdict.SI_RuleTier)
      Verdict.SI_RuleTags    = unique flattened set of tags from matched rules
#>

function Get-SIProfileUnread {
    <# PURE. What the rule indexes could not read: @{ NotRead; Prefix }. A whole index = the Summary begins with INCOMPLETE (the run
       is partial, nothing is closed); part of one = said on the run's END record (NotRead), the rest is used. #>
    param($IndexStats)
    $whole = New-Object System.Collections.Generic.List[string]; $part = New-Object System.Collections.Generic.List[string]
    if ($IndexStats) { foreach ($k in $IndexStats.Keys) { $s = $IndexStats[$k]; if ($s.Unread) { if ($s.UnreadWhole) { $whole.Add([string]$s.Unread) } else { $part.Add([string]$s.Unread) } } } }
    $prefix = ''
    if ($whole.Count) { $prefix += 'INCOMPLETE: {0} could not be read -- what depends on it is unknown for this run, not absent. ' -f ($whole -join '; ') }
    if ($part.Count)  { $prefix += 'NOT READ: {0} -- what those rules find is unknown for this run, not absent. ' -f ($part -join '; ') }
    [pscustomobject]@{ Prefix = $prefix; NotRead = [string[]]@($part | ForEach-Object { '{0} could not be read -- what those rules find is unknown for this run, not absent' -f $_ }) }
}

function Get-SIProfileExceptionStop {
    <# PURE. The line a run's endpoint profile stops with when the per-server software exceptions could not be read. #>
    param([string]$Reason)
    'The endpoint profile was NOT stored this run: the per-server software exceptions could not be read ({0}). Profiling without them would change the tier of a server an Admin excepted a detection on; every device keeps its last good profile and the next run tries again.' -f $Reason
}

function Invoke-SIProfile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$RunContext
    )

    $engine = $RunContext.Engine
    Write-SIInfo ("engine={0}" -f $engine)

    # Resolve helpers from this script's location
    $sharedRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $sharedRoot 'shared\Get-SIRuleSet.ps1')
    . (Join-Path $sharedRoot 'shared\RuleEval.ps1')
    . (Join-Path $sharedRoot 'shared\RuleIndexes.ps1')
    . (Join-Path $sharedRoot 'shared\CmdbFieldPrecedence.ps1')

    # ---- Pass 1: COMPILE ----
    # a rule file with a mistake: named on the run's END record too (NotRead), not only in the log
    $ruleBook = New-SIRuleFileBook
    $rules = Get-SIRuleSet -Engine $engine -Book $ruleBook
    $brokenRules = [string[]]@($ruleBook.Broken.Values | Sort-Object { $_.Key } | ForEach-Object { 'the rule file {0} has a mistake ({1}) and was not used in this step' -f $_.File, $_.Why })
    Write-SIInfo ("compile: {0} rules loaded" -f $rules.Count)

    # ---- Read assets from Classify-stage staging (preserves the per-source
    # verdict block produced upstream so Profile only OVERLAYS rule matches).
    $siRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
    . (Join-Path $siRoot 'engine\asset-profiling\storage\StagingBlob.ps1')
    $records = @(Read-SIStageShards -Context $RunContext.StorageContext `
                                    -ContainerName $RunContext.StagingContainer `
                                    -RunId $RunContext.RunId `
                                    -Stage 'Classify' `
                                    -ReplicaIndex ([int]$RunContext.ShardIndex))
    Write-SIInfo ("{0} records read from Classify staging" -f $records.Count)

    if ($rules.Count -eq 0 -or $records.Count -eq 0) {
        $indexStats = $null
        # the azure engine's records still carry the tags they inherit (resource group / subscription / management
        # groups) without a single rule: the parent-chain index is data on the CI (Build-SIRuleIndexes)
        if ($engine -eq 'azure' -and $records.Count -gt 0) {
            $indexStats = Build-SIRuleIndexes -Engine $engine -Rules @() -Assets $records -RunContext $RunContext
            foreach ($k in $indexStats.Keys) {
                $s = $indexStats[$k]
                if ($s.Built) { Write-SIInfo ("index '{0}' built ({1} entries, {2} ms)" -f $k, $s.Rows, $s.Ms) }
                else          { Write-SIInfo ("index '{0}' NOT built ({1})" -f $k, $s.Error) }
            }
        }
        $unread = Get-SIProfileUnread -IndexStats $indexStats
        return [pscustomobject]@{
            Stage         = 'Profile'
            Engine        = $engine
            RulesLoaded   = $rules.Count
            AssetsScanned = $records.Count
            Matched       = 0
            NoMatch       = $records.Count
            NotRead       = [string[]](@($unread.NotRead) + @($brokenRules) | Where-Object { $_ })
            Summary       = $unread.Prefix + ('{0} rules x {1} assets -> 0 matched (skipped)' -f $rules.Count, $records.Count)
        }
    }

    # ---- Pass 2: BULK FETCH ----
    $indexStats = Build-SIRuleIndexes -Engine $engine -Rules $rules -Assets $records -RunContext $RunContext
    foreach ($k in $indexStats.Keys) {
        $s = $indexStats[$k]
        if ($s.Built) { Write-SIInfo ("index '{0}' built ({1} entries, {2} ms)" -f $k, $s.Rows, $s.Ms) }
        else          { Write-SIInfo ("index '{0}' NOT built ({1})" -f $k, $s.Error) }
    }

    # ---- Pass 2.1: PER-SERVER SOFTWARE EXCEPTIONS (#1219, Pro) ----
    # An Admin marked one rule's match of one software a false positive on one CI (sidata.CiSoftwareException): that rule does
    # not look at that software on the CI's Defender devices (Test-SIKind_hasSoftwareInstalled). None in force (or no
    # database) = an empty index = every rule exactly as before (a database without the table answers no rows).
    # A FAILED read uses the LAST GOOD read (owner 2026-11-17; Read-SIDeviceSoftwareExceptions, said as a warning) -- never a
    # profile without the exceptions an Admin set. Only when there is no last good copy either does the endpoint profile stop
    # before anything is written (every device keeps its last good profile; Get-SIProfileExceptionStop).
    if ($engine -eq 'endpoint') {
        $_swxError = $null
        try {
            if (-not (Get-Command -Name Read-SIDeviceSoftwareExceptions -ErrorAction SilentlyContinue)) { . (Join-Path (Split-Path -Parent $sharedRoot) '_shared\SI-SoftwareException.ps1') }
            $_swx = Read-SIDeviceSoftwareExceptions
            if ($_swx.Error) { $_swxError = [string]$_swx.Error }
            elseif ($_swx.FromCache) { Write-SIWarn ('per-server software exceptions could not be read ({0}) -- the last good read{1} is applied this run, so every excepted detection stays excepted' -f $_swx.ReadError, $(if ($_swx.CacheAt) { ' (' + ([string]$_swx.CacheAt) + ' UTC)' } else { '' })) }
            if (-not $_swx.Error -and $_swx.Index.Count -gt 0) {
                $script:SIRuleIndexes['softwareExceptions'] = $_swx.Index
                $script:SIRuleIndexes['softwareExceptionsApplied'] = @{}
                Write-SIInfo ('per-server software exceptions: {0} device(s) carry one' -f $_swx.Index.Count)
            }
        } catch { $_swxError = $_.Exception.Message }
        if ($null -ne $_swxError) {
            $_stop = Get-SIProfileExceptionStop -Reason $_swxError
            Write-SIWarn $_stop
            throw $_stop
        }
    }

    # ---- Pass 2.5: BUCKET RULES BY OS CLASS ----
    # Pre-bucket rules by OS class so the per-asset loop iterates only the rules
    # relevant to that asset's OS instead of scanning all $rules and skipping
    # via inline `osPlatformScope` check (was 543/559 server-only rules being
    # skipped per workstation × 5K assets = ~2.7M wasted iterations).
    # Each bucket = (rules with NO scope, run on every asset) +
    # (rules whose scope contains that class). Unscoped rules are pointer-shared
    # across all buckets, not duplicated.
    $_osClasses = @('WindowsServer','WindowsClient','Linux','macOS','iOS','Android','IoT','Other')
    $rulesByOsClass = @{}
    foreach ($_c in $_osClasses) { $rulesByOsClass[$_c] = New-Object System.Collections.ArrayList }
    $_unscopedCount = 0
    foreach ($rule in $rules) {
        $scope = @($rule.osPlatformScope)
        if ($scope.Count -eq 0 -or ($scope.Count -eq 1 -and [string]::IsNullOrWhiteSpace([string]$scope[0]))) {
            $_unscopedCount++
            foreach ($_c in $_osClasses) { [void]$rulesByOsClass[$_c].Add($rule) }
        } else {
            foreach ($_c in $scope) {
                $_ck = [string]$_c
                if ($rulesByOsClass.ContainsKey($_ck)) { [void]$rulesByOsClass[$_ck].Add($rule) }
            }
        }
    }
    $_bucketSummary = ($_osClasses | ForEach-Object { '{0}={1}' -f $_, $rulesByOsClass[$_].Count }) -join ' '
    Write-SIInfo ("rule buckets: unscoped={0} | {1}" -f $_unscopedCount, $_bucketSummary)

    # ---- Pass 3: PER-ASSET (collect ALL matches, not first-wins) ----
    $matchedAssets = 0; $noMatchAssets = 0; $totalMatches = 0
    $perRuleHits   = @{}   # per-rule-name fire counter for visibility
    $perRuleMs     = @{}   # cumulative time per rule -- spotting slow rules
    $skipScope     = 0     # rules skipped because osPlatformScope didn't match the asset
    $_totalRules   = $rules.Count
    $_total = $records.Count; $_i = 0
    Reset-SIProgress -Label "ProfileRuleEval-$engine" -ErrorAction SilentlyContinue
    $_ruleSw = [System.Diagnostics.Stopwatch]::new()
    foreach ($r in $records) {
        $_i++
        try { Write-SIProgress -Label "ProfileRuleEval-$engine" -Index $_i -Total $_total } catch { }
        $matches = New-Object System.Collections.ArrayList

        # Coarse OS class for fast per-rule scope filtering. Computed ONCE per
        # asset to pick the pre-built bucket. Reads MDE_OSPlatform / ENTRA_OS /
        # EG_OS via Get-SIAssetField -- same source as the existing osPlatform
        # rule kind. Possible values:
        # WindowsServer / WindowsClient / Linux / macOS / iOS / Android / IoT / Other.
        $assetOsClass = Get-SIAssetOsClass -Asset $r
        # Pull the pre-bucketed rule list for this asset's OS class. Unknown
        # classes fall back to 'Other' bucket (only unscoped rules).
        $_assetRules = if ($rulesByOsClass.ContainsKey($assetOsClass)) { $rulesByOsClass[$assetOsClass] } else { $rulesByOsClass['Other'] }
        $skipScope += ($_totalRules - $_assetRules.Count)

        foreach ($rule in $_assetRules) {
            $_ruleSw.Restart()
            $hit = Invoke-SIRuleEval -Asset $r -Rule $rule
            $_ruleSw.Stop()
            $_rkey = [string]$rule.Id
            if ($perRuleMs.ContainsKey($_rkey)) { $perRuleMs[$_rkey] += $_ruleSw.Elapsed.TotalMilliseconds }
            else                                 { $perRuleMs[$_rkey] = $_ruleSw.Elapsed.TotalMilliseconds }
            if (-not $hit) { continue }
            $totalMatches++
            $set = $hit.Set
            $_m = [pscustomobject]@{
                RuleId       = [string]$hit.RuleId
                DetectionId  = [string]$hit.DetectionId
                Tier         = if ($null -ne $set.Tier)         { [int]$set.Tier }              else { $null }
                Purpose      = if ($set.Purpose)                { [string]$set.Purpose }        else { $null }
                Category     = if ($set.Category)               { [string]$set.Category }       else { $null }
                Tags         = if ($set.Tags)                   { @($set.Tags) }                else { @() }
                # v2.2.274 -- gate cmdb propagation on $global:SI_EnableCmdbProvider.
                # When CMDB is not configured for the tenant, ignore set.cmdbId / set.cmdbName
                # from rule Set blocks. Otherwise a locked rule that accidentally carries
                # cmdbId=1 (placeholder/example data) would mis-stamp every matched asset
                # with a fictional cmdb identity, polluting SI_*_Profile_CL.cmdbId across
                # the whole tenant and inflating Reconcile mismatches.
                cmdbId       = if ($global:SI_EnableCmdbProvider -and $set.cmdbId)   { [string]$set.cmdbId }   else { $null }
                cmdbName     = if ($global:SI_EnableCmdbProvider -and $set.cmdbName) { [string]$set.cmdbName } else { $null }
            }
            # A rule's OVERRIDE of the CMDB record's criticality / data sensitivity (operator, 2026-10-05: the rule wins).
            # Same gate as cmdbId; added only when the rule sets it, so SIRules stays as it was for every other rule.
            if ($global:SI_EnableCmdbProvider) {
                foreach ($_of in @('cmdbCriticality', 'cmdbDataSensitivity')) {
                    $_ov = Get-SICmdbSetValue $set $_of
                    if ($_ov) { Add-Member -InputObject $_m -MemberType NoteProperty -Name $_of -Value $_ov -Force }
                }
            }
            [void]$matches.Add($_m)
            # per-rule fire counter
            $rkey = ('{0}/{1}' -f $hit.RuleId, $hit.DetectionId)
            if ($perRuleHits.ContainsKey($rkey)) { $perRuleHits[$rkey]++ } else { $perRuleHits[$rkey] = 1 }
        }

        # ONE MACHINE, ONE TIER (operator, 2026-10-02: "it must also work with classification so it gets same tier").
        # An Azure VM / Arc machine that IS a Defender device takes that device's tier: measured, host1 / dc-a / dc-b were
        # tier 0 as devices and tier 3 as VMs. The device's classification is the complete one -- endpoint rules already
        # read the VM's Azure tags -- so only the VM side looks across; the device never reads the VM back, so a merged
        # tier can never hold itself in place. Recorded as a rule match, so SIRules says why.
        if ($engine -eq 'azure' -and -not $global:SI_DisableEndpointAzureCorrelation) {
            $_azId = [string](Get-SIAssetField -Asset $r -Name 'AZ_ResourceId')
            # 🔴 [regex]::IsMatch, NEVER -match: this loop's rule-match list is a variable named $matches, which -match overwrites
            # with its capture hashtable -- measured 2026-10-02, the staging write then failed on every azure run.
            if ([regex]::IsMatch($_azId, '/providers/microsoft\.(compute/virtualmachines|hybridcompute/machines)/[^/]+$', 'IgnoreCase')) {
                if (-not (Test-Path -Path 'function:Get-SIEndpointDeviceForAzureResource')) {
                    . (Join-Path $sharedRoot 'shared\EndpointAzureCorrelationCache.ps1')
                }
                try {
                    $_same = Get-SISameMachineTierMatch -Device (Get-SIEndpointDeviceForAzureResource -AzureResourceId $_azId)
                    if ($_same) { [void]$matches.Add($_same); $totalMatches++ }
                } catch { }   # a missing link must never fail profiling -- the VM keeps its own tier
            }
        }
        # Logon-graph tier inheritance is now a NATIVE rule:
        # asset-profiling-enrichment/endpoint/AssetProfileByLogonUser.locked.yaml
        # uses kind=mostFrequentUserTier to read Metadata.MostFrequentUserTier
        # (stamped by Enrich/Get-SIBulkDeviceUserCorrelation) and emits a tier set.

        # Ensure $r has a Verdict object to overlay onto (Classify writes one;
        # if missing for any reason create a minimal pscustomobject so
        # Add-Member works uniformly).
        $verdict = $r.Verdict
        if ($null -eq $verdict) {
            $verdict = [pscustomobject]@{ SI_Tier = $null; SI_Status = 'no-classify-verdict' }
            if ($r.PSObject.Properties['Verdict']) { $r.Verdict = $verdict }
            else { Add-Member -InputObject $r -MemberType NoteProperty -Name 'Verdict' -Value $verdict -Force }
        }

        # SI_RuleMatches: array of matched rules (empty when none).
        $matchArr = @($matches)
        Add-Member -InputObject $verdict -MemberType NoteProperty -Name 'SI_RuleMatches' -Value $matchArr -Force

        # SI_RuleTier: MIN tier across matched rules (or $null when no rule
        # supplied a tier). Excludes nulls so a matched rule without `set.tier`
        # doesn't pin the asset to T0.
        $ruleTier = $null
        foreach ($m in $matchArr) {
            if ($null -eq $m.Tier) { continue }
            if ($null -eq $ruleTier -or $m.Tier -lt $ruleTier) { $ruleTier = [int]$m.Tier }
        }
        Add-Member -InputObject $verdict -MemberType NoteProperty -Name 'SI_RuleTier' -Value $ruleTier -Force

        # SI_RuleTags: flattened unique set across matches.
        $tagSet = New-Object System.Collections.Generic.HashSet[string]
        foreach ($m in $matchArr) {
            foreach ($t in $m.Tags) {
                if (-not [string]::IsNullOrWhiteSpace([string]$t)) { [void]$tagSet.Add([string]$t) }
            }
        }
        Add-Member -InputObject $verdict -MemberType NoteProperty -Name 'SI_RuleTags' -Value (@($tagSet) | Sort-Object) -Force

        # Final tier = MIN(existing Verdict.SI_Tier, SI_RuleTier). Existing tier
        # stays when no rule contributed (ruleTier = $null).
        # explicit $null guard on $verdict.SI_Tier BEFORE [int] cast.
        # Without this, PowerShell evaluates [int]$null = 0 (no exception, just
        # silent coercion), making $existing=0, and MIN(3, 0) = 0 -- so any
        # asset where Classify left SI_Tier=null would land Tier=0 even when
        # the matched rule clearly emitted Tier=3. (Task #113 root cause.)
        if ($null -ne $ruleTier) {
            $existing = $null
            if ($verdict.PSObject.Properties['SI_Tier'] -and $null -ne $verdict.SI_Tier) {
                try { $existing = [int]$verdict.SI_Tier } catch { $existing = $null }
            }
            $final = if ($null -eq $existing) { $ruleTier } elseif ($ruleTier -lt $existing) { $ruleTier } else { $existing }
            $verdict.SI_Tier = $final
        }

        # Stamp first-match cmdbId onto record top-level so Reconcile sees it (the KEY that picks the CMDB record).
        $firstWithCmdb = $matchArr | Where-Object { $_.cmdbId } | Select-Object -First 1
        if ($firstWithCmdb) {
            if (-not $r.PSObject.Properties['cmdbId']) {
                Add-Member -InputObject $r -MemberType NoteProperty -Name 'cmdbId' -Value ([string]$firstWithCmdb.cmdbId) -Force
            } elseif ([string]::IsNullOrWhiteSpace([string]$r.cmdbId)) {
                $r.cmdbId = [string]$firstWithCmdb.cmdbId
            }
        }
        # RULE OVERRIDES of the CMDB record (cmdbName / cmdbCriticality / cmdbDataSensitivity), each with its source
        # 'rule:<RuleId>'. Reconcile fills only what is still empty, so rule > CMDB record > nothing, field by field.
        # The values are already gated on SI_EnableCmdbProvider when the match objects were built above.
        [void](Set-SIRuleCmdbOverrides -Record $r -RuleMatches $matchArr)

        if ($matchArr.Count -gt 0) { $matchedAssets++ } else { $noMatchAssets++ }
    }
    Write-SIInfo ("per-asset eval: assets-matched={0} no-match={1} total-matches={2}" -f $matchedAssets, $noMatchAssets, $totalMatches)
    try {
        if ($script:SIRuleIndexes -is [System.Collections.IDictionary] -and $script:SIRuleIndexes['softwareExceptionsApplied'] -and $script:SIRuleIndexes['softwareExceptionsApplied'].Count -gt 0) {
            Write-SIInfo ('per-server software exceptions: {0} software match(es) of a rule were left out on the server an Admin excepted them for' -f $script:SIRuleIndexes['softwareExceptionsApplied'].Count)
        }
    } catch { }
    # #1219 the software detections with path / install-kind / version conditions: how many devices they were evaluated for,
    # and how many matched by name only because their software evidence was unknown (said, never a silent tier drop)
    try {
        $srh = $null; $srf = $null
        if ($script:SIRuleIndexes -is [System.Collections.IDictionary]) { $srh = $script:SIRuleIndexes['softwareRuleHits']; $srf = $script:SIRuleIndexes['softwareRuleFallbacks'] }
        if ($srh -and $srh.Count -gt 0) {
            $nf = 0; if ($srf) { $nf = $srf.Count }
            $line = 'software rule conditions (path / install kind / version): evaluated for {0} device(s)' -f $srh.Count
            if ($nf -gt 0) {
                $why = @($srf.Values | Group-Object | Sort-Object Count -Descending | ForEach-Object { '{0} {1}' -f $_.Count, $_.Name }) -join ', '
                $line += ('; {0} device(s) matched by name only because their software evidence is unknown ({1}) -- their tier from these rules is as before' -f $nf, $why)
            }
            Write-SIInfo $line
        }
    } catch { }
    # per-rule fire breakdown so operators see WHICH rules fired
    if ($perRuleHits.Count -gt 0) {
        Write-SIInfo 'rule-fire summary:'
        foreach ($k in ($perRuleHits.Keys | Sort-Object { -$perRuleHits[$_] })) {
            Write-SIInfo ('  {0,5}x  {1}' -f $perRuleHits[$k], $k)
        }
    }
    # rule-time summary -- top-20 rules by cumulative ms across
    # all assets in this Pass 3. Helps spot the one expensive `kind:` (kustoSets,
    # hasAzureTagDirectOrParent, big nameMatches regex set, etc.).
    if ($perRuleMs.Count -gt 0) {
        $topN = 20
        $totalRuleMs = ($perRuleMs.Values | Measure-Object -Sum).Sum
        Write-SIInfo ('rule-time summary (top {0} by cumulative ms; total={1:N0} ms across all rules):' -f $topN, $totalRuleMs)
        $ranked = $perRuleMs.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First $topN
        foreach ($entry in $ranked) {
            $pct = if ($totalRuleMs -gt 0) { 100 * $entry.Value / $totalRuleMs } else { 0 }
            $avgMs = $entry.Value / [Math]::Max($records.Count, 1)
            Write-SIInfo ('  {0,8:N0} ms  ({1,5:N1}%)  avg/asset={2,5:N1} ms  {3}' -f $entry.Value, $pct, $avgMs, $entry.Key)
        }
    }

    $unread = Get-SIProfileUnread -IndexStats $indexStats

    # Re-write enriched records back to Classify staging
    Write-SIStageShard -Context $RunContext.StorageContext `
                       -ContainerName $RunContext.StagingContainer `
                       -RunId $RunContext.RunId `
                       -Stage 'Classify' `
                       -ShardIndex 0 `
                       -ReplicaIndex ([int]$RunContext.ShardIndex) `
                       -Records $records | Out-Null

    return [pscustomobject]@{
        Stage         = 'Profile'
        Engine        = $engine
        RulesLoaded   = $rules.Count
        AssetsScanned = $records.Count
        Matched       = $matchedAssets
        NoMatch       = $noMatchAssets
        TotalMatches  = $totalMatches
        IndexStats    = $indexStats
        ScopeSkipped  = $skipScope
        NotRead       = [string[]](@($unread.NotRead) + @($brokenRules) | Where-Object { $_ })
        Summary       = $unread.Prefix + ('{0} rules x {1} assets -> {2} assets matched ({3} total rule-matches, {4} rule-evals skipped via osPlatformScope)' -f $rules.Count, $records.Count, $matchedAssets, $totalMatches, $skipScope)
    }
}
