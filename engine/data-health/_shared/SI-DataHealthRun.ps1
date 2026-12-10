#Requires -Version 5.1
<#
    SECURITYINSIGHT PRO -- the data health cycle behind seams (the reads, the database, the clock, the random pick, the
    telemetry), so the whole cycle is tested on fixtures. The real reads are wired in ..\Invoke-SIDataHealth.ps1.

    -Sources (RUN-WEIGHT-1, 2026-12-01 -- no source is listed whole any more): a hashtable, one entry per source id of
    Get-SIDataHealthSourceCatalog, each @{
        Count = { param($NewestCollection) } -> how many records the source holds (its own cheap count: Graph $count, a
                Resource Graph count, an advanced hunting count -- never a listing); used only when the collection recorded
                no count of its own (Get-SIDataHealthProducerCount). $null or a throw = the count cannot be read.
        ById  = { param([string[]]$Keys) } -> the records of those keys the source still holds, as @{ Key ('<provider>:<id>',
                lower-case); Name; Created; Modified; Values = @{ <source field> = value } } -- or @{ Rows; Failed = the keys
                whose read failed }. A key the source does not answer for (deleted since) is simply not in the rows.
        AdjustProducer (optional) = { param([long]$Count) } -> the producer's count in the collection's scope (Entra apps:
                Microsoft's own service principals off unless SI_IncludeFirstPartySpns).
        SampleWhenCountEmpty (optional, 3.1.84) = $true -> the source's own count can answer short (Defender for Cloud:
                Resource Graph no longer answers for some subscriptions); a 0 from it while the collection holds records
                is checked by the by-id read of the sample -- records found there = the count is not used, the fields are
                judged (Get-SIDataHealthSourceJudgement -CountShort); none found = the source is empty (anomalous, as before). }
    A source whose count or sample cannot be read (a throw), or one left out, is NOT CHECKED with the reason -- never "ok".
    -SampleSize: how many stored records per source are read by id (default 50, Get-SIDataHealthSampleSize); also the
    devices of check (b).
    -Defender: { param([string[]]$MdeIds) } -> MdeId -> the CVEs (ids, or @{ Cve; LastModified; Published }; a machine whose read failed: $null). Left out = check (b)
    and the 'vulnerabilities' source are not checked.
    -Invoke: the Pro database (stored records, the population of (b), the state, the writes).
    The stored findings of (b) are read WHOLE or the 'vulnerabilities' source is NOT CHECKED (#1185): a read that ends early
    is never compared, so it can never show present findings as missing.
#>

function Invoke-SIDataHealthCycle {
    <#
        One cycle. Never changes anything outside the Pro database. Returns @{ Results; Problems; Cycle; State; Previous;
        Overrides; Written; CycleId; Wire; Telemetry }.
          -Globals   the settings (margins) -- default the run's globals
          -Seed      the random pick (tests)
          -SendTelemetry { param($Record) } -> @{ Status }: the health record's transport (default: none -- the caller wires it)
    #>
    param([Parameter(Mandatory)][hashtable]$Sources, [scriptblock]$Defender, [scriptblock]$Invoke, [System.Collections.IDictionary]$Globals,
          [datetime]$NowUtc = [datetime]::UtcNow, [AllowNull()]$Seed, [switch]$DryRun, $TelemetryContext, [scriptblock]$SendTelemetry,
          # CR2: { param($Report, $Cve, $LastModified) } -> would that report keep the CVE (its own exclusions)? Not given = all.
          [scriptblock]$InScope,
          # why the caller built no -TelemetryContext (Get-SIDataHealthSendSkipReason) -- said in the log, never silent
          [AllowNull()][AllowEmptyString()][string]$TelemetrySkipReason,
          # #1185: the pauses (seconds) before the stored findings are read again after a short or failed read; -Sleep the pause (tests)
          [int[]]$StoredReadWaits = @(15, 60), [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s },
          # #1201: what the check judged and why it ran (Get-SIDataHealthJudged) -- kept in the cycle's summary; $null = not said
          [AllowNull()]$Judged,
          # RUN-WEIGHT-1: the fixed sample per source (and of check (b)'s devices) -- a parameter, never a cap in a path that scales
          [int]$SampleSize = 50,
          [scriptblock]$Log = { param($level, $msg) Write-Host ("[{0}] {1}" -f $level, $msg) })
    $margins = Get-SIDataHealthMargins -Globals $Globals
    $results = New-Object System.Collections.Generic.List[object]
    $problems = New-Object System.Collections.Generic.List[object]
    $started = $NowUtc.ToUniversalTime()
    $seedN = 0
    $nextSeed = { if ($null -eq $Seed) { $null } else { [int]$Seed + $script:dhSeedN } }
    $script:dhSeedN = 0
    $addResult = {
        # $drift (#747): the part of missing + mismatches explained by a change in the source after the collection
        # $allowed (RUN-WEIGHT-1): the margin of a source judged by its count (Get-SIDataHealthSourceJudgement); $null = of $sampled
        param($kind, $name, $label, $sampled, $found, $missing, $mism, $margin, $verdict, $reason, $drift = 0, $allowed = $null)
        if ($null -eq $allowed) { $allowed = Get-SIDataHealthAllowed -Sampled ([long]$sampled) -Margin $margin }
        $results.Add([pscustomobject]@{ Kind = $kind; Name = $name; Label = $label; Sampled = [long]$sampled; Found = [long]$found; Missing = [long]$missing
            FieldMismatches = [long]$mism; Drift = [long]$drift; Margin = $margin; MarginPercent = [double]$margin.Percent; MarginMinimum = [int]$margin.Minimum
            Allowed = [long]$allowed; Verdict = $verdict; Reason = [string]$reason })
    }
    $joinWhy = { param($a, $b) @(@([string]$a, [string]$b) | Where-Object { $_ }) -join '; ' }
    $canRead = [bool]$Invoke
    # ---------------- (a) collections: the COUNT + a fixed SAMPLE read by id (RUN-WEIGHT-1) ----------------
    # the counts the collections recorded when they read the sources -- read once; none / unreadable = each source's own count
    $mark = $null
    if ($canRead) { try { $mr = @(Read-SIDataHealthRows -Invoke $Invoke -Sql (Get-SIDataHealthProducerMarkSql)) | Select-Object -First 1; $mark = ConvertFrom-SIDataHealthProducerMark ([string](Get-SIDataHealthItem $mr 'Value')) } catch { $mark = $null } }
    foreach ($s in (Get-SIDataHealthSourceCatalog)) {
        if ($s.Id -eq 'vulnerabilities') { continue }
        $m = $margins[$s.Id]
        if (-not $Sources.ContainsKey($s.Id) -or $null -eq $Sources[$s.Id]) { & $addResult 'source' $s.Id $s.Label 0 0 0 0 $m 'not-used' ('the source {0} is not configured for the check' -f $s.Label); continue }
        if (-not $canRead) { & $addResult 'source' $s.Id $s.Label 0 0 0 0 $m 'not-checked' 'no Pro database -- the newest collection cannot be read'; continue }
        $seam = $Sources[$s.Id]
        try {
            $types = ConvertTo-SIDataHealthJsonArray -Items @($s.StoredTypes)
            $feed = @(Read-SIDataHealthRows -Invoke $Invoke -Sql (Get-SIDataHealthFeedCountSql) -Params @{ Provider = $s.Provider; RecordTypes = $types; ActiveDays = [int]$s.ActiveDays }) | Select-Object -First 1
            $newest = Get-SIDataHealthItem $feed 'CollectionTime'
            $storedCount = 0L; $sc = Get-SIDataHealthItem $feed 'Records'; if ($null -ne $sc -and "$sc" -match '^\d+$') { $storedCount = [long]"$sc" }
            # 3.1.85: the newest COMPLETE collection is older than the newest records of the source (the newer collections were
            # not complete) -- its records and count are not today's: NOT CHECKED, never compared with today's source count
            $stale = Test-SIDataHealthStaleCollection -NewestGood $newest -NewestStored (Get-SIDataHealthItem $feed 'NewestStored')
            if ($stale) {
                & $addResult 'source' $s.Id $s.Label 0 0 0 0 $m 'not-checked' ('the newest complete {0} collection is from {1:yyyy-MM-dd HH:mm} UTC; the newer ones were incomplete -- see the collection log' -f $s.Label, (ConvertTo-SIDataHealthUtc $newest))
                continue
            }
            # THE COUNT: the producer's (the collection's own, same collection), else the source's own cheap count
            $count = Get-SIDataHealthProducerCount -Source $s -Mark $mark -NewestCollection $newest
            $countFrom = 'the collection''s own count'
            if ($null -ne $count -and (Get-SIDataHealthItem $seam 'AdjustProducer')) { $count = & (Get-SIDataHealthItem $seam 'AdjustProducer') ([long]$count) }
            if ($null -eq $count) {
                $countFrom = 'the source''s count'
                # no collection of the source here: counted as of now (only whether the source holds anything is asked)
                $at = $newest; if ($null -eq (ConvertTo-SIDataHealthUtc $newest)) { $at = $NowUtc.ToUniversalTime() }
                $count = & (Get-SIDataHealthItem $seam 'Count') $at
                if ($null -eq $count -or -not ("$(@($count)[0])" -match '^-?\d+$')) { throw ('the source''s count could not be read') }
            }
            $count = [long][Math]::Max(0L, [long]"$(@($count)[0])")
            if ($null -eq (ConvertTo-SIDataHealthUtc $newest)) {
                # this install holds no collection of the source: nothing to compare (an empty source is simply ok)
                if ($count -eq 0) { & $addResult 'source' $s.Id $s.Label 0 0 0 0 $m 'ok' '' }
                else { & $addResult 'source' $s.Id $s.Label 0 0 0 0 $m 'not-used' ('SecurityInsight holds no collection of this source here ({0} record(s) in the source)' -f $count) }
                continue
            }
            # THE SAMPLE: a fixed number of the newest collection's records, read by id from the source
            $cmp = $null; $whole = $false; $failedN = 0; $goneN = 0; $keys = @(); $present = @(); $notUsedN = 0; $notUsedSubs = 0
            # 3.1.84: a source whose own count can answer short (-Sources.<id>.SampleWhenCountEmpty -- Defender for Cloud: Resource
            # Graph no longer answers for some subscriptions, the collection read them from the assessments API) is still read by
            # id when that count says 0 while the collection holds records: the by-id read asks both paths, and only when it too
            # finds none of the sampled records is the source empty (the rule before)
            $sampleOnEmpty = [bool]((Get-SIDataHealthItem $seam 'SampleWhenCountEmpty') -and $countFrom -ne 'the collection''s own count' -and $storedCount -gt 0)
            if ($count -gt 0 -or ($count -eq 0 -and $sampleOnEmpty)) {
                $script:dhSeedN++
                $sd = & $nextSeed; if ($null -eq $sd) { $sd = (New-Object System.Random).Next() }
                $size = Get-SIDataHealthSampleSize -Count ([Math]::Max($storedCount, 1L)) -Size $SampleSize
                $keys = @(Read-SIDataHealthRows -Invoke $Invoke -Sql (Get-SIDataHealthStoredSampleSql) -Params @{ Provider = $s.Provider; RecordTypes = $types; ActiveDays = [int]$s.ActiveDays; Newest = $newest; Size = [int]$size; Seed = [int]$sd } |
                    ForEach-Object { [string](Get-SIDataHealthItem $_ 'RecordKey') } | Where-Object { $_ })
                $stored = Read-SIDataHealthStored -Invoke $Invoke -Keys $keys -Fields @($s.Fields | ForEach-Object { [string]$_.Stored })
                $got = ConvertTo-SIDataHealthByIdResult (& (Get-SIDataHealthItem $seam 'ById') $keys)
                $failedN = @($got.Failed).Count
                if ($keys.Count -gt 0 -and $failedN -ge $keys.Count) { throw ('none of the {0} sampled record(s) could be read from the source' -f $keys.Count) }
                $failed = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
                foreach ($k in @($got.Failed)) { if ($k) { [void]$failed.Add([string]$k) } }
                $want = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
                foreach ($k in $keys) { [void]$want.Add($k) }
                $present = @($got.Rows | Where-Object { $null -ne $_ -and $want.Contains([string](Get-SIDataHealthItem $_ 'Key')) -and -not $failed.Contains([string](Get-SIDataHealthItem $_ 'Key')) })
                # a sampled record the source no longer holds was deleted there since the collection: not SI's miss, said
                $goneN = [Math]::Max(0, $keys.Count - $failedN - $present.Count)
                # 3.1.85 (owner 2026-12-07: "defender for cloud is optional and controlled individually by customers"): of the
                # gone ones, those in a subscription where the source is no longer used on purpose (NotUsed) -- taken off the
                # stored side the same way (the source's count no longer has them either), said as what they are
                $nuSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
                foreach ($k in @($got.NotUsed)) { if ($k -and $want.Contains([string]$k) -and -not $failed.Contains([string]$k)) { [void]$nuSet.Add([string]$k) } }
                $notUsedN = [Math]::Min($goneN, $nuSet.Count)
                $notUsedSubs = @(@($nuSet) | ForEach-Object { if ([string]$_ -match '(?i)/subscriptions/([^/]+)') { $Matches[1].ToLowerInvariant() } } | Select-Object -Unique).Count
                $cmp = Compare-SIDataHealthSource -Source $s -Sampled $present -Stored $stored -NewestCollection $newest
                # every stored record read, none failed: the rule before applies whole (one sum)
                $whole = [bool]($keys.Count -ge $storedCount -and $failedN -eq 0)
            }
            # the count said empty, the by-id read found sampled records there: that count answered short -- not used
            $countShort = [bool]($count -eq 0 -and $sampleOnEmpty -and @($present).Count -gt 0)
            $j = Get-SIDataHealthSourceJudgement -SourceCount $count -StoredCount $storedCount -Compare $cmp -Whole:$whole -Margin $m `
                     -Gone $goneN -Asked ([Math]::Max(0, $keys.Count - $failedN)) -CountIsNow:($countFrom -ne 'the collection''s own count') `
                     -MissingWarnOnly:([bool]($s.PSObject.Properties['CountMissingWarnOnly'] -and $s.CountMissingWarnOnly) -and $countFrom -ne 'the collection''s own count') `
                     -CountShort:$countShort
            # 3.1.85: the source is no longer used AT ALL where SecurityInsight held its records (its count says 0, every sampled
            # record that was read is in a subscription where it is turned off, none failed) -- an expected drop, never an
            # anomaly: ok, nothing missing. A failed read beside it keeps the rule before (a real fault still counts).
            $allNotUsed = [bool]($count -eq 0 -and $notUsedN -gt 0 -and $failedN -eq 0 -and @($present).Count -eq 0 -and $notUsedN -ge $goneN)
            if ($allNotUsed) {
                $j = [pscustomobject]@{ Sampled = 0L; Found = 0L; Missing = 0L; FieldMismatches = 0L; Drift = 0L; Allowed = [long](Get-SIDataHealthAllowed -Sampled 0 -Margin $m)
                                        FieldsRead = 0L; FieldsAllowed = 0L; Verdict = 'ok'; Why = ''; WarnMissing = $false }
            }
            $why = $j.Why
            if ($count -gt 0 -and $countFrom) { $why = & $joinWhy $why ('counted by {0}' -f $countFrom) }
            if ($failedN -gt 0) { $why = & $joinWhy $why ('{0} of {1} sampled record(s) could not be read from the source and were left out' -f $failedN, $keys.Count) }
            if ($notUsedN -gt 0) {
                $nuLine = ('{0} is no longer used on {1} subscription(s) -- {2} sampled record(s) are there; an expected drop, not missing data' -f $(if ($s.Id -eq 'mdc') { 'Defender for Cloud' } else { $s.Label }), [Math]::Max(1, $notUsedSubs), $notUsedN)
                $why = & $joinWhy $why $nuLine
                & $Log 'INFO' ('source {0}: {1}' -f $s.Label, $nuLine)
            }
            if ($goneN - $notUsedN -gt 0) { $why = & $joinWhy $why ('{0} sampled record(s) were deleted in the source after the collection' -f ($goneN - $notUsedN)) }
            $why = & $joinWhy $why (Format-SIDataHealthDriftText -Drift $j.Drift -Kind 'source')
            & $addResult 'source' $s.Id $s.Label $j.Sampled $j.Found $j.Missing $j.FieldMismatches $m $j.Verdict $why $j.Drift $j.Allowed
            if ($j.PSObject.Properties['WarnMissing'] -and $j.WarnMissing) { & $Log 'WARN' ('source {0}: {1} record(s) the source''s count has beyond the newest collection -- said only, never a hold (3.1.66: the count covers another set until both are compared)' -f $s.Label, $j.Missing) }
            if ($j.Missing -gt 0) { $problems.Add([pscustomobject]@{ Kind = 'source'; Name = $s.Id; RecordKey = ''; RecordName = ''; Problem = ('{0} record(s) the source holds are not in the newest collection (source {1}, SecurityInsight {2})' -f $j.Missing, $j.Sampled, $j.Found) }) }
            if ($cmp) { foreach ($p in @($cmp.Problems)) { $problems.Add([pscustomobject]@{ Kind = 'source'; Name = $s.Id; RecordKey = [string]$p.Key; RecordName = [string]$p.Name; Problem = [string]$p.Problem }) } }
        } catch {
            & $addResult 'source' $s.Id $s.Label 0 0 0 0 $m 'not-checked' ('{0} could not be read: {1}' -f $s.Label, $_.Exception.Message)
        }
    }
    # ---------------- (b) Risk Analysis + the 'vulnerabilities' source ----------------
    $vm = $margins['vulnerabilities']; $rm = $margins['risk-analysis']
    $vLabel = (Get-SIDataHealthSourceCatalog | Where-Object { $_.Id -eq 'vulnerabilities' }).Label
    if (-not $Defender) { & $addResult 'source' 'vulnerabilities' $vLabel 0 0 0 0 $vm 'not-used' 'Defender for Endpoint is not configured for the check' }
    elseif (-not $canRead) { & $addResult 'source' 'vulnerabilities' $vLabel 0 0 0 0 $vm 'not-checked' 'no Pro database -- the stored findings cannot be read' }
    else {
        try {
            $pop = @(Read-SIDataHealthRows -Invoke $Invoke -Sql (Get-SIDataHealthRaAssetsSql))
            $pop = @($pop | Where-Object { "$(Get-SIDataHealthItem $_ 'MdeId')".Trim() })
            if ($pop.Count -eq 0) {
                & $addResult 'source' 'vulnerabilities' $vLabel 0 0 0 0 $vm 'not-used' 'the newest complete collection holds no vulnerability findings to compare'
            } else {
                $script:dhSeedN++
                # RUN-WEIGHT-1: the same fixed sample size as check (a) (it was 10 %, at least 50: one Defender read per device)
                $sample = @(Select-SIDataHealthSample -Items $pop -Size (Get-SIDataHealthSampleSize -Count $pop.Count -Size $SampleSize) -Seed (& $nextSeed))
                $ids = @($sample | ForEach-Object { ([string](Get-SIDataHealthItem $_ 'MdeId')).ToLowerInvariant() })
                # the collection the population was taken from: the stored findings are read from THAT one (#1185)
                $collId = $null; foreach ($p0 in $pop) { $v0 = Get-SIDataHealthItem $p0 'CollectionId'; if ($null -ne $v0 -and "$v0" -match '^\d+$') { $collId = [int]"$v0"; break } }
                # the stored findings first, and WHOLE (#1185): a short or failed read is read again; still not whole = the
                # check could not read -- never "missing data" (a short read showed 43,791 present findings as missing)
                $sr = Read-SIDataHealthStoredFindings -Invoke $Invoke -MdeIds $ids -CollectionId $collId -Waits $StoredReadWaits -Sleep $Sleep -Log $Log
                $vc = $null
                if ($sr.Complete) {
                    $def = & $Defender $ids
                    if ($null -eq $def) { $def = @{} }
                    # the stored collection's time (#747): a CVE Defender published after it is drift, not a miss
                    $collAt = $null; foreach ($p0 in $pop) { $collAt = Get-SIDataHealthItem $p0 'CollectionTime'; if ($null -ne $collAt) { break } }
                    # 2026-11-20: a missing CVE a NEWER complete collection already holds for the device is drift, and that
                    # collection's first sighting (SourceFirstDetected) tells when Defender first saw it there -- read AFTER the
                    # Defender reads (minutes), so a collection that completed meanwhile counts (best effort; never fails the check)
                    $nw = Read-SIDataHealthNewerFindings -Invoke $Invoke -MdeIds $ids -CollectionId $collId -Log $Log
                    $vc = Compare-SIDataHealthVulnerabilities -Assets $sample -Defender $def -Stored @($sr.Rows) -InScope $InScope -CollectionTime $collAt -Newer @($nw.Rows)
                }
                if (-not $sr.Complete) {
                    & $addResult 'source' 'vulnerabilities' $vLabel 0 0 0 0 $vm 'not-checked' ('the check could not read all stored findings -- not a data anomaly ({0}; read {1} time(s))' -f $sr.Why, $sr.Attempts)
                } elseif ($vc.Assets -eq 0) {
                    & $addResult 'source' 'vulnerabilities' $vLabel 0 0 0 0 $vm 'not-checked' ('Defender answered for none of the {0} sampled device(s)' -f $sample.Count)
                } else {
                    $why = ''; if ($vc.NotRead -gt 0) { $why = ('{0} of {1} sampled device(s) could not be read from Defender and were left out' -f $vc.NotRead, $sample.Count) }
                    $why = & $joinWhy $why (Format-SIDataHealthDriftText -Drift $vc.Source.Drift -NewSince $vc.Source.Drift -Kind 'source')
                    & $addResult 'source' 'vulnerabilities' $vLabel $vc.Source.Sampled $vc.Source.Found $vc.Source.Missing 0 $vm (Get-SIDataHealthVerdict -Sampled $vc.Source.Sampled -Differ (Get-SIDataHealthDiffer -Missing $vc.Source.Missing -Mismatches 0 -Drift $vc.Source.Drift) -Margin $vm) $why $vc.Source.Drift
                    foreach ($r in @($vc.Reports)) {
                        # extra = fixed since the collection; a missing CVE published after it -- both drift (#747), said, not counted
                        $rv = Get-SIDataHealthVerdict -Sampled $r.Sampled -Differ (Get-SIDataHealthDiffer -Missing $r.Missing -Mismatches $r.Extra -Drift $r.Drift) -Margin $rm
                        & $addResult 'report' ([string]$r.Report) ([string]$r.Report) $r.Sampled $r.Matched $r.Missing $r.Extra $rm $rv (Format-SIDataHealthDriftText -Drift $r.Drift -FixedSince $r.FixedSince -NewSince $r.NewSince -Kind 'report') $r.Drift
                    }
                    foreach ($p in @($vc.Problems)) { $problems.Add([pscustomobject]@{ Kind = 'report'; Name = 'vulnerabilities'; RecordKey = [string]$p.Key; RecordName = [string]$p.Name; Problem = [string]$p.Problem }) }
                }
            }
        } catch {
            & $addResult 'source' 'vulnerabilities' $vLabel 0 0 0 0 $vm 'not-checked' ('the vulnerability check could not be run: {0}' -f $_.Exception.Message)
        }
    }
    foreach ($r in $results) {
        $lvl = switch ($r.Verdict) { 'ok' { 'OK' } 'not-used' { 'INFO' } default { 'WARN' } }
        $txt = if ($r.Verdict -eq 'not-checked') { 'NOT CHECKED -- ' + $r.Reason } elseif ($r.Verdict -eq 'not-used') { 'not used here -- ' + $r.Reason }
               else { '{0}: {1} checked, {2} found, {3} missing, {4} {5} (allowed {6}){7}' -f $r.Verdict.ToUpperInvariant(), $r.Sampled, $r.Found, $r.Missing, $r.FieldMismatches, $(if ($r.Kind -eq 'report') { 'no longer in Defender' } else { 'differing' }), $r.Allowed, $(if ($r.Reason) { ' -- ' + $r.Reason } else { '' }) }
        & $Log $lvl ('{0} {1}: {2}' -f $(if ($r.Kind -eq 'report') { 'report' } else { 'source' }), $r.Label, $txt)
    }
    $cycle = Get-SIDataHealthCycleVerdict -Results $results.ToArray()
    $out = [ordered]@{ Results = $results.ToArray(); Problems = $problems.ToArray(); Cycle = $cycle; State = $null; Previous = $null; Overrides = @(); Written = $false; CycleId = 0; Wire = $null; Telemetry = 'not-sent'; TelemetryNote = ''; Coverage = '' }
    # ---------------- the state ----------------
    $hasTables = $false; $hasDrift = $false
    if ($canRead) {
        try {
            $pr = @(Read-SIDataHealthRows -Invoke $Invoke -Sql (Get-SIDataHealthProbeSql)) | Select-Object -First 1; $hasTables = ([int](Get-SIDataHealthItem $pr 'HasTables') -eq 1)
            $hd = Get-SIDataHealthItem $pr 'HasDrift'; $hasDrift = ($null -ne $hd -and "$hd" -eq '1')
        } catch { $hasTables = $false }
        if (-not $hasTables) { & $Log 'WARN' 'The Pro database has no data health tables yet (the update adds them) -- this cycle is printed, not stored, and nothing is held.' }
    }
    $prev = $null; $ovr = @()
    if ($hasTables) {
        $prev = @(Read-SIDataHealthRows -Invoke $Invoke -Sql (Get-SIDataHealthStateSql)) | Select-Object -First 1
        $ovr = @(Read-SIDataHealthRows -Invoke $Invoke -Sql (Get-SIDataHealthOverridesSql))
    }
    $state = Step-SIDataHealthState -Previous $prev -Cycle $cycle -NowUtc $NowUtc
    $out.Previous = $prev; $out.State = $state
    $active = @(Get-SIDataHealthActiveOverrides -State $state -Overrides $ovr)
    $out.Overrides = $active
    if ($state.Changed) { & $Log 'WARN' ('The data health state changed: {0} -> {1}.' -f $state.From, $state.State) }
    # what could not be checked is said next to the state -- never a bare Healthy that rests on part of the sources
    $coverage = Format-SIDataHealthCoverage -Results $results.ToArray()
    $out.Coverage = $coverage
    & $Log $(if ($state.State -eq 'Healthy' -and -not $coverage) { 'OK' } else { 'WARN' }) ('Data health: {0}{1} since {2:yyyy-MM-dd HH:mm} UTC ({3} anomalous cycle(s) in a row){4}' -f $state.State, $(if ($coverage) { ' -- ' + $coverage + ' --' } else { '' }), $state.Since, $state.ConsecutiveAnomalous,
        $(if ($state.State -eq 'Unhealthy') { ' -- data-out is held; ' + $active.Count + ' channel(s) let through by a SuperAdmin' } else { '' }))
    $finished = $NowUtc.ToUniversalTime()
    if ($hasTables -and -not $DryRun) {
        $cid = [long](& $Invoke (Get-SIDataHealthCycleStartSql) @{} 'scalar')
        $rj = ConvertTo-SIDataHealthJsonArray -Items @($results | ForEach-Object { [ordered]@{ Kind = $_.Kind; Name = $_.Name; Label = $_.Label; Sampled = $_.Sampled; Found = $_.Found; Missing = $_.Missing; FieldMismatches = $_.FieldMismatches; Drift = $_.Drift; MarginPercent = $_.MarginPercent; MarginMinimum = $_.MarginMinimum; Allowed = $_.Allowed; Verdict = $_.Verdict; Reason = $_.Reason } })
        $mj = ConvertTo-SIDataHealthJsonArray -Items @($problems | ForEach-Object { [ordered]@{ Kind = $_.Kind; Name = $_.Name; RecordKey = $_.RecordKey; RecordName = $_.RecordName; Problem = $_.Problem } })
        # a database the update has not given the Drift column yet: the results are stored without it (the drift is still in
        # the reason text) -- never a failed cycle over a column (#747)
        if (-not $hasDrift -and @($results | Where-Object { $_.Drift -gt 0 }).Count) { & $Log 'INFO' 'cfg.DataHealthResult has no Drift column yet (the update adds it) -- the drift is stored in the reason text only.' }
        [void](& $Invoke (Get-SIDataHealthResultWriteSql -WithDrift:$hasDrift) @{ CycleId = $cid; Json = $rj; MissingJson = $mj } 'nonquery')
        $sumObj = [ordered]@{ anomalous = $cycle.Anomalous; complete = $cycle.Complete; notChecked = $cycle.NotChecked; from = $state.From
            drift = [long](@($results | ForEach-Object { [long]$_.Drift }) | Measure-Object -Sum).Sum }
        if ($Judged) {
            $sumObj.trigger = [string]$Judged.Trigger
            $sumObj.collectionId = $Judged.CollectionId
            $sumObj.collectionTime = $(if ($Judged.CollectionTime) { ([datetime]$Judged.CollectionTime).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { $null })
        }
        $sum = ConvertTo-Json -InputObject $sumObj -Compress
        [void](& $Invoke (Get-SIDataHealthCycleEndSql) @{ CycleId = $cid; Anomalous = [bool]$cycle.Anomalous; Complete = [bool]$cycle.Complete; State = [string]$state.State
            Changed = [bool]$state.Changed; Consecutive = [int]$state.ConsecutiveAnomalous; Since = $state.Since; SummaryJson = $sum } 'nonquery')
        $out.Written = $true; $out.CycleId = $cid
        $finished = [datetime]::UtcNow
    }
    # ---------------- the health record for Invardia (counts only; behind its switch) ----------------
    if ($TelemetryContext) {
        try {
            # 3.1.88: the counts of every source and report, the check time and the compared collection -- behind
            # SI_Telemetry_SendHealthCounts (OFF until Invardia says its intake takes them)
            $withCounts = [bool](Test-SIDataHealthSendCountsEnabled)
            $collUtc = $null; try { if ($Judged -and $Judged.CollectionTime) { $collUtc = ([datetime]$Judged.CollectionTime).ToUniversalTime() } } catch { $collUtc = $null }
            $wire = New-SIDataHealthWire -Context $TelemetryContext -State $state -Cycle ([pscustomobject]@{ Id = [string]$out.CycleId; StartedUtc = $started; FinishedUtc = $finished; Anomalous = $cycle.Anomalous; Complete = $cycle.Complete }) `
                -Sources @($results | Where-Object { $_.Kind -eq 'source' }) -Reports @($results | Where-Object { $_.Kind -eq 'report' }) -Overrides $active -DataOutHeld ([bool]($state.State -eq 'Unhealthy')) -NowUtc $finished `
                -WithCounts:$withCounts -CheckedUtc $finished -CollectionUtc $collUtc
            $out.Wire = $wire
            if ($wire -and $SendTelemetry -and -not $DryRun) {
                $tr = & $SendTelemetry $wire
                $out.Telemetry = $(if ($tr -and [string]$tr.Status -eq 'ok') { 'sent' } else { 'failed' })
                if ($out.Telemetry -eq 'failed') { $out.TelemetryNote = ('The health record for Invardia was not accepted: {0}' -f $(if ($tr -and "$($tr.Reason)".Trim()) { [string]$tr.Reason } else { 'no answer' })) }
            } elseif (-not $wire) {
                # a record that is not built is SAID (the first live run: an install that was not identified sent nothing, silently)
                $out.TelemetryNote = Get-SIDataHealthSendSkipReason -SendEnabled $true -DryRun:$DryRun -Context $TelemetryContext
                if (-not $out.TelemetryNote) { $out.TelemetryNote = 'The health record for Invardia is not sent: it could not be built.' }
            } elseif (-not $SendTelemetry) { $out.TelemetryNote = 'The health record for Invardia is not sent: no way to send it is set up in this run.' }
            elseif ($DryRun) { $out.TelemetryNote = Get-SIDataHealthSendSkipReason -SendEnabled $true -DryRun }
        } catch { $out.Telemetry = 'failed'; $out.TelemetryNote = ('The health record for Invardia was not sent: {0}' -f $_.Exception.Message) }
    } else {
        $out.TelemetryNote = $(if ("$TelemetrySkipReason".Trim()) { "$TelemetrySkipReason".Trim() } else { 'The health record for Invardia is not sent: it is not set up for this run.' })
    }
    if ($out.TelemetryNote) { & $Log 'INFO' $out.TelemetryNote }
    [pscustomobject]$out
}

function Test-SIDataHealthStaleCollection {
    <# PURE (3.1.85). Is the newest COMPLETE collection of a source (-NewestGood) older than its newest stored records
       (-NewestStored, complete or not) by more than the newest-collection tolerance (6 h, the window every stored read of
       the check uses)? Then the newer collections were not complete and the check has nothing current to compare. Either
       time unknown = $false (as before). #>
    param([AllowNull()]$NewestGood, [AllowNull()]$NewestStored, [int]$ToleranceHours = 6)
    $g = ConvertTo-SIDataHealthUtc $NewestGood; $s = ConvertTo-SIDataHealthUtc $NewestStored
    if ($null -eq $g -or $null -eq $s) { return $false }
    [bool]($s -gt $g.AddHours($ToleranceHours))
}

function ConvertTo-SIDataHealthByIdResult {
    <# PURE (RUN-WEIGHT-1). A source's by-id answer as @{ Rows; Failed }: the rows as they came, or an answer that already
       carries Rows (and Failed: the keys whose read failed). Nothing = no rows, nothing failed. #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Answer = @())
    $a = @($Answer | Where-Object { $null -ne $_ })
    if ($a.Count -eq 1) {
        $x = $a[0]
        $hasRows = $false
        if ($x -is [System.Collections.IDictionary]) { $hasRows = $x.Contains('Rows') } elseif ($x.PSObject.Properties['Rows']) { $hasRows = $true }
        if ($hasRows) {
            # 3.1.85 NotUsed: keys the source answered for as "not used here on purpose" (Defender for Cloud turned off on the
            # resource's subscription) -- neither rows nor failed reads
            return [pscustomobject]@{ Rows = @(@(Get-SIDataHealthItem $x 'Rows') | Where-Object { $null -ne $_ }); Failed = @(@(Get-SIDataHealthItem $x 'Failed') | Where-Object { $_ } | ForEach-Object { [string]$_ })
                                      NotUsed = @(@(Get-SIDataHealthItem $x 'NotUsed') | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
        }
    }
    [pscustomobject]@{ Rows = $a; Failed = @(); NotUsed = @() }
}

function Get-SIDataHealthOutcome {
    <# PURE. The cycle's run-health end: success when every source and report was checked; success-partial when one or more
       were not (said, never green). An anomalous result is the STATE's business, not a failed run. #>
    param([Parameter(Mandatory)]$Result)
    $nc = @(@($Result.Results) | Where-Object { $_.Verdict -eq 'not-checked' })
    if ($nc.Count -eq 0) { return @{ Exit = 'success'; Message = '' } }
    @{ Exit = 'success-partial'; Message = ('data health not checked: ' + (@($nc | ForEach-Object { '{0} ({1})' -f $_.Label, $_.Reason }) -join '; ')) }
}
