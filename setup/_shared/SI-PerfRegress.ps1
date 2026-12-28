#Requires -Version 5.1
<#
    SecurityInsight (vendor) -- PERF-REGRESS-1 v3 (framework rule, v2 2026-12-09 + the v3 security exception 2026-12-10; SI
    #1665): a release may not make a step slower without anyone noticing.

    Before rings 1-3, the release's PROOF RUN on internal is compared step by step and in total with internal's previous 3
    NORMAL runs (kind scheduled, result complete, not the first run of a new data model, not cancelled -- on an EARLIER
    version) from Invardia's run history (RUN-HISTORY-1: GET /api/telemetry/securityinsight/runs?handle=internal, SI's
    publisher). A step or the total more than 25 % AND at least 2 minutes slower than the median of those 3 is a REGRESSION:
    it holds rings 1-3 until a new build fixes it or the owner accepts it on the release-candidate decision (its id,
    -PerfAcceptedBy in Release-SI -- recorded, never silent). Every step that changed by more than 10 % is listed (step, the
    median of the 3, the proof).
    v3 EXCEPTION: a security release with no engine change (only the image build moved) is measured on internal's proof
    alone, a customer install's measurement never holds its rings 2/3, and the ask says exactly
    "PERF-REGRESS-1: internal proof only - security release, no engine change".
    v5 point 2 (2026-12-21; 3.1.114): a baseline step the proof run could run but did not run HOLDS; a step the release removed
    or renamed and a step the proof cannot run ("not in proof") are named as information, never a hold -- judged against the
    RELEASE's step list (Get-SIPerfStepCatalog, config/job-flow.locked.json at the release commit); the information goes to
    SI's own output and the rings 2 / 3 ask's note (New-SIPerfOwnerNote -> noteToOwner), never into testGate.perf.
    Point 4: the per-step list (> 10 %) rides on the ring 1-3 call as testGate.perf (ConvertTo-SIPerfTestGate, Invardia's
    TESTGATE-PERF-1 shape).
    PURE except Read-SIPerfRunHistory (one GET through -Get). PS 5.1 and 7.
#>

$script:SIPerfRatio = 1.25          # more than 25 % slower ...
$script:SIPerfMinSec = 120          # ... AND at least 2 minutes slower (the step's and, v2, the total's floor)
$script:SIPerfReportRatio = 0.10    # every step that changed by more than 10 % is listed
$script:SIPerfBaselineRuns = 3
$script:SIPerfSecurityAsk = 'PERF-REGRESS-1: internal proof only - security release, no engine change'

function Get-SIPerfField {
    <# PURE. One field of a run / step (hashtable or object); $null when absent. #>
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { return $Object[$Name] }
    if ($Object.PSObject.Properties[$Name]) { return $Object.$Name }
    $null
}

function Get-SIPerfStartKey {
    <# PURE. A run's start as a sortable text: ISO 8601 UTC (ConvertFrom-Json in PowerShell 7 makes a DateTime of it -- its
       culture text would not sort). #>
    param($Run)
    $v = Get-SIPerfField $Run 'startedUtc'
    if ($v -is [datetime]) { return $v.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture) }
    $d = [datetime]::MinValue
    if ([datetime]::TryParse("$v", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$d)) { return $d.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture) }
    "$v"
}

function Get-SIPerfUnfinishedReports {
    <# PURE. 3.1.121: how many reports the run did not complete (LastRun.reportsNotComplete.count); $null when the run does not say
       (a run of an earlier version). Such a run did less work than a whole one: its times prove nothing. #>
    param($Run)
    $n = Get-SIPerfField (Get-SIPerfField $Run 'reportsNotComplete') 'count'
    if ($null -eq $n) { return $null }
    [long]$n
}

function Test-SIPerfNormalRun {
    <# PURE. A NORMAL run (point 2): kind scheduled, result complete (SI's "ok"), not the first run of a new data model, not
       cancelled, and no report of it unfinished (3.1.121). #>
    param($Run)
    if ($null -eq $Run) { return $false }
    if ([long](Get-SIPerfUnfinishedReports $Run) -gt 0) { return $false }
    if ("$(Get-SIPerfField $Run 'kind')" -ne 'scheduled') { return $false }
    if ("$(Get-SIPerfField $Run 'result')" -ne 'complete') { return $false }
    if ((Get-SIPerfField $Run 'firstOfModel') -eq $true) { return $false }
    $true
}

function Get-SIPerfMedian {
    <# PURE. The median of numbers; $null when none. #>
    param([AllowEmptyCollection()][double[]]$Values = @())
    $v = @($Values | Sort-Object)
    if (-not $v.Count) { return $null }
    if ($v.Count % 2) { return [double]$v[[int][Math]::Floor($v.Count / 2)] }
    ([double]$v[$v.Count / 2 - 1] + [double]$v[$v.Count / 2]) / 2
}

function Test-SIPerfSlower {
    <# PURE. Is -After a regression against -Before (median seconds)? More than 25 % AND at least 120 s slower -- the same rule
       for a step and the total (v2: 60 s -> 80 s is NOT one; 10 min -> 13 min IS one). #>
    param([double]$Before, [double]$After)
    ($Before -ge 0) -and ($After -gt $Before * $script:SIPerfRatio) -and (($After - $Before) -ge $script:SIPerfMinSec)
}

function Select-SIPerfProofRun {
    <# PURE. Internal's proof run of -Version: the newest run ON that version that completed (the proof run is started by hand
       after ring 0, kind full -- it counts as the version's run, point 2); never one with an unfinished report. $null when there is none yet. #>
    param([AllowEmptyCollection()][object[]]$Runs = @(), [Parameter(Mandatory)][string]$Version)
    @($Runs | Where-Object { $_ -and "$(Get-SIPerfField $_ 'version')".Trim() -eq $Version.Trim() -and "$(Get-SIPerfField $_ 'result')" -eq 'complete' -and $null -ne (Get-SIPerfField $_ 'totalSec') -and [long](Get-SIPerfUnfinishedReports $_) -eq 0 } |
        Sort-Object { Get-SIPerfStartKey $_ } -Descending) | Select-Object -First 1
}

function Get-SIPerfStepCatalog {
    <#
        PURE. PERF-REGRESS-1 v5 point 2 (+ v4 "a skipped step"): which steps the RELEASE's proof run could run, read from the
        release commit's config/job-flow.locked.json (-JobFlowJson, its text). SecurityInsight's proof run is a full run of the
        whole stored pipeline, so:
          Runnable    a job with a stage that is not neverInFlow / retired / manualInFlowMode / manualOnly -- a pipeline step
          NotInProof  a job that is neverInFlow / manualInFlowMode / manualOnly (not retired): a full run cannot start it
          Retired     a job marked retired (the release took it out of the pipeline)
        A step that is no job at all was removed or renamed by the release. A LastRun step is its job key
        (ConvertTo-SIHeartbeatStepSlug). Read = $false (+ Why) when the text is empty or not the file's JSON -- then every
        baseline step the proof did not run holds (never guessed).
    #>
    param([AllowNull()][AllowEmptyString()][string]$JobFlowJson)
    $out = [pscustomobject]@{ Read = $false; Why = ''; Runnable = @(); NotInProof = @(); Retired = @() }
    if (-not "$JobFlowJson".Trim()) { $out.Why = 'the release''s job-flow.locked.json could not be read'; return $out }
    try { $d = $JobFlowJson | ConvertFrom-Json -ErrorAction Stop } catch { $out.Why = 'the release''s job-flow.locked.json is not JSON'; return $out }
    $jobs = @(Get-SIPerfField $d 'jobs' | Where-Object { $_ })
    if (-not $jobs.Count) { $out.Why = 'the release''s job-flow.locked.json names no job'; return $out }
    $run = New-Object System.Collections.Generic.List[string]; $nip = New-Object System.Collections.Generic.List[string]; $ret = New-Object System.Collections.Generic.List[string]
    $on = { param($j, $n) (Get-SIPerfField $j $n) -eq $true }
    foreach ($j in $jobs) {
        $k = "$(Get-SIPerfField $j 'key')".Trim().ToLowerInvariant(); if (-not $k) { continue }
        if (& $on $j 'retired') { $ret.Add($k); continue }
        if ((& $on $j 'neverInFlow') -or (& $on $j 'manualInFlowMode') -or (& $on $j 'manualOnly')) { $nip.Add($k); continue }
        if ("$(Get-SIPerfField $j 'stage')".Trim()) { $run.Add($k) } else { $nip.Add($k) }
    }
    $out.Read = $true; $out.Runnable = @($run.ToArray()); $out.NotInProof = @($nip.ToArray()); $out.Retired = @($ret.ToArray())
    $out
}

function Get-SIPerfRegression {
    <#
        PURE. -Proof: the proof run { runId; version; totalSec; steps[{ step; sec }] }; -History: internal's other runs. Baseline =
        the newest 3 NORMAL runs (Test-SIPerfNormalRun) on ANOTHER version than the proof's. Returns @{ Verdict ('ok' |
        'regression' | 'step-not-run' | 'no-baseline'); Baseline (runs used); Regressions[]; Changed[] (> 10 %); Rows[] (every
        compared row); New[] (proof steps with no baseline: @{ step; afterSec }); NotRun[]; NotInProof[]; Removed[]; OneOff[];
        CatalogWhy; Lines[] } -- a row is @{ step; beforeSec (median); afterSec (proof) }; the total is the row '(total)'. A step
        with no seconds (null) on either side is never compared -- never counted as 0.
        PERF-REGRESS-1 v5 point 2 (-Catalog, Get-SIPerfStepCatalog of the RELEASE): a BASELINE STEP (seconds in more than half of
        the baseline runs) the proof has no seconds for is
          Removed     the release removed or renamed it (retired, or no job of that key) -- not compared, information
          NotInProof  a job the proof run cannot start -- information (measured on internal's next normal run)
          NotRun      a step the proof could run and did not -- HOLDS ('step-not-run', or with a slower step 'regression');
                      every such step when -Catalog is not given or could not be read (never guessed)
        A step in fewer baseline runs (OneOff) is not a baseline step -- information only.
    #>
    param([Parameter(Mandatory)]$Proof, [AllowEmptyCollection()][object[]]$History = @(), $Catalog = $null)
    $pv = "$(Get-SIPerfField $Proof 'version')".Trim(); $pid0 = "$(Get-SIPerfField $Proof 'runId')"
    $base = @(@($History | Where-Object { (Test-SIPerfNormalRun $_) -and "$(Get-SIPerfField $_ 'version')".Trim() -ne $pv -and "$(Get-SIPerfField $_ 'runId')" -ne $pid0 }) |
              Sort-Object { Get-SIPerfStartKey $_ } -Descending | Select-Object -First $script:SIPerfBaselineRuns)
    $res = [pscustomobject]@{ Verdict = 'ok'; Baseline = $base.Count; Regressions = @(); Changed = @(); Rows = @(); New = @(); NotRun = @(); NotInProof = @(); Removed = @(); OneOff = @(); CatalogWhy = ''; Lines = @() }
    if (-not $base.Count) { $res.Verdict = 'no-baseline'; $res.Lines = @('no earlier normal run on internal to compare with'); return $res }
    $reg = New-Object System.Collections.Generic.List[object]; $chg = New-Object System.Collections.Generic.List[object]
    $rows = New-Object System.Collections.Generic.List[object]; $new = New-Object System.Collections.Generic.List[object]
    $ran = @{}
    foreach ($s in @(Get-SIPerfField $Proof 'steps')) {
        $name = "$(Get-SIPerfField $s 'step')"; $sec = Get-SIPerfField $s 'sec'
        if (-not $name -or $null -eq $sec) { continue }
        $ran[$name] = $true
        $prev = @(foreach ($b in $base) { foreach ($x in @(Get-SIPerfField $b 'steps')) { if ("$(Get-SIPerfField $x 'step')" -eq $name -and $null -ne (Get-SIPerfField $x 'sec')) { [double](Get-SIPerfField $x 'sec') } } })
        $med = Get-SIPerfMedian -Values $prev
        if ($null -eq $med) { $new.Add([pscustomobject]@{ step = $name; afterSec = [Math]::Round([double]$sec, 1) }); continue }
        $rows.Add([pscustomobject]@{ step = $name; beforeSec = [Math]::Round($med, 1); afterSec = [Math]::Round([double]$sec, 1) })
    }
    # v5 point 2: the baseline steps the proof did not run (in more than half of the baseline runs = a baseline step)
    $seen = [ordered]@{}
    foreach ($b in $base) {
        $mine = @{}
        foreach ($x in @(Get-SIPerfField $b 'steps')) { $n = "$(Get-SIPerfField $x 'step')"; if ($n -and $null -ne (Get-SIPerfField $x 'sec')) { $mine[$n] = $true } }
        foreach ($n in $mine.Keys) { if ($seen.Contains($n)) { $seen[$n]++ } else { $seen[$n] = 1 } }
    }
    $need = [int][Math]::Floor($base.Count / 2) + 1
    $catOk = ($null -ne $Catalog -and [bool](Get-SIPerfField $Catalog 'Read'))
    if (-not $catOk) { $res.CatalogWhy = $(if ($null -eq $Catalog) { 'the release''s step list was not given' } else { "$(Get-SIPerfField $Catalog 'Why')" }) }
    $nr = New-Object System.Collections.Generic.List[string]; $nip = New-Object System.Collections.Generic.List[string]
    $rem = New-Object System.Collections.Generic.List[string]; $one = New-Object System.Collections.Generic.List[string]
    foreach ($n in @($seen.Keys | Sort-Object)) {
        if ($ran.ContainsKey($n)) { continue }
        if ([int]$seen[$n] -lt $need) { $one.Add(('{0} ({1} of {2})' -f $n, $seen[$n], $base.Count)); continue }
        $k = $n.ToLowerInvariant()
        if (-not $catOk) { $nr.Add($n) }
        elseif (@(Get-SIPerfField $Catalog 'Runnable') -contains $k) { $nr.Add($n) }
        elseif (@(Get-SIPerfField $Catalog 'NotInProof') -contains $k) { $nip.Add($n) }
        else { $rem.Add($n) }
    }
    $res.NotRun = @($nr.ToArray()); $res.NotInProof = @($nip.ToArray()); $res.Removed = @($rem.ToArray()); $res.OneOff = @($one.ToArray()); $res.New = @($new.ToArray())
    $tot = @($base | ForEach-Object { Get-SIPerfField $_ 'totalSec' } | Where-Object { $null -ne $_ } | ForEach-Object { [double]$_ })
    $totMed = Get-SIPerfMedian -Values $tot
    $pt = Get-SIPerfField $Proof 'totalSec'
    if ($null -ne $totMed -and $null -ne $pt) { $rows.Add([pscustomobject]@{ step = '(total)'; beforeSec = [Math]::Round($totMed, 1); afterSec = [Math]::Round([double]$pt, 1) }) }
    foreach ($r in $rows) {
        if ($r.beforeSec -gt 0 -and [Math]::Abs($r.afterSec - $r.beforeSec) / $r.beforeSec -gt $script:SIPerfReportRatio) { $chg.Add($r) }
        if (Test-SIPerfSlower -Before $r.beforeSec -After $r.afterSec) { $reg.Add($r) }
    }
    $res.Regressions = @($reg.ToArray()); $res.Changed = @($chg.ToArray()); $res.Rows = @($rows.ToArray())
    if ($reg.Count) { $res.Verdict = 'regression' } elseif ($nr.Count) { $res.Verdict = 'step-not-run' }
    $res.Lines = @(@($reg | ForEach-Object { 'REGRESSION {0}: median {1} s -> proof {2} s' -f $_.step, $_.beforeSec, $_.afterSec }) +
                   @($chg | Where-Object { $reg -notcontains $_ } | ForEach-Object { 'changed > 10 % {0}: median {1} s -> proof {2} s' -f $_.step, $_.beforeSec, $_.afterSec }) +
                   @($(if ($nr.Count) { 'DID NOT RUN in the proof run (holds): {0}{1}' -f ($nr -join ', '), $(if (-not $catOk) { (' -- {0}, so every baseline step the proof did not run holds' -f $res.CatalogWhy) } else { '' }) })) +
                   @($(if ($rem.Count) { 'removed or renamed by the release (not compared, information): {0}' -f ($rem -join ', ') })) +
                   @($(if ($nip.Count) { 'not in proof (information; measured on internal''s next normal run): {0}' -f ($nip -join ', ') })) +
                   @($(if ($one.Count) { 'not a baseline step (ran in too few of the baseline runs, information): {0}' -f ($one -join ', ') })))
    $res
}

function Get-SIPerfInfoText {
    <# PURE. PERF-REGRESS-1 v5 / v4: the steps named as INFORMATION (never a hold) -- removed or renamed by the release, not in
       proof -- as one plain sentence for SI's own output and the owner's note; '' when there are none. #>
    param([Parameter(Mandatory)]$Verdict)
    $p = @()
    if (@($Verdict.Removed).Count) { $p += ('removed or renamed by this release, not compared: {0}' -f (@($Verdict.Removed) -join ', ')) }
    if (@($Verdict.NotInProof).Count) { $p += ('not in the proof run, measured on internal''s next normal run: {0}' -f (@($Verdict.NotInProof) -join ', ')) }
    if (-not $p.Count) { return '' }
    'PERF-REGRESS-1 information: ' + ($p -join '; ')
}

function New-SIPerfOwnerNote {
    <#
        PURE. The ring 2 / 3 call's noteToOwner (framework RELEASE-ASK-PLAIN-1: plain words, 1-600 characters, no web link) for
        the PERF-REGRESS-1 information of -Verdict (Get-SIPerfInfoText, Invardia 2026-12-23: these steps are named in the ask's
        note, never in testGate.perf): '' when there is nothing to say. Never a < or >, a double quote or a line break; cut at 600.
    #>
    param([Parameter(Mandatory)]$Verdict, [Parameter(Mandatory)][string]$Version)
    $t = Get-SIPerfInfoText -Verdict $Verdict
    if (-not $t) { return '' }
    $t = ('{0} for {1}.' -f $t, $Version.Trim()) -replace '[<>"\r\n\t]', ' ' -replace '\s{2,}', ' '
    if ($t.Length -gt 600) { $t = $t.Substring(0, 597).TrimEnd() + '...' }
    $t.Trim()
}

function ConvertTo-SIPerfTestGate {
    <#
        PURE. PERF-REGRESS-1 point 4 as the ring call's testGate.perf, in Invardia's TESTGATE-PERF-1 shape:
          { state: <the verdict's State>; proofRun: <the proof run's id, 1-200>; steps: [{ step (1-60); medianSec (0-604800 | null);
            proofSec (0-604800) }] (1-12) }
        steps: '(total)' first (no baseline: its median null), then the regressions, then every other step changed by more than
        10 % (the biggest change first), then the proof's steps with no baseline (median null) -- at most 12. A step that did
        not run (no proof time) is never in it: the state and SI's own output say it. $null when there is no proof run (held,
        no ring call) or nothing to list.
    #>
    param([Parameter(Mandatory)]$Verdict)
    $run = "$($Verdict.Proof)".Trim()
    if (-not $run -or $run.Length -gt 200 -or "$($Verdict.State)" -eq 'waiting') { return $null }
    $max = 604800
    $sec = { param($v) if ($null -eq $v) { return $null }; $d = [double]$v; if ([double]::IsNaN($d) -or $d -lt 0 -or $d -gt $max) { return -1 }; [Math]::Round($d, 1) }
    $steps = New-Object System.Collections.Generic.List[object]; $names = @{}
    $add = { param($name, $med, $proof)
        $n = "$name".Trim() -replace '[<>\x00-\x1f\x7f]', ''
        if ($n.Length -gt 60) { $n = $n.Substring(0, 60).TrimEnd() }
        if (-not $n -or $names.ContainsKey($n.ToLowerInvariant()) -or $steps.Count -ge 12) { return }
        $p = & $sec $proof; $m = & $sec $med
        if ($null -eq $p -or $p -lt 0 -or ($null -ne $m -and $m -lt 0)) { return }
        $names[$n.ToLowerInvariant()] = $true
        $steps.Add([ordered]@{ step = $n; medianSec = $m; proofSec = $p }) }
    $rows = @($Verdict.Rows | Where-Object { $_ })
    $tot = @($rows | Where-Object { $_.step -eq '(total)' })[0]
    if ($tot) { & $add '(total)' $tot.beforeSec $tot.afterSec } elseif ($null -ne $Verdict.ProofTotalSec) { & $add '(total)' $null $Verdict.ProofTotalSec }
    foreach ($r in @($Verdict.Regressions | Where-Object { $_ -and $_.step -ne '(total)' })) { & $add $r.step $r.beforeSec $r.afterSec }
    $other = @($Verdict.Changed | Where-Object { $_ -and $_.step -ne '(total)' } |
               Sort-Object @{ Expression = { if ([double]$_.beforeSec -gt 0) { [Math]::Abs([double]$_.afterSec - [double]$_.beforeSec) / [double]$_.beforeSec } else { 0 } }; Descending = $true }, @{ Expression = { [string]$_.step }; Descending = $false })
    foreach ($r in $other) { & $add $r.step $r.beforeSec $r.afterSec }
    foreach ($r in @($Verdict.New | Where-Object { $_ })) { & $add $r.step $null $r.afterSec }
    if (-not $steps.Count) { return $null }
    [ordered]@{ state = "$($Verdict.State)".Trim().ToLowerInvariant(); proofRun = $run; steps = @($steps.ToArray()) }
}

function Get-SIPerfHeldLine {
    <# PURE. The ONE ready-to-send line for Invardia when a regression holds ring 1-3 (coordinator 2026-12-10):
       "PERF-REGRESS-1 HELD <version>: <step> <median>s -> <proof>s; ...[; did not run in the proof: <step>, ...]" (v5: a step the
       proof could run and did not holds too). #>
    param([Parameter(Mandatory)][string]$Version, [AllowEmptyCollection()][object[]]$Regressions = @(), [AllowEmptyCollection()][string[]]$NotRun = @())
    $p = @(@($Regressions | Where-Object { $_ } | ForEach-Object { '{0} {1}s -> {2}s' -f $_.step, $_.beforeSec, $_.afterSec }) +
           @($(if (@($NotRun | Where-Object { $_ }).Count) { 'did not run in the proof: {0}' -f (@($NotRun | Where-Object { $_ }) -join ', ') })))
    'PERF-REGRESS-1 HELD {0}: {1}' -f $Version, ($p -join '; ')
}

function Get-SIPerfVerdict {
    <#
        PURE. The release's PERF-REGRESS-1 decision for -Version from internal's runs (-Runs: its lastRuns of the run history).
        -SecurityRelease: a security release with no engine change (only the image build moved) -- measured on internal's proof
        alone, said with the exact ask line. -AcceptedBy: the id of the owner's release-candidate decision that accepted the
        hold (named in the result; never silent; v4: one owner decision covers every PERF-REGRESS-1 hold). -Catalog: the
        release's step list (Get-SIPerfStepCatalog; v5 point 2). Returns @{ Held; State ('ok' | 'regression' | 'step-not-run' |
        'accepted' | 'waiting' | 'no-baseline'); Lines[]; Ask; Info; HeldLine; Regressions[]; Changed[]; Rows[]; New[]; NotRun[];
        NotInProof[]; Removed[]; Proof; ProofTotalSec }:
          waiting       no proof run on internal for -Version yet -- held (the comparison is not made yet)
          no-baseline   no earlier normal run to compare with -- not held, said
          regression    a step / the total slower -- held; HeldLine = the line for Invardia (it also names steps that did not run)
          step-not-run  a baseline step the proof could run did not run -- held; HeldLine names them
          accepted      a hold the owner accepted (-AcceptedBy) -- not held, the decision and the steps named
        Info = the steps named as information (removed or renamed, not in proof -- Get-SIPerfInfoText), also in Ask.
    #>
    param([AllowEmptyCollection()][object[]]$Runs = @(), [Parameter(Mandatory)][string]$Version, [switch]$SecurityRelease, [string]$AcceptedBy = '', $Catalog = $null)
    $out = [pscustomobject]@{ Held = $false; State = 'ok'; Lines = @(); Ask = ''; Info = ''; HeldLine = ''; Regressions = @(); Changed = @(); Rows = @(); New = @()
                              NotRun = @(); NotInProof = @(); Removed = @(); Proof = ''; ProofTotalSec = $null }
    if ($SecurityRelease) { $out.Ask = $script:SIPerfSecurityAsk }
    $proof = Select-SIPerfProofRun -Runs $Runs -Version $Version
    if (-not $proof) {
        $out.Held = $true; $out.State = 'waiting'
        $out.Lines = @(('no completed proof run of {0} on internal yet -- rings 1-3 wait for it (PERF-REGRESS-1)' -f $Version))
        $out.HeldLine = ('PERF-REGRESS-1 HELD {0}: no completed proof run on internal yet' -f $Version)
        $short = @($Runs | Where-Object { $_ -and "$(Get-SIPerfField $_ 'version')".Trim() -eq $Version.Trim() -and "$(Get-SIPerfField $_ 'result')" -eq 'complete' -and [long](Get-SIPerfUnfinishedReports $_) -gt 0 } | Sort-Object { Get-SIPerfStartKey $_ } -Descending)[0]
        if ($short) { $t = 'run {0} did not complete {1} report(s), so it is no proof run' -f (Get-SIPerfField $short 'runId'), (Get-SIPerfUnfinishedReports $short); $out.Lines += $t; $out.HeldLine += ' ({0})' -f $t }
        return $out
    }
    $out.Proof = "$(Get-SIPerfField $proof 'runId')"
    $pt = Get-SIPerfField $proof 'totalSec'; if ($null -ne $pt) { $out.ProofTotalSec = [Math]::Round([double]$pt, 1) }
    $r = Get-SIPerfRegression -Proof $proof -History @($Runs | Where-Object { $_ -ne $proof }) -Catalog $Catalog
    $out.Regressions = @($r.Regressions); $out.Changed = @($r.Changed); $out.Rows = @($r.Rows); $out.New = @($r.New)
    $out.NotRun = @($r.NotRun); $out.NotInProof = @($r.NotInProof); $out.Removed = @($r.Removed)
    $out.Info = Get-SIPerfInfoText -Verdict $out
    if ($out.Info) { $out.Ask = (@(@($out.Ask, $out.Info) | Where-Object { $_ })) -join ' -- ' }
    $unsaid = $(if ($null -eq (Get-SIPerfUnfinishedReports $proof)) { 'the proof run does not say whether every report was completed' })
    $out.Lines = @(@(('internal''s proof run {0} of {1} against the median of {2} earlier normal run(s)' -f $out.Proof, $Version, $r.Baseline)) + @($unsaid | Where-Object { $_ }) + @($r.Lines))
    if ($r.Verdict -eq 'no-baseline') { $out.State = 'no-baseline'; return $out }
    if ($r.Verdict -in 'regression', 'step-not-run') {
        if ("$AcceptedBy".Trim()) {
            $out.State = 'accepted'
            if (@($r.Regressions).Count) { $out.Lines += ('the regression is ACCEPTED by the owner on decision {0}' -f "$AcceptedBy".Trim()) }
            if (@($r.NotRun).Count) { $out.Lines += ('the steps that did not run in the proof ({0}) are ACCEPTED by the owner on decision {1}' -f (@($r.NotRun) -join ', '), "$AcceptedBy".Trim()) }
            return $out
        }
        $out.Held = $true; $out.State = $r.Verdict
        $out.HeldLine = Get-SIPerfHeldLine -Version $Version -Regressions $r.Regressions -NotRun $r.NotRun
        return $out
    }
    if (-not @($r.Lines).Count) { $out.Lines += 'no step changed by more than 10 %' }
    $out
}

function Read-SIPerfRunHistory {
    <# Internal's runs from Invardia's run history (RUN-HISTORY-1): GET /api/telemetry/securityinsight/runs?days=<Days>&handle=
       <Handle> through -Get { param($Path) } -> @{ Status; Body } (Body: the parsed JSON). Returns its lastRuns; THROWS when the
       read is not 200 or names no such install (the comparison is never made from nothing). #>
    param([Parameter(Mandatory)][scriptblock]$Get, [string]$Handle = 'internal', [ValidateRange(1, 180)][int]$Days = 30)
    $p = '/api/telemetry/securityinsight/runs?days={0}&handle={1}' -f $Days, [uri]::EscapeDataString($Handle)
    $r = & $Get $p
    if ([int]$r.Status -ne 200 -or $null -eq $r.Body) { throw ("Invardia's run history answered HTTP {0} for {1} -- PERF-REGRESS-1 cannot be judged" -f $r.Status, $Handle) }
    $inst = @(@(Get-SIPerfField $r.Body 'installs') | Where-Object { "$(Get-SIPerfField $_ 'handle')" -eq $Handle }) | Select-Object -First 1
    if (-not $inst) { throw ("Invardia's run history names no install '{0}' -- PERF-REGRESS-1 cannot be judged" -f $Handle) }
    @(Get-SIPerfField $inst 'lastRuns')
}
