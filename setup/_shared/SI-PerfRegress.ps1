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

function Test-SIPerfNormalRun {
    <# PURE. A NORMAL run (point 2): kind scheduled, result complete (SI's "ok"), not the first run of a new data model, not
       cancelled. #>
    param($Run)
    if ($null -eq $Run) { return $false }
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
       after ring 0, kind full -- it counts as the version's run, point 2). $null when there is none yet. #>
    param([AllowEmptyCollection()][object[]]$Runs = @(), [Parameter(Mandatory)][string]$Version)
    @($Runs | Where-Object { $_ -and "$(Get-SIPerfField $_ 'version')".Trim() -eq $Version.Trim() -and "$(Get-SIPerfField $_ 'result')" -eq 'complete' -and $null -ne (Get-SIPerfField $_ 'totalSec') } |
        Sort-Object { Get-SIPerfStartKey $_ } -Descending) | Select-Object -First 1
}

function Get-SIPerfRegression {
    <#
        PURE. -Proof: the proof run { runId; version; totalSec; steps[{ step; sec }] }; -History: internal's other runs. Baseline =
        the newest 3 NORMAL runs (Test-SIPerfNormalRun) on ANOTHER version than the proof's. Returns @{ Verdict ('ok' |
        'regression' | 'no-baseline'); Baseline (runs used); Regressions[]; Changed[] (> 10 %); Lines[] } -- a row is
        @{ step; beforeSec (median); afterSec (proof) }; the total is the row '(total)'. A step with no seconds (null) on either
        side is never compared -- never counted as 0.
    #>
    param([Parameter(Mandatory)]$Proof, [AllowEmptyCollection()][object[]]$History = @())
    $pv = "$(Get-SIPerfField $Proof 'version')".Trim(); $pid0 = "$(Get-SIPerfField $Proof 'runId')"
    $base = @(@($History | Where-Object { (Test-SIPerfNormalRun $_) -and "$(Get-SIPerfField $_ 'version')".Trim() -ne $pv -and "$(Get-SIPerfField $_ 'runId')" -ne $pid0 }) |
              Sort-Object { Get-SIPerfStartKey $_ } -Descending | Select-Object -First $script:SIPerfBaselineRuns)
    $res = [pscustomobject]@{ Verdict = 'ok'; Baseline = $base.Count; Regressions = @(); Changed = @(); Lines = @() }
    if (-not $base.Count) { $res.Verdict = 'no-baseline'; $res.Lines = @('no earlier normal run on internal to compare with'); return $res }
    $reg = New-Object System.Collections.Generic.List[object]; $chg = New-Object System.Collections.Generic.List[object]
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($s in @(Get-SIPerfField $Proof 'steps')) {
        $name = "$(Get-SIPerfField $s 'step')"; $sec = Get-SIPerfField $s 'sec'
        if (-not $name -or $null -eq $sec) { continue }
        $prev = @(foreach ($b in $base) { foreach ($x in @(Get-SIPerfField $b 'steps')) { if ("$(Get-SIPerfField $x 'step')" -eq $name -and $null -ne (Get-SIPerfField $x 'sec')) { [double](Get-SIPerfField $x 'sec') } } })
        $med = Get-SIPerfMedian -Values $prev
        if ($null -eq $med) { continue }
        $rows.Add([pscustomobject]@{ step = $name; beforeSec = [Math]::Round($med, 1); afterSec = [Math]::Round([double]$sec, 1) })
    }
    $tot = @($base | ForEach-Object { Get-SIPerfField $_ 'totalSec' } | Where-Object { $null -ne $_ } | ForEach-Object { [double]$_ })
    $totMed = Get-SIPerfMedian -Values $tot
    $pt = Get-SIPerfField $Proof 'totalSec'
    if ($null -ne $totMed -and $null -ne $pt) { $rows.Add([pscustomobject]@{ step = '(total)'; beforeSec = [Math]::Round($totMed, 1); afterSec = [Math]::Round([double]$pt, 1) }) }
    foreach ($r in $rows) {
        if ($r.beforeSec -gt 0 -and [Math]::Abs($r.afterSec - $r.beforeSec) / $r.beforeSec -gt $script:SIPerfReportRatio) { $chg.Add($r) }
        if (Test-SIPerfSlower -Before $r.beforeSec -After $r.afterSec) { $reg.Add($r) }
    }
    $res.Regressions = @($reg.ToArray()); $res.Changed = @($chg.ToArray())
    if ($reg.Count) { $res.Verdict = 'regression' }
    $res.Lines = @(@($reg | ForEach-Object { 'REGRESSION {0}: median {1} s -> proof {2} s' -f $_.step, $_.beforeSec, $_.afterSec }) +
                   @($chg | Where-Object { $reg -notcontains $_ } | ForEach-Object { 'changed > 10 % {0}: median {1} s -> proof {2} s' -f $_.step, $_.beforeSec, $_.afterSec }))
    $res
}

function Get-SIPerfHeldLine {
    <# PURE. The ONE ready-to-send line for Invardia when a regression holds ring 1-3 (coordinator 2026-12-10):
       "PERF-REGRESS-1 HELD <version>: <step> <median>s -> <proof>s; ..." #>
    param([Parameter(Mandatory)][string]$Version, [AllowEmptyCollection()][object[]]$Regressions = @())
    'PERF-REGRESS-1 HELD {0}: {1}' -f $Version, ((@($Regressions | ForEach-Object { '{0} {1}s -> {2}s' -f $_.step, $_.beforeSec, $_.afterSec })) -join '; ')
}

function Get-SIPerfVerdict {
    <#
        PURE. The release's PERF-REGRESS-1 decision for -Version from internal's runs (-Runs: its lastRuns of the run history).
        -SecurityRelease: a security release with no engine change (only the image build moved) -- measured on internal's proof
        alone, said with the exact ask line. -AcceptedBy: the id of the owner's release-candidate decision that accepted the
        regression (named in the result; never silent). Returns @{ Held; State ('ok' | 'regression' | 'accepted' | 'waiting' |
        'no-baseline'); Lines[]; Ask; HeldLine; Regressions[]; Changed[] }:
          waiting       no proof run on internal for -Version yet -- held (the comparison is not made yet)
          no-baseline   no earlier normal run to compare with -- not held, said
          regression    held; HeldLine = the line for Invardia
          accepted      a regression the owner accepted (-AcceptedBy) -- not held, the decision named
    #>
    param([AllowEmptyCollection()][object[]]$Runs = @(), [Parameter(Mandatory)][string]$Version, [switch]$SecurityRelease, [string]$AcceptedBy = '')
    $out = [pscustomobject]@{ Held = $false; State = 'ok'; Lines = @(); Ask = ''; HeldLine = ''; Regressions = @(); Changed = @(); Proof = '' }
    if ($SecurityRelease) { $out.Ask = $script:SIPerfSecurityAsk }
    $proof = Select-SIPerfProofRun -Runs $Runs -Version $Version
    if (-not $proof) {
        $out.Held = $true; $out.State = 'waiting'
        $out.Lines = @(('no completed proof run of {0} on internal yet -- rings 1-3 wait for it (PERF-REGRESS-1)' -f $Version))
        $out.HeldLine = ('PERF-REGRESS-1 HELD {0}: no completed proof run on internal yet' -f $Version)
        return $out
    }
    $out.Proof = "$(Get-SIPerfField $proof 'runId')"
    $r = Get-SIPerfRegression -Proof $proof -History @($Runs | Where-Object { $_ -ne $proof })
    $out.Regressions = @($r.Regressions); $out.Changed = @($r.Changed)
    $out.Lines = @(@(('internal''s proof run {0} of {1} against the median of {2} earlier normal run(s)' -f $out.Proof, $Version, $r.Baseline)) + @($r.Lines))
    if ($r.Verdict -eq 'no-baseline') { $out.State = 'no-baseline'; return $out }
    if ($r.Verdict -eq 'regression') {
        if ("$AcceptedBy".Trim()) { $out.State = 'accepted'; $out.Lines += ('the regression is ACCEPTED by the owner on decision {0}' -f "$AcceptedBy".Trim()); return $out }
        $out.Held = $true; $out.State = 'regression'
        $out.HeldLine = Get-SIPerfHeldLine -Version $Version -Regressions $r.Regressions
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
