#Requires -Version 5.1
<#
    SecurityInsight -- THE ONE SIZING RULE (#1509 framework SIZING-1, #1510 the owner's cost round of 2026-11-29).

    Container Apps bill what is RESERVED, not what is used. One rule decides the size of every job, the web app, the MCP app
    and the SQL databases -- the guided install uses it for a NEW install and the updater brings an EXISTING install to the
    same state (setup\Invoke-SIContainerUpdate.ps1 step 8g; the image check every 15 minutes runs its auto-raise part).

      * THE LADDER (Container Apps consumption pairs, memory = 2 x CPU): 0.5/1 -> 1/2 -> 2/4 -> 4/8 (CPU / GiB).
      * JOB CLASSES (owner-approved 2026-11-29):
          tiny   the 5- / 15-minute jobs: the tick (caj-si-heartbeat, with the sign-in methods folded in), caj-si-image-check,
                 the pipeline runner caj-si-flow (and the retired caj-si-signin-methods) -- minimum 0.5/1. A NEW
                 install starts caj-si-heartbeat and caj-si-flow at 1/2 (they need about 0.9 GiB, measured 2026-12-29).
          heavy  the collections, the CI build, Risk Analysis, the data jobs (Get-SIJobSizingEngine) and the RA workers --
                 minimum 2/4; start by tenant size: small 2/4, medium / large / not known 4/8; then by MEASUREMENT: memory at
                 least 2 x the peak of the last 7 runs. A LARGE tenant's heavy job is never lowered.
          light  every other engine job (mail, verification, support grant, job requests, ...) -- start and minimum 2/4 (the
                 owner's list did not name them: unchanged).
        The old fixed floor (2/4 for every job, 4/8 for heavy ones) is REPLACED by these minimums.
      * AUTO-RAISE FIRST (framework SIZING-1 point 2): a run that ended out of memory (OOMKilled / exit 137 / the engine's
        own out-of-memory end) or whose memory peak was at least 85 % of its reserved memory makes the NEXT run one step
        larger (never above 4/8). It never waits for anyone; it is recorded per job (cfg.InstallState 'Sizing', and the
        job's tag si-sizing) with a WARNING line, and it goes into the heartbeat's Sizing block.
      * LOWERING: A JOB IS NEVER MADE SMALLER, WITH ONE EXCEPTION (below). Seven quiet RUNS can be half an hour, and nothing remembers that a job
        needed its size before. The rule still looks (7 quiet runs since the last change that fit the step below with 2 x
        headroom) and says in the job's line that it would fit; the size stays. (The databases: SQL below.)
      * THE ONE EXCEPTION (owner 2026-12-30: "heartbeat should not require 2 cpu, 1 should be sufficient - chg for all"):
        caj-si-heartbeat goes from exactly 2/4 to 1/2 at an update, ONCE per installation ($script:SISizing.OnceSmaller,
        Get-SISizingOnceSmaller). Only when the customer set no size and no override tag, this rule never sized the job (no mark
        si-sizing, no raise in the record), its memory of the last 7 days was read and stayed at or below 75 % of the new size,
        and no run that was read failed or ran out of memory. Anything that could not be read: the size stays, and the line says why.
        The mark si-sizing written with the new size is what remembers it: a job with a mark is never made smaller. So when the
        15-minute guard raises it again (its raise writes the mark too, and the record), it keeps that size for good.
      * OVERRIDES STICK (framework SIZING-1 point 3, the names in ONE constant: $script:SISizing.OverrideTag / PinTag): a job or
        app tagged invardia-sizing-override 'Cpu:1.0+Memory:2Gi' (CPU 0.25-4 in 0.25 steps, memory 0.5-8 GiB in 0.5 steps) and
        a database tagged invardia-sql-tier-pin '<sku>' (ANY non-empty value pins) are the customer's size: never changed,
        also below the product's default (reported only). A malformed override is IGNORED with a note (the rule applies),
        never half-applied. The tag is checked before EVERY change. ONE exception: an AUTO-RAISE (out of memory) still
        raises an overridden job and REWRITES its override tag to the new size, so it stays the customer's from then on.
        A size that could not be read is never written over.
      * RUN LIMITS are not touched here (every engine job keeps the longest Azure takes, Get-SIJobRunLimit).
      * SQL (coordinator 2026-11-29 from the owner's rule "we will not touch azure sql"): NO automatic raise. The updater only
        LOWERS: the Pro database to S2 (small tenant) or S3 (medium) when the 7-day p95 of DTU used is at most 35 % of the
        target and the time above 60 % of the tier above the target is under 5 % of the week; a large tenant's database is
        never lowered; the identity database to S0 the same way. A database below the minimum is still raised, to the minimum
        ONLY (owner 2026-11-30 "Raise to S1 only": the Pro database S0 / Basic -> S1, never S2 / S3; the identity database Basic -> S0; Pro installs only -- a Community install's database is never raised). High load is reported (Sizing.dtuP95Pct7d, reason sql-load), nothing more.
        SI_Bootstrap_SqlServiceObjective and the pin tag win.

    Every function here is PURE except Invoke-SISizingRule / Invoke-SISizingGuard / Read-SISizingMetricPoints, whose Azure
    calls go through the REST seam -Rest { param($Method, $Uri, $Body, $Resource, $Headers) } -> @{ Status; Body }
    (setup\_shared\SI-UpdateRest.ps1). PowerShell 5.1 and 7. No module.
#>

if (-not (Get-Command -Name Invoke-SIRestJson -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-UpdateRest.ps1')) }

$script:SISizing = @{
    Ladder        = @(
        [pscustomobject]@{ Step = 0; Cpu = 0.5; MemGi = 1.0; Text = '0.5/1' }
        [pscustomobject]@{ Step = 1; Cpu = 1.0; MemGi = 2.0; Text = '1/2' }
        [pscustomobject]@{ Step = 2; Cpu = 2.0; MemGi = 4.0; Text = '2/4' }
        [pscustomobject]@{ Step = 3; Cpu = 4.0; MemGi = 8.0; Text = '4/8' }
    )
    # THE TAG NAMES (framework SIZING-1, Invardia main 0879e2a86 -- ONE method for SI, PIM, EPS and ScheduleIt): the ONLY place
    OverrideTag   = 'invardia-sizing-override'
    PinTag        = 'invardia-sql-tier-pin'
    # the rule's own mark on a job it sized: '<cpu>/<mem>@<yyyy-MM-ddTHH:mmZ>' (the size and when it was set -- the quiet runs
    # are counted from then; the steps that keep a job's size -- the image check, the missing jobs -- keep this size too)
    StateTag      = 'si-sizing'
    RaisePeakPct  = 85
    QuietRuns     = 7
    Headroom      = 2.0
    # the memory of a JOB in Azure Monitor. A Container Apps job has only Executions, UsageNanoCores, UsageBytes, RequestedBytes,
    # RequestedCores, RestartCount, TxBytes and RxBytes; WorkingSetBytes is an APP's name -- asked for a job, Azure refuses the read (400)
    JobMemMetric  = 'UsageBytes'
    # the one job an update makes smaller, once: from exactly the step From to the step To (Ladder), when the highest memory use of the
    # last 7 days is at most PeakMaxPct of the new size (below RaisePeakPct, so the guard does not raise it again at once)
    OnceSmaller   = @{ Job = 'caj-si-heartbeat'; From = 2; To = 1; PeakMaxPct = 75; MinSpanDays = 6.5 }
    TinyJobs      = @('caj-si-heartbeat', 'caj-si-signin-methods', 'caj-si-image-check', 'caj-si-flow')
    # tenant size bands (users + groups + service principals + devices)
    SmallBelow    = 5000
    LargeFrom     = 50000
    # the heartbeat's Sizing block (agreed with Invardia 2026-11-29, shared SIZING-1 for SI / PIM / EPS)
    MaxItems      = 40
    MaxRaises     = 10
    Reasons       = @('oom-restart', 'sql-load', 'cpu-sustained', 'other')
    # SQL: the lower rule
    SqlLowerP95Pct    = 35
    SqlBusyPctOfAbove = 60
    SqlBusyShareMax   = 5
    # the measured points must span the week (6.5 days: the 7-day window less a few buckets at its edges)
    SqlMinSpanDays    = 6.5
    SqlProLadder      = @('S1', 'S2', 'S3', 'S4', 'S6')
    SqlLedgerLadder   = @('S0', 'S1', 'S2', 'S3')
    SqlDtu            = @{ 'Basic' = 5; 'S0' = 10; 'S1' = 20; 'S2' = 50; 'S3' = 100; 'S4' = 200; 'S6' = 400; 'S7' = 800; 'S9' = 1600; 'S12' = 3000 }
    # the app sizes
    WebAppCpu     = 1.0
    WebAppMemGi   = 2.0
    ArmApi        = '2025-07-01'
    MetricsApi    = '2023-10-01'
}

function Get-SISizingConfig { $script:SISizing }

function Get-SISizingLadderStep {
    <# PURE. The ladder step of a size: the exact pair, else the highest step whose memory fits in -MemGi (a size below the
       ladder = 0). Returns @{ Step; Exact; Text }. #>
    param([double]$Cpu, [double]$MemGi)
    $l = @($script:SISizing.Ladder)
    foreach ($s in $l) { if ([double]$s.Cpu -eq $Cpu -and [double]$s.MemGi -eq $MemGi) { return [pscustomobject]@{ Step = [int]$s.Step; Exact = $true; Text = $s.Text } } }
    $at = 0
    foreach ($s in $l) { if ([double]$s.MemGi -le $MemGi) { $at = [int]$s.Step } }
    [pscustomobject]@{ Step = $at; Exact = $false; Text = (Format-SISizingPair -Cpu $Cpu -MemGi $MemGi) }
}

function Format-SISizingPair {
    <# PURE. 0.5, 1 -> '0.5/1'; 2, 4 -> '2/4' (the short form of the heartbeat's from / to). #>
    param([double]$Cpu, [double]$MemGi)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    '{0}/{1}' -f $Cpu.ToString('0.##', $inv), $MemGi.ToString('0.##', $inv)
}

function Get-SISizingJobClass {
    <# PURE. tiny | heavy | light for an engine job, $null for the updater and anything that is not a caj-si-* job. #>
    param([AllowEmptyString()][string]$JobName)
    $n = "$JobName".Trim().ToLowerInvariant()
    # 3.1.94: so does caj-si-image-update (setup\_shared\SI-ImageUpdateJob.ps1 writes its size and limits, compared every 15 minutes)
    # #1637: caj-si-support-query keeps its own size and run limit (its converge writes the whole job on every update)
    # 3.1.103: and caj-si-updater-wake (setup\_shared\SI-UpdaterWakeSetup.ps1 writes its size): raised here, it was written back and reported
    # as changed (si-upd-0812) on every update
    if (-not $n.StartsWith('caj-si-') -or $n -eq 'caj-si-updater' -or $n -in 'caj-si-support-query', 'caj-si-image-update', 'caj-si-updater-wake') { return $null }
    if (@($script:SISizing.TinyJobs) -contains $n) { return 'tiny' }
    if ($n -match '^caj-si-raworker-') { return 'heavy' }
    if ((Get-Command -Name Get-SIJobSizingEngine -ErrorAction SilentlyContinue) -and (Get-SIJobSizingEngine -JobName $n)) { return 'heavy' }
    'light'
}

function Get-SISizingTenantBand {
    <# PURE. small | medium | large | unknown from -Counts (Users, Groups, ServicePrincipals, Devices; $null = not known). #>
    param([hashtable]$Counts)
    if (-not $Counts) { return 'unknown' }
    $n = 0L; $any = $false
    foreach ($k in 'Users', 'Groups', 'ServicePrincipals', 'Devices') {
        $v = 0L
        if ($Counts.ContainsKey($k) -and $null -ne $Counts[$k] -and [long]::TryParse("$($Counts[$k])", [ref]$v) -and $v -gt 0) { $n += $v; $any = $true }
    }
    if (-not $any) { return 'unknown' }
    if ($n -lt [long]$script:SISizing.SmallBelow) { return 'small' }
    if ($n -ge [long]$script:SISizing.LargeFrom) { return 'large' }
    'medium'
}

function Get-SISizingJobLimits {
    <# PURE. The class's steps: @{ Min; Start; NeverLower } (tiny 0 / 0; light 2 / 2; heavy 2 / small 2, else 3; the heavy
       job of a large tenant, or of one whose size is not known, is never lowered). #>
    param([Parameter(Mandatory)][ValidateSet('tiny', 'light', 'heavy')][string]$Class, [string]$Band = 'unknown')
    switch ($Class) {
        'tiny'  { return [pscustomobject]@{ Min = 0; Start = 0; NeverLower = $false } }
        'light' { return [pscustomobject]@{ Min = 2; Start = 2; NeverLower = $false } }
        default { return [pscustomobject]@{ Min = 2; Start = $(if ($Band -eq 'small') { 2 } else { 3 }); NeverLower = ($Band -in 'large', 'unknown') } }
    }
}

function Get-SISizingTag {
    <# PURE. A tag's value from an ARM resource's tags (case-insensitive name), '' when it is not there. #>
    param($Resource, [Parameter(Mandatory)][string]$Name)
    $t = $null
    if ($Resource -is [System.Collections.IDictionary]) { if ($Resource.Contains('tags')) { $t = $Resource['tags'] } }
    elseif ($Resource -and $Resource.PSObject.Properties['tags']) { $t = $Resource.tags }
    if ($null -eq $t) { return '' }
    if ($t -is [System.Collections.IDictionary]) { foreach ($k in @($t.Keys)) { if ([string]$k -ieq $Name) { return "$($t[$k])".Trim() } }; return '' }
    foreach ($p in @($t.PSObject.Properties)) { if ($p.Name -ieq $Name) { return "$($p.Value)".Trim() } }
    ''
}

function ConvertFrom-SISizingOverride {
    <# PURE. An override tag value -> @{ Ok; Cpu; MemGi; Text; Note }; $null when empty. The framework's format
       'Cpu:1.0+Memory:2Gi' (also 'Memory:2'; a '+ReplicaTimeout:<s>' part is read and left alone -- run limits are not sized
       here). CPU 0.25-4 in steps of 0.25, memory 0.5-8 GiB in steps of 0.5, none of ; , = &. Anything else: Ok $false with
       the Note -- the caller IGNORES it (the rule applies), never half-applied. #>
    param([AllowEmptyString()][string]$Value)
    $v = "$Value".Trim()
    if (-not $v) { return $null }
    $bad = { param($why) [pscustomobject]@{ Ok = $false; Cpu = 0.0; MemGi = 0.0; Text = ''; Note = ("its override '{0}' is not a size ({1}) -- ignored, the rule applies" -f $v, $why) } }
    if ($v -match '[;,=&]') { return (& $bad 'it has one of ; , = &') }
    if ($v -notmatch '^(?i)cpu:([0-9.]+)\+memory:([0-9.]+)(gi)?(\+replicatimeout:\d{1,7})?$') { return (& $bad 'Cpu:<c>+Memory:<m>Gi') }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $cpu = 0.0; $mem = 0.0
    if (-not [double]::TryParse($Matches[1], [Globalization.NumberStyles]::Float, $inv, [ref]$cpu) -or -not [double]::TryParse($Matches[2], [Globalization.NumberStyles]::Float, $inv, [ref]$mem)) { return (& $bad 'not a number') }
    if ($cpu -lt 0.25 -or $cpu -gt 4 -or [Math]::Round($cpu * 4) -ne $cpu * 4) { return (& $bad 'CPU 0.25 to 4 in steps of 0.25') }
    if ($mem -lt 0.5 -or $mem -gt 8 -or [Math]::Round($mem * 2) -ne $mem * 2) { return (& $bad 'memory 0.5 to 8 GiB in steps of 0.5') }
    [pscustomobject]@{ Ok = $true; Cpu = $cpu; MemGi = $mem; Text = (Format-SISizingPair -Cpu $cpu -MemGi $mem); Note = '' }
}

function ConvertFrom-SISizingPair {
    <# PURE. '2/4' (the rule's own short form) -> @{ Cpu; MemGi } or $null. #>
    param([AllowEmptyString()][string]$Value)
    if ("$Value".Trim() -notmatch '^([0-9.]+)/([0-9.]+)$') { return $null }
    $inv = [Globalization.CultureInfo]::InvariantCulture; $c = 0.0; $m = 0.0
    if (-not [double]::TryParse($Matches[1], [Globalization.NumberStyles]::Float, $inv, [ref]$c) -or -not [double]::TryParse($Matches[2], [Globalization.NumberStyles]::Float, $inv, [ref]$m) -or $c -le 0 -or $m -le 0) { return $null }
    [pscustomobject]@{ Cpu = $c; MemGi = $m }
}

function Format-SISizingOverride {
    <# PURE. The override tag value the support action and an auto-raise write: 'Cpu:1.0+Memory:2Gi' (the framework's format). #>
    param([double]$Cpu, [double]$MemGi)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    'Cpu:{0}+Memory:{1}Gi' -f $Cpu.ToString('0.0#', $inv), $MemGi.ToString('0.#', $inv)
}

function ConvertFrom-SISizingStateTag {
    <# PURE. The rule's mark si-sizing '<cpu>/<mem>@<time>' -> @{ Cpu; MemGi; ChangedUtc } or $null. #>
    param([AllowEmptyString()][string]$Value)
    $v = "$Value".Trim()
    if ($v -notmatch '^([0-9.]+/[0-9.]+)@(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?Z)$') { return $null }
    $o = ConvertFrom-SISizingPair -Value $Matches[1]; if (-not $o) { return $null }
    $t = [datetime]::MinValue
    if (-not [datetime]::TryParse($Matches[2], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$t)) { return $null }
    [pscustomobject]@{ Cpu = $o.Cpu; MemGi = $o.MemGi; ChangedUtc = $t }
}

function Format-SISizingStateTag {
    <# PURE. The rule's mark for a size set at -AtUtc. #>
    param([double]$Cpu, [double]$MemGi, [datetime]$AtUtc)
    '{0}@{1}' -f (Format-SISizingPair -Cpu $Cpu -MemGi $MemGi), $AtUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mmZ', [Globalization.CultureInfo]::InvariantCulture)
}

function Test-SISizingRuleManaged {
    <# PURE. Does the sizing rule manage this job's size -- its mark si-sizing is set, or it carries a VALID override tag? #>
    param($Job)
    if (-not $Job) { return $false }
    if (ConvertFrom-SISizingStateTag -Value (Get-SISizingTag -Resource $Job -Name $script:SISizing.StateTag)) { return $true }
    $o = ConvertFrom-SISizingOverride -Value (Get-SISizingTag -Resource $Job -Name $script:SISizing.OverrideTag)
    [bool]($o -and $o.Ok)
}

function Get-SISizingKeptSize {
    <# PURE. The size a step that (re)builds a job keeps (the image check, a missing job): a valid override, else the rule's
       mark si-sizing, else $null (the step's own default). @{ Cpu; MemGi; Memory ('1Gi') } . #>
    param($Job)
    if (-not $Job) { return $null }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $o = ConvertFrom-SISizingOverride -Value (Get-SISizingTag -Resource $Job -Name $script:SISizing.OverrideTag)
    if ($o -and $o.Ok) { return [pscustomobject]@{ Cpu = $o.Cpu; MemGi = $o.MemGi; Memory = ('{0}Gi' -f $o.MemGi.ToString('0.#', $inv)) } }
    $s = ConvertFrom-SISizingStateTag -Value (Get-SISizingTag -Resource $Job -Name $script:SISizing.StateTag)
    if ($s) { return [pscustomobject]@{ Cpu = $s.Cpu; MemGi = $s.MemGi; Memory = ('{0}Gi' -f $s.MemGi.ToString('0.#', $inv)) } }
    $null
}

function ConvertTo-SISizingUtc {
    <# PURE. A time from ARM / metrics -> UTC [datetime], or $null. #>
    param([AllowNull()]$Value)
    if ($null -eq $Value -or "$Value".Trim() -eq '') { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    $d = [datetime]::MinValue
    if ([datetime]::TryParse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$d)) { return $d }
    $null
}

function ConvertFrom-SISizingMetrics {
    <# PURE. An Azure Monitor metrics answer ({ value: [ { name: { value }, timeseries: [ { data: [ { timeStamp, maximum,
       average } ] } ] } ] }) -> points @{ Metric; At; Max; Avg } (every series of every metric, values that are there). #>
    param([AllowNull()]$Answer)
    $out = New-Object System.Collections.Generic.List[object]
    if (-not $Answer -or -not $Answer.PSObject.Properties['value']) { return @() }
    foreach ($m in @($Answer.value)) {
        if (-not $m) { continue }
        $name = [string]$m.name.value
        foreach ($ts in @($m.timeseries)) {
            foreach ($d in @($ts.data)) {
                if (-not $d) { continue }
                $at = ConvertTo-SISizingUtc $d.timeStamp; if (-not $at) { continue }
                $mx = $null; $av = $null
                if ($d.PSObject.Properties['maximum'] -and $null -ne $d.maximum) { $mx = [double]$d.maximum }
                if ($d.PSObject.Properties['average'] -and $null -ne $d.average) { $av = [double]$d.average }
                if ($null -eq $mx -and $null -eq $av) { continue }
                $out.Add([pscustomobject]@{ Metric = $name; At = $at; Max = $mx; Avg = $av })
            }
        }
    }
    $out.ToArray()
}

function Get-SISizingRunPeaks {
    <#
        PURE. Each finished execution of a job (-Executions: ARM name, properties.status / startTime / endTime; newest first
        out) with its measured peak: memory (UsageBytes maximum, GiB: a job's own name) and CPU (UsageNanoCores maximum, cores) of the
        metric buckets that overlap the run (-Points: ConvertFrom-SISizingMetrics; -BucketMinutes the interval read).
        -OomExecutions: the names the system log / run health say ended out of memory. A run still going is left out.
        Returns @(@{ Name; Status; Start; End; Oom; PeakMemGi ($null = not measured); PeakCpu }).
    #>
    param([object[]]$Executions = @(), [object[]]$Points = @(), [int]$BucketMinutes = 5, [string[]]$OomExecutions = @())
    $p = { param($o, $n) if ($null -eq $o) { return $null }; $pp = $o.PSObject.Properties[$n]; if ($pp) { $pp.Value } else { $null } }
    $runs = New-Object System.Collections.Generic.List[object]
    $mem = @(@($Points) | Where-Object { $_ -and [string]$_.Metric -eq $script:SISizing.JobMemMetric })
    $cpu = @(@($Points) | Where-Object { $_ -and [string]$_.Metric -eq 'UsageNanoCores' })
    foreach ($e in @($Executions)) {
        if (-not $e) { continue }
        $props = & $p $e 'properties'; if (-not $props) { $props = $e }
        $st = [string](& $p $props 'status')
        if ($st -notin @('Succeeded', 'Failed', 'Stopped')) { continue }
        $start = ConvertTo-SISizingUtc (& $p $props 'startTime'); if (-not $start) { continue }
        $end = ConvertTo-SISizingUtc (& $p $props 'endTime'); if (-not $end) { $end = $start.AddMinutes(30) }
        $from = $start.AddMinutes(-[double]$BucketMinutes); $to = $end
        $pm = $null; foreach ($x in $mem) { if ($x.At -ge $from -and $x.At -le $to) { $v = if ($null -ne $x.Max) { $x.Max } else { $x.Avg }; if ($null -eq $pm -or $v -gt $pm) { $pm = $v } } }
        $pc = $null; foreach ($x in $cpu) { if ($x.At -ge $from -and $x.At -le $to) { $v = if ($null -ne $x.Max) { $x.Max } else { $x.Avg }; if ($null -eq $pc -or $v -gt $pc) { $pc = $v } } }
        $name = [string](& $p $e 'name')
        $oom = (@($OomExecutions) -icontains $name)
        $runs.Add([pscustomobject]@{ Name = $name; Status = $st; Start = $start; End = $end; Oom = [bool]$oom
                                     PeakMemGi = $(if ($null -ne $pm) { [double]$pm / 1GB } else { $null }); PeakCpu = $(if ($null -ne $pc) { [double]$pc / 1e9 } else { $null }) })
    }
    @($runs.ToArray() | Sort-Object Start -Descending)
}

function Get-SISizingOnceSmaller {
    <#
        PURE. MAY THE ONE JOB OF $script:SISizing.OnceSmaller BE MADE SMALLER NOW? $null when the question is not about this job, or not
        about exactly this size (every other job, every other size: as always). Else @{ Lower; Reason }, Lower $true only when ALL of
        it holds: no override tag (also not a malformed one), no mark si-sizing (-StateTag: any text there = the rule sized it before,
        up or down), the record of the rule (-State: cfg.InstallState 'Sizing') was read, names the job and has no raise for it, the
        log is known (-LogKnown), was read (-LogRead) and has no out-of-memory end of it (-SystemLogRows), nothing Azure was asked for is missing
        (-Unread: why), at least 7 runs were read and every one ended well, and the memory of the week (-Points) is measured and at
        most PeakMaxPct of the new size. The customer's own size setting is judged before this (Get-SISizingJobDecision).
    #>
    param([Parameter(Mandatory)][string]$JobName, [Parameter(Mandatory)]$Current, [object[]]$Runs = @(), [object[]]$Points = @(), [AllowEmptyString()][string]$Override = '',
          [AllowEmptyString()][string]$StateTag = '', $State, [bool]$LogRead, [bool]$LogKnown = $true, [object[]]$SystemLogRows = @(), [AllowEmptyString()][string]$Unread = '')
    $o = $script:SISizing.OnceSmaller
    if ($JobName -ne $o.Job) { return $null }
    $f = @($script:SISizing.Ladder)[[int]$o.From]; $t = @($script:SISizing.Ladder)[[int]$o.To]
    if ([double]$Current.Cpu -ne [double]$f.Cpu -or [double]$Current.MemGi -ne [double]$f.MemGi) { return $null }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $no = { param($why) [pscustomobject]@{ Lower = $false; Reason = ('it keeps {0} CPU / {1} GiB: {2}' -f ([double]$f.Cpu).ToString('0.##', $inv), ([double]$f.MemGi).ToString('0.##', $inv), $why) } }
    if ("$Override".Trim()) { return (& $no ('it has the tag {0}' -f $script:SISizing.OverrideTag)) }
    if ("$StateTag".Trim()) { return (& $no 'this rule gave it a size before') }
    $item = if ($State -and $State.PSObject.Properties['items']) { @(@($State.items) | Where-Object { $_ -and [string]$_.name -eq $JobName }) | Select-Object -First 1 } else { $null }
    if (-not $item) { return (& $no 'whether it was made larger before is not known (no record of it could be read)') }
    if (@(Get-SISizingAutoRaiseHistory -State $State -Name $JobName | Where-Object { $_ }).Count) { return (& $no 'it was made larger before because it needed it') }
    if ("$Unread".Trim()) { return (& $no ('its use could not be read ({0})' -f "$Unread".Trim())) }
    if (-not $LogKnown) { return (& $no 'no Log Analytics workspace of this installation is known here, so nothing tells whether a run ended out of memory') }
    if (-not $LogRead) { return (& $no 'whether a run ended out of memory could not be read from the log') }
    if (@(@($SystemLogRows) | Where-Object { $_ -and $_.PSObject.Properties['Job'] -and [string]$_.Job -eq $JobName }).Count) { return (& $no 'a run ended out of memory') }
    $all = @(@($Runs) | Where-Object { $_ })
    if ($all.Count -lt [int]$script:SISizing.QuietRuns) { return (& $no ('only {0} of its runs could be read' -f $all.Count)) }
    $bad = @($all | Where-Object { $_.Oom -or $_.Status -ne 'Succeeded' }) | Select-Object -First 1
    if ($bad) { return (& $no ('its run {0} did not end well' -f $bad.Name)) }
    # the memory of the whole week, not only of the runs that Azure still lists
    $mem = @(@($Points) | Where-Object { $_ -and [string]$_.Metric -eq $script:SISizing.JobMemMetric })
    $days = if ($mem.Count -ge 2) { $m = $mem | Measure-Object -Property At -Minimum -Maximum; ($m.Maximum - $m.Minimum).TotalDays } else { 0 }
    if ($days -lt [double]$o.MinSpanDays) { return (& $no ('its memory use is measured for {0} days, not for a whole week' -f ([double]$days).ToString('0.#', $inv))) }
    $peak = [double](@($mem | ForEach-Object { if ($null -ne $_.Max) { [double]$_.Max } else { [double]$_.Avg } }) | Measure-Object -Maximum).Maximum / 1GB
    $pct = 100 * $peak / [double]$t.MemGi
    $used = 'in the last 7 days it used at most {0} GiB, {1} % of the {2} GiB of the smaller size' -f $peak.ToString('0.##', $inv), $pct.ToString('0', $inv), ([double]$t.MemGi).ToString('0.##', $inv)
    if ($pct -gt [double]$o.PeakMaxPct) { return (& $no ('{0} (the limit is {1} %)' -f $used, [int]$o.PeakMaxPct)) }
    [pscustomobject]@{ Lower = $true; Reason = ('{0}, and no run failed; this is done once' -f $used) }
}

function Get-SISizingJobDecision {
    <#
        PURE. THE RULE FOR ONE JOB. -Current @{ Cpu; MemGi }; -Runs: Get-SISizingRunPeaks (newest first); -Override: the
        override tag's value; -StateTag: the rule's mark si-sizing; -CustomerSet: the names of SI_Bootstrap_Cpu_ / _Memory_<Engine>
        that are set (the customer's size wins as before); -Failure: the job sizing's own signal of the last run
        (Get-SIJobFailureSignal: out of memory or stopped at its run limit); -RaiseOnly: the 15-minute guard (only the
        auto-raise and the minimum, never a lowering or a start size); -CpuNotRead: Azure did not give the processor use of its
        runs -- not lowered on the memory alone; -Once: the answer of Get-SISizingOnceSmaller ($null = not that job).
        Returns @{ Action = raise | lower | keep | pinned | customer; Cpu; MemGi; Memory ('2Gi'); From; To; Reason; ReasonCode
        (oom-restart | other, an auto-raise only); AutoRaise (bool); Warn (bool); Line }.
    #>
    param([Parameter(Mandatory)][string]$JobName, [Parameter(Mandatory)][ValidateSet('tiny', 'light', 'heavy')][string]$Class,
          [string]$Band = 'unknown', [Parameter(Mandatory)]$Current, [object[]]$Runs = @(), [AllowEmptyString()][string]$Override = '',
          [AllowEmptyString()][string]$StateTag = '', [string[]]$CustomerSet = @(), $Failure, [switch]$RaiseOnly, [switch]$CpuNotRead, $Once)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $lad = @($script:SISizing.Ladder)
    $curCpu = [double]$Current.Cpu; $curMem = [double]$Current.MemGi
    $from = Format-SISizingPair -Cpu $curCpu -MemGi $curMem
    $pinnedBy = $null
    $res = {
        param($action, $step, $reason, $code, [bool]$auto, [bool]$warn)
        $s = if ($null -ne $step) { $lad[[int]$step] } else { $null }
        $c = if ($s) { [double]$s.Cpu } else { $curCpu }; $m = if ($s) { [double]$s.MemGi } else { $curMem }
        $to = Format-SISizingPair -Cpu $c -MemGi $m
        $line = switch ($action) {
            'raise'    { 'sizing: {0} raised {1} -> {2} -- {3}' -f $JobName, $from, $to, $reason }
            'lower'    { 'sizing: {0} lowered {1} -> {2} -- {3}' -f $JobName, $from, $to, $reason }
            'pinned'   { 'sizing: {0} keeps {1} -- {2}' -f $JobName, $from, $reason }
            'customer' { 'sizing: {0} keeps {1} -- {2}' -f $JobName, $from, $reason }
            default    { 'sizing: {0} runs {1} -- {2}' -f $JobName, $from, $reason }
        }
        if ($warn) { $line = 'WARNING: ' + $line }
        if ($script:SISizingDecisionNote) { $line = $line + ' (' + $script:SISizingDecisionNote + ')'; $warn = $true; if ($line -notmatch '^WARNING: ') { $line = 'WARNING: ' + $line } }
        [pscustomobject]@{ Action = $action; Cpu = $c; MemGi = $m; Memory = ('{0}Gi' -f $m.ToString('0.0#', $inv)); From = $from; To = $to
                           Reason = $reason; ReasonCode = $code; AutoRaise = $auto; Warn = $warn; Line = $line; RewriteOverride = [bool]($auto -and $pinnedBy) }
    }
    # 1. THE CUSTOMER'S SIZE: the setting (SI_Bootstrap_Cpu_ / _Memory_<Engine>) wins as before; then the override tag -- a
    #    valid one keeps the size (only an auto-raise below changes it, and rewrites the tag); a malformed one is ignored, said
    $script:SISizingDecisionNote = ''
    if (@($CustomerSet | Where-Object { $_ }).Count) { return (& $res 'customer' $null ('{0} is set -- the customer''s size is kept' -f ((@($CustomerSet | Where-Object { $_ })) -join ' / ')) '' $false $false) }
    $pinnedBy = $null
    $o = ConvertFrom-SISizingOverride -Value $Override
    if ($o -and $o.Ok) { $pinnedBy = $o } elseif ($o) { $script:SISizingDecisionNote = $o.Note }
    $lim = Get-SISizingJobLimits -Class $Class -Band $Band
    $cur = Get-SISizingLadderStep -Cpu $curCpu -MemGi $curMem
    $state = ConvertFrom-SISizingStateTag -Value $StateTag
    $since = if ($state) { $state.ChangedUtc } else { $null }
    $recent = @(@($Runs) | Where-Object { $_ -and (-not $since -or $_.Start -ge $since) })
    # 2. AUTO-RAISE: the newest run since the last change ran out of memory, or its peak reached 85 % of what it has
    $hit = $null; $code = ''
    $newest = @($recent | Select-Object -First 1)
    foreach ($r in $newest) {
        if ($r.Oom) { $hit = $r; $code = 'oom-restart'; break }
        if ($null -ne $r.PeakMemGi -and $curMem -gt 0 -and ([double]$r.PeakMemGi / $curMem) * 100 -ge [double]$script:SISizing.RaisePeakPct) { $hit = $r; $code = 'other'; break }
    }
    $failTxt = ''
    # the job sizing's own signal of the last run counts only for a run AFTER the last change (else every update would raise
    # again on the same run)
    $failRun = if ($Failure -and $Failure.PSObject.Properties['Execution']) { @(@($Runs) | Where-Object { $_ -and [string]$_.Name -eq [string]$Failure.Execution }) | Select-Object -First 1 } else { $null }
    $failNew = (-not $since) -or ($failRun -and $failRun.Start -ge $since)
    if (-not $hit -and $Failure -and $failNew -and ([string]$Failure.Kind -in @('oom', 'timeout'))) { $code = $(if ([string]$Failure.Kind -eq 'oom') { 'oom-restart' } else { 'other' }); $failTxt = [string]$Failure.Reason }
    if ($hit -or $failTxt) {
        $why = if ($failTxt) { $failTxt }
               elseif ($code -eq 'oom-restart') { 'its run {0} ended out of memory' -f $hit.Name }
               else { 'its run {0} used {1} GiB of its {2} GiB (at least {3} %)' -f $hit.Name, ([double]$hit.PeakMemGi).ToString('0.##', $inv), $curMem.ToString('0.##', $inv), [int]$script:SISizing.RaisePeakPct }
        if ($cur.Step -ge 3 -and $curMem -ge 8) { return (& $res 'keep' $null ('{0}, but it already has the largest size a job gets (4/8) -- the work must be split, not the job made bigger' -f $why) '' $false $true) }
        $to = [Math]::Min(3, $cur.Step + 1)
        if ($lad[$to].MemGi -le $curMem) { $to = [Math]::Min(3, $to + 1) }
        $ovTxt = if ($pinnedBy) { ('; its override tag {0} is rewritten to the new size' -f $script:SISizing.OverrideTag) } else { '' }
        return (& $res 'raise' $to ('{0} -- the next run gets one size more (auto-raise, it waits for no one){1}' -f $why, $ovTxt) $code $true $true)
    }
    # a VALID override: the customer's size, never changed by the rule (also below the product's minimum -- reported only)
    if ($pinnedBy) {
        $below = ($curMem -lt $lad[$lim.Min].MemGi -or $curCpu -lt $lad[$lim.Min].Cpu)
        return (& $res 'pinned' $null ('its override tag {0} = ''{1}'' is the customer''s size; the updater never changes it{2}' -f $script:SISizing.OverrideTag, "$Override".Trim(), $(if ($below) { (' -- it is below the {0} job minimum {1} (reported only)' -f $Class, $lad[$lim.Min].Text) } else { '' })) '' $false $false)
    }
    # 3. THE MINIMUM of the class (the old fixed floor is replaced by it)
    if ($curMem -lt $lad[$lim.Min].MemGi -or $curCpu -lt $lad[$lim.Min].Cpu) {
        return (& $res 'raise' ([int]$lim.Min) ('below the {0} job minimum {1}' -f $Class, $lad[$lim.Min].Text) '' $false $false)
    }
    if ($RaiseOnly) { return (& $res 'keep' $null 'no out-of-memory run and no high memory peak since the last change' '' $false $false) }
    # 4. THE START SIZE of a job the rule never sized (a heavy job of a medium / large tenant, or one whose size is not known)
    if (-not $state -and $cur.Step -lt $lim.Start -and $curMem -lt $lad[$lim.Start].MemGi) {
        return (& $res 'raise' ([int]$lim.Start) ('the start size of a {0} job for a {1} tenant is {2}' -f $Class, $Band, $lad[$lim.Start].Text) '' $false $false)
    }
    # 4b. THE ONE EXCEPTION: the job of OnceSmaller, once
    if ($Once) { return (& $res $(if ($Once.Lower) { 'lower' } else { 'keep' }) $(if ($Once.Lower) { [int]$script:SISizing.OnceSmaller.To } else { $null }) ([string]$Once.Reason) '' $false $false) }
    # 5. NEVER LOWERED: only said, when 7 quiet runs fit the step below with 2 x headroom
    if ($lim.NeverLower -and $cur.Step -gt $lim.Min) { return (& $res 'keep' $null $(if ($Band -eq 'large') { 'a heavy job of a large tenant is never lowered' } else { 'the size of the tenant is not known -- a heavy job is then never lowered' }) '' $false $false) }
    $low = if ($cur.Exact -or $curMem -gt $lad[$cur.Step].MemGi) { $cur.Step - $(if ($cur.Exact) { 1 } else { 0 }) } else { $cur.Step - 1 }
    if ($low -lt $lim.Min) { return (& $res 'keep' $null ('the {0} job minimum' -f $Class) '' $false $false) }
    $need = [int]$script:SISizing.QuietRuns
    $last = @($recent | Select-Object -First $need)
    if ($last.Count -lt $need) { return (& $res 'keep' $null ('{0} of {1} runs measured since its last change -- lowered only after {1} quiet runs' -f $last.Count, $need) '' $false $false) }
    $s = $lad[$low]
    foreach ($r in $last) {
        if ($r.Status -ne 'Succeeded' -or $r.Oom) { return (& $res 'keep' $null ('a run of the last {0} did not end well ({1}) -- not lowered' -f $need, $r.Name) '' $false $false) }
        if ($null -eq $r.PeakMemGi) { return (& $res 'keep' $null ('its memory peak is not measured for every one of the last {0} runs -- never lowered without a measurement' -f $need) '' $false $false) }
        if ([double]$r.PeakMemGi * [double]$script:SISizing.Headroom -gt [double]$s.MemGi) { return (& $res 'keep' $null ('its peak {0} GiB needs more than {1} with 2 x headroom' -f ([double]$r.PeakMemGi).ToString('0.##', $inv), $s.Text) '' $false $false) }
        if ($null -ne $r.PeakCpu -and [double]$r.PeakCpu -gt [double]$s.Cpu) { return (& $res 'keep' $null ('its CPU peak {0} is above {1} CPU' -f ([double]$r.PeakCpu).ToString('0.##', $inv), $s.Cpu) '' $false $false) }
    }
    if ($CpuNotRead) { return (& $res 'keep' $null 'its processor use could not be read -- never lowered without a measurement' '' $false $false) }
    $peak = (@($last | ForEach-Object { [double]$_.PeakMemGi }) | Measure-Object -Maximum).Maximum
    & $res 'keep' $null ('{0} quiet runs, peak {1} GiB: {2} would fit, but this job is not made smaller' -f $need, ([double]$peak).ToString('0.##', $inv), $s.Text) '' $false $false
}

function ConvertTo-SISizingRaise {
    <# PURE. One auto-raise with its time as ISO UTC text. ConvertFrom-Json gives the stored time as a [datetime], and older
       releases stored it back as "12/30/2026 17:30:00" (UTC) -- both are read; a time that cannot be read is kept as it is. #>
    param([Parameter(Mandatory)]$Raise)
    $at = ConvertTo-SISizingUtc $Raise.atUtc
    [pscustomobject][ordered]@{ atUtc = $(if ($at) { $at.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { [string]$Raise.atUtc })
                                from = [string]$Raise.from; to = [string]$Raise.to; reason = [string]$Raise.reason }
}

function Add-SISizingAutoRaise {
    <# PURE. The job's auto-raise history (newest first by TIME, at most MaxRaises) with one more raise. #>
    param([object[]]$History = @(), [Parameter(Mandatory)][datetime]$AtUtc, [Parameter(Mandatory)][string]$From, [Parameter(Mandatory)][string]$To, [string]$Reason = 'other')
    if (@($script:SISizing.Reasons) -notcontains $Reason) { $Reason = 'other' }
    $new = [ordered]@{ atUtc = $AtUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); from = $From; to = $To; reason = $Reason }
    $all = @([pscustomobject]$new) + @(@($History) | Where-Object { $_ })
    @($all | ForEach-Object { ConvertTo-SISizingRaise $_ } | Sort-Object { $t = ConvertTo-SISizingUtc $_.atUtc; if ($t) { $t } else { [datetime]::MinValue } } -Descending |
        Select-Object -First ([int]$script:SISizing.MaxRaises))
}

# =====================================================================================================================
#  SQL -- the lower-only rule
# =====================================================================================================================
function Get-SISizingSqlTarget {
    <# PURE. The tier the rule wants for a database: Data (the Pro database) small S2, medium S3, large / not known: '' (kept);
       Ledger (the identity database) S0. #>
    param([ValidateSet('Data', 'Ledger')][string]$Role = 'Data', [string]$Band = 'unknown')
    if ($Role -eq 'Ledger') { return 'S0' }
    switch ($Band) { 'small' { 'S2' } 'medium' { 'S3' } default { '' } }
}

function Get-SISizingSqlLoad {
    <# PURE. The 7-day load of a database from its metric points (dtu_consumption_percent: Avg per bucket, Max per bucket) at
       its current -CapacityDtu: @{ Points; P95Pct; MaxPct; P95Dtu; BusySharePct (share of buckets whose MAX is above
       -BusyDtu) }. Points 0 = not measured. #>
    param([object[]]$Points = @(), [int]$CapacityDtu, [double]$BusyDtu = 0)
    $pts = @(@($Points) | Where-Object { $_ -and [string]$_.Metric -match '^dtu_consumption_percent$' -and ($null -ne $_.Avg -or $null -ne $_.Max) })
    if (-not $pts.Count -or $CapacityDtu -le 0) { return [pscustomobject]@{ Points = 0; P95Pct = $null; MaxPct = $null; P95Dtu = $null; BusySharePct = $null } }
    $avg = @($pts | ForEach-Object { if ($null -ne $_.Avg) { [double]$_.Avg } else { [double]$_.Max } } | Sort-Object)
    $idx = [int][Math]::Ceiling(0.95 * $avg.Count) - 1; if ($idx -lt 0) { $idx = 0 }
    $p95 = [double]$avg[$idx]
    $mx = (@($pts | ForEach-Object { if ($null -ne $_.Max) { [double]$_.Max } else { [double]$_.Avg } }) | Measure-Object -Maximum).Maximum
    $busy = 0
    if ($BusyDtu -gt 0) { foreach ($x in $pts) { $v = if ($null -ne $x.Max) { [double]$x.Max } else { [double]$x.Avg }; if ($v * $CapacityDtu / 100 -gt $BusyDtu) { $busy++ } } }
    [pscustomobject]@{ Points = $pts.Count; P95Pct = $p95; MaxPct = [double]$mx; P95Dtu = ($p95 * $CapacityDtu / 100); BusySharePct = (100.0 * $busy / $pts.Count) }
}

function Get-SISizingSqlDecision {
    <#
        PURE. THE SQL RULE FOR ONE DATABASE (lower only). -Current: the service objective it has ('S3'); -Role Data | Ledger;
        -Band; -Pin: the pin tag's value; -Override: SI_Bootstrap_SqlServiceObjective (Data only -- it keeps its own path in
        SI-SqlTier.ps1, here it only stops the rule); -Points: the 7-day metric points.
        Lowered to the target when: not pinned, no customer size, the band has a target below the current tier, the current
        tier is Standard, the 7-day p95 of DTU used <= 35 % of the target and the time above 60 % of the tier ABOVE the target
        is under 5 % of the week. NEVER a raise. Returns @{ Action = lower | keep | pinned; From; To; Reason; P95Pct; MaxPct;
        Load }.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Current, [ValidateSet('Data', 'Ledger')][string]$Role = 'Data', [string]$Band = 'unknown',
          [AllowEmptyString()][string]$Pin = '', [AllowEmptyString()][string]$Override = '', [object[]]$Points = @())
    $dtu = $script:SISizing.SqlDtu
    $cur = "$Current".Trim()
    $capNow = if ($dtu.ContainsKey($cur)) { [int]$dtu[$cur] } else { 0 }
    $keep = { param($why, $load) [pscustomobject]@{ Action = 'keep'; From = $cur; To = $cur; Reason = $why; P95Pct = $(if ($load) { $load.P95Pct } else { $null }); MaxPct = $(if ($load) { $load.MaxPct } else { $null }); Load = $load } }
    $load0 = Get-SISizingSqlLoad -Points $Points -CapacityDtu $capNow
    if ("$Pin".Trim()) {
        return [pscustomobject]@{ Action = 'pinned'; From = $cur; To = $cur; Reason = ('its pin tag {0} = ''{1}'' is the customer''s tier; the updater never changes it' -f $script:SISizing.PinTag, "$Pin".Trim()); P95Pct = $load0.P95Pct; MaxPct = $load0.MaxPct; Load = $load0 }
    }
    if ($Role -eq 'Data' -and "$Override".Trim()) { return (& $keep ('SI_Bootstrap_SqlServiceObjective = {0} is set -- that size applies' -f "$Override".Trim()) $load0) }
    if (-not $capNow -or $cur -notmatch '^S\d+$') { return (& $keep ('{0} is not a Standard tier the rule lowers' -f $(if ($cur) { $cur } else { 'its tier' })) $load0) }
    # a tier above the product's own (the Pro database above S3, the identity database above S1) was set for that install
    # (the large installs' S6): never lowered by the rule
    if (($Role -eq 'Data' -and $capNow -gt 100) -or ($Role -eq 'Ledger' -and $capNow -gt 20)) { return (& $keep ('{0} is above the product''s own tier -- it was chosen for this install and is never lowered by the rule' -f $cur) $load0) }
    $target = Get-SISizingSqlTarget -Role $Role -Band $Band
    if (-not $target) { return (& $keep $(if ($Band -eq 'large') { 'a large install''s database is never lowered' } else { 'the tenant''s size is not known -- never lowered' }) $load0) }
    $capT = [int]$dtu[$target]
    if ($capNow -le $capT) { return (& $keep ('{0} is at or below {1}; the rule never raises' -f $cur, $target) $load0) }
    $ladder = if ($Role -eq 'Ledger') { @($script:SISizing.SqlLedgerLadder) } else { @($script:SISizing.SqlProLadder) }
    $i = [array]::IndexOf([string[]]$ladder, $target)
    $above = if ($i -ge 0 -and $i + 1 -lt $ladder.Count) { $ladder[$i + 1] } else { $cur }
    $busyDtu = [double]$dtu[$above] * [double]$script:SISizing.SqlBusyPctOfAbove / 100
    $load = Get-SISizingSqlLoad -Points $Points -CapacityDtu $capNow -BusyDtu $busyDtu
    if (-not $load.Points) { return (& $keep 'its 7-day load could not be read -- never lowered without a measurement' $load) }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    # A FULL WEEK MEASURED (reliability over cost): a database that has existed, or been measured, for less than the week
    # (a new install, a gap in the metrics) has no 7-day p95 yet -- never lowered on a shorter window
    $ats = @(@($Points) | Where-Object { $_ -and [string]$_.Metric -match '^dtu_consumption_percent$' -and $_.PSObject.Properties['At'] -and $_.At -is [datetime] } | ForEach-Object { $_.At })
    $spanDays = if ($ats.Count -ge 2) { (($ats | Measure-Object -Maximum).Maximum - ($ats | Measure-Object -Minimum).Minimum).TotalDays } else { 0 }
    if ($spanDays -lt [double]$script:SISizing.SqlMinSpanDays) { return (& $keep ('only {0} days of its load are measured -- lowered only on a full week' -f ([double]$spanDays).ToString('0.#', $inv)) $load) }
    $limDtu = $capT * [double]$script:SISizing.SqlLowerP95Pct / 100
    if ($load.P95Dtu -gt $limDtu) { return (& $keep ('its 7-day p95 is {0} DTU, above {1} % of {2} ({3} DTU)' -f ([double]$load.P95Dtu).ToString('0.#', $inv), [int]$script:SISizing.SqlLowerP95Pct, $target, $limDtu.ToString('0.#', $inv)) $load) }
    if ($load.BusySharePct -ge [double]$script:SISizing.SqlBusyShareMax) { return (& $keep ('{0} % of the week above {1} % of {2} -- not lowered' -f ([double]$load.BusySharePct).ToString('0.#', $inv), [int]$script:SISizing.SqlBusyPctOfAbove, $above) $load) }
    [pscustomobject]@{ Action = 'lower'; From = $cur; To = $target; P95Pct = $load.P95Pct; MaxPct = $load.MaxPct; Load = $load
                       Reason = ('7-day p95 {0} DTU (at most {1} % of {2}), {3} % of the week above {4} % of {5}' -f ([double]$load.P95Dtu).ToString('0.#', $inv), [int]$script:SISizing.SqlLowerP95Pct, $target, ([double]$load.BusySharePct).ToString('0.#', $inv), [int]$script:SISizing.SqlBusyPctOfAbove, $above) }
}

# =====================================================================================================================
#  The heartbeat's Sizing block (agreed with Invardia 2026-11-29) -- built from the items the updater recorded
# =====================================================================================================================
function New-SISizingItem {
    <# PURE. One item of Sizing.items, each key only when known: name, kind app | job | sql, reservedCpu, reservedMemGi, sku,
       peakCpu7d, peakMemGi7d, dtuP95Pct7d, dtuMaxPct7d, autoRaises, overridePinned. #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][ValidateSet('app', 'job', 'sql')][string]$Kind,
          $ReservedCpu, $ReservedMemGi, [string]$Sku, $PeakCpu7d, $PeakMemGi7d, $DtuP95Pct7d, $DtuMaxPct7d, [object[]]$AutoRaises = @(), $OverridePinned,
          # an app only (WEBAPP-ONDEMAND-1, coordinator 2026-11-29): the web app's WebAppAlwaysOn and its minimum replicas
          $AlwaysOn, $MinReplicas)
    $r2 = { param($v) [Math]::Round([double]$v, 2) }
    $o = [ordered]@{ name = $Name; kind = $Kind }
    if ($null -ne $ReservedCpu) { $o.reservedCpu = & $r2 $ReservedCpu }
    if ($null -ne $ReservedMemGi) { $o.reservedMemGi = & $r2 $ReservedMemGi }
    if ("$Sku".Trim()) { $o.sku = "$Sku".Trim() }
    if ($null -ne $PeakCpu7d) { $o.peakCpu7d = & $r2 $PeakCpu7d }
    if ($null -ne $PeakMemGi7d) { $o.peakMemGi7d = & $r2 $PeakMemGi7d }
    if ($null -ne $DtuP95Pct7d) { $o.dtuP95Pct7d = & $r2 $DtuP95Pct7d }
    if ($null -ne $DtuMaxPct7d) { $o.dtuMaxPct7d = & $r2 $DtuMaxPct7d }
    $ar = @(@($AutoRaises) | Where-Object { $_ } | Select-Object -First ([int]$script:SISizing.MaxRaises))
    if ($ar.Count) { $o.autoRaises = [object[]]@($ar | ForEach-Object { ConvertTo-SISizingRaise $_ }) }
    if ($null -ne $OverridePinned) { $o.overridePinned = [bool]$OverridePinned }
    if ($Kind -eq 'app' -and $null -ne $AlwaysOn) { $o.alwaysOn = [bool]$AlwaysOn }
    if ($Kind -eq 'app' -and $null -ne $MinReplicas) { $o.minReplicas = [int]$MinReplicas }
    [pscustomobject]$o
}

function ConvertTo-SISizingStateJson {
    <# PURE. The cfg.InstallState 'Sizing' value: { countedUtc, items[<= 40] } as compact JSON. #>
    # -WebAppAlwaysOn (WEBAPP-ONDEMAND-1 point 4): the install's choice, reported ONCE at the top as Sizing.webAppAlwaysOn ($null = left out)
    # WEBAPP-ONDEMAND-1 v3 point 9 (HEARTBEAT-FIELDS v9): -WebAppIdle = Get-SIWebAppIdleRecord's answer -- the idle reading
    # (webAppIdleHours24h + webAppIdleReadUtc, only when there is one to keep) and webAppChoiceSinceUtc (when the current 24 x 7 /
    # on-demand choice took effect: the app made, or the choice changed); $null = none of them
    param([object[]]$Items = @(), [Parameter(Mandatory)][datetime]$NowUtc, $WebAppAlwaysOn = $null, $WebAppIdle = $null)
    # the job of OnceSmaller first: without its item the rule can not know its raises, so it never falls out of the 40
    $it = @(@($Items) | Where-Object { $_ }); $one = [string]$script:SISizing.OnceSmaller.Job
    $it = @(@($it | Where-Object { [string]$_.name -eq $one }) + @($it | Where-Object { [string]$_.name -ne $one }) | Select-Object -First ([int]$script:SISizing.MaxItems))
    $o = [ordered]@{ countedUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    if ($null -ne $WebAppAlwaysOn) { $o.webAppAlwaysOn = [bool]$WebAppAlwaysOn }
    if ($WebAppIdle) {
        if ("$($WebAppIdle.SinceUtc)".Trim()) { $o.webAppChoiceSinceUtc = "$($WebAppIdle.SinceUtc)".Trim() }
        if ($null -ne $WebAppIdle.Hours -and "$($WebAppIdle.ReadUtc)".Trim()) { $o.webAppIdleHours24h = [int]$WebAppIdle.Hours; $o.webAppIdleReadUtc = "$($WebAppIdle.ReadUtc)".Trim() }
    }
    $o.items = [object[]]$it
    ConvertTo-Json -InputObject $o -Depth 8 -Compress
}

function Get-SIWebAppIdleKept {
    <# PURE. The idle part of a stored 'Sizing' state, as -WebAppIdle takes it (the 15-minute guard rewrites the record and keeps
       it unchanged): @{ Hours; ReadUtc; SinceUtc } or $null. #>
    param($State)
    if (-not $State) { return $null }
    $p = { param($n) if ($State.PSObject.Properties[$n]) { $State.$n } else { $null } }
    $since = & $p 'webAppChoiceSinceUtc'; $h = & $p 'webAppIdleHours24h'; $read = & $p 'webAppIdleReadUtc'
    if ($null -eq $since -and $null -eq $h) { return $null }
    $txt = { param($v) if ($null -eq $v) { '' } elseif ($v -is [datetime]) { $(if ($v.Kind -eq [DateTimeKind]::Unspecified) { [datetime]::SpecifyKind($v, [DateTimeKind]::Utc) } else { $v.ToUniversalTime() }).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { "$v" } }
    [pscustomobject]@{ Hours = $(if ($null -ne $h -and "$h" -match '^\d+$') { [int]$h } else { $null }); ReadUtc = (& $txt $read); SinceUtc = (& $txt $since) }
}

function ConvertFrom-SIWebAppIdleMetrics {
    <# PURE (WEBAPP-ONDEMAND-1 v3 point 9). An Azure Monitor metrics answer for Replicas (PT1H, Minimum) -> @{ Ok; Hours; Why }:
       Hours = the hours whose minimum was an explicit 0; an hour without a data point is no reading for that hour (never
       counted as idle). No data point with a value at all = no proof (Ok $false) -- never a 0 for that. #>
    param($Answer)
    $pts = @()
    try { foreach ($m in @($Answer.value)) { foreach ($ts in @($m.timeseries)) { foreach ($d in @($ts.data)) { if ($d) { $pts += $d } } } } } catch { $pts = @() }
    $vals = @($pts | Where-Object { $_.PSObject.Properties['minimum'] -and $null -ne $_.minimum })
    if (-not $vals.Count) { return [pscustomobject]@{ Ok = $false; Hours = $null; Why = 'the Replicas metric has no data point for the last 24 h' } }
    $idle = @($vals | Where-Object { [double]$_.minimum -eq 0 }).Count
    [pscustomobject]@{ Ok = $true; Hours = [int][Math]::Min(24, $idle); Why = '' }
}

function Read-SIWebAppIdleHours {
    <# The web app's idle hours of the 24 h before -NowUtc: GET <app id>/providers/Microsoft.Insights/metrics (Replicas, PT1H,
       Minimum, api-version 2023-10-01) with the updater's EXISTING identity (Contributor on the resource group reads metrics).
       @{ Ok; Hours; Why } -- a failed read (no right, an error, no data) is Ok $false: the field is then left out, never 0. #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$ResourceId, [Parameter(Mandatory)][datetime]$NowUtc)
    try {
        # 24 WHOLE hours (PT1H buckets that start on the hour): the window ends at the last full hour before the read
        $u0 = $NowUtc.ToUniversalTime(); $to = New-Object DateTime $u0.Year, $u0.Month, $u0.Day, $u0.Hour, 0, 0, ([DateTimeKind]::Utc); $from = $to.AddHours(-24)
        $span = '{0}/{1}' -f $from.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture), $to.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        $u = 'https://management.azure.com{0}/providers/Microsoft.Insights/metrics?api-version=2023-10-01&metricnames=Replicas&interval=PT1H&aggregation=Minimum&timespan={1}' -f $ResourceId.TrimEnd('/'), $span
        ConvertFrom-SIWebAppIdleMetrics (Invoke-SIRestJson -Rest $Rest -Uri $u -What 'the web app''s Replicas metric')
    } catch { [pscustomobject]@{ Ok = $false; Hours = $null; Why = $_.Exception.Message } }
}

function Get-SIWebAppIdleRecord {
    <#
        PURE (WEBAPP-ONDEMAND-1 v3 point 9). What the updater keeps of the idle proof on its daily run. -Previous: the stored
        'Sizing' state; -AlwaysOn: the web app's choice now (min replicas >= 1); -CreatedUtc: when the app was made (ARM
        systemData.createdAt, '' unknown); -Reading: Read-SIWebAppIdleHours' answer ($null = not read). Returns @{ Hours; ReadUtc;
        SinceUtc; Why }:
          * SinceUtc = when the current choice took effect: now when the stored choice differs (a change); else the stored value;
            never before the app was made; no stored state and no creation time = now (counted as a fresh install);
          * the reading is kept only when it was read AND at least 24 h have passed since SinceUtc -- a failed read, or one
            inside the first 24 h after an install or a change, keeps NO reading (the heartbeat then leaves the field out).
    #>
    param($Previous, [Parameter(Mandatory)][bool]$AlwaysOn, [AllowEmptyString()][string]$CreatedUtc = '', $Reading, [Parameter(Mandatory)][datetime]$NowUtc)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $now = $NowUtc.ToUniversalTime(); $iso = { param($d) $d.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', $inv) }
    $parse = { param($s) if ($s -is [datetime]) { if ($s.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($s, [DateTimeKind]::Utc) }; return $s.ToUniversalTime() }; $d = [datetime]::MinValue; if ("$s".Trim() -and [datetime]::TryParse("$s", $inv, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$d)) { $d } else { $null } }
    $prevOn = $null; if ($Previous -and $Previous.PSObject.Properties['webAppAlwaysOn'] -and $Previous.webAppAlwaysOn -is [bool]) { $prevOn = [bool]$Previous.webAppAlwaysOn }
    $prevSince = if ($Previous -and $Previous.PSObject.Properties['webAppChoiceSinceUtc']) { & $parse $Previous.webAppChoiceSinceUtc } else { $null }
    $created = & $parse $CreatedUtc
    $since = $null
    if ($null -ne $prevOn -and $prevOn -ne $AlwaysOn) { $since = $now }
    elseif ($prevSince) { $since = $prevSince }
    elseif ($created) { $since = $created }
    elseif (-not $Previous) { $since = $now }
    if ($since -and $created -and $created -gt $since) { $since = $created }
    $sinceTxt = if ($since) { & $iso $since } else { '' }
    if (-not $Reading -or -not $Reading.Ok) { return [pscustomobject]@{ Hours = $null; ReadUtc = ''; SinceUtc = $sinceTxt; Why = $(if ($Reading) { 'the idle hours could not be read ({0}) -- left out' -f $Reading.Why } else { 'the idle hours were not read' }) } }
    if ($since -and ($now - $since).TotalHours -lt 24) { return [pscustomobject]@{ Hours = $null; ReadUtc = ''; SinceUtc = $sinceTxt; Why = 'less than 24 h since the install or the last change of the 24 x 7 choice -- the idle hours are left out' } }
    [pscustomobject]@{ Hours = [int]$Reading.Hours; ReadUtc = (& $iso $now); SinceUtc = $sinceTxt; Why = '' }
}

function ConvertFrom-SISizingStateJson {
    <# PURE. The 'Sizing' value back: @{ countedUtc; items } or $null. #>
    param([AllowEmptyString()][string]$Json)
    if (-not "$Json".Trim()) { return $null }
    try { $o = $Json | ConvertFrom-Json } catch { return $null }
    if (-not $o -or -not $o.PSObject.Properties['items']) { return $null }
    $o
}

function Get-SISizingAutoRaiseHistory {
    <# PURE. The auto-raises recorded earlier for -Name in a 'Sizing' state ($null = none). #>
    param($State, [Parameter(Mandatory)][string]$Name)
    if (-not $State) { return @() }
    foreach ($i in @($State.items)) { if ($i -and [string]$i.name -eq $Name -and $i.PSObject.Properties['autoRaises']) { return @($i.autoRaises) } }
    @()
}

# =====================================================================================================================
#  The reads and the change (through -Rest)
# =====================================================================================================================
function Read-SISizingMetricPoints {
    <# The 7-day metric points of a resource (-ResourceId) for -Metrics, maximum + average per -Interval. @() when they cannot
       be read (no right, no data) -- the caller then never lowers. Never throws. Azure refuses the WHOLE read when it does not
       know one of the names: each figure is then asked for on its own, so that one refused figure does not lose the others.
       -Failed (a list): gets @{ Metric; Why } of each figure that was not read -- the caller says it in its log. #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$ResourceId, [Parameter(Mandatory)][string[]]$Metrics,
          [string]$Interval = 'PT5M', [string]$Timespan = 'P7D', [string]$Aggregation = 'Maximum,Average', $Failed)
    $read = {
        param([string[]]$Names)
        $u = 'https://management.azure.com{0}/providers/Microsoft.Insights/metrics?api-version={1}&metricnames={2}&interval={3}&timespan={4}&aggregation={5}' -f `
            $ResourceId.TrimEnd('/'), $script:SISizing.MetricsApi, ($Names -join ','), $Interval, $Timespan, $Aggregation
        ConvertFrom-SISizingMetrics (Invoke-SIRestJson -Rest $Rest -Uri $u -What 'the metrics')
    }
    $say = { param($Name, $Why) if ($null -ne $Failed) { $null = $Failed.Add([pscustomobject]@{ Metric = [string]$Name; Why = [string]$Why }) } }
    try { return @(& $read $Metrics) } catch { if ($Metrics.Count -eq 1) { & $say $Metrics[0] $_.Exception.Message; return @() } }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($m in $Metrics) { try { foreach ($x in @(& $read @($m))) { $out.Add($x) } } catch { & $say $m $_.Exception.Message } }
    $out.ToArray()
}

function Get-SISizingUnreadLines {
    <# PURE. What Azure did not give about the jobs (-Unread: @{ Job; What = runs | memory | processor; Why }) -> one WARNING line
       per kind, with the jobs and the reason: a job that is not measured is never shown as a job that has the right size. #>
    param([object[]]$Unread = @())
    foreach ($k in @(@{ What = 'runs'; Text = 'the last runs'; Then = 'not made smaller, and made larger only when the log says that a run ended out of memory' },
                     @{ What = 'memory'; Text = 'the memory use'; Then = 'not made smaller, and made larger only when a run ended out of memory' },
                     @{ What = 'processor'; Text = 'the processor use'; Then = 'not made smaller' })) {
        $u = @(@($Unread) | Where-Object { $_ -and [string]$_.What -eq $k.What }); if (-not $u.Count) { continue }
        'WARNING: sizing: {0} of {1} job(s) could not be read ({2}): {3} -- such a job is {4}; the next update tries again' -f $k.Text, $u.Count, ((@($u | ForEach-Object { [string]$_.Job })) -join ', '), ([string]$u[0].Why), $k.Then
    }
}

function Invoke-SISizingTagWrite {
    <# One PATCH of a resource's tags (all it has + -Set; -Remove dropped) at -ApiVersion. @{ Ok; Why }. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$Uri, $Resource, [hashtable]$Set = @{}, [string[]]$Remove = @())
    try {
        $tags = [ordered]@{}
        $t = if ($Resource -and $Resource.PSObject.Properties['tags']) { $Resource.tags } else { $null }
        if ($t) { foreach ($p in @($t.PSObject.Properties)) { if (@($Remove) -inotcontains $p.Name) { $tags[$p.Name] = [string]$p.Value } } }
        foreach ($k in @($Set.Keys)) { $tags[[string]$k] = [string]$Set[$k] }
        $r = & $Rest 'PATCH' $Uri (ConvertTo-Json -InputObject ([ordered]@{ tags = $tags }) -Compress -Depth 4) 'https://management.azure.com/' @{ 'Content-Type' = 'application/json' }
        if ($r -and [int]$r.Status -ge 200 -and [int]$r.Status -lt 300) { return [pscustomobject]@{ Ok = $true; Why = '' } }
        [pscustomobject]@{ Ok = $false; Why = (Format-SIRestFailure -Response $r) }
    } catch { [pscustomobject]@{ Ok = $false; Why = $_.Exception.Message } }
}

function Invoke-SISizingRule {
    <#
        EVERY UPDATE (step 8g) -- and, with -RaiseOnly, THE GUARD of the image check every 15 minutes: the rule applied to
        every caj-si-* job of -Jobs but the updater. Per job: its executions and its 7-day metrics (UsageBytes,
        UsageNanoCores) read, the decision (Get-SISizingJobDecision), ONE read-modify-write PATCH of its size
        (Invoke-SIJobSizePatch: its run limit as it has it), the rule's mark (si-sizing) written with it, read back.
        -Band: Get-SISizingTenantBand. -Globals: SI_Bootstrap_Cpu_ / _Memory_<Engine>. -OomExecutions: the execution names
        the system log / run health say ended out of memory. -State: the cfg.InstallState 'Sizing' read before (the
        auto-raise history). -SystemLogRows / -RunHealthRows: the log's rows themselves (Get-SIJobSizingKql): a job made smaller by
        this rule is not looked at by the job sizing any more, so an out-of-memory end that only they show (no run name in the
        system log; an engine that caught the error and ended Succeeded) raises it here. -LogRead: the system log WAS read (without it the
        one job of OnceSmaller keeps its size); -LogKnown $false: the update found no workspace at all, and the line says so. -WhatIf: the plan only. -BudgetSeconds: the guard stops looking at more jobs after it.
        Returns @{ Results = @(@{ Job; Action; Line }); Lines; Items (Sizing items of the jobs); Raised; Unread (the
        figures Azure did not give, each said in Lines) }. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [object[]]$Jobs = @(), [string]$Band = 'unknown', [hashtable]$Globals = @{}, [string[]]$OomExecutions = @(), $State, [switch]$RaiseOnly,
          [switch]$WhatIf, [int]$BudgetSeconds = 0, [string]$UpdaterName = '', [datetime]$NowUtc = [datetime]::UtcNow, [hashtable]$Failures = @{}, [object[]]$SystemLogRows = @(), [object[]]$RunHealthRows = @(), [bool]$LogRead = $false, [bool]$LogKnown = $true,
          # asked right before a size is written (the job's whole template goes back with it): $false = nothing is written this time
          [scriptblock]$BeforeWrite)
    $results = New-Object System.Collections.Generic.List[object]
    $lines = New-Object System.Collections.Generic.List[string]
    $items = New-Object System.Collections.Generic.List[object]
    $unread = New-Object System.Collections.Generic.List[object]
    $raised = 0
    $t0 = [datetime]::UtcNow
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $mine = @(@($Jobs) | Where-Object { $_ -and (Get-SISizingJobClass -JobName ([string]$_.name)) -and (-not $UpdaterName -or [string]$_.name -ne $UpdaterName) })
    foreach ($j in $mine) {
        $name = [string]$j.name
        if ($BudgetSeconds -gt 0 -and ([datetime]::UtcNow - $t0).TotalSeconds -gt $BudgetSeconds) { $lines.Add(('sizing: the guard''s time is up -- the jobs after {0} are looked at on the next tick' -f $name)); break }
        try {
            $class = Get-SISizingJobClass -JobName $name
            $size = Get-SIJobCurrentSize -Job $j
            # a size that could not be read is never written over
            if ([double]$size.Cpu -le 0 -or [double]$size.MemoryGi -le 0) {
                $l = 'WARNING: sizing: {0} -- its CPU and memory could not be read; nothing is written over a size that is not known' -f $name
                $results.Add([pscustomobject]@{ Job = $name; Action = 'failed'; Line = $l }); $lines.Add($l); continue
            }
            $cur = [pscustomobject]@{ Cpu = [double]$size.Cpu; MemGi = [double]$size.MemoryGi }
            $override = Get-SISizingTag -Resource $j -Name $script:SISizing.OverrideTag
            $ovParsed = ConvertFrom-SISizingOverride -Value $override
            $stateTag = Get-SISizingTag -Resource $j -Name $script:SISizing.StateTag
            $e = Get-SIJobSizingEngine -JobName $name
            $eng = if ($e) { [string]$e.Engine } else { (($name -replace '^(?i)caj-si-', '') -replace '-(producer|worker)$', '') }
            $sfx = Get-SIEngineSettingSuffix -Engine $eng
            $cust = @(@(('SI_Bootstrap_Cpu_{0}' -f $sfx), ('SI_Bootstrap_Memory_{0}' -f $sfx)) | Where-Object { $Globals -and $Globals.ContainsKey($_) -and -not [string]::IsNullOrWhiteSpace([string]$Globals[$_]) })
            $id = [string]$j.id; if (-not $id) { $id = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs/{2}' -f $SubscriptionId, $ResourceGroup, $name }
            # the runs and their peaks (a read that fails = no measurement: nothing is lowered, an out-of-memory end still raises, and the log says it)
            $execs = @()
            try { $execs = @(Get-SIRestList -Rest $Rest -Uri ('https://management.azure.com{0}/executions?api-version={1}' -f $id, $script:SISizing.ArmApi) -What ('the executions of {0}' -f $name)) } catch { $execs = @(); $unread.Add([pscustomobject]@{ Job = $name; What = 'runs'; Why = $_.Exception.Message }) }
            $bad = New-Object System.Collections.Generic.List[object]
            $pts = @(Read-SISizingMetricPoints -Rest $Rest -ResourceId $id -Metrics @($script:SISizing.JobMemMetric, 'UsageNanoCores') -Timespan $(if ($RaiseOnly) { 'PT6H' } else { 'P7D' }) -Failed $bad)
            foreach ($b in $bad) { $unread.Add([pscustomobject]@{ Job = $name; What = $(if ($b.Metric -eq 'UsageNanoCores') { 'processor' } else { 'memory' }); Why = $b.Why }) }
            $runs = @(Get-SISizingRunPeaks -Executions $execs -Points $pts -OomExecutions $OomExecutions)
            # how its last run ended, by the log's own rows. A job the job sizing still looks after (no mark of this rule) was judged there
            # already in the same update; a run limit counts only for a sized job (more memory does not help a small one that hangs)
            $fail = $Failures[$name]
            if (-not $fail -and ($RaiseOnly -or -not $e -or (Test-SISizingRuleManaged -Job $j)) -and (Get-Command -Name Get-SIJobFailureSignal -ErrorAction SilentlyContinue)) {
                $fail = Get-SIJobFailureSignal -JobName $name -Engine $(if ($e) { [string]$e.Engine } else { '' }) -ReplicaTimeout $(if ($e) { [int]$size.ReplicaTimeout } else { 0 }) -Executions $execs -SystemLogRows $SystemLogRows -RunHealthRows $(if ($e) { $RunHealthRows } else { @() })
            }
            $once = if ($RaiseOnly) { $null } else {
                Get-SISizingOnceSmaller -JobName $name -Current $cur -Runs $runs -Points $pts -Override $override -StateTag $stateTag -State $State -LogRead $LogRead -LogKnown $LogKnown -SystemLogRows $SystemLogRows `
                    -Unread ([string](@($unread | Where-Object { $_.Job -eq $name } | ForEach-Object { '{0}: {1}' -f $_.What, $_.Why }) | Select-Object -First 1))
            }
            $ch = Get-SISizingJobDecision -Once $once -JobName $name -Class $class -Band $Band -Current $cur -Runs $runs -Override $override -StateTag $stateTag -CustomerSet $cust -Failure $fail -RaiseOnly:$RaiseOnly -CpuNotRead:(@($bad | Where-Object { $_.Metric -eq 'UsageNanoCores' }).Count -gt 0)
            $hist = @(Get-SISizingAutoRaiseHistory -State $State -Name $name)
            $pk = @($runs | Select-Object -First ([int]$script:SISizing.QuietRuns) | Where-Object { $null -ne $_.PeakMemGi })
            $peakMem = if ($pk.Count) { (@($pk | ForEach-Object { [double]$_.PeakMemGi }) | Measure-Object -Maximum).Maximum } else { $null }
            $pc = @($runs | Select-Object -First ([int]$script:SISizing.QuietRuns) | Where-Object { $null -ne $_.PeakCpu })
            $peakCpu = if ($pc.Count) { (@($pc | ForEach-Object { [double]$_.PeakCpu }) | Measure-Object -Maximum).Maximum } else { $null }
            $reserved = $cur
            if ($ch.Action -in @('raise', 'lower')) {
                if ($WhatIf) {
                    $l = ($ch.Line -replace ' raised ', ' would be raised ' -replace ' lowered ', ' would be lowered ') + ' (re-run with -Apply)'
                    $results.Add([pscustomobject]@{ Job = $name; Action = ('would-' + $ch.Action); Line = $l }); $lines.Add($l)
                } else {
                    # THE OVERRIDE TAG CHECKED AGAIN right before the change (the job as it is now): a tag set since the list was read wins
                    $uri = 'https://management.azure.com{0}?api-version={1}' -f $id, $script:SIJobSizePatchApi
                    $now = $null; try { $now = Invoke-SIRestJson -Rest $Rest -Uri $uri -What ('the job {0}' -f $name) } catch { $now = $null }
                    $nowOv = if ($now) { ConvertFrom-SISizingOverride -Value (Get-SISizingTag -Resource $now -Name $script:SISizing.OverrideTag) } else { $null }
                    if (-not $now) {
                        $l = 'WARNING: sizing: {0} could not be read right before the change -- nothing is written over a size that is not known; the next update tries again' -f $name
                        $results.Add([pscustomobject]@{ Job = $name; Action = 'failed'; Line = $l }); $lines.Add($l)
                    } elseif ($BeforeWrite -and -not (& $BeforeWrite)) {
                        $l = 'sizing: {0} keeps its size for now -- its image may be changing; the next tick tries again' -f $name
                        $results.Add([pscustomobject]@{ Job = $name; Action = 'failed'; Line = $l }); $lines.Add($l)
                    } elseif (-not $ch.RewriteOverride -and $nowOv -and $nowOv.Ok) {
                        $l = 'sizing: {0} keeps its size -- its override tag {1} was set meanwhile; the updater never changes it' -f $name, $script:SISizing.OverrideTag
                        $results.Add([pscustomobject]@{ Job = $name; Action = 'pinned'; Line = $l }); $lines.Add($l)
                    } elseif ($ch.Action -eq 'lower' -and ((Get-SISizingTag -Resource $now -Name $script:SISizing.StateTag) -or (Get-SISizingTag -Resource $now -Name $script:SISizing.OverrideTag) -or [double](Get-SIJobCurrentSize -Job $now).MemoryGi -ne $cur.MemGi -or [double](Get-SIJobCurrentSize -Job $now).Cpu -ne $cur.Cpu)) {
                        $l = 'sizing: {0} keeps its size -- it was changed meanwhile' -f $name
                        $results.Add([pscustomobject]@{ Job = $name; Action = 'keep'; Line = $l }); $lines.Add($l)
                    } else {
                        $p = Invoke-SIJobSizePatch -Rest $Rest -JobUri $uri -JobName $name -Cpu ($ch.Cpu.ToString('0.0#', $inv)) -Memory $ch.Memory -ReplicaTimeout ([int]$size.ReplicaTimeout) -CurrentReplicaTimeout ([int]$size.ReplicaTimeout) -Worker:($name -like '*-worker')
                        foreach ($n in @($p.Lines)) { $lines.Add(('sizing: {0}' -f $n)) }
                        if ($p.Ok) {
                            # the rule's mark (the size and when) -- the quiet runs are counted from it; read back with the size
                            $back = $null; try { $back = Invoke-SIRestJson -Rest $Rest -Uri $uri -What ('the job {0}' -f $name) } catch { $back = $null }
                            $tset = @{ $script:SISizing.StateTag = (Format-SISizingStateTag -Cpu $ch.Cpu -MemGi $ch.MemGi -AtUtc $NowUtc) }
                            # an auto-raise of an overridden job rewrites the override to the new size (framework SIZING-1)
                            if ($ch.RewriteOverride) { $tset[$script:SISizing.OverrideTag] = Format-SISizingOverride -Cpu $ch.Cpu -MemGi $ch.MemGi }
                            $tw = Invoke-SISizingTagWrite -Rest $Rest -Uri $uri -Resource $back -Set $tset
                            $bs = if ($back) { Get-SIJobCurrentSize -Job $back } else { $null }
                            $ok = ($bs -and [double]$bs.Cpu -eq [double]$ch.Cpu -and [double]$bs.MemoryGi -eq [double]$ch.MemGi)
                            $l = $ch.Line + $(if (-not $ok) { ' -- WARNING: it does not read back with the new size yet; the next update checks again' } else { '' }) + $(if (-not $tw.Ok) { (' (its sizing mark was not written: {0})' -f $tw.Why) } else { '' })
                            $results.Add([pscustomobject]@{ Job = $name; Action = $(if ($ch.Action -eq 'raise') { 'raised' } else { 'lowered' }); Line = $l }); $lines.Add($l)
                            $reserved = [pscustomobject]@{ Cpu = $ch.Cpu; MemGi = $ch.MemGi }
                            if ($ch.AutoRaise) { $raised++; $hist = @(Add-SISizingAutoRaise -History $hist -AtUtc $NowUtc -From $ch.From -To $ch.To -Reason $ch.ReasonCode) }
                        } else {
                            $l = 'WARNING: sizing: {0} was NOT {1} ({2}): {3} -- the next update tries again' -f $name, $(if ($ch.Action -eq 'raise') { 'raised' } else { 'lowered' }), $ch.Reason, $p.Why
                            $results.Add([pscustomobject]@{ Job = $name; Action = 'failed'; Line = $l }); $lines.Add($l)
                        }
                    }
                }
            } else {
                $results.Add([pscustomobject]@{ Job = $name; Action = $ch.Action; Line = $ch.Line })
                if ($ch.Warn -or $once -or $ch.Action -in @('pinned', 'customer')) { $lines.Add($ch.Line) }
            }
            $items.Add((New-SISizingItem -Name $name -Kind job -ReservedCpu $reserved.Cpu -ReservedMemGi $reserved.MemGi -PeakCpu7d $peakCpu -PeakMemGi7d $peakMem -AutoRaises $hist -OverridePinned ([bool]($ovParsed -and $ovParsed.Ok -or $ch.RewriteOverride))))
        } catch {
            $l = 'sizing: {0} was not checked ({1}) -- the next update tries again' -f $name, $_.Exception.Message
            $results.Add([pscustomobject]@{ Job = $name; Action = 'failed'; Line = $l }); $lines.Add($l)
        }
    }
    foreach ($l in @(Get-SISizingUnreadLines -Unread $unread.ToArray())) { $lines.Add($l) }
    if (-not $RaiseOnly -and -not $unread.Count -and -not @($results | Where-Object { $_.Action -in @('raised', 'lowered', 'would-raise', 'would-lower', 'failed') }).Count) {
        $lines.Add(('sizing: every job ({0}) has the size the rule gives -- nothing changed' -f $mine.Count))
    }
    [pscustomobject]@{ Results = $results.ToArray(); Lines = $lines.ToArray(); Items = $items.ToArray(); Raised = $raised; Unread = $unread.ToArray() }
}
