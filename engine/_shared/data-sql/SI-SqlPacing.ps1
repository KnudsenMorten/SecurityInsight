#Requires -Version 5.1
<#
    SecurityInsight -- THE DATABASE'S OWN LOAD PACES THE LARGE WRITERS (owner 2026-10-18: a product fix, never "buy a bigger
    database"; three school installs and a large customer saw "the database is at its limit" for whole hours of a full run).

    WHAT IT IS. One shared helper every large batched writer calls BEFORE each batch:
      * Risk Analysis Detailed streaming its findings (Write-SIDataJsonRows, the chunked JSON insert it uses),
      * the data sync's prepared-context field fill (SI-DataViewContext.ps1 Invoke-SIDataViewContext) and the views' derive,
      * collection retention's batched deletes (Invoke-SIDataBatchedDelete).
    The removal of RETIRED collections (key ranges and batches) uses its own rule instead -- it waits until the database is
    calm (Invoke-SISqlPacingHousekeeping, -Housekeeping).
    It reads the database's own load -- log write, data IO and CPU, in percent of what its tier allows -- and:
      above the HIGH mark (SI_SqlPacing_HighPercent, default 85)  waits before the batch -- a measured pause that grows
                                                                   while the database stays above it -- and asks for a
                                                                   smaller next batch;
      between the marks                                            keeps the pause it has (no growth, no shrink);
      below the LOW mark (SI_SqlPacing_LowPercent, default 70)     back to today's pace: no pause.
    No row is ever left out, no batch is cut short and nothing is capped: the writer only goes slower while the database is
    saturated, so the web app and the other jobs keep a share. Equal output is the contract (the tests prove it).

    WHERE THE LOAD COMES FROM (cheapest first; "unknown" = today's behaviour, it never fails a writer):
      1. sys.dm_db_resource_stats through the writer's own SQL seam (Azure SQL: one row per 15 s; the newest ~30 s are
         used). Needs VIEW DATABASE (PERFORMANCE) STATE: an identity without it gets "denied" once and the next source is used.
      2. The database's Azure Monitor metrics through ARM (log_write_percent, physical_data_read_percent, cpu_percent;
         one-minute values; the same read the heartbeat makes with the engine identity), at most once a minute.
      3. Neither -> the writer's OWN MEASURED STATEMENT TIME (#881; a data sync failed at one install on "VIEW DATABASE
         PERFORMANCE STATE permission denied"): the writers size their batches for a steady time each (Get-SIDataNextSize),
         so a batch that takes far longer than the batches before it is the database slowing down -- 1.7 x their median is
         read as the HIGH mark, 1.4 x as the LOW mark (Get-SISqlPacingMeasuredLoad). Needs no right and no statement.
      4. Nothing measured yet -> unknown: no pause, said once in plain words.
    Only a REAL connection (New-SIDataSqlInvoke marks its seam with SISqlTarget) or a source registered explicitly
    (Register-SISqlPacingSource -- the tests) is read: any other seam behaves exactly as before, with no extra statement.

    THE LOG says it in ONE plain line per minute at most: "pacing: the database is at 97 % log write -- slower batches (8 s
    pause before each)" / "pacing: the database is back at 42 % -- the usual pace". No internal numbers.

    ONLY WHILE PEOPLE USE THE WEB APP (moved on purpose 2026-12-01 (3.1.66): owner "i want both" -- pace only while web users
    are active; measured at internal: ~10 of an 86-minute data sync were pauses, also at night with nobody on the pages).
    The pauses are there so the web app keeps a share of a busy database. So the writers' rule above applies only while a
    person uses the web app; with nobody on it the writer goes at its full pace -- no pause and no smaller batch (the
    database's own resource governance still applies). THE SIGNAL is the database's own sessions (sys.dm_exec_sessions,
    read through the writer's seam at most every 20 s): a session of this database named 'SecurityInsight web' (the web
    app's and the MCP server's connections for a person -- SI.Management.Core\SqlApplicationName.cs; the web app's own timers
    are named 'SecurityInsight web background' and never count) or the unnamed .NET client of an older web app (under
    another identity than the engine's own), that runs or asked something in the last 5 minutes. It is reliable because
    the name travels in every connection's login record (program_name), costs no right beyond the one the load read
    already needs, and reads no table data. Not seen = today's behaviour, never less safe: a database that does not show
    the engine the other sessions (VIEW DATABASE STATE not granted -- it then shows only the caller's own session, without
    an error), a failed read, or a seam that is not a real connection -> the pacing rule as before. One plain line when the
    pacing switches on or off because of people. No time of day. The removal of retired collections (-Housekeeping) keeps
    its own rule: it is background work that gives way to the database itself.
    SCOPE (coordinator review 2026-12-01): ONLY the data sync's load and build work follows the people -- the data sync's
    entry (engine\pro-data\Invoke-SIDataSync.ps1) switches it on around its work (Set-SISqlPacingUserAware). Risk Analysis,
    every other job, the deletes of retention (-AlwaysPace) and the housekeeping are paced as before, people or not.
    REAL DISTRESS STILL BACKS OFF: nobody on the web app removes only the PRE-EMPTIVE pauses. A statement that timed out or
    was throttled (-2, 258, 40501, 49918-49920, 10928/10929; noted by the data seam, Write-SISqlPacingDistress) within the
    last 2 minutes brings back the rule as before -- a smaller batch and a pause -- with or without people
    (Get-SISqlPacingDistress).
    moved on purpose 2026-12-04 (datasync speed batch A, owner-approved; review 2): with NOBODY seen on the web app inside
    the data sync, a batch far slower than the batches before it is NO LONGER distress (it was: 1.7 x their median) --
    measured at a large install, ~2,100 s of a data sync were such pauses while nobody used the web app and no statement was
    throttled (the batches are sized by their own time, so a range twice the median is normal, not distress). Only a
    statement that timed out or was throttled brings the pauses back then. WHAT IS TRUE PER CASE, inside the data sync:
      nobody seen     no pause; a timed-out / throttled statement in the last 2 minutes = the rule as before
      people seen     exactly as at the release before: the database's figures (source 1 / 2) or, when neither can be read,
      / not known     the measured statement time (source 3, #881); AND a batch far slower than the batches before it is
                      still distress (Get-SISqlPacingDistress -Users) -- a slow batch pauses even with low figures, as before
    Outside the data sync (Risk Analysis, the other jobs, the deletes of retention, the housekeeping) nothing changed.

    PS 5.1 safe: no ?. / ??, no ternary. No module.
#>
# DATA-SI3-043: the install's topology (subscription, resource group, storage, workspace) comes from the install record only
if (-not (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue)) { $siTopoLib = [IO.Path]::Combine($PSScriptRoot, '..', 'SI-InstallNames.ps1'); if (Test-Path -LiteralPath $siTopoLib) { . $siTopoLib } }

# the pacer of each SQL seam, for the life of the process (a seam that is gone takes its pacer with it)
$script:SISqlPacers = New-Object 'System.Runtime.CompilerServices.ConditionalWeakTable[object,object]'

$script:SISqlPacingDmvSql = 'SELECT TOP (2) end_time, avg_cpu_percent, avg_data_io_percent, avg_log_write_percent FROM sys.dm_db_resource_stats ORDER BY end_time DESC'
$script:SISqlPacingArmApi = '2023-10-01'

# 2026-12-01 (3.1.66) who uses the web app: the names its SQL connections carry (SI.Management.Core\SqlApplicationName.cs --
# the same texts, a test checks both), the unnamed .NET client of an older web app, and how recent a request still counts
$script:SISqlPacingWebApp = 'SecurityInsight web'
$script:SISqlPacingWebBackground = 'SecurityInsight web background'
$script:SISqlPacingWebUnnamed = 'Core Microsoft SqlClient Data Provider'
$script:SISqlPacingUsersWindowSeconds = 300
# ONLY the data sync's load and build work follows the people (Set-SISqlPacingUserAware, switched on by
# engine\pro-data\Invoke-SIDataSync.ps1 around its work): Risk Analysis, every other job, the deletes of retention
# (-AlwaysPace) and the housekeeping keep the pacing as before -- on a small database the data sync's log writes must still
# give way to Risk Analysis' stream at night (coordinator review 2026-12-01)
# #1741 (3.1.107, Invardia's yes 2026-12-19): THE PUBLISHED-COPY WRITER follows the people too (Invoke-SIPublishedCopyRefresh
# switches it on around its work). The 2026-12-01 review kept every other writer out because on a small database the data
# sync's log writes must give way to Risk Analysis' stream at night. That reason does not hold for the copy writer any more:
# it now runs at the run's END, after every step (Risk Analysis ended long before), inside the install's lock (no run, so no
# Risk Analysis, can start beside it); only copies a stopped writer left stale are caught up later by a wake-up's upkeep, and
# a Risk Analysis then running beside it is covered by the waiting-job rule below. What it still gives way to: a person on the web app, a statement that timed out or was
# throttled (Get-SISqlPacingDistress), and -- its own extra rule -- another job of the install (the heartbeat, the updater,
# the image job) that has waited a minute or more for the database (the users read's Starved, -Pacer.WatchStarved): then the
# rule as before, exactly as for a person. Measured live before: the writer paced against its own load (85 % reached by its
# own four ranges), ~29 s pause per ~7 s wave = ~20 % of the time writing.
$script:SISqlPacingUserAware = $false
# Seen = sessions other than the caller's own (none = the database does not show them: not known); People = a person's
# session of THIS database that runs or asked something within the window. Catalog views only, no table data.
$script:SISqlPacingUsersSql = @'
SET NOCOUNT ON;
SELECT (SELECT COUNT(*) FROM sys.dm_exec_sessions WHERE session_id <> @@SPID) AS Seen,
       (SELECT COUNT(*) FROM sys.dm_exec_sessions AS s
         WHERE s.session_id <> @@SPID AND s.is_user_process = 1 AND s.database_id = DB_ID()
           AND (s.program_name = @Web OR (s.program_name = @Unnamed AND s.login_name <> SUSER_SNAME()))
           AND (s.status = N'running'
                OR s.last_request_start_time >= DATEADD(second, -@WindowSeconds, GETDATE())
                OR s.last_request_end_time >= DATEADD(second, -@WindowSeconds, GETDATE()))) AS People,
       -- #1741: Starved = a request of ANOTHER session of this database (not the published-copy writer's own connections) that
       -- has waited @StarvedSeconds or more -- one wait that long (a lock, a blocked session), or a request that long that is
       -- waiting now (the log-rate limit's many short waits). The install's own small jobs (the heartbeat, the updater, the
       -- image job) are seen this way, whatever their connection is called. Read only where the caller watches for it.
       (SELECT COUNT(*) FROM sys.dm_exec_requests AS r JOIN sys.dm_exec_sessions AS s ON s.session_id = r.session_id
         WHERE r.session_id <> @@SPID AND s.is_user_process = 1 AND r.database_id = DB_ID()
           AND ISNULL(s.program_name, N'') <> @Copy
           AND (r.wait_time >= @StarvedSeconds * 1000 OR (r.wait_type IS NOT NULL AND r.total_elapsed_time >= @StarvedSeconds * 1000))) AS Starved;
'@
# #1741: the name the published-copy writer's own connections carry (SI-DataPublishedRun.ps1 Invoke-SIPublishedCopyRangeWave --
# the same text, a test checks both) and how long another job may wait for the database before the writer gives way to it
$script:SISqlPacingCopyApp = 'SecurityInsight published copy'
$script:SISqlPacingStarvedSeconds = 60

# the step's progress mark (Write-SIStepProgress) -- a written batch is progress (Invoke-SISqlPacing)
if (-not (Get-Command -Name Write-SIStepProgress -ErrorAction SilentlyContinue)) { $__spf = [System.IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'SI-StepPhase.ps1'); if ([System.IO.File]::Exists($__spf)) { . $__spf } }

function Get-SISqlPacingSettings {
    <#
        PURE over the globals (or -Globals). @{ Enabled; High; Low }:
          SI_SqlPacing_Enabled      on unless 'false' / '0' / 'no' / 'off' / $false (default ON: it only slows a saturated database)
          SI_SqlPacing_HighPercent  1..100, default 85
          SI_SqlPacing_LowPercent   0..High-1, default 70 (a value at or above High becomes High - 15, at least 0)
        A value that is not a number keeps its default.
    #>
    param([System.Collections.IDictionary]$Globals)
    $g = {
        param($n)
        if ($Globals) { if ($Globals.Contains($n)) { return $Globals[$n] } else { return $null } }
        Get-Variable -Name $n -Scope Global -ValueOnly -ErrorAction SilentlyContinue
    }
    $on = $true
    $e = & $g 'SI_SqlPacing_Enabled'
    if ($null -ne $e) {
        if ($e -is [bool]) { $on = [bool]$e }
        elseif ("$e".Trim() -match '^(?i)(false|0|no|off|\$false)$') { $on = $false }
    }
    $num = { param($v, [double]$d) $x = 0.0; if ($null -ne $v -and [double]::TryParse("$v".Trim(), [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$x)) { return $x }; $d }
    $high = & $num (& $g 'SI_SqlPacing_HighPercent') 85
    if ($high -lt 1 -or $high -gt 100) { $high = 85 }
    $low = & $num (& $g 'SI_SqlPacing_LowPercent') 70
    if ($low -lt 0) { $low = 0 }
    if ($low -ge $high) { $low = [Math]::Max(0, $high - 15) }
    [pscustomobject]@{ Enabled = $on; High = [double]$high; Low = [double]$low }
}

function ConvertFrom-SISqlPacingDmvRows {
    <#
        PURE. Rows of sys.dm_db_resource_stats (newest first) -> @{ Log; Data; Cpu; Max; Source = 'database' } over the newest
        rows given (their average per component), or $null when there is none. Max = the highest of the three: the share of
        its tier the database uses (what DTU percent is).
    #>
    param([object[]]$Rows = @())
    $get = { param($r, $k) if ($r -is [System.Collections.IDictionary]) { $r[$k] } else { $r.$k } }
    $n = 0; $lw = 0.0; $io = 0.0; $cpu = 0.0
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $a = & $get $r 'avg_log_write_percent'; $b = & $get $r 'avg_data_io_percent'; $c = & $get $r 'avg_cpu_percent'
        if (($null -eq $a -or $a -is [System.DBNull]) -and ($null -eq $b -or $b -is [System.DBNull]) -and ($null -eq $c -or $c -is [System.DBNull])) { continue }
        $n++
        if ($null -ne $a -and -not ($a -is [System.DBNull])) { $lw += [double]$a }
        if ($null -ne $b -and -not ($b -is [System.DBNull])) { $io += [double]$b }
        if ($null -ne $c -and -not ($c -is [System.DBNull])) { $cpu += [double]$c }
    }
    if ($n -eq 0) { return $null }
    New-SISqlPacingLoad -Log ($lw / $n) -Data ($io / $n) -Cpu ($cpu / $n) -Source 'database'
}

function ConvertFrom-SISqlPacingMetrics {
    <#
        PURE. An ARM metrics answer (log_write_percent / physical_data_read_percent / cpu_percent, one value per minute) ->
        the load of the NEWEST minute that carries a value per metric, or $null when none carries one.
    #>
    param($Metrics)
    if ($null -eq $Metrics -or -not $Metrics.PSObject.Properties['value']) { return $null }
    $v = @{}
    foreach ($m in @($Metrics.value)) {
        if ($null -eq $m) { continue }
        $name = ''; try { $name = [string]$m.name.value } catch { $name = '' }
        $last = $null
        foreach ($ts in @($m.timeseries)) {
            foreach ($d in @($ts.data)) {
                if ($null -eq $d) { continue }
                $x = $null
                foreach ($k in 'average', 'maximum') { if ($d.PSObject.Properties[$k] -and $null -ne $d.$k) { $x = [double]$d.$k; break } }
                if ($null -ne $x) { $last = $x }
            }
        }
        if ($null -ne $last) { $v[$name] = $last }
    }
    if ($v.Count -eq 0) { return $null }
    $pick = { param($k) if ($v.ContainsKey($k)) { [double]$v[$k] } else { 0.0 } }
    New-SISqlPacingLoad -Log (& $pick 'log_write_percent') -Data (& $pick 'physical_data_read_percent') -Cpu (& $pick 'cpu_percent') -Source 'metrics'
}

function Get-SISqlPacingMeasuredLoad {
    <#
        PURE. #881 The load as the writer's own statements measure it, when the database's figures cannot be read: -LastBatchMs
        against the MEDIAN of the batches before it (-Times, oldest first). Max = 50 x last / median, so a batch 1.7 x the
        median reads as 85 (the default HIGH mark) and 1.4 x as 70 (LOW). $null until three batches are measured, or when
        -LastBatchMs is not a measurement. Source 'measured'.
    #>
    param([long[]]$Times = @(), [long]$LastBatchMs = 0)
    $t = @(@($Times) | Where-Object { $_ -gt 0 })
    if ($LastBatchMs -le 0 -or $t.Count -lt 3) { return $null }
    $s = @($t | Sort-Object)
    $mid = [int][Math]::Floor($s.Count / 2)
    $median = if ($s.Count % 2) { [double]$s[$mid] } else { ([double]$s[$mid - 1] + [double]$s[$mid]) / 2.0 }
    if ($median -le 0) { return $null }
    $x = 50.0 * [double]$LastBatchMs / $median
    $l = New-SISqlPacingLoad -Log $x -Source 'measured'
    $l.What = 'statement time'
    $l
}

function New-SISqlPacingLoad {
    <# PURE. One load reading: the three components, the highest of them and the name of the highest (for the log line). #>
    param([double]$Log = 0, [double]$Data = 0, [double]$Cpu = 0, [string]$Source = 'test')
    $max = $Log; $what = 'log write'
    if ($Data -gt $max) { $max = $Data; $what = 'data reads' }
    if ($Cpu -gt $max) { $max = $Cpu; $what = 'CPU' }
    [pscustomobject]@{ Log = [Math]::Round($Log, 1); Data = [Math]::Round($Data, 1); Cpu = [Math]::Round($Cpu, 1); Max = [Math]::Round($max, 1); What = $what; Source = $Source }
}

function Get-SISqlPacingDecision {
    <#
        PURE. THE RULE. From the reading (-Load: $null = unknown), the pause in force (-PauseMs) and the last batch's measured
        time (-LastBatchMs), with -High / -Low:
          unknown         no pause (today's behaviour); the pacing state ends
          >= High         pause: the first one = the last batch's own time (at least 1 s), each next one double the last --
                          never longer than 4 x the last batch's time or 60 s, so the writer always keeps at least a fifth of
                          its pace; the next batch is asked to be smaller (Shrink)
          between         the pause in force is kept, nothing shrinks
          < Low           no pause: today's pace
        Returns @{ PauseMs; Shrink; State = unknown | saturated | holding | normal }.
    #>
    param($Load, [long]$PauseMs = 0, [long]$LastBatchMs = 0, [double]$High = 85, [double]$Low = 70)
    if ($null -eq $Load) { return [pscustomobject]@{ PauseMs = 0L; Shrink = $false; State = 'unknown' } }
    $m = [double]$Load.Max
    if ($m -ge $High) {
        $first = [Math]::Max(1000L, $LastBatchMs)
        $want = if ($PauseMs -le 0) { $first } else { 2L * $PauseMs }
        $ceil = [Math]::Min(60000L, [Math]::Max(4000L, 4L * $LastBatchMs))
        return [pscustomobject]@{ PauseMs = [long][Math]::Min($want, $ceil); Shrink = $true; State = 'saturated' }
    }
    if ($m -ge $Low -and $PauseMs -gt 0) { return [pscustomobject]@{ PauseMs = [long]$PauseMs; Shrink = $false; State = 'holding' } }
    [pscustomobject]@{ PauseMs = 0L; Shrink = $false; State = 'normal' }
}

function Format-SISqlPacingLine {
    <# PURE. The one plain line: what the database is at, and what the writer does about it. -State from the decision. #>
    param([Parameter(Mandatory)][string]$State, $Load, [long]$PauseMs = 0)
    $pct = { param($x) ('{0:0}' -f [double]$x) + ' %' }
    # 2026-12-01 (3.1.66) a statement timed out or the database throttled (nobody on the web app: the back-off still applies)
    if ($Load -and $Load.PSObject.Properties['Source'] -and [string]$Load.Source -eq 'throttled') {
        switch ($State) {
            'saturated' { return ('pacing: the database timed out or throttled a statement -- slower batches ({0:0} s pause before each)' -f ($PauseMs / 1000.0)) }
            'holding'   { return ('pacing: the database timed out or throttled a statement -- still slower batches ({0:0} s pause before each)' -f ($PauseMs / 1000.0)) }
        }
    }
    # #881 measured on the writer's own statements (the database's figures cannot be read): said as how much slower it answers
    if ($Load -and $Load.PSObject.Properties['Source'] -and [string]$Load.Source -eq 'measured') {
        $times = [double]$Load.Max / 50.0
        switch ($State) {
            'saturated' { return ('pacing: the database answers {0:0.0} x slower than the batches before -- slower batches ({1:0} s pause before each)' -f $times, ($PauseMs / 1000.0)) }
            'holding'   { return ('pacing: the database answers {0:0.0} x slower than the batches before -- still slower batches ({1:0} s pause before each)' -f $times, ($PauseMs / 1000.0)) }
            'normal'    { return 'pacing: the database answers at its usual pace again -- the usual pace' }
        }
    }
    switch ($State) {
        'saturated' { return ('pacing: the database is at {0} {1} -- slower batches ({2:0} s pause before each)' -f (& $pct $Load.Max), $Load.What, ($PauseMs / 1000.0)) }
        'holding'   { return ('pacing: the database is at {0} {1} -- still slower batches ({2:0} s pause before each)' -f (& $pct $Load.Max), $Load.What, ($PauseMs / 1000.0)) }
        'normal'    { return ('pacing: the database is back at {0} -- the usual pace' -f (& $pct $Load.Max)) }
        default     { return 'pacing: the database''s load cannot be read -- writing at the usual pace' }
    }
}

function ConvertFrom-SISqlPacingUsersRow {
    <#
        PURE. 2026-12-01 (3.1.66) the answer of the users read ($script:SISqlPacingUsersSql) -> 'active' (a person used the web
        app within the window), 'none' (the database shows its sessions and none is a person's) or 'unknown' (no row, or the
        database shows the caller only its own session -- VIEW DATABASE STATE not granted: today's behaviour).
    #>
    param($Row, [switch]$WatchStarved)
    if ($null -eq $Row) { return 'unknown' }
    $get = { param($k) $v = $null; if ($Row -is [System.Collections.IDictionary]) { if ($Row.Contains($k)) { $v = $Row[$k] } } elseif ($Row.PSObject.Properties[$k]) { $v = $Row.$k }; if ($v -is [System.DBNull]) { $null } else { $v } }
    $seen = & $get 'Seen'; $people = & $get 'People'
    if ($null -eq $seen -or $null -eq $people) { return 'unknown' }
    if ([long]$people -gt 0) { return 'active' }
    # #1741 (-WatchStarved: the published-copy writer only): another job has waited a minute or more for the database --
    # 'waiting': the writer gives way to it exactly as to a person
    if ($WatchStarved) { $st = & $get 'Starved'; if ($null -ne $st -and [long]$st -gt 0) { return 'waiting' } }
    if ([long]$seen -le 0) { return 'unknown' }
    'none'
}

function Format-SISqlPacingUsersLine {
    <# PURE. The one plain line when the pacing switches on or off because of people (-Users: active | none | unknown). #>
    param([Parameter(Mandatory)][string]$Users)
    switch ($Users) {
        'waiting' { return 'pacing: another job of this install has waited a minute or more for the database -- the batches give way to it while the database is busy' }
        'none'   { return 'pacing: no one is using the web app -- the writes go at full pace (the database''s own limits still apply)' }
        'active' { return 'pacing: people are using the web app -- the batches give way to them while the database is busy' }
        default  { return 'pacing: whether people are using the web app is not visible to the engine -- the batches give way while the database is busy, as before' }
    }
}

function New-SISqlPacingUsersReader {
    <#
        2026-12-01 (3.1.66) the users signal of a REAL connection: one read of the database's own sessions through the seam
        ($script:SISqlPacingUsersSql) -> 'active' | 'none' | 'unknown'. A read that is refused is not asked again in this
        process (-Pacer.UsersOff): 'unknown' -- today's behaviour. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][hashtable]$Pacer)
    $sql = $script:SISqlPacingUsersSql
    $par = @{ Web = $script:SISqlPacingWebApp; Unnamed = $script:SISqlPacingWebUnnamed; WindowSeconds = [int]$script:SISqlPacingUsersWindowSeconds
              Copy = $script:SISqlPacingCopyApp; StarvedSeconds = [int]$script:SISqlPacingStarvedSeconds }
    $fromRow = ${function:ConvertFrom-SISqlPacingUsersRow}
    {
        if ($Pacer.UsersOff) { return 'unknown' }
        try {
            $rows = @(& $Invoke $sql $par.Clone() 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
            if ($rows.Count -eq 0) { return 'unknown' }
            # #1741: the published-copy writer watches for another job's wait (-Pacer.WatchStarved, set around its work only)
            return (& $fromRow -Row $rows[0] -WatchStarved:([bool]$Pacer.WatchStarved))
        } catch {
            if ([string]$_.Exception.Message -match '(?i)permission|denied|VIEW DATABASE|VIEW SERVER') { $Pacer.UsersOff = $true }
            return 'unknown'
        }
    }.GetNewClosure()
}

# 2026-12-01 (3.1.66, coordinator review: "with no web users the run alone holds an S2 database at 100 % reads and starves the
# index build, the close loop and the heartbeat"): nobody on the web app removes only the PRE-EMPTIVE pauses. The pacer still
# backs off -- smaller batches and a pause, exactly the rule as before -- whenever the database actually throttles or a
# statement times out: a statement of this process that met one of these answers within the last 2 minutes
# (Write-SISqlPacingDistress, called by the data seam on every failed statement), or the writer's own batch far slower than
# the batches before it (Get-SISqlPacingMeasuredLoad at the high mark) -- since 2026-12-04 NOT while nobody is seen (the header).
$script:SISqlPacingDistressNumbers = @(-2, 258, 40501, 49918, 49919, 49920, 10928, 10929)
$script:SISqlPacingDistressSeconds = 120

function Write-SISqlPacingDistress {
    <#
        SELF-CONTAINED (it travels as a value into the seam's closure). -ErrorRecord: a failed statement's error (an ErrorRecord,
        an exception or a text). A statement timeout (-2 / 258, "Timeout expired", "Execution Timeout") or the database's
        throttling (40501 busy, 49918 / 49919 / 49920 not enough resources / too many requests, 10928 / 10929 resource limits)
        is noted for the process ($global:SI_SqlPacingDistressUtc) and $true is answered; anything else is ignored ($false).
        Never throws.
    #>
    param([AllowNull()]$ErrorRecord)
    try {
        if ($null -eq $ErrorRecord) { return $false }
        $codes = @(-2, 258, 40501, 49918, 49919, 49920, 10928, 10929)
        $ex = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } elseif ($ErrorRecord -is [System.Exception]) { $ErrorRecord } else { $null }
        $hit = $false
        $texts = New-Object System.Collections.Generic.List[string]
        if ($null -eq $ex) { $texts.Add([string]$ErrorRecord) }
        while ($ex) {
            try { if ($ex.PSObject.Properties['Number'] -and ([int]$ex.Number) -in $codes) { $hit = $true } } catch { }
            try { foreach ($er in @($ex.Errors)) { if ($er -and $er.PSObject.Properties['Number'] -and ([int]$er.Number) -in $codes) { $hit = $true } } } catch { }
            try { if ($ex.Data -and $ex.Data.Contains('SISqlNumbers')) { foreach ($n in @($ex.Data['SISqlNumbers'])) { if ([int]$n -in $codes) { $hit = $true } } } } catch { }
            $texts.Add([string]$ex.Message); $ex = $ex.InnerException
        }
        if (-not $hit) { foreach ($t in $texts) { if ($t -match '(?i)Timeout expired|Execution Timeout|is currently busy|insufficient resources|too many requests|resource limit') { $hit = $true } } }
        if ($hit) { $global:SI_SqlPacingDistressUtc = [datetime]::UtcNow }
        $hit
    } catch { $false }
}

function Get-SISqlPacingDistress {
    <#
        2026-12-01 (3.1.66) the database in REAL distress while nobody uses the web app: a load reading that brings back the rule
        as before, or $null (full pace). -P: the seam's pacer (its measured batch times, before -LastBatchMs is added);
        -NowUtc: the time. A throttled / timed-out statement within the last 2 minutes = Source 'throttled' (Max 100); else the
        writer's own batch at or above the high mark of its measured time = that measured load; else $null.
        moved on purpose 2026-12-04 (datasync speed batch A, owner-approved): with -Users 'none' (nobody seen on the web app) the
        writer's own slower batch is NO LONGER distress -- only a throttled / timed-out statement is; with people seen or not
        known ('active' / 'unknown', or not given) exactly as before.
    #>
    param([Parameter(Mandatory)][hashtable]$P, [long]$LastBatchMs = 0, [datetime]$NowUtc = [datetime]::UtcNow, [string]$Users = 'unknown')
    $at = $global:SI_SqlPacingDistressUtc
    if ($at -is [datetime] -and ($NowUtc - $at).TotalSeconds -le $script:SISqlPacingDistressSeconds -and ($NowUtc - $at).TotalSeconds -ge -5) {
        $l = New-SISqlPacingLoad -Log 100 -Source 'throttled'
        $l.What = 'a statement timed out or was throttled'
        return $l
    }
    if ($Users -eq 'none') { return $null }
    $m = Get-SISqlPacingMeasuredLoad -Times $P.Times.ToArray() -LastBatchMs $LastBatchMs
    if ($null -ne $m -and [double]$m.Max -ge [double]$P.High) { return $m }
    $null
}

function Set-SISqlPacingUserAware {
    <#
        2026-12-01 (3.1.66) switches the people rule on (-On $true) or off for THIS process: only the data sync's load and build
        work runs with it on (engine\pro-data\Invoke-SIDataSync.ps1, around Invoke-SIDataSyncCore, off again in its finally).
        Returns what it was. Off (the default) = the pacing as before for every writer.
    #>
    param([Parameter(Mandatory)][bool]$On)
    $was = [bool]$script:SISqlPacingUserAware
    $script:SISqlPacingUserAware = $On
    $was
}

function Update-SISqlPacingUsers {
    <#
        2026-12-01 (3.1.66) the pacer's view of who uses the web app, read at most every -P.UsersEvery seconds (20) through
        -P.Users; no reader (a seam that is not a real connection, a test's own source) = 'unknown'. Says ONE plain line when
        the pacing switches on or off because of people (the first reading included); a reading that keeps the pacing as it
        is says nothing. Returns 'active' | 'none' | 'unknown'. Never throws.
    #>
    param([Parameter(Mandatory)][hashtable]$P, [double]$Now)
    if (-not $P.Users) { return 'unknown' }
    if (($Now - $P.UsersAt) -ge $P.UsersEvery) {
        $P.UsersAt = $Now
        $u = 'unknown'
        try { $u = [string](& $P.Users) } catch { $u = 'unknown' }
        if ($u -notin @('active', 'none', 'waiting')) { $u = 'unknown' }
        $was = [string]$P.UsersState
        # the pacing is on for 'active' and 'unknown' alike: only a switch to or from 'none' (or the first reading) is said;
        # #1741 a switch to or from 'waiting' (another job waits for the database) is said too
        if ($was -eq 'unset' -or (($was -eq 'none') -ne ($u -eq 'none')) -or (($was -eq 'waiting') -ne ($u -eq 'waiting'))) {
            $line = Format-SISqlPacingUsersLine -Users $u
            if ($P.Log) { try { & $P.Log 'INFO' $line } catch { } } else { Write-Host ('[INFO] ' + $line) }
        }
        $P.UsersState = $u
    }
    # #1741 another job waiting = exactly as a person (the rule as before)
    if ([string]$P.UsersState -eq 'waiting') { return 'active' }
    if ([string]$P.UsersState -in @('active', 'none')) { return [string]$P.UsersState }
    'unknown'
}

function Register-SISqlPacingSource {
    <#
        A load source of its own for -Invoke (the tests; a measurement): -Read returns a load (New-SISqlPacingLoad) or $null.
        -Sleep replaces the wait (param($ms)); -Clock replaces the time in seconds (a scriptblock). -Globals: the settings to use.
        -Users: who uses the web app ('active' | 'none' | 'unknown'; New-SISqlPacingUsersReader for a real database); none =
        not known -- the pacing rule as before.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Read, [scriptblock]$Sleep, [scriptblock]$Clock, [System.Collections.IDictionary]$Globals, [scriptblock]$Log, [scriptblock]$Users)
    $p = Get-SISqlPacer -Invoke $Invoke -Log $Log -Globals $Globals -Force
    if ($Read) { $p.Read = $Read }
    if ($Users) { $p.Users = $Users }
    if ($Sleep) { $p.Sleep = $Sleep }
    if ($Clock) { $p.Clock = $Clock }
    $p
}

function Get-SISqlPacer {
    <#
        The pacer of one SQL seam (kept per seam for the life of the process): its settings, its load source, its state.
        -Force makes a new one. -Log: where its line goes (the first writer that gives one; default the console).
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log, [System.Collections.IDictionary]$Globals, [switch]$Force)
    $p = $null
    if (-not $Force) {
        $o = $null
        if ($script:SISqlPacers.TryGetValue($Invoke, [ref]$o)) { $p = $o }
    }
    if ($null -eq $p) {
        $s = Get-SISqlPacingSettings -Globals $Globals
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $p = @{ Enabled = $s.Enabled; High = $s.High; Low = $s.Low; Read = $null; Sleep = $null; Log = $Log
                Clock = { $sw.Elapsed.TotalSeconds }.GetNewClosure()
                Load = $null; ReadAt = [double]::NegativeInfinity; ReadEvery = 15.0
                PauseMs = 0L; State = 'normal'; SaidAt = [double]::NegativeInfinity; SaidState = 'normal'
                PausedMs = 0L; Pauses = 0L; UnknownSaid = $false
                HkRan = $false; HkWaiting = $false; HkPauseMs = 0L
                DmvOff = $false; ArmOff = $false; ArmFails = 0; ArmAt = [double]::NegativeInfinity
                # 2026-12-01 (3.1.66) who uses the web app: the reader, its last answer and when it was read
                Users = $null; UsersState = 'unset'; UsersAt = [double]::NegativeInfinity; UsersEvery = 20.0; UsersOff = $false
                # #1741 the published-copy writer watches for another job's wait (set around its work only)
                WatchStarved = $false
                Times = (New-Object 'System.Collections.Generic.List[long]') }
        $t = $null
        if ($Invoke.PSObject.Properties['SISqlTarget']) { $t = $Invoke.SISqlTarget }
        if ($t) { $p.Read = (New-SISqlPacingReader -Invoke $Invoke -Target $t -Pacer $p); $p.Users = (New-SISqlPacingUsersReader -Invoke $Invoke -Pacer $p) }
        [void]$script:SISqlPacers.Remove($Invoke)
        $script:SISqlPacers.Add($Invoke, $p)
    }
    if ($Log -and -not $p.Log) { $p.Log = $Log }
    $p
}

function New-SISqlPacingReader {
    <#
        The load source of a REAL connection: sys.dm_db_resource_stats through the seam, else the database's metrics through
        ARM (at most once a minute), else $null. A source that answers "not there" / "denied" is not asked again in this process.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)]$Target, [Parameter(Mandatory)][hashtable]$Pacer)
    $dmv = $script:SISqlPacingDmvSql; $api = $script:SISqlPacingArmApi
    $fromRows = ${function:ConvertFrom-SISqlPacingDmvRows}; $fromMetrics = ${function:ConvertFrom-SISqlPacingMetrics}
    # a GetNewClosure() block cannot see functions the caller dot-sourced: ARM travels in as a value (none = no second source)
    $armFn = ${function:Invoke-SIArm}
    # the same for the install record's reader (3.1.116): called by name inside the block it was never found, so the place came from
    # the job's globals only
    $topoFn = ${function:Get-SIInstallTopology}
    $srv = ([string]$Target.Server).Trim(); $db = ([string]$Target.Database).Trim()
    {
        if (-not $Pacer.DmvOff) {
            try {
                $rows = @(& $Invoke $dmv @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
                $l = & $fromRows -Rows $rows
                if ($null -ne $l) { return $l }
            } catch {
                $m = [string]$_.Exception.Message
                if ($m -match '(?i)invalid object name|permission|denied|VIEW DATABASE|VIEW SERVER') { $Pacer.DmvOff = $true }
            }
        }
        if ($Pacer.ArmOff) { return $null }
        $now = & $Pacer.Clock
        if (($now - $Pacer.ArmAt) -lt 60) { return $Pacer.Load }
        $Pacer.ArmAt = $now
        if (-not $armFn -or (Get-Module -Name Pester)) { $Pacer.ArmOff = $true; return $null }
        $sub = @([string]$(if ($topoFn) { & $topoFn -Key jobsSubscriptionId }), [string]$global:SI_AzSubscriptionId) | Where-Object { "$_".Trim() } | Select-Object -First 1
        $rg = @([string]$(if ($topoFn) { & $topoFn -Key jobsResourceGroup }), [string]$global:SI_Bootstrap_ResourceGroupName) | Where-Object { "$_".Trim() } | Select-Object -First 1
        $short = ($srv -split '\.')[0]
        if (-not "$sub".Trim() -or -not "$rg".Trim() -or -not $short -or -not $db) { $Pacer.ArmOff = $true; return $null }
        $path = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.Sql/servers/{2}/databases/{3}/providers/Microsoft.Insights/metrics?api-version={4}&metricnames=log_write_percent,physical_data_read_percent,cpu_percent&timespan=PT5M&interval=PT1M&aggregation=Average' -f "$sub".Trim(), "$rg".Trim(), $short, $db, $api
        try {
            $l = & $fromMetrics -Metrics (& $armFn -Method GET -Path $path)
            $Pacer.ArmFails = 0
            return $l
        } catch {
            $Pacer.ArmFails++
            if ($Pacer.ArmFails -ge 3) { $Pacer.ArmOff = $true }
            return $null
        }
    }.GetNewClosure()
}

function Invoke-SISqlPacingHousekeeping {
    <#
        THE HOUSEKEEPING RULE -- the removal of retired collections and (3.1.82 #1564) the connector change log's idle retention
        ONLY (a support ticket "database at its limit", 2026-10-24:
        the writers' rule below keeps at least a fifth of the pace, and a delete's IO -- ghost cleanup, checkpoint, version
        store -- comes after the statement, so a fifth was still enough to hold data IO at 92-100 %). Housekeeping is
        background work: it GIVES WAY to the database instead of slowing a little.
          * the FIRST statement of the process (one wake-up) is never held back -- the removal always moves on, even on a
            database that is never calm (a floor on progress, never a limit on the work);
          * the load (the highest of data IO, CPU and log write) at or above the housekeeping HIGH mark: the next statement
            is asked to be smaller and the removal WAITS, re-reading the load every 15 s (the DMV's own step), until it is
            below the housekeeping LOW mark -- no ceiling tied to the statement's time; between the marks a wait in progress
            goes on (hysteresis), else the usual pace. The housekeeping marks sit BELOW the writers' (a support ticket
            "database at its limit", 2026-11-10: stopping only at the writers' 85 % let every resume drive the database to
            96-99 %): it stops at the writers' LOW mark (70 %) and goes on only below LOW - 20 (50 %), so a database never sits
            at its limit for the clean-up and a collection always finds room; Calm on the result = the load is known and
            below the housekeeping LOW mark (the caller widens only then);
          * only the writer's own measured statement time is known: the pause doubles from the statement's own time while
            statements stay slow (no 4 x / 60 s ceiling), none once one is back at its usual time;
          * unknown load: no wait (today's behaviour);
          * every wait ends at -DeadlineUtc (the wake-up's time budget, counted on the pacer's clock): the caller then
            starts no new statement and the next wake-up goes on from what is left.
        Waits happen BETWEEN statements: no lock and no transaction is held while waiting. -P: the seam's pacer.
    #>
    param([Parameter(Mandatory)][hashtable]$P, [long]$LastBatchMs = 0, [datetime]$DeadlineUtc = [datetime]::MaxValue)
    $now = [double](& $P.Clock)
    $leftMs = if ($DeadlineUtc -eq [datetime]::MaxValue) { [double]::PositiveInfinity } else { [Math]::Max(0.0, ($DeadlineUtc - [datetime]::UtcNow).TotalMilliseconds) }
    $start = $now
    $read = {
        $t = [double](& $P.Clock)
        if (($t - $P.ReadAt) -ge $P.ReadEvery) {
            $P.ReadAt = $t
            $l = $null
            try { $l = & $P.Read } catch { $l = $null }
            $P.Load = $l
        }
        $P.Load
    }
    $say = {
        param([string]$Line)
        $P.SaidAt = [double](& $P.Clock)
        if ($P.Log) { try { & $P.Log 'INFO' $Line } catch { } } else { Write-Host ('[INFO] ' + $Line) }
    }
    $sleep = { param([long]$Ms) if ($Ms -le 0) { return }; if ($P.Sleep) { & $P.Sleep $Ms } else { Start-Sleep -Milliseconds ([int][Math]::Min([long][int]::MaxValue, $Ms)) }; $P.PausedMs += $Ms }
    # Deadline = the wait reached -DeadlineUtc on the pacer's own clock: the caller starts no new statement
    # the housekeeping marks: below the writers' -- stop at their LOW, go on only 20 points under it
    $hkHigh = [double]$P.Low
    $hkLow = [Math]::Max(0.0, [double]$P.Low - 20.0)
    $result = { param([long]$W, [bool]$S, [string]$St, $L, [bool]$D = $false)
        $calm = ($null -ne $L -and [string]$L.Source -ne 'measured' -and [double]$L.Max -lt $hkLow)
        [pscustomobject]@{ WaitedMs = $W; Shrink = $S; State = $St; Load = $L; Deadline = $D; Calm = $calm } }
    # the first statement of this wake-up always runs
    if (-not $P.HkRan) {
        $P.HkRan = $true
        if ($LastBatchMs -gt 0) { $P.Times.Add($LastBatchMs) }
        return (& $result 0L $false 'first' $null)
    }
    $load = & $read
    if ($null -eq $load) { $load = Get-SISqlPacingMeasuredLoad -Times $P.Times.ToArray() -LastBatchMs $LastBatchMs }
    if ($LastBatchMs -gt 0) { $P.Times.Add($LastBatchMs); while ($P.Times.Count -gt 20) { $P.Times.RemoveAt(0) } }
    if ($null -eq $load) {
        $P.HkWaiting = $false; $P.HkPauseMs = 0L
        if (-not $P.UnknownSaid -and ($now - $P.SaidAt) -ge 60) { $P.UnknownSaid = $true; & $say (Format-SISqlPacingLine -State 'unknown') }
        return (& $result 0L $false 'unknown' $null)
    }
    $since = $now - $P.SaidAt
    # the writer's own measured time: no statement can see the database calm down while waiting -- a growing pause
    if ([string]$load.Source -eq 'measured') {
        $m = [double]$load.Max
        $want = 0L; $shrink = $false
        if ($m -ge $P.High) { $want = if ($P.HkPauseMs -le 0) { [Math]::Max(1000L, $LastBatchMs) } else { 2L * $P.HkPauseMs }; $shrink = $true }
        elseif ($m -ge $P.Low -and $P.HkPauseMs -gt 0) { $want = $P.HkPauseMs }
        $P.HkPauseMs = [long]$want
        $ms = [long][Math]::Min([double]$want, $leftMs)
        if ($want -gt 0 -and (($P.SaidState -ne 'pacing' -and $since -ge 60) -or $since -ge 300)) { & $say (Format-SISqlPacingLine -State 'saturated' -Load $load -PauseMs $ms); $P.SaidState = 'pacing' }
        elseif ($want -le 0 -and $P.SaidState -eq 'pacing' -and $since -ge 60) { & $say (Format-SISqlPacingLine -State 'normal' -Load $load); $P.SaidState = 'normal' }
        if ($ms -gt 0) { & $sleep $ms; $P.Pauses++ }
        return (& $result $ms $shrink $(if ($want -gt 0) { 'waited' } else { 'normal' }) $load ($want -gt 0 -and [double]$want -ge $leftMs))
    }
    $shrink = $false
    if ([double]$load.Max -ge $hkHigh) { $P.HkWaiting = $true; $shrink = $true }
    if (-not $P.HkWaiting) {
        if ($P.SaidState -eq 'pacing' -and $since -ge 60) { & $say (Format-SISqlPacingLine -State 'normal' -Load $load); $P.SaidState = 'normal' }
        # #1372 (owner 2026-11-25; measured at internal: the clean-up's batches of 2-7 s each, back to back, while the pages were
        # read): BETWEEN the housekeeping marks -- the database busy, not at its limit -- the clean-up takes a breath after each
        # statement as long as the statement itself took, so the pages get half the database's time; below the low mark (calm)
        # it goes at full pace, as before. Never past the deadline; the same rows, the same order.
        if ([double]$load.Max -ge $hkLow -and $LastBatchMs -gt 0) {
            $ms = [long][Math]::Min([double]$LastBatchMs, $leftMs)
            if ($ms -gt 0) { & $sleep $ms; $P.Pauses++ }
            return (& $result $ms $false 'breather' $load ([double]$LastBatchMs -ge $leftMs))
        }
        return (& $result 0L $false 'normal' $load)
    }
    if (($P.SaidState -ne 'pacing' -and $since -ge 60) -or $since -ge 300) {
        & $say ([string]::Format([Globalization.CultureInfo]::InvariantCulture, 'pacing: the database is at {0:0} % {1} -- the clean-up of older collections waits until it is below {2:0} %', [double]$load.Max, $load.What, $hkLow))
        $P.SaidState = 'pacing'
    }
    $waited = 0L; $P.Pauses++; $hit = $false
    while ($P.HkWaiting) {
        $rest = $leftMs - (([double](& $P.Clock) - $start) * 1000.0)
        if ($rest -le 0) { $hit = $true; break }
        $step = [long][Math]::Max(1.0, [Math]::Min($P.ReadEvery * 1000.0, $rest))
        & $sleep $step; $waited += $step
        $load = & $read
        # the source is lost while waiting: unknown -- today's behaviour
        if ($null -eq $load) { $P.HkWaiting = $false; break }
        if ([double]$load.Max -lt $hkLow) { $P.HkWaiting = $false; break }
        if (([double](& $P.Clock) - $P.SaidAt) -ge 300) {
            & $say ([string]::Format([Globalization.CultureInfo]::InvariantCulture, 'pacing: the database is still at {0:0} % {1} -- the clean-up of older collections waits until it is below {2:0} %', [double]$load.Max, $load.What, $hkLow))
        }
    }
    if (-not $P.HkWaiting -and $null -ne $load -and $P.SaidState -eq 'pacing' -and ([double](& $P.Clock) - $P.SaidAt) -ge 60) {
        & $say ([string]::Format([Globalization.CultureInfo]::InvariantCulture, 'pacing: the database is back at {0:0} % -- the clean-up of older collections goes on', [double]$load.Max)); $P.SaidState = 'normal'
    }
    & $result $waited $shrink 'waited' $load $hit
}

function Invoke-SISqlPacing {
    <#
        BEFORE A BATCH. Reads the load of -Invoke's database (at most every 15 s), applies the rule (Get-SISqlPacingDecision)
        and waits the pause. -LastBatchMs: the measured time of the batch just written. NEVER THROWS: anything that goes wrong
        is "unknown" -- today's behaviour. Returns @{ WaitedMs; Shrink; State; Load; Users }.
        2026-12-01 (3.1.66) only while people use the web app (Update-SISqlPacingUsers): nobody on it (Users 'none') = no
        pause, no shrink, State 'normal' (the writers' extra workers come back); 'active' or 'unknown' = the rule as before.
        That applies ONLY inside the data sync's work (Set-SISqlPacingUserAware) and never with -AlwaysPace (the deletes of
        retention) or -Housekeeping: everything else is paced as before, people or not.
        -Housekeeping (the removal of retired collections and, since 3.1.82 #1564, the connector change log's idle retention --
        Invoke-SIDataIdleConnectorRetention -- ONLY): the housekeeping rule (Invoke-SISqlPacingHousekeeping) --
        wait until the database is calm, never past -DeadlineUtc. Every other writer keeps the rule above.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [long]$LastBatchMs = 0, [scriptblock]$Log, [switch]$Housekeeping, [datetime]$DeadlineUtc = [datetime]::MaxValue,
          # 2026-12-01 (3.1.66) a delete of retention: the pacing as before, whether people use the web app or not
          [switch]$AlwaysPace)
    $none = [pscustomobject]@{ WaitedMs = 0L; Shrink = $false; State = 'off'; Load = $null }
    # owner 2026-10-29: a batch that was written is progress -- the step's progress mark (cfg.StepProgress, at most every
    # 5 minutes, SI-StepPhase.ps1) lets the heartbeat tell a long step that moves from one that stands still. Never fails.
    if ($LastBatchMs -gt 0) {
        try {
            if (Get-Command -Name Write-SIStepProgress -ErrorAction SilentlyContinue) { $null = Write-SIStepProgress -Invoke $Invoke }
        } catch { }
    }
    try {
        $p = Get-SISqlPacer -Invoke $Invoke -Log $Log
        if (-not $p.Enabled -or -not $p.Read) { return $none }
        if ($Housekeeping) { return (Invoke-SISqlPacingHousekeeping -P $p -LastBatchMs $LastBatchMs -DeadlineUtc $DeadlineUtc) }
        $now = [double](& $p.Clock)
        # moved on purpose 2026-12-01 (3.1.66): owner "i want both" -- pace only while web users are active. Nobody on the web
        # app (seen, not guessed): no pause and no smaller batch -- the database's own governance still applies; the measured
        # times are kept, so the rule picks up where it is the moment a person comes. Not known = the rule below, as before.
        # only the data sync's load and build work (Set-SISqlPacingUserAware), never a delete of retention (-AlwaysPace)
        $users = 'unknown'
        if ($script:SISqlPacingUserAware -and -not $AlwaysPace) { $users = Update-SISqlPacingUsers -P $p -Now $now }
        # nobody on the web app removes only the pre-emptive pauses: a database in real distress (a statement timed out or
        # throttled; a batch far slower than the ones before only while people are seen or not known, 2026-12-04) gets the rule as before
        $forced = $null
        if ($script:SISqlPacingUserAware -and -not $AlwaysPace) { $forced = Get-SISqlPacingDistress -P $p -LastBatchMs $LastBatchMs -Users $users }
        if ($users -eq 'none' -and $null -eq $forced) {
            if ($LastBatchMs -gt 0) { $p.Times.Add($LastBatchMs); while ($p.Times.Count -gt 20) { $p.Times.RemoveAt(0) } }
            $p.PauseMs = 0L; $p.State = 'normal'
            # the users line said the way back to the full pace: no second "back at x %" line for it
            if ($p.SaidState -eq 'pacing') { $p.SaidState = 'normal' }
            return [pscustomobject]@{ WaitedMs = 0L; Shrink = $false; State = 'normal'; Load = $p.Load; Users = 'none' }
        }
        if (($now - $p.ReadAt) -ge $p.ReadEvery) {
            $p.ReadAt = $now
            $l = $null
            try { $l = & $p.Read } catch { $l = $null }
            $p.Load = $l
        }
        $load = $p.Load
        # #881 the database's figures cannot be read (no right, no metrics): the writer's own measured statement time, against
        # the batches before it (the window is a measurement, never a limit on the work)
        if ($null -eq $load) { $load = Get-SISqlPacingMeasuredLoad -Times $p.Times.ToArray() -LastBatchMs $LastBatchMs }
        # nobody on the web app but the database in real distress: at least that distress -- the back-off as before
        if ($null -ne $forced -and ($null -eq $load -or [double]$load.Max -lt [double]$forced.Max)) { $load = $forced }
        if ($LastBatchMs -gt 0) { $p.Times.Add($LastBatchMs); while ($p.Times.Count -gt 20) { $p.Times.RemoveAt(0) } }
        $d = Get-SISqlPacingDecision -Load $load -PauseMs $p.PauseMs -LastBatchMs $LastBatchMs -High $p.High -Low $p.Low
        $p.PauseMs = $d.PauseMs
        $p.State = $d.State
        # ONE line per minute at most: when the pace changes (said once the minute since the last line is over, so a change
        # inside it is said then -- unless it went back), and while it stays slower a reminder every 5 minutes
        $since = $now - $p.SaidAt
        $say = $null
        if ($d.State -eq 'unknown') {
            if (-not $p.UnknownSaid -and $since -ge 60) { $p.UnknownSaid = $true; $say = Format-SISqlPacingLine -State 'unknown' }
        } elseif ($d.State -in 'saturated', 'holding') {
            if (($p.SaidState -ne 'pacing' -and $since -ge 60) -or $since -ge 300) { $say = Format-SISqlPacingLine -State $d.State -Load $load -PauseMs $d.PauseMs; $p.SaidState = 'pacing' }
        } elseif ($p.SaidState -eq 'pacing' -and $since -ge 60) {
            $say = Format-SISqlPacingLine -State 'normal' -Load $load; $p.SaidState = 'normal'
        }
        if ($say) {
            $p.SaidAt = $now
            if ($p.Log) { try { & $p.Log 'INFO' $say } catch { } } else { Write-Host ('[INFO] ' + $say) }
        }
        $waited = 0L
        if ($d.PauseMs -gt 0) {
            if ($p.Sleep) { & $p.Sleep $d.PauseMs } else { Start-Sleep -Milliseconds ([int][Math]::Min([long][int]::MaxValue, $d.PauseMs)) }
            $waited = $d.PauseMs
            $p.PausedMs += $waited; $p.Pauses++
        }
        [pscustomobject]@{ WaitedMs = $waited; Shrink = [bool]$d.Shrink; State = $d.State; Load = $load; Users = $users }
    } catch { $none }
}

function Get-SISqlPacingSummary {
    <# What the pacer of -Invoke did in this process: @{ Pauses; PausedSeconds; State }. Nothing paced = zeros. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    $o = $null
    if (-not $script:SISqlPacers.TryGetValue($Invoke, [ref]$o)) { return [pscustomobject]@{ Pauses = 0L; PausedSeconds = 0.0; State = 'normal' } }
    [pscustomobject]@{ Pauses = [long]$o.Pauses; PausedSeconds = [Math]::Round($o.PausedMs / 1000.0, 1); State = [string]$o.State }
}
