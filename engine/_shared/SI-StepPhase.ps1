# SI-StepPhase.ps1 -- a step's time per phase, written to SQL (2026-10-25)
#
# The step logs of a customer install cannot be read through the Support app; its database can. So each long step (Risk
# Analysis, the vulnerability close-loop, the data sync) writes how long each of its phases took, and how many rows it
# handled, to cfg.StepPhaseTime -- one row per phase. cfg.FlowStepRun.Execution joins a row to its run and step.
# Measurement only: it never changes a row of product data, and a failed write never fails the step.

function Get-SIStepPhaseTableSql {
    <# PURE. The table (additive, guarded). Append-only for the engine (least privilege: it never deletes in cfg here); a
       few hundred small rows a day. #>
    @'
IF OBJECT_ID('cfg.StepPhaseTime') IS NULL
CREATE TABLE cfg.StepPhaseTime (
    StepPhaseTimeId BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_StepPhaseTime PRIMARY KEY,
    Execution       NVARCHAR(128)   NULL,       -- the job execution (cfg.FlowStepRun.Execution), CONTAINER_APP_JOB_EXECUTION_NAME
    Job             NVARCHAR(64)    NOT NULL,   -- risk-analysis-detailed | asset-vulnerabilities | asset-datasync | ...
    Phase           NVARCHAR(128)   NOT NULL,   -- the phase, e.g. 'remediations' or 'report Device_Missing_CVEs_Detailed: insert'
    Seconds         FLOAT           NOT NULL,
    [Rows]          BIGINT          NULL,       -- rows handled in the phase, when it counts them
    AtUtc           DATETIME2(3)    NOT NULL CONSTRAINT DF_StepPhaseTime_At DEFAULT SYSUTCDATETIME()
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_StepPhaseTime_Execution' AND object_id = OBJECT_ID('cfg.StepPhaseTime'))
CREATE INDEX IX_StepPhaseTime_Execution ON cfg.StepPhaseTime (Execution, AtUtc);
'@
}

function Get-SIStepPhaseInsertSql {
    <# PURE. One phase row; a database without the table writes nothing. #>
    @'
IF OBJECT_ID('cfg.StepPhaseTime') IS NOT NULL
    INSERT cfg.StepPhaseTime (Execution, Job, Phase, Seconds, [Rows]) VALUES (NULLIF(@Execution, N''), LEFT(@Job, 64), LEFT(@Phase, 128), @Seconds, @Rows);
'@
}

function Write-SIStepPhase {
    <#
        One phase's time to cfg.StepPhaseTime. -Invoke: the step's own SQL seam, a scriptblock (sql, params, mode) as the
        data sync's ('nonquery'). -Rows: -1 = not counted. NEVER throws; a failed write is said once in -Log (if given) and
        the step goes on. Returns $true when the row was written.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Job, [Parameter(Mandatory)][string]$Phase,
          [double]$Seconds, [long]$Rows = -1, [scriptblock]$Log, [string]$Execution = [string]$env:CONTAINER_APP_JOB_EXECUTION_NAME)
    try {
        $p = @{ Execution = $Execution; Job = $Job; Phase = $Phase; Seconds = [double]$Seconds; Rows = $(if ($Rows -ge 0) { [long]$Rows } else { [DBNull]::Value }) }
        $null = & $Invoke (Get-SIStepPhaseInsertSql) $p 'nonquery'
        return $true
    } catch {
        if ($Log -and -not $script:SIStepPhaseWarned) {
            $script:SIStepPhaseWarned = $true
            try { & $Log 'WARN' ("step phase times: not written to the database ({0}) -- the step goes on" -f $_.Exception.Message) } catch { }
        }
        return $false
    }
}

# =====================================================================================================================
#  #1489 THE DATABASE'S PEAK PER PHASE: the highest data-read and log-write percent of its tier the database reached while a
#  phase ran, as two more rows of the phase ('<phase>: peak data read %' / '<phase>: peak log write %'; [Rows] = the percent
#  rounded up, Seconds = the window the peak covers). Measurement only: it never changes a row of product data and never
#  fails a step. Where it comes from (cheapest first):
#    1. sys.dm_db_resource_stats through the step's data seam (Azure SQL only -- engine edition 5; one row per 15 s, kept
#       about an hour): the phase's window plus one row;
#    2. a phase longer than the view keeps, or a view that is refused: the database's Azure Monitor metrics through ARM
#       (physical_data_read_percent, log_write_percent; Maximum per minute over the phase's own window -- the read the SQL
#       pacing makes, SI-SqlPacing.ps1), when the seam names its database (SISqlTarget) and the install's subscription and
#       resource group are known;
#    3. neither (a local SQL Server, no right, no ARM): no peak rows.
#  A seam that answered "not Azure SQL" / "refused" is not asked again in this process (one statement per seam at most).
#  Review 2026-11-28 (stability first): a refused view ANSWERS a row (Refused = 1: the right is probed and the read is in a
#  TRY/CATCH) -- the statement never raises, so the run's data seam never clears its connection pool for a measurement; the
#  ARM read is ONE attempt with a short timeout, and the first one that fails turns it off for the rest of the run (the
#  process): that phase writes no peak rows and the run says it once (INFO).
# =====================================================================================================================
$script:SIStepPhasePeakSeams = New-Object 'System.Runtime.CompilerServices.ConditionalWeakTable[object,object]'

function Get-SIStepPhasePeakDmvSql {
    <# PURE. The peak of the newest @Seconds (+15) of sys.dm_db_resource_stats, one row: EngineEdition, DataRead, LogWrite,
       Samples, KeptSeconds (how far back the view reaches), Refused (1 = the identity may not read the view, or the read
       failed -- answered as a row, never raised). Any engine but Azure SQL Database answers its edition only.
       -AnyEngine (tests only): the edition check left out, so a SQL Server runs the refusal path. #>
    param([switch]$AnyEngine)
    $edition = if ($AnyEngine) { 'DECLARE @e int = 5;' } else { "DECLARE @e int = CONVERT(int, SERVERPROPERTY('EngineEdition'));" }
    $edition + "`n" + @'
SET NOCOUNT ON;
IF @e <> 5
BEGIN
    SELECT @e AS EngineEdition, CAST(NULL AS float) AS DataRead, CAST(NULL AS float) AS LogWrite, 0 AS Samples, 0 AS KeptSeconds, 0 AS Refused;
    RETURN;
END
IF ISNULL(HAS_PERMS_BY_NAME(NULL, N'DATABASE', N'VIEW DATABASE STATE'), 0) = 0 AND ISNULL(HAS_PERMS_BY_NAME(NULL, N'DATABASE', N'VIEW DATABASE PERFORMANCE STATE'), 0) = 0
BEGIN
    SELECT 5 AS EngineEdition, CAST(NULL AS float) AS DataRead, CAST(NULL AS float) AS LogWrite, 0 AS Samples, 0 AS KeptSeconds, 1 AS Refused;
    RETURN;
END
BEGIN TRY
EXEC sp_executesql N'SELECT 5 AS EngineEdition, MAX(CASE WHEN r.end_time > DATEADD(second, -(@s + 15), SYSUTCDATETIME()) THEN r.avg_data_io_percent END) AS DataRead,
       MAX(CASE WHEN r.end_time > DATEADD(second, -(@s + 15), SYSUTCDATETIME()) THEN r.avg_log_write_percent END) AS LogWrite,
       SUM(CASE WHEN r.end_time > DATEADD(second, -(@s + 15), SYSUTCDATETIME()) THEN 1 ELSE 0 END) AS Samples,
       ISNULL(DATEDIFF(second, MIN(r.end_time), SYSUTCDATETIME()), 0) AS KeptSeconds, 0 AS Refused
FROM sys.dm_db_resource_stats AS r;', N'@s int', @s = @Seconds;
END TRY
BEGIN CATCH
    SELECT 5 AS EngineEdition, CAST(NULL AS float) AS DataRead, CAST(NULL AS float) AS LogWrite, 0 AS Samples, 0 AS KeptSeconds, 1 AS Refused;
END CATCH
'@
}

function New-SIStepPhasePeakArm {
    <# The default ARM read of the metrics: ONE attempt, -TimeoutSec (default 15) -- never the platform retries of a long
       read (a 429 there waits and retries); $null when there is no ARM client in this process. #>
    param([int]$TimeoutSec = 15)
    if (-not (Get-Command -Name Invoke-SIAzRestRequest -ErrorAction SilentlyContinue)) { return $null }
    $script:SIStepPhasePeakArmTimeout = $TimeoutSec
    { param($Path)
        $r = Invoke-SIAzRestRequest -Method GET -Uri ('https://management.azure.com' + $Path) -MaxAttempts 1 -TimeoutSec $script:SIStepPhasePeakArmTimeout -What 'the database''s load metrics'
        if (-not $r -or [string]::IsNullOrWhiteSpace([string]$r.Content)) { return $null }
        $r.Content | ConvertFrom-Json }
}

function Get-SIStepPhasePeakArmPath {
    <# PURE. The ARM metrics path of one database over [-FromUtc, -ToUtc]: Maximum per minute of the data read and the log write. #>
    param([Parameter(Mandatory)][string]$Subscription, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$Server,
          [Parameter(Mandatory)][string]$Database, [Parameter(Mandatory)][datetime]$FromUtc, [Parameter(Mandatory)][datetime]$ToUtc)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $short = ($Server.Trim() -split '\.')[0]
    $span = '{0}/{1}' -f $FromUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', $inv), $ToUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', $inv)
    '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.Sql/servers/{2}/databases/{3}/providers/Microsoft.Insights/metrics?api-version=2023-10-01&metricnames=physical_data_read_percent,log_write_percent&timespan={4}&interval=PT1M&aggregation=Maximum' -f $Subscription.Trim(), $ResourceGroup.Trim(), $short, $Database.Trim(), $span
}

function ConvertFrom-SIStepPhasePeakMetrics {
    <# PURE. An ARM metrics answer -> @{ DataRead; LogWrite } (the highest 'maximum' -- else 'average' -- of each over the
       whole window; $null for a metric with no value), or $null when neither carries one. #>
    param($Metrics)
    if ($null -eq $Metrics -or -not $Metrics.PSObject.Properties['value']) { return $null }
    $hi = @{}
    foreach ($m in @($Metrics.value)) {
        if ($null -eq $m) { continue }
        $name = ''; try { $name = [string]$m.name.value } catch { $name = '' }
        foreach ($ts in @($m.timeseries)) {
            foreach ($d in @($ts.data)) {
                if ($null -eq $d) { continue }
                $x = $null
                foreach ($k in 'maximum', 'average') { if ($d.PSObject.Properties[$k] -and $null -ne $d.$k) { $x = [double]$d.$k; break } }
                if ($null -ne $x -and (-not $hi.ContainsKey($name) -or $x -gt [double]$hi[$name])) { $hi[$name] = $x }
            }
        }
    }
    if (-not $hi.ContainsKey('physical_data_read_percent') -and -not $hi.ContainsKey('log_write_percent')) { return $null }
    [pscustomobject]@{ DataRead = $(if ($hi.ContainsKey('physical_data_read_percent')) { [double]$hi['physical_data_read_percent'] } else { $null })
                       LogWrite = $(if ($hi.ContainsKey('log_write_percent')) { [double]$hi['log_write_percent'] } else { $null }) }
}

function Read-SIStepPhaseDbPeak {
    <#
        The database's peak data read and log write over the newest -Seconds (the phase that just ended). -Invoke: the step's
        DATA seam (sql, params, mode 'rows'); -Arm { param($Path) } -> the ARM answer (default: never under
        Pester -- New-SIStepPhasePeakArm: one attempt, a short timeout); -Log { param($Level, $Text) } (the one line when the
        ARM read fails); -NowUtc (tests). NEVER throws. Returns @{ DataRead; LogWrite; WindowSeconds; Source ('database' |
        'metrics') } or $null when nothing could be read (or the ARM read of this phase failed).
    #>
    param([scriptblock]$Invoke, [double]$Seconds = 0, [scriptblock]$Arm, [scriptblock]$Log, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        if (-not $Invoke) { return $null }
        # made on first use in whichever scope calls (this file is also dot-sourced inside a function)
        if ($null -eq $script:SIStepPhasePeakSeams) { $script:SIStepPhasePeakSeams = New-Object 'System.Runtime.CompilerServices.ConditionalWeakTable[object,object]' }
        $st = $null
        if (-not $script:SIStepPhasePeakSeams.TryGetValue($Invoke, [ref]$st)) { $st = @{ NotAzure = $false; DmvOff = $false; ArmOff = $false }; $script:SIStepPhasePeakSeams.Add($Invoke, $st) }
        $sec = [Math]::Max(0.0, $Seconds)
        $get = { param($r, $k) $v = $null; if ($r -is [System.Collections.IDictionary]) { if ($r.Contains($k)) { $v = $r[$k] } } elseif ($null -ne $r -and $r.PSObject.Properties[$k]) { $v = $r.$k }; if ($v -is [System.DBNull]) { $null } else { $v } }
        $dmv = $null
        if (-not $st.NotAzure -and -not $st.DmvOff) {
            try {
                $r = @(& $Invoke (Get-SIStepPhasePeakDmvSql) @{ Seconds = [int][Math]::Min([double][int]::MaxValue - 16, [Math]::Ceiling($sec)) } 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
                $ed = & $get $r 'EngineEdition'
                if ($null -ne $ed -and [int]$ed -ne 5) { $st.NotAzure = $true; return $null }
                # refused (no right, or the read failed inside the statement): answered as a row -- the view is not asked again
                $rf = & $get $r 'Refused'
                if ($null -ne $rf -and [int]$rf -eq 1) { $st.DmvOff = $true; $r = $null }
                if ($null -ne $r -and [long](& $get $r 'Samples') -gt 0) {
                    $dmv = [pscustomobject]@{ DataRead = (& $get $r 'DataRead'); LogWrite = (& $get $r 'LogWrite'); WindowSeconds = [Math]::Round([Math]::Min($sec + 15, [double](& $get $r 'KeptSeconds')), 1); Source = 'database' }
                }
            } catch { $st.DmvOff = $true }
        }
        if ($st.NotAzure) { return $null }
        # the view covers the whole phase: its peak is the answer (no ARM call)
        if ($dmv -and [double]$dmv.WindowSeconds -ge $sec) { return $dmv }
        # the ARM read failed once in this run (the process): not tried again -- the view's newest hour, as when ARM is off
        if (-not $st.ArmOff -and -not $script:SIStepPhasePeakArmOff) {
            if (-not $Arm -and -not (Get-Module -Name Pester)) { $Arm = New-SIStepPhasePeakArm }
            $tgt = if ($Invoke.PSObject.Properties['SISqlTarget']) { $Invoke.SISqlTarget } else { $null }
            $sub = @([string]$(if (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue) { Get-SIInstallTopology -Key jobsSubscriptionId }), [string]$global:SI_AzSubscriptionId) | Where-Object { "$_".Trim() } | Select-Object -First 1
            $rg = @([string]$(if (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue) { Get-SIInstallTopology -Key jobsResourceGroup }), [string]$global:SI_Bootstrap_ResourceGroupName) | Where-Object { "$_".Trim() } | Select-Object -First 1
            if (-not $Arm -or -not $tgt -or -not "$($tgt.Server)".Trim() -or -not "$($tgt.Database)".Trim() -or -not "$sub".Trim() -or -not "$rg".Trim()) { $st.ArmOff = $true }
            else {
                try {
                    $to = $NowUtc.ToUniversalTime(); $from = $to.AddSeconds(-[Math]::Max(60.0, $sec + 60))
                    $m = ConvertFrom-SIStepPhasePeakMetrics -Metrics (& $Arm (Get-SIStepPhasePeakArmPath -Subscription $sub -ResourceGroup $rg -Server ([string]$tgt.Server) -Database ([string]$tgt.Database) -FromUtc $from -ToUtc $to))
                    if ($m) { return [pscustomobject]@{ DataRead = $m.DataRead; LogWrite = $m.LogWrite; WindowSeconds = [Math]::Round(($to - $from).TotalSeconds, 1); Source = 'metrics' } }
                } catch {
                    # ONE attempt per phase: a failure turns ARM off for the rest of the run, this phase writes no peak rows,
                    # and the run says it once
                    $script:SIStepPhasePeakArmOff = $true
                    if ($Log) { try { & $Log 'INFO' ('database load: the Azure metrics of the database could not be read ({0}) -- the peak data read and log write of the longer phases are not recorded for the rest of this run; the run goes on' -f $_.Exception.Message) } catch { } }
                    return $null
                }
            }
        }
        # the view's newest hour is still better than nothing: its window says how much of the phase it covers
        $dmv
    } catch { $null }
}

function Get-SIStepPhasePeakName {
    <# PURE. The phase name of a peak row: '<phase>: peak data read %' / '<phase>: peak log write %' -- the phase cut so the
       suffix always fits cfg.StepPhaseTime.Phase (128 characters). -What: DataRead | LogWrite. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Phase, [Parameter(Mandatory)][ValidateSet('DataRead', 'LogWrite')][string]$What)
    $sfx = if ($What -eq 'DataRead') { ': peak data read %' } else { ': peak log write %' }
    $p = [string]$Phase; if ($p.Length -gt (128 - $sfx.Length)) { $p = $p.Substring(0, 128 - $sfx.Length) }
    $p + $sfx
}

function Write-SIStepPhaseDbPeak {
    <#
        #1489 The phase's database peak as its two rows (Write-SIStepPhase through -Invoke, the step's phase seam), read
        through -Read (the step's DATA seam; Read-SIStepPhaseDbPeak). NEVER throws. Returns the peak ($null = nothing read,
        nothing written) so the caller may say it in its timing line.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Read, [Parameter(Mandatory)][string]$Job, [Parameter(Mandatory)][string]$Phase,
          [double]$Seconds = 0, [scriptblock]$Arm, [scriptblock]$Log, [string]$Execution = [string]$env:CONTAINER_APP_JOB_EXECUTION_NAME)
    try {
        if (-not $Read) { $Read = $Invoke }
        $pk = Read-SIStepPhaseDbPeak -Invoke $Read -Seconds $Seconds -Arm $Arm -Log $Log
        if (-not $pk) { return $null }
        foreach ($w in 'DataRead', 'LogWrite') {
            $v = $pk.$w
            if ($null -eq $v) { continue }
            $null = Write-SIStepPhase -Invoke $Invoke -Job $Job -Phase (Get-SIStepPhasePeakName -Phase $Phase -What $w) -Seconds ([double]$pk.WindowSeconds) -Rows ([long][Math]::Ceiling([double]$v)) -Execution $Execution
        }
        $pk
    } catch { $null }
}

function Format-SIStepPhasePeakText {
    <# PURE. ', database peak data read 97 %, log write 99 %' (the parts known), or '' for no peak. #>
    param($Peak)
    if (-not $Peak) { return '' }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $p = New-Object System.Collections.Generic.List[string]
    if ($null -ne $Peak.DataRead) { $p.Add([string]::Format($inv, 'data read {0:0} %', [Math]::Ceiling([double]$Peak.DataRead))) }
    if ($null -ne $Peak.LogWrite) { $p.Add([string]::Format($inv, 'log write {0:0} %', [Math]::Ceiling([double]$Peak.LogWrite))) }
    if ($p.Count -eq 0) { return '' }
    'database peak ' + ($p -join ', ')
}

# =====================================================================================================================
#  A STEP'S PROGRESS (cfg.StepProgress, one row per job execution). Two writers, one row:
#   * its newest SIGN OF PROGRESS (owner 2026-10-29: "a stuck step is seen after days, not hours") -- every batch a long
#     step writes moves it (Invoke-SISqlPacing), at most every few minutes; the heartbeat and the pipeline runner read it
#     to tell a step that moves from one that stands still (si-flow-1204, a warning only -- nothing is stopped);
#   * WHAT IT DOES NOW and done / total where the engine knows it (owner 2026-10-11: "i am blind regarding the phases
#     (completion %)"; framework 12.20 JOB-PROGRESS, smallest version) -- Operations > Jobs shows it on the running step.
#  Both move LastUtc. Measurement only: it never changes a row of product data and never fails a step.
# =====================================================================================================================
$script:SIStepProgress = @{ EverySeconds = 15; Last = @{} }

function Get-SIStepProgressTableSql {
    <# PURE. The table (additive, guarded) -- the same statement is in sql\si-pro-settings.sql. #>
    @'
IF OBJECT_ID('cfg.StepProgress') IS NULL
CREATE TABLE cfg.StepProgress (
    Execution       NVARCHAR(128)   NOT NULL CONSTRAINT PK_StepProgress PRIMARY KEY,   -- the job execution (cfg.FlowStepRun.Execution)
    Job             NVARCHAR(64)    NOT NULL,
    Phase           NVARCHAR(200)   NULL,       -- what the step is doing now, e.g. 'report Device_Missing_CVEs_Detailed'
    Done            BIGINT          NULL,       -- how much of it is done, when the engine counts it
    Total           BIGINT          NULL,       -- out of how much, when the engine knows it
    LastUtc         DATETIME2(3)    NOT NULL CONSTRAINT DF_StepProgress_Last DEFAULT SYSUTCDATETIME(),   -- its newest sign of progress
    Beats           BIGINT          NOT NULL CONSTRAINT DF_StepProgress_Beats DEFAULT 0
);
'@
}

function Get-SIStepProgressMarkSql {
    <# PURE. The execution's mark moved to now (one row per execution); a database without the table writes nothing. #>
    @'
IF OBJECT_ID('cfg.StepProgress') IS NOT NULL
BEGIN
    UPDATE cfg.StepProgress SET LastUtc = SYSUTCDATETIME(), Beats = Beats + 1 WHERE Execution = @Execution;
    IF @@ROWCOUNT = 0
        INSERT cfg.StepProgress (Execution, Job, LastUtc, Beats) VALUES (LEFT(@Execution, 128), LEFT(@Job, 64), SYSUTCDATETIME(), 1);
END
'@
}

function Get-SIStepProgressBeatSeconds { 300 }

function Get-SIStepProgressUpsertSql {
    <# PURE. What the execution does now written (MERGE) -- also its newest sign of progress; a database without the table writes nothing. #>
    @'
IF OBJECT_ID('cfg.StepProgress') IS NOT NULL
MERGE cfg.StepProgress AS t
USING (SELECT LEFT(@Execution, 128) AS Execution) AS s ON t.Execution = s.Execution
WHEN MATCHED THEN UPDATE SET Job = LEFT(@Job, 64), Phase = LEFT(@Phase, 200), Done = @Done, Total = @Total, LastUtc = SYSUTCDATETIME(), Beats = t.Beats + 1
WHEN NOT MATCHED THEN INSERT (Execution, Job, Phase, Done, Total, LastUtc, Beats) VALUES (LEFT(@Execution, 128), LEFT(@Job, 64), LEFT(@Phase, 200), @Done, @Total, SYSUTCDATETIME(), 1);
'@
}

function Test-SIStepProgressDue {
    <# PURE. Is a progress record due for this execution? A new phase: always; the same phase: when -EverySeconds have
       passed since the last write (-Last: @{ Phase; AtUtc } or $null). #>
    param($Last, [Parameter(Mandatory)][string]$Phase, [Parameter(Mandatory)][datetime]$NowUtc, [int]$EverySeconds = 15)
    if (-not $Last -or [string]$Last.Phase -ne $Phase) { return $true }
    [bool](($NowUtc.ToUniversalTime() - ([datetime]$Last.AtUtc).ToUniversalTime()).TotalSeconds -ge $EverySeconds)
}

function Get-SIStepProgressTarget {
    <# The seam cfg.StepProgress is written / read through: -Invoke itself, or -- when -Invoke's database is not the SETTINGS
       database (SI_ProSqlServer / SI_ProSqlDatabase) -- a seam of the settings database, opened once for the process. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    $t = if ($Invoke.PSObject.Properties['SISqlTarget']) { $Invoke.SISqlTarget } else { $null }
    $ps = [string]$global:SI_ProSqlServer; $pd = [string]$global:SI_ProSqlDatabase
    if ($t -and $ps -and $pd -and -not ([string]$t.Server -eq $ps -and [string]$t.Database -eq $pd)) {
        if (-not ($global:SI_StepProgressInvoke -is [scriptblock]) -and (Get-Command -Name New-SIDataSqlInvoke -ErrorAction SilentlyContinue)) {
            $global:SI_StepProgressInvoke = New-SIDataSqlInvoke -Server $ps -Database $pd -AppId $global:SI_SPN_AppId -TenantId $global:SI_SPN_TenantId -CertThumbprint $global:SI_SPN_CertThumbprint
        }
        if ($global:SI_StepProgressInvoke -is [scriptblock]) { return $global:SI_StepProgressInvoke }
    }
    $Invoke
}

function Write-SIStepProgress {
    <#
        THIS job execution's progress (cfg.StepProgress), through -Invoke (sql, params, mode). NEVER throws; returns $true when a
        row was written. Outside a job execution (no CONTAINER_APP_JOB_EXECUTION_NAME) nothing is written.
          * With -Phase (what it does now; -Done / -Total, -1 = not counted / not known): the record Operations > Jobs shows,
            written at a phase change and at most every 15 s otherwise (-Force: now).
          * Without -Phase: only its newest sign of progress (a written batch), at most every Get-SIStepProgressBeatSeconds
            (5 minutes) per process.
        Both move LastUtc -- what tells a stuck step from one that moves. Written to the SETTINGS database: when -Invoke's
        database is another one, a seam of the settings database is opened once for the process (SI_ProSqlServer /
        SI_ProSqlDatabase). A failed write is said once in -Log and the step goes on.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [string]$Job = [string]$env:CONTAINER_APP_JOB_NAME, [string]$Phase = '',
          [long]$Done = -1, [long]$Total = -1, [scriptblock]$Log, [string]$Execution = [string]$env:CONTAINER_APP_JOB_EXECUTION_NAME,
          [Alias('NowUtc')][datetime]$Now = [datetime]::UtcNow, [switch]$Force)
    try {
        if (-not "$Execution".Trim()) { return $false }
        # made on first use in whichever scope calls (a function loaded by an outer script finds its state set)
        if ($null -eq $script:SIStepProgress) { $script:SIStepProgress = @{ EverySeconds = 15; Last = @{} } }
        if (-not "$Job".Trim()) { $Job = ([string]$Execution -replace '-[a-z0-9]+$', '') }
        $isPhase = [bool]"$Phase".Trim()
        if ($isPhase) {
            if (-not $Force -and -not (Test-SIStepProgressDue -Last $script:SIStepProgress.Last[$Execution] -Phase $Phase -NowUtc $Now -EverySeconds $script:SIStepProgress.EverySeconds)) { return $false }
        } else {
            # process-wide (a global on purpose: the mark is per process, whichever script calls)
            $last = $global:SI_StepProgressAt
            if (-not $Force -and $last -is [datetime] -and ($Now - $last).TotalSeconds -lt (Get-SIStepProgressBeatSeconds)) { return $false }
            $global:SI_StepProgressAt = $Now
        }
        $target = Get-SIStepProgressTarget -Invoke $Invoke
        if ($isPhase) {
            $p = @{ Execution = $Execution; Job = $Job; Phase = $Phase
                    Done = $(if ($Done -ge 0) { [long]$Done } else { [DBNull]::Value }); Total = $(if ($Total -ge 0) { [long]$Total } else { [DBNull]::Value }) }
            $null = & $target (Get-SIStepProgressUpsertSql) $p 'nonquery'
            $script:SIStepProgress.Last[$Execution] = @{ Phase = $Phase; AtUtc = $Now.ToUniversalTime() }
        } else {
            $null = & $target (Get-SIStepProgressMarkSql) @{ Execution = [string]$Execution; Job = [string]$Job } 'nonquery'
        }
        return $true
    } catch {
        if ($Log -and -not $script:SIStepProgressWarned) {
            $script:SIStepProgressWarned = $true
            try { & $Log 'WARN' ("step progress: not written to the database ({0}) -- the step goes on" -f $_.Exception.Message) } catch { }
        }
        return $false
    }
}
function Get-SIStepProgressLastSql {
    <# PURE. The newest sign of progress of one step since it started: its execution's mark and phase rows, and the marks of
       the executions of its job and its job's workers (a job named caj-si-<step>, or that followed by -<suffix>). One row:
       LastUtc (NULL = none). A database without a table answers nothing from it. #>
    @'
SET NOCOUNT ON;
DECLARE @m datetime2(3) = NULL, @f datetime2(3) = NULL, @since datetime2(3) = TRY_CONVERT(datetime2(3), @SinceUtc, 126), @jn nvarchar(80) = N'caj-si-' + @Job;
IF OBJECT_ID(N'cfg.StepProgress') IS NOT NULL
    SELECT @m = MAX(LastUtc) FROM cfg.StepProgress WHERE (Execution = @Execution OR Job = @jn OR Job LIKE @jn + N'-%') AND LastUtc >= @since;
IF OBJECT_ID(N'cfg.StepPhaseTime') IS NOT NULL AND @Execution <> N''
    SELECT @f = MAX(AtUtc) FROM cfg.StepPhaseTime WHERE Execution = @Execution AND AtUtc >= @since;
SELECT CASE WHEN @m IS NULL THEN @f WHEN @f IS NULL OR @m >= @f THEN @m ELSE @f END AS LastUtc;
'@
}

# =====================================================================================================================
#  #1180 A LONG PHASE SHOWS IT IS MOVING (Invardia 2026-11-11: six false "a step is not moving" tickets in one night -- every
#  step was moving, but a long phase said nothing until it ended). A PROGRESS TICKER: a long phase counts what it has done
#  out of how much (rows, query slices, batches) and, AT MOST every -EverySeconds (default 3 minutes) AND only when the count
#  moved since its last word, says so in ONE plain log line and writes it as the step's progress (cfg.StepProgress: what it
#  does now + done / total -- Write-SIStepProgress, which also moves the step's newest sign of progress, the mark the stall
#  check reads). A count that did not move writes nothing, so a phase that really stands still is still seen as still.
#  Progress only: it never changes a row of product data and never fails the step.
# =====================================================================================================================
function Format-SIStepProgressText {
    <# PURE. "rows 1,203,400 of 1,703,142" / "batch 161 of 266" / "query slices 412 of 544"; total unknown (< 0): "rows 1,203,400". #>
    param([Parameter(Mandatory)][string]$Unit, [long]$Done, [long]$Total = -1)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    if ($Total -ge 0) { return ('{0} {1} of {2}' -f $Unit, $Done.ToString('N0', $inv), $Total.ToString('N0', $inv)) }
    '{0} {1}' -f $Unit, $Done.ToString('N0', $inv)
}

function New-SIStepProgressTicker {
    <#
        A progress ticker for one long phase. -What: the phase in plain words (the log line and the progress record start with
        it); -Unit: what is counted (rows / query slices / batch); -Total: out of how many (-1 = not known). -Invoke: the step's
        SQL seam (none = log lines only); -Job: the job name the progress record carries (empty = the container job's own).
        -EverySeconds: the least time between two words. -Log { param($Level, $Text) }; -Now { [datetime]::UtcNow } (tests).
    #>
    param([Parameter(Mandatory)][string]$What, [Parameter(Mandatory)][string]$Unit, [long]$Total = -1, [scriptblock]$Invoke, [string]$Job = '',
          [int]$EverySeconds = 180, [scriptblock]$Log, [scriptblock]$Now, [string]$Execution = [string]$env:CONTAINER_APP_JOB_EXECUTION_NAME)
    # (a test's clock for a ticker made deep inside a step: $global:SI_StepProgressTickerNow)
    if (-not $Now) { if ($global:SI_StepProgressTickerNow -is [scriptblock]) { $Now = $global:SI_StepProgressTickerNow } else { $Now = { [datetime]::UtcNow } } }
    $t0 = [datetime](& $Now)
    @{ What = $What; Unit = $Unit; Total = $Total; Invoke = $Invoke; Job = $Job; Execution = $Execution; EverySeconds = [Math]::Max(1, $EverySeconds); Log = $Log; Now = $Now
       StartUtc = $t0; LastAt = $t0; LastDone = [long]0; Lines = 0; Marks = 0 }
}

function Step-SIStepProgressTicker {
    <#
        The phase has done -Done (of -Total when given, else the ticker's). Says it and writes it when -EverySeconds have passed
        since the last word AND the count moved since then (-Force: now, when it moved). NEVER throws. $true when it said it.
    #>
    param($Ticker, [long]$Done, [long]$Total = -2, [switch]$Force)
    try {
        if ($null -eq $Ticker) { return $false }
        if ($Total -ge -1) { $Ticker.Total = $Total }
        $now = [datetime](& $Ticker.Now)
        if (-not $Force -and ($now - [datetime]$Ticker.LastAt).TotalSeconds -lt [double]$Ticker.EverySeconds) { return $false }
        if ($Done -le [long]$Ticker.LastDone) { return $false }
        $text = Format-SIStepProgressText -Unit ([string]$Ticker.Unit) -Done $Done -Total ([long]$Ticker.Total)
        $min = [Math]::Floor(($now - [datetime]$Ticker.StartUtc).TotalMinutes)
        if ($Ticker.Log) { try { & $Ticker.Log 'INFO' ('{0}: {1} done ({2} min so far)' -f $Ticker.What, $text, $min) } catch { } }
        $Ticker.Lines = [int]$Ticker.Lines + 1
        if ($Ticker.Invoke) {
            $wp = @{ Invoke = $Ticker.Invoke; Phase = ('{0}: {1}' -f $Ticker.What, $text); Done = $Done; Total = [long]$Ticker.Total; Now = $now; Force = $true; Execution = [string]$Ticker.Execution }
            if ("$($Ticker.Job)".Trim()) { $wp['Job'] = [string]$Ticker.Job }
            if ($Ticker.Log) { $wp['Log'] = $Ticker.Log }
            if (Write-SIStepProgress @wp) { $Ticker.Marks = [int]$Ticker.Marks + 1 }
        }
        $Ticker.LastAt = $now; $Ticker.LastDone = $Done
        return $true
    } catch { return $false }
}

function Set-SIStepProgressTickerPhase {
    <#
        PROGRESS-TICK-1: the same ticker goes on with the NEXT count of one long phase (the vulnerability connector's compare,
        then its first and second pass; the CI build's marking, then its clean-up): -Unit and -Total anew, the count from 0.
        The least time between two words still counts from the ticker's last word, so two passes never write closer than
        -EverySeconds. NEVER throws.
    #>
    param($Ticker, [Parameter(Mandatory)][string]$Unit, [long]$Total = -1)
    try {
        if ($null -eq $Ticker) { return }
        $Ticker.Unit = $Unit; $Ticker.Total = $Total; $Ticker.LastDone = [long]0
    } catch { }
}

function Get-SIStepProgressRowsSql {
    <# PURE. The progress records of one job's executions since a time whose phase starts with @PhasePrefix (an index-free
       read of a small table: one row per execution). #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.StepProgress') IS NOT NULL
    SELECT Execution, Phase, Done, Total, LastUtc FROM cfg.StepProgress
    WHERE Job = @Job AND LastUtc >= TRY_CONVERT(datetime2(3), @SinceUtc, 126) AND Phase LIKE @PhasePrefix + N'%';
'@
}

function Get-SIStepProgressRows {
    <# The progress records (Get-SIStepProgressRowsSql) through the settings database seam, as @(@{ Execution; Phase; Done;
       Total; LastUtc }) -- Done / Total -1 when not counted; LastUtc (#1274: when the record last moved, UTC) $null when not
       read. NEVER throws: not readable = @(). #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Job, [Parameter(Mandatory)][datetime]$SinceUtc, [string]$PhasePrefix = '')
    try {
        $target = Get-SIStepProgressTarget -Invoke $Invoke
        $p = @{ Job = $Job; PhasePrefix = $PhasePrefix; SinceUtc = $SinceUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture) }
        $num = { param($v) if ($null -eq $v -or $v -is [System.DBNull]) { -1L } else { [long]$v } }
        $utc = { param($g) try { $v = if ($g -is [System.Collections.IDictionary]) { $g['LastUtc'] } else { $g.LastUtc }; if ($null -eq $v -or $v -is [System.DBNull]) { $null } else { $d = [datetime]$v; if ($d.Kind -eq [DateTimeKind]::Unspecified) { $d = [datetime]::SpecifyKind($d, [DateTimeKind]::Utc) }; $d.ToUniversalTime() } } catch { $null } }
        @(@(& $target (Get-SIStepProgressRowsSql) $p 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object {
            $g = $_; $val = { param($n) if ($g -is [System.Collections.IDictionary]) { $g[$n] } else { $g.$n } }
            @{ Execution = [string](& $val 'Execution'); Phase = [string](& $val 'Phase'); Done = (& $num (& $val 'Done')); Total = (& $num (& $val 'Total')); LastUtc = (& $utc $g) } })
    } catch { @() }
}

function Get-SIStepProgressLast {
    <# The newest sign of progress of a step (Get-SIStepProgressLastSql) as UTC [datetime], or $null (none, or not readable).
       -Invoke: the settings database seam. -Job: the step's job key (identity, asset-datasync, ...). NEVER throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Job, [AllowEmptyString()][string]$Execution = '', [Parameter(Mandatory)][datetime]$SinceUtc)
    try {
        $k = ([string]$Job).Trim().ToLowerInvariant(); if ($k.StartsWith('caj-si-')) { $k = $k.Substring(7) }
        $rows = @(& $Invoke (Get-SIStepProgressLastSql) @{ Job = $k; Execution = [string]$Execution; SinceUtc = $SinceUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture) } 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if (-not $rows.Count) { return $null }
        $v = if ($rows[0] -is [System.Collections.IDictionary]) { $rows[0]['LastUtc'] } else { $rows[0].LastUtc }
        if ($null -eq $v -or $v -is [System.DBNull]) { return $null }
        $d = [datetime]$v
        if ($d.Kind -eq [DateTimeKind]::Unspecified) { $d = [datetime]::SpecifyKind($d, [DateTimeKind]::Utc) }
        $d.ToUniversalTime()
    } catch { $null }
}

# DATA-SI3-043: the install's subscription and resource group come from the install record only
if (-not (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue)) { $siTopoLib = [IO.Path]::Combine($PSScriptRoot, 'SI-InstallNames.ps1'); if (Test-Path -LiteralPath $siTopoLib) { . $siTopoLib } }
