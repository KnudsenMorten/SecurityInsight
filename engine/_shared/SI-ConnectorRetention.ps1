#Requires -Version 5.1
<#
    #1564 (3.1.82) THE CONNECTOR CHANGE LOG RETENTION KEEPS PACE -- the ONE removal of cfg.ConnectorChange rows past their
    retention (cfg.ConnectorChangeRetentionApply: older than SI_Pro_ConfigBackupRetentionDays, default 90 days -- owner
    2026-12-05: "Keep 90 days as is"). Before 3.1.82 each connector write was followed by ONE batch of 5,000 rows and a failure
    was swallowed: a large install writes 0.3-1.7 million rows a day, so once its rows reach 90 days it could never keep up.

    cfg.ConnectorChange lives in the SETTINGS database (with every cfg table) -- the seam used here is always that database's:
    a connector's store (New-SIProSettingsStore), and the data sync's settings seam in its idle pass (review round 2: the idle
    unit read the data database, where the table is not in a split install).
    TWO PLACES, ONE FUNCTION (the pattern of HIST-NEWEST-1: the run does its own share, the backlog goes in idle time):
      * in a connector's run, after its write (Write-SIConnectorChanges): at most as many rows as that write added and at most
        the time that write took -- in a steady state the rows that pass 90 days each day are about those written each day, so
        the log keeps its size; whatever is left (a day that wrote millions, an install that reaches 90 days) is asked of the
        idle pass: cfg.InstallState 'ConnectorChangeRetention' = 'pending' (in the settings database: the same home in every
        topology; the runner's idle work signal reads it there);
      * in the data sync's idle pass (SI-DataSyncIdle.ps1 Invoke-SIDataIdleConnectorRetention): until nothing is past the
        retention or the pass is asked to stop (its stop question before every batch, the load pacing between batches); then
        'done'.
    EVERY BATCH IS SMALL AND MEASURED: sized from the rate the batch before removed (rows per second x the target time), never
    above the lock-escalation size (SQL Server takes the whole table once one statement holds 5,000 locks on it: a connector
    writing at that moment would wait for the whole batch), each with its own time limit (-p SICommandTimeoutSec: both seams
    set it as the command's limit); a batch that reaches it (the table is busy) is rolled back and the removal stops for now --
    said once. A failure is ONE warning with its reason, never swallowed, never a failure of the connector's run.
    No PowerShell module. PowerShell 5.1 and 7.
#>

function Invoke-SIConnectorChangeRetention {
    <#
        Removes cfg.ConnectorChange rows past their retention. -Store: an object with .Invoke ({ param($sql, $p, $mode) }) of
        the SETTINGS database. -BudgetSeconds: time to spend (0 or less = until done or stopped); -MaxRows: rows to remove at
        most (0 = no count); -StopNow: { } answering a reason to stop (asked before every batch); -Pace: { param($LastBatchMs) }
        called after every batch that leaves more to do (the idle pass's load pacing). Answers @{ Removed; Finished ($true =
        nothing past the retention is left); Batches; Seconds; Busy (a batch reached its time limit); Error }. Never throws.
    #>
    param([Parameter(Mandatory)]$Store, [double]$BudgetSeconds = 0, [long]$MaxRows = 0, [scriptblock]$Log, [scriptblock]$StopNow, [scriptblock]$Pace,
          # limit-ok: one batch aims at 1 s of work -- a connector writing at the same time waits for at most that long
          [long]$TargetMs = 1000,
          # limit-ok: below SQL Server's lock escalation (5,000 locks on one table in one statement escalate to a table lock)
          [long]$MaxBatch = 4000,
          [long]$FirstBatch = 1000,
          # limit-ok: one batch of at most 4,000 rows takes about a second; one that has not ended in 30 s waits for a busy table:
          # it is rolled back and tried again after the next write or in idle time
          [int]$BatchTimeoutSec = 30)
    $say = { param($l, $m) if ($Log) { try { $null = & $Log $l $m } catch { } } else { Write-Host ('[{0}] {1}' -f $l, $m) } }
    $out = [ordered]@{ Removed = 0L; Finished = $false; Batches = 0; Seconds = 0.0; Busy = $false; Error = '' }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $batch = [Math]::Max(1L, [Math]::Min($FirstBatch, $MaxBatch))
    try {
        while ($true) {
            if ($StopNow) { $why = ''; try { $why = [string](& $StopNow) } catch { $why = 'stop' }; if ($why) { break } }
            $take = $batch
            if ($MaxRows -gt 0) { $take = [Math]::Min($take, $MaxRows - $out.Removed); if ($take -le 0) { break } }
            $t = [Diagnostics.Stopwatch]::StartNew()
            try {
                $v = & $Store.Invoke 'SET NOCOUNT ON; IF OBJECT_ID(N''cfg.ConnectorChangeRetentionApply'') IS NULL SELECT CONVERT(int, 0) AS N; ELSE EXEC cfg.ConnectorChangeRetentionApply @Batch = @Batch;' @{ Batch = [int]$take; SICommandTimeoutSec = $BatchTimeoutSec } 'scalar'
            } catch {
                if ([string]$_.Exception.Message -match '(?i)timeout expired|timeout period elapsed') {
                    $out.Busy = $true
                    if (-not $script:SIConnectorRetentionSaidBusy) {
                        $script:SIConnectorRetentionSaidBusy = $true
                        $null = & $say 'INFO' ('connector : a removal of item change rows past their retention waited {0:N0} s for the table and was stopped (nothing of that batch was removed); {1:N0} row(s) were removed before it, the rest follows later' -f $t.Elapsed.TotalSeconds, $out.Removed)
                    }
                    break
                }
                throw
            }
            $k = 0L; if ($null -ne $v -and -not ($v -is [System.DBNull])) { $k = [long]$v }
            $out.Batches++; $out.Removed += $k
            if ($k -lt $take) { $out.Finished = $true; break }
            if ($BudgetSeconds -gt 0 -and $clock.Elapsed.TotalSeconds -ge $BudgetSeconds) { break }
            if ($Pace) { try { $null = & $Pace ([long]$t.ElapsedMilliseconds) } catch { } }
            # the next batch from the measured rate: rows per second x the target, within (100 .. MaxBatch)
            $sec = [Math]::Max(0.001, $t.Elapsed.TotalSeconds)
            $batch = [long][Math]::Max(100, [Math]::Min([double]$MaxBatch, [Math]::Floor(($k / $sec) * ($TargetMs / 1000.0))))
        }
    } catch {
        $out.Error = [string]$_.Exception.Message
        if (-not $script:SIConnectorRetentionWarned) {
            $script:SIConnectorRetentionWarned = $true
            if ($out.Removed -gt 0) { $null = & $say 'WARN' ('connector : the item change log retention stopped after removing {0:N0} row(s) past their retention: {1} -- the rest is removed later' -f $out.Removed, $out.Error) }
            else { $null = & $say 'WARN' ('connector : the item change log retention could not remove the rows past their retention: {0} -- it is tried again later' -f $out.Error) }
        }
    }
    $out.Seconds = $clock.Elapsed.TotalSeconds
    [pscustomobject]$out
}

$script:SIConnectorRetentionStateName = 'ConnectorChangeRetention'

function Get-SIConnectorRetentionIdleFlagSql {
    <# PURE. Asks the data sync's idle pass for the rest: cfg.InstallState 'ConnectorChangeRetention' = 'pending', in the settings
       database (the table every topology has there; written once or set again -- NOT EXISTS / UPDATE). Fails loudly when the
       table is not there (the caller says it in one warning). #>
    @"
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.InstallState') IS NULL THROW 51564, N'the install state table cfg.InstallState is not in this database', 1;
IF NOT EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'$($script:SIConnectorRetentionStateName)')
    INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'$($script:SIConnectorRetentionStateName)', N'pending', N'connector change log retention');
ELSE
    UPDATE cfg.InstallState SET Value = N'pending', UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'connector change log retention' WHERE Name = N'$($script:SIConnectorRetentionStateName)';
"@
}

function Get-SIConnectorRetentionIdleDoneSql {
    <# PURE. The idle pass found nothing more past the retention: the request is answered ('done'; the engine updates the row, it
       never deletes install state). #>
    "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL UPDATE cfg.InstallState SET Value = N'done', UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'connector change log retention' WHERE Name = N'$($script:SIConnectorRetentionStateName)' AND Value <> N'done';"
}

function Get-SIConnectorRetentionIdleWorkSql {
    <# PURE. 1 when a connector's run asked the idle pass for the rest (read in the settings database; the table is asked for in
       a statement of its own, so a database without it answers 0, never error 208). #>
    @"
SET NOCOUNT ON;
DECLARE @w INT = 0;
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
IF EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'$($script:SIConnectorRetentionStateName)' AND Value = N'pending') SET @w = 1;
SELECT @w;
"@
}

$script:SIConnectorRetentionWarned = $false
$script:SIConnectorRetentionSaidBusy = $false
