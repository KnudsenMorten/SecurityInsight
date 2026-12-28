#Requires -Version 5.1
<#
    SECURITYINSIGHT PRO -- THE SETTINGS KEEP THEIR HISTORY (DATA-SI3-B004, framework DATA-IN-SQL-1 point 2b): cfg.Setting,
    cfg.Document, cfg.ItemOverride and cfg.Connector are system-versioned (temporal) -- every earlier version of a row is kept
    by SQL Server in cfg.<Table>History for as long as the install exists.
    NOT cfg.InstallState (3.1.115): many jobs write it at the same time, and SQL Server refuses a change of a versioned row
    (error 13535) when a transaction that began later has changed it first. It has the period columns only, which refuse nothing.

    WHO SWITCHES IT ON (coordinator 2026-12-22, decision (a); Invardia agreed): switching system versioning on needs more than
    the updater's rights (db_ddladmin + db_datawriter; proven on the runner: "You do not have the required permissions").
    So the DATABASE SETUP JOB caj-si-dbinit does it, with its existing admin-group rights (setup\_shared\SI-DbInitJob.ps1, step
    'settings-history') -- NO new right for the updater. It works on its own, whatever order the two jobs run in during an
    update: the period columns are added first when they are not there yet (the same statement as sql\si-pro-settings.sql,
    idempotent), then versioning is switched on; a table already versioned is left as it is. The schema file runs the
    versioning step only for a caller that holds CONTROL on the table, so the updater's schema step skips it cleanly and says
    so in ONE info line (Get-SISettingsHistoryInfoLine) -- never a hold, never a failure. PS 5.1.
#>

$script:SISettingsHistoryTables = @(
    [pscustomobject]@{ Table = 'Setting' }
    [pscustomobject]@{ Table = 'Document' }
    [pscustomobject]@{ Table = 'ItemOverride' }
    [pscustomobject]@{ Table = 'Connector' }
)

function Get-SISettingsHistorySql {
    <# PURE. ONE batch for the database setup job: per table that exists -- the period columns when missing, then system
       versioning ON when off -- then the read-back (one row per table: Name, TemporalType 2 = versioned, History). Re-run =
       nothing changes. #>
    $l = New-Object System.Collections.Generic.List[string]
    $l.Add('SET XACT_ABORT ON;')
    foreach ($t in $script:SISettingsHistoryTables) {
        $n = $t.Table
        $l.Add("IF OBJECT_ID(N'cfg.$n') IS NOT NULL AND COL_LENGTH(N'cfg.$n', N'ValidFrom') IS NULL")
        $l.Add("    EXEC (N'ALTER TABLE cfg.$n ADD ValidFrom DATETIME2(7) GENERATED ALWAYS AS ROW START HIDDEN NOT NULL CONSTRAINT DF_${n}_ValidFrom DEFAULT SYSUTCDATETIME(), ValidTo DATETIME2(7) GENERATED ALWAYS AS ROW END HIDDEN NOT NULL CONSTRAINT DF_${n}_ValidTo DEFAULT CONVERT(DATETIME2(7), ''9999-12-31 23:59:59.9999999''), PERIOD FOR SYSTEM_TIME (ValidFrom, ValidTo);');")
        $l.Add("IF OBJECT_ID(N'cfg.$n') IS NOT NULL AND COL_LENGTH(N'cfg.$n', N'ValidFrom') IS NOT NULL AND OBJECTPROPERTY(OBJECT_ID(N'cfg.$n'), 'TableTemporalType') = 0")
        $l.Add("    EXEC (N'ALTER TABLE cfg.$n SET (SYSTEM_VERSIONING = ON (HISTORY_TABLE = cfg.${n}History, DATA_CONSISTENCY_CHECK = ON));');")
    }
    $l.Add((Get-SISettingsHistoryStateSql))
    ($l -join "`n")
}

function Get-SIInstallStateHistoryOffSql {
    <# PURE. For the database setup job: cfg.InstallState keeps no history (see the top of this file). Versioned by an earlier release =
       switched off and read back; else nothing. No row and no table goes: cfg.InstallStateHistory stays as an ordinary table, and
       the period columns stay. A lock that does not come within 10 seconds is an error the job says as a warning; the table is
       then as it was and the job's next run tries again. #>
    @"
IF OBJECTPROPERTY(OBJECT_ID(N'cfg.InstallState'), 'TableTemporalType') = 2
BEGIN
    SET LOCK_TIMEOUT 10000;
    ALTER TABLE cfg.InstallState SET (SYSTEM_VERSIONING = OFF);
    SET LOCK_TIMEOUT -1;
    IF OBJECTPROPERTY(OBJECT_ID(N'cfg.InstallState'), 'TableTemporalType') = 2
        THROW 51796, N'the history of cfg.InstallState was not switched off (read back: still on)', 1;
END
"@
}
function Get-SISettingsHistoryStateSql {
    <# PURE. Read-only: one row per table of the list that exists -- Name, TemporalType (2 = system-versioned), History. #>
    $names = ($script:SISettingsHistoryTables | ForEach-Object { "N'" + $_.Table + "'" }) -join ', '
    "SELECT t.name AS Name, t.temporal_type AS TemporalType, h.name AS History FROM sys.tables AS t LEFT JOIN sys.tables AS h ON h.object_id = t.history_table_id WHERE t.schema_id = SCHEMA_ID(N'cfg') AND t.name IN ($names);"
}

function Test-SISettingsHistoryState {
    <# PURE. The state rows -> @{ Done (every table there is versioned with its history table); Missing (names not yet) }. #>
    param([object[]]$Rows = @())
    $get = { param($o, $k) if ($o -is [System.Collections.IDictionary]) { $o[$k] } else { $o.$k } }
    $Rows = @($Rows | ForEach-Object { $_ } | Where-Object { $null -ne $_ })   # a nested list (a reader's one-array answer) flattened
    $missing = @($Rows | Where-Object { $null -ne $_ } | Where-Object { [int](& $get $_ 'TemporalType') -ne 2 -or [string](& $get $_ 'History') -ne ([string](& $get $_ 'Name') + 'History') } | ForEach-Object { [string](& $get $_ 'Name') })
    [pscustomobject]@{ Done = ($missing.Count -eq 0 -and @($Rows | Where-Object { $null -ne $_ }).Count -gt 0); Missing = $missing }
}

function Get-SISettingsHistoryInfoLine {
    <# The updater's ONE info line after its schema step: '' when every table keeps its history; else which do not yet and
       that the database setup job switches it on. Never throws (an unreadable state = the line says it was not read). #>
    param([Parameter(Mandatory)]$Store)
    try {
        $st = Test-SISettingsHistoryState -Rows @(& $Store.Invoke (Get-SISettingsHistoryStateSql) @{} 'reader' | ForEach-Object { $_ })
        if ($st.Done) { return '' }
        'INFO: settings history: {0} not kept yet -- the database setup job (caj-si-dbinit) switches it on in its next run (the updater has no right for it; nothing is held)' -f $(if (@($st.Missing).Count) { (@($st.Missing) | ForEach-Object { 'cfg.' + $_ }) -join ', ' } else { 'the tables are' })
    } catch { 'INFO: settings history: its state could not be read ({0}) -- the database setup job switches it on' -f $_.Exception.Message }
}
