#Requires -Version 5.1
<#
    3.1.121 -- THE REPORTS A RISK ANALYSIS RUN IS TO DO: its OWN list, written once as the run starts on them, so a run that stops
    among its reports can say how many it left (LastRun.reportsNotComplete; SI-HeartbeatFields.ps1 reads it).

    Kept in the Pro database, cfg.InstallState 'RaPlannedReports' (an existing table: no schema change), as JSON:
    { "runs": [ { "at": "<start, UTC>", "reports": [ "<name>", ... ] } ] }, newest first, the newest 5. A pipeline run finds its own
    entry by the time: the newest one that started between the run's start and end. No entry of its own (no Pro database, a run of
    an earlier release, a write that failed): $null -- the caller then uses the reports of the result before the run.
    Writing it NEVER fails the run.
#>
$script:SIRunPlanned = @{ Name = 'RaPlannedReports'; Keep = 5 }

function Get-SIRunPlannedReadSql { "IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'RaPlannedReports';" }

function Get-SIRunPlannedSaveSql {
    @'
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    SET XACT_ABORT ON;
    BEGIN TRAN;
    IF NOT EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'RaPlannedReports')
        INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'RaPlannedReports', @Value, NULL, N'si-engine (risk analysis)');
    ELSE
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'si-engine (risk analysis)' WHERE Name = N'RaPlannedReports';
    COMMIT;
END
'@
}

function ConvertTo-SIRunPlannedTime {
    <# PURE. A stored or read time as UTC (no zone mark = UTC); $null when it is none. PowerShell 7 reads a JSON time as a datetime. #>
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) }; return $Value.ToUniversalTime() }
    $t = [datetime]::MinValue
    if ([datetime]::TryParse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal', [ref]$t)) { return $t }
    $null
}

function ConvertFrom-SIRunPlannedValue {
    <# PURE. The stored value -> @(@{ At; Reports }), newest first; what cannot be read is left out. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    $o = $null
    if ("$Value".Trim()) { try { $o = $Value | ConvertFrom-Json -ErrorAction Stop } catch { $o = $null } }
    if ($null -eq $o -or -not $o.PSObject.Properties['runs']) { return }
    @($o.runs) | Where-Object { $null -ne $_ -and $_.PSObject.Properties['at'] -and $_.PSObject.Properties['reports'] } | ForEach-Object {
        $at = ConvertTo-SIRunPlannedTime $_.at
        if ($null -ne $at) { [pscustomobject]@{ At = $at; Reports = [string[]]@($_.reports | Where-Object { "$_".Trim() } | ForEach-Object { [string]$_ }) } }
    } | Sort-Object At -Descending
}

function Add-SIRunPlannedReports {
    <# PURE. The stored value with this run's list put first; the newest 5 stay. #>
    param([AllowNull()][AllowEmptyString()][string]$Value, [Parameter(Mandatory)][string[]]$Reports, [Parameter(Mandatory)][datetime]$AtUtc)
    $mine = [pscustomobject]@{ At = (ConvertTo-SIRunPlannedTime $AtUtc); Reports = [string[]]@($Reports | Where-Object { "$_".Trim() } | Select-Object -Unique) }
    $runs = @(@($mine) + @(ConvertFrom-SIRunPlannedValue $Value) | Where-Object { $null -ne $_ } | Sort-Object At -Descending | Select-Object -First ([int]$script:SIRunPlanned.Keep) | ForEach-Object {
            [ordered]@{ at = $_.At.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); reports = [string[]]$_.Reports } })
    ConvertTo-Json -InputObject ([ordered]@{ runs = $runs }) -Depth 5 -Compress
}

function Get-SIRunPlannedReports {
    <# PURE. The reports the run between -FromUtc and -ToUtc was to do, as a JSON list of names; '' when it left no list. #>
    param([AllowNull()][AllowEmptyString()][string]$Value, [AllowNull()]$FromUtc, [AllowNull()]$ToUtc)
    $f = ConvertTo-SIRunPlannedTime $FromUtc; $t = ConvertTo-SIRunPlannedTime $ToUtc
    if ($null -eq $f -or $null -eq $t) { return '' }
    $r = @(ConvertFrom-SIRunPlannedValue $Value | Where-Object { $_.At -ge $f -and $_.At -le $t })[0]
    if ($null -eq $r -or -not @($r.Reports).Count) { return '' }
    ConvertTo-Json -InputObject ([string[]]@($r.Reports)) -Compress
}

function Get-SIRunPlannedRunsJson {
    <# PURE. The kept lists of the runs that started no later than -ToUtc, as [ { "at": "<UTC, no zone mark>", "reports": [..] } ] for
       a statement to compare with the stored verdicts; '[]' = none. #>
    param([AllowNull()][AllowEmptyString()][string]$Value, [AllowNull()]$ToUtc)
    $t = ConvertTo-SIRunPlannedTime $ToUtc
    if ($null -eq $t) { return '[]' }
    $runs = @(ConvertFrom-SIRunPlannedValue $Value | Where-Object { $_.At -le $t } | ForEach-Object {
            [ordered]@{ at = $_.At.ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture); reports = [string[]]@($_.Reports) } })
    if (-not $runs.Count) { return '[]' }
    ConvertTo-Json -InputObject ([object[]]$runs) -Depth 5 -Compress
}

function Save-SIRunPlannedReports {
    <# Writes this run's list. -Invoke: the Pro database seam (sql, params, mode); none = nothing. NEVER throws; $true = written. #>
    param([AllowNull()][scriptblock]$Invoke, [AllowNull()][string[]]$Reports, [Parameter(Mandatory)][datetime]$AtUtc, [scriptblock]$Log)
    $names = @($Reports | Where-Object { "$_".Trim() })
    if (-not $Invoke -or -not $names.Count) { return $false }
    try {
        $raw = ''
        $rows = @(& $Invoke (Get-SIRunPlannedReadSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if ($rows.Count) { $r0 = $rows[0]; $raw = [string]$(if ($r0 -is [System.Collections.IDictionary]) { $r0['Value'] } else { $r0.Value }) }
        $new = Add-SIRunPlannedReports -Value $raw -Reports $names -AtUtc $AtUtc
        $null = & $Invoke (Get-SIRunPlannedSaveSql) ([ordered]@{ Value = $new }) 'nonquery'
        $true
    } catch {
        if ($Log) { try { & $Log ('the list of the reports this run is to do could not be stored ({0}) -- the run goes on' -f $_.Exception.Message) } catch { } }
        $false
    }
}
