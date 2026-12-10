#Requires -Version 5.1
<#
    SecurityInsight -- A COLLECTION ENGINE'S LONG LOOPS SHOW THEY ARE MOVING (Invardia fix request 2026-12-09: a large install's
    identity step ran about 4 hours with its workers logging "[12000/40000] elapsed=..." every few objects, while the heartbeat
    showed no progress for the step, so it looked stuck).

    The asset-profiling engines (identity / endpoint / azure / publicip) counted their objects in the LOG only. Here the same
    counts go to the step's progress record (cfg.StepProgress) through the #1180 progress ticker (engine\_shared\SI-StepPhase.ps1
    New-SIStepProgressTicker / Step-SIStepProgressTicker) -- the record the heartbeat reads as Pipeline.runningSteps[].
    lastProgressUtc / progress. No new mechanism and no new key:
      * ONE ticker per engine process ($global:SI_EngineProgressTicker), "<engine>: <what> <done> of <total>";
      * a new count (discover records, collect objects, enrich objects, classify objects) goes on with the same ticker
        (Set-SIStepProgressTickerPhase), so two words are never closer than 3 minutes;
      * written at most every 3 minutes AND only when the count moved -- a loop that really stands still is still seen as still;
      * this execution's own record: a job run in one piece is the step's own execution; a queue worker's record is read by
        the heartbeat as its step's (SI-HeartbeatFields.ps1, the 'sprog' read).
    PROGRESS ONLY: it never changes a row of product data and never fails the run (every function here never throws). Outside
    a job execution (no CONTAINER_APP_JOB_EXECUTION_NAME) or without a settings database nothing is written.
#>

if (-not (Get-Command -Name New-SIStepProgressTicker -ErrorAction SilentlyContinue)) {
    $__siep = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'SI-StepPhase.ps1')
    if ([IO.File]::Exists($__siep)) { . $__siep }
}

function Get-SIEngineProgressInvoke {
    <#
        The settings database seam the progress record goes to, or $null (nothing written then). A test sets
        $global:SI_EngineProgressInvoke. In a job execution with a settings database: one seam per process (New-SIDataSqlInvoke --
        the managed identity in a container, else the certificate). Never throws.
    #>
    try {
        if ($global:SI_EngineProgressInvoke -is [scriptblock]) { return $global:SI_EngineProgressInvoke }
        if ($global:SI_EngineProgressInvokeTried) { return $null }
        $global:SI_EngineProgressInvokeTried = $true
        if (-not "$env:CONTAINER_APP_JOB_EXECUTION_NAME".Trim()) { return $null }
        $ps = [string]$global:SI_ProSqlServer; $pd = [string]$global:SI_ProSqlDatabase
        if (-not $ps.Trim() -or -not $pd.Trim()) { return $null }
        if (-not (Get-Command -Name New-SIDataSqlInvoke -ErrorAction SilentlyContinue)) {
            $ds = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'data-sql', 'SI-DataSql.ps1')
            if ([IO.File]::Exists($ds)) { . $ds }
        }
        if (-not (Get-Command -Name New-SIDataSqlInvoke -ErrorAction SilentlyContinue)) { return $null }
        $global:SI_EngineProgressInvoke = New-SIDataSqlInvoke -Server $ps -Database $pd -AppId ([string]$global:SI_SPN_AppId) -TenantId ([string]$global:SI_SPN_TenantId) -CertThumbprint ([string]$global:SI_SPN_CertThumbprint)
        return $global:SI_EngineProgressInvoke
    } catch { return $null }
}

function Start-SIEngineProgress {
    <# The engine run's ticker (one per process, made again for every run). -Engine: identity / endpoint / azure / publicip.
       -Now { [datetime]::UtcNow } (tests). Returns the ticker, or $null when the ticker is not loaded. Never throws. #>
    param([Parameter(Mandatory)][string]$Engine, [scriptblock]$Now)
    try {
        $global:SI_EngineProgressTicker = $null
        if (-not (Get-Command -Name New-SIStepProgressTicker -ErrorAction SilentlyContinue)) { return $null }
        $log = { param($l, $m) if ($l -eq 'WARN') { if (Get-Command -Name Write-SIWarn -ErrorAction SilentlyContinue) { Write-SIWarn $m } else { Write-Warning $m } } }
        $a = @{ What = ("$Engine".Trim().ToLowerInvariant()); Unit = 'objects'; Total = -1; Invoke = (Get-SIEngineProgressInvoke); Log = $log }
        if ($Now) { $a['Now'] = $Now }
        $global:SI_EngineProgressTicker = New-SIStepProgressTicker @a
        return $global:SI_EngineProgressTicker
    } catch { $global:SI_EngineProgressTicker = $null; return $null }
}

function Step-SIEngineProgress {
    <#
        A long loop of the engine has done -Done of -Total (-1 = not known) of -Unit ('collect objects', 'discover records'). A
        new -Unit goes on with the same ticker (the count from 0). Written at most every 3 minutes and only when the count moved
        (Step-SIStepProgressTicker). No ticker (Start-SIEngineProgress not called) = nothing. $true when it said it. Never throws.
    #>
    param([Parameter(Mandatory)][string]$Unit, [long]$Done, [long]$Total = -1)
    try {
        $t = $global:SI_EngineProgressTicker
        if ($null -eq $t) { return $false }
        if ([string]$t.Unit -ne $Unit) { Set-SIStepProgressTickerPhase -Ticker $t -Unit $Unit -Total $Total }
        return [bool](Step-SIStepProgressTicker -Ticker $t -Done $Done -Total $Total)
    } catch { return $false }
}
