#Requires -Version 5.1
<#
    SecurityInsight -- THE SCHEDULE CHANGES OF THE JOBS OF ANOTHER IDENTITY, applied by the UPDATER (framework RIGHTS-1 7b,
    part B). The web app's schedule / enable edits on Operations > Jobs are rows in cfg.JobTriggerRequest. The
    pipeline runner (the engine identity) applies the rows of the engine's OWN jobs; the rows of the jobs that run as another
    identity -- SI-EngineJobScope.ps1 QueueStart: the updater, image-check, index-build, dbinit, asset-tagging -- it LEAVES
    waiting (-ExceptJobs), because the engine holds no job right on them once its resource-group-wide one is gone. The updater,
    which holds the job rights, applies exactly those rows here, on EVERY run (its daily run, and the apply-settings run the
    runner asks for through si-wake-updater when such a row waits): the SAME decision and the SAME write as the runner's
    (engine\_shared\SI-JobTriggerRequests.ps1 Invoke-SIJobTriggerRequests -OnlyJobs): only a job of this install, only the
    trigger and the tags (ConvertTo-SIArmJobTrigger -- never the image, the command, the environment or the secrets), a 5-field
    cron, READ BACK, a row older than a day EXPIRED, every row recorded (AppliedUtc, Outcome, Detail), one line each. Under the same
    conditions as the runner: they wait while it holds them.
    NEVER throws, never fails or holds the update. PS 5.1 and 7.
#>

function Invoke-SIUpdaterJobTriggerStep {
    <#
        -Root: the solution tree (engine\_shared\ is loaded from it). -Invoke: the Pro database seam (sql, params, mode).
        -Arm { param($Method, $Path, $Body) } (paths without api-version). -Base: the install's jobs path. -Installed: the
        install's job names. -Log { param($Level, $Message) }. -Sleep (tests). Returns Invoke-SIJobTriggerRequests' results.
    #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][scriptblock]$Arm,
          [Parameter(Mandatory)][string]$Base, [AllowEmptyCollection()][string[]]$Installed = @(), [scriptblock]$Log, [scriptblock]$Sleep)
    if (-not $Log) { $Log = { param($l, $m) } }
    try {
        $sh = [IO.Path]::Combine($Root, 'engine', '_shared')
        if (-not (Get-Command -Name Get-SIEngineJobScopeContract -ErrorAction SilentlyContinue)) { . (Join-Path $sh 'SI-EngineJobScope.ps1') }
        if (-not (Get-Command -Name ConvertTo-SIArmJobTrigger -ErrorAction SilentlyContinue)) { . (Join-Path $sh 'SI-JobFlow.ps1') }
        if (-not (Get-Command -Name Invoke-SIJobTriggerRequests -ErrorAction SilentlyContinue)) { . (Join-Path $sh 'SI-JobTriggerRequests.ps1') }
        # under the same conditions as the runner: its own question, through its own code (SI-SignedRequests.ps1, read only here) -- held, or
        # not known = nothing is applied and nothing is recorded: the rows wait for the next run
        if (-not (Get-Command -Name Get-SISignedRequestHold -ErrorAction SilentlyContinue)) { . (Join-Path $sh 'SI-SignedRequests.ps1') }
        $hold = Get-SISignedRequestHold -Invoke $Invoke
        if (-not $hold.Known) { & $Log 'WARN' ('job trigger requests of the jobs of another identity: not applied in this run -- whether the pipeline is held could not be read ({0}); they wait for the next run' -f $hold.Why); return }
        if ($hold.Hold) { & $Log 'INFO' 'job trigger requests of the jobs of another identity wait while the pipeline is held for a change without a verified signed request (the pipeline runner''s log names it)'; return }
        # ... and a forced update holds them too (SI-ForceUpdate.ps1, as the runner reads it: a hold past its time holds nothing)
        if (-not (Get-Command -Name Read-SIForceUpdateHold -ErrorAction SilentlyContinue)) { . (Join-Path $sh 'SI-ForceUpdate.ps1') }
        $forced = Read-SIForceUpdateHold -Invoke $Invoke
        if ($forced.Held) { & $Log 'INFO' 'job trigger requests of the jobs of another identity wait while a forced update holds the pipeline'; return }
        if ($forced.Expired) { & $Log 'WARN' $forced.Text }
        # 3.1.96 (security review): a request is carried out only while the table's guard is in force -- nobody can then have rewritten
        # what it asks for after the web app wrote it (sql\si-pro-settings.sql TR_JobTriggerRequest_Guard). Not in force = nothing done
        $guard = $null; try { $guard = @(& $Invoke "SELECT COUNT(*) AS N FROM sys.triggers WHERE name = N'TR_JobTriggerRequest_Guard' AND parent_id = OBJECT_ID(N'cfg.JobTriggerRequest') AND is_disabled = 0" @{} 'scalar')[0] } catch { $guard = $null }
        if ([int]"$guard" -ne 1) { & $Log 'WARN' 'job trigger requests of the jobs of another identity: not carried out -- the guard that keeps a request from being rewritten is not in force (the next update applies the database schema again); the rows wait'; return }
        $only = @((Get-SIEngineJobScopeContract).QueueStart)
        $a = @{ Invoke = $Invoke; Arm = $Arm; Base = $Base; Installed = @($Installed); Log = $Log; OnlyJobs = $only }
        if ($Sleep) { $a.Sleep = $Sleep }
        $r = @(Invoke-SIJobTriggerRequests @a)
        if ($r.Count) { & $Log 'INFO' ('job trigger requests of the jobs of another identity: {0} answered by the updater' -f $r.Count) }
        $r
    } catch {
        & $Log 'WARN' ('job trigger requests of the jobs of another identity: not applied in this run ({0}) -- the next run tries again' -f (([string]$_.Exception.Message) -split "`n")[0])
    }
}
