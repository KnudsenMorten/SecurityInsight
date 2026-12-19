#Requires -Version 5.1
<#
    SecurityInsight -- STARTING THE UPDATER JOB (every edition). PURE helpers, no I/O:
      * Test-SIUpdateNowUpdaterRunning: is an execution of the updater running now (ARM executions shape);
      * New-SIUpdateNowStartTemplate:   the start body for the updater job with SI_UPDATER_MODE set;
      * New-SIJobStartTemplate:         the same body for any job, with any values (the one builder both use).
      * Start-SIHeartbeatEdge:          #1567 HB-EDGE-1 -- the heartbeat job started at a pipeline run's start and end.
    Used by the heartbeat's "update now" (SI-UpdateNowSignal.ps1, Pro), by the pipeline runner when an update waits for a
    run (Invoke-SIJobFlowRun.ps1, #897) and by the updater's second update (Start-SIUpdater.ps1, #897). They live here, not
    in SI-UpdateNowSignal.ps1, because the runner and the updater are in every edition and must not load a Pro file.
#>

function Test-SIUpdateNowUpdaterRunning {
    <# PURE. Is an execution of the updater running now? Running / Processing, started within the job's run limit (+15
       minutes; a Running one older than that is a leftover). A Failed / Succeeded / Stopped one -- also a Failed one without
       an endTime -- has ended. Returns the running execution's name, or ''. #>
    param([object[]]$Executions = @(), [Parameter(Mandatory)][datetime]$NowUtc, [int]$RunLimitSeconds = 0)
    $limit = if ($RunLimitSeconds -gt 0) { $RunLimitSeconds + 900 } else { 6 * 3600 }
    foreach ($e in @($Executions)) {
        if ($null -eq $e) { continue }
        $p = if ($e.PSObject.Properties['properties']) { $e.properties } else { $e }
        $st = [string]$p.status
        if ($st -notin @('Running', 'Processing')) { continue }
        if ($p.PSObject.Properties['endTime'] -and "$($p.endTime)".Trim()) { continue }
        $start = $null; try { if ($p.PSObject.Properties['startTime'] -and "$($p.startTime)".Trim()) { $start = [datetime]::Parse([string]$p.startTime, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } } catch { $start = $null }
        if ($start -and ($NowUtc.ToUniversalTime() - $start).TotalSeconds -gt $limit) { continue }
        return $(if ($e.PSObject.Properties['name'] -and $e.name) { [string]$e.name } else { 'an execution' })
    }
    ''
}

function New-SIJobStartTemplate {
    <# PURE. The start body (a JobExecutionTemplate) for ONE execution of a Container Apps job (ARM shape): its own
       container -- name, image, resources, command, args, every env entry (secret references included) -- with -Env
       added, each replacing a variable of the same name (an execution template REPLACES the container's environment, so
       every other variable is kept). The same rule as the web app's start with env (JobRules.StartTemplate). Used for the
       updater (New-SIUpdateNowStartTemplate) and for a support start of the pipeline runner that cancels the running run
       (setup\_shared\SI-StopRunAndUpdate.ps1). #>
    param([Parameter(Mandatory)]$Job, [System.Collections.IDictionary]$Env = @{}, [string]$What = 'the job')
    $c = @($Job.properties.template.containers | Where-Object { $_ })[0]
    if (-not $c) { throw ('{0} has no container to start' -f $What) }
    $vars = New-Object System.Collections.Generic.List[object]
    foreach ($e in @($c.env)) {
        if ($null -eq $e -or $Env.Contains([string]$e.name)) { continue }
        $x = [ordered]@{ name = [string]$e.name }
        if ($e.PSObject.Properties['secretRef'] -and "$($e.secretRef)".Trim()) { $x.secretRef = [string]$e.secretRef } else { $x.value = $(if ($e.PSObject.Properties['value']) { [string]$e.value } else { '' }) }
        $vars.Add([pscustomobject]$x)
    }
    foreach ($k in @($Env.Keys)) { $vars.Add([pscustomobject][ordered]@{ name = [string]$k; value = [string]$Env[$k] }) }
    $out = [ordered]@{ name = [string]$c.name; image = [string]$c.image; env = $vars.ToArray() }
    foreach ($k in 'resources', 'command', 'args') { if ($c.PSObject.Properties[$k] -and $null -ne $c.$k) { $out[$k] = $c.$k } }
    [ordered]@{ containers = @([pscustomobject]$out) }
}

function Invoke-SIHeartbeatEdgeArm {
    <#
        3.1.83 review: the run-edge heartbeat's ONE short ARM call (GET or POST) -- Invoke-SIAzRestRequest -MaxAttempts 1
        -TimeoutSec 20 (no retry, no Retry-After wait, no busy-retry), a 404 = $null. Returns the parsed body ($null when empty).
        Throws on any other failure (Start-SIHeartbeatEdge turns it into its Why).
    #>
    param([Parameter(Mandatory)][string]$Method, [Parameter(Mandatory)][string]$Path, $Body, [string]$ApiVersion = '2025-07-01',
          [int]$TimeoutSec = 20)
    if (-not (Get-Command -Name Invoke-SIAzRestRequest -ErrorAction SilentlyContinue)) { throw 'the Azure REST client is not loaded' }
    $uri = if ($Path -match '^https://') { $Path } else { 'https://management.azure.com' + $Path }
    if ($ApiVersion -and $uri -notmatch '[?&]api-version=') { $uri += $(if ($uri -match '\?') { '&' } else { '?' }) + 'api-version=' + $ApiVersion }
    $json = if ($null -ne $Body -and -not ($Body -is [string])) { $Body | ConvertTo-Json -Depth 50 -Compress } else { $Body }
    if ($Method.ToUpperInvariant() -eq 'POST' -and ($null -eq $json -or ([string]$json) -eq '')) { $json = '{}' }
    $r = Invoke-SIAzRestRequest -Method $Method -Uri $uri -Body $json -AllowNotFound -MaxAttempts 1 -TimeoutSec $TimeoutSec -What ('the heartbeat at the run''s edge ({0})' -f $Method)
    if (-not $r -or [string]::IsNullOrWhiteSpace([string]$r.Content)) { return $null }
    $r.Content | ConvertFrom-Json
}

function Test-SIHeartbeatFindingsEdge {
    <# PURE (3.1.85). Is this step's end the moment the run's findings are stored -- the Detailed Risk Analysis step
       (job 'risk-analysis-detailed', config\job-flow.locked.json) ended with step state 'Success' (SI-JobFlow's step
       states)? Any other step, or that step failed, timed out, was skipped or interrupted = $false (nothing new stored: no
       extra heartbeat). #>
    param([AllowNull()]$Step)
    if ($null -eq $Step) { return $false }
    $job = ''; $st = ''
    try { $job = [string]$Step.Job; $st = [string]$Step.State } catch { return $false }
    [bool]($job -eq 'risk-analysis-detailed' -and $st -eq 'Success')
}

function Start-SIHeartbeatEdge {
    <#
        #1567 (framework HEARTBEAT-FIELDS HB-EDGE-1, Invardia 2026-11-22, SI SUP-2026-00669): a heartbeat when a pipeline run
        STARTS and one when it ENDS, so Pipeline at Invardia is never a half hour old around a run's edge. The runner starts ONE
        extra execution of the heartbeat job (caj-si-heartbeat) with SI_HEARTBEAT_EXTRA = run-start | run-end -- the same way the
        support grant starts its SupportAccess heartbeat (New-SIJobStartTemplate: its own container, every variable kept). That
        execution sends the FULL heartbeat at once, outside the half hour's claim, through the same uplink, with the same
        2xx-only rule and fields (engine\heartbeat\Invoke-SIHeartbeat.ps1). Rate: at most ONE per run and edge per process
        (-Sent, a hashtable the caller keeps): a resumed run sends its start again, never more.
        THE CALLS ARE SHORT (3.1.83 review): this runs INSIDE a customer's pipeline run, so the GET and the POST go through
        Invoke-SIHeartbeatEdgeArm -- ONE attempt each, 20 seconds at most, no retry and no busy-retry (the long ARM reader,
        Invoke-SIArm, waits up to 300 s x 6 + its busy retry). -Arm { param($Method, $Path, $Body) } is a seam for tests only;
        -Base = '.../providers/Microsoft.App/jobs'. Returns @{ Started; Execution; Why }. NEVER throws: a heartbeat that could
        not be started never touches the run.
    #>
    # 3.1.85: a third edge, findings-stored -- the Detailed Risk Analysis step ended with Success (Test-SIHeartbeatFindingsEdge),
    # for Invardia's release gate (RELEASE-KPI-GATE-1 reads "Findings intact" from Security.domains[]); the same rate rule
    param([scriptblock]$Arm, [Parameter(Mandatory)][string]$Base, [Parameter(Mandatory)][ValidateSet('run-start', 'run-end', 'findings-stored', 'image-result')][string]$Edge,
          [AllowEmptyString()][string]$FlowRunId = '', [System.Collections.IDictionary]$Sent, [string]$Job = 'caj-si-heartbeat',
          [string]$ApiVersion = '2025-07-01')
    $res = { param($ok, $ex, $why) [pscustomobject]@{ Started = [bool]$ok; Execution = [string]$ex; Why = [string]$why } }
    try {
        $key = '{0}|{1}' -f $Edge, $FlowRunId
        if ($null -ne $Sent) { if ($Sent.Contains($key)) { return (& $res $false '' 'sent already for this run') }; $Sent[$key] = [datetime]::UtcNow }
        $path = '{0}/{1}' -f $Base.TrimEnd('/'), $Job
        $call = { param($m, $p, $b) if ($Arm) { & $Arm $m $p $b } else { Invoke-SIHeartbeatEdgeArm -Method $m -Path $p -Body $b -ApiVersion $ApiVersion } }
        $j = & $call 'GET' $path $null
        if ($null -eq $j) { return (& $res $false '' ('{0} is not a job of this install' -f $Job)) }
        # HB-EDGE-1 cap: the run is named, so the heartbeat job keeps ONE edge per run and edge (a cancel's run-end + the runner's)
        $edgeEnv = [ordered]@{ SI_HEARTBEAT_EXTRA = $Edge }; if ("$FlowRunId".Trim()) { $edgeEnv.SI_HEARTBEAT_RUNID = "$FlowRunId".Trim() }
        $r = & $call 'POST' ($path + '/start') (New-SIJobStartTemplate -Job $j -Env $edgeEnv -What $Job)
        $n = ''; if ($r) { if ($r.PSObject.Properties['name']) { $n = [string]$r.name }; if (-not $n -and $r.PSObject.Properties['id'] -and $r.id) { $n = ([string]$r.id -split '/')[-1] } }
        & $res $true $n ''
    } catch { & $res $false '' ([string]$_.Exception.Message) }
}

function New-SIUpdateNowStartTemplate {
    <# PURE. The start body for the updater job with SI_UPDATER_MODE = -Mode (default update-now): New-SIJobStartTemplate. #>
    param([Parameter(Mandatory)]$Job, [string]$Mode = 'update-now')
    New-SIJobStartTemplate -Job $Job -Env ([ordered]@{ SI_UPDATER_MODE = $Mode }) -What 'the updater job'
}
