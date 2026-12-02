#Requires -Version 5.1
<#
    SecurityInsight -- THE PIPELINE RUNNER NEVER RUNS ON A SECOND, INVISIBLE RUN RECORD (framework UPDATE-NOW point 8; live
    2026-11-30 at a private install on 3.1.58: a full run started over ARM executed while the heartbeat said 'idle', last run
    'cancelled').
    An execution template REPLACES the container's environment (Azure Container Apps): an ARM start of caj-si-flow whose body
    names only SI_FLOW_FORCE / SI_FLOW_TRIGGER starts the runner WITHOUT the job's own settings -- no Pro database -- and the
    runner then keeps its run record, lock and queue in the storage account (or a file) instead of cfg.FlowRun. That run is
    invisible to the heartbeat, the web app and the install's lock. The runner now reads its own job's settings first:
    a database setting the JOB carries that THIS execution lacks = nothing is run, one ERROR line naming them and how to
    start the job (the product's start body keeps every setting: New-SIJobStartTemplate). PURE. PS 5.1 and 7. No module.
#>

function Get-SIRunnerMissingSettings {
    <# PURE. The names of the job's (-Job, ARM shape) container settings for the Pro database (…ProSqlServer / …ProSqlDatabase,
       with or without the SI_CFG_ prefix) WITH A VALUE that this execution does not carry (-Present { param($Name) } -> the value, default
       the process environment). @() = none missing (or the job carries none: an install without a Pro database). #>
    param($Job, [scriptblock]$Present = { param($n) [Environment]::GetEnvironmentVariable($n) })
    $c = $null
    try { $c = @($Job.properties.template.containers | Where-Object { $_ })[0] } catch { $c = $null }
    if (-not $c) { return @() }
    $miss = New-Object System.Collections.Generic.List[string]
    foreach ($e in @($c.env)) {
        $n = if ($e -and $e.PSObject.Properties['name']) { [string]$e.name } else { '' }
        if ($n -notmatch '(?i)ProSql(Server|Database)$') { continue }
        # review 3.1.60: only a setting the JOB gives a value (or a secret reference) -- an empty one is not missing here
        $hasValue = ($e.PSObject.Properties['value'] -and "$($e.value)".Trim()) -or ($e.PSObject.Properties['secretRef'] -and "$($e.secretRef)".Trim())
        if (-not $hasValue) { continue }
        if (-not "$(& $Present $n)".Trim()) { $miss.Add($n) }
    }
    [string[]]$miss.ToArray()
}

function Get-SIRunnerMissingSettingsLine {
    <# PURE. The one ERROR line. #>
    param([Parameter(Mandatory)][string[]]$Missing, [string]$Job = 'caj-si-flow')
    ('this execution of {0} was started without the job''s own settings ({1}) -- an execution template replaces the container''s environment, so it cannot reach the install''s database; NOTHING is run (a run kept anywhere else is invisible to the web app, the heartbeat and the install''s lock). Start the job plainly, or with the product''s start body (it keeps every setting of the job).' -f $Job, ($Missing -join ', '))
}
