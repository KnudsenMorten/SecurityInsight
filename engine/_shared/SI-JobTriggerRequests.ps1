#Requires -Version 5.1
<#
    SecurityInsight -- the job trigger requests (CR8, framework DOCS/REQUIREMENTS.md 12.11f item 1; SI #659).

    The web app with START-ONLY rights on the jobs (Jobs:ChangeMode = request) never changes a job: Disable / Enable /
    Change schedule and the pipeline's include / remove / switch write a row in cfg.JobTriggerRequest. The pipeline runner
    (caj-si-flow, as its own identity -- which already changes jobs: it starts them and raises a run limit) applies the
    waiting rows at the start of every wake-up, oldest first:
      * only a job of THIS install (in the runner's own resource group, named caj-si-*) -- anything else is REFUSED;
      * only the trigger and the tags (ConvertTo-SIArmJobTrigger: the same PATCH body as the web app's direct change --
        never the image, the command, the environment or the secrets);
      * READ BACK: the job's trigger after the change must be what was asked, else the row says failed;
      * a row older than a day is EXPIRED, never applied late;
      * every row gets AppliedUtc + Outcome (applied | failed | refused | expired) + Detail -- one line in the run's log each.
      * a start-env row (#931, a job start's own values) is not a trigger change: the job itself takes it
        (SI-JobStartRequest.ps1), so this pass never reads it.
      * RIGHTS-1 7b part B: a row for a job of ANOTHER identity (SI-EngineJobScope.ps1 QueueStart: the updater,
        image-check, index-build, dbinit, asset-tagging) is never applied by the runner: it is LEFT waiting (-ExceptJobs)
        and the updater applies it in its own step (setup\_shared\SI-UpdaterJobTrigger.ps1, -OnlyJobs), on its
        daily run and on the apply-settings run the runner asks for through si-wake-updater.
    NEVER THROWS: a request that fails is recorded and the pipeline runs on. PS 5.1 safe.
#>

$script:SIJobTriggerMaxAgeHours = 24

function Get-SIJobTriggerPendingSql {
    # #931: a start request (start-env) is never applied here; one no execution took within the day is closed as expired
    # RIGHTS-1 7b part B: -OnlyJobs (the updater's step: the jobs of another identity) / -ExceptJobs (the runner: the
    # same jobs are LEFT for the updater) -- job names only (caj-si-*, checked), written into the statement as literals
    param([string[]]$OnlyJobs = @(), [string[]]$ExceptJobs = @())
    $lit = { param($names) (@($names | Where-Object { [string]$_ -match '^caj-si-[a-z0-9\-]{1,56}$' } | ForEach-Object { "N'{0}'" -f [string]$_ }) -join ', ') }
    $filter = ''
    $o = & $lit $OnlyJobs; $x = & $lit $ExceptJobs
    if (@($OnlyJobs).Count) { $filter += $(if ($o) { ' AND JobName IN ({0})' -f $o } else { ' AND 1 = 0' }) }
    if ($x) { $filter += ' AND JobName NOT IN ({0})' -f $x }
    'UPDATE cfg.JobTriggerRequest SET AppliedUtc = SYSUTCDATETIME(), Outcome = N''expired'', Detail = N''no execution of the job took it'' WHERE Action = N''start-env'' AND AppliedUtc IS NULL AND RequestedUtc < DATEADD(HOUR, -24, SYSUTCDATETIME()); ' +
    # 3.1.96: a change of a job of another identity that the updater did not carry out within the day (its timer off, the ask lost) is
    # never silently gone: the runner closes it as expired, as every other late change, and the Jobs page shows it
    $(if ($x) { ('UPDATE cfg.JobTriggerRequest SET AppliedUtc = SYSUTCDATETIME(), Outcome = N''expired'', Detail = N''older than {0} h, not applied late -- the updater did not carry it out in time; ask again on Operations > Jobs'' WHERE AppliedUtc IS NULL AND Action <> N''start-env'' AND JobName IN ({1}) AND RequestedUtc < DATEADD(HOUR, -{0}, SYSUTCDATETIME()); ' -f $script:SIJobTriggerMaxAgeHours, $x) } else { '' }) +
    ('SELECT TOP (50) RequestId, JobName, Action, Cron, RequestedBy, RequestedUtc, DATEDIFF(MINUTE, RequestedUtc, SYSUTCDATETIME()) AS AgeMinutes FROM cfg.JobTriggerRequest WHERE AppliedUtc IS NULL AND Action <> N''start-env''{0} ORDER BY RequestId' -f $filter)
}

function Get-SIJobTriggerLeftSql {
    <# PURE. RIGHTS-1 7b part B: how many waiting trigger rows of -Jobs (left for the updater) were asked for in the last
       -FreshMinutes -- the runner asks the updater for an apply-settings run only for those (the updater's daily run takes any
       other). One row: N. #>
    param([Parameter(Mandatory)][string[]]$Jobs, [int]$FreshMinutes = 10)
    $o = (@($Jobs | Where-Object { [string]$_ -match '^caj-si-[a-z0-9\-]{1,56}$' } | ForEach-Object { "N'{0}'" -f [string]$_ }) -join ', ')
    if (-not $o) { return 'SELECT 0 AS N;' }
    ('SELECT COUNT(*) AS N FROM cfg.JobTriggerRequest WHERE AppliedUtc IS NULL AND Action <> N''start-env'' AND JobName IN ({0}) AND RequestedUtc >= DATEADD(MINUTE, -{1}, SYSUTCDATETIME());' -f $o, [Math]::Max(1, $FreshMinutes))
}

function Get-SIJobTriggerRecordSql {
    'UPDATE cfg.JobTriggerRequest SET AppliedUtc = SYSUTCDATETIME(), Outcome = @Outcome, Detail = @Detail WHERE RequestId = @Id AND AppliedUtc IS NULL'
}

# #1672: the engine acts only on its own jobs (engine\_shared\SI-EngineJobScope.ps1) -- loaded at this file's scope
if (-not (Get-Command -Name Test-SIEngineJobInScope -ErrorAction SilentlyContinue)) { $__sijs = Join-Path $PSScriptRoot 'SI-EngineJobScope.ps1'; if (Test-Path -LiteralPath $__sijs) { . $__sijs } }

# the person who asked must still have the right when it is carried out (cfg.AccessAssignment) -- loaded at this file's scope
if (-not (Get-Command -Name Get-SIPersonRight -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-PersonRight.ps1') }

function Get-SIJobTriggerDecision {
    <#
        PURE. Is request -Request (RequestId, JobName, Action, Cron, AgeMinutes) one this runner may apply? -Installed: the
        install's job names (ARM, the runner's resource group). @{ Ok; Outcome = '' | refused | expired; Why }.
    #>
    param([Parameter(Mandatory)]$Request, [AllowEmptyCollection()][string[]]$Installed = @(), [int]$MaxAgeHours = $script:SIJobTriggerMaxAgeHours,
          # #1672: Get-SIEngineJobScope's answer -- a job that is neither the engine's own nor kept for now is refused; none = not asked
          $Scope = $null)
    $job = [string]$Request.JobName; $act = [string]$Request.Action; $cron = [string]$Request.Cron
    $age = 0; [void][int]::TryParse([string]$Request.AgeMinutes, [ref]$age)
    if ($age -gt ($MaxAgeHours * 60)) { return @{ Ok = $false; Outcome = 'expired'; Why = ('asked {0} h ago -- older than {1} h, not applied late; ask again on Operations > Jobs' -f [Math]::Floor($age / 60), $MaxAgeHours) } }
    if ($job -notmatch '^caj-si-[a-z0-9\-]{1,56}$') { return @{ Ok = $false; Outcome = 'refused'; Why = ('{0} is not a SecurityInsight job name' -f $job) } }
    if (@($Installed) -notcontains $job) { return @{ Ok = $false; Outcome = 'refused'; Why = ('{0} is not one of this install''s jobs' -f $job) } }
    # #1637: caj-si-support-query is started by its own queue only -- no trigger change ever applies to it
    if ($job -eq 'caj-si-support-query') { return @{ Ok = $false; Outcome = 'refused'; Why = 'caj-si-support-query is started by its own queue only -- its trigger is never changed' } }
    if ($null -ne $Scope -and (Get-Command -Name Test-SIEngineJobInScope -ErrorAction SilentlyContinue)) { $sc = Test-SIEngineJobInScope -Job $job -Scope $Scope; if (-not $sc.Ok) { return @{ Ok = $false; Outcome = 'refused'; Why = $sc.Why } } }
    if ($act -notin 'to-manual', 'to-schedule') { return @{ Ok = $false; Outcome = 'refused'; Why = ('{0} is not a trigger change' -f $act) } }
    if ($cron -and $cron -notmatch '^[0-9*/,\-]{1,40}( [0-9*/,\-]{1,40}){4}$') { return @{ Ok = $false; Outcome = 'refused'; Why = ('''{0}'' is not a 5-field cron expression' -f $cron) } }
    @{ Ok = $true; Outcome = ''; Why = '' }
}

function Test-SIJobTriggerReadBack {
    <# PURE. Does the job (ARM, after the change) carry the trigger -Action asked for (and -Cron when given)? #>
    param($Job, [Parameter(Mandatory)][string]$Action, [string]$Cron)
    $cfg = if ($Job -and $Job.PSObject.Properties['properties'] -and $Job.properties -and $Job.properties.PSObject.Properties['configuration']) { $Job.properties.configuration } else { $null }
    if (-not $cfg) { return $false }
    if ($Action -eq 'to-manual') { return ([string]$cfg.triggerType -eq 'Manual') }
    if ([string]$cfg.triggerType -ne 'Schedule') { return $false }
    if (-not $Cron) { return $true }
    $now = if ($cfg.PSObject.Properties['scheduleTriggerConfig'] -and $cfg.scheduleTriggerConfig) { [string]$cfg.scheduleTriggerConfig.cronExpression } else { '' }
    ($now -replace '\s+', ' ').Trim() -eq ($Cron -replace '\s+', ' ').Trim()
}

function Invoke-SIJobTriggerRequests {
    <#
        Applies the waiting trigger requests. -Invoke: the Pro database seam (sql, params, mode). -Arm: { param($Method, $Path,
        $Body) } -> the parsed answer ($Path relative to -Base). -Base: '/subscriptions/<sub>/resourceGroups/<rg>/providers/
        Microsoft.App/jobs'. -Installed: the install's job names. -Log { param($Level, $Message) }. NEVER THROWS; returns the
        results (@{ RequestId; Job; Outcome; Detail }).
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$Base,
          [AllowEmptyCollection()][string[]]$Installed = @(), [scriptblock]$Log, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s },
          # #1672: the runner's own job (it runs as the engine identity) -- the jobs that carry exactly its identity are the engine's own
          [string]$OwnJob = 'caj-si-flow',
          # RIGHTS-1 7b part B: -OnlyJobs = only these jobs' rows (the updater's step; no engine scope read -- the updater holds
          # the job rights); -ExceptJobs = these jobs' rows are LEFT waiting, never applied or recorded here (the runner)
          [string[]]$OnlyJobs = @(), [string[]]$ExceptJobs = @())
    if (-not $Log) { $Log = { param($l, $m) } }
    $out = New-Object System.Collections.Generic.List[object]
    $rows = @()
    try { $rows = @(& $Invoke (Get-SIJobTriggerPendingSql -OnlyJobs $OnlyJobs -ExceptJobs $ExceptJobs) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) }
    catch {
        # a database without the table (the schema not yet applied) or without the right: nothing to do, said once
        & $Log 'INFO' ('job trigger requests: not read ({0})' -f (([string]$_.Exception.Message) -split "`n")[0])
        return @()
    }
    # #1672: the engine's job scope, read ONCE and only when a request would be applied (a refused or expired request makes no
    # ARM call at all) -- with a list that cannot be read in full a job that can't be judged is refused, and the person reads why
    $scope = $null; $scopeRead = [bool]@($OnlyJobs).Count
    foreach ($r in $rows) {
        $get = { param($n) if ($r -is [System.Collections.IDictionary]) { $r[$n] } else { $r.$n } }
        $req = [pscustomobject]@{ RequestId = & $get 'RequestId'; JobName = [string](& $get 'JobName'); Action = [string](& $get 'Action'); Cron = [string](& $get 'Cron')
                                  RequestedBy = [string](& $get 'RequestedBy'); AgeMinutes = & $get 'AgeMinutes'; RequestedUtc = & $get 'RequestedUtc' }
        # (the statement filters already; checked again here -- a left row is never applied nor recorded by this caller)
        if (@($ExceptJobs) -contains $req.JobName) { continue }
        if (@($OnlyJobs).Count -and @($OnlyJobs) -notcontains $req.JobName) { continue }
        $d = Get-SIJobTriggerDecision -Request $req -Installed $Installed -Scope $scope
        if ($d.Ok -and -not $scopeRead) {
            $scopeRead = $true; $scopeWhy = 'the list of jobs is not whole'
            try {
                # EVERY page: Azure gives 20 jobs a page, and -Arm takes a nextLink as its path (Invoke-SIArm), as List in SI-JobFlow.ps1 does.
                # A page that does not come, or no end after 50 pages = the list is not whole
                $all = New-Object System.Collections.Generic.List[object]; $next = $Base.TrimEnd('/'); $pages = 0
                while ($next -and $pages -lt 50) {
                    $lst = & $Arm 'GET' $next $null; $pages++
                    if (-not $lst) { break }
                    foreach ($v in @(Get-SIEngineJobField $lst 'value')) { if ($null -ne $v) { $all.Add($v) } }
                    $next = "$(Get-SIEngineJobField $lst 'nextLink')".Trim()
                }
                if (-not $next -and (Get-Command -Name Get-SIEngineJobScope -ErrorAction SilentlyContinue)) {
                    $scope = Get-SIEngineJobScope -Jobs $all.ToArray() -OwnJob $OwnJob
                }
            } catch { $scope = $null; $scopeWhy = 'the list of jobs could not be read: {0}' -f (([string]$_.Exception.Message) -split "`n")[0] }
            if ($null -eq $scope) { $scope = [pscustomobject]@{ Ok = $false; PrincipalId = ''; Own = @(); Kept = @(); Why = $scopeWhy } }
            if (-not $scope.Ok) { & $Log 'WARN' ('job trigger requests: SecurityInsight''s own jobs are not known ({0}) -- a change of a job that could not be checked is refused' -f $scope.Why) }
            $d = Get-SIJobTriggerDecision -Request $req -Installed $Installed -Scope $scope
        }
        # the times of a job are an Admin's (Operations > Jobs): the person who asked is looked up again now. Can't be read = the
        # request waits for the next run (and expires after a day, as every other)
        if ($d.Ok) {
            try { $pr = Get-SIPersonRight -Invoke $Invoke -Person $req.RequestedBy -Role 'Admin' -AskedAt $req.RequestedUtc }
            catch {
                & $Log 'WARN' ('job trigger request {0} by {1}: not carried out in this run -- the Access page''s table could not be read ({2}), so it is not known whether they still have the right; it waits for the next run' -f $req.RequestId, $req.RequestedBy, (([string]$_.Exception.Message) -split "`n")[0])
                continue
            }
            if ($pr.Answer -eq 'no') { $d = @{ Ok = $false; Outcome = 'refused'; Why = ('not changed: {0}. An Admin can ask for it again on Operations > Jobs' -f $pr.Why) } }
            elseif ($pr.Answer -eq 'unknown') { & $Log 'INFO' ('job trigger request {0} by {1}: carried out as it was asked for -- whether they still have the right is not known here ({2})' -f $req.RequestId, $req.RequestedBy, $pr.Why) }
        }
        $outcome = $d.Outcome; $detail = $d.Why
        if ($d.Ok) {
            try {
                $path = '{0}/{1}' -f $Base.TrimEnd('/'), $req.JobName
                $job = & $Arm 'GET' $path $null
                if (-not $job) { throw ('{0} was not found' -f $req.JobName) }
                $body = ConvertTo-SIArmJobTrigger -Job $job -Action $req.Action -Cron $req.Cron
                $null = & $Arm 'PATCH' $path $body
                $ok = $false; $back = $null
                for ($i = 1; $i -le 6 -and -not $ok; $i++) {
                    $back = & $Arm 'GET' $path $null
                    $ok = Test-SIJobTriggerReadBack -Job $back -Action $req.Action -Cron $req.Cron
                    if (-not $ok -and $i -lt 6) { & $Sleep 5 }
                }
                $trig = if ($back -and $back.properties -and $back.properties.configuration) { [string]$back.properties.configuration.triggerType } else { '?' }
                if ($ok) { $outcome = 'applied'; $detail = ('{0} {1}{2} (read back: {3})' -f $req.JobName, $req.Action, $(if ($req.Cron) { ' ' + $req.Cron } else { '' }), $trig) }
                else { $outcome = 'failed'; $detail = ('{0}: the change did not read back (trigger {1})' -f $req.JobName, $trig) }
            } catch { $outcome = 'failed'; $detail = ('{0}: {1}' -f $req.JobName, (([string]$_.Exception.Message) -split "`n")[0]) }
        }
        if ($detail.Length -gt 1000) { $detail = $detail.Substring(0, 1000) }
        try { $null = & $Invoke (Get-SIJobTriggerRecordSql) @{ Outcome = $outcome; Detail = $detail; Id = $req.RequestId } 'nonquery' }
        catch { & $Log 'WARN' ('job trigger request {0}: the outcome could not be recorded ({1})' -f $req.RequestId, $_.Exception.Message) }
        & $Log $(if ($outcome -eq 'applied') { 'INFO' } else { 'WARN' }) ('job trigger request {0} by {1}: {2} -- {3}' -f $req.RequestId, $req.RequestedBy, $outcome, $detail)
        $out.Add([pscustomobject]@{ RequestId = $req.RequestId; Job = $req.JobName; Outcome = $outcome; Detail = $detail })
    }
    $out.ToArray()
}
