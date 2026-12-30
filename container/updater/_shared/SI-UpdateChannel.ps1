#Requires -Version 5.1
<#
    caj-si-updater -- the MANUAL-DEPLOY MARK (#350). Setup or an update that a person starts marks itself on the updater job (tag
    si-deploy-running); the updater never rolls the same jobs at the same time. Loaded by the updater AND by setup.

    (The ring channel this file used to hold -- channel.json in SI's own storage feed -- is RETIRED, 2026-10-06: Pro updates
    come only from Invardia's platform, the ring is decided by SecurityInsight when it releases, framework UPDATE-1.7.)
    PowerShell 5.1-compatible; every Azure call goes through the -Arm it is given.
#>

function Test-SIUpdaterDeployLock {
    <#
      PURE. A manual deploy in progress marks itself on the updater job (tag si-deploy-running = "<UTC ISO time> <who>",
      removed when it ends). A mark younger than -MaxHours means: do not roll now (found live 2026-10-05: an updater roll and
      a manual deploy at the same minute fought over the same jobs). An older mark is a deploy that died -- ignored, said so.
      Returns @{ Locked; Reason }.
    #>
    param([AllowEmptyString()][AllowNull()][string]$Value, [datetime]$NowUtc = [datetime]::UtcNow, [int]$MaxHours = 3, [switch]$CountUpdater)
    $v = "$Value".Trim()
    if (-not $v) { return [pscustomobject]@{ Locked = $false; Reason = '' } }
    # the updater's own mark: another run of this job left it (a run that was killed) -- never a reason to wait for itself
    if (@($v -split '\s+')[1] -eq 'updater' -and -not $CountUpdater) { return [pscustomobject]@{ Locked = $false; Reason = "an earlier run of the updater left its mark ('$v') -- ignored" } }
    $ts = ($v -split '\s+')[0]; $d = [datetime]::MinValue
    if (-not [datetime]::TryParse($ts, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) {
        return [pscustomobject]@{ Locked = $true; Reason = "a manual deploy is marked as running ('$v') -- the update waits for the next run" }
    }
    $age = $NowUtc.ToUniversalTime() - $d
    if ($age.TotalHours -lt $MaxHours) { return [pscustomobject]@{ Locked = $true; Reason = ("a manual deploy is running ({0}, {1:N0} min ago) -- the update waits for the next run" -f $v, $age.TotalMinutes) } }
    [pscustomobject]@{ Locked = $false; Reason = ("a manual deploy mark from {0} is older than {1} h -- ignored (that deploy did not finish cleanly)" -f $v, $MaxHours) }
}

# ---- THE MARK, WRITTEN (3.1.132): setup, an update by hand and the updater -----------------------------------------------
# Until 3.1.131 only the updater READ the mark: nothing in the product wrote it, so setup started by a person during an update
# put the jobs on its own version while the update put them on another. Now each side writes it, looks at the other, and takes
# its own away on every way out. -Arm in all of these: { param($Method, $Path, $Body) } -> the parsed answer, throws on a refusal.

function Get-SIDeployMarkNames { @{ Tag = 'si-deploy-running'; Updater = 'caj-si-updater'; MaxHours = 3; AppApi = '2025-07-01'; TagsApi = '2021-04-01' } }

function Get-SIDeployMarkProp {
    <# PURE. A nested property of an ARM answer, $null when a part is not there. #>
    param($Object, [string[]]$Path)
    $o = $Object
    foreach ($p in $Path) { if ($null -eq $o -or -not $o.PSObject.Properties[$p]) { return $null }; $o = $o.PSObject.Properties[$p].Value }
    $o
}

function Get-SIDeployMarkComputer {
    <# This computer in 8 characters: enough to know its own mark again, and no computer name in Azure. #>
    $sha = [Security.Cryptography.SHA256]::Create()
    try { -join @($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes([Environment]::MachineName.ToLowerInvariant()))[0..3] | ForEach-Object { $_.ToString('x2') }) } finally { $sha.Dispose() }
}

function Test-SIDeployMarkOther {
    <#
      Is a mark somebody else's, and does it still count? "<UTC time> <who> <computer>-<process>". It does not count when it is
      empty, older than MaxHours, or left by a program of THIS computer that is gone (a window that was closed): then the
      person starts again at once and does not wait for the time to pass. Returns @{ Counts; Updater; Who; Until }.
    #>
    param([AllowEmptyString()][AllowNull()][string]$Value, [datetime]$NowUtc = [datetime]::UtcNow, [AllowEmptyString()][string]$Own = '')
    $n = Get-SIDeployMarkNames; $v = "$Value".Trim(); $part = @($v -split '\s+')
    $r = [pscustomobject]@{ Counts = $false; Updater = $false; Who = ''; Until = $null }
    if (-not $v -or $v -ceq $Own) { return $r }
    if ($part.Count -ge 2) { $r.Who = $part[1]; $r.Updater = ($part[1] -eq 'updater') }
    if (-not (Test-SIUpdaterDeployLock -Value $v -NowUtc $NowUtc -MaxHours $n.MaxHours -CountUpdater).Locked) { return $r }
    if ($part.Count -ge 3 -and $part[2] -match '^([0-9a-f]{8})-(\d+)$' -and $Matches[1] -eq (Get-SIDeployMarkComputer)) {
        $id = [int]$Matches[2]
        if ($id -eq $PID -or -not (Get-Process -Id $id -ErrorAction SilentlyContinue)) { return $r }
    }
    $r.Counts = $true
    $d = [datetime]::MinValue
    if ([datetime]::TryParse($part[0], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { $r.Until = $d.AddHours($n.MaxHours) }
    $r
}

function Set-SIDeployMarkTag {
    <# The mark on the updater job, no other tag touched. '' = taken away (an empty mark counts as none). Throws when refused. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$JobId, [AllowEmptyString()][string]$Value = '')
    $n = Get-SIDeployMarkNames
    $body = [ordered]@{ operation = 'Merge'; properties = [ordered]@{ tags = [ordered]@{ $n.Tag = $Value } } }
    $null = & $Arm 'PATCH' ('{0}/providers/Microsoft.Resources/tags/default?api-version={1}' -f $JobId.TrimEnd('/'), $n.TagsApi) $body
}

function Get-SIDeployMarkList {
    <# Every item of an ARM list (nextLink followed). THROWS when it cannot be read whole: no answer, an answer without a list
       in it, the same next page twice, more than 50 pages. -MayBeMissing: no answer to the FIRST call = the place is not there
       yet (Azure said 404), so nothing is in it; the same when Azure itself says there that this service was never switched on in
       the subscription (a new installation: setup switches it on later). Every other refusal is thrown. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$Path, [switch]$MayBeMissing)
    $next = $Path; $asked = New-Object 'System.Collections.Generic.HashSet[string]'
    for ($i = 0; $next; $i++) {
        if ($i -ge 50) { throw 'the list has more than 50 pages -- it could not be read whole' }
        if (-not $asked.Add($next)) { throw 'the same next page was given twice -- the list could not be read whole' }
        try { $page = & $Arm 'GET' $next $null }
        catch { if ($i -eq 0 -and $MayBeMissing -and $_.Exception.Message -match '\b(MissingSubscriptionRegistration|SubscriptionNotRegistered)\b') { return }; throw }
        if ($null -eq $page -and $i -eq 0 -and $MayBeMissing) { return }
        if ($null -eq $page -or -not $page.PSObject.Properties['value']) { throw ('page {0} of the list has no list in it -- not read' -f ($i + 1)) }
        foreach ($x in @(Get-SIDeployMarkProp $page @('value'))) { if ($x) { $x } }
        $next = [string](Get-SIDeployMarkProp $page @('nextLink'))
    }
}

function Test-SIDeployMarkInUpdater {
    <# Is this the updater's own run? Its image starts the release's setup\Invoke-SIContainerUpdate.ps1 itself -- also an OLDER
       image that writes no mark -- and must never wait for itself. #>
    [bool]((Get-Command -Name Write-UpdLog -ErrorAction SilentlyContinue) -or "$env:CONTAINER_APP_JOB_EXECUTION_NAME".Trim())
}

function Enter-SIDeployMark {
    <#
      A person's setup or update, BEFORE its first change. No updater in the resource group (a new installation) = nothing to
      guard. A start inside a start that holds the mark already (the guided install runs the job setup) = goes on, and does not
      take the mark away. Else, in this order: somebody else's mark that counts = refused; the updater runs = waited for, at most
      -WaitMinutes; the mark is written, and only THEN looked once more whether the updater runs -- so an update that starts at the
      same moment is either seen here or sees the mark. Returns @{ Ok; Held; Why }: Held = this call wrote the mark and its
      caller calls Exit-SIDeployMark at the end. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [ValidateSet('setup', 'update')][string]$Who = 'setup', [AllowEmptyString()][string]$UpdaterJob = '', [int]$WaitMinutes = 10,
          [scriptblock]$Say = { param($t) Write-Host $t })
    $n = Get-SIDeployMarkNames
    $answer = { param($ok, $held, $why) [pscustomobject]@{ Ok = $ok; Held = $held; Why = $why } }
    $held = Get-Variable -Scope Global -Name SI_DeployMark -ValueOnly -ErrorAction Ignore
    if ($held -and $held.Who -ne 'updater') { return (& $answer $true $false '') }
    $name = if ("$UpdaterJob".Trim()) { "$UpdaterJob".Trim() } else { $n.Updater }
    $jobsPath = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs?api-version={2}' -f $SubscriptionId, $ResourceGroup, $n.AppApi
    $tries = [Math]::Max(1, $WaitMinutes * 2); $said = $false; $writes = 0; $noMark = $false
    try {
        while ($true) {
            $job = @(Get-SIDeployMarkList -Arm $Arm -Path $jobsPath -MayBeMissing | Where-Object { [string]$_.name -eq $name -or [string]$_.name -eq $n.Updater })[0]
            if (-not $job) { return (& $answer $true $false '') }
            $own = if ($writes -and $global:SI_DeployMark) { [string]$global:SI_DeployMark.Value } else { '' }
            $tag = [string](Get-SIDeployMarkProp $job @('tags', $n.Tag))
            $other = Test-SIDeployMarkOther -Value $tag -Own $own
            if ($other.Counts -and -not $other.Updater) {
                $until = if ($other.Until) { ' If that one has stopped without ending, you can start this from {0:HH:mm} UTC.' -f $other.Until } else { '' }
                Exit-SIDeployMark
                return (& $answer $false $false ('Another setup or update of this installation is running now ({0}). Start this again after it has ended.{1} Nothing was changed.' -f $other.Who, $until))
            }
            $limit = 0; try { $limit = [int](Get-SIDeployMarkProp $job @('properties', 'configuration', 'replicaTimeout')) } catch { $limit = 0 }
            if ($limit -le 0) { $limit = 86400 }
            $run = $null
            foreach ($e in @(Get-SIDeployMarkList -Arm $Arm -Path ('{0}/executions?api-version={1}' -f ([string]$job.id).TrimEnd('/'), $n.AppApi))) {
                if ([string](Get-SIDeployMarkProp $e @('properties', 'status')) -notin 'Running', 'Processing' -or [string](Get-SIDeployMarkProp $e @('properties', 'endTime'))) { continue }
                # (an execution far over the job's own time limit is one that Azure forgot to end)
                $t = Get-SIDeployMarkProp $e @('properties', 'startTime'); $d = [datetime]::MinValue
                if ($t -is [datetime]) { $d = $t.ToUniversalTime() }
                elseif (-not [datetime]::TryParse([string]$t, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { $d = [datetime]::UtcNow }
                if (([datetime]::UtcNow - $d).TotalSeconds -gt ($limit + 900)) { continue }
                $run = [string]$e.name; break
            }
            if (-not $run) {
                # (an update that started at the same moment wrote its own mark over this one: written again, a few times at most)
                if ($noMark) { return (& $answer $true $false '') }
                if ($writes -and ($tag -ceq $own -or $writes -ge 3)) { return (& $answer $true $true '') }
                $value = '{0} {1} {2}-{3}' -f [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture), $Who, (Get-SIDeployMarkComputer), $PID
                $writes++
                try {
                    Set-SIDeployMarkTag -Arm $Arm -JobId ([string]$job.id) -Value $value
                    $global:SI_DeployMark = @{ Value = $value; JobId = [string]$job.id; Arm = $Arm; At = [datetime]::UtcNow; Who = $Who }
                } catch { $noMark = $true; & $Say ('[WARN] The automatic update could not be told to wait ({0}). It does not run now, so this goes on.' -f $_.Exception.Message) }
                continue
            }
            if ($tries -le 0) {
                Exit-SIDeployMark
                return (& $answer $false $false ('The automatic update of this installation runs now ({0}). Start this again after the update has ended. Nothing was changed.' -f $run))
            }
            if (-not $said) { & $Say ('The automatic update of this installation runs now ({0}). Waiting for it, at most {1} minutes ...' -f $run, $WaitMinutes); $said = $true }
            $tries--; Start-Sleep -Seconds 30
        }
    } catch {
        $why = $_.Exception.Message
        Exit-SIDeployMark
        & $answer $false $false ('It could not be read whether the automatic update of this installation runs now ({0}). Start this again. Nothing was changed.' -f $why)
    }
}

function Enter-SISetupGuard {
    <#
      THE ONE GUARD of every setup script that a person can start: before its first change. The updater's own run is let through.
      Refused = stops with the reason (nothing was changed). Returns $true when this script wrote the mark: it then calls
      Exit-SIDeployMark in its finally. $false = nothing to take away (no updater, or the script that started this one has it).
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [AllowEmptyString()][string]$UpdaterJob = '')
    if (Test-SIDeployMarkInUpdater) { return $false }
    $r = Enter-SIDeployMark -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Who setup -UpdaterJob $UpdaterJob -Arm (Get-SIDeployMarkArm)
    if (-not $r.Ok) { throw $r.Why }
    [bool]$r.Held
}

function Get-SIDeployMarkArm {
    <# The Azure call of setup's own sign-in (Invoke-SIArm), as the functions here take it. #>
    { param($Method, $Path, $Body) $b = @{}; if ($Body) { $b['Body'] = $Body }; Invoke-SIArm -Method $Method -Path $Path -AllowNotFound:($Method -eq 'GET') @b }
}

function Update-SIDeployMark {
    <# A long setup says that it still works: its mark is written again when it is over half an hour old. Never throws. #>
    $m = Get-Variable -Scope Global -Name SI_DeployMark -ValueOnly -ErrorAction Ignore
    if (-not $m -or ([datetime]::UtcNow - $m.At).TotalMinutes -lt 30) { return }
    $value = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) + $m.Value.Substring($m.Value.IndexOf(' '))
    try { Set-SIDeployMarkTag -Arm $m.Arm -JobId $m.JobId -Value $value; $m.Value = $value; $m.At = [datetime]::UtcNow } catch { }
}

function Exit-SIDeployMark {
    <# The end, on every way out: the mark is taken away -- only when it is still this run's own. Never throws. #>
    param([scriptblock]$Say = { param($t) Write-Host $t })
    $m = Get-Variable -Scope Global -Name SI_DeployMark -ValueOnly -ErrorAction Ignore
    if (-not $m) { return }
    Remove-Variable -Scope Global -Name SI_DeployMark -ErrorAction SilentlyContinue
    for ($i = 1; $i -le 3; $i++) {
        try {
            $job = & $m.Arm 'GET' ('{0}?api-version={1}' -f $m.JobId.TrimEnd('/'), (Get-SIDeployMarkNames).AppApi) $null
            $now = [string](Get-SIDeployMarkProp $job @('tags', (Get-SIDeployMarkNames).Tag))
            if (-not $job -or ($now.Trim() -and $now -cne $m.Value)) { return }
            Set-SIDeployMarkTag -Arm $m.Arm -JobId $m.JobId -Value ''
            return
        } catch { $why = $_.Exception.Message; if ($i -lt 3) { Start-Sleep -Seconds 5 } }
    }
    & $Say ('[WARN] The mark that lets the automatic update wait could not be taken away ({0}). It stops counting {1} hours after it was written.' -f $why, (Get-SIDeployMarkNames).MaxHours)
}

function Enter-SIUpdaterDeployMark {
    <# The updater's own mark, before its first change: a person who looks at the job reads that the update works. The execution
       itself is what setup waits for; a mark that cannot be written never stops the update. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$JobId)
    $value = '{0} updater {1}' -f [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture), $(if ("$env:CONTAINER_APP_JOB_EXECUTION_NAME".Trim()) { "$env:CONTAINER_APP_JOB_EXECUTION_NAME".Trim() } else { 'run' })
    Set-SIDeployMarkTag -Arm $Arm -JobId $JobId -Value $value
    $global:SI_DeployMark = @{ Value = $value; JobId = $JobId; Arm = $Arm; At = [datetime]::UtcNow; Who = 'updater' }
}
